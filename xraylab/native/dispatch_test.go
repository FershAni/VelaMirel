// SPDX-License-Identifier: Apache-2.0
//go:build !android

package main

import (
	"context"
	"errors"
	"io"
	"net"
	"reflect"
	"strings"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

func TestHybridConfigRejectsIncompleteOrAmbiguousPolicy(t *testing.T) {
	if cfg, err := parseHybridConfig(""); err != nil || cfg != nil {
		t.Fatal("empty standalone configuration rejected")
	}
	good := `{"socket":"/private/hd/a","sites":["example.org"],"forceXray":["pay.example.org"]}`
	if _, err := parseHybridConfig(good); err != nil {
		t.Fatal(err)
	}
	extra := strings.Replace(good, `"pay.example.org"`, strings.Repeat(`"a.example",`, 65)+`"b.example"`, 1)
	if _, err := parseHybridConfig(extra); err != nil {
		t.Fatal("two reserved diagnostic entries rejected")
	}
	for _, invalid := range []string{
		strings.Replace(extra, `"b.example"`, `"b.example","c.example"`, 1),
		"null", "{}", good + "{}", good + "\x00",
		strings.Replace(good, "/private", "private", 1),
		strings.Replace(good, "/private", "/../private", 1),
		strings.Replace(good, "forceXray", "forcexray", 1),
		strings.Replace(good, `"sites":`, `"sites":[],"sites":`, 1),
		strings.Replace(good, `["pay.example.org"]`, "null", 1),
		strings.Replace(good, "example.org", "foo..bar", 1),
		strings.Replace(good, "example.org", "127.0.0.1", 1),
		strings.Replace(good, "pay.example.org", "*.example.org", 1),
		strings.Replace(good, `"example.org"`, strings.Repeat(`"a.example",`, 64)+`"b.example"`, 1),
	} {
		if _, err := parseHybridConfig(invalid); err == nil {
			t.Errorf("accepted invalid policy %.90q", invalid)
		}
	}
}

func TestHybridOnlyPublicTCPMayUseDPI(t *testing.T) {
	for _, ip := range []string{
		"0.0.0.0", "0.1.2.3", "127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.10.1",
		"100.64.10.1", "192.0.2.9", "198.18.5.4", "203.0.113.1", "169.254.1.1",
		"224.0.0.1", "240.0.0.1", "::", "::1", "fd00::1", "fe80::a", "2001:db8::1",
		"::ffff:10.1.2.3", "::ffff:127.0.0.1", "64:ff9b::a00:1", "2002:7f00:1::",
	} {
		if publicDPIDestination(xnet.TCPDestination(xnet.IPAddress(net.ParseIP(ip)), 443)) {
			t.Errorf("non-public destination %s permitted", ip)
		}
	}
	for _, ip := range []string{"1.1.1.1", "2606:4700:4700::1111"} {
		addr := xnet.IPAddress(net.ParseIP(ip))
		if !publicDPIDestination(xnet.TCPDestination(addr, 443)) ||
			publicDPIDestination(xnet.UDPDestination(addr, 443)) ||
			publicDPIDestination(xnet.TCPDestination(addr, 53)) ||
			publicDPIDestination(xnet.TCPDestination(addr, 853)) {
			t.Errorf("unexpected protocol restriction for %s", ip)
		}
	}
}

func TestHybridFlowPrecedenceReplayAndEvidence(t *testing.T) {
	for _, test := range []struct {
		name   string
		app    int
		host   string
		force  bool
		port   uint16
		events []int
	}{
		{"site", 0, "www.example.org", false, 80, []int{2, 7, 4}},
		{"different suffix", 0, "notexample.org", false, 80, []int{1, 5}},
		{"forced app", 1, "example.org", false, 80, []int{1, 5}},
		{"app", 2, "other.test", false, 80, []int{2, 6, 4}},
		{"forced site", 2, "pay.example.org", true, 80, []int{1, 8, 5}},
		{"narrower site", 0, "pay.example.org", true, 80, []int{1, 8, 5}},
		{"unknown protocol with forced site", 2, "", true, 999, []int{1, 5}},
		{"app with forced unrelated site", 2, "www.example.org", true, 80, []int{2, 6, 4}},
		{"TCP DNS", 2, "", false, 53, []int{1, 9, 5}},
	} {
		t.Run(test.name, func(t *testing.T) {
			payload := "GET / HTTP/1.1\r\nHost: " + test.host + "\r\n\r\ntail"
			local, app := net.Pipe()
			defer app.Close()
			up, server := net.Pipe()
			defer server.Close()
			deadline := time.Now().Add(4 * time.Second)
			app.SetDeadline(deadline)
			server.SetDeadline(deadline)
			dest := xnet.TCPDestination(xnet.IPAddress(net.ParseIP("1.1.1.1")), xnet.Port(test.port))
			id := stack.TransportEndpointID{
				RemoteAddress: tcpip.AddrFrom4([4]byte{10, 131, 0, 1}), RemotePort: 31234,
				LocalAddress: tcpip.AddrFrom4([4]byte{1, 1, 1, 1}), LocalPort: test.port,
			}
			var events []int
			var dials []int
			d := &hybridDispatch{
				config: hybridConfig{Socket: "/private/hd/a", Sites: []string{"example.org"}},
				app: func(proto int, src []byte, sport uint16, dst []byte, dport uint16) int {
					if proto != 6 || net.IP(src).String() != "10.131.0.1" || sport != 31234 ||
						net.IP(dst).String() != "1.1.1.1" || dport != test.port {
						t.Error("reversed socket owner tuple")
					}
					return test.app
				},
				event: func(code int) { events = append(events, code) },
				dpi: func(_ context.Context, path string, address xnet.Destination) (net.Conn, error) {
					dials = append(dials, 2)
					if path != "/private/hd/a" || address != dest {
						t.Error("wrong private route")
					}
					return up, nil
				},
			}
			if test.force {
				d.config.ForceXray = []string{"pay.example.org"}
			}
			s := &tunStack{ctx: context.Background(), hybrid: d, dial: func(_ context.Context, address xnet.Destination) (net.Conn, error) {
				dials = append(dials, 1)
				if address != dest {
					t.Error("wrong Xray destination")
				}
				return up, nil
			}}
			done := make(chan struct{})
			go func() { defer close(done); s.relay(local, dest, id) }()
			if _, err := io.WriteString(app, payload); err != nil {
				t.Fatal(err)
			}
			got := make([]byte, len(payload))
			if _, err := io.ReadFull(server, got); err != nil || string(got) != payload {
				t.Fatalf("replay: %q, %v", got, err)
			}
			for _, reply := range []string{"hello", "again"} {
				if _, err := io.WriteString(server, reply); err != nil {
					t.Fatal(err)
				}
				if _, err := io.ReadFull(app, got[:len(reply)]); err != nil || string(got[:len(reply)]) != reply {
					t.Fatal("missing response", err)
				}
			}
			server.Close()
			select {
			case <-done:
			case <-time.After(4 * time.Second):
				t.Fatal("flow did not close")
			}
			if !reflect.DeepEqual(events, test.events) || !reflect.DeepEqual(dials, test.events[:1]) {
				t.Fatalf("events=%v dials=%v", events, dials)
			}
		})
	}
}

func TestHybridAppErrorAndDPIRefusalNeverRetryAnotherRoute(t *testing.T) {
	for _, app := range []int{-1, 3, 2} {
		local, peer := net.Pipe()
		var events []int
		d := &hybridDispatch{
			app:   func(int, []byte, uint16, []byte, uint16) int { return app },
			event: func(code int) { events = append(events, code) },
			dpi: func(context.Context, string, xnet.Destination) (net.Conn, error) {
				return nil, errors.New("DPI refused")
			},
		}
		s := &tunStack{ctx: context.Background(), hybrid: d, dial: func(context.Context, xnet.Destination) (net.Conn, error) {
			t.Fatal("unexpected fallback")
			return nil, nil
		}}
		s.relay(local, xnet.TCPDestination(xnet.IPAddress(net.ParseIP("1.1.1.1")), 443), stack.TransportEndpointID{})
		if app == 2 && !reflect.DeepEqual(events, []int{2, 6, 3}) || app != 2 && len(events) > 0 {
			t.Fatalf("app=%d events=%v", app, events)
		}
		peer.Close()
	}
}

// Keep both transports live on one gVisor stack. All peers are in-memory.
func TestHybridIPv6TUNOwnerAndCancellation(t *testing.T) {
	local := tcpip.AddrFromSlice(net.ParseIP("fd00:132::1"))
	remote := net.ParseIP("2606:4700:4700::1111")
	lifetime, cancel := context.WithCancel(context.Background())
	defer cancel()
	up, peer := net.Pipe()
	defer peer.Close()
	defer up.Close()
	events := make(chan int, 12)
	dispatch := &hybridDispatch{
		lifetime: lifetime,
		app: func(proto int, src []byte, sport uint16, dst []byte, dport uint16) int {
			if !net.IP(src).Equal(net.IP(local.AsSlice())) || !net.IP(dst).Equal(remote) || dport != 443 ||
				sport == 0 || proto != 6 && proto != 17 || (proto == 17) != (sport == 11234) {
				t.Error("incorrect Android tuple")
			}
			return 2
		},
		event: func(code int) { events <- code },
		dpi: func(_ context.Context, _ string, d xnet.Destination) (net.Conn, error) {
			if d.Network != xnet.Network_TCP || d.Port != 443 || !d.Address.IP().Equal(remote) {
				t.Error("wrong private route")
			}
			return up, nil
		},
	}
	pair := openStackPair(t, local, ipv6.ProtocolNumber, nil, dispatch)
	deadline, _ := pair.ctx.Deadline()
	peer.SetDeadline(deadline)
	udp, err := gonet.DialUDP(pair.client, &tcpip.FullAddress{NIC: 1, Addr: local, Port: 11234}, nil, ipv6.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	udp.SetDeadline(deadline)
	if _, err := udp.WriteTo([]byte("udp"), &net.UDPAddr{IP: remote, Port: 443}); err != nil {
		t.Fatal(err)
	}
	xray := pair.expectDial(xnet.UDPDestination(xnet.IPAddress(remote), 443), "udp")
	tcp, err := gonet.DialContextTCP(pair.ctx, pair.client, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFromSlice(remote), Port: 443}, ipv6.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	tcp.SetDeadline(deadline)
	if _, err := io.WriteString(tcp, "tcp"); err != nil {
		t.Fatal(err)
	}
	var buf [3]byte
	if _, err := io.ReadFull(peer, buf[:]); err != nil || string(buf[:]) != "tcp" {
		t.Fatalf("DPI payload=%q err=%v", buf, err)
	}
	// A retired binding must close both connected streams before TUN shutdown.
	cancel()
	for _, conn := range []net.Conn{xray, peer} {
		if _, err := conn.Read(buf[:]); err != io.EOF {
			t.Fatalf("surviving flow: %v", err)
		}
	}
	if err := pair.close(); err != nil {
		t.Fatal(err)
	}
	close(events)
	var got []int
	for code := range events {
		got = append(got, code)
	}
	if !reflect.DeepEqual(got, []int{1, 9, 2, 6}) {
		t.Fatalf("events=%v", got)
	}
}

func TestHybridSiteThroughTUNAndPrivateSOCKSRequiresRealResponse(t *testing.T) {
	const payload = "GET / HTTP/1.1\r\nHost: www.example.org\r\n\r\n"
	path := privateDPIPeer(t, func(c net.Conn) error {
		if err := privateDPIExpect(c, []byte{5, 1, 0}); err != nil {
			return err
		}
		if _, err := c.Write([]byte{5, 0}); err != nil {
			return err
		}
		if err := privateDPIExpect(c, []byte{5, 1, 0, 1, 1, 1, 1, 1, 0, 80}); err != nil {
			return err
		}
		if _, err := c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
			return err
		}
		// Optimistic acknowledgement followed by upstream failure.
		return privateDPIExpect(c, []byte(payload))
	})
	events := make(chan int, 8)
	dispatch := &hybridDispatch{
		config:   hybridConfig{Socket: path, Sites: []string{"example.org"}},
		lifetime: t.Context(),
		app: func(proto int, src []byte, sport uint16, dst []byte, dport uint16) int {
			if proto != 6 || net.IP(src).String() != "10.131.0.1" || sport == 0 ||
				net.IP(dst).String() != "1.1.1.1" || dport != 80 {
				t.Error("incorrect IPv4 TCP owner tuple")
			}
			return 0
		},
		event: func(code int) { events <- code },
		dpi:   dialPrivateDPI,
	}
	pair := openStackPair(t, tcpip.AddrFrom4([4]byte{10, 131, 0, 1}), ipv4.ProtocolNumber, nil, dispatch)
	tcp, err := gonet.DialContextTCP(pair.ctx, pair.client, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4([4]byte{1, 1, 1, 1}), Port: 80}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	deadline, _ := pair.ctx.Deadline()
	tcp.SetDeadline(deadline)
	if _, err := io.WriteString(tcp, payload); err != nil {
		t.Fatal(err)
	}
	for _, want := range []int{2, 7, 3} {
		select {
		case got := <-events:
			if got != want {
				t.Fatalf("event %d, want %d", got, want)
			}
		case <-pair.ctx.Done():
			t.Fatalf("missing event %d", want)
		}
	}
	if n, err := tcp.Read(make([]byte, 1)); n != 0 || err != io.EOF {
		t.Fatalf("unexpected app response %d, %v", n, err)
	}
}
