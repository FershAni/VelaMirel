// SPDX-License-Identifier: Apache-2.0
//go:build !android

package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	_ "github.com/xtls/xray-core/proxy/freedom"
	_ "github.com/xtls/xray-core/proxy/vless/inbound"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

// The app's IP link replaces only the Android file descriptor. Each read
// and write transfers exactly one packet through the production TUN pumps.
type packetTUN struct{ link *channel.Endpoint }

func (d packetTUN) Read(b []byte) (int, error) {
	p := d.link.ReadContext(context.Background())
	if p == nil {
		return 0, io.EOF
	}
	defer p.DecRef()
	if p.Size() > len(b) {
		return 0, io.ErrShortBuffer
	}
	v := p.ToView()
	defer v.Release()
	return copy(b, v.AsSlice()), nil
}

func (d packetTUN) Write(b []byte) (int, error) {
	var protocol tcpip.NetworkProtocolNumber
	switch header.IPVersion(b) {
	case 4:
		protocol = header.IPv4ProtocolNumber
	case 6:
		protocol = header.IPv6ProtocolNumber
	default:
		return 0, fmt.Errorf("invalid IP version in TUN packet")
	}
	p := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(b)})
	d.link.InjectInbound(protocol, p)
	p.DecRef()
	return len(b), nil
}

func (d packetTUN) Close() error {
	d.link.Close()
	return nil
}

// gVisor rejects loopback destinations on non-loopback NICs. The app uses
// documentation addresses, and only the server maps them to the HTTPS site.
func pathRealityClient(t *testing.T, site *net.TCPAddr) *core.Instance {
	t.Helper()
	if !site.IP.IsLoopback() {
		t.Fatal("expected a local HTTPS site")
	}
	target := httptest.NewUnstartedServer(http.NotFoundHandler())
	target.Config.ErrorLog = log.New(io.Discard, "", 0)
	target.EnableHTTP2 = true
	target.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	target.StartTLS()
	t.Cleanup(target.Close)

	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal("cannot create temporary server credentials")
	}
	b64 := base64.RawURLEncoding.EncodeToString
	reservation, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := reservation.Addr().(*net.TCPAddr).Port
	if err := reservation.Close(); err != nil {
		t.Fatal(err)
	}
	start := func(config string) *core.Instance {
		t.Helper()
		instance, err := core.StartInstance("json", []byte(config))
		if err != nil {
			t.Fatal("cannot start loopback Xray instance")
		}
		t.Cleanup(func() { instance.Close() })
		return instance
	}
	const account = "00000000-0000-4000-8000-000000000001"
	start(fmt.Sprintf(`{
		"log":{"loglevel":"none","access":"none","error":"none"},
		"inbounds":[{"listen":"127.0.0.1","port":%d,"protocol":"vless",
			"settings":{"clients":[{"id":%q,"flow":"xtls-rprx-vision"}],"decryption":"none"},
			"streamSettings":{"network":"tcp","security":"reality","realitySettings":{
				"target":%q,"serverNames":["example.com"],"privateKey":%q,"shortIds":["12345678"]
			}}}],
		"outbounds":[{"protocol":"freedom","settings":{"redirect":%q,"firewall":[
			{"action":"allow","network":"tcp","ip":[%q],"port":%d},{"action":"block"}
		]}}]
	}`, port, account, target.Listener.Addr().String(), b64(key.Bytes()), site.String(), site.IP.String(), site.Port))
	return start(fmt.Sprintf(`{
		"log":{"loglevel":"none","access":"none","error":"none"},
		"outbounds":[{"protocol":"vless","settings":{"address":"127.0.0.1",
			"port":%d,"id":%q,"encryption":"none","flow":"xtls-rprx-vision"},
			"streamSettings":{"network":"tcp","security":"reality","realitySettings":{
				"serverName":"example.com","fingerprint":"chrome","password":%q,"shortId":"12345678"
			}}}]
	}`, port, account, b64(key.PublicKey().Bytes())))
}

func TestTUNThroughVlessReality(t *testing.T) {
	const size = 32 << 10
	site := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, size+1))
		if err != nil || len(body) != size {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Write(body)
	}))
	t.Cleanup(site.Close)
	client := pathRealityClient(t, site.Listener.Addr().(*net.TCPAddr))
	for _, family := range []struct {
		name, local, remote string
		protocol            tcpip.NetworkProtocolNumber
	}{
		{"IPv4", "10.131.0.1", "198.51.100.40", ipv4.ProtocolNumber},
		{"IPv6", "fd00:132::1", "2001:db8::40", ipv6.ProtocolNumber},
	} {
		t.Run(family.name, func(t *testing.T) {
			link := channel.New(128, deviceMTU, "")
			app := stack.New(stack.Options{
				NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
				TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
			})
			defer func() { app.Close(); app.Wait() }()
			if err := app.CreateNIC(1, link); err != nil {
				t.Fatal(err)
			}
			addr := func(s string) tcpip.Address {
				return tcpip.AddrFromSlice(netip.MustParseAddr(s).AsSlice())
			}
			if err := app.AddProtocolAddress(1, tcpip.ProtocolAddress{
				Protocol: family.protocol, AddressWithPrefix: addr(family.local).WithPrefix(),
			}, stack.AddressProperties{}); err != nil {
				t.Fatal(err)
			}
			app.SetRouteTable([]tcpip.Route{
				{Destination: header.IPv4EmptySubnet, NIC: 1},
				{Destination: header.IPv6EmptySubnet, NIC: 1},
			})
			remote := tcpip.FullAddress{NIC: 1, Addr: addr(family.remote), Port: 443}
			var flows atomic.Int32
			device, err := attachDevice(packetTUN{link}, func(ctx context.Context, d xnet.Destination) (net.Conn, error) {
				if d.Network != xnet.Network_TCP || d.NetAddr() != net.JoinHostPort(family.remote, "443") {
					t.Errorf("unexpected destination %s", d)
					return nil, errNoRoute
				}
				flows.Add(1)
				return core.Dial(ctx, client, d)
			})
			if err != nil {
				t.Fatal(err)
			}
			defer device.Close()
			tr := site.Client().Transport.(*http.Transport).Clone()
			tr.Proxy = nil
			tr.DisableKeepAlives = true
			tr.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
				return gonet.DialContextTCP(ctx, app, remote, family.protocol)
			}
			httpClient := http.Client{Transport: tr, Timeout: 12 * time.Second}
			res, err := httpClient.Get(site.URL)
			if err != nil {
				t.Fatal(err)
			}
			res.Body.Close()
			if res.StatusCode != http.StatusNoContent {
				t.Fatalf("GET: HTTP %d", res.StatusCode)
			}
			payload := make([]byte, size)
			rand.Read(payload)
			res, err = httpClient.Post(site.URL, "application/octet-stream", bytes.NewReader(payload))
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()
			got, err := io.ReadAll(io.LimitReader(res.Body, size+1))
			if err != nil || res.StatusCode != http.StatusOK {
				t.Fatalf("echo: HTTP %d, received %d bytes: %v", res.StatusCode, len(got), err)
			}
			if !bytes.Equal(got, payload) {
				t.Fatalf("echo data mismatch: sent %d bytes, received %d", len(payload), len(got))
			}
			if n := flows.Load(); n != 2 {
				t.Fatalf("expected two independent TUN flows, got %d", n)
			}
		})
	}
}
