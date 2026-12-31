// SPDX-License-Identifier: Apache-2.0
//go:build !android

package main

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/transport/internet"
)

// Use the real binding path for the client. Only the in-process loopback
// fixture may use the stock dialer to reach its local HTTP and echo services.
type loopbackBinding struct {
	client, server *core.Instance
	sockets        *bindingSockets
	peer           xnet.Destination
	udpBinds       atomic.Int32
}

func (d *loopbackBinding) DestIpAddress() net.IP { return nil }
func (d *loopbackBinding) Dial(ctx context.Context, src xnet.Address, dst xnet.Destination, opts *internet.SocketConfig) (net.Conn, error) {
	if dst.Address == nil || !dst.Address.Family().IsIP() || !dst.Address.IP().IsLoopback() {
		return nil, errNoRoute
	}
	if core.FromContext(ctx) == d.server {
		return (&internet.DefaultSystemDialer{}).Dial(ctx, src, dst, opts)
	}
	if !ownsTransportDial(ctx, d.client, opts) {
		return nil, errNoRoute
	}
	return d.sockets.dial(ctx, func(ctx context.Context) (net.Conn, error) {
		return boundDial(ctx, dst, d.peer, func(fd int) error {
			if !ownsTransportDial(ctx, d.client, opts) {
				return errNoRoute
			}
			if dst.Network == xnet.Network_UDP {
				d.udpBinds.Add(1)
			}
			return nil
		})
	})
}

func installTestBoundDialer(t *testing.T, client, server *core.Instance) {
	t.Helper()
	d := &loopbackBinding{client: client, server: server, sockets: newBindingSockets(), peer: pinnedUDPPeer(client)}
	internet.UseAlternativeSystemDialer(d)
	t.Cleanup(func() {
		d.sockets.close()
		internet.UseAlternativeSystemDialer(nil)
		if d.peer.Network == xnet.Network_UDP && d.udpBinds.Load() == 0 {
			t.Error("outbound bypassed the UDP binding")
		}
	})
}

func TestPhysicalUDPRequiresPinnedPeerAndBind(t *testing.T) {
	ctx := context.Background()
	peer := xnet.UDPDestination(xnet.ParseAddress("127.0.0.1"), 443)
	binds := 0
	deny := func(int) error {
		binds++
		return errNoRoute
	}
	for _, dst := range []xnet.Destination{
		{}, xnet.UnixDestination(xnet.DomainAddress("invalid")),
		xnet.UDPDestination(xnet.DomainAddress("example.invalid"), 443),
		xnet.UDPDestination(xnet.ParseAddress("127.0.0.2"), 443),
		xnet.UDPDestination(peer.Address, 444),
	} {
		if c, err := boundDial(ctx, dst, peer, deny); c != nil || !errors.Is(err, errNoRoute) {
			t.Fatal("unapproved destination accepted")
		}
	}
	if c, err := boundDial(ctx, peer, xnet.Destination{}, deny); c != nil || !errors.Is(err, errNoRoute) || binds != 0 {
		t.Fatal("missing or mismatched peer reached descriptor binding")
	}
	if c, err := boundDial(ctx, peer, peer, deny); c != nil || !errors.Is(err, errNoRoute) || binds != 1 {
		t.Fatal("UDP bind error must abort connect")
	}
}

func TestDatagramProbeKeepsTCPMetricAbsent(t *testing.T) {
	for _, tc := range []struct {
		err                  error
		sent, received, want int
	}{
		{errNoRoute, 0, 0, stageBind},
		{nil, 0, 0, stageNoSend},
		{nil, 6, 0, stageNoReplyTimeout},
		{nil, 6, 12, stageTunnel},
	} {
		p := newProbe()
		p.begin(xnet.Network_UDP)
		p.dial(2*time.Millisecond, tc.err)
		p.transfer(true, tc.sent, nil)
		p.transfer(false, tc.received, nil)
		if p.outcome(context.DeadlineExceeded) != tc.want || p.metrics() != [5]int{-1, tc.sent, tc.received, 0, 1} {
			t.Fatal("datagram was reported as TCP or lost its probe counters")
		}
	}
}

func TestDatagramBindingTracksPacketsAndClosesOnHandover(t *testing.T) {
	for _, host := range []string{"127.0.0.1", "::1"} {
		t.Run(host, func(t *testing.T) {
			server, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(host)})
			if err != nil {
				t.Fatal(err)
			}
			defer server.Close()
			peer := xnet.DestinationFromAddr(server.LocalAddr())
			sockets := newBindingSockets()
			defer sockets.close()
			p := newProbe()
			p.begin(xnet.Network_UDP)
			binds := 0
			conn, err := sockets.dial(context.Background(), func(ctx context.Context) (net.Conn, error) {
				conn, err := boundDial(ctx, peer, peer, func(int) error { binds++; return nil })
				p.dial(0, err)
				if err != nil {
					return nil, err
				}
				return &measuredConn{Conn: conn, trace: p}, nil
			})
			if err != nil || binds != 1 {
				t.Fatal("could not bind one UDP socket", err)
			}
			packet, addr := internet.PacketConnFromConn(conn)
			if addr.String() != peer.NetAddr() {
				t.Fatal("lost UDP endpoint")
			}
			deadline := time.Now().Add(2 * time.Second)
			server.SetDeadline(deadline)
			packet.SetDeadline(deadline)
			if _, err := packet.WriteTo([]byte("abc"), addr); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, 16)
			n, from, err := server.ReadFrom(buf)
			if err != nil || string(buf[:n]) != "abc" {
				t.Fatal("UDP request failed", err)
			}
			if _, err := server.WriteTo([]byte("ack"), from); err != nil {
				t.Fatal(err)
			}
			n, from, err = packet.ReadFrom(buf)
			if err != nil || string(buf[:n]) != "ack" || from.String() != addr.String() {
				t.Fatal("UDP response failed", err)
			}
			sockets.close()
			if _, err := packet.WriteTo([]byte{1}, addr); err == nil {
				t.Fatal("retired UDP socket still usable")
			}
			if p.metrics() != [5]int{-1, 3, 3, 0, 1} {
				t.Fatal("UDP probe metrics incorrect")
			}
		})
	}
}
