//go:build !android

package main

import (
	"context"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

type stackPair struct {
	ctx        context.Context
	client     *stack.Stack
	close      func() error
	expectDial func(xnet.Destination, string) net.Conn
}

func openStackPair(t *testing.T, local tcpip.Address, protocol tcpip.NetworkProtocolNumber, dropSynAck chan<- struct{}, hybrid ...*hybridDispatch) stackPair {
	t.Helper()
	app, tun := channel.New(64, 1280, ""), channel.New(64, 1280, "")
	client := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	t.Cleanup(client.Close)
	if err := client.CreateNIC(1, app); err != nil {
		t.Fatal(err)
	}

	if err := client.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol: protocol, AddressWithPrefix: local.WithPrefix(),
	}, stack.AddressProperties{}); err != nil {
		t.Fatal(err)
	}
	client.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: 1},
		{Destination: header.IPv6EmptySubnet, NIC: 1},
	})

	type flow struct {
		dest xnet.Destination
		peer net.Conn
	}
	opened := make(chan flow, 4)
	adapter, err := startStack(tun, func(ctx context.Context, dest xnet.Destination) (net.Conn, error) {
		upstream, peer := net.Pipe()
		select {
		case opened <- flow{dest, peer}:
			return upstream, nil
		case <-ctx.Done():
			upstream.Close()
			peer.Close()
			return nil, ctx.Err()
		}
	}, hybrid...)
	if err != nil {
		t.Fatal(err)
	}
	closeAdapter := sync.OnceValue(adapter.Close)
	t.Cleanup(func() { _ = closeAdapter() })
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	var links sync.WaitGroup
	t.Cleanup(func() { cancel(); links.Wait() })
	forward := func(a, b *channel.Endpoint) {
		defer links.Done()
		for {
			p := a.ReadContext(ctx)
			if p == nil {
				return
			}
			if a == tun && dropSynAck != nil {
				if header.TCP(p.TransportHeader().Slice()).Flags() == header.TCPFlagSyn|header.TCPFlagAck {
					select {
					case dropSynAck <- struct{}{}:
					default:
					}
				}
				p.DecRef()
				continue
			}
			packet := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: p.ToBuffer()})
			b.InjectInbound(p.NetworkProtocolNumber, packet)
			packet.DecRef()
			p.DecRef()
		}
	}
	links.Add(2)
	go forward(app, tun)
	go forward(tun, app)
	deadline, _ := ctx.Deadline()
	expectDial := func(want xnet.Destination, payload string) net.Conn {
		t.Helper()
		select {
		case f := <-opened:
			t.Cleanup(func() { f.peer.Close() })
			if f.dest.String() != want.String() {
				t.Fatalf("dialed %s, expected %s", f.dest, want)
			}
			f.peer.SetDeadline(deadline)
			b := make([]byte, len(payload))
			if _, err := io.ReadFull(f.peer, b); err != nil || string(b) != payload {
				t.Fatalf("outbound %q: %v", b, err)
			}
			return f.peer
		case <-ctx.Done():
			t.Fatalf("missing dial to %s", want)
		}
		return nil
	}

	return stackPair{ctx: ctx, client: client, close: closeAdapter, expectDial: expectDial}
}

// Two in-memory IP links stand in for the app and Android's TUN. Only the
// final Xray dial is replaced, with a separate full-duplex pipe per flow.
func TestStackRoutingAndShutdown(t *testing.T) {
	for _, family := range []struct {
		name, local, first, second string
		protocol                   tcpip.NetworkProtocolNumber
	}{
		{"IPv4", "192.0.2.1", "198.51.100.1", "198.51.100.2", ipv4.ProtocolNumber},
		{"IPv6", "2001:db8::1", "2001:db8:1::1", "2001:db8:1::2", ipv6.ProtocolNumber},
	} {
		t.Run(family.name, func(t *testing.T) {
			addr := func(ip string) net.IP {
				if family.protocol == ipv4.ProtocolNumber {
					return net.ParseIP(ip).To4()
				}
				return net.ParseIP(ip).To16()
			}
			local := tcpip.AddrFromSlice(addr(family.local))
			pair := openStackPair(t, local, family.protocol, nil)
			deadline, _ := pair.ctx.Deadline()
			socket, err := gonet.DialUDP(pair.client, &tcpip.FullAddress{NIC: 1, Addr: local, Port: 44222}, nil, family.protocol)
			if err != nil {
				t.Fatal(err)
			}
			defer socket.Close()
			socket.SetDeadline(deadline)
			// Same source and destination port, different destination IPs.
			var peers []net.Conn
			targets := []string{family.first, family.second}
			for _, ip := range targets {
				if _, err := socket.WriteTo([]byte(ip), &net.UDPAddr{IP: addr(ip), Port: 443}); err != nil {
					t.Fatal(err)
				}
				peers = append(peers, pair.expectDial(xnet.UDPDestination(xnet.IPAddress(addr(ip)), 443), ip))
			}
			// Replies arrive in reverse order. Their source must match the request.
			for i := len(targets) - 1; i >= 0; i-- {
				reply := "reply:" + targets[i]
				if _, err := peers[i].Write([]byte(reply)); err != nil {
					t.Fatal(err)
				}
				b := make([]byte, 128)
				n, from, err := socket.ReadFrom(b)
				if err != nil {
					t.Fatal(err)
				}
				want := &net.UDPAddr{IP: addr(targets[i]), Port: 443}
				if from.String() != want.String() || string(b[:n]) != reply {
					t.Fatalf("UDP %s %q, want %s %q", from, b[:n], want, reply)
				}
			}

			dst := addr(family.first)
			stream, err := gonet.DialContextTCP(pair.ctx, pair.client, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFromSlice(dst), Port: 443}, family.protocol)
			if err != nil {
				t.Fatal(err)
			}
			defer stream.Close()
			stream.SetDeadline(deadline)
			if _, err := stream.Write([]byte("ping")); err != nil {
				t.Fatal(err)
			}
			peer := pair.expectDial(xnet.TCPDestination(xnet.IPAddress(dst), 443), "ping")
			if _, err := peer.Write([]byte("pong")); err != nil {
				t.Fatal(err)
			}
			b := make([]byte, 4)
			if _, err := io.ReadFull(stream, b); err != nil || string(b) != "pong" {
				t.Fatalf("TCP %q: %v", b, err)
			}

			if err := pair.close(); err != nil {
				t.Fatal(err)
			}
			for i, p := range append(peers, peer) {
				if _, err := p.Read(b); err != io.EOF {
					t.Fatalf("peer %d still open after shutdown: %v", i, err)
				}
			}
		})
	}
}

func TestStackCloseDuringHandshake(t *testing.T) {
	dropped := make(chan struct{}, 1)
	pair := openStackPair(t, tcpip.AddrFrom4([4]byte{192, 0, 2, 1}), ipv4.ProtocolNumber, dropped)
	ctx, cancel := context.WithCancel(pair.ctx)
	defer cancel()
	go func() {
		dest := tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4([4]byte{198, 51, 100, 1}), Port: 443}
		if c, err := gonet.DialContextTCP(ctx, pair.client, dest, ipv4.ProtocolNumber); err == nil {
			c.Close()
		}
	}()
	select {
	case <-dropped:
	case <-pair.ctx.Done():
		t.Fatal("adapter never sent SYN-ACK")
	}
	start := time.Now()
	if err := pair.close(); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Fatalf("close blocked on pending handshake for %s", took)
	}
}

// DNS TCP clients can finish sending immediately after the length-prefixed
// query. Keep the read direction alive until the remote answer arrives.
func TestStackTCPDNSReplyAfterClientFIN(t *testing.T) {
	for _, family := range []struct {
		name, source, resolver string
		protocol               tcpip.NetworkProtocolNumber
	}{
		{"IPv4", "192.0.2.1", "198.51.100.53", ipv4.ProtocolNumber},
		{"IPv6", "2001:db8::1", "2001:db8:1::53", ipv6.ProtocolNumber},
	} {
		t.Run(family.name, func(t *testing.T) {
			source, resolver := net.ParseIP(family.source), net.ParseIP(family.resolver)
			if family.protocol == ipv4.ProtocolNumber {
				source, resolver = source.To4(), resolver.To4()
			}
			pair := openStackPair(t, tcpip.AddrFromSlice(source), family.protocol, nil)
			defer pair.close()
			dest := tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFromSlice(resolver), Port: 53}
			stream, err := gonet.DialContextTCP(pair.ctx, pair.client, dest, family.protocol)
			if err != nil {
				t.Fatal(err)
			}
			defer stream.Close()
			deadline, _ := pair.ctx.Deadline()
			stream.SetDeadline(deadline)
			// A root A query followed by a valid empty response, both framed.
			query := "\x00\x11\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x01"
			if _, err := stream.Write([]byte(query)); err != nil {
				t.Fatal(err)
			}
			if err := stream.CloseWrite(); err != nil {
				t.Fatal(err)
			}
			peer := pair.expectDial(xnet.TCPDestination(xnet.IPAddress(resolver), 53), query)
			answer := query[:4] + "\x81\x80" + query[6:]
			if _, err := peer.Write([]byte(answer)); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, len(answer))
			if _, err := io.ReadFull(stream, buf); err != nil || string(buf) != answer {
				t.Fatalf("DNS reply after FIN: %x, %v", buf, err)
			}
		})
	}
}
