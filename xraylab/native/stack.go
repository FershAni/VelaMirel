// SPDX-License-Identifier: Apache-2.0
package main

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

type tunStack struct {
	network *stack.Stack
	ep      stack.LinkEndpoint
	dial    func(context.Context, xnet.Destination) (net.Conn, error)
	hybrid  *hybridDispatch
	ctx     context.Context
	cancel  context.CancelFunc
	stop    sync.Once
	mu      sync.Mutex
	active  int
	workers sync.WaitGroup
}

func startStack(ep stack.LinkEndpoint, dial func(context.Context, xnet.Destination) (net.Conn, error), hybrid ...*hybridDispatch) (io.Closer, error) {
	if ep == nil || dial == nil {
		return nil, errors.New("missing TUN endpoint or Xray dialer")
	}
	if len(hybrid) > 1 {
		return nil, errHybridConfig
	}
	parent := context.Background()
	var policy *hybridDispatch
	if len(hybrid) == 1 && hybrid[0] != nil {
		policy = hybrid[0]
		if policy.lifetime == nil || policy.lifetime.Err() != nil || policy.app == nil || policy.event == nil || policy.dpi == nil {
			return nil, errHybridConfig
		}
		parent = policy.lifetime
	}
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	ctx, cancel := context.WithCancel(parent)
	t := &tunStack{network: s, ep: ep, dial: dial, hybrid: policy, ctx: ctx, cancel: cancel}
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcp.NewForwarder(s, 0, 64, t.tcpFlow).HandlePacket)
	s.SetTransportProtocolHandler(udp.ProtocolNumber, t.udpFlow)
	const nic = 1
	s.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: nic},
		{Destination: header.IPv6EmptySubnet, NIC: nic},
	})
	err := s.CreateNICWithOptions(nic, ep, stack.NICOptions{Disabled: true})
	if err == nil {
		err = s.SetPromiscuousMode(nic, true)
	}
	if err == nil {
		err = s.SetSpoofing(nic, true)
	}
	if err == nil {
		err = s.EnableNIC(nic)
	}
	if err != nil {
		t.Close()
		return nil, errors.New(err.String())
	}
	return t, nil
}

func (t *tunStack) Close() error {
	t.stop.Do(func() {
		t.mu.Lock()
		t.cancel()
		t.mu.Unlock()
		t.ep.Attach(nil)
		t.network.Close()
		t.workers.Wait()
		t.network.Wait()
	})
	return nil
}

// Admit without waiting on the packet dispatcher. Cancel and Add are serialized
// so a late forwarder callback cannot start a flow during shutdown.
func (t *tunStack) acquire() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.ctx.Err() != nil || t.active >= 256 {
		return false
	}
	t.active++
	t.workers.Add(1)
	return true
}

func (t *tunStack) release() {
	t.mu.Lock()
	t.active--
	t.mu.Unlock()
	t.workers.Done()
}

func (t *tunStack) tcpFlow(r *tcp.ForwarderRequest) {
	if !t.acquire() {
		r.Complete(t.ctx.Err() == nil)
		return
	}
	defer t.release()
	id := r.ID()
	var q waiter.Queue
	end, err := r.CreateEndpoint(&q)
	r.Complete(err != nil && t.ctx.Err() == nil)
	if err != nil {
		return
	}
	t.relay(gonet.NewTCPConn(&q, end), xnet.TCPDestination(xnet.IPAddress(id.LocalAddress.AsSlice()), xnet.Port(id.LocalPort)), id)
}

func (t *tunStack) udpFlow(id stack.TransportEndpointID, pkt *stack.PacketBuffer) bool {
	if !t.acquire() {
		return true
	}
	// Register the exact source/destination pair synchronously. gVisor also
	// queues the first datagram here, before the borrowed packet is released.
	var q waiter.Queue
	end, err := udp.NewForwarderRequest(t.network, id, pkt).CreateEndpoint(&q)
	if err != nil {
		t.release()
		return true
	}
	go func() {
		defer t.release()
		t.relay(gonet.NewUDPConn(&q, end), xnet.UDPDestination(xnet.IPAddress(id.LocalAddress.AsSlice()), xnet.Port(id.LocalPort)), id)
	}()
	return true
}

func (t *tunStack) relay(local net.Conn, dest xnet.Destination, id stack.TransportEndpointID) {
	ctx, cancel := context.WithCancel(t.ctx)
	defer cancel()
	if ctx.Err() != nil {
		local.Close()
		return
	}
	timer := time.AfterFunc(15*time.Second, cancel)
	defer timer.Stop()
	local, remote, reply, err := t.connectFlow(ctx, local, dest, id)
	if reply == replyDPI {
		// Rust acknowledges SOCKS CONNECT before attempting the upstream.
		// Only the download pump mutates reply; we join it before returning.
		defer func() {
			if reply != 0 && t.ctx.Err() == nil {
				t.hybrid.event(failedDPI)
			}
		}()
	}
	if err != nil {
		local.Close()
		return
	}
	datagram := dest.Network == xnet.Network_UDP
	idle, size := 5*time.Minute, 16<<10
	if datagram {
		idle, size = time.Minute, buf.Size
	}
	timer.Reset(idle)
	// core.Dial does not implement deadlines. Close both halves on cancellation
	// and join the two pumps before returning the flow's slot.
	var pumps sync.WaitGroup
	pump := func(dst, src net.Conn, upload bool) {
		b := make([]byte, size)
		for ctx.Err() == nil {
			n, err := src.Read(b)
			// Xray's VLESS UDP writer needs a two-byte length in the same
			// buffer. Never forward a truncated or split datagram.
			if datagram && upload && n > buf.Size-2 && err == nil {
				continue
			}
			if n > 0 {
				if !upload && reply != 0 {
					t.hybrid.event(reply)
					reply = 0
				}
				written, werr := dst.Write(b[:n])
				if werr != nil || written != n {
					cancel()
					return
				}
				timer.Reset(idle)
			}
			if err != nil {
				if upload && !datagram && err == io.EOF {
					// A client FIN may precede the reply (e.g. TCP DNS).
					if half, ok := dst.(interface{ CloseWrite() error }); ok {
						if half.CloseWrite() != nil {
							cancel()
						}
					} else {
						timer.Reset(15 * time.Second)
					}
					return
				}
				cancel()
				return
			}
		}
	}
	pumps.Go(func() { pump(remote, local, true) })
	pumps.Go(func() { pump(local, remote, false) })
	<-ctx.Done()
	local.Close()
	remote.Close()
	pumps.Wait()
}
