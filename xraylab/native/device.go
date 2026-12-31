// SPDX-License-Identifier: Apache-2.0
package main

import (
	"context"
	"io"
	"net"
	"sync"

	xnet "github.com/xtls/xray-core/common/net"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

const deviceMTU = 1280 // LabVpnService.Builder

type tunDevice struct {
	stop context.CancelFunc
	done chan struct{}
}

func (d *tunDevice) Close() error {
	d.stop()
	<-d.done
	return nil
}

// attachDevice owns the supplied pollable file, including on startup failure.
func attachDevice(file io.ReadWriteCloser, dial func(context.Context, xnet.Destination) (net.Conn, error), hybrid ...*hybridDispatch) (*tunDevice, error) {
	ep := channel.New(128, deviceMTU, "")
	network, err := startStack(ep, dial, hybrid...)
	if err != nil {
		file.Close()
		ep.Close()
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	d := &tunDevice{stop: cancel, done: make(chan struct{})}
	var pumps sync.WaitGroup
	pumps.Go(func() {
		defer cancel()
		packet := make([]byte, deviceMTU+1)
		for ctx.Err() == nil {
			n, err := file.Read(packet)
			if err != nil || n == 0 {
				return
			}
			if n > deviceMTU {
				continue
			}
			var protocol tcpip.NetworkProtocolNumber
			switch packet[0] >> 4 {
			case 4:
				protocol = header.IPv4ProtocolNumber
			case 6:
				protocol = header.IPv6ProtocolNumber
			default:
				continue
			}
			p := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(packet[:n])})
			ep.InjectInbound(protocol, p)
			p.DecRef()
		}
	})
	pumps.Go(func() {
		defer cancel()
		for ctx.Err() == nil {
			p := ep.ReadContext(ctx)
			if p == nil {
				return
			}
			view := p.ToView()
			p.DecRef()
			b := view.AsSlice()
			n, err := file.Write(b)
			view.Release()
			if err != nil || n != len(b) {
				return
			}
		}
	})
	// Either pump may be first to fail. Interrupt the other and stop dispatch
	// before tearing down endpoints and draining queued packets.
	go func() {
		<-ctx.Done()
		file.Close()
		pumps.Wait()
		network.Close()
		close(d.done)
	}()
	return d, nil
}
