// SPDX-License-Identifier: Apache-2.0
package main

import (
	"context"
	"errors"
	"io"
	"sync"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// Wrap the built-in client once, before any Xray instance exists. VLESS
// interrupts its transport on a separate goroutine, while grpc-go requires
// CloseSend to be serialized with SendMsg. Leave all other transports alone.
func init() {
	transport := core.Transports["grpc"]
	newDialer := transport.NewDialer
	transport.NewDialer = func(ctx context.Context, settings *internet.MemoryStreamConfig) (internet.Dialer, error) {
		d, err := newDialer(ctx, settings)
		if err != nil {
			return nil, err
		}
		return grpcStreamDialer{d}, nil
	}
	core.Transports["grpc"] = transport
}

type grpcStreamDialer struct{ internet.Dialer }

func (d grpcStreamDialer) Close() error { return common.Close(d.Dialer) }

func (d grpcStreamDialer) Dial(ctx context.Context, dst xnet.Destination) (stat.Connection, error) {
	streamCtx, cancel := context.WithCancel(ctx)
	conn, err := d.Dialer.Dial(streamCtx, dst)
	if err != nil {
		cancel()
		return nil, err
	}
	stream, ok := conn.(grpcStream)
	if !ok {
		cancel()
		_ = conn.Close()
		return nil, errors.New("unsupported Xray gRPC stream")
	}
	return &guardedGRPCStream{grpcStream: stream, cancel: cancel}, nil
}

type grpcStream interface {
	stat.Connection
	buf.Reader
	buf.Writer
}

type guardedGRPCStream struct {
	grpcStream
	cancel context.CancelFunc
	send   sync.Mutex
	closed bool
}

func (s *guardedGRPCStream) Write(p []byte) (int, error) {
	s.send.Lock()
	defer s.send.Unlock()
	if s.closed {
		return 0, io.ErrClosedPipe
	}
	return s.grpcStream.Write(p)
}

func (s *guardedGRPCStream) WriteMultiBuffer(mb buf.MultiBuffer) error {
	s.send.Lock()
	defer s.send.Unlock()
	if s.closed {
		buf.ReleaseMulti(mb)
		return io.ErrClosedPipe
	}
	return s.grpcStream.WriteMultiBuffer(mb)
}

func (s *guardedGRPCStream) Close() error {
	// Release a writer blocked by flow control before waiting on its lock.
	// The parent context and other streams sharing this channel stay alive.
	s.cancel()
	s.send.Lock()
	defer s.send.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	return s.grpcStream.Close()
}
