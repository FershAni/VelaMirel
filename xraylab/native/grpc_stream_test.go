// SPDX-License-Identifier: Apache-2.0
//go:build !android

package main

import (
	"context"
	"errors"
	"io"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// Model a gRPC stream stalled on HTTP/2 flow control. Cancellation must
// unblock SendMsg before CloseSend, even under concurrent Close calls.
type stalledStream struct {
	grpcStream
	ctx     context.Context
	started chan struct{}
	writing atomic.Bool
	closed  atomic.Int32
	overlap atomic.Bool
}

func (s *stalledStream) Dial(ctx context.Context, _ xnet.Destination) (stat.Connection, error) {
	s.ctx = ctx
	return s, nil
}

func (s *stalledStream) Write(p []byte) (int, error) {
	s.writing.Store(true)
	defer s.writing.Store(false)
	close(s.started)
	<-s.ctx.Done()
	return 0, s.ctx.Err()
}

func (s *stalledStream) WriteMultiBuffer(mb buf.MultiBuffer) error {
	defer buf.ReleaseMulti(mb)
	_, err := s.Write(nil)
	return err
}

func (s *stalledStream) Close() error {
	if s.writing.Load() {
		s.overlap.Store(true)
	}
	s.closed.Add(1)
	return nil
}

func TestGRPCShutdownSerializesSendAndClose(t *testing.T) {
	for _, mode := range []string{"write", "multi"} {
		t.Run(mode, func(t *testing.T) {
			original := &stalledStream{started: make(chan struct{})}
			dialer := grpcStreamDialer{original}
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			defer cancel()
			conn, err := dialer.Dial(ctx, xnet.Destination{})
			if err != nil {
				t.Fatal(err)
			}
			result := make(chan error, 1)
			go func() {
				if mode == "multi" {
					result <- conn.(buf.Writer).WriteMultiBuffer(nil)
					return
				}
				_, err := conn.Write(nil)
				result <- err
			}()
			<-original.started
			closed := make(chan error, 1)
			go func() { closed <- conn.Close() }()
			if conn.Close() != nil || <-closed != nil || !errors.Is(<-result, context.Canceled) ||
				original.overlap.Load() || original.closed.Load() != 1 {
				t.Fatal("blocked SendMsg was not safely terminated before one CloseSend")
			}
			if _, err := conn.Write(nil); !errors.Is(err, io.ErrClosedPipe) {
				t.Fatal("late write after shutdown")
			}
			if err := conn.(buf.Writer).WriteMultiBuffer(nil); !errors.Is(err, io.ErrClosedPipe) {
				t.Fatal("late multi write after shutdown")
			}
		})
	}
}
