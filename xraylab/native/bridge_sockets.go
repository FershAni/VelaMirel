// SPDX-License-Identifier: Apache-2.0
package main

import (
	"context"
	"net"
	"sync"
)

// One set per Xray instance. A protected socket can spend several seconds
// in connect before a net.Conn exists, so shutdown must cover both phases.
type bindingSockets struct {
	mu      sync.Mutex
	open    map[*boundConn]struct{}
	pending sync.WaitGroup
	ctx     context.Context
	cancel  context.CancelFunc
}

func newBindingSockets() *bindingSockets {
	ctx, cancel := context.WithCancel(context.Background())
	return &bindingSockets{open: make(map[*boundConn]struct{}), ctx: ctx, cancel: cancel}
}

func (s *bindingSockets) dial(ctx context.Context, connect func(context.Context) (net.Conn, error)) (net.Conn, error) {
	s.mu.Lock()
	if s.open == nil || ctx.Err() != nil {
		s.mu.Unlock()
		return nil, errNoRoute
	}
	// Derive from the original dial context to preserve the Xray instance,
	// caller deadline and any cancellation from the owning flow.
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(s.ctx, cancel)
	s.pending.Add(1)
	s.mu.Unlock()
	defer s.pending.Done()
	defer cancel()
	defer stop()

	conn, err := connect(ctx)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	if s.open == nil || ctx.Err() != nil {
		s.mu.Unlock()
		conn.Close()
		return nil, errNoRoute
	}
	c := &boundConn{Conn: conn, owner: s}
	s.open[c] = struct{}{}
	s.mu.Unlock()
	return c, nil
}

func (s *bindingSockets) close() {
	s.mu.Lock()
	open := s.open
	s.open = nil
	s.mu.Unlock()
	s.cancel()
	for c := range open {
		c.Close()
	}
	s.pending.Wait()
}

type boundConn struct {
	net.Conn
	owner *bindingSockets
	once  sync.Once
	err   error
}

func (c *boundConn) Close() error {
	c.once.Do(func() {
		c.err = c.Conn.Close()
		c.owner.mu.Lock()
		delete(c.owner.open, c)
		c.owner.mu.Unlock()
	})
	return c.err
}
