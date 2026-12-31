//go:build !android

package main

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type countedSocket struct {
	net.Conn
	closed atomic.Int32
}

func (c *countedSocket) Close() error {
	c.closed.Add(1)
	return c.Conn.Close()
}

// Model a socket that has already passed protect+bind, but has not returned
// from connect. A late successful connect must not outlive the old binding.
func TestBindingStopCancelsAndDrainsConnect(t *testing.T) {
	group := newBindingSockets()
	local, peer := net.Pipe()
	defer peer.Close()
	defer local.Close()
	socket := &countedSocket{Conn: local}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	started := make(chan struct{})
	canceled := make(chan struct{})
	resume := make(chan struct{})
	finished := make(chan error, 1)
	go func() {
		_, err := group.dial(ctx, func(dialCtx context.Context) (net.Conn, error) {
			close(started)
			<-dialCtx.Done()
			close(canceled)
			select {
			case <-resume:
			case <-ctx.Done():
			}
			return socket, nil
		})
		finished <- err
	}()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("dial not started")
	}
	stopped := make(chan struct{})
	go func() { group.close(); close(stopped) }()
	select {
	case <-stopped:
		t.Fatal("shutdown returned with an outstanding connect")
	case <-canceled:
	case <-time.After(time.Second):
		t.Fatal("active connect was not canceled")
	}
	select {
	case <-stopped:
		t.Fatal("shutdown did not wait for connect to exit")
	default:
	}
	close(resume)
	select {
	case <-stopped:
	case <-ctx.Done():
		t.Fatal("shutdown stalled")
	}
	if socket.closed.Load() != 1 {
		t.Fatal("late socket was not closed before shutdown")
	}
	if err := <-finished; !errors.Is(err, errNoRoute) {
		t.Fatalf("late connect returned: %v", err)
	}
}

func TestBindingCloseOnceAndIsolation(t *testing.T) {
	for range 50 {
		old, next := newBindingSockets(), newBindingSockets()
		makeConn := func(group *bindingSockets) (net.Conn, *countedSocket) {
			local, peer := net.Pipe()
			peer.Close()
			s := &countedSocket{Conn: local}
			c, err := group.dial(context.Background(), func(context.Context) (net.Conn, error) { return s, nil })
			if err != nil {
				t.Fatal(err)
			}
			return c, s
		}
		c, first := makeConn(old)
		_, second := makeConn(next)
		var closing sync.WaitGroup
		closing.Go(func() { c.Close() })
		closing.Go(old.close)
		closing.Wait()
		c.Close()
		if first.closed.Load() != 1 || second.closed.Load() != 0 {
			t.Fatal("duplicate close or stale owner closed replacement")
		}
		_, err := old.dial(context.Background(), func(context.Context) (net.Conn, error) {
			t.Fatal("late callback dialed using retired binding")
			return nil, nil
		})
		if !errors.Is(err, errNoRoute) {
			t.Fatal("retired binding accepted a dial")
		}
		next.close()
		if second.closed.Load() != 1 {
			t.Fatal("replacement socket was not closed")
		}
	}
}

func TestBindingDialRetainsCallerAndCancelsOnlyOneFlow(t *testing.T) {
	type ownerKey struct{}
	owner := new(int)
	group := newBindingSockets()
	defer group.close()
	parent, cancel := context.WithTimeout(context.WithValue(context.Background(), ownerKey{}, owner), time.Second)
	defer cancel()
	deadline, _ := parent.Deadline()
	_, err := group.dial(parent, func(ctx context.Context) (net.Conn, error) {
		if d, ok := ctx.Deadline(); !ok || !d.Equal(deadline) || ctx.Value(ownerKey{}) != owner {
			t.Fatal("lost original deadline or route owner")
		}
		cancel()
		if !errors.Is(ctx.Err(), context.Canceled) {
			t.Fatal("caller cancellation was lost")
		}
		return nil, ctx.Err()
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatal("unexpected cancellation result")
	}
	local, peer := net.Pipe()
	defer peer.Close()
	defer local.Close()
	c, err := group.dial(context.Background(), func(ctx context.Context) (net.Conn, error) {
		return local, ctx.Err()
	})
	if err != nil {
		t.Fatal("one canceled flow disabled the rest of the session")
	}
	c.Close()
}
