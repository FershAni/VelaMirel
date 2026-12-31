package main

import (
	"context"
	"crypto/x509"
	"errors"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	xruntime "github.com/xtls/xray-core/core/runtime"
	"io"
	"net"
	"syscall"
	"testing"
	"time"
)

func TestDialOutcomes(t *testing.T) {
	for _, c := range []struct {
		err  error
		want int
	}{
		{errNoRoute, stageBind}, {syscall.ECONNREFUSED, stageRefused}, {syscall.ECONNRESET, stageReset},
		{syscall.ENETUNREACH, stageUnreachable}, {context.DeadlineExceeded, stageTCPTimeout},
		{errors.New("other"), stageTCPOther},
	} {
		p := newProbe()
		p.begin(xnet.Network_TCP)
		p.dial(time.Millisecond, &net.OpError{Op: "dial", Err: c.err})
		if got := p.outcome(context.DeadlineExceeded); got != c.want {
			t.Fatalf("dial: %d want %d", got, c.want)
		}
	}
}

func TestTCPAloneIsNotSuccess(t *testing.T) {
	p := newProbe()
	p.begin(xnet.Network_TCP)
	p.dial(4*time.Millisecond, nil)
	if got := p.outcome(io.EOF); got != stageNoSend {
		t.Fatal(got)
	}
	p.transfer(true, 1024, nil)
	p.transfer(false, 17, nil)
	if got := p.outcome(io.EOF); got != stageTunnel {
		t.Fatal(got)
	}
	p.transfer(false, 0, syscall.ECONNRESET)
	if got := p.outcome(io.EOF); got != stageReset {
		t.Fatal(got)
	}
	if got := p.metrics(); got != [5]int{4, 1024, 17, 0, 1} {
		t.Fatal(got)
	}
}

func TestNoReplyRequiresAWriteAndPhysicalEOFRequiresSocketEvidence(t *testing.T) {
	for _, c := range []struct {
		name       string
		sent, read int
		writeErr   error
		readErr    error
		resultErr  error
		want       int
	}{
		{"no write", 0, 0, nil, nil, context.DeadlineExceeded, stageNoSend},
		{"inner EOF only", 17, 0, nil, nil, io.EOF, stageNoReply},
		{"socket EOF", 17, 0, nil, io.EOF, io.ErrClosedPipe, stageEarlyEOF},
		{"socket EOF before deadline", 17, 0, nil, io.EOF, context.DeadlineExceeded, stageEarlyEOF},
		{"bytes with EOF", 17, 6, nil, io.EOF, io.EOF, stageTunnel},
		{"silent socket", 17, 0, nil, nil, context.DeadlineExceeded, stageNoReplyTimeout},
		{"canceled", 17, 0, nil, nil, context.Canceled, stageNoReply},
		{"reset", 17, 0, nil, &net.OpError{Op: "read", Err: syscall.ECONNRESET}, io.EOF, stageReset},
		{"failed write", 17, 0, &net.OpError{Op: "write", Err: syscall.EPIPE}, nil, io.EOF, stageWriteClosed},
		{"no handshake observed", 17, 6, nil, nil, context.DeadlineExceeded, stageTunnel},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := newProbe()
			p.begin(xnet.Network_TCP)
			p.dial(time.Millisecond, nil)
			p.transfer(true, c.sent, c.writeErr)
			p.transfer(false, c.read, c.readErr)
			if got := p.outcome(c.resultErr); got != c.want {
				t.Fatalf("got %d want %d", got, c.want)
			}
			if got := p.metrics(); got != [5]int{1, c.sent, c.read, 0, 1} {
				t.Fatal(got)
			}
		})
	}
}

func TestRetryDoesNotInheritPreviousSocketFailure(t *testing.T) {
	for _, err := range []error{syscall.ECONNRESET, io.EOF} {
		p := newProbe()
		p.begin(xnet.Network_TCP)
		p.dial(time.Millisecond, nil)
		p.transfer(true, 23, nil)
		p.transfer(false, 0, err)
		p.begin(xnet.Network_TCP)
		p.dial(2*time.Millisecond, nil)
		p.transfer(true, 16, nil)
		if got := p.outcome(context.DeadlineExceeded); got != stageNoReplyTimeout {
			t.Fatal(got)
		}
		if got := p.metrics(); got != [5]int{1, 39, 0, 0, 2} {
			t.Fatal(got)
		}
	}
}

func TestTrackerCollectsOnlyCategories(t *testing.T) {
	for _, c := range []struct {
		err  error
		want int
	}{
		{errors.New("REALITY: processed invalid connection"), stageReality},
		{errors.New("does not support TLS 1.3, REALITY handshake cannot establish."), stageProfileTLS},
		{x509.UnknownAuthorityError{}, stageCert},
		{errors.New("tls: handshake failure"), stageTLS},
		{errors.New("unclassified"), stageTunnel},
	} {
		p := newProbe()
		p.begin(xnet.Network_TCP)
		p.dial(time.Millisecond, nil)
		p.transfer(true, 23, nil)
		p.transfer(false, 4, nil)
		p.SubmitError(c.err)
		if got := p.outcome(io.EOF); got != c.want {
			t.Fatalf("got %d want %d", got, c.want)
		}
	}
}

func TestVerificationAndSocketEvidenceOutrankGenericTLS(t *testing.T) {
	p := newProbe()
	p.begin(xnet.Network_TCP)
	p.dial(0, nil)
	p.transfer(true, 23, nil)
	p.transfer(false, 12, nil)
	p.SubmitError(errors.New("failed outer TLS handshake for Vision"))
	p.targetTLS(x509.UnknownAuthorityError{})
	p.transfer(true, 0, syscall.EPIPE)
	if got := p.outcome(io.EOF); got != stageCert {
		t.Fatal(got)
	}

	p = newProbe()
	p.begin(xnet.Network_TCP)
	p.dial(0, nil)
	p.transfer(true, 23, nil)
	p.transfer(false, 0, io.EOF)
	p.SubmitError(errors.New("failed outer TLS handshake for Vision"))
	if got := p.outcome(io.EOF); got != stageEarlyEOF {
		t.Fatal(got)
	}
}

func TestKnownResponseTakesPriority(t *testing.T) {
	p := newProbe()
	p.begin(xnet.Network_TCP)
	p.dial(0, syscall.ECONNREFUSED)
	p.begin(xnet.Network_TCP)
	p.dial(0, nil)
	p.targetTLS(nil)
	if p.outcome(context.DeadlineExceeded) != stageHTTPTimeout {
		t.Fatal("timeout after TLS")
	}
	p.response(302)
	if p.outcome(nil) != stageHTTP || p.metrics()[3] != 302 {
		t.Fatal("redirect")
	}
	p.response(204)
	if p.outcome(io.ErrUnexpectedEOF) == 0 || p.outcome(nil) != 0 {
		t.Fatal("only complete 204 is success")
	}
}

func TestLateDialAndResultAreIsolated(t *testing.T) {
	old, next := &core.Instance{}, &core.Instance{}
	ctx, cancel := context.WithCancel(xruntime.ContextWithInstance(context.Background(), old))
	defer cancel()
	if !ownsDial(ctx, old) || ownsDial(ctx, next) || ownsDial(context.Background(), nil) {
		t.Fatal("wrong session accepted")
	}
	cancel()
	if ownsDial(ctx, old) {
		t.Fatal("canceled session accepted")
	}

	trace := newProbe()
	trace.begin(xnet.Network_TCP)
	if trace.outcome(context.DeadlineExceeded) != stageTCPTimeout {
		t.Fatal("expected timeout")
	}
	trace.dial(200*time.Millisecond, nil)
	trace.transfer(false, 260, nil)
	if trace.metrics() != [5]int{-1, 0, 0, 0, 1} {
		t.Fatal("counters changed after deadline")
	}
}
