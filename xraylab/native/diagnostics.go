package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"syscall"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
)

// Negative values are the private libvelaxray ABI. Positive values are reserved
// for confirmed HTTP 204. No error string or address crosses this boundary.
const (
	stageNative         = -1
	stageConfig         = -2
	stageBind           = -3
	stageTCPTimeout     = -4
	stageRefused        = -5
	stageUnreachable    = -6
	stageTCPOther       = -7
	stageNoReply        = -8
	stageReset          = -9
	stageTunnel         = -10
	stageCert           = -11
	stageTLS            = -12
	stageHTTPTimeout    = -13
	stageHTTP           = -14
	stageReality        = -15
	stageProfileTLS     = -16
	stageEarlyEOF       = -17
	stageNoSend         = -18
	stageTLSTimeout     = -19
	stageNoReplyTimeout = -20
	stageWriteClosed    = -21
)

var errNoRoute = errors.New("physical network unavailable")

// Xray dials asynchronously, sometimes with retries. The trace is owned by a
// single check and stores counters and allowlisted codes, never an error or URL.
type probeTrace struct {
	captured                        [5]int
	complete                        bool
	mu                              sync.Mutex
	attempts, tcpMs, tx, rx, status int
	datagram                        bool
	dialFailure, transportFailure   int
	socketFailure                   int
	tlsPending, tlsOK, tlsTimedOut  bool
}

// Even a retry that wakes after the next StartInstance must use its own binding.
func ownsDial(ctx context.Context, instance *core.Instance) bool {
	return instance != nil && ctx.Err() == nil && core.FromContext(ctx) == instance
}

func newProbe() *probeTrace { return &probeTrace{tcpMs: -1} }

func (p *probeTrace) begin(network xnet.Network) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.attempts++
	p.datagram = network == xnet.Network_UDP
}

func timeoutError(err error) bool {
	var n net.Error
	return errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &n) && n.Timeout())
}

func (p *probeTrace) dial(duration time.Duration, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	switch {
	case err == nil:
		// A connected UDP socket says nothing about the remote handshake.
		if !p.datagram && p.tcpMs < 0 {
			p.tcpMs = int(duration.Milliseconds())
		}
		p.dialFailure = 0
		p.socketFailure = 0
	case errors.Is(err, errNoRoute):
		p.dialFailure = stageBind
	case p.datagram:
		p.dialFailure = stageUnreachable
	case errors.Is(err, syscall.ECONNREFUSED):
		p.dialFailure = stageRefused
	case errors.Is(err, syscall.ECONNRESET):
		p.dialFailure = stageReset
	case errors.Is(err, syscall.EHOSTUNREACH) || errors.Is(err, syscall.ENETUNREACH):
		p.dialFailure = stageUnreachable
	case timeoutError(err):
		p.dialFailure = stageTCPTimeout
	case !errors.Is(err, context.Canceled):
		p.dialFailure = stageTCPOther
	}
}

func socketInterruption(err error) int {
	switch {
	case errors.Is(err, syscall.ECONNRESET):
		return stageReset
	case errors.Is(err, syscall.EPIPE):
		return stageWriteClosed
	}
	return 0
}

func (p *probeTrace) transfer(write bool, n int, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if write {
		p.tx += n
	} else {
		p.rx += n
	}
	if code := socketInterruption(err); code != 0 && p.socketFailure != stageReset {
		p.socketFailure = code
	} else if !write && p.rx == 0 && p.socketFailure == 0 && errors.Is(err, io.EOF) {
		// Only the physical socket can establish EOF before a reply. Xray
		// may also close its internal pipe after unrelated outbound errors.
		p.socketFailure = stageEarlyEOF
	}
}

type measuredConn struct {
	net.Conn
	trace *probeTrace
}

func (c *measuredConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.trace.transfer(false, n, err)
	return n, err
}

func (c *measuredConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	c.trace.transfer(true, n, err)
	return n, err
}

func securityFailure(err error) int {
	if err == nil {
		return 0
	}
	var unknown x509.UnknownAuthorityError
	var invalid x509.CertificateInvalidError
	var host x509.HostnameError
	var cert *tls.CertificateVerificationError
	var header tls.RecordHeaderError
	if errors.As(err, &unknown) || errors.As(err, &invalid) || errors.As(err, &host) || errors.As(err, &cert) {
		return stageCert
	}
	if errors.As(err, &header) {
		return stageTLS
	}
	// retry.On in the pinned core flattens some typed errors into text.
	// Classify locally. Do not retain, print, or forward any of that text.
	text := err.Error()
	switch {
	case strings.Contains(text, "does not support TLS 1.3"):
		return stageProfileTLS
	case strings.Contains(text, "REALITY: processed invalid connection"):
		return stageReality
	case strings.Contains(text, "x509:") || strings.Contains(text, "failed to verify certificate"):
		return stageCert
	case strings.Contains(text, "tls:") || strings.Contains(text, "failed outer TLS handshake"):
		return stageTLS
	}
	return 0
}

func preferVerification(previous, current int) int {
	if previous == 0 || (previous == stageTLS && current != 0) {
		return current
	}
	return previous
}

func (p *probeTrace) SubmitError(err error) {
	if problem := securityFailure(err); problem != 0 {
		p.mu.Lock()
		p.transportFailure = preferVerification(p.transportFailure, problem)
		p.mu.Unlock()
	}
}

func (p *probeTrace) startTargetTLS() {
	p.mu.Lock()
	p.tlsPending = true
	p.mu.Unlock()
}

func (p *probeTrace) targetTLS(err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.tlsPending = false
	p.tlsOK = err == nil
	p.tlsTimedOut = timeoutError(err)
	p.transportFailure = preferVerification(p.transportFailure, securityFailure(err))
}

func (p *probeTrace) response(code int) {
	p.mu.Lock()
	p.status = code
	p.mu.Unlock()
}

func (p *probeTrace) outcome(err error) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.captured = [5]int{p.tcpMs, p.tx, p.rx, p.status, p.attempts}
	p.complete = true
	if p.status == 204 && err == nil {
		return 0
	}
	if p.status != 0 {
		return stageHTTP
	}
	// A verification error can trigger a socket close during cleanup.
	// Preserve the specific error even if the final write then fails.
	security := preferVerification(p.transportFailure, securityFailure(err))
	if !p.tlsOK && security != 0 && security != stageTLS {
		return security
	}
	if code := socketInterruption(err); code != 0 {
		return code
	}
	if p.socketFailure == stageReset || p.socketFailure == stageWriteClosed {
		return p.socketFailure
	}
	if p.tlsOK {
		if timeoutError(err) {
			return stageHTTPTimeout
		}
		return stageHTTP
	}
	if security == stageTLS && p.socketFailure != stageEarlyEOF && !p.tlsTimedOut {
		return stageTLS
	}
	if p.datagram && p.dialFailure != 0 {
		return p.dialFailure
	}
	if !p.datagram && p.tcpMs < 0 {
		if p.dialFailure != 0 {
			return p.dialFailure
		}
		if p.attempts > 0 && timeoutError(err) {
			return stageTCPTimeout
		}
		if p.attempts == 0 {
			return stageNative
		}
		return stageTCPOther
	}
	if p.tx == 0 {
		return stageNoSend
	}
	if p.rx == 0 {
		if p.socketFailure == stageEarlyEOF {
			return stageEarlyEOF
		}
		if timeoutError(err) || p.tlsTimedOut {
			return stageNoReplyTimeout
		}
		return stageNoReply
	}
	// core.Dial can return a virtual connection before the physical dial
	// finishes. A TLS start alone cannot establish that the server replied.
	if p.tlsTimedOut || (p.tlsPending && timeoutError(err)) {
		return stageTLSTimeout
	}
	return stageTunnel
}

func (p *probeTrace) metrics() [5]int {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.complete {
		return p.captured
	}
	return [5]int{p.tcpMs, p.tx, p.rx, p.status, p.attempts}
}
