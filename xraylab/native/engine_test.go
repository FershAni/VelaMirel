package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	xnet "github.com/xtls/xray-core/common/net"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"strings"
	"syscall"
	"testing"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestProbeRejectsCaptivePortalRedirectAndNetworkFailure(t *testing.T) {
	for _, code := range []int{0, 200, 204, 302, 403, 504} {
		calls := 0
		result := probe204(context.Background(), roundTrip(func(req *http.Request) (*http.Response, error) {
			calls++
			if req.URL.String() != "https://connectivitycheck.gstatic.com/generate_204" {
				t.Fatal("unexpected target")
			}
			if code == 0 {
				return nil, io.EOF
			}
			return &http.Response{StatusCode: code, Header: http.Header{"Location": {"https://example.invalid/"}}, Body: io.NopCloser(strings.NewReader("")), Request: req}, nil
		}), newProbe())
		if (result == 0) != (code == 204) || calls != 1 {
			t.Fatalf("status %d result=%d calls=%d", code, result, calls)
		}
	}
}

func TestProbeHandshakeEvidence(t *testing.T) {
	for _, c := range []struct {
		name      string
		rx        int
		done      bool
		handshake error
		roundTrip error
		want      int
	}{
		{"no response yet", 0, false, nil, context.DeadlineExceeded, stageNoReplyTimeout},
		{"pending TLS", 64, false, nil, context.DeadlineExceeded, stageTLSTimeout},
		{"TLS timed out", 64, true, context.DeadlineExceeded, io.EOF, stageTLSTimeout},
		{"TLS rejected", 64, true, x509.UnknownAuthorityError{}, io.EOF, stageCert},
		{"closed during TLS", 64, true, io.EOF, io.EOF, stageTunnel},
		{"HTTPS timed out", 64, true, nil, context.DeadlineExceeded, stageHTTPTimeout},
		{"HTTPS reset", 64, true, nil, syscall.ECONNRESET, stageReset},
		{"unconfirmed HTTPS", 64, true, nil, io.EOF, stageHTTP},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := newProbe()
			p.begin(xnet.Network_TCP)
			p.dial(0, nil)
			p.transfer(true, 23, nil)
			p.transfer(false, c.rx, nil)
			result := probe204(context.Background(), roundTrip(func(req *http.Request) (*http.Response, error) {
				tr := httptrace.ContextClientTrace(req.Context())
				if tr == nil || tr.TLSHandshakeStart == nil || tr.TLSHandshakeDone == nil {
					t.Fatal("missing TLS hooks")
				}
				tr.TLSHandshakeStart()
				if c.done {
					tr.TLSHandshakeDone(tls.ConnectionState{}, c.handshake)
				}
				return nil, c.roundTrip
			}), p)
			if result != c.want {
				t.Fatalf("got %d want %d", result, c.want)
			}
		})
	}
}

func TestProbeRejectsUnexpectedBodyOn204(t *testing.T) {
	p := newProbe()
	result := probe204(context.Background(), roundTrip(func(req *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusNoContent, Body: io.NopCloser(strings.NewReader("x")), Request: req}, nil
	}), p)
	if result != stageHTTP || p.metrics()[3] != http.StatusNoContent {
		t.Fatal("invalid 204 should retain status without confirming the probe")
	}
}

func TestProtectedDialCannotFallThroughOnBindingError(t *testing.T) {
	server, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	denied := errors.New("binding denied")
	calls := 0
	conn, err := boundDial(context.Background(), xnet.DestinationFromAddr(server.Addr()), xnet.Destination{}, func(fd int) error { calls++; return denied })
	if conn != nil || !errors.Is(err, denied) || calls != 1 {
		t.Fatal("binding must fail closed")
	}
	conn, err = boundDial(context.Background(), xnet.DestinationFromAddr(server.Addr()), xnet.Destination{}, func(fd int) error { calls++; return nil })
	if err != nil || calls != 2 {
		t.Fatal("successful bind must allow connection", err)
	}
	conn.Close()
}
