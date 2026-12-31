// SPDX-License-Identifier: Apache-2.0
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"testing"
	"time"
)

func TestHealthEchResultRequiresVerifiedHandshake(t *testing.T) {
	valid := tls.ConnectionState{
		HandshakeComplete: true, ECHAccepted: true, Version: tls.VersionTLS13,
		VerifiedChains: [][]*x509.Certificate{{{}}},
	}
	if got := healthEchResult(valid, nil); got != 1 {
		t.Fatalf("verified ECH got %d", got)
	}
	for _, remove := range []func(*tls.ConnectionState){
		func(s *tls.ConnectionState) { s.HandshakeComplete = false },
		func(s *tls.ConnectionState) { s.ECHAccepted = false },
		func(s *tls.ConnectionState) { s.Version = tls.VersionTLS12 },
		func(s *tls.ConnectionState) { s.VerifiedChains = nil },
	} {
		state := valid
		remove(&state)
		if got := healthEchResult(state, nil); got != 3 {
			t.Fatalf("incomplete verification got %d", got)
		}
	}
	for _, tc := range []struct {
		err  error
		want int
	}{
		{&tls.ECHRejectionError{}, 2},
		{&tls.CertificateVerificationError{}, 3},
		{context.DeadlineExceeded, 5},
	} {
		if got := healthEchResult(valid, tc.err); got != tc.want {
			t.Errorf("%T got %d, want %d", tc.err, got, tc.want)
		}
	}
}

func TestHealthEchMalformedConfigDoesNotSendPlainHello(t *testing.T) {
	client, peer := net.Pipe()
	defer peer.Close()
	defer client.Close()
	for _, cfg := range [][]byte{nil, {1, 2, 3}} {
		if got := healthEchHandshake(client, cfg); got != 3 {
			t.Fatalf("invalid configuration returned %d", got)
		}
	}
	if err := peer.SetReadDeadline(time.Now().Add(20 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	var b [1]byte
	_, err := peer.Read(b[:])
	if e, ok := err.(net.Error); !ok || !e.Timeout() {
		t.Fatal("unexpected data or socket closure", err)
	}
}
