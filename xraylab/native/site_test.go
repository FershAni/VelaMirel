// SPDX-License-Identifier: Apache-2.0
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"testing/iotest"
	"time"
)

func TestSiteMatch(t *testing.T) {
	rules := []string{"example.org", "xn--e1afmkfd.xn--p1ai"}
	for _, host := range []string{"EXAMPLE.ORG.", "a.b.example.org", "www.xn--e1afmkfd.xn--p1ai"} {
		if !siteMatch(host, rules) {
			t.Errorf("missing match for %q", host)
		}
	}
	for _, host := range []string{"", "notexample.org", "example.org.evil.test", "foo..example.org", "a.example.org:80"} {
		if siteMatch(host, rules) {
			t.Errorf("unexpected match for %q", host)
		}
	}
	for _, bad := range []string{
		"", ".", "org", ".example.org", "example.org..", "*.example.org", "bad-.org", "-bad.org",
		"bad_site.org", "a.example\x00.org", "example.123", "192.0.2.1", "[2001:db8::1]", "пример.рф",
		"K.example.org", " example.org", "example.org/path", "example.org:443",
		strings.Repeat("x", 64) + ".org", strings.Repeat("ab.", 84) + "ab",
	} {
		if canonicalSite(bad) != "" || siteMatch("example.org", []string{bad}) {
			t.Errorf("invalid hostname accepted %q", bad)
		}
	}
}

type siteTestConn struct {
	net.Conn
	src io.Reader
	fin bool
}

func (c *siteTestConn) Read(p []byte) (int, error) { return c.src.Read(p) }
func (c *siteTestConn) CloseWrite() error          { c.fin = true; return nil }

func checkSite(t *testing.T, port uint16, wire []byte, want string) {
	t.Helper()
	local, peer := net.Pipe()
	defer local.Close()
	defer peer.Close()
	input := bytes.NewReader(wire)
	c := &siteTestConn{Conn: local, src: iotest.OneByteReader(input)}
	name, replay, err := readSite(t.Context(), c, port)
	if err != nil || name != want {
		t.Fatalf("site = %q, err = %v, want %q", name, err, want)
	}
	if consumed := len(wire) - input.Len(); consumed > siteReadLimit || (port != 80 && port != 443 && consumed != 0) {
		t.Fatalf("unexpected read of %d bytes on port %d", consumed, port)
	}
	got, err := io.ReadAll(replay)
	if err != nil || !bytes.Equal(got, wire) {
		t.Fatalf("replayed %d of %d bytes, err = %v", len(got), len(wire), err)
	}
	half, ok := replay.(interface{ CloseWrite() error })
	if !ok || half.CloseWrite() != nil || !c.fin {
		t.Fatal("lost half-close")
	}
}

func TestSiteHTTP(t *testing.T) {
	const req = "GET / HTTP/1.1\r\n"
	const host = "Host: Example.ORG\r\n"
	for _, tc := range []struct{ label, wire, want string }{
		{"origin", req + host + "\r\n", "example.org"},
		{"port", "POST /path HTTP/1.0\r\nhOsT:\tA.Example.Org.:80 \r\n\r\nbody", "a.example.org"},
		{"duplicate", req + host + host + "\r\n", ""},
		{"ambiguous", req + host + "Host : bad.test\r\n\r\n", ""},
		{"non-ascii header", req + "Hoſt: example.org\r\n\r\n", ""},
		{"control", "GET /\r HTTP/1.1\r\n" + host + "\r\n", ""},
		{"tunnel", "CONNECT / HTTP/1.1\r\n" + host + "\r\n", ""},
		{"wrong port", req + "Host: example.org:443\r\n\r\n", ""},
		{"fold", req + host + " more\r\n\r\n", ""},
		{"incomplete", req + host, ""},
		{"body", req + "X-Host: example.org\r\n\r\n" + host, ""},
		{"absolute", "GET http://other.test/ HTTP/1.1\r\n" + host + "\r\n", ""},
		{"ip", req + "Host: 192.0.2.1\r\n\r\n", ""},
		{"oversize", req + host + "X-Fill: " + strings.Repeat("x", siteReadLimit) + "\r\n\r\n", ""},
	} {
		t.Run(tc.label, func(t *testing.T) { checkSite(t, 80, []byte(tc.wire), tc.want) })
	}
	checkSite(t, 443, []byte(req+host+"\r\n"), "")
	checkSite(t, 8080, []byte(req+host+"\r\n"), "")
}

func TestSiteTLS(t *testing.T) {
	vector := func(value []byte) []byte {
		return append(binary.BigEndian.AppendUint16(nil, uint16(len(value))), value...)
	}
	record := func(p []byte) []byte { return append([]byte{22, 3, 1}, vector(p)...) }
	hello := func(ext []byte) []byte {
		p := make([]byte, 34)
		p[0], p[1] = 3, 3
		p = append(p, 0, 0, 2, 0x13, 1, 1, 0)
		p = append(p, vector(ext)...)
		return append([]byte{1, 0}, vector(p)...)
	}
	serverName := func(name string) []byte {
		entry := append([]byte{0}, vector([]byte(name))...)
		extension := append([]byte{0, 0}, vector(vector(entry))...)
		return extension[:len(extension):len(extension)]
	}
	sni := serverName("A.Example.ORG")
	ech := []byte{0xfe, 0x0d, 0, 1, 1}
	h := hello(sni)
	wire := record(h)
	checkSite(t, 443, append(wire, "next"...), "a.example.org")
	for i := 1; i < len(h); i++ {
		checkSite(t, 443, append(record(h[:i]), record(h[i:])...), "a.example.org")
	}
	for i := range len(wire) {
		checkSite(t, 443, wire[:i], "")
	}
	for _, ext := range [][]byte{
		nil, append(sni, ech...), append(ech, sni...), append(sni, 0xff, 0xce, 0, 0),
		append(sni, sni...), append(sni, 0), sni[:len(sni)-1], serverName(""),
		serverName("example.org."), serverName("192.0.2.1"), serverName("example.org:443"),
	} {
		checkSite(t, 443, record(hello(ext)), "")
	}
	checkSite(t, 443, []byte{22, 3, 1, 255, 255}, "")
	checkSite(t, 80, wire, "")
	checkSite(t, 853, wire, "")
}

func TestSiteTLSRealClientHello(t *testing.T) {
	peer, local := net.Pipe()
	defer peer.Close()
	defer local.Close()
	client := tls.Client(peer, &tls.Config{ServerName: "www.example.org"})
	done := make(chan struct{})
	go func() {
		defer close(done)
		client.Handshake()
	}()
	host, _, err := readSite(t.Context(), local, 443)
	local.Close()
	<-done
	if err != nil || host != "www.example.org" {
		t.Fatalf("real TLS ClientHello returned %q, err = %v", host, err)
	}
}

func TestSiteTimeoutReplaysPartialAndClearsDeadline(t *testing.T) {
	peer, local := net.Pipe()
	defer peer.Close()
	defer local.Close()
	const start = "GET / HTTP/1.1\r\nHost: exam"
	const tail = "ple.org\r\n\r\n"
	go peer.Write([]byte(start))
	host, replay, err := readSite(t.Context(), local, 80)
	if err != nil || host != "" {
		t.Fatalf("partial header returned %q, err = %v", host, err)
	}
	go peer.Write([]byte(tail))
	got := make([]byte, len(start+tail))
	if _, err := io.ReadFull(replay, got); err != nil || string(got) != start+tail {
		t.Fatalf("read after timeout failed, err = %v", err)
	}
}

func TestSiteCancelUnblocksRead(t *testing.T) {
	peer, local := net.Pipe()
	defer peer.Close()
	defer local.Close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, _, err := readSite(ctx, local, 443)
		done <- err
	}()
	if _, err := peer.Write([]byte{22}); err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancel returned %v", err)
		}
	case <-time.After(siteReadWait / 2):
		t.Fatal("shutdown waited on read deadline")
	}
}
