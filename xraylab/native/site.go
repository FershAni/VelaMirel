// SPDX-License-Identifier: Apache-2.0
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"sync"
	"time"
)

const (
	siteReadLimit = 16 << 10
	siteReadWait  = 350 * time.Millisecond
)

// Inspect the start of a new TCP stream before the relay owns its deadlines.
// Unknown names, including timeouts, must stay on the default route.
func readSite(ctx context.Context, local net.Conn, port uint16) (hostname string, replay net.Conn, err error) {
	if ctx.Err() != nil || (port != 80 && port != 443) {
		return "", local, ctx.Err()
	}
	if err := local.SetReadDeadline(time.Now().Add(siteReadWait)); err != nil {
		return "", local, ctx.Err()
	}
	stop := context.AfterFunc(ctx, func() { local.SetReadDeadline(time.Now()) })
	var prefix bytes.Buffer
	source := io.TeeReader(io.LimitReader(local, siteReadLimit), &prefix)
	if port == 443 {
		hostname = tlsSite(source)
	} else {
		hostname = httpSite(source)
	}
	if !stop() || ctx.Err() != nil {
		return "", local, ctx.Err()
	}
	local.SetReadDeadline(time.Time{})
	if prefix.Len() == 0 {
		return "", local, nil
	}
	replay = &siteReplay{Conn: local, prefix: prefix.Bytes()}
	// Preserve the optional FIN capability only when the original has it.
	type closeWriter interface{ CloseWrite() error }
	if half, ok := local.(closeWriter); ok {
		replay = struct {
			net.Conn
			closeWriter
		}{replay, half}
	}
	return hostname, replay, nil
}

type siteReplay struct {
	net.Conn
	mu     sync.Mutex
	prefix []byte
}

func (s *siteReplay) Read(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.prefix) == 0 {
		return s.Conn.Read(p)
	}
	n := copy(p, s.prefix)
	clear(s.prefix[:n])
	s.prefix = s.prefix[n:]
	if len(s.prefix) == 0 {
		s.prefix = nil
	}
	return n, nil
}

// Rules and names use ASCII DNS labels, including IDN A-labels. Reject a
// numeric last label to exclude IP literals and ambiguous numeric forms.
func canonicalSite(hostname string) string {
	host := strings.TrimSuffix(hostname, ".")
	if len(host) > 253 || !strings.Contains(host, ".") {
		return ""
	}
	var lastHasLetter bool
	for label := range strings.SplitSeq(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return ""
		}
		lastHasLetter = false
		for i := range len(label) {
			switch c := label[i]; {
			case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z':
				lastHasLetter = true
			case c >= '0' && c <= '9', c == '-':
			default:
				return ""
			}
		}
	}
	if !lastHasLetter {
		return ""
	}
	return strings.ToLower(host)
}

func siteMatch(hostname string, rules []string) bool {
	host := canonicalSite(hostname)
	if host == "" {
		return false
	}
	for _, rule := range rules {
		rule = canonicalSite(rule)
		if rule != "" && (host == rule || strings.HasSuffix(host, "."+rule)) {
			return true
		}
	}
	return false
}

// Only an origin-form HTTP/1.x request with a single unambiguous Host
// qualifies. Never inspect a body or use a subsequent request as a fallback.
func httpSite(source io.Reader) string {
	reader := bufio.NewReaderSize(source, siteReadLimit)
	line, err := reader.ReadSlice('\n')
	if err != nil || !bytes.HasSuffix(line, []byte("\r\n")) {
		return ""
	}
	method, rest, _ := bytes.Cut(line, []byte(" "))
	target, version, _ := bytes.Cut(rest, []byte(" "))
	if len(method) == 0 || bytes.Equal(method, []byte("CONNECT")) || !bytes.HasPrefix(target, []byte("/")) ||
		(!bytes.Equal(version, []byte("HTTP/1.1\r\n")) && !bytes.Equal(version, []byte("HTTP/1.0\r\n"))) {
		return ""
	}
	for _, c := range method {
		if c < 'A' || c > 'Z' {
			return ""
		}
	}
	for _, c := range target {
		if c < 0x21 || c == 0x7f {
			return ""
		}
	}
	var host string
	for {
		line, err = reader.ReadSlice('\n')
		if err != nil || !bytes.HasSuffix(line, []byte("\r\n")) {
			return ""
		}
		line = line[:len(line)-2]
		if len(line) == 0 {
			return host
		}
		name, value, ok := bytes.Cut(line, []byte(":"))
		if !ok || len(name) == 0 || bytes.ContainsAny(value, "\r\x00") {
			return ""
		}
		// Header names are ASCII. Avoid Unicode case-folding a lookalike to Host.
		for _, c := range name {
			if c <= ' ' || c >= 0x7f {
				return ""
			}
		}
		if bytes.EqualFold(name, []byte("Host")) {
			if host != "" {
				return ""
			}
			host = canonicalSite(strings.TrimSuffix(string(bytes.Trim(value, " \t")), ":80"))
			if host == "" {
				return ""
			}
		}
	}
}

// Collect the first ClientHello across TLS records. The overall wire limit
// also bounds record fragmentation. No TLS endpoint or keys are involved.
func tlsSite(source io.Reader) string {
	var hello bytes.Buffer
	for {
		var record [5]byte
		if _, err := io.ReadFull(source, record[:]); err != nil ||
			record[0] != 22 || record[1] != 3 || record[2] < 1 || record[2] > 3 {
			return ""
		}
		size := int(binary.BigEndian.Uint16(record[3:]))
		if size == 0 || size > siteReadLimit-hello.Len() {
			return ""
		}
		if _, err := io.CopyN(&hello, source, int64(size)); err != nil {
			return ""
		}
		if hello.Len() < 4 {
			continue
		}
		p := hello.Bytes()
		if p[0] != 1 || p[1] != 0 {
			return ""
		}
		end := 4 + int(binary.BigEndian.Uint16(p[2:]))
		if end > siteReadLimit || hello.Len() > end {
			return ""
		}
		if hello.Len() == end {
			return helloSite(p[4:])
		}
	}
}

// Read a TLS vector prefixed by a one- or two-byte length.
func siteVector(b *bytes.Buffer, width int) []byte {
	size := b.Next(width)
	if len(size) != width {
		return nil
	}
	n := int(size[0])
	if width == 2 {
		n = int(binary.BigEndian.Uint16(size))
	}
	if n > b.Len() {
		return nil
	}
	return b.Next(n)
}

func helloSite(p []byte) string {
	if len(p) < 34 || p[0] != 3 || p[1] < 1 || p[1] > 3 {
		return ""
	}
	b := bytes.NewBuffer(p[34:]) // legacy_version and random
	session := siteVector(b, 1)
	suites := siteVector(b, 2)
	compression := siteVector(b, 1)
	extensions := siteVector(b, 2)
	if session == nil || len(session) > 32 || len(suites) < 2 || len(suites)%2 != 0 ||
		len(compression) == 0 || extensions == nil || b.Len() != 0 {
		return ""
	}
	var host string
	ext := bytes.NewBuffer(extensions)
	for ext.Len() >= 4 {
		kind := binary.BigEndian.Uint16(ext.Next(2))
		data := siteVector(ext, 2)
		if data == nil {
			return ""
		}
		switch kind {
		case 0xfe0d, 0xffce: // Encrypted ClientHello (including GREASE) or legacy ESNI
			return ""
		case 0: // server_name
			if host != "" || len(data) < 6 || int(binary.BigEndian.Uint16(data)) != len(data)-2 ||
				data[2] != 0 || int(binary.BigEndian.Uint16(data[3:])) != len(data)-5 || data[len(data)-1] == '.' {
				return ""
			}
			host = canonicalSite(string(data[5:]))
			if host == "" {
				return ""
			}
		}
	}
	if ext.Len() != 0 {
		return ""
	}
	return host
}
