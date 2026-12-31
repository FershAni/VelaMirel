// SPDX-License-Identifier: Apache-2.0
package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
)

func TestPrivateDPISocketPath(t *testing.T) {
	for _, name := range []string{"", "/", "@dpi", "127.0.0.1:1080", "dpi.sock", "/a/../b", "/a/./b", "/a//b", "/a\x00b", "/" + strings.Repeat("x", 107)} {
		if validDPISocketPath(name) {
			t.Errorf("accepted %q", name)
		}
	}
	const file = "/no_backup/hd/0123456789abcdef01234567"
	const base = "/data/user/10/app.velamirel.client"
	for _, name := range []string{base + file, base + ".testbuild" + file, "/data/data/app.velamirel.client.debug" + file, "/mnt/expand/ada-100/user/0/app.velamirel.client" + file} {
		if !validDPISocketPath(name) || !validAndroidDPISocketPath(name) {
			t.Errorf("rejected %q", name)
		}
	}
	for _, name := range []string{"/tmp" + file, base + ".other" + file, base + file + "0", base + "/cache" + file, base + "/../other" + file} {
		if validAndroidDPISocketPath(name) {
			t.Errorf("Android accepted %q", name)
		}
	}
}

func TestPrivateDPIAdoptedStorage(t *testing.T) {
	const dir = "/mnt/expand/01234567-89ab-cdef-0123-456789abcdef/user/0/app.velamirel.client"
	const short = "/no_backup/hd/0123456789ab"
	const full = short + "cdef01234567"
	atLimit := strings.Replace(dir, "/user/0/", "/user/123456/", 1) + short
	for _, name := range []string{dir + short, atLimit} {
		if !validAndroidDPISocketPath(name) {
			t.Errorf("rejected shortened Android socket path %q", name)
		}
	}
	for _, name := range []string{dir + full, dir + ".debug" + short, dir + ".testbuild" + short,
		"/data/user/0/app.velamirel.client" + short, dir + short + "a", dir + short[:len(short)-1] + "A"} {
		if validAndroidDPISocketPath(name) {
			t.Errorf("accepted invalid Android socket path %q", name)
		}
	}
}

func privateDPIListener(t *testing.T) *net.UnixListener {
	t.Helper()
	// Long subtest names in t.TempDir can exceed the Unix socket path limit.
	dir, err := os.MkdirTemp("", "dpi")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Remove(dir); err != nil {
			t.Error(err)
		}
	})
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(dir, "s"), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l
}

func privateDPIPeer(t *testing.T, serve func(net.Conn) error) string {
	t.Helper()
	l := privateDPIListener(t)
	done := make(chan error, 1)
	go func() {
		l.SetDeadline(time.Now().Add(3 * time.Second))
		c, err := l.Accept()
		if err == nil {
			defer c.Close()
			c.SetDeadline(time.Now().Add(3 * time.Second))
			err = serve(c)
		}
		done <- err
	}()
	t.Cleanup(func() {
		if err := <-done; err != nil {
			t.Errorf("local peer: %v", err)
		}
	})
	return l.Addr().String()
}

func privateDPIExpect(c net.Conn, want []byte) error {
	b := make([]byte, len(want))
	if _, err := io.ReadFull(c, b); err != nil {
		return err
	}
	if !bytes.Equal(b, want) {
		return fmt.Errorf("got %x, want %x", b, want)
	}
	return nil
}

func TestPrivateDPIConnectAndHalfClose(t *testing.T) {
	for _, tc := range []struct {
		ip      string
		request []byte
		reply   []byte
	}{
		{"192.0.2.1", []byte{5, 1, 0, 1, 192, 0, 2, 1, 1, 187}, []byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}},
		{"2001:db8::1", []byte{5, 1, 0, 4, 32, 1, 13, 184, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 187}, append([]byte{5, 0, 0, 4}, make([]byte, 18)...)},
	} {
		t.Run(tc.ip, func(t *testing.T) {
			path := privateDPIPeer(t, func(c net.Conn) error {
				if err := privateDPIExpect(c, []byte{5, 1, 0}); err != nil {
					return err
				}
				if _, err := c.Write([]byte{5, 0}); err != nil {
					return err
				}
				if err := privateDPIExpect(c, tc.request); err != nil {
					return err
				}
				if _, err := c.Write(append(tc.reply, "first-"...)); err != nil {
					return err
				}
				if data, err := io.ReadAll(c); err != nil || string(data) != "query" {
					return fmt.Errorf("expected query followed by FIN, got %q, %v", data, err)
				}
				_, err := c.Write([]byte("last"))
				return err
			})
			conn, err := dialPrivateDPI(t.Context(), path, xnet.TCPDestination(xnet.ParseAddress(tc.ip), 443))
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if _, err := conn.Write([]byte("query")); err != nil {
				t.Fatal(err)
			}
			if err := conn.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
				t.Fatal(err)
			}
			if data, err := io.ReadAll(conn); err != nil || string(data) != "first-last" {
				t.Fatalf("reply %q, %v", data, err)
			}
		})
	}
}

func TestPrivateDPIRejectsInvalidDestinationsBeforeDial(t *testing.T) {
	l := privateDPIListener(t)
	ip := xnet.ParseAddress("192.0.2.1")
	for _, dst := range []xnet.Destination{
		{}, {Network: xnet.Network_TCP, Port: 443}, xnet.TCPDestination(ip, 0),
		xnet.UDPDestination(ip, 443), xnet.TCPDestination(xnet.DomainAddress("example.invalid"), 443),
	} {
		c, err := dialPrivateDPI(t.Context(), l.Addr().String(), dst)
		if err == nil || c != nil {
			t.Fatal("invalid destination accepted")
		}
	}
	l.SetDeadline(time.Now().Add(50 * time.Millisecond))
	if c, err := l.Accept(); !errors.Is(err, os.ErrDeadlineExceeded) {
		if c != nil {
			c.Close()
		}
		t.Fatalf("unexpected local connect, accept error %v", err)
	}
}

func TestPrivateDPIRejectsInvalidHandshake(t *testing.T) {
	for _, reply := range [][]byte{
		{5, 255}, {4, 0}, {5, 0, 5, 7, 0, 1, 0, 0, 0, 0, 0, 0},
		{5, 0, 4, 0, 0, 1, 0, 0, 0, 0, 0, 0}, {5, 0, 5, 0, 1, 1, 0, 0, 0, 0, 0, 0},
		{5, 0, 5, 0, 0, 3, 1, 'a', 0, 0}, {5, 0, 5, 0, 0, 4, 0},
	} {
		t.Run(fmt.Sprintf("%x", reply), func(t *testing.T) {
			path := privateDPIPeer(t, func(c net.Conn) error {
				if err := privateDPIExpect(c, []byte{5, 1, 0}); err != nil {
					return err
				}
				if _, err := c.Write(reply[:2]); err != nil || len(reply) == 2 {
					return err
				}
				if err := privateDPIExpect(c, []byte{5, 1, 0, 1, 192, 0, 2, 1, 1, 187}); err != nil {
					return err
				}
				_, err := c.Write(reply[2:])
				return err
			})
			c, err := dialPrivateDPI(t.Context(), path, xnet.TCPDestination(xnet.ParseAddress("192.0.2.1"), 443))
			if err == nil || c != nil {
				t.Fatal("invalid handshake succeeded")
			}
		})
	}
}

func TestPrivateDPIStalledHandshake(t *testing.T) {
	for _, want := range []error{context.Canceled, context.DeadlineExceeded} {
		t.Run(want.Error(), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
			defer cancel()
			path := privateDPIPeer(t, func(c net.Conn) error {
				if err := privateDPIExpect(c, []byte{5, 1, 0}); err != nil {
					return err
				}
				if want == context.Canceled {
					if _, err := c.Write([]byte{5, 0}); err != nil {
						return err
					}
					if err := privateDPIExpect(c, []byte{5, 1, 0, 1, 192, 0, 2, 1, 1, 187}); err != nil {
						return err
					}
					cancel()
				}
				if n, err := c.Read(make([]byte, 1)); n != 0 || err != io.EOF {
					return fmt.Errorf("expected disconnect, got %d bytes, %v", n, err)
				}
				return nil
			})
			c, err := dialPrivateDPI(ctx, path, xnet.TCPDestination(xnet.ParseAddress("192.0.2.1"), 443))
			if c != nil || !errors.Is(err, want) {
				t.Fatalf("stalled handshake got %v, want %v", err, want)
			}
		})
	}
}
