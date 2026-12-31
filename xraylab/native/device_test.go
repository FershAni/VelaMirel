// SPDX-License-Identifier: Apache-2.0
package main

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

type testDevice struct {
	net.Conn
	reading, writing chan bool
}

func (d testDevice) Read(p []byte) (int, error) {
	select {
	case d.reading <- true:
	default:
	}
	return d.Conn.Read(p)
}

func (d testDevice) Write(p []byte) (int, error) {
	select {
	case d.writing <- true:
	default:
	}
	return d.Conn.Write(p)
}

func TestDeviceCloseInterruptsIO(t *testing.T) {
	for _, scenario := range []string{"idle", "blocked-write", "response"} {
		t.Run(scenario, func(t *testing.T) {
			file, app := net.Pipe()
			defer app.Close()
			dst, peer := net.Pipe()
			defer peer.Close()
			defer dst.Close()
			deadline := time.Now().Add(2 * time.Second)
			app.SetDeadline(deadline)
			peer.SetDeadline(deadline)
			dev := testDevice{file, make(chan bool, 1), make(chan bool, 1)}
			adapter, err := attachDevice(dev, func(_ context.Context, d xnet.Destination) (net.Conn, error) {
				if d.String() != "udp:198.51.100.2:53" {
					t.Errorf("wrong destination %s", d)
				}
				return dst, nil
			})
			if err != nil {
				t.Fatal(err)
			}
			select {
			case <-dev.reading:
			case <-time.After(time.Second):
				t.Fatal("reader not started")
			}
			if scenario != "idle" {
				packet := make([]byte, 32)
				ip := header.IPv4(packet)
				ip.Encode(&header.IPv4Fields{TotalLength: 32, TTL: 64, Protocol: 17,
					SrcAddr: tcpip.AddrFrom4([4]byte{192, 0, 2, 1}),
					DstAddr: tcpip.AddrFrom4([4]byte{198, 51, 100, 2})})
				ip.SetChecksum(^ip.CalculateChecksum())
				header.UDP(packet[20:]).Encode(&header.UDPFields{SrcPort: 30001, DstPort: 53, Length: 12})
				copy(packet[28:], "ping")
				if _, err := app.Write(packet); err != nil {
					t.Fatal(err)
				}
				if _, err := io.ReadFull(peer, packet[:4]); err != nil || string(packet[:4]) != "ping" {
					t.Fatalf("request: %v", err)
				}
				if _, err := peer.Write([]byte("pong")); err != nil {
					t.Fatal(err)
				}
				select {
				case <-dev.writing:
				case <-time.After(time.Second):
					t.Fatal("writer not started")
				}
				if scenario == "response" {
					n, err := app.Read(packet)
					if err != nil || n != 32 || string(packet[28:]) != "pong" || header.UDP(packet[20:]).DestinationPort() != 30001 {
						t.Fatalf("reply %x: %v", packet, err)
					}
				}
			}
			closed := make(chan error, 2)
			for range 2 {
				go func() { closed <- adapter.Close() }()
			}
			for range 2 {
				select {
				case err := <-closed:
					if err != nil {
						t.Fatal(err)
					}
				case <-time.After(time.Second):
					t.Fatal("Close stalled on device I/O")
				}
			}
			if _, err := app.Read(make([]byte, 1)); err != io.EOF {
				t.Fatalf("device still open: %v", err)
			}
		})
	}
}

func TestDeviceStartFailureReleasesFile(t *testing.T) {
	file, app := net.Pipe()
	defer app.Close()
	if _, err := attachDevice(file, nil); err == nil {
		t.Fatal("accepted nil dialer")
	}
	app.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := app.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("file still open: %v", err)
	}
}

func TestDeviceFailureSignalsOwner(t *testing.T) {
	file, peer := net.Pipe()
	device, err := attachDevice(file, func(context.Context, xnet.Destination) (net.Conn, error) {
		return nil, io.EOF
	})
	if err != nil {
		t.Fatal(err)
	}
	peer.Close()
	select {
	case <-device.done:
		device.Close()
	case <-time.After(time.Second):
		t.Fatal("TUN read failure did not signal the owner")
	}
}
