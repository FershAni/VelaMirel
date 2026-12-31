// SPDX-License-Identifier: Apache-2.0
//go:build !android

package main

import (
	"context"
	"fmt"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/proxyman/outbound"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/transport/internet"
)

// Inspect the same boundary as androidDialer, but never open a socket.
type rejectingDialer struct {
	owner   *core.Instance
	target  string
	calls   atomic.Int32
	invalid atomic.Bool
}

func (*rejectingDialer) DestIpAddress() net.IP { return nil }
func (d *rejectingDialer) Dial(ctx context.Context, _ xnet.Address, dst xnet.Destination, opts *internet.SocketConfig) (net.Conn, error) {
	if !ownsTransportDial(ctx, d.owner, opts) || dst.Network != xnet.Network_TCP || dst.NetAddr() != d.target {
		d.invalid.Store(true)
	}
	d.calls.Add(1)
	return nil, errNoRoute
}

func TestTransportBinding(t *testing.T) {
	const tls = `"security":"tls","tlsSettings":{"serverName":"example.invalid","fingerprint":"chrome"}`
	const wsTLS = `"security":"tls","tlsSettings":{"serverName":"example.invalid","alpn":["http/1.1"]}`
	const httpTLS = `"security":"tls","tlsSettings":{"serverName":"example.invalid","alpn":["h2","http/1.1"]}`
	const reality = `"security":"reality","realitySettings":{"serverName":"example.invalid","fingerprint":"chrome",
		"password":"CQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","shortId":"1234","spiderX":"/index"}`
	for _, tc := range []struct {
		name, ip, network, flow, security, settings string
	}{
		{"tcp-reality-vision-udp443", "::1", "tcp", "xtls-rprx-vision-udp443", reality, ""},
		{"grpc-tls", "127.0.0.1", "grpc", "", httpTLS, `,"sockopt":{},"grpcSettings":{"serviceName":"stream","authority":"site.invalid"}`},
		{"grpc-reality", "::1", "grpc", "", reality, `,"sockopt":{},"grpcSettings":{"serviceName":"stream","multiMode":true}`},
		{"ws-tls", "127.0.0.1", "ws", "", wsTLS, `,"wsSettings":{"host":"site.invalid","path":"/stream"}`},
		{"ws-tls-host-port", "127.0.0.1", "ws", "", wsTLS, `,"wsSettings":{"host":"site.invalid:8443","path":"/stream"}`},
		{"xhttp-tls-host-port", "127.0.0.1", "xhttp", "", httpTLS, `,"xhttpSettings":{"host":"site.invalid:8443","path":"/stream"}`},
		{"ws-tls-early-data", "::1", "ws", "", tls, `,"wsSettings":{"path":"/stream?ed=512"}`},
		{"xhttp-tls-auto", "127.0.0.1", "xhttp", "", httpTLS, `,"xhttpSettings":{"host":"site.invalid","path":"/stream","mode":"auto"}`},
		{"xhttp-tls-packet-up", "::1", "xhttp", "", tls, `,"xhttpSettings":{"path":"/stream","mode":"packet-up"}`},
		{"xhttp-reality-stream-up", "::1", "xhttp", "", reality, `,"xhttpSettings":{"path":"/stream","mode":"stream-up"}`},
		{"xhttp-reality-stream-one", "127.0.0.1", "xhttp", "", reality, `,"xhttpSettings":{"host":"site.invalid","path":"/stream","mode":"stream-one"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := fmt.Sprintf(`{
				"log":{"loglevel":"none","access":"none","error":"none"},"inbounds":[],
				"outbounds":[{"protocol":"vless","settings":{"address":%q,"port":443,
					"id":"00000000-0000-4000-8000-000000000001","encryption":"none","flow":%q},
					"streamSettings":{"network":%q,%s%s}}]
			}`, tc.ip, tc.flow, tc.network, tc.security, tc.settings)
			client, err := core.StartInstance("json", []byte(cfg))
			if err != nil {
				t.Fatal(err)
			}
			// This switch is process-wide. Keep subtests sequential and close
			// each instance before restoring the default dialer.
			guard := &rejectingDialer{owner: client, target: net.JoinHostPort(tc.ip, "443")}
			internet.UseAlternativeSystemDialer(guard)
			defer internet.UseAlternativeSystemDialer(nil)
			defer client.Close()
			ctx, cancel := context.WithTimeout(client.Ctx, 3*time.Second)
			defer cancel()
			handler := client.Outbound.GetDefaultHandler().(*outbound.Handler)
			conn, _ := handler.Transport.Dial(ctx, xnet.TCPDestination(xnet.ParseAddress(tc.ip), 443))
			if conn != nil {
				// WebSocket early data defers its dial until the first write.
				if tc.network == "ws" {
					_, _ = conn.Write([]byte{1})
				}
				conn.Close()
			}
			if guard.calls.Load() == 0 || guard.invalid.Load() {
				t.Fatalf("transport did not preserve the pinned TCP endpoint and owner (calls=%d, invalid=%v)", guard.calls.Load(), guard.invalid.Load())
			}
		})
	}
}

func TestGRPCReconnectionRequiresCurrentOwner(t *testing.T) {
	newClient := func() (*core.Instance, *internet.SocketConfig) {
		t.Helper()
		client, err := core.StartInstance("json", []byte(`{
			"log":{"loglevel":"none","access":"none","error":"none"},"inbounds":[],
			"outbounds":[{"protocol":"vless","settings":{"address":"127.0.0.1","port":443,
				"id":"00000000-0000-4000-8000-000000000001","encryption":"none"},
				"streamSettings":{"network":"grpc","security":"tls","sockopt":{},
					"tlsSettings":{"serverName":"example.invalid","alpn":["h2"]},
					"grpcSettings":{"serviceName":"stream"}}}]
		}`))
		if err != nil {
			t.Fatal(err)
		}
		handler := client.Outbound.GetDefaultHandler().(*outbound.Handler)
		return client, handler.StreamSettings.SocketSettings
	}
	first, old := newClient()
	second, current := newClient()
	defer second.Close()
	detached := context.Background()
	canceled, cancel := context.WithCancel(detached)
	cancel()
	if old == nil || current == nil || old == current ||
		!ownsTransportDial(detached, first, old) || !ownsTransportDial(detached, second, current) {
		t.Fatal("a gRPC retry must carry the private socket options of its outbound")
	}
	if ownsTransportDial(detached, second, old) || ownsTransportDial(first.Ctx, second, current) ||
		ownsTransportDial(canceled, second, current) || ownsTransportDial(detached, second, nil) ||
		ownsTransportDial(second.Ctx, second, nil) || ownsTransportDial(detached, nil, current) ||
		ownsTransportDial(detached, second, &internet.SocketConfig{}) {
		t.Fatal("missing, stale, canceled, foreign or copied gRPC ownership accepted")
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	if ownsTransportDial(detached, first, old) || ownsTransportDial(detached, second, old) {
		t.Fatal("retired gRPC ownership survived shutdown")
	}
}
