//go:build !android

package main

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	_ "github.com/xtls/xray-core/proxy/freedom"
	_ "github.com/xtls/xray-core/proxy/vless/inbound"
)

func TestVlessRealityLoopback(t *testing.T) {
	testRealityTransport(t, `"network":"tcp"`, "xtls-rprx-vision")
}

func TestVlessGRPCRealityLoopback(t *testing.T) {
	for _, mode := range []bool{false, true} {
		t.Run(fmt.Sprintf("multiMode=%t", mode), func(t *testing.T) {
			testRealityTransport(t, fmt.Sprintf(`"network":"grpc","sockopt":{},
				"grpcSettings":{"serviceName":"stream","multiMode":%t}`, mode), "")
		})
	}
}

// All three listeners, including the REALITY TLS target, live on loopback.
// The two client configurations differ only in the VLESS account.
func testRealityTransport(t *testing.T, transport, flow string) {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal("cannot create temporary server credentials")
	}
	b64 := base64.RawURLEncoding.EncodeToString
	target := httptest.NewUnstartedServer(http.NotFoundHandler())
	// REALITY's target discovery opens and closes preliminary TLS connections.
	// Only the separate site below is expected to receive HTTP requests.
	target.Config.ErrorLog = log.New(io.Discard, "", 0)
	target.EnableHTTP2 = true
	target.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	target.StartTLS()
	defer target.Close()

	var requests atomic.Int32
	site := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer site.Close()
	address := site.Listener.Addr().(*net.TCPAddr)
	dest := xnet.TCPDestination(xnet.IPAddress(address.IP), xnet.Port(address.Port))

	// Xray's inbound API takes a port rather than a pre-bound listener.
	reservation, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := reservation.Addr().(*net.TCPAddr).Port
	if err := reservation.Close(); err != nil {
		t.Fatal(err)
	}
	const user = "00000000-0000-4000-8000-000000000001"
	const other = "00000000-0000-4000-8000-000000000002"
	// Xray 26.12.22 blocks private destinations for server-side VLESS
	// by default. Allow only this fixture's HTTPS listener, then deny all.
	if !address.IP.IsLoopback() {
		t.Fatal("expected a local HTTPS listener")
	}
	server, err := core.StartInstance("json", []byte(fmt.Sprintf(`{
        "log":{"loglevel":"none","access":"none","error":"none"},
        "inbounds":[{"listen":"127.0.0.1","port":%d,"protocol":"vless",
            "settings":{"clients":[{"id":%q,"flow":%q}],"decryption":"none"},
            "streamSettings":{%s,"security":"reality","realitySettings":{
                "target":%q,"serverNames":["example.com"],"privateKey":%q,"shortIds":["12345678"]
            }}}],
        "outbounds":[{"protocol":"freedom","settings":{"firewall":[
            {"action":"allow","network":"tcp","ip":[%q],"port":%d},
            {"action":"block"}
        ]}}]
    }`, port, user, flow, transport, target.Listener.Addr().String(), b64(key.Bytes()), address.IP.String(), address.Port)))
	if err != nil {
		t.Fatal("cannot start loopback server")
	}
	defer server.Close()
	// Let the server start its asynchronous TLS target discovery before the
	// first request. The client timeout also covers its five-second cold start.
	time.Sleep(time.Second)

	probe := func(id string) (int, error) {
		// Same fields as Profile.config(serverIp), including the pinned address.
		client, err := core.StartInstance("json", []byte(fmt.Sprintf(`{
            "log":{"loglevel":"none","access":"none","error":"none"},"inbounds":[],
            "outbounds":[{"protocol":"vless","settings":{"address":"127.0.0.1",
                "port":%d,"id":%q,"encryption":"none","flow":%q},
                "streamSettings":{%s,"security":"reality","realitySettings":{
                    "serverName":"example.com","fingerprint":"chrome","password":%q,"shortId":"12345678"
                }}}]
        }`, port, id, flow, transport, b64(key.PublicKey().Bytes()))))
		if err != nil {
			t.Fatal("cannot start loopback client")
		}
		defer client.Close()
		tr := site.Client().Transport.(*http.Transport).Clone()
		tr.Proxy = nil
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		tr.DialContext = func(_ context.Context, _, _ string) (net.Conn, error) {
			return core.Dial(ctx, client, dest)
		}
		defer tr.CloseIdleConnections()
		httpClient := &http.Client{Transport: tr, Timeout: 8 * time.Second}
		resp, err := httpClient.Get(site.URL)
		if err != nil {
			return 0, err
		}
		defer resp.Body.Close()
		return resp.StatusCode, nil
	}

	if status, err := probe(user); err != nil || status != http.StatusNoContent || requests.Load() != 1 {
		t.Fatalf("valid profile failed: %v, status %d, server requests %d", err, status, requests.Load())
	}
	if status, err := probe(other); err == nil || errors.Is(err, context.DeadlineExceeded) || status != 0 || requests.Load() != 1 {
		t.Fatalf("expected rejection without a timeout: %v, status %d, server requests %d", err, status, requests.Load())
	}
	if status, err := probe(user); err != nil || status != http.StatusNoContent || requests.Load() != 2 {
		t.Fatalf("valid profile failed after rejection: %v, status %d, server requests %d", err, status, requests.Load())
	}
}
