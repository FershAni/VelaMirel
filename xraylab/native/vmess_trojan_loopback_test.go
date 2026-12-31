// SPDX-License-Identifier: Apache-2.0
//go:build !android

package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol/tls/cert"
	"github.com/xtls/xray-core/common/uuid"
	"github.com/xtls/xray-core/core"
)

func TestVMessTrojanHTTPSLoopback(t *testing.T) {
	// Each subtest owns the process-wide Xray dialer until cleanup.
	for _, tc := range []struct {
		protocol, network, cipher string
		outerTLS                  bool
	}{
		{"vmess", "tcp", "auto", false},
		{"vmess", "ws", "auto", false},
		{"vmess", "tcp", "aes-128-gcm", true},
		{"vmess", "ws", "chacha20-poly1305", true},
		{"trojan", "tcp", "", true},
		{"trojan", "ws", "", true},
	} {
		name := tc.protocol + "-" + tc.network
		if tc.outerTLS {
			name += "-tls"
		}
		t.Run(name, func(t *testing.T) {
			var account string
			if tc.protocol == "vmess" {
				id := uuid.New()
				account = fmt.Sprintf(`"id":%q,"security":%q`, id.String(), tc.cipher)
			} else {
				account = fmt.Sprintf(`"password":%q`, rand.Text())
			}
			stream := fmt.Sprintf(`"network":%q`, tc.network)
			if tc.network == "ws" {
				stream += `,"wsSettings":{"host":"ws.invalid","path":"/stream"}`
			}
			serverStream, clientStream := stream+`,"security":"none"`, stream+`,"security":"none"`
			if tc.outerTLS {
				edge, _ := cert.MustGenerate(nil, cert.DNSNames("edge.invalid"))
				crt, key := edge.ToPEM()
				stream += `,"security":"tls","tlsSettings":{"alpn":["http/1.1"],`
				serverStream = stream + fmt.Sprintf(`"certificates":[{"certificate":[%q],"key":[%q]}]}`, crt, key)
				clientStream = stream + fmt.Sprintf(`"serverName":"edge.invalid","disableSystemRoot":true,
					"certificates":[{"usage":"verify","certificate":[%q]}]}`, crt)
			}
			checkVMessTrojanHTTPS(t, tc.protocol, account, serverStream, clientStream)
		})
	}
}

func checkVMessTrojanHTTPS(t *testing.T, protocol, account, serverStream, clientStream string) {
	t.Helper()
	// The HTTPS origin has its own identity, even when the proxy also uses TLS.
	origin, _ := cert.MustGenerate(nil, cert.DNSNames("target.invalid"))
	pair, err := tls.X509KeyPair(origin.ToPEM())
	if err != nil {
		t.Fatal("cannot create temporary HTTPS identity")
	}
	var requests atomic.Int32
	site := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.TLS == nil || r.Method != http.MethodGet || r.URL.Path != "/generate_204" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	site.TLS = &tls.Config{Certificates: []tls.Certificate{pair}}
	site.StartTLS()
	defer site.Close()
	target := site.Listener.Addr().(*net.TCPAddr)
	if !target.IP.IsLoopback() {
		t.Fatal("expected a local HTTPS origin")
	}

	// Xray's inbound needs an explicit port. Restrict its egress to this one origin.
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	const quiet = `"log":{"loglevel":"none","access":"none","error":"none"}`
	server, err := core.StartInstance("json", []byte(fmt.Sprintf(`{%s,
		"inbounds":[{"listen":"127.0.0.1","port":%d,"protocol":%q,
			"settings":{"clients":[{%s}]},"streamSettings":{%s}}],
		"outbounds":[{"protocol":"freedom","settings":{"firewall":[
			{"action":"allow","network":"tcp","ip":[%q],"port":%d},
			{"action":"block"}]}}]}`, quiet, port, protocol, account, serverStream, target.IP.String(), target.Port)))
	if err != nil {
		t.Fatal("cannot start loopback inbound")
	}
	defer server.Close()
	client, err := core.StartInstance("json", []byte(fmt.Sprintf(`{%s,"inbounds":[],
		"outbounds":[{"protocol":%q,"settings":{"address":"127.0.0.1","port":%d,%s},
			"streamSettings":{%s}}]}`, quiet, protocol, port, account, clientStream)))
	if err != nil {
		t.Fatal("cannot start imported outbound")
	}
	defer client.Close()
	installTestBoundDialer(t, client, server)

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	tr := site.Client().Transport.(*http.Transport).Clone()
	tr.Proxy = nil
	tr.TLSClientConfig.ServerName = "target.invalid"
	tr.DialContext = func(context.Context, string, string) (net.Conn, error) {
		return core.Dial(ctx, client, xnet.TCPDestination(xnet.IPAddress(target.IP), xnet.Port(target.Port)))
	}
	defer tr.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, site.URL+"/generate_204", nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatal("HTTPS request through imported outbound failed")
	}
	defer res.Body.Close()
	n, err := io.Copy(io.Discard, io.LimitReader(res.Body, 1))
	if err != nil || n != 0 || res.StatusCode != http.StatusNoContent || requests.Load() != 1 ||
		res.TLS == nil || len(res.TLS.VerifiedChains) == 0 {
		t.Fatal("expected one verified HTTPS 204 exchange without a body")
	}
}
