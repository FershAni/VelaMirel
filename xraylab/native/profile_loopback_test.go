// SPDX-License-Identifier: Apache-2.0
//go:build !android

package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/proxyman/outbound"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol/tls/cert"
	"github.com/xtls/xray-core/core"
)

// Use the same flat outbound objects as Profile.config. Only the loopback
// fixtures supply a temporary TLS trust anchor. No system proxy or DNS.
func TestImportedProfileLoopback(t *testing.T) {
	certificate, _ := cert.MustGenerate(nil, cert.DNSNames("edge.invalid"))
	crt, key := certificate.ToPEM()
	serverTLS := fmt.Sprintf(`"security":"tls","tlsSettings":{"certificates":[{"certificate":[%q],"key":[%q]}]}`, crt, key)
	clientTLS := fmt.Sprintf(`"security":"tls","tlsSettings":{"serverName":"edge.invalid","disableSystemRoot":true,"certificates":[{"usage":"verify","certificate":[%q]}]}`, crt)
	const fragment = `,"finalmask":{"tcp":[{"type":"fragment","settings":{"packets":"tlshello","length":"10-20","delay":"0-1","maxSplit":8}}]}`
	const header = `,"finalmask":{"tcp":[{"type":"header-custom","settings":{"clients":[[{"type":"hex","packet":"0102"}]]}}]}`
	const salamander = `,"finalmask":{"udp":[{"type":"salamander","settings":{"password":"demo-mask"}}]}`
	const vlessUser = "00000000-0000-4000-8000-000000000001"
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		t.Fatal("cannot generate test credential")
	}
	for _, ss := range []struct {
		method string
		size   int
	}{
		{"aes-128-gcm", 16}, {"aes-256-gcm", 32},
		{"chacha20-ietf-poly1305", 32}, {"xchacha20-ietf-poly1305", 32},
		{"2022-blake3-aes-128-gcm", 16}, {"2022-blake3-aes-256-gcm", 32},
		{"2022-blake3-chacha20-poly1305", 32},
	} {
		t.Run(ss.method, func(t *testing.T) {
			settings := fmt.Sprintf(`"method":%q,"password":%q`, ss.method, base64.StdEncoding.EncodeToString(secret[:ss.size]))
			checkImportedProfile(t, "shadowsocks", settings+`,"network":"tcp,udp"`, settings, "", "", false)
		})
	}
	for _, extra := range []string{"", salamander} {
		name := "hysteria2"
		if extra != "" {
			name += "-salamander"
		}
		t.Run(name, func(t *testing.T) {
			server := `"network":"hysteria","hysteriaSettings":{"version":2},` + serverTLS + extra
			client := `"network":"hysteria","hysteriaSettings":{"version":2,"auth":"demo"},` + clientTLS + extra
			checkImportedProfile(t, "hysteria", `"version":2,"clients":[{"auth":"demo"}]`, `"version":2`, server, client, extra != "")
		})
	}
	for _, fm := range []struct{ name, server, client string }{
		{"fragment", "", fragment},
		{"header-custom", header, header},
	} {
		t.Run("vless-tls-"+fm.name, func(t *testing.T) {
			checkImportedProfile(t, "vless",
				fmt.Sprintf(`"clients":[{"id":%q}],"decryption":"none"`, vlessUser),
				fmt.Sprintf(`"id":%q,"encryption":"none","flow":""`, vlessUser),
				`"network":"tcp",`+serverTLS+fm.server, `"network":"tcp",`+clientTLS+fm.client, true)
		})
	}
}

func checkImportedProfile(t *testing.T, protocol, incoming, outgoing, serverStream, clientStream string, masked bool) {
	t.Helper()
	const body = "loopback-only"
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, body)
	}))
	defer site.Close()
	target := site.Listener.Addr().(*net.TCPAddr)
	echo, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	udp := echo.LocalAddr().(*net.UDPAddr)

	// Xray requires a concrete port for the inbound.
	proxyPort := 0
	if protocol == "hysteria" {
		p, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		proxyPort = p.LocalAddr().(*net.UDPAddr).Port
		p.Close()
	} else {
		p, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		proxyPort = p.Addr().(*net.TCPAddr).Port
		p.Close()
	}
	const quiet = `"log":{"loglevel":"none","access":"none","error":"none"}`
	server, err := core.StartInstance("json", []byte(fmt.Sprintf(`{%s,
		"inbounds":[{"listen":"127.0.0.1","port":%d,"protocol":%q,"settings":{%s},"streamSettings":{%s}}],
		"outbounds":[{"protocol":"freedom","settings":{"firewall":[
		    {"action":"allow","network":"tcp","ip":["127.0.0.1"],"port":%d},
		    {"action":"allow","network":"udp","ip":["127.0.0.1"],"port":%d},
		    {"action":"block"}]}}]}`, quiet, proxyPort, protocol, incoming, serverStream, target.Port, udp.Port)))
	if err != nil {
		t.Fatal("cannot start loopback server")
	}
	defer server.Close()
	stream := ""
	if clientStream != "" {
		stream = `,"streamSettings":{` + clientStream + "}"
	}
	client, err := core.StartInstance("json", []byte(fmt.Sprintf(`{%s,"inbounds":[],
		"outbounds":[{"protocol":%q,"settings":{"address":"127.0.0.1","port":%d,%s}%s}]}`,
		quiet, protocol, proxyPort, outgoing, stream)))
	if err != nil {
		t.Fatal("cannot start imported profile")
	}
	defer client.Close()
	installTestBoundDialer(t, client, server)
	handler := client.Outbound.GetDefaultHandler().(*outbound.Handler)
	if handler.StreamSettings.HasMasks() != masked {
		t.Fatal("finalmask was not preserved")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	tr := &http.Transport{DisableKeepAlives: true, DialContext: func(context.Context, string, string) (net.Conn, error) {
		return core.Dial(ctx, client, xnet.TCPDestination(xnet.IPAddress(target.IP), xnet.Port(target.Port)))
	}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, site.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatal("TCP request through imported profile failed")
	}
	got, err := io.ReadAll(io.LimitReader(res.Body, int64(len(body)+1)))
	res.Body.Close()
	if err != nil || res.StatusCode != http.StatusOK || string(got) != body {
		t.Fatal("unexpected TCP response")
	}

	go func() {
		var buf [128]byte
		n, addr, err := echo.ReadFromUDP(buf[:])
		if err == nil {
			_, _ = echo.WriteToUDP(buf[:n], addr)
		}
	}()
	conn, err := core.Dial(ctx, client, xnet.UDPDestination(xnet.IPAddress(udp.IP), xnet.Port(udp.Port)))
	if err != nil {
		t.Fatal("cannot dispatch UDP")
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if _, err := io.WriteString(conn, body); err != nil {
		t.Fatal("cannot send UDP request")
	}
	var buf [128]byte
	n, err := conn.Read(buf[:])
	if err != nil || string(buf[:n]) != body {
		t.Fatal("unexpected UDP response")
	}
}
