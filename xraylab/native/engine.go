package main

import (
	"context"
	"crypto/tls"
	"github.com/xtls/xray-core/app/proxyman/outbound"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/proxy/hysteria"
	"github.com/xtls/xray-core/proxy/shadowsocks"
	ss2022 "github.com/xtls/xray-core/proxy/shadowsocks_2022"
	"github.com/xtls/xray-core/transport/internet"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"syscall"
	"time"
)

// gRPC creates its own context for asynchronous reconnects. A fresh, empty
// sockopt from Profile.config is decoded into a distinct pointer per outbound.
// Only that exact object can identify an otherwise unowned gRPC dial. A late
// retry retains the old pointer, even for an identical server on the next VPN.
func ownsTransportDial(ctx context.Context, instance *core.Instance, sockopt *internet.SocketConfig) bool {
	if instance == nil || instance.Ctx == nil || instance.Outbound == nil ||
		ctx.Err() != nil || instance.Ctx.Err() != nil {
		return false
	}
	h, ok := instance.Outbound.GetDefaultHandler().(*outbound.Handler)
	if !ok || h.Ctx.Err() != nil || h.StreamSettings == nil {
		return false
	}
	if h.StreamSettings.ProtocolName != "grpc" {
		return ownsDial(ctx, instance)
	}
	owner := core.FromContext(ctx)
	return (owner == nil || owner == instance) && sockopt != nil && h.StreamSettings.SocketSettings == sockopt
}

// Read the server selected by Profile.config once per binding. Never infer it
// from the first UDP dial, a destination inside the tunnel, or a previous VPN.
func pinnedUDPPeer(instance *core.Instance) xnet.Destination {
	h, ok := instance.Outbound.GetDefaultHandler().(*outbound.Handler)
	if !ok {
		return xnet.Destination{}
	}
	switch h.Proxy.(type) {
	case *shadowsocks.Client, *ss2022.Outbound, *hysteria.Client:
	default:
		return xnet.Destination{}
	}
	settings := h.ProxySettings()
	if settings == nil {
		return xnet.Destination{}
	}
	config, err := settings.GetInstance()
	if err != nil {
		return xnet.Destination{}
	}
	var server *xnet.IPOrDomain
	var port uint32
	switch cfg := config.(type) {
	case *shadowsocks.ClientConfig:
		server, port = cfg.GetServer().GetAddress(), cfg.GetServer().GetPort()
	case *ss2022.ClientConfig:
		server, port = cfg.GetAddress(), cfg.GetPort()
	case *hysteria.ClientConfig:
		server, port = cfg.GetServer().GetAddress(), cfg.GetServer().GetPort()
	}
	if len(server.GetIp()) == 0 || port == 0 || port > 65535 {
		return xnet.Destination{}
	}
	return xnet.UDPDestination(server.AsAddress(), xnet.Port(port))
}

// A connected datagram socket is pinned in both directions. Xray's
// PacketConnFromConn adapts our tracked net.Conn for QUIC and UDP masks.
// Control runs before connect; a failed protect/bind aborts both protocols.
func boundDial(ctx context.Context, dst, udpPeer xnet.Destination, bind func(int) error) (net.Conn, error) {
	if dst.Address == nil || !dst.Address.Family().IsIP() || dst.Port == 0 ||
		(dst.Network != xnet.Network_TCP && (dst.Network != xnet.Network_UDP || dst != udpPeer)) {
		return nil, errNoRoute
	}
	d := net.Dialer{Timeout: 8 * time.Second, Control: func(_, _ string, raw syscall.RawConn) error {
		var bindErr error
		if err := raw.Control(func(fd uintptr) { bindErr = bind(int(fd)) }); err != nil {
			return err
		}
		return bindErr
	}}
	return d.DialContext(ctx, dst.Network.SystemString(), dst.NetAddr())
}

func probe204(ctx context.Context, transport http.RoundTripper, trace *probeTrace) int {
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		TLSHandshakeStart: trace.startTargetTLS,
		TLSHandshakeDone:  func(_ tls.ConnectionState, err error) { trace.targetTLS(err) },
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://connectivitycheck.gstatic.com/generate_204", nil)
	if err != nil {
		return stageNative
	}
	// RoundTrip deliberately does not follow redirects or use a direct proxy fallback.
	res, err := transport.RoundTrip(req)
	if err != nil {
		return trace.outcome(err)
	}
	defer res.Body.Close()
	trace.response(res.StatusCode)
	if res.StatusCode != http.StatusNoContent {
		return trace.outcome(nil)
	}
	n, err := io.Copy(io.Discard, io.LimitReader(res.Body, 1))
	if n != 0 {
		return trace.outcome(io.ErrUnexpectedEOF)
	}
	return trace.outcome(err)
}

func checkThrough(instance *core.Instance, trace *probeTrace) int {
	ctx, cancel := context.WithTimeout(context.Background(), 9*time.Second)
	defer cancel()
	tracked := session.TrackedConnectionError(ctx, trace)
	transport := &http.Transport{DisableKeepAlives: true, MaxResponseHeaderBytes: 16 << 10,
		DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			dest := xnet.TCPDestination(xnet.DomainAddress("connectivitycheck.gstatic.com"), 443)
			return core.Dial(tracked, instance, dest)
		},
	}
	defer transport.CloseIdleConnections()
	return probe204(ctx, transport, trace)
}
