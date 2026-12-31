// SPDX-License-Identifier: Apache-2.0
package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"unicode/utf8"

	xnet "github.com/xtls/xray-core/common/net"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// SocketGuard.routeApp and SocketGuard.routeEvent. These are separate contracts.
const (
	appDefault = 0
	appXray    = 1
	appDPI     = 2
)

const (
	selectedXray       = 1
	selectedDPI        = 2
	failedDPI          = 3
	replyDPI           = 4
	replyXray          = 5
	reasonAppDPI       = 6
	reasonSiteDPI      = 7
	reasonSiteXray     = 8
	reasonProtocolXray = 9
)

type hybridConfig struct {
	Socket    string
	Sites     []string
	ForceXray []string
}

type hybridDispatch struct {
	config   hybridConfig
	lifetime context.Context
	app      func(proto int, src []byte, sport uint16, dst []byte, dport uint16) int
	event    func(int)
	dpi      func(context.Context, string, xnet.Destination) (net.Conn, error)
}

var errHybridConfig = errors.New("invalid hybrid configuration")

// Only an explicitly empty string selects the ordinary Xray tunnel. In
// particular, never silently omit an invalid or repeated forceXray field.
func parseHybridConfig(raw string) (*hybridConfig, error) {
	if raw == "" {
		return nil, nil
	}
	if len(raw) > 65536 || !utf8.ValidString(raw) {
		return nil, errHybridConfig
	}
	var cfg hybridConfig
	d := json.NewDecoder(strings.NewReader(raw))
	if token, err := d.Token(); err != nil || token != json.Delim('{') {
		return nil, errHybridConfig
	}
	for d.More() {
		key, err := d.Token()
		if err != nil {
			return nil, errHybridConfig
		}
		switch key {
		case "socket":
			if cfg.Socket != "" || d.Decode(&cfg.Socket) != nil || !validDPISocketPath(cfg.Socket) {
				return nil, errHybridConfig
			}
		case "sites", "forceXray":
			list := &cfg.Sites
			limit := 64
			if key == "forceXray" {
				list = &cfg.ForceXray
				limit += 2 // reserved diagnostic hosts
			}
			if *list != nil || d.Decode(list) != nil || *list == nil || len(*list) > limit {
				return nil, errHybridConfig
			}
			for i, site := range *list {
				host := canonicalSite(site)
				if len(site) > 253 || host == "" {
					return nil, errHybridConfig
				}
				(*list)[i] = host
			}
		default:
			return nil, errHybridConfig
		}
	}
	if token, err := d.Token(); err != nil || token != json.Delim('}') || d.Decode(new(any)) != io.EOF ||
		cfg.Socket == "" || cfg.Sites == nil || cfg.ForceXray == nil {
		return nil, errHybridConfig
	}
	return &cfg, nil
}

// IsGlobalUnicast alone also accepts private, documentation and shared space.
var specialDPIAddresses = [...]netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("3fff::/20"),
}

func publicDPIDestination(dst xnet.Destination) bool {
	if dst.Network != xnet.Network_TCP || dst.Port == 0 || dst.Port == 53 || dst.Port == 853 ||
		dst.Address == nil || !dst.Address.Family().IsIP() {
		return false
	}
	addr, ok := netip.AddrFromSlice(dst.Address.IP())
	if !ok || !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.Is4In6() {
		return false
	}
	if addr.Is6() && addr.As16()[0]&0xe0 != 0x20 { // Only global unicast 2000::/3.
		return false
	}
	for _, block := range specialDPIAddresses {
		if block.Contains(addr) {
			return false
		}
	}
	return true
}

// gVisor sees the destination as its local endpoint. Android expects the
// opposite orientation for getConnectionOwnerUid (app first, peer second).
func (h *hybridDispatch) choose(ctx context.Context, local net.Conn, dst xnet.Destination, id stack.TransportEndpointID) (net.Conn, int, error) {
	proto := 6
	if dst.Network == xnet.Network_UDP {
		proto = 17
	}
	app := h.app(proto, id.RemoteAddress.AsSlice(), id.RemotePort, id.LocalAddress.AsSlice(), id.LocalPort)
	if app < appDefault || app > appDPI || ctx.Err() != nil {
		return nil, 0, errNoRoute
	}
	if dst.Network == xnet.Network_UDP || dst.Port == 53 || dst.Port == 853 {
		return local, reasonProtocolXray, nil
	}
	// Xray's IPAddress can normalize an IPv4-mapped v6 address to four bytes.
	if app == appXray || !publicDPIDestination(dst) || id.LocalAddress.Len() == 16 && dst.Address.Family().IsIPv4() {
		return local, 0, nil
	}
	cfg := &h.config
	if app == appDPI && len(cfg.ForceXray) == 0 {
		return local, reasonAppDPI, nil
	}
	if app == appDefault && len(cfg.Sites) == 0 {
		return local, 0, nil
	}
	host, replay, err := readSite(ctx, local, uint16(dst.Port))
	if err != nil || replay == nil || ctx.Err() != nil {
		return nil, 0, errNoRoute
	}
	switch {
	case host == "":
		return replay, 0, nil
	case siteMatch(host, cfg.ForceXray):
		return replay, reasonSiteXray, nil
	case app == appDPI:
		return replay, reasonAppDPI, nil
	case siteMatch(host, cfg.Sites):
		return replay, reasonSiteDPI, nil
	default:
		return replay, 0, nil
	}
}

func (t *tunStack) connectFlow(ctx context.Context, local net.Conn, dst xnet.Destination, id stack.TransportEndpointID) (net.Conn, net.Conn, int, error) {
	h := t.hybrid
	if h == nil {
		up, err := t.dial(ctx, dst)
		return local, up, 0, err
	}
	replay, reason, err := h.choose(ctx, local, dst, id)
	if err != nil {
		return local, nil, 0, err
	}
	if reason == reasonAppDPI || reason == reasonSiteDPI {
		h.event(selectedDPI)
		h.event(reason)
		up, err := h.dpi(ctx, h.config.Socket, dst)
		return replay, up, replyDPI, err
	}
	h.event(selectedXray)
	if reason != 0 {
		h.event(reason)
	}
	up, err := t.dial(ctx, dst)
	return replay, up, replyXray, err
}
