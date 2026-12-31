//go:build !android

package main

import (
	"slices"
	"testing"

	utls "github.com/refraction-networking/utls"
	xtls "github.com/xtls/xray-core/transport/internet/tls"
)

func TestSubscriptionEmptyGRPCService(t *testing.T) {
	testRealityTransport(t, `"network":"grpc","sockopt":{},"grpcSettings":{"serviceName":"","multiMode":false}`, "")
}

func TestSubscriptionQQSupportsHTTP2(t *testing.T) {
	id := xtls.GetFingerprint("qq")
	if id == nil || id.Str() != utls.HelloQQ_Auto.Str() {
		t.Fatal("missing QQ preset")
	}
	spec, err := utls.UTLSIdToSpec(*id)
	if err != nil {
		t.Fatal(err)
	}
	for _, ext := range spec.Extensions {
		if alpn, ok := ext.(*utls.ALPNExtension); ok && slices.Contains(alpn.AlpnProtocols, "h2") {
			return
		}
	}
	t.Fatal("missing HTTP/2 ALPN")
}
