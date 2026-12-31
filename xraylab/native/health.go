// SPDX-License-Identifier: Apache-2.0
package main

import (
	"crypto/tls"
	"errors"
	"net"
	"time"
)

// Stable diagnostic codes shared with checkHealthEch. No Xray instance or
// transport is opened. The caller has already connected a single-use socket.
const (
	echAccepted    = 1
	echRejected    = 2
	echFailed      = 3
	echUnavailable = 4
	echTimeout     = 5
)

func healthEchHandshake(conn net.Conn, config []byte) int {
	if len(config) == 0 || len(config) > 65535 {
		return echFailed
	}
	if err := conn.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
		return echUnavailable
	}
	client := tls.Client(conn, &tls.Config{
		ServerName:                     "test.defo.ie",
		MinVersion:                     tls.VersionTLS13,
		MaxVersion:                     tls.VersionTLS13,
		NextProtos:                     []string{"h2", "http/1.1"},
		EncryptedClientHelloConfigList: config,
	})
	err := client.Handshake()
	return healthEchResult(client.ConnectionState(), err)
}

func healthEchResult(state tls.ConnectionState, err error) int {
	if err != nil {
		var rejection *tls.ECHRejectionError
		var network net.Error
		switch {
		case errors.As(err, &rejection):
			return echRejected
		case errors.As(err, &network) && network.Timeout():
			return echTimeout
		default:
			return echFailed
		}
	}
	if state.HandshakeComplete && state.ECHAccepted && state.Version == tls.VersionTLS13 &&
		len(state.VerifiedChains) > 0 && len(state.VerifiedChains[0]) > 0 {
		return echAccepted
	}
	return echFailed
}
