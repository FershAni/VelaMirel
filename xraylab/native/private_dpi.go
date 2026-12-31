// SPDX-License-Identifier: Apache-2.0
package main

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
)

const maxDPISocketPath = 107

// The service creates a fresh endpoint below Context.noBackupFilesDir.
var androidDPISocket = regexp.MustCompile(`^/(data/(data|user/[0-9]+)|mnt/expand/[0-9a-fA-F-]+/user/[0-9]+)/app\.velamirel\.client(\.testbuild|\.debug)?/no_backup/hd/[0-9a-f]{12}([0-9a-f]{12})?$`)

func validAndroidDPISocketPath(name string) bool {
	// Match hybridSocketPath: use 12 hex digits only when 24 would overflow sun_path.
	return len(name) <= maxDPISocketPath && androidDPISocket.MatchString(name) &&
		(len(path.Base(name)) == 24 || len(name)+12 > maxDPISocketPath)
}

func validDPISocketPath(name string) bool {
	if runtime.GOOS == "android" {
		return validAndroidDPISocketPath(name)
	}
	// Linux sun_path includes a trailing NUL. Never accept abstract sockets.
	if len(name) < 2 || len(name) > maxDPISocketPath || strings.IndexByte(name, 0) >= 0 {
		return false
	}
	if runtime.GOOS == "windows" && len(filepath.VolumeName(name)) == 2 {
		return filepath.IsAbs(name) && filepath.Clean(name) == name
	}
	return path.IsAbs(name) && path.Clean(name) == name
}

func dialPrivateDPI(ctx context.Context, path string, dst xnet.Destination) (net.Conn, error) {
	if !validDPISocketPath(path) || dst.Network != xnet.Network_TCP || dst.Port == 0 ||
		dst.Address == nil || !dst.Address.Family().IsIP() {
		return nil, errors.New("invalid private DPI endpoint")
	}
	if runtime.GOOS == "android" {
		dir, err := os.Lstat(filepath.Dir(path))
		if err != nil || !dir.IsDir() || dir.Mode().Perm() != 0o700 {
			return nil, errors.New("private DPI directory unavailable")
		}
		socket, err := os.Lstat(path)
		if err != nil || socket.Mode()&os.ModeSocket == 0 {
			return nil, errors.New("private DPI socket unavailable")
		}
	}
	// Bound both the local connect and the handshake, even for flows whose
	// parent only supplies cancellation. The relay owns the stream afterwards.
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", path)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	err = privateDPIConnect(conn, dst.Address.IP(), uint16(dst.Port))
	stop()
	if cause := ctx.Err(); cause != nil {
		err = cause
	}
	if err != nil {
		conn.Close()
		return nil, err
	}
	// Keep UnixConn.CloseWrite for the TCP relay's client FIN handling.
	return conn, nil
}

func privateDPIConnect(conn net.Conn, ip net.IP, port uint16) error {
	if _, err := conn.Write([]byte{5, 1, 0}); err != nil {
		return err
	}
	var method [2]byte
	if _, err := io.ReadFull(conn, method[:]); err != nil {
		return err
	}
	if method != [2]byte{5, 0} {
		return errors.New("private DPI SOCKS5 method refused")
	}
	request := []byte{5, 1, 0}
	if v4 := ip.To4(); v4 != nil {
		request = append(request, 1)
		request = append(request, v4...)
	} else if v6 := ip.To16(); v6 != nil {
		request = append(request, 4)
		request = append(request, v6...)
	} else {
		return errors.New("invalid private DPI address")
	}
	if _, err := conn.Write(binary.BigEndian.AppendUint16(request, port)); err != nil {
		return err
	}
	// Read exactly BND.ADDR + BND.PORT, including when application data
	// arrives in the same write as the SOCKS5 response.
	var reply [4]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil {
		return err
	}
	if reply[0] != 5 || reply[1] != 0 || reply[2] != 0 {
		return errors.New("private DPI SOCKS5 CONNECT refused")
	}
	var bound [net.IPv6len + 2]byte
	var size int
	switch reply[3] {
	case 1:
		size = net.IPv4len + 2
	case 4:
		size = net.IPv6len + 2
	default:
		return errors.New("invalid private DPI SOCKS5 reply address")
	}
	_, err := io.ReadFull(conn, bound[:size])
	return err
}
