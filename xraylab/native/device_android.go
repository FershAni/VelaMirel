// SPDX-License-Identifier: Apache-2.0
package main

import (
	"context"
	"net"
	"os"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"golang.org/x/sys/unix"
)

// Android owns fd. Only the duplicate is registered with Go's poller.
func startDevice(fd int, dial func(context.Context, xnet.Destination) (net.Conn, error), hybrid *hybridDispatch) (*tunDevice, error) {
	if fd < 3 {
		return nil, unix.EBADF
	}
	dup, err := unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 3)
	if err != nil {
		return nil, err
	}
	if err = unix.SetNonblock(dup, true); err != nil {
		unix.Close(dup)
		return nil, err
	}
	file := os.NewFile(uintptr(dup), "vela-xray-tun")
	// Refuse an unpollable device: Close must wake an idle Read or a blocked Write.
	if err = file.SetDeadline(time.Time{}); err != nil {
		file.Close()
		return nil, err
	}
	return attachDevice(file, dial, hybrid)
}
