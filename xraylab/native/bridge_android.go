package main

/*
#include <stdint.h>
int protected_bind(uintptr_t binding, int fd);
int route_app(uintptr_t binding, int protocol, const uint8_t *src, int len, int sport, const uint8_t *dst, int dport);
void route_event(uintptr_t binding, int code);
void release_binding(uintptr_t binding);
void device_stopped(uintptr_t binding);
*/
import "C"

import (
	"context"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/transport/internet"
	"golang.org/x/sys/unix"
	"io"
	"net"
	"os"
	"sync"
	"time"
	"unsafe"
)

// Only physical sockets of the current Xray instance may use this binding.
type androidDialer struct{}

func (androidDialer) DestIpAddress() net.IP { return nil }
func (androidDialer) Dial(ctx context.Context, _ xnet.Address, dst xnet.Destination, sockopt *internet.SocketConfig) (net.Conn, error) {
	routeLock.RLock()
	own := route
	allowed := own != nil && ownsTransportDial(ctx, own.instance, sockopt)
	routeLock.RUnlock()
	if !allowed {
		return nil, errNoRoute
	}
	return own.sockets.dial(ctx, func(ctx context.Context) (net.Conn, error) {
		return own.connect(ctx, dst, sockopt)
	})
}

func (own *binding) connect(ctx context.Context, dst xnet.Destination, sockopt *internet.SocketConfig) (net.Conn, error) {
	start := time.Now()
	if own.trace != nil {
		own.trace.begin(dst.Network)
	}
	conn, err := boundDial(ctx, dst, own.udpPeer, func(fd int) error {
		routeLock.RLock()
		defer routeLock.RUnlock()
		if route != own || !ownsTransportDial(ctx, own.instance, sockopt) || C.protected_bind(own.ref, C.int(fd)) != 1 {
			return errNoRoute
		}
		return nil
	})
	if own.trace != nil {
		own.trace.dial(time.Since(start), err)
	}
	if err != nil {
		return nil, err
	}
	if own.trace != nil {
		conn = &measuredConn{Conn: conn, trace: own.trace}
	}
	routeLock.RLock()
	current := route == own && ownsTransportDial(ctx, own.instance, sockopt)
	routeLock.RUnlock()
	if !current {
		conn.Close()
		return nil, errNoRoute
	}
	return conn, nil
}

type binding struct {
	instance *core.Instance
	udpPeer  xnet.Destination
	trace    *probeTrace
	ref      C.uintptr_t
	sockets  *bindingSockets
}

// A retired TUN may still be draining when its JNI reference is released.
// Validate the exact owner under the same lock used by shutdown and keep
// the reference pinned for the duration of the synchronous callback.
func (own *binding) routeApp(protocol int, src []byte, sport uint16, dst []byte, dport uint16) int {
	routeLock.RLock()
	defer routeLock.RUnlock()
	if route != own || len(src) != len(dst) || (len(src) != 4 && len(src) != 16) {
		return -1
	}
	return int(C.route_app(own.ref, C.int(protocol), (*C.uint8_t)(unsafe.SliceData(src)), C.int(len(src)),
		C.int(sport), (*C.uint8_t)(unsafe.SliceData(dst)), C.int(dport)))
}

func (own *binding) routeEvent(code int) {
	routeLock.RLock()
	defer routeLock.RUnlock()
	if route == own {
		C.route_event(own.ref, C.int(code))
	}
}

var (
	op        sync.Mutex
	routeLock sync.RWMutex
	route     *binding
	active    *core.Instance
	tunnel    io.Closer
)

func init() { internet.UseAlternativeSystemDialer(androidDialer{}) }

// No callback can reach the Java global reference after it is released.
func shutdown() {
	routeLock.Lock()
	prev := route
	route = nil
	routeLock.Unlock()
	// Late bind callbacks must be able to take the read lock, observe the
	// retired owner and fail closed while we wait for their dials to exit.
	if prev != nil {
		prev.sockets.close()
		C.release_binding(prev.ref)
	}
	if tunnel != nil {
		_ = tunnel.Close()
		tunnel = nil
	}
	old := active
	active = nil
	if old != nil {
		_ = old.Close()
	}
}

//export VelaOpen
func VelaOpen(data *C.char, n C.int, tun C.int, ref C.uintptr_t, fields *C.int, policy *C.char, policyLen C.int) (result C.int) {
	op.Lock()
	defer op.Unlock()
	if route != nil {
		C.release_binding(ref)
		return -1
	}
	routeLock.Lock()
	var trace *probeTrace
	if tun < 0 {
		trace = newProbe()
	}
	route = &binding{ref: ref, trace: trace, sockets: newBindingSockets()}
	routeLock.Unlock()
	defer func() {
		if recover() != nil {
			result = -1
		}
		if trace != nil && fields != nil {
			dst := unsafe.Slice(fields, 5)
			for i, n := range trace.metrics() {
				dst[i] = C.int(n)
			}
		}
		if tun < 0 || result <= 0 {
			shutdown()
		}
	}()
	if policy == nil || tun >= 0 && tun < 3 {
		return -1
	}
	cfg, err := parseHybridConfig(C.GoStringN(policy, policyLen))
	if err != nil || cfg != nil && tun < 0 {
		return stageConfig
	}
	start := time.Now()
	instance, err := core.StartInstance("json", C.GoBytes(unsafe.Pointer(data), n))
	if err != nil {
		return stageConfig
	}
	active = instance
	peer := pinnedUDPPeer(instance)
	routeLock.Lock()
	route.instance = instance
	route.udpPeer = peer
	routeLock.Unlock()
	if tun >= 0 {
		var hybrid *hybridDispatch
		if cfg != nil {
			hybrid = &hybridDispatch{
				config: *cfg, lifetime: route.sockets.ctx,
				app: route.routeApp, event: route.routeEvent, dpi: dialPrivateDPI,
			}
		}
		device, err := startDevice(int(tun), func(ctx context.Context, dst xnet.Destination) (net.Conn, error) {
			return core.Dial(ctx, instance, dst)
		}, hybrid)
		if err != nil {
			return -1
		}
		tunnel = device
		// shutdown clears route before closing the device. Only notify the
		// owning service if the device stopped on its own.
		go func(owner *binding) {
			<-device.done
			routeLock.RLock()
			defer routeLock.RUnlock()
			if route == owner {
				C.device_stopped(owner.ref)
			}
		}(route)
		return 1
	}
	if problem := checkThrough(instance, trace); problem != 0 {
		return C.int(problem)
	}
	return C.int(max(1, time.Since(start).Milliseconds()))
}

//export VelaClose
func VelaClose() {
	op.Lock()
	defer op.Unlock()
	shutdown()
}

//export VelaHealthEch
func VelaHealthEch(fd C.int, config *C.char, size C.int) (result C.int) {
	defer func() {
		if recover() != nil {
			result = echUnavailable
		}
	}()
	if fd < 0 || config == nil || size <= 0 || size > 65535 {
		return echUnavailable
	}
	// JNI lends its descriptor for this call. Both the file and FileConn
	// must own independent descriptors, even on handshake failure.
	dup, err := unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 3)
	if err != nil {
		return echUnavailable
	}
	file := os.NewFile(uintptr(dup), "vela-health")
	if file == nil {
		_ = unix.Close(dup)
		return echUnavailable
	}
	defer file.Close()
	conn, err := net.FileConn(file)
	if err != nil {
		return echUnavailable
	}
	defer conn.Close()
	if _, ok := conn.(*net.TCPConn); !ok {
		return echUnavailable
	}
	return C.int(healthEchHandshake(conn, C.GoBytes(unsafe.Pointer(config), size)))
}
