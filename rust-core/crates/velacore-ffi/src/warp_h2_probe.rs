use std::os::fd::BorrowedFd;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Mutex;

use vela_tun::tcp_stack::MasqueBridge;

use zeroize::Zeroizing;

use super::jni_raw::{
    JNIEnv, jbyteArray, jclass, jint, new_byte_array, read_byte_array, register_native,
};

pub(super) unsafe fn register(env: *mut JNIEnv, class: jclass) -> (bool, bool) {
    unsafe {
        let bridge_ok = register_native(
            env,
            class,
            c"nativeMasqueDnsBridge",
            c"(I)I",
            bridge as *const _,
        );
        let probe_ok = register_native(
            env,
            class,
            c"nativeProbeWarpH2",
            c"(I[B[B[B[B)[B",
            probe as *const _,
        );
        (bridge_ok, probe_ok)
    }
}

// Called only under the service's tunnel mutex. The native engine borrows
// the returned end of the socket pair until nativeStopSession completes.
unsafe extern "system" fn bridge(_env: *mut JNIEnv, _class: jclass, command: jint) -> jint {
    static LIVE: Mutex<Option<MasqueBridge>> = Mutex::new(None);
    catch_unwind(AssertUnwindSafe(|| {
        let Ok(mut live) = LIVE.lock() else { return -1 };
        match command {
            -1 => {
                drop(live.take());
                0
            }
            -2 | -4 => {
                if let Some(active) = &*live {
                    active.network_changed(command == -2);
                }
                0
            }
            -3 => i32::from(live.as_ref().is_some_and(MasqueBridge::alive)),
            -5 => i32::from(live.as_ref().is_some_and(MasqueBridge::take_stall)),
            -6 => {
                if let Some(active) = &*live {
                    active.reset_stall();
                }
                0
            }
            fd if fd >= 0 && live.is_none() => {
                // The service retains the owning ParcelFileDescriptor throughout this call.
                let tun = unsafe { BorrowedFd::borrow_raw(fd) };
                let Ok(active) = MasqueBridge::start(tun) else {
                    return -1;
                };
                let result = active.fd();
                *live = Some(active);
                result
            }
            _ => -1,
        }
    }))
    .unwrap_or(-1)
}

unsafe extern "system" fn probe(
    env: *mut JNIEnv,
    _class: jclass,
    fd: jint,
    key_bytes: jbyteArray,
    pin_bytes: jbyteArray,
    sni_bytes: jbyteArray,
    address_bytes: jbyteArray,
) -> jbyteArray {
    let result = catch_unwind(AssertUnwindSafe(|| unsafe {
        let key = Zeroizing::new(read_byte_array(env, key_bytes));
        let pin = read_byte_array(env, pin_bytes);
        let sni = super::jni_raw::read_utf8_string(env, sni_bytes);
        let address = super::jni_raw::read_utf8_string(env, address_bytes);
        let Ok(key) = std::str::from_utf8(&key) else {
            return "invalid_identity".to_owned();
        };
        let Ok(pin) = std::str::from_utf8(&pin) else {
            return "invalid_identity".to_owned();
        };
        if fd < 0 {
            return "socket_unavailable".to_owned();
        }
        // The JVM keeps its PFD alive throughout this synchronous invocation.
        let Ok(owned) = BorrowedFd::borrow_raw(fd).try_clone_to_owned() else {
            return "socket_unavailable".to_owned();
        };
        let socket = std::net::TcpStream::from(owned);
        if socket.set_nonblocking(true).is_err() {
            return "socket_unavailable".to_owned();
        }
        let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        else {
            return "runtime_unavailable".to_owned();
        };
        runtime.block_on(async {
            let Ok(socket) = tokio::net::TcpStream::from_std(socket) else {
                return "socket_unavailable".to_owned();
            };
            match vela_masque::probe_warp_h2(socket, key, pin, &sni).await {
                Err(status) => status.to_owned(),
                Ok(tunnel) => match address.parse() {
                    Ok(local) => vela_tun::tcp_stack::probe_masque_dns(tunnel, local).await,
                    Err(_) => "connected dns=missing_address".to_owned(),
                },
            }
        })
    }))
    .unwrap_or_else(|_| "native_probe_failed".to_owned());
    unsafe { new_byte_array(env, result.as_bytes()) }
}
