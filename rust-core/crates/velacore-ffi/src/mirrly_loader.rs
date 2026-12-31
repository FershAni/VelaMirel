//! Dynamic C-ABI loader and RAII contract wrapper for immutable `libmirrlyengine.so`.
//! Eliminates JNA (`libjnidispatch.so`) overhead while enforcing `mirrly-binary-contract`.

use std::ffi::{CStr, CString, c_char, c_int, c_longlong, c_void};
use std::sync::OnceLock;

pub type ProtectSocketCb = unsafe extern "C" fn(c_int) -> c_int;
pub type LogCb = unsafe extern "C" fn(c_int, *const c_char, *mut c_void);

#[allow(dead_code)]
pub struct MirrlySymbols {
    pub set_protect_socket_cb: unsafe extern "C" fn(ProtectSocketCb),
    pub set_log_cb: unsafe extern "C" fn(LogCb, *mut c_void),
    pub set_runtime_worker_threads: Option<unsafe extern "C" fn(c_int) -> c_int>,
    pub start_proxy:
        unsafe extern "C" fn(*const c_char, c_int, *const c_char, *const c_char, c_int) -> c_int,
    pub start_socks5_proxy: unsafe extern "C" fn(*const c_char, c_int, c_int) -> c_int,
    pub get_mtproto_listen_port: unsafe extern "C" fn() -> c_int,
    pub get_socks5_listen_port: unsafe extern "C" fn() -> c_int,
    pub stop_mtproto_proxy: unsafe extern "C" fn() -> c_int,
    pub stop_socks5_proxy: unsafe extern "C" fn() -> c_int,
    pub reset_network_sockets: unsafe extern "C" fn(),
    pub soft_handover_reconnect: Option<unsafe extern "C" fn()>,
    pub suspend_network_sockets: unsafe extern "C" fn(),
    pub warmup_ws_pool: unsafe extern "C" fn(),
    pub on_screen_wakeup: unsafe extern "C" fn(),
    pub set_screen_state: unsafe extern "C" fn(c_int, c_int),
    pub set_pool_size: unsafe extern "C" fn(c_int) -> c_int,
    pub set_ipv6_only_network: unsafe extern "C" fn(c_int),
    pub set_network_profile: unsafe extern "C" fn(c_int),
    pub set_network_profile_json: Option<unsafe extern "C" fn(*const c_char) -> c_int>,
    pub set_network_generation: unsafe extern "C" fn(c_longlong),
    pub set_socket_buffer_sizes: unsafe extern "C" fn(c_int, c_int) -> c_int,
    pub set_cf_proxy_cache_dir: unsafe extern "C" fn(*const c_char),
    pub set_cf_proxy_config: unsafe extern "C" fn(c_int, *const c_char),
    pub set_flowseal_per_dc_enabled: unsafe extern "C" fn(c_int),
    pub set_tls_enabled: unsafe extern "C" fn(c_int),
    pub set_tls_record_padding_enabled: unsafe extern "C" fn(c_int),
    pub set_tls_client_hello_split_enabled: unsafe extern "C" fn(c_int),
    pub set_tls_split_all_domains_enabled: unsafe extern "C" fn(c_int),
    pub set_tls_fingerprint_profile: unsafe extern "C" fn(*const c_char) -> c_int,
    pub set_tls_split_options: unsafe extern "C" fn(*const c_char, c_int, c_int),
    pub set_ws_http_fallback_enabled: unsafe extern "C" fn(c_int),
    pub set_socks5_safe_media_handshake_enabled: unsafe extern "C" fn(c_int),
    pub set_media_cdn_stripe_enabled: unsafe extern "C" fn(c_int),
    pub set_socks5_optimistic: unsafe extern "C" fn(c_int),
    pub set_socks5_uplink_mode: unsafe extern "C" fn(c_int),
    pub set_tcp_mss: unsafe extern "C" fn(c_int),
    pub set_doh_mode: unsafe extern "C" fn(*const c_char),
    pub set_zombie_pool_max_age_secs: unsafe extern "C" fn(c_int),
    pub set_auto_pilot_enabled: unsafe extern "C" fn(c_int),
    pub set_battery_qos_level: unsafe extern "C" fn(c_int),
    pub set_device_power_telemetry:
        unsafe extern "C" fn(c_int, c_int, c_int, c_int, c_int),
    pub get_stats_json: unsafe extern "C" fn() -> *mut c_char,
    pub get_useful_rx_sli_json: Option<unsafe extern "C" fn() -> *mut c_char>,
    pub get_domain_balancer_status_json: Option<unsafe extern "C" fn() -> *mut c_char>,
    pub get_last_start_error: unsafe extern "C" fn() -> *mut c_char,
    pub probe_transport_health:
        Option<unsafe extern "C" fn(c_int, *const c_char, c_int) -> *mut c_char>,
    pub free_string: unsafe extern "C" fn(*mut c_char),
}

unsafe impl Send for MirrlySymbols {}
unsafe impl Sync for MirrlySymbols {}

static MIRRLY_TABLE: OnceLock<Result<MirrlySymbols, String>> = OnceLock::new();

#[cfg(unix)]
mod unix_dl {
    use std::ffi::{CStr, c_char, c_int, c_void};

    unsafe extern "C" {
        pub fn dlopen(filename: *const c_char, flags: c_int) -> *mut c_void;
        pub fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
        pub fn dlerror() -> *const c_char;
    }

    // Android Bionic LP32 defines RTLD_NOW = 0x0000 (0x0002 is RTLD_GLOBAL on LP32!).
    // LP64 Bionic and standard Unix define RTLD_NOW = 0x0002.
    #[cfg(all(target_os = "android", target_pointer_width = "32"))]
    pub const RTLD_NOW_LOCAL: c_int = 0x0000;
    #[cfg(not(all(target_os = "android", target_pointer_width = "32")))]
    pub const RTLD_NOW_LOCAL: c_int = 0x0002;

    pub unsafe fn resolve_sym<T: Copy>(handle: *mut c_void, name: &'static CStr) -> Result<T, String> {
        unsafe {
            let _ = dlerror();
            let ptr = dlsym(handle, name.as_ptr());
            if ptr.is_null() {
                let err_ptr = dlerror();
                let detail = if err_ptr.is_null() {
                    "null symbol".to_owned()
                } else {
                    CStr::from_ptr(err_ptr).to_string_lossy().into_owned()
                };
                return Err(format!("missing symbol {:?}: {}", name, detail));
            }
            Ok(std::mem::transmute_copy(&ptr))
        }
    }
}

pub fn load_mirrly(
    protect_cb: ProtectSocketCb,
    log_cb: LogCb,
) -> Result<&'static MirrlySymbols, &'static str> {
    let res = MIRRLY_TABLE.get_or_init(|| load_mirrly_inner(protect_cb, log_cb));
    match res {
        Ok(syms) => Ok(syms),
        Err(e) => Err(e.as_str()),
    }
}

pub fn cached_mirrly() -> Option<&'static MirrlySymbols> {
    MIRRLY_TABLE.get().and_then(|r| r.as_ref().ok())
}

#[cfg(unix)]
fn load_mirrly_inner(
    protect_cb: ProtectSocketCb,
    log_cb: LogCb,
) -> Result<MirrlySymbols, String> {
    use unix_dl::{RTLD_NOW_LOCAL, dlerror, dlopen, resolve_sym};
    unsafe {
        let _ = dlerror();
        let handle = dlopen(c"libmirrlyengine.so".as_ptr(), RTLD_NOW_LOCAL);
        if handle.is_null() {
            let err_ptr = dlerror();
            let detail = if err_ptr.is_null() {
                "dlopen returned null".to_owned()
            } else {
                CStr::from_ptr(err_ptr).to_string_lossy().into_owned()
            };
            return Err(format!("dlopen(libmirrlyengine.so) failed: {detail}"));
        }

        let syms = MirrlySymbols {
            set_protect_socket_cb: resolve_sym(handle, c"SetProtectSocketCallback")?,
            set_log_cb: resolve_sym(handle, c"SetLogCallback")?,
            set_runtime_worker_threads: resolve_sym(handle, c"SetRuntimeWorkerThreads").ok(),
            start_proxy: resolve_sym(handle, c"StartProxy")?,
            start_socks5_proxy: resolve_sym(handle, c"StartSocks5Proxy")?,
            get_mtproto_listen_port: resolve_sym(handle, c"GetMtprotoListenPort")?,
            get_socks5_listen_port: resolve_sym(handle, c"GetSocks5ListenPort")?,
            stop_mtproto_proxy: resolve_sym(handle, c"StopMtprotoProxy")?,
            stop_socks5_proxy: resolve_sym(handle, c"StopSocks5Proxy")?,
            reset_network_sockets: resolve_sym(handle, c"ResetNetworkSockets")?,
            soft_handover_reconnect: resolve_sym(handle, c"SoftHandoverReconnect").ok(),
            suspend_network_sockets: resolve_sym(handle, c"SuspendNetworkSockets")?,
            warmup_ws_pool: resolve_sym(handle, c"WarmupWsPool")?,
            on_screen_wakeup: resolve_sym(handle, c"OnScreenWakeup")?,
            set_screen_state: resolve_sym(handle, c"SetScreenState")?,
            set_pool_size: resolve_sym(handle, c"SetPoolSize")?,
            set_ipv6_only_network: resolve_sym(handle, c"SetIpv6OnlyNetwork")?,
            set_network_profile: resolve_sym(handle, c"SetNetworkProfile")?,
            set_network_profile_json: resolve_sym(handle, c"SetNetworkProfileJson").ok(),
            set_network_generation: resolve_sym(handle, c"SetNetworkGeneration")?,
            set_socket_buffer_sizes: resolve_sym(handle, c"SetSocketBufferSizes")?,
            set_cf_proxy_cache_dir: resolve_sym(handle, c"SetCfProxyCacheDir")?,
            set_cf_proxy_config: resolve_sym(handle, c"SetCfProxyConfig")?,
            set_flowseal_per_dc_enabled: resolve_sym(handle, c"SetFlowsealPerDcEnabled")?,
            set_tls_enabled: resolve_sym(handle, c"SetTlsEnabled")?,
            set_tls_record_padding_enabled: resolve_sym(handle, c"SetTlsRecordPaddingEnabled")?,
            set_tls_client_hello_split_enabled: resolve_sym(
                handle,
                c"SetTlsClientHelloSplitEnabled",
            )?,
            set_tls_split_all_domains_enabled: resolve_sym(
                handle,
                c"SetTlsSplitAllDomainsEnabled",
            )?,
            set_tls_fingerprint_profile: resolve_sym(handle, c"SetTlsFingerprintProfile")?,
            set_tls_split_options: resolve_sym(handle, c"SetTlsSplitOptions")?,
            set_ws_http_fallback_enabled: resolve_sym(handle, c"SetWsHttpFallbackEnabled")?,
            set_socks5_safe_media_handshake_enabled: resolve_sym(
                handle,
                c"SetSocks5SafeMediaHandshakeEnabled",
            )?,
            set_media_cdn_stripe_enabled: resolve_sym(handle, c"SetMediaCdnStripeEnabled")?,
            set_socks5_optimistic: resolve_sym(handle, c"SetSocks5Optimistic")?,
            set_socks5_uplink_mode: resolve_sym(handle, c"SetSocks5UplinkMode")?,
            set_tcp_mss: resolve_sym(handle, c"SetTcpMss")?,
            set_doh_mode: resolve_sym(handle, c"SetDohMode")?,
            set_zombie_pool_max_age_secs: resolve_sym(handle, c"SetZombiePoolMaxAgeSecs")?,
            set_auto_pilot_enabled: resolve_sym(handle, c"SetAutoPilotEnabled")?,
            set_battery_qos_level: resolve_sym(handle, c"SetBatteryQoSLevel")?,
            set_device_power_telemetry: resolve_sym(handle, c"SetDevicePowerTelemetry")?,
            get_stats_json: resolve_sym(handle, c"GetStatsJson")?,
            get_useful_rx_sli_json: resolve_sym(handle, c"GetUsefulRxSliJson").ok(),
            get_domain_balancer_status_json: resolve_sym(handle, c"GetDomainBalancerStatusJson").ok(),
            get_last_start_error: resolve_sym(handle, c"GetLastStartError")?,
            probe_transport_health: resolve_sym(handle, c"ProbeTransportHealth").ok(),
            free_string: resolve_sym(handle, c"FreeString")?,
        };

        // Immediately configure worker threads (before OnceCell runtime init, MBC-004),
        // socket protection, logging, and Single-Authority AutoPilot=0.
        if let Some(set_workers) = syms.set_runtime_worker_threads {
            let _ = set_workers(4);
        }
        (syms.set_protect_socket_cb)(protect_cb);
        (syms.set_log_cb)(log_cb, std::ptr::null_mut());
        (syms.set_auto_pilot_enabled)(0);
        Ok(syms)
    }
}

#[cfg(not(unix))]
fn load_mirrly_inner(
    _protect_cb: ProtectSocketCb,
    _log_cb: LogCb,
) -> Result<MirrlySymbols, String> {
    Err("libmirrlyengine.so dynamic loading is only active on Android/Unix targets".to_owned())
}

/// Converts a heap-allocated `char*` returned by `libmirrlyengine.so` into a Rust `String`
/// while guaranteeing `FreeString(ptr)` runs before returning (`mirrly-binary-contract` §3.2).
pub unsafe fn take_owned_mirrly_string(syms: &MirrlySymbols, ptr: *mut c_char) -> String {
    if ptr.is_null() {
        return String::new();
    }
    struct FreeGuard<'a> {
        syms: &'a MirrlySymbols,
        ptr: *mut c_char,
    }
    impl Drop for FreeGuard<'_> {
        fn drop(&mut self) {
            unsafe { (self.syms.free_string)(self.ptr) };
        }
    }
    let _guard = FreeGuard { syms, ptr };
    unsafe { CStr::from_ptr(ptr).to_string_lossy().into_owned() }
}

pub fn sanitize_c_string(input: &str) -> CString {
    let cleaned: Vec<u8> = input.bytes().filter(|&b| b != 0).collect();
    // Safety: all interior NUL bytes were stripped above.
    unsafe { CString::from_vec_unchecked(cleaned) }
}
