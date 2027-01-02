//! Panic-safe JNI boundary for `app.velamirel.client.core.VelaNative`.
//!
//! Exports strictly `JNI_OnLoad` and `Java_app_velamirel_client_core_VelaNative_*` methods.

mod jni_raw;
mod mirrly_loader;
#[cfg(target_os = "android")]
mod warp_h2_probe;

use std::ffi::{CStr, c_char, c_int, c_longlong, c_void};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, AtomicI8, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use jni_raw::{
    JNI_VERSION_1_6, JNIEnv, JavaVM, call_static_int_method, call_static_void_method,
    delete_local_ref, find_global_class, get_or_attach_daemon_env, get_static_method_id, jboolean,
    jbyteArray, jclass, jint, jlong, jmethodID, jvalue, new_byte_array, read_utf8_string,
};
use mirrly_loader::{
    cached_mirrly, load_mirrly, sanitize_c_string, take_owned_mirrly_string,
};

struct HostCallbacks {
    vm: *mut JavaVM,
    vela_native_class: jclass,
    on_protect_socket: jmethodID,
    on_native_log: jmethodID,
}

unsafe impl Send for HostCallbacks {}
unsafe impl Sync for HostCallbacks {}

static HOST_CBS: OnceLock<HostCallbacks> = OnceLock::new();
static DPI_CONTROLLER: OnceLock<vela_dpi::DpiProxyController> = OnceLock::new();
static TUN_CONTROLLER: OnceLock<vela_tun::TunEngineController> = OnceLock::new();
static AUTOPILOT_CONTROLLER: OnceLock<vela_autopilot::AutopilotController> = OnceLock::new();
static AUTOPILOT_WARP_FALLBACK: AtomicBool = AtomicBool::new(true);
static FORCE_HYBRID_YT_WARP: AtomicBool = AtomicBool::new(false);
static MIRRLY_CONFIG_MUTEX: Mutex<()> = Mutex::new(());
static MIRRLY_LAST_TLS_ENABLED: AtomicI8 = AtomicI8::new(-1);

fn dpi_controller() -> &'static vela_dpi::DpiProxyController {
    DPI_CONTROLLER.get_or_init(vela_dpi::DpiProxyController::new)
}

fn tun_controller() -> &'static vela_tun::TunEngineController {
    TUN_CONTROLLER.get_or_init(vela_tun::TunEngineController::new)
}

fn apply_cascade_to_engines(
    preset: vela_dpi::DpiProfilePreset,
    is_mobile: bool,
    cascade: &[vela_dpi::DpiStrategyGenome],
) -> bool {
    if vela_dpi::current_dpi_user_overrides().has_custom_dsl()
        || vela_dpi::validate_cascade_order(cascade).is_err()
    {
        return false;
    }
    let mut applied = false;
    if let Some(tun) = TUN_CONTROLLER.get() {
        if tun.apply_custom_dpi_cascade(preset, cascade.to_vec()).is_err() {
            return false;
        }
        applied = true;
    }
    if let Some(dpi) = DPI_CONTROLLER.get() {
        if dpi.apply_custom_cascade(preset, is_mobile, cascade.to_vec()).is_err() {
            return false;
        }
        applied = true;
    }
    applied
}

fn apply_diagnosis_to_tun(diag: vela_autopilot::NetworkDiagnosis) {
    if let Some(tun) = TUN_CONTROLLER.get() {
        match diag {
            vela_autopilot::NetworkDiagnosis::DpiBypassActive => {
                let _ = tun.set_hybrid_youtube_warp_failover(false);
            }
            vela_autopilot::NetworkDiagnosis::TspuHardBlock
            | vela_autopilot::NetworkDiagnosis::TspuThrottled16Kb
            | vela_autopilot::NetworkDiagnosis::RegionalWhitelist => {
                let allow_warp = AUTOPILOT_WARP_FALLBACK.load(Ordering::Acquire);
                let _ = tun.set_hybrid_youtube_warp_failover(allow_warp);
            }
            _ => {}
        }
    }
}

fn apply_youtube_proxy_to_tun(proxy: Option<std::net::Ipv4Addr>) {
    if let Some(tun) = TUN_CONTROLLER.get() {
        let _ = tun.set_verified_youtube_proxy_v4(proxy);
    }
}

fn autopilot_controller() -> &'static vela_autopilot::AutopilotController {
    AUTOPILOT_CONTROLLER.get_or_init(|| {
        let ctrl = vela_autopilot::AutopilotController::new().with_dpi_only_check(|| {
            TUN_CONTROLLER.get().is_some_and(vela_tun::TunEngineController::is_active_dpi_only)
        });
        ctrl.set_apply_callback(Arc::new(apply_cascade_to_engines));
        ctrl.set_diagnosis_callback(Arc::new(apply_diagnosis_to_tun));
        ctrl.set_youtube_proxy_callback(Arc::new(apply_youtube_proxy_to_tun));
        ctrl
    })
}

fn protect_dpi_socket_fd(fd: i32) -> bool {
    unsafe { protect_socket_trampoline(fd) != 0 }
}

/// Invoked by `libmirrlyengine.so` (and `vela-dpi`/`vela-dns`/`vela-awg` sockets) BEFORE `connect()`/`sendto()`.
pub unsafe extern "C" fn protect_socket_trampoline(fd: c_int) -> c_int {
    if fd < 0 {
        return 0;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let Some(cbs) = HOST_CBS.get() else {
            return 1; // Standalone host test without JVM
        };
        unsafe {
            let Some(env) = get_or_attach_daemon_env(cbs.vm) else {
                return 0;
            };
            let args = [jvalue { i: fd }];
            call_static_int_method(env, cbs.vela_native_class, cbs.on_protect_socket, &args)
                .unwrap_or(0)
        }
    }))
    .unwrap_or(0)
}

/// Invoked synchronously by `libmirrlyengine.so`; copies UTF-8 bytes and dispatches non-blocking log callback.
pub unsafe extern "C" fn log_trampoline(level: c_int, message: *const c_char, _user_data: *mut c_void) {
    if message.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| unsafe {
        let Some(cbs) = HOST_CBS.get() else {
            return;
        };
        let bytes = CStr::from_ptr(message).to_bytes();
        if bytes.is_empty() {
            return;
        }
        let Some(env) = get_or_attach_daemon_env(cbs.vm) else {
            return;
        };
        let arr = new_byte_array(env, bytes);
        if arr.is_null() {
            return;
        }
        let args = [jvalue { i: level }, jvalue { l: arr }];
        call_static_void_method(env, cbs.vela_native_class, cbs.on_native_log, &args);
        delete_local_ref(env, arr);
    }));
}

static DYNAMIC_JNI: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

#[cfg(any(target_os = "android", test))]
fn registration_mask(bridge: bool, probe: bool) -> u8 {
    u8::from(bridge) | (u8::from(probe) << 1)
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn JNI_OnLoad(vm: *mut JavaVM, _reserved: *mut c_void) -> jint {
    catch_unwind(AssertUnwindSafe(|| unsafe {
        if let Some(env) = get_or_attach_daemon_env(vm)
            && let Some(clazz) = find_global_class(env, c"app/velamirel/client/core/VelaNative".as_ptr())
            && let Some(on_protect) =
                get_static_method_id(env, clazz, c"onNativeProtectSocket".as_ptr(), c"(I)I".as_ptr())
            && let Some(on_log) =
                get_static_method_id(env, clazz, c"onNativeLog".as_ptr(), c"(I[B)V".as_ptr())
        {
            #[cfg(target_os = "android")]
            {
                let (bridge, probe) = warp_h2_probe::register(env, clazz);
                DYNAMIC_JNI.store(registration_mask(bridge, probe), std::sync::atomic::Ordering::Release);
            }
            let _ = HOST_CBS.set(HostCallbacks {
                vm,
                vela_native_class: clazz,
                on_protect_socket: on_protect,
                on_native_log: on_log,
            });
            vela_dpi::set_socket_protector(Some(protect_dpi_socket_fd));
            vela_awg::set_socket_protector(Some(protect_dpi_socket_fd));
            vela_dpi::sys::set_log_sink(Some(emit_host_log));
            vela_awg::set_log_sink(Some(emit_host_log));
        }
        JNI_VERSION_1_6
    }))
    .unwrap_or(JNI_VERSION_1_6)
}

/// Returns static engine info JSON (`version`, `virtualTunDnsV4`, `virtualTunDnsV6`, `warpSafeMss`) as UTF-8 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_app_velamirel_client_core_VelaNative_nativeGetCoreInfoUtf8(
    env: *mut JNIEnv,
    _clazz: jclass,
) -> jbyteArray {
    catch_unwind(AssertUnwindSafe(|| unsafe {
        let json = build_core_info_json();
        new_byte_array(env, json.as_bytes())
    }))
    .unwrap_or(std::ptr::null_mut())
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_app_velamirel_client_core_VelaNative_nativeStartDpiProxy(
    env: *mut JNIEnv,
    _clazz: jclass,
    host_utf8: jbyteArray,
    preferred_port: jint,
    preset_code: jint,
    is_mobile: jboolean,
) -> jint {
    catch_unwind(AssertUnwindSafe(|| unsafe {
        vela_dpi::set_socket_protector(Some(protect_dpi_socket_fd));
        let host = read_utf8_string(env, host_utf8);
        // A failed JNI array read yields "". Never turn an unreadable private path
        // into a default TCP listener, or allow the standalone no-JVM protection path.
        if preferred_port == 0 && host.is_empty() {
            return -1;
        }
        if host.trim().starts_with("unix:") && (preferred_port != 0 || HOST_CBS.get().is_none()) {
            return -1;
        }
        let port_u16 = preferred_port.clamp(0, 65535) as u16;
        let preset = vela_dpi::DpiProfilePreset::from_code(preset_code);
        match dpi_controller().start(&host, port_u16, preset, is_mobile != 0) {
            Ok(bound_port) => bound_port as jint,
            Err(_) => -1,
        }
    }))
    .unwrap_or(-2)
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_app_velamirel_client_core_VelaNative_nativeReloadDpiProxy(
    _env: *mut JNIEnv,
    _clazz: jclass,
    preset_code: jint,
    is_mobile: jboolean,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        let preset = vela_dpi::DpiProfilePreset::from_code(preset_code);
        dpi_controller().reload_config(preset, is_mobile != 0);
    }));
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_app_velamirel_client_core_VelaNative_nativeStopDpiProxy(
    _env: *mut JNIEnv,
    _clazz: jclass,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if let Some(ctrl) = DPI_CONTROLLER.get() {
            ctrl.stop();
        }
    }));
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_app_velamirel_client_core_VelaNative_nativeGetDpiTelemetryUtf8(
    env: *mut JNIEnv,
    _clazz: jclass,
) -> jbyteArray {
    catch_unwind(AssertUnwindSafe(|| unsafe {
        let json = dpi_controller().snapshot_telemetry_json();
        new_byte_array(env, json.as_bytes())
    }))
    .unwrap_or(std::ptr::null_mut())
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedDohFlags {
    doh_provider: String,
    dpi_only: bool,
    dual_stack: bool,
    game_dns_enabled: bool,
    warp_dns_preset: String,
    fallback_udp_ip: String,
    autopilot_warp_fallback: bool,
    force_hybrid_youtube_warp: bool,
    host_autolearn_enabled: bool,
}

fn parse_doh_provider_flags(raw_doh: &str) -> ParsedDohFlags {
    let clean_doh = raw_doh.trim().to_ascii_lowercase();
    let mut parts = clean_doh.split(';');
    let base_provider = parts.next().unwrap_or("").trim();
    let mut out = ParsedDohFlags {
        dpi_only: false,
        doh_provider: if base_provider.is_empty() {
            "auto".to_owned()
        } else {
            base_provider.to_owned()
        },
        dual_stack: false,
        game_dns_enabled: true,
        warp_dns_preset: "auto".to_owned(),
        fallback_udp_ip: "1.1.1.1".to_owned(),
        autopilot_warp_fallback: true,
        force_hybrid_youtube_warp: false,
        host_autolearn_enabled: true,
    };
    for raw_tok in parts {
        let tok = raw_tok.trim();
        if tok.is_empty() {
            continue;
        }
        match tok {
            "dual" => out.dual_stack = true,
            "game" => out.game_dns_enabled = true,
            "no_game" => out.game_dns_enabled = false,
            "no_ap_warp" => out.autopilot_warp_fallback = false,
            "yt_warp" => out.force_hybrid_youtube_warp = true,
            "no_host_cache" => out.host_autolearn_enabled = false,
            _ if tok.starts_with("session=") => out.dpi_only = tok == "session=dpi_only",
            _ if tok.starts_with("wdns=") => {
                let v = tok.trim_start_matches("wdns=").trim();
                if !v.is_empty() {
                    out.warp_dns_preset = v.to_owned();
                }
            }
            _ if tok.starts_with("fb=") => {
                let v = tok.trim_start_matches("fb=").trim();
                if !v.is_empty() {
                    out.fallback_udp_ip = v.to_owned();
                }
            }
            _ => {}
        }
    }
    out
}

unsafe fn build_tun_router_config(
    env: *mut JNIEnv,
    mtu: jint,
    dpi_preset_code: jint,
    is_mobile: jboolean,
    mirrly_socks5_port: jint,
    drop_quic_on_443: jboolean,
    ai_split_enabled: jboolean,
    ai_dot_sni_utf8: jbyteArray,
    verified_yt_proxy_v4_utf8: jbyteArray,
    youtube_eu_doh: jboolean,
    doh_provider_utf8: jbyteArray,
    custom_doh_url_utf8: jbyteArray,
) -> vela_tun::TunRouterConfig {
    let mobile_flag = is_mobile != 0;
    let raw_sni = unsafe { read_utf8_string(env, ai_dot_sni_utf8) };
    let ai_dot_sni = {
        let trimmed = raw_sni.trim();
        if trimmed.is_empty() {
            "d.webshiftvpn.ru".to_owned()
        } else {
            trimmed.to_owned()
        }
    };
    let yt_raw = unsafe { read_utf8_string(env, verified_yt_proxy_v4_utf8) };
    let verified_youtube_proxy_v4 = yt_raw.trim().parse::<std::net::Ipv4Addr>().ok();
    let raw_doh = unsafe { read_utf8_string(env, doh_provider_utf8) };
    let flags = parse_doh_provider_flags(&raw_doh);
    AUTOPILOT_WARP_FALLBACK.store(flags.autopilot_warp_fallback, Ordering::Release);
    FORCE_HYBRID_YT_WARP.store(flags.force_hybrid_youtube_warp, Ordering::Release);
    if let Some(tun) = TUN_CONTROLLER.get() {
        tun.set_allow_youtube_warp_failover(flags.autopilot_warp_fallback);
        tun.set_force_hybrid_youtube_warp(flags.force_hybrid_youtube_warp);
    }
    vela_dpi::set_host_strategy_cache_enabled(flags.host_autolearn_enabled);
    let custom_doh_url = unsafe { read_utf8_string(env, custom_doh_url_utf8) }.trim().to_owned();

    let mut dns_config = vela_dns::SmartDnsConfig {
        ai_split_enabled: ai_split_enabled != 0,
        ai_dot_sni,
        ai_dot_bootstrap_v4: Vec::new(),
        game_dns_enabled: flags.game_dns_enabled,
        warp_dns_preset: flags.warp_dns_preset,
        fallback_udp_ip: flags.fallback_udp_ip,
        doh_provider: flags.doh_provider,
        custom_doh_url,
        verified_youtube_proxy_v4,
        youtube_eu_doh_enabled: youtube_eu_doh != 0,
        suppress_aaaa_and_https_svcb: !flags.dual_stack,
        drop_quic_https_svcb: drop_quic_on_443 != 0,
        is_mobile: mobile_flag,
        ..vela_dns::SmartDnsConfig::default()
    };
    if dns_config.ai_dot_sni.eq_ignore_ascii_case("d.webshiftvpn.ru") {
        dns_config
            .ai_dot_bootstrap_v4
            .push(std::net::Ipv4Addr::new(31, 31, 207, 68));
    } else if dns_config.ai_dot_sni.eq_ignore_ascii_case("dns.malw.link") {
        dns_config.ai_dot_bootstrap_v4.extend([
            std::net::Ipv4Addr::new(164, 5, 224, 81),
            std::net::Ipv4Addr::new(179, 254, 166, 171),
        ]);
    } else if dns_config.ai_dot_sni.eq_ignore_ascii_case("xbox-dns.ru") {
        dns_config.ai_dot_bootstrap_v4.extend([
            std::net::Ipv4Addr::new(111, 88, 96, 50),
            std::net::Ipv4Addr::new(111, 88, 96, 51),
        ]);
    } else if dns_config.ai_dot_sni.eq_ignore_ascii_case("dns.comss.one") {
        dns_config.ai_dot_bootstrap_v4.extend([
            std::net::Ipv4Addr::new(91, 107, 124, 176),
            std::net::Ipv4Addr::new(45, 8, 146, 108),
        ]);
    }

    vela_tun::TunRouterConfig {
        mtu: mtu.clamp(1280, 9000) as usize,
        dpi_only: flags.dpi_only,
        dpi_preset: vela_dpi::DpiProfilePreset::from_code(dpi_preset_code),
        is_mobile: mobile_flag,
        mirrly_socks5_port: mirrly_socks5_port.clamp(0, 65535) as u16,
        drop_quic_on_443: drop_quic_on_443 != 0,
        dns_config,
    }
}

fn emit_host_log(level: c_int, msg: &str) {
    if let Ok(cstr) = std::ffi::CString::new(msg) {
        unsafe { log_trampoline(level, cstr.as_ptr(), std::ptr::null_mut()) };
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_app_velamirel_client_core_VelaNative_nativeStartTunEngine(
    env: *mut JNIEnv,
    _clazz: jclass,
    tun_fd: jint,
    mtu: jint,
    dpi_preset_code: jint,
    is_mobile: jboolean,
    mirrly_socks5_port: jint,
    drop_quic_on_443: jboolean,
    ai_split_enabled: jboolean,
    ai_dot_sni_utf8: jbyteArray,
    verified_yt_proxy_v4_utf8: jbyteArray,
    youtube_eu_doh: jboolean,
    doh_provider_utf8: jbyteArray,
    custom_doh_url_utf8: jbyteArray,
) -> jint {
    catch_unwind(AssertUnwindSafe(|| unsafe {
        vela_dpi::set_socket_protector(Some(protect_dpi_socket_fd));
        vela_awg::set_socket_protector(Some(protect_dpi_socket_fd));
        let cfg = build_tun_router_config(
            env,
            mtu,
            dpi_preset_code,
            is_mobile,
            mirrly_socks5_port,
            drop_quic_on_443,
            ai_split_enabled,
            ai_dot_sni_utf8,
            verified_yt_proxy_v4_utf8,
            youtube_eu_doh,
            doh_provider_utf8,
            custom_doh_url_utf8,
        );
        let provider_log = cfg.dns_config.doh_provider.clone();
        autopilot_controller().update_dns_config(cfg.dns_config.clone());
        let allow_warp = AUTOPILOT_WARP_FALLBACK.load(Ordering::Acquire);
        let force_yt_warp = FORCE_HYBRID_YT_WARP.load(Ordering::Acquire);
        match tun_controller().start_on_tun_fd(tun_fd, cfg) {
            Ok(()) => {
                tun_controller().set_allow_youtube_warp_failover(allow_warp);
                tun_controller().set_force_hybrid_youtube_warp(force_yt_warp);
                emit_host_log(0, &format!("vela-tun started (doh={provider_log})"));
                0
            }
            Err(e) => {
                emit_host_log(2, &format!("vela-tun start failed: {e}"));
                -1
            }
        }
    }))
    .unwrap_or(-2)
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_app_velamirel_client_core_VelaNative_nativeReloadTunEngine(
    env: *mut JNIEnv,
    _clazz: jclass,
    mtu: jint,
    dpi_preset_code: jint,
    is_mobile: jboolean,
    mirrly_socks5_port: jint,
    drop_quic_on_443: jboolean,
    ai_split_enabled: jboolean,
    ai_dot_sni_utf8: jbyteArray,
    verified_yt_proxy_v4_utf8: jbyteArray,
    youtube_eu_doh: jboolean,
    doh_provider_utf8: jbyteArray,
    custom_doh_url_utf8: jbyteArray,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| unsafe {
        let cfg = build_tun_router_config(
            env,
            mtu,
            dpi_preset_code,
            is_mobile,
            mirrly_socks5_port,
            drop_quic_on_443,
            ai_split_enabled,
            ai_dot_sni_utf8,
            verified_yt_proxy_v4_utf8,
            youtube_eu_doh,
            doh_provider_utf8,
            custom_doh_url_utf8,
        );
        autopilot_controller().update_dns_config(cfg.dns_config.clone());
        tun_controller().reload_config(cfg);
    }));
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_app_velamirel_client_core_VelaNative_nativeStopTunEngine(
    _env: *mut JNIEnv,
    _clazz: jclass,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if let Some(ctrl) = TUN_CONTROLLER.get() {
            ctrl.stop();
        }
    }));
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_app_velamirel_client_core_VelaNative_nativeGetTunTelemetryUtf8(
    env: *mut JNIEnv,
    _clazz: jclass,
) -> jbyteArray {
    catch_unwind(AssertUnwindSafe(|| unsafe {
        let json = tun_controller().snapshot_telemetry_json();
        new_byte_array(env, json.as_bytes())
    }))
    .unwrap_or(std::ptr::null_mut())
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_app_velamirel_client_core_VelaNative_nativeEnrollWarpAwgIdentityUtf8(
    env: *mut JNIEnv,
    _clazz: jclass,
    device_model_utf8: jbyteArray,
) -> jbyteArray {
    catch_unwind(AssertUnwindSafe(|| unsafe {
        vela_awg::set_socket_protector(Some(protect_dpi_socket_fd));
        let model = read_utf8_string(env, device_model_utf8);
        let json = match vela_awg::enroll_warp_account_blocking(&model) {
            Ok(id) => id.to_json_string(),
            Err(err) => {
                emit_host_log(2, &format!("awg enroll error: {err}"));
                let escaped = escape_json_str(&err);
                format!("{{\"ok\":false,\"error\":\"{escaped}\"}}")
            }
        };
        new_byte_array(env, json.as_bytes())
    }))
    .unwrap_or(std::ptr::null_mut())
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_app_velamirel_client_core_VelaNative_nativeConfigureTunWarpJson(
    env: *mut JNIEnv,
    _clazz: jclass,
    config_json_utf8: jbyteArray,
) -> jint {
    catch_unwind(AssertUnwindSafe(|| unsafe {
        vela_awg::set_socket_protector(Some(protect_dpi_socket_fd));
        let json = read_utf8_string(env, config_json_utf8);
        apply_tun_warp_json(&json)
    }))
    .unwrap_or(-2)
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_app_velamirel_client_core_VelaNative_nativeFireWarpStunPreburst(
    env: *mut JNIEnv,
    _clazz: jclass,
    endpoint_utf8: jbyteArray,
    seed: jlong,
) -> jint {
    catch_unwind(AssertUnwindSafe(|| unsafe {
        vela_awg::set_socket_protector(Some(protect_dpi_socket_fd));
        let ep_str = read_utf8_string(env, endpoint_utf8);
        let Ok(ep) = ep_str.trim().parse::<std::net::SocketAddr>() else {
            return -1;
        };
        let u_seed = seed as u64;
        let count = 6 + ((u_seed % 4) as u8);
        let ttl = 3 + (((u_seed >> 4) & 1) as u8);
        match vela_awg::fire_standalone_stun_preburst(ep, count, ttl, u_seed) {
            Ok(sent) => sent as jint,
            Err(_) => -1,
        }
    }))
    .unwrap_or(-2)
}

fn parse_domain_list(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    for tok in raw.split([',', ';', '\n', '\r', ' ', '\t']) {
        let mut s = tok.trim().to_ascii_lowercase();
        if let Some(stripped) = s.strip_prefix("https://").or_else(|| s.strip_prefix("http://")) {
            s = stripped.to_owned();
        }
        if let Some((host, _)) = s.split_once('/') {
            s = host.to_owned();
        }
        if !s.starts_with('[')
            && let Some((host, _)) = s.rsplit_once(':')
        {
            s = host.to_owned();
        }
        while let Some(stripped) = s.strip_prefix("*.") {
            s = stripped.to_owned();
        }
        let clean = s.trim_matches('.').to_owned();
        if !clean.is_empty()
            && clean.contains('.')
            && clean.len() <= 253
            && !out.contains(&clean)
        {
            out.push(clean);
            if out.len() >= 256 {
                break;
            }
        }
    }
    out
}

fn build_awg_config_from_json(
    json: &str,
    network_key: String,
    screen_on: bool,
) -> Option<vela_awg::AwgTunnelConfig> {
    let priv_b64 = json_str(json, "privateKey")?;
    let local_private_key = vela_awg::decode_b64_key32(&priv_b64).ok()?;
    let peer_b64 = json_str(json, "peerPublicKey")
        .unwrap_or_else(|| "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=".to_owned());
    let peer_public_key = vela_awg::decode_b64_key32(&peer_b64).ok()?;
    let preshared_key = json_str(json, "presharedKey")
        .filter(|s| !s.trim().is_empty())
        .and_then(|s| vela_awg::decode_b64_key32(&s).ok())
        .unwrap_or([0u8; 32]);
    let warp_reserved = json_str(json, "clientId")
        .and_then(|cid| vela_awg::parse_client_id_reserved(&cid))
        .unwrap_or([0u8; 3]);
    let address_v4 = json_str(json, "addressV4")
        .and_then(|s| s.split('/').next()?.trim().parse::<std::net::Ipv4Addr>().ok())
        .unwrap_or(std::net::Ipv4Addr::new(172, 16, 0, 2));
    let address_v6 = json_str(json, "addressV6")
        .and_then(|s| s.split('/').next()?.trim().parse::<std::net::Ipv6Addr>().ok());

    let is_cf_anycast = json_bool(json, "isCloudflareAnycast").unwrap_or(true);
    let strict_custom_endpoint = json_bool(json, "strictCustomEndpoint").unwrap_or(false);
    let mut endpoints = Vec::new();
    let custom_ep = json_str(json, "customEndpoint").unwrap_or_default();
    // Only the built-in automatic pool is represented by an empty list.
    // Preserve the explicit order even when the pinned address is also first in that pool.
    let automatic = is_cf_anycast && !strict_custom_endpoint && custom_ep.trim().is_empty();
    if !automatic {
        let ep_trimmed = custom_ep.trim();
        let resolved: Vec<std::net::SocketAddr> = if let Ok(parsed_ep) = ep_trimmed.parse::<std::net::SocketAddr>() {
            vec![parsed_ep]
        } else if !ep_trimmed.is_empty() && ep_trimmed.contains(':') {
            use std::net::ToSocketAddrs;
            match ep_trimmed.to_socket_addrs() {
                Ok(iter) => {
                    let mut v4 = Vec::new();
                    let mut v6 = Vec::new();
                    for addr in iter {
                        if addr.is_ipv4() {
                            v4.push(addr);
                        } else {
                            v6.push(addr);
                        }
                    }
                    v4.extend(v6);
                    v4
                }
                Err(_) => Vec::new(),
            }
        } else {
            Vec::new()
        };
        for parsed_ep in resolved {
            let is_masque_or_dead_cf_port = is_cf_anycast
                && !strict_custom_endpoint
                && (matches!(parsed_ep.port(), 443 | 1701 | 2408 | 8095 | 8443)
                    || matches!(
                        parsed_ep.ip(),
                        std::net::IpAddr::V4(ip4)
                            if ip4.octets()[0] == 162
                                && ip4.octets()[1] == 159
                                && ip4.octets()[2] == 198
                    ));
            if !is_masque_or_dead_cf_port && !endpoints.contains(&parsed_ep) {
                endpoints.push(parsed_ep);
            }
        }
    }
    // Preserve all explicit DNS answers before appending deduplicated fallbacks.
    let multiple_profile_endpoints = endpoints.len() > 1;
    if !automatic && is_cf_anycast && !strict_custom_endpoint {
        for ep in vela_awg::AwgTunnelConfig::default_ru_endpoints() {
            if !endpoints.contains(&ep) {
                endpoints.push(ep);
            }
        }
    }
    if !automatic && endpoints.is_empty() {
        return None;
    }

    let mut custom_i_packets = Vec::new();
    for key in ["customI1", "customI2", "customI3", "customI4", "customI5"] {
        if let Some(raw_spec) = json_str(json, key) {
            let spec = raw_spec.trim().to_owned();
            if !spec.is_empty() {
                custom_i_packets.push(spec);
            }
        }
    }

    let jc = json_int(json, "jc").unwrap_or(0).clamp(0, 12) as u8;
    let jmin = json_int(json, "jmin").unwrap_or(0).clamp(0, 1024) as u16;
    let jmax = json_int(json, "jmax").unwrap_or(0).clamp(0, 1024) as u16;
    let disable_junk = json_bool(json, "disableJunk").unwrap_or(false);
    let i1_key = json_str(json, "awgI1Preset").unwrap_or_else(|| "auto".to_owned());
    let disable_i1_decoy =
        json_bool(json, "disableI1Decoy").unwrap_or(false) || i1_key.eq_ignore_ascii_case("off");
    let i1_preset = if disable_i1_decoy {
        vela_awg::AwgI1Preset::Off
    } else {
        vela_awg::AwgI1Preset::from_key(&i1_key)
    };

    let h1 = json_int(json, "h1").unwrap_or(1).clamp(1, u32::MAX as i64) as u32;
    let h2 = json_int(json, "h2").unwrap_or(2).clamp(1, u32::MAX as i64) as u32;
    let h3 = json_int(json, "h3").unwrap_or(3).clamp(1, u32::MAX as i64) as u32;
    let h4 = json_int(json, "h4").unwrap_or(4).clamp(1, u32::MAX as i64) as u32;
    let h1_max = json_int(json, "h1Max")
        .unwrap_or(h1 as i64)
        .clamp(h1 as i64, u32::MAX as i64) as u32;
    let h2_max = json_int(json, "h2Max")
        .unwrap_or(h2 as i64)
        .clamp(h2 as i64, u32::MAX as i64) as u32;
    let h3_max = json_int(json, "h3Max")
        .unwrap_or(h3 as i64)
        .clamp(h3 as i64, u32::MAX as i64) as u32;
    let h4_max = json_int(json, "h4Max")
        .unwrap_or(h4 as i64)
        .clamp(h4 as i64, u32::MAX as i64) as u32;
    let dns_v4 = json_str(json, "customDnsV4")
        .and_then(|s| s.split('/').next()?.trim().parse::<std::net::Ipv4Addr>().ok())
        .filter(|ip| {
            !ip.is_unspecified()
                && !ip.is_loopback()
                && !ip.is_multicast()
                && !ip.is_broadcast()
                && !ip.is_link_local()
                && *ip != vela_dns::VIRTUAL_TUN_DNS_V4
        });

    Some(vela_awg::AwgTunnelConfig {
        endpoints,
        local_private_key,
        peer_public_key,
        preshared_key,
        warp_reserved,
        address_v4,
        address_v6,
        network_key,
        is_cloudflare_anycast: is_cf_anycast,
        allow_endpoint_fallback: is_cf_anycast && !strict_custom_endpoint,
        multiple_profile_endpoints,
        s1: json_int(json, "s1").unwrap_or(0).clamp(0, 512) as u16,
        s2: json_int(json, "s2").unwrap_or(0).clamp(0, 512) as u16,
        s3: json_int(json, "s3").unwrap_or(0).clamp(0, 512) as u16,
        s4: json_int(json, "s4").unwrap_or(0).clamp(0, 512) as u16,
        jc,
        jmin,
        jmax,
        h1,
        h1_max,
        h2,
        h2_max,
        h3,
        h3_max,
        h4,
        h4_max,
        dns_v4,
        screen_on,
        i1_preset,
        custom_i_packets,
        disable_i1_decoy,
        disable_junk,
    })
}

fn awg_probe_success(ep: std::net::SocketAddr, rtt_ms: u32, timings: Option<(u32, u32)>) -> String {
    // Preserve the handshake-only result for callers outside personal calibration.
    let evidence = timings
        .map(|(http, dns)| format!(r#","httpMs":{http},"dnsMs":{dns}"#))
        .unwrap_or_default();
    format!(r#"{{"ok":true,"endpoint":"{ep}","rttMs":{rtt_ms}{evidence},"error":""}}"#)
}

fn is_personal_probe_target(json: &str) -> bool {
    json_bool(json, "strictCustomEndpoint") == Some(true)
        && json_bool(json, "isCloudflareAnycast") == Some(true)
        && json_str(json, "customEndpoint")
            .is_some_and(|ep| vela_awg::VERIFIED_RU_WARP_ENDPOINTS.contains(&ep.as_str()))
}

fn probe_awg_handshake_json(json: &str, timeout_ms: u64, probe_mode: jint) -> String {
    // Validate before the general config builder can resolve a hostname or append fallbacks.
    if probe_mode != 0 && (probe_mode != 1 || !is_personal_probe_target(json)) {
        return r#"{"ok":false,"endpoint":"","rttMs":0,"error":"invalid_awg_probe"}"#.to_owned();
    }
    let network_key = json_str(json, "networkKey").unwrap_or_else(|| "probe".to_owned());
    let Some(cfg) = build_awg_config_from_json(json, network_key, true) else {
        return r#"{"ok":false,"endpoint":"","rttMs":0,"error":"invalid_awg_cfg"}"#.to_owned();
    };
    let timeout = std::time::Duration::from_millis(timeout_ms);
    let res = if probe_mode == 1 {
        vela_awg::tunnel::probe_awg_personal_blocking(&cfg, timeout)
            .map(|(ep, rtt, http, dns)| (ep, rtt, Some((http, dns))))
    } else {
        vela_awg::probe_awg_handshake_blocking(&cfg, timeout).map(|(ep, rtt)| (ep, rtt, None))
    };
    match res {
        Ok((ep, rtt_ms, timings)) => awg_probe_success(ep, rtt_ms, timings),
        Err(err) => format!(
            r#"{{"ok":false,"endpoint":"","rttMs":0,"error":"{}"}}"#,
            escape_json_str(&err)
        ),
    }
}

// A handover carries the permission to prefer a built-in endpoint for the new
// link. It never replaces the saved tunnel configuration or its fallback pool.
fn personal_warp_hint(json: &str, mode: vela_tun::TunWarpMode) -> String {
    if mode != vela_tun::TunWarpMode::FullTunnel {
        return String::new();
    }
    let hint = json_str(json, "personalWarpHint").unwrap_or_default();
    if !hint.is_empty()
        && json_bool(json, "isCloudflareAnycast") == Some(true)
        && !json_bool(json, "strictCustomEndpoint").unwrap_or(false)
        && json_str(json, "customEndpoint").is_none_or(|ep| ep.trim().is_empty())
    {
        hint
    } else {
        String::new()
    }
}

fn apply_tun_warp_json(json: &str) -> jint {
    if json_bool(json, "clearDnsCacheOnly").unwrap_or(false) {
        if let Some(tun) = TUN_CONTROLLER.get() {
            tun.clear_dns_cache();
        }
        return 0;
    }
    if json_bool(json, "clearAwgEndpointHistoryOnly").unwrap_or(false) {
        vela_awg::clear_endpoint_history();
        return 0;
    }
    if json_bool(json, "bypassDomainsOnly").unwrap_or(false) {
        let bypass_domains = parse_domain_list(&json_str(json, "customBypassDomains").unwrap_or_default());
        tun_controller().set_custom_bypass_domains(bypass_domains);
        return 0;
    }
    if json_bool(json, "dpiOverridesOnly").unwrap_or(false) {
        let raw_method = json_str(json, "dpiMethod").unwrap_or_else(|| "auto".to_owned());
        let mut method_parts = raw_method.split(';');
        let base_method = method_parts.next().unwrap_or("auto").trim();
        let clean_method = if base_method.is_empty() {
            "auto".to_owned()
        } else {
            base_method.to_owned()
        };
        let mut host_cache_override: Option<bool> = None;
        for flag in method_parts {
            match flag.trim().to_ascii_lowercase().as_str() {
                "no_host_cache" => host_cache_override = Some(false),
                "host_cache" => host_cache_override = Some(true),
                _ => {}
            }
        }
        if let Some(enabled) = host_cache_override {
            vela_dpi::set_host_strategy_cache_enabled(enabled);
        }
        let ov = vela_dpi::DpiUserOverrides {
            method: clean_method,
            tls_rec_enabled: json_bool(json, "dpiTlsRec").unwrap_or(true),
            anti_16kb_enabled: json_bool(json, "dpiAnti16kb").unwrap_or(false),
            drop_sack_enabled: json_bool(json, "dpiDropSack").unwrap_or(false),
            custom_args: json_str(json, "dpiCustomArgs").unwrap_or_default(),
        };
        if ov != vela_dpi::current_dpi_user_overrides() || host_cache_override.is_some() {
            emit_host_log(
                0,
                &format!(
                    "vela-dpi overrides: method={} tlsRec={} anti16kb={} dropSack={} customArgs={} hostCache={:?}",
                    ov.method,
                    ov.tls_rec_enabled,
                    ov.anti_16kb_enabled,
                    ov.drop_sack_enabled,
                    ov.custom_args,
                    host_cache_override
                ),
            );
            vela_dpi::set_dpi_user_overrides(ov);
            tun_controller().reapply_dpi_config();
            dpi_controller().reapply_dpi_config();
        }
        return 0;
    }

    let network_key = json_str(json, "networkKey").unwrap_or_else(|| "default".to_owned());
    let screen_on = json_bool(json, "screenOn").unwrap_or(true);

    if json_bool(json, "directUdpResetOnly").unwrap_or(false) {
        tun_controller().reset_direct_udp();
        return 0;
    }
    if json_bool(json, "clockChanged").unwrap_or(false) {
        tun_controller().notify_warp_control(vela_awg::AwgControlEvent::ClockChanged);
        return 0;
    }
    if json_bool(json, "screenStateOnly").unwrap_or(false) {
        tun_controller().notify_warp_control(vela_awg::AwgControlEvent::ScreenState { screen_on });
        return 0;
    }
    let mode_code = json_int(json, "mode").unwrap_or(0) as i32;
    let mode = vela_tun::TunWarpMode::from_code(mode_code);
    if json_bool(json, "handoverOnly").unwrap_or(false) {
        vela_awg::set_personal_warp_hint(&network_key, &personal_warp_hint(json, mode));
        tun_controller().notify_warp_control(vela_awg::AwgControlEvent::Handover { network_key });
        tun_controller().notify_warp_control(vela_awg::AwgControlEvent::ScreenState { screen_on });
        return 0;
    }

    let custom_domains = parse_domain_list(&json_str(json, "customSplitDomains").unwrap_or_default());

    if json.contains("\"customBypassDomains\"") {
        let bypass_domains = parse_domain_list(&json_str(json, "customBypassDomains").unwrap_or_default());
        tun_controller().set_custom_bypass_domains(bypass_domains);
    }

    if mode == vela_tun::TunWarpMode::Disabled {
        vela_awg::set_personal_warp_hint(&network_key, "");
        tun_controller().configure_warp(mode, None, custom_domains);
        return 0;
    }

    let Some(cfg) = build_awg_config_from_json(json, network_key, screen_on) else {
        return -1;
    };
    let s1 = cfg.s1;
    let s2 = cfg.s2;
    let s3 = cfg.s3;
    let s4 = cfg.s4;
    let jc = cfg.jc;
    let jmin = cfg.jmin;
    let jmax = cfg.jmax;
    let disable_junk = cfg.disable_junk;
    let custom_i_count = cfg.custom_i_packets.len();
    let strict_ep = json_bool(json, "strictCustomEndpoint").unwrap_or(false);
    let i1_key = json_str(json, "awgI1Preset").unwrap_or_else(|| "auto".to_owned());

    vela_awg::set_personal_warp_hint(&cfg.network_key, &personal_warp_hint(json, mode));
    tun_controller().configure_warp(mode, Some(cfg), custom_domains);
    emit_host_log(
        0,
        &format!(
            "vela-awg configured mode={} s={}/{}/{}/{} jc={} jmin={} jmax={} i1={} customI={} strictEp={} disableJunk={}",
            mode.as_str(),
            s1,
            s2,
            s3,
            s4,
            jc,
            jmin,
            jmax,
            i1_key,
            custom_i_count,
            strict_ep,
            disable_junk
        ),
    );
    0
}

fn escape_json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write;
                let _ = write!(&mut out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

fn inspect_dpi_strategy_json(args: &str) -> String {
    if args.len() > 4096 {
        return r#"{"groups":0,"accepted":[],"effective":[],"inactive":[],"httpReplacements":[],"warnings":[],"error":"strategy input is too long"}"#.into();
    }
    let result = vela_dpi::inspect_byedpi_strategy(args);
    let quoted = |value: &str| format!("\"{}\"", escape_json_str(value));
    let list = |values: &[String]| {
        let items: Vec<_> = values.iter().map(|value| quoted(value)).collect();
        format!("[{}]", items.join(","))
    };
    let effective = result.effective.iter().map(|group| list(group)).collect::<Vec<_>>().join(",");
    let http_replacements = result
        .http_replacements
        .iter()
        .map(|entry| {
            let removed: Vec<_> = entry.removed.iter().map(|flag| quoted(flag)).collect();
            format!(
                "{{\"group\":{},\"option\":{},\"removed\":[{}]}}",
                entry.group,
                quoted(&entry.option),
                removed.join(","),
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    format!(
        "{{\"groups\":{},\"accepted\":{},\"effective\":[{}],\"inactive\":{},\"httpReplacements\":[{}],\"warnings\":{},\"error\":{}}}",
        result.groups,
        list(&result.accepted),
        effective,
        list(&result.inactive),
        http_replacements,
        list(&result.warnings),
        result.error.as_deref().map_or_else(|| "null".into(), quoted),
    )
}

fn normalize_mirrly_doh_mode(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "off" | "system" | "system_only" => "system_only",
        "yandex" => "yandex",
        "adguard" => "adguard",
        "cloudflare" | "cloudflare_clean" => "cloudflare_clean",
        "comss" => "comss",
        _ => "auto",
    }
}

fn decode_json_string_at(bytes: &str) -> Option<(String, usize)> {
    let inner = bytes.strip_prefix('"')?;
    let mut out = String::new();
    let mut chars = inner.char_indices();
    while let Some((idx, c)) = chars.next() {
        if c == '\\' {
            let (_, esc) = chars.next()?;
            match esc {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                '/' => out.push('/'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                'b' => out.push('\u{0008}'),
                'f' => out.push('\u{000c}'),
                'u' => {
                    let mut hex = String::with_capacity(4);
                    for _ in 0..4 {
                        let (_, h) = chars.next()?;
                        hex.push(h);
                    }
                    let code = u32::from_str_radix(&hex, 16).ok()?;
                    out.push(char::from_u32(code)?);
                }
                other => out.push(other),
            }
        } else if c == '"' {
            return Some((out, 1 + idx + 1));
        } else {
            out.push(c);
        }
    }
    None
}

fn find_json_value_start<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let mut rest = json;
    let mut depth = 0usize;
    loop {
        let trimmed = rest.trim_start();
        let ch = trimmed.chars().next()?;
        match ch {
            '{' => {
                depth += 1;
                rest = &trimmed[1..];
            }
            '}' => {
                depth = depth.saturating_sub(1);
                rest = &trimmed[1..];
            }
            '"' => {
                let (parsed, consumed) = decode_json_string_at(trimmed)?;
                let after = trimmed[consumed..].trim_start();
                if depth == 1
                    && parsed == key
                    && let Some(after_colon) = after.strip_prefix(':')
                {
                    return Some(after_colon.trim_start());
                }
                rest = after;
            }
            _ => {
                let adv = ch.len_utf8();
                rest = &trimmed[adv..];
            }
        }
    }
}

fn json_str(json: &str, key: &str) -> Option<String> {
    let v = find_json_value_start(json, key)?;
    decode_json_string_at(v).map(|(s, _)| s)
}

fn json_int(json: &str, key: &str) -> Option<i64> {
    let rest = find_json_value_start(json, key)?;
    let token_end = rest
        .find(|c: char| !c.is_ascii_digit() && c != '-')
        .unwrap_or(rest.len());
    if token_end == 0 {
        return None;
    }
    rest[..token_end].parse::<i64>().ok()
}

fn json_bool(json: &str, key: &str) -> Option<bool> {
    let rest = find_json_value_start(json, key)?;
    if let Some(after) = rest.strip_prefix("true")
        && after
            .chars()
            .next()
            .is_none_or(|c| matches!(c, ',' | '}' | ']' | ' ' | '\t' | '\r' | '\n'))
    {
        Some(true)
    } else if let Some(after) = rest.strip_prefix("false")
        && after
            .chars()
            .next()
            .is_none_or(|c| matches!(c, ',' | '}' | ']' | ' ' | '\t' | '\r' | '\n'))
    {
        Some(false)
    } else {
        None
    }
}

/// Pure helper usable in host Rust tests and JNI.
pub fn build_core_info_json() -> String {
    let probe_decoy = vela_proto::build_low_entropy_stun_decoy(1, 96);
    let default_phase = vela_awg::select_warp_phase(0, false, 1);
    let phase_name = match default_phase {
        vela_awg::WarpCascadePhase::Phase0Standard => "h3_standard",
        vela_awg::WarpCascadePhase::Phase1FreshSocketStunBurst { .. } => "stun_burst",
        vela_awg::WarpCascadePhase::Phase2Http2TcpFallback => "h2_tcp",
    };
    format!(
        "{{\"engine\":\"velacore\",\"version\":\"{}\",\"virtualTunDnsV4\":\"{}\",\"virtualTunDnsV6\":\"{}\",\"warpSafeMss\":{},\"handshakeCapBytes\":{},\"rescueCapMs\":{},\"stunDecoySampleBytes\":{},\"initialWarpPhase\":\"{}\",\"dynamicJniMask\":{}}}",
        env!("CARGO_PKG_VERSION"),
        vela_dns::VIRTUAL_TUN_DNS_V4,
        vela_dns::VIRTUAL_TUN_DNS_V6,
        vela_tun::WARP_SAFE_TCP_MSS,
        vela_dpi::HANDSHAKE_INSPECT_BYTE_CAP,
        vela_autopilot::TOTAL_RESCUE_HARD_CAP_MS,
        probe_decoy.len(),
        phase_name,
        DYNAMIC_JNI.load(std::sync::atomic::Ordering::Acquire),
    )
}

fn push_mirrly_network_profile(
    syms: &mirrly_loader::MirrlySymbols,
    is_mobile: bool,
    screen_on: bool,
    power_save: bool,
    generation: jlong,
) {
    unsafe {
        (syms.set_network_profile)(if is_mobile { 1 } else { 0 });
        if let Some(set_json) = syms.set_network_profile_json {
            let transport = if is_mobile { "CELLULAR" } else { "WIFI" };
            let keep_alive_secs = if is_mobile { 25 } else { 45 };
            let payload = format!(
                "{{\"generation\":{},\"validated\":true,\"suspended\":false,\"metered\":{},\"transport\":\"{}\",\"cellular\":{},\"wifi\":{},\"screen_on\":{},\"power_save_mode\":{},\"websocket_keep_alive_seconds\":{}}}",
                generation.max(1),
                is_mobile,
                transport,
                is_mobile,
                !is_mobile,
                screen_on,
                power_save,
                keep_alive_secs,
            );
            let c_json = sanitize_c_string(&payload);
            let _ = set_json(c_json.as_ptr());
        }
    }
}

/// Applies full `mirrly-binary-contract` session configuration to `libmirrlyengine.so`
/// (HTTP:80 default or TLS:443 with Multi-Split & Flowseal Per-DC, foreground-safe QoS, and 25s/75s CGNAT pool).
#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_app_velamirel_client_core_VelaNative_nativeConfigureMirrlyTransport(
    env: *mut JNIEnv,
    _clazz: jclass,
    cache_dir_utf8: jbyteArray,
    doh_mode_utf8: jbyteArray,
    cf_domain_utf8: jbyteArray,
    disable_secure_http80: jboolean,
    tls_padding: jboolean,
    tls_split: jboolean,
    is_mobile: jboolean,
    ipv6_only: jboolean,
    screen_on: jboolean,
    power_save_mode: jboolean,
    pool_size: jint,
    buffer_kb: jint,
    network_generation: jlong,
) -> jint {
    catch_unwind(AssertUnwindSafe(|| unsafe {
        let Ok(syms) = load_mirrly(protect_socket_trampoline, log_trampoline) else {
            return -101;
        };
        let cache_dir = sanitize_c_string(&read_utf8_string(env, cache_dir_utf8));
        let doh_mode = sanitize_c_string(normalize_mirrly_doh_mode(&read_utf8_string(env, doh_mode_utf8)));
        let cf_domain_str = read_utf8_string(env, cf_domain_utf8);
        let cf_raw = cf_domain_str.trim();
        let cf_disabled = cf_raw == "__off__";
        let cf_domain = sanitize_c_string(if cf_disabled { "" } else { cf_raw });

        let tls_enabled = if disable_secure_http80 != 0 { 0 } else { 1 };
        let split_enabled = if tls_split != 0 { 1 } else { 0 };
        let pad_enabled = if tls_padding != 0 { 1 } else { 0 };
        let mobile_flag = is_mobile != 0;
        let screen_flag = screen_on != 0;
        let ps_flag = power_save_mode != 0;

        let clamped_pool = pool_size.clamp(1, 32);
        let buf_bytes = if buffer_kb <= 0 {
            0
        } else {
            (buffer_kb as i64 * 1024).clamp(32 * 1024, 2 * 1024 * 1024) as c_int
        };
        let qos = vela_autopilot::resolve_host_battery_qos_level(screen_flag, ps_flag);
        let zombie_secs = vela_autopilot::resolve_zombie_pool_max_age_secs(mobile_flag);
        let split_mode = if split_enabled != 0 {
            c"multisplit"
        } else {
            c"sni_mid"
        };

        let _cfg_guard = MIRRLY_CONFIG_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        (syms.set_auto_pilot_enabled)(0);
        (syms.set_cf_proxy_cache_dir)(cache_dir.as_ptr());
        (syms.set_doh_mode)(doh_mode.as_ptr());
        (syms.set_screen_state)(if screen_flag { 1 } else { 0 }, if ps_flag { 1 } else { 0 });
        (syms.set_battery_qos_level)(qos);
        push_mirrly_network_profile(syms, mobile_flag, screen_flag, ps_flag, network_generation);
        (syms.set_ipv6_only_network)(if ipv6_only != 0 { 1 } else { 0 });
        (syms.set_network_generation)(network_generation as c_longlong);
        (syms.set_zombie_pool_max_age_secs)(zombie_secs);
        (syms.set_tcp_mss)(0);
        let _ = (syms.set_pool_size)(clamped_pool);
        let _ = (syms.set_socket_buffer_sizes)(buf_bytes, buf_bytes);

        (syms.set_cf_proxy_config)(if cf_disabled { 0 } else { 1 }, cf_domain.as_ptr());
        (syms.set_flowseal_per_dc_enabled)(1);
        if MIRRLY_LAST_TLS_ENABLED.swap(tls_enabled as i8, Ordering::AcqRel) != tls_enabled as i8 {
            (syms.set_tls_enabled)(tls_enabled);
        }
        (syms.set_ws_http_fallback_enabled)(tls_enabled);
        (syms.set_tls_record_padding_enabled)(pad_enabled);
        (syms.set_tls_client_hello_split_enabled)(split_enabled);
        (syms.set_tls_split_all_domains_enabled)(split_enabled);
        (syms.set_tls_split_options)(
            split_mode.as_ptr(),
            if split_enabled != 0 { 10 } else { 0 },
            split_enabled,
        );
        let _ = (syms.set_tls_fingerprint_profile)(c"chrome".as_ptr());
        (syms.set_socks5_safe_media_handshake_enabled)(1);
        (syms.set_media_cdn_stripe_enabled)(1);
        (syms.set_socks5_optimistic)(1);
        (syms.set_socks5_uplink_mode)(if !cf_disabled && cf_raw.is_empty() { 1 } else { 0 });
        0
    }))
    .unwrap_or(-102)
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_app_velamirel_client_core_VelaNative_nativeStartMirrlyMtproto(
    env: *mut JNIEnv,
    _clazz: jclass,
    host_utf8: jbyteArray,
    port: jint,
    dc_ips_utf8: jbyteArray,
    secret_utf8: jbyteArray,
    verbose: jboolean,
) -> jint {
    catch_unwind(AssertUnwindSafe(|| unsafe {
        let Ok(syms) = load_mirrly(protect_socket_trampoline, log_trampoline) else {
            return -101;
        };
        let host = sanitize_c_string(&read_utf8_string(env, host_utf8));
        let dc_ips = sanitize_c_string(&read_utf8_string(env, dc_ips_utf8));
        let secret = sanitize_c_string(&read_utf8_string(env, secret_utf8));
        (syms.start_proxy)(
            host.as_ptr(),
            port,
            dc_ips.as_ptr(),
            secret.as_ptr(),
            if verbose != 0 { 1 } else { 0 },
        )
    }))
    .unwrap_or(-102)
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_app_velamirel_client_core_VelaNative_nativeStartMirrlySocks5(
    env: *mut JNIEnv,
    _clazz: jclass,
    host_utf8: jbyteArray,
    port: jint,
    verbose: jboolean,
) -> jint {
    catch_unwind(AssertUnwindSafe(|| unsafe {
        let Ok(syms) = load_mirrly(protect_socket_trampoline, log_trampoline) else {
            return -101;
        };
        let host = sanitize_c_string(&read_utf8_string(env, host_utf8));
        (syms.start_socks5_proxy)(host.as_ptr(), port, if verbose != 0 { 1 } else { 0 })
    }))
    .unwrap_or(-102)
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_app_velamirel_client_core_VelaNative_nativeStopMirrlyMtproto(
    _env: *mut JNIEnv,
    _clazz: jclass,
) -> jint {
    catch_unwind(AssertUnwindSafe(|| unsafe {
        let Some(syms) = cached_mirrly() else {
            return 0;
        };
        (syms.stop_mtproto_proxy)()
    }))
    .unwrap_or(0)
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_app_velamirel_client_core_VelaNative_nativeStopMirrlySocks5(
    _env: *mut JNIEnv,
    _clazz: jclass,
) -> jint {
    catch_unwind(AssertUnwindSafe(|| unsafe {
        let Some(syms) = cached_mirrly() else {
            return 0;
        };
        (syms.stop_socks5_proxy)()
    }))
    .unwrap_or(0)
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_app_velamirel_client_core_VelaNative_nativeGetMirrlyListenPorts(
    _env: *mut JNIEnv,
    _clazz: jclass,
) -> jlong {
    catch_unwind(AssertUnwindSafe(|| unsafe {
        let Some(syms) = cached_mirrly() else {
            return 0;
        };
        let mt = ((syms.get_mtproto_listen_port)() as u32) as u64;
        let s5 = ((syms.get_socks5_listen_port)() as u32) as u64;
        ((mt << 32) | s5) as jlong
    }))
    .unwrap_or(0)
}

// Only action 3 comes here. Offline always suspends and never warms an idle pool.
unsafe fn mirrly_handover(
    soft: Option<unsafe extern "C" fn()>,
    reset: unsafe extern "C" fn(),
) {
    // Older engines lack the soft entry point. Never run both on one transition.
    unsafe { soft.unwrap_or(reset)() }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_app_velamirel_client_core_VelaNative_nativeNotifyMirrlyLifecycle(
    _env: *mut JNIEnv,
    _clazz: jclass,
    action: jint,
    screen_on: jboolean,
    power_save_mode: jboolean,
    is_mobile: jboolean,
    ipv6_only: jboolean,
    network_generation: jlong,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| unsafe {
        let Some(syms) = cached_mirrly() else {
            return;
        };
        let screen_flag = screen_on != 0;
        let ps_flag = power_save_mode != 0;
        let mobile_flag = is_mobile != 0;
        match action {
            // 1 = Screen / PowerSave update
            1 => {
                (syms.set_screen_state)(if screen_flag { 1 } else { 0 }, if ps_flag { 1 } else { 0 });
                (syms.set_battery_qos_level)(vela_autopilot::resolve_host_battery_qos_level(
                    screen_flag,
                    ps_flag,
                ));
            }
            // 2 = Explicit ACTION_SCREEN_ON wakeup + validated pool warmup
            2 => {
                (syms.set_screen_state)(1, if ps_flag { 1 } else { 0 });
                (syms.set_battery_qos_level)(vela_autopilot::resolve_host_battery_qos_level(
                    true,
                    ps_flag,
                ));
                (syms.on_screen_wakeup)();
                (syms.warmup_ws_pool)();
            }
            // 3 = Network handover (in-place without restarting proxy server)
            3 => {
                (syms.set_network_generation)(network_generation as c_longlong);
                push_mirrly_network_profile(syms, mobile_flag, screen_flag, ps_flag, network_generation);
                (syms.set_ipv6_only_network)(if ipv6_only != 0 { 1 } else { 0 });
                (syms.set_zombie_pool_max_age_secs)(
                    vela_autopilot::resolve_zombie_pool_max_age_secs(mobile_flag),
                );
                mirrly_handover(syms.soft_handover_reconnect, syms.reset_network_sockets);
            }
            // 4 = Network lost / offline
            4 => {
                (syms.suspend_network_sockets)();
            }
            _ => {}
        }
    }));
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_app_velamirel_client_core_VelaNative_nativePushMirrlyPowerTelemetry(
    _env: *mut JNIEnv,
    _clazz: jclass,
    thermal_status: jint,
    temp_tenths_c: jint,
    raw_micro_amps: jint,
    is_charging: jboolean,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| unsafe {
        let Some(syms) = cached_mirrly() else {
            return;
        };
        let charging = is_charging != 0;
        let discharge_ma = vela_autopilot::normalize_discharge_current_ma(raw_micro_amps, charging);
        (syms.set_device_power_telemetry)(
            thermal_status.clamp(0, 6),
            temp_tenths_c.clamp(-400, 1200),
            discharge_ma,
            0,
            if charging { 1 } else { 0 },
        );
    }));
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_app_velamirel_client_core_VelaNative_nativeStartAutopilotProbe(
    env: *mut JNIEnv,
    _clazz: jclass,
    store_path_utf8: jbyteArray,
    network_key_utf8: jbyteArray,
    isp_asn_utf8: jbyteArray,
    is_mobile: jboolean,
    preferred_preset_code: jint,
    force_rescan: jboolean,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| unsafe {
        vela_dpi::set_socket_protector(Some(protect_dpi_socket_fd));
        let store_path_str = read_utf8_string(env, store_path_utf8);
        let network_key = read_utf8_string(env, network_key_utf8);
        let isp_asn = read_utf8_string(env, isp_asn_utf8);
        let mobile_flag = is_mobile != 0;
        let preset = vela_dpi::DpiProfilePreset::from_code(preferred_preset_code);
        let path = std::path::Path::new(store_path_str.trim());
        autopilot_controller().start_probe(
            path,
            network_key.trim(),
            isp_asn.trim(),
            mobile_flag,
            preset,
            force_rescan != 0,
        );
    }));
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_app_velamirel_client_core_VelaNative_nativeTickAutopilotUtf8(
    env: *mut JNIEnv,
    _clazz: jclass,
    use_tun_counters: jboolean,
    auto_enabled: jboolean,
) -> jbyteArray {
    catch_unwind(AssertUnwindSafe(|| unsafe {
        let controller = autopilot_controller();
        let sample = if use_tun_counters != 0 {
            // Read the cutoff before taking TUN locks. The controller rechecks
            // the active strategy at publication if it changed during sampling.
            let since = controller.video_active_since();
            TUN_CONTROLLER
                .get()
                .map_or_else(Default::default, |t| t.sample_dpi_counters(since))
        } else {
            DPI_CONTROLLER
                .get()
                .map_or_else(Default::default, |d| d.sample_counters())
        };
        let json = controller.tick_and_snapshot_json(sample, auto_enabled != 0);
        new_byte_array(env, json.as_bytes())
    }))
    .unwrap_or(std::ptr::null_mut())
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_app_velamirel_client_core_VelaNative_nativeCancelAutopilotProbe(
    _env: *mut JNIEnv,
    _clazz: jclass,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if let Some(ctrl) = AUTOPILOT_CONTROLLER.get() {
            ctrl.cancel_probe();
        }
    }));
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_app_velamirel_client_core_VelaNative_nativeClearAutopilotCache(
    _env: *mut JNIEnv,
    _clazz: jclass,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if let Some(ctrl) = AUTOPILOT_CONTROLLER.get() {
            ctrl.clear_cache();
        }
    }));
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_app_velamirel_client_core_VelaNative_nativeQueryMirrlyJsonUtf8(
    env: *mut JNIEnv,
    _clazz: jclass,
    query_kind: jint,
    probe_mode: jint,
    probe_domain_utf8: jbyteArray,
    timeout_ms: jint,
) -> jbyteArray {
    catch_unwind(AssertUnwindSafe(|| unsafe {
        let json = match query_kind {
            // 0 = GetStatsJson, 1 = GetUsefulRxSliJson, 2 = GetDomainBalancerStatusJson, 3 = GetLastStartError
            0..=3 => {
                if let Some(syms) = cached_mirrly() {
                    let raw = match query_kind {
                        0 => (syms.get_stats_json)(),
                        1 => syms
                            .get_useful_rx_sli_json
                            .map_or(std::ptr::null_mut(), |f| f()),
                        2 => syms
                            .get_domain_balancer_status_json
                            .map_or(std::ptr::null_mut(), |f| f()),
                        _ => (syms.get_last_start_error)(),
                    };
                    take_owned_mirrly_string(syms, raw)
                } else {
                    String::new()
                }
            }
            // 4 = ProbeTransportHealth (loads library if needed)
            4 => {
                if let Ok(syms) = load_mirrly(protect_socket_trampoline, log_trampoline)
                    && let Some(probe_fn) = syms.probe_transport_health
                {
                    let domain = sanitize_c_string(&read_utf8_string(env, probe_domain_utf8));
                    let raw = probe_fn(
                        probe_mode,
                        domain.as_ptr(),
                        timeout_ms.clamp(500, 15_000),
                    );
                    take_owned_mirrly_string(syms, raw)
                } else {
                    String::new()
                }
            }
            // 5 = Live 24 KiB + PQ-TLS canary probe for user-authored ByeDPI DSL strategy
            5 => {
                vela_dpi::set_socket_protector(Some(protect_dpi_socket_fd));
                let raw_args = read_utf8_string(env, probe_domain_utf8);
                autopilot_controller().probe_custom_strategy_json(
                    &raw_args,
                    probe_mode != 0,
                    timeout_ms.clamp(2_000, 25_000) as u64,
                )
            }
            // 6 = Protected AWG probe. Mode 1 also tests HTTPS on one built-in endpoint.
            6 => {
                vela_awg::set_socket_protector(Some(protect_dpi_socket_fd));
                let raw_cfg = read_utf8_string(env, probe_domain_utf8);
                probe_awg_handshake_json(
                    &raw_cfg,
                    timeout_ms.clamp(1_500, 10_000) as u64,
                    probe_mode,
                )
            }
            // 7 = Local strategy inspection. No probe, sockets, or runtime changes.
            7 => inspect_dpi_strategy_json(&read_utf8_string(env, probe_domain_utf8)),
            _ => String::new(),
        };
        new_byte_array(env, json.as_bytes())
    }))
    .unwrap_or(std::ptr::null_mut())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex as StdMutex;

    static TEST_TUN_LOCK: StdMutex<()> = StdMutex::new(());

    #[test]
    fn mirrly_handover_preserves_active_sessions_with_61_and_supports_rollback() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static SOFT: AtomicUsize = AtomicUsize::new(0);
        static RESET: AtomicUsize = AtomicUsize::new(0);
        unsafe extern "C" fn soft() {
            SOFT.fetch_add(1, Ordering::Relaxed);
        }
        unsafe extern "C" fn reset() {
            RESET.fetch_add(1, Ordering::Relaxed);
        }
        unsafe { mirrly_handover(Some(soft), reset) };
        assert_eq!(SOFT.load(Ordering::Relaxed), 1);
        assert_eq!(RESET.load(Ordering::Relaxed), 0);
        unsafe { mirrly_handover(None, reset) };
        assert_eq!(SOFT.load(Ordering::Relaxed), 1);
        assert_eq!(RESET.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn strategy_inspection_json_preserves_accepted_options_and_warnings() {
        let report = inspect_dpi_strategy_json("-s1 --rcvbuf 1 --unsupported-test-option");
        assert!(report.contains("\"groups\":1"));
        assert!(report.contains("\"accepted\":[\"-s1\",\"--rcvbuf 1\"]"));
        assert!(report.contains("\"effective\":[["));
        assert!(report.contains("\"rcvbuf_init = 256\""));
        assert!(report.contains("unsupported-test-option"));
        assert!(report.contains("\"error\":null"));
        assert!(inspect_dpi_strategy_json("--rcvbuf abc").contains("\"groups\":0"));
    }

    #[test]
    fn strategy_inspection_json_exposes_inactive_flags_and_http_replacements() {
        let report = inspect_dpi_strategy_json("-s1 --drop-quic -a1 --quic-rand -Mh -Me");
        assert!(report.contains("\"inactive\":[\"-a1\",\"--quic-rand\"]"));
        assert!(report.contains(
            "\"httpReplacements\":[{\"group\":1,\"option\":\"-Me\",\"removed\":[\"hostcase\"]}]"
        ));
    }

    #[test]
    fn each_dynamic_jni_method_has_its_own_status() {
        assert_eq!(registration_mask(false, false), 0);
        assert_eq!(registration_mask(true, false), 1);
        assert_eq!(registration_mask(false, true), 2);
        assert_eq!(registration_mask(true, true), 3);
        assert!(build_core_info_json().contains("\"dynamicJniMask\":0}"));
    }

    #[test]
    fn core_info_json_exposes_verified_tun_dns_and_mss() {
        let info = build_core_info_json();
        assert!(info.contains("\"engine\":\"velacore\""));
        assert!(info.contains("\"virtualTunDnsV4\":\"192.0.2.3\""));
        assert!(info.contains("\"virtualTunDnsV6\":\"2001:db8:1111::3\""));
        assert!(info.contains("\"warpSafeMss\":1140"));
        assert!(info.contains("\"rescueCapMs\":52000"));
    }

    #[test]
    fn tun_controller_exposes_initial_json_telemetry() {
        let _guard = TEST_TUN_LOCK.lock().unwrap();
        let snap = tun_controller().snapshot_telemetry_json();
        assert!(snap.contains("\"running\":false"), "snap={snap}");
        assert!(snap.contains("\"dnsFastSynth\":0"), "snap={snap}");
        assert!(snap.contains("\"telegramFlows\":0"), "snap={snap}");
        assert!(snap.contains("\"warpMode\":\"disabled\""), "snap={snap}");
    }

    #[test]
    fn apply_tun_warp_json_configures_selective_split_and_disables_cleanly() {
        let _guard = TEST_TUN_LOCK.lock().unwrap();
        let (priv_b, _) = vela_awg::generate_x25519_keypair();
        let priv_b64 = vela_awg::encode_b64(&priv_b);
        let payload = format!(
            "{{\"mode\":1,\"privateKey\":\"{priv_b64}\",\"peerPublicKey\":\"bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=\",\"clientId\":\"bH0B\",\"addressV4\":\"172.16.0.2\",\"networkKey\":\"wifi_1\",\"customSplitDomains\":\"example.org\"}}"
        );
        assert_eq!(apply_tun_warp_json(&payload), 0);
        let snap = tun_controller().snapshot_telemetry_json();
        assert!(snap.contains("\"warpMode\":\"selective_split\""), "snap={snap}");

        assert_eq!(apply_tun_warp_json(r#"{"clearDnsCacheOnly":true}"#), 0);
        let after_clear = tun_controller().snapshot_telemetry_json();
        assert!(after_clear.contains("\"warpMode\":\"selective_split\""));

        assert_eq!(apply_tun_warp_json("{\"mode\":0}"), 0);
        let snap_off = tun_controller().snapshot_telemetry_json();
        assert!(snap_off.contains("\"warpMode\":\"disabled\""), "snap_off={snap_off}");
    }

    #[test]
    fn apply_tun_warp_json_decodes_unicode_escaped_base64_keys() {
        let _guard = TEST_TUN_LOCK.lock().unwrap();
        let (priv_b, _) = vela_awg::generate_x25519_keypair();
        let priv_b64 = vela_awg::encode_b64(&priv_b).replace('=', "\\u003d");
        let payload = format!(
            "{{\"mode\":2,\"privateKey\":\"{priv_b64}\",\"peerPublicKey\":\"bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo\\u003d\",\"clientId\":\"bH0B\\u003d\",\"networkKey\":\"lte_1\"}}"
        );
        assert_eq!(apply_tun_warp_json(&payload), 0);
        let snap = tun_controller().snapshot_telemetry_json();
        assert!(snap.contains("\"warpMode\":\"full_tunnel\""), "snap={snap}");
        assert_eq!(apply_tun_warp_json("{\"mode\":0}"), 0);
    }

    #[test]
    fn autopilot_controller_hot_swaps_tun_and_dpi_cascades() {
        let _guard = TEST_TUN_LOCK.lock().unwrap();
        let ctrl = autopilot_controller();
        let cascade = vela_dpi::DpiProfilePreset::Aggressive16KbBypass.build_cascade();
        let _ = tun_controller();
        let _ = dpi_controller();
        assert!(apply_cascade_to_engines(vela_dpi::DpiProfilePreset::Aggressive16KbBypass, false, &cascade));
        let tun_snap = tun_controller().snapshot_telemetry_json();
        assert!(tun_snap.contains("\"preset\":\"aggressive_16kb\""), "tun={tun_snap}");
        let dpi_snap = dpi_controller().snapshot_telemetry_json();
        assert!(dpi_snap.contains("\"preset\":\"auto_balanced\"") || dpi_snap.contains("\"preset\":\"aggressive_16kb\""));
        let ap_snap = ctrl.tick_and_snapshot_json(Default::default(), true);
        assert!(ap_snap.contains("\"cachedTriplets\""), "ap={ap_snap}");

        // Hybrid YouTube->AWG failover activates in SelectiveSplit when TSPU blocks DPI and clears on recovery
        let (priv_b, _) = vela_awg::generate_x25519_keypair();
        let priv_b64 = vela_awg::encode_b64(&priv_b);
        let split_payload = format!(
            "{{\"mode\":1,\"privateKey\":\"{priv_b64}\",\"peerPublicKey\":\"bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=\",\"clientId\":\"bH0B\",\"networkKey\":\"wifi_hybrid\"}}"
        );
        assert_eq!(apply_tun_warp_json(&split_payload), 0);
        apply_diagnosis_to_tun(vela_autopilot::NetworkDiagnosis::TspuHardBlock);
        assert!(!tun_controller().set_hybrid_youtube_warp_failover(true));
        apply_diagnosis_to_tun(vela_autopilot::NetworkDiagnosis::DpiBypassActive);
        assert!(!tun_controller().set_hybrid_youtube_warp_failover(false));
        assert_eq!(apply_tun_warp_json("{\"mode\":0}"), 0);
    }

    #[test]
    fn dpi_session_flag_is_explicit_and_preserves_dns_options() {
        let base = "adguard;dual;no_game;wdns=comss;fb=9.9.9.9;no_ap_warp;yt_warp;no_host_cache";
        let original = parse_doh_provider_flags(base);
        assert!(!original.dpi_only);
        let mut direct = parse_doh_provider_flags(&format!("{base};session=dpi_only"));
        assert!(direct.dpi_only);
        direct.dpi_only = false;
        assert_eq!(direct, original);
        for mode in ["hybrid_split", "full_warp_awg", "full_warp_masque", "unknown"] {
            let other = parse_doh_provider_flags(&format!("{base};session=dpi_only;session={mode}"));
            assert_eq!(other, original);
        }
    }

    #[test]
    fn parses_semicolon_doh_flags_and_handles_screen_state_only() {
        let _guard = TEST_TUN_LOCK.lock().unwrap();
        let f = parse_doh_provider_flags("adguard;dual;no_game;wdns=comss;fb=9.9.9.9;no_ap_warp;yt_warp;no_host_cache");
        assert_eq!(f.doh_provider, "adguard");
        assert!(f.dual_stack);
        assert!(!f.game_dns_enabled);
        assert_eq!(f.warp_dns_preset, "comss");
        assert_eq!(f.fallback_udp_ip, "9.9.9.9");
        assert!(!f.autopilot_warp_fallback);
        assert!(f.force_hybrid_youtube_warp);
        assert!(!f.host_autolearn_enabled);

        assert_eq!(
            apply_tun_warp_json("{\"screenStateOnly\":true,\"screenOn\":false,\"networkKey\":\"wifi_1\"}"),
            0
        );
    }

    #[test]
    fn normalize_mirrly_doh_mode_maps_off_to_system_only() {
        assert_eq!(normalize_mirrly_doh_mode("off"), "system_only");
        assert_eq!(normalize_mirrly_doh_mode("system"), "system_only");
        assert_eq!(normalize_mirrly_doh_mode("system_only"), "system_only");
    }

    #[test]
    fn json_scanner_ignores_keys_inside_string_values() {
        let payload = r#"{"note":"{\"mode\":2,\"screenOn\":true}","mode":1,"screenOn":false}"#;
        assert_eq!(json_int(payload, "mode"), Some(1));
        assert_eq!(json_bool(payload, "screenOn"), Some(false));
        assert!(json_str(payload, "note").unwrap().contains("screenOn"));
    }

    #[test]
    fn apply_tun_warp_json_parses_custom_bypass_domains() {
        let _guard = TEST_TUN_LOCK.lock().unwrap();
        let parsed = parse_domain_list("https://*.Gosuslugi.RU/lk, ozon.ru:443;\nvk.com ozon.ru");
        assert_eq!(parsed, vec!["gosuslugi.ru", "ozon.ru", "vk.com"]);
        assert_eq!(
            apply_tun_warp_json(
                r#"{"bypassDomainsOnly":true,"customBypassDomains":"https://*.Gosuslugi.RU/, sberbank.ru"}"#
            ),
            0
        );
        assert_eq!(
            apply_tun_warp_json(r#"{"bypassDomainsOnly":true,"customBypassDomains":""}"#),
            0
        );
    }

    #[test]
    fn personal_probe_only_accepts_one_explicit_builtin_before_resolution() {
        let request = |ep: &str, strict: bool, cf: bool| {
            format!(
                r#"{{"customEndpoint":"{ep}","strictCustomEndpoint":{strict},"isCloudflareAnycast":{cf}}}"#
            )
        };
        for &ep in vela_awg::VERIFIED_RU_WARP_ENDPOINTS {
            assert!(is_personal_probe_target(&request(ep, true, true)));
        }
        let ep = vela_awg::VERIFIED_RU_WARP_ENDPOINTS[0];
        for json in [
            request(ep, false, true),
            request(ep, true, false),
            request("", true, true),
            request("example.org:443", true, true),
            request("192.0.2.1:1014", true, true),
        ] {
            let reply = probe_awg_handshake_json(&json, 4200, 1);
            assert_eq!(
                json_str(&reply, "error").as_deref(),
                Some("invalid_awg_probe")
            );
        }
        let valid = request(ep, true, true);
        assert!(probe_awg_handshake_json(&valid, 4200, 2).contains("invalid_awg_probe"));
        assert!(probe_awg_handshake_json(&valid, 4200, 1).contains("invalid_awg_cfg"));
    }

    #[test]
    fn personal_probe_reports_https_separately_from_handshake() {
        let endpoint = vela_awg::AwgTunnelConfig::default_ru_endpoints()[0];
        let legacy = awg_probe_success(endpoint, 31, None);
        assert_eq!(
            legacy,
            format!(r#"{{"ok":true,"endpoint":"{endpoint}","rttMs":31,"error":""}}"#)
        );
        for (elapsed, dns) in [(0, 0), (120, 0), (120, 35)] {
            let reply = awg_probe_success(endpoint, 31, Some((elapsed, dns)));
            assert_eq!(json_int(&reply, "dnsMs"), Some(dns as i64));
            assert_eq!(json_bool(&reply, "ok"), Some(true));
            assert_eq!(json_int(&reply, "rttMs"), Some(31));
            assert_eq!(json_int(&reply, "httpMs"), Some(elapsed as i64));
        }
    }

    #[test]
    fn personal_hint_needs_an_automatic_full_warp_request() {
        use vela_tun::TunWarpMode::{Disabled, FullTunnel, SelectiveSplit};
        let fields = r#""isCloudflareAnycast":true,"personalWarpHint":"candidate""#;
        let request = format!("{{{fields}}}");
        assert_eq!(personal_warp_hint(&request, FullTunnel), "candidate");
        assert!(personal_warp_hint(&request, Disabled).is_empty());
        assert!(personal_warp_hint(&request, SelectiveSplit).is_empty());
        let handover = format!(r#"{{"handoverOnly":true,{fields}}}"#);
        assert_eq!(personal_warp_hint(&handover, FullTunnel), "candidate");
        for json in [
            format!(r#"{{"customEndpoint":"manual",{fields}}}"#),
            format!(r#"{{"strictCustomEndpoint":true,{fields}}}"#),
            r#"{"isCloudflareAnycast":false,"personalWarpHint":"candidate"}"#.to_owned(),
            r#"{"isCloudflareAnycast":true}"#.to_owned(),
            r#"{"isCloudflareAnycast":true,"personalWarpHint":""}"#.to_owned(),
        ] {
            assert!(personal_warp_hint(&json, FullTunnel).is_empty());
        }
    }

    #[test]
    fn awg_auto_pool_differs_from_pinning_the_first_builtin_address() {
        assert_eq!(apply_tun_warp_json(r#"{"clearAwgEndpointHistoryOnly":true}"#), 0);
        let key = vela_awg::encode_b64(&[1; 32]);
        let parse = |host: &str, cf: bool, strict: bool| {
            let json = format!(
                r#"{{"privateKey":"{key}","customEndpoint":"{host}","isCloudflareAnycast":{cf},"strictCustomEndpoint":{strict}}}"#
            );
            build_awg_config_from_json(&json, "wifi_1".into(), true)
        };
        let automatic = parse("", true, false).unwrap();
        assert!(automatic.endpoints.is_empty());
        assert!(automatic.allow_endpoint_fallback);
        let builtin = vela_awg::AwgTunnelConfig::default_ru_endpoints();
        let first = builtin[0].to_string();
        let manual = parse(&first, true, false).unwrap();
        assert_eq!(manual.endpoints, builtin);
        assert!(manual.allow_endpoint_fallback);
        assert!(!manual.multiple_profile_endpoints);
        assert!(!automatic.multiple_profile_endpoints);
        assert!(!automatic.same_tunnel_params(&manual));
        let strict = parse(&first, true, true).unwrap();
        assert_eq!(strict.endpoints, [builtin[0]]);
        assert!(!strict.allow_endpoint_fallback);
        assert!(parse("", false, false).is_none());
        assert!(parse("", true, true).is_none());
    }

    #[test]
    fn awg_non_cloudflare_profile_never_allows_endpoint_fallback() {
        let key = vela_awg::encode_b64(&[1; 32]);
        let addr: std::net::SocketAddr = "198.51.100.10:51820".parse().unwrap();
        for strict in [false, true] {
            let json = format!(
                r#"{{"privateKey":"{key}","customEndpoint":"{addr}","isCloudflareAnycast":false,"strictCustomEndpoint":{strict}}}"#
            );
            let cfg = build_awg_config_from_json(&json, "cell_1".into(), true).unwrap();
            assert_eq!(cfg.endpoints, [addr]);
            assert!(!cfg.allow_endpoint_fallback);
        }
    }

    #[test]
    fn build_awg_config_parses_custom_psk_i1_headers_and_strict_endpoint() {
        let _guard = TEST_TUN_LOCK.lock().unwrap();
        let (priv_b, _) = vela_awg::generate_x25519_keypair();
        let (_, peer_b) = vela_awg::generate_x25519_keypair();
        let (psk_b, _) = vela_awg::generate_x25519_keypair();
        let priv_b64 = vela_awg::encode_b64(&priv_b);
        let peer_b64 = vela_awg::encode_b64(&peer_b);
        let psk_b64 = vela_awg::encode_b64(&psk_b);
        let payload = format!(
            r#"{{"mode":2,"privateKey":"{priv_b64}","peerPublicKey":"{peer_b64}","presharedKey":"{psk_b64}","customEndpoint":"198.51.100.10:51820","strictCustomEndpoint":true,"isCloudflareAnycast":false,"s1":20,"s2":12,"s3":16,"s4":8,"h1":101,"h1Max":199,"h2":202,"h2Max":299,"h3":303,"h3Max":399,"h4":2147483648,"h4Max":3000000000,"customDnsV4":"10.8.0.1","jc":4,"jmin":40,"jmax":70,"customI1":"<b 0xce00000001>","awgI1Preset":"custom"}}"#
        );
        let cfg = build_awg_config_from_json(&payload, "custom_net".to_owned(), true).unwrap();
        assert_eq!(cfg.endpoints, vec!["198.51.100.10:51820".parse().unwrap()]);
        assert_eq!(cfg.preshared_key, psk_b);
        assert!(!cfg.is_cloudflare_anycast);
        assert_eq!((cfg.s1, cfg.s2, cfg.s3, cfg.s4), (20, 12, 16, 8));
        assert_eq!(
            (cfg.h1, cfg.h1_max, cfg.h2, cfg.h2_max, cfg.h3, cfg.h3_max, cfg.h4, cfg.h4_max),
            (101, 199, 202, 299, 303, 399, 2147483648, 3000000000)
        );
        assert_eq!(cfg.dns_v4, Some(std::net::Ipv4Addr::new(10, 8, 0, 1)));
        assert_eq!(cfg.custom_i_packets, vec!["<b 0xce00000001>".to_owned()]);
        assert_eq!(apply_tun_warp_json(&payload), 0);
        assert_eq!(apply_tun_warp_json("{\"mode\":0}"), 0);
    }
}
