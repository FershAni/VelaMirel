//! Async 3-phase anti-ML TSPU WireGuard/AmneziaWG tunnel engine with per-network degradation
//! caching, immediate pre-handshake packet buffering, Keepalive & Rekey timers, and H2 escalation signaling.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use parking_lot::Mutex;
use tokio::runtime::Builder as RuntimeBuilder;
use tokio::sync::{mpsc, watch};

use crate::crypto::{NoiseSession, NoiseWireConfig};
use crate::emit_log;
use crate::stun_burst::{
    AwgI1Preset, build_custom_cps_packets, build_i1_decoy_packets, open_protected_udp,
    send_low_ttl_stun_decoy_burst,
};
use crate::{
    PHASE0_STANDARD_TIMEOUT_MS, PHASE1_DECOY_BURST_TIMEOUT_MS, WarpCascadePhase, select_warp_phase,
};

const MAX_CACHE_NETWORKS: usize = 32;
const MAX_PENDING_L3_PACKETS: usize = 64;
const REKEY_AFTER_SECS: u64 = 120;
const REJECT_AFTER_SECS: u64 = 180;
const STALE_AFTER_SECS: u64 = 135;

fn min_attempts_before_cooldown(endpoint_count: usize) -> usize {
    endpoint_count.max(4)
}

fn post_cycle_cooldown(endpoint_count: usize, screen_on: bool) -> Duration {
    if endpoint_count <= 2 && screen_on {
        Duration::from_secs(4)
    } else {
        Duration::from_secs(15)
    }
}

/// Verified Cloudflare WARP WireGuard UDP endpoints (`500`/`4500`/alt ports, `mirrly-warp` §2.2).
/// Strictly excludes dead `:2408`, `:1701`, MASQUE `:8095`/`:8443`, and `*.tribukvy.ltd` endpoints.
pub const VERIFIED_RU_WARP_ENDPOINTS: &[&str] = &[
    // Batch 1 (0..2.0s): race all 4 distinct Cloudflare Anycast /24 subnets on high-survival alt UDP ports
    "162.159.192.2:1014",
    "188.114.96.2:859",
    "188.114.97.2:890",
    "162.159.193.2:908",
    // Batch 2 (2.0..4.0s): second alt port + diverse IPsec :4500/:500 across distinct /24 subnets
    "162.159.192.2:854",
    "188.114.96.1:4500",
    "188.114.97.1:4500",
    "162.159.192.1:500",
    // Remaining verified IPsec & alt pools
    "188.114.96.1:500",
    "188.114.97.1:500",
    "162.159.192.1:4500",
    "162.159.193.2:1014",
    "162.159.193.1:500",
    "162.159.193.1:4500",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CachedWarpPhase {
    Phase0Ok,
    Phase1StunBurst,
    Phase2Http2,
}

#[derive(Debug, Default)]
pub struct WarpDegradationCache {
    map: Mutex<HashMap<String, CachedWarpPhase>>,
}

impl WarpDegradationCache {
    pub fn should_start_with_phase1(&self, network_key: &str) -> bool {
        let guard = self.map.lock();
        matches!(
            guard.get(network_key),
            Some(CachedWarpPhase::Phase1StunBurst | CachedWarpPhase::Phase2Http2)
        )
    }

    pub fn record(&self, network_key: &str, phase: CachedWarpPhase) {
        if network_key.trim().is_empty() {
            return;
        }
        let mut guard = self.map.lock();
        if guard.len() >= MAX_CACHE_NETWORKS && !guard.contains_key(network_key) {
            if let Some(first) = guard.keys().next().cloned() {
                guard.remove(&first);
            }
        }
        guard.insert(network_key.to_owned(), phase);
    }
}

#[derive(Debug, Clone)]
pub struct AwgTunnelConfig {
    pub endpoints: Vec<SocketAddr>,
    pub local_private_key: [u8; 32],
    pub peer_public_key: [u8; 32],
    pub preshared_key: [u8; 32],
    pub warp_reserved: [u8; 3],
    pub address_v4: Ipv4Addr,
    pub address_v6: Option<Ipv6Addr>,
    pub network_key: String,
    pub is_cloudflare_anycast: bool,
    pub s1: u16,
    pub s2: u16,
    pub jc: u8,
    pub jmin: u16,
    pub jmax: u16,
    pub h1: u32,
    pub h2: u32,
    pub h3: u32,
    pub h4: u32,
    pub screen_on: bool,
    pub i1_preset: AwgI1Preset,
    pub custom_i_packets: Vec<String>,
    pub disable_i1_decoy: bool,
    pub disable_junk: bool,
}

impl AwgTunnelConfig {
    /// Returns `true` when two configs target the exact same WireGuard/AWG tunnel session
    /// (identical keys, reserved bytes, endpoints, interface addresses, and obfuscation),
    /// allowing `SelectiveSplit <-> FullTunnel` switches to reuse the live UDP session with 0 ms loss.
    pub fn same_tunnel_params(&self, other: &Self) -> bool {
        self.endpoints == other.endpoints
            && self.local_private_key == other.local_private_key
            && self.peer_public_key == other.peer_public_key
            && self.preshared_key == other.preshared_key
            && self.warp_reserved == other.warp_reserved
            && self.address_v4 == other.address_v4
            && self.address_v6 == other.address_v6
            && self.is_cloudflare_anycast == other.is_cloudflare_anycast
            && self.s1 == other.s1
            && self.s2 == other.s2
            && self.jc == other.jc
            && self.jmin == other.jmin
            && self.jmax == other.jmax
            && self.h1 == other.h1
            && self.h2 == other.h2
            && self.h3 == other.h3
            && self.h4 == other.h4
            && self.i1_preset == other.i1_preset
            && self.custom_i_packets == other.custom_i_packets
            && self.disable_i1_decoy == other.disable_i1_decoy
            && self.disable_junk == other.disable_junk
    }

    pub fn into_noise_config(&self) -> NoiseWireConfig {
        if self.is_cloudflare_anycast {
            NoiseWireConfig::for_cloudflare_warp(
                self.local_private_key,
                self.peer_public_key,
                self.warp_reserved,
            )
        } else {
            NoiseWireConfig {
                local_private_key: self.local_private_key,
                peer_public_key: self.peer_public_key,
                preshared_key: self.preshared_key,
                warp_reserved: self.warp_reserved,
                s1: self.s1,
                s2: self.s2,
                h1: self.h1,
                h2: self.h2,
                h3: self.h3,
                h4: self.h4,
            }
        }
    }

    pub fn default_ru_endpoints() -> Vec<SocketAddr> {
        VERIFIED_RU_WARP_ENDPOINTS
            .iter()
            .filter_map(|s| s.parse::<SocketAddr>().ok())
            .collect()
    }
}

#[derive(Debug, Default)]
pub struct AwgTunnelTelemetry {
    pub phase_code: AtomicU8, // 0 = standard, 1 = stun_burst, 2 = h2_escalated
    pub connected: AtomicBool,
    pub escalated_phase2_h2: AtomicBool,
    pub handshakes_ok: AtomicU64,
    pub stun_bursts_sent: AtomicU64,
    pub rx_bytes: AtomicU64,
    pub tx_bytes: AtomicU64,
}

#[derive(Debug, Clone)]
pub enum AwgControlEvent {
    Handover { network_key: String },
    ClockChanged,
    ScreenState { screen_on: bool },
}

pub struct AwgTunnelHandle {
    pub telemetry: Arc<AwgTunnelTelemetry>,
    outbound_tx: mpsc::Sender<Vec<u8>>,
    ctrl_tx: mpsc::Sender<AwgControlEvent>,
    shutdown_tx: watch::Sender<bool>,
}

impl AwgTunnelHandle {
    pub fn try_send_outbound(&self, ip_pkt: Vec<u8>) -> bool {
        self.outbound_tx.try_send(ip_pkt).is_ok()
    }

    pub fn notify_control(&self, ev: AwgControlEvent) {
        let _ = self.ctrl_tx.try_send(ev);
    }

    pub fn stop(&self) {
        let _ = self.shutdown_tx.send(true);
    }
}

/// Spawns the 3-phase async WireGuard/AWG tunnel task on the caller's Tokio runtime,
/// delivering decrypted inbound L3 IP packets to `inbound_l3_tx`.
pub fn spawn_awg_tunnel_on_current_runtime(
    cfg: AwgTunnelConfig,
    cache: Arc<WarpDegradationCache>,
    inbound_l3_tx: mpsc::Sender<Vec<u8>>,
    wakeup: Arc<tokio::sync::Notify>,
) -> AwgTunnelHandle {
    let telemetry = Arc::new(AwgTunnelTelemetry::default());
    let (outbound_tx, outbound_rx) = mpsc::channel::<Vec<u8>>(2048);
    let (ctrl_tx, ctrl_rx) = mpsc::channel::<AwgControlEvent>(16);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    tokio::spawn(run_awg_tunnel_loop(
        cfg,
        cache,
        Arc::clone(&telemetry),
        outbound_rx,
        inbound_l3_tx,
        ctrl_rx,
        shutdown_rx,
        wakeup,
    ));

    AwgTunnelHandle {
        telemetry,
        outbound_tx,
        ctrl_tx,
        shutdown_tx,
    }
}

/// Standalone controller when no external Tokio runtime exists (used by unit tests).
pub struct AwgStandaloneSession {
    runtime: tokio::runtime::Runtime,
    handle: AwgTunnelHandle,
}

impl AwgStandaloneSession {
    pub fn start(
        cfg: AwgTunnelConfig,
        cache: Arc<WarpDegradationCache>,
        inbound_l3_tx: mpsc::Sender<Vec<u8>>,
    ) -> io::Result<Self> {
        let runtime = RuntimeBuilder::new_multi_thread()
            .worker_threads(2)
            .thread_name("vela-awg")
            .enable_all()
            .build()?;
        let wakeup = Arc::new(tokio::sync::Notify::new());
        let handle = {
            let _guard = runtime.enter();
            spawn_awg_tunnel_on_current_runtime(cfg, cache, inbound_l3_tx, wakeup)
        };
        Ok(Self { runtime, handle })
    }

    pub fn handle(&self) -> &AwgTunnelHandle {
        &self.handle
    }

    pub fn stop(self) {
        self.handle.stop();
        self.runtime.shutdown_timeout(Duration::from_millis(250));
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_awg_tunnel_loop(
    mut cfg: AwgTunnelConfig,
    cache: Arc<WarpDegradationCache>,
    telemetry: Arc<AwgTunnelTelemetry>,
    mut outbound_rx: mpsc::Receiver<Vec<u8>>,
    inbound_l3_tx: mpsc::Sender<Vec<u8>>,
    mut ctrl_rx: mpsc::Receiver<AwgControlEvent>,
    mut shutdown_rx: watch::Receiver<bool>,
    wakeup: Arc<tokio::sync::Notify>,
) {
    let endpoints = if cfg.endpoints.is_empty() {
        AwgTunnelConfig::default_ru_endpoints()
    } else {
        cfg.endpoints.clone()
    };

    let mut endpoint_idx = 0usize;
    let mut consecutive_failed_endpoints = 0usize;
    let mut failed_since_cooldown = 0usize;
    let mut seed = 1u64;
    let mut pending_l3: VecDeque<Vec<u8>> = VecDeque::with_capacity(MAX_PENDING_L3_PACKETS);

    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        telemetry.connected.store(false, Ordering::Release);

        if failed_since_cooldown >= min_attempts_before_cooldown(endpoints.len())
            && telemetry.escalated_phase2_h2.load(Ordering::Acquire)
        {
            failed_since_cooldown = 0;
            let sleep_fut = tokio::time::sleep(post_cycle_cooldown(endpoints.len(), cfg.screen_on));
            tokio::pin!(sleep_fut);
            tokio::select! {
                biased;
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                ctrl = ctrl_rx.recv() => {
                    match ctrl {
                        Some(AwgControlEvent::Handover { network_key }) => {
                            cfg.network_key = network_key;
                            consecutive_failed_endpoints = 0;
                            failed_since_cooldown = 0;
                        }
                        Some(AwgControlEvent::ClockChanged) => {
                            consecutive_failed_endpoints = 0;
                            failed_since_cooldown = 0;
                        }
                        Some(AwgControlEvent::ScreenState { screen_on }) => {
                            cfg.screen_on = screen_on;
                        }
                        None => break,
                    }
                }
                () = &mut sleep_fut => {}
            }
        }

        let mut remote = endpoints[endpoint_idx % endpoints.len()];
        let cached_phase1 = cache.should_start_with_phase1(&cfg.network_key);
        let mut initial_phase = select_warp_phase(0, cached_phase1, seed);
        seed = seed.wrapping_add(1);

        let mut noise = NoiseSession::new(cfg.into_noise_config());
        let mut udp: tokio::net::UdpSocket;

        if endpoints.len() >= 2 {
            let batch_len = endpoints.len().min(4);
            let mut batch = Vec::with_capacity(batch_len);
            for offset in 0..batch_len {
                batch.push(endpoints[(endpoint_idx + offset) % endpoints.len()]);
            }
            let race_res = tokio::select! {
                biased;
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        telemetry.connected.store(false, Ordering::Release);
                        return;
                    }
                    None
                }
                res = race_awg_endpoints(&cfg, &batch, initial_phase, seed, Arc::clone(&telemetry)) => res,
            };
            seed = seed.wrapping_add(batch_len as u64 + 1);
            if let Some((win_remote, win_udp, win_noise, win_phase, _)) = race_res {
                remote = win_remote;
                udp = win_udp;
                noise = win_noise;
                initial_phase = win_phase;
                consecutive_failed_endpoints = 0;
                failed_since_cooldown = 0;
                telemetry.phase_code.store(
                    match initial_phase {
                        WarpCascadePhase::Phase0Standard => 0,
                        WarpCascadePhase::Phase1FreshSocketStunBurst { .. } => 1,
                        WarpCascadePhase::Phase2Http2TcpFallback => 2,
                    },
                    Ordering::Release,
                );
                telemetry.connected.store(true, Ordering::Release);
                telemetry.escalated_phase2_h2.store(false, Ordering::Release);
                telemetry.handshakes_ok.fetch_add(1, Ordering::Relaxed);
                emit_log(0, &format!("vela-awg: connected via {remote} (raced)"));
                cache.record(
                    &cfg.network_key,
                    match initial_phase {
                        WarpCascadePhase::Phase0Standard => CachedWarpPhase::Phase0Ok,
                        _ => CachedWarpPhase::Phase1StunBurst,
                    },
                );
                while let Some(queued) = pending_l3.pop_front() {
                    if let Ok(wire) = noise.encapsulate_data(&queued) {
                        telemetry.tx_bytes.fetch_add(wire.len() as u64, Ordering::Relaxed);
                        let _ = udp.send(&wire).await;
                    }
                }
            } else {
                consecutive_failed_endpoints = consecutive_failed_endpoints.saturating_add(batch_len);
                failed_since_cooldown = failed_since_cooldown.saturating_add(batch_len);
                let escalate_threshold = min_attempts_before_cooldown(endpoints.len());
                if consecutive_failed_endpoints >= escalate_threshold {
                    telemetry.phase_code.store(2, Ordering::Release);
                    if !telemetry.escalated_phase2_h2.swap(true, Ordering::AcqRel) {
                        emit_log(2, &format!("vela-awg: UDP unreachable after {consecutive_failed_endpoints} endpoints; continuing AWG endpoint rotation"));
                    }
                    cache.record(&cfg.network_key, CachedWarpPhase::Phase2Http2);
                }
                endpoint_idx = endpoint_idx.wrapping_add(batch_len);
                continue;
            }
        } else {
            // Single-endpoint or background post-escalation probe path
            let udp_res = open_and_initiate_phase(
                remote,
                &mut noise,
                initial_phase,
                seed,
                cfg.jc,
                cfg.jmin,
                cfg.jmax,
                cfg.i1_preset,
                &cfg.custom_i_packets,
                cfg.disable_i1_decoy,
                cfg.disable_junk,
                &telemetry,
            )
            .await;

            let Ok(opened_udp) = udp_res else {
                if !telemetry.escalated_phase2_h2.load(Ordering::Acquire) {
                    emit_log(1, &format!("vela-awg: open_and_initiate failed remote={remote}"));
                }
                endpoint_idx = endpoint_idx.wrapping_add(1);
                tokio::time::sleep(Duration::from_millis(300)).await;
                continue;
            };
            udp = opened_udp;
            if !telemetry.escalated_phase2_h2.load(Ordering::Acquire) {
                emit_log(0, &format!("vela-awg: initiating handshake -> {remote}"));
            }
        }

        let mut phase_started = Instant::now();
        let mut current_phase = initial_phase;
        let mut escalate_done_phase1 = matches!(initial_phase, WarpCascadePhase::Phase1FreshSocketStunBurst { .. });
        let mut last_rx = Instant::now();
        let mut last_tx = Instant::now();
        let mut awaiting_keepalive = false;
        let mut consecutive_udp_errs: u32 = 0;
        let mut last_rekey_attempt: Option<Instant> = None;
        let mut rx_buf = [0u8; 2048];
        let mut tick = tokio::time::interval(Duration::from_millis(200));

        'session: loop {
            let keepalive_secs = if cfg.screen_on { 25 } else { 60 };
            tokio::select! {
                biased;
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        telemetry.connected.store(false, Ordering::Release);
                        return;
                    }
                }
                ctrl = ctrl_rx.recv() => {
                    match ctrl {
                        Some(AwgControlEvent::Handover { network_key }) => {
                            cfg.network_key = network_key;
                            noise.reset_for_rehandshake();
                            break 'session; // Immediately open fresh protected UDP socket without tearing down TUN!
                        }
                        Some(AwgControlEvent::ClockChanged) => {
                            noise.reset_for_rehandshake();
                            break 'session;
                        }
                        Some(AwgControlEvent::ScreenState { screen_on }) => {
                            cfg.screen_on = screen_on;
                            if screen_on && noise.is_established()
                                && let Ok(ka) = noise.encapsulate_data(&[])
                            {
                                let _ = udp.send(&ka).await;
                                last_tx = Instant::now();
                            }
                        }
                        None => return,
                    }
                }
                out_opt = outbound_rx.recv() => {
                    let Some(mut first_pkt) = out_opt else { return; };
                    for batch_idx in 0..32 {
                        let pkt_opt = if batch_idx == 0 {
                            Some(std::mem::take(&mut first_pkt))
                        } else {
                            outbound_rx.try_recv().ok()
                        };
                        let Some(pkt) = pkt_opt else { break; };
                        if noise.is_established() {
                            if let Ok(wire) = noise.encapsulate_data(&pkt) {
                                telemetry.tx_bytes.fetch_add(wire.len() as u64, Ordering::Relaxed);
                                let _ = udp.send(&wire).await;
                                last_tx = Instant::now();
                                awaiting_keepalive = false;
                            }
                        } else {
                            if pending_l3.len() >= MAX_PENDING_L3_PACKETS {
                                pending_l3.pop_front();
                            }
                            pending_l3.push_back(pkt);
                        }
                    }
                }
                recv_res = udp.recv(&mut rx_buf) => {
                    match recv_res {
                        Ok(first_n) if first_n > 0 => {
                            consecutive_udp_errs = 0;
                            let mut delivered_any = false;
                            for batch_idx in 0..32 {
                                let n = if batch_idx == 0 {
                                    first_n
                                } else {
                                    match udp.try_recv(&mut rx_buf) {
                                        Ok(n) if n > 0 => n,
                                        _ => break,
                                    }
                                };
                                telemetry.rx_bytes.fetch_add(n as u64, Ordering::Relaxed);
                                let slice = &rx_buf[..n];

                                if noise.has_pending_handshake() && noise.is_handshake_response(slice) {
                                    let was_established = noise.is_established();
                                    if noise.consume_response(slice).is_ok() {
                                        last_rx = Instant::now();
                                        last_rekey_attempt = None;
                                        awaiting_keepalive = false;
                                        consecutive_failed_endpoints = 0;
                                        failed_since_cooldown = 0;
                                        telemetry.connected.store(true, Ordering::Release);
                                        telemetry.escalated_phase2_h2.store(false, Ordering::Release);
                                        telemetry.handshakes_ok.fetch_add(1, Ordering::Relaxed);
                                        if was_established {
                                            emit_log(0, &format!("vela-awg: soft rekey ok via {remote}"));
                                            if let Ok(ka) = noise.encapsulate_data(&[]) {
                                                telemetry.tx_bytes.fetch_add(ka.len() as u64, Ordering::Relaxed);
                                                let _ = udp.send(&ka).await;
                                                last_tx = Instant::now();
                                            }
                                        } else {
                                            emit_log(0, &format!("vela-awg: connected via {remote}"));
                                            cache.record(
                                                &cfg.network_key,
                                                match current_phase {
                                                    WarpCascadePhase::Phase0Standard => CachedWarpPhase::Phase0Ok,
                                                    _ => CachedWarpPhase::Phase1StunBurst,
                                                },
                                            );
                                            // Flush buffered outbound L3 packets immediately
                                            while let Some(queued) = pending_l3.pop_front() {
                                                if let Ok(wire) = noise.encapsulate_data(&queued) {
                                                    telemetry.tx_bytes.fetch_add(wire.len() as u64, Ordering::Relaxed);
                                                    let _ = udp.send(&wire).await;
                                                    last_tx = Instant::now();
                                                }
                                            }
                                        }
                                    }
                                } else if noise.is_cookie_reply(slice) {
                                    if noise.consume_cookie_reply(slice).is_ok() {
                                        last_rx = Instant::now();
                                        if noise.has_pending_handshake() {
                                            let reinit = noise.format_initiation();
                                            let _ = udp.send(&reinit).await;
                                        }
                                    }
                                } else if noise.is_likely_responder_gone(slice) {
                                    // Immediate rekey upon Cloudflare Anycast node drain (`mirrly-warp` §6.3)
                                    noise.reset_for_rehandshake();
                                    escalate_done_phase1 = false;
                                    let reinit = noise.format_initiation();
                                    let _ = udp.send(&reinit).await;
                                    phase_started = Instant::now();
                                } else if noise.is_established() {
                                    match noise.decapsulate_data(slice) {
                                        Ok(Some(inner_ip)) => {
                                            last_rx = Instant::now();
                                            awaiting_keepalive = false;
                                            if inbound_l3_tx.try_send(inner_ip).is_ok() {
                                                delivered_any = true;
                                            }
                                        }
                                        Ok(None) => {
                                            last_rx = Instant::now();
                                            awaiting_keepalive = false;
                                        }
                                        Err(_) => {}
                                    }
                                }
                            }
                            if delivered_any {
                                wakeup.notify_one();
                            }
                        }
                        Ok(_) => {}
                        Err(e) => {
                            let transient = matches!(
                                e.kind(),
                                std::io::ErrorKind::WouldBlock
                                    | std::io::ErrorKind::ConnectionRefused
                                    | std::io::ErrorKind::HostUnreachable
                                    | std::io::ErrorKind::NetworkUnreachable
                            ) || matches!(e.raw_os_error(), Some(101) | Some(111) | Some(113));
                            consecutive_udp_errs = consecutive_udp_errs.saturating_add(1);
                            if !transient || consecutive_udp_errs > 10 {
                                emit_log(1, &format!("vela-awg: UDP recv error ({e}), rotating endpoint"));
                                endpoint_idx = endpoint_idx.wrapping_add(1);
                                break 'session;
                            }
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                    }
                }
                _ = tick.tick() => {
                    if !noise.is_established() {
                        let elapsed_ms = phase_started.elapsed().as_millis() as u64;
                        if !escalate_done_phase1 && elapsed_ms >= PHASE0_STANDARD_TIMEOUT_MS {
                            // Phase 1 (800..2000 ms): Close old UDP socket, open fresh protected UDP socket
                            // (new SrcPort), fire 6..9 low-entropy STUN packets @ TTL 3..4, then real Initiation.
                            escalate_done_phase1 = true;
                            seed = seed.wrapping_add(1);
                            current_phase = select_warp_phase(elapsed_ms, false, seed);
                            emit_log(0, &format!("vela-awg: Phase 1 STUN decoy burst -> {remote}"));
                            cache.record(&cfg.network_key, CachedWarpPhase::Phase1StunBurst);
                            if let Ok(fresh_udp) = open_and_initiate_phase(
                                remote,
                                &mut noise,
                                current_phase,
                                seed,
                                cfg.jc,
                                cfg.jmin,
                                cfg.jmax,
                                cfg.i1_preset,
                                &cfg.custom_i_packets,
                                cfg.disable_i1_decoy,
                                cfg.disable_junk,
                                &telemetry,
                            ).await {
                                udp = fresh_udp;
                            }
                        } else if elapsed_ms >= PHASE1_DECOY_BURST_TIMEOUT_MS {
                            // Rotate across all configured WireGuard endpoints before flagging UDP unreachable
                            consecutive_failed_endpoints = consecutive_failed_endpoints.saturating_add(1);
                            failed_since_cooldown = failed_since_cooldown.saturating_add(1);
                            let escalate_threshold = min_attempts_before_cooldown(endpoints.len());
                            if consecutive_failed_endpoints >= escalate_threshold {
                                telemetry.phase_code.store(2, Ordering::Release);
                                if !telemetry.escalated_phase2_h2.swap(true, Ordering::AcqRel) {
                                    emit_log(2, &format!("vela-awg: UDP unreachable after {consecutive_failed_endpoints} endpoints; continuing AWG endpoint rotation"));
                                }
                                cache.record(&cfg.network_key, CachedWarpPhase::Phase2Http2);
                            } else {
                                emit_log(1, &format!("vela-awg: endpoint {remote} timeout ({elapsed_ms}ms), rotating"));
                            }
                            endpoint_idx = endpoint_idx.wrapping_add(1);
                            break 'session;
                        }
                    } else {
                        let age_secs = noise.established_age_secs();
                        if age_secs >= REJECT_AFTER_SECS || last_rx.elapsed().as_secs() >= STALE_AFTER_SECS {
                            endpoint_idx = endpoint_idx.wrapping_add(1);
                            break 'session;
                        } else if age_secs >= REKEY_AFTER_SECS
                            && last_rekey_attempt.is_none_or(|t| t.elapsed() >= Duration::from_secs(5))
                        {
                            // Zero-downtime soft rekey: keep existing transport keys active while awaiting Type 2.
                            last_rekey_attempt = Some(Instant::now());
                            seed = seed.wrapping_add(1);
                            if !cfg.disable_junk && cfg.jc > 0 {
                                let (_, jb) = crate::stun_burst::send_prehandshake_junk(
                                    &udp,
                                    cfg.jc,
                                    cfg.jmin,
                                    cfg.jmax,
                                    seed,
                                )
                                .await;
                                telemetry.tx_bytes.fetch_add(jb as u64, Ordering::Relaxed);
                            }
                            let effective_i1 = if cfg.disable_i1_decoy {
                                AwgI1Preset::Off
                            } else {
                                cfg.i1_preset
                            };
                            for pkt in build_i1_decoy_packets(effective_i1, seed) {
                                let _ = udp.send(&pkt).await;
                                telemetry.tx_bytes.fetch_add(pkt.len() as u64, Ordering::Relaxed);
                            }
                            let init = noise.format_initiation();
                            let _ = udp.send(&init).await;
                            telemetry.tx_bytes.fetch_add(init.len() as u64, Ordering::Relaxed);
                            last_tx = Instant::now();
                        } else if last_tx.elapsed().as_secs() >= keepalive_secs {
                            let _ = awaiting_keepalive;
                            if let Ok(ka) = noise.encapsulate_data(&[]) {
                                let _ = udp.send(&ka).await;
                                last_tx = Instant::now();
                                awaiting_keepalive = true;
                            }
                        }
                    }
                }
            }
        }
    }
    telemetry.connected.store(false, Ordering::Release);
}

/// Blocking wrapper for `probe_awg_handshake` used by FFI crates without direct `tokio` linkage.
pub fn probe_awg_handshake_blocking(
    cfg: &AwgTunnelConfig,
    timeout: Duration,
) -> Result<(SocketAddr, u32), String> {
    RuntimeBuilder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("rt_err:{e}"))?
        .block_on(probe_awg_handshake(cfg, timeout))
}

/// Races up to 4 AWG endpoints with Noise IKpsk2 initiation for the 1-tap Network Test probe,
/// returning true wire handshake RTT for the winning attempt and retrying a fresh socket pass
/// if the initial batch drops packets.
pub async fn probe_awg_handshake(
    cfg: &AwgTunnelConfig,
    timeout: Duration,
) -> Result<(SocketAddr, u32), String> {
    let default_eps;
    let src_eps: &[SocketAddr] = if cfg.endpoints.is_empty() {
        default_eps = AwgTunnelConfig::default_ru_endpoints();
        &default_eps
    } else {
        &cfg.endpoints
    };
    let batch1 = &src_eps[..src_eps.len().min(4)];
    let telem = Arc::new(AwgTunnelTelemetry::default());
    let deadline = Instant::now() + timeout;
    let seed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(7, |d| d.as_nanos() as u64);

    match tokio::time::timeout(
        deadline.saturating_duration_since(Instant::now()),
        race_awg_endpoints(
            cfg,
            batch1,
            WarpCascadePhase::Phase0Standard,
            seed,
            Arc::clone(&telem),
        ),
    )
    .await
    {
        Ok(Some((ep, _, _, _, rtt_ms))) => return Ok((ep, rtt_ms)),
        Err(_) => return Err("udp_timeout".to_owned()),
        Ok(None) => {}
    }

    let rem = deadline.saturating_duration_since(Instant::now());
    if rem >= Duration::from_millis(900) {
        let (batch2, phase2, seed2) = if src_eps.len() > 4 {
            (
                &src_eps[4..src_eps.len().min(8)],
                WarpCascadePhase::Phase0Standard,
                seed.wrapping_add(37),
            )
        } else {
            (
                batch1,
                select_warp_phase(PHASE0_STANDARD_TIMEOUT_MS, false, seed.wrapping_add(97)),
                seed.wrapping_add(97),
            )
        };
        return match tokio::time::timeout(
            rem,
            race_awg_endpoints(cfg, batch2, phase2, seed2, telem),
        )
        .await
        {
            Ok(Some((ep, _, _, _, rtt_ms))) => Ok((ep, rtt_ms)),
            Ok(None) => Err("udp_no_reply".to_owned()),
            Err(_) => Err("udp_timeout".to_owned()),
        };
    }

    Err("udp_no_reply".to_owned())
}

/// Races up to 4 subnet-diverse WARP endpoints concurrently (Happy Eyeballs UDP) so dead/throttled
/// endpoints never stall initial AWG bringup for 6-12 seconds.
async fn race_awg_endpoints(
    cfg: &AwgTunnelConfig,
    batch: &[SocketAddr],
    initial_phase: WarpCascadePhase,
    seed_base: u64,
    telemetry: Arc<AwgTunnelTelemetry>,
) -> Option<(SocketAddr, tokio::net::UdpSocket, NoiseSession, WarpCascadePhase, u32)> {
    let mut join_set = tokio::task::JoinSet::new();
    for (idx, &cand_remote) in batch.iter().enumerate() {
        let noise_cfg = cfg.into_noise_config();
        let jc = cfg.jc;
        let jmin = cfg.jmin;
        let jmax = cfg.jmax;
        let i1_preset = cfg.i1_preset;
        let custom_i_packets = cfg.custom_i_packets.clone();
        let disable_i1 = cfg.disable_i1_decoy;
        let disable_junk = cfg.disable_junk;
        let telem = Arc::clone(&telemetry);
        let cand_seed = seed_base.wrapping_add(idx as u64);
        join_set.spawn(async move {
            let mut local_noise = NoiseSession::new(noise_cfg);
            let mut cur_phase = initial_phase;
            let mut attempt_started = Instant::now();
            let mut local_udp = open_and_initiate_phase(
                cand_remote,
                &mut local_noise,
                cur_phase,
                cand_seed,
                jc,
                jmin,
                jmax,
                i1_preset,
                &custom_i_packets,
                disable_i1,
                disable_junk,
                &telem,
            )
            .await
            .ok()?;

            let mut buf = [0u8; 2048];
            let started = Instant::now();
            let mut phase1_done = matches!(cur_phase, WarpCascadePhase::Phase1FreshSocketStunBurst { .. });
            let total_budget = Duration::from_millis(PHASE1_DECOY_BURST_TIMEOUT_MS);

            while started.elapsed() < total_budget {
                let next_wait = if !phase1_done {
                    Duration::from_millis(PHASE0_STANDARD_TIMEOUT_MS)
                        .saturating_sub(started.elapsed())
                        .max(Duration::from_millis(20))
                } else {
                    total_budget.saturating_sub(started.elapsed())
                };
                if next_wait.is_zero() {
                    break;
                }
                match tokio::time::timeout(next_wait, local_udp.recv(&mut buf)).await {
                    Ok(Ok(n)) if n > 0 => {
                        telem.rx_bytes.fetch_add(n as u64, Ordering::Relaxed);
                        let slice = &buf[..n];
                        if local_noise.is_handshake_response(slice)
                            && local_noise.consume_response(slice).is_ok()
                        {
                            let rtt_ms = attempt_started.elapsed().as_millis().clamp(1, u32::MAX as u128) as u32;
                            return Some((cand_remote, local_udp, local_noise, cur_phase, rtt_ms));
                        }
                        if local_noise.is_cookie_reply(slice)
                            && local_noise.consume_cookie_reply(slice).is_ok()
                        {
                            let reinit = local_noise.format_initiation();
                            let _ = local_udp.send(&reinit).await;
                        }
                    }
                    Ok(Ok(_)) => return None,
                    Ok(Err(e)) => {
                        let transient = matches!(
                            e.kind(),
                            std::io::ErrorKind::WouldBlock
                                | std::io::ErrorKind::ConnectionRefused
                                | std::io::ErrorKind::HostUnreachable
                                | std::io::ErrorKind::NetworkUnreachable
                        ) || matches!(e.raw_os_error(), Some(101) | Some(111) | Some(113));
                        if transient {
                            tokio::time::sleep(Duration::from_millis(20)).await;
                            continue;
                        }
                        return None;
                    }
                    Err(_) if !phase1_done => {
                        phase1_done = true;
                        cur_phase = select_warp_phase(PHASE0_STANDARD_TIMEOUT_MS, false, cand_seed.wrapping_add(31));
                        attempt_started = Instant::now();
                        if let Ok(fresh_udp) = open_and_initiate_phase(
                            cand_remote,
                            &mut local_noise,
                            cur_phase,
                            cand_seed.wrapping_add(31),
                            jc,
                            jmin,
                            jmax,
                            i1_preset,
                            &custom_i_packets,
                            disable_i1,
                            disable_junk,
                            &telem,
                        )
                        .await
                        {
                            local_udp = fresh_udp;
                        }
                    }
                    Err(_) => break,
                }
            }
            None
        });
    }

    while let Some(res) = join_set.join_next().await {
        if let Ok(Some(winner)) = res {
            join_set.abort_all();
            return Some(winner);
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
async fn open_and_initiate_phase(
    remote: SocketAddr,
    noise: &mut NoiseSession,
    phase: WarpCascadePhase,
    seed: u64,
    jc: u8,
    jmin: u16,
    jmax: u16,
    i1_preset: AwgI1Preset,
    custom_i_packets: &[String],
    disable_i1_decoy: bool,
    disable_junk: bool,
    telemetry: &AwgTunnelTelemetry,
) -> io::Result<tokio::net::UdpSocket> {
    let udp = open_protected_udp(remote)?;
    let effective_i1 = if disable_i1_decoy {
        AwgI1Preset::Off
    } else {
        i1_preset
    };
    match phase {
        WarpCascadePhase::Phase0Standard => {
            telemetry.phase_code.store(0, Ordering::Release);
            if !disable_junk && jc > 0 {
                let (_, junk_bytes) =
                    crate::stun_burst::send_prehandshake_junk(&udp, jc, jmin, jmax, seed).await;
                telemetry.tx_bytes.fetch_add(junk_bytes as u64, Ordering::Relaxed);
            }
            if !disable_i1_decoy && !custom_i_packets.is_empty() {
                for pkt in build_custom_cps_packets(custom_i_packets, seed.wrapping_add(7), seed as u32) {
                    let _ = udp.send(&pkt).await;
                    telemetry.tx_bytes.fetch_add(pkt.len() as u64, Ordering::Relaxed);
                }
            } else if effective_i1.is_explicit_signature() {
                for pkt in build_i1_decoy_packets(effective_i1, seed.wrapping_add(7)) {
                    let _ = udp.send(&pkt).await;
                    telemetry.tx_bytes.fetch_add(pkt.len() as u64, Ordering::Relaxed);
                }
            }
        }
        WarpCascadePhase::Phase1FreshSocketStunBurst { decoy_count, decoy_ttl } => {
            telemetry.phase_code.store(1, Ordering::Release);
            let is_v6 = matches!(remote.ip(), IpAddr::V6(_));
            if !disable_junk
                && let Ok(n) = send_low_ttl_stun_decoy_burst(&udp, is_v6, decoy_count, decoy_ttl, seed)
                && n > 0
            {
                telemetry.stun_bursts_sent.fetch_add(1, Ordering::Relaxed);
            }
            if !disable_junk && jc > 0 {
                let (_, junk_bytes) = crate::stun_burst::send_prehandshake_junk(
                    &udp,
                    jc,
                    jmin,
                    jmax,
                    seed.wrapping_add(17),
                )
                .await;
                telemetry.tx_bytes.fetch_add(junk_bytes as u64, Ordering::Relaxed);
            }
            if !disable_i1_decoy && !custom_i_packets.is_empty() {
                for pkt in build_custom_cps_packets(custom_i_packets, seed, seed as u32) {
                    let _ = udp.send(&pkt).await;
                    telemetry.tx_bytes.fetch_add(pkt.len() as u64, Ordering::Relaxed);
                }
            } else {
                for pkt in build_i1_decoy_packets(effective_i1, seed) {
                    let _ = udp.send(&pkt).await;
                    telemetry.tx_bytes.fetch_add(pkt.len() as u64, Ordering::Relaxed);
                }
            }
        }
        WarpCascadePhase::Phase2Http2TcpFallback => {
            telemetry.phase_code.store(2, Ordering::Release);
            telemetry.escalated_phase2_h2.store(true, Ordering::Release);
        }
    }
    let init_pkt = noise.format_initiation();
    telemetry.tx_bytes.fetch_add(init_pkt.len() as u64, Ordering::Relaxed);
    udp.send(&init_pkt).await?;
    Ok(udp)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{MockWgResponder, generate_x25519_keypair};
    use tokio::net::UdpSocket;

    #[test]
    fn verified_ru_warp_endpoints_exclude_all_blacklisted_ports_and_hosts() {
        assert!(!VERIFIED_RU_WARP_ENDPOINTS.is_empty());
        for ep in VERIFIED_RU_WARP_ENDPOINTS {
            assert!(!ep.contains(":2408"), "blacklisted port 2408 in {ep}");
            assert!(!ep.contains(":1701"), "blacklisted port 1701 in {ep}");
            assert!(!ep.contains(":8095"), "MASQUE-only port 8095 in {ep}");
            assert!(!ep.contains(":8443"), "MASQUE-only port 8443 in {ep}");
            assert!(!ep.contains("162.159.198."), "MASQUE-only 162.159.198.x in {ep}");
            assert!(!ep.contains("tribukvy"), "blacklisted relay in {ep}");
            assert!(ep.parse::<SocketAddr>().is_ok(), "invalid addr {ep}");
        }
    }

    #[test]
    fn live_3_phase_awg_tunnel_escalates_through_phase1_stun_burst_and_exchanges_ip_packets() {
        let rt = RuntimeBuilder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();

        rt.block_on(async {
            let (c_priv, c_pub) = generate_x25519_keypair();
            let (s_priv, s_pub) = generate_x25519_keypair();
            let mock_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let mock_addr = mock_udp.local_addr().unwrap();

            // Mock responder intentionally ignores Phase 0 SrcPort #1, then responds after
            // Phase 1 STUN decoy burst + new SrcPort #2!
            let server_task = tokio::spawn(async move {
                let mut responder = MockWgResponder::new(s_priv, c_pub, 0, 0, 1, 2, 4);
                let mut buf = [0u8; 2048];
                let mut first_port: Option<u16> = None;
                let mut saw_stun_burst = 0usize;
                let mut client_addr: Option<SocketAddr> = None;

                while saw_stun_burst < 6 || client_addr.is_none() {
                    let (n, peer) = tokio::time::timeout(Duration::from_secs(4), mock_udp.recv_from(&mut buf))
                        .await
                        .unwrap()
                        .unwrap();
                    let p = &buf[..n];
                    if p.len() == 148 && p[0] == 0x01 {
                        match first_port {
                            None => {
                                // Drop Phase 0 handshake to trigger Phase 1 after 800ms
                                first_port = Some(peer.port());
                            }
                            Some(p0) if peer.port() != p0 => {
                                let resp = responder.handle_initiation(p).unwrap();
                                assert_eq!(responder.observed_reserved, [7, 8, 9]);
                                mock_udp.send_to(&resp, peer).await.unwrap();
                                client_addr = Some(peer);
                            }
                            _ => {}
                        }
                    } else if p.len() >= 28 && &p[4..8] == &[0x21, 0x12, 0xA4, 0x42] {
                        saw_stun_burst += 1;
                    }
                }
                assert!(saw_stun_burst >= 6, "saw_stun_burst={saw_stun_burst}");
                let peer = client_addr.unwrap();

                // Wait for encrypted L3 IPv4 packet and echo reply back inside encrypted WG Type 4
                loop {
                    let (n, src) = mock_udp.recv_from(&mut buf).await.unwrap();
                    if src == peer && buf[0] == 0x04 {
                        let inner = responder.decapsulate_from_client(&buf[..n]).unwrap();
                        if !inner.is_empty() {
                            let mut reply = inner.clone();
                            reply[12..16].copy_from_slice(&[1, 1, 1, 1]);
                            reply[16..20].copy_from_slice(&[172, 16, 0, 2]);
                            let wire = responder.encapsulate_to_client(&reply);
                            mock_udp.send_to(&wire, peer).await.unwrap();
                            break;
                        }
                    }
                }
            });

            let cache = Arc::new(WarpDegradationCache::default());
            let (in_tx, mut in_rx) = mpsc::channel::<Vec<u8>>(32);
            let wakeup = Arc::new(tokio::sync::Notify::new());
            let cfg = AwgTunnelConfig {
                endpoints: vec![mock_addr],
                local_private_key: c_priv,
                peer_public_key: s_pub,
                preshared_key: [0u8; 32],
                warp_reserved: [7, 8, 9],
                address_v4: Ipv4Addr::new(172, 16, 0, 2),
                address_v6: None,
                network_key: "lte_25001".into(),
                is_cloudflare_anycast: true,
                s1: 0,
                s2: 0,
                jc: 0,
                jmin: 0,
                jmax: 0,
                h1: 1,
                h2: 2,
                h3: 3,
                h4: 4,
                screen_on: true,
                i1_preset: AwgI1Preset::Auto,
                custom_i_packets: Vec::new(),
                disable_i1_decoy: false,
                disable_junk: false,
            };

            let handle = spawn_awg_tunnel_on_current_runtime(
                cfg,
                Arc::clone(&cache),
                in_tx,
                wakeup,
            );

            // Queue an outbound L3 packet while Phase 0 -> Phase 1 handshake runs
            let mut l3_pkt = vec![0x45u8; 28];
            l3_pkt[2..4].copy_from_slice(&28u16.to_be_bytes());
            l3_pkt[12..16].copy_from_slice(&[172, 16, 0, 2]);
            l3_pkt[16..20].copy_from_slice(&[1, 1, 1, 1]);
            assert!(handle.try_send_outbound(l3_pkt));

            let echoed = tokio::time::timeout(Duration::from_secs(4), in_rx.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&echoed[12..16], &[1, 1, 1, 1]);
            assert_eq!(handle.telemetry.phase_code.load(Ordering::Acquire), 1);
            assert!(handle.telemetry.stun_bursts_sent.load(Ordering::Acquire) >= 1);
            assert!(cache.should_start_with_phase1("lte_25001"));

            handle.stop();
            server_task.await.unwrap();
        });
    }

    #[test]
    fn awg_junk_packets_respect_count_bounds_and_avoid_wg_types() {
        assert!(crate::stun_burst::build_awg_junk_packets(0, 40, 70, 1).is_empty());
        let pkts = crate::stun_burst::build_awg_junk_packets(4, 40, 70, 123);
        assert_eq!(pkts.len(), 4);
        for pkt in &pkts {
            assert!(pkt.len() >= 40 && pkt.len() <= 70, "unexpected len={}", pkt.len());
            assert!(!(1..=4).contains(&pkt[0]), "byte0 collided with WG type: {}", pkt[0]);
        }
    }

    #[test]
    fn phase0_sends_prehandshake_junk_before_initiation_when_configured() {
        let rt = RuntimeBuilder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();

        rt.block_on(async {
            let (c_priv, c_pub) = generate_x25519_keypair();
            let (s_priv, s_pub) = generate_x25519_keypair();
            let mock_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let mock_addr = mock_udp.local_addr().unwrap();

            let server_task = tokio::spawn(async move {
                let mut responder = MockWgResponder::new(s_priv, c_pub, 0, 0, 1, 2, 4);
                let mut buf = [0u8; 2048];
                let mut junk_seen = 0usize;
                loop {
                    let (n, peer) = tokio::time::timeout(Duration::from_secs(3), mock_udp.recv_from(&mut buf))
                        .await
                        .unwrap()
                        .unwrap();
                    let p = &buf[..n];
                    if p.len() == 148 && p[0] == 0x01 {
                        assert_eq!(junk_seen, 4, "expected 4 junk packets before WG initiation");
                        let resp = responder.handle_initiation(p).unwrap();
                        mock_udp.send_to(&resp, peer).await.unwrap();
                        break;
                    } else {
                        assert!(p.len() >= 40 && p.len() <= 70, "unexpected junk len={}", p.len());
                        assert!(!(1..=4).contains(&p[0]));
                        junk_seen += 1;
                    }
                }
            });

            let cache = Arc::new(WarpDegradationCache::default());
            let (in_tx, _in_rx) = mpsc::channel::<Vec<u8>>(8);
            let wakeup = Arc::new(tokio::sync::Notify::new());
            let cfg = AwgTunnelConfig {
                endpoints: vec![mock_addr],
                local_private_key: c_priv,
                peer_public_key: s_pub,
                preshared_key: [0u8; 32],
                warp_reserved: [1, 2, 3],
                address_v4: Ipv4Addr::new(172, 16, 0, 2),
                address_v6: None,
                network_key: "junk_test_net".into(),
                is_cloudflare_anycast: true,
                s1: 0,
                s2: 0,
                jc: 4,
                jmin: 40,
                jmax: 70,
                h1: 1,
                h2: 2,
                h3: 3,
                h4: 4,
                screen_on: true,
                i1_preset: AwgI1Preset::Auto,
                custom_i_packets: Vec::new(),
                disable_i1_decoy: false,
                disable_junk: false,
            };

            let handle = spawn_awg_tunnel_on_current_runtime(cfg, cache, in_tx, wakeup);
            let deadline = Instant::now() + Duration::from_secs(3);
            while !handle.telemetry.connected.load(Ordering::Acquire) {
                assert!(Instant::now() < deadline, "Phase 0 AWG handshake timed out");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            assert_eq!(handle.telemetry.phase_code.load(Ordering::Acquire), 0);
            handle.stop();
            server_task.await.unwrap();
        });
    }

    #[test]
    fn parallel_awg_race_wins_immediately_despite_dead_primary_endpoints() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let (c_priv, c_pub) = generate_x25519_keypair();
            let (s_priv, s_pub) = generate_x25519_keypair();

            // Dead endpoints that never respond + one live mock responder as 3rd endpoint
            let dead1 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let dead2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let dead1_addr = dead1.local_addr().unwrap();
            let dead2_addr = dead2.local_addr().unwrap();

            let live_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let live_addr = live_sock.local_addr().unwrap();

            let srv = tokio::spawn(async move {
                let mut responder = MockWgResponder::new(s_priv, c_pub, 0, 0, 1, 2, 4);
                let mut buf = [0u8; 2048];
                let (n, peer) = live_sock.recv_from(&mut buf).await.unwrap();
                let resp = responder.handle_initiation(&buf[..n]).unwrap();
                live_sock.send_to(&resp, peer).await.unwrap();
            });

            let cache = Arc::new(WarpDegradationCache::default());
            let (in_tx, _in_rx) = mpsc::channel::<Vec<u8>>(8);
            let wakeup = Arc::new(tokio::sync::Notify::new());
            let cfg = AwgTunnelConfig {
                endpoints: vec![dead1_addr, dead2_addr, live_addr],
                local_private_key: c_priv,
                peer_public_key: s_pub,
                preshared_key: [0u8; 32],
                warp_reserved: [7, 8, 9],
                address_v4: Ipv4Addr::new(172, 16, 0, 2),
                address_v6: None,
                network_key: "race_net".into(),
                is_cloudflare_anycast: true,
                s1: 0,
                s2: 0,
                jc: 0,
                jmin: 0,
                jmax: 0,
                h1: 1,
                h2: 2,
                h3: 3,
                h4: 4,
                screen_on: true,
                i1_preset: AwgI1Preset::Off,
                custom_i_packets: Vec::new(),
                disable_i1_decoy: true,
                disable_junk: true,
            };

            let t0 = Instant::now();
            let handle = spawn_awg_tunnel_on_current_runtime(cfg, cache, in_tx, wakeup);
            let deadline = Instant::now() + Duration::from_secs(2);
            while !handle.telemetry.connected.load(Ordering::Acquire) {
                assert!(Instant::now() < deadline, "Parallel AWG race did not win within 2s");
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
            assert!(t0.elapsed() < Duration::from_millis(1500));
            handle.stop();
            srv.await.unwrap();
        });
    }

    #[test]
    fn awg_exhausts_all_endpoints_and_keeps_batch_racing_until_late_endpoint_replies() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let (c_priv, c_pub) = generate_x25519_keypair();
            let (s_priv, s_pub) = generate_x25519_keypair();

            let mut dead_socks = Vec::new();
            let mut endpoints = Vec::new();
            for _ in 0..5 {
                let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                endpoints.push(s.local_addr().unwrap());
                dead_socks.push(s);
            }
            let live_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let live_addr = live_sock.local_addr().unwrap();
            endpoints.push(live_addr);

            let srv = tokio::spawn(async move {
                let mut responder = MockWgResponder::new(s_priv, c_pub, 0, 0, 1, 2, 4);
                let mut buf = [0u8; 2048];
                let (n, peer) = live_sock.recv_from(&mut buf).await.unwrap();
                let resp = responder.handle_initiation(&buf[..n]).unwrap();
                live_sock.send_to(&resp, peer).await.unwrap();
            });

            let cache = Arc::new(WarpDegradationCache::default());
            let (in_tx, _in_rx) = mpsc::channel::<Vec<u8>>(8);
            let wakeup = Arc::new(tokio::sync::Notify::new());
            let cfg = AwgTunnelConfig {
                endpoints,
                local_private_key: c_priv,
                peer_public_key: s_pub,
                preshared_key: [0u8; 32],
                warp_reserved: [7, 8, 9],
                address_v4: Ipv4Addr::new(172, 16, 0, 2),
                address_v6: None,
                network_key: "late_race_net".into(),
                is_cloudflare_anycast: true,
                s1: 0,
                s2: 0,
                jc: 0,
                jmin: 0,
                jmax: 0,
                h1: 1,
                h2: 2,
                h3: 3,
                h4: 4,
                screen_on: true,
                i1_preset: AwgI1Preset::Off,
                custom_i_packets: Vec::new(),
                disable_i1_decoy: true,
                disable_junk: true,
            };

            let handle = spawn_awg_tunnel_on_current_runtime(cfg, cache, in_tx, wakeup);
            let deadline = Instant::now() + Duration::from_secs(6);
            while !handle.telemetry.connected.load(Ordering::Acquire) {
                assert!(
                    Instant::now() < deadline,
                    "AWG did not reach live endpoint #6 across parallel batches within 6s"
                );
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            assert!(
                !handle.telemetry.escalated_phase2_h2.load(Ordering::Acquire),
                "escalated_phase2_h2 must stay false when endpoint #6 answers before all endpoints fail"
            );
            handle.stop();
            srv.await.unwrap();
            drop(dead_socks);
        });
    }

    #[test]
    fn phase0_sends_custom_cps_i1_packet_before_initiation() {
        let rt = RuntimeBuilder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();

        rt.block_on(async {
            let (c_priv, c_pub) = generate_x25519_keypair();
            let (s_priv, s_pub) = generate_x25519_keypair();
            let mock_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let mock_addr = mock_udp.local_addr().unwrap();

            let server_task = tokio::spawn(async move {
                let mut responder = MockWgResponder::new(s_priv, c_pub, 0, 0, 1, 2, 4);
                let mut buf = [0u8; 2048];
                let mut saw_custom_i1 = false;
                loop {
                    let (n, peer) = tokio::time::timeout(Duration::from_secs(3), mock_udp.recv_from(&mut buf))
                        .await
                        .unwrap()
                        .unwrap();
                    let p = &buf[..n];
                    if p == [0xCE, 0x00, 0x00, 0x00, 0x01, 0xDE, 0xAD, 0xBE, 0xEF] {
                        saw_custom_i1 = true;
                    } else if p.len() == 148 && p[0] == 0x01 {
                        assert!(saw_custom_i1, "expected custom CPS I1 before WG initiation");
                        let resp = responder.handle_initiation(p).unwrap();
                        mock_udp.send_to(&resp, peer).await.unwrap();
                        break;
                    }
                }
            });

            let cache = Arc::new(WarpDegradationCache::default());
            let (in_tx, _in_rx) = mpsc::channel::<Vec<u8>>(8);
            let wakeup = Arc::new(tokio::sync::Notify::new());
            let cfg = AwgTunnelConfig {
                endpoints: vec![mock_addr],
                local_private_key: c_priv,
                peer_public_key: s_pub,
                preshared_key: [0u8; 32],
                warp_reserved: [1, 2, 3],
                address_v4: Ipv4Addr::new(172, 16, 0, 2),
                address_v6: None,
                network_key: "custom_i1_net".into(),
                is_cloudflare_anycast: true,
                s1: 0,
                s2: 0,
                jc: 0,
                jmin: 0,
                jmax: 0,
                h1: 1,
                h2: 2,
                h3: 3,
                h4: 4,
                screen_on: true,
                i1_preset: AwgI1Preset::Off,
                custom_i_packets: vec!["<b 0xce00000001deadbeef>".into()],
                disable_i1_decoy: false,
                disable_junk: true,
            };

            let handle = spawn_awg_tunnel_on_current_runtime(cfg, cache, in_tx, wakeup);
            let deadline = Instant::now() + Duration::from_secs(3);
            while !handle.telemetry.connected.load(Ordering::Acquire) {
                assert!(Instant::now() < deadline, "Phase 0 custom I1 handshake timed out");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            handle.stop();
            server_task.await.unwrap();
        });
    }

    #[test]
    fn single_endpoint_retries_rapidly_without_15s_cooldown_and_recovers_on_later_attempt() {
        assert_eq!(min_attempts_before_cooldown(1), 4);
        assert_eq!(min_attempts_before_cooldown(2), 4);
        assert_eq!(min_attempts_before_cooldown(6), 6);
        assert_eq!(min_attempts_before_cooldown(14), 14);
        assert_eq!(post_cycle_cooldown(1, true), Duration::from_secs(4));
        assert_eq!(post_cycle_cooldown(1, false), Duration::from_secs(15));
        assert_eq!(post_cycle_cooldown(4, true), Duration::from_secs(15));

        let rt = RuntimeBuilder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();

        rt.block_on(async {
            let (c_priv, c_pub) = generate_x25519_keypair();
            let (s_priv, s_pub) = generate_x25519_keypair();
            let mock_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let mock_addr = mock_udp.local_addr().unwrap();

            let server_task = tokio::spawn(async move {
                let mut responder = MockWgResponder::new(s_priv, c_pub, 0, 0, 1, 2, 4);
                let mut buf = [0u8; 2048];
                let mut seen_initiations = 0usize;
                loop {
                    let (n, peer) = tokio::time::timeout(Duration::from_secs(5), mock_udp.recv_from(&mut buf))
                        .await
                        .unwrap()
                        .unwrap();
                    let p = &buf[..n];
                    if p.len() == 148 && p[0] == 0x01 {
                        seen_initiations += 1;
                        if seen_initiations < 3 {
                            continue;
                        }
                        let resp = responder.handle_initiation(p).unwrap();
                        mock_udp.send_to(&resp, peer).await.unwrap();
                        break;
                    }
                }
                seen_initiations
            });

            let cache = Arc::new(WarpDegradationCache::default());
            let (in_tx, _in_rx) = mpsc::channel::<Vec<u8>>(8);
            let wakeup = Arc::new(tokio::sync::Notify::new());
            let cfg = AwgTunnelConfig {
                endpoints: vec![mock_addr],
                local_private_key: c_priv,
                peer_public_key: s_pub,
                preshared_key: [0u8; 32],
                warp_reserved: [1, 2, 3],
                address_v4: Ipv4Addr::new(172, 16, 0, 2),
                address_v6: None,
                network_key: "single_ep_retry_net".into(),
                is_cloudflare_anycast: true,
                s1: 0,
                s2: 0,
                jc: 0,
                jmin: 0,
                jmax: 0,
                h1: 1,
                h2: 2,
                h3: 3,
                h4: 4,
                screen_on: true,
                i1_preset: AwgI1Preset::Off,
                custom_i_packets: Vec::new(),
                disable_i1_decoy: true,
                disable_junk: true,
            };

            let handle = spawn_awg_tunnel_on_current_runtime(cfg, cache, in_tx, wakeup);
            let deadline = Instant::now() + Duration::from_secs(6);
            while !handle.telemetry.connected.load(Ordering::Acquire) {
                assert!(
                    Instant::now() < deadline,
                    "single-endpoint AWG did not recover rapidly within 6s"
                );
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            assert!(
                !handle.telemetry.escalated_phase2_h2.load(Ordering::Acquire),
                "escalated_phase2_h2 must stay false when single endpoint recovers before 4 failed attempts"
            );
            handle.stop();
            let seen = server_task.await.unwrap();
            assert_eq!(seen, 3);
        });
    }

    #[test]
    fn probe_awg_handshake_measures_true_phase1_rtt_and_retries_single_endpoint() {
        let rt = RuntimeBuilder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();

        rt.block_on(async {
            let (c_priv, c_pub) = generate_x25519_keypair();
            let (s_priv, s_pub) = generate_x25519_keypair();
            let mock_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let mock_addr = mock_udp.local_addr().unwrap();

            let server_task = tokio::spawn(async move {
                let mut responder = MockWgResponder::new(s_priv, c_pub, 0, 0, 1, 2, 4);
                let mut buf = [0u8; 2048];
                let mut seen_initiations = 0usize;
                loop {
                    let (n, peer) = tokio::time::timeout(Duration::from_secs(5), mock_udp.recv_from(&mut buf))
                        .await
                        .unwrap()
                        .unwrap();
                    let p = &buf[..n];
                    if p.len() == 148 && p[0] == 0x01 {
                        seen_initiations += 1;
                        if seen_initiations < 3 {
                            continue;
                        }
                        let resp = responder.handle_initiation(p).unwrap();
                        mock_udp.send_to(&resp, peer).await.unwrap();
                        break;
                    }
                }
                seen_initiations
            });

            let cfg = AwgTunnelConfig {
                endpoints: vec![mock_addr],
                local_private_key: c_priv,
                peer_public_key: s_pub,
                preshared_key: [0u8; 32],
                warp_reserved: [1, 2, 3],
                address_v4: Ipv4Addr::new(172, 16, 0, 2),
                address_v6: None,
                network_key: "probe_single_ep_rtt".into(),
                is_cloudflare_anycast: true,
                s1: 0,
                s2: 0,
                jc: 0,
                jmin: 0,
                jmax: 0,
                h1: 1,
                h2: 2,
                h3: 3,
                h4: 4,
                screen_on: true,
                i1_preset: AwgI1Preset::Off,
                custom_i_packets: Vec::new(),
                disable_i1_decoy: true,
                disable_junk: true,
            };

            let (ep, rtt_ms) = probe_awg_handshake(&cfg, Duration::from_millis(4_500))
                .await
                .expect("probe should retry single endpoint and succeed on 3rd initiation");
            assert_eq!(ep, mock_addr);
            assert!(rtt_ms >= 1, "expected positive RTT, got {rtt_ms}");
            assert!(
                rtt_ms < 500,
                "expected true per-attempt wire RTT (<500ms), got {rtt_ms}ms"
            );
            let seen = server_task.await.unwrap();
            assert_eq!(seen, 3);
        });
    }
}
