//! Async 3-phase anti-ML TSPU WireGuard/AmneziaWG tunnel engine with per-network degradation
//! caching, immediate pre-handshake packet buffering, Keepalive & Rekey timers, and H2 escalation signaling.

use std::collections::{HashMap, VecDeque};
use std::future::Future;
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
use crate::endpoint_history::{DATA_BLACKHOLE_PENALTY, FAILURE_TTL, Observation, Round, candidates};
use crate::stun_burst::{
    AwgI1Preset, build_custom_cps_packets, build_i1_decoy_packets, open_protected_udp,
    send_low_ttl_stun_decoy_burst,
};
use crate::{
    PHASE0_STANDARD_TIMEOUT_MS, PHASE1_DECOY_BURST_TIMEOUT_MS, WarpCascadePhase, select_warp_phase,
};

#[path = "control.rs"]
mod control;
#[path = "session_io.rs"]
mod session_io;
#[path = "relay_watch.rs"]
mod relay_watch;
#[path = "path_trace.rs"]
mod path_trace;
#[path = "delivery.rs"]
mod delivery;
use delivery::Delivery;
pub use delivery::AwgWriteWatch;
#[path = "https_recovery.rs"]
mod https_recovery;
use https_recovery::HttpsRetries;
#[path = "reserve.rs"]
mod reserve;
use reserve::{FirstReserve, ReserveRace, reserve_batch};
#[path = "mobile_batch.rs"]
mod mobile_batch;
#[path = "mobile_start.rs"]
mod mobile_start;
#[path = "handover_check.rs"]
mod handover_check;
#[path = "personal_dns.rs"]
mod personal_dns;
#[path = "readiness.rs"]
mod readiness;
#[path = "start_attempts.rs"]
mod start_attempts;
use start_attempts::{Initiations, LocalRetry};

const MAX_CACHE_NETWORKS: usize = 32;
const MAX_PENDING_L3_PACKETS: usize = 64;
const REKEY_AFTER_SECS: u64 = 120;
const REJECT_AFTER_SECS: u64 = 180;
const STALE_AFTER_SECS: u64 = 135;

fn endpoint_batch(
    endpoints: &[SocketAddr],
    start: usize,
    penalized: &HashMap<SocketAddr, Instant>,
) -> Vec<SocketAddr> {
    if endpoints.len() < 2 {
        return Vec::new();
    }
    let count = endpoints.len().min(4);
    let mut batch = Vec::with_capacity(count);
    for offset in 0..endpoints.len() {
        let candidate = endpoints[(start + offset) % endpoints.len()];
        if !penalized.contains_key(&candidate) && !batch.contains(&candidate) {
            batch.push(candidate);
            if batch.len() == count {
                break;
            }
        }
    }
    // Keep the original last resort only if every candidate is cooling down.
    if batch.is_empty() {
        for offset in 0..count {
            let candidate = endpoints[(start + offset) % endpoints.len()];
            if !batch.contains(&candidate) {
                batch.push(candidate);
            }
        }
    }
    batch
}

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
    pub allow_endpoint_fallback: bool,
    pub multiple_profile_endpoints: bool,
    pub s1: u16,
    pub s2: u16,
    pub s3: u16,
    pub s4: u16,
    pub jc: u8,
    pub jmin: u16,
    pub jmax: u16,
    pub h1: u32,
    pub h1_max: u32,
    pub h2: u32,
    pub h2_max: u32,
    pub h3: u32,
    pub h3_max: u32,
    pub h4: u32,
    pub h4_max: u32,
    pub dns_v4: Option<Ipv4Addr>,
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
            && self.allow_endpoint_fallback == other.allow_endpoint_fallback
            && self.multiple_profile_endpoints == other.multiple_profile_endpoints
            && self.s1 == other.s1
            && self.s2 == other.s2
            && self.s3 == other.s3
            && self.s4 == other.s4
            && self.jc == other.jc
            && self.jmin == other.jmin
            && self.jmax == other.jmax
            && self.h1 == other.h1
            && self.h1_max == other.h1_max
            && self.h2 == other.h2
            && self.h2_max == other.h2_max
            && self.h3 == other.h3
            && self.h3_max == other.h3_max
            && self.h4 == other.h4
            && self.h4_max == other.h4_max
            && self.dns_v4 == other.dns_v4
            && self.i1_preset == other.i1_preset
            && self.custom_i_packets == other.custom_i_packets
            && self.disable_i1_decoy == other.disable_i1_decoy
            && self.disable_junk == other.disable_junk
    }

    fn can_recover_endpoint(&self, pool: &[SocketAddr], current: SocketAddr) -> bool {
        self.is_cloudflare_anycast && self.allow_endpoint_fallback
            && pool.iter().any(|ep| *ep != current)
    }

    pub fn into_noise_config(&self) -> NoiseWireConfig {
        let has_custom_awg_wire_params = self.s1 > 0
            || self.s2 > 0
            || self.s3 > 0
            || self.s4 > 0
            || self.h1 != 1
            || self.h2 != 2
            || self.h3 != 3
            || self.h4 != 4
            || self.h1_max > self.h1
            || self.h2_max > self.h2
            || self.h3_max > self.h3
            || self.h4_max > self.h4
            || self.preshared_key != [0u8; 32];
        if self.is_cloudflare_anycast && !has_custom_awg_wire_params {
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
                s3: self.s3,
                s4: self.s4,
                h1: self.h1,
                h1_max: self.h1_max.max(self.h1),
                h2: self.h2,
                h2_max: self.h2_max.max(self.h2),
                h3: self.h3,
                h3_max: self.h3_max.max(self.h3),
                h4: self.h4,
                h4_max: self.h4_max.max(self.h4),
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
    relay_epoch: AtomicU64,
    selective_split: AtomicBool,
    pub phase_code: AtomicU8, // 0 = standard, 1 = stun_burst, 2 = h2_escalated
    pub connected: AtomicBool,
    pub escalated_phase2_h2: AtomicBool,
    pub handshakes_ok: AtomicU64,
    pub stun_bursts_sent: AtomicU64,
    pub rx_bytes: AtomicU64,
    pub tx_bytes: AtomicU64,
    sample: Mutex<Arc<AwgNetworkSample>>,
    writes: Arc<AwgWriteWatch>,
}

#[derive(Debug, Default)]
pub struct AwgSampleSnapshot {
    pub network: String,
    pub tcp_data_age_ms: Option<i64>,
    pub tcp_data_packets: u64,
    pub issue: &'static str,
    pub issue_age_ms: Option<i64>,
    pub issue_count: u64,
}

#[derive(Debug)]
struct AwgNetworkSample {
    hybrid_handover: bool,
    generation: u64,
    network: String,
    started: Instant,
    last_data_ms: AtomicU64,
    packets: AtomicU64,
    issue: Mutex<Option<(&'static str, Instant, u64)>>,
}

impl Default for AwgNetworkSample {
    fn default() -> Self {
        static NEXT_GENERATION: AtomicU64 = AtomicU64::new(1);
        Self {
            hybrid_handover: false,
            generation: NEXT_GENERATION.fetch_add(1, Ordering::Relaxed),
            network: String::new(),
            started: Instant::now(),
            last_data_ms: AtomicU64::new(0),
            packets: AtomicU64::new(0),
            issue: Mutex::new(None),
        }
    }
}

impl AwgNetworkSample {
    fn recovery_window(&self, initial_generation: u64, now: Instant) -> bool {
        (self.generation != initial_generation || self.network.starts_with("cell_"))
            && now.duration_since(self.started) <= Duration::from_secs(60)
    }

    fn new(key: &str) -> Self {
        // Only canonical network handles may enter the telemetry JSON.
        let valid = key.split_once('_').is_some_and(|(kind, id)| {
            matches!(kind, "wifi" | "cell") && id.bytes().all(|b| b.is_ascii_digit())
                && id.parse::<u64>().is_ok_and(|n| n != 0)
        });
        Self { network: if valid { key.to_owned() } else { String::new() }, ..Self::default() }
    }

    fn queued_tcp(&self, received_at: Instant) {
        let ms = received_at.duration_since(self.started).as_millis() as u64;
        self.last_data_ms.store(ms, Ordering::Relaxed);
        self.packets.fetch_add(1, Ordering::Release);
    }

    fn record_issue(&self, reason: &'static str, now: Instant) {
        let mut issue = self.issue.lock();
        let count = issue.as_ref().map_or(1, |evt| evt.2.saturating_add(1));
        *issue = Some((reason, now, count));
    }

    fn snapshot(&self) -> AwgSampleSnapshot {
        let issue = *self.issue.lock();
        let packets = self.packets.load(Ordering::Acquire);
        let last = self.last_data_ms.load(Ordering::Relaxed);
        let now = Instant::now();
        let elapsed_ms = now.duration_since(self.started).as_millis() as u64;
        AwgSampleSnapshot {
            network: self.network.clone(),
            tcp_data_age_ms: (packets != 0).then(|| elapsed_ms.saturating_sub(last) as i64),
            tcp_data_packets: packets,
            issue: issue.map_or("", |evt| evt.0),
            issue_age_ms: issue.map(|evt| now.duration_since(evt.1).as_millis() as i64),
            issue_count: issue.map_or(0, |evt| evt.2),
        }
    }
}

impl AwgTunnelTelemetry {
    // A generation owns its own counters. No lock or allocation on the packet path.
    fn reset_sample(&self, key: &str) -> Arc<AwgNetworkSample> {
        // Failure of the previous link says nothing about UDP on this generation.
        self.phase_code.store(0, Ordering::Release);
        self.escalated_phase2_h2.store(false, Ordering::Release);
        let mut previous = self.sample.lock();
        let mut sample = AwgNetworkSample::new(key);
        sample.hybrid_handover = previous.network.starts_with("wifi_")
            && sample.network.starts_with("cell_")
            && self.selective_split.load(Ordering::Acquire);
        let next = Arc::new(sample);
        *previous = Arc::clone(&next);
        next
    }

    pub fn set_relay_mode(&self, selective: bool) {
        self.selective_split.store(selective, Ordering::Release);
        self.relay_epoch.fetch_add(1, Ordering::AcqRel);
    }

    pub fn sample_snapshot(&self) -> AwgSampleSnapshot {
        self.sample.lock().snapshot()
    }
}

#[derive(Debug, Clone)]
pub enum AwgControlEvent {
    Handover { network_key: String },
    ClockChanged,
    ScreenState { screen_on: bool },
}

pub struct AwgTunnelHandle {
    pub telemetry: Arc<AwgTunnelTelemetry>,
    outbound_tx: mpsc::Sender<session_io::Outbound>,
    ctrl_tx: control::Sender,
    shutdown_tx: watch::Sender<bool>,
}

impl AwgTunnelHandle {
    pub fn try_send_outbound(&self, ip_pkt: Vec<u8>) -> bool {
        self.try_send_routed(ip_pkt, None)
    }

    /// The optional destination is a routing hint, never a delivery acknowledgement.
    pub fn try_send_routed(&self, packet: Vec<u8>, relay: Option<IpAddr>) -> bool {
        let relay = relay.map(|ip| (ip, self.telemetry.relay_epoch.load(Ordering::Acquire)));
        self.outbound_tx.try_send(session_io::Outbound { packet, relay }).is_ok()
    }

    pub fn notify_control(&self, ev: AwgControlEvent) {
        self.ctrl_tx.send(ev);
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
    spawn_awg_tunnel_with_writes(cfg, cache, inbound_l3_tx, wakeup, Arc::default())
}

/// Android's TUN pump confirms actual writes independently of the two L3 queues.
pub fn spawn_awg_tunnel_with_writes(
    cfg: AwgTunnelConfig,
    cache: Arc<WarpDegradationCache>,
    inbound_l3_tx: mpsc::Sender<Vec<u8>>,
    wakeup: Arc<tokio::sync::Notify>,
    writes: Arc<AwgWriteWatch>,
) -> AwgTunnelHandle {
    let telemetry = Arc::new(AwgTunnelTelemetry {
        writes,
        sample: Mutex::new(Arc::new(AwgNetworkSample::new(&cfg.network_key))),
        ..AwgTunnelTelemetry::default()
    });
    let (outbound_tx, outbound_rx) = mpsc::channel::<session_io::Outbound>(2048);
    let (ctrl_tx, ctrl_rx) = control::channel(cfg.screen_on);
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

type RacedEndpoint = (SocketAddr, tokio::net::UdpSocket, NoiseSession, WarpCascadePhase, u32);

enum AwgStartup {
    Race(Option<RacedEndpoint>),
    Single(io::Result<tokio::net::UdpSocket>),
}

enum AwgStartupInterrupted {
    Restart { network_key: Option<String> },
    Stop,
}

#[derive(Default)]
struct AwgDataTrace {
    dns: u8,
    other: u8,
}

impl AwgDataTrace {
    fn record(&mut self, direction: &str, packet: Option<&[u8]>, result: &str) {
        if self.dns >= 4 && self.other >= 4 {
            return;
        }
        let dns = packet.is_some_and(|packet| {
            if packet.len() < 24 || packet[0] >> 4 != 4 || !matches!(packet[9], 6 | 17) {
                return false;
            }
            let header_len = usize::from(packet[0] & 15) * 4;
            header_len >= 20
                && packet
                    .get(header_len..header_len + 4)
                    .is_some_and(|ports| ports[0..2] == [0, 53] || ports[2..4] == [0, 53])
        });
        let count = if dns { &mut self.dns } else { &mut self.other };
        if *count < 4 {
            *count += 1;
            emit_log(0, &format!("vela-awg: data_trace direction={direction} dns={dns} result={result}"));
        }
    }
}

/// Endpoint health evidence only. Keep forwarding control traffic and fragments.
fn transport_segment(packet: &[u8]) -> Option<(u8, &[u8])> {
    let (protocol, segment) = match packet.first().map(|b| b >> 4) {
        Some(4) if packet.len() >= 20 => {
            let header = usize::from(packet[0] & 15) * 4;
            let total = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
            let flags_offset = u16::from_be_bytes([packet[6], packet[7]]);
            if header < 20 || header > total || total != packet.len() || flags_offset & !0x4000 != 0 {
                return None;
            }
            (packet[9], &packet[header..])
        }
        Some(6) if packet.len() >= 40 => {
            let len = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
            if len != packet.len() - 40 {
                return None;
            }
            let mut next = packet[6];
            let mut rest = &packet[40..];
            // Hop-by-hop, routing and destination options use 8-byte units.
            while matches!(next, 0 | 43 | 60) {
                if rest.len() < 8 {
                    return None;
                }
                let offset = (usize::from(rest[1]) + 1) * 8;
                next = rest[0];
                rest = rest.get(offset..)?;
            }
            (next, rest)
        }
        _ => return None,
    };
    if segment.len() < 8 {
        return None;
    }
    Some((protocol, segment))
}

fn endpoint_segment(packet: &[u8]) -> Option<(u8, &[u8])> {
    let (protocol, segment) = transport_segment(packet)?;
    let src = u16::from_be_bytes([segment[0], segment[1]]);
    let dst = u16::from_be_bytes([segment[2], segment[3]]);
    if [src, dst].iter().any(|port| matches!(*port, 0 | 53 | 853 | 5353)) {
        return None;
    }
    Some((protocol, segment))
}

fn endpoint_payload_protocol(packet: &[u8]) -> Option<u8> {
    let (protocol, segment) = endpoint_segment(packet)?;
    has_endpoint_payload(protocol, segment).then_some(protocol)
}

#[cfg(test)]
fn is_endpoint_payload(packet: &[u8]) -> bool {
    endpoint_payload_protocol(packet).is_some()
}

fn has_endpoint_payload(protocol: u8, segment: &[u8]) -> bool {
    match protocol {
        6 if segment.len() >= 20 => {
            let header = usize::from(segment[12] >> 4) * 4;
            // Established TCP data, including a final segment with FIN.
            segment[13] & 0x16 == 0x10 && header >= 20 && header < segment.len()
        }
        17 => {
            let len = usize::from(u16::from_be_bytes([segment[4], segment[5]]));
            len > 8 && len == segment.len()
        }
        _ => false,
    }
}

/// Evidence of repeated demand without usable responses.
/// Retries of one dual-stack connection, an idle tunnel or one-way UDP cannot trigger a switch.
pub struct UnansweredSyns {
    first: Instant,
    last: Instant,
    // Destination IP and both TCP ports. Stop tracking new flows at the threshold.
    flows: [(IpAddr, [u8; 4]); 3],
    flow_count: usize,
    multiple_ips: bool,
    count: u16,
    armed: Option<Instant>,
}

impl UnansweredSyns {
    /// Record only packets sent successfully. Drop the window on usable replies,
    /// on network/session changes and whenever monitoring is suspended.
    pub fn record(window: &mut Option<Self>, packet: &[u8], now: Instant) {
        if let Some(flow) = Self::syn_flow(packet) {
            Self::record_flow(window, flow, now);
        }
    }

    fn syn_flow(packet: &[u8]) -> Option<(IpAddr, [u8; 4])> {
        let (6, tcp) = endpoint_segment(packet)? else { return None };
        if tcp.len() < 20 || tcp[13] & 0x3f != 0x02 {
            return None;
        }
        let header = usize::from(tcp[12] >> 4) * 4;
        if header < 20 || header > tcp.len() {
            return None;
        }
        let dst = if packet[0] >> 4 == 4 {
            IpAddr::V4(Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]))
        } else {
            let mut addr = [0; 16];
            addr.copy_from_slice(&packet[24..40]);
            IpAddr::V6(Ipv6Addr::from(addr))
        };
        Some((dst, [tcp[0], tcp[1], tcp[2], tcp[3]]))
    }

    fn record_flow(window: &mut Option<Self>, flow: (IpAddr, [u8; 4]), now: Instant) {
        if let Some(w) = window
            && now.duration_since(w.last) <= Duration::from_secs(8)
            && now.duration_since(w.first) <= Duration::from_secs(40)
        {
            if now.duration_since(w.last) > Duration::from_secs(4) {
                w.armed = None;
            }
            w.last = now;
            w.multiple_ips |= flow.0 != w.flows[0].0;
            if w.flow_count < w.flows.len() && !w.flows[..w.flow_count].contains(&flow) {
                w.flows[w.flow_count] = flow;
                w.flow_count += 1;
            }
            w.count = w.count.saturating_add(1);
            if w.multiple_ips && w.flow_count == w.flows.len() && w.count >= 6
                && now.duration_since(w.first) >= Duration::from_secs(10)
            {
                w.armed.get_or_insert(now);
            }
        } else {
            *window = Some(Self {
                first: now, last: now, flows: [flow; 3], flow_count: 1,
                multiple_ips: false, count: 1, armed: None,
            });
        }
    }

    // ACK and SYN-ACK protect a live tunnel without promoting it in endpoint history.
    // DNS and transport keepalives can still work while ordinary connections time out.
    fn awg_reply(window: &mut Option<Self>, packet: Option<&[u8]>) {
        if window.is_none() {
            return;
        }
        let Some((protocol, segment)) = packet.and_then(endpoint_segment) else { return };
        let active = if protocol == 6 && segment.len() >= 20 {
            let header = usize::from(segment[12] >> 4) * 4;
            (20..=segment.len()).contains(&header)
        } else {
            has_endpoint_payload(protocol, segment)
        };
        if active {
            *window = None;
        }
    }

    /// MASQUE only. A 12 s connect deadline can expire before the next SYN after 7 s.
    pub fn masque_stalled(&self, now: Instant) -> bool {
        self.stalled(now)
            || (self.multiple_ips
                && self.flow_count == self.flows.len()
                && self.count >= 12
                && self.last.duration_since(self.first) >= Duration::from_secs(3)
                && now.duration_since(self.first) >= Duration::from_secs(6)
                && (Duration::from_secs(1)..=Duration::from_secs(4)).contains(&now.duration_since(self.last)))
    }

    pub fn stalled(&self, now: Instant) -> bool {
        // Give a fresh SYN time to receive a reply, even after a burst. Ignore delayed timer ticks.
        self.armed.is_some_and(|at| now.duration_since(at) >= Duration::from_secs(2))
            && now.duration_since(self.last) <= Duration::from_secs(4)
    }
}

// Passive evidence never arms the endpoint switch. A screen transition can clear
// the active window without losing the episode or counting the same outage twice.
#[derive(Default)]
struct PassiveTcpWatch {
    window: Option<UnansweredSyns>,
    reported_at: Option<Instant>,
}

impl PassiveTcpWatch {
    fn sent(&mut self, packet: &[u8], now: Instant, active: Option<&mut Option<UnansweredSyns>>) {
        let Some(flow) = UnansweredSyns::syn_flow(packet) else { return };
        if let Some(window) = active {
            UnansweredSyns::record_flow(window, flow, now);
        }
        // After the UI's 90 s evidence window, require a whole new series to report again.
        if self.reported_at.is_some_and(|at| now.duration_since(at) > Duration::from_secs(90)) {
            self.reported_at = None;
        }
        if self.reported_at.is_none() {
            UnansweredSyns::record_flow(&mut self.window, flow, now);
        }
    }

    fn reply(&mut self, packet: &[u8]) {
        if self.window.is_none() && self.reported_at.is_none() {
            return;
        }
        let Some((6, tcp)) = endpoint_segment(packet) else { return };
        if tcp.len() < 20 {
            return;
        }
        let header = usize::from(tcp[12] >> 4) * 4;
        // A refusal (RST+ACK) is also a response. Neither control packet proves payload delivery.
        let answered = matches!(tcp[13] & 0x17, 0x12 | 0x14) && (20..=tcp.len()).contains(&header);
        if answered || has_endpoint_payload(6, tcp) {
            *self = Self::default();
        }
    }

    fn observe(&mut self, sample: &AwgNetworkSample, now: Instant, screen_on: bool, recovery: &str) {
        let Some(w) = &self.window else { return };
        if !w.stalled(now) {
            return;
        }
        sample.record_issue("tcp_unanswered", now);
        emit_log(1, &format!(
            "vela-awg: tcp_observation issue=tcp_unanswered screen_on={screen_on} recovery={recovery} syn={} duration_ms={}",
            w.count, now.duration_since(w.first).as_millis(),
        ));
        self.reported_at = Some(now);
        self.window = None;
    }
}

fn reset_endpoint_recovery(
    index: &mut usize,
    last_recovery: &mut Option<Instant>,
    penalties: &mut HashMap<SocketAddr, Instant>,
) {
    *index = 0;
    *last_recovery = None;
    penalties.clear();
}

fn queue_awg_reply(
    inbound: &mpsc::Sender<Vec<u8>>,
    packet: Vec<u8>,
    delivery: &mut Delivery,
    pending: &mut Option<Round>,
    remote: SocketAddr,
    sample: &AwgNetworkSample,
    received_at: Instant,
) -> bool {
    let Ok(permit) = inbound.try_reserve() else {
        delivery.reply(&packet, false, received_at);
        return false;
    };
    let protocol = endpoint_payload_protocol(&packet);
    delivery.reply(&packet, true, received_at);
    permit.send(packet);
    if protocol == Some(6) {
        sample.queued_tcp(received_at);
    }
    if protocol.is_some() && let Some(round) = pending.take() {
        round.observe(remote, Observation::Payload);
        emit_log(0, "vela-awg: endpoint_winner data=confirmed");
    }
    true
}

async fn send_awg_data(
    udp: &tokio::net::UdpSocket,
    wire: &[u8],
    packet: &[u8],
    delivery: &mut Delivery,
    telemetry: &AwgTunnelTelemetry,
) -> bool {
    let sent = udp.send(wire).await.is_ok_and(|n| n == wire.len());
    delivery.transmitted(packet, sent, wire.len(), telemetry, Instant::now());
    sent
}

async fn wait_for_awg_start<F: Future>(
    start: F,
    ctrl_rx: &mut control::Receiver,
    shutdown_rx: &mut watch::Receiver<bool>,
    screen_on: &watch::Sender<bool>,
) -> Result<F::Output, AwgStartupInterrupted> {
    tokio::pin!(start);
    loop {
        tokio::select! {
            biased;
            () = async { let _ = shutdown_rx.wait_for(|requested| *requested).await; } => {
                return Err(AwgStartupInterrupted::Stop);
            }
            control = ctrl_rx.recv() => match control {
                Some(AwgControlEvent::Handover { network_key }) => {
                    return Err(AwgStartupInterrupted::Restart { network_key: Some(network_key) });
                }
                Some(AwgControlEvent::ClockChanged) => {
                    return Err(AwgStartupInterrupted::Restart { network_key: None });
                }
                Some(AwgControlEvent::ScreenState { screen_on: value }) => {
                    screen_on.send_replace(value);
                }
                None => return Err(AwgStartupInterrupted::Stop),
            },
            result = &mut start => return Ok(result),
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_awg_tunnel_loop(
    mut cfg: AwgTunnelConfig,
    cache: Arc<WarpDegradationCache>,
    telemetry: Arc<AwgTunnelTelemetry>,
    mut outbound_rx: mpsc::Receiver<session_io::Outbound>,
    inbound_l3_tx: mpsc::Sender<Vec<u8>>,
    mut ctrl_rx: control::Receiver,
    mut shutdown_rx: watch::Receiver<bool>,
    wakeup: Arc<tokio::sync::Notify>,
) {
    let mut sample = Arc::clone(&telemetry.sample.lock());
    // Only Handover replaces this sample, including during a race or cooldown.
    let initial_generation = sample.generation;
    let mut passive_tcp = PassiveTcpWatch::default();
    let (mut endpoints, mut ranking) = candidates(&cfg);
    let automatic_pool = cfg.endpoints.is_empty() && cfg.is_cloudflare_anycast;
    let mut reorder = false;

    let mut endpoint_idx = 0usize;
    let mut consecutive_failed_endpoints = 0usize;
    let mut failed_since_cooldown = 0usize;
    let mut seed = 1u64;
    let mut pending_l3: VecDeque<Vec<u8>> = VecDeque::with_capacity(MAX_PENDING_L3_PACKETS);
    let mut penalized_data_endpoints: HashMap<SocketAddr, Instant> = HashMap::new();
    let mut last_stall_recovery: Option<Instant> = None;
    let mut next_reserve: Option<ReserveRace> = None;
    let mut local_retry = LocalRetry::default();
    let mut prepared_generation = None;
    let mut mobile_publication = None;
    const INITIAL_DATA_BLACKHOLE_SECS: u64 = 10;
    const INITIAL_DATA_BLACKHOLE_MIN_PKTS: u32 = 8;

    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        telemetry.connected.store(false, Ordering::Release);
        let now_loop = Instant::now();
        penalized_data_endpoints.retain(|_, until| *until > now_loop);

        if failed_since_cooldown >= min_attempts_before_cooldown(endpoints.len())
            && telemetry.escalated_phase2_h2.load(Ordering::Acquire)
        {
            reorder = true;
            failed_since_cooldown = 0;
            let sleep_fut = tokio::time::sleep(post_cycle_cooldown(endpoints.len(), cfg.screen_on));
            tokio::pin!(sleep_fut);
            tokio::select! {
                biased;
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                ctrl = ctrl_rx.recv() => {
                    match ctrl {
                        Some(AwgControlEvent::Handover { network_key }) => {
                            cfg.network_key = network_key;
                            sample = telemetry.reset_sample(&cfg.network_key);
                            passive_tcp = PassiveTcpWatch::default();
                            consecutive_failed_endpoints = 0;
                            failed_since_cooldown = 0;
                            reset_endpoint_recovery(
                                &mut endpoint_idx, &mut last_stall_recovery, &mut penalized_data_endpoints,
                            );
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

        // Never re-sort between failed batches: every address gets a turn.
        if automatic_pool {
            if ranking.is_some_and(Round::was_reset) {
                penalized_data_endpoints.clear();
                next_reserve = None;
                reorder = true;
            }
            if reorder {
                (endpoints, ranking) = candidates(&cfg);
                endpoint_idx = 0;
                reorder = false;
            }
        }
        // A cellular order belongs only to this generation. A profile has no
        // automatic history, so a handover must explicitly restore its order.
        let fresh_network = prepared_generation != Some(sample.generation);
        if fresh_network {
            // A handover can win before its accompanying screen notification.
            // The mobile startup plan already needs the latest screen state.
            cfg.screen_on = ctrl_rx.screen_on();
        }
        if fresh_network && !cfg.endpoints.is_empty() {
            endpoints.clone_from(&cfg.endpoints);
        }
        let first_group = fresh_network && endpoint_idx == 0 && penalized_data_endpoints.is_empty();
        let ranked = ranking.is_some_and(Round::has_observations);
        let mobile = first_group
            && sample.network.starts_with("cell_")
            && mobile_start::prepare(&cfg, &mut endpoints, ranked);
        if fresh_network {
            mobile_publication = mobile.then_some(sample.generation);
        }
        let mut delivery = Delivery::new(&sample, Arc::clone(&telemetry.writes));
        let mut remote = endpoints[endpoint_idx % endpoints.len()];
        let cached_phase1 = cache.should_start_with_phase1(&cfg.network_key);
        let mut initial_phase = select_warp_phase(0, cached_phase1, seed);
        seed = seed.wrapping_add(1);

        let mut noise = NoiseSession::new(cfg.into_noise_config());
        let mut udp: tokio::net::UdpSocket;

        let plan = next_reserve.take().filter(|p| p.generation == sample.generation);
        let mut first_reserve = FirstReserve::new(plan.as_ref().is_some_and(|p| p.first));
        let primary_grace = plan.as_ref().is_some_and(|p| p.primary_grace);
        let sent = Initiations::default();
        let batch = plan.as_ref().map(|p| p.batch.clone())
            .unwrap_or_else(|| endpoint_batch(&endpoints, endpoint_idx, &penalized_data_endpoints));
        // Give the current personal leader a bounded head start without
        // changing an active ranking or a reserve race.
        let personal_grace = first_group && automatic_pool && plan.is_none()
            && ranking.is_some_and(|round| round.prefers_personal_head(&sample.network, &batch));
        let (screen, screen_rx) = watch::channel(cfg.screen_on);
        let mut probe_route = None;
        let start = async {
            let deferred = !mobile && plan.is_none()
                && mobile_start::check_after_empty(&cfg, mobile_publication, sample.generation, &batch);
            if (mobile && batch.len() == 4 && plan.is_none()) || deferred {
                let order = if deferred {
                    mobile_start::Race::Deferred
                } else if personal_grace {
                    emit_log(0, "vela-awg: mobile_grace source=personal");
                    mobile_start::Race::Personal
                } else if !ranked {
                    mobile_start::Race::Preferred
                } else if automatic_pool && first_group
                    && ranking.is_some_and(|round| round.prefers_proven_mobile_head(&sample.network, &batch))
                {
                    emit_log(0, "vela-awg: mobile_grace source=payload");
                    mobile_start::Race::Proven
                } else {
                    mobile_start::Race::Ranked
                };
                emit_log(0, &format!("vela-awg: mobile_select candidates={} deferred={deferred}", batch.len()));
                let (selected, route) = Box::pin(mobile_start::select(
                    &cfg, &batch, initial_phase, seed, &telemetry, &sent, screen_rx, order,
                )).await;
                probe_route = route;
                AwgStartup::Race(selected)
            } else if (primary_grace || personal_grace) && !batch.is_empty() {
                // Handshake only. No additional readiness request.
                let race = Box::pin(mobile_start::first(
                    &cfg, &batch, initial_phase, seed, &telemetry, &sent,
                    if personal_grace { mobile_start::Race::Personal } else { mobile_start::Race::Preferred },
                ));
                AwgStartup::Race(if personal_grace {
                    tokio::time::timeout(mobile_start::RACE_LIMIT, race).await.ok().flatten()
                } else {
                    race.await
                })
            } else if !batch.is_empty() {
                AwgStartup::Race(
                    race_awg_endpoints(&cfg, &batch, initial_phase, seed, Arc::clone(&telemetry), &sent).await,
                )
            } else {
                AwgStartup::Single(open_and_initiate_phase(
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
                ).await)
            }
        };
        // The socket protector may reject every socket while Android replaces
        // a physical network. Keep the pause cancellable by handover and stop.
        let start = async {
            let outcome = start.await;
            if matches!(&outcome, AwgStartup::Race(None)) && sent.is_empty() {
                let pause = local_retry.pause();
                if local_retry.first() {
                    emit_log(1, &format!("vela-awg: startup local_failure sent=0 retry_ms={}", pause.as_millis()));
                }
                tokio::time::sleep(pause).await;
            } else {
                local_retry.reset();
            }
            outcome
        };
        let start = wait_for_awg_start(start, &mut ctrl_rx, &mut shutdown_rx, &screen).await;
        cfg.screen_on = *screen.borrow();
        if !batch.is_empty() {
            seed = seed.wrapping_add(batch.len() as u64 + 1);
        }
        let start = match start {
            Ok(start) => start,
            Err(AwgStartupInterrupted::Restart { network_key }) => {
                local_retry.reset();
                if let Some(network_key) = network_key {
                    cfg.network_key = network_key;
                    sample = telemetry.reset_sample(&cfg.network_key);
                    passive_tcp = PassiveTcpWatch::default();
                    reorder = true;
                    reset_endpoint_recovery(
                        &mut endpoint_idx, &mut last_stall_recovery, &mut penalized_data_endpoints,
                    );
                    emit_log(0, "vela-awg: handover restart stage=connecting");
                } else {
                    // A time correction leaves us on the same network.
                    // Preserve its reserve or retry the first mobile plan
                    // from the original pool, not its promoted subset.
                    next_reserve = plan;
                    if mobile {
                        reorder = automatic_pool;
                    }
                }
                consecutive_failed_endpoints = 0;
                failed_since_cooldown = 0;
                continue;
            }
            Err(AwgStartupInterrupted::Stop) => return,
        };
        // A cancelled startup did not consume this generation's first attempt.
        prepared_generation = Some(sample.generation);
        passive_tcp.window = None;
        if sample.network.starts_with("cell_") && matches!(&start, AwgStartup::Race(Some(_))) {
            delivery.path = Some(path_trace::PathTrace::new(sample.generation, Instant::now()));
        }
        match start {
            AwgStartup::Race(race_res) => {
                if let Some((win_remote, win_udp, win_noise, win_phase, rtt_ms)) = race_res {
                    remote = win_remote;
                    if let Some(round) = ranking {
                        round.observe(remote, Observation::Handshake(rtt_ms));
                        emit_log(0, &format!("vela-awg: endpoint_winner handshake_ms={rtt_ms} data=pending"));
                    }
                    udp = win_udp;
                    noise = win_noise;
                    initial_phase = win_phase;
                    if let Some(pos) = endpoints.iter().position(|&e| e == win_remote) {
                        endpoint_idx = pos;
                    }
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
                        if probe_route.is_some_and(|route| route.claimed_by_app(&queued)) {
                            probe_route = None;
                        }
                        if let Ok(wire) = noise.encapsulate_data(&queued)
                            && send_awg_data(&udp, &wire, &queued, &mut delivery, &telemetry).await
                            && !noise.has_pending_handshake()
                        {
                            // Buffered SYNs provide passive evidence, never arm a switch.
                            passive_tcp.sent(&queued, Instant::now(), None);
                        }
                    }
                } else {
                    let attempted = sent.snapshot();
                    if attempted.is_empty() {
                        // Retry the same plan once, then allow other address families.
                        if local_retry.first() {
                            next_reserve = plan;
                            if mobile {
                                // prepare() needs the original pool, not the previously
                                // promoted four. Explicit profiles reload below fresh_network.
                                reorder = automatic_pool;
                                prepared_generation = None;
                            }
                        } else {
                            endpoint_idx = endpoint_idx.wrapping_add(batch.len());
                        }
                        continue;
                    }
                    // Do not attribute a local setup error to the remote peer.
                    if let Some(round) = ranking {
                        for &candidate in &attempted {
                            round.observe(candidate, Observation::Failed);
                        }
                    }
                    consecutive_failed_endpoints = consecutive_failed_endpoints.saturating_add(attempted.len());
                    failed_since_cooldown = failed_since_cooldown.saturating_add(attempted.len());
                    let escalate_threshold = min_attempts_before_cooldown(endpoints.len());
                    if consecutive_failed_endpoints >= escalate_threshold {
                        telemetry.phase_code.store(2, Ordering::Release);
                        if !telemetry.escalated_phase2_h2.swap(true, Ordering::AcqRel) {
                            emit_log(2, &format!("vela-awg: UDP unreachable after {consecutive_failed_endpoints} endpoints; continuing AWG endpoint rotation"));
                        }
                        cache.record(&cfg.network_key, CachedWarpPhase::Phase2Http2);
                    }
                    endpoint_idx = endpoint_idx.wrapping_add(batch.len());
                    continue;
                }
            }
            AwgStartup::Single(udp_res) => {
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
        }

        let mut phase_started = Instant::now();
        let mut current_phase = initial_phase;
        let mut escalate_done_phase1 = matches!(initial_phase, WarpCascadePhase::Phase1FreshSocketStunBurst { .. });
        let mut last_rx = Instant::now();
        let mut last_tx = Instant::now();
        let mut awaiting_keepalive = false;
        let mut received_transport_pkt = false;
        let changed_at = (sample.generation != initial_generation).then_some(sample.started);
        let mut awaiting_payload = ranking;
        let can_recover = cfg.can_recover_endpoint(&endpoints, remote);
        let recovery = if !can_recover { "disabled" } else if automatic_pool { "auto" } else { "profile" };
        emit_log(0, &format!("vela-awg: tcp_watch={recovery} screen_on={}", cfg.screen_on));
        let mut unanswered_syns: Option<UnansweredSyns> = None;
        let mut https_retries = HttpsRetries::default();
        let mut relays = relay_watch::Watch::default();
        let epoch = telemetry.relay_epoch.fetch_add(1, Ordering::AcqRel).wrapping_add(1);
        let mut follow_up = None;
        let mut verified_start = None;
        let cellular = sample.network.starts_with("cell_");
        if mobile_start::take_first(&mut mobile_publication, sample.generation, remote)
            && can_recover && cfg.screen_on && noise.is_established()
        {
            emit_log(0, "vela-awg: mobile_watch awaiting_app_syn_ack");
            https_retries.enable_mobile_start(Instant::now());
            if automatic_pool && sample.hybrid_handover && probe_route.is_some()
                && telemetry.selective_split.load(Ordering::Acquire)
            {
                follow_up = Some(handover_check::FollowUp::arm(epoch, Instant::now()));
                verified_start = probe_route.filter(|r| r.verified_http).map(|_| epoch);
            }
        }
        let mut consecutive_udp_errs: u32 = 0;
        let mut last_rekey_attempt: Option<Instant> = None;
        let mut rx_buf = [0u8; 2176];
        let mut tick = tokio::time::interval(Duration::from_millis(200));

        let mut turn = session_io::Turn::default();
        'session: loop {
            let keepalive_secs = if cfg.screen_on { 25 } else { 60 };
            let work = tokio::select! {
                biased;
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        telemetry.connected.store(false, Ordering::Release);
                        return;
                    }
                    continue 'session;
                }
                ctrl = ctrl_rx.recv() => {
                    match ctrl {
                        Some(AwgControlEvent::Handover { network_key }) => {
                            cfg.network_key = network_key;
                            sample = telemetry.reset_sample(&cfg.network_key);
                            passive_tcp = PassiveTcpWatch::default();
                            reorder = true;
                            consecutive_failed_endpoints = 0;
                            failed_since_cooldown = 0;
                            reset_endpoint_recovery(
                                &mut endpoint_idx, &mut last_stall_recovery, &mut penalized_data_endpoints,
                            );
                            emit_log(0, "vela-awg: handover restart stage=session");
                            noise.reset_for_rehandshake();
                            break 'session; // Immediately open fresh protected UDP socket without tearing down TUN!
                        }
                        Some(AwgControlEvent::ClockChanged) => {
                            noise.reset_for_rehandshake();
                            break 'session;
                        }
                        Some(AwgControlEvent::ScreenState { screen_on }) => {
                            if cfg.screen_on != screen_on {
                                follow_up = None;
                                verified_start = None;
                                relays.reset();
                                unanswered_syns = None;
                                https_retries = HttpsRetries::default();
                            }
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
                    continue 'session;
                }
                work = turn.next(&mut outbound_rx, &udp, &mut rx_buf, &mut tick) => work,
            };
            match work {
                session_io::Work::Outbound(out_opt) => {
                    let Some(mut first_pkt) = out_opt else { return; };
                    for batch_idx in 0..32 {
                        let pkt_opt = if batch_idx == 0 {
                            Some(std::mem::take(&mut first_pkt))
                        } else {
                            outbound_rx.try_recv().ok()
                        };
                        let Some(session_io::Outbound { packet: pkt, relay }) = pkt_opt else { break; };
                        if probe_route.is_some_and(|route| route.claimed_by_app(&pkt)) {
                            probe_route = None;
                        }
                        // A queued relay can be the first application packet on LTE.
                        // Yield before sending, even if it predates the new session epoch.
                        handover_check::yield_to_app(&mut follow_up, relay.is_some(), probe_route.is_some());
                        if noise.is_established() {
                            if let Ok(wire) = noise.encapsulate_data(&pkt) {
                                if send_awg_data(&udp, &wire, &pkt, &mut delivery, &telemetry).await {
                                    last_tx = Instant::now();
                                    if !noise.has_pending_handshake() {
                                        passive_tcp.sent(&pkt, last_tx,
                                            (cfg.screen_on && can_recover).then_some(&mut unanswered_syns));
                                        if cfg.screen_on && can_recover {
                                            https_retries.sent(&pkt, last_tx);
                                            if cellular && let Some((ip, epoch)) = relay
                                                && epoch == telemetry.relay_epoch.load(Ordering::Acquire)
                                            {
                                                if received_transport_pkt {
                                                    relays.sent_in(epoch, ip, last_tx, &pkt);
                                                } else if sample.recovery_window(initial_generation, last_tx) {
                                                    relays.before_reply(epoch, verified_start, ip, last_tx, &pkt);
                                                }
                                            }
                                        }
                                    }
                                    awaiting_keepalive = false;
                                }
                            } else {
                                delivery.tx.record("tx", Some(&pkt), "encode_error");
                            }
                        } else {
                            if pending_l3.len() >= MAX_PENDING_L3_PACKETS {
                                pending_l3.pop_front();
                            }
                            pending_l3.push_back(pkt);
                        }
                    }
                }
                session_io::Work::Inbound(recv_res) => {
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
                                        Err(e) if e.kind() != std::io::ErrorKind::WouldBlock => {
                                            if let Some(trace) = &mut delivery.path {
                                                trace.error();
                                            }
                                            break;
                                        }
                                        _ => break,
                                    }
                                };
                                telemetry.rx_bytes.fetch_add(n as u64, Ordering::Relaxed);
                                if let Some(trace) = &mut delivery.path {
                                    trace.wire();
                                }
                                let slice = &rx_buf[..n];

                                if noise.has_pending_handshake() && noise.is_handshake_response(slice) {
                                    let was_established = noise.is_established();
                                    if noise.consume_response(slice).is_ok() {
                                        follow_up = None;
                                        verified_start = None;
                                        relays.reset();
                                        unanswered_syns = None;
                                        https_retries = HttpsRetries::default();
                                        passive_tcp.window = None;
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
                                            if sample.network.starts_with("cell_") {
                                                delivery.path = Some(path_trace::PathTrace::new(sample.generation, last_rx));
                                            }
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
                                                if probe_route.is_some_and(|route| route.claimed_by_app(&queued)) {
                                                    probe_route = None;
                                                }
                                                if let Ok(wire) = noise.encapsulate_data(&queued)
                                                    && send_awg_data(&udp, &wire, &queued, &mut delivery, &telemetry).await
                                                {
                                                    last_tx = Instant::now();
                                                    if !noise.has_pending_handshake() {
                                                        passive_tcp.sent(&queued, last_tx, None);
                                                    }
                                                }
                                            }
                                        }
                                    }
                                } else if noise.is_cookie_reply(slice) {
                                    if noise.consume_cookie_reply(slice).is_ok() {
                                        follow_up = None;
                                        verified_start = None;
                                        relays.reset();
                                        unanswered_syns = None;
                                        https_retries = HttpsRetries::default();
                                        passive_tcp.window = None;
                                        last_rx = Instant::now();
                                        if noise.has_pending_handshake() {
                                            let reinit = noise.format_initiation();
                                            let _ = udp.send(&reinit).await;
                                        }
                                    }
                                } else if noise.is_likely_responder_gone(slice) {
                                    follow_up = None;
                                    verified_start = None;
                                    relays.reset();
                                    unanswered_syns = None;
                                    https_retries = HttpsRetries::default();
                                    passive_tcp.window = None;
                                    // Immediate rekey upon Cloudflare Anycast node drain (`mirrly-warp` §6.3)
                                    noise.reset_for_rehandshake();
                                    escalate_done_phase1 = false;
                                    let reinit = noise.format_initiation();
                                    let _ = udp.send(&reinit).await;
                                    phase_started = Instant::now();
                                } else if noise.is_established() {
                                    match noise.decapsulate_data(slice) {
                                        Ok(Some(inner_ip)) => {
                                            if probe_route.is_some_and(|route| route.reply(&inner_ip)) {
                                                if let Some(pending) = &mut follow_up {
                                                    pending.reply(inner_ip);
                                                }
                                                if let Some(trace) = &mut delivery.path {
                                                    trace.filtered();
                                                }
                                                continue;
                                            }
                                            relays.reset();
                                            UnansweredSyns::awg_reply(&mut unanswered_syns, Some(&inner_ip));
                                            passive_tcp.reply(&inner_ip);
                                            last_rx = Instant::now();
                                            if cfg.screen_on && can_recover {
                                                https_retries.reply(&inner_ip, last_rx);
                                            }
                                            received_transport_pkt = true;
                                            delivery.authenticated_reply();
                                            awaiting_keepalive = false;
                                            let payload = first_reserve.pending() && endpoint_payload_protocol(&inner_ip).is_some();
                                            let queued = queue_awg_reply(
                                                &inbound_l3_tx, inner_ip, &mut delivery,
                                                &mut awaiting_payload, remote, &sample, last_rx,
                                            );
                                            if !queued {
                                                https_retries.disable_mobile_start();
                                                follow_up = None;
                                            } else if let Some(pending) = &mut follow_up {
                                                pending.application_reply();
                                            }
                                            if queued && payload {
                                                first_reserve.observe(last_rx);
                                            }
                                            delivered_any |= queued;
                                        }
                                        Ok(None) => {
                                            relays.reset();
                                            UnansweredSyns::awg_reply(&mut unanswered_syns, None);
                                            https_retries.authenticated();
                                            if let Some(trace) = &mut delivery.path {
                                                trace.keepalive();
                                            }
                                            delivery.rx.record("rx", None, "wire_keepalive");
                                            last_rx = Instant::now();
                                            received_transport_pkt = true;
                                            delivery.authenticated_reply();
                                            awaiting_keepalive = false;
                                        }
                                        Err(_) => delivery.rejected(),
                                    }
                                }
                            }
                            if delivered_any {
                                wakeup.notify_one();
                            }
                        }
                        Ok(_) => {}
                        Err(e) => {
                            if let Some(trace) = &mut delivery.path {
                                trace.error();
                            }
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
                                if let Some(round) = ranking {
                                    penalized_data_endpoints.insert(remote, Instant::now() + FAILURE_TTL);
                                    round.observe(remote, Observation::Failed);
                                    reorder = true;
                                }
                                endpoint_idx = endpoint_idx.wrapping_add(1);
                                break 'session;
                            }
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                    }
                }
                session_io::Work::Timer => {
                    delivery.tick(Instant::now());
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
                        if passive_tcp.window.is_some() && age_secs < REKEY_AFTER_SECS
                            && !noise.has_pending_handshake()
                        {
                            passive_tcp.observe(&sample, Instant::now(), cfg.screen_on, recovery);
                        }
                        // Separate from the initial handshake check. Never rotate based on silence
                        // alone, keepalives, or while a soft rekey is pending.
                        let now = Instant::now();
                        let at_network_start = sample.recovery_window(initial_generation, now);
                        let check_stall = if follow_up.is_some() && cfg.screen_on && at_network_start
                            && age_secs < REKEY_AFTER_SECS && last_stall_recovery.is_none()
                        {
                            if let Some(pending) = &mut follow_up {
                                pending.unanswered(now, delivery.unanswered, delivery.since);
                            }
                            handover_check::tick(&mut follow_up, probe_route,
                                telemetry.relay_epoch.load(Ordering::Acquire), now, last_rx, &mut noise, &udp).await
                        } else {
                            follow_up = None;
                            None
                        };
                        let https_stall = https_retries.stalled(now);
                        let repeated = if at_network_start && received_transport_pkt
                            && can_recover && cfg.screen_on
                        {
                            https_retries.repeated_groups(now)
                        } else {
                            None
                        };
                        let stalled = unanswered_syns.as_ref()
                            .filter(|window| window.stalled(now))
                            .map(|w| (w.count, w.first, "general"))
                            .or_else(|| https_stall.map(|(count, first)| (count, first, "https_retries")))
                            .or_else(|| repeated.map(|(count, first)| (count, first, "repeated_https")))
                            .or_else(|| {
                                if !received_transport_pkt || !can_recover || !cfg.screen_on {
                                    return None;
                                }
                                https_retries.handover_stall(now, changed_at, delivery.since)
                                    .map(|(count, first)| (count, first, "handover_https"))
                            })
                            .or_else(|| relays.stalled_in(telemetry.relay_epoch.load(Ordering::Acquire), now).map(|(n, first)| (n, first, "relay_udp")));
                        // This shortcut can only consume the first normal reserve,
                        // never an extra retry or an address outside the profile.
                        let mobile_stall = if stalled.is_none() && at_network_start
                            && last_stall_recovery.is_none() && received_transport_pkt
                        {
                            https_retries.mobile_stall(now, delivery.since)
                                .map(|(count, first)| (count, first, "mobile_first_flight"))
                                .or_else(|| https_retries.control_stall(
                                    now, delivery.since, delivery.unanswered,
                                )
                                    .map(|(count, first)| (count, first, "mobile_control")))
                        } else {
                            None
                        };
                        let cooldown = last_stall_recovery.filter(|t| now.duration_since(*t) < Duration::from_secs(60));
                        let first_rotation = last_stall_recovery.is_none() && at_network_start;
                        let retry = cooldown.is_some_and(|t|
                            first_reserve.allows(now, t, delivery.since, https_stall.is_some() || repeated.is_some()));
                        // Only the first automatic reserve, with a different eligible IP.
                        // Do not widen a profile, bypass cooldown, or grant an extra retry.
                        let early = if first_rotation && automatic_pool && received_transport_pkt
                            && can_recover && cfg.screen_on && stalled.is_none() && mobile_stall.is_none()
                        {
                            https_retries.first_reserve_retries(now, unanswered_syns.as_ref())
                                .map(|(count, first)| (count, first, "early_https"))
                        } else {
                            None
                        };
                        let early = early.or(check_stall.filter(|_| first_rotation && stalled.is_none()
                            && mobile_stall.is_none() && epoch == telemetry.relay_epoch.load(Ordering::Acquire)));
                        let (fresh, primary_grace) = if mobile_stall.is_some() && first_rotation && can_recover {
                            reserve::mobile_reserve(&endpoints, &batch, remote, &penalized_data_endpoints, now)
                        } else if early.is_some() || (stalled.is_some() && (first_rotation || retry) && can_recover) {
                            (reserve_batch(&endpoints, &batch, remote, &penalized_data_endpoints, now), false)
                        } else {
                            (Vec::new(), false)
                        };
                        let stalled = stalled.or(mobile_stall.or(early).filter(|_| !fresh.is_empty()));
                        if let Some((count, first, watch)) = stalled
                            && can_recover && cfg.screen_on && age_secs < REKEY_AFTER_SECS
                            && !noise.has_pending_handshake()
                            && ranking.is_none_or(|round| !round.was_reset())
                            && (cooldown.is_none() || (retry && !fresh.is_empty()))
                            && endpoints.iter().any(|ep| *ep != remote
                                && penalized_data_endpoints.get(ep).is_none_or(|until| *until <= Instant::now()))
                        {
                            let now = Instant::now();
                            if watch == "hybrid_check" {
                                emit_log(1, "vela-awg: hybrid_check recovery=first_reserve");
                            } else if watch == "relay_udp" {
                                emit_log(1, &format!(
                                    "vela-awg: stalled session reason=relay_no_rx recovery={recovery} sent_udp={count} duration_ms={} rotating endpoint watch={watch}",
                                    now.duration_since(first).as_millis(),
                                ));
                            } else {
                                emit_log(1, &format!(
                                    "vela-awg: stalled session reason=tcp_unanswered recovery={recovery} unanswered_syn={count} duration_ms={} rotating endpoint watch={watch}",
                                    now.duration_since(first).as_millis(),
                                ));
                                if passive_tcp.reported_at.is_none() {
                                    sample.record_issue("tcp_unanswered", now);
                                    passive_tcp.reported_at = Some(now);
                                }
                            }
                            last_stall_recovery = Some(now);
                            if !fresh.is_empty() {
                                emit_log(0, &format!(
                                    "vela-awg: reserve_race fresh_ips={} second={retry}", fresh.len(),
                                ));
                                next_reserve = Some(ReserveRace {
                                    generation: sample.generation, batch: fresh, first: first_rotation, primary_grace,
                                });
                            }
                            penalized_data_endpoints.insert(remote, now + DATA_BLACKHOLE_PENALTY);
                            // UDP silence is a local recovery hint, not a persistent server verdict.
                            if !matches!(watch, "relay_udp" | "hybrid_check") && let Some(round) = ranking {
                                round.observe(remote, Observation::Blackhole);
                            }
                            reorder = automatic_pool;
                            endpoint_idx = endpoint_idx.wrapping_add(1);
                            break 'session;
                        } else if stalled.is_some() {
                            let reason = if age_secs >= REKEY_AFTER_SECS || noise.has_pending_handshake() {
                                "rekey"
                            } else if cooldown.is_some() && !retry {
                                "cooldown"
                            } else {
                                "reserve_unavailable"
                            };
                            https_retries.hold(reason, now);
                        }
                        // Initial data blackhole: no authenticated transport reply at all.
                        if !received_transport_pkt
                            && delivery.unanswered >= INITIAL_DATA_BLACKHOLE_MIN_PKTS
                            && let Some(unacked_since) = delivery.since
                            && unacked_since.elapsed()
                                >= Duration::from_secs(INITIAL_DATA_BLACKHOLE_SECS)
                        {
                            if passive_tcp.reported_at.is_none() {
                                sample.record_issue("initial_no_rx", Instant::now());
                            }
                            emit_log(
                                1,
                                &format!(
                                    "vela-awg: initial data blackhole on {remote} ({}s, {} tx pkts without RX), rotating endpoint",
                                    unacked_since.elapsed().as_secs(),
                                    delivery.unanswered
                                ),
                            );
                            if endpoints.len() >= 2 {
                                penalized_data_endpoints
                                    .insert(remote, Instant::now() + DATA_BLACKHOLE_PENALTY);
                            }
                            if let Some(round) = ranking {
                                round.observe(remote, Observation::Blackhole);
                                reorder = true;
                            }
                            endpoint_idx = endpoint_idx.wrapping_add(1);
                            break 'session;
                        }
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
                            if !cfg.disable_i1_decoy {
                                if !cfg.custom_i_packets.is_empty() {
                                    for pkt in build_custom_cps_packets(
                                        &cfg.custom_i_packets,
                                        seed,
                                        seed as u32,
                                    ) {
                                        let _ = udp.send(&pkt).await;
                                        telemetry
                                            .tx_bytes
                                            .fetch_add(pkt.len() as u64, Ordering::Relaxed);
                                    }
                                } else {
                                    for pkt in build_i1_decoy_packets(cfg.i1_preset, seed) {
                                        let _ = udp.send(&pkt).await;
                                        telemetry
                                            .tx_bytes
                                            .fetch_add(pkt.len() as u64, Ordering::Relaxed);
                                    }
                                }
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
    let (ep, _, _, _, rtt) = probe_awg_peer(cfg, timeout).await?;
    Ok((ep, rtt))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PersonalStep { Https, Dns }

// A mobile path can stop carrying payload right after the first successful
// requests. Require a second DNS pair after sustained HTTPS on the same peer.
// A partial run can show the first HTTP time but cannot confirm the point.
async fn personal_evidence(
    budget: Duration,
    spacing: Duration,
    mut check: impl AsyncFnMut(PersonalStep) -> u32,
) -> (u32, u32) {
    let mut http = 0;
    let run = async {
        http = check(PersonalStep::Https).await;
        if http == 0 { return 0; }
        let early = check(PersonalStep::Dns).await;
        if early == 0 { return 0; }
        for _ in 0..6 {
            tokio::time::sleep(spacing).await;
            let sample = check(PersonalStep::Https).await;
            if sample == 0 { return 0; }
            http = http.max(sample);
        }
        let late = check(PersonalStep::Dns).await;
        if late == 0 { 0 } else { early.max(late) }
    };
    let dns = tokio::time::timeout(budget, run).await.unwrap_or_default();
    (http, dns)
}

/// Explicit calibration only. Do not silently substitute another endpoint.
/// Preserve partial evidence on timeout. Both timings must be nonzero to recommend the point.
pub fn probe_awg_personal_blocking(
    cfg: &AwgTunnelConfig,
    timeout: Duration,
) -> Result<(SocketAddr, u32, u32, u32), String> {
    if !cfg.is_cloudflare_anycast || cfg.allow_endpoint_fallback || cfg.multiple_profile_endpoints
        || !cfg.screen_on || cfg.endpoints.len() != 1
        || !AwgTunnelConfig::default_ru_endpoints().contains(&cfg.endpoints[0])
    {
        return Err("invalid_awg_cfg".to_owned());
    }
    RuntimeBuilder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("rt_err:{e}"))?
        .block_on(async {
            let start = Instant::now();
            let handshake_limit = timeout.min(Duration::from_millis(4200));
            let mut winner = probe_awg_peer(cfg, handshake_limit).await?;
            let budget = timeout.saturating_sub(start.elapsed());
            let resolver = cfg.dns_v4.unwrap_or(Ipv4Addr::new(1, 1, 1, 1));
            // No other socket, endpoint, or system DNS in any round.
            let (http_ms, dns_ms) = personal_evidence(budget, Duration::from_millis(650), async |step| {
                let left = timeout.saturating_sub(start.elapsed());
                match step {
                    PersonalStep::Https => mobile_start::personal_http_ms(cfg.address_v4, &mut winner, left).await,
                    PersonalStep::Dns => personal_dns::measure(cfg.address_v4, resolver, &mut winner, left).await,
                }
            }).await;
            Ok((winner.0, winner.4, http_ms, dns_ms))
        })
}

async fn probe_awg_peer(cfg: &AwgTunnelConfig, timeout: Duration) -> Result<RacedEndpoint, String> {
    // Read the same order as the live tunnel. A diagnostic handshake never
    // updates the history because it carries no application traffic.
    let (src_eps, _) = candidates(cfg);
    let batch1 = &src_eps[..src_eps.len().min(4)];
    let sent = Initiations::default();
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
            &sent,
        ),
    )
    .await
    {
        Ok(Some(winner)) => return Ok(winner),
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
            race_awg_endpoints(cfg, batch2, phase2, seed2, telem, &sent),
        )
        .await
        {
            Ok(Some(winner)) => Ok(winner),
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
    sent: &Initiations,
) -> Option<RacedEndpoint> {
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
        let sent = sent.clone();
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
            sent.record(cand_remote);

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
    let written = udp.send(&init_pkt).await?;
    if written != init_pkt.len() {
        return Err(io::Error::from(io::ErrorKind::WriteZero));
    }
    telemetry.tx_bytes.fetch_add(written as u64, Ordering::Relaxed);
    Ok(udp)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{MockWgResponder, generate_x25519_keypair};
    use tokio::net::UdpSocket;

    include!("handover_test.rs");
    include!("retry_waves_test.rs");
    include!("mobile_stall_test.rs");

    #[test]
    fn masque_stalled_before_connect_timeout_needs_sustained_diverse_retries() {
        let start = Instant::now();
        let at = |s| start + Duration::from_secs(s);
        for v6 in [false, true] {
            for slots in [[1, 2, 3, 4], [1, 5, 9, 13], [1, 2, 1, 2]] {
                let mut window = None;
                for delay in [0, 1, 3] {
                    for slot in slots {
                        UnansweredSyns::record(&mut window, &https_retry_pair(v6, slot).0, at(delay));
                    }
                }
                let watch = window.unwrap();
                assert!(!watch.masque_stalled(at(5)));
                assert_eq!(watch.masque_stalled(at(6)), slots == [1, 2, 3, 4]);
                assert!(!watch.stalled(at(6)));
                assert!(!watch.masque_stalled(at(8)));
            }
        }
    }

    #[test]
    fn hybrid_check_is_only_armed_on_wifi_to_cell_in_selective_mode() {
        let t = AwgTunnelTelemetry::default();
        t.reset_sample("wifi_1");
        assert!(!t.reset_sample("cell_1").hybrid_handover);
        t.set_relay_mode(true);
        assert!(!t.reset_sample("cell_2").hybrid_handover);
        assert!(!t.reset_sample("wifi_2").hybrid_handover);
        assert!(t.reset_sample("cell_3").hybrid_handover);
        t.set_relay_mode(false);
        t.reset_sample("wifi_3");
        assert!(!t.reset_sample("cell_4").hybrid_handover);
    }

    #[test]
    fn reserve_window_accepts_cell_start_or_handover_but_expires() {
        for key in ["cell_42", "wifi_19", "cell_invalid", ""] {
            let sample = AwgNetworkSample::new(key);
            assert_eq!(sample.recovery_window(sample.generation, sample.started), key == "cell_42");
            let next = AwgNetworkSample::new("wifi_19");
            assert!(next.recovery_window(sample.generation, next.started + Duration::from_secs(60)));
            assert!(!next.recovery_window(sample.generation, next.started + Duration::from_secs(61)));
            assert!(!sample.recovery_window(sample.generation, sample.started + Duration::from_secs(61)));
        }
    }

    pub(super) fn ranking_reply(v6: bool, protocol: u8, data_len: usize) -> Vec<u8> {
        let start = if v6 { 40 } else { 20 };
        let len = if protocol == 6 { 20 } else { 8 } + data_len;
        let mut packet = vec![0; start + len];
        if v6 {
            packet[0] = 0x60;
            packet[4..6].copy_from_slice(&(len as u16).to_be_bytes());
            packet[6] = protocol;
        } else {
            packet[0] = 0x45;
            packet[2..4].copy_from_slice(&((start + len) as u16).to_be_bytes());
            packet[9] = protocol;
        }
        let segment = &mut packet[start..];
        segment[..2].copy_from_slice(&443u16.to_be_bytes());
        segment[2..4].copy_from_slice(&51000u16.to_be_bytes());
        if protocol == 6 {
            segment[12] = 0x50;
            segment[13] = 0x10;
        } else {
            segment[4..6].copy_from_slice(&(len as u16).to_be_bytes());
        }
        packet
    }

    fn test_syn(v6: bool, dst: u8) -> Vec<u8> {
        let mut packet = ranking_reply(v6, 6, 0);
        let start = if v6 { 40 } else { 20 };
        packet[start - 1] = dst;
        packet[start + 13] = 2;
        packet
    }

    #[test]
    fn awg_delivery_failed_send_never_arms_no_rx_or_counts_bytes() {
        let telemetry = AwgTunnelTelemetry::default();
        let sample = telemetry.reset_sample("cell_1");
        let mut delivery = Delivery::new(&sample, Arc::clone(&telemetry.writes));
        let start = Instant::now();
        let pkt = test_syn(false, 7);
        for _ in 0..10 {
            delivery.transmitted(&pkt, false, 72, &telemetry, start);
        }
        assert_eq!((delivery.since, delivery.unanswered), (None, 0));
        assert_eq!(telemetry.tx_bytes.load(Ordering::Relaxed), 0);
        let flushed = start + Duration::from_secs(2);
        delivery.transmitted(&pkt, true, 72, &telemetry, flushed);
        delivery.transmitted(&pkt, false, 72, &telemetry, flushed);
        delivery.rejected();
        assert_eq!((delivery.since, delivery.unanswered), (Some(flushed), 1));
        assert_eq!(telemetry.tx_bytes.load(Ordering::Relaxed), 72);
        delivery.authenticated_reply();
        assert_eq!((delivery.since, delivery.unanswered), (None, 0));
    }

    fn https_syn(v6: bool) -> Vec<u8> {
        let mut syn = test_syn(v6, 0);
        let header = if v6 { 40 } else { 20 };
        syn[header..header + 4].rotate_left(2);
        syn
    }

    pub(super) fn https_retry_pair(v6: bool, slot: u8) -> (Vec<u8>, Vec<u8>) {
        let header = if v6 { 40 } else { 20 };
        let mut syn = https_syn(v6);
        let mut ack = ranking_reply(v6, 6, 0);
        let server = 1 + slot % 4;
        syn[header - 1] = server;
        ack[if v6 { 23 } else { 15 }] = server;
        syn[header + 1] = slot;
        ack[header + 3] = slot;
        syn[header + 7] = slot;
        ack[header + 11] = slot + 1;
        ack[header + 13] = 0x12;
        (syn, ack)
    }

    #[test]
    fn handover_https_requires_new_attempts_and_complete_transport_silence() {
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        for v6 in [false, true] {
            let mut watch = HttpsRetries::default();
            for delay in [0, 1_000, 3_000] {
                for slot in 0..3 {
                    watch.sent(&https_retry_pair(v6, slot).0, at(7_000 + delay));
                }
            }
            let change = Some(start);
            let silent = Some(at(7_000));
            let now = at(11_500);
            assert_eq!(watch.handover_stall(now, change, silent), Some((9, at(7_000))));
            assert!(watch.handover_stall(now, None, silent).is_none());
            assert!(watch.handover_stall(at(11_499), change, Some(at(100))).is_none());
            assert!(watch.handover_stall(at(14_001), change, silent).is_none());
            // Authenticated DNS, TCP and keepalives all clear Delivery::since.
            assert!(watch.handover_stall(now, change, None).is_none());
            assert!(watch.handover_stall(at(12_500), change, Some(at(8_000))).is_none());
            assert!(watch.handover_stall(now, Some(at(7_001)), silent).is_none());
            watch.sent(&ranking_reply(v6, 6, 30), at(11_100));
            assert!(watch.handover_stall(now, change, silent).is_none());
        }
    }

    #[test]
    fn handover_https_rejects_late_retries_single_host_and_expired_window() {
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        for (slots, first, retry) in [
            ([0, 1, 2], 26_000, 1_000),
            ([0, 4, 8], 0, 1_000),
            ([0, 0, 1], 0, 1_000),
            ([0, 1, 2], 0, 4_000),
        ] {
            let mut watch = HttpsRetries::default();
            for delay in [0, retry] {
                for slot in slots {
                    watch.sent(&https_retry_pair(false, slot).0, at(first + delay));
                }
            }
            assert!(watch.handover_stall(at(first + 4_500), Some(start), Some(at(first))).is_none());
        }
    }

    #[test]
    fn https_retries_survive_unrelated_acks_in_four_parallel_lte_probes() {
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        for spacing_ms in [4_500, 5_500] {
            let mut general = None;
            let mut https = HttpsRetries::default();
            let background_ack = ranking_reply(false, 6, 0);
            for wave in 0..3 {
                for delay in [0, 1_000] {
                    let now = at(wave * spacing_ms + delay);
                    for target in 0..4 {
                        let (syn, _) = https_retry_pair(false, (wave * 4 + target) as u8);
                        UnansweredSyns::record(&mut general, &syn, now);
                        https.sent(&syn, now);
                    }
                    UnansweredSyns::awg_reply(&mut general, Some(&background_ack));
                    https.reply(&background_ack, now);
                }
            }
            assert!(general.is_none()); // existing general protection is unchanged
            let last = 2 * spacing_ms + 1_000;
            assert!(https.stalled(at(last + 1_999)).is_none());
            assert_eq!(https.stalled(at(last + 2_000)), Some((16, start)));
            assert!(https.stalled(at(last + 4_001)).is_none()); // no switching during idle
        }
    }

    #[test]
    fn https_retries_do_not_borrow_expired_attempts_for_one_bad_connection() {
        let start = Instant::now();
        let at = |s| start + Duration::from_secs(s);
        for intervening_success in [false, true] {
            let mut watch = HttpsRetries::default();
            for second in [0, 1] {
                for slot in 0..2 {
                    watch.sent(&https_retry_pair(false, slot).0, at(second));
                }
            }
            if intervening_success {
                watch.reply(&ranking_reply(false, 6, 8), at(2));
            }
            for second in [4, 5, 9, 10] {
                watch.sent(&https_retry_pair(false, 2).0, at(second));
            }
            assert!(watch.stalled(at(12)).is_none());
        }
    }

    #[test]
    fn https_retries_check_addresses_ports_isn_and_reject_single_destination() {
        let start = Instant::now();
        let at = |s| start + Duration::from_secs(s);
        for (v6, header) in [(false, 20), (true, 40)] {
            for flags in [0x12, 0x14] {
                let mut watch = HttpsRetries::default();
                for second in [0, 1, 3, 7, 10] {
                    for slot in 0..3 {
                        watch.sent(&https_retry_pair(v6, slot).0, at(second));
                    }
                }
                let (_, mut ack) = https_retry_pair(v6, 1);
                ack[header + 13] = flags;
                for offset in [if v6 { 23 } else { 15 }, header - 1, header + 3, header + 11] {
                    let mut unrelated = ack.clone();
                    unrelated[offset] ^= 0x80;
                    watch.reply(&unrelated, at(11));
                }
                assert!(watch.stalled(at(12)).is_some());
                watch.reply(&ack, at(12));
                assert!(watch.stalled(at(12)).is_none());
            }
            let mut same_server = HttpsRetries::default();
            let mut changed_isn = HttpsRetries::default();
            let mut one_shots = HttpsRetries::default();
            for second in [0, 1, 3, 7, 10] {
                for slot in 0..3 {
                    same_server.sent(&https_retry_pair(v6, slot * 4).0, at(second));
                    let mut syn = https_retry_pair(v6, slot).0;
                    syn[header + 7] = second as u8;
                    changed_isn.sent(&syn, at(second));
                    one_shots.sent(&https_retry_pair(v6, slot + 3 * second as u8).0, at(second));
                }
            }
            for mut watch in [same_server, changed_isn, one_shots] {
                assert!(watch.stalled(at(12)).is_none());
            }
        }
    }

    #[test]
    fn https_retries_protect_live_tcp_udp_and_uploads_but_ignore_dns() {
        let start = Instant::now();
        let at = |s| start + Duration::from_secs(s);
        for (proto, outbound, dns) in [(6, false, false), (17, false, false), (6, true, false), (17, false, true)] {
            let mut watch = HttpsRetries::default();
            for second in [0, 1, 3, 7, 10] {
                for slot in 0..3 {
                    watch.sent(&https_retry_pair(false, slot).0, at(second));
                }
            }
            let mut payload = ranking_reply(false, proto, 10);
            if dns { payload[20..22].copy_from_slice(&53u16.to_be_bytes()); }
            if outbound { watch.sent(&payload, at(11)); } else { watch.reply(&payload, at(11)); }
            assert_eq!(watch.stalled(at(12)).is_some(), dns);
        }
    }

    #[test]
    fn awg_delivery_checks_both_queues_and_dnat_invariant_fields() {
        for (v6, header) in [(false, 20), (true, 40)] {
            let telemetry = AwgTunnelTelemetry::default();
            let sample = telemetry.reset_sample("cell_43");
            let writes = &telemetry.writes;
            let mut delivery = Delivery::new(&sample, Arc::clone(writes));
            let now = Instant::now();
            delivery.transmitted(&https_syn(v6), true, 72, &telemetry, now);
            let mut ack = ranking_reply(v6, 6, 0);
            ack[header + 13] = 0x12;
            ack[header + 11] = 1;
            let mut data = ranking_reply(v6, 6, 1);
            data[header + 7] = 1;
            data[header + 11] = 1;
            let mut other = data.clone();
            other[header + 3] ^= 1;
            delivery.reply(&other, true, now);
            assert!(!writes.written(&other, true));

            let (tx, mut rx) = mpsc::channel(2);
            let remote = "127.0.0.1:1014".parse().unwrap();
            for packet in [ack, data] {
                assert!(queue_awg_reply(
                    &tx, packet, &mut delivery, &mut None, remote, &sample, now,
                ));
            }
            for complete in [true, false] {
                let mut packet = rx.try_recv().unwrap();
                packet[header - 1] = 9; // local address after DNAT
                packet[header + 4] ^= 1;
                assert!(!writes.written(&packet, complete)); // different sequence
                packet[header + 4] ^= 1;
                assert!(writes.written(&packet, complete));
                assert!(!writes.written(&packet, true)); // one final result only
            }
        }
    }

    #[test]
    fn awg_delivery_cannot_attribute_failed_stale_or_previous_session_writes() {
        let telemetry = AwgTunnelTelemetry::default();
        let sample = telemetry.reset_sample("cell_54");
        let writes = &telemetry.writes;
        let mut delivery = Delivery::new(&sample, Arc::clone(writes));
        let now = Instant::now();
        let syn = https_syn(false);
        let mut reply = ranking_reply(false, 6, 0);
        reply[33] = 0x12;
        reply[31] = 1;
        delivery.transmitted(&syn, false, 72, &telemetry, now);
        delivery.reply(&reply, true, now);
        assert!(!writes.written(&reply, true));
        for i in 1..=3 {
            let at = now + Duration::from_secs(i * 6);
            delivery.tick(at);
            assert!(!writes.written(&reply, true));
            delivery.transmitted(&syn, true, 72, &telemetry, at);
            delivery.reply(&reply, i != 1, at);
            if i == 1 {
                assert!(!writes.written(&reply, true)); // AWG inbound queue full
            }
        }
        drop(delivery);
        let next = telemetry.reset_sample("cell_54");
        assert_ne!(sample.generation, next.generation);
        assert!(!writes.written(&reply, true));
    }

    #[test]
    fn awg_delivery_rejects_late_replies_to_reused_port_and_handles_fast_open() {
        let telemetry = AwgTunnelTelemetry::default();
        let sample = telemetry.reset_sample("wifi_1");
        let writes = &telemetry.writes;
        let now = Instant::now();
        for flags in [0x12, 0x14] {
            for ack in [0u32, 4] {
                let mut delivery = Delivery::new(&sample, Arc::clone(writes));
                let mut syn = ranking_reply(false, 6, 4);
                syn[20..24].rotate_left(2);
                syn[33] = 0x02;
                syn[24..28].copy_from_slice(&u32::MAX.to_be_bytes());
                delivery.transmitted(&syn, true, 76, &telemetry, now);
                let data = ranking_reply(false, 6, 10);
                delivery.reply(&data, true, now);
                assert!(!writes.written(&data, true));
                let mut reply = ranking_reply(false, 6, 0);
                reply[33] = flags;
                reply[31] = 7;
                delivery.reply(&reply, true, now);
                assert!(!writes.written(&reply, true));
                reply[28..32].copy_from_slice(&ack.to_be_bytes());
                delivery.reply(&reply, true, now);
                assert!(writes.written(&reply, true));
            }
        }
    }

    #[test]
    fn awg_fallback_requires_permission_and_a_distinct_cloudflare_alternative() {
        let mut cfg = cloudflare_test_config();
        let remote = cfg.endpoints[0];
        assert!(!cfg.can_recover_endpoint(&cfg.endpoints, remote));
        cfg.endpoints.push(remote);
        assert!(!cfg.can_recover_endpoint(&cfg.endpoints, remote));
        cfg.endpoints.push("192.0.2.2:1014".parse().unwrap());
        let (pool, ranking) = candidates(&cfg);
        assert!(ranking.is_none());
        assert!(cfg.can_recover_endpoint(&pool, remote));
        let mut strict = cfg.clone();
        strict.allow_endpoint_fallback = false;
        assert!(!cfg.same_tunnel_params(&strict));
        assert!(!strict.can_recover_endpoint(&pool, remote));
        cfg.is_cloudflare_anycast = false;
        assert!(!cfg.can_recover_endpoint(&pool, remote));
        cfg.is_cloudflare_anycast = true;
        cfg.endpoints.clear();
        let (built_in, _) = candidates(&cfg);
        assert!(cfg.can_recover_endpoint(&built_in, built_in[0]));
    }

    #[test]
    fn awg_partial_dns_and_keepalive_do_not_mask_stalled_tcp() {
        let start = Instant::now();
        let at = |s| start + Duration::from_secs(s);
        for (v6, offset) in [(false, 20), (true, 40)] {
            for protocol in [6, 17] {
                let mut dns = ranking_reply(v6, protocol, 12);
                dns[offset..offset + 2].copy_from_slice(&53u16.to_be_bytes());
                let mut window = None;
                for s in [0, 2, 4, 6, 8, 10] {
                    UnansweredSyns::record(&mut window, &test_syn(v6, 1 + (s % 3) as u8), at(s));
                    UnansweredSyns::awg_reply(&mut window, None);
                    UnansweredSyns::awg_reply(&mut window, Some(&dns));
                }
                assert!(window.as_ref().unwrap().stalled(at(12)));
            }
        }
    }

    #[test]
    fn awg_live_tcp_control_and_non_dns_payload_clear_stall_evidence() {
        for (v6, offset) in [(false, 20), (true, 40)] {
            let mut syn_ack = ranking_reply(v6, 6, 0);
            syn_ack[offset + 13] = 0x12;
            assert!(!is_endpoint_payload(&syn_ack));
            for reply in [syn_ack, ranking_reply(v6, 6, 0), ranking_reply(v6, 6, 1), ranking_reply(v6, 17, 1)] {
                let mut window = None;
                UnansweredSyns::record(&mut window, &test_syn(v6, 1), Instant::now());
                assert!(window.is_some());
                UnansweredSyns::awg_reply(&mut window, Some(&reply));
                assert!(window.is_none());
            }
        }
    }

    #[test]
    fn handover_restores_first_endpoint_and_clears_stall_cooldown() {
        let pool = AwgTunnelConfig::default_ru_endpoints();
        let mut index = 1;
        let mut last_recovery = Some(Instant::now());
        let mut penalties = HashMap::from([(pool[0], Instant::now() + DATA_BLACKHOLE_PENALTY)]);
        assert_eq!(endpoint_batch(&pool[..2], index, &penalties), [pool[1]]);
        reset_endpoint_recovery(&mut index, &mut last_recovery, &mut penalties);
        assert_eq!(index, 0);
        assert!(last_recovery.is_none());
        assert!(penalties.is_empty());
        assert_eq!(endpoint_batch(&pool[..2], index, &penalties), pool[..2]);
    }

    #[test]
    fn sustained_syns_require_multiple_ips_duration_and_a_fresh_reply_grace_period() {
        let start = Instant::now();
        let at = |s| start + Duration::from_secs(s);
        for v6 in [false, true] {
            let mut window = None;
            for s in [0, 2, 4, 6, 8, 10] {
                let mut syn = test_syn(v6, 1);
                let offset = if v6 { 40 } else { 20 };
                syn[offset..offset + 2].copy_from_slice(&(51000 + s as u16).to_be_bytes());
                UnansweredSyns::record(&mut window, &syn, at(s));
            }
            assert!(!window.as_ref().unwrap().stalled(at(12)));
            UnansweredSyns::record(&mut window, &test_syn(v6, 2), at(13));
            let w = window.unwrap();
            assert!(!w.stalled(at(14)));
            assert!(w.stalled(at(15)));
            assert!(!w.stalled(at(18)));
        }
    }

    #[test]
    fn repeated_dual_stack_syns_alone_do_not_trigger_rotation() {
        let start = Instant::now();
        let at = |s| start + Duration::from_secs(s);
        for offset in [20, 22] {
            let mut window = None;
            for s in [0, 2, 4, 6, 8, 10, 12] {
                for v6 in [false, true] {
                    UnansweredSyns::record(&mut window, &test_syn(v6, 1), at(s));
                }
            }
            assert!(!window.as_ref().unwrap().stalled(at(14)));
            let mut third = test_syn(false, 1);
            third[offset..offset + 2].copy_from_slice(&51001u16.to_be_bytes());
            UnansweredSyns::record(&mut window, &third, at(15));
            assert!(window.as_ref().unwrap().stalled(at(17)));
        }
    }

    #[test]
    fn syn_window_ignores_udp_dns_ack_reset_and_truncated_packets() {
        let mut window = None;
        let now = Instant::now();
        for (v6, start) in [(false, 20), (true, 40)] {
            let syn = test_syn(v6, 1);
            for end in 0..syn.len() {
                UnansweredSyns::record(&mut window, &syn[..end], now);
            }
            for flags in [0x10, 0x11, 0x12, 0x04, 0x06] {
                let mut control = syn.clone();
                control[start + 13] = flags;
                UnansweredSyns::record(&mut window, &control, now);
            }
            for port in [53u16, 853, 5353] {
                let mut dns = syn.clone();
                dns[start + 2..start + 4].copy_from_slice(&port.to_be_bytes());
                UnansweredSyns::record(&mut window, &dns, now);
            }
            UnansweredSyns::record(&mut window, &ranking_reply(v6, 17, 48), now);
        }
        assert!(window.is_none());
    }

    #[test]
    fn short_burst_idle_and_reset_do_not_trigger_rotation() {
        let start = Instant::now();
        let at = |s| start + Duration::from_secs(s);
        let mut window = None;
        for i in 0u64..12 {
            UnansweredSyns::record(&mut window, &test_syn(i % 2 == 0, 1), at(i / 2));
        }
        assert!(!window.as_ref().unwrap().stalled(at(7)));
        UnansweredSyns::record(&mut window, &test_syn(true, 1), at(16));
        assert_eq!(window.as_ref().unwrap().count, 1);
        for s in [18, 20, 22, 26] {
            UnansweredSyns::record(&mut window, &test_syn(false, 2), at(s));
        }
        assert!(!window.as_ref().unwrap().stalled(at(28)));
        UnansweredSyns::record(&mut window, &test_syn(false, 3), at(29));
        assert!(window.as_ref().unwrap().stalled(at(31)));
        window = None;
        UnansweredSyns::record(&mut window, &test_syn(true, 1), at(32));
        assert!(!window.as_ref().unwrap().stalled(at(34)));
    }

    #[test]
    fn endpoint_payload_excludes_dns_empty_segments_and_tcp_control() {
        for (v6, start) in [(false, 20), (true, 40)] {
            for protocol in [6, 17] {
                let packet = ranking_reply(v6, protocol, 1);
                assert!(is_endpoint_payload(&packet));
                assert!(!is_endpoint_payload(&ranking_reply(v6, protocol, 0)));
                for port in [53u16, 853, 5353] {
                    for offset in [start, start + 2] {
                        let mut dns = packet.clone();
                        dns[offset..offset + 2].copy_from_slice(&port.to_be_bytes());
                        assert!(!is_endpoint_payload(&dns));
                    }
                }
                for end in 0..packet.len() {
                    assert!(!is_endpoint_payload(&packet[..end]));
                }
            }
            let mut tcp = ranking_reply(v6, 6, 4);
            for flags in [0x02, 0x12, 0x04, 0x14] {
                tcp[start + 13] = flags;
                assert!(!is_endpoint_payload(&tcp));
            }
            tcp[start + 13] = 0x11;
            assert!(is_endpoint_payload(&tcp));
            for offset in [0x40, 0x60, 0xf0] {
                tcp[start + 12] = offset;
                assert!(!is_endpoint_payload(&tcp));
            }
            let mut udp = ranking_reply(v6, 17, 1);
            udp[start + 5] = 10;
            assert!(!is_endpoint_payload(&udp));
        }
    }

    #[test]
    fn endpoint_payload_checks_ip_headers_and_rejects_fragments() {
        let mut v4 = ranking_reply(false, 17, 8);
        v4[6] = 0x40;
        assert!(is_endpoint_payload(&v4));
        v4[6] = 0x20;
        assert!(!is_endpoint_payload(&v4));
        v4[6] = 0;
        v4[7] = 1;
        assert!(!is_endpoint_payload(&v4));
        v4[7] = 0;
        v4[0] = 0x4f;
        assert!(!is_endpoint_payload(&v4));

        let mut v6 = ranking_reply(true, 17, 1);
        v6[6] = 60;
        v6[5] += 8;
        v6.splice(40..40, [17, 0, 0, 0, 0, 0, 0, 0]);
        assert!(is_endpoint_payload(&v6));
        v6[6] = 44;
        assert!(!is_endpoint_payload(&v6));
        v6[6] = 60;
        v6[41] = 255;
        assert!(!is_endpoint_payload(&v6));
    }

    #[test]
    fn awg_passive_screen_off_or_strict_reports_once_without_arming_recovery() {
        let start = Instant::now();
        let at = |s| start + Duration::from_secs(s);
        for (screen_on, recovery) in [(false, "profile"), (true, "disabled")] {
            let sample = AwgNetworkSample::new("cell_42");
            let mut watch = PassiveTcpWatch::default();
            let mut active = None;
            let mut dns = ranking_reply(false, 6, 12);
            dns[20..22].copy_from_slice(&53u16.to_be_bytes());
            for s in [0, 2, 4, 6, 8, 10] {
                watch.sent(&test_syn(false, 1 + (s % 3) as u8), at(s), None);
                watch.reply(&dns);
                watch.reply(&ranking_reply(false, 17, 8));
            }
            watch.observe(&sample, at(11), screen_on, recovery);
            assert_eq!(sample.snapshot().issue_count, 0);
            watch.observe(&sample, at(12), screen_on, recovery);
            assert_eq!(sample.snapshot().issue, "tcp_unanswered");
            assert_eq!(sample.snapshot().issue_count, 1);
            for s in [13, 14, 15, 16, 20, 24, 28, 32, 36, 40, 44, 48, 52] {
                watch.sent(&test_syn(false, 1 + (s % 3) as u8), at(s), None);
                watch.observe(&sample, at(s), screen_on, recovery);
            }
            assert_eq!(sample.snapshot().issue_count, 1);
            // Foreground recovery starts with an empty window even after a passive alarm.
            watch.sent(&test_syn(false, 5), at(53), Some(&mut active));
            assert_eq!(active.as_ref().unwrap().count, 1);
            assert!(!active.as_ref().unwrap().stalled(at(55)));
        }
    }

    #[test]
    fn awg_passive_fresh_tcp_closes_episode_and_allows_next_stall() {
        let start = Instant::now();
        let at = |s| start + Duration::from_secs(s);
        let sample = AwgNetworkSample::new("cell_123");
        let mut watch = PassiveTcpWatch::default();
        for episode in 0u64..3 {
            let base = episode * 15;
            for s in [0, 2, 4, 6, 8, 10] {
                watch.sent(&test_syn(true, 1 + (s % 3) as u8), at(base + s), None);
            }
            watch.observe(&sample, at(base + 12), false, "profile");
            watch.observe(&sample, at(base + 13), false, "profile");
            assert_eq!(sample.snapshot().issue_count, episode + 1);
            let mut reply = ranking_reply(true, 6, if episode == 0 { 0 } else { 16 });
            if episode == 0 {
                reply[53] = 0x12; // SYN-ACK is an answer but is not payload.
            }
            watch.reply(&reply);
            assert!(watch.reported_at.is_none());
            assert!(watch.window.is_none());
        }
    }

    #[test]
    fn awg_passive_refusal_is_a_reply_and_expired_stalls_need_new_evidence() {
        let sample = AwgNetworkSample::new("cell_1");
        let mut watch = PassiveTcpWatch::default();
        let start = Instant::now();
        let at = |s| start + Duration::from_secs(s);
        let mut rst = ranking_reply(false, 6, 0);
        rst[33] = 0x14;
        for base in [0, 20, 125] {
            for s in [0, 2, 4, 6, 8, 10] {
                watch.sent(&test_syn(false, 1 + (s % 3) as u8), at(base + s), None);
                if base == 0 {
                    watch.reply(&rst);
                }
            }
            watch.observe(&sample, at(base + 12), false, "profile");
            let expected = match base { 0 => 0, 20 => 1, _ => 2 };
            assert_eq!(sample.snapshot().issue_count, expected);
        }
    }

    #[test]
    fn awg_sample_only_counts_tcp_payload_accepted_by_tun() {
        let sample = AwgNetworkSample::new("cell_42");
        let (tx, mut rx) = mpsc::channel(1);
        let mut trace = Delivery::new(&sample, Arc::default());
        let mut pending = None;
        let remote = "127.0.0.1:1014".parse().unwrap();
        let mut enqueue = |packet| {
            assert!(queue_awg_reply(
                &tx, packet, &mut trace, &mut pending, remote, &sample, Instant::now(),
            ));
            rx.try_recv().unwrap();
        };
        for (v6, offset) in [(false, 20), (true, 40)] {
            enqueue(ranking_reply(v6, 6, 0));
            enqueue(test_syn(v6, 1));
            enqueue(ranking_reply(v6, 17, 8));
            let mut dns = ranking_reply(v6, 6, 8);
            dns[offset..offset + 2].copy_from_slice(&53u16.to_be_bytes());
            enqueue(dns);
        }
        assert_eq!(sample.snapshot().tcp_data_age_ms, None);
        enqueue(ranking_reply(false, 6, 8));
        enqueue(ranking_reply(true, 6, 8));
        let snap = sample.snapshot();
        assert_eq!(snap.tcp_data_packets, 2);
        assert!(snap.tcp_data_age_ms.is_some());
        assert_eq!(snap.issue_age_ms, None);
    }

    #[test]
    fn awg_sample_is_per_network_generation_even_if_the_key_repeats() {
        let telemetry = AwgTunnelTelemetry::default();
        for bad in ["default", "wifi_0", "wifi_1\"", "cell_+1", "other_1"] {
            assert_eq!(AwgNetworkSample::new(bad).snapshot().network, "");
        }
        let old = telemetry.reset_sample("wifi_1");
        old.record_issue("initial_no_rx", Instant::now());
        assert_eq!(telemetry.sample_snapshot().issue, "initial_no_rx");
        old.record_issue("tcp_unanswered", Instant::now());
        old.queued_tcp(Instant::now());
        let snap = telemetry.sample_snapshot();
        assert_eq!(snap.issue_count, 2);
        assert_eq!(snap.issue, "tcp_unanswered");
        assert!(snap.issue_age_ms.is_some());
        for key in ["cell_2", "wifi_1", "wifi_1"] {
            telemetry.phase_code.store(2, Ordering::Release);
            telemetry.escalated_phase2_h2.store(true, Ordering::Release);
            let current = telemetry.reset_sample(key);
            assert!(!telemetry.escalated_phase2_h2.load(Ordering::Acquire));
            assert_eq!(telemetry.phase_code.load(Ordering::Acquire), 0);
            old.record_issue("initial_no_rx", Instant::now());
            old.queued_tcp(Instant::now());
            let fresh = telemetry.sample_snapshot();
            assert_eq!(fresh.network, key);
            assert_eq!((fresh.issue_count, fresh.tcp_data_packets), (0, 0));
            assert_eq!((fresh.issue_age_ms, fresh.tcp_data_age_ms), (None, None));
            assert_eq!(fresh.issue, "");
            current.queued_tcp(Instant::now());
        }
    }

    #[test]
    fn endpoint_confirmation_waits_for_payload_queued_to_tun() {
        let mut cfg = cloudflare_test_config();
        cfg.network_key = "wifi_829176".into();
        cfg.endpoints.clear();
        let (pool, mut pending) = candidates(&cfg);
        let (tx, mut rx) = mpsc::channel(1);
        let sample = AwgNetworkSample::new(&cfg.network_key);
        let mut trace = Delivery::new(&sample, Arc::default());
        let mut enqueue = |packet, pending: &mut Option<Round>| {
            queue_awg_reply(&tx, packet, &mut trace, pending, pool[0], &sample, Instant::now())
        };
        let ack = ranking_reply(false, 6, 0);
        let data = ranking_reply(true, 6, 8);
        assert!(enqueue(ack.clone(), &mut pending));
        assert!(pending.is_some());
        assert!(!enqueue(data.clone(), &mut pending));
        assert_eq!(sample.snapshot().tcp_data_packets, 0);
        assert!(pending.is_some());
        assert_eq!(rx.try_recv().unwrap(), ack);
        assert!(enqueue(data.clone(), &mut pending));
        assert_eq!(sample.snapshot().tcp_data_packets, 1);
        assert!(pending.is_none());
        assert_eq!(rx.try_recv().unwrap(), data);
    }

    #[test]
    fn failed_winner_cannot_outrun_the_only_healthy_peer() {
        let pool = AwgTunnelConfig::default_ru_endpoints();
        let mut penalties = HashMap::new();
        penalties.insert(pool[0], Instant::now() + FAILURE_TTL);
        assert_eq!(endpoint_batch(&pool[..2], 0, &penalties), [pool[1]]);
        assert_eq!(endpoint_batch(&pool, 0, &penalties), pool[1..5]);
        penalties.insert(pool[1], Instant::now() + FAILURE_TTL);
        assert_eq!(endpoint_batch(&pool[..2], 0, &penalties), pool[..2]);
    }

    #[tokio::test]
    async fn awg_start_handles_screen_state_and_cancels_on_restart() {
        let (control, mut changes) = control::channel(true);
        let (_shutdown, mut shutdown) = watch::channel(false);
        let (screen_on, _) = watch::channel(true);
        control.send(AwgControlEvent::ScreenState { screen_on: false });
        let finished = wait_for_awg_start(
            std::future::ready(7),
            &mut changes,
            &mut shutdown,
            &screen_on,
        )
        .await;
        assert!(matches!(finished, Ok(7)));
        assert!(!*screen_on.borrow());

        control.send(AwgControlEvent::Handover { network_key: "next".into() });
        let result = wait_for_awg_start(
            std::future::pending::<()>(),
            &mut changes,
            &mut shutdown,
            &screen_on,
        )
        .await;
        assert!(matches!(
            result,
            Err(AwgStartupInterrupted::Restart { network_key: Some(key) }) if key == "next"
        ));

        control.send(AwgControlEvent::ClockChanged);
        let result = wait_for_awg_start(
            std::future::pending::<()>(),
            &mut changes,
            &mut shutdown,
            &screen_on,
        )
        .await;
        assert!(matches!(result, Err(AwgStartupInterrupted::Restart { network_key: None })));
    }

    #[tokio::test]
    async fn awg_start_interrupts_ready_candidate_after_screen_burst_and_honours_stop() {
        let (control, mut changes) = control::channel(false);
        let (stop, mut shutdown) = watch::channel(false);
        let (screen, _) = watch::channel(false);
        for i in 0..64 {
            control.send(AwgControlEvent::ScreenState { screen_on: i % 2 == 0 });
        }
        control.send(AwgControlEvent::Handover { network_key: "cell_first".into() });
        control.send(AwgControlEvent::ClockChanged);
        control.send(AwgControlEvent::Handover { network_key: "cell_latest".into() });
        control.send(AwgControlEvent::ScreenState { screen_on: true });

        let result = wait_for_awg_start(
            std::future::ready(()), &mut changes, &mut shutdown, &screen,
        ).await;
        assert!(matches!(
            result,
            Err(AwgStartupInterrupted::Restart { network_key: Some(key) }) if key == "cell_latest"
        ));
        assert!(changes.screen_on());
        let clock = wait_for_awg_start(
            std::future::ready(()), &mut changes, &mut shutdown, &screen,
        ).await;
        assert!(matches!(clock, Err(AwgStartupInterrupted::Restart { network_key: None })));
        let result = wait_for_awg_start(
            std::future::ready(()), &mut changes, &mut shutdown, &screen,
        ).await;
        assert!(result.is_ok());
        assert!(*screen.borrow());

        control.send(AwgControlEvent::ClockChanged);
        stop.send(true).unwrap();
        let result = wait_for_awg_start(
            std::future::ready(()), &mut changes, &mut shutdown, &screen,
        ).await;
        assert!(matches!(result, Err(AwgStartupInterrupted::Stop)));
        let (owner, mut closed) = watch::channel(false);
        drop(owner);
        let result = wait_for_awg_start(
            std::future::ready(()), &mut changes, &mut closed, &screen,
        ).await;
        assert!(matches!(result, Err(AwgStartupInterrupted::Stop)));
    }

    #[tokio::test]
    async fn awg_profile_recovers_stalled_tcp_through_second_loopback_peer() {
        async fn receive(socket: &UdpSocket) -> (Vec<u8>, SocketAddr) {
            let mut buf = vec![0; 2048];
            let (n, addr) = socket.recv_from(&mut buf).await.unwrap();
            buf.truncate(n);
            (buf, addr)
        }

        fn syn(dst: u8) -> Vec<u8> {
            let mut packet = test_syn(false, dst);
            packet[12..16].copy_from_slice(&[172, 16, 0, 2]);
            packet[16..19].copy_from_slice(&[192, 0, 2]);
            packet[20..22].copy_from_slice(&51000u16.to_be_bytes());
            packet[22..24].copy_from_slice(&443u16.to_be_bytes());
            packet
        }

        async fn verify_tcp(
            socket: &UdpSocket,
            peer: &mut MockWgResponder,
            handle: &AwgTunnelHandle,
            inbound: &mut mpsc::Receiver<Vec<u8>>,
            dst: u8,
        ) {
            let mut packet = syn(dst);
            assert!(handle.try_send_outbound(packet.clone()));
            let (wire, addr) = receive(socket).await;
            assert_eq!(peer.decapsulate_from_client(&wire).unwrap(), packet);
            packet[12..20].rotate_left(4);
            packet[20..24].rotate_left(2);
            packet[33] = 0x12; // SYN-ACK
            socket.send_to(&peer.encapsulate_to_client(&packet), addr).await.unwrap();
            assert_eq!(inbound.recv().await.unwrap(), packet);
        }

        tokio::time::timeout(Duration::from_secs(22), async {
            let primary = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let backup = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let (client_private, client_public) = generate_x25519_keypair();
            let (server_private, server_public) = generate_x25519_keypair();
            let mut cfg = cloudflare_test_config();
            cfg.endpoints = vec![primary.local_addr().unwrap(), backup.local_addr().unwrap()];
            cfg.local_private_key = client_private;
            cfg.peer_public_key = server_public;
            cfg.network_key = "cell_1984".into();
            cfg.disable_junk = true;
            cfg.disable_i1_decoy = true;
            let (in_tx, mut inbound) = mpsc::channel(16);
            let handle = spawn_awg_tunnel_on_current_runtime(
                cfg, Arc::new(WarpDegradationCache::default()), in_tx,
                Arc::new(tokio::sync::Notify::new()),
            );
            let responder = || MockWgResponder::new(server_private, client_public, 0, 0, 1, 2, 4);
            let mut first = responder();
            // Both candidates were raced. Consume the backup's first initiation without replying.
            let (init, addr) = receive(&primary).await;
            let (ignored, _) = receive(&backup).await;
            assert_eq!(ignored[0], 1);
            primary.send_to(&first.handle_initiation(&init).unwrap(), addr).await.unwrap();
            verify_tcp(&primary, &mut first, &handle, &mut inbound, 10).await;

            let mut dns = ranking_reply(false, 17, 12);
            dns[20..22].copy_from_slice(&53u16.to_be_bytes());
            let started = Instant::now();
            for i in 0..6 {
                if i > 0 {
                    tokio::time::sleep(Duration::from_millis(2100)).await;
                }
                let packet = syn(1 + i % 3);
                assert!(handle.try_send_outbound(packet.clone()));
                let (wire, src) = receive(&primary).await;
                assert_eq!(src, addr);
                assert_eq!(first.decapsulate_from_client(&wire).unwrap(), packet);
                // Ordinary TCP is blackholed. Authenticated keepalives and DNS still arrive.
                primary.send_to(&first.encapsulate_to_client(&[]), addr).await.unwrap();
                primary.send_to(&first.encapsulate_to_client(&dns), addr).await.unwrap();
                assert_eq!(inbound.recv().await.unwrap(), dns);
            }

            let (new_init, new_addr) = tokio::select! {
                biased;
                _ = receive(&primary) => panic!("penalized primary was raced again"),
                initiation = receive(&backup) => initiation,
            };
            assert!(started.elapsed() >= Duration::from_secs(12));
            let mut second = responder();
            backup.send_to(&second.handle_initiation(&new_init).unwrap(), new_addr).await.unwrap();
            verify_tcp(&backup, &mut second, &handle, &mut inbound, 11).await;
            assert_eq!(handle.telemetry.handshakes_ok.load(Ordering::Acquire), 2);
            let sample = handle.telemetry.sample_snapshot();
            assert_eq!(sample.network, "cell_1984");
            assert_eq!(sample.issue, "tcp_unanswered");
            assert_eq!(sample.issue_count, 1);
            assert_eq!(sample.tcp_data_packets, 0);
            assert_eq!(sample.tcp_data_age_ms, None);
            assert!(!handle.telemetry.escalated_phase2_h2.load(Ordering::Acquire));
            handle.stop();
        }).await.expect("AWG failed to recover through the second local peer");
    }

    #[tokio::test]
    async fn awg_pending_endpoint_race_restarts_on_handover() {
        let first = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let second = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (client_private, _) = generate_x25519_keypair();
        let (_, server_public) = generate_x25519_keypair();
        let cfg = AwgTunnelConfig {
            endpoints: vec![first.local_addr().unwrap(), second.local_addr().unwrap()],
            local_private_key: client_private,
            peer_public_key: server_public,
            preshared_key: [0; 32],
            warp_reserved: [0; 3],
            address_v4: Ipv4Addr::new(172, 16, 0, 2),
            address_v6: None,
            network_key: "old_network".into(),
            is_cloudflare_anycast: false,
            allow_endpoint_fallback: false,
            multiple_profile_endpoints: false,
            s1: 0,
            s2: 0,
            s3: 0,
            s4: 0,
            jc: 0,
            jmin: 0,
            jmax: 0,
            h1: 1,
            h1_max: 1,
            h2: 2,
            h2_max: 2,
            h3: 3,
            h3_max: 3,
            h4: 4,
            h4_max: 4,
            dns_v4: None,
            screen_on: true,
            i1_preset: AwgI1Preset::Off,
            custom_i_packets: Vec::new(),
            disable_i1_decoy: true,
            disable_junk: true,
        };
        let (inbound, _received) = mpsc::channel(8);
        let handle = spawn_awg_tunnel_on_current_runtime(
            cfg,
            Arc::new(WarpDegradationCache::default()),
            inbound,
            Arc::new(tokio::sync::Notify::new()),
        );
        let mut packet = [0; 2048];
        tokio::time::timeout(Duration::from_secs(2), first.recv_from(&mut packet))
            .await
            .expect("initial race did not send")
            .unwrap();
        // The peers deliberately stay silent. A new initiation in this window
        // requires cancelling the old handshake before its ordinary retry.
        handle.notify_control(AwgControlEvent::Handover { network_key: "cell_123".into() });
        tokio::time::timeout(
            Duration::from_millis(PHASE0_STANDARD_TIMEOUT_MS - 100),
            first.recv_from(&mut packet),
        )
        .await
        .expect("handover did not interrupt the pending endpoint race")
        .unwrap();
        assert_eq!(handle.telemetry.sample_snapshot().network, "cell_123");
        assert!(!handle.telemetry.connected.load(Ordering::Acquire));
        handle.stop();
    }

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
                allow_endpoint_fallback: true,
                multiple_profile_endpoints: false,
                s1: 0,
                s2: 0,
                s3: 0,
                s4: 0,
                jc: 0,
                jmin: 0,
                jmax: 0,
                h1: 1,
                h1_max: 1,
                h2: 2,
                h2_max: 2,
                h3: 3,
                h3_max: 3,
                h4: 4,
                h4_max: 4,
                dns_v4: None,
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
                allow_endpoint_fallback: true,
                multiple_profile_endpoints: false,
                s1: 0,
                s2: 0,
                s3: 0,
                s4: 0,
                jc: 4,
                jmin: 40,
                jmax: 70,
                h1: 1,
                h1_max: 1,
                h2: 2,
                h2_max: 2,
                h3: 3,
                h3_max: 3,
                h4: 4,
                h4_max: 4,
                dns_v4: None,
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
                allow_endpoint_fallback: true,
                multiple_profile_endpoints: false,
                s1: 0,
                s2: 0,
                s3: 0,
                s4: 0,
                jc: 0,
                jmin: 0,
                jmax: 0,
                h1: 1,
                h1_max: 1,
                h2: 2,
                h2_max: 2,
                h3: 3,
                h3_max: 3,
                h4: 4,
                h4_max: 4,
                dns_v4: None,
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
                allow_endpoint_fallback: true,
                multiple_profile_endpoints: false,
                s1: 0,
                s2: 0,
                s3: 0,
                s4: 0,
                jc: 0,
                jmin: 0,
                jmax: 0,
                h1: 1,
                h1_max: 1,
                h2: 2,
                h2_max: 2,
                h3: 3,
                h3_max: 3,
                h4: 4,
                h4_max: 4,
                dns_v4: None,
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
                allow_endpoint_fallback: true,
                multiple_profile_endpoints: false,
                s1: 0,
                s2: 0,
                s3: 0,
                s4: 0,
                jc: 0,
                jmin: 0,
                jmax: 0,
                h1: 1,
                h1_max: 1,
                h2: 2,
                h2_max: 2,
                h3: 3,
                h3_max: 3,
                h4: 4,
                h4_max: 4,
                dns_v4: None,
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
                allow_endpoint_fallback: true,
                multiple_profile_endpoints: false,
                s1: 0,
                s2: 0,
                s3: 0,
                s4: 0,
                jc: 0,
                jmin: 0,
                jmax: 0,
                h1: 1,
                h1_max: 1,
                h2: 2,
                h2_max: 2,
                h3: 3,
                h3_max: 3,
                h4: 4,
                h4_max: 4,
                dns_v4: None,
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

    #[tokio::test]
    async fn personal_requires_late_dns_and_sustained_https_under_one_deadline() {
        use PersonalStep::{Dns, Https};
        let steps = [Https, Dns, Https, Https, Https, Https, Https, Https, Dns];
        for failure in 0..=steps.len() {
            let mut next = 0;
            let result = personal_evidence(Duration::from_secs(2), Duration::ZERO, async |step| {
                assert!(steps[next] == step);
                next += 1;
                if next == failure + 1 { 0 } else { next as u32 }
            }).await;
            assert_eq!(next, (failure + 1).min(steps.len()));
            assert_eq!(result.1 > 0, failure == steps.len());
            if failure == steps.len() { assert_eq!(result, (8, 9)); }
        }
        let partial = personal_evidence(Duration::from_millis(30), Duration::from_secs(1), async |_| 3).await;
        assert_eq!(partial, (3, 0));
    }

    #[test]
    fn personal_probe_rejects_non_strict_foreign_or_multiple_points_before_network() {
        for case in 0..7 {
            let mut cfg = cloudflare_test_config();
            cfg.allow_endpoint_fallback = false;
            match case {
                0 => cfg.allow_endpoint_fallback = true,
                1 => cfg.is_cloudflare_anycast = false,
                2 => cfg.endpoints.clear(),
                3 => cfg.endpoints = AwgTunnelConfig::default_ru_endpoints(),
                4 => cfg.endpoints = vec!["192.0.2.1:500".parse().unwrap()],
                5 => cfg.multiple_profile_endpoints = true,
                _ => cfg.screen_on = false,
            }
            assert_eq!(probe_awg_personal_blocking(&cfg, Duration::ZERO).unwrap_err(), "invalid_awg_cfg");
        }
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
                allow_endpoint_fallback: true,
                multiple_profile_endpoints: false,
                s1: 0,
                s2: 0,
                s3: 0,
                s4: 0,
                jc: 0,
                jmin: 0,
                jmax: 0,
                h1: 1,
                h1_max: 1,
                h2: 2,
                h2_max: 2,
                h3: 3,
                h3_max: 3,
                h4: 4,
                h4_max: 4,
                dns_v4: None,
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

    pub(super) fn cloudflare_test_config() -> AwgTunnelConfig {
        AwgTunnelConfig {
            endpoints: vec!["162.159.192.2:1014".parse().unwrap()],
            local_private_key: [1u8; 32],
            peer_public_key: [2u8; 32],
            preshared_key: [0u8; 32],
            warp_reserved: [7, 8, 9],
            address_v4: Ipv4Addr::new(172, 16, 0, 2),
            address_v6: None,
            network_key: "test".into(),
            is_cloudflare_anycast: true,
            allow_endpoint_fallback: true,
            multiple_profile_endpoints: false,
            s1: 0,
            s2: 0,
            s3: 0,
            s4: 0,
            jc: 3,
            jmin: 40,
            jmax: 90,
            h1: 1,
            h1_max: 1,
            h2: 2,
            h2_max: 2,
            h3: 3,
            h3_max: 3,
            h4: 4,
            h4_max: 4,
            dns_v4: None,
            screen_on: true,
            i1_preset: AwgI1Preset::Auto,
            custom_i_packets: Vec::new(),
            disable_i1_decoy: false,
            disable_junk: false,
        }
    }

    #[test]
    fn only_automatic_cloudflare_pool_uses_network_ranking() {
        let mut cfg = cloudflare_test_config();
        cfg.network_key = "wifi_829175".into();
        cfg.endpoints.clear();
        let (pool, round) = candidates(&cfg);
        let round = round.unwrap();
        round.observe(pool[8], Observation::Handshake(30));
        round.observe(pool[8], Observation::Payload);
        assert_eq!(candidates(&cfg).0[0], pool[8]);
        cfg.endpoints = pool.clone();
        assert_eq!(candidates(&cfg).0, pool);
        assert!(candidates(&cfg).1.is_none());
        cfg.endpoints.truncate(1);
        assert_eq!(candidates(&cfg).0, pool[..1]);
        cfg.endpoints.clear();
        cfg.is_cloudflare_anycast = false;
        assert!(candidates(&cfg).1.is_none());
        crate::clear_endpoint_history();
        assert!(round.was_reset());
    }

    #[test]
    fn into_noise_config_preserves_custom_awg_headers_even_when_cloudflare_anycast() {
        let mut cfg = cloudflare_test_config();
        let default_noise = cfg.into_noise_config();
        assert_eq!(default_noise.s1, 0);
        assert_eq!(default_noise.h1, 1);

        cfg.s1 = 42;
        cfg.h1 = 10001;
        cfg.h1_max = 10050;
        let custom_noise = cfg.into_noise_config();
        assert_eq!(custom_noise.s1, 42);
        assert_eq!(custom_noise.h1, 10001);
        assert_eq!(custom_noise.h1_max, 10050);
    }
    #[test]
    fn awg_data_trace_keeps_separate_bounded_samples_for_dns() {
        let mut trace = AwgDataTrace::default();
        let mut dns = [0; 24];
        dns[0] = 0x45;
        dns[9] = 17;
        dns[23] = 53;
        for _ in 0..8 {
            trace.record("tx", None, "test");
            trace.record("tx", Some(&dns), "test");
        }
        assert_eq!((trace.dns, trace.other), (4, 4));
    }
}
