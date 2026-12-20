//! `smoltcp` `any_ip` L3/L4 userspace TUN router bridging TUN TCP streams directly into
//! `vela-dpi` cascades or `libmirrlyengine.so` Telegram SOCKS5 uplink without localhost hops,
//! while intercepting `:53` Smart-DNS and `:443` QUIC in fast L3 paths.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::time::{Duration, Instant};

use parking_lot::{Mutex, RwLock};
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{Socket as SmolTcpSocket, SocketBuffer as SmolSocketBuffer, State as SmolTcpState};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, Ipv4Address, Ipv6Address};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::runtime::Runtime;
use tokio::sync::{Notify, Semaphore, mpsc, watch};
use tokio::task::JoinHandle;

use vela_awg::{
    AwgControlEvent, AwgTunnelConfig, AwgTunnelHandle, WarpDegradationCache,
    spawn_awg_tunnel_on_current_runtime,
};
use vela_dns::{SmartDnsConfig, SmartDnsResolver};
use vela_dpi::sys::{
    ConnectedSocketOptions, connect_protected_tcp, emit_log, release_post_handshake_clamps,
};
use vela_dpi::{
    ANTI_16KB_RELEASE_BYTES, ANTI_16KB_RELEASE_TIMEOUT_MS, DpiCounterSample, DpiProfilePreset,
    DpiRuntimeConfig, DpiStrategyGenome, DpiTelemetry, SynDeadIpTracker, TlsRecordFraming,
    clear_host_strategy_cache, establish_desynced_upstream, write_with_hrr_client_hello_desync,
};

use crate::is_telegram_dc_ip;
use crate::l3_nat;
use crate::l3_udp::{build_l3_udp_packet, parse_l3_tcp_initial_syn, parse_l3_udp};

const MAX_ACTIVE_TUN_TCP_SOCKETS: usize = 384;
const MAX_CONCURRENT_DNS_TASKS: usize = 128;
const MAX_UDP_NAT_FLOWS: usize = 64;
const UDP_NAT_IDLE_SECS: u64 = 30;
const SMOL_TCP_BUF_BYTES: usize = 262_144;
const FLOW_CHANNEL_DEPTH: usize = 128;
const DEAD_VIDEO_CDN_TTL_SECS: u64 = 300;
const MAX_DEAD_VIDEO_CDN_IPS: usize = 128;
const MAX_DEAD_VIDEO_CDN_CLUSTERS: usize = 2;
const MAX_PROVEN_VIDEO_CDN_CLUSTERS: usize = 64;
const MAX_WARP_VOIP_UDP_IPS: usize = 256;

/// Extracts the GGC cluster suffix (e.g. `"sn-uxaxufvg0-bvwl.googlevideo.com"`) from a
/// `rrN---sn-*.googlevideo.com` hostname. Returns `None` for non-video or control hosts.
pub fn extract_googlevideo_cluster(sni: &str) -> Option<String> {
    let lower = sni.trim().trim_end_matches('.').to_ascii_lowercase();
    if !lower.ends_with(".googlevideo.com") {
        return None;
    }
    let idx = lower.find("---sn-")?;
    Some(lower[idx + 3..].to_owned())
}

static LAST_TUN_FLOW_ERR_MS: AtomicU64 = AtomicU64::new(0);
#[cfg(unix)]
static LAST_TUN_IO_ERR_MS: AtomicU64 = AtomicU64::new(0);

fn tun_now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

fn tun_should_log(slot: &AtomicU64, interval_ms: u64) -> bool {
    let now = tun_now_ms();
    let prev = slot.load(Ordering::Relaxed);
    now.saturating_sub(prev) >= interval_ms
        && slot
            .compare_exchange(prev, now, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TunWarpMode {
    Disabled = 0,
    SelectiveSplit = 1,
    FullTunnel = 2,
}

impl TunWarpMode {
    pub fn from_code(code: i32) -> Self {
        match code {
            1 => Self::SelectiveSplit,
            2 => Self::FullTunnel,
            _ => Self::Disabled,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::SelectiveSplit => "selective_split",
            Self::FullTunnel => "full_tunnel",
        }
    }
}

#[derive(Debug, Clone)]
pub struct TunRouterConfig {
    pub mtu: usize,
    pub dpi_preset: DpiProfilePreset,
    pub is_mobile: bool,
    pub mirrly_socks5_port: u16,
    pub drop_quic_on_443: bool,
    pub dns_config: SmartDnsConfig,
}

impl Default for TunRouterConfig {
    fn default() -> Self {
        Self {
            mtu: 1280,
            dpi_preset: DpiProfilePreset::AutoBalanced,
            is_mobile: false,
            mirrly_socks5_port: 0,
            drop_quic_on_443: true,
            dns_config: SmartDnsConfig::default(),
        }
    }
}

#[derive(Debug, Default)]
pub struct TunTelemetry {
    pub running: AtomicBool,
    pub active_tcp_flows: AtomicU64,
    pub dpi_routed_flows: AtomicU64,
    pub telegram_routed_flows: AtomicU64,
    pub dropped_quic_packets: AtomicU64,
    pub tun_rx_packets: AtomicU64,
    pub tun_tx_packets: AtomicU64,
    pub warp_routed_packets: AtomicU64,
    pub warp_mss_clamped: AtomicU64,
}

impl TunTelemetry {
    pub fn format_combined_json(
        &self,
        dns: &vela_dns::DnsTelemetry,
        dpi: &DpiTelemetry,
        preset: DpiProfilePreset,
        warp_mode: TunWarpMode,
        awg: Option<&AwgTunnelHandle>,
    ) -> String {
        let (warp_phase, awg_conn, awg_hs, awg_rx, awg_tx, awg_h2) = match awg {
            Some(h) => (
                h.telemetry.phase_code.load(Ordering::Relaxed),
                h.telemetry.connected.load(Ordering::Acquire),
                h.telemetry.handshakes_ok.load(Ordering::Relaxed),
                h.telemetry.rx_bytes.load(Ordering::Relaxed),
                h.telemetry.tx_bytes.load(Ordering::Relaxed),
                h.telemetry.escalated_phase2_h2.load(Ordering::Acquire),
            ),
            None => (0, false, 0, 0, 0, false),
        };
        format!(
            "{{\"running\":{},\"preset\":\"{}\",\"activeTcpFlows\":{},\"dpiFlows\":{},\"telegramFlows\":{},\"droppedQuic\":{},\"tunRxPkts\":{},\"tunTxPkts\":{},\"dnsQueries\":{},\"dnsCacheHits\":{},\"dnsFastSynth\":{},\"dnsAiSplit\":{},\"dnsRttMs\":{},\"dpiHandshakeOk\":{},\"dpiZeroEof\":{},\"dpiThrottled16kb\":{},\"rxBytes\":{},\"txBytes\":{},\"warpMode\":\"{}\",\"warpPhase\":{},\"awgConnected\":{},\"awgHandshakes\":{},\"warpSplitPkts\":{},\"warpMssClamped\":{},\"awgRxBytes\":{},\"awgTxBytes\":{},\"awgEscalatedH2\":{}}}",
            self.running.load(Ordering::Acquire),
            preset.as_str(),
            self.active_tcp_flows.load(Ordering::Relaxed),
            self.dpi_routed_flows.load(Ordering::Relaxed),
            self.telegram_routed_flows.load(Ordering::Relaxed),
            self.dropped_quic_packets.load(Ordering::Relaxed),
            self.tun_rx_packets.load(Ordering::Relaxed),
            self.tun_tx_packets.load(Ordering::Relaxed),
            dns.queries_total.load(Ordering::Relaxed),
            dns.cache_hits.load(Ordering::Relaxed),
            dns.fast_synth_hits.load(Ordering::Relaxed),
            dns.ai_split_queries.load(Ordering::Relaxed),
            dns.last_rtt_ms.load(Ordering::Relaxed),
            dpi.handshake_ok.load(Ordering::Relaxed),
            dpi.zero_eof_count.load(Ordering::Relaxed),
            dpi.throttled_16kb_flows.load(Ordering::Relaxed),
            dpi.rx_bytes.load(Ordering::Relaxed),
            dpi.tx_bytes.load(Ordering::Relaxed),
            warp_mode.as_str(),
            warp_phase,
            awg_conn,
            awg_hs,
            self.warp_routed_packets.load(Ordering::Relaxed),
            self.warp_mss_clamped.load(Ordering::Relaxed),
            awg_rx,
            awg_tx,
            awg_h2,
        )
    }
}

// --- In-memory smoltcp Phy Device ---

struct QueuePhyDevice {
    mtu: usize,
    rx_queue: VecDeque<Vec<u8>>,
    tx_queue: VecDeque<Vec<u8>>,
}

impl QueuePhyDevice {
    fn new(mtu: usize) -> Self {
        Self {
            mtu: mtu.clamp(1280, 9000),
            rx_queue: VecDeque::with_capacity(128),
            tx_queue: VecDeque::with_capacity(128),
        }
    }
}

struct VecRxToken(Vec<u8>);

impl RxToken for VecRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct VecTxToken<'a>(&'a mut VecDeque<Vec<u8>>);

impl TxToken for VecTxToken<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let res = f(&mut buf);
        self.0.push_back(buf);
        res
    }
}

impl Device for QueuePhyDevice {
    type RxToken<'a> = VecRxToken;
    type TxToken<'a> = VecTxToken<'a>;

    fn receive(&mut self, _timestamp: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx_queue.pop_front()?;
        Some((VecRxToken(pkt), VecTxToken(&mut self.tx_queue)))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(VecTxToken(&mut self.tx_queue))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

// --- Per-Flow Bridge State ---

struct ActiveFlowBridge {
    dst_addr: SocketAddr,
    upstream_spawned: bool,
    up_tx: Option<mpsc::Sender<Vec<u8>>>,
    down_rx: mpsc::Receiver<Vec<u8>>,
    pending_down_chunk: Option<(Vec<u8>, usize)>,
    upstream_eof: bool,
    abort_on_eof: Arc<AtomicBool>,
    created_at: Instant,
    last_activity: Instant,
}

/// Shared hot-reloadable state across the TUN router loop, WARP/AWG session, and spawned flow tasks.
pub struct TunSharedContext {
    pub router_cfg: RwLock<TunRouterConfig>,
    pub dpi_cfg: RwLock<Arc<DpiRuntimeConfig>>,
    pub dns_resolver: Arc<SmartDnsResolver>,
    pub dpi_telemetry: Arc<DpiTelemetry>,
    pub tun_telemetry: Arc<TunTelemetry>,
    pub syn_tracker: Arc<Mutex<SynDeadIpTracker>>,
    custom_cascade_active: AtomicBool,
    desired_hybrid_yt_failover: AtomicBool,
    allow_youtube_warp_failover: AtomicBool,
    force_hybrid_youtube_warp: AtomicBool,
    yt_media_dpi_fail_state: Mutex<(HashSet<String>, u32, Instant)>,
    pub(crate) yt_media_failover_latched_until: Mutex<Option<Instant>>,
    dead_video_cdn_ips: Mutex<HashMap<IpAddr, Instant>>,
    dead_video_cdn_strikes: Mutex<HashMap<IpAddr, (u8, Instant)>>,
    dead_video_cdn_clusters: Mutex<HashMap<String, Instant>>,
    dead_video_cdn_cluster_strikes: Mutex<HashMap<String, (HashSet<IpAddr>, Instant)>>,
    proven_video_cdn_clusters: Mutex<HashSet<String>>,
    warp_voip_udp_ips: Mutex<HashSet<IpAddr>>,
    warp_mode: AtomicU8,
    warp_cfg: RwLock<Option<AwgTunnelConfig>>,
    warp_degrad_cache: Arc<WarpDegradationCache>,
    warp_handle: Mutex<Option<AwgTunnelHandle>>,
    warp_gen: AtomicU64,
    warp_reload_notify: Arc<Notify>,
    abort_smoltcp_flows: AtomicBool,
}

impl TunSharedContext {
    pub fn new(cfg: TunRouterConfig) -> Self {
        let dpi_cfg = Arc::new(DpiRuntimeConfig::new(cfg.dpi_preset, cfg.is_mobile));
        let dns_resolver = Arc::new(SmartDnsResolver::new(cfg.dns_config.clone()));
        let init_mode = if cfg.dns_config.warp_split_enabled {
            TunWarpMode::SelectiveSplit as u8
        } else {
            TunWarpMode::Disabled as u8
        };
        let init_hybrid = cfg.dns_config.hybrid_youtube_warp_failover;
        let ctx = Self {
            router_cfg: RwLock::new(cfg),
            dpi_cfg: RwLock::new(dpi_cfg),
            dns_resolver,
            dpi_telemetry: Arc::new(DpiTelemetry::default()),
            tun_telemetry: Arc::new(TunTelemetry::default()),
            syn_tracker: Arc::new(Mutex::new(SynDeadIpTracker::new())),
            custom_cascade_active: AtomicBool::new(false),
            desired_hybrid_yt_failover: AtomicBool::new(init_hybrid),
            allow_youtube_warp_failover: AtomicBool::new(true),
            force_hybrid_youtube_warp: AtomicBool::new(false),
            yt_media_dpi_fail_state: Mutex::new((HashSet::new(), 0, Instant::now())),
            yt_media_failover_latched_until: Mutex::new(None),
            dead_video_cdn_ips: Mutex::new(HashMap::new()),
            dead_video_cdn_strikes: Mutex::new(HashMap::new()),
            dead_video_cdn_clusters: Mutex::new(HashMap::new()),
            dead_video_cdn_cluster_strikes: Mutex::new(HashMap::new()),
            proven_video_cdn_clusters: Mutex::new(HashSet::new()),
            warp_voip_udp_ips: Mutex::new(HashSet::new()),
            warp_mode: AtomicU8::new(init_mode),
            warp_cfg: RwLock::new(None),
            warp_degrad_cache: Arc::new(WarpDegradationCache::default()),
            warp_handle: Mutex::new(None),
            warp_gen: AtomicU64::new(0),
            warp_reload_notify: Arc::new(Notify::new()),
            abort_smoltcp_flows: AtomicBool::new(false),
        };
        ctx.sync_effective_drop_quic_dns();
        ctx
    }

    fn sync_effective_drop_quic_dns(&self) {
        let dsl_drop_quic = self.dpi_cfg.read().effective_drop_quic();
        let next_dns = {
            let mut r_cfg = self.router_cfg.write();
            let effective = r_cfg.drop_quic_on_443 || dsl_drop_quic;
            if r_cfg.dns_config.drop_quic_https_svcb == effective {
                return;
            }
            r_cfg.dns_config.drop_quic_https_svcb = effective;
            r_cfg.dns_config.clone()
        };
        self.dns_resolver.update_config(next_dns);
    }

    pub fn current_warp_mode(&self) -> TunWarpMode {
        TunWarpMode::from_code(self.warp_mode.load(Ordering::Acquire) as i32)
    }

    pub fn is_warp_udp_blocked(&self) -> bool {
        self.warp_handle.lock().as_ref().is_some_and(|h| {
            h.telemetry.escalated_phase2_h2.load(Ordering::Acquire)
                && !h.telemetry.connected.load(Ordering::Acquire)
        })
    }

    pub fn is_awg_connected(&self) -> bool {
        self.warp_handle
            .lock()
            .as_ref()
            .is_some_and(|h| h.telemetry.connected.load(Ordering::Acquire))
    }

    pub fn should_use_dead_video_cdn_fast_failover(&self) -> bool {
        match self.current_warp_mode() {
            TunWarpMode::Disabled => true,
            TunWarpMode::SelectiveSplit => {
                !self.is_awg_connected()
                    || !self.router_cfg.read().dns_config.hybrid_youtube_warp_failover
            }
            TunWarpMode::FullTunnel => false,
        }
    }

    pub fn is_dead_video_cdn_ip(&self, ip: IpAddr) -> bool {
        let now = Instant::now();
        let mut guard = self.dead_video_cdn_ips.lock();
        if let Some(&exp) = guard.get(&ip) {
            if exp > now {
                return true;
            }
            guard.remove(&ip);
        }
        false
    }

    pub fn clear_dead_video_cdn_ips(&self) {
        self.dead_video_cdn_ips.lock().clear();
        self.dead_video_cdn_strikes.lock().clear();
        self.dead_video_cdn_clusters.lock().clear();
        self.dead_video_cdn_cluster_strikes.lock().clear();
        self.proven_video_cdn_clusters.lock().clear();
    }

    pub fn mark_video_cdn_ip_ok(&self, ip: IpAddr, sni: Option<&str>) {
        if let Some(host) = sni {
            vela_dpi::engine::record_observed_ggc_host(host);
        }
        self.dead_video_cdn_ips.lock().remove(&ip);
        self.dead_video_cdn_strikes.lock().remove(&ip);
        if let Some(cluster) = sni.and_then(extract_googlevideo_cluster) {
            self.dead_video_cdn_clusters.lock().remove(&cluster);
            {
                let mut cs = self.dead_video_cdn_cluster_strikes.lock();
                if let Some((ips, _)) = cs.get_mut(&cluster) {
                    ips.remove(&ip);
                    if ips.is_empty() {
                        cs.remove(&cluster);
                    }
                }
            }
            let mut proven = self.proven_video_cdn_clusters.lock();
            if proven.len() < MAX_PROVEN_VIDEO_CDN_CLUSTERS {
                proven.insert(cluster);
            }
        }
    }

    pub fn is_dead_video_cdn_cluster(&self, sni: &str) -> Option<String> {
        let cluster = extract_googlevideo_cluster(sni)?;
        let now = Instant::now();
        let mut guard = self.dead_video_cdn_clusters.lock();
        if let Some(&exp) = guard.get(&cluster) {
            if exp > now {
                return Some(cluster);
            }
            guard.remove(&cluster);
        }
        None
    }

    pub fn mark_dead_video_cdn_ip_from_cluster(&self, ip: IpAddr, sni: &str, cluster: &str) {
        let now = Instant::now();
        let mut dead = self.dead_video_cdn_ips.lock();
        if dead.len() >= MAX_DEAD_VIDEO_CDN_IPS && !dead.contains_key(&ip) {
            dead.retain(|_, exp| *exp > now);
            if dead.len() >= MAX_DEAD_VIDEO_CDN_IPS
                && let Some(&oldest) = dead.iter().min_by_key(|(_, exp)| **exp).map(|(k, _)| k)
            {
                dead.remove(&oldest);
            }
        }
        let newly_marked = dead.get(&ip).is_none_or(|&exp| exp <= now);
        dead.insert(ip, now + Duration::from_secs(DEAD_VIDEO_CDN_TTL_SECS));
        drop(dead);
        if newly_marked {
            emit_log(
                0,
                &format!(
                    "vela-tun: dead video CDN cluster {cluster} fast-failed {ip} (sni={sni}) in 0ms"
                ),
            );
        }
    }

    pub fn record_dead_video_cdn_failure(
        &self,
        ip: IpAddr,
        sni: &str,
        was_proven_ok: bool,
    ) -> bool {
        let now = Instant::now();
        if was_proven_ok {
            let mut strikes = self.dead_video_cdn_strikes.lock();
            if strikes.len() >= MAX_DEAD_VIDEO_CDN_IPS && !strikes.contains_key(&ip) {
                strikes.retain(|_, (_, ts)| now.saturating_duration_since(*ts) <= Duration::from_secs(60));
                if strikes.len() >= MAX_DEAD_VIDEO_CDN_IPS
                    && let Some(&oldest) = strikes.iter().min_by_key(|(_, (_, ts))| *ts).map(|(k, _)| k)
                {
                    strikes.remove(&oldest);
                }
            }
            let entry = strikes.entry(ip).or_insert((0, now));
            if now.saturating_duration_since(entry.1) > Duration::from_secs(60) {
                *entry = (1, now);
            } else {
                entry.0 = entry.0.saturating_add(1);
                entry.1 = now;
            }
            if entry.0 < 2 {
                return false;
            }
            strikes.remove(&ip);
        } else {
            self.dead_video_cdn_strikes.lock().remove(&ip);
        }

        let mut dead = self.dead_video_cdn_ips.lock();
        if dead.len() >= MAX_DEAD_VIDEO_CDN_IPS && !dead.contains_key(&ip) {
            dead.retain(|_, exp| *exp > now);
            if dead.len() >= MAX_DEAD_VIDEO_CDN_IPS
                && let Some(&oldest) = dead.iter().min_by_key(|(_, exp)| **exp).map(|(k, _)| k)
            {
                dead.remove(&oldest);
            }
        }
        let newly_marked = dead.get(&ip).is_none_or(|&exp| exp <= now);
        dead.insert(ip, now + Duration::from_secs(DEAD_VIDEO_CDN_TTL_SECS));
        drop(dead);
        if newly_marked {
            emit_log(
                0,
                &format!(
                    "vela-tun: dead video CDN {ip} (sni={sni}) marked for 300s 0-ms RST fast-failover"
                ),
            );
        }
        if let Some(cluster) = extract_googlevideo_cluster(sni) {
            let cluster_proven = self.proven_video_cdn_clusters.lock().contains(&cluster);
            if !was_proven_ok && !cluster_proven {
                let mut clusters = self.dead_video_cdn_clusters.lock();
                clusters.retain(|_, exp| *exp > now);
                let already = clusters.contains_key(&cluster);
                if already || clusters.len() < MAX_DEAD_VIDEO_CDN_CLUSTERS {
                    clusters.insert(
                        cluster.clone(),
                        now + Duration::from_secs(DEAD_VIDEO_CDN_TTL_SECS),
                    );
                    drop(clusters);
                    if !already {
                        emit_log(
                            0,
                            &format!(
                                "vela-tun: dead video CDN cluster {cluster} marked for 300s 0-ms RST fast-failover"
                            ),
                        );
                    }
                }
            } else {
                let evicted_proven = {
                    let mut cs = self.dead_video_cdn_cluster_strikes.lock();
                    if cs.len() >= MAX_PROVEN_VIDEO_CDN_CLUSTERS && !cs.contains_key(&cluster) {
                        cs.retain(|_, (_, ts)| {
                            now.saturating_duration_since(*ts) <= Duration::from_secs(90)
                        });
                        if cs.len() >= MAX_PROVEN_VIDEO_CDN_CLUSTERS
                            && let Some(oldest) = cs
                                .iter()
                                .min_by_key(|(_, (_, ts))| *ts)
                                .map(|(k, _)| k.clone())
                        {
                            cs.remove(&oldest);
                        }
                    }
                    let entry = cs
                        .entry(cluster.clone())
                        .or_insert_with(|| (HashSet::new(), now));
                    if now.saturating_duration_since(entry.1) > Duration::from_secs(90) {
                        entry.0.clear();
                    }
                    entry.0.insert(ip);
                    entry.1 = now;
                    if entry.0.len() >= 2 {
                        cs.remove(&cluster);
                        true
                    } else {
                        false
                    }
                };
                if evicted_proven {
                    self.proven_video_cdn_clusters.lock().remove(&cluster);
                    let mut clusters = self.dead_video_cdn_clusters.lock();
                    clusters.retain(|_, exp| *exp > now);
                    let already = clusters.contains_key(&cluster);
                    if already || clusters.len() < MAX_DEAD_VIDEO_CDN_CLUSTERS {
                        clusters.insert(
                            cluster.clone(),
                            now + Duration::from_secs(DEAD_VIDEO_CDN_TTL_SECS),
                        );
                        drop(clusters);
                        if !already {
                            emit_log(
                                0,
                                &format!(
                                    "vela-tun: dead video CDN cluster {cluster} marked for 300s 0-ms RST fast-failover (evicted proven after 2 dead IPs)"
                                ),
                            );
                        }
                    }
                }
            }
        }
        true
    }

    pub fn reload(&self, mut next: TunRouterConfig) {
        // Preserve active WARP split DNS flags, verified YouTube Smart-DNS proxy, and
        // Autopilot custom DPI cascade when `dpi_preset` & `is_mobile` did not change.
        let (
            prev_preset,
            prev_mobile,
            split_active,
            hybrid_yt_failover,
            existing_custom,
            existing_bypass,
            existing_yt_proxy,
        ) = {
            let cur = self.router_cfg.read();
            let udp_blocked = self.is_warp_udp_blocked();
            let allow_failover = self.allow_youtube_warp_failover.load(Ordering::Acquire);
            let latched = self
                .yt_media_failover_latched_until
                .lock()
                .is_some_and(|until| until > Instant::now());
            (
                cur.dpi_preset,
                cur.is_mobile,
                self.current_warp_mode() == TunWarpMode::SelectiveSplit,
                !udp_blocked
                    && (self.force_hybrid_youtube_warp.load(Ordering::Acquire)
                        || (allow_failover
                            && (cur.dns_config.hybrid_youtube_warp_failover
                                || self.desired_hybrid_yt_failover.load(Ordering::Acquire)
                                || latched))),
                cur.dns_config.custom_warp_split_domains.clone(),
                cur.dns_config.custom_bypass_domains.clone(),
                cur.dns_config.verified_youtube_proxy_v4,
            )
        };
        next.dns_config.warp_split_enabled = split_active;
        next.dns_config.hybrid_youtube_warp_failover = split_active && hybrid_yt_failover;
        if next.dns_config.custom_warp_split_domains.is_empty() && !existing_custom.is_empty() {
            next.dns_config.custom_warp_split_domains = existing_custom;
        }
        if next.dns_config.custom_bypass_domains.is_empty() && !existing_bypass.is_empty() {
            next.dns_config.custom_bypass_domains = existing_bypass;
        }
        if next.dns_config.verified_youtube_proxy_v4.is_none() && existing_yt_proxy.is_some() {
            next.dns_config.verified_youtube_proxy_v4 = existing_yt_proxy;
        }
        let has_custom_dsl = vela_dpi::current_dpi_user_overrides().has_custom_dsl();
        let keep_custom = !has_custom_dsl
            && self.custom_cascade_active.load(Ordering::Acquire)
            && next.dpi_preset == prev_preset
            && next.is_mobile == prev_mobile;
        if !keep_custom {
            self.custom_cascade_active.store(false, Ordering::Release);
            *self.dpi_cfg.write() = Arc::new(DpiRuntimeConfig::new(next.dpi_preset, next.is_mobile));
        }
        let dsl_drop_quic = self.dpi_cfg.read().effective_drop_quic();
        next.dns_config.drop_quic_https_svcb = next.drop_quic_on_443 || dsl_drop_quic;
        self.dns_resolver.update_config(next.dns_config.clone());
        self.dns_resolver.clear_dns_wire_cache();
        *self.router_cfg.write() = next;
        *self.syn_tracker.lock() = SynDeadIpTracker::new();
        self.clear_dead_video_cdn_ips();
        clear_host_strategy_cache();
    }

    pub fn set_custom_bypass_domains(&self, domains: Vec<String>) {
        let normalized: Vec<String> = domains
            .into_iter()
            .map(|d| d.trim().trim_end_matches('.').to_ascii_lowercase())
            .filter(|d| !d.is_empty())
            .collect();
        let next_dns = {
            let mut r_cfg = self.router_cfg.write();
            if r_cfg.dns_config.custom_bypass_domains == normalized {
                return;
            }
            r_cfg.dns_config.custom_bypass_domains = normalized;
            r_cfg.dns_config.clone()
        };
        self.dns_resolver.update_config(next_dns);
    }

    /// Configures live Selective WARP Split or Full WARP (AWG) without tearing down `tun0`.
    pub fn configure_warp(
        &self,
        mode: TunWarpMode,
        awg_cfg: Option<AwgTunnelConfig>,
        custom_split_domains: Vec<String>,
    ) {
        let prev_mode = self.current_warp_mode();
        let prev_cfg = self.warp_cfg.read().clone();
        let can_reuse_live_awg = prev_mode != TunWarpMode::Disabled
            && mode != TunWarpMode::Disabled
            && self.warp_handle.lock().is_some()
            && matches!(
                (&prev_cfg, &awg_cfg),
                (Some(prev), Some(next)) if prev.same_tunnel_params(next)
            );
        self.warp_mode.store(mode as u8, Ordering::Release);
        if mode == TunWarpMode::Disabled {
            self.desired_hybrid_yt_failover.store(false, Ordering::Release);
        }
        if mode != TunWarpMode::SelectiveSplit {
            *self.yt_media_failover_latched_until.lock() = None;
            *self.yt_media_dpi_fail_state.lock() = (HashSet::new(), 0, Instant::now());
        }
        {
            let mut r_cfg = self.router_cfg.write();
            let split_on = mode == TunWarpMode::SelectiveSplit;
            let udp_blocked = self.is_warp_udp_blocked();
            let desired_failover = self.desired_hybrid_yt_failover.load(Ordering::Acquire)
                || self.force_hybrid_youtube_warp.load(Ordering::Acquire);
            let keep_failover = split_on
                && !udp_blocked
                && (r_cfg.dns_config.hybrid_youtube_warp_failover || desired_failover);
            if r_cfg.dns_config.warp_split_enabled != split_on
                || r_cfg.dns_config.hybrid_youtube_warp_failover != keep_failover
                || r_cfg.dns_config.custom_warp_split_domains != custom_split_domains
            {
                r_cfg.dns_config.warp_split_enabled = split_on;
                r_cfg.dns_config.hybrid_youtube_warp_failover = keep_failover;
                r_cfg.dns_config.custom_warp_split_domains = custom_split_domains;
                self.dns_resolver.update_config(r_cfg.dns_config.clone());
            }
        }
        if can_reuse_live_awg {
            let (prev_net_key, prev_screen_on) = prev_cfg
                .as_ref()
                .map(|c| (c.network_key.as_str(), c.screen_on))
                .unwrap_or(("", true));
            let (next_net_key, next_screen_on) = awg_cfg
                .as_ref()
                .map(|c| (c.network_key.clone(), c.screen_on))
                .unwrap_or_default();
            let net_changed = prev_net_key != next_net_key;
            let screen_changed = prev_screen_on != next_screen_on;
            *self.warp_cfg.write() = awg_cfg;
            if prev_mode != TunWarpMode::FullTunnel && mode == TunWarpMode::FullTunnel {
                self.abort_smoltcp_flows.store(true, Ordering::Release);
            }
            if net_changed {
                self.notify_warp_control(AwgControlEvent::Handover {
                    network_key: next_net_key,
                });
            } else if screen_changed {
                self.notify_warp_control(AwgControlEvent::ScreenState {
                    screen_on: next_screen_on,
                });
            }
            self.warp_reload_notify.notify_one();
            emit_log(
                0,
                &format!(
                    "vela-tun: mode switched {} -> {} (preserved live AWG session)",
                    prev_mode.as_str(),
                    mode.as_str()
                ),
            );
        } else {
            *self.warp_cfg.write() = awg_cfg;
            self.clear_dead_video_cdn_ips();
            self.warp_voip_udp_ips.lock().clear();
            if prev_mode != TunWarpMode::FullTunnel && mode == TunWarpMode::FullTunnel {
                self.abort_smoltcp_flows.store(true, Ordering::Release);
            }
            self.warp_gen.fetch_add(1, Ordering::Release);
            self.warp_reload_notify.notify_one();
        }
    }

    pub fn record_warp_voip_udp_ip(&self, ip: IpAddr) {
        let mut set = self.warp_voip_udp_ips.lock();
        if set.len() >= MAX_WARP_VOIP_UDP_IPS && !set.contains(&ip) {
            set.clear();
        }
        set.insert(ip);
    }

    pub fn is_warp_voip_udp_ip(&self, ip: IpAddr) -> bool {
        self.warp_voip_udp_ips.lock().contains(&ip)
    }

    pub fn set_allow_youtube_warp_failover(&self, allow: bool) {
        self.allow_youtube_warp_failover.store(allow, Ordering::Release);
        if !allow {
            self.desired_hybrid_yt_failover.store(false, Ordering::Release);
            *self.yt_media_failover_latched_until.lock() = None;
            let split_on = self.current_warp_mode() == TunWarpMode::SelectiveSplit;
            let desired = split_on
                && !self.is_warp_udp_blocked()
                && self.force_hybrid_youtube_warp.load(Ordering::Acquire);
            let next_dns = {
                let mut r_cfg = self.router_cfg.write();
                if r_cfg.dns_config.hybrid_youtube_warp_failover == desired {
                    return;
                }
                r_cfg.dns_config.hybrid_youtube_warp_failover = desired;
                r_cfg.dns_config.clone()
            };
            self.dns_resolver.update_config(next_dns);
            self.dns_resolver.clear_dns_wire_cache();
        }
    }

    pub fn set_force_hybrid_youtube_warp(&self, force: bool) {
        self.force_hybrid_youtube_warp.store(force, Ordering::Release);
        let split_on = self.current_warp_mode() == TunWarpMode::SelectiveSplit;
        let latched = self
            .yt_media_failover_latched_until
            .lock()
            .is_some_and(|until| until > Instant::now());
        let desired = (force || self.desired_hybrid_yt_failover.load(Ordering::Acquire) || latched)
            && split_on
            && !self.is_warp_udp_blocked();
        let next_dns = {
            let mut r_cfg = self.router_cfg.write();
            if r_cfg.dns_config.hybrid_youtube_warp_failover == desired {
                return;
            }
            r_cfg.dns_config.hybrid_youtube_warp_failover = desired;
            r_cfg.dns_config.clone()
        };
        self.dns_resolver.update_config(next_dns);
        self.dns_resolver.clear_dns_wire_cache();
        emit_log(
            0,
            if desired && force {
                "vela-tun: forced YouTube->AWG routing enabled"
            } else if desired {
                "vela-tun: hybrid YouTube->AWG failover enabled"
            } else {
                "vela-tun: forced YouTube->AWG routing disabled"
            },
        );
    }

    /// Automatically promotes/demotes YouTube ecosystem traffic into Selective WARP AWG when DPI
    /// reports `tspu_hard_block` or when YouTube media flows fail over DPI (while keeping RU direct).
    pub fn set_hybrid_youtube_warp_failover(&self, enabled: bool) -> bool {
        if !enabled
            && self.current_warp_mode() == TunWarpMode::SelectiveSplit
            && !self.is_warp_udp_blocked()
            && (self.force_hybrid_youtube_warp.load(Ordering::Acquire)
                || self
                    .yt_media_failover_latched_until
                    .lock()
                    .is_some_and(|until| until > Instant::now()))
        {
            return false;
        }
        self.desired_hybrid_yt_failover.store(enabled, Ordering::Release);
        let effective = enabled || self.force_hybrid_youtube_warp.load(Ordering::Acquire);
        let desired = effective
            && self.current_warp_mode() == TunWarpMode::SelectiveSplit
            && !self.is_warp_udp_blocked();
        let next_dns = {
            let mut r_cfg = self.router_cfg.write();
            if r_cfg.dns_config.hybrid_youtube_warp_failover == desired {
                return false;
            }
            r_cfg.dns_config.hybrid_youtube_warp_failover = desired;
            r_cfg.dns_config.clone()
        };
        self.dns_resolver.update_config(next_dns);
        self.dns_resolver.clear_dns_wire_cache();
        if desired {
            emit_log(
                0,
                "vela-tun: hybrid YouTube->AWG failover enabled (TSPU blocked DPI; RU apps stay direct)",
            );
        } else {
            emit_log(0, "vela-tun: hybrid YouTube->AWG failover disabled (DPI active)");
        }
        true
    }

    /// Synchronizes YouTube->AWG DNS split routing bidirectionally with live AWG tunnel state:
    /// - Disables YouTube->AWG split if AWG UDP escalated to blocked (restoring EU no-ECS DoH for DPI).
    /// - Automatically re-enables YouTube->AWG split once AWG connects if forced/desired/latched!
    pub fn sync_dns_for_warp_state(&self) {
        if self.current_warp_mode() != TunWarpMode::SelectiveSplit {
            return;
        }
        let udp_blocked = self.is_warp_udp_blocked();
        let cur_active = self.router_cfg.read().dns_config.hybrid_youtube_warp_failover;
        if udp_blocked {
            if !cur_active {
                return;
            }
            let next_dns = {
                let mut r_cfg = self.router_cfg.write();
                if !r_cfg.dns_config.hybrid_youtube_warp_failover {
                    return;
                }
                r_cfg.dns_config.hybrid_youtube_warp_failover = false;
                r_cfg.dns_config.clone()
            };
            self.dns_resolver.update_config(next_dns);
            self.dns_resolver.clear_dns_wire_cache();
            emit_log(1, "vela-tun: AWG UDP blocked; restored YouTube EU DoH for DPI");
        } else if !cur_active && self.is_awg_connected() {
            let allow = self.allow_youtube_warp_failover.load(Ordering::Acquire);
            let latched = self
                .yt_media_failover_latched_until
                .lock()
                .is_some_and(|until| until > Instant::now());
            let should_restore = self.force_hybrid_youtube_warp.load(Ordering::Acquire)
                || (allow && (self.desired_hybrid_yt_failover.load(Ordering::Acquire) || latched));
            if !should_restore {
                return;
            }
            let next_dns = {
                let mut r_cfg = self.router_cfg.write();
                if r_cfg.dns_config.hybrid_youtube_warp_failover {
                    return;
                }
                r_cfg.dns_config.hybrid_youtube_warp_failover = true;
                r_cfg.dns_config.clone()
            };
            self.dns_resolver.update_config(next_dns);
            self.dns_resolver.clear_dns_wire_cache();
            emit_log(0, "vela-tun: AWG connected; restored YouTube->AWG split routing");
        }
    }

    pub fn sync_dns_if_warp_udp_blocked(&self) {
        self.sync_dns_for_warp_state();
    }

    /// Installs or clears a runtime-verified Smart-DNS YouTube SNI-proxy IPv4 in `SmartDnsResolver`.
    pub fn set_verified_youtube_proxy_v4(&self, proxy: Option<Ipv4Addr>) -> bool {
        {
            let mut r_cfg = self.router_cfg.write();
            if r_cfg.dns_config.verified_youtube_proxy_v4 == proxy {
                return false;
            }
            r_cfg.dns_config.verified_youtube_proxy_v4 = proxy;
        }
        let changed = self.dns_resolver.set_verified_youtube_proxy_v4(proxy);
        if changed {
            match proxy {
                Some(ip) => emit_log(0, &format!("vela-tun: verified YouTube Smart-DNS proxy active ip={ip}")),
                None => emit_log(0, "vela-tun: verified YouTube Smart-DNS proxy cleared"),
            }
        }
        changed
    }

    pub fn notify_warp_control(&self, ev: AwgControlEvent) {
        if matches!(ev, AwgControlEvent::Handover { .. }) {
            self.warp_voip_udp_ips.lock().clear();
        }
        if let Some(ref handle) = *self.warp_handle.lock() {
            handle.notify_control(ev);
        }
    }

    pub fn apply_custom_dpi_cascade(
        &self,
        preset: DpiProfilePreset,
        groups: Vec<DpiStrategyGenome>,
    ) -> Result<(), &'static str> {
        let is_mobile = self.router_cfg.read().is_mobile;
        let next = Arc::new(DpiRuntimeConfig::with_custom_groups(
            preset, is_mobile, groups,
        )?);
        let unchanged = {
            let cur = self.dpi_cfg.read();
            cur.preset == preset
                && cur.groups.len() == next.groups.len()
                && cur
                    .groups
                    .iter()
                    .zip(&next.groups)
                    .all(|(a, b)| a.same_behavior(b))
        };
        *self.dpi_cfg.write() = next;
        self.custom_cascade_active.store(true, Ordering::Release);
        self.router_cfg.write().dpi_preset = preset;
        if !unchanged {
            *self.syn_tracker.lock() = SynDeadIpTracker::new();
            vela_dpi::clear_host_strategy_cache_only();
        }
        self.sync_effective_drop_quic_dns();
        Ok(())
    }

    /// Re-applies `DpiRuntimeConfig` in-place using the current preset and `DpiUserOverrides`.
    pub fn reapply_dpi_config(&self) {
        self.custom_cascade_active.store(false, Ordering::Release);
        let (preset, is_mobile) = {
            let cur = self.router_cfg.read();
            (cur.dpi_preset, cur.is_mobile)
        };
        *self.dpi_cfg.write() = Arc::new(DpiRuntimeConfig::new(preset, is_mobile));
        *self.syn_tracker.lock() = SynDeadIpTracker::new();
        self.clear_dead_video_cdn_ips();
        vela_dpi::clear_host_strategy_cache_only();
        self.sync_effective_drop_quic_dns();
    }

    pub fn stop_warp_tunnel(&self) {
        if let Some(prev) = self.warp_handle.lock().take() {
            prev.stop();
        }
    }

    pub fn snapshot_json(&self) -> String {
        let preset = self.router_cfg.read().dpi_preset;
        let mode = self.current_warp_mode();
        let awg_guard = self.warp_handle.lock();
        self.tun_telemetry.format_combined_json(
            &self.dns_resolver.telemetry,
            &self.dpi_telemetry,
            preset,
            mode,
            awg_guard.as_ref(),
        )
    }
}

/// Channel-driven userspace L3/L4 TUN router loop (used both by Android `AsyncFd` `tun0` pump
/// and cross-platform deterministic unit/integration tests).
pub async fn run_tun_packet_router(
    mut tun_in_rx: mpsc::Receiver<Vec<u8>>,
    tun_out_tx: mpsc::Sender<Vec<u8>>,
    ctx: Arc<TunSharedContext>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mtu = ctx.router_cfg.read().mtu;
    let mut phy = QueuePhyDevice::new(mtu);

    let mut iface_cfg = IfaceConfig::new(HardwareAddress::Ip);
    iface_cfg.random_seed = 0x5645_4C41_4D49_5245;
    let boot = Instant::now();
    let smol_now = || SmolInstant::from_micros(boot.elapsed().as_micros() as i64);

    let mut iface = Interface::new(iface_cfg, &mut phy, smol_now());
    iface.set_any_ip(true);
    iface.update_ip_addrs(|addrs| {
        let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(Ipv4Address::new(10, 10, 10, 2)), 30));
        let _ = addrs.push(IpCidr::new(
            IpAddress::Ipv6(Ipv6Address::new(0xfd00, 0x7665, 0x6c61, 0, 0, 0, 0, 2)),
            126,
        ));
    });
    // In smoltcp `AnyIP` mode (`Medium::Ip`), default route gateways MUST match one of `iface`'s
    // own `ip_addrs` (`self.has_ip_addr(router_addr)`), otherwise `process_ipv4`/`process_ipv6`
    // rejects inbound packets addressed to arbitrary remote internet destinations!
    let _ = iface
        .routes_mut()
        .add_default_ipv4_route(Ipv4Address::new(10, 10, 10, 2));
    let _ = iface
        .routes_mut()
        .add_default_ipv6_route(Ipv6Address::new(0xfd00, 0x7665, 0x6c61, 0, 0, 0, 0, 2));

    let mut sockets = SocketSet::new(Vec::with_capacity(64));
    let mut flows: HashMap<SocketHandle, ActiveFlowBridge> = HashMap::with_capacity(64);
    let udp_nat: Arc<Mutex<HashMap<(IpAddr, u16, IpAddr, u16), UdpNatEntry>>> =
        Arc::new(Mutex::new(HashMap::with_capacity(32)));
    let dns_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_DNS_TASKS));
    let flow_wakeup = Arc::new(Notify::new());
    let (awg_in_tx, mut awg_in_rx) = mpsc::channel::<Vec<u8>>(2048);
    let mut full_warp_dns_nat: HashMap<u16, (Ipv4Addr, Instant)> = HashMap::with_capacity(64);
    let mut observed_warp_gen = u64::MAX;
    let mut tun_client_v4 = Ipv4Addr::new(10, 10, 10, 1);
    let mut tun_client_v6 = Ipv6Addr::new(0xfd00, 0x7665, 0x6c61, 0, 0, 0, 0, 1);

    ctx.tun_telemetry.running.store(true, Ordering::Release);

    loop {
        // 0. Sync live WARP/AWG tunnel session when `configure_warp()` bumps `warp_gen`
        let cur_warp_gen = ctx.warp_gen.load(Ordering::Acquire);
        if observed_warp_gen != cur_warp_gen {
            observed_warp_gen = cur_warp_gen;
            ctx.stop_warp_tunnel();
            let mode = ctx.current_warp_mode();
            let cfg_opt = ctx.warp_cfg.read().clone();
            if mode != TunWarpMode::Disabled
                && let Some(awg_cfg) = cfg_opt
            {
                let handle = spawn_awg_tunnel_on_current_runtime(
                    awg_cfg,
                    Arc::clone(&ctx.warp_degrad_cache),
                    awg_in_tx.clone(),
                    Arc::clone(&flow_wakeup),
                );
                *ctx.warp_handle.lock() = Some(handle);
            }
        }

        if ctx.abort_smoltcp_flows.swap(false, Ordering::AcqRel) {
            for (&handle, flow) in flows.iter_mut() {
                flow.up_tx = None;
                sockets.get_mut::<SmolTcpSocket>(handle).abort();
            }
        }

        // 1. Poll smoltcp state machine and service all active TCP flow bridges
        let now = smol_now();
        let _ = iface.poll(now, &mut phy, &mut sockets);

        let aborted_handles =
            service_active_tcp_flows(&mut sockets, &mut flows, &ctx, &flow_wakeup);

        // Poll again so bytes pushed into smoltcp send buffers AND aborted sockets'
        // `TCP RST` packets emit L3 TX packets immediately before removal.
        let now2 = smol_now();
        let _ = iface.poll(now2, &mut phy, &mut sockets);

        for h in aborted_handles {
            let still_pending_rst = {
                let s = sockets.get::<SmolTcpSocket>(h);
                s.state() == SmolTcpState::Closed && s.remote_endpoint().is_some()
            };
            if !still_pending_rst {
                flows.remove(&h);
                sockets.remove(h);
            }
        }

        // 2. Flush outbound L3 packets produced by smoltcp back to tun0
        while let Some(out_pkt) = phy.tx_queue.pop_front() {
            ctx.tun_telemetry
                .tun_tx_packets
                .fetch_add(1, Ordering::Relaxed);
            if tun_out_tx.send(out_pkt).await.is_err() {
                ctx.tun_telemetry.running.store(false, Ordering::Release);
                return;
            }
        }

        // 3. Compute smoltcp next timer deadline
        let poll_delay = iface
            .poll_delay(smol_now(), &sockets)
            .map(|d| Duration::from_micros(d.total_micros()))
            .unwrap_or_else(|| Duration::from_millis(25))
            .min(Duration::from_millis(50));

        // 4. Await next inbound TUN packet, WARP L3 reply, upstream data wakeup, reload, smoltcp timer, or shutdown
        tokio::select! {
            biased;
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            () = ctx.warp_reload_notify.notified() => {}
            Some(mut warp_rx_pkt) = awg_in_rx.recv() => {
                for batch_idx in 0..64 {
                    let pkt_opt = if batch_idx == 0 {
                        Some(std::mem::take(&mut warp_rx_pkt))
                    } else {
                        awg_in_rx.try_recv().ok()
                    };
                    let Some(mut cur_warp_pkt) = pkt_opt else { break; };
                    if l3_nat::translate_inbound_from_warp(
                        &mut cur_warp_pkt,
                        tun_client_v4,
                        tun_client_v6,
                        &ctx.tun_telemetry.warp_mss_clamped,
                    ) {
                        if let Some(udp) = parse_l3_udp(&cur_warp_pkt)
                            && udp.src_port == 53
                            && udp.src_ip == IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))
                            && let Some((orig_dst_v4, ts)) = full_warp_dns_nat.remove(&udp.dst_port)
                            && ts.elapsed() < Duration::from_secs(15)
                        {
                            ctx.dns_resolver.record_full_tunnel_reply(udp.payload);
                            l3_nat::rewrite_ipv4_src(&mut cur_warp_pkt, orig_dst_v4);
                        }
                        ctx.tun_telemetry
                            .tun_tx_packets
                            .fetch_add(1, Ordering::Relaxed);
                        if tun_out_tx.send(cur_warp_pkt).await.is_err() {
                            ctx.stop_warp_tunnel();
                            ctx.tun_telemetry.running.store(false, Ordering::Release);
                            return;
                        }
                    }
                }
            }
            maybe_pkt = tun_in_rx.recv() => {
                let Some(mut pkt) = maybe_pkt else {
                    break;
                };
                for batch_idx in 0..64 {
                    let next_pkt = if batch_idx == 0 {
                        Some(std::mem::take(&mut pkt))
                    } else {
                        tun_in_rx.try_recv().ok()
                    };
                    let Some(cur_pkt) = next_pkt else { break; };
                    if cur_pkt.len() >= 20 && (cur_pkt[0] >> 4) == 4 {
                        let src_v4 =
                            Ipv4Addr::new(cur_pkt[12], cur_pkt[13], cur_pkt[14], cur_pkt[15]);
                        if !src_v4.is_unspecified()
                            && !src_v4.is_loopback()
                            && !src_v4.is_multicast()
                            && !src_v4.is_broadcast()
                        {
                            tun_client_v4 = src_v4;
                        }
                    } else if cur_pkt.len() >= 40 && (cur_pkt[0] >> 4) == 6 {
                        let mut oct = [0u8; 16];
                        oct.copy_from_slice(&cur_pkt[8..24]);
                        let src_v6 = Ipv6Addr::from(oct);
                        if !src_v6.is_unspecified()
                            && !src_v6.is_loopback()
                            && !src_v6.is_multicast()
                        {
                            tun_client_v6 = src_v6;
                        }
                    }
                    ctx.tun_telemetry.tun_rx_packets.fetch_add(1, Ordering::Relaxed);
                    handle_inbound_l3_packet(
                        cur_pkt,
                        &mut phy,
                        &mut iface,
                        &smol_now,
                        &mut sockets,
                        &mut flows,
                        &udp_nat,
                        &mut full_warp_dns_nat,
                        &ctx,
                        &dns_sem,
                        &tun_out_tx,
                    );
                }
            }
            () = flow_wakeup.notified() => {}
            () = tokio::time::sleep(poll_delay) => {}
        }
    }

    ctx.stop_warp_tunnel();
    ctx.tun_telemetry.running.store(false, Ordering::Release);
}

struct UdpNatEntry {
    tx: mpsc::Sender<Vec<u8>>,
    last_active: Instant,
    token: u64,
}

static UDP_NAT_TOKEN_SEQ: AtomicU64 = AtomicU64::new(1);

fn synthesize_servfail_wire(query: &[u8]) -> Option<Vec<u8>> {
    if query.len() < 12 {
        return None;
    }
    let mut resp = query[..12].to_vec();
    resp[2] = (resp[2] & 0x01) | 0x80; // QR=1, preserve RD
    resp[3] = 0x82; // RA=1, RCODE=2 (SERVFAIL)
    resp[4..12].fill(0);
    Some(resp)
}

#[allow(clippy::too_many_arguments)]
fn handle_inbound_l3_packet(
    mut pkt: Vec<u8>,
    phy: &mut QueuePhyDevice,
    iface: &mut Interface,
    smol_now: &dyn Fn() -> SmolInstant,
    sockets: &mut SocketSet<'static>,
    flows: &mut HashMap<SocketHandle, ActiveFlowBridge>,
    udp_nat: &Arc<Mutex<HashMap<(IpAddr, u16, IpAddr, u16), UdpNatEntry>>>,
    full_warp_dns_nat: &mut HashMap<u16, (Ipv4Addr, Instant)>,
    ctx: &Arc<TunSharedContext>,
    dns_sem: &Arc<Semaphore>,
    tun_out_tx: &mpsc::Sender<Vec<u8>>,
) {
    let warp_mode = ctx.current_warp_mode();
    if warp_mode == TunWarpMode::SelectiveSplit {
        ctx.sync_dns_for_warp_state();
    }

    // A. Fast-path L3 UDP :53 Smart-DNS interception.
    // In Full WARP AWG mode (once connected), standard DNS exits inside WARP -> 1.1.1.1:53
    // with reverse NAT back to 192.0.2.3:53 so DNS Checker sees zero ISP resolver leakage.
    if let Some((client_ip, client_port, server_ip, query_bytes)) = parse_l3_udp(&pkt)
        .filter(|u| u.dst_port == 53)
        .map(|u| (u.src_ip, u.src_port, u.dst_ip, u.payload.to_vec()))
    {
        if warp_mode == TunWarpMode::FullTunnel && ctx.is_awg_connected() {
            match ctx.dns_resolver.classify_full_tunnel_dns(&query_bytes) {
                vela_dns::FullTunnelDnsDecision::Synthesize(resp_wire) => {
                    if let Some(l3_reply) = build_l3_udp_packet(
                        server_ip,
                        53,
                        client_ip,
                        client_port,
                        &resp_wire,
                    ) && tun_out_tx.try_send(l3_reply).is_ok()
                    {
                        ctx.tun_telemetry.tun_tx_packets.fetch_add(1, Ordering::Relaxed);
                    }
                    return;
                }
                vela_dns::FullTunnelDnsDecision::ForwardViaWarp => {
                    let warp_addrs = ctx
                        .warp_cfg
                        .read()
                        .as_ref()
                        .map(|c| (c.address_v4, c.address_v6));
                    if let (Some((w4, w6)), IpAddr::V4(_), IpAddr::V4(orig_dst_v4)) =
                        (warp_addrs, client_ip, server_ip)
                        && l3_nat::rewrite_ipv4_dst(&mut pkt, Ipv4Addr::new(1, 1, 1, 1))
                        && l3_nat::translate_outbound_for_warp(
                            &mut pkt,
                            w4,
                            w6,
                            &ctx.tun_telemetry.warp_mss_clamped,
                        )
                        && let Some(ref handle) = *ctx.warp_handle.lock()
                        && handle.try_send_outbound(pkt)
                    {
                        if full_warp_dns_nat.len() >= 128 {
                            let now = Instant::now();
                            full_warp_dns_nat
                                .retain(|_, (_, ts)| now.duration_since(*ts) < Duration::from_secs(15));
                            if full_warp_dns_nat.len() >= 128
                                && let Some(&oldest_port) = full_warp_dns_nat
                                    .iter()
                                    .min_by_key(|(_, (_, ts))| *ts)
                                    .map(|(k, _)| k)
                            {
                                full_warp_dns_nat.remove(&oldest_port);
                            }
                        }
                        full_warp_dns_nat.insert(client_port, (orig_dst_v4, Instant::now()));
                        ctx.tun_telemetry
                            .warp_routed_packets
                            .fetch_add(1, Ordering::Relaxed);
                        return;
                    }
                    // Never fall through to physical ISP/DoH resolver in FullTunnel mode.
                    if let Some(servfail) = synthesize_servfail_wire(&query_bytes)
                        && let Some(l3_reply) = build_l3_udp_packet(
                            server_ip,
                            53,
                            client_ip,
                            client_port,
                            &servfail,
                        )
                        && tun_out_tx.try_send(l3_reply).is_ok()
                    {
                        ctx.tun_telemetry.tun_tx_packets.fetch_add(1, Ordering::Relaxed);
                    }
                    return;
                }
                vela_dns::FullTunnelDnsDecision::ResolveLocally => {}
            }
        }
        if let Ok(permit) = Arc::clone(dns_sem).try_acquire_owned() {
            let ctx_clone = Arc::clone(ctx);
            let out_tx = tun_out_tx.clone();
            tokio::spawn(async move {
                let _permit = permit;
                if let Some(resp_wire) =
                    ctx_clone.dns_resolver.resolve_wire_query(&query_bytes).await
                    && let Some(l3_reply) = build_l3_udp_packet(
                        server_ip,
                        53,
                        client_ip,
                        client_port,
                        &resp_wire,
                    )
                {
                    ctx_clone
                        .tun_telemetry
                        .tun_tx_packets
                        .fetch_add(1, Ordering::Relaxed);
                    let _ = out_tx.send(l3_reply).await;
                }
            });
        }
        return;
    }

    // B. WARP L3 Multiplexer (Full WARP AWG OR Selective WARP Split when AWG handshake is established)
    let warp_addrs = if warp_mode != TunWarpMode::Disabled {
        ctx.warp_cfg
            .read()
            .as_ref()
            .map(|c| (c.address_v4, c.address_v6))
    } else {
        None
    };
    let is_ipv6_pkt = pkt.first().is_some_and(|b| (b >> 4) == 6);
    if warp_mode != TunWarpMode::Disabled
        && !ctx.is_warp_udp_blocked()
        && let Some(udp) = parse_l3_udp(&pkt)
        && !l3_nat::is_disallowed_warp_dst(&pkt)
        && udp.dst_port != 53
    {
        if udp.dst_port >= 1024
            && l3_nat::is_discord_voice_ip_discovery(udp.payload)
            && !is_telegram_dc_ip(udp.dst_ip)
            && let IpAddr::V4(d4) = udp.dst_ip
        {
            ctx.dns_resolver.warp_split_ips.insert_batch(&[d4]);
        } else if !is_telegram_dc_ip(udp.dst_ip) && l3_nat::is_stun_voip_packet(udp.payload) {
            ctx.record_warp_voip_udp_ip(udp.dst_ip);
        }
    }
    let selective_ipv6_unsupported = warp_mode == TunWarpMode::SelectiveSplit
        && is_ipv6_pkt
        && warp_addrs.is_none_or(|(_, w6)| w6.is_none());
    let is_bypass_ip = l3_nat::extract_dst_ipv4(&pkt)
        .is_some_and(|d4| ctx.dns_resolver.bypass_domain_ips.contains(d4));
    let route_via_warp = match warp_mode {
        TunWarpMode::FullTunnel => !is_bypass_ip && !l3_nat::is_disallowed_warp_dst(&pkt),
        TunWarpMode::SelectiveSplit => {
            !is_bypass_ip
                && !selective_ipv6_unsupported
                && !ctx.is_warp_udp_blocked()
                && !l3_nat::is_disallowed_warp_dst(&pkt)
                && (l3_nat::extract_dst_ipv4(&pkt)
                    .is_some_and(|d4| !is_telegram_dc_ip(IpAddr::V4(d4)) && ctx.dns_resolver.warp_split_ips.contains(d4))
                    || (ctx.is_awg_connected()
                        && crate::l3_udp::extract_l3_tcp_dst_port(&pkt) == Some(853))
                    || l3_nat::is_static_warp_split_l3_packet(&pkt)
                    || parse_l3_udp(&pkt)
                        .is_some_and(|udp| udp.dst_port != 53 && ctx.is_warp_voip_udp_ip(udp.dst_ip)))
        }
        TunWarpMode::Disabled => false,
    };

    let drop_quic =
        ctx.router_cfg.read().drop_quic_on_443 || ctx.dpi_cfg.read().effective_drop_quic();
    if let Some(udp) = parse_l3_udp(&pkt)
        && udp.dst_port == 443
        && drop_quic
        && !is_telegram_dc_ip(udp.dst_ip)
        && !udp.payload.is_empty()
    {
        ctx.tun_telemetry
            .dropped_quic_packets
            .fetch_add(1, Ordering::Relaxed);
        if let Some(icmp) = crate::l3_udp::build_l3_icmp_port_unreachable(&pkt)
            && tun_out_tx.try_send(icmp).is_ok()
        {
            ctx.tun_telemetry
                .tun_tx_packets
                .fetch_add(1, Ordering::Relaxed);
        }
        return;
    }

    if route_via_warp {
        if let Some((w4, w6)) = warp_addrs
            && l3_nat::translate_outbound_for_warp(
                &mut pkt,
                w4,
                w6,
                &ctx.tun_telemetry.warp_mss_clamped,
            )
            && let Some(ref handle) = *ctx.warp_handle.lock()
            && handle.try_send_outbound(pkt)
        {
            ctx.tun_telemetry
                .warp_routed_packets
                .fetch_add(1, Ordering::Relaxed);
        }
        return;
    }

    // C. Non-WARP UDP (QUIC v2 decoy or relay other external UDP cleanly)
    if let Some(udp) = parse_l3_udp(&pkt) {
        let quic_v2_decoy = !drop_quic
            && udp.dst_port == 443
            && !is_telegram_dc_ip(udp.dst_ip)
            && ctx
                .dpi_cfg
                .read()
                .groups
                .first()
                .is_some_and(|g| g.quic_v2_upgrade);
        if !l3_nat::is_disallowed_warp_dst(&pkt)
            && !udp.payload.is_empty()
            && !(udp.dst_ip.is_ipv6() && ctx.router_cfg.read().dns_config.suppress_aaaa_and_https_svcb)
        {
            relay_non_warp_udp(
                udp.src_ip,
                udp.src_port,
                udp.dst_ip,
                udp.dst_port,
                udp.payload.to_vec(),
                quic_v2_decoy,
                udp_nat,
                ctx,
                tun_out_tx,
            );
        }
        return;
    }

    // D. Dynamic per-4tuple TCP listener allocation on inbound SYN (`SYN=1, ACK=0`).
    // Immediately poll `iface` after queuing so parallel SYNs in one burst all enter SynReceived cleanly.
    if let Some(syn) = parse_l3_tcp_initial_syn(&pkt)
        && flows.len() < MAX_ACTIVE_TUN_TCP_SOCKETS
    {
        // Drop Android Private DNS DoT :853 probes ONLY to virtual TUN DNS (`mirrly-warp` §5.1);
        // external :853 DoT providers (e.g. Strict Private DNS) flow normally so internet never drops.
        if syn.dst_port == 853
            && (syn.dst_ip == IpAddr::V4(vela_dns::VIRTUAL_TUN_DNS_V4)
                || syn.dst_ip == IpAddr::V6(vela_dns::VIRTUAL_TUN_DNS_V6))
        {
            return;
        }
        // Reject external IPv6 TCP SYN immediately when IPv6 is disabled so apps fall back to IPv4 in 0 ms
        if syn.dst_ip.is_ipv6() && ctx.router_cfg.read().dns_config.suppress_aaaa_and_https_svcb {
            phy.rx_queue.push_back(pkt);
            let _ = iface.poll(smol_now(), phy, sockets);
            return;
        }
        // Fast-fail dead *.googlevideo.com CDN IPs with 0-ms TCP RST+ACK whenever YouTube is on DPI
        // (DPI-only or Hybrid with YouTube still on direct DPI / AWG down) so ExoPlayer switches GGC fast.
        if syn.dst_port == 443
            && ctx.should_use_dead_video_cdn_fast_failover()
            && ctx.is_dead_video_cdn_ip(syn.dst_ip)
        {
            phy.rx_queue.push_back(pkt);
            let _ = iface.poll(smol_now(), phy, sockets);
            return;
        }
        let smol_dst = to_smol_ip(syn.dst_ip);
        let smol_src = to_smol_ip(syn.src_ip);
        let matches_existing = flows.keys().any(|&h| {
            let sock = sockets.get::<SmolTcpSocket>(h);
            if sock.state() == SmolTcpState::Listen {
                sock.listen_endpoint().addr == Some(smol_dst)
                    && sock.listen_endpoint().port == syn.dst_port
            } else {
                sock.local_endpoint().is_some_and(|l| l.addr == smol_dst && l.port == syn.dst_port)
                    && sock.remote_endpoint().is_some_and(|r| r.addr == smol_src && r.port == syn.src_port)
            }
        });

        if !matches_existing {
            let rx_buf = SmolSocketBuffer::new(vec![0u8; SMOL_TCP_BUF_BYTES]);
            let tx_buf = SmolSocketBuffer::new(vec![0u8; SMOL_TCP_BUF_BYTES]);
            let mut tcp_sock = SmolTcpSocket::new(rx_buf, tx_buf);
            tcp_sock.set_nagle_enabled(false);
            tcp_sock.set_ack_delay(None);
            tcp_sock.set_timeout(Some(smoltcp::time::Duration::from_secs(60)));
            tcp_sock.set_keep_alive(Some(smoltcp::time::Duration::from_secs(30)));
            if tcp_sock.listen((smol_dst, syn.dst_port)).is_ok() {
                let handle = sockets.add(tcp_sock);
                let (_dummy_tx, dummy_rx) = mpsc::channel(1);
                let now_flow = Instant::now();
                flows.insert(
                    handle,
                    ActiveFlowBridge {
                        dst_addr: SocketAddr::new(syn.dst_ip, syn.dst_port),
                        upstream_spawned: false,
                        up_tx: None,
                        down_rx: dummy_rx,
                        pending_down_chunk: None,
                        upstream_eof: false,
                        abort_on_eof: Arc::new(AtomicBool::new(false)),
                        created_at: now_flow,
                        last_activity: now_flow,
                    },
                );
                phy.rx_queue.push_back(pkt);
                let _ = iface.poll(smol_now(), phy, sockets);
                return;
            }
        }
    }

    phy.rx_queue.push_back(pkt);
}

#[allow(clippy::too_many_arguments)]
fn relay_non_warp_udp(
    src_ip: IpAddr,
    src_port: u16,
    dst_ip: IpAddr,
    dst_port: u16,
    payload: Vec<u8>,
    quic_v2_decoy: bool,
    udp_nat: &Arc<Mutex<HashMap<(IpAddr, u16, IpAddr, u16), UdpNatEntry>>>,
    ctx: &Arc<TunSharedContext>,
    tun_out_tx: &mpsc::Sender<Vec<u8>>,
) {
    let key = (src_ip, src_port, dst_ip, dst_port);
    let now = Instant::now();
    {
        let mut map = udp_nat.lock();
        if let Some(entry) = map.get_mut(&key) {
            entry.last_active = now;
            let _ = entry.tx.try_send(payload);
            return;
        }
        if map.len() >= MAX_UDP_NAT_FLOWS {
            map.retain(|_, v| now.duration_since(v.last_active).as_secs() < UDP_NAT_IDLE_SECS);
            if map.len() >= MAX_UDP_NAT_FLOWS {
                return;
            }
        }
        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(32);
        let _ = tx.try_send(payload);
        let my_token = UDP_NAT_TOKEN_SEQ.fetch_add(1, Ordering::Relaxed);
        map.insert(
            key,
            UdpNatEntry {
                tx,
                last_active: now,
                token: my_token,
            },
        );

        let nat_ref = Arc::clone(udp_nat);
        let out_tx = tun_out_tx.clone();
        let tun_telem = Arc::clone(&ctx.tun_telemetry);
        tokio::spawn(async move {
            let remove_if_current = |map_arc: &Arc<Mutex<HashMap<(IpAddr, u16, IpAddr, u16), UdpNatEntry>>>| {
                let mut g = map_arc.lock();
                if g.get(&key).is_some_and(|e| e.token == my_token) {
                    g.remove(&key);
                }
            };
            let bind_ip = match dst_ip {
                IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            };
            let Ok(std_sock) = std::net::UdpSocket::bind(SocketAddr::new(bind_ip, 0)) else {
                remove_if_current(&nat_ref);
                return;
            };
            #[cfg(unix)]
            {
                use std::os::fd::AsRawFd;
                if !vela_dpi::protect_fd_if_needed(std_sock.as_raw_fd()) {
                    remove_if_current(&nat_ref);
                    return;
                }
            }
            if std_sock.connect(SocketAddr::new(dst_ip, dst_port)).is_err()
                || std_sock.set_nonblocking(true).is_err()
            {
                remove_if_current(&nat_ref);
                return;
            }
            let Ok(sock) = tokio::net::UdpSocket::from_std(std_sock) else {
                remove_if_current(&nat_ref);
                return;
            };
            let mut rbuf = [0u8; 2048];
            let idle = Duration::from_secs(UDP_NAT_IDLE_SECS);
            let mut decoy_pending = quic_v2_decoy;
            loop {
                tokio::select! {
                    biased;
                    out_opt = rx.recv() => {
                        let Some(data) = out_opt else { break; };
                        if decoy_pending && vela_proto::is_quic_initial_packet(&data) {
                            decoy_pending = false;
                            let seed = (src_port as u64)
                                .wrapping_mul(0x9E37_79B9_7F4A_7C15)
                                ^ (dst_port as u64)
                                ^ tun_now_ms();
                            if let Some(decoy) = vela_proto::build_quic_v2_decoy(&data, seed) {
                                #[cfg(unix)]
                                unsafe {
                                    use std::os::fd::AsRawFd;
                                    let fd = sock.as_raw_fd();
                                    let low_ttl: libc::c_int = 2;
                                    let norm_ttl: libc::c_int = 64;
                                    if dst_ip.is_ipv6() {
                                        let _ = libc::setsockopt(
                                            fd,
                                            libc::IPPROTO_IPV6,
                                            libc::IPV6_UNICAST_HOPS,
                                            (&raw const low_ttl).cast(),
                                            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                                        );
                                    } else {
                                        let _ = libc::setsockopt(
                                            fd,
                                            libc::IPPROTO_IP,
                                            libc::IP_TTL,
                                            (&raw const low_ttl).cast(),
                                            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                                        );
                                    }
                                    let _ = sock.send(&decoy).await;
                                    if dst_ip.is_ipv6() {
                                        let _ = libc::setsockopt(
                                            fd,
                                            libc::IPPROTO_IPV6,
                                            libc::IPV6_UNICAST_HOPS,
                                            (&raw const norm_ttl).cast(),
                                            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                                        );
                                    } else {
                                        let _ = libc::setsockopt(
                                            fd,
                                            libc::IPPROTO_IP,
                                            libc::IP_TTL,
                                            (&raw const norm_ttl).cast(),
                                            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                                        );
                                    }
                                }
                                #[cfg(not(unix))]
                                let _ = sock.send(&decoy).await;
                                tokio::time::sleep(Duration::from_millis(2)).await;
                            }
                        }
                        if sock.send(&data).await.is_err() {
                            break;
                        }
                    }
                    recv_res = tokio::time::timeout(idle, sock.recv(&mut rbuf)) => {
                        match recv_res {
                            Ok(Ok(n)) if n > 0 => {
                                {
                                    let mut g = nat_ref.lock();
                                    if let Some(entry) = g.get_mut(&key)
                                        && entry.token == my_token
                                    {
                                        entry.last_active = Instant::now();
                                    }
                                }
                                if let Some(l3_reply) = build_l3_udp_packet(dst_ip, dst_port, src_ip, src_port, &rbuf[..n]) {
                                    tun_telem.tun_tx_packets.fetch_add(1, Ordering::Relaxed);
                                    if out_tx.send(l3_reply).await.is_err() {
                                        break;
                                    }
                                }
                            }
                            _ => break,
                        }
                    }
                }
            }
            remove_if_current(&nat_ref);
        });
    }
}

fn service_active_tcp_flows(
    sockets: &mut SocketSet<'static>,
    flows: &mut HashMap<SocketHandle, ActiveFlowBridge>,
    ctx: &Arc<TunSharedContext>,
    flow_wakeup: &Arc<Notify>,
) -> Vec<SocketHandle> {
    let mut finished_handles = Vec::new();
    let mut aborted_handles = Vec::new();
    let now_tick = Instant::now();

    for (&handle, flow) in flows.iter_mut() {
        let sock = sockets.get_mut::<SmolTcpSocket>(handle);
        if sock.state() == SmolTcpState::Closed {
            if sock.remote_endpoint().is_some() {
                aborted_handles.push(handle);
            } else {
                finished_handles.push(handle);
            }
            continue;
        }

        // Spawn upstream task as soon as client handshake enters Established / SynReceived-with-data
        if !flow.upstream_spawned
            && !matches!(sock.state(), SmolTcpState::Listen | SmolTcpState::SynReceived | SmolTcpState::Closed)
        {
            flow.upstream_spawned = true;
            flow.last_activity = now_tick;
            let (up_tx, up_rx) = mpsc::channel::<Vec<u8>>(FLOW_CHANNEL_DEPTH);
            let (down_tx, down_rx) = mpsc::channel::<Vec<u8>>(FLOW_CHANNEL_DEPTH);
            flow.up_tx = Some(up_tx);
            flow.down_rx = down_rx;

            let dst_addr = flow.dst_addr;
            let ctx_clone = Arc::clone(ctx);
            let wakeup = Arc::clone(flow_wakeup);
            let abort_on_eof = Arc::clone(&flow.abort_on_eof);
            ctx.tun_telemetry
                .active_tcp_flows
                .fetch_add(1, Ordering::Relaxed);

            tokio::spawn(async move {
                let _ = run_upstream_flow_task(
                    dst_addr,
                    up_rx,
                    down_tx,
                    &ctx_clone,
                    &wakeup,
                    &abort_on_eof,
                )
                .await;
                ctx_clone
                    .tun_telemetry
                    .active_tcp_flows
                    .fetch_sub(1, Ordering::Relaxed);
                wakeup.notify_one();
            });
        }

        // 1. Drain client -> upstream bytes from smoltcp receive buffer with backpressure
        if sock.can_recv()
            && let Some(ref up_tx) = flow.up_tx
        {
            while sock.can_recv() && up_tx.capacity() > 0 {
                let mut extracted = Vec::new();
                let _ = sock.recv(|slice| {
                    let take = slice.len().min(32 * 1024);
                    if take > 0 {
                        extracted.extend_from_slice(&slice[..take]);
                    }
                    (take, ())
                });
                if extracted.is_empty() {
                    break;
                }
                flow.last_activity = now_tick;
                if up_tx.try_send(extracted).is_err() {
                    break;
                }
            }
        }

        // If client half-closed its write side, drop up_tx to signal EOF to upstream
        if !sock.may_recv() && flow.upstream_spawned && !sock.can_recv() {
            flow.up_tx = None;
        }

        // Always notice upstream closure even when smoltcp send buffer is full.
        if flow.upstream_spawned && flow.down_rx.is_closed() && flow.down_rx.is_empty() {
            flow.upstream_eof = true;
        }

        // 2. Push upstream -> client bytes into smoltcp send buffer
        if sock.can_send() {
            loop {
                if let Some((ref chunk, ref mut offset)) = flow.pending_down_chunk {
                    if *offset < chunk.len() {
                        match sock.send_slice(&chunk[*offset..]) {
                            Ok(written) if written > 0 => {
                                *offset += written;
                                flow.last_activity = now_tick;
                            }
                            _ => break,
                        }
                    }
                    if *offset >= chunk.len() {
                        flow.pending_down_chunk = None;
                    } else {
                        break;
                    }
                }

                match flow.down_rx.try_recv() {
                    Ok(next_chunk) => {
                        if !next_chunk.is_empty() {
                            flow.pending_down_chunk = Some((next_chunk, 0));
                            flow.last_activity = now_tick;
                        }
                    }
                    Err(mpsc::error::TryRecvError::Empty) => break,
                    Err(mpsc::error::TryRecvError::Disconnected) => {
                        flow.upstream_eof = true;
                        break;
                    }
                }
            }
        }

        let mut aborted_dead_flow = false;
        if flow.upstream_eof && flow.pending_down_chunk.is_none() {
            if flow.abort_on_eof.load(Ordering::Acquire) {
                sock.abort();
                if sock.remote_endpoint().is_some() {
                    aborted_handles.push(handle);
                } else {
                    finished_handles.push(handle);
                }
                aborted_dead_flow = true;
            } else if sock.may_send() {
                sock.close();
            }
        }

        if !aborted_dead_flow {
            let st = sock.state();
            let zombie_handshake = matches!(st, SmolTcpState::Listen | SmolTcpState::SynReceived)
                && now_tick.saturating_duration_since(flow.created_at) > Duration::from_secs(5);
            let zombie_closing = matches!(
                st,
                SmolTcpState::FinWait1
                    | SmolTcpState::FinWait2
                    | SmolTcpState::Closing
                    | SmolTcpState::LastAck
            ) && now_tick.saturating_duration_since(flow.last_activity) > Duration::from_secs(15);
            let zombie_upstream_eof = flow.upstream_eof
                && now_tick.saturating_duration_since(flow.last_activity) > Duration::from_secs(15);

            if zombie_handshake || zombie_closing || zombie_upstream_eof {
                sock.abort();
                if sock.remote_endpoint().is_some() {
                    aborted_handles.push(handle);
                } else {
                    finished_handles.push(handle);
                }
            } else if st == SmolTcpState::TimeWait
                || (st == SmolTcpState::Closed && sock.remote_endpoint().is_none())
            {
                finished_handles.push(handle);
            } else if st == SmolTcpState::Closed {
                aborted_handles.push(handle);
            }
        }
    }

    for h in finished_handles {
        flows.remove(&h);
        sockets.remove(h);
    }
    aborted_handles
}

fn tls_expected_record_len(buf: &[u8]) -> Option<usize> {
    if buf.len() >= 5 && buf[0] == 0x16 && buf[1] == 0x03 && buf[2] <= 0x04 {
        let rec_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
        Some((5 + rec_len).min(16_384))
    } else {
        None
    }
}

async fn run_upstream_flow_task(
    dst_addr: SocketAddr,
    mut up_rx: mpsc::Receiver<Vec<u8>>,
    down_tx: mpsc::Sender<Vec<u8>>,
    ctx: &Arc<TunSharedContext>,
    wakeup: &Arc<Notify>,
    abort_on_eof: &Arc<AtomicBool>,
) -> io::Result<()> {
    let mirrly_port = ctx.router_cfg.read().mirrly_socks5_port;

    // Route A: Telegram DC IPs -> libmirrlyengine.so in-process SOCKS5 uplink (HTTP:80 / TLS Multi-Split)
    if mirrly_port > 0 && is_telegram_dc_ip(dst_addr.ip()) {
        ctx.tun_telemetry
            .telegram_routed_flows
            .fetch_add(1, Ordering::Relaxed);
        let mut s5 = connect_local_socks5_uplink(mirrly_port, dst_addr).await?;
        return bridge_channels_and_tcp(
            &mut up_rx,
            down_tx,
            &mut s5,
            &ctx.dpi_telemetry,
            wakeup,
            0,
            TlsRecordFraming::new(),
            None,
            false,
            abort_on_eof,
        )
        .await;
    }

    // Route B: AI SNI-proxy IPs bypass DPI desync (verbatim TLS ClientHello);
    // all other HTTPS/HTTP/App TCP traffic -> direct in-memory `vela-dpi` cascade desynchronizer.
    let peek_ms = if matches!(dst_addr.port(), 80 | 443 | 853 | 8080 | 8443) {
        250
    } else {
        60
    };
    let mut initial_burst = match tokio::time::timeout(Duration::from_millis(peek_ms), up_rx.recv()).await
    {
        Ok(Some(first)) => first,
        Ok(None) => return Ok(()),
        Err(_) => Vec::new(),
    };

    // Reassemble multi-segment PQ-TLS ClientHellos (1,650-1,950 B) across 1280-MTU TCP segments
    // BEFORE running TLS ClientHello SNI detection & desync.
    if let Some(expected_len) = tls_expected_record_len(&initial_burst)
        && initial_burst.len() < expected_len
    {
        let deadline = Instant::now() + Duration::from_millis(200);
        while initial_burst.len() < expected_len {
            let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                break;
            };
            if rem.is_zero() {
                break;
            }
            match tokio::time::timeout(rem, up_rx.recv()).await {
                Ok(Some(more)) if !more.is_empty() => initial_burst.extend_from_slice(&more),
                _ => break,
            }
        }
    }

    let is_ai_sni_proxy =
        matches!(dst_addr.ip(), IpAddr::V4(v4) if ctx.dns_resolver.ai_proxy_ips.contains(v4));
    if is_ai_sni_proxy {
        let is_mobile = ctx.router_cfg.read().is_mobile;
        let mut upstream = match connect_protected_tcp(
            dst_addr,
            Duration::from_secs(4),
            ConnectedSocketOptions {
                is_mobile,
                apply_window_clamp_443: false,
                apply_drop_sack_cbpf: false,
                tiny_mss_443: false,
                ..ConnectedSocketOptions::default()
            },
        )
        .await
        {
            Ok(s) => s,
            Err(err) => {
                if let IpAddr::V4(v4) = dst_addr.ip() {
                    ctx.dns_resolver.mark_ai_proxy_dead(v4);
                }
                if tun_should_log(&LAST_TUN_FLOW_ERR_MS, 3_000) {
                    emit_log(
                        2,
                        &format!(
                            "vela-tun: AI SNI-proxy {dst_addr} connect failed ({err}); evicted from cache"
                        ),
                    );
                }
                return Err(err);
            }
        };
        if !initial_burst.is_empty() {
            upstream.write_all(&initial_burst).await?;
            upstream.flush().await?;
        }
        return bridge_channels_and_tcp(
            &mut up_rx,
            down_tx,
            &mut upstream,
            &ctx.dpi_telemetry,
            wakeup,
            0,
            TlsRecordFraming::new(),
            None,
            false,
            abort_on_eof,
        )
        .await;
    }

    let initial_sni_peek = vela_proto::extract_sni_hostname(&initial_burst);
    let is_bypass_site = matches!(dst_addr.ip(), IpAddr::V4(v4) if ctx.dns_resolver.bypass_domain_ips.contains(v4))
        || initial_sni_peek.is_some_and(|sni| ctx.dns_resolver.is_custom_bypass_domain(sni));
    if is_bypass_site {
        let is_mobile = ctx.router_cfg.read().is_mobile;
        let mut upstream = connect_protected_tcp(
            dst_addr,
            Duration::from_secs(4),
            ConnectedSocketOptions {
                is_mobile,
                apply_window_clamp_443: false,
                apply_drop_sack_cbpf: false,
                tiny_mss_443: false,
                ..ConnectedSocketOptions::default()
            },
        )
        .await?;
        if !initial_burst.is_empty() {
            upstream.write_all(&initial_burst).await?;
            upstream.flush().await?;
        }
        return bridge_channels_and_tcp(
            &mut up_rx,
            down_tx,
            &mut upstream,
            &ctx.dpi_telemetry,
            wakeup,
            0,
            TlsRecordFraming::new(),
            None,
            false,
            abort_on_eof,
        )
        .await;
    }

    // SNI-assisted instant learning for user-configured "via WARP" domains whose IP was cached before adding.
    if ctx.current_warp_mode() == TunWarpMode::SelectiveSplit
        && ctx.is_awg_connected()
        && !ctx.is_warp_udp_blocked()
        && let IpAddr::V4(v4) = dst_addr.ip()
        && initial_sni_peek.is_some_and(|sni| ctx.dns_resolver.is_custom_warp_split_domain(sni))
        && !ctx.dns_resolver.warp_split_ips.contains(v4)
    {
        ctx.dns_resolver.warp_split_ips.insert_batch(&[v4]);
        abort_on_eof.store(true, Ordering::Release);
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            "learned custom WARP split domain from SNI; retrying over WARP",
        ));
    }

    ctx.tun_telemetry
        .dpi_routed_flows
        .fetch_add(1, Ordering::Relaxed);
    ctx.dpi_telemetry
        .total_connections
        .fetch_add(1, Ordering::Relaxed);

    let initial_sni = vela_proto::extract_sni_hostname(&initial_burst);
    if dst_addr.port() == 443
        && ctx.should_use_dead_video_cdn_fast_failover()
        && let Some(sni) = initial_sni
        && let Some(cluster) = ctx.is_dead_video_cdn_cluster(sni)
    {
        ctx.mark_dead_video_cdn_ip_from_cluster(dst_addr.ip(), sni, &cluster);
        abort_on_eof.store(true, Ordering::Release);
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            "dead video CDN cluster 0-ms fast-failover",
        ));
    }

    let was_proven_ok = ctx
        .syn_tracker
        .lock()
        .was_recently_proven_ok(dst_addr.ip(), tun_now_ms());
    let dpi_cfg = Arc::clone(&ctx.dpi_cfg.read());
    let established = match establish_desynced_upstream(
        &[dst_addr],
        &initial_burst,
        &dpi_cfg,
        &ctx.dpi_telemetry,
        &ctx.syn_tracker,
    )
    .await
    {
        Ok(est) => {
            ctx.mark_video_cdn_ip_ok(dst_addr.ip(), initial_sni);
            if initial_sni.is_some_and(vela_dns::is_youtube_ecosystem_domain) {
                let mut st = ctx.yt_media_dpi_fail_state.lock();
                st.0.clear();
                st.1 = 0;
            }
            est
        }
        Err(err) => {
            if err.kind() == io::ErrorKind::TimedOut
                && let IpAddr::V4(v4) = dst_addr.ip()
            {
                ctx.dns_resolver.mark_media_ip_degraded(v4);
            }
            let failed_sni = vela_proto::extract_sni_hostname(&initial_burst);
            let is_video_cdn = failed_sni.is_some_and(|s| {
                s.eq_ignore_ascii_case("googlevideo.com")
                    || s.to_ascii_lowercase().ends_with(".googlevideo.com")
            });
            let use_dead_cdn_rst = ctx.should_use_dead_video_cdn_fast_failover();
            if is_video_cdn
                && dst_addr.port() == 443
                && use_dead_cdn_rst
                && matches!(
                    err.kind(),
                    io::ErrorKind::TimedOut
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::ConnectionRefused
                        | io::ErrorKind::UnexpectedEof
                )
            {
                ctx.record_dead_video_cdn_failure(
                    dst_addr.ip(),
                    failed_sni.unwrap_or("googlevideo.com"),
                    was_proven_ok,
                );
                abort_on_eof.store(true, Ordering::Release);
            }
            let hybrid_awg_ready = ctx.current_warp_mode() == TunWarpMode::SelectiveSplit
                && ctx.allow_youtube_warp_failover.load(Ordering::Acquire)
                && ctx.is_awg_connected();
            if let Some(sni) = failed_sni
                && vela_dns::is_youtube_ecosystem_domain(sni)
                && hybrid_awg_ready
            {
                let fail_key = if is_video_cdn {
                    extract_googlevideo_cluster(sni).unwrap_or_else(|| sni.to_ascii_lowercase())
                } else {
                    sni.to_ascii_lowercase()
                };
                let trigger_failover = {
                    let now = Instant::now();
                    let mut st = ctx.yt_media_dpi_fail_state.lock();
                    if now.saturating_duration_since(st.2) > Duration::from_secs(60) {
                        st.0.clear();
                        st.1 = 0;
                    }
                    st.0.insert(fail_key);
                    if !is_video_cdn {
                        st.1 = st.1.saturating_add(1);
                    }
                    st.2 = now;
                    st.0.len() >= 3 || (!is_video_cdn && st.1 >= 2)
                };
                if trigger_failover {
                    if !is_video_cdn
                        && let IpAddr::V4(v4) = dst_addr.ip()
                    {
                        ctx.dns_resolver.warp_split_ips.insert_batch(&[v4]);
                    }
                    abort_on_eof.store(true, Ordering::Release);
                    *ctx.yt_media_failover_latched_until.lock() =
                        Some(Instant::now() + Duration::from_secs(600));
                    if ctx.set_hybrid_youtube_warp_failover(true) {
                        emit_log(
                            0,
                            &format!(
                                "vela-tun: YouTube DPI failed across multiple hosts ({sni} -> {dst_addr}); routing YouTube via connected AWG"
                            ),
                        );
                    }
                }
            }
            if tun_should_log(&LAST_TUN_FLOW_ERR_MS, 5_000) {
                emit_log(
                    2,
                    &format!(
                        "vela-tun: upstream fail dst={dst_addr} sni={} burst={}B err={err}",
                        failed_sni.unwrap_or("-"),
                        initial_burst.len()
                    ),
                );
            }
            return Err(err);
        }
    };

    let mut upstream = established.stream;
    let initial_rx_len = established.initial_server_bytes.len();
    let initial_tls = TlsRecordFraming::from_initial_bytes(&established.initial_server_bytes);
    if !established.initial_server_bytes.is_empty() {
        let _ = down_tx.send(established.initial_server_bytes).await;
        wakeup.notify_one();
    }

    let res = bridge_channels_and_tcp(
        &mut up_rx,
        down_tx,
        &mut upstream,
        &ctx.dpi_telemetry,
        wakeup,
        initial_rx_len,
        initial_tls,
        established.pending_window_release,
        true,
        abort_on_eof,
    )
    .await;
    if let Err(ref err) = res
        && err.kind() == io::ErrorKind::TimedOut
        && let IpAddr::V4(v4) = dst_addr.ip()
    {
        ctx.dns_resolver.mark_media_ip_degraded(v4);
    }
    res
}

async fn connect_local_socks5_uplink(socks_port: u16, dst: SocketAddr) -> io::Result<TcpStream> {
    tokio::time::timeout(Duration::from_secs(3), async {
        let mut stream = TcpStream::connect(("127.0.0.1", socks_port)).await?;
        let _ = stream.set_nodelay(true);

        // Greeting: VER=5, NMETHODS=1, NO_AUTH=0
        stream.write_all(&[0x05, 0x01, 0x00]).await?;
        let mut greet = [0u8; 2];
        stream.read_exact(&mut greet).await?;
        if greet != [0x05, 0x00] {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Mirrly SOCKS5 rejected NO_AUTH",
            ));
        }

        let mut req = Vec::with_capacity(22);
        req.extend_from_slice(&[0x05, 0x01, 0x00]);
        match dst.ip() {
            IpAddr::V4(v4) => {
                req.push(0x01);
                req.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                req.push(0x04);
                req.extend_from_slice(&v6.octets());
            }
        }
        req.extend_from_slice(&dst.port().to_be_bytes());
        stream.write_all(&req).await?;

        let mut rep_head = [0u8; 4];
        stream.read_exact(&mut rep_head).await?;
        if rep_head[0] != 0x05 || rep_head[1] != 0x00 {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                "Mirrly SOCKS5 CONNECT failed",
            ));
        }
        let skip_len = match rep_head[3] {
            0x01 => 4 + 2,
            0x04 => 16 + 2,
            0x03 => {
                let mut l = [0u8; 1];
                stream.read_exact(&mut l).await?;
                (l[0] as usize) + 2
            }
            _ => 6,
        };
        let mut tail = vec![0u8; skip_len];
        stream.read_exact(&mut tail).await?;
        Ok(stream)
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Mirrly SOCKS5 handshake timeout"))?
}

#[allow(clippy::too_many_arguments)]
async fn bridge_channels_and_tcp(
    up_rx: &mut mpsc::Receiver<Vec<u8>>,
    down_tx: mpsc::Sender<Vec<u8>>,
    upstream: &mut TcpStream,
    telemetry: &DpiTelemetry,
    wakeup: &Arc<Notify>,
    initial_rx_bytes: usize,
    mut tls_framing: TlsRecordFraming,
    mut pending_clamp: Option<ConnectedSocketOptions>,
    is_dpi_flow: bool,
    abort_on_eof: &Arc<AtomicBool>,
) -> io::Result<()> {
    let clamp_armed_at = Instant::now();
    let last_tx_ms = AtomicU64::new(tun_now_ms());
    let entered_16kb_window = AtomicBool::new((15_000..=17_600).contains(&initial_rx_bytes));
    let tx_after_16kb_entry = AtomicBool::new(false);
    let client_eof_flag = AtomicBool::new(false);
    let upstream_eof_flag = AtomicBool::new(false);
    let client_eof_notify = Notify::new();
    let upstream_eof_notify = Notify::new();
    let mut down_tx_slot = Some(down_tx);
    let mut rx_total = initial_rx_bytes;
    if rx_total >= ANTI_16KB_RELEASE_BYTES
        && let Some(opts) = pending_clamp.take()
    {
        release_post_handshake_clamps(upstream, opts);
    }
    let (mut u_read, mut u_write) = upstream.split();

    let tx_task = async {
        let mut hrr_tx_seen = 0usize;
        loop {
            let chunk_opt = if upstream_eof_flag.load(Ordering::Acquire) {
                match tokio::time::timeout(Duration::from_secs(5), up_rx.recv()).await {
                    Ok(opt) => opt,
                    Err(_) => {
                        let _ = u_write.shutdown().await;
                        return Ok::<(), io::Error>(());
                    }
                }
            } else {
                tokio::select! {
                    biased;
                    _ = upstream_eof_notify.notified() => {
                        continue;
                    }
                    opt = up_rx.recv() => opt,
                }
            };
            let Some(chunk) = chunk_opt else {
                client_eof_flag.store(true, Ordering::Release);
                client_eof_notify.notify_waiters();
                let _ = u_write.shutdown().await;
                return Ok::<(), io::Error>(());
            };
            if !chunk.is_empty() {
                last_tx_ms.store(tun_now_ms(), Ordering::Relaxed);
                if entered_16kb_window.load(Ordering::Acquire) && chunk.len() > 64 {
                    tx_after_16kb_entry.store(true, Ordering::Release);
                }
                telemetry
                    .tx_bytes
                    .fetch_add(chunk.len() as u64, Ordering::Relaxed);
                let write_res = if is_dpi_flow && hrr_tx_seen < 4096 {
                    write_with_hrr_client_hello_desync(&mut u_write, &chunk)
                        .await
                        .map(|desynced| {
                            if desynced {
                                hrr_tx_seen = 4096;
                            } else {
                                hrr_tx_seen = hrr_tx_seen.saturating_add(chunk.len());
                            }
                        })
                } else {
                    u_write.write_all(&chunk).await
                };
                if let Err(e) = write_res {
                    if upstream_eof_flag.load(Ordering::Acquire) {
                        return Ok::<(), io::Error>(());
                    }
                    if matches!(
                        e.kind(),
                        io::ErrorKind::ConnectionReset
                            | io::ErrorKind::ConnectionAborted
                            | io::ErrorKind::BrokenPipe
                            | io::ErrorKind::TimedOut
                    ) {
                        abort_on_eof.store(true, Ordering::Release);
                    }
                    return Err(e);
                }
            }
        }
    };

    let rx_task = async {
        let down_tx = down_tx_slot.take().expect("down_tx");
        let mut buf = vec![0u8; 64 * 1024];
        let mut stall_probed = false;
        loop {
            // Only observe active mid-stream TSPU 16 KiB stalls without terminating healthy keep-alive sockets.
            // Completed TLS responses sitting idle at a record boundary (`!has_incomplete_record()`) with no
            // subsequent unanswered client request (`!tx_after_16kb_entry`) are ignored to avoid false positives.
            let in_16kb_probe_window = is_dpi_flow
                && !stall_probed
                && (15_000..=17_600).contains(&rx_total)
                && clamp_armed_at.elapsed() < Duration::from_secs(12);
            let read_res = if client_eof_flag.load(Ordering::Acquire) {
                tokio::select! {
                    biased;
                    _ = down_tx.closed() => {
                        upstream_eof_flag.store(true, Ordering::Release);
                        upstream_eof_notify.notify_waiters();
                        drop(down_tx);
                        wakeup.notify_one();
                        return Ok::<(), io::Error>(());
                    }
                    r = tokio::time::timeout(Duration::from_secs(15), u_read.read(&mut buf)) => {
                        match r {
                            Ok(inner) => inner,
                            Err(_) => {
                                upstream_eof_flag.store(true, Ordering::Release);
                                upstream_eof_notify.notify_waiters();
                                drop(down_tx);
                                wakeup.notify_one();
                                return Ok::<(), io::Error>(());
                            }
                        }
                    }
                }
            } else if in_16kb_probe_window {
                tokio::select! {
                    biased;
                    _ = client_eof_notify.notified() => {
                        continue;
                    }
                    _ = down_tx.closed() => {
                        upstream_eof_flag.store(true, Ordering::Release);
                        upstream_eof_notify.notify_waiters();
                        drop(down_tx);
                        wakeup.notify_one();
                        return Ok::<(), io::Error>(());
                    }
                    r = tokio::time::timeout(Duration::from_secs(7), u_read.read(&mut buf)) => match r {
                        Ok(inner) => inner,
                        Err(_) => {
                            stall_probed = true;
                            let since_tx = tun_now_ms().saturating_sub(last_tx_ms.load(Ordering::Relaxed));
                            let genuine_stall = tls_framing.has_incomplete_record()
                                || tx_after_16kb_entry.load(Ordering::Acquire)
                                || (!tls_framing.is_valid_tls() && since_tx <= 3_500);
                            if genuine_stall {
                                telemetry.throttled_16kb_flows.fetch_add(1, Ordering::Relaxed);
                            }
                            if let Some(opts) = pending_clamp.take() {
                                release_post_handshake_clamps(u_read.as_ref(), opts);
                            }
                            continue;
                        }
                    }
                }
            } else {
                tokio::select! {
                    biased;
                    _ = client_eof_notify.notified() => {
                        continue;
                    }
                    _ = down_tx.closed() => {
                        upstream_eof_flag.store(true, Ordering::Release);
                        upstream_eof_notify.notify_waiters();
                        drop(down_tx);
                        wakeup.notify_one();
                        return Ok::<(), io::Error>(());
                    }
                    r = u_read.read(&mut buf) => r,
                }
            };
            let n = match read_res {
                Ok(0) => {
                    upstream_eof_flag.store(true, Ordering::Release);
                    upstream_eof_notify.notify_waiters();
                    drop(down_tx);
                    wakeup.notify_one();
                    return Ok::<(), io::Error>(());
                }
                Ok(bytes) => bytes,
                Err(e) => {
                    if in_16kb_probe_window && !stall_probed {
                        telemetry.throttled_16kb_flows.fetch_add(1, Ordering::Relaxed);
                    }
                    if matches!(
                        e.kind(),
                        io::ErrorKind::ConnectionReset
                            | io::ErrorKind::ConnectionAborted
                            | io::ErrorKind::BrokenPipe
                            | io::ErrorKind::TimedOut
                    ) {
                        abort_on_eof.store(true, Ordering::Release);
                    }
                    drop(down_tx);
                    wakeup.notify_one();
                    return Err(e);
                }
            };
            if rx_total <= 20_480 {
                tls_framing.consume(&buf[..n]);
            }
            rx_total = rx_total.saturating_add(n);
            entered_16kb_window.store((15_000..=17_600).contains(&rx_total), Ordering::Release);
            if let Some(opts) = pending_clamp
                && (rx_total >= ANTI_16KB_RELEASE_BYTES
                    || clamp_armed_at.elapsed()
                        >= Duration::from_millis(ANTI_16KB_RELEASE_TIMEOUT_MS))
            {
                release_post_handshake_clamps(u_read.as_ref(), opts);
                pending_clamp = None;
            }
            telemetry.rx_bytes.fetch_add(n as u64, Ordering::Relaxed);
            if down_tx.send(buf[..n].to_vec()).await.is_err() {
                upstream_eof_flag.store(true, Ordering::Release);
                upstream_eof_notify.notify_waiters();
                drop(down_tx);
                wakeup.notify_one();
                return Ok(());
            }
            wakeup.notify_one();
        }
    };

    let res = tokio::try_join!(tx_task, rx_task);
    wakeup.notify_one();
    res?;
    Ok(())
}

fn to_smol_ip(ip: IpAddr) -> IpAddress {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            IpAddress::Ipv4(Ipv4Address::new(o[0], o[1], o[2], o[3]))
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            IpAddress::Ipv6(Ipv6Address::new(
                s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
            ))
        }
    }
}

// --- Android / Unix tunFd Engine Controller ---

struct RunningTunSession {
    runtime: Runtime,
    shutdown_tx: watch::Sender<bool>,
    router_task: JoinHandle<()>,
}

pub struct TunEngineController {
    ctx: Arc<TunSharedContext>,
    session: Mutex<Option<RunningTunSession>>,
}

impl Default for TunEngineController {
    fn default() -> Self {
        Self::new()
    }
}

impl TunEngineController {
    pub fn new() -> Self {
        Self {
            ctx: Arc::new(TunSharedContext::new(TunRouterConfig::default())),
            session: Mutex::new(None),
        }
    }

    pub fn reload_config(&self, next: TunRouterConfig) {
        self.ctx.reload(next);
    }

    pub fn apply_custom_dpi_cascade(
        &self,
        preset: DpiProfilePreset,
        groups: Vec<DpiStrategyGenome>,
    ) -> Result<(), &'static str> {
        self.ctx.apply_custom_dpi_cascade(preset, groups)
    }

    pub fn reapply_dpi_config(&self) {
        self.ctx.reapply_dpi_config();
    }

    pub fn sample_dpi_counters(&self) -> DpiCounterSample {
        self.ctx.dpi_telemetry.sample_counters()
    }

    pub fn configure_warp(
        &self,
        mode: TunWarpMode,
        awg_cfg: Option<AwgTunnelConfig>,
        custom_split_domains: Vec<String>,
    ) {
        self.ctx.configure_warp(mode, awg_cfg, custom_split_domains);
    }

    pub fn set_custom_bypass_domains(&self, domains: Vec<String>) {
        self.ctx.set_custom_bypass_domains(domains);
    }

    pub fn set_hybrid_youtube_warp_failover(&self, enabled: bool) -> bool {
        self.ctx.set_hybrid_youtube_warp_failover(enabled)
    }

    pub fn set_allow_youtube_warp_failover(&self, allow: bool) {
        self.ctx.set_allow_youtube_warp_failover(allow);
    }

    pub fn set_force_hybrid_youtube_warp(&self, force: bool) {
        self.ctx.set_force_hybrid_youtube_warp(force);
    }

    pub fn set_verified_youtube_proxy_v4(&self, proxy: Option<Ipv4Addr>) -> bool {
        self.ctx.set_verified_youtube_proxy_v4(proxy)
    }

    pub fn notify_warp_control(&self, ev: AwgControlEvent) {
        self.ctx.notify_warp_control(ev);
    }

    pub fn snapshot_telemetry_json(&self) -> String {
        self.ctx.snapshot_json()
    }

    pub fn start_on_tun_fd(&self, tun_fd: i32, cfg: TunRouterConfig) -> io::Result<()> {
        if tun_fd < 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid tunFd"));
        }
        self.stop();
        self.ctx.reload(cfg);

        #[cfg(unix)]
        {
            use tokio::runtime::Builder as RuntimeBuilder;

            let dup_fd = unsafe { libc::dup(tun_fd) };
            if dup_fd < 0 {
                return Err(io::Error::last_os_error());
            }
            let owned_fd = {
                use std::os::fd::FromRawFd;
                unsafe { std::os::fd::OwnedFd::from_raw_fd(dup_fd) }
            };
            unsafe {
                let flags = libc::fcntl(dup_fd, libc::F_GETFL);
                if flags >= 0 {
                    let _ = libc::fcntl(dup_fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
                }
            }

            let rt = RuntimeBuilder::new_multi_thread()
                .worker_threads(2)
                .thread_name("vela-tun-worker")
                .enable_all()
                .build()?;

            let (shutdown_tx, shutdown_rx) = watch::channel(false);
            let (tun_in_tx, tun_in_rx) = mpsc::channel::<Vec<u8>>(2048);
            let (tun_out_tx, mut tun_out_rx) = mpsc::channel::<Vec<u8>>(2048);

            let ctx_clone = Arc::clone(&self.ctx);
            let mut io_shutdown = shutdown_rx.clone();
            let mtu_cap = self.ctx.router_cfg.read().mtu.max(2048) + 64;

            // Spawn non-blocking Unix TUN FD pump owning dup_fd via OwnedFd RAII
            rt.spawn(async move {
                // SAFETY: `owned_fd` owns our private `dup(tun_fd)` descriptor exclusively for the lifetime of `AsyncFd`.
                let async_fd = match unsafe { tokio::io::unix::AsyncFd::register(owned_fd) } {
                    Ok(fd) => {
                        emit_log(0, &format!("vela-tun: AsyncFd registered (tunFd={tun_fd} dupFd={dup_fd})"));
                        fd
                    }
                    Err(e) => {
                        let io_err: io::Error = e.into();
                        emit_log(2, &format!("vela-tun: AsyncFd register failed (tunFd={tun_fd} dupFd={dup_fd}): {io_err}"));
                        return;
                    }
                };
                let mut rbuf = vec![0u8; mtu_cap];
                let mut pending_tx: Option<Vec<u8>> = None;
                let mut saw_first_rx = false;
                let mut saw_first_tx = false;

                loop {
                    if *io_shutdown.borrow() {
                        break;
                    }
                    if pending_tx.is_none()
                        && let Ok(pkt) = tun_out_rx.try_recv()
                    {
                        pending_tx = Some(pkt);
                    }

                    tokio::select! {
                        _ = io_shutdown.changed() => {
                            if *io_shutdown.borrow() {
                                break;
                            }
                        }
                        pkt_opt = tun_out_rx.recv(), if pending_tx.is_none() => {
                            let Some(pkt) = pkt_opt else { break; };
                            pending_tx = Some(pkt);
                        }
                        guard_res = async_fd.writable(), if pending_tx.is_some() => {
                            let Ok(mut guard) = guard_res else { break; };
                            for _ in 0..32 {
                                let Some(pkt) = pending_tx.as_ref() else {
                                    break;
                                };
                                let write_rc = guard.try_io(|inner| {
                                    use std::os::fd::AsRawFd;
                                    loop {
                                        let rc = unsafe {
                                            libc::write(inner.as_raw_fd(), pkt.as_ptr().cast(), pkt.len())
                                        };
                                        if rc >= 0 {
                                            return Ok(rc as usize);
                                        }
                                        let err = io::Error::last_os_error();
                                        if err.kind() != io::ErrorKind::Interrupted {
                                            return Err(err);
                                        }
                                    }
                                });
                                match write_rc {
                                    Ok(Ok(n)) => {
                                        if !saw_first_tx && n > 0 {
                                            saw_first_tx = true;
                                            emit_log(0, &format!("vela-tun: first TX packet written ({n}B)"));
                                        }
                                        pending_tx = tun_out_rx.try_recv().ok();
                                    }
                                    Ok(Err(e)) => {
                                        if tun_should_log(&LAST_TUN_IO_ERR_MS, 5_000) {
                                            emit_log(2, &format!("vela-tun: tun0 write error: {e}"));
                                        }
                                        pending_tx = None;
                                        break;
                                    }
                                    Err(_) => break,
                                }
                            }
                        }
                        guard_res = async_fd.readable() => {
                            let Ok(mut guard) = guard_res else { break; };
                            for _ in 0..32 {
                                let read_rc = guard.try_io(|inner| {
                                    use std::os::fd::AsRawFd;
                                    loop {
                                        let rc = unsafe {
                                            libc::read(inner.as_raw_fd(), rbuf.as_mut_ptr().cast(), rbuf.len())
                                        };
                                        if rc >= 0 {
                                            return Ok(rc as usize);
                                        }
                                        let err = io::Error::last_os_error();
                                        if err.kind() != io::ErrorKind::Interrupted {
                                            return Err(err);
                                        }
                                    }
                                });
                                match read_rc {
                                    Ok(Ok(n)) if n > 0 => {
                                        if !saw_first_rx {
                                            saw_first_rx = true;
                                            emit_log(0, &format!("vela-tun: first RX packet read ({n}B)"));
                                        }
                                        if tun_in_tx.send(rbuf[..n].to_vec()).await.is_err() {
                                            return;
                                        }
                                    }
                                    Ok(Err(e)) => {
                                        if tun_should_log(&LAST_TUN_IO_ERR_MS, 5_000) {
                                            emit_log(2, &format!("vela-tun: tun0 read error: {e}"));
                                        }
                                        break;
                                    }
                                    _ => break,
                                }
                            }
                        }
                    }
                }
            });

            let router_task = rt.spawn(async move {
                run_tun_packet_router(tun_in_rx, tun_out_tx, ctx_clone, shutdown_rx).await;
            });

            *self.session.lock() = Some(RunningTunSession {
                runtime: rt,
                shutdown_tx,
                router_task,
            });
            Ok(())
        }
        #[cfg(not(unix))]
        {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "raw tunFd requires Android/Unix OS",
            ))
        }
    }

    pub fn stop(&self) {
        self.ctx.stop_warp_tunnel();
        let prev = self.session.lock().take();
        self.ctx.tun_telemetry.running.store(false, Ordering::Release);
        if let Some(sess) = prev {
            let _ = sess.shutdown_tx.send(true);
            let _ = sess.runtime.block_on(async {
                let _ = tokio::time::timeout(Duration::from_millis(250), sess.router_task).await;
            });
            sess.runtime.shutdown_timeout(Duration::from_millis(250));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn warp_voip_udp_ip_cache_caps_and_clears_on_configure_and_handover() {
        let ctx = TunSharedContext::new(TunRouterConfig::default());
        let peer_ip = IpAddr::V4(Ipv4Addr::new(95, 161, 76, 100));
        assert!(!ctx.is_warp_voip_udp_ip(peer_ip));

        ctx.record_warp_voip_udp_ip(peer_ip);
        assert!(ctx.is_warp_voip_udp_ip(peer_ip));

        ctx.notify_warp_control(AwgControlEvent::Handover {
            network_key: "cell_2".into(),
        });
        assert!(!ctx.is_warp_voip_udp_ip(peer_ip));

        for i in 0..MAX_WARP_VOIP_UDP_IPS {
            ctx.record_warp_voip_udp_ip(IpAddr::V4(Ipv4Addr::new(
                198,
                51,
                (i / 256) as u8,
                (i % 256) as u8,
            )));
        }
        assert_eq!(ctx.warp_voip_udp_ips.lock().len(), MAX_WARP_VOIP_UDP_IPS);
        ctx.record_warp_voip_udp_ip(peer_ip);
        assert_eq!(ctx.warp_voip_udp_ips.lock().len(), 1);
        assert!(ctx.is_warp_voip_udp_ip(peer_ip));

        ctx.configure_warp(TunWarpMode::SelectiveSplit, None, vec![]);
        assert!(!ctx.is_warp_voip_udp_ip(peer_ip));
    }

    #[test]
    fn configure_warp_reuses_live_awg_and_voip_peers_across_hybrid_and_full_tunnel() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let ctx = TunSharedContext::new(TunRouterConfig::default());
            let base_cfg = AwgTunnelConfig {
                endpoints: vec!["127.0.0.1:49999".parse().unwrap()],
                local_private_key: [1u8; 32],
                peer_public_key: [2u8; 32],
                preshared_key: [0u8; 32],
                warp_reserved: [10, 20, 30],
                address_v4: Ipv4Addr::new(172, 16, 0, 2),
                address_v6: None,
                network_key: "cell_1".into(),
                is_cloudflare_anycast: true,
                s1: 0,
                s2: 0,
                jc: 3,
                jmin: 40,
                jmax: 90,
                h1: 1,
                h2: 2,
                h3: 3,
                h4: 4,
                screen_on: true,
                i1_preset: vela_awg::AwgI1Preset::Auto,
                custom_i_packets: Vec::new(),
                disable_i1_decoy: false,
                disable_junk: false,
            };
            let mut same_params_cfg = base_cfg.clone();
            same_params_cfg.network_key = "cell_2".into();
            same_params_cfg.screen_on = false;
            assert!(base_cfg.same_tunnel_params(&same_params_cfg));

            let mut diff_endpoint_cfg = base_cfg.clone();
            diff_endpoint_cfg.endpoints = vec!["127.0.0.1:49998".parse().unwrap()];
            assert!(!base_cfg.same_tunnel_params(&diff_endpoint_cfg));

            // Install initial SelectiveSplit config and attach a live AWG handle
            ctx.configure_warp(TunWarpMode::SelectiveSplit, Some(base_cfg.clone()), vec![]);
            let (in_tx, _in_rx) = mpsc::channel::<Vec<u8>>(8);
            let live_handle = spawn_awg_tunnel_on_current_runtime(
                base_cfg.clone(),
                Arc::clone(&ctx.warp_degrad_cache),
                in_tx,
                Arc::new(Notify::new()),
            );
            *ctx.warp_handle.lock() = Some(live_handle);

            let peer_ip = IpAddr::V4(Ipv4Addr::new(95, 161, 76, 100));
            ctx.record_warp_voip_udp_ip(peer_ip);
            let gen_before = ctx.warp_gen.load(Ordering::Acquire);

            // Hybrid -> FullTunnel with identical tunnel params preserves AWG & VoIP peers and aborts smoltcp TCP flows
            ctx.configure_warp(TunWarpMode::FullTunnel, Some(base_cfg.clone()), vec![]);
            assert_eq!(ctx.warp_gen.load(Ordering::Acquire), gen_before);
            assert!(ctx.is_warp_voip_udp_ip(peer_ip));
            assert!(ctx.abort_smoltcp_flows.load(Ordering::Acquire));
            ctx.abort_smoltcp_flows.store(false, Ordering::Release);

            // FullTunnel -> Hybrid with identical tunnel params preserves AWG & VoIP peers without aborting smoltcp
            ctx.configure_warp(TunWarpMode::SelectiveSplit, Some(base_cfg), vec![]);
            assert_eq!(ctx.warp_gen.load(Ordering::Acquire), gen_before);
            assert!(ctx.is_warp_voip_udp_ip(peer_ip));
            assert!(!ctx.abort_smoltcp_flows.load(Ordering::Acquire));

            // Changing endpoint bumps warp_gen and clears learned VoIP peers
            ctx.configure_warp(TunWarpMode::FullTunnel, Some(diff_endpoint_cfg), vec![]);
            assert_eq!(ctx.warp_gen.load(Ordering::Acquire), gen_before + 1);
            assert!(!ctx.is_warp_voip_udp_ip(peer_ip));
            assert!(ctx.abort_smoltcp_flows.load(Ordering::Acquire));

            ctx.stop_warp_tunnel();
        });
    }

    #[test]
    fn custom_bypass_domains_are_preserved_across_reload_and_bypass_warp_tables() {
        let ctx = Arc::new(TunSharedContext::new(TunRouterConfig::default()));
        ctx.set_custom_bypass_domains(vec!["Gosuslugi.RU.".into(), "ozon.ru".into()]);
        assert!(ctx.dns_resolver.is_custom_bypass_domain("lk.gosuslugi.ru"));
        assert!(ctx.dns_resolver.is_custom_bypass_domain("www.ozon.ru"));

        let bypass_ip = Ipv4Addr::new(109, 207, 1, 10);
        ctx.dns_resolver.bypass_domain_ips.insert_batch(&[bypass_ip]);
        assert!(ctx.dns_resolver.bypass_domain_ips.contains(bypass_ip));

        // Reload with empty custom_bypass_domains preserves existing list
        ctx.reload(TunRouterConfig::default());
        assert!(ctx.dns_resolver.is_custom_bypass_domain("lk.gosuslugi.ru"));

        // Updating bypass domains clears stale bypass IPs
        ctx.set_custom_bypass_domains(vec!["sberbank.ru".into()]);
        assert!(!ctx.dns_resolver.is_custom_bypass_domain("lk.gosuslugi.ru"));
        assert!(ctx.dns_resolver.is_custom_bypass_domain("online.sberbank.ru"));
        assert!(!ctx.dns_resolver.bypass_domain_ips.contains(bypass_ip));
    }

    #[test]
    fn custom_warp_split_domains_update_and_clear_stale_ips() {
        let ctx = Arc::new(TunSharedContext::new(TunRouterConfig::default()));
        ctx.configure_warp(TunWarpMode::SelectiveSplit, None, vec!["4pda.to".into()]);
        assert!(ctx.dns_resolver.is_custom_warp_split_domain("4pda.to"));

        let warp_ip = Ipv4Addr::new(198, 51, 100, 44);
        ctx.dns_resolver.warp_split_ips.insert_batch(&[warp_ip]);
        assert!(ctx.dns_resolver.warp_split_ips.contains(warp_ip));

        // Updating custom WARP split list clears stale learned IPs immediately
        ctx.configure_warp(TunWarpMode::SelectiveSplit, None, vec!["rutracker.org".into()]);
        assert!(!ctx.dns_resolver.is_custom_warp_split_domain("4pda.to"));
        assert!(ctx.dns_resolver.is_custom_warp_split_domain("rutracker.org"));
        assert!(!ctx.dns_resolver.warp_split_ips.contains(warp_ip));
    }
}
