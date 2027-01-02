//! `smoltcp` `any_ip` L3/L4 userspace TUN router bridging TUN TCP streams directly into
//! `vela-dpi` cascades or `libmirrlyengine.so` Telegram SOCKS5 uplink without localhost hops,
//! while intercepting `:53` Smart-DNS and `:443` QUIC in fast L3 paths.

use std::collections::{HashMap, HashSet, VecDeque, hash_map::RandomState};
use std::hash::BuildHasher;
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
use tokio::sync::{Notify, Semaphore, mpsc, oneshot, watch};
use tokio::task::JoinHandle;

use vela_awg::{
    AwgControlEvent, AwgTunnelConfig, AwgTunnelHandle, WarpDegradationCache,
    tunnel::{AwgWriteWatch, spawn_awg_tunnel_with_writes},
};
#[cfg(test)]
use vela_awg::spawn_awg_tunnel_on_current_runtime;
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

#[path = "warp_dns_tcp.rs"]
mod warp_dns_tcp;
#[path = "hybrid_tcp.rs"]
mod hybrid_tcp;
#[path = "hybrid_replies.rs"]
mod hybrid_replies;
#[path = "dns_window.rs"]
mod dns_window;
#[path = "dpi_idle.rs"]
mod dpi_idle;
#[path = "gfe_lookup.rs"]
mod gfe_lookup;
#[path = "relay_timing.rs"]
mod relay_timing;
pub use warp_dns_tcp::probe_masque_dns;
#[cfg(any(unix, test))]
#[path = "masque_dns_server.rs"]
mod masque_dns_server;
#[cfg(any(unix, test))]
#[path = "masque_udp_retry.rs"]
mod masque_udp_retry;
#[cfg(unix)]
#[path = "masque_bridge.rs"]
mod masque_bridge;
#[cfg(unix)]
pub use masque_bridge::MasqueBridge;

#[path = "call_udp.rs"]
mod call_udp;
#[path = "route_log.rs"]
mod route_log;
#[path = "client_delivery.rs"]
mod client_delivery;
#[cfg(any(unix, test))]
#[path = "dpi_input.rs"]
mod dpi_input;
#[path = "video_trial.rs"]
mod video_trial;
#[path = "video_window.rs"]
mod video_window;
#[path = "quic_health.rs"]
mod quic_health;
#[path = "direct_quic.rs"]
mod direct_quic;

const MAX_ACTIVE_TUN_TCP_SOCKETS: usize = 384;
const MAX_CONCURRENT_DNS_TASKS: usize = 128;
const TUN_INPUT_BATCH: usize = 64;
const MAX_UDP_NAT_FLOWS: usize = 64;
const UDP_NAT_IDLE_SECS: u64 = 30;
const SMOL_TCP_BUF_BYTES: usize = 262_144;
const FLOW_CHANNEL_DEPTH: usize = 128;
const DEAD_VIDEO_CDN_TTL_SECS: u64 = 90;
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
    /// Optional HTTPS route to the Telegram web frontend in an otherwise direct DPI session.
    TelegramWeb = 3,
}

impl TunWarpMode {
    pub fn from_code(code: i32) -> Self {
        match code {
            1 => Self::SelectiveSplit,
            2 => Self::FullTunnel,
            3 => Self::TelegramWeb,
            _ => Self::Disabled,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::SelectiveSplit => "selective_split",
            Self::FullTunnel => "full_tunnel",
            Self::TelegramWeb => "telegram_web",
        }
    }

    fn uses_direct_policy(self) -> bool {
        matches!(self, Self::Disabled | Self::TelegramWeb)
    }
}

#[derive(Debug, Clone)]
pub struct TunRouterConfig {
    pub mtu: usize,
    pub dpi_only: bool,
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
            dpi_only: false,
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
    direct_quic: Arc<quic_health::QuicHealth>,
    pub tun_rx_packets: AtomicU64,
    pub tun_tx_packets: AtomicU64,
    pub warp_routed_packets: AtomicU64,
    telegram_warp_udp: AtomicU64,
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
        let sample = awg.map(|h| h.telemetry.sample_snapshot()).unwrap_or_default();
        let quic = self.direct_quic.snapshot();
        format!(
            "{{\"running\":{},\"preset\":\"{}\",\"activeTcpFlows\":{},\"dpiFlows\":{},\"telegramFlows\":{},\"droppedQuic\":{},\"tunRxPkts\":{},\"tunTxPkts\":{},\"dnsQueries\":{},\"dnsCacheHits\":{},\"dnsFastSynth\":{},\"dnsAiSplit\":{},\"dnsRttMs\":{},\"dpiHandshakeOk\":{},\"dpiZeroEof\":{},\"dpiThrottled16kb\":{},\"rxBytes\":{},\"txBytes\":{},\"warpMode\":\"{}\",\"warpPhase\":{},\"awgConnected\":{},\"awgHandshakes\":{},\"warpSplitPkts\":{},\"telegramWarpUdp\":{},\"warpMssClamped\":{},\"awgRxBytes\":{},\"awgTxBytes\":{},\"awgEscalatedH2\":{},\"awgSampleNetwork\":\"{}\",\"awgTcpDataAgeMs\":{},\"awgIssueAgeMs\":{},\"awgIssue\":\"{}\",\"awgIssueCount\":{},\"awgTcpDataPackets\":{},\"directQuicSent\":{},\"directQuicReply\":{},\"directQuicData\":{},\"directQuicTimeout\":{},\"directQuicFallback\":{}}}",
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
            self.telegram_warp_udp.load(Ordering::Relaxed),
            self.warp_mss_clamped.load(Ordering::Relaxed),
            awg_rx,
            awg_tx,
            awg_h2,
            sample.network,
            sample.tcp_data_age_ms.unwrap_or(-1),
            sample.issue_age_ms.unwrap_or(-1),
            sample.issue,
            sample.issue_count,
            sample.tcp_data_packets,
            quic.sent,
            quic.reply,
            quic.data,
            quic.timeout,
            quic.fallback,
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

// A split IP can become known after a local TCP handshake. Keep the two
// sequence spaces separate until this particular client socket is removed.
#[derive(Default)]
struct LocalTcpFlows {
    bridges: HashMap<SocketHandle, ActiveFlowBridge>,
    tuples: HashSet<crate::ParsedTcpSyn>,
}

impl LocalTcpFlows {
    fn insert(&mut self, handle: SocketHandle, flow: ActiveFlowBridge) {
        self.tuples.insert(flow.key);
        self.bridges.insert(handle, flow);
    }

    fn remove(&mut self, handle: SocketHandle) {
        if let Some(flow) = self.bridges.remove(&handle) {
            self.tuples.remove(&flow.key);
        }
    }

    fn owns(&self, pkt: &[u8]) -> bool {
        crate::l3_udp::tcp_tuple(pkt).is_some_and(|(key, _, _)| self.tuples.contains(&key))
    }

    fn telegram_web_target(&self, pkt: &[u8], ctx: &TunSharedContext) -> bool {
        // Never move a socket accepted by smoltcp into a different TCP sequence space.
        // The two web names share an IP. Respect explicit exclusions even with cached DNS.
        let Some((key, _, _)) = crate::l3_udp::tcp_tuple(pkt) else { return false };
        key.dst_ip == IpAddr::V4(crate::TELEGRAM_WEB_FRONTEND_V4)
            && key.dst_port == 443
            && pkt[6] & 0x20 == 0 // no first fragment of a fragmented IPv4 datagram
            && !self.tuples.contains(&key)
            && ctx.current_warp_mode() == TunWarpMode::TelegramWeb
            && ctx.dpi_only.load(Ordering::Acquire)
            && !ctx.dns_resolver.bypass_domain_ips.contains(crate::TELEGRAM_WEB_FRONTEND_V4)
            && (ctx.router_cfg.read().dns_config.custom_bypass_domains.is_empty()
                || (!ctx.dns_resolver.is_custom_bypass_domain("telegram.org")
                    && !ctx.dns_resolver.is_custom_bypass_domain("t.me")))
    }
}

struct ActiveFlowBridge {
    key: crate::ParsedTcpSyn,
    upstream_lifetime: Option<oneshot::Sender<()>>,
    up_tx: Option<mpsc::Sender<Vec<u8>>>,
    down_rx: mpsc::Receiver<Vec<u8>>,
    pending_down_chunk: Option<(Vec<u8>, usize)>,
    delivery: Option<client_delivery::Handle>,
    upstream_eof: bool,
    abort_on_eof: Arc<AtomicBool>,
    created_at: Instant,
    last_activity: Instant,
}

impl ActiveFlowBridge {
    fn new(key: crate::ParsedTcpSyn) -> Self {
        let (_, down_rx) = mpsc::channel(1);
        let now = Instant::now();
        Self {
            key,
            upstream_lifetime: None,
            up_tx: None,
            down_rx,
            pending_down_chunk: None,
            delivery: None,
            upstream_eof: false,
            abort_on_eof: Arc::new(AtomicBool::new(false)),
            created_at: now,
            last_activity: now,
        }
    }

    fn spawn_upstream(
        &mut self,
        ctx: &Arc<TunSharedContext>,
        wakeup: &Arc<Notify>,
        dns_sem: &Arc<Semaphore>,
    ) {
        let (up_tx, up_rx) = mpsc::channel(FLOW_CHANNEL_DEPTH);
        let (down_tx, down_rx) = mpsc::channel(FLOW_CHANNEL_DEPTH);
        // The lifetime sender is dropped with the flow. Closing only up_tx is a client FIN.
        let (lifetime, flow_ended) = oneshot::channel();
        self.upstream_lifetime = Some(lifetime);
        self.up_tx = Some(up_tx);
        self.down_rx = down_rx;

        let key = self.key;
        let dst_addr = SocketAddr::new(key.dst_ip, key.dst_port);
        self.delivery = (key.dst_port == 443).then(client_delivery::Handle::default);
        let delivery = self.delivery.clone();
        let ctx = Arc::clone(ctx);
        let wakeup = Arc::clone(wakeup);
        let abort_on_eof = Arc::clone(&self.abort_on_eof);
        let dns_limit = is_virtual_tcp_dns(dst_addr).then(|| Arc::clone(dns_sem));
        ctx.tun_telemetry.active_tcp_flows.fetch_add(1, Ordering::Relaxed);

        tokio::spawn(async move {
            let worker = async {
                if let Some(dns_limit) = dns_limit {
                    serve_virtual_tcp_dns(up_rx, down_tx, &ctx, &wakeup, &dns_limit).await;
                } else {
                    let _ = run_upstream_flow_task(
                        dst_addr, key.src_port, up_rx, down_tx, &ctx, &wakeup, &abort_on_eof, delivery,
                    )
                    .await;
                }
            };
            tokio::select! {
                biased;
                Err(_) = flow_ended => {}
                () = worker => {}
            }
            ctx.tun_telemetry.active_tcp_flows.fetch_sub(1, Ordering::Relaxed);
            wakeup.notify_one();
        });
    }

    fn finish_upstream(&mut self) {
        if self.upstream_eof
            && !self.abort_on_eof.load(Ordering::Acquire)
            && let Some(lifetime) = self.upstream_lifetime.take()
        {
            // After an orderly EOF the upstream write half can drain buffered client data.
            let _ = lifetime.send(());
        }
    }
}

/// Shared hot-reloadable state across the TUN router loop, WARP/AWG session, and spawned flow tasks.
pub struct TunSharedContext {
    pub router_cfg: RwLock<TunRouterConfig>,
    // Hot-path mirror of the host's explicit mode, updated with router_cfg.
    dpi_only: AtomicBool,
    pub dpi_cfg: RwLock<Arc<DpiRuntimeConfig>>,
    pub dns_resolver: Arc<SmartDnsResolver>,
    pub dpi_telemetry: Arc<DpiTelemetry>,
    // At most one update per qualified flow, independent of packet count.
    verified_flows: Mutex<(u64, u64)>,
    video_windows: video_window::Windows,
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
    proven_google_gfe_v4: Mutex<Vec<Ipv4Addr>>,
    telegram_socks5_fail_streak: AtomicU8,
    telegram_warp_failover: AtomicBool,
    warp_voip_udp_ips: Mutex<HashSet<IpAddr>>,
    warp_mode: AtomicU8,
    warp_cfg: RwLock<Option<AwgTunnelConfig>>,
    warp_degrad_cache: Arc<WarpDegradationCache>,
    warp_handle: Mutex<Option<AwgTunnelHandle>>,
    warp_write_watch: Arc<AwgWriteWatch>,
    warp_gen: AtomicU64,
    published_warp_gen: AtomicU64,
    direct_udp_gen: AtomicU64,
    warp_dns_tcp: warp_dns_tcp::WarpDnsTcp,
    hybrid_tcp: hybrid_replies::Replies,
    dns_window: dns_window::Window,
    warp_route_log: route_log::WarpRouteLog,
    call_udp: Mutex<call_udp::Calls>,
    video_routes: video_trial::Routes,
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
            dpi_only: AtomicBool::new(cfg.dpi_only),
            router_cfg: RwLock::new(cfg),
            dpi_cfg: RwLock::new(dpi_cfg),
            dns_resolver,
            dpi_telemetry: Arc::new(DpiTelemetry::default()),
            verified_flows: Mutex::new((0, 0)),
            video_windows: video_window::Windows::default(),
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
            proven_google_gfe_v4: Mutex::new(Vec::new()),
            telegram_socks5_fail_streak: AtomicU8::new(0),
            telegram_warp_failover: AtomicBool::new(false),
            warp_voip_udp_ips: Mutex::new(HashSet::new()),
            warp_mode: AtomicU8::new(init_mode),
            warp_cfg: RwLock::new(None),
            warp_degrad_cache: Arc::new(WarpDegradationCache::default()),
            warp_handle: Mutex::new(None),
            warp_write_watch: Arc::default(),
            warp_gen: AtomicU64::new(0),
            published_warp_gen: AtomicU64::new(u64::MAX),
            direct_udp_gen: AtomicU64::new(0),
            warp_dns_tcp: warp_dns_tcp::WarpDnsTcp::default(),
            hybrid_tcp: hybrid_replies::Replies::default(),
            dns_window: dns_window::Window::default(),
            warp_route_log: route_log::WarpRouteLog::default(),
            call_udp: Mutex::new(call_udp::Calls::default()),
            video_routes: video_trial::Routes::default(),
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
        self.tun_telemetry.direct_quic.reset();
        self.dns_resolver.update_config(next_dns);
    }

    pub fn current_warp_mode(&self) -> TunWarpMode {
        TunWarpMode::from_code(self.warp_mode.load(Ordering::Acquire) as i32)
    }

    // UDP and TCP must see the same DNS policy, including after a live reload.
    async fn resolve_local_dns(&self, query: &[u8], tcp: bool) -> Option<Vec<u8>> {
        let link = self.direct_udp_gen.load(Ordering::Acquire);
        let direct = self.is_dpi_only();
        let answer = if direct {
            self.dns_resolver.resolve_dpi_wire_query(query, tcp).await
        } else {
            self.dns_resolver.resolve_wire_query(query).await
        };
        if direct != self.is_dpi_only()
            || (direct && link != self.direct_udp_gen.load(Ordering::Acquire))
        {
            return None;
        }
        answer
    }

    pub(super) fn is_dpi_only(&self) -> bool {
        self.dpi_only.load(Ordering::Acquire) && self.current_warp_mode().uses_direct_policy()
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
            TunWarpMode::Disabled | TunWarpMode::TelegramWeb => true,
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

    pub fn record_proven_google_gfe_v4(&self, ip: Ipv4Addr) {
        if ip.is_private()
            || ip.is_loopback()
            || ip.is_unspecified()
            || !vela_dns::is_google_owned_ipv4(ip)
            || vela_dns::is_ru_throttled_google_gfe_ipv4(ip)
        {
            return;
        }
        let mut guard = self.proven_google_gfe_v4.lock();
        guard.retain(|&existing| existing != ip);
        guard.insert(0, ip);
        guard.truncate(4);
    }

    pub fn evict_proven_google_gfe_v4(&self, ip: Ipv4Addr) {
        self.proven_google_gfe_v4.lock().retain(|&existing| existing != ip);
    }

    pub fn snapshot_proven_google_gfe_v4(&self) -> Vec<Ipv4Addr> {
        self.proven_google_gfe_v4.lock().clone()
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
                    "vela-tun: dead video CDN {ip} (sni={sni}) marked for {DEAD_VIDEO_CDN_TTL_SECS}s 0-ms RST fast-failover"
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
                                "vela-tun: dead video CDN cluster {cluster} marked for {DEAD_VIDEO_CDN_TTL_SECS}s 0-ms RST fast-failover"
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
                                    "vela-tun: dead video CDN cluster {cluster} marked for {DEAD_VIDEO_CDN_TTL_SECS}s 0-ms RST fast-failover (evicted proven after 2 dead IPs)"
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
        let (network_changed, policy_changed, mode_changed) = {
            let prev = self.router_cfg.read();
            (
                prev.is_mobile != next.is_mobile,
                prev.drop_quic_on_443 != next.drop_quic_on_443,
                prev.dpi_only != next.dpi_only,
            )
        };
        if network_changed || policy_changed || mode_changed {
            self.tun_telemetry.direct_quic.reset();
        }
        if network_changed {
            self.video_routes.reset(false);
        }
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
            if self.custom_cascade_active.swap(false, Ordering::AcqRel) || next.dpi_preset != prev_preset {
                self.tun_telemetry.direct_quic.reset();
            }
            *self.dpi_cfg.write() = Arc::new(DpiRuntimeConfig::new(next.dpi_preset, next.is_mobile));
        }
        let dsl_drop_quic = self.dpi_cfg.read().effective_drop_quic();
        next.dns_config.drop_quic_https_svcb = next.drop_quic_on_443 || dsl_drop_quic;
        self.dns_resolver.update_config(next.dns_config.clone());
        self.dns_resolver.clear_dns_wire_cache();
        {
            let mut cfg = self.router_cfg.write();
            *cfg = next;
            self.dpi_only.store(cfg.dpi_only, Ordering::Release);
        }
        if mode_changed {
            self.warp_reload_notify.notify_one();
        }
        *self.syn_tracker.lock() = SynDeadIpTracker::new();
        self.clear_dead_video_cdn_ips();
        self.proven_google_gfe_v4.lock().clear();
        self.telegram_socks5_fail_streak.store(0, Ordering::Release);
        self.telegram_warp_failover.store(false, Ordering::Release);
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
        self.tun_telemetry.direct_quic.reset();
        self.video_routes.reset(false);
        self.dns_resolver.update_config(next_dns);
    }

    /// Configures live AWG routing without tearing down `tun0`.
    pub fn configure_warp(
        &self,
        mode: TunWarpMode,
        awg_cfg: Option<AwgTunnelConfig>,
        custom_split_domains: Vec<String>,
    ) {
        let prev_mode = self.current_warp_mode();
        self.warp_mode.store(mode as u8, Ordering::Release);
        if mode.uses_direct_policy() {
            self.desired_hybrid_yt_failover.store(false, Ordering::Release);
        }
        if mode != TunWarpMode::SelectiveSplit {
            *self.yt_media_failover_latched_until.lock() = None;
            *self.yt_media_dpi_fail_state.lock() = (HashSet::new(), 0, Instant::now());
        }
        if prev_mode != mode {
            self.telegram_socks5_fail_streak.store(0, Ordering::Release);
            self.telegram_warp_failover.store(false, Ordering::Release);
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
            // FullTunnel and Disabled can both have empty split lists.
            // Invalidate in-flight DPI DNS replies on either policy edge.
            let dpi_edge = r_cfg.dpi_only && prev_mode.uses_direct_policy() != mode.uses_direct_policy();
            if dpi_edge
                || r_cfg.dns_config.warp_split_enabled != split_on
                || r_cfg.dns_config.hybrid_youtube_warp_failover != keep_failover
                || r_cfg.dns_config.custom_warp_split_domains != custom_split_domains
            {
                r_cfg.dns_config.warp_split_enabled = split_on;
                r_cfg.dns_config.hybrid_youtube_warp_failover = keep_failover;
                r_cfg.dns_config.custom_warp_split_domains = custom_split_domains;
                self.dns_resolver.update_config(r_cfg.dns_config.clone());
            }
        }
        // Serialize the snapshot and control events with AWG handle publication.
        // Always acquire warp_cfg before warp_handle, never across an await.
        let mut saved = self.warp_cfg.write();
        let prev_cfg = std::mem::replace(&mut *saved, awg_cfg);
        let reused = prev_cfg.as_ref().zip(saved.as_ref()).filter(|(prev, next)| {
            prev_mode != TunWarpMode::Disabled
                && mode != TunWarpMode::Disabled
                && prev.same_tunnel_params(next)
                && self.warp_handle.lock().is_some()
        });
        let handover = reused.is_some_and(|(prev, next)| prev.network_key != next.network_key);
        if prev_mode != mode {
            if let Some(handle) = self.warp_handle.lock().as_ref() {
                handle.telemetry.set_relay_mode(mode == TunWarpMode::SelectiveSplit);
            }
            self.video_routes.reset(true);
            // Finish both generation changes under warp_cfg before the router
            // can publish a handle. Handover advances direct_udp_gen itself.
            if !handover && !(prev_mode.uses_direct_policy() && mode.uses_direct_policy()) {
                self.reset_direct_udp();
            }
        }
        if prev_mode != TunWarpMode::FullTunnel && mode == TunWarpMode::FullTunnel {
            self.abort_smoltcp_flows.store(true, Ordering::Release);
        }
        if let Some((prev, next)) = reused {
            if handover {
                self.dispatch_warp_control(AwgControlEvent::Handover {
                    network_key: next.network_key.clone(),
                });
            } else if prev_mode != mode
                && mode == TunWarpMode::FullTunnel
                && let Some(handle) = self.warp_handle.lock().as_ref()
            {
                self.begin_mobile_dns_start(handle);
            }
            if prev.screen_on != next.screen_on {
                self.dispatch_warp_control(AwgControlEvent::ScreenState {
                    screen_on: next.screen_on,
                });
            }
            drop(saved);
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
            self.clear_dead_video_cdn_ips();
            self.warp_voip_udp_ips.lock().clear();
            self.call_udp.lock().reset();
            self.warp_gen.fetch_add(1, Ordering::Release);
            drop(saved);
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
            self.video_routes.reset(false);
        }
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
        if self.force_hybrid_youtube_warp.swap(force, Ordering::AcqRel) != force {
            self.video_routes.reset(false);
        }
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

    pub fn is_telegram_warp_failover_active(&self) -> bool {
        self.telegram_warp_failover.load(Ordering::Acquire)
    }

    pub fn record_telegram_socks5_ok(&self) {
        self.telegram_socks5_fail_streak.store(0, Ordering::Release);
        self.telegram_warp_failover.store(false, Ordering::Release);
    }

    pub fn record_telegram_socks5_failure(&self) -> bool {
        let prev = self
            .telegram_socks5_fail_streak
            .try_update(Ordering::AcqRel, Ordering::Acquire, |v| {
                Some(v.saturating_add(1))
            })
            .unwrap_or(0);
        let next = prev.saturating_add(1);
        if next >= 2
            && self.current_warp_mode() == TunWarpMode::SelectiveSplit
            && self.is_awg_connected()
        {
            return !self.telegram_warp_failover.swap(true, Ordering::AcqRel);
        }
        false
    }

    pub fn notify_warp_control(&self, ev: AwgControlEvent) {
        let mut saved = self.warp_cfg.write();
        if let Some(cfg) = saved.as_mut() {
            match &ev {
                AwgControlEvent::Handover { network_key } => cfg.network_key.clone_from(network_key),
                AwgControlEvent::ScreenState { screen_on } => cfg.screen_on = *screen_on,
                AwgControlEvent::ClockChanged => {}
            }
        }
        self.dispatch_warp_control(ev);
    }

    // Caller holds warp_cfg.write() and has already updated the saved state.
    fn dispatch_warp_control(&self, ev: AwgControlEvent) {
        if matches!(ev, AwgControlEvent::Handover { .. }) {
            self.reset_direct_udp();
            self.warp_voip_udp_ips.lock().clear();
            self.telegram_socks5_fail_streak.store(0, Ordering::Release);
            self.telegram_warp_failover.store(false, Ordering::Release);
        }
        if let Some(ref handle) = *self.warp_handle.lock() {
            if matches!(ev, AwgControlEvent::Handover { .. })
                && self.current_warp_mode() == TunWarpMode::FullTunnel
            {
                self.dns_window.begin(
                    dns_window::Epoch::capture(self),
                    Instant::now(),
                    handle.telemetry.handshakes_ok.load(Ordering::Acquire),
                );
            }
            handle.notify_control(ev);
        }
    }

    pub fn reset_direct_udp(&self) {
        // A live AWG handover keeps established streams, but never carries trial evidence.
        self.video_routes.reset(false);
        self.tun_telemetry.direct_quic.reset();
        self.call_udp.lock().reset();
        self.direct_udp_gen.fetch_add(1, Ordering::Release);
        self.warp_reload_notify.notify_one();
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
        if !self.custom_cascade_active.load(Ordering::Acquire) || !unchanged {
            self.tun_telemetry.direct_quic.reset();
        }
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
        self.tun_telemetry.direct_quic.reset();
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

    // Called under warp_cfg and warp_handle. The worker may complete its first
    // handshake before publication, so never wait for a second one on startup.
    fn begin_mobile_dns_start(&self, handle: &AwgTunnelHandle) -> bool {
        if handle.telemetry.handshakes_ok.load(Ordering::Acquire) == 0
            && handle
                .telemetry
                .sample_snapshot()
                .network
                .starts_with("cell_")
        {
            self.dns_window
                .begin(dns_window::Epoch::capture(self), Instant::now(), 0);
            return true;
        }
        false
    }

    fn start_configured_warp_tunnel(&self, inbound: mpsc::Sender<Vec<u8>>, wakeup: Arc<Notify>) {
        // Until publication, handover either precedes this snapshot or reaches the new handle.
        let saved = self.warp_cfg.read();
        if self.current_warp_mode() != TunWarpMode::Disabled
            && let Some(cfg) = saved.as_ref()
        {
            let handle = spawn_awg_tunnel_with_writes(
                cfg.clone(),
                Arc::clone(&self.warp_degrad_cache),
                inbound,
                wakeup,
                Arc::clone(&self.warp_write_watch),
            );
            let mut active = self.warp_handle.lock();
            let mode = self.current_warp_mode();
            handle.telemetry.set_relay_mode(mode == TunWarpMode::SelectiveSplit);
            let mobile_start = mode == TunWarpMode::FullTunnel
                && self.begin_mobile_dns_start(&handle);
            *active = Some(handle);
            self.published_warp_gen.store(self.warp_gen.load(Ordering::Acquire), Ordering::Release);
            drop(active);
            drop(saved);
            if mobile_start {
                emit_log(0, "vela-tun: dns_window start=mobile");
            }
        }
    }

    pub fn stop_warp_tunnel(&self) {
        self.call_udp.lock().reset();
        self.video_routes.reset(true);
        if let Some(prev) = self.warp_handle.lock().take() {
            self.published_warp_gen.store(u64::MAX, Ordering::Release);
            // Restarting the TUN can replace the handle without a config change.
            self.dns_window.clear();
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
    let mut flows = LocalTcpFlows::default();
    let udp_nat = Arc::new(Mutex::new(HashMap::with_capacity(32)));
    let mut udp_generation = ctx.direct_udp_gen.load(Ordering::Acquire);
    let dns_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_DNS_TASKS));
    let flow_wakeup = Arc::new(Notify::new());
    let (awg_in_tx, mut awg_in_rx) = mpsc::channel::<Vec<u8>>(2048);
    let mut full_warp_dns_nat: HashMap<u16, FullWarpDnsNatEntry> = HashMap::with_capacity(64);
    let mut pending_dns = dns_window::Pending::default();
    let mut observed_warp_gen = u64::MAX;
    let mut tun_client_v4 = Ipv4Addr::new(10, 10, 10, 1);
    let mut tun_client_v6 = Ipv6Addr::new(0xfd00, 0x7665, 0x6c61, 0, 0, 0, 0, 1);

    ctx.tun_telemetry.running.store(true, Ordering::Release);

    'router: loop {
        sync_udp_relays(&ctx, &udp_nat, &mut udp_generation).await;
        // 0. Sync live WARP/AWG tunnel session when `configure_warp()` bumps `warp_gen`
        let cur_warp_gen = ctx.warp_gen.load(Ordering::Acquire);
        if observed_warp_gen != cur_warp_gen {
            observed_warp_gen = cur_warp_gen;
            ctx.stop_warp_tunnel();
            ctx.start_configured_warp_tunnel(awg_in_tx.clone(), Arc::clone(&flow_wakeup));
        }
        pending_dns.poll(&ctx, &mut full_warp_dns_nat, &tun_out_tx);

        if ctx.abort_smoltcp_flows.swap(false, Ordering::AcqRel) {
            for (&handle, flow) in flows.bridges.iter_mut() {
                flow.up_tx = None;
                flow.upstream_lifetime = None;
                sockets.get_mut::<SmolTcpSocket>(handle).abort();
            }
        }

        // 1. Poll smoltcp state machine and service all active TCP flow bridges
        let now = smol_now();
        let _ = iface.poll(now, &mut phy, &mut sockets);

        let aborted_handles =
            service_active_tcp_flows(&mut sockets, &mut flows, &ctx, &flow_wakeup, &dns_sem);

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
                flows.remove(h);
                sockets.remove(h);
            }
        }

        // 2. Flush outbound L3 packets produced by smoltcp back to tun0
        while let Some(out_pkt) = phy.tx_queue.pop_front() {
            ctx.tun_telemetry
                .tun_tx_packets
                .fetch_add(1, Ordering::Relaxed);
            if !send_tun_packet_until_shutdown(&tun_out_tx, out_pkt, &mut shutdown_rx).await {
                break 'router;
            }
        }

        // 3. Keep every live TCP and DNS deadline. Direct UDP relays own their
        // own expiry timers and reset_direct_udp wakes this loop on handover.
        let poll_delay = dpi_idle::router_delay(
            &ctx,
            iface.poll_delay(smol_now(), &sockets).map(|d| Duration::from_micros(d.total_micros())),
            flows.bridges.is_empty() && phy.rx_queue.is_empty() && pending_dns.is_empty(),
        );

        // 4. Await next inbound TUN packet, WARP L3 reply, upstream data wakeup, reload, smoltcp timer, or shutdown
        tokio::select! {
            biased;
            () = wait_for_tun_shutdown(&mut shutdown_rx) => break,
            () = tun_out_tx.closed() => break,
            () = ctx.warp_reload_notify.notified() => {}
            Some(mut warp_rx_pkt) = awg_in_rx.recv() => {
                for batch_idx in 0..64 {
                    let pkt_opt = if batch_idx == 0 {
                        Some(std::mem::take(&mut warp_rx_pkt))
                    } else {
                        awg_in_rx.try_recv().ok()
                    };
                    let Some(mut cur_warp_pkt) = pkt_opt else { break; };
                    if ctx.warp_dns_tcp.take_reply(&mut cur_warp_pkt, observed_warp_gen) {
                        continue;
                    }
                    if ctx.hybrid_tcp.take_reply(&mut cur_warp_pkt, observed_warp_gen) {
                        continue;
                    }
                    if l3_nat::translate_inbound_from_warp(
                        &mut cur_warp_pkt,
                        tun_client_v4,
                        tun_client_v6,
                        &ctx.tun_telemetry.warp_mss_clamped,
                    ) {
                        if let Some(udp) = parse_l3_udp(&cur_warp_pkt)
                            && udp.src_port == 53
                            && let Some(entry) = full_warp_dns_nat.get(&udp.dst_port)
                            && udp.src_ip == IpAddr::V4(entry.target_dns_v4)
                        {
                            if !entry.epoch.current(&ctx)
                                || entry.ts.elapsed() >= Duration::from_secs(15)
                                || !entry.question.matches_reply(udp.payload)
                            {
                                continue;
                            }
                            let nat_port = udp.dst_port;
                            if let Some(generation) = entry.cache_generation {
                                ctx.dns_resolver.record_full_tunnel_reply(udp.payload, generation);
                            }
                            if let Some(rebuilt) = build_l3_udp_packet(
                                entry.server_ip,
                                53,
                                entry.client_ip,
                                entry.client_port,
                                udp.payload,
                            ) {
                                cur_warp_pkt = rebuilt;
                            } else if let IpAddr::V4(orig_dst_v4) = entry.server_ip {
                                l3_nat::rewrite_ipv4_src(&mut cur_warp_pkt, orig_dst_v4);
                            }
                            full_warp_dns_nat.remove(&nat_port);
                        }
                        ctx.tun_telemetry
                            .tun_tx_packets
                            .fetch_add(1, Ordering::Relaxed);
                        if let Some(udp) = parse_l3_udp(&cur_warp_pkt)
                            && udp.src_port != 53
                        {
                            ctx.call_udp.lock().received(ctx.current_warp_mode().as_str(), &udp, Instant::now());
                        }
                        if !send_tun_packet_until_shutdown(&tun_out_tx, cur_warp_pkt, &mut shutdown_rx).await {
                            break 'router;
                        }
                    }
                }
            }
            maybe_pkt = tun_in_rx.recv() => {
                let Some(mut pkt) = maybe_pkt else {
                    break;
                };
                for batch_idx in 0..TUN_INPUT_BATCH {
                    let next_pkt = if batch_idx == 0 {
                        Some(std::mem::take(&mut pkt))
                    } else {
                        tun_in_rx.try_recv().ok()
                    };
                    let Some(cur_pkt) = next_pkt else { break; };
                    sync_udp_relays(&ctx, &udp_nat, &mut udp_generation).await;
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
                        &mut pending_dns,
                        &ctx,
                        &dns_sem,
                        &tun_out_tx,
                    );
                }
            }
            () = flow_wakeup.notified() => {}
            () = async {
                if let Some(delay) = poll_delay {
                    tokio::time::sleep(delay).await;
                }
            }, if poll_delay.is_some() => {}
        }
    }

    drop(flows);
    close_udp_relays(&udp_nat).await;
    ctx.stop_warp_tunnel();
    ctx.tun_telemetry.running.store(false, Ordering::Release);
}

async fn wait_for_tun_shutdown(shutdown: &mut watch::Receiver<bool>) {
    let _ = shutdown.wait_for(|requested| *requested).await;
}

async fn send_tun_packet_until_shutdown(
    output: &mpsc::Sender<Vec<u8>>,
    packet: Vec<u8>,
    shutdown: &mut watch::Receiver<bool>,
) -> bool {
    let packet = match output.try_send(packet) {
        Ok(()) => return true,
        Err(mpsc::error::TrySendError::Closed(_)) => return false,
        Err(mpsc::error::TrySendError::Full(packet)) => packet,
    };
    tokio::select! {
        biased;
        () = wait_for_tun_shutdown(shutdown) => false,
        result = output.send(packet) => result.is_ok(),
    }
}

struct UdpNatEntry {
    tx: mpsc::Sender<Vec<u8>>,
    last_active: Instant,
    token: u64,
    discord_ssrc: Option<[u8; 4]>,
    task: Option<JoinHandle<()>>,
}

impl Drop for UdpNatEntry {
    fn drop(&mut self) {
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

type UdpNatMap = Mutex<HashMap<(IpAddr, u16, IpAddr, u16), UdpNatEntry>>;

fn discord_discovery_ssrc(payload: &[u8]) -> Option<[u8; 4]> {
    // Outbound discovery has a nonzero SSRC and empty address and port fields.
    if !l3_nat::is_discord_voice_ip_discovery(payload) || payload[8..].iter().any(|&b| b != 0) {
        return None;
    }
    let ssrc = payload[4..8].try_into().ok()?;
    (ssrc != [0; 4]).then_some(ssrc)
}

fn is_direct_discord_voice(udp: &crate::l3_udp::ParsedL3Udp<'_>, nat: &UdpNatMap) -> bool {
    let data = udp.payload;
    if discord_discovery_ssrc(data).is_some() {
        return true;
    }
    // Discord Opus RTP (PT 120), with or without the extension bit. Never
    // grant a host-wide exception or carry the SSRC across relay teardown.
    if data.len() <= 12 || !matches!(data[0], 0x80 | 0x90) || data[1] & 0x7f != 120 {
        return false;
    }
    nat.lock()
        .get(&(udp.src_ip, udp.src_port, udp.dst_ip, udp.dst_port))
        .and_then(|entry| entry.discord_ssrc)
        .is_some_and(|ssrc| ssrc == data[8..12])
}

async fn close_udp_relays(udp_nat: &UdpNatMap) -> usize {
    let tasks: Vec<_> = udp_nat.lock().drain().filter_map(|(_, mut entry)| entry.task.take()).collect();
    let count = tasks.len();
    for task in &tasks {
        task.abort();
    }
    for task in tasks {
        let _ = task.await;
    }
    count
}

async fn sync_udp_relays(ctx: &TunSharedContext, udp_nat: &UdpNatMap, current: &mut u64) {
    let next = ctx.direct_udp_gen.load(Ordering::Acquire);
    if next != *current {
        let closed = close_udp_relays(udp_nat).await;
        *current = next;
        emit_log(0, &format!("vela-tun: udp_relay_reset generation={next} closed={closed}"));
    }
}

static UDP_NAT_TOKEN_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Copy)]
struct UdpDecoyPolicy {
    copies: u8,
    randomize_cid: bool,
    custom: bool,
}

impl UdpDecoyPolicy {
    fn matches_initial(self, packet: &[u8]) -> bool {
        if !vela_proto::is_quic_initial_packet(packet) {
            return false;
        }
        if !self.custom {
            return true;
        }
        let version = u32::from_be_bytes([packet[1], packet[2], packet[3], packet[4]]);
        let packet_type = packet[0] & 0x30;
        let cid_len = usize::from(packet[5]);
        (1..=20).contains(&cid_len)
            && ((version == vela_proto::QUIC_V1_VERSION && packet_type == 0)
                || (version == vela_proto::QUIC_V2_VERSION && packet_type == 0x10))
    }
}

fn udp_decoy_policy(
    groups: &[DpiStrategyGenome],
    dst_port: u16,
    is_telegram: bool,
    drop_quic: bool,
) -> Option<UdpDecoyPolicy> {
    if drop_quic || dst_port != 443 || is_telegram {
        return None;
    }
    if let Some(plan) = vela_dpi::strategy_dsl::select_udp_decoy_group(
        groups.iter().filter_map(|group| group.custom_plan.as_deref()),
    ) {
        return Some(UdpDecoyPolicy {
            copies: plan.udp_fake_count.clamp(1, 16),
            randomize_cid: plan.quic_rand,
            custom: true,
        });
    }
    groups.first().filter(|group| group.quic_v2_upgrade).map(|_| UdpDecoyPolicy {
        copies: 1,
        randomize_cid: false,
        custom: false,
    })
}

async fn send_udp_decoys(
    sock: &tokio::net::UdpSocket,
    decoy: &mut [u8],
    policy: UdpDecoyPolicy,
) -> u8 {
    if !policy.custom {
        return u8::from(sock.send(decoy).await.is_ok());
    }
    if !matches!(
        tokio::time::timeout(Duration::from_millis(5), sock.writable()).await,
        Ok(Ok(()))
    ) {
        return 0;
    }
    let random = policy.randomize_cid.then(RandomState::new);
    let cid_end = 6 + usize::from(decoy[5]).min(decoy.len() - 6);
    let mut sent = 0;
    for copy in 0..policy.copies {
        if let Some(random) = &random {
            for (index, block) in decoy[6..cid_end].chunks_mut(8).enumerate() {
                let bytes = random.hash_one((copy, index)).to_ne_bytes();
                block.copy_from_slice(&bytes[..block.len()]);
            }
        }
        if sock.try_send(decoy).is_err() {
            break;
        }
        sent += 1;
    }
    sent
}

fn is_youtube_control_host(sni: &str) -> bool {
    let lower = sni.trim().trim_end_matches('.').to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "www.youtube.com"
            | "m.youtube.com"
            | "youtube.com"
            | "music.youtube.com"
            | "youtubei.googleapis.com"
            | "youtu.be"
    )
}

fn is_hybrid_auto_learn_excluded_host(sni: &str) -> bool {
    let lower = sni.trim().trim_end_matches('.').to_ascii_lowercase();
    vela_dns::is_russian_domestic_direct_domain(&lower)
        || vela_dns::is_youtube_ecosystem_domain(&lower)
        // AWG can become ready while a direct connection is in flight.
        // Keep the Telegram web exception stream-only even in that case.
        || lower == "telegram.org"
        || lower == "pipe.aria.microsoft.com"
        || lower == "events.data.microsoft.com"
        || lower == "settings-win.data.microsoft.com"
        || lower == "mi.com"
        || lower.ends_with(".mi.com")
        || lower == "xiaomi.com"
        || lower.ends_with(".xiaomi.com")
        || lower == "miui.com"
        || lower.ends_with(".miui.com")
}

fn synthesize_servfail_wire(query: &[u8]) -> Option<Vec<u8>> {
    if query.len() < 12 {
        return None;
    }
    let parsed = vela_dns::parse_dns_query(query);
    let mut resp = query[..parsed.as_ref().map_or(12, |q| q.question_end)].to_vec();
    resp[2] = (resp[2] & 0x01) | 0x80; // QR=1, preserve RD
    resp[3] = 0x82; // RA=1, RCODE=2 (SERVFAIL)
    resp[4..12].fill(0);
    if parsed.is_some() {
        resp[5] = 1;
    }
    Some(resp)
}

struct FullWarpDnsNatEntry {
    epoch: dns_window::Epoch,
    client_ip: IpAddr,
    client_port: u16,
    server_ip: IpAddr,
    target_dns_v4: Ipv4Addr,
    question: vela_dns::ParsedDnsQuery,
    cache_generation: Option<u64>,
    ts: Instant,
}

fn allocate_full_warp_dns_nat_port(
    full_warp_dns_nat: &HashMap<u16, FullWarpDnsNatEntry>,
    preferred: u16,
) -> u16 {
    let now = Instant::now();
    if preferred != 0
        && full_warp_dns_nat
            .get(&preferred)
            .is_none_or(|e| now.duration_since(e.ts) >= Duration::from_secs(15))
    {
        return preferred;
    }
    let start = 40_000u16.wrapping_add(preferred % 20_000);
    for offset in 0..20_000u16 {
        let cand = 40_000 + ((start.wrapping_sub(40_000).wrapping_add(offset)) % 20_000);
        if full_warp_dns_nat
            .get(&cand)
            .is_none_or(|e| now.duration_since(e.ts) >= Duration::from_secs(15))
        {
            return cand;
        }
    }
    preferred.max(1024)
}

#[allow(clippy::too_many_arguments)]
fn handle_inbound_l3_packet(
    mut pkt: Vec<u8>,
    phy: &mut QueuePhyDevice,
    iface: &mut Interface,
    smol_now: &dyn Fn() -> SmolInstant,
    sockets: &mut SocketSet<'static>,
    flows: &mut LocalTcpFlows,
    udp_nat: &Arc<UdpNatMap>,
    full_warp_dns_nat: &mut HashMap<u16, FullWarpDnsNatEntry>,
    pending_dns: &mut dns_window::Pending,
    ctx: &Arc<TunSharedContext>,
    dns_sem: &Arc<Semaphore>,
    tun_out_tx: &mpsc::Sender<Vec<u8>>,
) {
    let warp_mode = ctx.current_warp_mode();
    if warp_mode == TunWarpMode::SelectiveSplit {
        ctx.sync_dns_for_warp_state();
    }

    // A. Fast-path L3 UDP :53 Smart-DNS interception.
    // In Full WARP AWG mode standard DNS waits through a live handover and exits inside WARP
    // with reverse NAT back to 192.0.2.3:53 so DNS Checker sees zero ISP resolver leakage.
    if let Some((client_ip, client_port, server_ip, query_bytes)) = parse_l3_udp(&pkt)
        .filter(|u| u.dst_port == 53)
        .map(|u| (u.src_ip, u.src_port, u.dst_ip, u.payload.to_vec()))
    {
        if warp_mode == TunWarpMode::FullTunnel {
            let epoch = dns_window::Epoch::capture(ctx);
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
                vela_dns::FullTunnelDnsDecision::ForwardViaWarp { question, cache_generation } => {
                    pending_dns.submit(
                        dns_window::Request {
                            epoch, client_ip, client_port, server_ip, query_bytes,
                            question, cache_generation,
                        },
                        ctx, full_warp_dns_nat, tun_out_tx,
                    );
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
                    ctx_clone.resolve_local_dns(&query_bytes, false).await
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
    if !warp_mode.uses_direct_policy()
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
    let suppress_v6 = ctx.router_cfg.read().dns_config.suppress_aaaa_and_https_svcb;
    let full_tunnel_ipv6_unsupported = warp_mode == TunWarpMode::FullTunnel
        && is_ipv6_pkt
        && (warp_addrs.is_none_or(|(_, w6)| w6.is_none()) || suppress_v6);
    let selective_ipv6_unsupported = warp_mode == TunWarpMode::SelectiveSplit
        && is_ipv6_pkt
        && warp_addrs.is_none_or(|(_, w6)| w6.is_none());
    let is_bypass_ip = l3_nat::extract_dst_ipv4(&pkt)
        .is_some_and(|d4| ctx.dns_resolver.bypass_domain_ips.contains(d4));
    let warp_route_reason = match warp_mode {
        TunWarpMode::TelegramWeb if warp_addrs.is_some() && flows.telegram_web_target(&pkt, ctx) => {
            Some("telegram_web_https")
        }
        TunWarpMode::FullTunnel => (!is_bypass_ip
            && !full_tunnel_ipv6_unsupported
            && !l3_nat::is_disallowed_warp_dst(&pkt))
        .then_some("full_awg_mode"),
        TunWarpMode::SelectiveSplit
            if !is_bypass_ip
                && !selective_ipv6_unsupported
                && !ctx.is_warp_udp_blocked()
                && !l3_nat::is_disallowed_warp_dst(&pkt) =>
        {
            let ipv4_reason = l3_nat::extract_dst_ipv4(&pkt).and_then(|d4| {
                if !is_telegram_dc_ip(IpAddr::V4(d4))
                    && ctx.dns_resolver.warp_split_ips.contains_for_flow(
                        d4, parse_l3_tcp_initial_syn(&pkt).is_some_and(|syn| syn.dst_port == 443),
                    )
                {
                    Some("split_domain_ip")
                } else if ctx.is_awg_connected()
                    && ctx.is_telegram_warp_failover_active()
                    && is_telegram_dc_ip(IpAddr::V4(d4))
                {
                    Some("telegram_socks5_failover")
                } else {
                    None
                }
            });
            if ipv4_reason == Some("split_domain_ip") && flows.owns(&pkt) {
                None
            } else if ipv4_reason.is_some() {
                ipv4_reason
            } else if (!suppress_v6 || !is_ipv6_pkt)
                && ctx.video_trial_packet(&pkt, |key| flows.tuples.contains(&key))
            {
                Some("video_eof_trial")
            } else if ctx.is_awg_connected()
                && crate::l3_udp::extract_l3_tcp_dst_port(&pkt) == Some(853)
            {
                Some("dns_over_tls")
            } else if l3_nat::is_static_warp_split_l3_packet(&pkt) {
                Some("static_realtime_udp")
            } else if parse_l3_udp(&pkt)
                .is_some_and(|udp| udp.dst_port != 53 && ctx.is_warp_voip_udp_ip(udp.dst_ip))
            {
                Some("learned_voip_peer")
            } else {
                None
            }
        }
        _ => None,
    };

    // Require a selected WARP route and a matching UDP tuple, never just a shared relay IP.
    let udp = parse_l3_udp(&pkt);
    let call = udp.as_ref().filter(|_| warp_route_reason.is_some())
        .and_then(|u| ctx.call_udp.lock().outgoing(u, Instant::now()));
    let drop_quic =
        ctx.router_cfg.read().drop_quic_on_443 || ctx.dpi_cfg.read().effective_drop_quic();
    if let Some(udp) = udp.as_ref()
        && udp.dst_port == 443
        && drop_quic
        && !is_telegram_dc_ip(udp.dst_ip)
        && !udp.payload.is_empty()
        && call.is_none()
        && !(ctx.is_dpi_only() && is_direct_discord_voice(udp, udp_nat))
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

    if let Some(reason) = warp_route_reason {
        let flow = route_log::WarpFlow::from_packet(&pkt);
        let trial_syn = (reason == "video_eof_trial").then(|| parse_l3_tcp_initial_syn(&pkt)).flatten();
        let queued = warp_addrs.is_some_and(|(w4, w6)| {
            if !l3_nat::translate_outbound_for_warp(
                &mut pkt, w4, w6, &ctx.tun_telemetry.warp_mss_clamped,
            ) {
                return false;
            }
            ctx.hybrid_tcp.on_native_syn(&pkt);
            let relay = flow.and_then(|f| f.selective_relay(reason));
            ctx.warp_handle.lock().as_ref().is_some_and(|handle| {
                let live_mode = ctx.current_warp_mode();
                if (live_mode == TunWarpMode::TelegramWeb) != (warp_mode == TunWarpMode::TelegramWeb) {
                    return false;
                }
                let current = relay.filter(|_| live_mode == TunWarpMode::SelectiveSplit);
                handle.try_send_routed(pkt, current)
            })
        });
        if queued {
            ctx.tun_telemetry
                .warp_routed_packets
                .fetch_add(1, Ordering::Relaxed);
        }
        if let Some(candidate) = call {
            ctx.call_udp.lock().sent(warp_mode.as_str(), candidate, queued, Instant::now());
        }
        if let Some(flow) = flow {
            if flow.queued_telegram_udp(queued) {
                ctx.tun_telemetry.telegram_warp_udp.fetch_add(1, Ordering::Relaxed);
            }
            ctx.warp_route_log.record(flow, reason, queued);
        }
        if let Some(key) = trial_syn {
            ctx.video_routes.syn_result(key, queued);
        }
        return;
    }

    // C. Non-WARP UDP (QUIC v2 decoy or relay other external UDP cleanly)
    if let Some(udp) = parse_l3_udp(&pkt) {
        if full_tunnel_ipv6_unsupported {
            if let Some(icmp) = crate::l3_udp::build_l3_icmp_port_unreachable(&pkt)
                && tun_out_tx.try_send(icmp).is_ok()
            {
                ctx.tun_telemetry
                    .tun_tx_packets
                    .fetch_add(1, Ordering::Relaxed);
            }
            return;
        }
        let decoy_policy = if udp.dst_port == 443 && !drop_quic {
            udp_decoy_policy(&ctx.dpi_cfg.read().groups, udp.dst_port, is_telegram_dc_ip(udp.dst_ip), false)
        } else {
            None
        };
        if !l3_nat::is_disallowed_warp_dst(&pkt)
            && !(udp.dst_ip.is_ipv6() && ctx.router_cfg.read().dns_config.suppress_aaaa_and_https_svcb)
        {
            if !is_bypass_ip && !drop_quic
                && direct_quic::try_tcp_hint(ctx, &udp, &pkt, udp_nat, tun_out_tx)
            {
                return;
            }
            relay_non_warp_udp(
                udp.src_ip,
                udp.src_port,
                udp.dst_ip,
                udp.dst_port,
                udp.payload.to_vec(),
                decoy_policy,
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
        && flows.bridges.len() < MAX_ACTIVE_TUN_TCP_SOCKETS
    {
        // Drop Android Private DNS DoT :853 probes ONLY to virtual TUN DNS (`mirrly-warp` §5.1);
        // external :853 DoT providers (e.g. Strict Private DNS) flow normally so internet never drops.
        if syn.dst_port == 853
            && (syn.dst_ip == IpAddr::V4(vela_dns::VIRTUAL_TUN_DNS_V4)
                || syn.dst_ip == IpAddr::V6(vela_dns::VIRTUAL_TUN_DNS_V6))
        {
            return;
        }
        // Reject external IPv6 TCP SYN immediately when IPv6 is disabled or FullTunnel has no IPv6
        // so apps fall back to IPv4 in 0 ms instead of blackholing.
        if syn.dst_ip.is_ipv6()
            && (suppress_v6 || full_tunnel_ipv6_unsupported)
            && !is_virtual_tcp_dns(SocketAddr::new(syn.dst_ip, syn.dst_port))
        {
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
        let matches_existing = flows.bridges.keys().any(|&h| {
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
                flows.insert(handle, ActiveFlowBridge::new(syn));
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
    decoy_policy: Option<UdpDecoyPolicy>,
    udp_nat: &Arc<UdpNatMap>,
    ctx: &Arc<TunSharedContext>,
    tun_out_tx: &mpsc::Sender<Vec<u8>>,
) {
    let key = (src_ip, src_port, dst_ip, dst_port);
    let discord_ssrc = discord_discovery_ssrc(&payload)
        .filter(|_| ctx.is_dpi_only() && !is_telegram_dc_ip(dst_ip));
    let now = Instant::now();
    {
        let mut map = udp_nat.lock();
        if let Some(entry) = map.get_mut(&key) {
            entry.last_active = now;
            if entry.tx.try_send(payload).is_ok() && discord_ssrc.is_some() {
                entry.discord_ssrc = discord_ssrc;
            }
            return;
        }
        if map.len() >= MAX_UDP_NAT_FLOWS {
            map.retain(|_, v| now.duration_since(v.last_active).as_secs() < UDP_NAT_IDLE_SECS);
            if map.len() >= MAX_UDP_NAT_FLOWS {
                return;
            }
        }
        // A socket can already exist when voice discovery arrives. In direct DPI
        // allow a full router batch before the relay gets its next scheduler turn.
        let depth = if ctx.is_dpi_only() && !is_telegram_dc_ip(dst_ip) { TUN_INPUT_BATCH } else { 32 };
        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(depth);
        let my_token = UDP_NAT_TOKEN_SEQ.fetch_add(1, Ordering::Relaxed);
        let mut watch = direct_quic::Watch::new(
            &ctx.tun_telemetry.direct_quic, dst_ip, dst_port, my_token, &payload,
        );
        let _ = tx.try_send(payload);
        let nat_ref = Arc::downgrade(udp_nat);
        let out_tx = tun_out_tx.clone();
        let tun_telem = Arc::clone(&ctx.tun_telemetry);
        let task = tokio::spawn(async move {
            let remove_if_current = || {
                if let Some(map) = nat_ref.upgrade() {
                    let mut g = map.lock();
                    if g.get(&key).is_some_and(|e| e.token == my_token)
                        && let Some(mut entry) = g.remove(&key)
                    {
                        // The worker is already exiting. Drop its handle without cancelling itself.
                        drop(entry.task.take());
                    }
                }
            };
            let bind_ip = match dst_ip {
                IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            };
            let Ok(std_sock) = std::net::UdpSocket::bind(SocketAddr::new(bind_ip, 0)) else {
                remove_if_current();
                return;
            };
            #[cfg(unix)]
            {
                use std::os::fd::AsRawFd;
                if !vela_dpi::protect_fd_if_needed(std_sock.as_raw_fd()) {
                    remove_if_current();
                    return;
                }
            }
            if std_sock.connect(SocketAddr::new(dst_ip, dst_port)).is_err()
                || std_sock.set_nonblocking(true).is_err()
            {
                remove_if_current();
                return;
            }
            let Ok(sock) = tokio::net::UdpSocket::from_std(std_sock) else {
                remove_if_current();
                return;
            };
            let mut rbuf = [0u8; 2048];
            let idle = Duration::from_secs(UDP_NAT_IDLE_SECS);
            let mut decoy_pending = decoy_policy;
            let mut first_send = true;
            loop {
                let deadline = watch.as_ref().and_then(|w| w.deadline);
                tokio::select! {
                    biased;
                    () = async {
                        if let Some(at) = deadline {
                            tokio::time::sleep_until(at).await;
                        }
                    }, if deadline.is_some() => {
                        if let Some(w) = watch.as_mut() {
                            w.timeout(&tun_telem.direct_quic);
                        }
                    }
                    out_opt = rx.recv() => {
                        let Some(data) = out_opt else { break; };
                        if let Some(policy) = decoy_pending && policy.matches_initial(&data) {
                            decoy_pending = None;
                            let seed = (src_port as u64)
                                .wrapping_mul(0x9E37_79B9_7F4A_7C15)
                                ^ (dst_port as u64)
                                ^ tun_now_ms();
                            if let Some(mut decoy) = vela_proto::build_quic_v2_decoy(&data, seed) {
                                #[cfg(unix)]
                                let sent = unsafe {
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
                                    let sent = send_udp_decoys(&sock, &mut decoy, policy).await;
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
                                    sent
                                };
                                #[cfg(not(unix))]
                                let sent = send_udp_decoys(&sock, &mut decoy, policy).await;
                                if policy.custom {
                                    emit_log(0, &format!(
                                        "vela-tun: udp_decoy sent={sent}/{} random_cid={}",
                                        policy.copies, policy.randomize_cid
                                    ));
                                }
                                tokio::time::sleep(Duration::from_millis(2)).await;
                            }
                        }
                        if sock.send(&data).await.is_err() {
                            break;
                        }
                        if first_send {
                            first_send = false;
                            if let Some(w) = watch.as_mut() {
                                w.sent(&tun_telem.direct_quic);
                            }
                        } else if let Some(w) = watch.as_mut() {
                            w.after_negotiation(&data);
                        }
                    }
                    recv_res = tokio::time::timeout(idle, sock.recv(&mut rbuf)) => {
                        match recv_res {
                            Ok(Ok(n)) => {
                                if let Some(map) = nat_ref.upgrade() {
                                    let mut g = map.lock();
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
                                    if watch.as_mut().is_some_and(|w| {
                                        w.received(&tun_telem.direct_quic, &rbuf[..n])
                                    }) {
                                        watch = None;
                                    }
                                }
                            }
                            _ => break,
                        }
                    }
                }
            }
            remove_if_current();
        });
        map.insert(key, UdpNatEntry {
            tx, last_active: now, token: my_token, discord_ssrc, task: Some(task),
        });
    }
}

fn service_active_tcp_flows(
    sockets: &mut SocketSet<'static>,
    flows: &mut LocalTcpFlows,
    ctx: &Arc<TunSharedContext>,
    flow_wakeup: &Arc<Notify>,
    dns_sem: &Arc<Semaphore>,
) -> Vec<SocketHandle> {
    let mut finished_handles = Vec::new();
    let mut aborted_handles = Vec::new();
    let now_tick = Instant::now();

    for (&handle, flow) in flows.bridges.iter_mut() {
        let sock = sockets.get_mut::<SmolTcpSocket>(handle);
        if sock.state() == SmolTcpState::Closed {
            if sock.remote_endpoint().is_some() {
                aborted_handles.push(handle);
            } else {
                flow.finish_upstream();
                finished_handles.push(handle);
            }
            continue;
        }

        // Spawn upstream task as soon as client handshake enters Established / SynReceived-with-data
        if flow.upstream_lifetime.is_none()
            && !matches!(sock.state(), SmolTcpState::Listen | SmolTcpState::SynReceived | SmolTcpState::Closed)
        {
            flow.last_activity = now_tick;
            flow.spawn_upstream(ctx, flow_wakeup, dns_sem);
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
        if !sock.may_recv() && flow.upstream_lifetime.is_some() && !sock.can_recv() {
            flow.up_tx = None;
        }

        // Always notice upstream closure even when smoltcp send buffer is full.
        if flow.upstream_lifetime.is_some() && flow.down_rx.is_closed() && flow.down_rx.is_empty() {
            flow.upstream_eof = true;
        }

        // 2. Push upstream -> client bytes into smoltcp send buffer
        let mut accepted = 0;
        if sock.can_send() {
            loop {
                if let Some((ref chunk, ref mut offset)) = flow.pending_down_chunk {
                    if *offset < chunk.len() {
                        match sock.send_slice(&chunk[*offset..]) {
                            Ok(written) if written > 0 => {
                                accepted += written;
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

        // Sample only live sockets, before any abort can discard unacknowledged bytes.
        if let Some(delivery) = &flow.delivery {
            if matches!(sock.state(), SmolTcpState::CloseWait | SmolTcpState::LastAck
                | SmolTcpState::Closing | SmolTcpState::TimeWait)
            {
                delivery.note_fin(now_tick);
            }
            if delivery.observe(accepted, sock.send_queue(), now_tick)
                && flow.upstream_eof && ctx.is_dpi_only()
            {
                // The video source may close before Android drains the last
                // payload. Only new ACK progress refreshes the idle deadline.
                flow.last_activity = now_tick;
            }
        }

        // A terminal reset must reach the client even if it stopped reading during a seek.
        // Only orderly EOF requires the pending chunk and the channel to drain first.
        let reset = flow.down_rx.is_closed() && flow.abort_on_eof.load(Ordering::Acquire);
        let drained = flow.upstream_eof && flow.pending_down_chunk.is_none();
        let mut aborted_dead_flow = false;
        if reset || drained {
            if reset {
                if flow.pending_down_chunk.is_some() || !flow.down_rx.is_empty() || sock.send_queue() > 0 {
                    emit_log(0, &format!(
                        "vela-tun: tcp_reset_backpressure queued={} partial={} send_queue_bytes={}",
                        flow.down_rx.len(), flow.pending_down_chunk.is_some(), sock.send_queue(),
                    ));
                }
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
                flow.finish_upstream();
                finished_handles.push(handle);
            } else if st == SmolTcpState::Closed {
                aborted_handles.push(handle);
            }
        }
    }

    for h in finished_handles {
        flows.remove(h);
        sockets.remove(h);
    }
    aborted_handles
}

fn is_virtual_tcp_dns(dst: SocketAddr) -> bool {
    dst.port() == 53
        && (dst.ip() == IpAddr::V4(vela_dns::VIRTUAL_TUN_DNS_V4)
            || dst.ip() == IpAddr::V6(vela_dns::VIRTUAL_TUN_DNS_V6))
}

async fn resolve_virtual_tcp_dns(
    ctx: &TunSharedContext,
    query: &[u8],
    dns_limit: &Semaphore,
) -> Option<Vec<u8>> {
    if ctx.current_warp_mode() == TunWarpMode::FullTunnel {
        match ctx.dns_resolver.classify_full_tunnel_dns(query) {
            vela_dns::FullTunnelDnsDecision::Synthesize(answer) => return Some(answer),
            vela_dns::FullTunnelDnsDecision::ForwardViaWarp { .. } => {
                // Do not store TCP answers in the UDP cache: they can exceed its datagram limit.
                return ctx.warp_dns_tcp.query(ctx, query).await.or_else(|| synthesize_servfail_wire(query));
            }
            vela_dns::FullTunnelDnsDecision::ResolveLocally => {}
        }
    }
    let Ok(_permit) = dns_limit.try_acquire() else { return synthesize_servfail_wire(query) };
    ctx.resolve_local_dns(query, true).await
}

async fn serve_virtual_tcp_dns(
    mut requests: mpsc::Receiver<Vec<u8>>,
    replies: mpsc::Sender<Vec<u8>>,
    ctx: &TunSharedContext,
    wakeup: &Notify,
    dns_limit: &Semaphore,
) {
    let mut pending = Vec::new();
    loop {
        while pending.len() >= 2 {
            let len = u16::from_be_bytes([pending[0], pending[1]]) as usize;
            if !(12..=4096).contains(&len) {
                return;
            }
            if pending.len() < len + 2 {
                break;
            }
            let query = &pending[2..len + 2];
            let answer = tokio::select! {
                () = replies.closed() => return,
                result = tokio::time::timeout(Duration::from_secs(8), resolve_virtual_tcp_dns(ctx, query, dns_limit)) =>
                    result.ok().flatten().or_else(|| synthesize_servfail_wire(query)),
            };
            if let Some(answer) = answer
                && let Ok(answer_len) = u16::try_from(answer.len())
            {
                let mut frame = Vec::with_capacity(answer.len() + 2);
                frame.extend_from_slice(&answer_len.to_be_bytes());
                frame.extend_from_slice(&answer);
                if replies.send(frame).await.is_err() {
                    return;
                }
                wakeup.notify_one();
            }
            pending.drain(..len + 2);
        }
        let next = tokio::select! {
            () = replies.closed() => return,
            result = tokio::time::timeout(Duration::from_secs(12), requests.recv()) => result.ok().flatten(),
        };
        let Some(next) = next else { return };
        pending.extend_from_slice(&next);
    }
}

async fn read_initial_burst(
    up_rx: &mut mpsc::Receiver<Vec<u8>>,
    peek: Duration,
) -> Option<Vec<u8>> {
    let mut burst = match tokio::time::timeout(peek, up_rx.recv()).await {
        Ok(first) => first?,
        Err(_) => return Some(Vec::new()), // server speaks first
    };
    let deadline = tokio::time::Instant::now() + vela_dpi::INITIAL_TLS_READ_BUDGET;
    while let Some(end) = vela_dpi::initial_tls_read_target(&burst) {
        if burst.len() >= end || tokio::time::Instant::now() >= deadline {
            break;
        }
        match tokio::time::timeout_at(deadline, up_rx.recv()).await {
            // Keep the entire channel item, including bytes after the record.
            Ok(Some(more)) if !more.is_empty() => burst.extend_from_slice(&more),
            _ => break,
        }
    }
    Some(burst)
}

#[allow(clippy::too_many_arguments)]
async fn run_upstream_flow_task(
    dst_addr: SocketAddr,
    client_port: u16,
    mut up_rx: mpsc::Receiver<Vec<u8>>,
    down_tx: mpsc::Sender<Vec<u8>>,
    ctx: &Arc<TunSharedContext>,
    wakeup: &Arc<Notify>,
    abort_on_eof: &Arc<AtomicBool>,
    delivery: Option<client_delivery::Handle>,
) -> io::Result<()> {
    let mirrly_port = ctx.router_cfg.read().mirrly_socks5_port;
    let direct_epoch = ctx.tun_telemetry.direct_quic.epoch();
    let network_generation = ctx.direct_udp_gen.load(Ordering::Acquire);

    // Route A: Telegram DC IPs -> libmirrlyengine.so in-process SOCKS5 uplink (HTTP:80 / TLS Multi-Split)
    if mirrly_port > 0 && is_telegram_dc_ip(dst_addr.ip()) {
        ctx.tun_telemetry
            .telegram_routed_flows
            .fetch_add(1, Ordering::Relaxed);
        let rx_before = ctx.dpi_telemetry.rx_bytes.load(Ordering::Relaxed);
        let mut s5 = match connect_local_socks5_uplink(mirrly_port, dst_addr).await {
            Ok(s) => s,
            Err(err) => {
                route_log::tcp(dst_addr, "telegram_proxy", "telegram_dc_socks5", None, "failed");
                if ctx.record_telegram_socks5_failure() {
                    abort_on_eof.store(true, Ordering::Release);
                    emit_log(
                        0,
                        "vela-tun: Telegram Mirrly SOCKS5 failed -> routing Telegram DCs via connected AWG",
                    );
                }
                return Err(err);
            }
        };
        route_log::tcp(dst_addr, "telegram_proxy", "telegram_dc_socks5", None, "connected");
        let res = bridge_channels_and_tcp(
            &mut up_rx,
            down_tx,
            &mut s5,
            &ctx.dpi_telemetry,
            wakeup,
            0,
            TlsRecordFraming::new(),
            None,
            false,
            None,
            abort_on_eof,
            None,
        )
        .await;
        let rx_after = ctx.dpi_telemetry.rx_bytes.load(Ordering::Relaxed);
        if res.is_err() || rx_after <= rx_before {
            if ctx.record_telegram_socks5_failure() {
                abort_on_eof.store(true, Ordering::Release);
                emit_log(
                    0,
                    "vela-tun: Telegram Mirrly SOCKS5 failed -> routing Telegram DCs via connected AWG",
                );
            }
        } else {
            ctx.record_telegram_socks5_ok();
        }
        return res;
    }

    // Route B: AI SNI-proxy IPs bypass DPI desync (verbatim TLS ClientHello);
    // all other HTTPS/HTTP/App TCP traffic -> direct in-memory `vela-dpi` cascade desynchronizer.
    let peek_ms = if matches!(dst_addr.port(), 80 | 443 | 853 | 8080 | 8443) {
        250
    } else {
        60
    };
    let flow_started = Instant::now();
    let Some(initial_burst) = read_initial_burst(&mut up_rx, Duration::from_millis(peek_ms)).await else {
        return Ok(());
    };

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
        route_log::tcp(dst_addr, "direct", "ai_sni_proxy", None, "connected");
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
            None,
            abort_on_eof,
            None,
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
        route_log::tcp(dst_addr, "direct", "bypass_domain", initial_sni_peek, "connected");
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
            None,
            abort_on_eof,
            None,
        )
        .await;
    }

    // Android may reuse DNS from before the mode change. The app already
    // completed a local handshake, even if a parallel lookup just taught us
    // the IP. Only future SYNs can use the L3 fast path.
    if ctx.current_warp_mode() == TunWarpMode::SelectiveSplit
        && ctx.is_awg_connected()
        && !ctx.is_warp_udp_blocked()
        && !is_telegram_dc_ip(dst_addr.ip())
        && let IpAddr::V4(v4) = dst_addr.ip()
        && let Some(sni) = initial_sni_peek
        && let Some(dns_generation) = ctx.dns_resolver.tcp_split_generation(sni, v4, dst_addr.port())
    {
        let target = hybrid_tcp::Target {
            remote: (v4, dst_addr.port()), client_port, sni, dns_generation,
        };
        return hybrid_tcp::relay(ctx, target, &initial_burst, up_rx, down_tx, wakeup, abort_on_eof).await;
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

    let verified_yt_proxy = ctx.router_cfg.read().dns_config.verified_youtube_proxy_v4;
    if let Some(proxy_dst) =
        resolve_youtube_proxy_redirect(dst_addr, initial_sni, verified_yt_proxy)
    {
        let is_mobile = ctx.router_cfg.read().is_mobile;
        match connect_protected_tcp(
            proxy_dst,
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
            Ok(mut upstream) => {
                let send_res: io::Result<()> = if !initial_burst.is_empty() {
                    match upstream.write_all(&initial_burst).await {
                        Ok(()) => upstream.flush().await,
                        Err(e) => Err(e),
                    }
                } else {
                    Ok(())
                };
                match send_res {
                    Ok(()) => {
                        route_log::tcp(dst_addr, "smart_dns_proxy", "youtube_proxy_configured", initial_sni, "connected");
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
                            None,
                            abort_on_eof,
                            None,
                        )
                        .await;
                    }
                    Err(err) => {
                        if tun_should_log(&LAST_TUN_FLOW_ERR_MS, 5_000) {
                            emit_log(
                                2,
                                &format!(
                                    "vela-tun: YT Smart-DNS proxy redirect write failed {dst_addr} -> {proxy_dst} ({err}); falling back to DPI"
                                ),
                            );
                        }
                    }
                }
            }
            Err(err) => {
                if tun_should_log(&LAST_TUN_FLOW_ERR_MS, 5_000) {
                    emit_log(
                        2,
                        &format!(
                            "vela-tun: YT Smart-DNS proxy redirect {dst_addr} -> {proxy_dst} failed ({err}); falling back to DPI"
                        ),
                    );
                }
            }
        }
    }

    let was_proven_ok = ctx
        .syn_tracker
        .lock()
        .was_recently_proven_ok(dst_addr.ip(), tun_now_ms());
    let dpi_cfg = Arc::clone(&ctx.dpi_cfg.read());
    let gfe_failover_sni = if dst_addr.port() == 443
        && matches!(dst_addr.ip(), IpAddr::V4(v4) if vela_dns::is_google_owned_ipv4(v4))
    {
        initial_sni.filter(|s| is_google_gfe_failover_host(s))
    } else {
        None
    };
    let mut media_timing = route_log::MediaFlowTiming::for_youtube(initial_sni, flow_started);
    let dpi_started = Instant::now();
    let mut diverse_queried = false;
    let candidates: Vec<SocketAddr> = if let (Some(sni), IpAddr::V4(dst_v4)) =
        (gfe_failover_sni, dst_addr.ip())
    {
        let now_ms = tun_now_ms();
        let dst_degraded = ctx.dns_resolver.is_google_gfe_ip_effectively_degraded(dst_v4)
            || ctx.syn_tracker.lock().is_quarantined(dst_addr.ip(), now_ms);
        let proven: Vec<Ipv4Addr> = ctx
            .snapshot_proven_google_gfe_v4()
            .into_iter()
            .filter(|&ip| {
                !ctx.dns_resolver.is_google_gfe_ip_effectively_degraded(ip)
                    && !ctx.syn_tracker.lock().is_quarantined(IpAddr::V4(ip), now_ms)
            })
            .collect();
        let mut diverse_ips: Vec<Ipv4Addr> = Vec::new();
        if dst_degraded && proven.is_empty() {
            diverse_queried = true;
            diverse_ips = gfe_lookup::discover(ctx, network_generation, sni, dst_v4).await?;
            if !diverse_ips
                .iter()
                .any(|&ip| !vela_dns::is_ru_throttled_google_gfe_ipv4(ip))
            {
                for &fb in vela_dns::CLEAN_EU_GOOGLE_GFE_FALLBACK_V4 {
                    if fb != dst_v4
                        && !diverse_ips.contains(&fb)
                        && !ctx.dns_resolver.is_google_gfe_ip_effectively_degraded(fb)
                        && !ctx.syn_tracker.lock().is_quarantined(IpAddr::V4(fb), now_ms)
                    {
                        diverse_ips.push(fb);
                    }
                }
            }
        }
        build_google_gfe_candidates(dst_addr, dst_degraded, &proven, &diverse_ips)
    } else {
        vec![dst_addr]
    };

    let mut gfe_multi_ip_exhausted = false;
    let primary_started = Instant::now();
    let mut lookup_time = primary_started.duration_since(dpi_started);
    let first_attempt = establish_desynced_upstream(
        &candidates,
        &initial_burst,
        &dpi_cfg,
        &ctx.dpi_telemetry,
        &ctx.syn_tracker,
    )
    .await;
    let primary_ms = primary_started.elapsed().as_millis();
    let primary_ok = first_attempt.is_ok();
    let final_attempt = match first_attempt {
        Ok(est) => Ok(est),
        Err(first_err)
            if first_err.kind() == io::ErrorKind::TimedOut
                && !diverse_queried
                && gfe_failover_sni.is_some() =>
        {
            if let (Some(sni), IpAddr::V4(dst_v4)) = (gfe_failover_sni, dst_addr.ip()) {
                gfe_lookup::ensure_current(ctx, network_generation)?;
                let retry_lookup_started = Instant::now();
                ctx.dns_resolver.mark_media_ip_degraded(dst_v4);
                if vela_dns::is_ru_throttled_google_gfe_ipv4(dst_v4) {
                    ctx.dns_resolver.mark_ru_gfe_range_degraded();
                }
                ctx.evict_proven_google_gfe_v4(dst_v4);
                let now_ms = tun_now_ms();
                let mut fresh = gfe_lookup::discover(ctx, network_generation, sni, dst_v4).await?;
                if !fresh
                    .iter()
                    .any(|&ip| !vela_dns::is_ru_throttled_google_gfe_ipv4(ip))
                {
                    let mut clean_fb: Vec<Ipv4Addr> = vela_dns::CLEAN_EU_GOOGLE_GFE_FALLBACK_V4
                        .iter()
                        .copied()
                        .filter(|&fb| {
                            fb != dst_v4
                                && !fresh.contains(&fb)
                                && !ctx.dns_resolver.is_google_gfe_ip_effectively_degraded(fb)
                                && !ctx.syn_tracker.lock().is_quarantined(IpAddr::V4(fb), now_ms)
                        })
                        .collect();
                    clean_fb.extend(fresh);
                    fresh = clean_fb;
                }
                let retry_candidates: Vec<SocketAddr> = fresh
                    .into_iter()
                    .take(3)
                    .map(|ip| SocketAddr::new(IpAddr::V4(ip), 443))
                    .collect();
                lookup_time += retry_lookup_started.elapsed();
                if !retry_candidates.is_empty() {
                    match establish_desynced_upstream(
                        &retry_candidates,
                        &initial_burst,
                        &dpi_cfg,
                        &ctx.dpi_telemetry,
                        &ctx.syn_tracker,
                    )
                    .await
                    {
                        Ok(est) => {
                            let peer = est
                                .stream
                                .peer_addr()
                                .unwrap_or(retry_candidates[0]);
                            emit_log(
                                0,
                                &format!("vela-tun: GFE SYN failover {sni} {dst_addr} -> {peer}"),
                            );
                            Ok(est)
                        }
                        Err(err2) => {
                            gfe_multi_ip_exhausted = true;
                            Err(err2)
                        }
                    }
                } else {
                    Err(first_err)
                }
            } else {
                Err(first_err)
            }
        }
        Err(err) => {
            if gfe_failover_sni.is_some() && candidates.len() >= 2 {
                gfe_multi_ip_exhausted = true;
            }
            Err(err)
        }
    };

    if let Some(timing) = &media_timing {
        let total_ms = timing.started.elapsed().as_millis();
        let prepare_ms = dpi_started.duration_since(timing.started).as_millis();
        let lookup_ms = lookup_time.as_millis();
        match &final_attempt {
            Ok(established) => {
                let winner = &established.timings;
                let reply_ms = winner.first_reply_ms.map_or(-1, |ms| ms as i64);
                emit_log(0, &format!(
                    "media_timing id={} stage=tcp service={} status=ready elapsed_ms={total_ms} peek_route_ms={prepare_ms} candidate_ms={lookup_ms} primary_ms={primary_ms} primary_ok={primary_ok} connect_ms={} initial_write_ms={} first_reply_ms={reply_ms} initial_rx_bytes={} group={}",
                    timing.id, timing.service, winner.connect_ms, winner.initial_write_ms,
                    established.initial_server_bytes.len(), established.winning_group_idx,
                ));
            }
            Err(error) => emit_log(0, &format!(
                "media_timing id={} stage=tcp service={} status=failed elapsed_ms={total_ms} peek_route_ms={prepare_ms} candidate_ms={lookup_ms} primary_ms={primary_ms} error={:?}",
                timing.id, timing.service, error.kind(),
            )),
        }
    }
    let established = match final_attempt {
        // A connected socket is not proof of a working CDN. Passthrough
        // returns before the reply, notably on a fragmented ClientHello.
        Ok(est) if est.initial_server_bytes.is_empty() => est,
        Ok(est) => {
            let peer_ip = est.stream.peer_addr().map(|a| a.ip()).unwrap_or(dst_addr.ip());
            if gfe_failover_sni.is_some()
                && let IpAddr::V4(pv4) = peer_ip
                && vela_dns::is_google_owned_ipv4(pv4)
            {
                ctx.record_proven_google_gfe_v4(pv4);
            }
            ctx.mark_video_cdn_ip_ok(peer_ip, initial_sni);
            // Reset only control-host failure strikes on a real YouTube control-host success;
            // never wipe dead GGC cluster history on a thumbnail (`i.ytimg.com`) or bare `ServerHello`.
            if initial_sni.is_some_and(is_youtube_control_host) {
                let mut st = ctx.yt_media_dpi_fail_state.lock();
                st.1 = 0;
            }
            est
        }
        Err(err) => {
            if let IpAddr::V4(v4) = dst_addr.ip() {
                let is_ru_gfe_yt_fail = dst_addr.port() == 443
                    && initial_sni.is_some_and(vela_dns::is_youtube_ecosystem_domain)
                    && vela_dns::is_ru_throttled_google_gfe_ipv4(v4);
                if err.kind() == io::ErrorKind::TimedOut || is_ru_gfe_yt_fail {
                    ctx.dns_resolver.mark_media_ip_degraded(v4);
                    if is_ru_gfe_yt_fail {
                        if err.kind() == io::ErrorKind::TimedOut {
                            ctx.dns_resolver.mark_ru_gfe_range_degraded();
                        }
                        abort_on_eof.store(true, Ordering::Release);
                    }
                }
            }
            let failed_sni = vela_proto::extract_sni_hostname(&initial_burst);
            route_log::tcp(
                dst_addr, "dpi", vela_dpi::engine::upstream_failure_reason(&err), failed_sni, "failed",
            );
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
                        let weight = if gfe_multi_ip_exhausted { 2 } else { 1 };
                        st.1 = st.1.saturating_add(weight);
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
                        route_log::tcp(dst_addr, "warp", "youtube_dpi_failed", Some(sni), "retry_required");
                        emit_log(
                            0,
                            &format!(
                                "vela-tun: YouTube DPI failed across multiple hosts ({sni} -> {dst_addr}); routing YouTube via connected AWG"
                            ),
                        );
                    }
                }
            } else if ctx.current_warp_mode() == TunWarpMode::SelectiveSplit
                && ctx.is_awg_connected()
                && !ctx.is_warp_udp_blocked()
                && dst_addr.port() == 443
                && !is_telegram_dc_ip(dst_addr.ip())
                && let (Some(sni), IpAddr::V4(v4)) = (failed_sni, dst_addr.ip())
                && !is_hybrid_auto_learn_excluded_host(sni)
                && !ctx.dns_resolver.warp_split_ips.contains(v4)
            {
                ctx.dns_resolver.warp_split_ips.insert_batch(&[v4]);
                abort_on_eof.store(true, Ordering::Release);
                route_log::tcp(dst_addr, "warp", "hybrid_dpi_failed", Some(sni), "retry_required");
                emit_log(
                    0,
                    &format!(
                        "vela-tun: Hybrid DPI exhausted ({sni} -> {v4}); learned into WARP split for retry"
                    ),
                );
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

    let reason = if ctx.current_warp_mode() == TunWarpMode::SelectiveSplit {
        "hybrid_default"
    } else {
        "dpi_cascade"
    };
    route_log::tcp(dst_addr, "dpi", reason, initial_sni, "connected");
    let mut upstream = established.stream;
    // getpeername may return ENOTCONN after a reset. Only trust the peer
    // observed while this video socket was still connected.
    let direct_video = dst_addr.port() == 443
        && media_timing.as_ref().is_some_and(|t| t.service == "youtube_video")
        && upstream.peer_addr().ok() == Some(dst_addr);
    if let Some(timing) = &mut media_timing
        && direct_video
        && ctx.custom_cascade_active.load(Ordering::Acquire)
        && vela_dpi::host_strategy_cache_enabled()
    {
        timing.video_peer = Some(direct_quic::VideoPeer {
            health: Arc::clone(&ctx.tun_telemetry.direct_quic),
            epoch: direct_epoch,
            ip: dst_addr.ip(),
        });
    }
    let initial_rx_len = established.initial_server_bytes.len();
    if let Some(timing) = &mut media_timing {
        ctx.observe_video_tcp(timing, dst_addr.port(), direct_epoch);
    }
    if let (Some(timing), Some(delivery)) = (&mut media_timing, delivery)
        && timing.service == "youtube_video"
    {
        timing.relay = Some(relay_timing::RelayTiming::new(
            delivery,
            timing.started,
            (initial_rx_len > 0).then(Instant::now),
        ));
    }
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
        ctx.is_dpi_only().then_some(FlowProof {
            ctx,
            epoch: direct_epoch,
            config: &dpi_cfg,
        }),
        abort_on_eof,
        media_timing.as_ref(),
    )
    .await;
    if let Some(timing) = &media_timing {
        ctx.observe_video_eof(dst_addr, timing);
        if timing.observation.short_reset.get().is_some()
            && let (Some(host), IpAddr::V4(ip)) = (initial_sni, dst_addr.ip())
            && direct_video
            && ctx.direct_udp_gen.load(Ordering::Acquire) == network_generation
        {
            let rotated = ctx.dns_resolver.rotate_video_pin_after_reset(host, ip, timing.started, |other| {
                let addr = IpAddr::V4(other);
                !ctx.is_dead_video_cdn_ip(addr) && !ctx.syn_tracker.lock().is_quarantined(addr, tun_now_ms())
            });
            emit_log(0, &format!("video_dns id={} event=short_reset rotated={rotated}", timing.id));
        }
    }
    if let Err(ref err) = res
        && err.kind() == io::ErrorKind::TimedOut
        && let IpAddr::V4(v4) = dst_addr.ip()
    {
        ctx.dns_resolver.mark_media_ip_degraded(v4);
    }
    res
}

fn resolve_youtube_proxy_redirect(
    dst_addr: SocketAddr,
    initial_sni: Option<&str>,
    verified_proxy_v4: Option<Ipv4Addr>,
) -> Option<SocketAddr> {
    if dst_addr.port() != 443 {
        return None;
    }
    let proxy_v4 = verified_proxy_v4?;
    let IpAddr::V4(v4) = dst_addr.ip() else {
        return None;
    };
    if v4 == proxy_v4 || !vela_dns::is_google_owned_ipv4(v4) {
        return None;
    }
    if !initial_sni.is_some_and(vela_dns::is_youtube_ecosystem_domain) {
        return None;
    }
    Some(SocketAddr::new(IpAddr::V4(proxy_v4), 443))
}

pub(crate) fn is_google_gfe_failover_host(sni: &str) -> bool {
    let h = sni.trim().trim_end_matches('.').to_ascii_lowercase();
    if h.is_empty() || h == "googlevideo.com" || h.ends_with(".googlevideo.com") {
        return false;
    }
    const SUFFIXES: &[&str] = &[
        "youtube.com",
        "youtu.be",
        "ytimg.com",
        "ggpht.com",
        "googleapis.com",
    ];
    if h == "google.com" || h == "www.google.com" {
        return true;
    }
    SUFFIXES
        .iter()
        .any(|&sfx| h == sfx || h.ends_with(&format!(".{sfx}")))
}

pub(crate) fn build_google_gfe_candidates(
    dst_addr: SocketAddr,
    dst_degraded: bool,
    proven_gfe: &[Ipv4Addr],
    diverse_v4: &[Ipv4Addr],
) -> Vec<SocketAddr> {
    let port = dst_addr.port();
    let mut out: Vec<SocketAddr> = Vec::with_capacity(4);
    let mut push_unique = |addr: SocketAddr| {
        if out.len() < 4 && !out.contains(&addr) {
            out.push(addr);
        }
    };
    if !dst_degraded {
        push_unique(dst_addr);
    }
    for &ip in proven_gfe {
        push_unique(SocketAddr::new(IpAddr::V4(ip), port));
    }
    for &ip in diverse_v4 {
        if !vela_dns::is_ru_throttled_google_gfe_ipv4(ip) {
            push_unique(SocketAddr::new(IpAddr::V4(ip), port));
        }
    }
    for &ip in diverse_v4 {
        if vela_dns::is_ru_throttled_google_gfe_ipv4(ip) {
            push_unique(SocketAddr::new(IpAddr::V4(ip), port));
        }
    }
    if dst_degraded {
        push_unique(dst_addr);
    }
    if out.is_empty() {
        out.push(dst_addr);
    }
    out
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

// The direct epoch already changes on handover, stop and routing changes.
// Retain the exact config used to start the connection as a second guard.
struct FlowProof<'a> {
    ctx: &'a TunSharedContext,
    epoch: u64,
    config: &'a Arc<DpiRuntimeConfig>,
}

impl FlowProof<'_> {
    fn confirm(self) {
        if !self.ctx.is_dpi_only() {
            return;
        }
        let mut tally = self.ctx.verified_flows.lock();
        if self.ctx.tun_telemetry.direct_quic.epoch() != self.epoch
            || !Arc::ptr_eq(&self.ctx.dpi_cfg.read(), self.config)
        {
            return;
        }
        if tally.0 != self.epoch {
            *tally = (self.epoch, 0);
        }
        tally.1 = tally.1.saturating_add(1);
    }
}

impl TunSharedContext {
    fn observe_video_tcp(&self, timing: &mut route_log::MediaFlowTiming, port: u16, epoch: u64) {
        if timing.service == "youtube_video" && port == 443
            && epoch == self.tun_telemetry.direct_quic.epoch()
        {
            timing.video_window = Some(self.video_windows.track(epoch, timing.started));
        }
    }

    fn sample_dpi_counters(&self, video_active_since: Option<Instant>) -> DpiCounterSample {
        let link = self.direct_udp_gen.load(Ordering::Acquire);
        let mut sample = self.dpi_telemetry.sample_counters();
        let epoch = self.tun_telemetry.direct_quic.epoch();
        let video = self
            .video_windows
            .latest(epoch, Instant::now(), video_active_since);
        if video.is_some() && self.tun_telemetry.direct_quic.epoch() == epoch {
            sample.video_tcp = video;
        }
        if self.is_dpi_only() {
            sample.dpi_link_generation = Some(link);
            let tally = self.verified_flows.lock();
            let epoch = self.tun_telemetry.direct_quic.epoch();
            sample.verified_flows = Some((epoch, if tally.0 == epoch { tally.1 } else { 0 }));
        }
        sample
    }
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
    mut proof: Option<FlowProof<'_>>,
    abort_on_eof: &Arc<AtomicBool>,
    media_timing: Option<&route_log::MediaFlowTiming>,
) -> io::Result<()> {
    let clamp_armed_at = Instant::now();
    let clamp_deadline = tokio::time::Instant::from_std(clamp_armed_at)
        + Duration::from_millis(ANTI_16KB_RELEASE_TIMEOUT_MS);
    let last_tx_ms = AtomicU64::new(tun_now_ms());
    let entered_16kb_window = AtomicBool::new((15_000..=17_600).contains(&initial_rx_bytes));
    let tx_after_16kb_entry = AtomicBool::new(false);
    let client_eof_flag = AtomicBool::new(false);
    let upstream_eof_flag = AtomicBool::new(false);
    let client_eof_notify = Notify::new();
    let upstream_eof_notify = Notify::new();
    let mut down_tx_slot = Some(down_tx);
    let relay = media_timing.and_then(|timing| timing.relay.as_ref());
    // Plain passthrough can also enter this bridge, but never supplies a
    // validated first response. Its bytes still belong in the UI totals.
    let dpi_response = is_dpi_flow && initial_rx_bytes != 0;
    let client_finished = || {
        client_eof_flag.load(Ordering::Acquire)
            || relay.is_some_and(relay_timing::RelayTiming::client_fin_seen)
    };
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
                if let Some(trace) = relay {
                    trace.tx_drained(trace.ms());
                }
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
                let before_write = relay.map_or(0, relay_timing::RelayTiming::ms);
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
                    if let Some(timing) = media_timing {
                        emit_log(0, &format!(
                            "media_timing id={} stage=relay_end service={} reason=upstream_write_error elapsed_ms={} error={:?}",
                            timing.id, timing.service, timing.started.elapsed().as_millis(), e.kind(),
                        ));
                    }
                    return Err(e);
                }
                if let Some(trace) = relay {
                    trace.written(before_write, trace.ms(), chunk.len());
                }
            }
        }
    };

    let rx_task = async {
        let down_tx = down_tx_slot.take().expect("down_tx");
        let mut buf = vec![0u8; 64 * 1024];
        let mut stall_probed = false;
        let mut first_bridge_read = true;
        let mut reached_16k = initial_rx_bytes >= 16 * 1024;
        loop {
            // Only observe active mid-stream TSPU 16 KiB stalls without terminating healthy keep-alive sockets.
            // Completed TLS responses sitting idle at a record boundary (`!has_incomplete_record()`) with no
            // subsequent unanswered client request (`!tx_after_16kb_entry`) are ignored to avoid false positives.
            let in_16kb_probe_window = is_dpi_flow
                && !stall_probed
                && (15_000..=17_600).contains(&rx_total)
                && clamp_armed_at.elapsed() < Duration::from_secs(12);
            let read = vela_dpi::read_with_clamp_deadline(
                &mut u_read, &mut buf, &mut pending_clamp, clamp_deadline,
            );
            let read_res = if client_eof_flag.load(Ordering::Acquire) {
                tokio::select! {
                    biased;
                    _ = down_tx.closed() => {
                        if let Some(timing) = media_timing {
                            timing.end("client_closed", rx_total, None);
                        }
                        upstream_eof_flag.store(true, Ordering::Release);
                        upstream_eof_notify.notify_waiters();
                        drop(down_tx);
                        wakeup.notify_one();
                        return Ok::<(), io::Error>(());
                    }
                    r = tokio::time::timeout(Duration::from_secs(15), read) => {
                        match r {
                            Ok(inner) => inner,
                            Err(_) => {
                                if let Some(timing) = media_timing {
                                    timing.end("upstream_wait_after_client_fin", rx_total, Some(io::ErrorKind::TimedOut));
                                }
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
                        if let Some(timing) = media_timing {
                            timing.end("client_closed", rx_total, None);
                        }
                        upstream_eof_flag.store(true, Ordering::Release);
                        upstream_eof_notify.notify_waiters();
                        drop(down_tx);
                        wakeup.notify_one();
                        return Ok::<(), io::Error>(());
                    }
                    r = tokio::time::timeout(Duration::from_secs(7), read) => match r {
                        Ok(inner) => inner,
                        Err(_) => {
                            stall_probed = true;
                            let since_tx = tun_now_ms().saturating_sub(last_tx_ms.load(Ordering::Relaxed));
                            let genuine_stall = tls_framing.has_incomplete_record()
                                || tx_after_16kb_entry.load(Ordering::Acquire)
                                || (!tls_framing.is_valid_tls() && since_tx <= 3_500);
                            if genuine_stall {
                                telemetry.record_16kb_stall(dpi_response, client_finished() || down_tx.is_closed());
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
                        if let Some(timing) = media_timing {
                            timing.end("client_closed", rx_total, None);
                        }
                        upstream_eof_flag.store(true, Ordering::Release);
                        upstream_eof_notify.notify_waiters();
                        drop(down_tx);
                        wakeup.notify_one();
                        return Ok::<(), io::Error>(());
                    }
                    r = read => r,
                }
            };
            let n = match read_res {
                Ok(0) => {
                    if let Some(timing) = media_timing {
                        if !client_eof_flag.load(Ordering::Acquire) {
                            let _ = timing.observation.peer_eof.set((Instant::now(), rx_total));
                        }
                        timing.end("upstream_eof", rx_total, None);
                    }
                    upstream_eof_flag.store(true, Ordering::Release);
                    upstream_eof_notify.notify_waiters();
                    drop(down_tx);
                    wakeup.notify_one();
                    return Ok::<(), io::Error>(());
                }
                Ok(bytes) => bytes,
                Err(e) => {
                    if let Some(timing) = media_timing {
                        if timing.service == "youtube_video" && e.kind() == io::ErrorKind::ConnectionReset
                            && !client_eof_flag.load(Ordering::Acquire)
                        {
                            timing.observation.note_reset(timing.started, Instant::now(), rx_total);
                        }
                        timing.end("upstream_read_error", rx_total, Some(e.kind()));
                    }
                    if in_16kb_probe_window && !stall_probed {
                        telemetry.record_16kb_stall(dpi_response, client_finished() || down_tx.is_closed());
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
            let received_ms = relay.map_or(0, relay_timing::RelayTiming::ms);
            let previous_bytes = rx_total;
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
            telemetry.record_rx_bytes(n, dpi_response);
            let chunk = buf[..n].to_vec();
            let enqueue_ms = relay.map_or(0, relay_timing::RelayTiming::ms);
            if down_tx.send(chunk).await.is_err() {
                if let Some(timing) = media_timing {
                    timing.end("client_closed", rx_total, None);
                }
                upstream_eof_flag.store(true, Ordering::Release);
                upstream_eof_notify.notify_waiters();
                drop(down_tx);
                wakeup.notify_one();
                return Ok(());
            }
            if let Some(trace) = relay {
                trace.queued(enqueue_ms, trace.ms());
            }
            wakeup.notify_one();
            if dpi_response && rx_total >= 65_536 && let Some(proof) = proof.take() {
                proof.confirm();
            }
            if let (Some(trace), Some(timing)) = (relay, media_timing)
                && let Some(previous) = trace.received(received_ms)
            {
                emit_log(0, &format!(
                    "media_timing id={} stage=read_gap service={} elapsed_ms={received_ms} prev_rx_ms={previous} prev_bytes={previous_bytes} {}",
                    timing.id, timing.service, trace.summary(),
                ));
            }
            if let Some(timing) = media_timing {
                if let Some(window) = &timing.video_window {
                    window.queued(previous_bytes, n, Instant::now());
                }
                if first_bridge_read {
                    timing.progress("first_relay_bytes", rx_total);
                    first_bridge_read = false;
                }
                if !reached_16k && rx_total >= 16 * 1024 {
                    timing.progress("relay_16k", rx_total);
                    reached_16k = true;
                }
            }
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

    /// Explicit user action only. A normal reload must retain live split-IP bindings.
    pub fn clear_dns_cache(&self) {
        self.ctx.tun_telemetry.direct_quic.reset();
        self.ctx.dns_resolver.clear_cache();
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

    pub fn sample_dpi_counters(&self, video_active_since: Option<Instant>) -> DpiCounterSample {
        self.ctx.sample_dpi_counters(video_active_since)
    }

    /// Only the currently running TUN can permit DPI-only screening.
    pub fn is_active_dpi_only(&self) -> bool {
        self.ctx.is_dpi_only()
            && self.session.lock().as_ref().is_some_and(|s| !s.router_task.is_finished())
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

    pub fn reset_direct_udp(&self) {
        self.ctx.reset_direct_udp();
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
            let io_ctx = Arc::clone(&self.ctx);
            let warp_writes = Arc::clone(&self.ctx.warp_write_watch);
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
                        () = wait_for_tun_shutdown(&mut io_shutdown) => break,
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
                                        warp_writes.written(pkt, n == pkt.len());
                                        if !saw_first_tx && n > 0 {
                                            saw_first_tx = true;
                                            emit_log(0, &format!("vela-tun: first TX packet written ({n}B)"));
                                        }
                                        pending_tx = tun_out_rx.try_recv().ok();
                                    }
                                    Ok(Err(e)) => {
                                        warp_writes.written(pkt, false);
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
                        ready = dpi_input::read_batch(&tun_in_tx, async_fd.readable(), || io_ctx.is_dpi_only()) => {
                            let Some((mut guard, count)) = ready else { break; };
                            for _ in 0..count {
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
                                        if !send_tun_packet_until_shutdown(&tun_in_tx, rbuf[..n].to_vec(), &mut io_shutdown).await {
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
        self.ctx.tun_telemetry.direct_quic.reset();
        self.ctx.video_windows.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    include!("dns_window_test.rs");

    #[test]
    fn telegram_web_mode_is_explicit_and_keeps_dpi_policy_for_other_flows() {
        let mode = TunWarpMode::from_code(3);
        assert_eq!(mode.as_str(), "telegram_web");
        assert_eq!(TunWarpMode::from_code(4), TunWarpMode::Disabled);
        let ctx = TunSharedContext::new(TunRouterConfig { dpi_only: true, ..Default::default() });
        let udp_generation = ctx.direct_udp_gen.load(Ordering::Acquire);
        ctx.configure_warp(mode, Some(handover_test_config()), vec![]);
        assert!(ctx.is_dpi_only());
        assert!(ctx.should_use_dead_video_cdn_fast_failover());
        assert!(!ctx.router_cfg.read().dns_config.warp_split_enabled);
        assert!(!ctx.is_telegram_warp_failover_active());
        assert!(!ctx.abort_smoltcp_flows.load(Ordering::Acquire));
        ctx.configure_warp(TunWarpMode::Disabled, None, vec![]);
        assert!(ctx.warp_cfg.read().is_none());
        assert_eq!(ctx.direct_udp_gen.load(Ordering::Acquire), udp_generation);
    }

    fn telegram_web_syn() -> [u8; 40] {
        let mut pkt = [0; 40];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&40u16.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 6;
        pkt[12..16].copy_from_slice(&[172, 16, 0, 2]);
        pkt[16..20].copy_from_slice(&crate::TELEGRAM_WEB_FRONTEND_V4.octets());
        pkt[20..22].copy_from_slice(&54000u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&443u16.to_be_bytes());
        pkt[32] = 0x50;
        pkt[33] = 0x02;
        pkt
    }

    #[test]
    fn telegram_web_late_awg_readiness_never_teaches_a_shared_ip() {
        // At first the tunnel is unavailable and the TCP attempt runs directly.
        // When AWG comes up, even a subsequent failure must not make t.me a split IP.
        for sni in ["telegram.org", "TeLeGrAm.OrG."] {
            assert!(is_hybrid_auto_learn_excluded_host(sni));
        }
        assert!(!is_hybrid_auto_learn_excluded_host("telegram.org.example"));
    }

    #[test]
    fn telegram_web_requires_dpi_and_exact_tcp_destination_and_keeps_existing_sockets() {
        let ctx = TunSharedContext::new(TunRouterConfig::default());
        let mut flows = LocalTcpFlows::default();
        let web = telegram_web_syn();
        ctx.configure_warp(TunWarpMode::TelegramWeb, Some(handover_test_config()), vec![]);
        assert!(!flows.telegram_web_target(&web, &ctx));
        ctx.reload(TunRouterConfig { dpi_only: true, ..Default::default() });
        assert!(flows.telegram_web_target(&web, &ctx));
        let mut ack = web;
        ack[33] = 0x10;
        assert!(flows.telegram_web_target(&ack, &ctx));
        for (index, byte) in [(9, 17), (19, 51), (6, 0x20), (7, 1)] {
            let mut other = web;
            other[index] = byte;
            assert!(!flows.telegram_web_target(&other, &ctx));
        }
        for port in [53u16, 80, 853, 1443, 8443] {
            let mut other = web;
            other[22..24].copy_from_slice(&port.to_be_bytes());
            assert!(!flows.telegram_web_target(&other, &ctx));
        }
        let key = parse_l3_tcp_initial_syn(&web).unwrap();
        flows.tuples.insert(key);
        assert!(!flows.telegram_web_target(&web, &ctx));
        assert!(!flows.telegram_web_target(&ack, &ctx));
        flows.tuples.remove(&key);
        ctx.dns_resolver.bypass_domain_ips.insert_batch(&[crate::TELEGRAM_WEB_FRONTEND_V4]);
        assert!(!flows.telegram_web_target(&web, &ctx));
        for name in ["telegram.org", "t.me"] {
            ctx.set_custom_bypass_domains(vec![name.into()]);
            assert!(!flows.telegram_web_target(&web, &ctx));
        }
        ctx.set_custom_bypass_domains(vec!["example.org".into()]);
        assert!(flows.telegram_web_target(&web, &ctx));
        ctx.configure_warp(TunWarpMode::Disabled, None, vec![]);
        assert!(!flows.telegram_web_target(&ack, &ctx));
    }

    #[tokio::test]
    async fn telegram_web_routes_through_the_local_awg_queue() {
        tokio::time::timeout(Duration::from_secs(3), async {
            let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let mut cfg = handover_test_config();
            cfg.endpoints = vec![peer.local_addr().unwrap()];
            let ctx = Arc::new(TunSharedContext::new(TunRouterConfig { dpi_only: true, ..Default::default() }));
            ctx.configure_warp(TunWarpMode::TelegramWeb, Some(cfg), vec![]);
            let (input, inbound) = mpsc::channel(4);
            let (outbound, _output) = mpsc::channel(4);
            let (shutdown, shutdown_rx) = watch::channel(false);
            let router = tokio::spawn(run_tun_packet_router(inbound, outbound, Arc::clone(&ctx), shutdown_rx));
            peer.recv_from(&mut [0; 2048]).await.unwrap();
            input.send(telegram_web_syn().to_vec()).await.unwrap();
            while ctx.tun_telemetry.warp_routed_packets.load(Ordering::Acquire) == 0 {
                tokio::task::yield_now().await;
            }
            assert_eq!(ctx.tun_telemetry.telegram_routed_flows.load(Ordering::Acquire), 0);
            assert!(ctx.snapshot_json().contains("telegram_web"));
            ctx.configure_warp(TunWarpMode::Disabled, None, vec![]);
            while ctx.warp_handle.lock().is_some() {
                tokio::task::yield_now().await;
            }
            shutdown.send(true).unwrap();
            router.await.unwrap();
        }).await.expect("Telegram web SYN should be queued only for the opted-in session");
    }

    #[test]
    fn dpi_service_records_do_not_survive_full_tunnel_round_trip() {
        let ctx = TunSharedContext::new(TunRouterConfig { dpi_only: true, ..Default::default() });
        let question = vela_dns::build_dns_query(17, "svc.example", vela_dns::DNS_QTYPE_A).unwrap();
        let generation = || match ctx.dns_resolver.classify_full_tunnel_dns(&question) {
            vela_dns::FullTunnelDnsDecision::ForwardViaWarp { cache_generation: Some(g), .. } => g,
            _ => panic!("expected cache generation"),
        };
        let direct = generation();
        ctx.configure_warp(TunWarpMode::FullTunnel, None, vec![]);
        let full = generation();
        assert_ne!(direct, full);
        ctx.configure_warp(TunWarpMode::Disabled, None, vec![]);
        assert_ne!(full, generation());
        assert_ne!(direct, generation());
    }

    #[test]
    fn dpi_only_requires_explicit_mode_on_start_and_live_reload() {
        let direct = || TunRouterConfig { dpi_only: true, ..Default::default() };
        let ctx = TunSharedContext::new(TunRouterConfig::default());
        assert!(!ctx.is_dpi_only());
        ctx.reload(direct());
        assert!(ctx.is_dpi_only());
        let epoch = ctx.tun_telemetry.direct_quic.epoch();
        ctx.reload(direct());
        assert_eq!(ctx.tun_telemetry.direct_quic.epoch(), epoch);
        // A hybrid session with registration pending shares Disabled.
        ctx.reload(TunRouterConfig::default());
        assert!(!ctx.is_dpi_only());
        assert_ne!(ctx.tun_telemetry.direct_quic.epoch(), epoch);
        let ctx = TunSharedContext::new(direct());
        assert!(ctx.is_dpi_only());
        for mode in [TunWarpMode::SelectiveSplit, TunWarpMode::FullTunnel] {
            ctx.warp_mode.store(mode as u8, Ordering::Release);
            assert!(!ctx.is_dpi_only());
        }
    }

    #[test]
    fn tun_autopilot_discards_proof_from_previous_link_profile_and_mode() {
        let ctx = TunSharedContext::new(TunRouterConfig { dpi_only: true, ..Default::default() });
        let config = Arc::clone(&ctx.dpi_cfg.read());
        let epoch = ctx.tun_telemetry.direct_quic.epoch();
        let proof = || FlowProof { ctx: &ctx, epoch, config: &config };
        proof().confirm();
        assert_eq!(
            ctx.sample_dpi_counters(None).verified_flows,
            Some((epoch, 1))
        );
        let old_link = ctx.sample_dpi_counters(None).dpi_link_generation.unwrap();
        ctx.reset_direct_udp();
        assert_ne!(
            ctx.sample_dpi_counters(None).dpi_link_generation,
            Some(old_link)
        );
        proof().confirm();
        let next = ctx.tun_telemetry.direct_quic.epoch();
        assert_ne!(next, epoch);
        assert_eq!(
            ctx.sample_dpi_counters(None).verified_flows,
            Some((next, 0))
        );
        *ctx.dpi_cfg.write() = Arc::new(DpiRuntimeConfig::new(config.preset, true));
        FlowProof {
            ctx: &ctx,
            epoch: next,
            config: &config,
        }
        .confirm();
        assert_eq!(
            ctx.sample_dpi_counters(None).verified_flows,
            Some((next, 0))
        );
        for mode in [TunWarpMode::SelectiveSplit, TunWarpMode::FullTunnel] {
            ctx.warp_mode.store(mode as u8, Ordering::Release);
            assert_eq!(ctx.sample_dpi_counters(None).verified_flows, None);
            assert_eq!(ctx.sample_dpi_counters(None).dpi_link_generation, None);
        }
        // The hybrid tunnel can still be registering when its mode is disabled.
        ctx.warp_mode.store(TunWarpMode::Disabled as u8, Ordering::Release);
        ctx.reload(TunRouterConfig::default());
        assert_eq!(ctx.sample_dpi_counters(None).verified_flows, None);
    }

    #[test]
    fn video_observation_selects_the_latest_flow_started_after_activation() {
        let tun = TunEngineController::new();
        let epoch = tun.ctx.tun_telemetry.direct_quic.epoch();
        let now = Instant::now();
        let ago = |s| now - Duration::from_secs(s);
        let since = ago(5);
        let old = tun.ctx.video_windows.track(epoch, ago(6));
        let current = tun.ctx.video_windows.track(epoch, ago(4));
        let bytes = |cutoff| tun.sample_dpi_counters(cutoff).video_tcp.map(|v| v.bytes);
        current.queued(0, 16384 + 300, ago(2));
        assert_eq!(bytes(Some(since)), Some(300));
        old.queued(0, 16384 + 50, ago(1));
        assert_eq!(bytes(Some(since)), Some(300));
        assert_eq!(bytes(None), Some(50));
        assert_eq!(bytes(Some(ago(4))), None);
        assert_eq!(bytes(Some(since)), Some(300));
    }

    #[tokio::test]
    async fn video_observation_only_counts_queued_video_for_this_network() {
        let ctx = TunSharedContext::new(TunRouterConfig { dpi_only: true, ..Default::default() });
        let epoch = ctx.tun_telemetry.direct_quic.epoch();
        let started = Instant::now() - Duration::from_secs(2);
        let mut page = route_log::MediaFlowTiming::for_youtube(Some("www.youtube.com"), started).unwrap();
        let mut video = route_log::MediaFlowTiming::for_youtube(Some("r.googlevideo.com"), started).unwrap();
        ctx.observe_video_tcp(&mut page, 443, epoch);
        ctx.observe_video_tcp(&mut video, 80, epoch);
        assert!(page.video_window.is_none() && video.video_window.is_none());
        ctx.observe_video_tcp(&mut video, 443, epoch);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut socket = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
        let (mut peer, _) = listener.accept().await.unwrap();
        let (requests, mut up) = mpsc::channel(1);
        let (down, mut responses) = mpsc::channel(2);
        let wake = Arc::new(Notify::new());
        let abort = Arc::new(AtomicBool::new(false));
        let relay = bridge_channels_and_tcp(
            &mut up, down, &mut socket, &ctx.dpi_telemetry, &wake, 1024,
            TlsRecordFraming::new(), None, true, None, &abort, Some(&video),
        );
        let endpoints = async move {
            peer.write_all(&[1; 32768]).await.unwrap();
            peer.shutdown().await.unwrap();
            let mut received = 0;
            while let Some(data) = responses.recv().await {
                received += data.len();
            }
            drop(requests);
            assert_eq!(received, 32768);
        };
        let (result, ()) = tokio::time::timeout(Duration::from_secs(3), async {
            tokio::join!(relay, endpoints)
        }).await.unwrap();
        result.unwrap();
        assert_eq!(
            ctx.sample_dpi_counters(None).video_tcp.unwrap().bytes,
            32768 + 1024 - 16384
        );
        ctx.reset_direct_udp();
        video.video_window.unwrap().queued(33792, 99999, Instant::now());
        assert!(ctx.sample_dpi_counters(None).video_tcp.is_none());
        assert_eq!(ctx.tun_telemetry.direct_quic.snapshot().fallback, 0);
    }

    #[tokio::test]
    async fn tun_autopilot_excludes_other_relays_but_keeps_all_ui_bytes() {
        let ctx = TunSharedContext::new(TunRouterConfig { dpi_only: true, ..Default::default() });
        let config = Arc::clone(&ctx.dpi_cfg.read());
        let epoch = ctx.tun_telemetry.direct_quic.epoch();
        let telemetry = &ctx.dpi_telemetry;
        let wake = Arc::new(Notify::new());
        let abort = Arc::new(AtomicBool::new(false));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        // Proxy, plain passthrough, and a connection with a DPI first response.
        for (is_dpi, first_len, expected) in [(false, 0, 0), (true, 0, 0), (true, 1, 65_536)] {
            let mut socket = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
            let (mut peer, _) = listener.accept().await.unwrap();
            let (tx, mut requests) = mpsc::channel(1);
            let (responses, mut rx) = mpsc::channel(2);
            let relay = bridge_channels_and_tcp(
                &mut requests, responses, &mut socket, telemetry, &wake, first_len,
                TlsRecordFraming::new(), None, is_dpi,
                Some(FlowProof { ctx: &ctx, epoch, config: &config }), &abort, None,
            );
            let endpoints = async move {
                drop(tx);
                assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
                let writer = async {
                    peer.write_all(&vec![1; 65_536]).await.unwrap();
                    peer.shutdown().await.unwrap();
                };
                let reader = async {
                    let mut received = 0;
                    while let Some(data) = rx.recv().await {
                        received += data.len();
                    }
                    assert_eq!(received, 65_536);
                };
                tokio::join!(writer, reader);
            };
            let (result, ()) = tokio::time::timeout(Duration::from_secs(3), async {
                tokio::join!(relay, endpoints)
            }).await.unwrap();
            result.unwrap();
            assert_eq!(telemetry.sample_counters().rx_bytes, expected);
            assert_eq!(
                ctx.sample_dpi_counters(None).verified_flows,
                Some((epoch, u64::from(expected > 0)))
            );
        }
        assert_eq!(telemetry.rx_bytes.load(Ordering::Relaxed), 3 * 65_536);
    }

    fn test_bridge(dst: &str) -> ActiveFlowBridge {
        let dst = dst.parse::<SocketAddr>().unwrap();
        ActiveFlowBridge::new(crate::ParsedTcpSyn {
            src_ip: [10, 10, 10, 1].into(),
            src_port: 50123,
            dst_ip: dst.ip(),
            dst_port: dst.port(),
        })
    }

    fn exercise_full_tcp_buffer(reset: bool, partial: bool) {
        let now = SmolInstant::from_millis(0);
        let ip = Ipv4Address::new(10, 0, 0, 1);
        let mut phy = QueuePhyDevice::new(1500);
        let mut iface = Interface::new(IfaceConfig::new(HardwareAddress::Ip), &mut phy, now);
        iface.update_ip_addrs(|ips| ips.push(IpCidr::new(ip.into(), 24)).unwrap());
        let mut sockets = SocketSet::new(Vec::new());
        let buf = || SmolSocketBuffer::new(vec![0u8; 128]);
        let mut server = SmolTcpSocket::new(buf(), buf());
        server.listen((ip, 443)).unwrap();
        let handle = sockets.add(server);
        let mut client = SmolTcpSocket::new(buf(), buf());
        client.connect(iface.context(), (ip, 443), 50001).unwrap();
        sockets.add(client);
        for _ in 0..4 {
            phy.rx_queue.append(&mut phy.tx_queue);
            let _ = iface.poll(now, &mut phy, &mut sockets);
        }
        let sock = sockets.get_mut::<SmolTcpSocket>(handle);
        assert_eq!(sock.state(), SmolTcpState::Established);
        assert_eq!(sock.send_slice(&[1; 128]).unwrap(), 128);
        assert!(!sock.can_send());
        let mut flow = test_bridge("10.0.0.1:443");
        let (lifetime, _ended) = oneshot::channel();
        flow.upstream_lifetime = Some(lifetime);
        let (tx, rx) = mpsc::channel(1);
        flow.down_rx = rx;
        if partial {
            flow.pending_down_chunk = Some((vec![2; 32], 16));
        } else {
            tx.try_send(vec![3; 16]).unwrap();
        }
        flow.abort_on_eof.store(reset, Ordering::Release);
        drop(tx);
        let mut flows = LocalTcpFlows::default();
        flows.insert(handle, flow);
        let aborted = service_active_tcp_flows(
            &mut sockets, &mut flows, &Arc::new(TunSharedContext::new(TunRouterConfig::default())),
            &Arc::new(Notify::new()), &Arc::new(Semaphore::new(1)),
        );
        if reset {
            assert_eq!(aborted, vec![handle]);
            phy.tx_queue.clear();
            let _ = iface.poll(now, &mut phy, &mut sockets);
            assert!(phy.tx_queue.iter().any(|p| p.len() >= 40 && p[33] & 4 != 0));
        } else {
            assert!(aborted.is_empty());
            assert_eq!(sockets.get::<SmolTcpSocket>(handle).state(), SmolTcpState::Established);
            assert_eq!(flows.bridges[&handle].pending_down_chunk.is_some(), partial);
            assert_eq!(flows.bridges[&handle].down_rx.is_empty(), partial);
        }
    }

    #[test]
    fn full_tcp_buffer_reset_bypasses_partial_chunk() {
        exercise_full_tcp_buffer(true, true);
    }

    #[test]
    fn full_tcp_buffer_reset_bypasses_queue() {
        exercise_full_tcp_buffer(true, false);
    }

    #[test]
    fn full_tcp_buffer_fin_preserves_pending_data() {
        exercise_full_tcp_buffer(false, true);
        exercise_full_tcp_buffer(false, false);
    }

    #[tokio::test]
    async fn tun_tcp_collects_fragmented_header_and_preserves_coalesced_bytes() {
        let record = vela_proto::build_fake_tls_client_hello("example.org", 1800, 17);
        for split in 1..=5 {
            let (tx, mut rx) = mpsc::channel(4);
            tx.send(record[..split].to_vec()).await.unwrap();
            tx.send(record[split..37].to_vec()).await.unwrap();
            let mut last = record[37..].to_vec();
            last.extend_from_slice(b"tail");
            tx.send(last).await.unwrap();
            tx.send(b"next".to_vec()).await.unwrap();
            let first = read_initial_burst(&mut rx, Duration::from_secs(1)).await.unwrap();
            assert_eq!(vela_proto::extract_sni_hostname(&first), Some("example.org"));
            assert_eq!(&first[..record.len()], record);
            assert_eq!(&first[record.len()..], b"tail");
            assert_eq!(rx.try_recv().unwrap(), b"next");
        }
    }

    #[tokio::test]
    async fn tun_tcp_late_tail_and_half_close_reach_server_once() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ctx = Arc::new(TunSharedContext::new(TunRouterConfig::default()));
        let wakeup = Arc::new(Notify::new());
        let abort = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::channel(4);
        let (reply_tx, mut replies) = mpsc::channel(4);
        let hello = vela_proto::build_fake_tls_client_hello("example.org", 384, 19);
        tx.send(hello[..2].to_vec()).await.unwrap();
        tx.send(hello[2..31].to_vec()).await.unwrap();
        let relay = run_upstream_flow_task(
            listener.local_addr().unwrap(), 50123, rx, reply_tx, &ctx, &wakeup, &abort, None,
        );
        let endpoints = async {
            let (mut peer, _) = listener.accept().await.unwrap();
            let mut first = [0; 31];
            peer.read_exact(&mut first).await.unwrap();
            assert_eq!(first, hello[..31]);
            // Deliberately hold the remainder until the relay has already
            // forwarded the prefix. The peer cannot reply until it sees FIN.
            tx.send(hello[31..].to_vec()).await.unwrap();
            drop(tx);
            let mut tail = Vec::new();
            peer.read_to_end(&mut tail).await.unwrap();
            assert_eq!(tail, hello[31..]);
            peer.write_all(b"response").await.unwrap();
            peer.shutdown().await.unwrap();
            let mut received = Vec::new();
            while let Some(bytes) = replies.recv().await {
                received.extend_from_slice(&bytes);
            }
            assert_eq!(received, b"response");
        };
        let (result, ()) = tokio::time::timeout(Duration::from_secs(3), async {
            tokio::join!(relay, endpoints)
        }).await.expect("late client bytes and the reply must cross the relay");
        result.unwrap();
        assert!(!abort.load(Ordering::Acquire));
    }

    #[tokio::test]
    async fn tun_tcp_does_not_wait_on_non_tls_or_oversized_record() {
        for bytes in [&b"GET /"[..], b"\x16\x04", b"\x16\x03\x03\xff\xff"] {
            let (tx, mut rx) = mpsc::channel(2);
            tx.send(bytes.to_vec()).await.unwrap();
            tx.send(b"next".to_vec()).await.unwrap();
            assert_eq!(read_initial_burst(&mut rx, Duration::from_secs(1)).await.unwrap(), bytes);
            assert_eq!(rx.try_recv().unwrap(), b"next");
        }
    }

    fn discord_discovery() -> [u8; 74] {
        let mut discovery = [0; 74];
        discovery[..8].copy_from_slice(&[0, 1, 0, 70, 1, 2, 3, 4]);
        discovery
    }

    #[tokio::test(flavor = "current_thread")]
    async fn discord_voice_one_router_batch_reaches_one_loopback_peer() {
        check_voice_batch(false).await;
        check_voice_batch(true).await;
    }

    async fn check_voice_batch(existing_flow: bool) {
        let ctx = Arc::new(TunSharedContext::new(TunRouterConfig {
            dpi_only: true, ..Default::default()
        }));
        let nat = Arc::new(Mutex::new(HashMap::new()));
        let (output, mut replies) = mpsc::channel(2);
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = server.local_addr().unwrap();
        let client = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let mut peer = None;
        let mut buf = [0; 128];
        let wait = Duration::from_secs(2);
        if existing_flow {
            relay_non_warp_udp(
                client, 55555, target.ip(), target.port(), Vec::new(), None, &nat, &ctx, &output,
            );
            let (n, sender) = tokio::time::timeout(wait, server.recv_from(&mut buf))
                .await.unwrap().unwrap();
            assert_eq!(n, 0);
            peer = Some(sender);
        }
        let mut packets = vec![discord_discovery().to_vec()];
        for seq in 1..64 {
            packets.push(vec![0x80, 120, 0, seq, 0, 0, 0, seq, 1, 2, 3, 4, 5]);
        }
        // The router can dispatch 64 consecutive packets before the worker gets a turn.
        for packet in &packets {
            relay_non_warp_udp(
                client, 55555, target.ip(), target.port(), packet.clone(), None, &nat, &ctx, &output,
            );
        }
        for (index, packet) in packets.iter().enumerate() {
            let (n, sender) = tokio::time::timeout(wait, server.recv_from(&mut buf))
                .await.unwrap_or_else(|_| panic!("missing packet {index}")).unwrap();
            assert_eq!(*peer.get_or_insert(sender), sender);
            assert_eq!(&buf[..n], packet);
        }
        server.send_to(&packets[1], peer.unwrap()).await.unwrap();
        let reply = tokio::time::timeout(wait, replies.recv()).await.unwrap().unwrap();
        let udp = parse_l3_udp(&reply).unwrap();
        assert_eq!((udp.src_ip, udp.src_port), (target.ip(), target.port()));
        assert_eq!((udp.dst_ip, udp.dst_port), (client, 55555));
        assert_eq!(udp.payload, packets[1]);
        assert_eq!(close_udp_relays(&nat).await, 1);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn telegram_call_stun_443_preserves_warp_and_quic_policy() {
        for mode in [TunWarpMode::SelectiveSplit, TunWarpMode::FullTunnel] {
            let ctx = Arc::new(TunSharedContext::new(TunRouterConfig {
                drop_quic_on_443: true, ..Default::default()
            }));
            ctx.configure_warp(mode, Some(handover_test_config()), vec![]);
            attach_test_awg(&ctx);
            let mut phy = QueuePhyDevice::new(1280);
            let now = || SmolInstant::from_micros(0);
            let mut iface = Interface::new(IfaceConfig::new(HardwareAddress::Ip), &mut phy, now());
            let (output, mut replies) = mpsc::channel(16);
            let client = IpAddr::V4(Ipv4Addr::new(172, 16, 0, 2));
            let dest = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
            // No yield to the local test tunnel. Observe only queue admission and ICMP.
            let mut route = |port, payload: &[u8]| {
                let packet = build_l3_udp_packet(client, port, dest, 443, payload).unwrap();
                let before = ctx.tun_telemetry.warp_routed_packets.load(Ordering::Relaxed);
                handle_inbound_l3_packet(
                    packet, &mut phy, &mut iface, &now, &mut SocketSet::new(vec![]),
                    &mut LocalTcpFlows::default(), &Arc::new(Mutex::new(HashMap::new())),
                    &mut HashMap::new(), &mut dns_window::Pending::default(), &ctx,
                    &Arc::new(Semaphore::new(1)), &output,
                );
                let after = ctx.tun_telemetry.warp_routed_packets.load(Ordering::Relaxed);
                (after - before, replies.try_recv().is_ok())
            };
            let stun = [0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
            let rtp = [0x80, 120, 0, 1, 0, 0, 0, 1, 1, 2, 3, 4, 5];
            let quic = [0xc3, 0, 0, 0, 1, 8, 1, 2];
            assert_eq!(route(55555, &rtp), (0, true));
            assert_eq!(route(55555, &stun), (1, false), "{mode:?} STUN");
            assert_eq!(route(55555, &rtp), (1, false), "{mode:?} media");
            assert_eq!(route(55556, &rtp), (0, true));
            assert_eq!(route(55555, &quic), (0, true));
            let peer = crate::ParsedL3Udp { src_ip: client, src_port: 55555, dst_ip: dest, dst_port: 443, payload: &stun };
            let candidate = ctx.call_udp.lock().outgoing(&peer, Instant::now()).unwrap();
            ctx.reset_direct_udp();
            ctx.call_udp.lock().sent(mode.as_str(), candidate, true, Instant::now());
            assert_eq!(route(55555, &rtp), (0, true));
            assert_eq!(route(55555, &stun), (1, false));
            ctx.stop_warp_tunnel();
            assert_eq!(route(55555, &rtp), (0, true));
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn discord_voice_443_requires_discovery_and_matching_rtp_in_direct_dpi() {
        let ctx = Arc::new(TunSharedContext::new(TunRouterConfig {
            dpi_only: true, drop_quic_on_443: true, ..Default::default()
        }));
        let nat = Arc::new(Mutex::new(HashMap::new()));
        let mut phy = QueuePhyDevice::new(1280);
        let now = || SmolInstant::from_micros(0);
        let mut iface = Interface::new(IfaceConfig::new(HardwareAddress::Ip), &mut phy, now());
        let (output, mut replies) = mpsc::channel(16);
        let client = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let dest = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
        // No await: inspect the queued relay before a physical socket can be opened.
        let mut dropped = |port, payload: &[u8]| {
            let packet = build_l3_udp_packet(client, port, dest, 443, payload).unwrap();
            handle_inbound_l3_packet(
                packet, &mut phy, &mut iface, &now, &mut SocketSet::new(vec![]),
                &mut LocalTcpFlows::default(), &nat, &mut HashMap::new(),
                &mut dns_window::Pending::default(), &ctx, &Arc::new(Semaphore::new(1)), &output,
            );
            replies.try_recv().is_ok()
        };
        let mut rtp = [0x80, 120, 0, 1, 0, 0, 0, 1, 1, 2, 3, 4, 5];
        assert!(dropped(55555, &rtp));
        let mut invalid = discord_discovery();
        invalid[73] = 1;
        assert!(dropped(55555, &invalid));
        invalid[4..].fill(0);
        assert!(dropped(55555, &invalid));
        assert!(!dropped(55555, &discord_discovery()));
        assert_eq!(nat.lock().len(), 1);
        assert!(!dropped(55555, &rtp));
        let queued = || {
            let map = nat.lock();
            let tx = &map[&(client, 55555, dest, 443)].tx;
            tx.max_capacity() - tx.capacity()
        };
        assert_eq!(queued(), 2);
        assert!(dropped(55556, &rtp));
        rtp[11] = 9;
        assert!(dropped(55555, &rtp));
        assert!(dropped(55555, &[0xc3, 0, 0, 0, 1, 0, 0]));
        assert!(dropped(55555, &[0x40; 40]));
        assert_eq!(queued(), 2);
        nat.lock().clear();
        rtp[11] = 4;
        assert!(dropped(55555, &rtp));
        ctx.reload(TunRouterConfig::default());
        assert!(dropped(55555, &discord_discovery()));
        ctx.reload(TunRouterConfig { dpi_only: true, ..Default::default() });
        for mode in [TunWarpMode::SelectiveSplit, TunWarpMode::FullTunnel] {
            ctx.warp_mode.store(mode as u8, Ordering::Release);
            assert!(dropped(55555, &discord_discovery()));
        }
        assert!(nat.lock().is_empty());
    }

    #[tokio::test]
    async fn direct_udp_relays_empty_datagrams_without_closing_the_flow() {
        let ctx = Arc::new(TunSharedContext::new(TunRouterConfig::default()));
        let nat = Arc::new(Mutex::new(HashMap::new()));
        let (output, mut replies) = mpsc::channel(2);
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = server.local_addr().unwrap();
        let client = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        relay_non_warp_udp(
            client, 55555, target.ip(), target.port(), Vec::new(), None, &nat, &ctx, &output,
        );
        let mut buf = [0; 16];
        let wait = Duration::from_secs(2);
        let (len, peer) = tokio::time::timeout(wait, server.recv_from(&mut buf))
            .await.unwrap().unwrap();
        assert_eq!(len, 0);

        for expected in [b"".as_slice(), b"second"] {
            server.send_to(expected, peer).await.unwrap();
            let packet = tokio::time::timeout(wait, replies.recv()).await.unwrap().unwrap();
            let udp = parse_l3_udp(&packet).unwrap();
            assert_eq!((udp.src_ip, udp.src_port), (target.ip(), target.port()));
            assert_eq!((udp.dst_ip, udp.dst_port), (client, 55555));
            assert_eq!(udp.payload, expected);
        }
        assert_eq!(close_udp_relays(&nat).await, 1);
    }

    #[tokio::test]
    async fn tun_router_shuts_down_when_control_or_output_closes() {
        for close_control in [true, false] {
            let ctx = Arc::new(TunSharedContext::new(TunRouterConfig::default()));
            let (_input, inbound) = mpsc::channel(2);
            let (outbound, mut output) = mpsc::channel(2);
            let (shutdown, shutdown_rx) = watch::channel(false);
            let runtime = run_tun_packet_router(inbound, outbound, Arc::clone(&ctx), shutdown_rx);
            if close_control {
                drop(shutdown);
            } else {
                output.close();
            }
            tokio::time::timeout(Duration::from_secs(2), runtime).await.unwrap();
            assert!(!ctx.tun_telemetry.running.load(Ordering::Acquire));
        }
    }

    #[tokio::test]
    async fn tun_writer_releases_backpressure_when_control_closes() {
        let (output, mut unread) = mpsc::channel(1);
        output.send(vec![1]).await.unwrap();
        let (control, mut shutdown) = watch::channel(false);
        let mut pending = Box::pin(send_tun_packet_until_shutdown(&output, vec![2], &mut shutdown));

        assert!(tokio::time::timeout(Duration::from_millis(5), pending.as_mut()).await.is_err());
        drop(control);
        assert!(!tokio::time::timeout(Duration::from_secs(2), pending).await.unwrap());
        assert_eq!(unread.try_recv().unwrap(), vec![1]);
        assert!(matches!(unread.try_recv(), Err(mpsc::error::TryRecvError::Empty)));
    }

    #[tokio::test]
    async fn udp_handover_closes_socket_and_reopens_same_flow_with_new_policy() {
        let ctx = Arc::new(TunSharedContext::new(TunRouterConfig {
            drop_quic_on_443: false,
            ..TunRouterConfig::default()
        }));
        let set_strategy = |args| {
            let parsed = vela_dpi::parse_byedpi_strategy(args).unwrap();
            let groups = vela_dpi::build_genomes_from_dsl(&parsed, &vela_dpi::DpiUserOverrides::default());
            ctx.apply_custom_dpi_cascade(DpiProfilePreset::AutoBalanced, groups).unwrap();
        };
        let nat = Arc::new(Mutex::new(HashMap::new()));
        let (out, _replies) = mpsc::channel(4);
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = server.local_addr().unwrap();
        let mut initial = vec![0x42; 1200];
        initial[0] = 0xc0;
        initial[1..5].copy_from_slice(&vela_proto::QUIC_V1_VERSION.to_be_bytes());
        initial[5] = 8;
        let send = || {
            let policy = udp_decoy_policy(&ctx.dpi_cfg.read().groups, 443, false, false);
            relay_non_warp_udp(
                Ipv4Addr::new(192, 0, 2, 1).into(), 55555, target.ip(), target.port(),
                initial.clone(), policy, &nat, &ctx, &out,
            );
        };
        let mut buf = [0; 1500];
        let mut generation = ctx.direct_udp_gen.load(Ordering::Acquire);
        set_strategy("-a1");
        send();
        let (first_len, old_peer) = tokio::time::timeout(Duration::from_secs(2), server.recv_from(&mut buf))
            .await.unwrap().unwrap();
        assert_eq!(first_len, 192);
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), server.recv_from(&mut buf))
            .await.unwrap().unwrap();
        assert_eq!(&buf[..n], initial);

        set_strategy("-a3 --quic-rand");
        ctx.notify_warp_control(AwgControlEvent::Handover { network_key: "cell_test".into() });
        sync_udp_relays(&ctx, &nat, &mut generation).await;
        assert!(nat.lock().is_empty());
        let _reuse = std::net::UdpSocket::bind(old_peer).expect("old relay socket was closed");

        send();
        let mut cids = HashSet::new();
        for _ in 0..3 {
            let (n, peer) = tokio::time::timeout(Duration::from_secs(2), server.recv_from(&mut buf))
                .await.unwrap().unwrap();
            assert_ne!(peer, old_peer);
            assert_eq!(n, 192);
            cids.insert(buf[6..14].to_vec());
        }
        assert_eq!(cids.len(), 3);
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), server.recv_from(&mut buf))
            .await.unwrap().unwrap();
        assert_eq!(&buf[..n], initial);
        assert_eq!(close_udp_relays(&nat).await, 1);
    }

    #[test]
    fn udp_count_and_cid_randomization_can_be_enabled_independently() {
        for (args, copies, randomize_cid) in [("-a3", 3, false), ("--quic-rand", 1, true)] {
            let parsed = vela_dpi::parse_byedpi_strategy(args).unwrap();
            let groups = vela_dpi::build_genomes_from_dsl(&parsed, &vela_dpi::DpiUserOverrides::default());
            let policy = udp_decoy_policy(&groups, 443, false, false).unwrap();
            assert_eq!(policy.copies, copies);
            assert_eq!(policy.randomize_cid, randomize_cid);
            assert!(policy.custom);
        }
    }

    #[tokio::test]
    async fn direct_udp_sends_configured_quic_decoys_and_relays_original_once() {
        let args = vela_dpi::parse_byedpi_strategy("-s1 -a3 --quic-rand").unwrap();
        let groups = vela_dpi::build_genomes_from_dsl(&args, &vela_dpi::DpiUserOverrides::default());
        assert!(udp_decoy_policy(&groups, 53, false, false).is_none());
        assert!(udp_decoy_policy(&groups, 443, true, false).is_none());
        assert!(udp_decoy_policy(&groups, 443, false, true).is_none());
        let policy = udp_decoy_policy(&groups, 443, false, false).unwrap();
        assert_eq!(policy.copies, 3);
        assert!(policy.randomize_cid);
        assert!(!policy.matches_initial(b"other UDP payload"));
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = server.local_addr().unwrap();
        let nat = Arc::new(Mutex::new(HashMap::new()));
        let ctx = Arc::new(TunSharedContext::new(TunRouterConfig::default()));
        let (out, _replies) = mpsc::channel(4);
        let src = Ipv4Addr::new(192, 0, 2, 1).into();
        let mut initial = vec![0x42; 1200];
        initial[0] = 0xc0;
        initial[1..5].copy_from_slice(&vela_proto::QUIC_V1_VERSION.to_be_bytes());
        initial[5] = 8;
        initial[0] = 0xe0;
        assert!(!policy.matches_initial(&initial));
        initial[0] = 0xc0;
        let send = || relay_non_warp_udp(
            src, 55555, target.ip(), target.port(), initial.clone(), Some(policy), &nat, &ctx, &out,
        );
        send();
        let mut buf = [0; 1500];
        let mut cids = HashSet::new();
        for _ in 0..3 {
            let (n, _) = tokio::time::timeout(Duration::from_secs(2), server.recv_from(&mut buf))
                .await.unwrap().unwrap();
            assert_eq!(n, 192);
            assert_eq!(&buf[1..5], &vela_proto::QUIC_V2_VERSION.to_be_bytes());
            cids.insert(buf[6..14].to_vec());
        }
        assert_eq!(cids.len(), 3);
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), server.recv_from(&mut buf))
            .await.unwrap().unwrap();
        assert_eq!(&buf[..n], initial);
        send();
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), server.recv_from(&mut buf))
            .await.unwrap().unwrap();
        assert_eq!(&buf[..n], initial);
    }

    #[tokio::test]
    async fn removing_tcp_flow_cancels_pending_upstream_handshake() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ctx = Arc::new(TunSharedContext::new(TunRouterConfig {
            mirrly_socks5_port: listener.local_addr().unwrap().port(),
            ..TunRouterConfig::default()
        }));
        let mut flow = test_bridge("149.154.167.51:443");
        let wakeup = Arc::new(Notify::new());
        flow.spawn_upstream(&ctx, &wakeup, &Arc::new(Semaphore::new(1)));
        let (mut peer, _) = tokio::time::timeout(Duration::from_secs(2), listener.accept())
            .await
            .unwrap()
            .unwrap();
        let mut greeting = [0; 3];
        tokio::time::timeout(Duration::from_secs(2), peer.read_exact(&mut greeting))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(greeting, [5, 1, 0]);

        flow.up_tx = None;
        // A client FIN is not a full teardown. The upstream may still send data.
        assert!(tokio::time::timeout(Duration::from_millis(40), peer.read_u8()).await.is_err());
        assert_eq!(ctx.tun_telemetry.active_tcp_flows.load(Ordering::Relaxed), 1);
        drop(flow);

        let mut byte = [0; 1];
        let received = tokio::time::timeout(Duration::from_secs(1), peer.read(&mut byte))
            .await
            .expect("closing the client flow must release a stalled upstream before its timeout")
            .unwrap();
        assert_eq!(received, 0);
        tokio::time::timeout(Duration::from_secs(1), wakeup.notified()).await.unwrap();
        assert_eq!(ctx.tun_telemetry.active_tcp_flows.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn orderly_tcp_flow_finish_drains_queued_client_data() {
        tokio::time::timeout(Duration::from_secs(2), async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let ctx = Arc::new(TunSharedContext::new(TunRouterConfig {
                mirrly_socks5_port: listener.local_addr().unwrap().port(),
                ..TunRouterConfig::default()
            }));
            let mut flow = test_bridge("149.154.167.51:443");
            flow.spawn_upstream(&ctx, &Arc::new(Notify::new()), &Arc::new(Semaphore::new(1)));
            let (mut peer, _) = listener.accept().await.unwrap();
            let mut greeting = [0; 3];
            peer.read_exact(&mut greeting).await.unwrap();
            peer.write_all(&[5, 0]).await.unwrap();
            let mut connect = [0; 10];
            peer.read_exact(&mut connect).await.unwrap();
            peer.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).await.unwrap();
            peer.shutdown().await.unwrap();
            assert!(flow.down_rx.recv().await.is_none());

            flow.up_tx.as_ref().unwrap().try_send(b"final".to_vec()).unwrap();
            flow.upstream_eof = true;
            flow.finish_upstream();
            drop(flow);

            let mut received = [0; 5];
            peer.read_exact(&mut received).await.unwrap();
            assert_eq!(&received, b"final");
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn virtual_tcp_dns_accepts_split_and_pipelined_frames_in_offline_full_awg() {
        assert!(is_virtual_tcp_dns(SocketAddr::new(vela_dns::VIRTUAL_TUN_DNS_V4.into(), 53)));
        assert!(is_virtual_tcp_dns(SocketAddr::new(vela_dns::VIRTUAL_TUN_DNS_V6.into(), 53)));
        assert!(!is_virtual_tcp_dns("1.1.1.1:53".parse().unwrap()));
        assert!(!is_virtual_tcp_dns(SocketAddr::new(vela_dns::VIRTUAL_TUN_DNS_V6.into(), 853)));
        let ctx = TunSharedContext::new(TunRouterConfig::default());
        ctx.warp_mode.store(TunWarpMode::FullTunnel as u8, Ordering::Release);
        let mut bytes = Vec::new();
        for (id, host) in [(31, "example.test"), (32, "resolver.arpa")] {
            let query = vela_dns::build_dns_query(id, host, vela_dns::DNS_QTYPE_A).unwrap();
            bytes.extend_from_slice(&(query.len() as u16).to_be_bytes());
            bytes.extend_from_slice(&query);
        }
        let (tx, rx) = mpsc::channel(4);
        let (reply_tx, mut reply_rx) = mpsc::channel(4);
        tx.send(bytes[..1].to_vec()).await.unwrap();
        tx.send(bytes[1..7].to_vec()).await.unwrap();
        tx.send(bytes[7..].to_vec()).await.unwrap();
        drop(tx);
        serve_virtual_tcp_dns(rx, reply_tx, &ctx, &Notify::new(), &Semaphore::new(1)).await;
        for (id, rcode) in [(31, 2), (32, 3)] {
            let response = reply_rx.recv().await.unwrap();
            assert_eq!(u16::from_be_bytes([response[0], response[1]]) as usize, response.len() - 2);
            assert_eq!(u16::from_be_bytes([response[2], response[3]]), id);
            assert_eq!(response[5] & 15, rcode);
            assert_eq!(&response[6..8], &[0, 1]);
        }
        assert!(reply_rx.recv().await.is_none());
    }

    #[tokio::test]
    async fn offline_full_awg_returns_servfail_to_udp_virtual_dns() {
        let ctx = Arc::new(TunSharedContext::new(TunRouterConfig::default()));
        ctx.warp_mode.store(TunWarpMode::FullTunnel as u8, Ordering::Release);
        let (input, inbound) = mpsc::channel(2);
        let (outbound, mut output) = mpsc::channel(2);
        let (shutdown, shutdown_rx) = watch::channel(false);
        let runtime = tokio::spawn(run_tun_packet_router(inbound, outbound, ctx, shutdown_rx));
        let query = vela_dns::build_dns_query(7, "standard.test", vela_dns::DNS_QTYPE_A).unwrap();
        let client = IpAddr::V4(Ipv4Addr::new(172, 16, 0, 2));
        let server = IpAddr::V4(vela_dns::VIRTUAL_TUN_DNS_V4);
        input.send(build_l3_udp_packet(client, 19000, server, 53, &query).unwrap()).await.unwrap();
        let response = tokio::time::timeout(Duration::from_millis(500), output.recv()).await.unwrap().unwrap();
        let udp = parse_l3_udp(&response).unwrap();
        assert_eq!((udp.src_ip, udp.dst_ip, udp.src_port, udp.dst_port), (server, client, 53, 19000));
        assert_eq!(&udp.payload[..2], &query[..2]);
        assert_eq!(udp.payload[3] & 15, 2);
        assert_eq!(&udp.payload[4..6], &[0, 1]);
        shutdown.send(true).unwrap();
        runtime.await.unwrap();
    }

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

    pub(super) fn handover_test_config() -> AwgTunnelConfig {
        AwgTunnelConfig {
            endpoints: vec!["127.0.0.1:49999".parse().unwrap()],
            local_private_key: [1u8; 32],
            peer_public_key: [2u8; 32],
            preshared_key: [0u8; 32],
            warp_reserved: [10, 20, 30],
            address_v4: Ipv4Addr::new(172, 16, 0, 2),
            address_v6: None,
            network_key: "cell_1".into(),
            is_cloudflare_anycast: true,
            allow_endpoint_fallback: false,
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
            i1_preset: vela_awg::AwgI1Preset::Auto,
            custom_i_packets: Vec::new(),
            disable_i1_decoy: false,
            disable_junk: false,
        }
    }

    #[tokio::test]
    async fn awg_sample_json_reflects_live_handle_only() {
        let ctx = TunSharedContext::new(TunRouterConfig::default());
        let no_handle = ctx.snapshot_json();
        assert!(no_handle.contains(r#""awgSampleNetwork":"""#));
        let mut cfg = handover_test_config();
        cfg.network_key = "wifi_19".into();
        ctx.configure_warp(TunWarpMode::SelectiveSplit, Some(cfg), vec![]);
        let (tx, _rx) = mpsc::channel(8);
        ctx.start_configured_warp_tunnel(tx, Arc::new(Notify::new()));
        let live = ctx.snapshot_json();
        assert!(live.contains(r#""awgSampleNetwork":"wifi_19""#));
        for json in [&no_handle, &live] {
            assert!(json.contains(r#""awgTcpDataAgeMs":-1"#));
            assert!(json.contains(r#""awgIssueAgeMs":-1"#));
            assert!(json.contains(r#""awgIssue":"""#));
            assert!(json.contains(r#""awgIssueCount":0"#));
            assert!(json.contains(r#""awgTcpDataPackets":0"#));
        }
        ctx.stop_warp_tunnel();
        assert!(ctx.snapshot_json().contains(r#""awgSampleNetwork":"""#));
    }

    #[test]
    fn manual_dns_clear_forgets_degradation_and_routes_but_preserves_user_rules() {
        let tun = TunEngineController::new();
        let mut cfg = TunRouterConfig::default();
        cfg.dns_config.custom_bypass_domains = vec!["local.example".into()];
        tun.reload_config(cfg.clone());
        let resolver = &tun.ctx.dns_resolver;
        let ip = Ipv4Addr::new(192, 0, 2, 20);
        resolver.mark_media_ip_degraded(ip);
        resolver.mark_ru_gfe_range_degraded();
        resolver.bypass_domain_ips.insert_batch(&[ip]);
        tun.reload_config(cfg);
        assert!(resolver.is_media_ip_degraded(ip));
        assert!(resolver.bypass_domain_ips.contains(ip));
        tun.clear_dns_cache();
        assert!(!resolver.is_media_ip_degraded(ip));
        assert!(!resolver.is_ru_gfe_range_degraded());
        assert!(!resolver.bypass_domain_ips.contains(ip));
        assert!(resolver.is_custom_bypass_domain("local.example"));
    }

    #[tokio::test]
    async fn handover_before_awg_publication_survives_reapplying_current_settings() {
        let ctx = TunSharedContext::new(TunRouterConfig::default());
        let mut cfg = handover_test_config();
        ctx.configure_warp(TunWarpMode::SelectiveSplit, Some(cfg.clone()), vec![]);
        let generation = ctx.warp_gen.load(Ordering::Acquire);
        assert!(ctx.warp_handle.lock().is_none());

        cfg.network_key = "wifi_2".into();
        cfg.screen_on = false;
        ctx.notify_warp_control(AwgControlEvent::Handover {
            network_key: cfg.network_key.clone(),
        });
        ctx.notify_warp_control(AwgControlEvent::ScreenState { screen_on: false });
        {
            let saved = ctx.warp_cfg.read();
            let saved = saved.as_ref().unwrap();
            assert_eq!(saved.network_key, cfg.network_key);
            assert!(!saved.screen_on);
        }

        let (tx, _rx) = mpsc::channel(8);
        ctx.start_configured_warp_tunnel(tx, Arc::new(Notify::new()));
        assert!(ctx.warp_handle.lock().is_some());
        let udp_generation = ctx.direct_udp_gen.load(Ordering::Acquire);
        let peer = IpAddr::V4(Ipv4Addr::new(95, 161, 76, 100));
        ctx.record_warp_voip_udp_ip(peer);
        ctx.configure_warp(TunWarpMode::SelectiveSplit, Some(cfg), vec![]);
        assert_eq!(ctx.warp_gen.load(Ordering::Acquire), generation);
        assert_eq!(ctx.direct_udp_gen.load(Ordering::Acquire), udp_generation);
        assert!(ctx.is_warp_voip_udp_ip(peer));
        ctx.stop_warp_tunnel();
    }

    #[test]
    fn configure_warp_reuses_live_awg_and_voip_peers_across_hybrid_and_full_tunnel() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let ctx = TunSharedContext::new(TunRouterConfig::default());
            let base_cfg = handover_test_config();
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

    #[test]
    fn full_warp_custom_private_dns_nat_rewrites_and_allows_server_dns() {
        let cnt = AtomicU64::new(0);
        let private_dns = Ipv4Addr::new(10, 8, 0, 1);
        let mut dns_pkt = build_l3_udp_packet(
            IpAddr::V4(Ipv4Addr::new(10, 10, 10, 1)),
            54321,
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 3)),
            53,
            b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03dns\x00\x00\x01\x00\x01",
        )
        .unwrap();
        assert!(l3_nat::rewrite_ipv4_dst(&mut dns_pkt, private_dns));
        assert!(l3_nat::is_disallowed_warp_dst(&dns_pkt));
        assert!(!l3_nat::is_disallowed_warp_dst_allowing_dns(
            &dns_pkt,
            Some(private_dns)
        ));
        assert!(l3_nat::translate_outbound_for_warp_allowing_dns(
            &mut dns_pkt,
            Ipv4Addr::new(172, 16, 0, 2),
            None,
            Some(private_dns),
            &cnt,
        ));
        assert_eq!(&dns_pkt[12..16], &[172, 16, 0, 2]);
        assert_eq!(&dns_pkt[16..20], &private_dns.octets());

        // Other private IP or non-53 port to the DNS server remain blocked
        let other_dns = build_l3_udp_packet(
            IpAddr::V4(Ipv4Addr::new(10, 10, 10, 1)),
            54322,
            IpAddr::V4(Ipv4Addr::new(10, 8, 0, 2)),
            53,
            b"q",
        )
        .unwrap();
        assert!(l3_nat::is_disallowed_warp_dst_allowing_dns(
            &other_dns,
            Some(private_dns)
        ));
        let non_dns_port = build_l3_udp_packet(
            IpAddr::V4(Ipv4Addr::new(10, 10, 10, 1)),
            54323,
            IpAddr::V4(private_dns),
            443,
            b"q",
        )
        .unwrap();
        assert!(l3_nat::is_disallowed_warp_dst_allowing_dns(
            &non_dns_port,
            Some(private_dns)
        ));
    }

    #[test]
    fn tun_router_redirects_stale_cached_youtube_ip_to_verified_youtube_proxy() {
        let proxy = Ipv4Addr::new(188, 130, 251, 99);
        let stale_google = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 217, 117, 4)), 443);
        assert_eq!(
            resolve_youtube_proxy_redirect(
                stale_google,
                Some("youtubei.googleapis.com"),
                Some(proxy)
            ),
            Some(SocketAddr::new(IpAddr::V4(proxy), 443))
        );
        // Same IP, non-YouTube SNI, non-443, non-Google IP, or missing proxy do not redirect
        assert_eq!(
            resolve_youtube_proxy_redirect(
                SocketAddr::new(IpAddr::V4(proxy), 443),
                Some("youtubei.googleapis.com"),
                Some(proxy)
            ),
            None
        );
        assert_eq!(
            resolve_youtube_proxy_redirect(stale_google, Some("example.com"), Some(proxy)),
            None
        );
        assert_eq!(
            resolve_youtube_proxy_redirect(
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 217, 117, 4)), 80),
                Some("youtubei.googleapis.com"),
                Some(proxy)
            ),
            None
        );
        assert_eq!(
            resolve_youtube_proxy_redirect(
                stale_google,
                Some("youtubei.googleapis.com"),
                None
            ),
            None
        );
    }

    pub(super) fn attach_test_awg(ctx: &TunSharedContext) {
        let (in_tx, _in_rx) = mpsc::channel::<Vec<u8>>(8);
        let dummy_cfg = AwgTunnelConfig {
            endpoints: vec!["127.0.0.1:49997".parse().unwrap()],
            local_private_key: [1u8; 32],
            peer_public_key: [2u8; 32],
            preshared_key: [0u8; 32],
            warp_reserved: [0u8; 3],
            address_v4: Ipv4Addr::new(172, 16, 0, 2),
            address_v6: None,
            network_key: "test_tg".into(),
            is_cloudflare_anycast: true,
            allow_endpoint_fallback: false,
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
            i1_preset: vela_awg::AwgI1Preset::Auto,
            custom_i_packets: Vec::new(),
            disable_i1_decoy: false,
            disable_junk: false,
        };
        let awg_handle = spawn_awg_tunnel_on_current_runtime(
            dummy_cfg,
            Arc::clone(&ctx.warp_degrad_cache),
            in_tx,
            Arc::new(Notify::new()),
        );
        awg_handle.telemetry.connected.store(true, Ordering::Release);
        *ctx.warp_handle.lock() = Some(awg_handle);
    }

    #[test]
    fn telegram_socks5_failover_latches_only_in_selective_split_when_awg_connected() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let ctx = TunSharedContext::new(TunRouterConfig::default());
            attach_test_awg(&ctx);

            // Disabled mode must never latch
            assert!(!ctx.record_telegram_socks5_failure());
            assert!(!ctx.record_telegram_socks5_failure());
            assert!(!ctx.is_telegram_warp_failover_active());

            // Reset and switch to SelectiveSplit with connected AWG
            ctx.record_telegram_socks5_ok();
            ctx.warp_mode
                .store(TunWarpMode::SelectiveSplit as u8, Ordering::Release);
            assert!(!ctx.record_telegram_socks5_failure());
            assert!(!ctx.is_telegram_warp_failover_active());
            assert!(ctx.record_telegram_socks5_failure());
            assert!(ctx.is_telegram_warp_failover_active());
            // Already latched -> returns false on subsequent failures
            assert!(!ctx.record_telegram_socks5_failure());

            // Success resets failover
            ctx.record_telegram_socks5_ok();
            assert!(!ctx.is_telegram_warp_failover_active());

            // Re-latch and verify reload resets failover
            assert!(!ctx.record_telegram_socks5_failure());
            assert!(ctx.record_telegram_socks5_failure());
            assert!(ctx.is_telegram_warp_failover_active());
            ctx.reload(TunRouterConfig::default());
            assert!(!ctx.is_telegram_warp_failover_active());

            ctx.stop_warp_tunnel();
        });
    }

    #[test]
    fn proven_google_gfe_rejects_ru_throttled_ips_and_builtin_warp_split_sni_excludes_ru_and_tg() {
        let ctx = TunSharedContext::new(TunRouterConfig::default());
        let ru_117 = Ipv4Addr::new(172, 217, 117, 4);
        let ru_152 = Ipv4Addr::new(142, 251, 152, 4);
        let clean_eu = Ipv4Addr::new(173, 194, 73, 91);

        ctx.record_proven_google_gfe_v4(ru_117);
        ctx.record_proven_google_gfe_v4(ru_152);
        assert!(ctx.snapshot_proven_google_gfe_v4().is_empty());

        ctx.record_proven_google_gfe_v4(clean_eu);
        assert_eq!(ctx.snapshot_proven_google_gfe_v4(), vec![clean_eu]);

        ctx.configure_warp(TunWarpMode::SelectiveSplit, None, vec![]);
        assert!(ctx.dns_resolver.should_route_host_via_warp_split("z-m-gateway.facebook.com"));
        assert!(ctx.dns_resolver.should_route_host_via_warp_split("discord.com"));
        assert!(!ctx.dns_resolver.should_route_host_via_warp_split("vk.com"));
        assert!(is_telegram_dc_ip(IpAddr::V4(Ipv4Addr::new(149, 154, 167, 51))));
    }

    #[test]
    fn full_tunnel_ipv6_dns_nat_roundtrip_and_hybrid_host_classifiers_work() {
        let mut nat: HashMap<u16, FullWarpDnsNatEntry> = HashMap::new();
        let p1 = allocate_full_warp_dns_nat_port(&nat, 51234);
        assert_eq!(p1, 51234);
        let client_v6 = IpAddr::V6("2606:4700:110:8d90::2".parse().unwrap());
        let server_v6 = IpAddr::V6(vela_dns::VIRTUAL_TUN_DNS_V6);
        let target_v4 = Ipv4Addr::new(1, 1, 1, 1);
        let query = vela_dns::build_dns_query(7, "standard.test", vela_dns::DNS_QTYPE_A).unwrap();
        nat.insert(
            p1,
            FullWarpDnsNatEntry {
                epoch: dns_window::Epoch { warp: 0, udp: 0 },
                client_ip: client_v6,
                client_port: 51234,
                server_ip: server_v6,
                target_dns_v4: target_v4,
                question: vela_dns::parse_dns_query(&query).unwrap(),
                cache_generation: None,
                ts: Instant::now(),
            },
        );
        // Second concurrent query on same client_port gets distinct NAT port
        let p2 = allocate_full_warp_dns_nat_port(&nat, 51234);
        assert_ne!(p2, p1);
        let answer_ip = Ipv4Addr::new(192, 0, 2, 1);
        let entry = nat.get(&p1).unwrap();
        let valid = vela_dns::synthesize_ipv4_a_reply(&query, &entry.question, answer_ip, 60);
        assert!(entry.question.matches_reply(&valid));
        for (old_id, old_name) in [(6, "standard.test"), (7, "previous.test")] {
            let old = vela_dns::build_dns_query(old_id, old_name, vela_dns::DNS_QTYPE_A).unwrap();
            let old_question = vela_dns::parse_dns_query(&old).unwrap();
            let old_reply = vela_dns::synthesize_ipv4_a_reply(&old, &old_question, answer_ip, 60);
            assert!(!entry.question.matches_reply(&old_reply));
        }
        // Rebuilt IPv6 reply preserves exact virtual DNS source and IPv6 client destination
        let reply_pkt = build_l3_udp_packet(server_v6, 53, client_v6, 51234, b"dns_ok").unwrap();
        let parsed = parse_l3_udp(&reply_pkt).unwrap();
        assert_eq!(parsed.src_ip, server_v6);
        assert_eq!(parsed.dst_ip, client_v6);
        assert_eq!(parsed.src_port, 53);
        assert_eq!(parsed.dst_port, 51234);
        assert_eq!(parsed.payload, b"dns_ok");

        // Control host vs thumbnail/video classification
        assert!(is_youtube_control_host("youtubei.googleapis.com"));
        assert!(is_youtube_control_host("www.youtube.com"));
        assert!(!is_youtube_control_host("i.ytimg.com"));
        assert!(!is_youtube_control_host("rr4---sn-gvnuxaxjvh-bvwz.googlevideo.com"));

        // Hybrid auto-learn exclusions protect RU domestic, YouTube, and OEM/telemetry hosts
        assert!(is_hybrid_auto_learn_excluded_host("vk.com"));
        assert!(is_hybrid_auto_learn_excluded_host("ru.hlth.io.mi.com"));
        assert!(is_hybrid_auto_learn_excluded_host("pipe.aria.microsoft.com"));
        assert!(is_hybrid_auto_learn_excluded_host("rr1---sn-test.googlevideo.com"));
        assert!(!is_hybrid_auto_learn_excluded_host("returnyoutubedislikeapi.com"));
        assert!(!is_hybrid_auto_learn_excluded_host("raw.githubusercontent.com"));
    }
}
