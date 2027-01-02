//! Async Smart-DNS & DoT/DoH resolver over `VpnService.protect` sockets with interleaved bootstrap,
//! 0-ms YouTube & DDR synthesis, AI Geo-IP split, and Android-TV-safe dual-clock media IP pinning.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use parking_lot::{Mutex, RwLock};
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::TlsConnector;
use vela_dpi::{ConnectedSocketOptions, sys::connect_protected_tcp};

use crate::codec::{
    DnsCacheTtls, ParsedDnsQuery, extract_ipv4_answers, inspect_dns_reply_for_cache,
    is_cacheable_dns_query, parse_dns_query, reorder_preferred_ipv4_in_place, rewrite_tx_id,
    synthesize_ipv4_a_reply, synthesize_nodata_reply, synthesize_nxdomain_reply,
};
use crate::{
    DNS_QTYPE_A, DNS_QTYPE_AAAA, DNS_QTYPE_HTTPS, DNS_QTYPE_SVCB, DnsRouteAction,
    classify_dns_query_with_game, interleave_bootstrap_pools, is_ai_geo_restricted_domain,
    is_default_warp_split_domain, is_google_owned_ipv4, is_ru_throttled_google_gfe_ipv4,
    is_russian_domestic_direct_domain, is_youtube_ecosystem_domain, matches_domain_suffix,
};

const MAX_DNS_WIRE_BYTES: usize = 4096;
const MAX_CACHE_ENTRIES: usize = 512;
const MAX_PINNED_MEDIA_IPS: usize = 256;
const MAX_WARP_SPLIT_IPS: usize = 1024;
const MAX_CACHE_TTL_SECS: u32 = 300;
const PINNED_MEDIA_TTL_SECS: u64 = 300;
const WARP_SPLIT_IP_TTL_SECS: u64 = 600;
const PER_UPSTREAM_DEADLINE_MS: u64 = 1_800;
const DEAD_UPSTREAM_COOLDOWN_SECS: u64 = 60;
const DOH_RACE_STAGGER_MS: u64 = 50;
const UDP53_TIMEOUT_MS: u64 = 800;

static LAST_DNS_ERR_LOG_MS: AtomicU64 = AtomicU64::new(0);
static LAST_AI_PROXY_DEAD_LOG_MS: AtomicU64 = AtomicU64::new(0);

const AI_PROXY_HEALTH_TTL_SECS: u64 = 300;
const AI_PROXY_PROBE_TIMEOUT_MS: u64 = 1_200;
const DEGRADED_MEDIA_IP_TTL_SECS: u64 = 180;
const MAX_HOST_BOOTSTRAP_TTL_SECS: u32 = 600;
const MAX_HOST_BOOTSTRAP_CACHE: usize = 32;
const GAME_DOH_FALLBACK_STAGGER_MS: u64 = 150;

#[derive(Debug, Clone, Copy)]
struct DotEndpoint {
    host: &'static str,
    ip: Ipv4Addr,
    port: u16,
}

const WEBSHIFT_DOT: &[DotEndpoint] = &[
    DotEndpoint { host: "d.webshiftvpn.ru", ip: Ipv4Addr::new(31, 31, 207, 68), port: 853 },
];
const MAGICDNS_DOT: &[DotEndpoint] = &[
    DotEndpoint { host: "dns.magicdns.ru", ip: Ipv4Addr::new(109, 120, 187, 249), port: 853 },
    DotEndpoint { host: "dns.magicdns.ru", ip: Ipv4Addr::new(217, 144, 190, 216), port: 853 },
];
const BEZMEZHAU_DOT: &[DotEndpoint] = &[
    DotEndpoint { host: "dns.bezmezhau.com", ip: Ipv4Addr::new(143, 20, 64, 55), port: 853 },
];
const COMSS_DOT: &[DotEndpoint] = &[
    DotEndpoint { host: "dns.comss.one", ip: Ipv4Addr::new(91, 107, 124, 176), port: 853 },
    DotEndpoint { host: "dns.comss.one", ip: Ipv4Addr::new(45, 8, 146, 108), port: 853 },
];
const NULLSPROXY_FALLBACK_IPS: &[Ipv4Addr] = &[
    Ipv4Addr::new(45, 139, 239, 56),
    Ipv4Addr::new(45, 139, 239, 54),
    Ipv4Addr::new(185, 211, 245, 131),
    Ipv4Addr::new(185, 175, 46, 137),
];

fn select_game_dns_candidates(
    resolved_ips: &[Ipv4Addr],
    fallback_ips: &[Ipv4Addr],
    max_count: usize,
) -> Vec<Ipv4Addr> {
    let mut out = Vec::with_capacity(max_count);
    for &ip in resolved_ips.iter().chain(fallback_ips.iter()) {
        if out.len() >= max_count {
            break;
        }
        if !out.contains(&ip) {
            out.push(ip);
        }
    }
    out
}

#[derive(Debug, Clone, Copy)]
struct DohEndpoint {
    host: &'static str,
    path: &'static str,
    ip: Ipv4Addr,
    port: u16,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DohRace {
    Standard,
    YoutubeAuto,
}

impl DohRace {
    // Same five healthy endpoints as before. Keep the two reserves dormant on
    // fast connections, but don't wait for three consecutive 1.8 s timeouts.
    fn plan(self, active: &mut Vec<DohEndpoint>, recent: Option<SocketAddr>) -> usize {
        if self == Self::Standard {
            return active.len().min(3);
        }
        active.truncate(5);
        if let Some(i) = active.iter().position(|e| Some(SocketAddr::new(e.ip.into(), e.port)) == recent) {
            active[..=i].rotate_right(1);
        }
        // A second address of one provider belongs behind independent hosts.
        for i in 1..active.len().min(3) {
            if let Some(next) = (i..active.len()).find(|&j| {
                !active[..i].iter().any(|e| e.host == active[j].host)
            }) {
                active[i..=next].rotate_right(1);
            }
        }
        active.len()
    }

    fn launch_ms(self, index: usize, in_flight: usize) -> u64 {
        // An immediate failure should not make a healthy reserve wait.
        if self == Self::YoutubeAuto && in_flight == 0 {
            return 0;
        }
        match (self, index) {
            (Self::YoutubeAuto, 3) => 500,
            (Self::YoutubeAuto, 4) => 700,
            _ => index as u64 * DOH_RACE_STAGGER_MS,
        }
    }
}

const ADGUARD_DOH: &[DohEndpoint] = &[
    DohEndpoint { host: "dns.adguard-dns.com", path: "/dns-query", ip: Ipv4Addr::new(94, 140, 14, 14), port: 443 },
    DohEndpoint { host: "dns.adguard-dns.com", path: "/dns-query", ip: Ipv4Addr::new(94, 140, 15, 15), port: 443 },
];
pub const YANDEX_DOH_HOST: &str = "common.dot.dns.yandex.net";
const YANDEX_DOH: &[DohEndpoint] = &[
    DohEndpoint { host: YANDEX_DOH_HOST, path: "/dns-query", ip: Ipv4Addr::new(77, 88, 8, 8), port: 443 },
    DohEndpoint { host: YANDEX_DOH_HOST, path: "/dns-query", ip: Ipv4Addr::new(77, 88, 8, 1), port: 443 },
];
const COMSS_DOH: &[DohEndpoint] = &[
    DohEndpoint { host: "dns.comss.one", path: "/dns-query", ip: Ipv4Addr::new(91, 107, 124, 176), port: 443 },
    DohEndpoint { host: "dns.comss.one", path: "/dns-query", ip: Ipv4Addr::new(45, 8, 146, 110), port: 443 },
    DohEndpoint { host: "dns.comss.one", path: "/dns-query", ip: Ipv4Addr::new(45, 8, 146, 108), port: 443 },
];
const AI_BACKUP_DOH: &[DohEndpoint] = &[
    DohEndpoint { host: "dns.wlrus.cfd", path: "/dns-query", ip: Ipv4Addr::new(138, 124, 254, 134), port: 443 },
    DohEndpoint { host: "dns.wlrus.cfd", path: "/dns-query", ip: Ipv4Addr::new(95, 85, 240, 254), port: 443 },
    DohEndpoint { host: "dns.zapret.moe", path: "/dns-query", ip: Ipv4Addr::new(104, 21, 15, 208), port: 443 },
    DohEndpoint { host: "dns.zapret.moe", path: "/dns-query", ip: Ipv4Addr::new(172, 67, 164, 60), port: 443 },
];
const YOUTUBE_CLEAN_EU_DOH: &[DohEndpoint] = &[
    DohEndpoint { host: "wikimedia-dns.org", path: "/dns-query", ip: Ipv4Addr::new(185, 71, 138, 138), port: 443 },
    DohEndpoint { host: "dnsforge.de", path: "/dns-query", ip: Ipv4Addr::new(49, 12, 67, 122), port: 443 },
    DohEndpoint { host: "dnsforge.de", path: "/dns-query", ip: Ipv4Addr::new(91, 99, 154, 175), port: 443 },
    DohEndpoint { host: "doh.libredns.gr", path: "/dns-query", ip: Ipv4Addr::new(116, 202, 176, 26), port: 443 },
    DohEndpoint { host: "freedns.controld.com", path: "/p0", ip: Ipv4Addr::new(76, 76, 2, 11), port: 443 },
    DohEndpoint { host: "dns.zapret.moe", path: "/dns-query", ip: Ipv4Addr::new(104, 21, 15, 208), port: 443 },
    DohEndpoint { host: "dns.zapret.moe", path: "/dns-query", ip: Ipv4Addr::new(172, 67, 164, 60), port: 443 },
    DohEndpoint { host: "dns.magicdns.ru", path: "/dns-query", ip: Ipv4Addr::new(109, 120, 187, 249), port: 443 },
];

#[cfg(test)]
pub fn youtube_eu_no_ecs_endpoints_for_test() -> Vec<(&'static str, Ipv4Addr)> {
    YOUTUBE_CLEAN_EU_DOH.iter().map(|e| (e.host, e.ip)).collect()
}
const CLOUDFLARE_DOH: &[DohEndpoint] = &[
    DohEndpoint { host: "cloudflare-dns.com", path: "/dns-query", ip: Ipv4Addr::new(188, 114, 96, 1), port: 443 },
    DohEndpoint { host: "cloudflare-dns.com", path: "/dns-query", ip: Ipv4Addr::new(162, 159, 192, 1), port: 443 },
    DohEndpoint { host: "cloudflare-dns.com", path: "/dns-query", ip: Ipv4Addr::new(1, 1, 1, 1), port: 443 },
    DohEndpoint { host: "cloudflare-dns.com", path: "/dns-query", ip: Ipv4Addr::new(1, 0, 0, 1), port: 443 },
];
const QUAD9_DOH: &[DohEndpoint] = &[
    DohEndpoint { host: "dns.quad9.net", path: "/dns-query", ip: Ipv4Addr::new(9, 9, 9, 9), port: 443 },
    DohEndpoint { host: "dns11.quad9.net", path: "/dns-query", ip: Ipv4Addr::new(149, 112, 112, 112), port: 443 },
];
const GOOGLE_DOH: &[DohEndpoint] = &[
    DohEndpoint { host: "dns.google", path: "/dns-query", ip: Ipv4Addr::new(8, 8, 8, 8), port: 443 },
    DohEndpoint { host: "dns.google", path: "/dns-query", ip: Ipv4Addr::new(8, 8, 4, 4), port: 443 },
];

struct SmartDnsCatalogEntry {
    host: &'static str,
    doh_port: u16,
    doh_path: &'static str,
    dot_port: u16,
    bootstrap_v4: &'static [Ipv4Addr],
}

const YOUTUBE_SMART_DNS_CATALOG: &[SmartDnsCatalogEntry] = &[
    SmartDnsCatalogEntry {
        host: "tamaev-gifts.xyz",
        doh_port: 443,
        doh_path: "/dns-query",
        dot_port: 853,
        bootstrap_v4: &[],
    },
    SmartDnsCatalogEntry {
        host: "dns.wlrus.cfd",
        doh_port: 443,
        doh_path: "/dns-query",
        dot_port: 853,
        bootstrap_v4: &[
            Ipv4Addr::new(138, 124, 254, 134),
            Ipv4Addr::new(95, 85, 240, 254),
        ],
    },
    SmartDnsCatalogEntry {
        host: "dns.comss.one",
        doh_port: 443,
        doh_path: "/dns-query",
        dot_port: 853,
        bootstrap_v4: &[
            Ipv4Addr::new(91, 107, 124, 176),
            Ipv4Addr::new(45, 8, 146, 110),
            Ipv4Addr::new(45, 8, 146, 108),
        ],
    },
];

#[derive(Debug, Clone)]
pub struct UpstreamDotTarget {
    pub ip: IpAddr,
    pub port: u16,
    pub sni: &'static str,
}

#[derive(Debug, Clone)]
pub struct SmartDnsConfig {
    pub ai_split_enabled: bool,
    pub ai_dot_sni: String,
    pub ai_dot_bootstrap_v4: Vec<Ipv4Addr>,
    pub game_dns_enabled: bool,
    pub warp_dns_preset: String,
    pub fallback_udp_ip: String,
    pub doh_provider: String,
    pub custom_doh_url: String,
    pub verified_youtube_proxy_v4: Option<Ipv4Addr>,
    pub youtube_eu_doh_enabled: bool,
    pub suppress_aaaa_and_https_svcb: bool,
    pub drop_quic_https_svcb: bool,
    pub is_mobile: bool,
    pub warp_split_enabled: bool,
    pub custom_warp_split_domains: Vec<String>,
    pub custom_bypass_domains: Vec<String>,
    /// Automatic Hybrid failover: routes YouTube ecosystem domains via Selective WARP when TSPU blocks DPI.
    pub hybrid_youtube_warp_failover: bool,
}

impl Default for SmartDnsConfig {
    fn default() -> Self {
        Self {
            ai_split_enabled: true,
            ai_dot_sni: "d.webshiftvpn.ru".into(),
            ai_dot_bootstrap_v4: vec![Ipv4Addr::new(31, 31, 207, 68)],
            game_dns_enabled: true,
            warp_dns_preset: "auto".into(),
            fallback_udp_ip: "1.1.1.1".into(),
            doh_provider: "auto".into(),
            custom_doh_url: String::new(),
            verified_youtube_proxy_v4: None,
            youtube_eu_doh_enabled: true,
            suppress_aaaa_and_https_svcb: true,
            drop_quic_https_svcb: true,
            is_mobile: false,
            warp_split_enabled: false,
            custom_warp_split_domains: Vec::new(),
            custom_bypass_domains: Vec::new(),
            hybrid_youtube_warp_failover: false,
        }
    }
}

#[derive(Debug)]
struct SplitIpEntry {
    expires: Instant,
    wall_expires: u64,
    recheck_https: bool,
}

/// Dual-clock IPv4 table fed by Selective WARP Split DNS resolutions (`A` answers) so `vela-tun`
/// forwards only target split-domain flows (never RU domestic apps) over WARP.
#[derive(Debug, Default)]
pub struct WarpSplitIpTable {
    map: Mutex<HashMap<Ipv4Addr, SplitIpEntry>>,
}

impl WarpSplitIpTable {
    pub fn insert_batch(&self, ips: &[Ipv4Addr]) {
        if ips.is_empty() {
            return;
        }
        let now_mono = Instant::now();
        let now_wall = wall_clock_ms();
        let exp_mono = now_mono + Duration::from_secs(WARP_SPLIT_IP_TTL_SECS);
        let exp_wall = now_wall.saturating_add(WARP_SPLIT_IP_TTL_SECS * 1_000);
        let mut guard = self.map.lock();
        if guard.len() >= MAX_WARP_SPLIT_IPS {
            guard.retain(|_, v| v.expires > now_mono && v.wall_expires > now_wall);
            while guard.len() >= MAX_WARP_SPLIT_IPS {
                let Some(first_ip) = guard.keys().next().copied() else {
                    break;
                };
                guard.remove(&first_ip);
            }
        }
        for &ip in ips {
            if !ip.is_unspecified() && !ip.is_loopback() && !ip.is_private() {
                guard.insert(ip, SplitIpEntry {
                    expires: exp_mono, wall_expires: exp_wall, recheck_https: false,
                });
            }
        }
    }

    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        self.contains_for_flow(ip, false)
    }

    // A changed bypass list may invalidate an address learned before the
    // change. Inspect SNI again on a new HTTPS SYN, never mid-connection.
    fn recheck_https(&self) {
        for entry in self.map.lock().values_mut() {
            entry.recheck_https = true;
        }
    }

    pub fn contains_for_flow(&self, ip: Ipv4Addr, new_https: bool) -> bool {
        let now_mono = Instant::now();
        let now_wall = wall_clock_ms();
        let mut guard = self.map.lock();
        if let Some(entry) = guard.get(&ip) {
            if entry.expires > now_mono && entry.wall_expires > now_wall {
                return !new_https || !entry.recheck_https;
            }
            guard.remove(&ip);
        }
        false
    }

    pub fn clear(&self) {
        self.map.lock().clear();
    }

    pub fn remove(&self, ip: Ipv4Addr) {
        self.map.lock().remove(&ip);
    }
}

#[derive(Debug, Default)]
pub struct DnsTelemetry {
    pub queries_total: AtomicU64,
    pub cache_hits: AtomicU64,
    pub fast_synth_hits: AtomicU64,
    pub ai_split_queries: AtomicU64,
    pub upstream_ok: AtomicU64,
    pub upstream_failures: AtomicU64,
    pub last_rtt_ms: AtomicU64,
}

struct CachedWireEntry {
    wire_bytes: Vec<u8>,
    ttls: DnsCacheTtls,
    stored_at: WireCacheTime,
    ai_from_smart_dns: bool,
}

struct CachedHostBootstrap {
    ips: Vec<Ipv4Addr>,
    stored_at: WireCacheTime,
    lifetime: Duration,
}

impl CachedHostBootstrap {
    fn remaining(&self, now: WireCacheTime) -> Duration {
        self.lifetime
            .saturating_sub(now.elapsed_since(self.stored_at))
    }
}

#[derive(Clone, Copy)]
struct WireCacheTime {
    mono: Instant,
    wall_ms: u64,
}

impl WireCacheTime {
    fn now() -> Self {
        Self { mono: Instant::now(), wall_ms: wall_clock_ms() }
    }

    fn elapsed_since(self, stored_at: Self) -> Duration {
        self.mono.saturating_duration_since(stored_at.mono)
            .max(Duration::from_millis(self.wall_ms.saturating_sub(stored_at.wall_ms)))
    }
}

impl CachedWireEntry {
    fn reply_at(&self, now: WireCacheTime) -> Option<Vec<u8>> {
        let age = now.elapsed_since(self.stored_at);
        if age >= Duration::from_secs(u64::from(self.ttls.lifetime_secs)) {
            return None;
        }
        let mut reply = self.wire_bytes.clone();
        // Round up so a fractional second in this cache cannot extend a client-side TTL.
        let age_secs = age.as_secs() as u32 + u32::from(age.subsec_nanos() > 0);
        self.ttls.age_reply(&mut reply, age_secs);
        Some(reply)
    }
}

#[derive(Clone, Copy)]
struct PinnedMediaIp {
    ipv4: Ipv4Addr,
    expires_mono: Instant,
    expires_wall_ms: u64,
}

pub enum FullTunnelDnsDecision {
    Synthesize(Vec<u8>),
    ForwardViaWarp {
        question: ParsedDnsQuery,
        cache_generation: Option<u64>,
    },
    ResolveLocally,
}

#[derive(Clone, Copy)]
struct WireReplyRoute {
    action: DnsRouteAction,
    is_user_bypass: bool,
    warp_split_enabled: bool,
    cacheable_query: bool,
}

pub struct SmartDnsResolver {
    config: RwLock<SmartDnsConfig>,
    // Serialize local DNS answer publication with configuration changes and cache resets.
    wire_generation: Mutex<u64>,
    tls_connector: TlsConnector,
    cache: Mutex<HashMap<(String, u16), CachedWireEntry>>,
    full_tunnel_cache: Mutex<HashMap<(String, u16), CachedWireEntry>>,
    pinned_media: Mutex<HashMap<String, PinnedMediaIp>>,
    dead_upstreams: Mutex<HashMap<SocketAddr, Instant>>,
    // Only the resolver address, never the queried name or an answer.
    youtube_doh_winner: Mutex<Option<(u64, SocketAddr, Instant)>>,
    host_bootstrap_cache: Mutex<HashMap<String, CachedHostBootstrap>>,
    ai_proxy_health: Mutex<HashMap<Ipv4Addr, (bool, Instant)>>,
    degraded_media_ips: Mutex<HashMap<Ipv4Addr, Instant>>,
    ru_gfe_range_degraded_until: Mutex<Option<Instant>>,
    pub warp_split_ips: Arc<WarpSplitIpTable>,
    pub bypass_domain_ips: Arc<WarpSplitIpTable>,
    pub ai_proxy_ips: Arc<WarpSplitIpTable>,
    pub telemetry: DnsTelemetry,
}

impl SmartDnsResolver {
    pub fn new(initial: SmartDnsConfig) -> Self {
        let mut root_store = RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        #[expect(
            deprecated,
            reason = "ring provider compiles cleanly across all 4 Android NDK ABIs without CMake/NASM"
        )]
        let crypto_provider = Arc::new(rustls::crypto::ring::default_provider());
        let tls_cfg = ClientConfig::builder_with_provider(crypto_provider)
            .with_safe_default_protocol_versions()
            .expect("ring TLS 1.2/1.3 provider")
            .with_root_certificates(root_store)
            .with_no_client_auth();

        Self {
            config: RwLock::new(initial),
            wire_generation: Mutex::new(0),
            tls_connector: TlsConnector::from(Arc::new(tls_cfg)),
            cache: Mutex::new(HashMap::with_capacity(128)),
            full_tunnel_cache: Mutex::new(HashMap::with_capacity(128)),
            pinned_media: Mutex::new(HashMap::with_capacity(64)),
            dead_upstreams: Mutex::new(HashMap::with_capacity(16)),
            youtube_doh_winner: Mutex::new(None),
            host_bootstrap_cache: Mutex::new(HashMap::with_capacity(8)),
            ai_proxy_health: Mutex::new(HashMap::with_capacity(16)),
            degraded_media_ips: Mutex::new(HashMap::with_capacity(32)),
            ru_gfe_range_degraded_until: Mutex::new(None),
            warp_split_ips: Arc::new(WarpSplitIpTable::default()),
            bypass_domain_ips: Arc::new(WarpSplitIpTable::default()),
            ai_proxy_ips: Arc::new(WarpSplitIpTable::default()),
            telemetry: DnsTelemetry::default(),
        }
    }

    pub fn update_config(&self, next: SmartDnsConfig) {
        let mut generation = self.wire_generation.lock();
        let disable_split = !next.warp_split_enabled;
        let (split_domain_removed, bypass_changed) = {
            let cur = self.config.read();
            (
                cur.custom_warp_split_domains
                    .iter()
                    .any(|old| !next.custom_warp_split_domains.iter().any(|n| n.eq_ignore_ascii_case(old))),
                cur.custom_bypass_domains != next.custom_bypass_domains,
            )
        };
        *self.config.write() = next;
        self.cache.lock().clear();
        self.full_tunnel_cache.lock().clear();
        if disable_split || split_domain_removed {
            self.warp_split_ips.clear();
        }
        if bypass_changed {
            self.bypass_domain_ips.clear();
            self.warp_split_ips.recheck_https();
        }
        *generation = generation.wrapping_add(1);
    }

    pub fn is_custom_warp_split_domain(&self, host: &str) -> bool {
        let clean = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if clean.is_empty() {
            return false;
        }
        let cfg = self.config.read();
        if cfg.custom_warp_split_domains.is_empty() {
            return false;
        }
        let slices: Vec<&str> = cfg.custom_warp_split_domains.iter().map(String::as_str).collect();
        matches_domain_suffix(&clean, &slices)
    }

    pub fn is_custom_bypass_domain(&self, host: &str) -> bool {
        let clean = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if clean.is_empty() {
            return false;
        }
        let cfg = self.config.read();
        if cfg.custom_bypass_domains.is_empty() {
            return false;
        }
        let slices: Vec<&str> = cfg.custom_bypass_domains.iter().map(String::as_str).collect();
        matches_domain_suffix(&clean, &slices)
    }

    pub fn clear_dns_wire_cache(&self) {
        let mut generation = self.wire_generation.lock();
        self.cache.lock().clear();
        self.full_tunnel_cache.lock().clear();
        self.pinned_media.lock().clear();
        *generation = generation.wrapping_add(1);
    }

    pub fn clear_cache(&self) {
        let mut generation = self.wire_generation.lock();
        self.cache.lock().clear();
        self.full_tunnel_cache.lock().clear();
        self.pinned_media.lock().clear();
        self.dead_upstreams.lock().clear();
        *self.youtube_doh_winner.lock() = None;
        self.host_bootstrap_cache.lock().clear();
        self.ai_proxy_health.lock().clear();
        self.degraded_media_ips.lock().clear();
        *self.ru_gfe_range_degraded_until.lock() = None;
        self.warp_split_ips.clear();
        self.bypass_domain_ips.clear();
        self.ai_proxy_ips.clear();
        *generation = generation.wrapping_add(1);
    }

    pub fn mark_media_ip_degraded(&self, ip: Ipv4Addr) {
        let now = Instant::now();
        {
            let mut guard = self.degraded_media_ips.lock();
            if guard.len() >= 256 && !guard.contains_key(&ip) {
                guard.retain(|_, exp| *exp > now);
                if guard.len() >= 256
                    && let Some(&oldest) = guard.iter().min_by_key(|(_, exp)| **exp).map(|(k, _)| k)
                {
                    guard.remove(&oldest);
                }
            }
            guard.insert(ip, now + Duration::from_secs(DEGRADED_MEDIA_IP_TTL_SECS));
        }
        self.pinned_media.lock().retain(|_, pin| pin.ipv4 != ip);
        self.cache.lock().retain(|(qname, _), entry| {
            !(is_youtube_ecosystem_domain(qname) || is_pinnable_media_host(qname))
                || extract_ipv4_answers(&entry.wire_bytes).first() != Some(&ip)
        });
    }

    pub fn is_media_ip_degraded(&self, ip: Ipv4Addr) -> bool {
        let now = Instant::now();
        let mut guard = self.degraded_media_ips.lock();
        if let Some(&exp) = guard.get(&ip) {
            if exp > now {
                return true;
            }
            guard.remove(&ip);
        }
        false
    }

    pub fn mark_ru_gfe_range_degraded(&self) {
        *self.ru_gfe_range_degraded_until.lock() =
            Some(Instant::now() + Duration::from_secs(DEGRADED_MEDIA_IP_TTL_SECS));
        self.pinned_media
            .lock()
            .retain(|_, pin| !is_ru_throttled_google_gfe_ipv4(pin.ipv4));
    }

    pub fn is_ru_gfe_range_degraded(&self) -> bool {
        let now = Instant::now();
        let mut guard = self.ru_gfe_range_degraded_until.lock();
        if let Some(exp) = *guard {
            if exp > now {
                return true;
            }
            *guard = None;
        }
        false
    }

    pub fn is_google_gfe_ip_effectively_degraded(&self, ip: Ipv4Addr) -> bool {
        self.is_media_ip_degraded(ip)
            || (is_ru_throttled_google_gfe_ipv4(ip) && self.is_ru_gfe_range_degraded())
    }

    fn should_route_host_via_warp_split_with_cfg(cfg: &SmartDnsConfig, host: &str) -> bool {
        let clean = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if clean.is_empty() || !cfg.warp_split_enabled {
            return false;
        }
        let bypass_slices: Vec<&str> = cfg.custom_bypass_domains.iter().map(String::as_str).collect();
        if !bypass_slices.is_empty() && matches_domain_suffix(&clean, &bypass_slices) {
            return false;
        }
        if cfg.ai_split_enabled && is_ai_geo_restricted_domain(&clean) {
            return false;
        }
        if cfg.game_dns_enabled && crate::is_game_smart_dns_domain(&clean) {
            return false;
        }
        let custom_slices: Vec<&str> = cfg
            .custom_warp_split_domains
            .iter()
            .map(String::as_str)
            .collect();
        if !custom_slices.is_empty() && matches_domain_suffix(&clean, &custom_slices) {
            return true;
        }
        !is_russian_domestic_direct_domain(&clean)
            && (is_default_warp_split_domain(&clean)
                || (!cfg.ai_split_enabled && is_ai_geo_restricted_domain(&clean))
                || (cfg.hybrid_youtube_warp_failover && is_youtube_ecosystem_domain(&clean)))
    }

    /// Evaluates whether `host` belongs to Selective WARP Split routing under the exact
    /// precedence `custom_bypass > AiSmartDns > GameSmartDns > custom_warp_split > built-in/failover`.
    pub fn should_route_host_via_warp_split(&self, host: &str) -> bool {
        let cfg = self.config.read();
        Self::should_route_host_via_warp_split_with_cfg(&cfg, host)
    }

    /// Capture the policy that admitted an SNI-based TCP relay before its handshake.
    pub fn warp_split_generation(&self, host: &str) -> Option<u64> {
        let generation = self.wire_generation.lock();
        self.should_route_host_via_warp_split(host).then_some(*generation)
    }

    /// Only the named public HTTPS stream gets an extra route. DNS caching and
    /// learn_warp_split_ip still require the ordinary domain policy.
    pub fn tcp_split_generation(&self, host: &str, ip: Ipv4Addr, port: u16) -> Option<u64> {
        if !crate::is_telegram_web_https(host, port) || !is_usable_public_ipv4(ip) {
            return self.warp_split_generation(host);
        }
        let generation = self.wire_generation.lock();
        let cfg = self.config.read();
        let bypassed = cfg.custom_bypass_domains.iter().any(|domain| {
            matches_domain_suffix("telegram.org", &[domain.as_str()])
        });
        (cfg.warp_split_enabled && !bypassed).then_some(*generation)
    }

    /// Publish only while the original DNS policy is current. Keep the generation
    /// lock through insertion so a concurrent cache reset cannot be undone.
    pub fn learn_warp_split_ip(&self, host: &str, ip: Ipv4Addr, generation: u64) -> bool {
        let current = self.wire_generation.lock();
        if *current != generation
            || !is_usable_public_ipv4(ip)
            || !self.should_route_host_via_warp_split(host)
            || self.bypass_domain_ips.contains(ip)
        {
            return false;
        }
        self.warp_split_ips.insert_batch(&[ip]);
        true
    }

    pub fn mark_ai_proxy_dead(&self, ip: Ipv4Addr) {
        let now = Instant::now();
        let mut guard = self.ai_proxy_health.lock();
        if guard.len() >= 128 && !guard.contains_key(&ip) {
            guard.retain(|_, (_, exp)| *exp > now);
            if guard.len() >= 128
                && let Some(&oldest) = guard
                    .iter()
                    .min_by_key(|(_, (_, exp))| *exp)
                    .map(|(k, _)| k)
            {
                guard.remove(&oldest);
            }
        }
        guard.insert(ip, (false, now + Duration::from_secs(AI_PROXY_HEALTH_TTL_SECS)));
        self.ai_proxy_ips.remove(ip);
        self.cache
            .lock()
            .retain(|(qname, _), _| !is_ai_geo_restricted_domain(qname));
        if dns_should_log(&LAST_AI_PROXY_DEAD_LOG_MS, 3_000) {
            vela_dpi::sys::emit_log(
                1,
                &format!("vela-dns: AI SNI-proxy {ip} marked dead for 5m; failing over"),
            );
        }
    }

    pub fn is_ai_proxy_marked_dead(&self, ip: Ipv4Addr) -> bool {
        let now = Instant::now();
        let mut guard = self.ai_proxy_health.lock();
        if let Some(&(healthy, exp)) = guard.get(&ip) {
            if exp > now {
                return !healthy;
            }
            guard.remove(&ip);
        }
        false
    }

    pub async fn validate_ai_dns_response(&self, wire: &[u8], qtype: u16, is_mobile: bool) -> bool {
        let generation = *self.wire_generation.lock();
        self.validate_ai_dns_response_at(generation, wire, qtype, is_mobile).await
    }

    async fn validate_ai_dns_response_at(
        &self,
        generation: u64,
        wire: &[u8],
        qtype: u16,
        is_mobile: bool,
    ) -> bool {
        if qtype != DNS_QTYPE_A {
            return true;
        }
        let usable: Vec<Ipv4Addr> = extract_ipv4_answers(wire)
            .into_iter()
            .filter(|&ip| is_usable_public_ipv4(ip) && !self.is_ai_proxy_marked_dead(ip))
            .collect();
        if usable.is_empty() {
            return false;
        }
        let Some(proxy_ip) = usable.into_iter().find(|&ip| !is_google_owned_ipv4(ip)) else {
            return true;
        };
        let now = Instant::now();
        if let Some(&(healthy, exp)) = self.ai_proxy_health.lock().get(&proxy_ip)
            && exp > now
        {
            return healthy;
        }
        let addr = SocketAddr::new(IpAddr::V4(proxy_ip), 443);
        let ok = connect_protected_tcp(
            addr,
            Duration::from_millis(AI_PROXY_PROBE_TIMEOUT_MS),
            ConnectedSocketOptions {
                is_mobile,
                apply_window_clamp_443: false,
                apply_drop_sack_cbpf: false,
                tiny_mss_443: false,
                ..ConnectedSocketOptions::default()
            },
        )
        .await
        .is_ok();
        self.store_ai_proxy_health(generation, proxy_ip, ok)
    }

    fn store_ai_proxy_health(&self, generation: u64, proxy_ip: Ipv4Addr, ok: bool) -> bool {
        // Keep the generation locked through both publication and route removal.
        // A late negative result must not remove a route learned after a clear.
        let current = self.wire_generation.lock();
        if *current != generation {
            return false;
        }
        let ttl_until = Instant::now() + Duration::from_secs(AI_PROXY_HEALTH_TTL_SECS);
        {
            let now_i = Instant::now();
            let mut guard = self.ai_proxy_health.lock();
            if guard.len() >= 128 && !guard.contains_key(&proxy_ip) {
                guard.retain(|_, (_, exp)| *exp > now_i);
                if guard.len() >= 128
                    && let Some(&oldest) = guard
                        .iter()
                        .min_by_key(|(_, (_, exp))| *exp)
                        .map(|(k, _)| k)
                {
                    guard.remove(&oldest);
                }
            }
            guard.insert(proxy_ip, (ok, ttl_until));
        }
        if !ok {
            self.ai_proxy_ips.remove(proxy_ip);
        }
        ok
    }

    pub fn set_verified_youtube_proxy_v4(&self, proxy: Option<Ipv4Addr>) -> bool {
        let mut generation = self.wire_generation.lock();
        {
            let mut cfg = self.config.write();
            if cfg.verified_youtube_proxy_v4 == proxy {
                return false;
            }
            cfg.verified_youtube_proxy_v4 = proxy;
        }
        self.cache.lock().clear();
        *generation = generation.wrapping_add(1);
        true
    }

    pub fn pin_media_host_ipv4(&self, host: &str, ipv4: Ipv4Addr) {
        let key = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if key.is_empty() {
            return;
        }
        let now_mono = Instant::now();
        let now_wall = wall_clock_ms();
        let mut map = self.pinned_media.lock();
        if map.len() >= MAX_PINNED_MEDIA_IPS {
            map.retain(|_, v| v.expires_mono > now_mono && v.expires_wall_ms > now_wall);
            if map.len() >= MAX_PINNED_MEDIA_IPS
                && let Some(first_key) = map.keys().next().cloned()
            {
                map.remove(&first_key);
            }
        }
        map.insert(
            key,
            PinnedMediaIp {
                ipv4,
                expires_mono: now_mono + Duration::from_secs(PINNED_MEDIA_TTL_SECS),
                expires_wall_ms: now_wall.saturating_add(PINNED_MEDIA_TTL_SECS * 1_000),
            },
        );
    }

    /// A short video transfer was reset by the upstream. Prefer another address
    /// already returned for this exact host, without extending either TTL.
    pub fn rotate_video_pin_after_reset(
        &self,
        host: &str,
        failed: Ipv4Addr,
        started: Instant,
        eligible: impl Fn(Ipv4Addr) -> bool,
    ) -> bool {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        if !host.ends_with(".googlevideo.com") {
            return false;
        }
        let _generation = self.wire_generation.lock();
        let now = WireCacheTime::now();
        let Some((wire, _)) = self.lookup_cache(&host, DNS_QTYPE_A) else {
            return false;
        };
        let answers = extract_ipv4_answers(&wire);
        if !answers.contains(&failed) {
            return false;
        }
        let Some(other) = answers.into_iter().find(|&ip| {
            ip != failed && is_usable_public_ipv4(ip) && !is_ru_throttled_google_gfe_ipv4(ip)
                && !self.is_google_gfe_ip_effectively_degraded(ip) && eligible(ip)
        }) else {
            return false;
        };
        let mut pins = self.pinned_media.lock();
        let Some(pin) = pins.get_mut(&host) else { return false };
        if pin.ipv4 != failed || pin.expires_mono <= now.mono || pin.expires_wall_ms <= now.wall_ms
            || pin.expires_mono > started + Duration::from_secs(PINNED_MEDIA_TTL_SECS)
        {
            return false;
        }
        pin.ipv4 = other;
        true
    }

    /// Resolve DNS from the direct DPI session only. The router enforces
    /// transport policy independently of which protocols a server advertises.
    pub async fn resolve_dpi_wire_query(&self, query_pkt: &[u8], tcp: bool) -> Option<Vec<u8>> {
        self.resolve_wire_for_session(query_pkt, true, tcp).await
    }

    pub async fn resolve_wire_query(&self, query_pkt: &[u8]) -> Option<Vec<u8>> {
        self.resolve_wire_for_session(query_pkt, false, false).await
    }

    async fn resolve_wire_for_session(&self, query_pkt: &[u8], direct: bool, tcp: bool) -> Option<Vec<u8>> {
        let parsed = parse_dns_query(query_pkt)?;
        let is_youtube = is_youtube_ecosystem_domain(&parsed.qname) || is_pinnable_media_host(&parsed.qname);
        let qtype = parsed.qtype;
        let started = is_youtube.then(Instant::now);
        let udp_service = direct && !tcp && matches!(qtype, DNS_QTYPE_HTTPS | DNS_QTYPE_SVCB);
        let response = self.resolve_parsed_wire_query(query_pkt, &parsed, direct).await;
        let response = if udp_service {
            response.map(|wire| limit_service_udp(query_pkt, &parsed, wire))
        } else {
            response
        };
        if let Some(started) = started {
            let rcode = response.as_ref().and_then(|wire| wire.get(3)).map(|flags| flags & 0x0f);
            vela_dpi::sys::emit_log(0, &format!(
                "media_timing stage=dns service=youtube qtype={qtype} rcode={} elapsed_ms={}",
                rcode.map_or(-1, i32::from),
                started.elapsed().as_millis(),
            ));
        }
        response
    }

    async fn resolve_parsed_wire_query(
        &self,
        query_pkt: &[u8],
        parsed: &ParsedDnsQuery,
        direct: bool,
    ) -> Option<Vec<u8>> {
        self.telemetry.queries_total.fetch_add(1, Ordering::Relaxed);

        // 1. Block DDR / browser DoH discovery canaries with 0-ms NXDOMAIN (`MBC-003`)
        if is_ddr_or_doh_canary(&parsed.qname) {
            self.telemetry
                .fast_synth_hits
                .fetch_add(1, Ordering::Relaxed);
            return Some(synthesize_nxdomain_reply(query_pkt, parsed));
        }

        let (generation, cfg) = self.wire_config_snapshot();

        // AAAA policy is independent of service discovery.
        if parsed.qtype == DNS_QTYPE_AAAA && cfg.suppress_aaaa_and_https_svcb {
            self.telemetry.fast_synth_hits.fetch_add(1, Ordering::Relaxed);
            return Some(synthesize_nodata_reply(query_pkt, parsed));
        }

        // 3. Classify route (`UserBypass > AiSmartDns > GameSmartDns > WarpSplit > YoutubeFastSynth > YoutubeEuDoh > StandardDoh`)
        let bypass_slices: Vec<&str> = cfg.custom_bypass_domains.iter().map(String::as_str).collect();
        let is_user_bypass =
            !bypass_slices.is_empty() && matches_domain_suffix(&parsed.qname, &bypass_slices);
        let is_warp_split = Self::should_route_host_via_warp_split_with_cfg(&cfg, &parsed.qname);

        let action = if is_user_bypass {
            DnsRouteAction::StandardDoh
        } else {
            classify_dns_query_with_game(
                &parsed.qname,
                parsed.qtype,
                cfg.ai_split_enabled,
                cfg.game_dns_enabled,
                cfg.verified_youtube_proxy_v4,
                is_warp_split,
                cfg.youtube_eu_doh_enabled,
            )
        };
        // RFC 9460 / 9848: a single RR may contain h2, h3, IP hints,
        // mandatory keys and ECH. Preserve it intact on ordinary DPI routes.
        // A hint does not grant permission to send UDP/443 or IPv6 traffic.
        let service = matches!(parsed.qtype, DNS_QTYPE_SVCB | DNS_QTYPE_HTTPS);
        let direct_service = service
            && direct
            && parsed.qclass == 1
            && query_pkt[4..6] == [0, 1]
            && parsed.flags & 0x7800 == 0
            && !cfg.warp_split_enabled
            && !is_user_bypass
            && matches!(action, DnsRouteAction::StandardDoh)
            && !is_youtube_ecosystem_domain(&parsed.qname)
            && !is_pinnable_media_host(&parsed.qname)
            && !crate::is_telegram_web_https(&parsed.qname, 443)
            && !matches_domain_suffix(&parsed.qname, &["t.me"]);
        if service && (cfg.suppress_aaaa_and_https_svcb || cfg.drop_quic_https_svcb)
            && !direct_service
        {
            self.telemetry.fast_synth_hits.fetch_add(1, Ordering::Relaxed);
            return Some(synthesize_nodata_reply(query_pkt, parsed));
        }
        let route = WireReplyRoute {
            action,
            is_user_bypass,
            warp_split_enabled: cfg.warp_split_enabled,
            cacheable_query: is_cacheable_dns_query(query_pkt, parsed),
        };

        if matches!(action, DnsRouteAction::WarpSplitDirectV4)
            && matches!(parsed.qtype, DNS_QTYPE_AAAA | DNS_QTYPE_SVCB | DNS_QTYPE_HTTPS)
        {
            self.telemetry
                .fast_synth_hits
                .fetch_add(1, Ordering::Relaxed);
            return Some(synthesize_nodata_reply(query_pkt, parsed));
        }

        if let DnsRouteAction::YoutubeFastSynth(proxy_v4) = action {
            self.telemetry
                .fast_synth_hits
                .fetch_add(1, Ordering::Relaxed);
            return if parsed.qtype == DNS_QTYPE_A {
                Some(synthesize_ipv4_a_reply(query_pkt, parsed, proxy_v4, 60))
            } else {
                Some(synthesize_nodata_reply(query_pkt, parsed))
            };
        }

        // 4. Dual-clock cache lookup (monotonic + wall-clock safe across Android TV deep suspend)
        {
            let current = self.wire_generation.lock();
            if *current != generation {
                return None;
            }
            if route.cacheable_query
                && let Some((mut hit, ai_from_smart_dns)) = self.lookup_cache(&parsed.qname, parsed.qtype)
            {
                rewrite_tx_id(&mut hit, parsed.tx_id);
                if parsed.qtype == DNS_QTYPE_A {
                    self.deprioritize_ru_blackholed_google_ips(&parsed.qname, &mut hit);
                }
                self.apply_media_pinning_in_place(&parsed.qname, &mut hit);
                self.register_wire_reply_ips(parsed, route, ai_from_smart_dns, &hit);
                self.telemetry.cache_hits.fetch_add(1, Ordering::Relaxed);
                return Some(hit);
            }
        }

        // 5. Keep encrypted retries on DoH/DoT. Only explicit direct_udp permits plaintext DNS.
        let started = Instant::now();
        let is_direct_udp = cfg.doh_provider.trim().eq_ignore_ascii_case("direct_udp");
        let warp_preset_clean = cfg.warp_dns_preset.trim().to_ascii_lowercase();
        let effective_provider = if !warp_preset_clean.is_empty()
            && warp_preset_clean != "auto"
            && (matches!(action, DnsRouteAction::WarpSplitDirectV4)
                || cfg.doh_provider.eq_ignore_ascii_case("auto"))
        {
            warp_preset_clean.as_str()
        } else {
            cfg.doh_provider.as_str()
        };
        let mut ai_from_smart_dns = false;
        // Every retry, including nested bootstrap lookups, belongs to the original query.
        // Do not sample a new generation after awaiting a failed upstream.
        let response = if is_direct_udp {
            let fallback_ip = if cfg.fallback_udp_ip.trim().is_empty() {
                cfg.custom_doh_url.as_str()
            } else {
                cfg.fallback_udp_ip.as_str()
            };
            if direct_service {
                Self::exchange_direct(query_pkt, fallback_ip, true).await
            } else {
                Self::exchange_udp53_fallback(query_pkt, fallback_ip).await
            }
        } else {
            match action {
                DnsRouteAction::AiSmartDns => {
                    self.telemetry
                        .ai_split_queries
                        .fetch_add(1, Ordering::Relaxed);
                    match self
                        .query_ai_smart_dns_cascade(
                            generation,
                            query_pkt,
                            parsed.qtype,
                            cfg.ai_dot_sni.trim(),
                            &cfg.ai_dot_bootstrap_v4,
                            cfg.is_mobile,
                        )
                        .await
                    {
                        Ok((wire, from_smart)) => {
                            ai_from_smart_dns = from_smart;
                            Ok(wire)
                        }
                        Err(e) => Err(e),
                    }
                }
                DnsRouteAction::GameSmartDns => {
                    match self.query_game_smart_dns(generation, query_pkt, cfg.is_mobile).await {
                        Ok(resp) => Ok(resp),
                        Err(_) => {
                            self.query_doh_pool_with_race(
                                generation,
                                query_pkt,
                                effective_provider,
                                &cfg.custom_doh_url,
                                false,
                                cfg.is_mobile,
                            )
                            .await
                        }
                    }
                }
                DnsRouteAction::YoutubeEuNoEcsDoh => {
                    let eu_res = match self
                        .query_doh_pool_with_race(
                            generation,
                            query_pkt,
                            effective_provider,
                            &cfg.custom_doh_url,
                            true,
                            cfg.is_mobile,
                        )
                        .await
                    {
                        Ok(resp) => Ok(resp),
                        Err(_) => {
                            self.query_standard_dot_pool(query_pkt, true, cfg.is_mobile)
                                .await
                        }
                    };
                    match eu_res {
                        Ok(eu_wire) if parsed.qtype == DNS_QTYPE_A => {
                            let eu_addrs = extract_ipv4_answers(&eu_wire);
                            let all_throttled = !eu_addrs.is_empty()
                                && eu_addrs.iter().all(|&ip| is_ru_throttled_google_gfe_ipv4(ip));
                            if all_throttled
                                && let Ok(Ok(alt_wire)) = tokio::time::timeout(
                                    Duration::from_millis(700),
                                    self.race_doh_endpoints(
                                        generation,
                                        query_pkt,
                                        vec![
                                            CLOUDFLARE_DOH[0],
                                            QUAD9_DOH[0],
                                            GOOGLE_DOH[0],
                                            ADGUARD_DOH[0],
                                        ],
                                        cfg.is_mobile,
                                    ),
                                )
                                .await
                            {
                                let has_clean = extract_ipv4_answers(&alt_wire)
                                    .into_iter()
                                    .any(|ip| !is_ru_throttled_google_gfe_ipv4(ip));
                                if has_clean {
                                    Ok(alt_wire)
                                } else {
                                    Ok(eu_wire)
                                }
                            } else {
                                Ok(eu_wire)
                            }
                        }
                        other => other,
                    }
                }
                _ => {
                    match self
                        .query_doh_pool_with_race(
                            generation,
                            query_pkt,
                            effective_provider,
                            &cfg.custom_doh_url,
                            false,
                            cfg.is_mobile,
                        )
                        .await
                    {
                        Ok(resp) => Ok(resp),
                        Err(_) => {
                            self.query_standard_dot_pool(query_pkt, false, cfg.is_mobile)
                                .await
                        }
                    }
                }
            }
        };

        // Verify the original transaction before any cache publication or ID rewrite.
        let response = response.and_then(|wire| {
            if direct_service && !parsed.matches_reply(&wire) {
                Err(io::Error::new(io::ErrorKind::InvalidData, "service reply mismatch"))
            } else {
                Ok(wire)
            }
        });
        match response {
            Ok(wire) => self.publish_upstream_wire_reply(generation, parsed, route, ai_from_smart_dns, wire, started),
            Err(err) => {
                self.telemetry
                    .upstream_failures
                    .fetch_add(1, Ordering::Relaxed);
                if dns_should_log(&LAST_DNS_ERR_LOG_MS, 5_000) {
                    vela_dpi::sys::emit_log(
                        2,
                        &format!(
                            "vela-dns: all resolvers failed for {} (provider={}): {err}",
                            parsed.qname, cfg.doh_provider
                        ),
                    );
                }
                None
            }
        }
    }

    fn wire_config_snapshot(&self) -> (u64, SmartDnsConfig) {
        let generation = self.wire_generation.lock();
        (*generation, self.config.read().clone())
    }

    fn publish_upstream_wire_reply(
        &self,
        generation: u64,
        parsed: &ParsedDnsQuery,
        route: WireReplyRoute,
        ai_from_smart_dns: bool,
        mut wire: Vec<u8>,
        started: Instant,
    ) -> Option<Vec<u8>> {
        let current = self.wire_generation.lock();
        if *current != generation {
            return None;
        }
        let rtt = started.elapsed().as_millis() as u64;
        self.telemetry.last_rtt_ms.store(rtt, Ordering::Relaxed);
        self.telemetry.upstream_ok.fetch_add(1, Ordering::Relaxed);
        if parsed.qtype == DNS_QTYPE_A {
            self.deprioritize_ru_blackholed_google_ips(&parsed.qname, &mut wire);
        }
        self.maybe_seed_media_pin(parsed, &wire);
        self.apply_media_pinning_in_place(&parsed.qname, &mut wire);
        self.register_wire_reply_ips(parsed, route, ai_from_smart_dns, &wire);
        if route.cacheable_query {
            Self::store_wire_cache(&self.cache, Some((&parsed.qname, parsed.qtype)), &wire, ai_from_smart_dns);
        }
        rewrite_tx_id(&mut wire, parsed.tx_id);
        Some(wire)
    }

    fn register_wire_reply_ips(
        &self,
        parsed: &ParsedDnsQuery,
        route: WireReplyRoute,
        ai_from_smart_dns: bool,
        wire: &[u8],
    ) {
        if parsed.qtype != DNS_QTYPE_A {
            return;
        }
        if matches!(route.action, DnsRouteAction::AiSmartDns) {
            let ai_ips = extract_ipv4_answers(wire);
            let proxy_ips: Vec<Ipv4Addr> = if ai_from_smart_dns {
                ai_ips
                    .iter()
                    .copied()
                    .filter(|&ip| {
                        is_usable_public_ipv4(ip)
                            && !is_google_owned_ipv4(ip)
                            && !self.is_ai_proxy_marked_dead(ip)
                    })
                    .collect()
            } else {
                Vec::new()
            };
            if !proxy_ips.is_empty() {
                self.ai_proxy_ips.insert_batch(&proxy_ips);
            } else if route.warp_split_enabled {
                self.warp_split_ips.insert_batch(&ai_ips);
            }
        }
        if matches!(route.action, DnsRouteAction::WarpSplitDirectV4) {
            self.warp_split_ips.insert_batch(&extract_ipv4_answers(wire));
        }
        if route.is_user_bypass {
            self.bypass_domain_ips.insert_batch(&extract_ipv4_answers(wire));
        }
    }

    /// Classifies virtual TUN DNS queries in Full WARP AWG so standard queries exit inside
    /// the tunnel via `1.1.1.1:53` (matching tunnel exit IP) instead of leaking over physical DoH/ISP.
    pub fn classify_full_tunnel_dns(&self, query_pkt: &[u8]) -> FullTunnelDnsDecision {
        let Some(parsed) = parse_dns_query(query_pkt) else {
            return FullTunnelDnsDecision::ResolveLocally;
        };
        if is_ddr_or_doh_canary(&parsed.qname) {
            self.telemetry.queries_total.fetch_add(1, Ordering::Relaxed);
            self.telemetry.fast_synth_hits.fetch_add(1, Ordering::Relaxed);
            return FullTunnelDnsDecision::Synthesize(synthesize_nxdomain_reply(query_pkt, &parsed));
        }

        let generation = self.wire_generation.lock();
        let cfg = self.config.read().clone();
        let suppress_qtype = (parsed.qtype == DNS_QTYPE_AAAA && cfg.suppress_aaaa_and_https_svcb)
            || (matches!(parsed.qtype, DNS_QTYPE_SVCB | DNS_QTYPE_HTTPS)
                && (cfg.suppress_aaaa_and_https_svcb || cfg.drop_quic_https_svcb));
        if suppress_qtype {
            self.telemetry.queries_total.fetch_add(1, Ordering::Relaxed);
            self.telemetry.fast_synth_hits.fetch_add(1, Ordering::Relaxed);
            return FullTunnelDnsDecision::Synthesize(synthesize_nodata_reply(query_pkt, &parsed));
        }

        let action = classify_dns_query_with_game(
            &parsed.qname,
            parsed.qtype,
            cfg.ai_split_enabled,
            cfg.game_dns_enabled,
            cfg.verified_youtube_proxy_v4,
            false,
            cfg.youtube_eu_doh_enabled,
        );
        if matches!(action, DnsRouteAction::AiSmartDns | DnsRouteAction::GameSmartDns) {
            return FullTunnelDnsDecision::ResolveLocally;
        }

        if !cfg.custom_bypass_domains.is_empty() {
            let bypass_slices: Vec<&str> = cfg.custom_bypass_domains.iter().map(String::as_str).collect();
            if matches_domain_suffix(&parsed.qname, &bypass_slices) {
                return FullTunnelDnsDecision::ResolveLocally;
            }
        }

        let doh_clean = cfg.doh_provider.trim().to_ascii_lowercase();
        let warp_clean = cfg.warp_dns_preset.trim().to_ascii_lowercase();
        let doh_is_default_cf = matches!(doh_clean.as_str(), "" | "auto" | "cloudflare" | "cloudflare_1001");
        let warp_is_default_cf = matches!(warp_clean.as_str(), "" | "auto" | "cloudflare" | "cloudflare_1001");
        if doh_is_default_cf && warp_is_default_cf {
            let cacheable_query = is_cacheable_dns_query(query_pkt, &parsed);
            self.telemetry.queries_total.fetch_add(1, Ordering::Relaxed);
            if cacheable_query
                && let Some(mut cached) = self.lookup_full_tunnel_cache(&parsed.qname, parsed.qtype)
            {
                cached[0..2].copy_from_slice(&query_pkt[0..2]);
                self.telemetry.cache_hits.fetch_add(1, Ordering::Relaxed);
                return FullTunnelDnsDecision::Synthesize(cached);
            }
            FullTunnelDnsDecision::ForwardViaWarp {
                question: parsed,
                cache_generation: cacheable_query.then_some(*generation),
            }
        } else {
            FullTunnelDnsDecision::ResolveLocally
        }
    }

    /// Stores a complete UDP DNS reply received strictly over the `FullTunnel` WARP interface
    /// in an isolated cache that never mixes with ISP/local DoH entries (`LOCK-09`).
    pub fn record_full_tunnel_reply(&self, reply_wire: &[u8], generation: u64) {
        let current = self.wire_generation.lock();
        if *current != generation {
            return;
        }
        Self::store_wire_cache(&self.full_tunnel_cache, None, reply_wire, false);
    }

    fn lookup_full_tunnel_cache(&self, qname: &str, qtype: u16) -> Option<Vec<u8>> {
        Self::lookup_wire_cache(&self.full_tunnel_cache, qname, qtype).map(|(wire, _)| wire)
    }

    fn lookup_cache(&self, qname: &str, qtype: u16) -> Option<(Vec<u8>, bool)> {
        Self::lookup_wire_cache(&self.cache, qname, qtype)
    }

    fn lookup_wire_cache(
        cache: &Mutex<HashMap<(String, u16), CachedWireEntry>>,
        qname: &str,
        qtype: u16,
    ) -> Option<(Vec<u8>, bool)> {
        let mut guard = cache.lock();
        let key = (qname.to_owned(), qtype);
        let entry = guard.get(&key)?;
        let aged = entry.reply_at(WireCacheTime::now()).map(|wire| (wire, entry.ai_from_smart_dns));
        if aged.is_none() {
            guard.remove(&key);
        }
        aged
    }

    #[cfg(test)]
    fn store_cache(&self, qname: &str, qtype: u16, wire: &[u8]) {
        Self::store_wire_cache(&self.cache, Some((qname, qtype)), wire, false);
    }

    fn store_wire_cache(
        cache: &Mutex<HashMap<(String, u16), CachedWireEntry>>,
        expected_question: Option<(&str, u16)>,
        wire: &[u8],
        ai_from_smart_dns: bool,
    ) {
        if wire.len() > MAX_DNS_WIRE_BYTES {
            return;
        }
        let Some((question, ttls)) = inspect_dns_reply_for_cache(wire, MAX_CACHE_TTL_SECS) else {
            return;
        };
        if expected_question.is_some_and(|expected| expected != (question.qname.as_str(), question.qtype)) {
            return;
        }
        let stored_at = WireCacheTime::now();
        let mut guard = cache.lock();
        if guard.len() >= MAX_CACHE_ENTRIES {
            guard.retain(|_, v| {
                stored_at.elapsed_since(v.stored_at) < Duration::from_secs(u64::from(v.ttls.lifetime_secs))
            });
            if guard.len() >= MAX_CACHE_ENTRIES
                && let Some(first_k) = guard.keys().next().cloned()
            {
                guard.remove(&first_k);
            }
        }
        guard.insert(
            (question.qname, question.qtype),
            CachedWireEntry {
                wire_bytes: wire.to_vec(),
                ttls,
                stored_at,
                ai_from_smart_dns,
            },
        );
    }

    fn deprioritize_ru_blackholed_google_ips(&self, qname: &str, wire: &mut [u8]) {
        if !(is_youtube_ecosystem_domain(qname) || is_pinnable_media_host(qname)) {
            return;
        }
        let addrs = extract_ipv4_answers(wire);
        if let Some(&first) = addrs.first()
            && (self.is_media_ip_degraded(first) || is_ru_throttled_google_gfe_ipv4(first))
            && let Some(clean_ip) = addrs
                .iter()
                .copied()
                .find(|&ip| !self.is_media_ip_degraded(ip) && !is_ru_throttled_google_gfe_ipv4(ip))
                .or_else(|| addrs.into_iter().find(|&ip| !self.is_media_ip_degraded(ip)))
        {
            let _ = reorder_preferred_ipv4_in_place(wire, clean_ip);
        }
    }

    fn maybe_seed_media_pin(&self, parsed: &ParsedDnsQuery, wire: &[u8]) {
        if parsed.qtype != DNS_QTYPE_A || !is_pinnable_media_host(&parsed.qname) {
            return;
        }
        if let Some(&first_ip) = extract_ipv4_answers(wire).first()
            && !self.is_media_ip_degraded(first_ip)
        {
            let now_mono = Instant::now();
            let now_wall = wall_clock_ms();
            let has_valid = self
                .pinned_media
                .lock()
                .get(&parsed.qname)
                .is_some_and(|p| p.expires_mono > now_mono && p.expires_wall_ms > now_wall);
            if !has_valid {
                self.pin_media_host_ipv4(&parsed.qname, first_ip);
            }
        }
    }

    fn apply_media_pinning_in_place(&self, qname: &str, wire: &mut [u8]) {
        let now_mono = Instant::now();
        let now_wall = wall_clock_ms();
        let pinned_ip = {
            let mut guard = self.pinned_media.lock();
            if let Some(pin) = guard.get(qname) {
                if pin.expires_mono > now_mono && pin.expires_wall_ms > now_wall {
                    Some(pin.ipv4)
                } else {
                    guard.remove(qname);
                    None
                }
            } else {
                None
            }
        };
        if let Some(ip) = pinned_ip {
            let _ = reorder_preferred_ipv4_in_place(wire, ip);
        }
    }

    /// Resolves external IPv4 addresses for `host` via the protected DoH/DoT resolver.
    pub async fn resolve_ipv4_addrs(&self, host: &str) -> Vec<Ipv4Addr> {
        let Some(query) = crate::build_dns_query(0x564D, host, DNS_QTYPE_A) else {
            return Vec::new();
        };
        let Some(wire) = self.resolve_wire_query(&query).await else {
            return Vec::new();
        };
        extract_ipv4_answers(&wire)
    }

    /// Resolves diverse external IPv4 addresses for `host`, querying multiple clean DoH providers
    /// in parallel when YouTube resolution yields only RU-throttled Google GFE `.4` endpoints.
    pub async fn resolve_diverse_ipv4_addrs(&self, host: &str) -> Vec<Ipv4Addr> {
        let generation = *self.wire_generation.lock();
        let base = tokio::time::timeout(
            Duration::from_millis(1_400),
            self.resolve_ipv4_addrs(host),
        )
        .await
        .unwrap_or_default();
        if *self.wire_generation.lock() != generation {
            return Vec::new();
        }
        let has_clean_base = base.iter().any(|&ip| {
            is_usable_public_ipv4(ip)
                && !is_ru_throttled_google_gfe_ipv4(ip)
                && !self.is_google_gfe_ip_effectively_degraded(ip)
        });
        if !is_youtube_ecosystem_domain(host) || has_clean_base {
            return self.finish_diverse_ipv4_addrs(generation, base);
        }

        let Some(query) = crate::build_dns_query(0x564E, host, DNS_QTYPE_A) else {
            return self.finish_diverse_ipv4_addrs(generation, base);
        };
        let is_mobile = self.config.read().is_mobile;
        let query_arc: Arc<[u8]> = Arc::from(query);
        let fallback_endpoints = [
            YOUTUBE_CLEAN_EU_DOH[0], // wikimedia-dns.org (185.71.138.138)
            YOUTUBE_CLEAN_EU_DOH[1], // dnsforge.de (49.12.67.122)
            YOUTUBE_CLEAN_EU_DOH[3], // doh.libredns.gr (116.202.176.26)
            YOUTUBE_CLEAN_EU_DOH[4], // freedns.controld.com (76.76.2.11)
            DohEndpoint {
                host: "dns.mullvad.net",
                path: "/dns-query",
                ip: Ipv4Addr::new(194, 242, 2, 2),
                port: 443,
            },
        ];
        let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<Ipv4Addr>>(fallback_endpoints.len());
        let mut attempts = tokio::task::JoinSet::new();
        for e in fallback_endpoints {
            let tls = self.tls_connector.clone();
            let q = Arc::clone(&query_arc);
            let tx_i = tx.clone();
            attempts.spawn(async move {
                let addr = SocketAddr::new(IpAddr::V4(e.ip), e.port);
                if let Ok(wire) =
                    exchange_doh_with_connector(&tls, addr, e.host, e.path, &q, is_mobile).await
                {
                    let _ = tx_i.send(extract_ipv4_answers(&wire)).await;
                }
            });
        }
        drop(tx);

        let mut merged = base;
        let deadline = tokio::time::sleep(Duration::from_millis(850));
        tokio::pin!(deadline);
        loop {
            tokio::select! {
                _ = &mut deadline => break,
                maybe_ips = rx.recv() => {
                    let Some(ips) = maybe_ips else { break; };
                    if *self.wire_generation.lock() != generation {
                        return Vec::new();
                    }
                    merged.extend(ips);
                }
            }
        }
        drop(attempts);
        self.finish_diverse_ipv4_addrs(generation, merged)
    }

    fn finish_diverse_ipv4_addrs(&self, generation: u64, ips: Vec<Ipv4Addr>) -> Vec<Ipv4Addr> {
        let ordered = self.order_google_ips_by_health(ips);
        if *self.wire_generation.lock() != generation {
            return Vec::new();
        }
        ordered
    }

    fn order_google_ips_by_health(&self, ips: Vec<Ipv4Addr>) -> Vec<Ipv4Addr> {
        let mut clean = Vec::new();
        let mut throttled = Vec::new();
        let mut degraded = Vec::new();
        for ip in ips {
            if !is_usable_public_ipv4(ip) {
                continue;
            }
            if self.is_google_gfe_ip_effectively_degraded(ip) {
                if !degraded.contains(&ip) {
                    degraded.push(ip);
                }
            } else if is_ru_throttled_google_gfe_ipv4(ip) {
                if !throttled.contains(&ip) {
                    throttled.push(ip);
                }
            } else if !clean.contains(&ip) {
                clean.push(ip);
            }
        }
        clean.extend(throttled);
        clean.extend(degraded);
        clean
    }

    /// Queries curated Smart-DNS unlock resolvers concurrently for `www.youtube.com` `A` records
    /// and returns up to 6 unique verified non-Google SNI-proxy `(provider_host, ip)` pairs.
    pub async fn discover_youtube_sni_proxies(&self, is_mobile: bool) -> Vec<(String, Ipv4Addr)> {
        let generation = *self.wire_generation.lock();
        let Some(query) = crate::build_dns_query(0x5954, "www.youtube.com", DNS_QTYPE_A) else {
            return Vec::new();
        };
        let q_arc: Arc<[u8]> = Arc::from(query);
        let max_entries = 6usize.min(YOUTUBE_SMART_DNS_CATALOG.len());
        let (tx, mut rx) = tokio::sync::mpsc::channel::<(String, Vec<Ipv4Addr>)>(max_entries);

        let mut results: Vec<(String, Ipv4Addr)> = Vec::new();
        let mut seen_ips: Vec<Ipv4Addr> = Vec::new();
        let _ = tokio::time::timeout(Duration::from_millis(2_800), async {
            let mut futs = Vec::with_capacity(max_entries);
            for entry in &YOUTUBE_SMART_DNS_CATALOG[..max_entries] {
                let q_ref = Arc::clone(&q_arc);
                let tx_i = tx.clone();
                futs.push(async move {
                    if let Ok(wire) = self
                        .query_custom_doh_dot_with_ports(
                            generation,
                            &q_ref,
                            entry.host,
                            entry.bootstrap_v4,
                            entry.doh_port,
                            entry.doh_path,
                            entry.dot_port,
                            is_mobile,
                            false,
                        )
                        .await
                    {
                        let _ = tx_i
                            .send((entry.host.to_owned(), extract_ipv4_answers(&wire)))
                            .await;
                    }
                });
            }
            drop(tx);
            let _ = tokio::join!(join_unit_futures(futs), async {
                while let Some((host, ips)) = rx.recv().await {
                    for ip in ips {
                        if is_usable_public_ipv4(ip)
                            && !is_google_owned_ipv4(ip)
                            && !seen_ips.contains(&ip)
                        {
                            seen_ips.push(ip);
                            results.push((host.clone(), ip));
                            if results.len() >= 6 {
                                break;
                            }
                        }
                    }
                }
            });
        })
        .await;
        results
    }

    fn is_upstream_penalized(&self, addr: SocketAddr) -> bool {
        let now = Instant::now();
        let mut guard = self.dead_upstreams.lock();
        if let Some(&until) = guard.get(&addr) {
            if until > now {
                return true;
            }
            guard.remove(&addr);
        }
        false
    }

    fn penalize_upstream(&self, generation: u64, addr: SocketAddr) {
        let current = self.wire_generation.lock();
        if *current != generation {
            return;
        }
        let now = Instant::now();
        let mut guard = self.dead_upstreams.lock();
        if guard.len() >= 128 && !guard.contains_key(&addr) {
            guard.retain(|_, exp| *exp > now);
            if guard.len() >= 128
                && let Some(&oldest) = guard.iter().min_by_key(|(_, exp)| **exp).map(|(k, _)| k)
            {
                guard.remove(&oldest);
            }
        }
        guard.insert(addr, now + Duration::from_secs(DEAD_UPSTREAM_COOLDOWN_SECS));
    }

    fn clear_upstream_penalty(&self, generation: u64, addr: SocketAddr) {
        let current = self.wire_generation.lock();
        if *current == generation {
            self.dead_upstreams.lock().remove(&addr);
        }
    }

    async fn query_dot_pool_validated(
        &self,
        generation: u64,
        query_pkt: &[u8],
        qtype: u16,
        endpoints: &[DotEndpoint],
        is_mobile: bool,
    ) -> Option<Vec<u8>> {
        let mut active: Vec<DotEndpoint> = endpoints
            .iter()
            .copied()
            .filter(|e| !self.is_upstream_penalized(SocketAddr::new(IpAddr::V4(e.ip), e.port)))
            .collect();
        if active.is_empty() {
            active = endpoints.to_vec();
        }
        for ep in active {
            let addr = SocketAddr::new(IpAddr::V4(ep.ip), ep.port);
            match self.exchange_dot_once(addr, ep.host, query_pkt, is_mobile).await {
                Ok(resp) => {
                    self.clear_upstream_penalty(generation, addr);
                    if self.validate_ai_dns_response_at(generation, &resp, qtype, is_mobile).await {
                        return Some(resp);
                    }
                }
                Err(_) => self.penalize_upstream(generation, addr),
            }
        }
        None
    }

    async fn query_ai_smart_dns_cascade(
        &self,
        generation: u64,
        query_pkt: &[u8],
        qtype: u16,
        clean_ai_sni: &str,
        bootstrap_v4: &[Ipv4Addr],
        is_mobile: bool,
    ) -> io::Result<(Vec<u8>, bool)> {
        let is_auto = clean_ai_sni.is_empty()
            || clean_ai_sni.eq_ignore_ascii_case("auto")
            || clean_ai_sni.eq_ignore_ascii_case("dns.malw.link")
            || clean_ai_sni.eq_ignore_ascii_case("d.webshiftvpn.ru");

        if !is_auto
            && let Ok(resp) = self
                .query_custom_doh_dot_with_ports(
                    generation,
                    query_pkt,
                    clean_ai_sni,
                    bootstrap_v4,
                    443,
                    "/dns-query",
                    853,
                    is_mobile,
                    true,
                )
                .await
            && self.validate_ai_dns_response_at(generation, &resp, qtype, is_mobile).await
        {
            return Ok((resp, true));
        }

        // Strict webshift-first priority: backups only fire when d.webshiftvpn.ru fails.
        // Live verified backups: magicdns (DoT) -> wlrus / zapret.moe (DoH) -> comss (last resort).
        if let Some(resp) = self
            .query_dot_pool_validated(generation, query_pkt, qtype, WEBSHIFT_DOT, is_mobile)
            .await
        {
            return Ok((resp, true));
        }

        if let Some(resp) = self
            .query_dot_pool_validated(generation, query_pkt, qtype, MAGICDNS_DOT, is_mobile)
            .await
        {
            return Ok((resp, true));
        }

        for ep in AI_BACKUP_DOH {
            let addr = SocketAddr::new(IpAddr::V4(ep.ip), ep.port);
            if self.is_upstream_penalized(addr) {
                continue;
            }
            match self
                .exchange_doh_once(addr, ep.host, ep.path, query_pkt, is_mobile)
                .await
            {
                Ok(resp) => {
                    self.clear_upstream_penalty(generation, addr);
                    if self.validate_ai_dns_response_at(generation, &resp, qtype, is_mobile).await {
                        return Ok((resp, true));
                    }
                }
                Err(_) => self.penalize_upstream(generation, addr),
            }
        }

        if let Some(resp) = self
            .query_dot_pool_validated(generation, query_pkt, qtype, COMSS_DOT, is_mobile)
            .await
        {
            return Ok((resp, true));
        }

        let fallback = self
            .query_doh_pool_with_race(generation, query_pkt, "auto", "", false, is_mobile)
            .await?;
        Ok((fallback, false))
    }

    // Bootstrap only against built-in endpoints with literal IPs. Using the
    // configured provider here would recurse when its hostname needs resolution.
    async fn encrypted_bootstrap(
        &self,
        generation: u64,
        host: &str,
        qtype: u16,
        is_mobile: bool,
    ) -> Option<Vec<u8>> {
        let q = crate::build_dns_query(0x4149, host, qtype)?;
        let question = parse_dns_query(&q)?;
        let doh = Box::pin(self.query_doh_pool_with_race(generation, &q, "auto", "", false, is_mobile));
        let valid = |wire: &[u8]| question.matches_reply(wire) && wire[2] & 2 == 0 && wire[3] & 15 == 0;
        if let Ok(Ok(wire)) = tokio::time::timeout(Duration::from_millis(1_500), doh).await
            && valid(&wire)
        {
            return Some(wire);
        }
        let dot = self.query_standard_dot_pool(&q, false, is_mobile);
        let wire = tokio::time::timeout(Duration::from_millis(1_200), dot).await.ok()?.ok()?;
        valid(&wire).then_some(wire)
    }

    async fn resolve_host_bootstrap_v4(
        &self,
        generation: u64,
        clean_sni: &str,
        bootstrap_v4: &[Ipv4Addr],
        is_mobile: bool,
    ) -> Vec<Ipv4Addr> {
        if !bootstrap_v4.is_empty() {
            return bootstrap_v4.to_vec();
        }
        if let Ok(ip) = clean_sni.parse::<IpAddr>() {
            return match ip {
                IpAddr::V4(ip) => vec![ip],
                IpAddr::V6(_) => Vec::new(),
            };
        }
        let cache_key = clean_sni.trim().to_ascii_lowercase();
        if let Some(ips) = self.cached_host_bootstrap_at(&cache_key, WireCacheTime::now()) {
            return ips;
        }
        let Some(wire) = self
            .encrypted_bootstrap(generation, clean_sni, DNS_QTYPE_A, is_mobile)
            .await
        else {
            return Vec::new();
        };
        self.accept_host_bootstrap(generation, cache_key, &wire)
    }

    fn cached_host_bootstrap_at(&self, key: &str, now: WireCacheTime) -> Option<Vec<Ipv4Addr>> {
        let mut guard = self.host_bootstrap_cache.lock();
        let entry = guard.get(key)?;
        if entry.remaining(now).is_zero() {
            guard.remove(key);
            return None;
        }
        Some(entry.ips.clone())
    }

    fn accept_host_bootstrap(
        &self,
        generation: u64,
        cache_key: String,
        wire: &[u8],
    ) -> Vec<Ipv4Addr> {
        let now = WireCacheTime::now();
        let ips: Vec<_> = extract_ipv4_answers(wire)
            .into_iter()
            .filter(|ip| is_usable_public_ipv4(*ip))
            .take(4)
            .collect();
        // Bound the entire address list by the shortest TTL, including CNAMEs.
        // Zero-TTL and other non-cacheable answers still serve this request.
        let Some((_, ttls)) = inspect_dns_reply_for_cache(wire, MAX_HOST_BOOTSTRAP_TTL_SECS) else {
            return ips;
        };
        let current = self.wire_generation.lock();
        if *current != generation || ips.is_empty() || cache_key.is_empty() {
            return ips;
        }
        let mut guard = self.host_bootstrap_cache.lock();
        if guard.len() >= MAX_HOST_BOOTSTRAP_CACHE && !guard.contains_key(&cache_key) {
            guard.retain(|_, entry| !entry.remaining(now).is_zero());
            if guard.len() >= MAX_HOST_BOOTSTRAP_CACHE
                && let Some(oldest) = guard
                    .iter()
                    .min_by_key(|(_, entry)| entry.remaining(now))
                    .map(|(k, _)| k.clone())
            {
                guard.remove(&oldest);
            }
        }
        let lifetime = Duration::from_secs(u64::from(ttls.lifetime_secs));
        guard.insert(
            cache_key,
            CachedHostBootstrap {
                ips: ips.clone(),
                stored_at: now,
                lifetime,
            },
        );
        ips
    }

    async fn query_game_smart_dns(
        &self,
        generation: u64,
        query_pkt: &[u8],
        is_mobile: bool,
    ) -> io::Result<Vec<u8>> {
        // Restore nullsproxy-first priority for Supercell: 4 of 5 dns.nullsproxy.com IPs answer
        // DoT :853 in 97-167 ms with 81.17.20.82 (whose :9339 game port replies in ~58 ms),
        // whereas webshift breaks Clash Royale :9339 login with error (0).
        let nulls_ips = self
            .resolve_host_bootstrap_v4(generation, "dns.nullsproxy.com", &[], is_mobile)
            .await;
        let merged = select_game_dns_candidates(&nulls_ips, NULLSPROXY_FALLBACK_IPS, 8);
        let mut active_ips: Vec<Ipv4Addr> = merged
            .iter()
            .copied()
            .filter(|&ip| !self.is_upstream_penalized(SocketAddr::new(IpAddr::V4(ip), 853)))
            .collect();
        if active_ips.is_empty() {
            active_ips = merged;
        }

        let mut arms: Vec<(u64, SocketAddr, bool, &'static str)> = Vec::with_capacity(4);
        for (idx, &ip) in active_ips.iter().take(3).enumerate() {
            let dot_addr = SocketAddr::new(IpAddr::V4(ip), 853);
            arms.push((idx as u64 * 60, dot_addr, false, "dns.nullsproxy.com"));
        }
        if let Some(&ip) = active_ips
            .iter()
            .find(|&&ip| !self.is_upstream_penalized(SocketAddr::new(IpAddr::V4(ip), 443)))
        {
            let doh_addr = SocketAddr::new(IpAddr::V4(ip), 443);
            arms.push((
                GAME_DOH_FALLBACK_STAGGER_MS,
                doh_addr,
                true,
                "dns.nullsproxy.com",
            ));
        }

        if !arms.is_empty() {
            let (tx, mut rx) =
                tokio::sync::mpsc::channel::<(SocketAddr, io::Result<Vec<u8>>)>(arms.len());
            let mut handles = Vec::with_capacity(arms.len());
            let q_arc: Arc<[u8]> = Arc::from(query_pkt);
            for (stagger_ms, addr, is_doh, host) in arms {
                let tls = self.tls_connector.clone();
                let q = Arc::clone(&q_arc);
                let tx_i = tx.clone();
                handles.push(tokio::spawn(async move {
                    if stagger_ms > 0 {
                        tokio::time::sleep(Duration::from_millis(stagger_ms)).await;
                    }
                    let res = if is_doh {
                        exchange_doh_with_connector(&tls, addr, host, "/dns-query", &q, is_mobile)
                            .await
                    } else {
                        exchange_dot_with_connector(&tls, addr, host, &q, is_mobile).await
                    };
                    let _ = tx_i.send((addr, res)).await;
                }));
            }
            drop(tx);
            while let Some((addr, res)) = rx.recv().await {
                match res {
                    Ok(ok) if ok.len() >= 12 && !matches!(ok[3] & 0x0F, 1 | 2 | 5) => {
                        self.clear_upstream_penalty(generation, addr);
                        for h in handles {
                            h.abort();
                        }
                        return Ok(ok);
                    }
                    Ok(_) | Err(_) => self.penalize_upstream(generation, addr),
                }
            }
        }

        // Backup #2: verified Supercell :9339 DoT proxy dns.bezmezhau.com (156 ms).
        let bez = BEZMEZHAU_DOT[0];
        let bez_addr = SocketAddr::new(IpAddr::V4(bez.ip), bez.port);
        if !self.is_upstream_penalized(bez_addr) {
            match self
                .exchange_dot_once(bez_addr, bez.host, query_pkt, is_mobile)
                .await
            {
                Ok(ok) if ok.len() >= 12 && !matches!(ok[3] & 0x0F, 1 | 2 | 5) => {
                    self.clear_upstream_penalty(generation, bez_addr);
                    return Ok(ok);
                }
                Ok(_) | Err(_) => self.penalize_upstream(generation, bez_addr),
            }
        }

        // Final rescue: unpenalized webshift DoT/DoH fallback.
        self.query_custom_doh_dot_with_ports(
            generation,
            query_pkt,
            "d.webshiftvpn.ru",
            &[Ipv4Addr::new(31, 31, 207, 68)],
            443,
            "/dns-query",
            853,
            is_mobile,
            true,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn query_custom_doh_dot_with_ports(
        &self,
        generation: u64,
        query_pkt: &[u8],
        sni: &str,
        bootstrap_v4: &[Ipv4Addr],
        doh_port: u16,
        doh_path: &str,
        dot_port: u16,
        is_mobile: bool,
        prefer_dot_first: bool,
    ) -> io::Result<Vec<u8>> {
        let clean_sni = sni.trim();
        if clean_sni.is_empty() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty AI DoT SNI"));
        }
        let bootstrap = self
            .resolve_host_bootstrap_v4(generation, clean_sni, bootstrap_v4, is_mobile)
            .await;
        if prefer_dot_first {
            for ip in &bootstrap {
                let addr_dot = SocketAddr::new(IpAddr::V4(*ip), dot_port);
                if !self.is_upstream_penalized(addr_dot) {
                    match self.exchange_dot_once(addr_dot, clean_sni, query_pkt, is_mobile).await {
                        Ok(resp) => {
                            self.clear_upstream_penalty(generation, addr_dot);
                            return Ok(resp);
                        }
                        Err(_) => self.penalize_upstream(generation, addr_dot),
                    }
                }
            }
        }
        for ip in &bootstrap {
            let addr_doh = SocketAddr::new(IpAddr::V4(*ip), doh_port);
            if !self.is_upstream_penalized(addr_doh) {
                match self
                    .exchange_doh_once(addr_doh, clean_sni, doh_path, query_pkt, is_mobile)
                    .await
                {
                    Ok(resp) => {
                        self.clear_upstream_penalty(generation, addr_doh);
                        return Ok(resp);
                    }
                    Err(_) => self.penalize_upstream(generation, addr_doh),
                }
            }
        }
        if !prefer_dot_first {
            for ip in &bootstrap {
                let addr_dot = SocketAddr::new(IpAddr::V4(*ip), dot_port);
                if !self.is_upstream_penalized(addr_dot) {
                    match self.exchange_dot_once(addr_dot, clean_sni, query_pkt, is_mobile).await {
                        Ok(resp) => {
                            self.clear_upstream_penalty(generation, addr_dot);
                            return Ok(resp);
                        }
                        Err(_) => self.penalize_upstream(generation, addr_dot),
                    }
                }
            }
        }
        // All-penalized fallback so a single-IP custom resolver isn't locked out for 60 s.
        if let Some(&ip) = bootstrap.first() {
            let addr_dot = SocketAddr::new(IpAddr::V4(ip), dot_port);
            if prefer_dot_first
                && let Ok(resp) = self.exchange_dot_once(addr_dot, clean_sni, query_pkt, is_mobile).await
            {
                self.clear_upstream_penalty(generation, addr_dot);
                return Ok(resp);
            }
            let addr_doh = SocketAddr::new(IpAddr::V4(ip), doh_port);
            if let Ok(resp) = self
                .exchange_doh_once(addr_doh, clean_sni, doh_path, query_pkt, is_mobile)
                .await
            {
                self.clear_upstream_penalty(generation, addr_doh);
                return Ok(resp);
            }
            if !prefer_dot_first
                && let Ok(resp) = self.exchange_dot_once(addr_dot, clean_sni, query_pkt, is_mobile).await
            {
                self.clear_upstream_penalty(generation, addr_dot);
                return Ok(resp);
            }
        }
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "AI Smart-DNS DoH/DoT bootstrap exhausted",
        ))
    }

    async fn query_doh_pool_with_race(
        &self,
        generation: u64,
        query_pkt: &[u8],
        provider: &str,
        custom_url: &str,
        eu_no_ecs_priority: bool,
        is_mobile: bool,
    ) -> io::Result<Vec<u8>> {
        let p = provider.trim().to_ascii_lowercase();
        if p == "custom" && !custom_url.trim().is_empty() {
            return self
                .query_custom_dns_endpoint(generation, query_pkt, custom_url.trim(), is_mobile)
                .await;
        }

        if eu_no_ecs_priority
            && !matches!(
                p.as_str(),
                "adguard"
                    | "yandex"
                    | "comss"
                    | "cloudflare"
                    | "cloudflare_1001"
                    | "quad9"
                    | "google"
                    | "google_8844"
                    | "malw"
                    | "xbox"
                    | "astracat"
            )
        {
            if let Ok(eu_ok) = self
                .race_doh_pool(generation, query_pkt, YOUTUBE_CLEAN_EU_DOH.to_vec(), is_mobile, DohRace::YoutubeAuto)
                .await
            {
                return Ok(eu_ok);
            }
            return self
                .race_doh_endpoints(
                    generation,
                    query_pkt,
                    interleave_bootstrap_pools(&[QUAD9_DOH, CLOUDFLARE_DOH, ADGUARD_DOH]),
                    is_mobile,
                )
                .await;
        }

        if let Some(entry_host) = match p.as_str() {
            "malw" => Some("dns.malw.link"),
            "xbox" => Some("xbox-dns.ru"),
            "astracat" => Some("dns.astracat.ru"),
            _ => None,
        } && let Some(entry) = YOUTUBE_SMART_DNS_CATALOG.iter().find(|e| e.host == entry_host)
        {
            return Box::pin(self.query_custom_doh_dot_with_ports(
                generation,
                query_pkt,
                entry.host,
                entry.bootstrap_v4,
                entry.doh_port,
                entry.doh_path,
                entry.dot_port,
                is_mobile,
                true,
            ))
            .await;
        }

        let ordered: Vec<DohEndpoint> = match p.as_str() {
            "adguard" => ADGUARD_DOH.to_vec(),
            "yandex" => YANDEX_DOH.to_vec(),
            "comss" => COMSS_DOH.to_vec(),
            "cloudflare" => CLOUDFLARE_DOH.to_vec(),
            "cloudflare_1001" => vec![CLOUDFLARE_DOH[3], CLOUDFLARE_DOH[2], CLOUDFLARE_DOH[0], CLOUDFLARE_DOH[1]],
            "quad9" => QUAD9_DOH.to_vec(),
            "google" => GOOGLE_DOH.to_vec(),
            "google_8844" => vec![GOOGLE_DOH[1], GOOGLE_DOH[0]],
            _ => interleave_bootstrap_pools(&[
                ADGUARD_DOH,
                YANDEX_DOH,
                CLOUDFLARE_DOH,
                QUAD9_DOH,
                GOOGLE_DOH,
                COMSS_DOH,
            ]),
        };

        self.race_doh_endpoints(generation, query_pkt, ordered, is_mobile).await
    }

    async fn race_doh_endpoints(
        &self,
        generation: u64,
        query_pkt: &[u8],
        ordered: Vec<DohEndpoint>,
        is_mobile: bool,
    ) -> io::Result<Vec<u8>> {
        self.race_doh_pool(generation, query_pkt, ordered, is_mobile, DohRace::Standard).await
    }

    fn recent_youtube_doh(&self, generation: u64) -> Option<SocketAddr> {
        let (seen, addr, until) = (*self.youtube_doh_winner.lock())?;
        (seen == generation && until > Instant::now()).then_some(addr)
    }

    fn remember_youtube_doh(&self, generation: u64, addr: SocketAddr) {
        let current = self.wire_generation.lock();
        if *current == generation {
            *self.youtube_doh_winner.lock() = Some((generation, addr, Instant::now() + Duration::from_secs(60)));
        }
    }

    async fn race_doh_pool(
        &self,
        generation: u64,
        query_pkt: &[u8],
        ordered: Vec<DohEndpoint>,
        is_mobile: bool,
        race: DohRace,
    ) -> io::Result<Vec<u8>> {
        // Task locals are not inherited by the race's spawned requests.
        #[cfg(test)]
        if let Some(first) = ordered.first() {
            pack_v29_tests::fail_if_offline(SocketAddr::new(first.ip.into(), first.port))?;
        }
        let mut active: Vec<DohEndpoint> = ordered
            .iter()
            .copied()
            .filter(|e| !self.is_upstream_penalized(SocketAddr::new(IpAddr::V4(e.ip), e.port)))
            .collect();
        if active.is_empty() {
            active = ordered;
        }
        if active.is_empty() {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "no DoH targets"));
        }

        let recent = match race {
            DohRace::Standard => None,
            DohRace::YoutubeAuto => self.recent_youtube_doh(generation),
        };
        let race_count = race.plan(&mut active, recent);
        if race_count >= 2 {
            // The caller owns all requests. Dropping this race cancels live sockets
            // and no delayed reserve can start after a winner or a timeout.
            let mut attempts = tokio::task::JoinSet::new();
            let q_arc: Arc<[u8]> = Arc::from(query_pkt);
            let start = tokio::time::Instant::now();
            let mut next = 0;
            while next < race_count || !attempts.is_empty() {
                let launch = start + Duration::from_millis(race.launch_ms(next, attempts.len()));
                let (addr, res) = tokio::select! {
                    biased;
                    result = attempts.join_next(), if !attempts.is_empty() => {
                        let Some(Ok(done)) = result else { continue };
                        done
                    }
                    () = tokio::time::sleep_until(launch), if next < race_count => {
                        let e = active[next];
                        next += 1;
                        let addr = SocketAddr::new(IpAddr::V4(e.ip), e.port);
                        let tls = self.tls_connector.clone();
                        let q = Arc::clone(&q_arc);
                        attempts.spawn(async move {
                            let res = exchange_doh_with_connector(&tls, addr, e.host, e.path, &q, is_mobile).await;
                            (addr, res)
                        });
                        continue;
                    }
                };
                match res {
                    Ok(ok) if ok.len() >= 12 && !matches!(ok[3] & 0x0F, 1 | 2 | 5) => {
                        self.clear_upstream_penalty(generation, addr);
                        if race == DohRace::YoutubeAuto && ok[3] & 0x0F == 0
                            && extract_ipv4_answers(&ok).into_iter().any(|ip| {
                                is_usable_public_ipv4(ip) && !is_ru_throttled_google_gfe_ipv4(ip)
                                    && !self.is_google_gfe_ip_effectively_degraded(ip)
                            })
                        {
                            self.remember_youtube_doh(generation, addr);
                        }
                        return Ok(ok);
                    }
                    Ok(_) | Err(_) => self.penalize_upstream(generation, addr),
                }
            }
            for e in active.into_iter().skip(race_count).take(2) {
                let addr = SocketAddr::new(IpAddr::V4(e.ip), e.port);
                match self
                    .exchange_doh_once(addr, e.host, e.path, query_pkt, is_mobile)
                    .await
                {
                    Ok(ok) => {
                        self.clear_upstream_penalty(generation, addr);
                        return Ok(ok);
                    }
                    Err(_) => self.penalize_upstream(generation, addr),
                }
            }
            return Err(io::Error::new(io::ErrorKind::TimedOut, "DoH pool exhausted"));
        }

        let e0 = active[0];
        let a0 = SocketAddr::new(IpAddr::V4(e0.ip), e0.port);
        match self
            .exchange_doh_once(a0, e0.host, e0.path, query_pkt, is_mobile)
            .await
        {
            Ok(ok) => {
                self.clear_upstream_penalty(generation, a0);
                Ok(ok)
            }
            Err(e) => {
                self.penalize_upstream(generation, a0);
                Err(e)
            }
        }
    }

    async fn query_custom_dns_endpoint(
        &self,
        generation: u64,
        query_pkt: &[u8],
        raw_url: &str,
        is_mobile: bool,
    ) -> io::Result<Vec<u8>> {
        let trimmed = raw_url.trim();
        if let Some(rest) = trimmed.strip_prefix("tls://") {
            let host_port = rest.split('/').next().unwrap_or(rest).trim();
            let (host, port) = split_host_and_port(host_port, 853);
            let addrs = self.resolve_custom_host_addrs(generation, &host, port, is_mobile).await;
            for addr in addrs {
                if let Ok(ok) = self
                    .exchange_dot_once(addr, &host, query_pkt, is_mobile)
                    .await
                {
                    return Ok(ok);
                }
            }
            return Err(io::Error::new(io::ErrorKind::TimedOut, "custom DoT failed"));
        }
        let clean = trimmed.strip_prefix("https://").unwrap_or(trimmed);
        let (host_port, path) = match clean.find('/') {
            Some(idx) => (&clean[..idx], clean[idx..].trim()),
            None => (clean, "/dns-query"),
        };
        let safe_path = if path.is_empty() { "/dns-query" } else { path };
        let (host, port) = split_host_and_port(host_port.trim(), 443);
        let addrs = self.resolve_custom_host_addrs(generation, &host, port, is_mobile).await;
        for addr in addrs {
            if let Ok(ok) = self
                .exchange_doh_once(addr, &host, safe_path, query_pkt, is_mobile)
                .await
            {
                return Ok(ok);
            }
        }
        Err(io::Error::new(io::ErrorKind::TimedOut, "custom DoH failed"))
    }

    async fn resolve_custom_host_addrs(
        &self,
        generation: u64,
        host: &str,
        port: u16,
        is_mobile: bool,
    ) -> Vec<SocketAddr> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return vec![SocketAddr::new(ip, port)];
        }
        // Share the original 1.5 s + 1.2 s budget across both address families.
        tokio::time::timeout(Duration::from_millis(2_700), async {
            let Some(wire) = self.encrypted_bootstrap(generation, host, DNS_QTYPE_A, is_mobile).await else {
                return Vec::new();
            };
            let v4s: Vec<_> = extract_ipv4_answers(&wire)
                .into_iter()
                .filter(|ip| is_usable_public_ipv4(*ip))
                .take(4)
                .map(|ip| SocketAddr::new(ip.into(), port))
                .collect();
            if !v4s.is_empty() {
                return v4s;
            }
            let Some(wire) = self.encrypted_bootstrap(generation, host, DNS_QTYPE_AAAA, is_mobile).await else {
                return Vec::new();
            };
            crate::codec::extract_ipv6_answers(&wire)
                .into_iter()
                // Global unicast only. Excludes local, multicast and IPv4-mapped addresses.
                .filter(|ip| ip.octets()[0] & 0xe0 == 0x20 && !ip.octets().starts_with(&[0x20, 1, 0x0d, 0xb8]))
                .take(4)
                .map(|ip| SocketAddr::new(ip.into(), port))
                .collect()
        })
        .await
        .unwrap_or_default()
    }

    async fn exchange_doh_once(
        &self,
        addr: SocketAddr,
        host: &str,
        path: &str,
        query_pkt: &[u8],
        is_mobile: bool,
    ) -> io::Result<Vec<u8>> {
        exchange_doh_with_connector(&self.tls_connector, addr, host, path, query_pkt, is_mobile).await
    }

    /// Protected UDP exchange for explicit direct DNS (`dohEnabled=false`).
    pub async fn exchange_udp53_addrs(query_pkt: &[u8], targets: &[SocketAddr]) -> io::Result<Vec<u8>> {
        Self::exchange_udp_targets(query_pkt, targets, false).await
    }

    async fn exchange_udp_targets(query_pkt: &[u8], targets: &[SocketAddr], service_tcp: bool) -> io::Result<Vec<u8>> {
        #[cfg(test)]
        if let Ok(reply) = pack_v29_tests::UDP_REPLY.try_with(Clone::clone) {
            return Ok(reply);
        }
        let question = parse_dns_query(query_pkt)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid UDP DNS question"))?;
        let mut last_err = io::Error::new(io::ErrorKind::TimedOut, "no UDP:53 targets");
        for &target in targets {
            let bind_addr: SocketAddr = if target.is_ipv6() {
                SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), 0)
            } else {
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
            };
            let Ok(std_udp) = std::net::UdpSocket::bind(bind_addr) else {
                continue;
            };
            #[cfg(unix)]
            {
                use std::os::fd::AsRawFd;
                if !vela_dpi::protect_fd_if_needed(std_udp.as_raw_fd()) {
                    last_err = io::Error::new(io::ErrorKind::PermissionDenied, "VpnService.protect failed UDP:53");
                    continue;
                }
            }
            if std_udp.set_nonblocking(true).is_err() {
                continue;
            }
            let Ok(sock) = tokio::net::UdpSocket::from_std(std_udp) else {
                continue;
            };
            if let Err(e) = sock.connect(target).await {
                last_err = e;
                continue;
            }
            if let Err(e) = sock.send(query_pkt).await {
                last_err = e;
                continue;
            }
            // A stray datagram cannot win the exchange or restart this target's timeout.
            let receive = async {
                let mut rbuf = [0u8; MAX_DNS_WIRE_BYTES + 1];
                loop {
                    let n = sock.recv(&mut rbuf).await?;
                    if n <= MAX_DNS_WIRE_BYTES && question.matches_reply(&rbuf[..n]) {
                        return Ok(rbuf[..n].to_vec());
                    }
                }
            };
            match tokio::time::timeout(Duration::from_millis(UDP53_TIMEOUT_MS), receive).await {
                Ok(Ok(reply)) if service_tcp && reply[2] & 2 != 0 => {
                    match retry_service_tcp(query_pkt, target).await {
                        Ok(full) => return Ok(full),
                        Err(e) => last_err = e,
                    }
                }
                Ok(Ok(reply)) => return Ok(reply),
                Ok(Err(e)) => last_err = e,
                Err(_) => last_err = io::Error::new(io::ErrorKind::TimedOut, "UDP:53 timeout"),
            }
        }
        Err(last_err)
    }

    pub async fn exchange_udp53_fallback(query_pkt: &[u8], custom_fallback_ip: &str) -> io::Result<Vec<u8>> {
        Self::exchange_direct(query_pkt, custom_fallback_ip, false).await
    }

    async fn exchange_direct(query_pkt: &[u8], custom_fallback_ip: &str, service_tcp: bool) -> io::Result<Vec<u8>> {
        let mut targets = Vec::with_capacity(4);
        let custom = custom_fallback_ip.trim();
        if let Ok(ip) = custom.parse::<IpAddr>()
            && !ip.is_loopback()
            && !ip.is_unspecified()
        {
            targets.push(SocketAddr::new(ip, 53));
        }
        for v4 in [
            Ipv4Addr::new(77, 88, 8, 8),
            Ipv4Addr::new(8, 8, 8, 8),
            Ipv4Addr::new(1, 1, 1, 1),
        ] {
            let sa = SocketAddr::new(IpAddr::V4(v4), 53);
            if !targets.contains(&sa) {
                targets.push(sa);
            }
        }
        Self::exchange_udp_targets(query_pkt, &targets, service_tcp).await
    }

    async fn query_standard_dot_pool(
        &self,
        query_pkt: &[u8],
        eu_no_ecs_priority: bool,
        is_mobile: bool,
    ) -> io::Result<Vec<u8>> {
        const CF: &[(&str, Ipv4Addr)] = &[
            ("cloudflare-dns.com", Ipv4Addr::new(1, 1, 1, 1)),
            ("cloudflare-dns.com", Ipv4Addr::new(1, 0, 0, 1)),
        ];
        const GG: &[(&str, Ipv4Addr)] = &[
            ("dns.google", Ipv4Addr::new(8, 8, 8, 8)),
            ("dns.google", Ipv4Addr::new(8, 8, 4, 4)),
        ];
        const Q9_NO_ECS: &[(&str, Ipv4Addr)] = &[
            ("dns.quad9.net", Ipv4Addr::new(9, 9, 9, 9)),
            ("dns11.quad9.net", Ipv4Addr::new(149, 112, 112, 112)),
        ];
        const MULLVAD_EU: &[(&str, Ipv4Addr)] = &[
            ("dns.mullvad.net", Ipv4Addr::new(194, 242, 2, 2)),
        ];
        const ADGUARD: &[(&str, Ipv4Addr)] = &[
            ("dns.adguard-dns.com", Ipv4Addr::new(94, 140, 14, 14)),
            ("dns.adguard-dns.com", Ipv4Addr::new(94, 140, 15, 15)),
        ];

        let targets = if eu_no_ecs_priority {
            interleave_bootstrap_pools(&[MULLVAD_EU, Q9_NO_ECS, ADGUARD, CF])
        } else {
            interleave_bootstrap_pools(&[CF, GG, Q9_NO_ECS, ADGUARD])
        };

        let mut last_err = io::Error::new(io::ErrorKind::TimedOut, "no DoT targets");
        for (sni, ip4) in targets {
            let addr = SocketAddr::new(IpAddr::V4(ip4), 853);
            match self.exchange_dot_once(addr, sni, query_pkt, is_mobile).await {
                Ok(resp) => return Ok(resp),
                Err(e) => last_err = e,
            }
        }
        Err(last_err)
    }

    async fn exchange_dot_once(
        &self,
        addr: SocketAddr,
        sni_host: &str,
        query_pkt: &[u8],
        is_mobile: bool,
    ) -> io::Result<Vec<u8>> {
        exchange_dot_with_connector(&self.tls_connector, addr, sni_host, query_pkt, is_mobile).await
    }
}

// A service binding can grow substantially when a site publishes ECH.
// Signal truncation instead of sending a partial RR to a small UDP client.
fn limit_service_udp(query: &[u8], question: &ParsedDnsQuery, wire: Vec<u8>) -> Vec<u8> {
    if wire.len() <= 512 {
        return wire;
    }
    // A normal stub sends at most one root-owned OPT. Unknown layouts
    // retain the legacy 512-byte limit. Do not fragment past IPv6 min MTU.
    let opt = query.get(question.question_end..).filter(|rr| {
        query[4..12] == [0, 1, 0, 0, 0, 0, 0, 1]
            && rr.len() >= 11 && rr[..3] == [0, 0, 41] && rr[6] == 0
            && usize::from(u16::from_be_bytes([rr[9], rr[10]])) == rr.len() - 11
    });
    let limit = opt.map_or(512, |rr| {
        usize::from(u16::from_be_bytes([rr[3], rr[4]])).clamp(512, 1232)
    });
    if wire.len() <= limit {
        return wire;
    }
    let mut tc = synthesize_nodata_reply(query, question);
    tc[2] |= 2;
    if let Some(rr) = opt {
        tc[11] = 1;
        tc.extend_from_slice(&[0, 0, 41, 4, 208, 0, 0, rr[7] & 0x80, 0, 0, 0]);
    }
    tc
}

// Reject mismatches inside the exchange, before racing peers are cancelled.
fn checked_service_response(query: &[u8], wire: Vec<u8>) -> io::Result<Vec<u8>> {
    if let Some(question) = parse_dns_query(query)
        && matches!(question.qtype, DNS_QTYPE_HTTPS | DNS_QTYPE_SVCB)
        && (!question.matches_reply(&wire) || wire[2] & 2 != 0)
    {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "incomplete or mismatched service reply"));
    }
    Ok(wire)
}

// Only for an explicitly selected direct DNS server which returned TC.
// Never retry an encrypted exchange in cleartext.
async fn retry_service_tcp(query: &[u8], target: SocketAddr) -> io::Result<Vec<u8>> {
    let deadline = Duration::from_millis(PER_UPSTREAM_DEADLINE_MS);
    tokio::time::timeout(deadline, async {
        let size = u16::try_from(query.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
        let mut tcp = connect_protected_tcp(target, deadline, ConnectedSocketOptions::default()).await?;
        tcp.write_u16(size).await?;
        tcp.write_all(query).await?;
        let n = usize::from(tcp.read_u16().await?);
        if !(12..=MAX_DNS_WIRE_BYTES).contains(&n) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut wire = vec![0; n];
        tcp.read_exact(&mut wire).await?;
        checked_service_response(query, wire)
    }).await.map_err(|_| io::ErrorKind::TimedOut)?
}

async fn exchange_dot_with_connector(
    tls_connector: &TlsConnector,
    addr: SocketAddr,
    sni_host: &str,
    query_pkt: &[u8],
    is_mobile: bool,
) -> io::Result<Vec<u8>> {
    #[cfg(test)]
    pack_v29_tests::fail_if_offline(addr)?;
    let server_name = ServerName::try_from(sni_host.to_owned())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid DoT SNI"))?;
    let deadline = Duration::from_millis(PER_UPSTREAM_DEADLINE_MS);

    tokio::time::timeout(deadline, async {
        let tcp = connect_protected_tcp(
            addr,
            deadline,
            ConnectedSocketOptions {
                is_mobile,
                apply_window_clamp_443: false,
                apply_drop_sack_cbpf: false,
                tiny_mss_443: false,
                ..ConnectedSocketOptions::default()
            },
        )
        .await?;
        let mut tls = tls_connector.connect(server_name, tcp).await?;

        // RFC 7858 DNS-over-TLS framing: 2-byte big-endian length prefix + DNS message
        let mut framed = Vec::with_capacity(2 + query_pkt.len());
        framed.extend_from_slice(&(query_pkt.len() as u16).to_be_bytes());
        framed.extend_from_slice(query_pkt);
        tls.write_all(&framed).await?;
        tls.flush().await?;

        let mut len_hdr = [0u8; 2];
        tls.read_exact(&mut len_hdr).await?;
        let resp_len = u16::from_be_bytes(len_hdr) as usize;
        if !(12..=MAX_DNS_WIRE_BYTES).contains(&resp_len) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "DoT response length out of bounds",
            ));
        }
        let mut resp = vec![0u8; resp_len];
        tls.read_exact(&mut resp).await?;
        let _ = tls.shutdown().await;
        checked_service_response(query_pkt, resp)
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DoT exchange deadline exceeded"))?
}

pub fn is_ddr_or_doh_canary(host: &str) -> bool {
    let h = host.trim_end_matches('.');
    matches!(
        h,
        "_dns.resolver.arpa"
            | "resolver.arpa"
            | "use-application-dns.net"
            | "mask.icloud.com"
            | "mask-h2.icloud.com"
    ) || h.ends_with(".resolver.arpa")
}

fn is_pinnable_media_host(host: &str) -> bool {
    host.ends_with(".googlevideo.com") || host.ends_with(".ytimg.com") || host.ends_with(".ggpht.com")
}

fn split_host_and_port(host_port: &str, default_port: u16) -> (String, u16) {
    let trimmed = host_port.trim();
    if let Some(after_open) = trimmed.strip_prefix('[') {
        if let Some((h, rest)) = after_open.split_once(']') {
            let port = rest
                .strip_prefix(':')
                .and_then(|p| p.parse::<u16>().ok())
                .unwrap_or(default_port);
            return (h.to_owned(), port);
        }
    }
    if let Some((h, p_str)) = trimmed.rsplit_once(':')
        && !h.contains(':')
        && let Ok(p) = p_str.parse::<u16>()
    {
        return (h.to_owned(), p);
    }
    (trimmed.to_owned(), default_port)
}

#[derive(Default)]
enum DohReadState {
    #[default]
    Headers,
    UntilClose,
    ContentLength(usize),
    ChunkSize,
    ChunkData(usize),
    Trailers,
    Complete,
}

/// A single HTTP response. Input is append-only across TLS reads. Keep the
/// delimiter cursor so even a response arriving one byte at a time is linear.
#[derive(Default)]
struct DohReader {
    state: DohReadState,
    start: usize,
    scan: usize,
    body: Vec<u8>,
}

impl DohReader {
    fn take_line<'a>(&mut self, raw: &'a [u8], delimiter: &[u8]) -> Option<&'a [u8]> {
        let from = self.scan.max(self.start);
        let Some(offset) = raw[from..].windows(delimiter.len()).position(|w| w == delimiter) else {
            self.scan = raw.len().saturating_sub(delimiter.len() - 1);
            return None;
        };
        let end = from + offset;
        let line = &raw[self.start..end];
        self.start = end + delimiter.len();
        Some(line)
    }

    fn parse_headers(bytes: &[u8]) -> io::Result<DohReadState> {
        let hdr = String::from_utf8_lossy(bytes);
        let mut lines = hdr.lines();
        let first = lines.next().unwrap_or("");
        if first.split_whitespace().nth(1) != Some("200") {
            return Err(io::Error::other(format!("DoH HTTP status rejected: {first}")));
        }
        let mut framing = DohReadState::UntilClose;
        for line in lines {
            let Some((name, value)) = line.split_once(':') else { continue };
            let name = name.trim();
            let next = if name.eq_ignore_ascii_case("content-length") {
                let n = value.trim().parse::<usize>()
                    .ok().filter(|n| (12..=MAX_DNS_WIRE_BYTES).contains(n))
                    .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid DoH Content-Length"))?;
                DohReadState::ContentLength(n)
            } else if name.eq_ignore_ascii_case("transfer-encoding") {
                if !value.trim().eq_ignore_ascii_case("chunked") {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "unsupported DoH transfer encoding"));
                }
                DohReadState::ChunkSize
            } else {
                continue;
            };
            if !matches!(framing, DohReadState::UntilClose) {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "ambiguous DoH framing"));
            }
            framing = next;
        }
        Ok(framing)
    }

    fn advance(&mut self, raw: &[u8]) -> io::Result<bool> {
        loop {
            self.state = match self.state {
                DohReadState::Headers => {
                    let Some(header) = self.take_line(raw, b"\r\n\r\n") else { return Ok(false) };
                    Self::parse_headers(header)?
                }
                DohReadState::UntilClose => return Ok(false),
                DohReadState::ContentLength(n) => {
                    let Some(data) = raw.get(self.start..self.start + n) else { return Ok(false) };
                    self.body.extend_from_slice(data);
                    DohReadState::Complete
                }
                DohReadState::ChunkSize => {
                    let Some(line) = self.take_line(raw, b"\r\n") else { return Ok(false) };
                    let hex = line.split(|&b| b == b';').next().unwrap_or_default();
                    let n = std::str::from_utf8(hex).ok()
                        // Chunk extensions allow SP / HTAB before the semicolon.
                        .map(|s| if hex.len() < line.len() { s.trim_end_matches([' ', '\t']) } else { s })
                        .filter(|s| s.bytes().all(|b| b.is_ascii_hexdigit()))
                        .and_then(|s| usize::from_str_radix(s, 16).ok())
                        .filter(|&n| n <= MAX_DNS_WIRE_BYTES - self.body.len())
                        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid DoH chunk size"))?;
                    if n == 0 { DohReadState::Trailers } else { DohReadState::ChunkData(n) }
                }
                DohReadState::ChunkData(n) => {
                    let end = self.start + n;
                    let Some(tail) = raw.get(end..end + 2) else { return Ok(false) };
                    if tail != b"\r\n" {
                        return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid DoH chunk ending"));
                    }
                    self.body.extend_from_slice(&raw[self.start..end]);
                    self.start = end + 2;
                    DohReadState::ChunkSize
                }
                DohReadState::Trailers => {
                    let Some(line) = self.take_line(raw, b"\r\n") else { return Ok(false) };
                    if line.is_empty() {
                        DohReadState::Complete
                    } else if line.contains(&b':') {
                        DohReadState::Trailers
                    } else {
                        return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid DoH trailer"));
                    }
                }
                DohReadState::Complete => return Ok(true),
            };
        }
    }

    fn finish(mut self, raw: &[u8]) -> io::Result<Vec<u8>> {
        match self.state {
            DohReadState::UntilClose => self.body.extend_from_slice(&raw[self.start..]),
            DohReadState::Complete => {}
            _ => return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "truncated DoH response")),
        }
        if !(12..=MAX_DNS_WIRE_BYTES).contains(&self.body.len()) {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "DoH DNS payload length out of bounds"));
        }
        Ok(self.body)
    }
}

/// Parses an RFC 8484 HTTP DoH response using the same framing as live TLS reads.
pub fn parse_doh_http_response(raw: &[u8]) -> io::Result<Vec<u8>> {
    let mut reader = DohReader::default();
    reader.advance(raw)?;
    reader.finish(raw)
}

fn dns_should_log(slot: &AtomicU64, interval_ms: u64) -> bool {
    let now = wall_clock_ms();
    let prev = slot.load(Ordering::Relaxed);
    now.saturating_sub(prev) >= interval_ms
        && slot
            .compare_exchange(prev, now, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
}

async fn exchange_doh_with_connector(
    tls_connector: &TlsConnector,
    addr: SocketAddr,
    host: &str,
    path: &str,
    query_pkt: &[u8],
    is_mobile: bool,
) -> io::Result<Vec<u8>> {
    #[cfg(test)]
    pack_v29_tests::fail_if_offline(addr)?;
    let server_name = ServerName::try_from(host.to_owned())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid DoH SNI"))?;
    let deadline = Duration::from_millis(PER_UPSTREAM_DEADLINE_MS);

    tokio::time::timeout(deadline, async {
        let tcp = connect_protected_tcp(
            addr,
            deadline,
            ConnectedSocketOptions {
                is_mobile,
                apply_window_clamp_443: false,
                apply_drop_sack_cbpf: false,
                tiny_mss_443: false,
                ..ConnectedSocketOptions::default()
            },
        )
        .await?;
        let mut tls = tls_connector.connect(server_name, tcp).await?;

        let req = format!(
            "POST {path} HTTP/1.1\r\n\
             Host: {host}\r\n\
             Accept: application/dns-message\r\n\
             Content-Type: application/dns-message\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\r\n",
            query_pkt.len()
        );
        tls.write_all(req.as_bytes()).await?;
        tls.write_all(query_pkt).await?;
        tls.flush().await?;

        let mut raw = Vec::with_capacity(2048);
        let mut reader = DohReader::default();
        let mut buf = [0u8; 2048];
        loop {
            match tls.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => {
                    if raw.len() + n > 32_768 {
                        return Err(io::Error::new(io::ErrorKind::InvalidData, "DoH response too large"));
                    }
                    raw.extend_from_slice(&buf[..n]);
                    if reader.advance(&raw)? {
                        break;
                    }
                }
                Err(e) => return Err(e),
            }
        }
        let _ = tls.shutdown().await;
        checked_service_response(query_pkt, reader.finish(&raw)?)
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DoH exchange deadline exceeded"))?
}

fn is_usable_public_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    !ip.is_unspecified()
        && !ip.is_loopback()
        && !ip.is_private()
        && !ip.is_link_local()
        && !ip.is_multicast()
        && !ip.is_broadcast()
        && !(o[0] == 100 && (64..=127).contains(&o[1]))
        && !(o[0] == 198 && (18..=19).contains(&o[1]))
        && !(o[0] == 192 && o[1] == 0 && o[2] == 2)
}

async fn join_unit_futures<F: std::future::Future<Output = ()>>(futs: Vec<F>) {
    let mut iter = futs.into_iter();
    let f0 = iter.next();
    let f1 = iter.next();
    let f2 = iter.next();
    let f3 = iter.next();
    let f4 = iter.next();
    let f5 = iter.next();
    tokio::join!(
        async {
            if let Some(f) = f0 {
                f.await;
            }
        },
        async {
            if let Some(f) = f1 {
                f.await;
            }
        },
        async {
            if let Some(f) = f2 {
                f.await;
            }
        },
        async {
            if let Some(f) = f3 {
                f.await;
            }
        },
        async {
            if let Some(f) = f4 {
                f.await;
            }
        },
        async {
            if let Some(f) = f5 {
                f.await;
            }
        },
    );
}

fn wall_clock_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(1)
}

#[cfg(test)]
mod pack_v29_tests {
    use super::*;
    use crate::codec::build_dns_query;

    // Intercept exchanges before socket creation only for the scoped query.
    tokio::task_local! {
        pub(super) static UDP_REPLY: Vec<u8>;
        static TLS_PORTS: std::cell::RefCell<Vec<u16>>;
    }

    pub(super) fn fail_if_offline(addr: SocketAddr) -> io::Result<()> {
        if TLS_PORTS.try_with(|ports| ports.borrow_mut().push(addr.port())).is_ok() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        Ok(())
    }

    #[tokio::test]
    async fn encrypted_bootstrap_fails_closed_and_preserves_literal_addresses() {
        let resolver = SmartDnsResolver::new(SmartDnsConfig::default());
        let (generation, _) = resolver.wire_config_snapshot();
        TLS_PORTS.scope(Default::default(), async {
            for ip in ["192.0.2.1", "2001:db8::1"] {
                let addresses = resolver.resolve_custom_host_addrs(generation, ip, 443, false).await;
                assert_eq!(addresses, [SocketAddr::new(ip.parse().unwrap(), 443)]);
            }
            assert!(TLS_PORTS.with(|ports| ports.borrow().is_empty()));
            let host = "bootstrap.invalid";
            let smart = resolver.resolve_host_bootstrap_v4(generation, host, &[], false).await;
            assert!(smart.is_empty());
            assert!(TLS_PORTS.with(|ports| ports.take().contains(&853)));
            let custom = resolver.resolve_custom_host_addrs(generation, host, 443, false).await;
            assert!(custom.is_empty());
            assert!(TLS_PORTS.with(|ports| ports.take().contains(&853)));
            assert!(resolver.host_bootstrap_cache.lock().is_empty());
        }).await;
    }

    fn service_answer(query: &[u8]) -> Vec<u8> {
        let parsed = parse_dns_query(query).unwrap();
        let mut reply = query[..parsed.question_end].to_vec();
        reply[2..4].copy_from_slice(&0x81a0u16.to_be_bytes());
        reply[6..12].copy_from_slice(&[0, 1, 0, 0, 0, 0]);
        reply.extend_from_slice(&[0xc0, 12]);
        reply.extend_from_slice(&parsed.qtype.to_be_bytes());
        reply.extend_from_slice(&[0, 1, 0, 0, 0, 60]);
        // ServiceMode, root TargetName, ALPN, an opaque ECHConfigList with an
        // unknown version and a future SvcParam. No real keys or DNS lookups.
        let rdata = [
            0, 1, 0, 0, 1, 0, 6, 2, b'h', b'2', 2, b'h', b'3',
            0, 5, 0, 7, 0, 5, 0xfa, 0xfa, 0, 1, 42, 0xff, 0x10, 0, 1, 3,
        ];
        reply.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        reply.extend_from_slice(&rdata);
        reply
    }

    #[tokio::test]
    async fn dpi_service_records_preserve_opaque_data_and_follow_network_generation() {
        for (v4_only, block_quic) in [(true, true), (true, false), (false, true), (false, false)] {
            let cfg = SmartDnsConfig {
                doh_provider: "direct_udp".into(),
                suppress_aaaa_and_https_svcb: v4_only,
                drop_quic_https_svcb: block_quic,
                ..SmartDnsConfig::default()
            };
            let resolver = SmartDnsResolver::new(cfg.clone());
            for kind in [DNS_QTYPE_HTTPS, DNS_QTYPE_SVCB] {
                let query = build_dns_query(37, "service.example", kind).unwrap();
                let reply = service_answer(&query);
                UDP_REPLY.scope(reply.clone(), async {
                    let first = resolver.resolve_dpi_wire_query(&query, false).await.unwrap();
                    assert_eq!(first, reply);
                    let mut again = query.clone();
                    rewrite_tx_id(&mut again, 88);
                    let cached = resolver.resolve_dpi_wire_query(&again, false).await.unwrap();
                    assert_eq!(&cached[..2], &[0, 88]);
                    // Cache aging may decrement the TTL even within the first second.
                    let ttl = parse_dns_query(&query).unwrap().question_end + 6;
                    assert_eq!(&cached[2..ttl], &reply[2..ttl]);
                    assert_eq!(&cached[ttl + 4..], &reply[ttl + 4..]);
                    assert!(u32::from_be_bytes(cached[ttl..ttl + 4].try_into().unwrap()) <= 60);
                    if v4_only || block_quic {
                        // A populated DPI cache cannot override the non-DPI policy.
                        let ordinary = resolver.resolve_wire_query(&query).await.unwrap();
                        assert_eq!(&ordinary[6..8], &[0, 0]);
                        assert!(matches!(resolver.classify_full_tunnel_dns(&query),
                            FullTunnelDnsDecision::Synthesize(_)));
                    }
                }).await;
                resolver.update_config(cfg.clone());
                assert!(resolver.lookup_cache("service.example", kind).is_none());
            }
        }
    }

    #[tokio::test]
    async fn dpi_service_records_direct_tc_retries_same_server() {
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = tcp.local_addr().unwrap();
        let udp = tokio::net::UdpSocket::bind(target).await.unwrap();
        let query = build_dns_query(17, "svc.example", DNS_QTYPE_HTTPS).unwrap();
        let parsed = parse_dns_query(&query).unwrap();
        let answer = service_answer(&query);
        let mut tc = synthesize_nodata_reply(&query, &parsed);
        tc[2] |= 2;
        assert!(checked_service_response(&query, tc.clone()).is_err());
        let mut mismatched = answer.clone();
        rewrite_tx_id(&mut mismatched, 19);
        assert!(checked_service_response(&query, mismatched).is_err());
        let serve = async {
            let mut buf = [0; 512];
            let (n, peer) = udp.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], query);
            udp.send_to(&tc, peer).await.unwrap();
            let (mut socket, _) = tcp.accept().await.unwrap();
            let n = socket.read_u16().await.unwrap() as usize;
            socket.read_exact(&mut buf[..n]).await.unwrap();
            assert_eq!(&buf[..n], query);
            socket.write_u16(answer.len() as u16).await.unwrap();
            socket.write_all(&answer).await.unwrap();
        };
        let targets = [target];
        let client = SmartDnsResolver::exchange_udp_targets(&query, &targets, true);
        let ((), result) = tokio::time::timeout(Duration::from_secs(4), async {
            tokio::join!(serve, client)
        }).await.unwrap();
        assert_eq!(result.unwrap(), answer);
    }

    #[tokio::test]
    async fn dpi_service_records_failed_tcp_keeps_next_explicit_dns_target() {
        let first = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let second = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let targets = [first.local_addr().unwrap(), second.local_addr().unwrap()];
        let query = build_dns_query(17, "svc.example", DNS_QTYPE_SVCB).unwrap();
        let parsed = parse_dns_query(&query).unwrap();
        let answer = service_answer(&query);
        let mut tc = synthesize_nodata_reply(&query, &parsed);
        tc[2] |= 2;
        let serve = async {
            let mut buf = [0; 512];
            let (_, peer) = first.recv_from(&mut buf).await.unwrap();
            first.send_to(&tc, peer).await.unwrap();
            let (_, peer) = second.recv_from(&mut buf).await.unwrap();
            second.send_to(&answer, peer).await.unwrap();
        };
        let client = SmartDnsResolver::exchange_udp_targets(&query, &targets, true);
        let ((), result) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(serve, client)
        }).await.unwrap();
        assert_eq!(result.unwrap(), answer);
    }

    #[tokio::test]
    async fn dpi_service_records_tcp_recovers_complete_cached_response() {
        let resolver = SmartDnsResolver::new(SmartDnsConfig {
            doh_provider: "direct_udp".into(),
            ..SmartDnsConfig::default()
        });
        let query = build_dns_query(71, "svc.example", DNS_QTYPE_HTTPS).unwrap();
        let mut wire = service_answer(&query);
        let pos = query.len() + 10;
        let old = u16::from_be_bytes([wire[pos], wire[pos + 1]]);
        wire[pos..pos + 2].copy_from_slice(&(old + 512).to_be_bytes());
        let value = wire.len() - 3;
        wire[value..value + 2].copy_from_slice(&513u16.to_be_bytes());
        wire.resize(wire.len() + 512, 0);
        let tc = UDP_REPLY.scope(wire.clone(), resolver.resolve_dpi_wire_query(&query, false)).await.unwrap();
        assert_ne!(tc[2] & 2, 0);
        let full = UDP_REPLY.scope(Vec::new(), resolver.resolve_dpi_wire_query(&query, true)).await.unwrap();
        assert_eq!(&full[pos..], &wire[pos..]);
        assert_eq!(full[2] & 2, 0);
    }

    #[test]
    fn dpi_service_records_use_tcp_for_large_answers() {
        let mut query = build_dns_query(71, "svc.example", DNS_QTYPE_HTTPS).unwrap();
        let parsed = parse_dns_query(&query).unwrap();
        let mut wire = service_answer(&query);
        wire.resize(800, 0);
        let small = limit_service_udp(&query, &parsed, wire.clone());
        assert_eq!(small.len(), query.len());
        assert_ne!(small[2] & 2, 0);
        assert_eq!(&small[6..12], &[0; 6]);
        assert!(parsed.matches_reply(&small));
        query[11] = 1;
        query.extend_from_slice(&[0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0]);
        assert_eq!(limit_service_udp(&query, &parsed, wire.clone()), wire);
        query.pop();
        assert_eq!(limit_service_udp(&query, &parsed, wire), small);
    }

    #[tokio::test]
    async fn dpi_service_records_validate_before_publication_and_skip_edns_cache() {
        let resolver = SmartDnsResolver::new(SmartDnsConfig {
            doh_provider: "direct_udp".into(),
            ..SmartDnsConfig::default()
        });
        let mut query = build_dns_query(71, "svc.example", DNS_QTYPE_HTTPS).unwrap();
        let mut wrong = service_answer(&query);
        rewrite_tx_id(&mut wrong, 72);
        let other = build_dns_query(71, "other.example", DNS_QTYPE_HTTPS).unwrap();
        for answer in [wrong, service_answer(&other)] {
            let result = UDP_REPLY.scope(answer, resolver.resolve_dpi_wire_query(&query, false)).await;
            assert!(result.is_none());
            assert!(resolver.cache.lock().is_empty());
        }
        query[11] = 1;
        query.extend_from_slice(&[0, 0, 41, 4, 208, 0, 0, 0x80, 0, 0, 0]);
        let wire = service_answer(&query);
        let received = UDP_REPLY.scope(wire.clone(), resolver.resolve_dpi_wire_query(&query, false)).await;
        assert_eq!(received, Some(wire));
        assert!(resolver.cache.lock().is_empty());
    }

    #[tokio::test]
    async fn dpi_service_records_keep_special_routes_and_aaaa_suppressed() {
        let cfg = SmartDnsConfig {
            doh_provider: "direct_udp".into(),
            custom_bypass_domains: vec!["skip.example".into()],
            ..SmartDnsConfig::default()
        };
        let resolver = SmartDnsResolver::new(cfg);
        for (name, kind) in [
            ("service.example", DNS_QTYPE_AAAA),
            ("www.youtube.com", DNS_QTYPE_HTTPS),
            ("chatgpt.com", DNS_QTYPE_SVCB),
            ("supercell.com", DNS_QTYPE_HTTPS),
            ("skip.example", DNS_QTYPE_HTTPS),
            ("telegram.org", DNS_QTYPE_HTTPS),
        ] {
            let query = build_dns_query(10, name, kind).unwrap();
            let answer = UDP_REPLY.scope(service_answer(&query),
                resolver.resolve_dpi_wire_query(&query, false)).await.unwrap();
            assert_eq!(&answer[6..8], &[0, 0], "{name}");
        }
    }

    #[tokio::test]
    async fn encrypted_failure_never_uses_direct_udp_after_provider_switch() {
        let resolver = SmartDnsResolver::new(SmartDnsConfig {
            doh_provider: "direct_udp".into(),
            ..SmartDnsConfig::default()
        });
        let query = build_dns_query(7, "example.com", DNS_QTYPE_A).unwrap();
        let parsed = parse_dns_query(&query).unwrap();
        let wire = synthesize_ipv4_a_reply(&query, &parsed, Ipv4Addr::new(192, 0, 2, 1), 60);
        let (old_generation, mut cfg) = resolver.wire_config_snapshot();
        UDP_REPLY.scope(wire.clone(), TLS_PORTS.scope(Default::default(), async {
            assert_eq!(resolver.resolve_wire_query(&query).await, Some(wire));
            assert!(TLS_PORTS.with(|ports| ports.borrow().is_empty()));
            assert!(resolver.lookup_cache("example.com", DNS_QTYPE_A).is_some());

            cfg.doh_provider = "custom".into();
            cfg.custom_doh_url = "https://192.0.2.2/dns-query".into();
            resolver.update_config(cfg);
            assert_ne!(resolver.wire_config_snapshot().0, old_generation);
            assert!(resolver.lookup_cache("example.com", DNS_QTYPE_A).is_none());
            let result = resolver.resolve_wire_query(&query).await;
            TLS_PORTS.with(|ports| {
                assert_eq!(ports.borrow().first(), Some(&443));
                assert!(ports.borrow().contains(&853));
            });
            assert_eq!(result, None);
            assert_eq!(resolver.telemetry.upstream_failures.load(Ordering::Relaxed), 1);
            assert!(resolver.lookup_cache("example.com", DNS_QTYPE_A).is_none());
        })).await;
    }

    #[test]
    fn doh_requires_complete_chunks_and_ignores_terminator_inside_payload() {
        let mut wire = make_dns_wire_reply(0, 60);
        wire[13..18].copy_from_slice(b"0\r\n\r\n");
        let mut raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        raw.extend_from_slice(b"12;test=1\r\n");
        raw.extend_from_slice(&wire[..18]);
        raw.extend_from_slice(b"\r\n");
        assert!(parse_doh_http_response(&raw).is_err());
        raw.extend_from_slice(format!("{:X}\r\n", wire.len() - 18).as_bytes());
        raw.extend_from_slice(&wire[18..]);
        let end = raw.len();
        raw.extend_from_slice(b"\r\n0\r\nX-Trace: ok\r\n\r\n");
        assert_eq!(parse_doh_http_response(&raw).unwrap(), wire);
        let mut reader = DohReader::default();
        for n in 0..raw.len() {
            assert!(parse_doh_http_response(&raw[..n]).is_err(), "accepted {n} bytes");
            assert!(!reader.advance(&raw[..n]).unwrap(), "completed at byte {n}");
        }
        assert!(reader.advance(&raw).unwrap());
        assert_eq!(reader.finish(&raw).unwrap(), wire);
        raw[end] = b'!';
        assert!(parse_doh_http_response(&raw).is_err());
    }

    #[test]
    fn doh_fragmented_chunk_extensions_accept_space_and_tab_before_semicolon() {
        for space in [" ", "\t", " \t "] {
            let raw = format!(
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nC{space};foo=bar\r\n123456789012\r\n0{space};end\r\n\r\n"
            );
            let mut reader = DohReader::default();
            for n in 1..=raw.len() {
                assert_eq!(reader.advance(&raw.as_bytes()[..n]).unwrap(), n == raw.len());
            }
            assert_eq!(reader.finish(raw.as_bytes()).unwrap(), b"123456789012");
        }
    }

    #[test]
    fn doh_framing_distinguishes_lengths_chunk_limits_and_connection_close() {
        let wire = make_dns_wire_reply(0, 60);
        let mut fixed = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", wire.len()).into_bytes();
        fixed.extend_from_slice(&wire);
        let mut reader = DohReader::default();
        for n in 1..=fixed.len() {
            assert_eq!(reader.advance(&fixed[..n]).unwrap(), n == fixed.len());
        }
        assert_eq!(reader.finish(&fixed).unwrap(), wire);
        assert!(parse_doh_http_response(&fixed[..fixed.len() - 1]).is_err());
        let mut close = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".to_vec();
        close.extend_from_slice(&wire);
        assert_eq!(parse_doh_http_response(&close).unwrap(), wire);

        for size in ["not-hex", "fff000fff000fff000ff", "1001", "+1", "+1 ;foo=bar", "1 2 ;foo=bar"] {
            let raw = format!("HTTP/1.1 200 OK\r\nTransfer-Encoding:chunked\r\n\r\n{size}\r\n");
            assert_eq!(parse_doh_http_response(raw.as_bytes()).unwrap_err().kind(), io::ErrorKind::InvalidData);
        }
        let mut conflict = b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        conflict.extend_from_slice(b"C\r\n123456789012\r\n0\r\n\r\n");
        assert!(parse_doh_http_response(&conflict).is_err());
    }

    #[test]
    fn udp53_ignores_wrong_transaction_and_wrong_question_on_same_socket() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let targets = [server.local_addr().unwrap()];
            let query = build_dns_query(0x1234, "example.com", DNS_QTYPE_A).unwrap();
            let valid = make_dns_wire_reply(0, 60);
            let send = async {
                let mut buf = [0; 512];
                let (_, peer) = server.recv_from(&mut buf).await.unwrap();
                for offset in [0, 13] {
                    let mut wrong = valid.clone();
                    wrong[offset] ^= 1;
                    server.send_to(&wrong, peer).await.unwrap();
                }
                server.send_to(&valid, peer).await.unwrap();
            };
            let exchange = SmartDnsResolver::exchange_udp53_addrs(&query, &targets);
            let ((), got) = tokio::time::timeout(Duration::from_secs(3), async {
                tokio::join!(send, exchange)
            }).await.unwrap();
            assert_eq!(got.unwrap(), valid);
        });
    }

    #[test]
    fn cached_ai_reply_preserves_smart_dns_or_fallback_source() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let ip = Ipv4Addr::new(84, 21, 189, 133);
        for from_smart in [false, true] {
            let resolver = SmartDnsResolver::new(SmartDnsConfig {
                ai_split_enabled: true,
                warp_split_enabled: true,
                ..SmartDnsConfig::default()
            });
            let mut query = build_dns_query(1, "chatgpt.com", DNS_QTYPE_A).unwrap();
            let parsed = parse_dns_query(&query).unwrap();
            let wire = synthesize_ipv4_a_reply(&query, &parsed, ip, 60);
            let route = WireReplyRoute {
                action: DnsRouteAction::AiSmartDns,
                is_user_bypass: false,
                warp_split_enabled: true,
                cacheable_query: true,
            };
            let (generation, _) = resolver.wire_config_snapshot();
            resolver
                .publish_upstream_wire_reply(generation, &parsed, route, from_smart, wire, Instant::now())
                .unwrap();
            assert_eq!(resolver.ai_proxy_ips.contains(ip), from_smart);
            assert_eq!(resolver.warp_split_ips.contains(ip), !from_smart);
            resolver.ai_proxy_ips.clear();
            resolver.warp_split_ips.clear();
            query[1] = 2;
            let hit = rt.block_on(resolver.resolve_wire_query(&query)).unwrap();
            assert_eq!(resolver.telemetry.cache_hits.load(Ordering::Relaxed), 1);
            assert_eq!(&hit[..2], &query[..2]);
            assert_eq!(resolver.ai_proxy_ips.contains(ip), from_smart);
            assert_eq!(resolver.warp_split_ips.contains(ip), !from_smart);
        }
    }

    fn make_dns_wire_reply(rcode: u8, ttl_secs: u32) -> Vec<u8> {
        let mut pkt = vec![
            0x12, 0x34, // txid
            0x81, 0x80 | (rcode & 0x0f), // QR=1, RD=1, RA=1, RCODE
            0x00, 0x01, // QDCOUNT=1
            0x00, 0x01, // ANCOUNT=1
            0x00, 0x00, // NSCOUNT=0
            0x00, 0x00, // ARCOUNT=0
            // qname: example.com
            7, b'e', b'x', b'a', b'm', b'p', b'l', b'e',
            3, b'c', b'o', b'm', 0,
            0x00, 0x01, // QTYPE=A
            0x00, 0x01, // QCLASS=IN
            // answer pointer + A record
            0xC0, 0x0C,
            0x00, 0x01, // TYPE=A
            0x00, 0x01, // CLASS=IN
        ];
        pkt.extend_from_slice(&ttl_secs.to_be_bytes());
        pkt.extend_from_slice(&[0x00, 0x04, 93, 184, 216, 34]);
        pkt
    }

    fn add_opt(wire: &mut Vec<u8>) {
        wire[11] = 1;
        // Root owner, OPT, 1232-byte payload, DO flag, no options.
        wire.extend_from_slice(&[0, 0, 41, 0x04, 0xd0, 0, 0, 0x80, 0, 0, 0]);
    }

    fn forwarded_cache_generation(resolver: &SmartDnsResolver, query: &[u8]) -> u64 {
        match resolver.classify_full_tunnel_dns(query) {
            FullTunnelDnsDecision::ForwardViaWarp { cache_generation: Some(generation), .. } => generation,
            _ => panic!("expected cacheable forwarded DNS query"),
        }
    }

    #[test]
    fn clear_dns_wire_cache_clears_cache_and_pins_without_touching_split_ips() {
        let resolver = SmartDnsResolver::new(SmartDnsConfig::default());
        let ok_wire = make_dns_wire_reply(0, 120);
        resolver.store_cache("example.com", DNS_QTYPE_A, &ok_wire);
        resolver.pin_media_host_ipv4("rr1---sn-test.googlevideo.com", Ipv4Addr::new(142, 250, 1, 1));
        resolver.warp_split_ips.insert_batch(&[Ipv4Addr::new(104, 16, 1, 1)]);
        assert!(resolver.lookup_cache("example.com", DNS_QTYPE_A).is_some());
        assert!(resolver.warp_split_ips.contains(Ipv4Addr::new(104, 16, 1, 1)));

        resolver.clear_dns_wire_cache();
        assert!(resolver.lookup_cache("example.com", DNS_QTYPE_A).is_none());
        assert!(resolver.pinned_media.lock().is_empty());
        assert!(resolver.warp_split_ips.contains(Ipv4Addr::new(104, 16, 1, 1)));
    }

    #[test]
    fn late_local_dns_reply_cannot_restore_removed_bypass_route() {
        let host = "rr1---sn-test.googlevideo.com";
        let resolver = SmartDnsResolver::new(SmartDnsConfig {
            custom_bypass_domains: vec![host.to_owned()],
            ..SmartDnsConfig::default()
        });
        let query = build_dns_query(0x4567, host, DNS_QTYPE_A).unwrap();
        let parsed = parse_dns_query(&query).unwrap();
        let old_ip = Ipv4Addr::new(142, 250, 1, 1);
        let old_wire = synthesize_ipv4_a_reply(&query, &parsed, old_ip, 60);
        let (old_generation, mut updated_config) = resolver.wire_config_snapshot();
        updated_config.custom_bypass_domains.clear();
        resolver.update_config(updated_config);

        let old_route = WireReplyRoute {
            action: DnsRouteAction::StandardDoh,
            is_user_bypass: true,
            warp_split_enabled: false,
            cacheable_query: true,
        };
        assert!(resolver
            .publish_upstream_wire_reply(old_generation, &parsed, old_route, false, old_wire, Instant::now())
            .is_none());
        assert!(resolver.lookup_cache(host, DNS_QTYPE_A).is_none());
        assert!(!resolver.bypass_domain_ips.contains(old_ip));
        assert!(resolver.pinned_media.lock().is_empty());

        let (current_generation, _) = resolver.wire_config_snapshot();
        let current_route = WireReplyRoute {
            is_user_bypass: false,
            ..old_route
        };
        let current_ip = Ipv4Addr::new(142, 250, 1, 2);
        let current_wire = synthesize_ipv4_a_reply(&query, &parsed, current_ip, 60);
        assert!(resolver
            .publish_upstream_wire_reply(current_generation, &parsed, current_route, false, current_wire, Instant::now())
            .is_some());
        let (cached, _) = resolver.lookup_cache(host, DNS_QTYPE_A).unwrap();
        assert_eq!(extract_ipv4_answers(&cached), [current_ip]);
        assert_eq!(resolver.pinned_media.lock().get(host).unwrap().ipv4, current_ip);
        assert!(!resolver.bypass_domain_ips.contains(current_ip));
    }

    #[test]
    fn late_local_dns_reply_cannot_repopulate_wire_cache_after_reset() {
        let host = "example.com";
        let resolver = SmartDnsResolver::new(SmartDnsConfig::default());
        let query = build_dns_query(0x4567, host, DNS_QTYPE_A).unwrap();
        let parsed = parse_dns_query(&query).unwrap();
        let stale_ip = Ipv4Addr::new(192, 0, 2, 1);
        let stale_wire = synthesize_ipv4_a_reply(&query, &parsed, stale_ip, 60);
        let (stale_generation, _) = resolver.wire_config_snapshot();
        resolver.clear_dns_wire_cache();

        let route = WireReplyRoute {
            action: DnsRouteAction::WarpSplitDirectV4,
            is_user_bypass: false,
            warp_split_enabled: true,
            cacheable_query: true,
        };
        let (current_generation, _) = resolver.wire_config_snapshot();
        let current_ip = Ipv4Addr::new(192, 0, 2, 2);
        let current_wire = synthesize_ipv4_a_reply(&query, &parsed, current_ip, 60);
        assert!(resolver
            .publish_upstream_wire_reply(current_generation, &parsed, route, false, current_wire, Instant::now())
            .is_some());
        assert!(resolver
            .publish_upstream_wire_reply(stale_generation, &parsed, route, false, stale_wire, Instant::now())
            .is_none());
        let (cached, _) = resolver.lookup_cache(host, DNS_QTYPE_A).unwrap();
        assert_eq!(extract_ipv4_answers(&cached), [current_ip]);
        assert!(resolver.warp_split_ips.contains(current_ip));
        assert!(!resolver.warp_split_ips.contains(stale_ip));
    }

    #[test]
    fn store_cache_rejects_servfail_formerr_refused_and_caches_noerror() {
        let resolver = SmartDnsResolver::new(SmartDnsConfig::default());
        for bad_rcode in [1u8, 2u8, 5u8] {
            let wire = make_dns_wire_reply(bad_rcode, 60);
            resolver.store_cache("example.com", DNS_QTYPE_A, &wire);
            assert!(
                resolver.lookup_cache("example.com", DNS_QTYPE_A).is_none(),
                "rcode {bad_rcode} must not be cached"
            );
        }
        let ok_wire = make_dns_wire_reply(0, 60);
        resolver.store_cache("example.com", DNS_QTYPE_A, &ok_wire);
        assert!(resolver.lookup_cache("example.com", DNS_QTYPE_A).is_some());
    }

    #[test]
    fn local_and_warp_cache_reject_zero_ttl_and_age_short_replies() {
        let resolver = SmartDnsResolver::new(SmartDnsConfig::default());
        let query = build_dns_query(0x1234, "example.com", DNS_QTYPE_A).unwrap();
        let key = ("example.com".to_owned(), DNS_QTYPE_A);
        let generation = forwarded_cache_generation(&resolver, &query);
        let zero = make_dns_wire_reply(0, 0);
        resolver.store_cache(&key.0, key.1, &zero);
        resolver.record_full_tunnel_reply(&zero, generation);
        for cache in [&resolver.cache, &resolver.full_tunnel_cache] {
            assert!(cache.lock().is_empty());
        }

        let short = make_dns_wire_reply(0, 3);
        resolver.store_cache(&key.0, key.1, &short);
        resolver.record_full_tunnel_reply(&short, generation);
        for cache in [&resolver.cache, &resolver.full_tunnel_cache] {
            let guard = cache.lock();
            let entry = guard.get(&key).unwrap();
            assert_eq!(entry.ttls.lifetime_secs, 3);
            let wall_only = WireCacheTime {
                wall_ms: entry.stored_at.wall_ms + 1_500,
                ..entry.stored_at
            };
            let hit = entry.reply_at(wall_only).unwrap();
            let ttl_bytes = short.len() - 10..short.len() - 6;
            assert_eq!(&hit[ttl_bytes], &1u32.to_be_bytes());
            assert_eq!(extract_ipv4_answers(&hit), extract_ipv4_answers(&short));
            let expired = WireCacheTime {
                mono: entry.stored_at.mono + Duration::from_secs(3),
                ..entry.stored_at
            };
            assert!(entry.reply_at(expired).is_none());
        }
    }

    #[test]
    fn caches_negative_dns_only_with_bounded_soa_ttl() {
        let resolver = SmartDnsResolver::new(SmartDnsConfig::default());
        let query = build_dns_query(0x1234, "example.com", DNS_QTYPE_A).unwrap();
        let parsed = parse_dns_query(&query).unwrap();
        for mut negative in [
            synthesize_nodata_reply(&query, &parsed),
            synthesize_nxdomain_reply(&query, &parsed),
        ] {
            resolver.clear_dns_wire_cache();
            resolver.store_cache("example.com", DNS_QTYPE_A, &negative);
            assert!(resolver.lookup_cache("example.com", DNS_QTYPE_A).is_none());

            negative[9] = 1;
            negative.extend_from_slice(&[0xc0, 0x0c, 0, 6, 0, 1]);
            let soa_ttl_offset = negative.len();
            negative.extend_from_slice(&900u32.to_be_bytes());
            negative.extend_from_slice(&[0, 24, 0xc0, 0x0c, 0xc0, 0x0c]);
            negative.extend_from_slice(&[0; 16]);
            negative.extend_from_slice(&10u32.to_be_bytes());
            resolver.store_cache("example.com", DNS_QTYPE_A, &negative);

            let guard = resolver.cache.lock();
            let entry = guard.get(&("example.com".to_owned(), DNS_QTYPE_A)).unwrap();
            assert_eq!(entry.ttls.lifetime_secs, 10);
            let after_three_secs = WireCacheTime {
                mono: entry.stored_at.mono + Duration::from_secs(3),
                ..entry.stored_at
            };
            let cached = entry.reply_at(after_three_secs).unwrap();
            assert_eq!(&cached[soa_ttl_offset..soa_ttl_offset + 4], &7u32.to_be_bytes());
            assert_eq!(&cached[cached.len() - 4..], &10u32.to_be_bytes());
        }
    }

    #[test]
    fn edns_and_signed_dns_exchange_bypasses_whole_packet_cache() {
        let resolver = SmartDnsResolver::new(SmartDnsConfig::default());
        let query = build_dns_query(0x1234, "example.com", DNS_QTYPE_A).unwrap();
        let mut edns_query = query.clone();
        add_opt(&mut edns_query);
        assert!(!is_cacheable_dns_query(&edns_query, &parse_dns_query(&edns_query).unwrap()));
        assert!(matches!(
            resolver.classify_full_tunnel_dns(&edns_query),
            FullTunnelDnsDecision::ForwardViaWarp { cache_generation: None, .. }
        ));
        let mut special_flags_query = query.clone();
        for flags in [0x0000u16, 0x0110, 0x0120] {
            special_flags_query[2..4].copy_from_slice(&flags.to_be_bytes());
            assert!(matches!(
                resolver.classify_full_tunnel_dns(&special_flags_query),
                FullTunnelDnsDecision::ForwardViaWarp { cache_generation: None, .. }
            ));
        }

        let generation = forwarded_cache_generation(&resolver, &query);
        let plain_reply = make_dns_wire_reply(0, 600);
        let mut edns_reply = plain_reply.clone();
        add_opt(&mut edns_reply);
        assert_eq!(&edns_reply[edns_reply.len() - 6..edns_reply.len() - 2], &[0, 0, 0x80, 0]);
        let mut tsig_reply = plain_reply.clone();
        tsig_reply[11] = 1;
        tsig_reply.extend_from_slice(&[0, 0, 250, 0, 255, 0, 0, 0, 0, 0, 0]);
        for uncacheable in [edns_reply, tsig_reply] {
            resolver.store_cache("example.com", DNS_QTYPE_A, &uncacheable);
            resolver.record_full_tunnel_reply(&uncacheable, generation);
            assert!(resolver.cache.lock().is_empty());
            assert!(resolver.full_tunnel_cache.lock().is_empty());
        }
        resolver.record_full_tunnel_reply(&plain_reply, generation);
        assert!(matches!(
            resolver.classify_full_tunnel_dns(&edns_query),
            FullTunnelDnsDecision::ForwardViaWarp { cache_generation: None, .. }
        ));
        let guard = resolver.full_tunnel_cache.lock();
        let entry = guard.get(&("example.com".to_owned(), DNS_QTYPE_A)).unwrap();
        assert_eq!(entry.ttls.lifetime_secs, 300);
        let capped = entry.reply_at(entry.stored_at).unwrap();
        assert_eq!(&capped[capped.len() - 10..capped.len() - 6], &300u32.to_be_bytes());
    }

    #[test]
    fn split_host_and_port_handles_bracketed_ipv6() {
        assert_eq!(
            split_host_and_port("[2001:db8::1]:8443", 443),
            ("2001:db8::1".to_string(), 8443)
        );
        assert_eq!(
            split_host_and_port("[2001:db8::2]", 853),
            ("2001:db8::2".to_string(), 853)
        );
        assert_eq!(
            split_host_and_port("dns.example.org:8443", 443),
            ("dns.example.org".to_string(), 8443)
        );
    }

    #[test]
    fn warp_split_direct_v4_suppression_excludes_srv_and_txt() {
        let suppressed_qtypes = [DNS_QTYPE_AAAA, DNS_QTYPE_SVCB, DNS_QTYPE_HTTPS];
        assert!(suppressed_qtypes.contains(&28));
        assert!(suppressed_qtypes.contains(&64));
        assert!(suppressed_qtypes.contains(&65));
        assert!(!suppressed_qtypes.contains(&16)); // TXT
        assert!(!suppressed_qtypes.contains(&33)); // SRV
    }

    #[test]
    fn webshift_is_primary_for_ai_and_game_dns_merges_nullsproxy_candidates() {
        assert_eq!(WEBSHIFT_DOT[0].host, "d.webshiftvpn.ru");
        assert_eq!(WEBSHIFT_DOT[0].ip, Ipv4Addr::new(31, 31, 207, 68));
        assert_eq!(WEBSHIFT_DOT[0].port, 853);

        let dead_ip = Ipv4Addr::new(141, 95, 97, 120);
        assert!(!NULLSPROXY_FALLBACK_IPS.contains(&dead_ip));

        let dup = NULLSPROXY_FALLBACK_IPS[1];
        let custom = Ipv4Addr::new(198, 51, 100, 10);
        let merged = select_game_dns_candidates(&[custom, dup, custom], NULLSPROXY_FALLBACK_IPS, 4);
        assert_eq!(
            merged,
            vec![
                custom,
                dup,
                NULLSPROXY_FALLBACK_IPS[0],
                NULLSPROXY_FALLBACK_IPS[2],
            ]
        );

        let capped = select_game_dns_candidates(&[], NULLSPROXY_FALLBACK_IPS, 2);
        assert_eq!(
            capped,
            vec![NULLSPROXY_FALLBACK_IPS[0], NULLSPROXY_FALLBACK_IPS[1]]
        );

        assert_eq!(MAGICDNS_DOT[0].host, "dns.magicdns.ru");
        assert_eq!(BEZMEZHAU_DOT[0].host, "dns.bezmezhau.com");
        assert!(AI_BACKUP_DOH.iter().any(|e| e.host == "dns.wlrus.cfd"));
        assert!(AI_BACKUP_DOH.iter().any(|e| e.host == "dns.zapret.moe"));
        assert!(YOUTUBE_CLEAN_EU_DOH.iter().any(|e| e.host == "dns.zapret.moe"));
        assert!(YOUTUBE_CLEAN_EU_DOH.iter().any(|e| e.host == "dns.magicdns.ru"));
        assert!(!YOUTUBE_CLEAN_EU_DOH.iter().any(|e| e.host == "dns.wlrus.cfd"));
        assert!(!YOUTUBE_CLEAN_EU_DOH.iter().any(|e| e.host == "d.webshiftvpn.ru"));
    }

    #[test]
    fn late_ai_probe_cannot_restore_health_or_remove_a_new_route_after_clear() {
        let resolver = SmartDnsResolver::new(SmartDnsConfig::default());
        let ip = Ipv4Addr::new(198, 51, 100, 8);
        let (stale, _) = resolver.wire_config_snapshot();
        resolver.clear_cache();
        assert!(!resolver.store_ai_proxy_health(stale, ip, true));
        assert!(resolver.ai_proxy_health.lock().is_empty());

        let (current, _) = resolver.wire_config_snapshot();
        resolver.ai_proxy_ips.insert_batch(&[ip]);
        assert!(resolver.store_ai_proxy_health(current, ip, true));
        assert!(!resolver.store_ai_proxy_health(stale, ip, false));
        assert!(resolver.ai_proxy_ips.contains(ip));
        assert!(resolver.ai_proxy_health.lock()[&ip].0);
        assert!(!resolver.store_ai_proxy_health(current, ip, false));
        assert!(resolver.is_ai_proxy_marked_dead(ip));
        assert!(!resolver.ai_proxy_ips.contains(ip));
        assert!(!resolver.store_ai_proxy_health(stale, ip, true));
        assert!(resolver.is_ai_proxy_marked_dead(ip));
    }

    #[test]
    fn late_upstream_results_cannot_set_or_clear_new_penalties() {
        let resolver = SmartDnsResolver::new(SmartDnsConfig::default());
        let addr = SocketAddr::from(([198, 51, 100, 7], 853));
        let (stale, _) = resolver.wire_config_snapshot();
        resolver.penalize_upstream(stale, addr);
        assert!(resolver.is_upstream_penalized(addr));
        resolver.clear_cache();
        resolver.penalize_upstream(stale, addr);
        assert!(!resolver.is_upstream_penalized(addr));

        let (current, _) = resolver.wire_config_snapshot();
        resolver.penalize_upstream(current, addr);
        resolver.clear_upstream_penalty(stale, addr);
        assert!(resolver.is_upstream_penalized(addr));
        resolver.clear_upstream_penalty(current, addr);
        assert!(!resolver.is_upstream_penalized(addr));
    }

    #[test]
    fn youtube_auto_diversifies_first_wave_without_expanding_the_pool() {
        let auto = DohRace::YoutubeAuto;
        let mut active = YOUTUBE_CLEAN_EU_DOH.to_vec();
        let original: Vec<_> = active.iter().map(|e| e.ip).collect();
        let recent = SocketAddr::new(original[2].into(), 443);
        assert_eq!(auto.plan(&mut active, Some(recent)), 5);
        assert_eq!(active[0].ip, original[2]);
        assert_ne!(active[0].host, active[1].host);
        assert_ne!(active[0].host, active[2].host);
        assert_ne!(active[1].host, active[2].host);
        assert!(original[..5].iter().all(|ip| active.iter().any(|e| e.ip == *ip)));
        assert_eq!(auto.launch_ms(0, 0), 0);
        assert!(auto.launch_ms(2, 1) < auto.launch_ms(3, 1));
        assert!(auto.launch_ms(3, 1) < auto.launch_ms(4, 1));
        assert!(auto.launch_ms(4, 1) < PER_UPSTREAM_DEADLINE_MS);
        assert_eq!(auto.launch_ms(3, 0), 0);
        assert_eq!(auto.launch_ms(4, 0), 0);
        assert_eq!(DohRace::Standard.launch_ms(2, 0), 2 * DOH_RACE_STAGGER_MS);

        // A penalized resolver must not reappear via the preference.
        active.retain(|e| e.ip != original[2]);
        assert_eq!(auto.plan(&mut active, Some(recent)), 4);
        assert!(!active.iter().any(|e| e.ip == original[2]));

        let mut standard = YOUTUBE_CLEAN_EU_DOH.to_vec();
        assert_eq!(DohRace::Standard.plan(&mut standard, Some(recent)), 3);
        assert_eq!(standard.iter().map(|e| e.ip).collect::<Vec<_>>(), original);
    }

    #[test]
    fn youtube_doh_preference_expires_and_old_network_cannot_replace_it() {
        let resolver = SmartDnsResolver::new(SmartDnsConfig::default());
        let (old, _) = resolver.wire_config_snapshot();
        let a = SocketAddr::new(YOUTUBE_CLEAN_EU_DOH[1].ip.into(), 443);
        let b = SocketAddr::new(YOUTUBE_CLEAN_EU_DOH[3].ip.into(), 443);
        resolver.remember_youtube_doh(old, a);
        assert_eq!(resolver.recent_youtube_doh(old), Some(a));
        resolver.clear_dns_wire_cache();
        let (new, _) = resolver.wire_config_snapshot();
        assert_eq!(resolver.recent_youtube_doh(new), None);
        resolver.remember_youtube_doh(new, b);
        resolver.remember_youtube_doh(old, a);
        assert_eq!(resolver.recent_youtube_doh(new), Some(b));
        *resolver.youtube_doh_winner.lock() = Some((new, b, Instant::now()));
        assert_eq!(resolver.recent_youtube_doh(new), None);
        resolver.remember_youtube_doh(new, b);
        resolver.clear_cache();
        assert_eq!(resolver.recent_youtube_doh(new), None);
    }

    #[test]
    fn video_reset_only_rotates_an_existing_matching_live_pin() {
        let resolver = SmartDnsResolver::new(SmartDnsConfig::default());
        let host = "rr1---sn-test.googlevideo.com";
        let a = Ipv4Addr::new(173, 194, 73, 91);
        let b = Ipv4Addr::new(173, 194, 73, 92);
        let q = build_dns_query(11, host, DNS_QTYPE_A).unwrap();
        let parsed = parse_dns_query(&q).unwrap();
        let mut wire = synthesize_ipv4_a_reply(&q, &parsed, a, 60);
        let previous_flow = Instant::now() - Duration::from_secs(1);
        resolver.pin_media_host_ipv4(host, a);
        resolver.store_cache(host, DNS_QTYPE_A, &wire);
        let expires = resolver.pinned_media.lock()[host].expires_mono;
        assert!(!resolver.rotate_video_pin_after_reset(host, a, Instant::now(), |ip| ip != b));
        let c = Ipv4Addr::new(173, 194, 73, 93);
        wire[7] = 3;
        wire.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
        wire.extend_from_slice(&b.octets());
        wire.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
        wire.extend_from_slice(&c.octets());
        resolver.store_cache(host, DNS_QTYPE_A, &wire);
        assert!(!resolver.rotate_video_pin_after_reset(host, a, previous_flow, |ip| ip != b));
        let flow = Instant::now();
        assert!(!resolver.rotate_video_pin_after_reset(host, a, flow, |_| false));
        assert!(!resolver.rotate_video_pin_after_reset(host, b, flow, |ip| ip != b));
        assert!(resolver.rotate_video_pin_after_reset(host, a, flow, |ip| ip != b));
        assert_eq!(resolver.pinned_media.lock()[host].expires_mono, expires);
        resolver.apply_media_pinning_in_place(host, &mut wire);
        assert_eq!(extract_ipv4_answers(&wire), [c, b, a]);
        assert!(!resolver.rotate_video_pin_after_reset(host, a, flow, |ip| ip != b));
        resolver.clear_cache();
        assert!(!resolver.rotate_video_pin_after_reset(host, b, flow, |ip| ip != b));
    }

    #[test]
    fn diverse_answers_are_discarded_after_handover() {
        let resolver = SmartDnsResolver::new(SmartDnsConfig::default());
        let (previous, _) = resolver.wire_config_snapshot();
        let base = Ipv4Addr::new(142, 251, 145, 6);
        let extra = Ipv4Addr::new(173, 194, 73, 91);
        resolver.clear_dns_wire_cache();
        assert!(resolver.finish_diverse_ipv4_addrs(previous, vec![base]).is_empty());
        assert!(resolver.finish_diverse_ipv4_addrs(previous, vec![base, extra]).is_empty());
        let (current, _) = resolver.wire_config_snapshot();
        assert_eq!(resolver.finish_diverse_ipv4_addrs(current, vec![base, extra]), vec![extra, base]);
    }

    #[tokio::test]
    async fn dropping_doh_race_closes_pending_tls_connection() {
        let resolver = SmartDnsResolver::new(SmartDnsConfig::default());
        let (generation, _) = resolver.wire_config_snapshot();
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let endpoint = DohEndpoint {
            host: "localhost",
            path: "/dns-query",
            ip: Ipv4Addr::LOCALHOST,
            port: listener.local_addr().unwrap().port(),
        };
        let query = build_dns_query(42, "www.youtube.com", DNS_QTYPE_A).unwrap();
        // Drop the parent future while a real loopback TLS handshake is waiting for its reply.
        let mut peer = tokio::select! {
            result = resolver.race_doh_endpoints(generation, &query, vec![endpoint; 2], false) => {
                panic!("unexpected local DoH result: {result:?}");
            }
            socket = async {
                let (mut socket, _) = listener.accept().await.unwrap();
                socket.read_u8().await.unwrap();
                socket
            } => socket,
            _ = tokio::time::sleep(Duration::from_secs(3)) => panic!("missing local TLS connection"),
        };
        let closed = tokio::time::timeout(
            Duration::from_millis(PER_UPSTREAM_DEADLINE_MS / 2),
            peer.read_to_end(&mut Vec::new()),
        ).await.expect("a detached DoH exchange survived cancellation");
        if let Err(err) = closed {
            assert!(matches!(err.kind(), io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted));
        }
        assert!(!resolver.is_upstream_penalized(listener.local_addr().unwrap()));
    }

    #[test]
    fn handover_invalidates_inflight_health_updates_without_removing_live_routes() {
        let resolver = SmartDnsResolver::new(SmartDnsConfig::default());
        let ip = Ipv4Addr::new(198, 51, 100, 9);
        let addr = SocketAddr::from((ip, 443));
        resolver.ai_proxy_ips.insert_batch(&[ip]);
        let (previous, _) = resolver.wire_config_snapshot();
        resolver.clear_dns_wire_cache();
        resolver.penalize_upstream(previous, addr);
        assert!(!resolver.store_ai_proxy_health(previous, ip, false));
        assert!(!resolver.is_upstream_penalized(addr));
        assert!(!resolver.is_ai_proxy_marked_dead(ip));
        assert!(resolver.ai_proxy_ips.contains(ip));
    }

    #[test]
    fn host_bootstrap_ttl_bounds_a_and_cname_without_dropping_live_answers() {
        let resolver = SmartDnsResolver::new(SmartDnsConfig::default());
        let (generation, _) = resolver.wire_config_snapshot();
        let host = "example.com";
        let ip = Ipv4Addr::new(93, 184, 216, 34);
        for (a_ttl, alias_ttl, expected_secs) in [
            (0, None, 0u64),
            (2, None, 2),
            (900, None, 600),
            (90, Some(0u32), 0),
            (90, Some(3), 3),
            (2, Some(90), 2),
        ] {
            let mut wire = make_dns_wire_reply(0, a_ttl);
            if let Some(ttl) = alias_ttl {
                let mut a = wire.split_off(wire.len() - 16);
                wire[7] = 2;
                wire.extend_from_slice(&[0xc0, 12, 0, 5, 0, 1]); // example.com IN CNAME
                wire.extend_from_slice(&ttl.to_be_bytes());
                wire.extend_from_slice(&[0, 5]);
                a[1] = wire.len() as u8; // A owner points to ns.example.com
                wire.extend_from_slice(&[2, b'n', b's', 0xc0, 12]);
                wire.extend_from_slice(&a);
            }
            assert_eq!(
                resolver.accept_host_bootstrap(generation, host.to_owned(), &wire),
                [ip]
            );
            if expected_secs == 0 {
                assert!(resolver.host_bootstrap_cache.lock().is_empty());
                continue;
            }
            let start = resolver.host_bootstrap_cache.lock()[host].stored_at;
            let expiry = start.wall_ms + expected_secs * 1_000;
            // Exercise wall-only expiry during deep sleep and monotonic expiry after a clock rollback.
            let before = WireCacheTime {
                wall_ms: expiry - 1,
                ..start
            };
            let expired = if alias_ttl.is_some() {
                WireCacheTime {
                    wall_ms: expiry,
                    ..start
                }
            } else {
                WireCacheTime {
                    mono: start.mono + Duration::from_secs(expected_secs),
                    ..start
                }
            };
            assert_eq!(
                resolver.cached_host_bootstrap_at(host, before),
                Some(vec![ip])
            );
            assert!(resolver.cached_host_bootstrap_at(host, expired).is_none());
            assert!(resolver.host_bootstrap_cache.lock().is_empty());
        }
    }

    #[test]
    fn late_bootstrap_cannot_refill_or_replace_cache_after_reset() {
        let resolver = SmartDnsResolver::new(SmartDnsConfig::default());
        let host = "resolver.example";
        let query = build_dns_query(0x4149, host, DNS_QTYPE_A).unwrap();
        let parsed = parse_dns_query(&query).unwrap();
        let new_ip = Ipv4Addr::new(198, 51, 100, 2);
        let old = synthesize_ipv4_a_reply(&query, &parsed, Ipv4Addr::new(198, 51, 100, 1), 60);
        let new = synthesize_ipv4_a_reply(&query, &parsed, new_ip, 60);
        let (stale, _) = resolver.wire_config_snapshot();
        resolver.clear_cache();
        resolver.accept_host_bootstrap(stale, host.to_owned(), &old);
        assert!(resolver.host_bootstrap_cache.lock().is_empty());
        let (current, _) = resolver.wire_config_snapshot();
        resolver.accept_host_bootstrap(current, host.to_owned(), &new);
        resolver.accept_host_bootstrap(stale, host.to_owned(), &old);
        assert_eq!(resolver.host_bootstrap_cache.lock()[host].ips, [new_ip]);

        resolver.clear_dns_wire_cache();
        resolver.accept_host_bootstrap(current, host.to_owned(), &old);
        assert_eq!(resolver.host_bootstrap_cache.lock()[host].ips, [new_ip]);
    }

    #[test]
    fn host_bootstrap_cache_hits_and_clears_on_clear_cache() {
        let resolver = SmartDnsResolver::new(SmartDnsConfig::default());
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let ip = Ipv4Addr::new(198, 51, 100, 42);
        let (generation, _) = resolver.wire_config_snapshot();
        let host = "dns.nullsproxy.com";
        let query = build_dns_query(0x4149, host, DNS_QTYPE_A).unwrap();
        let wire = synthesize_ipv4_a_reply(&query, &parse_dns_query(&query).unwrap(), ip, 600);
        resolver.accept_host_bootstrap(generation, host.to_owned(), &wire);
        let cached = rt.block_on(resolver.resolve_host_bootstrap_v4(
            generation,
            "DNS.NullsProxy.com",
            &[],
            false,
        ));
        assert_eq!(cached, vec![ip]);

        resolver.clear_cache();
        assert!(resolver.host_bootstrap_cache.lock().is_empty());
    }

    #[test]
    fn custom_bypass_domains_skip_ai_game_and_warp_split_and_resolve_locally_in_full_tunnel() {
        let mut cfg = SmartDnsConfig::default();
        cfg.custom_bypass_domains = vec!["gosuslugi.ru".to_owned(), "gemini.google.com".to_owned()];
        cfg.warp_split_enabled = true;
        let resolver = SmartDnsResolver::new(cfg);

        assert!(resolver.is_custom_bypass_domain("www.gosuslugi.ru"));
        assert!(resolver.is_custom_bypass_domain("GEMINI.GOOGLE.COM."));
        assert!(!resolver.is_custom_bypass_domain("example.com"));

        let q_bypass = crate::codec::build_dns_query(0x1234, "lk.gosuslugi.ru", DNS_QTYPE_A).unwrap();
        assert!(matches!(
            resolver.classify_full_tunnel_dns(&q_bypass),
            FullTunnelDnsDecision::ResolveLocally
        ));

        let q_regular = crate::codec::build_dns_query(0x1235, "example.com", DNS_QTYPE_A).unwrap();
        assert!(matches!(
            resolver.classify_full_tunnel_dns(&q_regular),
            FullTunnelDnsDecision::ForwardViaWarp { .. }
        ));

        let parsed = parse_dns_query(&q_bypass).unwrap();
        let ip = Ipv4Addr::new(109, 207, 1, 1);
        let reply = synthesize_ipv4_a_reply(&q_bypass, &parsed, ip, 120);
        resolver.store_cache(&parsed.qname, parsed.qtype, &reply);

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let resolved = rt.block_on(resolver.resolve_wire_query(&q_bypass));
        assert!(resolved.is_some());
        assert!(resolver.bypass_domain_ips.contains(ip));
        assert!(!resolver.warp_split_ips.contains(ip));

        let mut next_cfg = resolver.config.read().clone();
        next_cfg.custom_bypass_domains = vec!["sberbank.ru".to_owned()];
        resolver.update_config(next_cfg);
        assert!(!resolver.bypass_domain_ips.contains(ip));
    }

    #[test]
    fn warp_split_learning_rejects_late_handshakes_after_clear_and_policy_changes() {
        let mut cfg = SmartDnsConfig {
            warp_split_enabled: true,
            custom_warp_split_domains: vec!["relay.example".into()],
            ..SmartDnsConfig::default()
        };
        let resolver = SmartDnsResolver::new(cfg.clone());
        let host = "cdn.relay.example";
        let ip = Ipv4Addr::new(198, 51, 100, 8);
        let before_clear = resolver.warp_split_generation(host).unwrap();
        resolver.clear_cache();
        assert!(!resolver.learn_warp_split_ip(host, ip, before_clear));
        assert!(!resolver.warp_split_ips.contains(ip));

        let current = resolver.warp_split_generation(host).unwrap();
        assert!(resolver.learn_warp_split_ip(host, ip, current));
        assert!(resolver.warp_split_ips.contains(ip));
        cfg.custom_warp_split_domains.clear();
        resolver.update_config(cfg.clone());
        assert_eq!(resolver.warp_split_generation(host), None);
        assert!(!resolver.warp_split_ips.contains(ip));
        // Even a later re-addition must not validate the old connection.
        cfg.custom_warp_split_domains.push("relay.example".into());
        resolver.update_config(cfg);
        assert!(resolver.warp_split_generation(host).is_some());
        assert!(!resolver.learn_warp_split_ip(host, ip, current));
        assert!(!resolver.warp_split_ips.contains(ip));
    }

    #[test]
    fn warp_split_learning_rechecks_new_https_after_adding_an_exception() {
        let mut cfg = SmartDnsConfig { warp_split_enabled: true, ..SmartDnsConfig::default() };
        let resolver = SmartDnsResolver::new(cfg.clone());
        let ip = Ipv4Addr::new(198, 51, 100, 8);
        let generation = resolver.warp_split_generation("discord.com").unwrap();
        assert!(resolver.learn_warp_split_ip("discord.com", ip, generation));
        assert!(resolver.warp_split_ips.contains_for_flow(ip, true));
        cfg.custom_bypass_domains.push("discord.com".into());
        resolver.update_config(cfg.clone());
        assert!(!resolver.warp_split_ips.contains_for_flow(ip, true));
        assert!(resolver.warp_split_ips.contains_for_flow(ip, false));
        assert_eq!(resolver.warp_split_generation("discord.com"), None);
        cfg.custom_bypass_domains.clear();
        resolver.update_config(cfg);
        let generation = resolver.warp_split_generation("discord.com").unwrap();
        assert!(resolver.learn_warp_split_ip("discord.com", ip, generation));
        assert!(resolver.warp_split_ips.contains_for_flow(ip, true));
    }

    #[test]
    fn warp_split_learning_respects_bypass_and_rechecks_host_before_publication() {
        let mut cfg = SmartDnsConfig {
            warp_split_enabled: true,
            ..SmartDnsConfig::default()
        };
        let resolver = SmartDnsResolver::new(cfg.clone());
        let ip = Ipv4Addr::new(198, 51, 100, 9);
        let host = "cdn.discord.com";
        let old = resolver.warp_split_generation(host).unwrap();
        cfg.custom_bypass_domains.push("discord.com".into());
        resolver.update_config(cfg);
        assert_eq!(resolver.warp_split_generation(host), None);
        assert!(!resolver.learn_warp_split_ip(host, ip, old));
        let current = resolver.warp_split_generation("SIGNAL.ORG.").unwrap();
        assert!(!resolver.learn_warp_split_ip(host, ip, current));
        assert!(!resolver.learn_warp_split_ip("signal.org", Ipv4Addr::LOCALHOST, current));
        resolver.bypass_domain_ips.insert_batch(&[ip]);
        assert!(!resolver.learn_warp_split_ip("signal.org", ip, current));
        assert!(!resolver.warp_split_ips.contains(ip));
        assert!(resolver.bypass_domain_ips.contains(ip));
    }

    #[test]
    fn custom_warp_split_domains_override_ru_direct_guard_and_clear_on_update() {
        let mut cfg = SmartDnsConfig::default();
        cfg.warp_split_enabled = true;
        cfg.custom_warp_split_domains = vec!["4pda.to".to_owned(), "custom.ru".to_owned()];
        let resolver = SmartDnsResolver::new(cfg);

        assert!(resolver.is_custom_warp_split_domain("4PDA.TO."));
        assert!(resolver.is_custom_warp_split_domain("sub.custom.ru"));
        assert!(!resolver.is_custom_warp_split_domain("example.com"));

        let q_ru = crate::codec::build_dns_query(0x2222, "sub.custom.ru", DNS_QTYPE_A).unwrap();
        let parsed = parse_dns_query(&q_ru).unwrap();
        let ip = Ipv4Addr::new(198, 51, 100, 77);
        let reply = synthesize_ipv4_a_reply(&q_ru, &parsed, ip, 120);
        resolver.store_cache(&parsed.qname, parsed.qtype, &reply);

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let resolved = rt.block_on(resolver.resolve_wire_query(&q_ru));
        assert!(resolved.is_some());
        assert!(resolver.warp_split_ips.contains(ip));

        // Changing custom_warp_split_domains clears stale WARP split IPs immediately
        let mut next_cfg = resolver.config.read().clone();
        next_cfg.custom_warp_split_domains = vec!["4pda.to".to_owned()];
        resolver.update_config(next_cfg);
        assert!(!resolver.warp_split_ips.contains(ip));
    }

    #[test]
    fn full_tunnel_dns_cache_is_isolated_from_local_cache_and_patches_tx_id() {
        let resolver = SmartDnsResolver::new(SmartDnsConfig::default());
        let q1 = crate::codec::build_dns_query(0x1111, "www.youtube.com", DNS_QTYPE_A).unwrap();
        let parsed = parse_dns_query(&q1).unwrap();
        let ip_local = Ipv4Addr::new(198, 51, 100, 10);
        let local_reply = synthesize_ipv4_a_reply(&q1, &parsed, ip_local, 120);
        resolver.store_cache(&parsed.qname, parsed.qtype, &local_reply);

        // Local cache must never satisfy FullTunnel queries.
        assert!(matches!(
            resolver.classify_full_tunnel_dns(&q1),
            FullTunnelDnsDecision::ForwardViaWarp { .. }
        ));

        let ip_warp = Ipv4Addr::new(142, 251, 157, 4);
        let warp_reply = synthesize_ipv4_a_reply(&q1, &parsed, ip_warp, 120);
        let mut truncated = warp_reply.clone();
        truncated[2] |= 0x02;
        let generation = forwarded_cache_generation(&resolver, &q1);
        resolver.record_full_tunnel_reply(&truncated, generation);
        assert!(matches!(
            resolver.classify_full_tunnel_dns(&q1),
            FullTunnelDnsDecision::ForwardViaWarp { .. }
        ));
        resolver.record_full_tunnel_reply(&warp_reply, generation);

        let q2 = crate::codec::build_dns_query(0xABCD, "www.youtube.com", DNS_QTYPE_A).unwrap();
        match resolver.classify_full_tunnel_dns(&q2) {
            FullTunnelDnsDecision::Synthesize(hit) => {
                assert_eq!(&hit[0..2], &[0xAB, 0xCD]);
                assert_eq!(extract_ipv4_answers(&hit), vec![ip_warp]);
            }
            _ => panic!("expected FullTunnelDnsDecision::Synthesize cache hit"),
        }
        assert_eq!(resolver.telemetry.cache_hits.load(Ordering::Relaxed), 1);

        resolver.clear_dns_wire_cache();
        resolver.record_full_tunnel_reply(&warp_reply, generation);
        assert!(matches!(
            resolver.classify_full_tunnel_dns(&q2),
            FullTunnelDnsDecision::ForwardViaWarp { .. }
        ));
        let current_generation = forwarded_cache_generation(&resolver, &q2);
        assert_ne!(generation, current_generation);
        resolver.record_full_tunnel_reply(&warp_reply, current_generation);
        assert!(matches!(
            resolver.classify_full_tunnel_dns(&q2),
            FullTunnelDnsDecision::Synthesize(_)
        ));

        // A manual reset also forgets the previous generation's health and routes.
        resolver.mark_media_ip_degraded(ip_warp);
        resolver.warp_split_ips.insert_batch(&[ip_warp]);
        resolver.clear_cache();
        resolver.record_full_tunnel_reply(&warp_reply, current_generation);
        assert!(!resolver.is_media_ip_degraded(ip_warp));
        assert!(!resolver.warp_split_ips.contains(ip_warp));
        assert_ne!(forwarded_cache_generation(&resolver, &q2), current_generation);
    }

    #[test]
    fn ru_gfe_range_degradation_and_warp_split_precedence_work_cleanly() {
        let mut cfg = SmartDnsConfig::default();
        cfg.warp_split_enabled = true;
        cfg.ai_split_enabled = true;
        cfg.game_dns_enabled = true;
        cfg.custom_bypass_domains = vec!["direct.facebook.com".to_owned()];
        cfg.custom_warp_split_domains = vec!["custom-warp.example".to_owned()];
        let resolver = SmartDnsResolver::new(cfg);

        assert!(resolver.should_route_host_via_warp_split("z-m-gateway.facebook.com"));
        assert!(resolver.should_route_host_via_warp_split("discord.com"));
        assert!(resolver.should_route_host_via_warp_split("custom-warp.example"));
        assert!(!resolver.should_route_host_via_warp_split("direct.facebook.com"));
        assert!(!resolver.should_route_host_via_warp_split("vk.com"));
        assert!(!resolver.should_route_host_via_warp_split("chatgpt.com"));
        assert!(!resolver.should_route_host_via_warp_split("game.clashroyaleapp.com"));

        // RU GFE range check covers 142.251.140..=159.x and 172.217.112..=119.x
        let ru_145 = Ipv4Addr::new(142, 251, 145, 6);
        let ru_117 = Ipv4Addr::new(172, 217, 117, 4);
        let clean_eu = Ipv4Addr::new(173, 194, 73, 91);
        assert!(crate::is_ru_throttled_google_gfe_ipv4(ru_145));
        assert!(crate::is_ru_throttled_google_gfe_ipv4(ru_117));
        assert!(!crate::is_ru_throttled_google_gfe_ipv4(clean_eu));
        for &ip in crate::CLEAN_EU_GOOGLE_GFE_FALLBACK_V4 {
            assert!(crate::is_google_owned_ipv4(ip), "fallback {ip} must be Google-owned");
            assert!(!crate::is_ru_throttled_google_gfe_ipv4(ip), "fallback {ip} must not be RU GFE");
        }

        assert!(!resolver.is_google_gfe_ip_effectively_degraded(ru_145));
        resolver.mark_ru_gfe_range_degraded();
        assert!(resolver.is_google_gfe_ip_effectively_degraded(ru_145));
        assert!(resolver.is_google_gfe_ip_effectively_degraded(ru_117));
        assert!(!resolver.is_google_gfe_ip_effectively_degraded(clean_eu));

        let ordered = resolver.order_google_ips_by_health(vec![ru_145, ru_117, clean_eu]);
        assert_eq!(ordered, vec![clean_eu, ru_145, ru_117]);

        resolver.clear_cache();
        assert!(!resolver.is_ru_gfe_range_degraded());
        assert!(!resolver.is_google_gfe_ip_effectively_degraded(ru_117));
    }
}
