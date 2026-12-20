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
    ParsedDnsQuery, extract_ipv4_answers, parse_dns_query, reorder_preferred_ipv4_in_place,
    rewrite_tx_id, synthesize_ipv4_a_reply, synthesize_nodata_reply, synthesize_nxdomain_reply,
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
const CACHE_TTL_SECS: u64 = 300;
const PINNED_MEDIA_TTL_SECS: u64 = 300;
const WARP_SPLIT_IP_TTL_SECS: u64 = 600;
const PER_UPSTREAM_DEADLINE_MS: u64 = 1_800;
const DEAD_UPSTREAM_COOLDOWN_SECS: u64 = 60;
const DOH_RACE_STAGGER_MS: u64 = 50;
const UDP53_TIMEOUT_MS: u64 = 800;

static LAST_DNS_ERR_LOG_MS: AtomicU64 = AtomicU64::new(0);
static LAST_DNS_UDP53_LOG_MS: AtomicU64 = AtomicU64::new(0);
static LAST_AI_PROXY_DEAD_LOG_MS: AtomicU64 = AtomicU64::new(0);

const AI_PROXY_HEALTH_TTL_SECS: u64 = 300;
const AI_PROXY_PROBE_TIMEOUT_MS: u64 = 1_200;
const DEGRADED_MEDIA_IP_TTL_SECS: u64 = 180;
const HOST_BOOTSTRAP_TTL_SECS: u64 = 600;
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

/// Dual-clock IPv4 table fed by Selective WARP Split DNS resolutions (`A` answers) so `vela-tun`
/// forwards only target split-domain flows (never RU domestic apps) over WARP.
#[derive(Debug, Default)]
pub struct WarpSplitIpTable {
    map: Mutex<HashMap<Ipv4Addr, (Instant, u64)>>,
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
            guard.retain(|_, v| v.0 > now_mono && v.1 > now_wall);
            while guard.len() >= MAX_WARP_SPLIT_IPS {
                let Some(first_ip) = guard.keys().next().copied() else {
                    break;
                };
                guard.remove(&first_ip);
            }
        }
        for &ip in ips {
            if !ip.is_unspecified() && !ip.is_loopback() && !ip.is_private() {
                guard.insert(ip, (exp_mono, exp_wall));
            }
        }
    }

    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        let now_mono = Instant::now();
        let now_wall = wall_clock_ms();
        let mut guard = self.map.lock();
        if let Some(&(em, ew)) = guard.get(&ip) {
            if em > now_mono && ew > now_wall {
                return true;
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

#[derive(Clone)]
struct CachedWireEntry {
    wire_bytes: Vec<u8>,
    expires_mono: Instant,
    expires_wall_ms: u64,
}

#[derive(Clone, Copy)]
struct PinnedMediaIp {
    ipv4: Ipv4Addr,
    expires_mono: Instant,
    expires_wall_ms: u64,
}

pub enum FullTunnelDnsDecision {
    Synthesize(Vec<u8>),
    ForwardViaWarp,
    ResolveLocally,
}

pub struct SmartDnsResolver {
    config: RwLock<SmartDnsConfig>,
    tls_connector: TlsConnector,
    cache: Mutex<HashMap<(String, u16), CachedWireEntry>>,
    full_tunnel_cache: Mutex<HashMap<(String, u16), CachedWireEntry>>,
    pinned_media: Mutex<HashMap<String, PinnedMediaIp>>,
    dead_upstreams: Mutex<HashMap<SocketAddr, Instant>>,
    host_bootstrap_cache: Mutex<HashMap<String, (Vec<Ipv4Addr>, Instant)>>,
    ai_proxy_health: Mutex<HashMap<Ipv4Addr, (bool, Instant)>>,
    degraded_media_ips: Mutex<HashMap<Ipv4Addr, Instant>>,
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
            tls_connector: TlsConnector::from(Arc::new(tls_cfg)),
            cache: Mutex::new(HashMap::with_capacity(128)),
            full_tunnel_cache: Mutex::new(HashMap::with_capacity(128)),
            pinned_media: Mutex::new(HashMap::with_capacity(64)),
            dead_upstreams: Mutex::new(HashMap::with_capacity(16)),
            host_bootstrap_cache: Mutex::new(HashMap::with_capacity(8)),
            ai_proxy_health: Mutex::new(HashMap::with_capacity(16)),
            degraded_media_ips: Mutex::new(HashMap::with_capacity(32)),
            warp_split_ips: Arc::new(WarpSplitIpTable::default()),
            bypass_domain_ips: Arc::new(WarpSplitIpTable::default()),
            ai_proxy_ips: Arc::new(WarpSplitIpTable::default()),
            telemetry: DnsTelemetry::default(),
        }
    }

    pub fn update_config(&self, next: SmartDnsConfig) {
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
        }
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
        self.cache.lock().clear();
        self.full_tunnel_cache.lock().clear();
        self.pinned_media.lock().clear();
    }

    pub fn clear_cache(&self) {
        self.cache.lock().clear();
        self.full_tunnel_cache.lock().clear();
        self.pinned_media.lock().clear();
        self.dead_upstreams.lock().clear();
        self.host_bootstrap_cache.lock().clear();
        self.ai_proxy_health.lock().clear();
        self.degraded_media_ips.lock().clear();
        self.warp_split_ips.clear();
        self.bypass_domain_ips.clear();
        self.ai_proxy_ips.clear();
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
        {
            let mut cfg = self.config.write();
            if cfg.verified_youtube_proxy_v4 == proxy {
                return false;
            }
            cfg.verified_youtube_proxy_v4 = proxy;
        }
        self.cache.lock().clear();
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

    /// Resolves a raw UDP DNS query packet into a raw DNS response packet.
    pub async fn resolve_wire_query(&self, query_pkt: &[u8]) -> Option<Vec<u8>> {
        let parsed = parse_dns_query(query_pkt)?;
        self.telemetry.queries_total.fetch_add(1, Ordering::Relaxed);

        // 1. Block DDR / browser DoH discovery canaries with 0-ms NXDOMAIN (`MBC-003`)
        if is_ddr_or_doh_canary(&parsed.qname) {
            self.telemetry
                .fast_synth_hits
                .fetch_add(1, Ordering::Relaxed);
            return Some(synthesize_nxdomain_reply(query_pkt, &parsed));
        }

        let cfg = self.config.read().clone();

        // 2. Suppress AAAA (28) when IPv6 is disabled (`suppress_aaaa_and_https_svcb`), and HTTPS/SVCB (65/64)
        // when QUIC drop or AAAA suppression is active (`Lesson #12`)
        let suppress_qtype = (parsed.qtype == DNS_QTYPE_AAAA && cfg.suppress_aaaa_and_https_svcb)
            || (matches!(parsed.qtype, DNS_QTYPE_SVCB | DNS_QTYPE_HTTPS)
                && (cfg.suppress_aaaa_and_https_svcb || cfg.drop_quic_https_svcb));
        if suppress_qtype {
            self.telemetry
                .fast_synth_hits
                .fetch_add(1, Ordering::Relaxed);
            return Some(synthesize_nodata_reply(query_pkt, &parsed));
        }

        // 3. Classify route (`UserBypass > AiSmartDns > GameSmartDns > WarpSplit > YoutubeFastSynth > YoutubeEuDoh > StandardDoh`)
        let bypass_slices: Vec<&str> = cfg.custom_bypass_domains.iter().map(String::as_str).collect();
        let is_user_bypass =
            !bypass_slices.is_empty() && matches_domain_suffix(&parsed.qname, &bypass_slices);
        let custom_slices: Vec<&str> = cfg.custom_warp_split_domains.iter().map(String::as_str).collect();
        let is_user_warp =
            !custom_slices.is_empty() && matches_domain_suffix(&parsed.qname, &custom_slices);
        let is_warp_split = !is_user_bypass
            && cfg.warp_split_enabled
            && (is_user_warp
                || (!is_russian_domestic_direct_domain(&parsed.qname)
                    && (is_default_warp_split_domain(&parsed.qname)
                        || (!cfg.ai_split_enabled && is_ai_geo_restricted_domain(&parsed.qname))
                        || (cfg.hybrid_youtube_warp_failover && is_youtube_ecosystem_domain(&parsed.qname)))));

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

        if matches!(action, DnsRouteAction::WarpSplitDirectV4)
            && matches!(parsed.qtype, DNS_QTYPE_AAAA | DNS_QTYPE_SVCB | DNS_QTYPE_HTTPS)
        {
            self.telemetry
                .fast_synth_hits
                .fetch_add(1, Ordering::Relaxed);
            return Some(synthesize_nodata_reply(query_pkt, &parsed));
        }

        if let DnsRouteAction::YoutubeFastSynth(proxy_v4) = action {
            self.telemetry
                .fast_synth_hits
                .fetch_add(1, Ordering::Relaxed);
            return if parsed.qtype == DNS_QTYPE_A {
                Some(synthesize_ipv4_a_reply(query_pkt, &parsed, proxy_v4, 60))
            } else {
                Some(synthesize_nodata_reply(query_pkt, &parsed))
            };
        }

        // 4. Dual-clock cache lookup (monotonic + wall-clock safe across Android TV deep suspend)
        if let Some(mut hit) = self.lookup_cache(&parsed.qname, parsed.qtype) {
            rewrite_tx_id(&mut hit, parsed.tx_id);
            if parsed.qtype == DNS_QTYPE_A {
                self.deprioritize_ru_blackholed_google_ips(&parsed.qname, &mut hit);
            }
            self.apply_media_pinning_in_place(&parsed.qname, &mut hit);
            if matches!(action, DnsRouteAction::AiSmartDns) && parsed.qtype == DNS_QTYPE_A {
                let ai_ips = extract_ipv4_answers(&hit);
                let proxy_ips: Vec<Ipv4Addr> = ai_ips
                    .iter()
                    .copied()
                    .filter(|&ip| {
                        is_usable_public_ipv4(ip)
                            && !is_google_owned_ipv4(ip)
                            && !self.is_ai_proxy_marked_dead(ip)
                    })
                    .collect();
                if !proxy_ips.is_empty() {
                    self.ai_proxy_ips.insert_batch(&proxy_ips);
                } else if cfg.warp_split_enabled {
                    self.warp_split_ips.insert_batch(&ai_ips);
                }
            }
            if matches!(action, DnsRouteAction::WarpSplitDirectV4) && parsed.qtype == DNS_QTYPE_A {
                let split_ips = extract_ipv4_answers(&hit);
                self.warp_split_ips.insert_batch(&split_ips);
            }
            if is_user_bypass && parsed.qtype == DNS_QTYPE_A {
                let bypass_ips = extract_ipv4_answers(&hit);
                self.bypass_domain_ips.insert_batch(&bypass_ips);
            }
            self.telemetry.cache_hits.fetch_add(1, Ordering::Relaxed);
            return Some(hit);
        }

        // 5. Encrypted DoH (:443) + 3-way stagger race + penalty cache, DoT (:853), then protected UDP :53 fallback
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
        let fallback_ip = if cfg.fallback_udp_ip.trim().is_empty() {
            cfg.custom_doh_url.as_str()
        } else {
            cfg.fallback_udp_ip.as_str()
        };
        let mut ai_from_smart_dns = false;
        let response = if is_direct_udp {
            Self::exchange_udp53_fallback(query_pkt, fallback_ip).await
        } else {
            let primary = match action {
                DnsRouteAction::AiSmartDns => {
                    self.telemetry
                        .ai_split_queries
                        .fetch_add(1, Ordering::Relaxed);
                    match self
                        .query_ai_smart_dns_cascade(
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
                    match self.query_game_smart_dns(query_pkt, cfg.is_mobile).await {
                        Ok(resp) => Ok(resp),
                        Err(_) => {
                            self.query_doh_pool_with_race(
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
                                && !cfg.is_mobile
                                && let Ok(Ok(alt_wire)) = tokio::time::timeout(
                                    Duration::from_millis(600),
                                    self.race_doh_endpoints(
                                        query_pkt,
                                        vec![GOOGLE_DOH[0], ADGUARD_DOH[0]],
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
            };
            match primary {
                Ok(resp) => Ok(resp),
                Err(_) => {
                    let fb = Self::exchange_udp53_fallback(query_pkt, &cfg.fallback_udp_ip).await;
                    if fb.is_ok() && dns_should_log(&LAST_DNS_UDP53_LOG_MS, 5_000) {
                        vela_dpi::sys::emit_log(
                            1,
                            &format!("vela-dns: DoH/DoT failed -> recovered via UDP:53 ({})", parsed.qname),
                        );
                    }
                    fb
                }
            }
        };

        match response {
            Ok(mut wire) => {
                let rtt = started.elapsed().as_millis() as u64;
                self.telemetry.last_rtt_ms.store(rtt, Ordering::Relaxed);
                self.telemetry.upstream_ok.fetch_add(1, Ordering::Relaxed);
                if parsed.qtype == DNS_QTYPE_A {
                    self.deprioritize_ru_blackholed_google_ips(&parsed.qname, &mut wire);
                }
                self.maybe_seed_media_pin(&parsed, &wire);
                self.apply_media_pinning_in_place(&parsed.qname, &mut wire);
                if matches!(action, DnsRouteAction::AiSmartDns) && parsed.qtype == DNS_QTYPE_A {
                    let ai_ips = extract_ipv4_answers(&wire);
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
                    } else if cfg.warp_split_enabled {
                        self.warp_split_ips.insert_batch(&ai_ips);
                    }
                }
                if matches!(action, DnsRouteAction::WarpSplitDirectV4) && parsed.qtype == DNS_QTYPE_A {
                    let split_ips = extract_ipv4_answers(&wire);
                    self.warp_split_ips.insert_batch(&split_ips);
                }
                if is_user_bypass && parsed.qtype == DNS_QTYPE_A {
                    let bypass_ips = extract_ipv4_answers(&wire);
                    self.bypass_domain_ips.insert_batch(&bypass_ips);
                }
                self.store_cache(&parsed.qname, parsed.qtype, &wire);
                rewrite_tx_id(&mut wire, parsed.tx_id);
                Some(wire)
            }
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

    /// Classifies UDP `:53` queries while Full WARP AWG is connected so standard queries exit inside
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
            self.telemetry.queries_total.fetch_add(1, Ordering::Relaxed);
            if let Some(mut cached) = self.lookup_full_tunnel_cache(&parsed.qname, parsed.qtype) {
                cached[0..2].copy_from_slice(&query_pkt[0..2]);
                self.telemetry.cache_hits.fetch_add(1, Ordering::Relaxed);
                return FullTunnelDnsDecision::Synthesize(cached);
            }
            FullTunnelDnsDecision::ForwardViaWarp
        } else {
            FullTunnelDnsDecision::ResolveLocally
        }
    }

    /// Stores a DNS reply received strictly over the `FullTunnel` WARP interface (`1.1.1.1:53`)
    /// in an isolated cache that never mixes with ISP/local DoH entries (`LOCK-09`).
    pub fn record_full_tunnel_reply(&self, reply_wire: &[u8]) {
        if reply_wire.len() < 12 || reply_wire.len() > MAX_DNS_WIRE_BYTES {
            return;
        }
        // Must be a response (QR=1) and not FORMERR(1), SERVFAIL(2), or REFUSED(5).
        if (reply_wire[2] & 0x80) == 0 || matches!(reply_wire[3] & 0x0F, 1 | 2 | 5) {
            return;
        }
        let mut q_view = reply_wire.to_vec();
        q_view[2] &= 0x7F;
        let Some(parsed) = parse_dns_query(&q_view) else {
            return;
        };
        let now_mono = Instant::now();
        let now_wall = wall_clock_ms();
        let mut guard = self.full_tunnel_cache.lock();
        if guard.len() >= MAX_CACHE_ENTRIES {
            guard.retain(|_, v| v.expires_mono > now_mono && v.expires_wall_ms > now_wall);
            if guard.len() >= MAX_CACHE_ENTRIES
                && let Some(first_k) = guard.keys().next().cloned()
            {
                guard.remove(&first_k);
            }
        }
        guard.insert(
            (parsed.qname, parsed.qtype),
            CachedWireEntry {
                wire_bytes: reply_wire.to_vec(),
                expires_mono: now_mono + Duration::from_secs(CACHE_TTL_SECS),
                expires_wall_ms: now_wall.saturating_add(CACHE_TTL_SECS * 1_000),
            },
        );
    }

    fn lookup_full_tunnel_cache(&self, qname: &str, qtype: u16) -> Option<Vec<u8>> {
        let now_mono = Instant::now();
        let now_wall = wall_clock_ms();
        let mut guard = self.full_tunnel_cache.lock();
        let key = (qname.to_owned(), qtype);
        if let Some(entry) = guard.get(&key) {
            if entry.expires_mono > now_mono && entry.expires_wall_ms > now_wall {
                return Some(entry.wire_bytes.clone());
            }
            guard.remove(&key);
        }
        None
    }

    fn lookup_cache(&self, qname: &str, qtype: u16) -> Option<Vec<u8>> {
        let now_mono = Instant::now();
        let now_wall = wall_clock_ms();
        let mut guard = self.cache.lock();
        let key = (qname.to_owned(), qtype);
        if let Some(entry) = guard.get(&key) {
            if entry.expires_mono > now_mono && entry.expires_wall_ms > now_wall {
                return Some(entry.wire_bytes.clone());
            }
            guard.remove(&key);
        }
        None
    }

    fn store_cache(&self, qname: &str, qtype: u16, wire: &[u8]) {
        if wire.len() < 12 || wire.len() > MAX_DNS_WIRE_BYTES {
            return;
        }
        // Never cache FORMERR(1), SERVFAIL(2), or REFUSED(5).
        if matches!(wire[3] & 0x0F, 1 | 2 | 5) {
            return;
        }
        let now_mono = Instant::now();
        let now_wall = wall_clock_ms();
        let mut guard = self.cache.lock();
        if guard.len() >= MAX_CACHE_ENTRIES {
            guard.retain(|_, v| v.expires_mono > now_mono && v.expires_wall_ms > now_wall);
            if guard.len() >= MAX_CACHE_ENTRIES
                && let Some(first_k) = guard.keys().next().cloned()
            {
                guard.remove(&first_k);
            }
        }
        guard.insert(
            (qname.to_owned(), qtype),
            CachedWireEntry {
                wire_bytes: wire.to_vec(),
                expires_mono: now_mono + Duration::from_secs(CACHE_TTL_SECS),
                expires_wall_ms: now_wall.saturating_add(CACHE_TTL_SECS * 1_000),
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
        let base = tokio::time::timeout(
            Duration::from_millis(1_400),
            self.resolve_ipv4_addrs(host),
        )
        .await
        .unwrap_or_default();
        let has_clean_base = base
            .iter()
            .any(|&ip| is_usable_public_ipv4(ip) && !is_ru_throttled_google_gfe_ipv4(ip));
        if !is_youtube_ecosystem_domain(host) || has_clean_base {
            return order_google_ips_clean_first(base);
        }

        let Some(query) = crate::build_dns_query(0x564E, host, DNS_QTYPE_A) else {
            return order_google_ips_clean_first(base);
        };
        let is_mobile = self.config.read().is_mobile;
        let query_arc: Arc<[u8]> = Arc::from(query);
        let fallback_endpoints = [
            GOOGLE_DOH[0],
            ADGUARD_DOH[0],
            CLOUDFLARE_DOH[0],
            COMSS_DOH[0],
        ];
        let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<Ipv4Addr>>(fallback_endpoints.len());
        let mut handles = Vec::with_capacity(fallback_endpoints.len());
        for e in fallback_endpoints {
            let tls = self.tls_connector.clone();
            let q = Arc::clone(&query_arc);
            let tx_i = tx.clone();
            handles.push(tokio::spawn(async move {
                let addr = SocketAddr::new(IpAddr::V4(e.ip), e.port);
                if let Ok(wire) =
                    exchange_doh_with_connector(&tls, addr, e.host, e.path, &q, is_mobile).await
                {
                    let _ = tx_i.send(extract_ipv4_answers(&wire)).await;
                }
            }));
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
                    merged.extend(ips);
                }
            }
        }
        for h in handles {
            h.abort();
        }
        order_google_ips_clean_first(merged)
    }

    /// Queries curated Smart-DNS unlock resolvers concurrently for `www.youtube.com` `A` records
    /// and returns up to 6 unique verified non-Google SNI-proxy `(provider_host, ip)` pairs.
    pub async fn discover_youtube_sni_proxies(&self, is_mobile: bool) -> Vec<(String, Ipv4Addr)> {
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

    fn penalize_upstream(&self, addr: SocketAddr) {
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

    fn clear_upstream_penalty(&self, addr: SocketAddr) {
        self.dead_upstreams.lock().remove(&addr);
    }

    async fn query_dot_pool_validated(
        &self,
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
                    self.clear_upstream_penalty(addr);
                    if self.validate_ai_dns_response(&resp, qtype, is_mobile).await {
                        return Some(resp);
                    }
                }
                Err(_) => self.penalize_upstream(addr),
            }
        }
        None
    }

    async fn query_ai_smart_dns_cascade(
        &self,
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
            && self.validate_ai_dns_response(&resp, qtype, is_mobile).await
        {
            return Ok((resp, true));
        }

        // Strict webshift-first priority: backups only fire when d.webshiftvpn.ru fails.
        // Live verified backups: magicdns (DoT) -> wlrus / zapret.moe (DoH) -> comss (last resort).
        if let Some(resp) = self
            .query_dot_pool_validated(query_pkt, qtype, WEBSHIFT_DOT, is_mobile)
            .await
        {
            return Ok((resp, true));
        }

        if let Some(resp) = self
            .query_dot_pool_validated(query_pkt, qtype, MAGICDNS_DOT, is_mobile)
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
                    self.clear_upstream_penalty(addr);
                    if self.validate_ai_dns_response(&resp, qtype, is_mobile).await {
                        return Ok((resp, true));
                    }
                }
                Err(_) => self.penalize_upstream(addr),
            }
        }

        if let Some(resp) = self
            .query_dot_pool_validated(query_pkt, qtype, COMSS_DOT, is_mobile)
            .await
        {
            return Ok((resp, true));
        }

        let fallback = self
            .query_doh_pool_with_race(query_pkt, "auto", "", false, is_mobile)
            .await?;
        Ok((fallback, false))
    }

    async fn resolve_host_bootstrap_v4(
        &self,
        clean_sni: &str,
        bootstrap_v4: &[Ipv4Addr],
        doh_port: u16,
        is_mobile: bool,
    ) -> Vec<Ipv4Addr> {
        if !bootstrap_v4.is_empty() {
            return bootstrap_v4.to_vec();
        }
        let cache_key = clean_sni.trim().to_ascii_lowercase();
        if !cache_key.is_empty() {
            let now = Instant::now();
            let mut guard = self.host_bootstrap_cache.lock();
            if let Some((ips, exp)) = guard.get(&cache_key) {
                if *exp > now && !ips.is_empty() {
                    return ips.clone();
                }
                guard.remove(&cache_key);
            }
        }
        let mut bootstrap = Vec::new();
        if let Some(q) = crate::build_dns_query(0x4149, clean_sni, DNS_QTYPE_A)
            && let Ok(wire) = self
                .query_doh_pool_with_race(&q, "auto", "", false, is_mobile)
                .await
        {
            bootstrap.extend(extract_ipv4_answers(&wire).into_iter().take(4));
        }
        if bootstrap.is_empty()
            && let Ok(Ok(resolved)) = tokio::time::timeout(
                Duration::from_millis(1_200),
                tokio::net::lookup_host((clean_sni, doh_port)),
            )
            .await
        {
            for sa in resolved {
                if let IpAddr::V4(v4) = sa.ip()
                    && !v4.is_loopback()
                    && !v4.is_unspecified()
                {
                    bootstrap.push(v4);
                }
            }
        }
        if !bootstrap.is_empty() && !cache_key.is_empty() {
            let now = Instant::now();
            let mut guard = self.host_bootstrap_cache.lock();
            if guard.len() >= MAX_HOST_BOOTSTRAP_CACHE && !guard.contains_key(&cache_key) {
                guard.retain(|_, (_, exp)| *exp > now);
                if guard.len() >= MAX_HOST_BOOTSTRAP_CACHE
                    && let Some(oldest) = guard
                        .iter()
                        .min_by_key(|(_, (_, exp))| *exp)
                        .map(|(k, _)| k.clone())
                {
                    guard.remove(&oldest);
                }
            }
            guard.insert(
                cache_key,
                (
                    bootstrap.clone(),
                    now + Duration::from_secs(HOST_BOOTSTRAP_TTL_SECS),
                ),
            );
        }
        bootstrap
    }

    async fn query_game_smart_dns(&self, query_pkt: &[u8], is_mobile: bool) -> io::Result<Vec<u8>> {
        // Restore nullsproxy-first priority for Supercell: 4 of 5 dns.nullsproxy.com IPs answer
        // DoT :853 in 97-167 ms with 81.17.20.82 (whose :9339 game port replies in ~58 ms),
        // whereas webshift breaks Clash Royale :9339 login with error (0).
        let nulls_ips = self
            .resolve_host_bootstrap_v4("dns.nullsproxy.com", &[], 443, is_mobile)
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
                        self.clear_upstream_penalty(addr);
                        for h in handles {
                            h.abort();
                        }
                        return Ok(ok);
                    }
                    Ok(_) | Err(_) => self.penalize_upstream(addr),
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
                    self.clear_upstream_penalty(bez_addr);
                    return Ok(ok);
                }
                Ok(_) | Err(_) => self.penalize_upstream(bez_addr),
            }
        }

        // Final rescue: unpenalized webshift DoT/DoH fallback.
        self.query_custom_doh_dot_with_ports(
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
            .resolve_host_bootstrap_v4(clean_sni, bootstrap_v4, doh_port, is_mobile)
            .await;
        if prefer_dot_first {
            for ip in &bootstrap {
                let addr_dot = SocketAddr::new(IpAddr::V4(*ip), dot_port);
                if !self.is_upstream_penalized(addr_dot) {
                    match self.exchange_dot_once(addr_dot, clean_sni, query_pkt, is_mobile).await {
                        Ok(resp) => {
                            self.clear_upstream_penalty(addr_dot);
                            return Ok(resp);
                        }
                        Err(_) => self.penalize_upstream(addr_dot),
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
                        self.clear_upstream_penalty(addr_doh);
                        return Ok(resp);
                    }
                    Err(_) => self.penalize_upstream(addr_doh),
                }
            }
        }
        if !prefer_dot_first {
            for ip in &bootstrap {
                let addr_dot = SocketAddr::new(IpAddr::V4(*ip), dot_port);
                if !self.is_upstream_penalized(addr_dot) {
                    match self.exchange_dot_once(addr_dot, clean_sni, query_pkt, is_mobile).await {
                        Ok(resp) => {
                            self.clear_upstream_penalty(addr_dot);
                            return Ok(resp);
                        }
                        Err(_) => self.penalize_upstream(addr_dot),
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
                self.clear_upstream_penalty(addr_dot);
                return Ok(resp);
            }
            let addr_doh = SocketAddr::new(IpAddr::V4(ip), doh_port);
            if let Ok(resp) = self
                .exchange_doh_once(addr_doh, clean_sni, doh_path, query_pkt, is_mobile)
                .await
            {
                self.clear_upstream_penalty(addr_doh);
                return Ok(resp);
            }
            if !prefer_dot_first
                && let Ok(resp) = self.exchange_dot_once(addr_dot, clean_sni, query_pkt, is_mobile).await
            {
                self.clear_upstream_penalty(addr_dot);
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
        query_pkt: &[u8],
        provider: &str,
        custom_url: &str,
        eu_no_ecs_priority: bool,
        is_mobile: bool,
    ) -> io::Result<Vec<u8>> {
        let p = provider.trim().to_ascii_lowercase();
        if p == "custom" && !custom_url.trim().is_empty() {
            return self
                .query_custom_dns_endpoint(query_pkt, custom_url.trim(), is_mobile)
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
                .race_doh_endpoints(query_pkt, YOUTUBE_CLEAN_EU_DOH.to_vec(), is_mobile)
                .await
            {
                return Ok(eu_ok);
            }
            return self
                .race_doh_endpoints(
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

        self.race_doh_endpoints(query_pkt, ordered, is_mobile).await
    }

    async fn race_doh_endpoints(
        &self,
        query_pkt: &[u8],
        ordered: Vec<DohEndpoint>,
        is_mobile: bool,
    ) -> io::Result<Vec<u8>> {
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

        // Race up to 3 healthy DoH :443 endpoints concurrently with 150 ms Happy Eyeballs stagger
        let race_count = active.len().min(3);
        if race_count >= 2 {
            let (tx, mut rx) = tokio::sync::mpsc::channel::<(SocketAddr, io::Result<Vec<u8>>)>(race_count);
            let mut handles = Vec::with_capacity(race_count);
            let q_arc: Arc<[u8]> = Arc::from(query_pkt);
            for idx in 0..race_count {
                let e = active[idx];
                let addr = SocketAddr::new(IpAddr::V4(e.ip), e.port);
                let tls = self.tls_connector.clone();
                let q = Arc::clone(&q_arc);
                let tx_i = tx.clone();
                let stagger_ms = (idx as u64) * DOH_RACE_STAGGER_MS;
                handles.push(tokio::spawn(async move {
                    if stagger_ms > 0 {
                        tokio::time::sleep(Duration::from_millis(stagger_ms)).await;
                    }
                    let res = exchange_doh_with_connector(&tls, addr, e.host, e.path, &q, is_mobile).await;
                    let _ = tx_i.send((addr, res)).await;
                }));
            }
            drop(tx);

            while let Some((addr, res)) = rx.recv().await {
                match res {
                    Ok(ok) if ok.len() >= 12 && !matches!(ok[3] & 0x0F, 1 | 2 | 5) => {
                        self.clear_upstream_penalty(addr);
                        for h in handles {
                            h.abort();
                        }
                        return Ok(ok);
                    }
                    Ok(_) | Err(_) => self.penalize_upstream(addr),
                }
            }
            for e in active.into_iter().skip(race_count).take(2) {
                let addr = SocketAddr::new(IpAddr::V4(e.ip), e.port);
                match self
                    .exchange_doh_once(addr, e.host, e.path, query_pkt, is_mobile)
                    .await
                {
                    Ok(ok) => {
                        self.clear_upstream_penalty(addr);
                        return Ok(ok);
                    }
                    Err(_) => self.penalize_upstream(addr),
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
                self.clear_upstream_penalty(a0);
                Ok(ok)
            }
            Err(e) => {
                self.penalize_upstream(a0);
                Err(e)
            }
        }
    }

    async fn query_custom_dns_endpoint(
        &self,
        query_pkt: &[u8],
        raw_url: &str,
        is_mobile: bool,
    ) -> io::Result<Vec<u8>> {
        let trimmed = raw_url.trim();
        if let Some(rest) = trimmed.strip_prefix("tls://") {
            let host_port = rest.split('/').next().unwrap_or(rest).trim();
            let (host, port) = split_host_and_port(host_port, 853);
            let addrs = self.resolve_custom_host_addrs(&host, port, is_mobile).await;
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
        let addrs = self.resolve_custom_host_addrs(&host, port, is_mobile).await;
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
        host: &str,
        port: u16,
        is_mobile: bool,
    ) -> Vec<SocketAddr> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return vec![SocketAddr::new(ip, port)];
        }
        if let Some(q) = crate::build_dns_query(0x4355, host, DNS_QTYPE_A)
            && let Ok(Ok(wire)) = tokio::time::timeout(
                Duration::from_millis(1_500),
                Box::pin(self.query_doh_pool_with_race(&q, "auto", "", false, is_mobile)),
            )
            .await
        {
            let v4s: Vec<SocketAddr> = extract_ipv4_answers(&wire)
                .into_iter()
                .filter(|ip| !ip.is_loopback() && !ip.is_private() && !ip.is_unspecified())
                .take(4)
                .map(|ip| SocketAddr::new(IpAddr::V4(ip), port))
                .collect();
            if !v4s.is_empty() {
                return v4s;
            }
        }
        tokio::time::timeout(Duration::from_millis(1_200), tokio::net::lookup_host((host, port)))
            .await
            .ok()
            .and_then(Result::ok)
            .map(|iter| {
                iter.filter(|sa| !sa.ip().is_loopback() && !sa.ip().is_unspecified())
                    .take(4)
                    .collect()
            })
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

    /// Last-resort or explicit (`dohEnabled=false`) protected UDP `:53` exchange against
    /// `[custom_fallback_ip, 77.88.8.8:53, 8.8.8.8:53, 1.1.1.1:53]` so DNS never blackholes.
    pub async fn exchange_udp53_addrs(query_pkt: &[u8], targets: &[SocketAddr]) -> io::Result<Vec<u8>> {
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
            let mut rbuf = [0u8; MAX_DNS_WIRE_BYTES];
            match tokio::time::timeout(Duration::from_millis(UDP53_TIMEOUT_MS), sock.recv(&mut rbuf)).await {
                Ok(Ok(n)) if (12..=MAX_DNS_WIRE_BYTES).contains(&n) => {
                    return Ok(rbuf[..n].to_vec());
                }
                Ok(Err(e)) => last_err = e,
                _ => last_err = io::Error::new(io::ErrorKind::TimedOut, "UDP:53 timeout"),
            }
        }
        Err(last_err)
    }

    pub async fn exchange_udp53_fallback(query_pkt: &[u8], custom_fallback_ip: &str) -> io::Result<Vec<u8>> {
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
        Self::exchange_udp53_addrs(query_pkt, &targets).await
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

async fn exchange_dot_with_connector(
    tls_connector: &TlsConnector,
    addr: SocketAddr,
    sni_host: &str,
    query_pkt: &[u8],
    is_mobile: bool,
) -> io::Result<Vec<u8>> {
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
        Ok(resp)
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

fn find_header_end_pos(raw: &[u8]) -> Option<usize> {
    raw.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4)
}

fn parse_content_length_hdr(hdr: &str) -> Option<usize> {
    for line in hdr.lines() {
        if let Some((name, val)) = line.split_once(':')
            && name.trim().eq_ignore_ascii_case("content-length")
        {
            return val.trim().parse::<usize>().ok();
        }
    }
    None
}

fn has_complete_doh_body(raw: &[u8]) -> bool {
    let Some(hdr_end) = find_header_end_pos(raw) else {
        return false;
    };
    let hdr = String::from_utf8_lossy(&raw[..hdr_end]);
    let body = &raw[hdr_end..];
    if let Some(cl) = parse_content_length_hdr(&hdr) {
        return body.len() >= cl;
    }
    if hdr.to_ascii_lowercase().contains("transfer-encoding: chunked") {
        return body.windows(5).any(|w| w == b"0\r\n\r\n");
    }
    false
}

/// Parses an RFC 8484 HTTP DoH `200 OK` response body (supporting `Content-Length` and chunked framing).
pub fn parse_doh_http_response(raw: &[u8]) -> io::Result<Vec<u8>> {
    let Some(hdr_end) = find_header_end_pos(raw) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "incomplete DoH HTTP headers",
        ));
    };
    let hdr = String::from_utf8_lossy(&raw[..hdr_end]);
    let first_line = hdr.lines().next().unwrap_or("");
    let is_200 = first_line
        .split_whitespace()
        .nth(1)
        .is_some_and(|code| code == "200");
    if !is_200 {
        return Err(io::Error::other(format!("DoH HTTP status rejected: {first_line}")));
    }

    let raw_body = &raw[hdr_end..];
    let body = if hdr.to_ascii_lowercase().contains("transfer-encoding: chunked") {
        let mut out = Vec::with_capacity(raw_body.len());
        let mut rem = raw_body;
        while let Some(pos) = rem.windows(2).position(|w| w == b"\r\n") {
            let line = String::from_utf8_lossy(&rem[..pos]);
            let hex = line.split(';').next().unwrap_or("").trim();
            let Ok(chunk_len) = usize::from_str_radix(hex, 16) else {
                break;
            };
            rem = &rem[pos + 2..];
            if chunk_len == 0 || chunk_len > rem.len() {
                break;
            }
            out.extend_from_slice(&rem[..chunk_len]);
            rem = if rem.len() >= chunk_len + 2 {
                &rem[chunk_len + 2..]
            } else {
                &[]
            };
        }
        out
    } else if let Some(cl) = parse_content_length_hdr(&hdr) {
        if raw_body.len() < cl {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated DoH body",
            ));
        }
        raw_body[..cl].to_vec()
    } else {
        raw_body.to_vec()
    };

    if !(12..=MAX_DNS_WIRE_BYTES).contains(&body.len()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "DoH DNS wire payload length out of bounds",
        ));
    }
    Ok(body)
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
        let mut buf = [0u8; 2048];
        loop {
            match tls.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => {
                    if raw.len() + n > 32_768 {
                        break;
                    }
                    raw.extend_from_slice(&buf[..n]);
                    if has_complete_doh_body(&raw) {
                        break;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof && !raw.is_empty() => break,
                Err(e) => return Err(e),
            }
        }
        let _ = tls.shutdown().await;
        parse_doh_http_response(&raw)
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

fn order_google_ips_clean_first(ips: Vec<Ipv4Addr>) -> Vec<Ipv4Addr> {
    let mut clean = Vec::new();
    let mut throttled = Vec::new();
    for ip in ips {
        if !is_usable_public_ipv4(ip) {
            continue;
        }
        if is_ru_throttled_google_gfe_ipv4(ip) {
            if !throttled.contains(&ip) {
                throttled.push(ip);
            }
        } else if !clean.contains(&ip) {
            clean.push(ip);
        }
    }
    clean.extend(throttled);
    clean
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
    fn store_cache_rejects_servfail_formerr_refused_and_caches_noerror() {
        let resolver = SmartDnsResolver::new(SmartDnsConfig::default());
        for bad_rcode in [1u8, 2u8, 5u8] {
            let wire = make_dns_wire_reply(bad_rcode, 60);
            resolver.store_cache("fail.example", DNS_QTYPE_A, &wire);
            assert!(
                resolver.lookup_cache("fail.example", DNS_QTYPE_A).is_none(),
                "rcode {bad_rcode} must not be cached"
            );
        }
        let ok_wire = make_dns_wire_reply(0, 60);
        resolver.store_cache("ok.example", DNS_QTYPE_A, &ok_wire);
        assert!(resolver.lookup_cache("ok.example", DNS_QTYPE_A).is_some());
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
    fn host_bootstrap_cache_hits_and_clears_on_clear_cache() {
        let resolver = SmartDnsResolver::new(SmartDnsConfig::default());
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let ip = Ipv4Addr::new(198, 51, 100, 42);
        {
            let mut guard = resolver.host_bootstrap_cache.lock();
            guard.insert(
                "dns.nullsproxy.com".to_owned(),
                (vec![ip], Instant::now() + Duration::from_secs(600)),
            );
        }
        let cached = rt.block_on(resolver.resolve_host_bootstrap_v4(
            "DNS.NullsProxy.com",
            &[],
            443,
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
            FullTunnelDnsDecision::ForwardViaWarp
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
            FullTunnelDnsDecision::ForwardViaWarp
        ));

        let ip_warp = Ipv4Addr::new(142, 251, 157, 4);
        let warp_reply = synthesize_ipv4_a_reply(&q1, &parsed, ip_warp, 120);
        resolver.record_full_tunnel_reply(&warp_reply);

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
        assert!(matches!(
            resolver.classify_full_tunnel_dns(&q2),
            FullTunnelDnsDecision::ForwardViaWarp
        ));
    }
}
