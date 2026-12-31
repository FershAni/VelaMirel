//! Deterministic (zero-ML) 1-wave byte-level canary screener (`<= 52 s` hard cap).
//!
//! Verifies real `>= 24 KiB` HTTP payload reception through `vela_dpi::establish_desynced_upstream`
//! by bridging a genuine `tokio_rustls` TLS `ClientHello` across an in-memory `tokio::io::duplex`
//! pipe, preventing synthetic SYN-ACK/101 false positives and catching mid-stream 16 KiB TSPU cuts.

mod body;

use self::body::BodyCounter;
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, LazyLock};
use std::sync::atomic::{AtomicU8, AtomicU16, AtomicU32, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use rustls::ClientConfig;
use rustls::RootCertStore;
use rustls_pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
use tokio::sync::watch;
use tokio_rustls::TlsConnector;
use vela_dns::SmartDnsResolver;
use vela_dpi::sys::{
    ConnectedSocketOptions, connect_protected_tcp, emit_log, release_post_handshake_clamps,
};
use vela_dpi::{
    ANTI_16KB_RELEASE_BYTES, ANTI_16KB_RELEASE_TIMEOUT_MS, DpiProfilePreset, DpiRuntimeConfig,
    DpiStrategyGenome, DpiTelemetry, FakeTtlMode, SplitMode, SynDeadIpTracker,
    establish_desynced_upstream, validate_cascade_order,
};

use crate::TOTAL_RESCUE_HARD_CAP_MS;
use crate::triplet_store::{StrategyTripletRecord, TripletStore, compute_strategy_score};

/// Minimum verified payload body size proving a strategy survived RU TSPU 16 KiB shaping.
pub const CANARY_MIN_BODY_BYTES: usize = 24 * 1024;
const CANARY_REQUEST_RANGE_END: usize = 28_671;
#[cfg(test)]
const CONTROL_MIN_BODY_BYTES: usize = 128;
const PER_CANDIDATE_TIMEOUT_MS: u64 = 6_500;
const CONTROL_TIMEOUT_MS: u64 = 3_500;
const CACHE_FASTPATH_TIMEOUT_MS: u64 = 4_500;
const WAVE_CONCURRENCY: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkDiagnosis {
    Idle,
    Probing,
    DpiBypassActive,
    TspuThrottled16Kb,
    TspuHardBlock,
    RegionalWhitelist,
    DnsFailed,
    CheckIncomplete,
    Offline,
}

impl NetworkDiagnosis {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Probing => "probing",
            Self::DpiBypassActive => "dpi_bypass_active",
            Self::TspuThrottled16Kb => "tspu_throttled_16kb",
            Self::TspuHardBlock => "tspu_hard_block",
            Self::RegionalWhitelist => "regional_whitelist",
            Self::DnsFailed => "dns_failed",
            Self::CheckIncomplete => "check_incomplete",
            Self::Offline => "offline",
        }
    }
}

#[derive(Debug, Clone)]
pub struct ProbeTarget {
    pub host: String,
    pub path: String,
    pub addrs: Vec<SocketAddr>,
    pub min_body_bytes: usize,
}

#[derive(Debug, Clone)]
pub struct ProbeConfig {
    pub network_key: String,
    pub isp_asn: String,
    pub is_mobile: bool,
    pub preferred_preset: DpiProfilePreset,
    pub force_rescan: bool,
    pub hard_cap_ms: u64,
    pub control_target: ProbeTarget,
    pub primary_target: ProbeTarget,
}

impl ProbeConfig {
    pub fn production_default(
        network_key: impl Into<String>,
        isp_asn: impl Into<String>,
        is_mobile: bool,
        preferred_preset: DpiProfilePreset,
    ) -> Self {
        Self {
            network_key: network_key.into(),
            isp_asn: isp_asn.into(),
            is_mobile,
            preferred_preset,
            force_rescan: false,
            hard_cap_ms: TOTAL_RESCUE_HARD_CAP_MS.saturating_sub(4_000),
            control_target: ProbeTarget {
                host: "ya.ru".to_owned(),
                path: "/robots.txt".to_owned(),
                addrs: Vec::new(),
                min_body_bytes: 0,
            },
            primary_target: ProbeTarget {
                host: "www.youtube.com".to_owned(),
                path: "/".to_owned(),
                addrs: Vec::new(),
                min_body_bytes: CANARY_MIN_BODY_BYTES,
            },
        }
    }
}

#[derive(Debug, Clone)]
pub struct ProbeCandidate {
    pub preset: DpiProfilePreset,
    pub groups: Vec<DpiStrategyGenome>,
}

#[derive(Debug, Clone, Default)]
pub struct ProbeOutcome {
    pub success: bool,
    pub pq_tls_ok: bool,
    pub winning_addr: Option<SocketAddr>,
    pub winning_group_idx: usize,
    pub http_status: u16,
    pub body_bytes: usize,
    pub handshake_ms: u32,
    pub total_ms: u64,
    pub init_rx_bytes: usize,
    pub pump_rx_bytes: usize,
    pub init_rx_hex: String,
    pub error: &'static str,
}

impl ProbeOutcome {
    fn inconclusive_http(&self) -> bool {
        matches!(self.http_status, 408 | 429 | 500..=599)
            || matches!(self.error, "short_body_complete" | "invalid_http_framing")
    }

    // Slow but complete responses, HTTP statuses and local setup errors do
    // not prove a broken transfer. A transport failure still needs a control.
    fn failed_transfer(&self) -> bool {
        !self.success
            && (self.http_status == 0 || (200..300).contains(&self.http_status))
            && matches!(
                self.error,
                "blackhole_timeout" | "conn_reset" | "zero_eof" | "timeout_connect"
                    | "timeout_tls_hs" | "timeout_http_hdr" | "timeout_body_16kb"
                    | "short_body_truncated"
            )
    }

    pub(crate) fn partial_payload(&self, minimum: usize) -> bool {
        (200..300).contains(&self.http_status)
            && !self.inconclusive_http()
            && (8 * 1024..minimum).contains(&self.body_bytes)
    }
}

#[derive(Default)]
struct FailureEvidence {
    best_rx_bytes: usize,
    partial_payload: bool,
    inconclusive_status: Option<u16>,
}

impl FailureEvidence {
    fn observe(&mut self, out: &ProbeOutcome, minimum: usize) {
        self.best_rx_bytes = self.best_rx_bytes.max(out.body_bytes);
        self.partial_payload |= out.partial_payload(minimum);
        if out.inconclusive_http() && self.inconclusive_status != Some(429) {
            self.inconclusive_status = Some(out.http_status);
        }
    }
}

#[derive(Debug, Clone)]
pub struct ScreeningResult {
    pub diagnosis: NetworkDiagnosis,
    pub winning_preset: DpiProfilePreset,
    pub winning_cascade: Vec<DpiStrategyGenome>,
    pub synthesized_args: String,
    pub tspu_profile: String,
    pub score_bps: u64,
    pub handshake_ms: u32,
    pub probe_rx_bytes: usize,
    pub recommend_warp: bool,
    pub from_cache: bool,
    pub elapsed_ms: u64,
    pub verified_youtube_proxy_v4: Option<Ipv4Addr>,
}

const PROBE_DNS_CACHE_TTL: Duration = Duration::from_secs(60);
const PROBE_DNS_CACHE_MAX: usize = 64;
const MAX_CUSTOM_PROBE_DOMAINS: usize = 24;

#[derive(Default)]
struct ProbeDnsCache {
    generation: u64,
    entries: HashMap<String, (Instant, Vec<SocketAddr>)>,
}

impl ProbeDnsCache {
    fn clear(&mut self) {
        self.generation = self.generation.wrapping_add(1);
        self.entries.clear();
    }
}

static PROBE_DNS_CACHE: LazyLock<parking_lot::Mutex<ProbeDnsCache>> =
    LazyLock::new(|| parking_lot::Mutex::new(ProbeDnsCache::default()));

/// Per-domain result returned by custom strategy probing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainProbeResult {
    pub host: String,
    pub ok: bool,
    pub pq_ok: bool,
    pub rtt_ms: u32,
    pub error: String,
}

/// Result of a live 24 KiB + PQ-TLS canary probe of a user-authored ByeDPI DSL string.
#[derive(Debug, Clone)]
pub struct CustomStrategyProbeReport {
    pub ok: bool,
    pub pq_tls_ok: bool,
    pub http_status: u16,
    pub body_bytes: usize,
    pub handshake_ms: u32,
    pub total_ms: u64,
    pub groups: usize,
    pub error: String,
    pub warnings: Vec<String>,
    pub domains_passed: usize,
    pub domains_total: usize,
    pub domain_results: Vec<DomainProbeResult>,
}

pub fn clear_probe_dns_cache() {
    PROBE_DNS_CACHE.lock().clear();
}

pub(crate) fn escape_json_str(s: &str) -> String {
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

impl CustomStrategyProbeReport {
    pub fn to_json(&self) -> String {
        let warns_json = self
            .warnings
            .iter()
            .map(|w| format!("\"{}\"", escape_json_str(w)))
            .collect::<Vec<_>>()
            .join(",");
        let domains_json = self
            .domain_results
            .iter()
            .map(|d| {
                format!(
                    "{{\"host\":\"{}\",\"ok\":{},\"pqOk\":{},\"rttMs\":{},\"error\":\"{}\"}}",
                    escape_json_str(&d.host),
                    d.ok,
                    d.pq_ok,
                    d.rtt_ms,
                    escape_json_str(&d.error),
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        format!(
            "{{\"ok\":{},\"pqTlsOk\":{},\"httpStatus\":{},\"bodyBytes\":{},\"handshakeMs\":{},\"totalMs\":{},\"groups\":{},\"error\":\"{}\",\"warnings\":[{}],\"domainsPassed\":{},\"domainsTotal\":{},\"domains\":[{}]}}",
            self.ok,
            self.pq_tls_ok,
            self.http_status,
            self.body_bytes,
            self.handshake_ms,
            self.total_ms,
            self.groups,
            escape_json_str(&self.error),
            warns_json,
            self.domains_passed,
            self.domains_total,
            domains_json,
        )
    }
}

async fn resolve_probe_host_cached(
    host: &str,
    dns_resolver: Option<&SmartDnsResolver>,
    timeout: Duration,
    generation: u64,
) -> Vec<SocketAddr> {
    let key = host.trim().trim_end_matches('.').to_ascii_lowercase();
    let target = ProbeTarget {
        host: key.clone(),
        path: "/".to_owned(),
        addrs: Vec::new(),
        min_body_bytes: 0,
    };
    resolve_cached_probe_dns(
        &PROBE_DNS_CACHE,
        generation,
        key,
        resolve_target_addrs(&target, dns_resolver, timeout),
    )
    .await
}

async fn resolve_cached_probe_dns(
    cache: &parking_lot::Mutex<ProbeDnsCache>,
    generation: u64,
    key: String,
    resolve: impl Future<Output = Vec<SocketAddr>>,
) -> Vec<SocketAddr> {
    {
        let cache = cache.lock();
        if cache.generation != generation {
            return Vec::new();
        }
        if let Some((ts, cached)) = cache.entries.get(&key)
            && ts.elapsed() < PROBE_DNS_CACHE_TTL
        {
            return cached.clone();
        }
    }
    let addrs = resolve.await;
    let mut cache = cache.lock();
    if cache.generation != generation {
        return Vec::new();
    }
    let entries = &mut cache.entries;
    if !addrs.is_empty() {
        if entries.len() >= PROBE_DNS_CACHE_MAX {
            entries.retain(|_, (ts, _)| ts.elapsed() < PROBE_DNS_CACHE_TTL);
            if entries.len() >= PROBE_DNS_CACHE_MAX
                && let Some(oldest_key) = entries
                    .iter()
                    .min_by_key(|(_, (ts, _))| *ts)
                    .map(|(k, _)| k.clone())
            {
                entries.remove(&oldest_key);
            }
        }
        entries.insert(key, (Instant::now(), addrs.clone()));
    }
    addrs
}

pub(crate) fn sanitize_probe_domains(domains: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for raw in domains {
        let h = raw.trim().trim_end_matches('.').to_ascii_lowercase();
        if h.len() < 3 || h.len() > 253 || !h.contains('.') || h.contains("..") {
            continue;
        }
        if !h
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
        {
            continue;
        }
        if seen.insert(h.clone()) {
            out.push(h);
            if out.len() >= MAX_CUSTOM_PROBE_DOMAINS {
                break;
            }
        }
    }
    out
}

/// Runs a live 24 KiB HTTPS Range + PQ-TLS canary check for an arbitrary ByeDPI DSL strategy.
pub async fn probe_custom_dsl_strategy(
    raw_args: &str,
    is_mobile: bool,
    dns_resolver: Option<&SmartDnsResolver>,
    tls_client: Arc<ClientConfig>,
    timeout_ms: u64,
) -> CustomStrategyProbeReport {
    let dns_generation = PROBE_DNS_CACHE.lock().generation;
    probe_custom_dsl_fast(raw_args, is_mobile, dns_resolver, tls_client, timeout_ms, dns_generation).await
}

fn append_observed_ggc_hosts(
    domains: &mut Vec<String>,
    observed: &[String],
    max_domains: usize,
) {
    for host in observed {
        if domains.len() >= max_domains {
            break;
        }
        let clean = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if clean.is_empty() || domains.iter().any(|d| d == &clean) {
            continue;
        }
        domains.push(clean);
    }
}

/// Runs a live canary probe either in fast 2-target mode (`domains` empty) or across up to 24
/// custom domains concurrently while keeping `www.youtube.com` 24 KiB anti-16KB verification.
pub async fn probe_custom_dsl_strategy_with_domains(
    raw_args: &str,
    domains: &[String],
    is_mobile: bool,
    dns_resolver: Option<Arc<SmartDnsResolver>>,
    tls_client: Arc<ClientConfig>,
    timeout_ms: u64,
) -> CustomStrategyProbeReport {
    let mut clean_domains = sanitize_probe_domains(domains);
    let dns_generation = PROBE_DNS_CACHE.lock().generation;
    if clean_domains.is_empty() {
        return probe_custom_dsl_fast(
            raw_args,
            is_mobile,
            dns_resolver.as_deref(),
            tls_client,
            timeout_ms,
            dns_generation,
        )
        .await;
    }
    if clean_domains.len() > 1
        && clean_domains
            .iter()
            .any(|h| h == "redirector.googlevideo.com" || h == "www.youtube.com")
    {
        let observed = vela_dpi::engine::snapshot_observed_ggc_hosts(2);
        append_observed_ggc_hosts(&mut clean_domains, &observed, MAX_CUSTOM_PROBE_DOMAINS);
    }

    let mut parsed = match vela_dpi::parse_byedpi_strategy(raw_args) {
        Ok(p) => p,
        Err(err) => {
            return CustomStrategyProbeReport {
                ok: false,
                pq_tls_ok: false,
                http_status: 0,
                body_bytes: 0,
                handshake_ms: 0,
                total_ms: 0,
                groups: 0,
                error: err,
                warnings: Vec::new(),
                domains_passed: 0,
                domains_total: 0,
                domain_results: Vec::new(),
            };
        }
    };
    for grp in &mut parsed.groups {
        grp.host_cache = Some(false);
    }
    let groups = vela_dpi::build_genomes_from_dsl(&parsed, &vela_dpi::DpiUserOverrides::default());
    let group_count = groups.len();
    let warnings = parsed.warnings;

    let dpi_cfg = DpiRuntimeConfig {
        preset: DpiProfilePreset::AutoBalanced,
        is_mobile,
        connect_timeout: Duration::from_millis(2_000),
        first_reply_timeout: Duration::from_millis(2_200),
        groups,
    };

    let t_start = Instant::now();
    let total_budget = Duration::from_millis(timeout_ms.clamp(3_000, 25_000));
    let has_yt_www = clean_domains.iter().any(|h| h == "www.youtube.com");

    // 1. Resolve all unique hosts concurrently (cached for 60s)
    let dns_sem = Arc::new(tokio::sync::Semaphore::new(8));
    let mut dns_set = tokio::task::JoinSet::new();
    for (idx, host) in clean_domains.iter().cloned().enumerate() {
        let sem = Arc::clone(&dns_sem);
        let resolver = dns_resolver.clone();
        dns_set.spawn(async move {
            let _permit = sem.acquire_owned().await.ok();
            let dns_rem = total_budget
                .saturating_sub(t_start.elapsed())
                .min(Duration::from_millis(2_000));
            let addrs = if dns_rem < Duration::from_millis(100) {
                Vec::new()
            } else {
                resolve_probe_host_cached(&host, resolver.as_deref(), dns_rem, dns_generation).await
            };
            (idx, host, addrs)
        });
    }
    let mut resolved: Vec<(usize, String, Vec<SocketAddr>)> = Vec::with_capacity(clean_domains.len());
    while let Some(res) = dns_set.join_next().await {
        if let Ok(item) = res {
            resolved.push(item);
        }
    }
    resolved.sort_by_key(|(idx, _, _)| *idx);

    let yt_addrs = resolved
        .iter()
        .find(|(_, h, _)| h == "www.youtube.com")
        .map(|(_, _, a)| a.clone())
        .unwrap_or_default();

    // 2. Run 24 KiB YouTube canary (when included) concurrently with per-domain PQ-TLS probes
    let cfg_ref = Arc::new(dpi_cfg);
    let yt_range_fut = async {
        let rem = total_budget.saturating_sub(t_start.elapsed());
        if has_yt_www && !yt_addrs.is_empty() && rem >= Duration::from_millis(200) {
            Some(
                probe_tls_range_once(
                    &yt_addrs,
                    "www.youtube.com",
                    "/",
                    CANARY_MIN_BODY_BYTES,
                    &cfg_ref,
                    tls_client,
                    rem.min(Duration::from_millis(6_000)),
                )
                .await,
            )
        } else {
            None
        }
    };

    let probe_sem = Arc::new(tokio::sync::Semaphore::new(6));
    let probes_fut = async {
        let mut pset = tokio::task::JoinSet::new();
        for (idx, host, addrs) in resolved {
            let sem = Arc::clone(&probe_sem);
            let cfg_clone = Arc::clone(&cfg_ref);
            pset.spawn(async move {
                if addrs.is_empty() {
                    return (
                        idx,
                        DomainProbeResult {
                            host,
                            ok: false,
                            pq_ok: false,
                            rtt_ms: 0,
                            error: "dns_failed".to_owned(),
                        },
                    );
                }
                let _permit = sem.acquire_owned().await.ok();
                let rem = total_budget.saturating_sub(t_start.elapsed());
                if rem < Duration::from_millis(200) {
                    return (
                        idx,
                        DomainProbeResult {
                            host,
                            ok: false,
                            pq_ok: false,
                            rtt_ms: 0,
                            error: "timeout".to_owned(),
                        },
                    );
                }
                let per_domain_budget = Duration::from_millis(2_400).min(rem);
                let (pq_ok, rtt_ms, err) =
                    probe_pq_tls_server_hello_timed(&addrs, &host, &cfg_clone, per_domain_budget)
                        .await;
                (
                    idx,
                    DomainProbeResult {
                        host,
                        ok: pq_ok,
                        pq_ok,
                        rtt_ms,
                        error: err.to_owned(),
                    },
                )
            });
        }
        let mut out = Vec::with_capacity(clean_domains.len());
        while let Some(res) = pset.join_next().await {
            if let Ok(item) = res {
                out.push(item);
            }
        }
        out.sort_by_key(|(idx, _)| *idx);
        out.into_iter().map(|(_, item)| item).collect::<Vec<_>>()
    };

    let (yt_range, mut domain_results) = tokio::join!(yt_range_fut, probes_fut);

    if has_yt_www
        && let Some(ref yr) = yt_range
        && !yr.success
        && let Some(yt_entry) = domain_results.iter_mut().find(|d| d.host == "www.youtube.com")
    {
        yt_entry.ok = false;
        yt_entry.pq_ok = false;
        yt_entry.error = yr.error.to_owned();
    }

    let domains_total = domain_results.len();
    let domains_passed = domain_results.iter().filter(|d| d.ok).count();
    let ok = domains_passed > 0;
    let yt_24k_ok = !has_yt_www || yt_range.as_ref().is_some_and(|r| r.success);
    let pq_tls_ok = domains_total > 0 && domains_passed * 100 >= domains_total * 60 && yt_24k_ok;
    let http_status = yt_range.as_ref().map(|r| r.http_status).unwrap_or(0);
    let body_bytes = yt_range.as_ref().map(|r| r.body_bytes).unwrap_or(0);
    let rtt_values: Vec<u32> = domain_results
        .iter()
        .filter(|d| d.ok && d.rtt_ms > 0)
        .map(|d| d.rtt_ms)
        .collect();
    let handshake_ms = if !rtt_values.is_empty() {
        let sum: u64 = rtt_values.iter().map(|&v| v as u64).sum();
        (sum / rtt_values.len() as u64) as u32
    } else {
        yt_range.as_ref().map(|r| r.handshake_ms).unwrap_or(0)
    };
    let error = if ok {
        String::new()
    } else {
        domain_results
            .iter()
            .find(|d| !d.error.is_empty())
            .map(|d| d.error.clone())
            .unwrap_or_else(|| "all_domains_failed".to_owned())
    };

    CustomStrategyProbeReport {
        ok,
        pq_tls_ok,
        http_status,
        body_bytes,
        handshake_ms,
        total_ms: t_start.elapsed().as_millis() as u64,
        groups: group_count,
        error,
        warnings,
        domains_passed,
        domains_total,
        domain_results,
    }
}

async fn probe_custom_dsl_fast(
    raw_args: &str,
    is_mobile: bool,
    dns_resolver: Option<&SmartDnsResolver>,
    tls_client: Arc<ClientConfig>,
    timeout_ms: u64,
    dns_generation: u64,
) -> CustomStrategyProbeReport {
    let mut parsed = match vela_dpi::parse_byedpi_strategy(raw_args) {
        Ok(p) => p,
        Err(err) => {
            return CustomStrategyProbeReport {
                ok: false,
                pq_tls_ok: false,
                http_status: 0,
                body_bytes: 0,
                handshake_ms: 0,
                total_ms: 0,
                groups: 0,
                error: err,
                warnings: Vec::new(),
                domains_passed: 0,
                domains_total: 0,
                domain_results: Vec::new(),
            };
        }
    };
    for grp in &mut parsed.groups {
        grp.host_cache = Some(false);
    }
    let groups = vela_dpi::build_genomes_from_dsl(&parsed, &vela_dpi::DpiUserOverrides::default());
    let group_count = groups.len();
    let warnings = parsed.warnings;

    let t_start = Instant::now();
    let total_budget = Duration::from_millis(timeout_ms.clamp(2_000, 25_000));
    let dns_budget = total_budget.min(Duration::from_millis(2_800));
    let addrs =
        resolve_probe_host_cached("www.youtube.com", dns_resolver, dns_budget, dns_generation).await;
    if addrs.is_empty() {
        return CustomStrategyProbeReport {
            ok: false,
            pq_tls_ok: false,
            http_status: 0,
            body_bytes: 0,
            handshake_ms: 0,
            total_ms: t_start.elapsed().as_millis() as u64,
            groups: group_count,
            error: "dns_resolve_failed".to_owned(),
            warnings,
            domains_passed: 0,
            domains_total: 0,
            domain_results: Vec::new(),
        };
    }

    let dpi_cfg = DpiRuntimeConfig {
        preset: DpiProfilePreset::AutoBalanced,
        is_mobile,
        connect_timeout: Duration::from_millis(2_000),
        first_reply_timeout: Duration::from_millis(2_200),
        groups,
    };
    let phase1_budget = total_budget.saturating_sub(t_start.elapsed());
    let out = if phase1_budget < Duration::from_millis(200) {
        err_outcome(t_start, "timeout")
    } else {
        probe_tls_range_once(
            &addrs,
            "www.youtube.com",
            "/",
            CANARY_MIN_BODY_BYTES,
            &dpi_cfg,
            tls_client,
            phase1_budget,
        )
        .await
    };

    let (pq_tls_ok, domain_results) = if out.success {
        let mut pq_addrs = Vec::with_capacity(addrs.len());
        if let Some(w) = out.winning_addr {
            pq_addrs.push(w);
        }
        for a in addrs {
            if out.winning_addr != Some(a) {
                pq_addrs.push(a);
            }
        }
        let gv_dns_budget = total_budget
            .saturating_sub(t_start.elapsed())
            .min(Duration::from_millis(1_500));
        let gv_addrs = if gv_dns_budget < Duration::from_millis(100) {
            Vec::new()
        } else {
            resolve_probe_host_cached("redirector.googlevideo.com", dns_resolver, gv_dns_budget, dns_generation)
                .await
        };
        let phase2_budget = total_budget
            .saturating_sub(t_start.elapsed())
            .min(Duration::from_millis(2_800));
        let ((yt_pq, yt_rtt, yt_err), (gv_pq, gv_rtt, gv_err)) = if phase2_budget
            < Duration::from_millis(200)
        {
            ((false, 0u32, "timeout"), (false, 0u32, "timeout"))
        } else {
            tokio::join!(
                probe_pq_tls_server_hello_timed(
                    &pq_addrs,
                    "www.youtube.com",
                    &dpi_cfg,
                    phase2_budget,
                ),
                async {
                    if gv_addrs.is_empty() {
                        (false, 0u32, "dns_failed")
                    } else {
                        probe_pq_tls_server_hello_timed(
                            &gv_addrs,
                            "redirector.googlevideo.com",
                            &dpi_cfg,
                            phase2_budget,
                        )
                        .await
                    }
                }
            )
        };
        let results = vec![
            DomainProbeResult {
                host: "www.youtube.com".to_owned(),
                ok: out.success,
                pq_ok: yt_pq,
                rtt_ms: yt_rtt.max(out.handshake_ms),
                error: yt_err.to_owned(),
            },
            DomainProbeResult {
                host: "redirector.googlevideo.com".to_owned(),
                ok: gv_pq,
                pq_ok: gv_pq,
                rtt_ms: gv_rtt,
                error: gv_err.to_owned(),
            },
        ];
        (yt_pq && gv_pq, results)
    } else {
        let results = vec![
            DomainProbeResult {
                host: "www.youtube.com".to_owned(),
                ok: false,
                pq_ok: false,
                rtt_ms: out.handshake_ms,
                error: out.error.to_owned(),
            },
            DomainProbeResult {
                host: "redirector.googlevideo.com".to_owned(),
                ok: false,
                pq_ok: false,
                rtt_ms: 0,
                error: "skipped".to_owned(),
            },
        ];
        (false, results)
    };
    let domains_total = domain_results.len();
    let domains_passed = domain_results.iter().filter(|d| d.ok).count();

    CustomStrategyProbeReport {
        ok: out.success,
        pq_tls_ok,
        http_status: out.http_status,
        body_bytes: out.body_bytes,
        handshake_ms: out.handshake_ms,
        total_ms: out.total_ms,
        groups: group_count,
        error: out.error.to_owned(),
        warnings,
        domains_passed,
        domains_total,
        domain_results,
    }
}

pub fn build_production_tls_config() -> ClientConfig {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    #[expect(
        deprecated,
        reason = "ring provider compiles cleanly across all 4 Android NDK ABIs without CMake/NASM"
    )]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("TLS 1.2/1.3 versions must be valid")
        .with_root_certificates(roots)
        .with_no_client_auth()
}

pub fn curated_candidate_cascades(
    preferred: DpiProfilePreset,
    is_mobile: bool,
) -> Vec<ProbeCandidate> {
    let env_preset = if is_mobile {
        DpiProfilePreset::MobileLte
    } else if matches!(preferred, DpiProfilePreset::MobileLte) {
        DpiProfilePreset::AutoBalanced
    } else {
        preferred
    };
    let auto_2_3_5 = FakeTtlMode::AutoTtl {
        delta: 2,
        min_ttl: 3,
        max_ttl: 5,
    };
    let mut raw = Vec::new();

    // Wave 1 (4 parallel, all OOB-free & fast): Flowseal multi-rec first (zero low-TTL RTO), PQ-TLS SNI double-disorder, TinyMss multi-rec, PureDisorderS3
    raw.push(ProbeCandidate {
        preset: DpiProfilePreset::AutoBalanced,
        groups: vec![DpiStrategyGenome {
            label: "flowseal_multirec_split".into(),
            split_mode: SplitMode::FlowsealMultiRecSplit,
            tls_record_split: true,
            fake_ttl: FakeTtlMode::None,
            anti_throttle_16kb_window: false,
            drop_sack_cbpf: false,
            quic_v2_upgrade: true,
            custom_plan: None,
        }],
    });
    raw.push(ProbeCandidate {
        preset: DpiProfilePreset::AutoBalanced,
        groups: vec![DpiStrategyGenome {
            label: "sni_double_disorder_clean".into(),
            split_mode: SplitMode::HostFakeSplitMidSld,
            tls_record_split: true,
            fake_ttl: FakeTtlMode::None,
            anti_throttle_16kb_window: false,
            drop_sack_cbpf: false,
            quic_v2_upgrade: true,
            custom_plan: None,
        }],
    });
    raw.push(ProbeCandidate {
        preset: DpiProfilePreset::AutoBalanced,
        groups: vec![DpiStrategyGenome {
            label: "tiny_mss_multirec".into(),
            split_mode: SplitMode::TinyMssMultiRec,
            tls_record_split: true,
            fake_ttl: FakeTtlMode::None,
            anti_throttle_16kb_window: false,
            drop_sack_cbpf: false,
            quic_v2_upgrade: true,
            custom_plan: None,
        }],
    });
    raw.push(ProbeCandidate {
        preset: env_preset,
        groups: vec![DpiStrategyGenome {
            label: "pure_disorder_s3".into(),
            split_mode: SplitMode::PureDisorderS3,
            tls_record_split: false,
            fake_ttl: FakeTtlMode::None,
            anti_throttle_16kb_window: false,
            drop_sack_cbpf: false,
            quic_v2_upgrade: true,
            custom_plan: None,
        }],
    });

    // Wave 2 (parallel, runs when Wave 1 fails OR passes only short non-PQ ClientHello):
    // TinyMss+16KB, SNI DoubleDisorder+16KB, Google Chameleon AutoTTL-5, DisoobLowTtl, Mobile OOBSplitDisorder, HostFakeSniVmsplice
    raw.push(ProbeCandidate {
        preset: DpiProfilePreset::Aggressive16KbBypass,
        groups: vec![DpiStrategyGenome {
            label: "tiny_mss_double_disorder_16kb".into(),
            split_mode: SplitMode::TinyMssMultiRec,
            tls_record_split: true,
            fake_ttl: FakeTtlMode::None,
            anti_throttle_16kb_window: true,
            drop_sack_cbpf: false,
            quic_v2_upgrade: true,
            custom_plan: None,
        }],
    });
    raw.push(ProbeCandidate {
        preset: DpiProfilePreset::Aggressive16KbBypass,
        groups: vec![DpiStrategyGenome {
            label: "sni_double_disorder_16kb".into(),
            split_mode: SplitMode::HostFakeSplitMidSld,
            tls_record_split: true,
            fake_ttl: FakeTtlMode::None,
            anti_throttle_16kb_window: true,
            drop_sack_cbpf: false,
            quic_v2_upgrade: true,
            custom_plan: None,
        }],
    });
    raw.push(ProbeCandidate {
        preset: env_preset,
        groups: vec![DpiStrategyGenome {
            label: "chameleon_google_autottl5".into(),
            split_mode: SplitMode::FullFakeChameleon,
            tls_record_split: true,
            fake_ttl: auto_2_3_5,
            anti_throttle_16kb_window: false,
            drop_sack_cbpf: false,
            quic_v2_upgrade: true,
            custom_plan: None,
        }],
    });
    raw.push(ProbeCandidate {
        preset: env_preset,
        groups: vec![DpiStrategyGenome {
            label: "disoob_low_ttl_rec".into(),
            split_mode: SplitMode::DisoobLowTtl,
            tls_record_split: true,
            fake_ttl: FakeTtlMode::FixedTtl(1),
            anti_throttle_16kb_window: false,
            drop_sack_cbpf: false,
            quic_v2_upgrade: true,
            custom_plan: None,
        }],
    });
    if is_mobile
        || matches!(
            preferred,
            DpiProfilePreset::MobileLte | DpiProfilePreset::Aggressive16KbBypass
        )
    {
        raw.push(ProbeCandidate {
            preset: env_preset,
            groups: vec![DpiStrategyGenome {
                label: "oob_split_disorder_mobile".into(),
                split_mode: SplitMode::OobSplitDisorder,
                tls_record_split: true,
                fake_ttl: FakeTtlMode::None,
                anti_throttle_16kb_window: false,
                drop_sack_cbpf: false,
                quic_v2_upgrade: true,
                custom_plan: None,
            }],
        });
    }
    raw.push(ProbeCandidate {
        preset: env_preset,
        groups: vec![DpiStrategyGenome {
            label: "hostfakesni_vmsplice_autottl5".into(),
            split_mode: SplitMode::HostFakeSniVmsplice,
            tls_record_split: false,
            fake_ttl: auto_2_3_5,
            anti_throttle_16kb_window: false,
            drop_sack_cbpf: false,
            quic_v2_upgrade: true,
            custom_plan: None,
        }],
    });

    let mut seen_labels = HashSet::new();
    raw.into_iter()
        .filter(|c| validate_cascade_order(&c.groups).is_ok())
        .filter(|c| seen_labels.insert(c.groups[0].label.clone()))
        .take(10)
        .collect()
}

pub(crate) fn build_full_winning_cascade(
    preset: DpiProfilePreset,
    mut candidate_groups: Vec<DpiStrategyGenome>,
) -> Vec<DpiStrategyGenome> {
    if candidate_groups.is_empty() {
        return preset.build_cascade();
    }
    let winner = candidate_groups[0].clone();
    let mut full: Vec<DpiStrategyGenome> = Vec::with_capacity(4);
    for g in &candidate_groups {
        if full.len() >= 4 {
            break;
        }
        if full
            .iter()
            .any(|existing| existing.label == g.label || existing.split_mode == g.split_mode)
        {
            continue;
        }
        full.push(g.clone());
    }
    let fallback_pool: Vec<DpiStrategyGenome> = if winner.uses_fake() {
        let anti_16kb = winner.anti_throttle_16kb_window
            || matches!(preset, DpiProfilePreset::Aggressive16KbBypass);
        let auto_2_3_5 = FakeTtlMode::AutoTtl {
            delta: 2,
            min_ttl: 3,
            max_ttl: 5,
        };
        vec![
            DpiStrategyGenome {
                label: "hostfake_sni_vmsplice_fallback".into(),
                split_mode: SplitMode::HostFakeSniVmsplice,
                tls_record_split: true,
                fake_ttl: auto_2_3_5,
                anti_throttle_16kb_window: anti_16kb,
                drop_sack_cbpf: false,
                quic_v2_upgrade: true,
                custom_plan: None,
            },
            DpiStrategyGenome {
                label: "fake_offset1_chameleon_fallback".into(),
                split_mode: SplitMode::FakeOffset1Chameleon,
                tls_record_split: true,
                fake_ttl: auto_2_3_5,
                anti_throttle_16kb_window: anti_16kb,
                drop_sack_cbpf: false,
                quic_v2_upgrade: true,
                custom_plan: None,
            },
            DpiStrategyGenome {
                label: "chameleon_google_autottl5_fallback".into(),
                split_mode: SplitMode::FullFakeChameleon,
                tls_record_split: true,
                fake_ttl: auto_2_3_5,
                anti_throttle_16kb_window: anti_16kb,
                drop_sack_cbpf: false,
                quic_v2_upgrade: true,
                custom_plan: None,
            },
            DpiStrategyGenome {
                label: "disoob_low_ttl_fallback".into(),
                split_mode: SplitMode::DisoobLowTtl,
                tls_record_split: true,
                fake_ttl: FakeTtlMode::FixedTtl(1),
                anti_throttle_16kb_window: anti_16kb,
                drop_sack_cbpf: false,
                quic_v2_upgrade: true,
                custom_plan: None,
            },
        ]
    } else {
        preset.build_cascade()
    };
    for fallback in fallback_pool {
        if full.len() >= 4 {
            break;
        }
        if full.iter().any(|g| g.label == fallback.label || g.split_mode == fallback.split_mode) {
            continue;
        }
        full.push(fallback);
        if validate_cascade_order(&full).is_err() {
            full.pop();
        }
    }
    if full.is_empty() || validate_cascade_order(&full).is_err() {
        candidate_groups.truncate(1);
        if candidate_groups.is_empty() {
            return vec![winner];
        }
        return candidate_groups;
    }
    full
}

async fn resolve_screening_dns<Retry>(
    cancel_rx: &mut watch::Receiver<bool>,
    primary: impl Future<Output = Vec<SocketAddr>>,
    control: impl Future<Output = Vec<SocketAddr>>,
    retry_primary: impl FnOnce() -> Retry,
) -> Option<(Vec<SocketAddr>, Vec<SocketAddr>)>
where
    Retry: Future<Output = Vec<SocketAddr>>,
{
    if *cancel_rx.borrow() {
        return None;
    }
    tokio::select! {
        biased;
        _ = cancel_rx.changed() => None,
        resolved = async {
            let (mut primary, control) = tokio::join!(primary, control);
            if primary.is_empty() && !control.is_empty() {
                primary = retry_primary().await;
            }
            (primary, control)
        } => Some(resolved),
    }
}

pub async fn run_deterministic_canary_screening(
    cfg: &ProbeConfig,
    store: &mut TripletStore,
    tls_client: Arc<ClientConfig>,
    dns_resolver: Option<&SmartDnsResolver>,
    cancel_rx: watch::Receiver<bool>,
) -> ScreeningResult {
    screen_inner(cfg, store, tls_client, dns_resolver, cancel_rx, None).await
}

type PendingControl = tokio::sync::oneshot::Receiver<Vec<SocketAddr>>;

async fn resolve_dpi_dns<Retry: Future<Output = Vec<SocketAddr>>>(
    cancel_rx: &mut watch::Receiver<bool>,
    primary: impl Future<Output = Vec<SocketAddr>>,
    deferred: &mut Option<PendingControl>,
    retry: impl FnOnce() -> Retry,
) -> Option<(Vec<SocketAddr>, Vec<SocketAddr>)> {
    if *cancel_rx.borrow() {
        return None;
    }
    let addresses = tokio::select! {
        biased;
        _ = cancel_rx.changed() => return None,
        addresses = primary => addresses,
    };
    if !addresses.is_empty() {
        return Some((addresses, Vec::new()));
    }
    // The usual single retry requires a successful control lookup. Consume
    // exactly the outstanding lookup, never start another one.
    let rx = deferred.take()?;
    resolve_screening_dns(
        cancel_rx,
        std::future::ready(addresses),
        async { rx.await.unwrap_or_default() },
        retry,
    )
    .await
}

// Keep both futures in the caller's task. A cache hit or a cancelled scan
// drops the pending lookup immediately, without a detached resolver task.
async fn drive_control_dns<T, F: Future<Output = T>>(
    lookup: impl Future<Output = Vec<SocketAddr>>,
    screen: impl FnOnce(PendingControl) -> F,
) -> T {
    let (tx, rx) = tokio::sync::oneshot::channel();
    let work = screen(rx);
    tokio::pin!(work);
    tokio::select! {
        biased;
        result = &mut work => result,
        addresses = lookup => {
            let _ = tx.send(addresses);
            work.await
        }
    }
}

pub(super) async fn screen_for_session(
    cfg: &ProbeConfig,
    store: &mut TripletStore,
    tls_client: Arc<ClientConfig>,
    dns_resolver: Option<&SmartDnsResolver>,
    cancel_rx: watch::Receiver<bool>,
    overlap: bool,
) -> ScreeningResult {
    if overlap {
        let control = resolve_target_addrs(&cfg.control_target, dns_resolver, Duration::from_millis(1_500));
        drive_control_dns(control, |rx| {
            screen_inner(cfg, store, tls_client, dns_resolver, cancel_rx, Some(rx))
        }).await
    } else {
        run_deterministic_canary_screening(cfg, store, tls_client, dns_resolver, cancel_rx).await
    }
}

async fn screen_inner(
    cfg: &ProbeConfig,
    store: &mut TripletStore,
    tls_client: Arc<ClientConfig>,
    dns_resolver: Option<&SmartDnsResolver>,
    mut cancel_rx: watch::Receiver<bool>,
    mut deferred: Option<PendingControl>,
) -> ScreeningResult {
    let start = Instant::now();
    let deadline = Duration::from_millis(cfg.hard_cap_ms.min(TOTAL_RESCUE_HARD_CAP_MS));
    let epoch_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64);

    let dns_start = Instant::now();
    let primary = resolve_target_addrs(&cfg.primary_target, dns_resolver, Duration::from_millis(3_200));
    let retry = || resolve_target_addrs(&cfg.primary_target, dns_resolver, Duration::from_millis(1_500));
    let resolved = if deferred.is_some() {
        resolve_dpi_dns(&mut cancel_rx, primary, &mut deferred, retry).await
    } else {
        resolve_screening_dns(
            &mut cancel_rx,
            primary,
            resolve_target_addrs(&cfg.control_target, dns_resolver, Duration::from_millis(1_500)),
            retry,
        ).await
    };
    let Some((primary_addrs, control_addrs)) = resolved else {
        let elapsed_ms = start.elapsed().as_millis() as u64;
        emit_log(0, &format!("autopilot: cancelled during DNS elapsed={elapsed_ms}ms"));
        return cancelled_result(cfg, elapsed_ms);
    };

    emit_log(
        0,
        &format!(
            "autopilot: start transport={} mobile={} primary_ips={} control_ips={} dns_elapsed={}ms",
            crate::quality_scope::public_tag(&cfg.isp_asn),
            cfg.is_mobile,
            primary_addrs.len(),
            if deferred.is_some() { "deferred".to_owned() } else { control_addrs.len().to_string() },
            dns_start.elapsed().as_millis(),
        ),
    );

    if *cancel_rx.borrow() {
        emit_log(
            0,
            &format!("autopilot: cancelled elapsed={}ms", start.elapsed().as_millis()),
        );
        return cancelled_result(cfg, start.elapsed().as_millis() as u64);
    }

    if primary_addrs.is_empty() && control_addrs.is_empty() {
        emit_log(2, "autopilot: dns_failed (no resolved primary/control IPs)");
        let fallback_cascade = cfg.preferred_preset.build_cascade();
        let fallback_dsl = vela_dpi::format_cascade_as_dsl(&fallback_cascade);
        return ScreeningResult {
            diagnosis: NetworkDiagnosis::DnsFailed,
            winning_preset: cfg.preferred_preset,
            winning_cascade: fallback_cascade,
            synthesized_args: fallback_dsl,
            tspu_profile: "dns_failed".to_owned(),
            score_bps: 0,
            handshake_ms: 0,
            probe_rx_bytes: 0,
            recommend_warp: false,
            from_cache: false,
            elapsed_ms: start.elapsed().as_millis() as u64,
            verified_youtube_proxy_v4: None,
        };
    }

    let mut evidence = FailureEvidence::default();
    let mut pending_cache_miss = None;
    // 1. Check persisted triplet cache first (~300-800 ms verified fast-path) unless `force_rescan`
    if !cfg.force_rescan
        && let Some(cached) = store.lookup(&cfg.network_key, &cfg.isp_asn)
        && (!primary_addrs.is_empty() || cached.verified_yt_proxy_v4.is_some())
        && start.elapsed() + Duration::from_millis(CACHE_FASTPATH_TIMEOUT_MS) <= deadline
    {
        let cached_groups = cached.restored_cascade();
        let runtime_cfg = DpiRuntimeConfig::with_custom_groups(
            cached.preset,
            cfg.is_mobile,
            cached_groups.clone(),
        )
        .unwrap_or_else(|_| DpiRuntimeConfig::new(cached.preset, cfg.is_mobile));
        let fastpath_addrs: Vec<SocketAddr> = if let Some(proxy_ip) = cached.verified_yt_proxy_v4 {
            vec![SocketAddr::new(IpAddr::V4(proxy_ip), 443)]
        } else {
            primary_addrs.clone()
        };

        let outcome = tokio::select! {
            _ = cancel_rx.changed() => None,
            res = probe_tls_range_once(
                &fastpath_addrs,
                &cfg.primary_target.host,
                &cfg.primary_target.path,
                cfg.primary_target.min_body_bytes,
                &runtime_cfg,
                Arc::clone(&tls_client),
                Duration::from_millis(CACHE_FASTPATH_TIMEOUT_MS),
            ) => Some(res),
        };

        if let Some(out) = outcome {
            if *cancel_rx.borrow() {
                return cancelled_result(cfg, start.elapsed().as_millis() as u64);
            }
            const CACHE_HIT_MIN_SCORE_BPS: u64 = 16_384;
            const CACHE_HIT_MAX_HS_MS: u32 = 2_200;
            let score = if out.success {
                compute_strategy_score(out.body_bytes, out.total_ms, out.handshake_ms)
            } else {
                0
            };
            let won_on_backup_ip = out.winning_addr.is_some()
                && fastpath_addrs.first().copied() != out.winning_addr;
            let cache_hit_healthy = out.success
                && (won_on_backup_ip
                    || (score >= CACHE_HIT_MIN_SCORE_BPS && out.handshake_ms <= CACHE_HIT_MAX_HS_MS));
            if cache_hit_healthy {
                let effective_groups = if out.winning_group_idx > 0
                    && out.winning_group_idx < cached_groups.len()
                {
                    let promoted = cached_groups[out.winning_group_idx].clone();
                    emit_log(
                        0,
                        &format!(
                            "autopilot: cache hit promoted group[{}] ({}) over {}",
                            out.winning_group_idx, promoted.label, cached.genome.label
                        ),
                    );
                    build_full_winning_cascade(cached.preset, vec![promoted])
                } else {
                    cached_groups
                };
                let win_label = effective_groups[0].label.clone();
                emit_log(
                    0,
                    &format!(
                        "autopilot: cache hit label={win_label} rx={}B hs={}ms bps={score} yt_proxy={:?}",
                        out.body_bytes, out.handshake_ms, cached.verified_yt_proxy_v4
                    ),
                );
                let cached_dsl = vela_dpi::format_cascade_as_dsl(&effective_groups);
                let cached_profile = if !cached.tspu_signature.is_empty() {
                    cached.tspu_signature.clone()
                } else {
                    "cache_hit".to_owned()
                };
                store.record_success(StrategyTripletRecord {
                    network_key: cfg.network_key.clone(),
                    isp_asn: cfg.isp_asn.clone(),
                    preset: cached.preset,
                    genome: effective_groups[0].clone(),
                    score_bps: score,
                    handshake_ms: out.handshake_ms,
                    updated_epoch_ms: epoch_ms,
                    quality: Default::default(),
                    consecutive_failures: 0,
                    verified_yt_proxy_v4: cached.verified_yt_proxy_v4,
                    synthesized_dsl: cached_dsl.clone(),
                    backups: Some(effective_groups[1..].to_vec()),
                    tspu_signature: cached_profile.clone(),
                });
                return ScreeningResult {
                    diagnosis: NetworkDiagnosis::DpiBypassActive,
                    winning_preset: cached.preset,
                    winning_cascade: effective_groups,
                    synthesized_args: cached_dsl,
                    tspu_profile: cached_profile,
                    score_bps: score,
                    handshake_ms: out.handshake_ms,
                    probe_rx_bytes: out.body_bytes,
                    recommend_warp: false,
                    from_cache: true,
                    elapsed_ms: start.elapsed().as_millis() as u64,
                    verified_youtube_proxy_v4: cached.verified_yt_proxy_v4,
                };
            } else {
                let reason = if out.success { "degraded_cache_hit" } else { out.error };
                emit_log(
                    1,
                    &format!(
                        "autopilot: cache miss label={} http={} rx={}B hs={}ms bps={score} ms={} err={reason}",
                        cached.genome.label, out.http_status, out.body_bytes, out.handshake_ms, out.total_ms
                    ),
                );
                // A short complete page or server outage does not disprove a cached strategy.
                if out.inconclusive_http() {
                    evidence.observe(&out, cfg.primary_target.min_body_bytes);
                } else if out.failed_transfer()
                    && store.lookup_exact(&cfg.network_key, &cfg.isp_asn).is_some()
                {
                    // A suggestion borrowed from another network must never
                    // penalize that network or an unrelated local entry.
                    pending_cache_miss = Some(cached.genome.label);
                }
            }
        } else {
            emit_log(
                0,
                &format!("autopilot: cancelled elapsed={}ms", start.elapsed().as_millis()),
            );
            return cancelled_result(cfg, start.elapsed().as_millis() as u64);
        }
    }

    // Commit only after another candidate transferred enough data or an
    // independent HTTPS control succeeded. A later success resets this streak.
    let confirm_cache_miss = |store: &mut TripletStore| {
        if let Some(label) = &pending_cache_miss {
            store.record_failure(&cfg.network_key, &cfg.isp_asn, label);
            emit_log(1, &format!("autopilot: confirmed cache miss label={label}"));
        }
    };

    // 2. Bounded parallel canary wave across curated DPI cascades + concurrent ICMP TTL probe
    let candidates = curated_candidate_cascades(cfg.preferred_preset, cfg.is_mobile);
    let mut best_win: Option<(ProbeCandidate, ProbeOutcome, u64, u64)> = None;
    let mut all_observations: Vec<(ProbeCandidate, ProbeOutcome, u64, u64)> = Vec::new();

    let mut ttl_probe_task = primary_addrs.first().map(|addr| {
        let ip = addr.ip();
        AbortOnDropHandle::new(tokio::spawn(async move {
            tokio::time::timeout(
                Duration::from_millis(250),
                vela_dpi::autottl::probe_icmp_in_ttl(ip),
            )
            .await
            .ok()
            .flatten()
        }))
    });

    if !primary_addrs.is_empty() {
        let mut global_idx = 0usize;
        for wave in candidates.chunks(WAVE_CONCURRENCY) {
            if evidence.inconclusive_status == Some(429) {
                break;
            }
            if *cancel_rx.borrow() {
                emit_log(
                    0,
                    &format!("autopilot: cancelled elapsed={}ms", start.elapsed().as_millis()),
                );
                return cancelled_result(cfg, start.elapsed().as_millis() as u64);
            }
            let remaining = deadline.saturating_sub(start.elapsed());
            if remaining < Duration::from_millis(1_200) {
                break;
            }
            let wave_budget = remaining.min(Duration::from_millis(PER_CANDIDATE_TIMEOUT_MS));

            let mut join_set = tokio::task::JoinSet::new();
            for cand in wave {
                let mut addrs = primary_addrs.clone();
                if addrs.len() > 1 {
                    let rot = global_idx % addrs.len();
                    addrs.rotate_left(rot);
                }
                global_idx += 1;
                let host = cfg.primary_target.host.clone();
                let path = cfg.primary_target.path.clone();
                let min_bytes = cfg.primary_target.min_body_bytes;
                let cand_clone = cand.clone();
                let tls = Arc::clone(&tls_client);
                let is_mobile = cfg.is_mobile;
                let scan_start = start;
                let scan_deadline = deadline;
                join_set.spawn(async move {
                    let r_cfg = DpiRuntimeConfig::with_custom_groups(
                        cand_clone.preset,
                        is_mobile,
                        cand_clone.groups.clone(),
                    )
                    .unwrap_or_else(|_| DpiRuntimeConfig::new(cand_clone.preset, is_mobile));
                    let mut out = probe_tls_range_once(
                        &addrs,
                        &host,
                        &path,
                        min_bytes,
                        &r_cfg,
                        tls,
                        wave_budget,
                    )
                    .await;
                    if out.success {
                        let mut pq_addrs = Vec::with_capacity(addrs.len());
                        if let Some(win_ip) = out.winning_addr {
                            pq_addrs.push(win_ip);
                        }
                        for &a in &addrs {
                            if out.winning_addr != Some(a) {
                                pq_addrs.push(a);
                            }
                        }
                        let pq_budget = scan_deadline
                            .saturating_sub(scan_start.elapsed())
                            .min(Duration::from_millis(2_500));
                        out.pq_tls_ok =
                            probe_pq_tls_server_hello(&pq_addrs, &host, &r_cfg, pq_budget).await;
                    }
                    (cand_clone, out)
                });
            }

            // Early Wave completion: as soon as any candidate passes PQ-TLS, wait at most 450 ms
            // for faster peers in the same wave, then abort lagging candidates (e.g. pure_disorder_s3).
            let mut grace_deadline: Option<Instant> = None;
            loop {
                if join_set.is_empty() {
                    break;
                }
                let next_res = if let Some(gd) = grace_deadline {
                    let Some(rem) = gd.checked_duration_since(Instant::now()) else {
                        join_set.abort_all();
                        break;
                    };
                    tokio::select! {
                        _ = cancel_rx.changed() => {
                            join_set.abort_all();
                            emit_log(
                                0,
                                &format!("autopilot: cancelled elapsed={}ms", start.elapsed().as_millis()),
                            );
                            return cancelled_result(cfg, start.elapsed().as_millis() as u64);
                        }
                        res = tokio::time::timeout(rem, join_set.join_next()) => {
                            match res {
                                Ok(Some(item)) => item,
                                Ok(None) => break,
                                Err(_) => {
                                    join_set.abort_all();
                                    break;
                                }
                            }
                        }
                    }
                } else {
                    tokio::select! {
                        _ = cancel_rx.changed() => {
                            join_set.abort_all();
                            emit_log(
                                0,
                                &format!("autopilot: cancelled elapsed={}ms", start.elapsed().as_millis()),
                            );
                            return cancelled_result(cfg, start.elapsed().as_millis() as u64);
                        }
                        opt = join_set.join_next() => match opt {
                            Some(item) => item,
                            None => break,
                        },
                    }
                };
                match next_res {
                    Ok((cand, out)) => {
                        let lbl = cand.groups.first().map(|g| g.label.as_str()).unwrap_or("?");
                        let hex_suffix = if !out.success && !out.init_rx_hex.is_empty() {
                            format!(" rx_hex={}", out.init_rx_hex)
                        } else {
                            String::new()
                        };
                        emit_log(
                            if out.success { 0 } else { 1 },
                            &format!(
                                "autopilot: cand={} ok={} pq_ok={} http={} rx={}B init_rx={}B pump_rx={}B ms={} err={}{}",
                                lbl, out.success, out.pq_tls_ok, out.http_status, out.body_bytes, out.init_rx_bytes, out.pump_rx_bytes, out.total_ms, out.error, hex_suffix
                            ),
                        );
                        evidence.observe(&out, cfg.primary_target.min_body_bytes);
                        if out.success {
                            let score =
                                compute_strategy_score(out.body_bytes, out.total_ms, out.handshake_ms);
                            let full_mss_clean = matches!(
                                cand.groups.first().map(|g| g.split_mode),
                                Some(SplitMode::FlowsealMultiRecSplit | SplitMode::HostFakeSplitMidSld)
                            );
                            let base_rank = if full_mss_clean {
                                score.saturating_mul(130) / 100
                            } else {
                                score
                            };
                            let rank_score = if out.pq_tls_ok {
                                base_rank.saturating_mul(2)
                            } else {
                                base_rank
                            };
                            let replace = best_win.as_ref().is_none_or(|(_, prev_out, _, prev_rank)| {
                                (out.pq_tls_ok, rank_score) > (prev_out.pq_tls_ok, *prev_rank)
                            });
                            if replace {
                                best_win = Some((cand.clone(), out.clone(), score, rank_score));
                            }
                            let is_flowseal_clean = cand
                                .groups
                                .first()
                                .is_some_and(|g| g.split_mode == SplitMode::FlowsealMultiRecSplit);
                            all_observations.push((cand, out.clone(), score, rank_score));
                            if out.pq_tls_ok && grace_deadline.is_none() {
                                let grace_ms = if cfg.is_mobile && is_flowseal_clean {
                                    850
                                } else {
                                    450
                                };
                                grace_deadline = Some(Instant::now() + Duration::from_millis(grace_ms));
                            }
                        } else {
                            all_observations.push((cand, out, 0, 0));
                        }
                    }
                    Err(join_err) => {
                        if !join_err.is_cancelled() {
                            emit_log(2, &format!("autopilot: candidate join error: {join_err}"));
                        }
                    }
                }
            }

            if best_win.as_ref().is_some_and(|(_, w_out, _, _)| w_out.pq_tls_ok) {
                break;
            }
        }
    }

    let measured_in_ttl = match ttl_probe_task.as_mut().and_then(AbortOnDropHandle::take) {
        Some(h) => tokio::time::timeout(Duration::from_millis(60), h)
            .await
            .ok()
            .and_then(|r| r.ok())
            .flatten(),
        None => None,
    };

    if *cancel_rx.borrow() {
        emit_log(
            0,
            &format!("autopilot: cancelled elapsed={}ms", start.elapsed().as_millis()),
        );
        return cancelled_result(cfg, start.elapsed().as_millis() as u64);
    }
    if let Some((winner, out, score, _rank)) = best_win {
        let (win_preset, full_cascade, synthesized_args, tspu_profile, score, hs, rx) =
            if let Some(synth) = crate::synthesizer::analyze_and_synthesize(
                &all_observations,
                measured_in_ttl,
                winner.preset,
                cfg.is_mobile,
            ) {
                (synth.preset, synth.cascade, synth.dsl_args, synth.tspu_profile,
                 synth.score_bps, synth.handshake_ms, synth.probe_rx_bytes)
            } else {
                let c = build_full_winning_cascade(winner.preset, winner.groups);
                let dsl = vela_dpi::format_cascade_as_dsl(&c);
                (winner.preset, c, dsl, "direct_win".to_owned(), score, out.handshake_ms, out.body_bytes)
            };
        emit_log(
            0,
            &format!(
                "autopilot: winner label={} preset={} groups={} rx={}B hs={}ms bps={score} profile={tspu_profile} dsl={synthesized_args}",
                full_cascade[0].label,
                win_preset.as_str(),
                full_cascade.len(),
                rx,
                hs
            ),
        );
        confirm_cache_miss(store);
        store.record_success(StrategyTripletRecord {
            network_key: cfg.network_key.clone(),
            isp_asn: cfg.isp_asn.clone(),
            preset: win_preset,
            genome: full_cascade[0].clone(),
            backups: Some(full_cascade[1..].to_vec()),
            score_bps: score,
            handshake_ms: hs,
            updated_epoch_ms: epoch_ms,
            quality: Default::default(),
            consecutive_failures: 0,
            verified_yt_proxy_v4: None,
            synthesized_dsl: synthesized_args.clone(),
            tspu_signature: tspu_profile.clone(),
        });
        return ScreeningResult {
            diagnosis: NetworkDiagnosis::DpiBypassActive,
            winning_preset: win_preset,
            winning_cascade: full_cascade,
            synthesized_args,
            tspu_profile,
            score_bps: score,
            handshake_ms: hs,
            probe_rx_bytes: rx,
            recommend_warp: false,
            from_cache: false,
            elapsed_ms: start.elapsed().as_millis() as u64,
            verified_youtube_proxy_v4: None,
        };
    }

    // 3. All direct DPI strategies failed: verify domestic control before Smart-DNS rescue / diagnosis
    let control_addrs = if let Some(rx) = deferred {
        tokio::select! {
            biased;
            _ = cancel_rx.changed() => return cancelled_result(cfg, start.elapsed().as_millis() as u64),
            addresses = rx => addresses.unwrap_or_default(),
        }
    } else {
        control_addrs
    };
    let ctrl_budget = deadline
        .saturating_sub(start.elapsed())
        .min(Duration::from_millis(CONTROL_TIMEOUT_MS));
    let control = tokio::select! {
        biased;
        _ = cancel_rx.changed() => {
            let elapsed_ms = start.elapsed().as_millis() as u64;
            emit_log(0, &format!("autopilot: cancelled during control HTTPS elapsed={elapsed_ms}ms"));
            return cancelled_result(cfg, elapsed_ms);
        }
        result = check_control_https(
            &control_addrs,
            &cfg.control_target.host,
            &cfg.control_target.path,
            cfg.control_target.min_body_bytes,
            cfg.is_mobile,
            Arc::clone(&tls_client),
            ctrl_budget,
        ) => result,
    };
    let control_ok = control == ControlCheck::Verified;

    // 3b. YouTube Smart-DNS SNI-Proxy Rescue if direct paths failed and network is online (`control_ok`)
    if control_ok
        && evidence.inconclusive_status.is_none()
        && let Some(resolver) = dns_resolver
        && start.elapsed() + Duration::from_millis(6_000) <= deadline
        && !*cancel_rx.borrow()
    {
        // Keep the nested DNS transports out of the main screening future.
        let discovery = Box::pin(resolver.discover_youtube_sni_proxies(cfg.is_mobile));
        let Some(proxies) = await_proxy_step(&mut cancel_rx, discovery).await else {
            return cancelled_result(cfg, start.elapsed().as_millis() as u64);
        };
        let preview: Vec<String> = proxies
            .iter()
            .map(|(h, ip)| format!("{h}={ip}"))
            .collect();
        emit_log(
            0,
            &format!(
                "autopilot: smartdns discovered {} youtube proxies: [{}]",
                proxies.len(),
                preview.join(",")
            ),
        );
        if !proxies.is_empty() && start.elapsed() + Duration::from_millis(1_500) <= deadline {
            let proxy_budget = deadline
                .saturating_sub(start.elapsed())
                .min(Duration::from_millis(4_200));
            let mut proxy_handles = AbortHandlesOnDrop(Vec::new());
            for (provider, proxy_ip) in proxies.into_iter().take(3) {
                if *cancel_rx.borrow() || cancel_rx.has_changed().is_err() {
                    return cancelled_result(cfg, start.elapsed().as_millis() as u64);
                }
                let host = cfg.primary_target.host.clone();
                let path = cfg.primary_target.path.clone();
                let min_bytes = cfg.primary_target.min_body_bytes;
                let is_mobile = cfg.is_mobile;
                let tls = Arc::clone(&tls_client);
                proxy_handles.0.push(tokio::spawn(async move {
                    let r_cfg = DpiRuntimeConfig::new(DpiProfilePreset::AutoBalanced, is_mobile);
                    let addr = [SocketAddr::new(IpAddr::V4(proxy_ip), 443)];
                    let out = probe_tls_range_once(
                        &addr,
                        &host,
                        &path,
                        min_bytes,
                        &r_cfg,
                        tls,
                        proxy_budget,
                    )
                    .await;
                    (provider, proxy_ip, out)
                }));
            }
            let mut proxy_win: Option<(String, Ipv4Addr, ProbeOutcome, u64)> = None;
            let Some(results) = await_proxy_step(&mut cancel_rx, proxy_handles.collect()).await else {
                return cancelled_result(cfg, start.elapsed().as_millis() as u64);
            };
            for (provider, proxy_ip, out) in results {
                evidence.observe(&out, cfg.primary_target.min_body_bytes);
                if out.success {
                    let score =
                        compute_strategy_score(out.body_bytes, out.total_ms, out.handshake_ms);
                    if proxy_win
                        .as_ref()
                        .is_none_or(|(_, _, _, prev_score)| score > *prev_score)
                    {
                        proxy_win = Some((provider, proxy_ip, out, score));
                    }
                }
            }
            if let Some((provider, proxy_ip, out, score)) = proxy_win {
                if *cancel_rx.borrow() {
                    return cancelled_result(cfg, start.elapsed().as_millis() as u64);
                }
                emit_log(
                    0,
                    &format!(
                        "autopilot: smartdns proxy WIN dns={provider} ip={proxy_ip} rx={}B hs={}ms",
                        out.body_bytes, out.handshake_ms
                    ),
                );
                let win_preset = if cfg.is_mobile {
                    DpiProfilePreset::MobileLte
                } else {
                    DpiProfilePreset::AutoBalanced
                };
                let win_cascade = win_preset.build_cascade();
                let win_dsl = vela_dpi::format_cascade_as_dsl(&win_cascade);
                let win_sig = "smartdns_proxy".to_owned();
                confirm_cache_miss(store);
                store.record_success(StrategyTripletRecord {
                    network_key: cfg.network_key.clone(),
                    isp_asn: cfg.isp_asn.clone(),
                    preset: win_preset,
                    genome: win_cascade[0].clone(),
                    backups: Some(win_cascade[1..].to_vec()),
                    score_bps: score,
                    handshake_ms: out.handshake_ms,
                    updated_epoch_ms: epoch_ms,
                    quality: Default::default(),
                    consecutive_failures: 0,
                    verified_yt_proxy_v4: Some(proxy_ip),
                    synthesized_dsl: win_dsl.clone(),
                    tspu_signature: win_sig.clone(),
                });
                return ScreeningResult {
                    diagnosis: NetworkDiagnosis::DpiBypassActive,
                    winning_preset: win_preset,
                    winning_cascade: win_cascade,
                    synthesized_args: win_dsl,
                    tspu_profile: win_sig,
                    score_bps: score,
                    handshake_ms: out.handshake_ms,
                    probe_rx_bytes: out.body_bytes,
                    recommend_warp: false,
                    from_cache: false,
                    elapsed_ms: start.elapsed().as_millis() as u64,
                    verified_youtube_proxy_v4: Some(proxy_ip),
                };
            }
        }
    }

    if *cancel_rx.borrow() {
        return cancelled_result(cfg, start.elapsed().as_millis() as u64);
    }
    if control_ok && !primary_addrs.is_empty() && evidence.inconclusive_status.is_none() {
        confirm_cache_miss(store);
    }
    let (diagnosis, recommend_warp) =
        diagnose_failed_screening(primary_addrs.is_empty(), control, &evidence);
    let control_attempted = control.attempted();
    let best_rx_bytes = evidence.best_rx_bytes;

    emit_log(
        2,
        &format!(
            "autopilot: no DPI winner -> diag={} control_ok={} control_attempted={control_attempted} best_rx={}B recommend_warp={recommend_warp} elapsed={}ms control={control:?} inconclusive_http={:?}",
            diagnosis.as_str(),
            control_ok,
            best_rx_bytes,
            start.elapsed().as_millis(),
            evidence.inconclusive_status
        ),
    );

    let fallback_cascade = cfg.preferred_preset.build_cascade();
    let fallback_dsl = vela_dpi::format_cascade_as_dsl(&fallback_cascade);
    ScreeningResult {
        diagnosis,
        winning_preset: cfg.preferred_preset,
        winning_cascade: fallback_cascade,
        synthesized_args: fallback_dsl,
        tspu_profile: diagnosis.as_str().to_owned(),
        score_bps: 0,
        handshake_ms: 0,
        probe_rx_bytes: best_rx_bytes,
        recommend_warp,
        from_cache: false,
        elapsed_ms: start.elapsed().as_millis() as u64,
        verified_youtube_proxy_v4: None,
    }
}

#[derive(Default)]
struct ProbeProgress {
    stage: AtomicU8, // 0=connect, 1=tls_hs, 2=http_hdr, 3=http_body
    http_status: AtomicU16,
    body_bytes: AtomicUsize,
    handshake_ms: AtomicU32,
    init_rx_bytes: AtomicUsize,
    pump_rx_bytes: AtomicUsize,
    init_rx_preview: parking_lot::Mutex<String>,
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct AbortOnDropHandle<T>(Option<tokio::task::JoinHandle<T>>);

impl<T> AbortOnDropHandle<T> {
    fn new(handle: tokio::task::JoinHandle<T>) -> Self {
        Self(Some(handle))
    }

    fn take(&mut self) -> Option<tokio::task::JoinHandle<T>> {
        self.0.take()
    }
}

impl<T> Drop for AbortOnDropHandle<T> {
    fn drop(&mut self) {
        if let Some(h) = self.0.take() {
            h.abort();
        }
    }
}

// The coordinator owns the sender for the lifetime of a scan. A closed
// channel cancels the operation just like the other screening phases.
async fn await_proxy_step<T>(
    cancel_rx: &mut watch::Receiver<bool>,
    step: impl Future<Output = T>,
) -> Option<T> {
    if *cancel_rx.borrow() {
        return None;
    }
    tokio::select! {
        biased;
        _ = cancel_rx.changed() => None,
        value = step => Some(value),
    }
}

struct AbortHandlesOnDrop<T>(Vec<tokio::task::JoinHandle<T>>);

impl<T> AbortHandlesOnDrop<T> {
    async fn collect(mut self) -> Vec<T> {
        let mut results = Vec::with_capacity(self.0.len());
        // Keep even the currently awaited task inside the abort guard.
        for handle in &mut self.0 {
            if let Ok(result) = handle.await {
                results.push(result);
            }
        }
        results
    }
}

impl<T> Drop for AbortHandlesOnDrop<T> {
    fn drop(&mut self) {
        for h in &self.0 {
            h.abort();
        }
    }
}

/// Plain protected HTTPS probe for domestic control targets (`ya.ru`) without DPI desync.
pub async fn probe_control_https_once(
    target_addrs: &[SocketAddr],
    host: &str,
    path: &str,
    min_body_bytes: usize,
    is_mobile: bool,
    tls_client: Arc<ClientConfig>,
    timeout_budget: Duration,
) -> bool {
    check_control_https(
        target_addrs, host, path, min_body_bytes, is_mobile, tls_client, timeout_budget,
    ).await == ControlCheck::Verified
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ControlCheck {
    MissingDns,
    Skipped,
    NoRoute,
    Inconclusive,
    Verified,
}

impl ControlCheck {
    fn attempted(self) -> bool {
        !matches!(self, Self::MissingDns | Self::Skipped)
    }
}

// Both attempts live inside the screening future. Returning a winner or cancelling
// the scan drops the other socket immediately, including during TLS negotiation.
async fn check_control_https(
    target_addrs: &[SocketAddr],
    host: &str,
    path: &str,
    min_body_bytes: usize,
    is_mobile: bool,
    tls_client: Arc<ClientConfig>,
    timeout_budget: Duration,
) -> ControlCheck {
    let Some(&first) = target_addrs.first() else {
        return ControlCheck::MissingDns;
    };
    if timeout_budget < Duration::from_millis(250) {
        return ControlCheck::Skipped;
    }
    let Ok(server_name) = ServerName::try_from(host.to_owned()) else {
        return ControlCheck::Skipped;
    };
    let clean_path = if path.starts_with('/') { path } else { "/" };
    let connector = TlsConnector::from(tls_client);
    let deadline = tokio::time::Instant::now() + timeout_budget;
    let attempt = async |addr: SocketAddr, slot: u8| {
        let start = Instant::now();
        let result = tokio::time::timeout_at(deadline, async {
            let tcp = connect_protected_tcp(
                addr,
                Duration::from_millis(1_800),
                ConnectedSocketOptions {
                    is_mobile,
                    apply_window_clamp_443: false,
                    apply_drop_sack_cbpf: false,
                    tiny_mss_443: false,
                    ..ConnectedSocketOptions::default()
                },
            )
            .await
            .map_err(|err| match err.kind() {
                std::io::ErrorKind::NetworkUnreachable | std::io::ErrorKind::NotConnected => "no_route",
                std::io::ErrorKind::TimedOut => "connect_timeout",
                _ => "tcp_connect",
            })?;
            let mut tls = connector
                .connect(server_name.clone(), tcp)
                .await
                .map_err(|_| "tls_handshake")?;
            let req = format!(
                "GET {clean_path} HTTP/1.1\r\nHost: {host}\r\nAccept-Encoding: identity\r\nConnection: close\r\nUser-Agent: VelaMirel/1.0\r\n\r\n"
            );
            tls.write_all(req.as_bytes())
                .await
                .map_err(|_| "http_write")?;
            tls.flush().await.map_err(|_| "http_flush")?;

            let mut raw = Vec::with_capacity(2048);
            let mut buf = [0u8; 4096];
            let mut header_done = false;
            let mut status = 0u16;
            let mut body_len = 0usize;
            while let Ok(n) = tls.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                if !header_done {
                    raw.extend_from_slice(&buf[..n]);
                    if let Some(hdr_end) = find_header_end(&raw) {
                        header_done = true;
                        status = parse_http_status(&raw[..hdr_end]);
                        body_len = body_len.saturating_add(raw.len().saturating_sub(hdr_end));
                    } else if raw.len() > 16 * 1024 {
                        return Err("hdr_overflow");
                    }
                } else {
                    body_len = body_len.saturating_add(n);
                }
                if header_done && body_len >= min_body_bytes {
                    break;
                }
            }
            if !header_done {
                return Err("no_http_header");
            }
            Ok::<_, &'static str>((status, body_len))
        }).await;
        let (verdict, status, body_len, err) = match result {
            Ok(Ok((status, bytes))) if (200..400).contains(&status) && bytes >= min_body_bytes =>
                (ControlCheck::Verified, status, bytes, ""),
            Ok(Ok((status, bytes))) =>
                (ControlCheck::Inconclusive, status, bytes, "http_status_or_short_body"),
            Ok(Err("no_route")) => (ControlCheck::NoRoute, 0, 0, "no_route"),
            Ok(Err(err)) => (ControlCheck::Inconclusive, 0, 0, err),
            Err(_) => (ControlCheck::Inconclusive, 0, 0, "timeout"),
        };
        let ok = verdict == ControlCheck::Verified;
        emit_log(if ok { 0 } else { 1 }, &format!(
            "autopilot: control host={host} ok={ok} http={status} rx={body_len}B ms={} err={err} slot={slot} ipv6={}",
            start.elapsed().as_millis(), addr.is_ipv6(),
        ));
        verdict
    };

    let primary = attempt(first, 1);
    let Some(&second) = target_addrs.iter().find(|&&addr| addr != first) else {
        return primary.await;
    };
    tokio::pin!(primary);
    let delay = Duration::from_millis(350).min(timeout_budget / 3);
    let first_result = tokio::select! {
        biased;
        result = &mut primary => Some(result),
        _ = tokio::time::sleep(delay) => None,
    };
    if first_result == Some(ControlCheck::Verified) || tokio::time::Instant::now() >= deadline {
        return first_result.unwrap_or(ControlCheck::Inconclusive);
    }

    let backup = attempt(second, 2);
    tokio::pin!(backup);
    let (a, b) = if let Some(result) = first_result {
        (result, backup.await)
    } else {
        tokio::select! {
            result = &mut primary => {
                if result == ControlCheck::Verified { return result; }
                (result, backup.await)
            }
            result = &mut backup => {
                if result == ControlCheck::Verified { return result; }
                (primary.await, result)
            }
        }
    };
    match (a, b) {
        (ControlCheck::Verified, _) | (_, ControlCheck::Verified) => ControlCheck::Verified,
        (ControlCheck::NoRoute, ControlCheck::NoRoute) => ControlCheck::NoRoute,
        _ => ControlCheck::Inconclusive,
    }
}

/// Executes a single genuine TLS 1.3/1.2 + HTTP Range probe driven through `vela_dpi::establish_desynced_upstream`.
pub async fn probe_tls_range_once(
    target_addrs: &[SocketAddr],
    sni_host: &str,
    path: &str,
    min_body_bytes: usize,
    dpi_cfg: &DpiRuntimeConfig,
    tls_client: Arc<ClientConfig>,
    timeout_budget: Duration,
) -> ProbeOutcome {
    let t0 = Instant::now();
    let progress = Arc::new(ProbeProgress::default());
    match tokio::time::timeout(
        timeout_budget,
        run_probe_inner(
            target_addrs,
            sni_host,
            path,
            min_body_bytes,
            dpi_cfg,
            tls_client,
            t0,
            Arc::clone(&progress),
        ),
    )
    .await
    {
        Ok(outcome) => outcome,
        Err(_) => {
            let error = match progress.stage.load(Ordering::Relaxed) {
                0 => "timeout_connect",
                1 => "timeout_tls_hs",
                2 => "timeout_http_hdr",
                _ => "timeout_body_16kb",
            };
            let hs = progress.handshake_ms.load(Ordering::Relaxed);
            ProbeOutcome {
                success: false,
                pq_tls_ok: false,
                winning_addr: None,
                winning_group_idx: 0,
                http_status: progress.http_status.load(Ordering::Relaxed),
                body_bytes: progress.body_bytes.load(Ordering::Relaxed),
                handshake_ms: if hs > 0 {
                    hs
                } else {
                    t0.elapsed().as_millis().min(u32::MAX as u128) as u32
                },
                total_ms: t0.elapsed().as_millis() as u64,
                init_rx_bytes: progress.init_rx_bytes.load(Ordering::Relaxed),
                pump_rx_bytes: progress.pump_rx_bytes.load(Ordering::Relaxed),
                init_rx_hex: progress.init_rx_preview.lock().clone(),
                error,
            }
        }
    }
}

/// Verifies whether `dpi_cfg` survives a full 1,820-byte Chrome PQ-TLS `ClientHello`
/// (receiving a genuine `ServerHello` rather than a TSPU blackhole).
async fn probe_pq_tls_server_hello_timed(
    target_addrs: &[SocketAddr],
    sni_host: &str,
    dpi_cfg: &DpiRuntimeConfig,
    budget: Duration,
) -> (bool, u32, &'static str) {
    let capped_budget = budget.min(Duration::from_millis(3_000));
    if target_addrs.is_empty() || capped_budget < Duration::from_millis(200) {
        return (false, 0, "no_addrs");
    }
    let t0 = Instant::now();
    let pq_ch = vela_proto::build_pq_tls_probe_client_hello(sni_host, 0x5645_4C41);
    let tel = Arc::new(DpiTelemetry::default());
    let tracker = Arc::new(parking_lot::Mutex::new(SynDeadIpTracker::new()));
    let res = tokio::time::timeout(
        capped_budget,
        establish_desynced_upstream(target_addrs, &pq_ch, dpi_cfg, &tel, &tracker),
    )
    .await;
    let elapsed_ms = t0.elapsed().as_millis().min(u32::MAX as u128) as u32;
    match res {
        Ok(Ok(est)) => {
            match vela_proto::classify_server_first_reply(&est.initial_server_bytes) {
                vela_proto::ServerFirstReply::TlsServerHello => (true, elapsed_ms.max(1), ""),
                vela_proto::ServerFirstReply::TlsAlert => (false, elapsed_ms, "tls_alert"),
                vela_proto::ServerFirstReply::HttpIspBlockOrRedirect => {
                    (false, elapsed_ms, "http_redirect")
                }
                vela_proto::ServerFirstReply::ApplicationBytes => {
                    (false, elapsed_ms, "unexpected_reply")
                }
            }
        }
        Ok(Err(e)) => {
            let reason = match e.kind() {
                std::io::ErrorKind::TimedOut => "blackhole",
                std::io::ErrorKind::ConnectionReset => "rst",
                std::io::ErrorKind::UnexpectedEof => "eof",
                _ => "err",
            };
            (false, elapsed_ms, reason)
        }
        Err(_) => (false, elapsed_ms, "timeout"),
    }
}

async fn probe_pq_tls_server_hello(
    target_addrs: &[SocketAddr],
    sni_host: &str,
    dpi_cfg: &DpiRuntimeConfig,
    budget: Duration,
) -> bool {
    probe_pq_tls_server_hello_timed(target_addrs, sni_host, dpi_cfg, budget)
        .await
        .0
}

#[allow(clippy::too_many_arguments)]
async fn run_probe_inner(
    target_addrs: &[SocketAddr],
    sni_host: &str,
    path: &str,
    min_body_bytes: usize,
    dpi_cfg: &DpiRuntimeConfig,
    tls_client: Arc<ClientConfig>,
    t0: Instant,
    progress: Arc<ProbeProgress>,
) -> ProbeOutcome {
    let Ok(server_name) = ServerName::try_from(sni_host.to_owned()) else {
        return err_outcome(t0, "invalid_sni");
    };

    let (tls_side, mut bridge_side) = duplex(65_536);
    let connector = TlsConnector::from(tls_client);
    let mut tls_connect_fut = Box::pin(connector.connect(server_name, tls_side));

    // Pump TLS ClientHello out of `TlsConnector` into `bridge_side` concurrently
    let mut ch_buf = [0u8; 4096];
    let ch_len = tokio::select! {
        res = bridge_side.read(&mut ch_buf) => match res {
            Ok(n) if n > 0 => n,
            _ => return err_outcome(t0, "client_hello_eof"),
        },
        res = &mut tls_connect_fut => {
            let _ = res;
            return err_outcome(t0, "early_tls_exit");
        }
    };

    let probe_tel = Arc::new(DpiTelemetry::default());
    let syn_tracker = Arc::new(parking_lot::Mutex::new(SynDeadIpTracker::new()));
    let established = match establish_desynced_upstream(
        target_addrs,
        &ch_buf[..ch_len],
        dpi_cfg,
        &probe_tel,
        &syn_tracker,
    )
    .await
    {
        Ok(est) => est,
        Err(err) => {
            let tag = match err.kind() {
                std::io::ErrorKind::TimedOut => "blackhole_timeout",
                std::io::ErrorKind::ConnectionReset => "conn_reset",
                std::io::ErrorKind::UnexpectedEof => "zero_eof",
                _ => {
                    let msg = err.to_string().to_ascii_lowercase();
                    if msg.contains("blackhole") || msg.contains("timed out") {
                        "blackhole_timeout"
                    } else if msg.contains("reset") {
                        "conn_reset"
                    } else if msg.contains("eof") {
                        "zero_eof"
                    } else {
                        "desync_connect_failed"
                    }
                }
            };
            return err_outcome(t0, tag);
        }
    };
    progress.stage.store(1, Ordering::Relaxed);
    let winning_addr = established.stream.peer_addr().ok();
    let winning_group_idx = established.winning_group_idx;

    let mut pending_clamp = established.pending_window_release;
    let initial_rx_len = established.initial_server_bytes.len();
    progress.init_rx_bytes.store(initial_rx_len, Ordering::Relaxed);
    progress.pump_rx_bytes.store(initial_rx_len, Ordering::Relaxed);
    *progress.init_rx_preview.lock() = format_hex_preview(&established.initial_server_bytes);
    if !established.initial_server_bytes.is_empty()
        && bridge_side
            .write_all(&established.initial_server_bytes)
            .await
            .is_err()
    {
        return err_outcome(t0, "bridge_write_failed");
    }

    let pump_progress = Arc::clone(&progress);
    let _pump_guard = AbortOnDrop(tokio::spawn(async move {
        let mut upstream = established.stream;
        let clamp_armed_at = Instant::now();
        let mut rx_total = initial_rx_len;
        if rx_total >= ANTI_16KB_RELEASE_BYTES
            && let Some(opts) = pending_clamp.take()
        {
            release_post_handshake_clamps(&upstream, opts);
        }
        let (mut b_read, mut b_write) = tokio::io::split(bridge_side);
        let (mut u_read, mut u_write) = upstream.split();

        let b_to_u = async {
            let mut buf = vec![0u8; 16 * 1024];
            let mut hrr_tx_seen = 0usize;
            loop {
                match b_read.read(&mut buf).await {
                    Ok(0) => {
                        let _ = u_write.shutdown().await;
                        break;
                    }
                    Ok(n) => {
                        if hrr_tx_seen < 4096 {
                            match vela_dpi::write_with_hrr_client_hello_desync(&mut u_write, &buf[..n]).await {
                                Ok(true) => hrr_tx_seen = 4096,
                                Ok(false) => hrr_tx_seen = hrr_tx_seen.saturating_add(n),
                                Err(_) => break,
                            }
                        } else if u_write.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        };

        let u_to_b = async {
            let mut buf = vec![0u8; 32 * 1024];
            loop {
                match u_read.read(&mut buf).await {
                    Ok(0) | Err(_) => {
                        let _ = b_write.shutdown().await;
                        break;
                    }
                    Ok(n) => {
                        rx_total = rx_total.saturating_add(n);
                        pump_progress.pump_rx_bytes.store(rx_total, Ordering::Relaxed);
                        if let Some(opts) = pending_clamp
                            && (rx_total >= ANTI_16KB_RELEASE_BYTES
                                || clamp_armed_at.elapsed()
                                    >= Duration::from_millis(ANTI_16KB_RELEASE_TIMEOUT_MS))
                        {
                            release_post_handshake_clamps(u_read.as_ref(), opts);
                            pending_clamp = None;
                        }
                        if b_write.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                }
            }
        };

        let _ = tokio::join!(b_to_u, u_to_b);
    }));

    let mut tls_stream = match tls_connect_fut.await {
        Ok(s) => s,
        Err(_) => return err_outcome_with_progress(t0, &progress, "tls_handshake_failed"),
    };
    let handshake_ms = t0.elapsed().as_millis().min(u32::MAX as u128) as u32;
    progress.handshake_ms.store(handshake_ms, Ordering::Relaxed);
    progress.stage.store(2, Ordering::Relaxed);

    let clean_path = if path.starts_with('/') { path } else { "/" };
    let range_hdr = if clean_path != "/" {
        format!("Range: bytes=0-{CANARY_REQUEST_RANGE_END}\r\n")
    } else {
        String::new()
    };
    let req = format!(
        "GET {clean_path} HTTP/1.1\r\nHost: {sni_host}\r\n{range_hdr}Accept-Encoding: identity\r\nConnection: close\r\nUser-Agent: VelaMirel/1.0\r\n\r\n"
    );
    if tls_stream.write_all(req.as_bytes()).await.is_err()
        || tls_stream.flush().await.is_err()
    {
        return ProbeOutcome {
            success: false,
            http_status: 0,
            body_bytes: 0,
            handshake_ms,
            total_ms: t0.elapsed().as_millis() as u64,
            error: "http_write_failed",
            ..ProbeOutcome::default()
        };
    }

    let mut raw_head = Vec::with_capacity(2048);
    let mut body: Option<BodyCounter> = None;
    let mut http_status = 0u16;
    let mut chunk = [0u8; 8192];

    while let Ok(n) = tls_stream.read(&mut chunk).await {
        if n == 0 {
            // Only a clean TLS EOF ends close-delimited HTTP. A read error
            // or an unfinished fixed/chunked body still means truncation.
            if let Some(counter) = &mut body {
                counter.on_clean_eof();
            }
            break;
        }
        let counter = if let Some(counter) = &mut body {
            counter.feed(&chunk[..n]);
            counter
        } else {
            raw_head.extend_from_slice(&chunk[..n]);
            let Some(end) = find_header_end(&raw_head) else {
                if raw_head.len() > 16 * 1024 {
                    return err_outcome_with_progress(t0, &progress, "http_header_overflow");
                }
                continue;
            };
            http_status = parse_http_status(&raw_head[..end]);
            progress.http_status.store(http_status, Ordering::Relaxed);
            let counter = body.insert(BodyCounter::new(&raw_head[..end]));
            counter.feed(&raw_head[end..]);
            counter
        };
        progress.body_bytes.store(counter.bytes, Ordering::Relaxed);
        progress.stage.store(3, Ordering::Relaxed);
        if !(200..300).contains(&http_status)
            || counter.invalid()
            || counter.complete()
            || counter.bytes >= min_body_bytes
        {
            break;
        }
    }

    let body_bytes = body.as_ref().map_or(0, |b| b.bytes);
    let status_ok = (200..300).contains(&http_status);
    let invalid = body.as_ref().is_some_and(BodyCounter::invalid);
    let success = status_ok && !invalid && body_bytes >= min_body_bytes;
    let error = if success {
        ""
    } else if !status_ok {
        "http_non_2xx"
    } else if invalid {
        "invalid_http_framing"
    } else if body.as_ref().is_some_and(BodyCounter::complete) {
        "short_body_complete"
    } else {
        "short_body_truncated"
    };

    ProbeOutcome {
        success,
        pq_tls_ok: false,
        winning_addr: if success { winning_addr } else { None },
        winning_group_idx,
        http_status,
        body_bytes,
        handshake_ms,
        total_ms: t0.elapsed().as_millis() as u64,
        init_rx_bytes: progress.init_rx_bytes.load(Ordering::Relaxed),
        pump_rx_bytes: progress.pump_rx_bytes.load(Ordering::Relaxed),
        init_rx_hex: progress.init_rx_preview.lock().clone(),
        error,
    }
}

fn diagnose_failed_screening(
    primary_dns_missing: bool,
    control: ControlCheck,
    evidence: &FailureEvidence,
) -> (NetworkDiagnosis, bool) {
    // Missing addresses and an expired probe budget do not establish filtering.
    if primary_dns_missing {
        return (NetworkDiagnosis::DnsFailed, false);
    }
    if evidence.partial_payload {
        return (NetworkDiagnosis::TspuThrottled16Kb, true);
    }
    if evidence.inconclusive_status.is_some() {
        return (NetworkDiagnosis::CheckIncomplete, false);
    }
    match control {
        ControlCheck::MissingDns => (NetworkDiagnosis::DnsFailed, false),
        ControlCheck::NoRoute if evidence.best_rx_bytes == 0 => (NetworkDiagnosis::Offline, false),
        ControlCheck::Verified => (NetworkDiagnosis::TspuHardBlock, true),
        _ => (NetworkDiagnosis::CheckIncomplete, false),
    }
}

fn cancelled_result(cfg: &ProbeConfig, elapsed_ms: u64) -> ScreeningResult {
    let cascade = cfg.preferred_preset.build_cascade();
    let dsl = vela_dpi::format_cascade_as_dsl(&cascade);
    ScreeningResult {
        diagnosis: NetworkDiagnosis::Idle,
        winning_preset: cfg.preferred_preset,
        winning_cascade: cascade,
        synthesized_args: dsl,
        tspu_profile: String::new(),
        score_bps: 0,
        handshake_ms: 0,
        probe_rx_bytes: 0,
        recommend_warp: false,
        from_cache: false,
        elapsed_ms,
        verified_youtube_proxy_v4: None,
    }
}

fn format_hex_preview(bytes: &[u8]) -> String {
    let take = bytes.len().min(16);
    let mut out = String::with_capacity(take * 2);
    for &b in &bytes[..take] {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn err_outcome_with_progress(
    t0: Instant,
    progress: &ProbeProgress,
    error: &'static str,
) -> ProbeOutcome {
    ProbeOutcome {
        success: false,
        pq_tls_ok: false,
        winning_addr: None,
        winning_group_idx: 0,
        http_status: progress.http_status.load(Ordering::Relaxed),
        body_bytes: progress.body_bytes.load(Ordering::Relaxed),
        handshake_ms: t0.elapsed().as_millis().min(u32::MAX as u128) as u32,
        total_ms: t0.elapsed().as_millis() as u64,
        init_rx_bytes: progress.init_rx_bytes.load(Ordering::Relaxed),
        pump_rx_bytes: progress.pump_rx_bytes.load(Ordering::Relaxed),
        init_rx_hex: progress.init_rx_preview.lock().clone(),
        error,
    }
}

fn err_outcome(t0: Instant, error: &'static str) -> ProbeOutcome {
    ProbeOutcome {
        success: false,
        http_status: 0,
        body_bytes: 0,
        handshake_ms: t0.elapsed().as_millis().min(u32::MAX as u128) as u32,
        total_ms: t0.elapsed().as_millis() as u64,
        error,
        ..ProbeOutcome::default()
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|pos| pos + 4)
}

fn parse_http_status(header_bytes: &[u8]) -> u16 {
    let Ok(line) = std::str::from_utf8(header_bytes) else {
        return 0;
    };
    let first_line = line.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let _proto = parts.next();
    parts.next().and_then(|s| s.parse::<u16>().ok()).unwrap_or(0)
}

async fn resolve_target_addrs(
    target: &ProbeTarget,
    dns_resolver: Option<&SmartDnsResolver>,
    timeout: Duration,
) -> Vec<SocketAddr> {
    if !target.addrs.is_empty() {
        return target.addrs.clone();
    }
    let t0 = Instant::now();
    if let Some(resolver) = dns_resolver
        && let Ok(v4s) = tokio::time::timeout(timeout, resolver.resolve_diverse_ipv4_addrs(&target.host)).await
    {
        let mut addrs: Vec<SocketAddr> = v4s
            .into_iter()
            .filter(|ip| !is_sinkhole_ip(IpAddr::V4(*ip)))
            .take(6)
            .map(|ip| SocketAddr::new(IpAddr::V4(ip), 443))
            .collect();
        if !addrs.is_empty() {
            if target.addrs.is_empty() && target.host.eq_ignore_ascii_case("www.youtube.com") {
                let mut clean_addrs: Vec<SocketAddr> = Vec::new();
                let mut ru_addrs: Vec<SocketAddr> = Vec::new();
                for sa in addrs {
                    if matches!(sa.ip(), IpAddr::V4(v4) if vela_dns::is_ru_throttled_google_gfe_ipv4(v4)) {
                        ru_addrs.push(sa);
                    } else {
                        clean_addrs.push(sa);
                    }
                }
                if clean_addrs.is_empty() {
                    for &fb in vela_dns::CLEAN_EU_GOOGLE_GFE_FALLBACK_V4.iter().take(3) {
                        clean_addrs.push(SocketAddr::new(IpAddr::V4(fb), 443));
                    }
                }
                clean_addrs.extend(ru_addrs.into_iter().take(2));
                addrs = clean_addrs;
            }
            return addrs;
        }
    }
    let rem = timeout.saturating_sub(t0.elapsed());
    if rem < Duration::from_millis(50) {
        return Vec::new();
    }
    let query = format!("{}:443", target.host);
    match tokio::time::timeout(rem, tokio::net::lookup_host(query)).await {
        Ok(Ok(iter)) => select_lookup_addrs_ipv4_first(iter, 6),
        _ => Vec::new(),
    }
}

fn select_lookup_addrs_ipv4_first(
    addrs: impl IntoIterator<Item = SocketAddr>,
    max_total: usize,
) -> Vec<SocketAddr> {
    let mut v4: Vec<SocketAddr> = Vec::new();
    let mut v6: Vec<SocketAddr> = Vec::new();
    for sa in addrs {
        if is_sinkhole_ip(sa.ip()) {
            continue;
        }
        match sa {
            SocketAddr::V4(_) => {
                if !v4.contains(&sa) {
                    v4.push(sa);
                }
            }
            SocketAddr::V6(_) => {
                if !v6.contains(&sa) {
                    v6.push(sa);
                }
            }
        }
    }
    let mut out = Vec::with_capacity(max_total.min(v4.len() + v6.len()));
    for sa in v4.into_iter().take(max_total) {
        out.push(sa);
    }
    if out.len() < max_total {
        for sa in v6.into_iter().take(max_total - out.len()) {
            out.push(sa);
        }
    }
    out
}

fn is_sinkhole_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_unspecified()
                || v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_documentation()
                || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
        }
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            v6.is_unspecified()
                || v6.is_loopback()
                || v6.is_multicast()
                || (segs[0] & 0xffc0) == 0xfe80
                || (segs[0] & 0xfe00) == 0xfc00
                || (segs[0] == 0x2001 && segs[1] == 0x0db8)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn handover_cancels_pending_proxy_discovery_and_closed_channel_skips_work() {
        let (cancel, mut rx) = watch::channel(false);
        let (finished, reply) = tokio::sync::oneshot::channel::<()>();
        let discovery = await_proxy_step(&mut rx, reply);
        tokio::pin!(discovery);
        std::future::poll_fn(|cx| {
            assert!(discovery.as_mut().poll(cx).is_pending());
            std::task::Poll::Ready(())
        }).await;
        cancel.send(true).unwrap();
        assert!(tokio::time::timeout(Duration::from_secs(1), discovery).await.unwrap().is_none());
        assert!(finished.send(()).is_err());

        let (sender, mut rx) = watch::channel(false);
        assert_eq!(await_proxy_step(&mut rx, async { 1 }).await, Some(1));
        drop(sender);
        assert!(await_proxy_step(&mut rx, async { panic!("stale discovery started") }).await.is_none());
    }

    #[tokio::test]
    async fn handover_aborts_current_and_remaining_proxy_tasks() {
        let (cancel, mut rx) = watch::channel(false);
        let (live, mut released) = tokio::sync::mpsc::channel::<()>(1);
        let mut probes = AbortHandlesOnDrop(Vec::new());
        for _ in 0..3 {
            let guard = live.clone();
            probes.0.push(tokio::spawn(async move {
                let _guard = guard;
                std::future::pending::<()>().await;
            }));
        }
        drop(live);
        let awaiting = await_proxy_step(&mut rx, probes.collect());
        tokio::pin!(awaiting);
        std::future::poll_fn(|cx| {
            assert!(awaiting.as_mut().poll(cx).is_pending());
            std::task::Poll::Ready(())
        }).await;
        cancel.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(1), async {
            assert!(awaiting.await.is_none());
            assert!(released.recv().await.is_none());
        }).await.expect("a detached proxy task survived the network switch");
    }

    #[tokio::test]
    async fn dpi_dns_primary_does_not_wait_for_pending_control() {
        let (_cancel, mut rx) = watch::channel(false);
        let addr: SocketAddr = "192.0.2.1:443".parse().unwrap();
        let (ready, wait) = tokio::sync::oneshot::channel();
        let (guard, dropped) = tokio::sync::oneshot::channel::<()>();
        let run = drive_control_dns(
            async move {
                let _guard = guard;
                ready.send(()).unwrap();
                std::future::pending().await
            },
            |control| async move {
                let mut deferred = Some(control);
                let (primary, _) = resolve_dpi_dns(
                    &mut rx,
                    async { wait.await.unwrap(); vec![addr] },
                    &mut deferred,
                    || async { panic!("unexpected retry") },
                ).await.unwrap();
                assert!(deferred.is_some());
                primary
            },
        );
        assert_eq!(tokio::time::timeout(Duration::from_secs(1), run).await.unwrap(), [addr]);
        assert!(dropped.await.is_err());
    }

    #[tokio::test]
    async fn dpi_dns_fallback_uses_original_control_result_and_one_retry() {
        let (_cancel, mut rx) = watch::channel(false);
        let addr: SocketAddr = "192.0.2.1:443".parse().unwrap();
        let backup: SocketAddr = "192.0.2.2:443".parse().unwrap();
        for control_ok in [true, false] {
            let control = if control_ok { vec![backup] } else { Vec::new() };
            let (primary, used) = drive_control_dns(
                std::future::ready(control.clone()),
                |pending| async {
                    let mut deferred = Some(pending);
                    let result = resolve_dpi_dns(
                        &mut rx, std::future::ready(Vec::new()), &mut deferred,
                        || async { assert!(control_ok); vec![addr] },
                    ).await.unwrap();
                    assert!(deferred.is_none());
                    result
                },
            ).await;
            assert_eq!(used, control);
            assert_eq!(primary, if control_ok { vec![addr] } else { Vec::new() });
        }
    }

    #[tokio::test]
    async fn dpi_dns_handover_drops_pending_control_and_primary_or_retry() {
        for waiting_on_primary in [true, false] {
            let (cancel, mut rx) = watch::channel(false);
            let (guard, dropped) = tokio::sync::oneshot::channel::<()>();
            let result = drive_control_dns(
                async move {
                    let _guard = guard;
                    cancel.send(true).unwrap();
                    std::future::pending().await
                },
                |control| async move {
                    resolve_dpi_dns(
                        &mut rx,
                        async {
                            if waiting_on_primary { std::future::pending().await } else { Vec::new() }
                        },
                        &mut Some(control),
                        || async { panic!("retry after cancellation") },
                    ).await
                },
            );
            assert!(tokio::time::timeout(Duration::from_secs(1), result).await.unwrap().is_none());
            assert!(dropped.await.is_err());
        }
    }

    #[tokio::test]
    async fn handover_cancels_pending_initial_dns() {
        let (cancel, mut rx) = watch::channel(false);
        let result = resolve_screening_dns(
            &mut rx,
            std::future::pending(),
            std::future::pending(),
            || async { panic!("retry started before initial DNS finished") },
        );
        tokio::pin!(result);
        std::future::poll_fn(|cx| {
            assert!(result.as_mut().poll(cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        cancel.send(true).unwrap();
        assert!(tokio::time::timeout(Duration::from_secs(1), result).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn handover_cancels_pending_dns_retry() {
        let (cancel, mut rx) = watch::channel(false);
        let started = std::cell::Cell::new(false);
        let result = resolve_screening_dns(
            &mut rx,
            async { Vec::new() },
            async { vec!["192.0.2.1:443".parse().unwrap()] },
            || {
                started.set(true);
                std::future::pending()
            },
        );
        tokio::pin!(result);
        std::future::poll_fn(|cx| {
            assert!(result.as_mut().poll(cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        cancel.send(true).unwrap();
        assert!(tokio::time::timeout(Duration::from_secs(1), result).await.unwrap().is_none());
        assert!(started.get());
    }

    #[tokio::test]
    async fn late_dns_reply_cannot_repopulate_cache_after_handover() {
        let cache = parking_lot::Mutex::new(ProbeDnsCache::default());
        let host = "probe.example".to_owned();
        let old_generation = cache.lock().generation;
        let (reply, pending) = tokio::sync::oneshot::channel();
        let old = resolve_cached_probe_dns(&cache, old_generation, host.clone(), async {
            pending.await.unwrap()
        });
        tokio::pin!(old);
        std::future::poll_fn(|cx| {
            assert!(old.as_mut().poll(cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        cache.lock().clear();
        let current_generation = cache.lock().generation;
        let current = vec!["192.0.2.2:443".parse().unwrap()];
        assert_eq!(
            resolve_cached_probe_dns(&cache, current_generation, host.clone(), async {
                current.clone()
            })
            .await,
            current
        );
        reply.send(vec!["192.0.2.1:443".parse().unwrap()]).unwrap();
        assert!(old.await.is_empty());
        assert!(
            resolve_cached_probe_dns(&cache, old_generation, host.clone(), async {
                panic!("query from the previous network should not resolve")
            })
            .await
            .is_empty()
        );
        assert_eq!(
            resolve_cached_probe_dns(&cache, current_generation, host, async {
                panic!("current DNS answer was overwritten")
            })
            .await,
            current
        );
    }
    use ring::rand::SystemRandom;
    use ring::signature::{ED25519, Ed25519KeyPair, KeyPair};
    use rustls::DigitallySignedStruct;
    use rustls::SignatureScheme;
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, UnixTime};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    #[derive(Debug)]
    struct AcceptTestCertVerifier;

    impl ServerCertVerifier for AcceptTestCertVerifier {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            Ok(ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            #[expect(deprecated, reason = "ring test signature verifier")]
            let algs = rustls::crypto::ring::default_provider().signature_verification_algorithms;
            rustls::crypto::verify_tls12_signature(message, cert, dss, &algs)
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            #[expect(deprecated, reason = "ring test signature verifier")]
            let algs = rustls::crypto::ring::default_provider().signature_verification_algorithms;
            rustls::crypto::verify_tls13_signature(message, cert, dss, &algs)
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            vec![SignatureScheme::ED25519]
        }
    }

    fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let len = body.len();
        if len < 128 {
            out.push(len as u8);
        } else if len < 256 {
            out.push(0x81);
            out.push(len as u8);
        } else {
            out.push(0x82);
            out.push((len >> 8) as u8);
            out.push((len & 0xFF) as u8);
        }
        out.extend_from_slice(body);
        out
    }

    fn make_self_signed_ed25519_cert() -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).expect("pkcs8");
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("kp");

        let alg_ed25519 = der_tlv(0x30, &[0x06, 0x03, 0x2B, 0x65, 0x70]);
        let rdn = der_tlv(
            0x30,
            &der_tlv(
                0x31,
                &der_tlv(0x30, &[0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x04, b't', b'e', b's', b't']),
            ),
        );
        let validity = der_tlv(
            0x30,
            &[
                0x17, 0x0D, b'2', b'5', b'0', b'1', b'0', b'1', b'0', b'0', b'0', b'0', b'0', b'0',
                b'Z', 0x17, 0x0D, b'3', b'5', b'0', b'1', b'0', b'1', b'0', b'0', b'0', b'0', b'0',
                b'0', b'Z',
            ],
        );
        let mut pk_bits = vec![0x00u8];
        pk_bits.extend_from_slice(kp.public_key().as_ref());
        let mut spki_body = alg_ed25519.clone();
        spki_body.extend_from_slice(&der_tlv(0x03, &pk_bits));
        let spki = der_tlv(0x30, &spki_body);

        let mut tbs_body = Vec::new();
        tbs_body.extend_from_slice(&[0xA0, 0x03, 0x02, 0x01, 0x02]); // v3
        tbs_body.extend_from_slice(&[0x02, 0x01, 0x01]); // serial 1
        tbs_body.extend_from_slice(&alg_ed25519);
        tbs_body.extend_from_slice(&rdn);
        tbs_body.extend_from_slice(&validity);
        tbs_body.extend_from_slice(&rdn);
        tbs_body.extend_from_slice(&spki);
        let tbs = der_tlv(0x30, &tbs_body);

        let sig = kp.sign(&tbs);
        let mut sig_bits = vec![0x00u8];
        sig_bits.extend_from_slice(sig.as_ref());

        let mut cert_body = tbs;
        cert_body.extend_from_slice(&alg_ed25519);
        cert_body.extend_from_slice(&der_tlv(0x03, &sig_bits));
        let cert_der = der_tlv(0x30, &cert_body);

        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8.as_ref().to_vec()));
        let _ = ED25519;
        (CertificateDer::from(cert_der), key)
    }

    fn make_test_client_config() -> Arc<ClientConfig> {
        #[expect(deprecated, reason = "ring test client")]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut cfg = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptTestCertVerifier))
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        Arc::new(cfg)
    }

    async fn spawn_mock_tls_server(body_len: usize, reject_split_before: bool) -> SocketAddr {
        let (cert, key) = make_self_signed_ed25519_cert();
        #[expect(deprecated, reason = "ring test server")]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let srv_cfg = Arc::new(
            rustls::ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![cert], key)
                .unwrap(),
        );
        let acceptor = TlsAcceptor::from(srv_cfg);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            while let Ok((mut tcp, _)) = listener.accept().await {
                let acc = acceptor.clone();
                tokio::spawn(async move {
                    if reject_split_before {
                        // Consume TCP briefly; if single write, close immediately
                        let _ = tcp.shutdown().await;
                        return;
                    }
                    let Ok(mut tls) = acc.accept(tcp).await else {
                        return;
                    };
                    let mut req = [0u8; 1024];
                    let _ = tls.read(&mut req).await;
                    let hdr = format!(
                        "HTTP/1.1 206 Partial Content\r\nContent-Length: {body_len}\r\nConnection: close\r\n\r\n"
                    );
                    let _ = tls.write_all(hdr.as_bytes()).await;
                    let payload = vec![b'V'; body_len];
                    let _ = tls.write_all(&payload).await;
                    let _ = tls.shutdown().await;
                });
            }
        });
        addr
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn byte_level_canary_detects_16kb_truncation_and_accepts_28kb_stream() {
        let truncated_srv = spawn_mock_tls_server(16 * 1024, false).await;
        let healthy_srv = spawn_mock_tls_server(28 * 1024, false).await;
        let control_srv = spawn_mock_tls_server(1024, false).await;

        let tls_client = make_test_client_config();
        let dpi_cfg = DpiRuntimeConfig::new(DpiProfilePreset::AutoBalanced, false);

        // A complete 16 KiB page fails the 24 KiB gate without proving a cut.
        let cut_outcome = probe_tls_range_once(
            &[truncated_srv],
            "i.ytimg.com",
            "/test.jpg",
            CANARY_MIN_BODY_BYTES,
            &dpi_cfg,
            Arc::clone(&tls_client),
            Duration::from_secs(4),
        )
        .await;
        assert!(!cut_outcome.success, "16 KiB stream must fail 24 KiB gate");
        assert_eq!(cut_outcome.body_bytes, 16 * 1024);
        assert_eq!(cut_outcome.error, "short_body_complete");
        assert!(!cut_outcome.partial_payload(CANARY_MIN_BODY_BYTES));

        // Full screening against healthy 28 KiB server wins and saves into TripletStore
        let mut store = TripletStore::new();
        let (_tx, rx) = watch::channel(false);
        let probe_cfg = ProbeConfig {
            network_key: "wifi_test".into(),
            isp_asn: "AS12389".into(),
            is_mobile: false,
            preferred_preset: DpiProfilePreset::AutoBalanced,
            force_rescan: false,
            hard_cap_ms: 15_000,
            control_target: ProbeTarget {
                host: "ya.ru".into(),
                path: "/".into(),
                addrs: vec![control_srv],
                min_body_bytes: CONTROL_MIN_BODY_BYTES,
            },
            primary_target: ProbeTarget {
                host: "i.ytimg.com".into(),
                path: "/test.jpg".into(),
                addrs: vec![healthy_srv],
                min_body_bytes: CANARY_MIN_BODY_BYTES,
            },
        };

        let res1 = run_deterministic_canary_screening(
            &probe_cfg,
            &mut store,
            Arc::clone(&tls_client),
            None,
            rx.clone(),
        )
        .await;
        assert_eq!(res1.diagnosis, NetworkDiagnosis::DpiBypassActive);
        assert!(!res1.from_cache);
        assert!(!res1.recommend_warp);
        assert!(res1.probe_rx_bytes >= CANARY_MIN_BODY_BYTES);
        assert_eq!(store.entry_count(), 1);

        // Second screening uses the fast path after a cold store reload.
        let mut store = TripletStore::deserialize(&store.serialize());
        let saved = store.lookup_exact(&probe_cfg.network_key, &probe_cfg.isp_asn).unwrap();
        assert_eq!(saved.restored_cascade(), res1.winning_cascade);
        assert_eq!(saved.score_bps, res1.score_bps);
        assert_eq!(saved.handshake_ms, res1.handshake_ms);
        let res2 =
            run_deterministic_canary_screening(&probe_cfg, &mut store, tls_client, None, rx).await;
        assert_eq!(res2.diagnosis, NetworkDiagnosis::DpiBypassActive);
        assert!(res2.from_cache);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn control_ok_and_primary_16kb_throttle_recommends_warp_rescue() {
        // Announce a full payload, then cut it off. A complete 14 KiB response
        // is not evidence that the network interrupted a larger transfer.
        let throttled_srv = spawn_mock_tls_raw_response_server(
            "HTTP/1.1 206 Partial Content\r\nContent-Length: 28672\r\nConnection: close\r\n\r\n",
            14 * 1024, false,
        ).await;
        let control_srv = spawn_mock_tls_server(512, false).await;
        let tls_client = make_test_client_config();
        let mut store = TripletStore::new();
        let (_tx, rx) = watch::channel(false);

        let probe_cfg = ProbeConfig {
            network_key: "lte_test".into(),
            isp_asn: "AS25159".into(),
            is_mobile: true,
            preferred_preset: DpiProfilePreset::MobileLte,
            force_rescan: false,
            hard_cap_ms: 15_000,
            control_target: ProbeTarget {
                host: "ya.ru".into(),
                path: "/".into(),
                addrs: vec![control_srv],
                min_body_bytes: CONTROL_MIN_BODY_BYTES,
            },
            primary_target: ProbeTarget {
                host: "i.ytimg.com".into(),
                path: "/test.jpg".into(),
                addrs: vec![throttled_srv],
                min_body_bytes: CANARY_MIN_BODY_BYTES,
            },
        };

        let res = run_deterministic_canary_screening(&probe_cfg, &mut store, tls_client, None, rx).await;
        assert_eq!(res.diagnosis, NetworkDiagnosis::TspuThrottled16Kb);
        assert!(res.recommend_warp);
    }

    async fn spawn_mock_tls_raw_response_server(
        headers: impl Into<String>,
        body_bytes: usize,
        stall_after_send: bool,
    ) -> SocketAddr {
        let headers: Arc<str> = Arc::from(headers.into());
        let (cert, key) = make_self_signed_ed25519_cert();
        #[expect(deprecated, reason = "ring test server")]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let srv_cfg = Arc::new(
            rustls::ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![cert], key)
                .unwrap(),
        );
        let acceptor = TlsAcceptor::from(srv_cfg);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let acc = acceptor.clone();
                let headers = Arc::clone(&headers);
                tokio::spawn(async move {
                    let Ok(mut tls) = acc.accept(tcp).await else {
                        return;
                    };
                    let mut req = [0u8; 1024];
                    let _ = tls.read(&mut req).await;
                    let _ = tls.write_all(headers.as_bytes()).await;
                    if body_bytes > 0 {
                        let _ = tls.write_all(&vec![b'T'; body_bytes]).await;
                    }
                    let _ = tls.flush().await;
                    if stall_after_send {
                        tokio::time::sleep(Duration::from_secs(5)).await;
                    } else {
                        let _ = tls.shutdown().await;
                    }
                });
            }
        });
        addr
    }

    #[tokio::test]
    async fn control_backup_survives_stalled_first_tls() {
        let stalled = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let first = stalled.local_addr().unwrap();
        let healthy = spawn_mock_tls_server(512, false).await;
        let addresses = [first, first, healthy];
        let probe = probe_control_https_once(
            &addresses, "ya.ru", "/", 128, false, make_test_client_config(),
            Duration::from_millis(1200),
        );
        let drain = async {
            let (mut socket, _) = stalled.accept().await.unwrap();
            let mut hello = Vec::new();
            socket.read_to_end(&mut hello).await.unwrap();
            assert!(!hello.is_empty());
        };
        let (ok, ()) = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(probe, drain)
        }).await.expect("the unused TLS connection must close");
        assert!(ok, "a stalled handshake must not starve the healthy address");
    }

    #[tokio::test]
    async fn control_and_server_error_do_not_imply_16k_filtering() {
        let unavailable = spawn_mock_tls_raw_response_server(
            "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 14336\r\nConnection: close\r\n\r\n",
            14 * 1024, false,
        ).await;
        let healthy = spawn_mock_tls_server(512, false).await;
        let mut cfg = ProbeConfig::production_default("wifi_test", "wifi", false, DpiProfilePreset::AutoBalanced);
        cfg.primary_target.addrs = vec![spawn_mock_tls_server(28 * 1024, false).await];
        cfg.control_target.addrs = vec![healthy];
        let (_tx, rx) = watch::channel(false);
        let mut store = TripletStore::new();
        let warm = run_deterministic_canary_screening(
            &cfg, &mut store, make_test_client_config(), None, rx.clone(),
        ).await;
        assert_eq!(warm.diagnosis, NetworkDiagnosis::DpiBypassActive);
        let saved = store.lookup_exact("wifi_test", "wifi").unwrap().clone();
        cfg.primary_target.addrs = vec![unavailable];
        let res = run_deterministic_canary_screening(
            &cfg, &mut store, make_test_client_config(), None, rx,
        ).await;
        assert_eq!(res.diagnosis, NetworkDiagnosis::CheckIncomplete);
        assert!(!res.recommend_warp);
        assert_eq!(store.lookup_exact("wifi_test", "wifi"), Some(&saved));
    }

    #[tokio::test]
    async fn control_skips_exhausted_budget_and_distinguishes_server_errors() {
        let error = spawn_mock_tls_raw_response_server(
            "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n", 0, false,
        ).await;
        let healthy = spawn_mock_tls_server(1024, false).await;
        let check = async |addresses: &[SocketAddr], ms: u64| {
            check_control_https(addresses, "ya.ru", "/", 0, true,
                make_test_client_config(), Duration::from_millis(ms)).await
        };
        assert_eq!(check(&[], 1000).await, ControlCheck::MissingDns);
        assert_eq!(check(&[healthy], 200).await, ControlCheck::Skipped);
        assert_eq!(check(&[error], 1000).await, ControlCheck::Inconclusive);
        assert_eq!(check(&[error, healthy], 1000).await, ControlCheck::Verified);
    }

    #[tokio::test]
    async fn handover_drops_both_control_tls_sockets() {
        let first = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let second = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut cfg = ProbeConfig::production_default("cell_test", "mobile", true, DpiProfilePreset::MobileLte);
        cfg.primary_target.host = "127.0.0.1".into();
        cfg.control_target.addrs = vec![first.local_addr().unwrap(), second.local_addr().unwrap()];
        let (cancel, rx) = watch::channel(false);
        let mut store = TripletStore::new();
        let probe = run_deterministic_canary_screening(&cfg, &mut store, make_test_client_config(), None, rx);
        let handover = async {
            let mut sockets = Vec::new();
            for listener in [first, second] {
                let (mut socket, _) = listener.accept().await.unwrap();
                socket.read_u8().await.unwrap();
                sockets.push(socket);
            }
            cancel.send(true).unwrap();
            for mut socket in sockets {
                socket.read_to_end(&mut Vec::new()).await.unwrap();
            }
        };
        let (res, ()) = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(probe, handover)
        }).await.expect("both control sockets must close on handover");
        assert_eq!(res.diagnosis, NetworkDiagnosis::Idle);
        assert_eq!(store.entry_count(), 0);
    }

    #[tokio::test]
    async fn clean_tls_eof_completes_only_close_delimited_http() {
        let cfg = DpiRuntimeConfig::new(DpiProfilePreset::AutoBalanced, false);
        for (headers, complete) in [
            ("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n", true),
            ("HTTP/1.1 200 OK\r\nContent-Length: 28672\r\nConnection: close\r\n\r\n", false),
        ] {
            let server = spawn_mock_tls_raw_response_server(headers, 14 * 1024, false).await;
            let out = probe_tls_range_once(
                &[server], "www.youtube.com", "/", CANARY_MIN_BODY_BYTES, &cfg,
                make_test_client_config(), Duration::from_secs(2),
            ).await;
            assert_eq!(out.body_bytes, 14 * 1024);
            assert_eq!(out.error, if complete { "short_body_complete" } else { "short_body_truncated" });
            assert_eq!(out.failed_transfer(), !complete);
            assert_eq!(out.partial_payload(CANARY_MIN_BODY_BYTES), !complete);
        }
    }

    #[tokio::test]
    async fn complete_short_page_does_not_wait_for_socket_close() {
        let server = spawn_mock_tls_raw_response_server(
            "HTTP/1.1 200 OK\r\nContent-Length: 12288\r\n\r\n", 12 * 1024, true,
        ).await;
        let cfg = DpiRuntimeConfig::new(DpiProfilePreset::AutoBalanced, false);
        let out = probe_tls_range_once(
            &[server], "www.youtube.com", "/", CANARY_MIN_BODY_BYTES, &cfg,
            make_test_client_config(), Duration::from_secs(1),
        ).await;
        assert_eq!(out.error, "short_body_complete");
        assert!(!out.success);
        let mut evidence = FailureEvidence::default();
        evidence.observe(&out, CANARY_MIN_BODY_BYTES);
        assert_eq!(diagnose_failed_screening(false, ControlCheck::Verified, &evidence),
            (NetworkDiagnosis::CheckIncomplete, false));
    }

    #[tokio::test]
    async fn complete_chunked_page_counts_payload_without_headers_or_trailers() {
        let wire = format!(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3000\r\n{}\r\n0\r\n\r\n",
            "x".repeat(12 * 1024),
        );
        let server = spawn_mock_tls_raw_response_server(wire, 0, true).await;
        let cfg = DpiRuntimeConfig::new(DpiProfilePreset::AutoBalanced, false);
        let out = probe_tls_range_once(
            &[server], "www.youtube.com", "/", CANARY_MIN_BODY_BYTES, &cfg,
            make_test_client_config(), Duration::from_secs(1),
        ).await;
        assert_eq!(out.error, "short_body_complete");
        assert_eq!(out.body_bytes, 12 * 1024);
        assert!(!out.partial_payload(CANARY_MIN_BODY_BYTES));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn control_probe_accepts_302_redirect_and_timeout_preserves_partial_16kb_progress() {
        let redirect_srv = spawn_mock_tls_raw_response_server(
            "HTTP/1.1 302 Found\r\nLocation: https://ya.ru/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            0,
            false,
        )
        .await;
        let stalled_12kb_srv = spawn_mock_tls_raw_response_server(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n",
            12 * 1024,
            true,
        )
        .await;
        let tls_client = make_test_client_config();

        assert!(
            probe_control_https_once(
                &[redirect_srv],
                "ya.ru",
                "/robots.txt",
                0,
                false,
                Arc::clone(&tls_client),
                Duration::from_secs(2),
            )
            .await
        );

        let dpi_cfg = DpiRuntimeConfig::new(DpiProfilePreset::Aggressive16KbBypass, false);
        let outcome = probe_tls_range_once(
            &[stalled_12kb_srv],
            "www.youtube.com",
            "/",
            CANARY_MIN_BODY_BYTES,
            &dpi_cfg,
            tls_client,
            Duration::from_millis(900),
        )
        .await;
        assert!(!outcome.success);
        assert_eq!(outcome.http_status, 200);
        assert_eq!(outcome.body_bytes, 12 * 1024);
        assert_eq!(outcome.error, "timeout_body_16kb");
    }

    #[test]
    fn winning_cascade_deduplicates_split_mode_and_caps_at_four_groups() {
        let dup_cached = DpiStrategyGenome {
            label: "flowseal_multirec_split".into(),
            split_mode: SplitMode::FlowsealMultiRecSplit,
            tls_record_split: true,
            fake_ttl: FakeTtlMode::None,
            anti_throttle_16kb_window: false,
            drop_sack_cbpf: false,
            quic_v2_upgrade: true,
            custom_plan: None,
        };
        let cascade = build_full_winning_cascade(DpiProfilePreset::AutoBalanced, vec![dup_cached]);
        assert_eq!(cascade.len(), 4);
        assert_eq!(cascade[0].label, "flowseal_multirec_split");
        let unique_modes: HashSet<String> = cascade
            .iter()
            .map(|g| format!("{:?}", g.split_mode))
            .collect();
        assert_eq!(unique_modes.len(), cascade.len());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancelled_probe_returns_idle_instead_of_tspu_hard_block() {
        let srv = spawn_mock_tls_server(28 * 1024, false).await;
        let ctrl = spawn_mock_tls_server(1024, false).await;
        let tls_client = make_test_client_config();
        let mut store = TripletStore::new();
        let (tx, rx) = watch::channel(true);
        let _ = tx;

        let probe_cfg = ProbeConfig {
            network_key: "wifi_cancel_test".into(),
            isp_asn: "AS12389".into(),
            is_mobile: false,
            preferred_preset: DpiProfilePreset::AutoBalanced,
            force_rescan: false,
            hard_cap_ms: 10_000,
            control_target: ProbeTarget {
                host: "ya.ru".into(),
                path: "/".into(),
                addrs: vec![ctrl],
                min_body_bytes: CONTROL_MIN_BODY_BYTES,
            },
            primary_target: ProbeTarget {
                host: "www.youtube.com".into(),
                path: "/".into(),
                addrs: vec![srv],
                min_body_bytes: CANARY_MIN_BODY_BYTES,
            },
        };

        let res = run_deterministic_canary_screening(&probe_cfg, &mut store, tls_client, None, rx).await;
        assert_eq!(res.diagnosis, NetworkDiagnosis::Idle);
        assert!(!res.recommend_warp);
    }

    #[tokio::test]
    async fn handover_cancels_pending_control_https_and_closes_socket() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut cfg =
            ProbeConfig::production_default("wifi", "", false, DpiProfilePreset::AutoBalanced);
        // The resolver filters loopback from hostname lookups. An explicit control fixture
        // address bypasses that filter, leaving only the control HTTPS probe to run.
        cfg.primary_target.host = "127.0.0.1".into();
        cfg.control_target.addrs = vec![listener.local_addr().unwrap()];
        let mut store = TripletStore::new();
        let (cancel, rx) = watch::channel(false);
        let check_socket = async {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut handshake = [0; 1];
            socket.read_exact(&mut handshake).await.unwrap();
            cancel.send(true).unwrap();
            let mut remaining = Vec::new();
            socket.read_to_end(&mut remaining).await.unwrap();
        };
        let screening = run_deterministic_canary_screening(
            &cfg,
            &mut store,
            make_test_client_config(),
            None,
            rx,
        );

        let (res, ()) = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(screening, check_socket)
        })
        .await
        .expect("handover must close the stalled control socket before its deadline");
        assert_eq!(res.diagnosis, NetworkDiagnosis::Idle);
        assert!(!res.recommend_warp);
    }

    #[test]
    fn fake_winner_chameleon_builds_four_group_fake_cascade_and_mobile_preset() {
        let mobile_cands = curated_candidate_cascades(DpiProfilePreset::AutoBalanced, true);
        let cham = mobile_cands
            .iter()
            .find(|c| c.groups[0].label == "chameleon_google_autottl5")
            .expect("chameleon candidate");
        assert_eq!(cham.preset, DpiProfilePreset::MobileLte);
        let full = build_full_winning_cascade(cham.preset, cham.groups.clone());
        assert_eq!(full.len(), 4);
        assert!(validate_cascade_order(&full).is_ok());
        assert!(full.iter().all(|g| g.uses_fake()));
    }

    fn seeded_store() -> TripletStore {
        let mut store = TripletStore::new();
        store.record_success(StrategyTripletRecord {
            network_key: "wifi_force".into(),
            isp_asn: "AS12389".into(),
            preset: DpiProfilePreset::AutoBalanced,
            genome: DpiProfilePreset::AutoBalanced.build_cascade()[0].clone(),
            score_bps: 1_000_000,
            handshake_ms: 50,
            updated_epoch_ms: 1_000,
            quality: Default::default(),
            consecutive_failures: 0,
            verified_yt_proxy_v4: None,
            synthesized_dsl: String::new(),
            backups: None,
            tspu_signature: String::new(),
        });
        store
    }

    #[test]
    fn ambiguous_responses_and_local_errors_are_not_transfer_failures() {
        for error in ["short_body_complete", "invalid_http_framing", "http_non_2xx",
            "bridge_write_failed", "desync_connect_failed", "invalid_sni"] {
            assert!(!ProbeOutcome { error, ..Default::default() }.failed_transfer());
        }
        assert!(ProbeOutcome { error: "conn_reset", ..Default::default() }.failed_transfer());
        assert!(!ProbeOutcome {
            error: "timeout_body_16kb", http_status: 503, ..Default::default()
        }.failed_transfer());
    }

    #[tokio::test]
    async fn cached_transfer_cut_needs_confirmed_connectivity_before_penalty() {
        let mut cfg = ProbeConfig::production_default("wifi_force", "AS12389", false, DpiProfilePreset::AutoBalanced);
        cfg.primary_target.addrs = vec![spawn_mock_tls_raw_response_server(
            "HTTP/1.1 200 OK\r\nContent-Length: 28672\r\n\r\n", 14 * 1024, false,
        ).await];
        cfg.control_target.addrs = vec![spawn_mock_tls_raw_response_server(
            "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n", 0, false,
        ).await];
        let mut store = seeded_store();
        let before = store.serialize();
        let (_tx, rx) = watch::channel(false);
        let first = run_deterministic_canary_screening(
            &cfg, &mut store, make_test_client_config(), None, rx.clone(),
        ).await;
        assert_eq!(first.probe_rx_bytes, 14 * 1024);
        assert_eq!(store.serialize(), before);

        cfg.control_target.addrs = vec![spawn_mock_tls_server(512, false).await];
        let second = run_deterministic_canary_screening(
            &cfg, &mut store, make_test_client_config(), None, rx,
        ).await;
        assert_eq!(second.diagnosis, NetworkDiagnosis::TspuThrottled16Kb);
        assert_eq!(store.lookup_exact("wifi_force", "AS12389").unwrap().consecutive_failures, 1);
    }

    #[tokio::test]
    async fn handover_during_control_discards_pending_cache_miss() {
        let mut cfg = ProbeConfig::production_default("wifi_force", "AS12389", false, DpiProfilePreset::AutoBalanced);
        cfg.primary_target.addrs = vec![spawn_mock_tls_raw_response_server(
            "HTTP/1.1 200 OK\r\nContent-Length: 28672\r\n\r\n", 14 * 1024, false,
        ).await];
        let control = TcpListener::bind("127.0.0.1:0").await.unwrap();
        cfg.control_target.addrs = vec![control.local_addr().unwrap()];
        let mut store = seeded_store();
        let before = store.serialize();
        let (cancel, rx) = watch::channel(false);
        let handover = async {
            let (mut stream, _) = control.accept().await.unwrap();
            stream.read_u8().await.unwrap();
            cancel.send(true).unwrap();
        };
        let screening = run_deterministic_canary_screening(
            &cfg, &mut store, make_test_client_config(), None, rx,
        );
        let (res, ()) = tokio::time::timeout(Duration::from_secs(8), async {
            tokio::join!(screening, handover)
        }).await.expect("screening should reach the control");
        assert_eq!(res.diagnosis, NetworkDiagnosis::Idle);
        assert_eq!(store.serialize(), before);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn force_rescan_bypasses_cached_triplet_fast_path() {
        let healthy_srv = spawn_mock_tls_server(28 * 1024, false).await;
        let control_srv = spawn_mock_tls_server(512, false).await;
        let tls_client = make_test_client_config();
        let mut store = seeded_store();
        let (_tx, rx) = watch::channel(false);
        let mut cfg = ProbeConfig::production_default("wifi_force", "AS12389", false, DpiProfilePreset::AutoBalanced);
        cfg.force_rescan = true;
        cfg.control_target.addrs = vec![control_srv];
        cfg.control_target.min_body_bytes = CONTROL_MIN_BODY_BYTES;
        cfg.primary_target.addrs = vec![healthy_srv];
        let res = run_deterministic_canary_screening(&cfg, &mut store, tls_client, None, rx).await;
        assert_eq!(res.diagnosis, NetworkDiagnosis::DpiBypassActive);
        assert!(!res.from_cache);
        assert!(!res.synthesized_args.is_empty());
        assert!(vela_dpi::parse_byedpi_strategy(&res.synthesized_args).is_ok());
    }

    #[test]
    fn missing_dns_or_unrun_control_never_implies_whitelist_or_offline() {
        use NetworkDiagnosis::*;
        let evidence = FailureEvidence::default();
        for control in [ControlCheck::Verified, ControlCheck::NoRoute, ControlCheck::Skipped] {
            assert_eq!(diagnose_failed_screening(true, control, &evidence), (DnsFailed, false));
        }
        let classify = |control| diagnose_failed_screening(false, control, &evidence);
        assert_eq!(classify(ControlCheck::MissingDns), (DnsFailed, false));
        assert_eq!(classify(ControlCheck::Skipped), (CheckIncomplete, false));
        assert_eq!(classify(ControlCheck::Inconclusive), (CheckIncomplete, false));
        assert_eq!(classify(ControlCheck::NoRoute), (Offline, false));
        assert_eq!(classify(ControlCheck::Verified), (TspuHardBlock, true));
    }

    #[test]
    fn probe_isolation_propagates_host_cache_false_into_custom_plan() {
        let mut parsed = vela_dpi::parse_byedpi_strategy("-r1+s -s0+sm -At,r -d1 -n {sni} -f-1")
            .expect("parse strategy");
        for grp in &mut parsed.groups {
            grp.host_cache = Some(false);
        }
        let genomes =
            vela_dpi::build_genomes_from_dsl(&parsed, &vela_dpi::DpiUserOverrides::default());
        assert_eq!(genomes.len(), 2);
        for g in &genomes {
            let plan = g.custom_plan.as_ref().expect("custom_plan present");
            assert_eq!(plan.host_cache, Some(false));
        }
    }

    #[test]
    fn custom_probe_report_serializes_per_domain_results_and_sanitizes_hosts() {
        let report = CustomStrategyProbeReport {
            ok: true,
            pq_tls_ok: true,
            http_status: 206,
            body_bytes: 24_576,
            handshake_ms: 152,
            total_ms: 620,
            groups: 2,
            error: String::new(),
            warnings: vec!["w1".to_owned()],
            domains_passed: 1,
            domains_total: 2,
            domain_results: vec![
                DomainProbeResult {
                    host: "www.youtube.com".to_owned(),
                    ok: true,
                    pq_ok: true,
                    rtt_ms: 144,
                    error: String::new(),
                },
                DomainProbeResult {
                    host: "redirector.googlevideo.com".to_owned(),
                    ok: false,
                    pq_ok: false,
                    rtt_ms: 0,
                    error: "blackhole".to_owned(),
                },
            ],
        };
        let json = report.to_json();
        assert!(json.contains("\"domainsPassed\":1"), "got {json}");
        assert!(json.contains("\"domainsTotal\":2"), "got {json}");
        assert!(json.contains("\"host\":\"www.youtube.com\""), "got {json}");
        assert!(json.contains("\"rttMs\":144"), "got {json}");
        assert!(json.contains("\"error\":\"blackhole\""), "got {json}");

        let clean = sanitize_probe_domains(&[
            "  WWW.YouTube.com. ".to_owned(),
            "www.youtube.com".to_owned(),
            "bad host".to_owned(),
            "x".to_owned(),
            "a..b.com".to_owned(),
            "redirector.googlevideo.com".to_owned(),
        ]);
        assert_eq!(
            clean,
            vec!["www.youtube.com", "redirector.googlevideo.com"]
        );
    }

    #[test]
    fn select_lookup_addrs_ipv4_first_prioritizes_v4_over_v6_and_preserves_ipv6_only() {
        let v6 = |last: u16| -> SocketAddr {
            SocketAddr::new(
                IpAddr::V6(std::net::Ipv6Addr::new(0x2001, 0x4860, 0x4829, 0x400, 0, 0, 0, last)),
                443,
            )
        };
        let v4 = |last: u8| -> SocketAddr {
            SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::new(142, 251, 155, last)), 443)
        };

        // Case 1: 6 IPv6 ahead of 6 IPv4 -> return the 6 IPv4 addresses.
        let mut mixed_12 = Vec::new();
        for i in 1..=6 {
            mixed_12.push(v6(i));
        }
        for i in 1..=6 {
            mixed_12.push(v4(i));
        }
        let picked_1 = select_lookup_addrs_ipv4_first(mixed_12, 6);
        assert_eq!(picked_1, vec![v4(1), v4(2), v4(3), v4(4), v4(5), v4(6)]);

        // Case 2: 4 IPv6 + 2 IPv4 + sinkhole + duplicate IPv4 -> [2 IPv4, 4 IPv6].
        let sinkhole = SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::new(0, 0, 0, 0)), 443);
        let picked_2 = select_lookup_addrs_ipv4_first(
            vec![v6(1), v6(2), sinkhole, v4(10), v6(3), v4(10), v4(11), v6(4)],
            6,
        );
        assert_eq!(picked_2, vec![v4(10), v4(11), v6(1), v6(2), v6(3), v6(4)]);

        // Case 3: IPv6-only network preserves IPv6 addresses.
        let picked_3 = select_lookup_addrs_ipv4_first(vec![v6(1), v6(2), v6(3), v6(4)], 6);
        assert_eq!(picked_3, vec![v6(1), v6(2), v6(3), v6(4)]);
    }

    #[test]
    fn append_observed_ggc_hosts_dedups_and_respects_max_cap() {
        let mut domains = vec![
            "www.youtube.com".to_owned(),
            "rr1---sn-a.googlevideo.com".to_owned(),
        ];
        let observed = vec![
            "RR1---sn-a.googlevideo.com.".to_owned(),
            "rr2---sn-b.googlevideo.com".to_owned(),
            "rr3---sn-c.googlevideo.com".to_owned(),
        ];
        append_observed_ggc_hosts(&mut domains, &observed, 3);
        assert_eq!(
            domains,
            vec![
                "www.youtube.com",
                "rr1---sn-a.googlevideo.com",
                "rr2---sn-b.googlevideo.com",
            ]
        );
    }
}
