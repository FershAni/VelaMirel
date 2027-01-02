//! Tiered DPI cascade profiles, staggered connection attempts,
//! initial burst desynchronization, and atomic runtime telemetry.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use parking_lot::{Mutex, RwLock};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::autottl::{clear_autottl_cache, record_fake_leak, resolve_effective_fake_ttl};
use crate::sys::{
    ConnectedSocketOptions, connect_protected_tcp, emit_log, send_chunk_with_disoob,
    send_chunk_with_low_ttl, send_chunk_with_oob, send_fake_chunk_vmsplice,
};
use crate::{DpiStrategyGenome, FakeTtlMode, SplitMode, SynDeadIpTracker};

mod plain;
#[cfg(test)]
mod connection_test;

static LAST_DPI_ERR_LOG_MS: AtomicU64 = AtomicU64::new(0);
static LAST_DPI_WIN_LOG_MS: AtomicU64 = AtomicU64::new(0);
static HOST_STRATEGY_CACHE: OnceLock<Mutex<HashMap<String, (usize, Instant)>>> = OnceLock::new();
static NETWORK_PREFERRED_GROUP: OnceLock<Mutex<PreferredGroupState>> = OnceLock::new();
static OBSERVED_GGC_HOSTS: OnceLock<Mutex<Vec<(String, String, Instant)>>> = OnceLock::new();

static HOST_STRATEGY_CACHE_ENABLED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(true);

const MAX_HOST_STRATEGY_CACHE: usize = 256;
const HOST_STRATEGY_TTL: Duration = Duration::from_secs(300);
const MAX_OBSERVED_GGC_HOSTS: usize = 8;
const OBSERVED_GGC_HOST_TTL: Duration = Duration::from_secs(600);

#[derive(Default)]
struct PreferredGroupState {
    promoted_idx: Option<(usize, Instant)>,
    streak_idx: Option<usize>,
    streak_count: u8,
}

fn host_cache() -> &'static Mutex<HashMap<String, (usize, Instant)>> {
    HOST_STRATEGY_CACHE.get_or_init(|| Mutex::new(HashMap::with_capacity(64)))
}

fn preferred_group_state() -> &'static Mutex<PreferredGroupState> {
    NETWORK_PREFERRED_GROUP.get_or_init(|| Mutex::new(PreferredGroupState::default()))
}

fn observed_ggc_hosts() -> &'static Mutex<Vec<(String, String, Instant)>> {
    OBSERVED_GGC_HOSTS.get_or_init(|| Mutex::new(Vec::with_capacity(MAX_OBSERVED_GGC_HOSTS)))
}

fn clear_preferred_group_state() {
    let mut guard = preferred_group_state().lock();
    guard.promoted_idx = None;
    guard.streak_idx = None;
    guard.streak_count = 0;
}

pub(crate) fn lookup_promoted_group() -> Option<usize> {
    if !HOST_STRATEGY_CACHE_ENABLED.load(Ordering::Acquire) {
        return None;
    }
    let now = Instant::now();
    let mut guard = preferred_group_state().lock();
    if let Some((idx, exp)) = guard.promoted_idx {
        if exp > now {
            return Some(idx);
        }
        guard.promoted_idx = None;
    }
    None
}

pub(crate) fn record_network_group_win(group_idx: usize, group_label: &str) {
    if !HOST_STRATEGY_CACHE_ENABLED.load(Ordering::Acquire) {
        return;
    }
    let mut guard = preferred_group_state().lock();
    if group_idx == 0 {
        guard.streak_idx = None;
        guard.streak_count = 0;
        return;
    }
    if guard.streak_idx == Some(group_idx) {
        guard.streak_count = guard.streak_count.saturating_add(1);
    } else {
        guard.streak_idx = Some(group_idx);
        guard.streak_count = 1;
    }
    if guard.streak_count >= 2 {
        let changed = guard
            .promoted_idx
            .is_none_or(|(existing, _)| existing != group_idx);
        guard.promoted_idx = Some((group_idx, Instant::now() + HOST_STRATEGY_TTL));
        if changed {
            drop(guard);
            emit_log(
                1,
                &format!(
                    "vela-dpi: promoted group[{group_idx}] ({group_label}) to lead cold TLS flows"
                ),
            );
        }
    }
}

pub(crate) fn demote_promoted_group(failed_idx: usize) {
    let mut guard = preferred_group_state().lock();
    if guard
        .promoted_idx
        .is_some_and(|(existing, _)| existing == failed_idx)
    {
        guard.promoted_idx = None;
        guard.streak_idx = None;
        guard.streak_count = 0;
    }
}

fn extract_ggc_cluster_suffix(host: &str) -> Option<(String, String)> {
    let clean = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if clean.len() > 128
        || !clean.ends_with(".googlevideo.com")
        || !clean.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return None;
    }
    let (_, after) = clean.split_once("---sn-")?;
    let cluster = format!("sn-{after}");
    Some((cluster, clean))
}

/// Records a recently observed `rrN---sn-*.googlevideo.com` GGC host (deduplicated by cluster suffix).
pub fn record_observed_ggc_host(host: &str) {
    let Some((cluster, clean)) = extract_ggc_cluster_suffix(host) else {
        return;
    };
    let now = Instant::now();
    let exp = now + OBSERVED_GGC_HOST_TTL;
    let mut guard = observed_ggc_hosts().lock();
    guard.retain(|(_, _, existing_exp)| *existing_exp > now);
    if let Some(pos) = guard.iter().position(|(c, _, _)| c == &cluster) {
        guard.remove(pos);
    } else if guard.len() >= MAX_OBSERVED_GGC_HOSTS {
        guard.remove(0);
    }
    guard.push((cluster, clean, exp));
}

/// Returns up to `max_count` most recently observed live GGC hosts for multi-domain Studio probes.
pub fn snapshot_observed_ggc_hosts(max_count: usize) -> Vec<String> {
    if max_count == 0 {
        return Vec::new();
    }
    let now = Instant::now();
    let mut guard = observed_ggc_hosts().lock();
    guard.retain(|(_, _, existing_exp)| *existing_exp > now);
    guard
        .iter()
        .rev()
        .take(max_count)
        .map(|(_, full_host, _)| full_host.clone())
        .collect()
}

/// Clears the observed GGC host ring buffer.
pub fn clear_observed_ggc_hosts() {
    observed_ggc_hosts().lock().clear();
}

pub fn host_strategy_cache_enabled() -> bool {
    HOST_STRATEGY_CACHE_ENABLED.load(Ordering::Acquire)
}

/// Enables or disables per-domain winning DPI group caching at runtime.
pub fn set_host_strategy_cache_enabled(enabled: bool) {
    HOST_STRATEGY_CACHE_ENABLED.store(enabled, Ordering::Release);
    if !enabled {
        host_cache().lock().clear();
        clear_preferred_group_state();
    }
}

/// Clears per-domain winning DPI group cache only, preserving AutoTTL hop measurements and leak caps.
pub fn clear_host_strategy_cache_only() {
    host_cache().lock().clear();
    clear_preferred_group_state();
}

/// Clears both per-domain winning DPI group cache and AutoTTL hop measurements.
pub fn clear_host_strategy_cache() {
    host_cache().lock().clear();
    clear_preferred_group_state();
    clear_observed_ggc_hosts();
    clear_autottl_cache();
}

#[cfg(test)]
pub(crate) fn clear_host_cache_only_for_test() {
    host_cache().lock().clear();
    clear_preferred_group_state();
}

pub(crate) fn parent_domain_key(host: &str) -> Option<String> {
    let clean = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if clean.is_empty() || clean.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }
    let parts: Vec<&str> = clean.split('.').filter(|p| !p.is_empty()).collect();
    if parts.len() < 3 {
        return None;
    }
    let two_part = format!("{}.{}", parts[parts.len() - 2], parts[parts.len() - 1]);
    let is_cctld_2part = matches!(
        two_part.as_str(),
        "co.uk"
            | "com.ru"
            | "org.ru"
            | "net.ru"
            | "com.au"
            | "co.jp"
            | "co.il"
            | "com.br"
            | "com.ua"
    );
    let etld_plus_1_len = if is_cctld_2part { 3 } else { 2 };
    if parts.len() <= etld_plus_1_len {
        return None;
    }
    Some(format!("*.{}", parts[parts.len() - etld_plus_1_len..].join(".")))
}

pub(crate) fn lookup_host_strategy(sni: &str) -> Option<usize> {
    if !HOST_STRATEGY_CACHE_ENABLED.load(Ordering::Acquire) {
        return None;
    }
    let key = sni.trim().trim_end_matches('.').to_ascii_lowercase();
    if key.is_empty() {
        return None;
    }
    let now = Instant::now();
    let mut guard = host_cache().lock();
    if let Some(&(idx, exp)) = guard.get(&key) {
        if exp > now {
            return Some(idx);
        }
        guard.remove(&key);
    }
    if let Some(parent_key) = parent_domain_key(&key) {
        if let Some(&(idx, exp)) = guard.get(&parent_key) {
            if exp > now {
                return Some(idx);
            }
            guard.remove(&parent_key);
        }
    }
    None
}

fn insert_host_strategy_entry(
    guard: &mut HashMap<String, (usize, Instant)>,
    key: String,
    group_idx: usize,
    exp: Instant,
    now: Instant,
) {
    if !guard.contains_key(&key) && guard.len() >= MAX_HOST_STRATEGY_CACHE {
        guard.retain(|_, (_, existing_exp)| *existing_exp > now);
        if guard.len() >= MAX_HOST_STRATEGY_CACHE
            && let Some(first) = guard.keys().next().cloned()
        {
            guard.remove(&first);
        }
    }
    guard.insert(key, (group_idx, exp));
}

pub(crate) fn record_host_strategy(sni: &str, group_idx: usize) {
    if !HOST_STRATEGY_CACHE_ENABLED.load(Ordering::Acquire) {
        return;
    }
    let key = sni.trim().trim_end_matches('.').to_ascii_lowercase();
    if key.is_empty() {
        return;
    }
    let now = Instant::now();
    let exp = now + HOST_STRATEGY_TTL;
    let mut guard = host_cache().lock();
    if let Some(parent_key) = parent_domain_key(&key) {
        insert_host_strategy_entry(&mut guard, parent_key, group_idx, exp, now);
    }
    insert_host_strategy_entry(&mut guard, key, group_idx, exp, now);
}

pub(crate) fn invalidate_host_strategy(sni: &str, failed_idx: usize) {
    let key = sni.trim().trim_end_matches('.').to_ascii_lowercase();
    if key.is_empty() {
        return;
    }
    let mut guard = host_cache().lock();
    guard.remove(&key);
    if let Some(parent_key) = parent_domain_key(&key)
        && guard
            .get(&parent_key)
            .is_some_and(|&(cached_idx, _)| cached_idx == failed_idx)
    {
        guard.remove(&parent_key);
    }
}

fn should_log_throttled(slot: &AtomicU64, now_ms: u64, interval_ms: u64) -> bool {
    let prev = slot.load(Ordering::Relaxed);
    now_ms.saturating_sub(prev) >= interval_ms
        && slot
            .compare_exchange(prev, now_ms, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
}

/// Happy Eyeballs cascade group race delay (ms) used ONLY between two non-fake groups.
pub const HAPPY_EYEBALLS_GROUP_DELAY_MS: u64 = 120;
/// Additional Happy Eyeballs stagger (ms) before racing a 3rd eligible OOB-free non-fake group (`t = 320 ms`).
pub const HAPPY_EYEBALLS_THIRD_GROUP_DELAY_MS: u64 = 200;
/// Stagger delay (ms) before racing the trailing fallback pair (e.g., Group 2 Chameleon vs Group 3 DisOOB).
const FALLBACK_PAIR_STAGGER_MS: u64 = 250;
pub const DEFAULT_CONNECT_TIMEOUT_MS: u64 = 2_000;
pub const DEFAULT_FIRST_REPLY_TIMEOUT_MS: u64 = 2_000;
/// Cumulative server RX byte threshold before releasing temporary port-443 `TCP_WINDOW_CLAMP` & `drop_sack`.
pub const ANTI_16KB_RELEASE_BYTES: usize = 20 * 1024;
/// Maximum hold time (ms) for temporary handshake clamps on small API/REST requests.
pub const ANTI_16KB_RELEASE_TIMEOUT_MS: u64 = 500;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DpiProfilePreset {
    AutoBalanced = 0,
    MobileLte = 1,
    HomeIsp = 2,
    Aggressive16KbBypass = 3,
}

impl DpiProfilePreset {
    pub fn from_code(code: i32) -> Self {
        match code {
            1 => Self::MobileLte,
            2 => Self::HomeIsp,
            3 => Self::Aggressive16KbBypass,
            _ => Self::AutoBalanced,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::AutoBalanced => "auto_balanced",
            Self::MobileLte => "mobile_lte",
            Self::HomeIsp => "home_isp",
            Self::Aggressive16KbBypass => "aggressive_16kb",
        }
    }

    /// Builds the ordered cascade groups for this profile, enforcing:
    /// - Group 0 is always OOB-free and fake-free (prevents Rostelecom SYN-bans and close-cache fake certs).
    /// - Happy Eyeballs Group 1 pairs clean unclamped disorder (`PureDisorderS3`) or double-disorder.
    /// - True non-root `vmsplice` fake groups (`HostFakeSniVmsplice` & `FullFakeChameleon`) with ICMP
    ///   `AutoTTL` follow behind clean split/disorder groups.
    pub fn build_cascade(self) -> Vec<DpiStrategyGenome> {
        let auto_2_3_5 = FakeTtlMode::AutoTtl {
            delta: 2,
            min_ttl: 3,
            max_ttl: 5,
        };
        let auto_3_2_4 = FakeTtlMode::AutoTtl {
            delta: 3,
            min_ttl: 2,
            max_ttl: 4,
        };
        match self {
            Self::AutoBalanced => vec![
                DpiStrategyGenome {
                    label: "auto_flowseal_multirec".into(),
                    split_mode: SplitMode::FlowsealMultiRecSplit,
                    tls_record_split: true,
                    fake_ttl: FakeTtlMode::None,
                    anti_throttle_16kb_window: false,
                    drop_sack_cbpf: false,
                    quic_v2_upgrade: true,
                    custom_plan: None,
                },
                DpiStrategyGenome {
                    label: "sni_double_disorder_clean".into(),
                    split_mode: SplitMode::HostFakeSplitMidSld,
                    tls_record_split: true,
                    fake_ttl: FakeTtlMode::None,
                    anti_throttle_16kb_window: false,
                    drop_sack_cbpf: false,
                    quic_v2_upgrade: true,
                    custom_plan: None,
                },
                DpiStrategyGenome {
                    label: "tiny_mss_multirec".into(),
                    split_mode: SplitMode::TinyMssMultiRec,
                    tls_record_split: true,
                    fake_ttl: FakeTtlMode::None,
                    anti_throttle_16kb_window: false,
                    drop_sack_cbpf: false,
                    quic_v2_upgrade: true,
                    custom_plan: None,
                },
                DpiStrategyGenome {
                    label: "chameleon_google_autottl5".into(),
                    split_mode: SplitMode::FullFakeChameleon,
                    tls_record_split: true,
                    fake_ttl: auto_2_3_5,
                    anti_throttle_16kb_window: false,
                    drop_sack_cbpf: false,
                    quic_v2_upgrade: true,
                    custom_plan: None,
                },
            ],
            Self::MobileLte => vec![
                DpiStrategyGenome {
                    label: "lte_sni_double_disorder".into(),
                    split_mode: SplitMode::HostFakeSplitMidSld,
                    tls_record_split: true,
                    fake_ttl: FakeTtlMode::None,
                    anti_throttle_16kb_window: false,
                    drop_sack_cbpf: false,
                    quic_v2_upgrade: true,
                    custom_plan: None,
                },
                DpiStrategyGenome {
                    label: "lte_pure_disorder_sni".into(),
                    split_mode: SplitMode::PureDisorderS3,
                    tls_record_split: false,
                    fake_ttl: FakeTtlMode::None,
                    anti_throttle_16kb_window: false,
                    drop_sack_cbpf: false,
                    quic_v2_upgrade: true,
                    custom_plan: None,
                },
                DpiStrategyGenome {
                    label: "lte_chameleon_google_autottl5".into(),
                    split_mode: SplitMode::FullFakeChameleon,
                    tls_record_split: true,
                    fake_ttl: auto_2_3_5,
                    anti_throttle_16kb_window: false,
                    drop_sack_cbpf: false,
                    quic_v2_upgrade: true,
                    custom_plan: None,
                },
                DpiStrategyGenome {
                    label: "lte_disoob_low_ttl_rescue".into(),
                    split_mode: SplitMode::DisoobLowTtl,
                    tls_record_split: true,
                    fake_ttl: FakeTtlMode::FixedTtl(1),
                    anti_throttle_16kb_window: false,
                    drop_sack_cbpf: false,
                    quic_v2_upgrade: true,
                    custom_plan: None,
                },
            ],
            Self::HomeIsp => vec![
                DpiStrategyGenome {
                    label: "isp_flowseal_multirec".into(),
                    split_mode: SplitMode::FlowsealMultiRecSplit,
                    tls_record_split: true,
                    fake_ttl: FakeTtlMode::None,
                    anti_throttle_16kb_window: false,
                    drop_sack_cbpf: false,
                    quic_v2_upgrade: true,
                    custom_plan: None,
                },
                DpiStrategyGenome {
                    label: "isp_sni_double_disorder".into(),
                    split_mode: SplitMode::HostFakeSplitMidSld,
                    tls_record_split: true,
                    fake_ttl: FakeTtlMode::None,
                    anti_throttle_16kb_window: false,
                    drop_sack_cbpf: false,
                    quic_v2_upgrade: true,
                    custom_plan: None,
                },
                DpiStrategyGenome {
                    label: "isp_tiny_mss_multirec".into(),
                    split_mode: SplitMode::TinyMssMultiRec,
                    tls_record_split: true,
                    fake_ttl: FakeTtlMode::None,
                    anti_throttle_16kb_window: false,
                    drop_sack_cbpf: false,
                    quic_v2_upgrade: true,
                    custom_plan: None,
                },
                DpiStrategyGenome {
                    label: "isp_chameleon_google_autottl5".into(),
                    split_mode: SplitMode::FullFakeChameleon,
                    tls_record_split: true,
                    fake_ttl: auto_2_3_5,
                    anti_throttle_16kb_window: false,
                    drop_sack_cbpf: false,
                    quic_v2_upgrade: true,
                    custom_plan: None,
                },
            ],
            Self::Aggressive16KbBypass => vec![
                DpiStrategyGenome {
                    label: "anti16kb_sni_double_disorder".into(),
                    split_mode: SplitMode::HostFakeSplitMidSld,
                    tls_record_split: true,
                    fake_ttl: FakeTtlMode::None,
                    anti_throttle_16kb_window: true,
                    drop_sack_cbpf: false,
                    quic_v2_upgrade: true,
                    custom_plan: None,
                },
                DpiStrategyGenome {
                    label: "anti16kb_tiny_mss_multirec".into(),
                    split_mode: SplitMode::TinyMssMultiRec,
                    tls_record_split: true,
                    fake_ttl: FakeTtlMode::None,
                    anti_throttle_16kb_window: true,
                    drop_sack_cbpf: false,
                    quic_v2_upgrade: true,
                    custom_plan: None,
                },
                DpiStrategyGenome {
                    label: "anti16kb_window_sack_multisplit".into(),
                    split_mode: SplitMode::MultiSplitSni,
                    tls_record_split: true,
                    fake_ttl: FakeTtlMode::None,
                    anti_throttle_16kb_window: true,
                    drop_sack_cbpf: true,
                    quic_v2_upgrade: true,
                    custom_plan: None,
                },
                DpiStrategyGenome {
                    label: "anti16kb_chameleon_autottl4".into(),
                    split_mode: SplitMode::FullFakeChameleon,
                    tls_record_split: true,
                    fake_ttl: auto_3_2_4,
                    anti_throttle_16kb_window: true,
                    drop_sack_cbpf: false,
                    quic_v2_upgrade: true,
                    custom_plan: None,
                },
            ],
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DpiUserOverrides {
    pub method: String,
    pub tls_rec_enabled: bool,
    pub anti_16kb_enabled: bool,
    pub drop_sack_enabled: bool,
    pub custom_args: String,
}

impl Default for DpiUserOverrides {
    fn default() -> Self {
        Self {
            method: "auto".to_owned(),
            tls_rec_enabled: true,
            anti_16kb_enabled: false,
            drop_sack_enabled: false,
            custom_args: String::new(),
        }
    }
}

impl DpiUserOverrides {
    pub fn has_custom_dsl(&self) -> bool {
        !self.custom_args.trim().is_empty()
    }

    pub fn is_default(&self) -> bool {
        self.method.trim().eq_ignore_ascii_case("auto")
            && self.tls_rec_enabled
            && !self.anti_16kb_enabled
            && !self.drop_sack_enabled
            && self.custom_args.trim().is_empty()
    }
}

static DPI_USER_OVERRIDES: OnceLock<RwLock<DpiUserOverrides>> = OnceLock::new();

fn user_overrides_store() -> &'static RwLock<DpiUserOverrides> {
    DPI_USER_OVERRIDES.get_or_init(|| RwLock::new(DpiUserOverrides::default()))
}

pub fn set_dpi_user_overrides(ov: DpiUserOverrides) {
    *user_overrides_store().write() = ov;
}

pub fn current_dpi_user_overrides() -> DpiUserOverrides {
    user_overrides_store().read().clone()
}

/// Check ownership without copying the user's method and strategy text.
pub fn has_custom_dpi_overrides() -> bool {
    user_overrides_store().read().has_custom_dsl()
}

/// Applies explicit user DPI method/flags and custom CLI overrides cleanly on top of a base cascade,
/// always preserving `vela_dpi::validate_cascade_order` invariants.
pub fn apply_user_overrides(
    mut groups: Vec<DpiStrategyGenome>,
    ov: &DpiUserOverrides,
) -> Vec<DpiStrategyGenome> {
    if groups.is_empty() || ov.is_default() {
        return groups;
    }

    // Full clean-room ByeDPI/ByeByeDPI DSL execution when user supplied `custom_args`.
    // User-authored `-A` group order is honored verbatim without forcing `validate_cascade_order`.
    if ov.has_custom_dsl() {
        match crate::strategy_dsl::parse_byedpi_strategy(&ov.custom_args) {
            Ok(parsed) => {
                for w in &parsed.warnings {
                    emit_log(1, &format!("vela-dpi dsl warning: {w}"));
                }
                let compiled = crate::strategy_dsl::build_genomes_from_dsl(&parsed, ov);
                if !compiled.is_empty() {
                    emit_log(
                        0,
                        &format!(
                            "vela-dpi dsl active: groups={} warnings={}",
                            compiled.len(),
                            parsed.warnings.len()
                        ),
                    );
                    return compiled;
                }
            }
            Err(err) => {
                emit_log(
                    2,
                    &format!("vela-dpi dsl parse failed ({err}); falling back to base overrides"),
                );
            }
        }
    }

    let mut method = ov.method.trim().to_ascii_lowercase();
    if method.is_empty() {
        method = "auto".to_owned();
    }
    let mut tls_rec = ov.tls_rec_enabled;
    let mut anti_16kb = ov.anti_16kb_enabled;
    let mut drop_sack = ov.drop_sack_enabled;
    let mut drop_sack_explicit = false;
    let mut prefer_tiny_mss = false;
    let mut prefer_fake: Option<SplitMode> = None;
    let mut fake_ttl_override: Option<FakeTtlMode> = None;

    let mut tokens = ov.custom_args.split_ascii_whitespace().peekable();
    while let Some(tok) = tokens.next() {
        let lower = tok.trim().to_ascii_lowercase();
        match lower.as_str() {
            "--multisplit" | "-s" => method = "multisplit".to_owned(),
            "--hostfakesplit" => method = "hostfakesplit".to_owned(),
            "--disorder" | "-d" => method = "disorder".to_owned(),
            "--oob" | "-o" | "--disoob" => method = "oob".to_owned(),
            "--tiny-mss" | "--mss" => prefer_tiny_mss = true,
            "--chameleon" => prefer_fake = Some(SplitMode::FullFakeChameleon),
            "--fake" | "-f" => prefer_fake = Some(SplitMode::HostFakeSniVmsplice),
            "--tlsrec" => tls_rec = true,
            "--no-tlsrec" => tls_rec = false,
            "--anti-16kb" | "--wssize" | "-w" => anti_16kb = true,
            "--drop-sack" | "-y" => {
                drop_sack = true;
                drop_sack_explicit = true;
            }
            "--no-drop-sack" => {
                drop_sack = false;
                drop_sack_explicit = true;
            }
            "--autottl" => {
                fake_ttl_override = Some(FakeTtlMode::AutoTtl {
                    delta: 2,
                    min_ttl: 3,
                    max_ttl: 5,
                });
            }
            "--ttl" | "-t" => {
                if let Some(next_val) = tokens.next()
                    && let Ok(n) = next_val.trim().parse::<u8>()
                {
                    fake_ttl_override = Some(FakeTtlMode::FixedTtl(n.clamp(1, 16)));
                }
            }
            _ => {
                if let Some(val) = lower.strip_prefix("--ttl=")
                    && let Ok(n) = val.trim().parse::<u8>()
                {
                    fake_ttl_override = Some(FakeTtlMode::FixedTtl(n.clamp(1, 16)));
                }
            }
        }
    }

    let make_genome = |label: &str, split_mode: SplitMode, fake_ttl: FakeTtlMode| DpiStrategyGenome {
        label: label.to_owned(),
        split_mode,
        tls_record_split: tls_rec,
        fake_ttl,
        anti_throttle_16kb_window: anti_16kb,
        drop_sack_cbpf: drop_sack,
        quic_v2_upgrade: true,
        custom_plan: None,
    };

    if method == "oob" {
        let ttl = fake_ttl_override.unwrap_or(FakeTtlMode::None);
        groups = vec![
            make_genome("user_oob_split_disorder", SplitMode::OobSplitDisorder, ttl),
            make_genome("user_disoob_low_ttl", SplitMode::DisoobLowTtl, ttl),
            make_genome("user_oob_fallback", SplitMode::OobAfterCleanFallback, ttl),
        ];
    } else if let Some(fake_mode) = prefer_fake {
        let ttl = fake_ttl_override.unwrap_or(FakeTtlMode::AutoTtl {
            delta: 2,
            min_ttl: 3,
            max_ttl: 5,
        });
        let second_mode = if fake_mode == SplitMode::FullFakeChameleon {
            SplitMode::HostFakeSniVmsplice
        } else {
            SplitMode::FullFakeChameleon
        };
        groups = vec![
            make_genome("user_fake_primary", fake_mode, ttl),
            make_genome("user_fake_secondary", second_mode, ttl),
            make_genome("user_fake_offset1", SplitMode::FakeOffset1Chameleon, ttl),
        ];
    } else {
        if prefer_tiny_mss {
            groups[0].label = "user_tiny_mss".to_owned();
            groups[0].split_mode = SplitMode::TinyMssMultiRec;
            groups[0].fake_ttl = FakeTtlMode::None;
        } else {
            match method.as_str() {
                "multisplit" => {
                    groups[0].label = "user_multisplit".to_owned();
                    groups[0].split_mode = SplitMode::FlowsealMultiRecSplit;
                    groups[0].fake_ttl = FakeTtlMode::None;
                    if groups.len() > 1 && !groups[1].uses_fake() {
                        groups[1].label = "user_multisplit_sni".to_owned();
                        groups[1].split_mode = SplitMode::MultiSplitSni;
                    }
                }
                "hostfakesplit" => {
                    groups[0].label = "user_hostfakesplit".to_owned();
                    groups[0].split_mode = SplitMode::HostFakeSplitMidSld;
                    groups[0].fake_ttl = FakeTtlMode::None;
                }
                "disorder" => {
                    groups[0].label = "user_disorder".to_owned();
                    groups[0].split_mode = SplitMode::PureDisorderS3;
                    groups[0].fake_ttl = FakeTtlMode::None;
                    if groups.len() > 1 && !groups[1].uses_fake() {
                        groups[1].label = "user_disorder_multi".to_owned();
                        groups[1].split_mode = SplitMode::MultiDisorderLowTtl;
                    }
                }
                _ => {}
            }
        }
        if let Some(ttl) = fake_ttl_override {
            for g in &mut groups {
                if g.uses_fake() {
                    g.fake_ttl = ttl;
                }
            }
        }
    }

    for g in &mut groups {
        g.tls_record_split = tls_rec;
        if anti_16kb {
            g.anti_throttle_16kb_window = true;
        }
        if drop_sack && ((!g.uses_low_ttl_disorder() && !g.uses_fake()) || drop_sack_explicit) {
            g.drop_sack_cbpf = true;
        } else if drop_sack_explicit {
            g.drop_sack_cbpf = false;
        }
    }

    if crate::validate_cascade_order(&groups).is_err() {
        vec![groups.remove(0)]
    } else {
        groups
    }
}

#[derive(Debug)]
pub struct DpiRuntimeConfig {
    pub preset: DpiProfilePreset,
    pub is_mobile: bool,
    pub connect_timeout: Duration,
    pub first_reply_timeout: Duration,
    pub groups: Vec<DpiStrategyGenome>,
}

impl DpiRuntimeConfig {
    pub fn new(preset: DpiProfilePreset, is_mobile: bool) -> Self {
        let ov = current_dpi_user_overrides();
        Self {
            preset,
            is_mobile,
            connect_timeout: Duration::from_millis(DEFAULT_CONNECT_TIMEOUT_MS),
            first_reply_timeout: Duration::from_millis(if is_mobile {
                2_300
            } else {
                DEFAULT_FIRST_REPLY_TIMEOUT_MS
            }),
            groups: apply_user_overrides(preset.build_cascade(), &ov),
        }
    }

    pub fn with_custom_groups(
        preset: DpiProfilePreset,
        is_mobile: bool,
        groups: Vec<DpiStrategyGenome>,
    ) -> Result<Self, &'static str> {
        crate::validate_cascade_order(&groups)?;
        Ok(Self {
            preset,
            is_mobile,
            connect_timeout: Duration::from_millis(DEFAULT_CONNECT_TIMEOUT_MS),
            first_reply_timeout: Duration::from_millis(if is_mobile {
                2_300
            } else {
                DEFAULT_FIRST_REPLY_TIMEOUT_MS
            }),
            groups,
        })
    }

    /// Returns true if any active custom DSL group explicitly enables `--drop-quic`.
    pub fn effective_drop_quic(&self) -> bool {
        self.groups
            .iter()
            .any(|g| g.custom_plan.as_ref().is_some_and(|p| p.drop_quic))
    }
}

/// A single TUN video connection. Only the status serializer consumes this.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VideoTcpSample {
    pub started: Instant,
    pub last: Instant,
    pub bytes: u64,
    pub active_seconds: u8,
    pub gap_seconds: u8,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DpiCounterSample {
    pub video_tcp: Option<VideoTcpSample>,
    pub total_connections: u64,
    /// Pure TUN DPI only: (direct routing epoch, distinct responses queued
    /// through 64 KiB). Other transports retain their original evidence.
    pub verified_flows: Option<(u64, u64)>,
    /// Physical handover, independent of in-place profile changes.
    pub dpi_link_generation: Option<u64>,
    pub handshake_ok: u64,
    pub zero_eof_count: u64,
    pub tcp_reset_count: u64,
    pub syn_timeout_count: u64,
    pub tls_blackhole_count: u64,
    pub throttled_16kb_flows: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub group_wins: [u64; 4],
}

#[derive(Debug, Default)]
pub struct DpiTelemetry {
    pub total_connections: AtomicU64,
    pub active_connections: AtomicU64,
    pub handshake_ok: AtomicU64,
    pub zero_eof_count: AtomicU64,
    pub tcp_reset_count: AtomicU64,
    pub syn_timeout_count: AtomicU64,
    pub tls_blackhole_count: AtomicU64,
    pub throttled_16kb_flows: AtomicU64,
    pub rx_bytes: AtomicU64,
    pub tx_bytes: AtomicU64,
    pub group_wins: [AtomicU64; 4],
    // Keep UI totals independent from the evidence used by the learner.
    failed_zero_eof: AtomicU64,
    failed_tcp_resets: AtomicU64,
    dpi_rx_bytes: AtomicU64,
}

impl DpiTelemetry {
    pub fn record_rx_bytes(&self, len: usize, dpi_response: bool) {
        self.rx_bytes.fetch_add(len as u64, Ordering::Relaxed);
        if dpi_response {
            self.dpi_rx_bytes.fetch_add(len as u64, Ordering::Relaxed);
        }
    }

    pub fn record_16kb_stall(&self, dpi_response: bool, client_closed: bool) {
        if dpi_response && !client_closed {
            self.throttled_16kb_flows.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn record_exhausted_error(&self, kind: io::ErrorKind) {
        let counter = match kind {
            io::ErrorKind::UnexpectedEof => &self.failed_zero_eof,
            io::ErrorKind::ConnectionReset => &self.failed_tcp_resets,
            _ => return,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    pub fn sample_counters(&self) -> DpiCounterSample {
        DpiCounterSample {
            video_tcp: None,
            total_connections: self.total_connections.load(Ordering::Relaxed),
            verified_flows: None,
            dpi_link_generation: None,
            handshake_ok: self.handshake_ok.load(Ordering::Relaxed),
            zero_eof_count: self.failed_zero_eof.load(Ordering::Relaxed),
            tcp_reset_count: self.failed_tcp_resets.load(Ordering::Relaxed),
            syn_timeout_count: self.syn_timeout_count.load(Ordering::Relaxed),
            tls_blackhole_count: self.tls_blackhole_count.load(Ordering::Relaxed),
            throttled_16kb_flows: self.throttled_16kb_flows.load(Ordering::Relaxed),
            rx_bytes: self.dpi_rx_bytes.load(Ordering::Relaxed),
            tx_bytes: self.tx_bytes.load(Ordering::Relaxed),
            group_wins: [
                self.group_wins[0].load(Ordering::Relaxed),
                self.group_wins[1].load(Ordering::Relaxed),
                self.group_wins[2].load(Ordering::Relaxed),
                self.group_wins[3].load(Ordering::Relaxed),
            ],
        }
    }

    pub fn format_json(&self, running: bool, listen_port: u16, preset: DpiProfilePreset) -> String {
        format!(
            "{{\"running\":{},\"listenPort\":{},\"preset\":\"{}\",\"activeConns\":{},\"totalConns\":{},\"handshakeOk\":{},\"zeroEof\":{},\"tcpResets\":{},\"synTimeouts\":{},\"tlsBlackholes\":{},\"throttled16kb\":{},\"rxBytes\":{},\"txBytes\":{},\"groupWins\":[{},{},{},{}]}}",
            running,
            listen_port,
            preset.as_str(),
            self.active_connections.load(Ordering::Relaxed),
            self.total_connections.load(Ordering::Relaxed),
            self.handshake_ok.load(Ordering::Relaxed),
            self.zero_eof_count.load(Ordering::Relaxed),
            self.tcp_reset_count.load(Ordering::Relaxed),
            self.syn_timeout_count.load(Ordering::Relaxed),
            self.tls_blackhole_count.load(Ordering::Relaxed),
            self.throttled_16kb_flows.load(Ordering::Relaxed),
            self.rx_bytes.load(Ordering::Relaxed),
            self.tx_bytes.load(Ordering::Relaxed),
            self.group_wins[0].load(Ordering::Relaxed),
            self.group_wins[1].load(Ordering::Relaxed),
            self.group_wins[2].load(Ordering::Relaxed),
            self.group_wins[3].load(Ordering::Relaxed),
        )
    }
}

pub struct EstablishedUpstream {
    pub stream: TcpStream,
    pub initial_server_bytes: Vec<u8>,
    pub winning_group_idx: usize,
    pub pending_window_release: Option<ConnectedSocketOptions>,
    pub timings: UpstreamTimings,
}

#[derive(Debug)]
pub struct UpstreamTimings {
    pub connect_ms: u64,
    pub initial_write_ms: u64,
    pub first_reply_ms: Option<u64>,
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(1)
}

/// Returns `true` for RFC1918 private, link-local, and IPv6 ULA/link-local addresses
/// (including IPv4-mapped IPv6), intentionally excluding loopback so local test/proxy harnesses stay intact.
pub fn is_private_or_lan_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => {
            v6.is_unique_local()
                || v6.is_unicast_link_local()
                || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_private() || v4.is_link_local())
        }
    }
}

fn is_dpi_unrecoverable_background_host(sni: &str) -> bool {
    let clean = sni.trim().trim_end_matches('.').to_ascii_lowercase();
    if clean.is_empty() {
        return false;
    }
    const SUFFIXES: &[&str] = &[
        "facebook.com",
        "fbcdn.net",
        "fbsbx.com",
        "instagram.com",
        "cdninstagram.com",
        "pipe.aria.microsoft.com",
        "events.data.microsoft.com",
    ];
    SUFFIXES.iter().any(|sfx| {
        clean == *sfx
            || (clean.len() > sfx.len()
                && clean.ends_with(sfx)
                && clean.as_bytes()[clean.len() - sfx.len() - 1] == b'.')
    })
}

// The first TLS record may itself be complete while the handshake it carries
// continues in the next record. In that case the peer still needs more data.
fn complete_first_client_hello(data: &[u8]) -> bool {
    let Some(end) = crate::initial_tls_read_target(data) else {
        return false;
    };
    if end < 9 || data.len() < end || data[5] != 1 {
        return false;
    }
    let body = u32::from_be_bytes([0, data[6], data[7], data[8]]) as usize;
    body > 0 && body <= end - 9
}

/// Connects a stream and forwards the initial burst. A partial record cannot
/// elicit a TLS reply until the relay has forwarded the rest of the record.
pub async fn establish_desynced_upstream(
    candidates: &[SocketAddr],
    initial_client_payload: &[u8],
    cfg: &DpiRuntimeConfig,
    telemetry: &DpiTelemetry,
    syn_tracker: &Arc<Mutex<SynDeadIpTracker>>,
) -> io::Result<EstablishedUpstream> {
    if candidates.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "no target socket addresses available",
        ));
    }

    let now_ms = now_epoch_ms();
    let target_addr = select_best_candidate_addr(candidates, syn_tracker, now_ms);

    // Non-TLS / non-HTTP protocols (e.g., XMPP :5222 FCM push), RFC1918/LAN IPs, and empty bursts: plain protected TCP passthrough
    let is_tls_client_hello = complete_first_client_hello(initial_client_payload);
    let is_plain_http = vela_proto::is_plaintext_http_request(initial_client_payload);
    if initial_client_payload.is_empty()
        || is_private_or_lan_ip(target_addr.ip())
        || (!is_tls_client_hello && !is_plain_http)
    {
        return plain::establish(
            target_addr, candidates, initial_client_payload, cfg, telemetry, syn_tracker,
        ).await;
    }

    let sni_host = vela_proto::extract_sni_hostname(initial_client_payload).map(str::to_owned);
    if let Some(ref sni) = sni_host {
        record_observed_ggc_host(sni);
    }
    let http_host = if is_plain_http {
        vela_proto::locate_http_host_header(initial_client_payload).and_then(|h| {
            std::str::from_utf8(initial_client_payload.get(h.value_start..h.value_end)?)
                .ok()
                .map(str::to_owned)
        })
    } else {
        None
    };
    let host_label = sni_host.as_deref().or(http_host.as_deref());

    // Filter user-authored custom groups by `-H` / `-V` / `-K` / `--payload`.
    let has_custom_plan = cfg.groups.iter().any(|g| g.custom_plan.is_some());
    let filtered_groups_buf: Option<Vec<DpiStrategyGenome>> = if has_custom_plan {
        let matched: Vec<DpiStrategyGenome> = cfg
            .groups
            .iter()
            .filter(|g| {
                g.matches_target(
                    target_addr.port(),
                    host_label,
                    is_tls_client_hello,
                    is_plain_http,
                )
            })
            .cloned()
            .collect();
        if matched.is_empty() {
            // Host/port/protocol did not match any user filter -> clean protected TCP passthrough
            return plain::establish(
                target_addr, candidates, initial_client_payload, cfg, telemetry, syn_tracker,
            ).await;
        }
        Some(matched)
    } else {
        None
    };

    let filtered_cfg_storage;
    let active_cfg = if let Some(groups) = filtered_groups_buf {
        filtered_cfg_storage = DpiRuntimeConfig {
            preset: cfg.preset,
            is_mobile: cfg.is_mobile,
            connect_timeout: cfg.connect_timeout,
            first_reply_timeout: cfg.first_reply_timeout,
            groups,
        };
        &filtered_cfg_storage
    } else {
        cfg
    };

    let http_cfg_storage;
    let active_cfg = if is_plain_http && !has_custom_plan {
        let mut http_groups: Vec<DpiStrategyGenome> = active_cfg
            .groups
            .iter()
            .filter(|g| g.can_happy_eyeballs_race())
            .cloned()
            .collect();
        if http_groups.is_empty()
            && let Some(first) = active_cfg.groups.first()
        {
            http_groups.push(first.clone());
        }
        http_cfg_storage = DpiRuntimeConfig {
            preset: active_cfg.preset,
            is_mobile: active_cfg.is_mobile,
            connect_timeout: active_cfg.connect_timeout,
            first_reply_timeout: active_cfg.first_reply_timeout.min(Duration::from_millis(950)),
            groups: http_groups,
        };
        &http_cfg_storage
    } else {
        active_cfg
    };

    let use_host_cache = !active_cfg
        .groups
        .iter()
        .any(|g| g.custom_plan.as_ref().is_some_and(|p| p.host_cache == Some(false)));

    let single_quarantined_target =
        candidates.len() == 1 && syn_tracker.lock().is_quarantined(target_addr.ip(), now_ms);
    let fast_quarantined_cfg;
    let effective_cfg = if single_quarantined_target {
        let first_idx = if use_host_cache
            && let Some(ref sni) = sni_host
            && let Some(cached_idx) = lookup_host_strategy(sni)
            && cached_idx < active_cfg.groups.len()
        {
            cached_idx
        } else {
            0
        };
        let mut q_groups = vec![active_cfg.groups[first_idx].clone()];
        if active_cfg.groups.len() >= 2 && active_cfg.groups[first_idx].can_happy_eyeballs_race() {
            let second_idx = active_cfg
                .groups
                .iter()
                .enumerate()
                .find(|(i, g)| {
                    *i != first_idx
                        && g.can_happy_eyeballs_race()
                        && g.split_mode == SplitMode::HostFakeSplitMidSld
                })
                .or_else(|| {
                    active_cfg
                        .groups
                        .iter()
                        .enumerate()
                        .find(|(i, g)| *i != first_idx && g.can_happy_eyeballs_race())
                })
                .map(|(i, _)| i);
            if let Some(idx2) = second_idx {
                q_groups.push(active_cfg.groups[idx2].clone());
            }
        }
        fast_quarantined_cfg = DpiRuntimeConfig {
            preset: active_cfg.preset,
            is_mobile: active_cfg.is_mobile,
            connect_timeout: Duration::from_millis(800),
            first_reply_timeout: Duration::from_millis(950),
            groups: q_groups,
        };
        &fast_quarantined_cfg
    } else {
        active_cfg
    };

    let mut tried_indices: Vec<usize> = Vec::with_capacity(effective_cfg.groups.len());
    let mut last_err: Option<io::Error> = None;
    let mut skip_remaining_groups = false;

    // Case A: Cached winning strategy for this SNI (still Happy-Eyeballs races backup non-fake groups!)
    if use_host_cache
        && !single_quarantined_target
        && let Some(ref sni) = sni_host
        && let Some(cached_idx) = lookup_host_strategy(sni)
        && cached_idx < effective_cfg.groups.len()
    {
        if effective_cfg.groups[cached_idx].can_happy_eyeballs_race() {
            let mut race_indices = vec![cached_idx];
            for (idx, g) in effective_cfg.groups.iter().enumerate() {
                if race_indices.len() >= 3 {
                    break;
                }
                if idx != cached_idx && g.can_happy_eyeballs_race() {
                    race_indices.push(idx);
                }
            }
            if race_indices.len() >= 2 {
                let (race_res, launched) = race_non_fake_groups(
                    &race_indices,
                    target_addr,
                    initial_client_payload,
                    effective_cfg,
                    telemetry,
                    syn_tracker,
                )
                .await;
                match race_res {
                    Ok(won) => {
                        if won.winning_group_idx != cached_idx {
                            record_host_strategy(sni, won.winning_group_idx);
                            if is_tls_client_hello && use_host_cache {
                                record_network_group_win(
                                    won.winning_group_idx,
                                    &effective_cfg.groups[won.winning_group_idx].label,
                                );
                            }
                        }
                        return Ok(won);
                    }
                    Err(e) => {
                        tried_indices.extend(launched);
                        if is_tcp_connect_level_failure(&e) {
                            // TCP 3-way handshake itself failed before ClientHello desync; keep cached SNI
                            // strategy intact and do not repeat SYN timeouts across remaining groups on this IP.
                            skip_remaining_groups = true;
                        } else {
                            invalidate_host_strategy(sni, cached_idx);
                        }
                        last_err = Some(e);
                    }
                }
            } else {
                match attempt_single_group(
                    cached_idx,
                    &effective_cfg.groups[cached_idx],
                    target_addr,
                    initial_client_payload,
                    effective_cfg,
                    telemetry,
                    syn_tracker,
                    false,
                )
                .await
                {
                    Ok(won) => return Ok(won),
                    Err(e) => {
                        tried_indices.push(cached_idx);
                        if is_tcp_connect_level_failure(&e) {
                            skip_remaining_groups = true;
                        } else {
                            invalidate_host_strategy(sni, cached_idx);
                        }
                        last_err = Some(e);
                    }
                }
            }
        } else {
            match attempt_single_group(
                cached_idx,
                &effective_cfg.groups[cached_idx],
                target_addr,
                initial_client_payload,
                effective_cfg,
                telemetry,
                syn_tracker,
                false,
            )
            .await
            {
                Ok(won) => return Ok(won),
                Err(e) => {
                    tried_indices.push(cached_idx);
                    if is_tcp_connect_level_failure(&e) {
                        skip_remaining_groups = true;
                    } else {
                        invalidate_host_strategy(sni, cached_idx);
                    }
                    last_err = Some(e);
                }
            }
        }
    }

    // Case B: Non-fake & OOB-free Happy Eyeballs race across untried eligible groups (`Lesson #34, #35, #38, #43 & #55`)
    if !skip_remaining_groups {
        let promoted = if use_host_cache && is_tls_client_hello {
            lookup_promoted_group()
        } else {
            None
        };
        let mut untried_race: Vec<usize> = Vec::with_capacity(3);
        if let Some(p) = promoted
            && p < effective_cfg.groups.len()
            && !tried_indices.contains(&p)
            && effective_cfg.groups[p].can_happy_eyeballs_race()
        {
            untried_race.push(p);
        }
        for (idx, g) in effective_cfg.groups.iter().enumerate() {
            if untried_race.len() >= 3 {
                break;
            }
            if !tried_indices.contains(&idx)
                && !untried_race.contains(&idx)
                && g.can_happy_eyeballs_race()
            {
                untried_race.push(idx);
            }
        }
        if untried_race.len() >= 2 {
            let (race_res, launched) = race_non_fake_groups(
                &untried_race,
                target_addr,
                initial_client_payload,
                effective_cfg,
                telemetry,
                syn_tracker,
            )
            .await;
            match race_res {
                Ok(won) => {
                    if use_host_cache {
                        if let Some(ref sni) = sni_host {
                            record_host_strategy(sni, won.winning_group_idx);
                        }
                        if is_tls_client_hello {
                            record_network_group_win(
                                won.winning_group_idx,
                                &effective_cfg.groups[won.winning_group_idx].label,
                            );
                        }
                    }
                    return Ok(won);
                }
                Err(e) => {
                    tried_indices.extend(launched);
                    if is_tcp_connect_level_failure(&e) {
                        skip_remaining_groups = true;
                    } else if let Some(p) = promoted {
                        demote_promoted_group(p);
                    }
                    last_err = Some(e);
                }
            }
        }
    }

    // Case C: Race the first two remaining fallback groups with a 250 ms stagger, then sequential tail
    if !skip_remaining_groups {
        let remaining: Vec<usize> = (0..effective_cfg.groups.len())
            .filter(|idx| !tried_indices.contains(idx))
            .collect();
        if remaining.len() >= 2
            && !effective_cfg.groups[remaining[0]]
                .custom_plan
                .as_ref()
                .is_some_and(|p| p.triggers.blocks_failover())
        {
            let idx0 = remaining[0];
            let idx1 = remaining[1];
            match race_fallback_pair(
                idx0,
                idx1,
                target_addr,
                initial_client_payload,
                effective_cfg,
                telemetry,
                syn_tracker,
            )
            .await
            {
                Ok(won) => {
                    if use_host_cache {
                        if let Some(ref sni) = sni_host {
                            record_host_strategy(sni, won.winning_group_idx);
                        }
                        if is_tls_client_hello {
                            record_network_group_win(
                                won.winning_group_idx,
                                &effective_cfg.groups[won.winning_group_idx].label,
                            );
                        }
                    }
                    return Ok(won);
                }
                Err(e) => {
                    tried_indices.push(idx0);
                    tried_indices.push(idx1);
                    let abort_target = is_tcp_connect_level_failure(&e);
                    last_err = Some(e);
                    if abort_target {
                        skip_remaining_groups = true;
                    }
                }
            }
        }
    }

    if !skip_remaining_groups {
        for idx in 0..effective_cfg.groups.len() {
            if tried_indices.contains(&idx) {
                continue;
            }
            match attempt_single_group(
                idx,
                &effective_cfg.groups[idx],
                target_addr,
                initial_client_payload,
                effective_cfg,
                telemetry,
                syn_tracker,
                false,
            )
            .await
            {
                Ok(won) => {
                    if use_host_cache {
                        if let Some(ref sni) = sni_host {
                            record_host_strategy(sni, won.winning_group_idx);
                        }
                        if is_tls_client_hello {
                            record_network_group_win(
                                won.winning_group_idx,
                                &effective_cfg.groups[won.winning_group_idx].label,
                            );
                        }
                    }
                    return Ok(won);
                }
                Err(e) => {
                    let abort_target = is_tcp_connect_level_failure(&e);
                    let blocks_failover = effective_cfg.groups[idx]
                        .custom_plan
                        .as_ref()
                        .is_some_and(|p| p.triggers.blocks_failover());
                    last_err = Some(e);
                    if abort_target || blocks_failover {
                        break;
                    }
                }
            }
        }
    }

    // Secondary IP rotation if multiple candidate IPs exist and primary IP failed all cascade groups
    if candidates.len() >= 2 {
        let mut tried_addrs = vec![target_addr];
        let backup_race: Vec<usize> = active_cfg
            .groups
            .iter()
            .enumerate()
            .filter(|(_, g)| g.can_happy_eyeballs_race())
            .map(|(idx, _)| idx)
            .take(3)
            .collect();
        for _ in 0..2 {
            let Some(backup_addr) = select_next_candidate_addr(
                candidates,
                &tried_addrs,
                syn_tracker,
                now_epoch_ms(),
            ) else {
                break;
            };
            tried_addrs.push(backup_addr);
            let backup_res = if backup_race.len() >= 2 {
                race_non_fake_groups(
                    &backup_race,
                    backup_addr,
                    initial_client_payload,
                    active_cfg,
                    telemetry,
                    syn_tracker,
                )
                .await
                .0
            } else {
                attempt_single_group(
                    0,
                    &active_cfg.groups[0],
                    backup_addr,
                    initial_client_payload,
                    active_cfg,
                    telemetry,
                    syn_tracker,
                    false,
                )
                .await
            };
            if let Ok(won) = backup_res {
                if use_host_cache
                    && let Some(ref sni) = sni_host
                {
                    record_host_strategy(sni, won.winning_group_idx);
                }
                return Ok(won);
            }
        }
    }

    // Only a completed, failed connection contributes one EOF or reset.
    // A winning retry, cancelled future or empty plan contributes none.
    if let Some(err) = &last_err {
        telemetry.record_exhausted_error(err.kind());
    }
    let final_err = last_err.unwrap_or_else(|| {
        io::Error::new(io::ErrorKind::ConnectionReset, "all DPI cascade groups failed")
    });
    if is_tls_client_hello
        && final_err.kind() == io::ErrorKind::TimedOut
        && final_err.to_string().contains("ServerHello blackhole timeout")
    {
        syn_tracker
            .lock()
            .record_tls_blackhole(target_addr.ip(), now_epoch_ms(), false);
        if !single_quarantined_target
            && !sni_host
                .as_deref()
                .is_some_and(is_dpi_unrecoverable_background_host)
        {
            telemetry.tls_blackhole_count.fetch_add(1, Ordering::Relaxed);
        }
    }
    if !is_network_unreachable_err(&final_err)
        && should_log_throttled(&LAST_DPI_ERR_LOG_MS, now_epoch_ms(), 5_000)
    {
        let logged_groups = if skip_remaining_groups {
            tried_indices.len().max(1)
        } else {
            effective_cfg.groups.len()
        };
        emit_log(
            2,
            &format!(
                "vela-dpi: cascade exhausted target={target_addr} groups={logged_groups} err={final_err}",
            ),
        );
    }
    Err(final_err)
}

fn select_best_candidate_addr(
    candidates: &[SocketAddr],
    syn_tracker: &Arc<Mutex<SynDeadIpTracker>>,
    now_ms: u64,
) -> SocketAddr {
    let guard = syn_tracker.lock();
    candidates
        .iter()
        .copied()
        .find(|addr| !guard.is_quarantined(addr.ip(), now_ms))
        .unwrap_or(candidates[0])
}

fn select_next_candidate_addr(
    candidates: &[SocketAddr],
    tried: &[SocketAddr],
    syn_tracker: &Arc<Mutex<SynDeadIpTracker>>,
    now_ms: u64,
) -> Option<SocketAddr> {
    if candidates.len() < 2 {
        return None;
    }
    let guard = syn_tracker.lock();
    candidates
        .iter()
        .copied()
        .find(|addr| !tried.contains(addr) && !guard.is_quarantined(addr.ip(), now_ms))
        .or_else(|| candidates.iter().copied().find(|addr| !tried.contains(addr)))
}

/// A bounded diagnostic label. A caller may report a TLS exception even
/// when the upstream socket never connected. Never include the address.
pub fn upstream_failure_reason(err: &io::Error) -> &'static str {
    if is_network_unreachable_err(err) {
        "network_unreachable"
    } else if is_tcp_connect_level_failure(err) {
        match err.kind() {
            io::ErrorKind::TimedOut => "tcp_connect_timeout",
            io::ErrorKind::ConnectionRefused => "tcp_refused",
            _ => "tcp_address_unavailable",
        }
    } else if err.kind() == io::ErrorKind::TimedOut
        && err.to_string() == "ServerHello blackhole timeout"
    {
        "tls_reply_timeout"
    } else {
        match err.kind() {
            io::ErrorKind::UnexpectedEof => "upstream_eof",
            io::ErrorKind::ConnectionReset => "upstream_reset",
            io::ErrorKind::TimedOut => "upstream_timeout",
            _ => "upstream_error",
        }
    }
}

fn is_tcp_connect_level_failure(err: &io::Error) -> bool {
    is_network_unreachable_err(err)
        || matches!(
            err.kind(),
            io::ErrorKind::ConnectionRefused | io::ErrorKind::AddrNotAvailable
        )
        || (err.kind() == io::ErrorKind::TimedOut
            && err.to_string().contains("TCP SYN connect timed out"))
}

async fn race_fallback_pair(
    idx0: usize,
    idx1: usize,
    target_addr: SocketAddr,
    payload: &[u8],
    cfg: &DpiRuntimeConfig,
    telemetry: &DpiTelemetry,
    syn_tracker: &Arc<Mutex<SynDeadIpTracker>>,
) -> io::Result<EstablishedUpstream> {
    let g0 = &cfg.groups[idx0];
    let g1 = &cfg.groups[idx1];
    let fut0 = attempt_single_group(idx0, g0, target_addr, payload, cfg, telemetry, syn_tracker, false);
    tokio::pin!(fut0);

    let timer = tokio::time::sleep(Duration::from_millis(FALLBACK_PAIR_STAGGER_MS));
    tokio::pin!(timer);

    let mut alive0 = true;
    let mut last_err: Option<io::Error> = None;

    tokio::select! {
        biased;
        res0 = &mut fut0 => {
            match res0 {
                Ok(won) => return Ok(won),
                Err(e) => {
                    let blocks = g0
                        .custom_plan
                        .as_ref()
                        .is_some_and(|p| p.triggers.blocks_failover());
                    if is_tcp_connect_level_failure(&e) || blocks {
                        return Err(e);
                    }
                    return attempt_single_group(
                        idx1, g1, target_addr, payload, cfg, telemetry, syn_tracker, false,
                    )
                    .await;
                }
            }
        }
        () = &mut timer => {}
    }

    let fut1 = attempt_single_group(idx1, g1, target_addr, payload, cfg, telemetry, syn_tracker, true);
    tokio::pin!(fut1);
    let mut alive1 = true;

    while alive0 || alive1 {
        tokio::select! {
            res0 = &mut fut0, if alive0 => {
                alive0 = false;
                match res0 {
                    Ok(won) => return Ok(won),
                    Err(e) => last_err = Some(e),
                }
            }
            res1 = &mut fut1, if alive1 => {
                alive1 = false;
                match res1 {
                    Ok(won) => return Ok(won),
                    Err(e) => last_err = Some(e),
                }
            }
        }
    }

    Err(last_err.unwrap_or_else(|| {
        io::Error::new(io::ErrorKind::TimedOut, "ServerHello blackhole timeout")
    }))
}

async fn race_non_fake_groups(
    race_indices: &[usize],
    target_addr: SocketAddr,
    payload: &[u8],
    cfg: &DpiRuntimeConfig,
    telemetry: &DpiTelemetry,
    syn_tracker: &Arc<Mutex<SynDeadIpTracker>>,
) -> (io::Result<EstablishedUpstream>, Vec<usize>) {
    race_attempts(race_indices, |idx, racer| {
        attempt_single_group(idx, &cfg.groups[idx], target_addr, payload, cfg, telemetry, syn_tracker, racer)
    }).await
}

async fn race_attempts<T, F: std::future::Future<Output = io::Result<T>>>(
    race_indices: &[usize],
    start: impl Fn(usize, bool) -> F,
) -> (io::Result<T>, Vec<usize>) {
    let (idx0, idx1) = (race_indices[0], race_indices[1]);
    let first = start(idx0, false);
    tokio::pin!(first);
    let mut live0 = true;
    let mut last_error = None;

    tokio::select! {
        biased;
        result = &mut first => match result {
            Ok(winner) => return (Ok(winner), vec![idx0]),
            Err(e) if is_tcp_connect_level_failure(&e) => return (Err(e), vec![idx0]),
            Err(e) => {
                live0 = false;
                last_error = Some(e);
            }
        },
        () = tokio::time::sleep(Duration::from_millis(HAPPY_EYEBALLS_GROUP_DELAY_MS)) => {}
    }

    let second = start(idx1, true);
    tokio::pin!(second);
    let mut live1 = true;
    let mut third = race_indices.get(2).copied();
    let delay = tokio::time::sleep(Duration::from_millis(HAPPY_EYEBALLS_THIRD_GROUP_DELAY_MS));
    tokio::pin!(delay);
    // A connect error stops new attempts on this address. Already running
    // sockets still have their own deadlines and may have received a reply.
    let mut connect_error = None;
    while live0 || live1 {
        let result = tokio::select! {
            biased;
            r = &mut first, if live0 => { live0 = false; r }
            r = &mut second, if live1 => { live1 = false; r }
            () = &mut delay, if third.is_some() => break,
        };
        match result {
            Ok(winner) => return (Ok(winner), vec![idx0, idx1]),
            Err(e) if is_tcp_connect_level_failure(&e) => {
                third = None;
                connect_error = Some(e);
            }
            Err(e) => last_error = Some(e),
        }
    }

    let mut launched = vec![idx0, idx1];
    if let Some(idx2) = third {
        launched.push(idx2);
        let third = start(idx2, true);
        tokio::pin!(third);
        let mut live2 = true;
        while live0 || live1 || live2 {
            let result = tokio::select! {
                r = &mut first, if live0 => { live0 = false; r }
                r = &mut second, if live1 => { live1 = false; r }
                r = &mut third, if live2 => { live2 = false; r }
            };
            match result {
                Ok(winner) => return (Ok(winner), launched),
                Err(e) if is_tcp_connect_level_failure(&e) => connect_error = Some(e),
                Err(e) => last_error = Some(e),
            }
        }
    }
    let err = connect_error.or(last_error).unwrap_or_else(|| {
        io::Error::new(io::ErrorKind::ConnectionReset, "DPI connection attempts failed")
    });
    (Err(err), launched)
}

#[allow(clippy::too_many_arguments)]
async fn attempt_single_group(
    group_idx: usize,
    genome: &DpiStrategyGenome,
    target_addr: SocketAddr,
    payload: &[u8],
    cfg: &DpiRuntimeConfig,
    telemetry: &DpiTelemetry,
    syn_tracker: &Arc<Mutex<SynDeadIpTracker>>,
    is_racer: bool,
) -> io::Result<EstablishedUpstream> {
    let fallback_reply_cap = Duration::from_millis(if cfg.is_mobile { 950 } else { 850 });
    let default_reply_timeout = if group_idx + 1 < cfg.groups.len() {
        cfg.first_reply_timeout.min(fallback_reply_cap)
    } else {
        cfg.first_reply_timeout.min(Duration::from_millis(1_250))
    };
    let (window_clamp_bytes, init_rcvbuf_bytes, restore_rcvbuf_bytes, custom_mss_bytes, reply_timeout) =
        if let Some(ref plan) = genome.custom_plan {
            (
                plan.wssize_clamp.unwrap_or(0),
                plan.rcvbuf_init.unwrap_or(0),
                plan.rcvbuf_restore.or(plan.wssize_restore).unwrap_or(0),
                plan.custom_mss.unwrap_or(0),
                plan.timeout_ms
                    .map(Duration::from_millis)
                    .unwrap_or(default_reply_timeout),
            )
        } else {
            (0, 0, 0, 0, default_reply_timeout)
        };
    let sock_opts = ConnectedSocketOptions {
        is_mobile: cfg.is_mobile,
        apply_window_clamp_443: genome.anti_throttle_16kb_window,
        apply_drop_sack_cbpf: genome.drop_sack_cbpf,
        tiny_mss_443: genome.uses_tiny_mss(),
        window_clamp_bytes,
        init_rcvbuf_bytes,
        restore_rcvbuf_bytes,
        custom_mss_bytes,
    };

    let connecting = Instant::now();
    let mut stream = match connect_protected_tcp(target_addr, cfg.connect_timeout, sock_opts).await
    {
        Ok(s) => s,
        Err(e) => {
            if e.kind() == io::ErrorKind::TimedOut {
                telemetry.syn_timeout_count.fetch_add(1, Ordering::Relaxed);
                syn_tracker
                    .lock()
                    .record_syn_timeout(target_addr.ip(), now_epoch_ms(), is_racer);
            } else if e.kind() == io::ErrorKind::ConnectionReset {
                telemetry.tcp_reset_count.fetch_add(1, Ordering::Relaxed);
            }
            return Err(e);
        }
    };

    let connected = Instant::now();
    let used_fake_ttl = transmit_desynced_payload(&mut stream, target_addr, payload, genome).await?;
    let written = Instant::now();
    telemetry
        .tx_bytes
        .fetch_add(payload.len() as u64, Ordering::Relaxed);

    // Wait for first server reply (disarmed immediately once reply arrives)
    let mut reply_buf = vec![0u8; 8192];
    let n = match tokio::time::timeout(reply_timeout, stream.read(&mut reply_buf)).await {
        Ok(Ok(0)) => {
            // 0-byte EOF before any server reply -> SNI proxy / TSPU silent FIN drop (`Lesson #20`)
            telemetry.zero_eof_count.fetch_add(1, Ordering::Relaxed);
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "0-byte EOF before ServerHello",
            ));
        }
        Ok(Ok(bytes_read)) => bytes_read,
        Ok(Err(e)) => {
            if e.kind() == io::ErrorKind::ConnectionReset {
                telemetry.tcp_reset_count.fetch_add(1, Ordering::Relaxed);
                if genome.uses_fake()
                    && let Some(fttl) = used_fake_ttl
                {
                    record_fake_leak(target_addr.ip(), fttl);
                }
            }
            return Err(e);
        }
        Err(_) => {
            if genome.uses_fake()
                && let Some(fttl) = used_fake_ttl
                && fttl > 2
            {
                record_fake_leak(target_addr.ip(), fttl);
            }
            syn_tracker
                .lock()
                .record_tls_blackhole(target_addr.ip(), now_epoch_ms(), is_racer);
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "ServerHello blackhole timeout",
            ));
        }
    };

    let first_reply_ms = written.elapsed().as_millis() as u64;
    reply_buf.truncate(n);
    match vela_proto::classify_server_first_reply(&reply_buf) {
        vela_proto::ServerFirstReply::TlsAlert => {
            if genome.uses_fake()
                && let Some(fttl) = used_fake_ttl
            {
                record_fake_leak(target_addr.ip(), fttl);
            }
            return Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "server returned TLS fatal alert",
            ));
        }
        vela_proto::ServerFirstReply::HttpIspBlockOrRedirect => {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "ISP HTTP redirect/block detected",
            ));
        }
        vela_proto::ServerFirstReply::TlsServerHello
        | vela_proto::ServerFirstReply::ApplicationBytes => {}
    }

    // Two-phase Anti-16KB: defer releasing `TCP_WINDOW_CLAMP` & `drop_sack` until >= 20 KiB
    // flows through the stream (prevents premature TSPU window reset after ~122 B ServerHello).
    let pending_window_release = if sock_opts.apply_window_clamp_443
        || sock_opts.apply_drop_sack_cbpf
        || sock_opts.init_rcvbuf_bytes > 0
    {
        Some(sock_opts)
    } else {
        None
    };
    syn_tracker
        .lock()
        .mark_proven_ok(target_addr.ip(), now_epoch_ms());
    telemetry.handshake_ok.fetch_add(1, Ordering::Relaxed);
    telemetry.record_rx_bytes(reply_buf.len(), true);
    if let Some(slot) = telemetry.group_wins.get(group_idx) {
        slot.fetch_add(1, Ordering::Relaxed);
    }
    if group_idx > 0 && should_log_throttled(&LAST_DPI_WIN_LOG_MS, now_epoch_ms(), 5_000) {
        emit_log(
            0,
            &format!("vela-dpi: group[{group_idx}] ({}) won for {target_addr}", genome.label),
        );
    }

    Ok(EstablishedUpstream {
        stream,
        initial_server_bytes: reply_buf,
        winning_group_idx: group_idx,
        pending_window_release,
        timings: UpstreamTimings {
            connect_ms: connected.duration_since(connecting).as_millis() as u64,
            initial_write_ms: written.duration_since(connected).as_millis() as u64,
            first_reply_ms: Some(first_reply_ms),
        },
    })
}

/// Plans the framed payload (preserving exact TLS record bytes) and strictly increasing
/// TCP segment split offsets BEFORE record fragmentation hides the SNI offset.
pub fn plan_tls_desync_chunks(payload: &[u8], genome: &DpiStrategyGenome) -> (Vec<u8>, Vec<usize>) {
    let orig_sni = vela_proto::locate_tls_client_hello_sni(payload);
    if matches!(
        genome.split_mode,
        SplitMode::HostFakeSniVmsplice | SplitMode::PureDisorderS3
    ) {
        let framed = payload.to_vec();
        let offsets = normalize_split_offsets(
            crate::compute_client_hello_splits(&framed, genome.split_mode),
            framed.len(),
        );
        return (framed, offsets);
    }
    if matches!(
        genome.split_mode,
        SplitMode::FullFakeChameleon | SplitMode::FakeOffset1Chameleon
    ) {
        if genome.tls_record_split
            && let Some(sni) = orig_sni
        {
            let body_split = (sni.start + 1).saturating_sub(5).max(1);
            if let Some(framed) = vela_proto::split_tls_client_hello_record(payload, body_split) {
                let cut = framed.len().saturating_sub(1);
                return (framed, normalize_split_offsets(vec![cut], payload.len() + 5));
            }
        }
        let framed = payload.to_vec();
        let cut = framed.len().saturating_sub(1);
        return (framed.clone(), normalize_split_offsets(vec![cut], framed.len()));
    }

    if matches!(
        genome.split_mode,
        SplitMode::TinyMssMultiRec | SplitMode::FlowsealMultiRecSplit
    ) && let Some(sni) = orig_sni
        && payload.len() >= 7
        && payload[0] == 0x16
        && payload[1] == 0x03
    {
        let rec_len = u16::from_be_bytes([payload[3], payload[4]]) as usize;
        if 5 + rec_len <= payload.len() && rec_len >= 4 {
            let midsld = sni.mid_sld_offset(payload);
            let raw_body_cuts = [
                (sni.start + 1).saturating_sub(5).max(1),
                midsld.saturating_sub(5).max(1),
                sni.end.saturating_sub(6).max(1),
            ];
            let mut clean_cuts = Vec::with_capacity(3);
            for raw in raw_body_cuts {
                if raw > 0 && raw < rec_len && clean_cuts.last().copied().unwrap_or(0) < raw {
                    clean_cuts.push(raw);
                }
            }
            if !clean_cuts.is_empty()
                && let Some(framed) = vela_proto::split_tls_client_hello_multi_record(payload, &clean_cuts)
            {
                let mut rec_ends = Vec::with_capacity(clean_cuts.len());
                for (i, c) in clean_cuts.iter().enumerate() {
                    rec_ends.push(*c + (i + 1) * 5);
                }
                let mut raw_offsets = Vec::with_capacity(4 + rec_ends.len());
                match genome.split_mode {
                    SplitMode::TinyMssMultiRec => raw_offsets.push(1),
                    SplitMode::FlowsealMultiRecSplit => raw_offsets.push(sni.start),
                    _ => {}
                }
                raw_offsets.extend(rec_ends.iter().copied());
                let total_len = framed.len();
                if genome.split_mode == SplitMode::TinyMssMultiRec
                    && total_len > 900
                    && rec_ends.len() >= 2
                    && total_len.saturating_sub(rec_ends[0]) <= 64
                {
                    let last_idx = total_len.saturating_sub(1);
                    raw_offsets.push((rec_ends[0] + 3).min(last_idx));
                    raw_offsets.push((rec_ends[0] + 6).min(last_idx));
                    raw_offsets.push((rec_ends[0] + 9).min(last_idx));
                    raw_offsets.sort_unstable();
                    raw_offsets.dedup();
                }
                let final_offsets = match genome.split_mode {
                    SplitMode::TinyMssMultiRec => subdivide_large_spans(raw_offsets, total_len, 200),
                    SplitMode::FlowsealMultiRecSplit if total_len > 700 => {
                        subdivide_large_spans(raw_offsets, total_len, 240)
                    }
                    _ => normalize_split_offsets(raw_offsets, total_len),
                };
                return (framed, final_offsets);
            }
        }
    }

    if genome.tls_record_split
        && let Some(sni) = orig_sni
    {
        let midsld = sni.mid_sld_offset(payload);
        let body_split = match genome.split_mode {
            SplitMode::HostFakeSplitMidSld => midsld.saturating_sub(5).max(1),
            _ => (sni.start + 1).saturating_sub(5).max(1),
        };
        if let Some(framed) = vela_proto::split_tls_client_hello_record(payload, body_split) {
            let rec1_end = 5 + body_split;
            let last_idx = framed.len().saturating_sub(1);
            let raw_offsets = match genome.split_mode {
                SplitMode::MultiSplitSni => vec![
                    sni.start.min(rec1_end),
                    rec1_end,
                    (sni.start + 8).min(last_idx),
                    (sni.end + 4).min(last_idx),
                ],
                SplitMode::HostFakeSplitMidSld => {
                    let mut cuts = vec![
                        1,
                        sni.start.min(rec1_end),
                        rec1_end,
                        (rec1_end + 6).min(last_idx),
                        (sni.end + 5).min(last_idx),
                    ];
                    if framed.len() > 900 {
                        let tail_start = (sni.end + 5).min(last_idx);
                        let post_sni_tail = framed.len().saturating_sub(tail_start);
                        if post_sni_tail > 700 {
                            cuts.push((tail_start + 320).min(last_idx));
                        } else if post_sni_tail <= 64 {
                            cuts = vec![
                                1,
                                sni.start.min(rec1_end),
                                rec1_end,
                                (rec1_end + 3).min(last_idx),
                                (rec1_end + 6).min(last_idx),
                                (rec1_end + 9).min(last_idx),
                            ];
                        }
                    }
                    cuts
                }
                SplitMode::OobSplitDisorder => vec![
                    1,
                    rec1_end,
                    (sni.start + 8).min(last_idx),
                ],
                SplitMode::MultiDisorderLowTtl => vec![
                    1,
                    sni.start.min(rec1_end),
                    rec1_end,
                    (sni.end + 4).min(last_idx),
                ],
                _ => vec![
                    1,
                    sni.start.min(rec1_end),
                    rec1_end,
                    (sni.start + 8).min(last_idx),
                ],
            };
            return (framed.clone(), normalize_split_offsets(raw_offsets, framed.len()));
        }
    }

    let framed = payload.to_vec();
    let offsets = normalize_split_offsets(
        crate::compute_client_hello_splits(&framed, genome.split_mode),
        framed.len(),
    );
    (framed, offsets)
}

fn is_network_unreachable_err(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::NetworkUnreachable | io::ErrorKind::HostUnreachable
    ) || matches!(err.raw_os_error(), Some(101) | Some(113))
}

fn normalize_split_offsets(offsets: Vec<usize>, total_len: usize) -> Vec<usize> {
    let mut clean = Vec::with_capacity(offsets.len());
    for off in offsets {
        if off > 0 && off < total_len && clean.last().copied().unwrap_or(0) < off {
            clean.push(off);
        }
    }
    clean
}

/// Subdivides any TCP segment span larger than `max_chunk` into `<= max_chunk`-byte pieces
/// so long Chrome PQ-TLS ML-KEM ClientHellos (1,750–2,036 B) are segmented in userspace
/// without shrinking TCP SYN MSS (preserving full ~1,440 B inbound video packets).
fn subdivide_large_spans(offsets: Vec<usize>, total_len: usize, max_chunk: usize) -> Vec<usize> {
    if max_chunk == 0 || total_len <= max_chunk {
        return normalize_split_offsets(offsets, total_len);
    }
    let clean = normalize_split_offsets(offsets, total_len);
    let mut out = Vec::with_capacity(clean.len() + total_len / max_chunk);
    let mut prev = 0usize;
    for off in clean {
        while off.saturating_sub(prev) > max_chunk {
            prev += max_chunk;
            out.push(prev);
        }
        out.push(off);
        prev = off;
    }
    while total_len.saturating_sub(prev) > max_chunk {
        prev += max_chunk;
        out.push(prev);
    }
    out
}

async fn write_chunked_tail(
    stream: &mut TcpStream,
    data: &[u8],
    max_chunk: usize,
) -> io::Result<()> {
    for (idx, chunk) in data.chunks(max_chunk.max(1)).enumerate() {
        if idx > 0 {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        stream.write_all(chunk).await?;
    }
    Ok(())
}

async fn write_fast_retransmit_tail(
    stream: &mut TcpStream,
    data: &[u8],
    max_chunk: usize,
    min_segments: usize,
    gap_ms: u64,
) -> io::Result<()> {
    if data.is_empty() {
        return Ok(());
    }
    let chunk_sz = if min_segments > 1 && data.len() >= min_segments {
        (data.len() / min_segments).clamp(1, max_chunk.max(1))
    } else {
        max_chunk.max(1)
    };
    for (idx, chunk) in data.chunks(chunk_sz).enumerate() {
        if idx > 0 {
            tokio::time::sleep(Duration::from_millis(gap_ms)).await;
        }
        stream.write_all(chunk).await?;
    }
    Ok(())
}

async fn transmit_desynced_payload(
    stream: &mut TcpStream,
    peer_addr: SocketAddr,
    payload: &[u8],
    genome: &DpiStrategyGenome,
) -> io::Result<Option<u8>> {
    // 0. Verbatim execution path for user-authored ByeDPI / ByeByeDPI custom DSL strategies
    if let Some(ref plan) = genome.custom_plan {
        return transmit_custom_plan_payload(stream, peer_addr, payload, plan).await;
    }

    // 1. Plaintext HTTP request -> mix `Host:` casing and split inside Host value
    if vela_proto::is_plaintext_http_request(payload) {
        let working = vela_proto::mutate_http_host_mixed_case(payload)
            .unwrap_or_else(|| payload.to_vec());
        if let Some(span) = vela_proto::locate_http_host_header(&working) {
            let mid = span.midpoint().clamp(1, working.len() - 1);
            stream.write_all(&working[..mid]).await?;
            tokio::time::sleep(Duration::from_millis(3)).await;
            stream.write_all(&working[mid..]).await?;
            stream.flush().await?;
            return Ok(None);
        }
        stream.write_all(&working).await?;
        stream.flush().await?;
        return Ok(None);
    }

    let seed = (payload.len() as u64)
        .wrapping_mul(0x9E37_79B9_7F4A_7C15)
        ^ now_epoch_ms();
    let target_sni = vela_proto::extract_sni_hostname(payload);

    // 2. Non-root `vmsplice` HostFakeSplit strictly over `sni.start..sni.end`
    if genome.split_mode == SplitMode::HostFakeSniVmsplice
        && let Some(plan) = vela_proto::build_hostfakesplit_plan(
            payload,
            vela_proto::choose_fake_sni_for_target(target_sni, seed, false),
        )
    {
        stream.write_all(&plan.prefix).await?;
        tokio::time::sleep(Duration::from_millis(3)).await;
        let mut real_sni =
            Vec::with_capacity(plan.real_sni_left.len() + plan.real_sni_right.len());
        real_sni.extend_from_slice(&plan.real_sni_left);
        real_sni.extend_from_slice(&plan.real_sni_right);

        let fttl = resolve_effective_fake_ttl(peer_addr.ip(), genome.fake_ttl).await;
        let _ = send_fake_chunk_vmsplice(stream, &plan.fake_sni_exact_len, &real_sni, fttl).await?;
        tokio::time::sleep(Duration::from_millis(3)).await;
        if !plan.suffix.is_empty() {
            stream.write_all(&plan.suffix).await?;
        }
        stream.flush().await?;
        return Ok(Some(fttl));
    }

    // 3. Full Chameleon (`-f-1`) & Offset-1 Chameleon (`-s1 -O1 -f-1`) ClientHello via `vmsplice`
    if matches!(
        genome.split_mode,
        SplitMode::FullFakeChameleon | SplitMode::FakeOffset1Chameleon
    ) && payload.len() >= 43
    {
        let chameleon_sni = vela_proto::choose_fake_sni_for_target(target_sni, seed, true);
        let fake_orig =
            vela_proto::clone_tls_client_hello_with_fake_sni(payload, chameleon_sni, seed)
                .unwrap_or_else(|| {
                    let mut f = vela_proto::build_fake_tls_client_hello(chameleon_sni, payload.len(), seed);
                    if f.len() < payload.len() {
                        f.resize(payload.len(), 0x00);
                    } else if f.len() > payload.len() {
                        f.truncate(payload.len());
                    }
                    f
                });
        let fttl = resolve_effective_fake_ttl(peer_addr.ip(), genome.fake_ttl).await;

        let (fake_wire, real_wire) = if genome.tls_record_split
            && let Some(sni) = vela_proto::locate_tls_client_hello_sni(payload)
            && let body_split = (sni.start + 1).saturating_sub(5).max(1)
            && let Some(real_framed) = vela_proto::split_tls_client_hello_record(payload, body_split)
            && let Some(fake_framed) =
                vela_proto::split_tls_client_hello_record(&fake_orig, body_split)
            && fake_framed.len() == real_framed.len()
        {
            (fake_framed, real_framed)
        } else {
            (fake_orig, payload.to_vec())
        };

        let len = real_wire.len();
        if len > 1100
            && let Some(orig_sni) = vela_proto::locate_tls_client_hello_sni(payload)
        {
            let sni_wire_start = orig_sni.start.min(len.saturating_sub(1));
            let sni_wire_end = if len > payload.len() {
                (orig_sni.end + (len - payload.len())).min(len)
            } else {
                orig_sni.end.min(len)
            };
            if sni_wire_end <= 900 {
                let cut = (sni_wire_end + 16).min(900).min(len - 1);
                if genome.split_mode == SplitMode::FakeOffset1Chameleon && cut > 2 {
                    stream.write_all(&real_wire[..1]).await?;
                    tokio::time::sleep(Duration::from_millis(2)).await;
                    let _ = send_fake_chunk_vmsplice(
                        stream,
                        &fake_wire[1..cut],
                        &real_wire[1..cut],
                        fttl,
                    )
                    .await?;
                    tokio::time::sleep(Duration::from_millis(3)).await;
                    write_chunked_tail(stream, &real_wire[cut..], 240).await?;
                    stream.flush().await?;
                    return Ok(Some(fttl));
                } else if cut > 1 {
                    let _ = send_fake_chunk_vmsplice(
                        stream,
                        &fake_wire[..cut],
                        &real_wire[..cut],
                        fttl,
                    )
                    .await?;
                    tokio::time::sleep(Duration::from_millis(3)).await;
                    write_chunked_tail(stream, &real_wire[cut..], 240).await?;
                    stream.flush().await?;
                    return Ok(Some(fttl));
                }
            } else if len <= 3_600 {
                // Late-SNI PQ-TLS (> 900 B, fits in one 4 KiB vmsplice page): fake from byte 0 (or byte 1)
                // so bytes 0..sni.start never arm TSPU's TLS parser cleanly before the decoy hole.
                let cut = len - 4;
                if genome.split_mode == SplitMode::FakeOffset1Chameleon && cut > 2 {
                    stream.write_all(&real_wire[..1]).await?;
                    tokio::time::sleep(Duration::from_millis(2)).await;
                    let _ = send_fake_chunk_vmsplice(
                        stream,
                        &fake_wire[1..cut],
                        &real_wire[1..cut],
                        fttl,
                    )
                    .await?;
                    tokio::time::sleep(Duration::from_millis(3)).await;
                    write_fast_retransmit_tail(stream, &real_wire[cut..], 240, 4, 3).await?;
                    stream.flush().await?;
                    return Ok(Some(fttl));
                }
                let _ = send_fake_chunk_vmsplice(
                    stream,
                    &fake_wire[..cut],
                    &real_wire[..cut],
                    fttl,
                )
                .await?;
                tokio::time::sleep(Duration::from_millis(3)).await;
                write_fast_retransmit_tail(stream, &real_wire[cut..], 240, 4, 3).await?;
                stream.flush().await?;
                return Ok(Some(fttl));
            } else {
                // Oversized ClientHello (> 3600 B): write clean prefix in <= 480 B chunks,
                // then vmsplice a >= 64 B window covering SNI.
                let mut win_start = sni_wire_start.saturating_sub(16);
                let mut win_end = (sni_wire_end + 32).min(win_start + 800).min(len.saturating_sub(1));
                if win_end.saturating_sub(win_start) < 64 && len > 66 {
                    let expand = 64 - win_end.saturating_sub(win_start);
                    let take_left = expand.min(win_start.saturating_sub(1));
                    win_start -= take_left;
                    let take_right = expand - take_left;
                    win_end = (win_end + take_right).min(len - 1);
                }
                let max_win_end = if len > win_start + 8 {
                    len - 4
                } else {
                    len.saturating_sub(1)
                };
                win_end = win_end.min(max_win_end);
                if win_end > win_start && win_start > 0 {
                    write_chunked_tail(stream, &real_wire[..win_start], 480).await?;
                    tokio::time::sleep(Duration::from_millis(2)).await;
                    let _ = send_fake_chunk_vmsplice(
                        stream,
                        &fake_wire[win_start..win_end],
                        &real_wire[win_start..win_end],
                        fttl,
                    )
                    .await?;
                    tokio::time::sleep(Duration::from_millis(3)).await;
                    write_fast_retransmit_tail(stream, &real_wire[win_end..], 240, 4, 3).await?;
                    stream.flush().await?;
                    return Ok(Some(fttl));
                }
            }
        }
        if genome.split_mode == SplitMode::FakeOffset1Chameleon && len > 4 {
            let cut = if len > 8 { len - 4 } else { len - 1 };
            stream.write_all(&real_wire[..1]).await?;
            tokio::time::sleep(Duration::from_millis(3)).await;
            let _ = send_fake_chunk_vmsplice(
                stream,
                &fake_wire[1..cut],
                &real_wire[1..cut],
                fttl,
            )
            .await?;
            tokio::time::sleep(Duration::from_millis(3)).await;
            write_fast_retransmit_tail(stream, &real_wire[cut..], 240, 4, 3).await?;
            stream.flush().await?;
            return Ok(Some(fttl));
        }

        if len > 2 {
            // `-f-1`: leave >= 4 bytes after the vmsplice hole when possible so the server
            // emits 3+ DUP-ACKs and triggers TCP Fast Retransmit in 1 RTT instead of waiting for RTO.
            let cut = if len > 8 { len - 4 } else { len - 1 };
            let _ = send_fake_chunk_vmsplice(stream, &fake_wire[..cut], &real_wire[..cut], fttl)
                .await?;
            tokio::time::sleep(Duration::from_millis(3)).await;
            write_fast_retransmit_tail(stream, &real_wire[cut..], 240, 4, 3).await?;
            stream.flush().await?;
            return Ok(Some(fttl));
        }

        let _ = send_fake_chunk_vmsplice(stream, &fake_wire, &real_wire, fttl).await?;
        stream.flush().await?;
        return Ok(Some(fttl));
    }

    // 4. Plan multi-record + SNI TCP segmentation from original ClientHello BEFORE record splitting
    let (framed, offsets) = plan_tls_desync_chunks(payload, genome);

    // 4a. Unclamped pure byte-1 disorder + #14-style SNI multi-split (NO TLS record split)
    if genome.split_mode == SplitMode::PureDisorderS3 && !offsets.is_empty() {
        let first_cut = offsets[0];
        send_chunk_with_low_ttl(stream, &framed[..first_cut], 1).await?;
        tokio::time::sleep(Duration::from_millis(3)).await;
        let chunk_280 = framed.len() > 900;
        let mut segs_after_drop = 0usize;
        let mut prev = first_cut;
        for off in offsets.into_iter().skip(1) {
            if off > prev && off < framed.len() {
                let sent_segs = if chunk_280 && off - prev > 280 {
                    write_chunked_tail(stream, &framed[prev..off], 280).await?;
                    (off - prev).div_ceil(280)
                } else {
                    stream.write_all(&framed[prev..off]).await?;
                    1
                };
                segs_after_drop += sent_segs;
                tokio::time::sleep(Duration::from_millis(3)).await;
                prev = off;
            }
        }
        if prev < framed.len() {
            if segs_after_drop < 4 {
                write_fast_retransmit_tail(
                    stream,
                    &framed[prev..],
                    240,
                    5usize.saturating_sub(segs_after_drop),
                    3,
                )
                .await?;
            } else if chunk_280 && framed.len() - prev > 280 {
                write_chunked_tail(stream, &framed[prev..], 280).await?;
            } else {
                stream.write_all(&framed[prev..]).await?;
            }
            stream.flush().await?;
        }
        return Ok(None);
    }

    // 4b. `-o1 -s1+s -d3+s -r1+sl`: OOB on byte 1, split at rec1 (sni+1), TTL=1 disorder on sni+1..sni+3
    if genome.split_mode == SplitMode::OobSplitDisorder && framed.len() > 4 {
        let c0 = offsets.first().copied().unwrap_or(1).min(framed.len() - 1);
        send_chunk_with_oob(stream, &framed[..c0], b'!').await?;
        tokio::time::sleep(Duration::from_millis(3)).await;
        let mut prev = c0;
        for (idx, off) in offsets.into_iter().skip(1).enumerate() {
            if off > prev && off < framed.len() {
                if idx == 1 {
                    send_chunk_with_low_ttl(stream, &framed[prev..off], 1).await?;
                } else {
                    stream.write_all(&framed[prev..off]).await?;
                }
                tokio::time::sleep(Duration::from_millis(3)).await;
                prev = off;
            }
        }
        if prev < framed.len() {
            stream.write_all(&framed[prev..]).await?;
            stream.flush().await?;
        }
        return Ok(None);
    }

    // 5. Disoob (`TTL=1..2` + `MSG_OOB`) & clean `MSG_OOB` rescue
    if matches!(
        genome.split_mode,
        SplitMode::OobAfterCleanFallback | SplitMode::DisoobLowTtl
    ) && framed.len() > 4
    {
        let first_cut = offsets.first().copied().unwrap_or(1).min(framed.len() - 1);
        if genome.split_mode == SplitMode::DisoobLowTtl {
            let dttl = match genome.fake_ttl {
                FakeTtlMode::FixedTtl(t) => t.clamp(1, 8),
                FakeTtlMode::AutoTtl { .. } => {
                    resolve_effective_fake_ttl(peer_addr.ip(), genome.fake_ttl)
                        .await
                        .clamp(1, 8)
                }
                FakeTtlMode::None => 1,
            };
            send_chunk_with_disoob(stream, &framed[..first_cut], b'!', dttl).await?;
        } else {
            send_chunk_with_oob(stream, &framed[..first_cut], b'!').await?;
        }
        tokio::time::sleep(Duration::from_millis(3)).await;
        let chunk_280 = framed.len() > 900;
        let mut segs_after_drop = 0usize;
        let mut prev = first_cut;
        for off in offsets.into_iter().skip(1) {
            if off > prev && off < framed.len() {
                let sent_segs = if chunk_280 && off - prev > 280 {
                    write_chunked_tail(stream, &framed[prev..off], 280).await?;
                    (off - prev).div_ceil(280)
                } else {
                    stream.write_all(&framed[prev..off]).await?;
                    1
                };
                segs_after_drop += sent_segs;
                tokio::time::sleep(Duration::from_millis(3)).await;
                prev = off;
            }
        }
        if prev < framed.len() {
            if genome.split_mode == SplitMode::DisoobLowTtl && segs_after_drop < 4 {
                write_fast_retransmit_tail(
                    stream,
                    &framed[prev..],
                    240,
                    5usize.saturating_sub(segs_after_drop),
                    3,
                )
                .await?;
            } else if chunk_280 && framed.len() - prev > 280 {
                write_chunked_tail(stream, &framed[prev..], 280).await?;
            } else {
                stream.write_all(&framed[prev..]).await?;
            }
            stream.flush().await?;
        }
        return Ok(None);
    }

    // 6. Real non-root TCP Disorder (`TTL = 1` strictly on first byte/slice, forcing out-of-order retransmit)
    if genome.split_mode == SplitMode::DisorderByte3 && !offsets.is_empty() {
        let first_cut = offsets[0];
        send_chunk_with_low_ttl(stream, &framed[..first_cut], 1).await?;
        tokio::time::sleep(Duration::from_millis(4)).await;
        let mut prev = first_cut;
        for off in offsets.into_iter().skip(1) {
            if off > prev && off < framed.len() {
                stream.write_all(&framed[prev..off]).await?;
                tokio::time::sleep(Duration::from_millis(3)).await;
                prev = off;
            }
        }
        if prev < framed.len() {
            stream.write_all(&framed[prev..]).await?;
            stream.flush().await?;
        }
        return Ok(None);
    }

    // 7. Multi-slice Low-TTL Disorder / Double-Disorder over SNI
    let seg_gap_ms = if offsets.len() >= 6 { 2 } else { 3 };
    if matches!(
        genome.split_mode,
        SplitMode::HostFakeSplitMidSld | SplitMode::MultiDisorderLowTtl | SplitMode::TinyMssMultiRec
    ) && offsets.len() >= 2
    {
        let low_ttl = match (genome.split_mode, genome.fake_ttl) {
            (SplitMode::MultiDisorderLowTtl, FakeTtlMode::None) => 2,
            (SplitMode::MultiDisorderLowTtl, mode) => {
                resolve_effective_fake_ttl(peer_addr.ip(), mode)
                    .await
                    .clamp(1, 3)
            }
            _ => 1,
        };
        let orig_sni_start = vela_proto::locate_tls_client_hello_sni(payload).map(|s| s.start);
        let chunk_non_drop_280 =
            matches!(genome.split_mode, SplitMode::HostFakeSplitMidSld) && framed.len() > 900;
        let mut prev = 0usize;
        let mut dropped_any = false;
        let mut segs_after_drop = 0usize;
        for (idx, off) in offsets.into_iter().enumerate() {
            if off > prev && off < framed.len() {
                let drop_this = if framed.len() < 160 {
                    // Ultra-short ClientHello (< 160 B, e.g. Fastly/GitHub): clean split only
                    // so missing 3-DUP-ACK never stalls handshake.
                    false
                } else if framed.len() < 320 {
                    // Short ClientHello (160..320 B): keep Group 1 HostFakeSplitMidSld on byte-0 disorder
                    // and drop the SNI slice itself in Group 2 TinyMssMultiRec for orthogonal evasion.
                    if matches!(genome.split_mode, SplitMode::TinyMssMultiRec) {
                        orig_sni_start.map_or(idx == 0, |s| prev <= s && off > s)
                    } else {
                        idx == 0
                    }
                } else if matches!(genome.split_mode, SplitMode::TinyMssMultiRec) {
                    // Keep TinyMssMultiRec orthogonal to HostFakeSplitMidSld: always drop byte 0 (breaks TSPU TLS
                    // header match even on late-SNI PQ-TLS, backed by 8+ 200B pre-SNI chunks) AND the SNI slice.
                    idx == 0 || orig_sni_start.map_or(idx == 2, |s| prev <= s && off > s)
                } else if matches!(genome.split_mode, SplitMode::HostFakeSplitMidSld) {
                    // Single-hole byte-0 (`0x16`) TTL=1 disorder across both early-SNI and late-SNI PQ-TLS:
                    // breaks TSPU TLS header recognition without double-hole mobile RTO stalls (6+ trailing segments).
                    idx == 0
                } else {
                    idx == 0 || idx == 2
                };
                if drop_this {
                    send_chunk_with_low_ttl(stream, &framed[prev..off], low_ttl).await?;
                    dropped_any = true;
                    segs_after_drop = 0;
                } else {
                    let sent_segs = if chunk_non_drop_280 && off - prev > 280 {
                        write_chunked_tail(stream, &framed[prev..off], 280).await?;
                        (off - prev).div_ceil(280)
                    } else {
                        stream.write_all(&framed[prev..off]).await?;
                        1
                    };
                    if dropped_any {
                        segs_after_drop += sent_segs;
                    }
                }
                tokio::time::sleep(Duration::from_millis(seg_gap_ms)).await;
                prev = off;
            }
        }
        if prev < framed.len() {
            if dropped_any && segs_after_drop < 4 {
                write_fast_retransmit_tail(
                    stream,
                    &framed[prev..],
                    240,
                    5usize.saturating_sub(segs_after_drop),
                    3,
                )
                .await?;
            } else if chunk_non_drop_280 && framed.len() - prev > 280 {
                write_chunked_tail(stream, &framed[prev..], 280).await?;
            } else {
                stream.write_all(&framed[prev..]).await?;
            }
            stream.flush().await?;
        }
        return Ok(None);
    }

    // 8. Write genuinely separated TCP segments (`TCP_NODELAY` + 2-3 ms kernel qdisc gap)
    let mut prev = 0usize;
    for off in offsets {
        if off > prev && off < framed.len() {
            stream.write_all(&framed[prev..off]).await?;
            tokio::time::sleep(Duration::from_millis(seg_gap_ms)).await;
            prev = off;
        }
    }
    if prev < framed.len() {
        stream.write_all(&framed[prev..]).await?;
        stream.flush().await?;
    }
    Ok(None)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WireActionKind {
    Split,
    Disorder,
    Oob,
    Disoob,
    Fake,
}

impl WireActionKind {
    fn priority(self) -> u8 {
        match self {
            Self::Fake => 4,
            Self::Disoob => 3,
            Self::Oob => 2,
            Self::Disorder => 1,
            Self::Split => 0,
        }
    }
}

fn map_orig_to_framed_offset(orig_off: usize, body_cuts: &[usize]) -> usize {
    let inserted = body_cuts.iter().filter(|&&c| (5 + c) <= orig_off).count();
    orig_off + inserted * 5
}

async fn transmit_custom_plan_payload(
    stream: &mut TcpStream,
    peer_addr: SocketAddr,
    payload: &[u8],
    plan: &crate::strategy_dsl::CustomGroupSpec,
) -> io::Result<Option<u8>> {
    use crate::strategy_dsl::{DesyncStep, resolve_pos_offsets_for_payload};

    let seed = (payload.len() as u64)
        .wrapping_mul(0x9E37_79B9_7F4A_7C15)
        ^ now_epoch_ms();

    // Plaintext HTTP handling
    if vela_proto::is_plaintext_http_request(payload) {
        if !plan.proto.http {
            stream.write_all(payload).await?;
            stream.flush().await?;
            return Ok(None);
        }
        let working = vela_proto::mutate_http_request(
            payload,
            plan.http_mod.host_case,
            plan.http_mod.dom_case,
            plan.http_mod.method_space,
            plan.http_mod.unix_eol,
            plan.http_mod.method_eol,
        );
        let host_span = vela_proto::locate_http_host_header(&working).map(|h| vela_proto::SniSpan {
            start: h.value_start,
            end: h.value_end,
        });
        let hdr_end = working
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .map(|i| i + 4)
            .unwrap_or(working.len());
        let mut actions: Vec<(usize, WireActionKind)> = Vec::new();
        for step in &plan.steps {
            let (spec, kind) = match step {
                DesyncStep::Split(p) => (p, WireActionKind::Split),
                DesyncStep::Disorder(p) => (p, WireActionKind::Disorder),
                DesyncStep::Oob(p) => (p, WireActionKind::Oob),
                DesyncStep::Disoob(p) => (p, WireActionKind::Disoob),
                DesyncStep::Fake(p) => (p, WireActionKind::Fake),
                DesyncStep::TlsRec(_) => continue,
                DesyncStep::HostFakeSplit { disorder, .. } => {
                    if let Some(hs) = host_span {
                        let mid = hs.mid_sld_offset(&working);
                        if mid > 0 && mid < working.len() {
                            actions.push((
                                mid,
                                if *disorder {
                                    WireActionKind::Disorder
                                } else {
                                    WireActionKind::Split
                                },
                            ));
                        }
                    }
                    continue;
                }
            };
            for (rep_idx, off) in resolve_pos_offsets_for_payload(&working, host_span, hdr_end, spec)
                .into_iter()
                .enumerate()
            {
                let effective_kind = match kind {
                    WireActionKind::Disorder if rep_idx % 2 == 1 => WireActionKind::Split,
                    WireActionKind::Disoob if rep_idx % 2 == 1 => WireActionKind::Oob,
                    other => other,
                };
                actions.push((off, effective_kind));
            }
        }
        actions.sort_by_key(|a| a.0);
        let mut dedup: Vec<(usize, WireActionKind)> = Vec::new();
        for (off, kind) in actions {
            if off == 0 || off >= working.len() {
                continue;
            }
            if let Some(last) = dedup.last_mut()
                && last.0 == off
            {
                if kind.priority() > last.1.priority() {
                    last.1 = kind;
                }
                continue;
            }
            dedup.push((off, kind));
        }
        let disorder_ttl = plan.disorder_ttl.map(|t| t.clamp(1, 8)).unwrap_or(1);
        let mut used_fake_ttl: Option<u8> = None;
        let mut dropped_any = false;
        let mut segs_after_drop = 0usize;
        let mut prev = 0usize;
        for (cut, kind) in dedup {
            if cut <= prev || cut >= working.len() {
                continue;
            }
            match kind {
                WireActionKind::Disorder => {
                    send_chunk_with_low_ttl(stream, &working[prev..cut], disorder_ttl).await?;
                    dropped_any = true;
                    segs_after_drop = 0;
                }
                WireActionKind::Oob => {
                    send_chunk_with_oob(stream, &working[prev..cut], plan.oob_data).await?;
                    if dropped_any {
                        segs_after_drop += 1;
                    }
                }
                WireActionKind::Disoob => {
                    send_chunk_with_disoob(
                        stream,
                        &working[prev..cut],
                        plan.oob_data,
                        disorder_ttl,
                    )
                    .await?;
                    dropped_any = true;
                    segs_after_drop = 0;
                }
                WireActionKind::Fake => {
                    let fake_sni = plan
                        .fake_sni
                        .as_deref()
                        .unwrap_or_else(|| vela_proto::tls::choose_http_host_for_seed(seed));
                    let decoy = format!(
                        "GET / HTTP/1.1\r\nHost: {fake_sni}\r\n\r\n"
                    );
                    let seg_len = cut - prev;
                    let mut fake_buf = decoy.into_bytes();
                    if fake_buf.len() < seg_len {
                        fake_buf.resize(seg_len, b' ');
                    } else {
                        fake_buf.truncate(seg_len);
                    }
                    let effective_fake_mode = if matches!(plan.fake_ttl, FakeTtlMode::None) {
                        FakeTtlMode::AutoTtl {
                            delta: 2,
                            min_ttl: 2,
                            max_ttl: 5,
                        }
                    } else {
                        plan.fake_ttl
                    };
                    let fttl =
                        resolve_effective_fake_ttl(peer_addr.ip(), effective_fake_mode).await;
                    let _ = send_fake_chunk_vmsplice(stream, &fake_buf, &working[prev..cut], fttl)
                        .await?;
                    used_fake_ttl = Some(fttl);
                    dropped_any = true;
                    segs_after_drop = 0;
                }
                WireActionKind::Split => {
                    stream.write_all(&working[prev..cut]).await?;
                    if dropped_any {
                        segs_after_drop += 1;
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(3)).await;
            prev = cut;
        }
        if prev < working.len() {
            if dropped_any && segs_after_drop < 4 {
                write_fast_retransmit_tail(
                    stream,
                    &working[prev..],
                    240,
                    4usize.saturating_sub(segs_after_drop),
                    3,
                )
                .await?;
            } else {
                stream.write_all(&working[prev..]).await?;
            }
        }
        stream.flush().await?;
        return Ok(used_fake_ttl);
    }

    // TLS ClientHello handling
    if !plan.proto.tls {
        stream.write_all(payload).await?;
        stream.flush().await?;
        return Ok(None);
    }
    let orig_sni = vela_proto::locate_tls_client_hello_sni(payload);
    let target_sni = vela_proto::extract_sni_hostname(payload);

    // 1. Collect & apply TLS multi-record splits (`-r` / `--tlsrec`)
    let mut body_cuts: Vec<usize> = Vec::new();
    if !plan.no_tlsrec
        && payload.len() >= 7
        && payload[0] == 0x16
        && payload[1] == 0x03
    {
        let rec_len = u16::from_be_bytes([payload[3], payload[4]]) as usize;
        if 5 + rec_len <= payload.len() && rec_len >= 2 {
            for step in &plan.steps {
                if let DesyncStep::TlsRec(spec) = step {
                    for abs_off in resolve_pos_offsets_for_payload(payload, orig_sni, 0, spec) {
                        let body_pos = abs_off.saturating_sub(5);
                        if body_pos >= 1 && body_pos < rec_len {
                            body_cuts.push(body_pos);
                        }
                    }
                }
            }
            body_cuts.sort_unstable();
            body_cuts.dedup();
        }
    }

    let mut framed = if !body_cuts.is_empty() {
        vela_proto::split_tls_client_hello_multi_record(payload, &body_cuts)
            .unwrap_or_else(|| {
                body_cuts.clear();
                payload.to_vec()
            })
    } else {
        payload.to_vec()
    };

    if let Some(minor) = plan.tls_minor_ver {
        let minor_byte = minor.min(4);
        let mut pos = 0usize;
        while pos + 5 <= framed.len() && framed[pos] == 0x16 && framed[pos + 1] == 0x03 {
            let rec_len = u16::from_be_bytes([framed[pos + 3], framed[pos + 4]]) as usize;
            framed[pos + 2] = minor_byte;
            if rec_len == 0 {
                break;
            }
            pos = pos.saturating_add(5 + rec_len);
        }
    }

    // 2. HostFakeSplit step (`--hostfakesplit`)
    if let Some((hfs_sni, hfs_disorder, hfs_anchor, hfs_chunks, nofake1, nofake2)) =
        plan.steps.iter().find_map(|s| match s {
            DesyncStep::HostFakeSplit {
                fake_sni,
                disorder,
                anchor,
                chunks,
                nofake1,
                nofake2,
            } => Some((
                fake_sni.as_deref(),
                *disorder,
                *anchor,
                *chunks,
                *nofake1,
                *nofake2,
            )),
            _ => None,
        })
    {
        let decoy_host = hfs_sni
            .or(plan.fake_sni.as_deref())
            .unwrap_or_else(|| vela_proto::choose_fake_sni_for_target(target_sni, seed, true));
        let tail_chunk = plan.custom_mss.map(|m| (m as usize).clamp(88, 480)).unwrap_or(240);
        if let Some(hfs_plan) =
            vela_proto::build_hostfakesplit_plan_opts(payload, decoy_host, hfs_anchor)
        {
            stream.write_all(&hfs_plan.prefix).await?;
            tokio::time::sleep(Duration::from_millis(3)).await;
            if !matches!(plan.fake_ttl, FakeTtlMode::None) && !(nofake1 && nofake2) {
                let mut real_sni =
                    Vec::with_capacity(hfs_plan.real_sni_left.len() + hfs_plan.real_sni_right.len());
                real_sni.extend_from_slice(&hfs_plan.real_sni_left);
                real_sni.extend_from_slice(&hfs_plan.real_sni_right);
                let fttl = resolve_effective_fake_ttl(peer_addr.ip(), plan.fake_ttl).await;
                if nofake1 && hfs_plan.real_sni_right.len() >= 1 {
                    if hfs_disorder {
                        send_chunk_with_low_ttl(stream, &hfs_plan.real_sni_left, 1).await?;
                    } else {
                        stream.write_all(&hfs_plan.real_sni_left).await?;
                    }
                    tokio::time::sleep(Duration::from_millis(2)).await;
                    let right_len = hfs_plan.real_sni_right.len();
                    let _ = send_fake_chunk_vmsplice(
                        stream,
                        &hfs_plan.fake_sni_exact_len[..right_len],
                        &hfs_plan.real_sni_right,
                        fttl,
                    )
                    .await?;
                } else {
                    let _ = send_fake_chunk_vmsplice(
                        stream,
                        &hfs_plan.fake_sni_exact_len,
                        &real_sni,
                        fttl,
                    )
                    .await?;
                }
                tokio::time::sleep(Duration::from_millis(3)).await;
                if !hfs_plan.suffix.is_empty() {
                    write_chunked_tail(stream, &hfs_plan.suffix, tail_chunk).await?;
                }
                stream.flush().await?;
                return Ok(Some(fttl));
            }
            if hfs_chunks == 3 && hfs_plan.real_sni_right.len() >= 2 {
                let mid2 = hfs_plan.real_sni_right.len() / 2;
                if hfs_disorder {
                    send_chunk_with_low_ttl(stream, &hfs_plan.real_sni_left, 1).await?;
                } else {
                    stream.write_all(&hfs_plan.real_sni_left).await?;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
                stream.write_all(&hfs_plan.real_sni_right[..mid2]).await?;
                tokio::time::sleep(Duration::from_millis(2)).await;
                stream.write_all(&hfs_plan.real_sni_right[mid2..]).await?;
            } else {
                if hfs_disorder {
                    send_chunk_with_low_ttl(stream, &hfs_plan.real_sni_left, 1).await?;
                } else {
                    stream.write_all(&hfs_plan.real_sni_left).await?;
                }
                tokio::time::sleep(Duration::from_millis(3)).await;
                stream.write_all(&hfs_plan.real_sni_right).await?;
            }
            tokio::time::sleep(Duration::from_millis(3)).await;
            if !hfs_plan.suffix.is_empty() {
                write_chunked_tail(stream, &hfs_plan.suffix, tail_chunk).await?;
            }
            stream.flush().await?;
            return Ok(None);
        }
    }

    // 3. Collect ordered TCP actions mapped cleanly onto `framed` wire offsets
    let mut actions: Vec<(usize, WireActionKind)> = Vec::new();
    for step in &plan.steps {
        let (spec, kind) = match step {
            DesyncStep::Split(p) => (p, WireActionKind::Split),
            DesyncStep::Disorder(p) => (p, WireActionKind::Disorder),
            DesyncStep::Oob(p) => (p, WireActionKind::Oob),
            DesyncStep::Disoob(p) => (p, WireActionKind::Disoob),
            DesyncStep::Fake(p) => (p, WireActionKind::Fake),
            DesyncStep::TlsRec(_) | DesyncStep::HostFakeSplit { .. } => continue,
        };
        for (rep_idx, orig_off) in resolve_pos_offsets_for_payload(payload, orig_sni, 0, spec)
            .into_iter()
            .enumerate()
        {
            let wire_off = map_orig_to_framed_offset(orig_off, &body_cuts);
            if wire_off >= 1 && wire_off < framed.len() {
                let effective_kind = match kind {
                    WireActionKind::Disorder if rep_idx % 2 == 1 => WireActionKind::Split,
                    WireActionKind::Disoob if rep_idx % 2 == 1 => WireActionKind::Oob,
                    other => other,
                };
                actions.push((wire_off, effective_kind));
            }
        }
    }
    let last_fake_cut = actions
        .iter()
        .filter(|(_, k)| *k == WireActionKind::Fake)
        .map(|(off, _)| *off)
        .max();
    for (idx, c) in body_cuts.iter().enumerate() {
        let wire_rec_end = *c + (idx + 1) * 5;
        if wire_rec_end >= 1
            && wire_rec_end < framed.len()
            && last_fake_cut.is_none_or(|fc| wire_rec_end > fc)
        {
            actions.push((wire_rec_end, WireActionKind::Split));
        }
    }

    actions.sort_by_key(|a| a.0);
    let mut dedup: Vec<(usize, WireActionKind)> = Vec::new();
    for (off, kind) in actions {
        if let Some(last) = dedup.last_mut()
            && last.0 == off
        {
            if kind.priority() > last.1.priority() {
                last.1 = kind;
            }
            continue;
        }
        dedup.push((off, kind));
    }

    let disorder_ttl = plan.disorder_ttl.map(|t| t.clamp(1, 8)).unwrap_or(1);

    // Lazily precompute fake payload state only if at least one Fake step is present
    let fake_ctx = if dedup.iter().any(|(_, k)| *k == WireActionKind::Fake) {
        let decoy_sni = plan
            .fake_sni
            .as_deref()
            .unwrap_or_else(|| vela_proto::choose_fake_sni_for_target(target_sni, seed, true));
        let fake_mods = vela_proto::FakeTlsModOptions {
            orig: plan.fake_tls_orig,
            rand: plan.fake_tls_rand,
            dupsid: plan.fake_tls_dupsid,
            grease: plan.fake_tls_grease,
            padencap: plan.fake_tls_padencap,
            rndsni: plan.fake_tls_rndsni,
            randext: plan.fake_tls_randext,
        };
        let fake_orig = if plan.fake_tls_orig {
            vela_proto::clone_tls_client_hello_with_mods(payload, decoy_sni, seed, fake_mods)
                .unwrap_or_else(|| {
                    vela_proto::build_fake_tls_client_hello(decoy_sni, payload.len(), seed)
                })
        } else {
            vela_proto::build_fake_tls_client_hello(decoy_sni, payload.len(), seed)
        };
        let mut fake_wire = if !body_cuts.is_empty() {
            vela_proto::split_tls_client_hello_multi_record(&fake_orig, &body_cuts)
                .unwrap_or(fake_orig)
        } else {
            fake_orig
        };
        if fake_wire.len() < framed.len() {
            fake_wire.resize(framed.len(), 0x00);
        } else if fake_wire.len() > framed.len() {
            fake_wire.truncate(framed.len());
        }
        if let Some(minor) = plan.tls_minor_ver {
            let minor_byte = minor.min(4);
            let mut pos = 0usize;
            while pos + 5 <= fake_wire.len()
                && fake_wire[pos] == 0x16
                && fake_wire[pos + 1] == 0x03
            {
                let rec_len = u16::from_be_bytes([fake_wire[pos + 3], fake_wire[pos + 4]]) as usize;
                fake_wire[pos + 2] = minor_byte;
                if rec_len == 0 {
                    break;
                }
                pos = pos.saturating_add(5 + rec_len);
            }
        }
        let explicit_fake_start = plan.fake_offset.as_ref().and_then(|spec| {
            resolve_pos_offsets_for_payload(payload, orig_sni, 0, spec)
                .first()
                .map(|&orig| map_orig_to_framed_offset(orig, &body_cuts))
        });
        let effective_fake_mode = if matches!(plan.fake_ttl, FakeTtlMode::None) {
            FakeTtlMode::AutoTtl {
                delta: 2,
                min_ttl: 2,
                max_ttl: 5,
            }
        } else {
            plan.fake_ttl
        };
        let fake_ttl_val = resolve_effective_fake_ttl(peer_addr.ip(), effective_fake_mode).await;
        Some((fake_wire, explicit_fake_start, fake_ttl_val))
    } else {
        None
    };

    // Execute ordered Split / Disorder / Oob / Disoob / Fake segments sequentially
    let seg_gap_ms = if dedup.len() >= 6 { 2 } else { 3 };
    let mut prev = 0usize;
    let mut dropped_any = false;
    let mut segs_after_drop = 0usize;
    let mut used_fake_ttl: Option<u8> = None;
    let mut fake_step_applied = false;
    for (cut, kind) in dedup {
        if cut <= prev || cut >= framed.len() {
            continue;
        }
        match kind {
            WireActionKind::Disorder => {
                send_chunk_with_low_ttl(stream, &framed[prev..cut], disorder_ttl).await?;
                dropped_any = true;
                segs_after_drop = 0;
            }
            WireActionKind::Oob => {
                send_chunk_with_oob(stream, &framed[prev..cut], plan.oob_data).await?;
                if dropped_any {
                    segs_after_drop += 1;
                }
            }
            WireActionKind::Disoob => {
                send_chunk_with_disoob(stream, &framed[prev..cut], plan.oob_data, disorder_ttl)
                    .await?;
                dropped_any = true;
                segs_after_drop = 0;
            }
            WireActionKind::Fake => {
                if let Some((ref fake_wire, explicit_fake_start, fttl)) = fake_ctx {
                    let mut win_start = prev;
                    if !fake_step_applied
                        && let Some(exp) = explicit_fake_start
                        && exp > win_start
                        && exp < cut
                    {
                        win_start = exp;
                    }
                    let mut win_end = cut;
                    if win_end.saturating_sub(win_start) > 900 {
                        if let Some(sni) = orig_sni {
                            let s_wire = map_orig_to_framed_offset(sni.start, &body_cuts);
                            let e_wire = map_orig_to_framed_offset(sni.end, &body_cuts);
                            if s_wire >= win_start && s_wire < win_end {
                                let center_start = s_wire.saturating_sub(16).max(win_start);
                                let center_end =
                                    (e_wire + 32).min(center_start + 800).min(win_end);
                                if center_end > center_start {
                                    win_start = center_start;
                                    win_end = center_end;
                                } else {
                                    win_start = win_end.saturating_sub(800).max(win_start);
                                }
                            } else {
                                win_start = win_end.saturating_sub(800).max(win_start);
                            }
                        } else {
                            win_start = win_end.saturating_sub(800).max(win_start);
                        }
                    }
                    let max_win_end = if framed.len() > win_start + 8 {
                        framed.len() - 4
                    } else {
                        framed.len().saturating_sub(1)
                    };
                    win_end = win_end.min(max_win_end);
                    if win_end <= win_start {
                        stream.write_all(&framed[prev..cut]).await?;
                        if dropped_any {
                            segs_after_drop += 1;
                        }
                    } else {
                        if win_start > prev {
                            write_chunked_tail(stream, &framed[prev..win_start], 480).await?;
                            tokio::time::sleep(Duration::from_millis(2)).await;
                        }
                        let _ = send_fake_chunk_vmsplice(
                            stream,
                            &fake_wire[win_start..win_end],
                            &framed[win_start..win_end],
                            fttl,
                        )
                        .await?;
                        used_fake_ttl = Some(fttl);
                        fake_step_applied = true;
                        dropped_any = true;
                        segs_after_drop = 0;
                        prev = win_end;
                        tokio::time::sleep(Duration::from_millis(seg_gap_ms)).await;
                        continue;
                    }
                } else {
                    stream.write_all(&framed[prev..cut]).await?;
                    if dropped_any {
                        segs_after_drop += 1;
                    }
                }
            }
            WireActionKind::Split => {
                let seg_len = cut - prev;
                if seg_len > 480 {
                    write_chunked_tail(stream, &framed[prev..cut], 480).await?;
                    if dropped_any {
                        segs_after_drop += seg_len.div_ceil(480);
                    }
                } else {
                    stream.write_all(&framed[prev..cut]).await?;
                    if dropped_any {
                        segs_after_drop += 1;
                    }
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(seg_gap_ms)).await;
        prev = cut;
    }
    let tail_chunk = plan.custom_mss.map(|m| (m as usize).clamp(88, 480)).unwrap_or(480);
    if prev < framed.len() {
        if dropped_any && segs_after_drop < 4 {
            write_fast_retransmit_tail(
                stream,
                &framed[prev..],
                tail_chunk.min(240),
                4usize.saturating_sub(segs_after_drop),
                3,
            )
            .await?;
        } else {
            write_chunked_tail(stream, &framed[prev..], tail_chunk).await?;
        }
    }
    stream.flush().await?;
    Ok(used_fake_ttl)
}

/// Detects a TLS 1.3 `ClientHello` #2 emitted after a `HelloRetryRequest` (bare or preceded by
/// a 6-byte ChangeCipherSpec record `14 03 03 00 01 01`), fragments it across SNI/SLD boundaries
/// via multi-record TLS splitting with 3 ms pacing, and falls back to a plain write otherwise.
pub async fn write_with_hrr_client_hello_desync<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    chunk: &[u8],
) -> io::Result<bool> {
    let ch_offset = if chunk.len() >= 43
        && chunk[0] == 0x16
        && chunk[1] == 0x03
        && chunk[5] == 0x01
    {
        Some(0usize)
    } else if chunk.len() >= 49
        && chunk[..6] == [0x14, 0x03, 0x03, 0x00, 0x01, 0x01]
        && chunk[6] == 0x16
        && chunk[7] == 0x03
        && chunk[11] == 0x01
    {
        Some(6usize)
    } else {
        None
    };

    if let Some(off) = ch_offset {
        let ch = &chunk[off..];
        let rec_len = u16::from_be_bytes([ch[3], ch[4]]) as usize;
        if 5 + rec_len <= ch.len()
            && let Some(sni) = vela_proto::locate_tls_client_hello_sni(ch)
        {
            let midsld = sni.mid_sld_offset(ch);
            let cuts = [
                (sni.start + 1).saturating_sub(5).max(1),
                midsld.saturating_sub(5).max(1),
                sni.end.saturating_sub(6).max(1),
            ];
            if let Some(framed) = vela_proto::split_tls_client_hello_multi_record(ch, &cuts) {
                if off > 0 {
                    writer.write_all(&chunk[..off]).await?;
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
                let mut clean_cuts = Vec::with_capacity(cuts.len());
                for c in cuts {
                    if c > 0 && c < rec_len && clean_cuts.last().copied().unwrap_or(0) < c {
                        clean_cuts.push(c);
                    }
                }
                let mut raw_offsets = Vec::with_capacity(1 + clean_cuts.len());
                raw_offsets.push(sni.start);
                for (i, c) in clean_cuts.iter().enumerate() {
                    raw_offsets.push(*c + (i + 1) * 5);
                }
                let split_offsets = normalize_split_offsets(raw_offsets, framed.len());
                let mut prev = 0usize;
                for split_at in split_offsets {
                    if split_at > prev && split_at < framed.len() {
                        writer.write_all(&framed[prev..split_at]).await?;
                        tokio::time::sleep(Duration::from_millis(3)).await;
                        prev = split_at;
                    }
                }
                if prev < framed.len() {
                    writer.write_all(&framed[prev..]).await?;
                }
                writer.flush().await?;
                return Ok(true);
            }
        }
    }

    writer.write_all(chunk).await?;
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upstream_failure_reasons_separate_connect_and_tls_timeouts() {
        for (message, reason) in [
            ("TCP SYN connect timed out", "tcp_connect_timeout"),
            ("ServerHello blackhole timeout", "tls_reply_timeout"),
            ("unclassified timeout", "upstream_timeout"),
        ] {
            assert_eq!(upstream_failure_reason(&io::Error::new(io::ErrorKind::TimedOut, message)), reason);
        }
        assert_eq!(upstream_failure_reason(&io::ErrorKind::ConnectionRefused.into()), "tcp_refused");
        assert_eq!(upstream_failure_reason(&io::ErrorKind::ConnectionReset.into()), "upstream_reset");
        assert_eq!(upstream_failure_reason(&io::ErrorKind::NetworkUnreachable.into()), "network_unreachable");
    }

    #[test]
    fn autopilot_16kb_stalls_require_an_open_dpi_exchange() {
        let telemetry = DpiTelemetry::default();
        telemetry.record_16kb_stall(false, false);
        telemetry.record_16kb_stall(true, true);
        assert_eq!(telemetry.sample_counters().throttled_16kb_flows, 0);
        telemetry.record_16kb_stall(true, false);
        assert_eq!(telemetry.sample_counters().throttled_16kb_flows, 1);
    }

    #[test]
    fn autopilot_samples_only_final_failures_and_dpi_response_bytes() {
        let telemetry = DpiTelemetry::default();
        telemetry.tcp_reset_count.store(4, Ordering::Relaxed);
        telemetry.zero_eof_count.store(3, Ordering::Relaxed);
        telemetry.record_rx_bytes(65_536, false);
        let sample = telemetry.sample_counters();
        assert_eq!((sample.tcp_reset_count, sample.zero_eof_count, sample.rx_bytes), (0, 0, 0));

        telemetry.record_exhausted_error(io::ErrorKind::ConnectionReset);
        telemetry.record_exhausted_error(io::ErrorKind::UnexpectedEof);
        telemetry.record_exhausted_error(io::ErrorKind::Interrupted);
        telemetry.record_rx_bytes(512, true);
        let sample = telemetry.sample_counters();
        assert_eq!((sample.tcp_reset_count, sample.zero_eof_count, sample.rx_bytes), (1, 1, 512));
        let ui = telemetry.format_json(true, 1080, DpiProfilePreset::AutoBalanced);
        assert!(ui.contains(r#""tcpResets":4,"#));
        assert!(ui.contains(r#""zeroEof":3,"#));
        assert!(ui.contains(r#""rxBytes":66048,"#));
    }

    #[tokio::test]
    async fn autopilot_counts_exhausted_eof_once_and_ignores_a_recovered_retry() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addresses = [listener.local_addr().unwrap()];
        let preset = DpiProfilePreset::MobileLte;
        let cfg = DpiRuntimeConfig {
            preset,
            is_mobile: true,
            connect_timeout: Duration::from_secs(1),
            first_reply_timeout: Duration::from_secs(1),
            groups: preset.build_cascade().into_iter().take(2).collect(),
        };
        let tracker = Arc::new(Mutex::new(SynDeadIpTracker::new()));
        let request = b"GET / HTTP/1.1\r\nHost: local.test\r\n\r\n";
        for recover in [false, true] {
            let telemetry = DpiTelemetry::default();
            let client = establish_desynced_upstream(&addresses, request, &cfg, &telemetry, &tracker);
            let server = async {
                for attempt in 0..2 {
                    let (mut peer, _) = listener.accept().await.unwrap();
                    peer.read_exact(&mut vec![0; request.len()]).await.unwrap();
                    if recover && attempt == 1 {
                        peer.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n").await.unwrap();
                    }
                    peer.shutdown().await.unwrap();
                }
            };
            let (result, ()) = tokio::time::timeout(Duration::from_secs(4), async {
                tokio::join!(client, server)
            }).await.unwrap();
            let sample = telemetry.sample_counters();
            assert_eq!(result.is_ok(), recover);
            assert_eq!(telemetry.zero_eof_count.load(Ordering::Relaxed), if recover { 1 } else { 2 });
            assert_eq!(sample.zero_eof_count, if recover { 0 } else { 1 });
            assert_eq!(sample.rx_bytes > 0, recover);
        }
    }

    #[tokio::test]
    async fn plain_tcp_uses_second_address_before_sending_one_copy() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let healthy = listener.local_addr().unwrap();
        let closed = SocketAddr::new("127.0.0.2".parse().unwrap(), healthy.port());
        let cfg = DpiRuntimeConfig::new(DpiProfilePreset::AutoBalanced, true);
        let telemetry = DpiTelemetry::default();
        let tracker = Arc::new(Mutex::new(SynDeadIpTracker::new()));
        let data = b"one request";
        let mut upstream = establish_desynced_upstream(
            &[closed, closed, healthy], data, &cfg, &telemetry, &tracker,
        ).await.expect("a refused address must not hide a second DNS result");
        upstream.stream.shutdown().await.unwrap();
        let (mut peer, _) = listener.accept().await.unwrap();
        let mut got = Vec::new();
        peer.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, data);
        assert_eq!(telemetry.tx_bytes.load(Ordering::Relaxed), data.len() as u64);
        assert!(tracker.lock().was_recently_proven_ok(healthy.ip(), now_epoch_ms()));
        assert!(!tracker.lock().was_recently_proven_ok(closed.ip(), now_epoch_ms()));
    }

    #[tokio::test]
    async fn incomplete_tls_record_does_not_wait_for_reply_before_forwarding_tail() {
        let hello = vela_proto::build_fake_tls_client_hello("example.org", 384, 11);
        assert!(complete_first_client_hello(&hello));
        check_late_tail(&hello, 31).await;
        let split = vela_proto::split_tls_client_hello_record(&hello, 26).unwrap();
        assert!(!complete_first_client_hello(&split[..31]));
        check_late_tail(&split, 31).await;
    }

    async fn check_late_tail(hello: &[u8], cut: usize) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let cfg = DpiRuntimeConfig::new(DpiProfilePreset::AutoBalanced, false);
        let telemetry = DpiTelemetry::default();
        let tracker = Arc::new(Mutex::new(SynDeadIpTracker::new()));
        let head = &hello[..cut];
        let candidates = [addr];
        let connect = establish_desynced_upstream(&candidates, head, &cfg, &telemetry, &tracker);
        let mut upstream = tokio::time::timeout(Duration::from_secs(1), connect)
            .await.expect("the peer needs the rest of the record before it can reply").unwrap();
        upstream.stream.write_all(&hello[head.len()..]).await.unwrap();
        upstream.stream.shutdown().await.unwrap();
        let (mut peer, _) = listener.accept().await.unwrap();
        let mut got = Vec::new();
        peer.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, hello);
        assert!(upstream.timings.first_reply_ms.is_none());
        assert!(!tracker.lock().was_recently_proven_ok(addr.ip(), now_epoch_ms()));
    }

    #[test]
    fn user_overrides_apply_oob_tlsrec_anti16kb_dropsack_and_custom_args_safely() {
        let base = DpiProfilePreset::AutoBalanced.build_cascade();

        // 1. Default override leaves base cascade intact
        assert_eq!(apply_user_overrides(base.clone(), &DpiUserOverrides::default()), base);

        // 2. OOB + tlsRec=false + anti16kb + dropSack builds valid all-OOB cascade
        let oob_ov = DpiUserOverrides {
            method: "oob".into(),
            tls_rec_enabled: false,
            anti_16kb_enabled: true,
            drop_sack_enabled: true,
            custom_args: String::new(),
        };
        let oob_groups = apply_user_overrides(base.clone(), &oob_ov);
        assert!(crate::validate_cascade_order(&oob_groups).is_ok());
        assert_eq!(oob_groups[0].split_mode, SplitMode::OobSplitDisorder);
        assert!(oob_groups.iter().all(|g| !g.tls_record_split && g.anti_throttle_16kb_window && g.drop_sack_cbpf));

        // 3. Custom args: --chameleon --ttl 4 --no-tlsrec --drop-sack
        let custom_ov = DpiUserOverrides {
            method: "auto".into(),
            tls_rec_enabled: true,
            anti_16kb_enabled: false,
            drop_sack_enabled: false,
            custom_args: "--chameleon --ttl 4 --no-tlsrec --drop-sack".into(),
        };
        let custom_groups = apply_user_overrides(base.clone(), &custom_ov);
        assert_eq!(custom_groups[0].split_mode, SplitMode::FullFakeChameleon);
        assert_eq!(custom_groups[0].fake_ttl, FakeTtlMode::FixedTtl(4));
        assert!(custom_groups[0].custom_plan.is_some());
        assert!(custom_groups.iter().all(|g| !g.tls_record_split && g.drop_sack_cbpf));

        // 4. Implicit UI dropSack toggle must NOT force drop_sack_cbpf onto low-TTL disorder modes
        let implicit_drop_sack_ov = DpiUserOverrides {
            method: "auto".into(),
            tls_rec_enabled: true,
            anti_16kb_enabled: true,
            drop_sack_enabled: true,
            custom_args: String::new(),
        };
        let mixed_groups = apply_user_overrides(base, &implicit_drop_sack_ov);
        for g in &mixed_groups {
            if g.uses_low_ttl_disorder() || g.uses_fake() {
                assert!(
                    !g.drop_sack_cbpf,
                    "implicit dropSack must not poison low-TTL disorder or fake group {}",
                    g.label
                );
            } else {
                assert!(g.drop_sack_cbpf);
            }
        }
        assert!(mixed_groups.iter().any(|g| matches!(g.split_mode, SplitMode::TinyMssMultiRec)));
    }

    #[tokio::test]
    async fn custom_byedpi_dsl_executes_multi_record_split_and_connects_loopback() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let ch = vela_proto::build_fake_tls_client_hello("www.youtube.com", 320, 99);
        let expected_body = ch[5..].to_vec();

        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut got = Vec::new();
            let mut tmp = [0u8; 1024];
            let deadline = Instant::now() + Duration::from_secs(2);
            while Instant::now() < deadline {
                if let Ok(Ok(n)) =
                    tokio::time::timeout(Duration::from_millis(80), sock.read(&mut tmp)).await
                {
                    if n == 0 {
                        break;
                    }
                    got.extend_from_slice(&tmp[..n]);
                    if got.len() >= 325 {
                        break;
                    }
                } else if got.len() >= 325 {
                    break;
                }
            }
            let _ = sock.write_all(b"\x16\x03\x03\x00\x06\x02\x00\x00\x02\x00\x00").await;
            got
        });

        let ov = DpiUserOverrides {
            method: "auto".into(),
            tls_rec_enabled: true,
            anti_16kb_enabled: false,
            drop_sack_enabled: false,
            custom_args: "-r1+s -s0+sm -At,r -o1".into(),
        };
        let groups = apply_user_overrides(DpiProfilePreset::AutoBalanced.build_cascade(), &ov);
        assert_eq!(groups.len(), 2);
        assert!(!groups[0].can_happy_eyeballs_race());

        let cfg = DpiRuntimeConfig {
            preset: DpiProfilePreset::AutoBalanced,
            is_mobile: false,
            connect_timeout: Duration::from_secs(2),
            first_reply_timeout: Duration::from_secs(2),
            groups,
        };
        let telem = DpiTelemetry::default();
        let tracker = Arc::new(Mutex::new(SynDeadIpTracker::new()));
        let est = establish_desynced_upstream(&[addr], &ch, &cfg, &telem, &tracker)
            .await
            .expect("custom DSL handshake succeeds");
        assert_eq!(est.winning_group_idx, 0);

        let wire = srv.await.unwrap();
        assert_eq!(wire.len(), ch.len() + 5, "expected 1 extra 5-byte TLS record header");
        // Reassemble both TLS records and confirm exact body equality
        let r1_len = u16::from_be_bytes([wire[3], wire[4]]) as usize;
        assert_eq!(wire[0], 0x16);
        assert_eq!(wire[5 + r1_len], 0x16);
        let r2_len = u16::from_be_bytes([wire[5 + r1_len + 3], wire[5 + r1_len + 4]]) as usize;
        let mut body = Vec::new();
        body.extend_from_slice(&wire[5..5 + r1_len]);
        body.extend_from_slice(&wire[10 + r1_len..10 + r1_len + r2_len]);
        assert_eq!(body, expected_body);
    }

    #[tokio::test]
    async fn custom_host_filter_passes_non_matching_sni_without_record_split() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let ch = vela_proto::build_fake_tls_client_hello("example.org", 300, 11);
        let expected = ch.clone();

        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut got = vec![0u8; 300];
            sock.read_exact(&mut got).await.unwrap();
            let _ = sock.write_all(b"\x16\x03\x03\x00\x06\x02\x00\x00\x02\x00\x00").await;
            got
        });

        let ov = DpiUserOverrides {
            custom_args: "-H googlevideo.com -r1+s -s0+sm".into(),
            ..DpiUserOverrides::default()
        };
        let groups = apply_user_overrides(DpiProfilePreset::AutoBalanced.build_cascade(), &ov);
        let cfg = DpiRuntimeConfig {
            preset: DpiProfilePreset::AutoBalanced,
            is_mobile: false,
            connect_timeout: Duration::from_secs(2),
            first_reply_timeout: Duration::from_secs(2),
            groups,
        };
        let telem = DpiTelemetry::default();
        let tracker = Arc::new(Mutex::new(SynDeadIpTracker::new()));
        let _est = establish_desynced_upstream(&[addr], &ch, &cfg, &telem, &tracker)
            .await
            .expect("non-matching host passes through cleanly");
        let wire = srv.await.unwrap();
        assert_eq!(wire, expected, "non-matching SNI must not be split");
    }

    #[tokio::test]
    async fn three_way_happy_eyeballs_wins_on_group2_before_one_second() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let ch = vela_proto::build_fake_tls_client_hello("rr1.googlevideo.com", 320, 77);

        let srv = tokio::spawn(async move {
            let mut accepted = 0usize;
            while accepted < 3 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let idx = accepted;
                accepted += 1;
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let _ = sock.read(&mut buf).await;
                    if idx < 2 {
                        // Blackhole groups 0 and 1 longer than the race window
                        tokio::time::sleep(Duration::from_secs(4)).await;
                    } else {
                        let _ = sock
                            .write_all(b"\x16\x03\x03\x00\x06\x02\x00\x00\x02\x00\x00")
                            .await;
                        // Keep socket open while draining remaining split ClientHello chunks
                        // so loopback peer does not emit RST before reading ServerHello.
                        while let Ok(n) = sock.read(&mut buf).await {
                            if n == 0 {
                                break;
                            }
                        }
                    }
                });
            }
        });

        let groups = vec![
            DpiStrategyGenome {
                label: "g0_flowseal".into(),
                split_mode: SplitMode::FlowsealMultiRecSplit,
                tls_record_split: true,
                fake_ttl: FakeTtlMode::None,
                anti_throttle_16kb_window: false,
                drop_sack_cbpf: false,
                quic_v2_upgrade: true,
                custom_plan: None,
            },
            DpiStrategyGenome {
                label: "g1_double_disorder".into(),
                split_mode: SplitMode::HostFakeSplitMidSld,
                tls_record_split: true,
                fake_ttl: FakeTtlMode::None,
                anti_throttle_16kb_window: false,
                drop_sack_cbpf: false,
                quic_v2_upgrade: true,
                custom_plan: None,
            },
            DpiStrategyGenome {
                label: "g2_tiny_mss".into(),
                split_mode: SplitMode::TinyMssMultiRec,
                tls_record_split: true,
                fake_ttl: FakeTtlMode::None,
                anti_throttle_16kb_window: false,
                drop_sack_cbpf: false,
                quic_v2_upgrade: true,
                custom_plan: None,
            },
        ];
        assert!(groups.iter().all(DpiStrategyGenome::can_happy_eyeballs_race));
        let cfg = DpiRuntimeConfig {
            preset: DpiProfilePreset::AutoBalanced,
            is_mobile: true,
            connect_timeout: Duration::from_secs(2),
            first_reply_timeout: Duration::from_millis(2_300),
            groups,
        };
        let telem = DpiTelemetry::default();
        let tracker = Arc::new(Mutex::new(SynDeadIpTracker::new()));
        let started = Instant::now();
        let won = establish_desynced_upstream(&[addr], &ch, &cfg, &telem, &tracker)
            .await
            .expect("group 2 must win 3-way Happy Eyeballs race");
        let elapsed = started.elapsed();
        assert_eq!(won.winning_group_idx, 2);
        assert!(
            elapsed < Duration::from_millis(1_000),
            "expected group 2 win < 1000 ms, got {elapsed:?}"
        );
        srv.abort();
    }

    #[test]
    fn ultra_late_sni_planning_effective_drop_quic_and_same_behavior() {
        // Build an 1,800-byte PQ-TLS ClientHello with SNI at the very end (post_sni_tail <= 64)
        let mut pq = Vec::with_capacity(1800);
        pq.extend_from_slice(&[0x16, 0x03, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x03, 0x03]);
        pq.extend_from_slice(&[0xCDu8; 32]);
        pq.extend_from_slice(&[0x00, 0x00, 0x02, 0x13, 0x01, 0x01, 0x00]);
        let ext_len_pos = pq.len();
        pq.extend_from_slice(&[0x00, 0x00]);
        pq.extend_from_slice(&[0x00, 0x33, 0x06, 0xA0]); // 1696 B key_share before SNI
        pq.extend_from_slice(&vec![0x44u8; 1696]);
        let host = b"rr2.googlevideo.com";
        let sni_ext_len = (5 + host.len()) as u16;
        let sni_list_len = (3 + host.len()) as u16;
        pq.extend_from_slice(&0x0000u16.to_be_bytes());
        pq.extend_from_slice(&sni_ext_len.to_be_bytes());
        pq.extend_from_slice(&sni_list_len.to_be_bytes());
        pq.push(0x00);
        pq.extend_from_slice(&(host.len() as u16).to_be_bytes());
        pq.extend_from_slice(host);
        let exts_total = (pq.len() - ext_len_pos - 2) as u16;
        pq[ext_len_pos..ext_len_pos + 2].copy_from_slice(&exts_total.to_be_bytes());
        let hs_len = pq.len() - 9;
        pq[6] = ((hs_len >> 16) & 0xFF) as u8;
        pq[7] = ((hs_len >> 8) & 0xFF) as u8;
        pq[8] = (hs_len & 0xFF) as u8;
        let rec_len = (pq.len() - 5) as u16;
        pq[3..5].copy_from_slice(&rec_len.to_be_bytes());

        let sni = vela_proto::locate_tls_client_hello_sni(&pq).unwrap();
        assert!(sni.start > 1200);
        assert_eq!(pq.len() - sni.end, 0);

        let tiny = DpiStrategyGenome {
            label: "tiny_a".into(),
            split_mode: SplitMode::TinyMssMultiRec,
            tls_record_split: true,
            fake_ttl: FakeTtlMode::None,
            anti_throttle_16kb_window: false,
            drop_sack_cbpf: false,
            quic_v2_upgrade: true,
            custom_plan: None,
        };
        let (framed_t, offsets_t) = plan_tls_desync_chunks(&pq, &tiny);
        let rec0_end = (sni.start + 1).saturating_sub(5).max(1) + 5;
        let post_hole_t = offsets_t.iter().filter(|&&o| o > rec0_end).count() + 1;
        assert!(
            framed_t.len() > pq.len() && post_hole_t >= 4,
            "expected >= 4 post-hole segments for TinyMss ultra-late SNI, got {post_hole_t} ({offsets_t:?})"
        );

        let hfs = DpiStrategyGenome {
            label: "hfs_a".into(),
            split_mode: SplitMode::HostFakeSplitMidSld,
            tls_record_split: true,
            fake_ttl: FakeTtlMode::None,
            anti_throttle_16kb_window: false,
            drop_sack_cbpf: false,
            quic_v2_upgrade: true,
            custom_plan: None,
        };
        let (_framed_h, offsets_h) = plan_tls_desync_chunks(&pq, &hfs);
        let post_hole_h = offsets_h.iter().filter(|&&o| o > rec0_end).count() + 1;
        assert!(
            post_hole_h >= 4,
            "expected >= 4 post-hole segments for HostFakeSplit ultra-late SNI, got {post_hole_h} ({offsets_h:?})"
        );

        // same_behavior ignores label-only differences
        let mut tiny_renamed = tiny.clone();
        tiny_renamed.label = "learned_p1_g0".into();
        assert!(tiny.same_behavior(&tiny_renamed));
        assert!(!tiny.same_behavior(&hfs));

        // effective_drop_quic reads DSL --drop-quic flag
        let ov_drop = DpiUserOverrides {
            custom_args: "-r1+s -s0+sm --drop-quic".into(),
            ..DpiUserOverrides::default()
        };
        let cfg_drop = DpiRuntimeConfig {
            preset: DpiProfilePreset::AutoBalanced,
            is_mobile: false,
            connect_timeout: Duration::from_secs(2),
            first_reply_timeout: Duration::from_secs(2),
            groups: apply_user_overrides(DpiProfilePreset::AutoBalanced.build_cascade(), &ov_drop),
        };
        assert!(cfg_drop.effective_drop_quic());

        let cfg_plain = DpiRuntimeConfig::new(DpiProfilePreset::AutoBalanced, false);
        assert!(!cfg_plain.effective_drop_quic());
    }

    #[tokio::test]
    async fn no_host_cache_isolates_cache_and_tlsminor_patches_all_split_records() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel::<Vec<u8>>();
        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut captured = Vec::new();
            let mut buf = [0u8; 2048];
            let deadline = Instant::now() + Duration::from_millis(600);
            while Instant::now() < deadline {
                match tokio::time::timeout(Duration::from_millis(120), sock.read(&mut buf)).await {
                    Ok(Ok(n)) if n > 0 => {
                        captured.extend_from_slice(&buf[..n]);
                        if captured.len() >= 100 {
                            break;
                        }
                    }
                    _ => break,
                }
            }
            let sh = [0x16, 0x03, 0x03, 0x00, 0x04, 0x02, 0x00, 0x00, 0x00];
            let _ = sock.write_all(&sh).await;
            let _ = sock.flush().await;
            let _ = tx.send(captured);
        });

        let host = "nocache-test.example";
        let ch = vela_proto::build_fake_tls_client_hello(host, 180, 1);
        let parsed = crate::strategy_dsl::parse_byedpi_strategy("-m2 -r1+s --no-host-cache")
            .expect("parse custom plan");
        let groups =
            crate::strategy_dsl::build_genomes_from_dsl(&parsed, &DpiUserOverrides::default());
        let cfg = DpiRuntimeConfig {
            preset: DpiProfilePreset::AutoBalanced,
            is_mobile: false,
            connect_timeout: Duration::from_secs(2),
            first_reply_timeout: Duration::from_secs(2),
            groups,
        };
        let telem = DpiTelemetry::default();
        let tracker = Arc::new(Mutex::new(SynDeadIpTracker::new()));
        let won = establish_desynced_upstream(&[addr], &ch, &cfg, &telem, &tracker)
            .await
            .expect("custom plan with --no-host-cache must succeed");
        assert_eq!(won.winning_group_idx, 0);
        assert_eq!(
            lookup_host_strategy(host),
            None,
            "--no-host-cache must not populate HOST_STRATEGY_CACHE"
        );

        let captured = rx.await.expect("captured bytes");
        srv.abort();
        let mut pos = 0usize;
        let mut rec_count = 0usize;
        while pos + 5 <= captured.len() && captured[pos] == 0x16 && captured[pos + 1] == 0x03 {
            assert_eq!(
                captured[pos + 2],
                0x02,
                "expected TLS minor version 0x02 on record #{rec_count} at offset {pos}"
            );
            let rec_len = u16::from_be_bytes([captured[pos + 3], captured[pos + 4]]) as usize;
            rec_count += 1;
            if rec_len == 0 {
                break;
            }
            pos += 5 + rec_len;
        }
        assert!(
            rec_count >= 2,
            "expected >= 2 split TLS records with -r1+s, got {rec_count}"
        );
    }

    #[tokio::test]
    async fn custom_tlsrec_fake_default_autottl_and_late_or_short_ch_deliver_cleanly() {
        async fn run_one(payload: Vec<u8>, groups: Vec<DpiStrategyGenome>, label: &str) {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let expected_len = payload.len()
                + if groups.first().is_some_and(|g| g.tls_record_split) {
                    5
                } else {
                    0
                };
            let check_exact_tls = matches!(
                groups.first().map(|g| g.split_mode),
                Some(SplitMode::FullFakeChameleon | SplitMode::FakeOffset1Chameleon)
            );
            let check_exact_raw = groups
                .first()
                .is_some_and(|g| g.split_mode == SplitMode::PureDisorderS3 && !g.tls_record_split);
            let (tx, rx) = tokio::sync::oneshot::channel::<Vec<u8>>();
            let srv = tokio::spawn(async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut received = Vec::with_capacity(expected_len);
                let mut buf = [0u8; 4096];
                let deadline = Instant::now() + Duration::from_millis(600);
                while Instant::now() < deadline {
                    match tokio::time::timeout(Duration::from_millis(120), sock.read(&mut buf)).await
                    {
                        Ok(Ok(n)) if n > 0 => {
                            received.extend_from_slice(&buf[..n]);
                            if received.len() >= expected_len {
                                break;
                            }
                        }
                        _ => break,
                    }
                }
                let sh = [0x16, 0x03, 0x03, 0x00, 0x04, 0x02, 0x00, 0x00, 0x00];
                let _ = sock.write_all(&sh).await;
                let _ = sock.flush().await;
                let _ = tx.send(received);
                // Keep socket open while draining any trailing split chunks to avoid premature RST.
                while let Ok(n) = sock.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                }
            });

            let cfg = DpiRuntimeConfig {
                preset: DpiProfilePreset::MobileLte,
                is_mobile: true,
                connect_timeout: Duration::from_secs(2),
                first_reply_timeout: Duration::from_secs(2),
                groups,
            };
            let telem = DpiTelemetry::default();
            let tracker = Arc::new(Mutex::new(SynDeadIpTracker::new()));
            let won = establish_desynced_upstream(&[addr], &payload, &cfg, &telem, &tracker)
                .await
                .unwrap_or_else(|e| panic!("{label} failed: {e}"));
            assert_eq!(won.winning_group_idx, 0, "{label}");
            let received = rx.await.expect("captured bytes");
            srv.abort();
            if check_exact_tls {
                assert_eq!(received.len(), expected_len, "{label}: wire len mismatch");
                let mut cursor = 0usize;
                let mut body = Vec::with_capacity(payload.len());
                while cursor + 5 <= received.len() {
                    assert_eq!(received[cursor], 0x16, "{label}: bad record type at {cursor}");
                    let rlen =
                        u16::from_be_bytes([received[cursor + 3], received[cursor + 4]]) as usize;
                    assert!(
                        cursor + 5 + rlen <= received.len(),
                        "{label}: truncated record at {cursor}"
                    );
                    body.extend_from_slice(&received[cursor + 5..cursor + 5 + rlen]);
                    cursor += 5 + rlen;
                }
                assert_eq!(cursor, received.len(), "{label}: trailing bytes");
                assert_eq!(body, &payload[5..], "{label}: TLS body mismatch");
            } else if check_exact_raw {
                assert_eq!(received, payload, "{label}: raw ClientHello mismatch");
            }
        }

        // 1. Custom DSL `-r1+s -s0+sm --no-host-cache` and `-r-5+se --no-host-cache`
        let ch_std = vela_proto::build_fake_tls_client_hello("www.youtube.com", 517, 11);
        for dsl in ["-r1+s -s0+sm --no-host-cache", "-r-5+se --no-host-cache"] {
            let parsed = crate::strategy_dsl::parse_byedpi_strategy(dsl).unwrap();
            let gs =
                crate::strategy_dsl::build_genomes_from_dsl(&parsed, &DpiUserOverrides::default());
            run_one(ch_std.clone(), gs, dsl).await;
        }

        // 2. Default AutoTTL fallback when `-f-1` omits `-t`/`--autottl`
        let parsed_fake =
            crate::strategy_dsl::parse_byedpi_strategy("-f-1 -n {sni} -Qr --no-host-cache")
                .unwrap();
        let gs_fake = crate::strategy_dsl::build_genomes_from_dsl(
            &parsed_fake,
            &DpiUserOverrides::default(),
        );
        assert!(matches!(gs_fake[0].fake_ttl, FakeTtlMode::AutoTtl { .. }));
        let s_pair = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let f_addr = s_pair.local_addr().unwrap();
        let expected_fake_len = ch_std.len();
        let srv_f = tokio::spawn(async move {
            let (mut sock, _) = s_pair.accept().await.unwrap();
            let mut total = 0usize;
            let mut buf = [0u8; 4096];
            let deadline = Instant::now() + Duration::from_millis(600);
            while Instant::now() < deadline {
                match tokio::time::timeout(Duration::from_millis(120), sock.read(&mut buf)).await {
                    Ok(Ok(n)) if n > 0 => {
                        total += n;
                        if total >= expected_fake_len {
                            break;
                        }
                    }
                    _ => break,
                }
            }
        });
        let mut cli = connect_protected_tcp(
            f_addr,
            Duration::from_secs(1),
            ConnectedSocketOptions::default(),
        )
        .await
        .unwrap();
        let used_ttl = transmit_desynced_payload(&mut cli, f_addr, &ch_std, &gs_fake[0])
            .await
            .expect("custom fake without -t must succeed");
        srv_f.abort();
        assert!(
            used_ttl.is_some_and(|t| t >= 2),
            "expected safe AutoTTL >= 2 for -f without -t, got {used_ttl:?}"
        );

        // 3. 1,820 B late-SNI PQ-TLS with 180 B post-SNI tail & 181 B short ClientHello
        let mut pq = Vec::with_capacity(1820);
        pq.extend_from_slice(&[0x16, 0x03, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x03, 0x03]);
        pq.extend_from_slice(&[0xAAu8; 32]);
        pq.extend_from_slice(&[0x00, 0x00, 0x02, 0x13, 0x01, 0x01, 0x00]);
        let ext_len_pos = pq.len();
        pq.extend_from_slice(&[0x00, 0x00]);
        pq.extend_from_slice(&[0x00, 0x33, 0x05, 0xDC]); // 1500 B key_share before SNI
        pq.extend_from_slice(&vec![0x42u8; 1500]);
        let host = b"rr2.googlevideo.com";
        let sni_ext_len = (5 + host.len()) as u16;
        let sni_list_len = (3 + host.len()) as u16;
        pq.extend_from_slice(&0x0000u16.to_be_bytes());
        pq.extend_from_slice(&sni_ext_len.to_be_bytes());
        pq.extend_from_slice(&sni_list_len.to_be_bytes());
        pq.push(0x00);
        pq.extend_from_slice(&(host.len() as u16).to_be_bytes());
        pq.extend_from_slice(host);
        pq.extend_from_slice(&[0x00, 0x15, 0x00, 0xB0]); // 176 B padding after SNI (180 B tail)
        pq.extend_from_slice(&vec![0x00u8; 176]);
        let exts_total = (pq.len() - ext_len_pos - 2) as u16;
        pq[ext_len_pos..ext_len_pos + 2].copy_from_slice(&exts_total.to_be_bytes());
        let hs_len = pq.len() - 9;
        pq[6] = ((hs_len >> 16) & 0xFF) as u8;
        pq[7] = ((hs_len >> 8) & 0xFF) as u8;
        pq[8] = (hs_len & 0xFF) as u8;
        let rec_len = (pq.len() - 5) as u16;
        pq[3..5].copy_from_slice(&rec_len.to_be_bytes());

        let short_181 = vela_proto::build_fake_tls_client_hello("play.google.com", 181, 13);
        let hfs = DpiStrategyGenome {
            label: "hfs_test".into(),
            split_mode: SplitMode::HostFakeSplitMidSld,
            tls_record_split: true,
            fake_ttl: FakeTtlMode::None,
            anti_throttle_16kb_window: true,
            drop_sack_cbpf: false,
            quic_v2_upgrade: true,
            custom_plan: None,
        };
        let tiny = DpiStrategyGenome {
            label: "tiny_test".into(),
            split_mode: SplitMode::TinyMssMultiRec,
            tls_record_split: true,
            fake_ttl: FakeTtlMode::None,
            anti_throttle_16kb_window: true,
            drop_sack_cbpf: false,
            quic_v2_upgrade: true,
            custom_plan: None,
        };
        run_one(pq.clone(), vec![hfs.clone()], "hfs_pq_180tail").await;
        run_one(pq.clone(), vec![tiny.clone()], "tiny_pq_180tail").await;
        let auto_2_3_5 = FakeTtlMode::AutoTtl {
            delta: 2,
            min_ttl: 3,
            max_ttl: 5,
        };
        let chameleon = DpiStrategyGenome {
            label: "chameleon_late_pq".into(),
            split_mode: SplitMode::FullFakeChameleon,
            tls_record_split: true,
            fake_ttl: auto_2_3_5,
            anti_throttle_16kb_window: false,
            drop_sack_cbpf: false,
            quic_v2_upgrade: true,
            custom_plan: None,
        };
        let offset1 = DpiStrategyGenome {
            label: "offset1_late_pq".into(),
            split_mode: SplitMode::FakeOffset1Chameleon,
            tls_record_split: true,
            fake_ttl: auto_2_3_5,
            anti_throttle_16kb_window: false,
            drop_sack_cbpf: false,
            quic_v2_upgrade: true,
            custom_plan: None,
        };
        let disoob = DpiStrategyGenome {
            label: "disoob_late_pq".into(),
            split_mode: SplitMode::DisoobLowTtl,
            tls_record_split: true,
            fake_ttl: FakeTtlMode::FixedTtl(1),
            anti_throttle_16kb_window: true,
            drop_sack_cbpf: false,
            quic_v2_upgrade: true,
            custom_plan: None,
        };
        let pure_dis = DpiStrategyGenome {
            label: "pure_dis_late_pq".into(),
            split_mode: SplitMode::PureDisorderS3,
            tls_record_split: false,
            fake_ttl: FakeTtlMode::None,
            anti_throttle_16kb_window: true,
            drop_sack_cbpf: false,
            quic_v2_upgrade: true,
            custom_plan: None,
        };
        run_one(pq.clone(), vec![chameleon], "chameleon_pq_180tail").await;
        run_one(pq.clone(), vec![offset1], "offset1_pq_180tail").await;
        run_one(pq.clone(), vec![disoob], "disoob_pq_180tail").await;
        run_one(pq, vec![pure_dis], "pure_dis_pq_180tail").await;
        run_one(short_181.clone(), vec![hfs], "hfs_short_181").await;
        run_one(short_181, vec![tiny], "tiny_short_181").await;

        let mob = DpiProfilePreset::MobileLte.build_cascade();
        assert_eq!(mob.len(), 4);
        assert!(mob[0].can_happy_eyeballs_race());
        assert!(mob[1].can_happy_eyeballs_race());
        assert_eq!(mob[1].split_mode, SplitMode::PureDisorderS3);
        assert!(!mob[1].tls_record_split);
        assert_eq!(mob[2].split_mode, SplitMode::FullFakeChameleon);
        assert_eq!(mob[3].split_mode, SplitMode::DisoobLowTtl);
        assert!(!mob[3].can_happy_eyeballs_race());
        assert!(mob.iter().all(|g| !g.anti_throttle_16kb_window));
        for preset in [DpiProfilePreset::AutoBalanced, DpiProfilePreset::HomeIsp] {
            let c = preset.build_cascade();
            assert!(
                c.iter().all(|g| !matches!(
                    g.split_mode,
                    SplitMode::OobAfterCleanFallback
                        | SplitMode::DisoobLowTtl
                        | SplitMode::OobSplitDisorder
                )),
                "{preset:?} must remain strictly OOB-free"
            );
        }
    }

    #[tokio::test]
    async fn plain_http_blackhole_skips_tls_counter_and_fallback_pair_races_after_stagger() {
        let _guard = crate::tests::HOST_CACHE_TEST_LOCK.lock().unwrap();
        clear_host_cache_only_for_test();

        // 1. Plain HTTP timeout must NOT increment tls_blackhole_count
        let http_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let http_addr = http_listener.local_addr().unwrap();
        let http_srv = tokio::spawn(async move {
            let mut conns = Vec::new();
            while let Ok((sock, _)) = http_listener.accept().await {
                conns.push(sock);
            }
        });
        let http_payload = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let http_cfg = DpiRuntimeConfig {
            preset: DpiProfilePreset::MobileLte,
            is_mobile: true,
            connect_timeout: Duration::from_millis(400),
            first_reply_timeout: Duration::from_millis(120),
            groups: DpiProfilePreset::MobileLte.build_cascade(),
        };
        let http_telem = DpiTelemetry::default();
        let tracker = Arc::new(Mutex::new(SynDeadIpTracker::new()));
        let http_res =
            establish_desynced_upstream(&[http_addr], http_payload, &http_cfg, &http_telem, &tracker)
                .await;
        assert!(http_res.is_err());
        assert_eq!(
            http_telem.tls_blackhole_count.load(Ordering::Relaxed),
            0,
            "plain HTTP timeout must not pollute tls_blackhole_count"
        );
        http_srv.abort();

        // 2. Fallback pair races Group 3 after 250 ms stagger when Group 2 hangs silently
        let race_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let race_addr = race_listener.local_addr().unwrap();
        let race_srv = tokio::spawn(async move {
            let mut idx = 0usize;
            while let Ok((mut sock, _)) = race_listener.accept().await {
                let my_idx = idx;
                idx += 1;
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    if my_idx == 0 {
                        // Group 2 hangs silently past its reply timeout
                        let _ = sock.read(&mut buf).await;
                        tokio::time::sleep(Duration::from_secs(4)).await;
                    } else {
                        // Group 3 responds immediately with ServerHello bytes and drains trailing chunks
                        let _ = sock.read(&mut buf).await;
                        let _ = sock
                            .write_all(b"\x16\x03\x03\x00\x06\x02\x00\x00\x02\x00\x00")
                            .await;
                        while let Ok(n) = sock.read(&mut buf).await {
                            if n == 0 {
                                break;
                            }
                        }
                    }
                });
            }
        });
        let pair_cfg = DpiRuntimeConfig {
            preset: DpiProfilePreset::MobileLte,
            is_mobile: true,
            connect_timeout: Duration::from_millis(500),
            first_reply_timeout: Duration::from_millis(1_100),
            groups: vec![
                DpiStrategyGenome {
                    label: "chameleon_hang".into(),
                    split_mode: SplitMode::FullFakeChameleon,
                    tls_record_split: true,
                    fake_ttl: FakeTtlMode::AutoTtl { delta: 2, min_ttl: 2, max_ttl: 4 },
                    anti_throttle_16kb_window: false,
                    drop_sack_cbpf: false,
                    quic_v2_upgrade: true,
                    custom_plan: None,
                },
                DpiStrategyGenome {
                    label: "disoob_fast".into(),
                    split_mode: SplitMode::DisoobLowTtl,
                    tls_record_split: true,
                    fake_ttl: FakeTtlMode::FixedTtl(1),
                    anti_throttle_16kb_window: false,
                    drop_sack_cbpf: false,
                    quic_v2_upgrade: true,
                    custom_plan: None,
                },
            ],
        };
        let tls_payload = vela_proto::build_fake_tls_client_hello("rr4---sn-test.googlevideo.com", 512, 55);
        let t0 = Instant::now();
        let won = race_fallback_pair(
            0,
            1,
            race_addr,
            &tls_payload,
            &pair_cfg,
            &DpiTelemetry::default(),
            &Arc::new(Mutex::new(SynDeadIpTracker::new())),
        )
        .await
        .expect("Group 3 must win via 250 ms fallback stagger");
        assert_eq!(won.winning_group_idx, 1);
        assert!(
            t0.elapsed() < Duration::from_millis(800),
            "fallback pair race took too long: {:?}",
            t0.elapsed()
        );
        race_srv.abort();
    }

    #[tokio::test]
    async fn blackhole_counter_increments_once_per_exhausted_flow_not_per_group() {
        let _guard = crate::tests::HOST_CACHE_TEST_LOCK.lock().unwrap();
        clear_host_cache_only_for_test();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let mut conns = Vec::new();
            while let Ok((sock, _)) = listener.accept().await {
                // Hold connection open silently to trigger ServerHello blackhole timeout on every group
                conns.push(sock);
            }
        });

        let payload = vela_proto::build_fake_tls_client_hello("rr4---sn-dead.googlevideo.com", 512, 77);
        let cfg = DpiRuntimeConfig {
            preset: DpiProfilePreset::MobileLte,
            is_mobile: true,
            connect_timeout: Duration::from_millis(500),
            first_reply_timeout: Duration::from_millis(120),
            groups: DpiProfilePreset::MobileLte.build_cascade(),
        };
        assert_eq!(cfg.groups.len(), 4);
        let telem = DpiTelemetry::default();
        let tracker = Arc::new(Mutex::new(SynDeadIpTracker::new()));
        let res = establish_desynced_upstream(&[addr], &payload, &cfg, &telem, &tracker).await;
        assert!(res.is_err());
        assert_eq!(
            telem.tls_blackhole_count.load(Ordering::Relaxed),
            1,
            "exhausted 4-group cascade must increment tls_blackhole_count once per flow"
        );
        srv.abort();
    }

    #[tokio::test]
    async fn stale_host_cache_entry_still_races_backup_non_fake_groups_fast() {
        let _guard = crate::tests::HOST_CACHE_TEST_LOCK.lock().unwrap();
        clear_host_cache_only_for_test();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let host = "stale-race-test.googlevideo.com";
        let ch = vela_proto::build_fake_tls_client_hello(host, 517, 91);

        let srv = tokio::spawn(async move {
            let mut idx = 0usize;
            while idx < 2 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let conn_idx = idx;
                idx += 1;
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let _ = sock.read(&mut buf).await;
                    if conn_idx == 0 {
                        // Blackhole cached Group 0 longer than the race window
                        tokio::time::sleep(Duration::from_secs(4)).await;
                    } else {
                        let _ = sock
                            .write_all(b"\x16\x03\x03\x00\x06\x02\x00\x00\x02\x00\x00")
                            .await;
                        while let Ok(n) = sock.read(&mut buf).await {
                            if n == 0 {
                                break;
                            }
                        }
                    }
                });
            }
        });

        record_host_strategy(host, 0);
        assert_eq!(lookup_host_strategy(host), Some(0));

        let cfg = DpiRuntimeConfig {
            preset: DpiProfilePreset::AutoBalanced,
            is_mobile: false,
            connect_timeout: Duration::from_secs(2),
            first_reply_timeout: Duration::from_millis(1_800),
            groups: DpiProfilePreset::AutoBalanced.build_cascade(),
        };
        let telem = DpiTelemetry::default();
        let tracker = Arc::new(Mutex::new(SynDeadIpTracker::new()));
        let started = Instant::now();
        let won = establish_desynced_upstream(&[addr], &ch, &cfg, &telem, &tracker)
            .await
            .expect("stale cached group must race backup non-fake group");
        let elapsed = started.elapsed();
        assert_eq!(won.winning_group_idx, 1);
        assert!(
            elapsed < Duration::from_millis(900),
            "expected stale-cache race recovery < 900 ms, got {elapsed:?}"
        );
        assert_eq!(lookup_host_strategy(host), Some(1));
        clear_host_cache_only_for_test();
        srv.abort();
    }

    #[tokio::test]
    async fn single_quarantined_target_recovers_via_group1_disorder() {
        let _guard = crate::tests::HOST_CACHE_TEST_LOCK.lock().unwrap();
        clear_host_cache_only_for_test();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let ch = vela_proto::build_fake_tls_client_hello("quarantined-ggc.googlevideo.com", 517, 92);

        let srv = tokio::spawn(async move {
            let mut idx = 0usize;
            while idx < 2 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let conn_idx = idx;
                idx += 1;
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let _ = sock.read(&mut buf).await;
                    if conn_idx == 0 {
                        // Blackhole Group 0 (Flowseal)
                        tokio::time::sleep(Duration::from_secs(4)).await;
                    } else {
                        let _ = sock
                            .write_all(b"\x16\x03\x03\x00\x06\x02\x00\x00\x02\x00\x00")
                            .await;
                        while let Ok(n) = sock.read(&mut buf).await {
                            if n == 0 {
                                break;
                            }
                        }
                    }
                });
            }
        });

        let cfg = DpiRuntimeConfig {
            preset: DpiProfilePreset::AutoBalanced,
            is_mobile: false,
            connect_timeout: Duration::from_secs(2),
            first_reply_timeout: Duration::from_millis(1_800),
            groups: DpiProfilePreset::AutoBalanced.build_cascade(),
        };
        let telem = DpiTelemetry::default();
        let tracker = Arc::new(Mutex::new(SynDeadIpTracker::new()));
        let now = now_epoch_ms();
        {
            let mut g = tracker.lock();
            g.record_tls_blackhole(addr.ip(), now.saturating_sub(5_000), false);
            assert!(g.record_tls_blackhole(addr.ip(), now, false));
            assert!(g.is_quarantined(addr.ip(), now));
        }

        let started = Instant::now();
        let won = establish_desynced_upstream(&[addr], &ch, &cfg, &telem, &tracker)
            .await
            .expect("quarantined single target must still recover via Group 1 disorder");
        let elapsed = started.elapsed();
        assert_eq!(won.winning_group_idx, 1);
        assert!(
            elapsed < Duration::from_millis(900),
            "expected quarantined target recovery < 900 ms, got {elapsed:?}"
        );
        clear_host_cache_only_for_test();
        srv.abort();
    }

    #[tokio::test]
    async fn combined_byebyedpi_strategies_reassemble_exact_bytes_standard_and_pq() {
        async fn verify_exact_reassembly(raw_dsl: &str, payload: Vec<u8>, label: &str) {
            let parsed = crate::strategy_dsl::parse_byedpi_strategy(raw_dsl)
                .unwrap_or_else(|e| panic!("{label}: parse failed: {e}"));
            let gs =
                crate::strategy_dsl::build_genomes_from_dsl(&parsed, &DpiUserOverrides::default());
            let mut body_cuts = Vec::new();
            let orig_sni = vela_proto::locate_tls_client_hello_sni(&payload);
            if !parsed.groups[0].no_tlsrec && payload.len() >= 7 {
                let rec_len = u16::from_be_bytes([payload[3], payload[4]]) as usize;
                for step in &parsed.groups[0].steps {
                    if let crate::strategy_dsl::DesyncStep::TlsRec(spec) = step {
                        for abs_off in crate::strategy_dsl::resolve_pos_offsets_for_payload(
                            &payload, orig_sni, 0, spec,
                        ) {
                            let body_pos = abs_off.saturating_sub(5);
                            if body_pos >= 1 && body_pos < rec_len {
                                body_cuts.push(body_pos);
                            }
                        }
                    }
                }
                body_cuts.sort_unstable();
                body_cuts.dedup();
            }
            let expected_wire_len = payload.len() + body_cuts.len() * 5;

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (tx, rx) = tokio::sync::oneshot::channel::<Vec<u8>>();
            let srv = tokio::spawn(async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut received = Vec::with_capacity(expected_wire_len);
                let mut buf = [0u8; 4096];
                let deadline = Instant::now() + Duration::from_millis(800);
                while Instant::now() < deadline {
                    match tokio::time::timeout(Duration::from_millis(150), sock.read(&mut buf)).await
                    {
                        Ok(Ok(n)) if n > 0 => {
                            received.extend_from_slice(&buf[..n]);
                            if received.len() >= expected_wire_len {
                                break;
                            }
                        }
                        _ => break,
                    }
                }
                let sh = [0x16, 0x03, 0x03, 0x00, 0x04, 0x02, 0x00, 0x00, 0x00];
                let _ = sock.write_all(&sh).await;
                let _ = sock.flush().await;
                let _ = tx.send(received);
            });

            let cfg = DpiRuntimeConfig {
                preset: DpiProfilePreset::AutoBalanced,
                is_mobile: true,
                connect_timeout: Duration::from_secs(2),
                first_reply_timeout: Duration::from_secs(2),
                groups: gs,
            };
            let telem = DpiTelemetry::default();
            let tracker = Arc::new(Mutex::new(SynDeadIpTracker::new()));
            let won = establish_desynced_upstream(&[addr], &payload, &cfg, &telem, &tracker)
                .await
                .unwrap_or_else(|e| panic!("{label}: establish failed: {e}"));
            assert_eq!(won.winning_group_idx, 0, "{label}");
            let received = rx.await.unwrap();
            srv.abort();
            assert_eq!(
                received.len(),
                expected_wire_len,
                "{label}: received {} B != expected {} B",
                received.len(),
                expected_wire_len
            );
            // Reassemble TLS record bodies and verify exact match with original ClientHello body
            let mut cursor = 0usize;
            let mut body = Vec::with_capacity(payload.len());
            while cursor + 5 <= received.len() {
                assert_eq!(received[cursor], 0x16, "{label}: bad record type at {cursor}");
                let rlen = u16::from_be_bytes([received[cursor + 3], received[cursor + 4]]) as usize;
                assert!(
                    cursor + 5 + rlen <= received.len(),
                    "{label}: truncated record at {cursor}"
                );
                body.extend_from_slice(&received[cursor + 5..cursor + 5 + rlen]);
                cursor += 5 + rlen;
            }
            assert_eq!(cursor, received.len(), "{label}: trailing garbage bytes");
            assert_eq!(body, &payload[5..], "{label}: TLS body mismatch");
        }

        let ch_std = vela_proto::build_fake_tls_client_hello("rr2.googlevideo.com", 517, 21);
        let ch_pq = vela_proto::build_pq_tls_probe_client_hello(
            "rr5---sn-uxaxufvg0-bvwl.googlevideo.com",
            23,
        );

        let strategies = [
            "-s3:5:2+sm -f-200 -Qr --no-host-cache",
            "-d1 -s1+s -r1+s -f-1 -t8 --no-host-cache",
            "-d1 -d3:5:3+s -r1+s --no-host-cache",
            "-d1 -d3+s -t12 --no-host-cache",
            "-r1+sl -s0+sd -s3+sd --no-host-cache",
            "-q1 -f2 -q3+h -n www.google.com -Qr -r1+s -t15 --no-host-cache",
        ];
        for s in strategies {
            verify_exact_reassembly(s, ch_std.clone(), &format!("std:{s}")).await;
            verify_exact_reassembly(s, ch_pq.clone(), &format!("pq:{s}")).await;
        }
    }

    #[tokio::test]
    async fn plain_http_skips_tls_fake_and_oob_groups_when_not_custom_dsl() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let attempts_srv = Arc::clone(&attempts);
        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                attempts_srv.fetch_add(1, Ordering::Relaxed);
                tokio::spawn(async move {
                    let mut buf = [0u8; 512];
                    let _ = sock.read(&mut buf).await;
                    tokio::time::sleep(Duration::from_secs(5)).await;
                });
            }
        });

        let cfg = DpiRuntimeConfig {
            preset: DpiProfilePreset::MobileLte,
            is_mobile: true,
            connect_timeout: Duration::from_secs(1),
            first_reply_timeout: Duration::from_millis(300),
            groups: DpiProfilePreset::MobileLte.build_cascade(),
        };
        assert_eq!(cfg.groups.len(), 4);
        let telem = DpiTelemetry::default();
        let tracker = Arc::new(Mutex::new(SynDeadIpTracker::new()));
        let http_req = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";

        let res = establish_desynced_upstream(&[addr], http_req, &cfg, &telem, &tracker).await;
        srv.abort();
        assert!(res.is_err());
        assert_eq!(
            attempts.load(Ordering::Relaxed),
            2,
            "plain HTTP non-custom flow must only attempt non-fake OOB-free groups (0 & 1)"
        );
    }

    #[test]
    fn network_group_promotion_activates_after_two_wins_and_demotes_on_failure() {
        let _guard = crate::tests::HOST_CACHE_TEST_LOCK.lock().unwrap();
        clear_host_cache_only_for_test();
        assert_eq!(lookup_promoted_group(), None);

        record_network_group_win(1, "sni_double_disorder_clean");
        assert_eq!(lookup_promoted_group(), None);

        record_network_group_win(1, "sni_double_disorder_clean");
        assert_eq!(lookup_promoted_group(), Some(1));

        // Demoting a non-matching index keeps the active promotion intact.
        demote_promoted_group(2);
        assert_eq!(lookup_promoted_group(), Some(1));

        // Demoting the promoted index clears it immediately.
        demote_promoted_group(1);
        assert_eq!(lookup_promoted_group(), None);

        // Two consecutive wins on group 2 promote group 2; cache clear resets it.
        record_network_group_win(2, "tiny_mss_multirec");
        record_network_group_win(2, "tiny_mss_multirec");
        assert_eq!(lookup_promoted_group(), Some(2));
        clear_host_strategy_cache_only();
        assert_eq!(lookup_promoted_group(), None);
    }

    #[test]
    fn observed_ggc_hosts_records_dedups_by_cluster_and_clears() {
        let _guard = crate::tests::HOST_CACHE_TEST_LOCK.lock().unwrap();
        clear_observed_ggc_hosts();

        record_observed_ggc_host("www.youtube.com");
        record_observed_ggc_host("bad host.googlevideo.com");
        assert!(snapshot_observed_ggc_hosts(4).is_empty());

        record_observed_ggc_host("rr1---sn-uxaxufvg0-bvwl.googlevideo.com");
        record_observed_ggc_host("rr4---sn-gvnuxaxjvh-bvwz.googlevideo.com");
        record_observed_ggc_host("RR5---sn-uxaxufvg0-bvwl.googlevideo.com.");

        let snap = snapshot_observed_ggc_hosts(4);
        assert_eq!(
            snap,
            vec![
                "rr5---sn-uxaxufvg0-bvwl.googlevideo.com",
                "rr4---sn-gvnuxaxjvh-bvwz.googlevideo.com",
            ]
        );

        clear_observed_ggc_hosts();
        assert!(snapshot_observed_ggc_hosts(4).is_empty());
    }

    #[test]
    fn is_private_or_lan_ip_classifies_rfc1918_link_local_and_public() {
        assert!(is_private_or_lan_ip("192.168.0.119".parse().unwrap()));
        assert!(is_private_or_lan_ip("10.0.0.5".parse().unwrap()));
        assert!(is_private_or_lan_ip("172.16.10.2".parse().unwrap()));
        assert!(is_private_or_lan_ip("169.254.1.10".parse().unwrap()));
        assert!(is_private_or_lan_ip("fd00::1".parse().unwrap()));
        assert!(is_private_or_lan_ip("fe80::1".parse().unwrap()));
        assert!(is_private_or_lan_ip("::ffff:192.168.1.10".parse().unwrap()));
        assert!(!is_private_or_lan_ip("127.0.0.1".parse().unwrap()));
        assert!(!is_private_or_lan_ip("::1".parse().unwrap()));
        assert!(!is_private_or_lan_ip("1.1.1.1".parse().unwrap()));
        assert!(!is_private_or_lan_ip("142.250.185.78".parse().unwrap()));
        assert!(!is_private_or_lan_ip("2606:4700:4700::1111".parse().unwrap()));
    }

    #[test]
    fn dpi_unrecoverable_background_host_filters_cidr_blocked_telemetry_only() {
        assert!(is_dpi_unrecoverable_background_host("z-m-gateway.facebook.com"));
        assert!(is_dpi_unrecoverable_background_host("graph.facebook.com."));
        assert!(is_dpi_unrecoverable_background_host("mobile.pipe.aria.microsoft.com"));
        assert!(is_dpi_unrecoverable_background_host("mobile.events.data.microsoft.com"));
        assert!(is_dpi_unrecoverable_background_host("instagram.com"));
        assert!(!is_dpi_unrecoverable_background_host("www.youtube.com"));
        assert!(!is_dpi_unrecoverable_background_host("rr1---sn-test.googlevideo.com"));
        assert!(!is_dpi_unrecoverable_background_host("discord.com"));
        assert!(!is_dpi_unrecoverable_background_host("notfacebook.com"));
    }
}
