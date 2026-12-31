//! DPI desynchronization genome, cascade validation, multi-strike SYN dead-IP protection,
//! Linux/Android low-level socket hooks, and async RFC 1928 SOCKS5 proxy runtime.

pub mod autottl;
pub mod engine;
mod relay_read;
pub mod socks5;
pub mod strategy_dsl;
pub mod sys;

/// One deadline covers both the TLS header and the remaining first record.
pub const INITIAL_TLS_READ_BUDGET: std::time::Duration = std::time::Duration::from_millis(200);

/// Read up to the header first, then the advertised record length. Only a
/// plausible handshake prefix may delay a non-TLS or server-first stream.
pub fn initial_tls_read_target(data: &[u8]) -> Option<usize> {
    if data.first() != Some(&0x16)
        || data.get(1).is_some_and(|&b| b != 3)
        || data.get(2).is_some_and(|&b| b > 4)
    {
        return None;
    }
    if data.len() < 5 {
        return Some(5);
    }
    let len = usize::from(u16::from_be_bytes([data[3], data[4]]));
    (1..=16_384).contains(&len).then_some(5 + len)
}

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Instant;

// Keep only a monotonic flow start. A late read from an older link must not
// confirm a new strategy, even if it arrives after the new probe completes.
static LAST_VIDEO_TCP_START: parking_lot::Mutex<Option<Instant>> = parking_lot::Mutex::new(None);

pub fn note_video_tcp_transfer(started: Instant) {
    let mut latest = LAST_VIDEO_TCP_START.lock();
    *latest = Some(latest.map_or(started, |old| old.max(started)));
}

pub fn video_tcp_seen_since(since: Instant) -> bool {
    LAST_VIDEO_TCP_START.lock().is_some_and(|start| start > since)
}

pub use autottl::{clear_autottl_cache, record_fake_leak, resolve_effective_fake_ttl};
pub use engine::{
    ANTI_16KB_RELEASE_BYTES, ANTI_16KB_RELEASE_TIMEOUT_MS, DpiCounterSample, DpiProfilePreset,
    DpiRuntimeConfig, DpiTelemetry, DpiUserOverrides, EstablishedUpstream,
    HAPPY_EYEBALLS_GROUP_DELAY_MS, HAPPY_EYEBALLS_THIRD_GROUP_DELAY_MS, apply_user_overrides,
    clear_host_strategy_cache, clear_host_strategy_cache_only, clear_observed_ggc_hosts,
    current_dpi_user_overrides, establish_desynced_upstream, has_custom_dpi_overrides,
    host_strategy_cache_enabled,
    record_observed_ggc_host,
    set_dpi_user_overrides, set_host_strategy_cache_enabled, snapshot_observed_ggc_hosts,
    write_with_hrr_client_hello_desync,
};
pub use relay_read::read_with_clamp_deadline;
pub use socks5::DpiProxyController;
pub use strategy_dsl::{
    CustomGroupSpec, DesyncStep, ParsedStrategyDsl, StrategyInspection, build_genomes_from_dsl,
    format_cascade_as_dsl, format_genome_as_dsl, inspect_byedpi_strategy, parse_byedpi_strategy,
};
pub use sys::{
    BpfStmt, ConnectedSocketOptions, DROP_SACK_CBPF, SocketProtectFn, estimate_auto_ttl,
    protect_fd_if_needed, release_post_handshake_clamps, set_socket_protector,
};

/// Handshake inspection cap (16 KiB) preventing mid-stream video pauses from firing handshake timers.
pub const HANDSHAKE_INSPECT_BYTE_CAP: usize = 16 * 1024;

/// Burst deduplication window (ms) so parallel SYN drops to a shared SNI-proxy IP count as one strike.
pub const SYN_DEAD_BURST_DEDUP_MS: u64 = 1_800;
/// Short quarantine TTL (ms) for unresponsive destination IPs.
pub const SYN_DEAD_TTL_MS: u64 = 15_000;
/// Quarantine TTL (ms) for IPs suffering repeated TLS post-ClientHello blackholes.
pub const TLS_BLACKHOLE_TTL_MS: u64 = 45_000;
/// Protection window (ms) during which a proven-working IP requires 4 strikes instead of 2.
pub const SYN_DEAD_PROVEN_OK_WINDOW_MS: u64 = 180_000;
pub const SYN_DEAD_STRIKES_DEFAULT: u8 = 2;
pub const SYN_DEAD_STRIKES_PROVEN_OK: u8 = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SplitMode {
    MultiSplitSni,
    HostFakeSplitMidSld,
    DisorderByte3,
    OobAfterCleanFallback,
    /// Non-root zero-copy `vmsplice` decoy replacement strictly across `sni.start..sni.end`.
    HostFakeSniVmsplice,
    /// Full chameleon ClientHello clone (`FM_ORIG`) via `vmsplice` (`-f-1` trailing clean byte).
    FullFakeChameleon,
    /// Low-TTL (`TTL = 1..2`) + urgent `MSG_OOB` byte with deferred TTL restore.
    DisoobLowTtl,
    /// 4-slice low-TTL (`TTL = 2..3`) TCP disorder across SNI and record headers.
    MultiDisorderLowTtl,
    /// Unclamped pure byte-1 `TTL=1` disorder + split at `sni.start + 3` without `tls_record_split` (`-d1 -s3+s`).
    PureDisorderS3,
    /// ByeByeDPI 1.8 Mbit/s winner: `MSG_OOB` byte 1, split at `sni+1`, `TTL=1` disorder at `sni+3`, TLS record split.
    OobSplitDisorder,
    /// Chameleon fake at offset 1..len-1 via `vmsplice` with clean byte 0 and trailing byte (`-s1 -O1 -f-1`).
    FakeOffset1Chameleon,
    /// Pre-connect `TCP_MAXSEG = 88` + 3-4-way TLS record split across SNI + `TTL=1` double disorder.
    TinyMssMultiRec,
    /// Flowseal 2.0 OOB-free multi-record (`0x16`) + SLD boundary clean TCP split without low-TTL drops.
    FlowsealMultiRecSplit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FakeTtlMode {
    None,
    AutoTtl { delta: u8, min_ttl: u8, max_ttl: u8 },
    FixedTtl(u8),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DpiStrategyGenome {
    pub label: String,
    pub split_mode: SplitMode,
    pub tls_record_split: bool,
    pub fake_ttl: FakeTtlMode,
    pub anti_throttle_16kb_window: bool,
    pub drop_sack_cbpf: bool,
    pub quic_v2_upgrade: bool,
    pub custom_plan: Option<Arc<CustomGroupSpec>>,
}

impl DpiStrategyGenome {
    /// Returns true if this group uses TTL/checksum fake injection (must never Happy-Eyeballs race
    /// ahead of an OOB-free non-fake primary group).
    pub fn uses_fake(&self) -> bool {
        if let Some(ref plan) = self.custom_plan {
            return plan.uses_fake();
        }
        !matches!(self.fake_ttl, FakeTtlMode::None)
            || matches!(
                self.split_mode,
                SplitMode::HostFakeSniVmsplice
                    | SplitMode::FullFakeChameleon
                    | SplitMode::FakeOffset1Chameleon
            )
    }

    /// Returns true if this group configures tiny `:443` `TCP_MAXSEG` / `<= 200 B` ClientHello segmentation.
    pub fn uses_tiny_mss(&self) -> bool {
        if let Some(ref plan) = self.custom_plan {
            return plan.tiny_mss;
        }
        matches!(self.split_mode, SplitMode::TinyMssMultiRec)
    }

    /// Returns true if this group drops outbound ClientHello slices via low `IP_TTL` and therefore
    /// relies on inbound TCP SACK/DUP-ACK fast-retransmit (must not have `drop_sack_cbpf` forced on).
    pub fn uses_low_ttl_disorder(&self) -> bool {
        if let Some(ref plan) = self.custom_plan {
            return plan.uses_low_ttl_disorder();
        }
        matches!(
            self.split_mode,
            SplitMode::HostFakeSplitMidSld
                | SplitMode::PureDisorderS3
                | SplitMode::DisorderByte3
                | SplitMode::TinyMssMultiRec
                | SplitMode::MultiDisorderLowTtl
        )
    }

    /// Returns true if this group is safe for 280 ms Happy Eyeballs racing (strictly non-fake AND OOB-free,
    /// preventing Rostelecom AS12389 OOB SYN-bans while an OOB-free primary handshake is in flight).
    /// User-authored `custom_plan` cascades execute strictly in user-specified `-A` order.
    pub fn can_happy_eyeballs_race(&self) -> bool {
        if self.custom_plan.is_some() {
            return false;
        }
        !self.uses_fake()
            && !matches!(
                self.split_mode,
                SplitMode::OobAfterCleanFallback
                    | SplitMode::DisoobLowTtl
                    | SplitMode::OobSplitDisorder
            )
    }

    /// Returns true if this group applies to the given destination port, host, and protocol.
    pub fn matches_target(
        &self,
        dst_port: u16,
        host: Option<&str>,
        is_tls: bool,
        is_http: bool,
    ) -> bool {
        if let Some(ref plan) = self.custom_plan {
            return plan.matches_target(dst_port, host, is_tls, is_http);
        }
        true
    }

    /// Formats this genome as a canonical ByeDPI CLI string.
    pub fn to_dsl_string(&self) -> String {
        format_genome_as_dsl(self)
    }

    /// Returns true if two strategy genomes behave identically, ignoring label-only renames.
    pub fn same_behavior(&self, other: &Self) -> bool {
        self.split_mode == other.split_mode
            && self.tls_record_split == other.tls_record_split
            && self.fake_ttl == other.fake_ttl
            && self.anti_throttle_16kb_window == other.anti_throttle_16kb_window
            && self.drop_sack_cbpf == other.drop_sack_cbpf
            && self.quic_v2_upgrade == other.quic_v2_upgrade
            && self.custom_plan == other.custom_plan
    }

    /// Mutates a working genome in response to observed TSPU 16 KiB stream throttling.
    pub fn with_16kb_anti_shaping(&self) -> Self {
        let mut next = self.clone();
        next.anti_throttle_16kb_window = true;
        // Preserve SACK on IP_TTL=1 disorder and vmsplice fake strategies so fast retransmit still fires cleanly (`Lesson #20`, `#43`).
        next.drop_sack_cbpf = !self.uses_low_ttl_disorder() && !self.uses_fake();
        next.tls_record_split = true;
        next
    }
}

/// Computes exact byte split offsets for an outbound TLS ClientHello payload according to `SplitMode`.
pub fn compute_client_hello_splits(payload: &[u8], mode: SplitMode) -> Vec<usize> {
    if payload.len() < 6 {
        return Vec::new();
    }
    match mode {
        SplitMode::MultiSplitSni | SplitMode::HostFakeSplitMidSld => {
            if let Some(sni) = vela_proto::locate_tls_client_hello_sni(payload) {
                let mid = sni.mid_sld_offset(payload);
                if sni.start > 2 && mid > sni.start {
                    return vec![2, sni.start, mid];
                } else if mid > 0 && mid < payload.len() {
                    return vec![mid];
                }
            }
            vec![2.min(payload.len() - 1)]
        }
        SplitMode::HostFakeSniVmsplice => {
            if let Some(sni) = vela_proto::locate_tls_client_hello_sni(payload)
                && sni.start > 0
                && sni.end < payload.len()
            {
                return vec![sni.start, sni.end];
            }
            vec![2.min(payload.len() - 1)]
        }
        SplitMode::FullFakeChameleon | SplitMode::FakeOffset1Chameleon => {
            if let Some(sni) = vela_proto::locate_tls_client_hello_sni(payload)
                && sni.end < payload.len()
            {
                return vec![sni.end];
            }
            Vec::new()
        }
        SplitMode::PureDisorderS3 => {
            if let Some(sni) = vela_proto::locate_tls_client_hello_sni(payload) {
                let mid = sni.mid_sld_offset(payload);
                let raw = [1, sni.start + 1, sni.start + 3, mid, sni.end];
                let mut cuts = Vec::with_capacity(raw.len());
                for pos in raw {
                    if pos > 0 && pos < payload.len() && cuts.last().copied().unwrap_or(0) < pos {
                        cuts.push(pos);
                    }
                }
                if !cuts.is_empty() {
                    return cuts;
                }
            }
            vec![1, 3.min(payload.len() - 1)]
        }
        SplitMode::OobSplitDisorder => {
            if let Some(sni) = vela_proto::locate_tls_client_hello_sni(payload) {
                let s1 = (sni.start + 1).min(payload.len() - 1);
                let s3 = (sni.start + 3).min(payload.len() - 1);
                if s3 > s1 && s1 > 1 {
                    return vec![1, s1, s3];
                }
            }
            vec![1, 3.min(payload.len() - 1)]
        }
        SplitMode::MultiDisorderLowTtl => {
            if let Some(sni) = vela_proto::locate_tls_client_hello_sni(payload) {
                let mid = sni.mid_sld_offset(payload);
                let mut cuts = vec![1];
                if sni.start > 1 {
                    cuts.push(sni.start);
                }
                if mid > sni.start && mid < sni.end {
                    cuts.push(mid);
                }
                if sni.end + 3 < payload.len() {
                    cuts.push(sni.end + 3);
                }
                return cuts;
            }
            vec![1, 3.min(payload.len() - 1)]
        }
        SplitMode::DisorderByte3
        | SplitMode::OobAfterCleanFallback
        | SplitMode::DisoobLowTtl => {
            vec![3.min(payload.len() - 1)]
        }
        SplitMode::TinyMssMultiRec => {
            if let Some(sni) = vela_proto::locate_tls_client_hello_sni(payload) {
                let mid = sni.mid_sld_offset(payload);
                if sni.start > 1 && mid > sni.start {
                    return vec![1, sni.start, mid];
                }
            }
            vec![1, 3.min(payload.len() - 1)]
        }
        SplitMode::FlowsealMultiRecSplit => {
            if let Some(sni) = vela_proto::locate_tls_client_hello_sni(payload) {
                let mid = sni.mid_sld_offset(payload);
                if sni.start > 0 && mid > sni.start && sni.end < payload.len() {
                    return vec![sni.start, mid, sni.end];
                }
            }
            vec![2.min(payload.len() - 1)]
        }
    }
}

/// Returns true if a client-to-server TLS frame indicates a poisoned TTL-fake ServerHello rejection.
pub fn should_failover_on_client_alert(client_tx: &[u8]) -> bool {
    vela_proto::is_tls13_post_hello_fatal_alert(client_tx)
}

/// Tracks TLS 1.2/1.3 record boundaries across the initial ~24 KiB of an inbound server stream
/// so completed HTTP/2 responses idling in keep-alive (`hdr_len == 0 && rem_body == 0`) are
/// never misclassified as mid-record TSPU 16 KiB TCP payload freezes.
#[derive(Debug, Clone, Copy, Default)]
pub struct TlsRecordFraming {
    checked_first_byte: bool,
    is_tls: bool,
    invalid: bool,
    hdr_buf: [u8; 5],
    hdr_len: usize,
    rem_body: usize,
}

impl TlsRecordFraming {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_initial_bytes(data: &[u8]) -> Self {
        let mut st = Self::default();
        st.consume(data);
        st
    }

    pub fn is_valid_tls(&self) -> bool {
        self.is_tls && !self.invalid
    }

    pub fn has_incomplete_record(&self) -> bool {
        self.is_valid_tls() && (self.hdr_len > 0 || self.rem_body > 0)
    }

    pub fn consume(&mut self, mut data: &[u8]) {
        if self.invalid || data.is_empty() {
            return;
        }
        if !self.checked_first_byte {
            self.checked_first_byte = true;
            if !(0x14..=0x18).contains(&data[0]) {
                self.invalid = true;
                return;
            }
            self.is_tls = true;
        }
        while !data.is_empty() {
            if self.rem_body > 0 {
                let take = self.rem_body.min(data.len());
                self.rem_body -= take;
                data = &data[take..];
                continue;
            }
            let need_hdr = 5 - self.hdr_len;
            let copy_len = need_hdr.min(data.len());
            self.hdr_buf[self.hdr_len..self.hdr_len + copy_len].copy_from_slice(&data[..copy_len]);
            self.hdr_len += copy_len;
            data = &data[copy_len..];
            if self.hdr_len == 5 {
                let ctype = self.hdr_buf[0];
                let vmaj = self.hdr_buf[1];
                let vmin = self.hdr_buf[2];
                let rlen = u16::from_be_bytes([self.hdr_buf[3], self.hdr_buf[4]]) as usize;
                if !(0x14..=0x18).contains(&ctype) || vmaj != 0x03 || vmin > 0x04 || rlen > 18_432 {
                    self.invalid = true;
                    self.hdr_len = 0;
                    self.rem_body = 0;
                    return;
                }
                self.hdr_len = 0;
                self.rem_body = rlen;
            }
        }
    }
}

/// Validates cascade ordering invariants learned from Russian ISP TSPUs:
/// Enforces monotonic 3-tier ordering across the entire cascade:
/// - Tier 0: clean / disorder non-fake, non-OOB groups
/// - Tier 1: TTL-fake non-OOB groups
/// - Tier 2: OOB groups (`OobAfterCleanFallback`, `DisoobLowTtl`, `OobSplitDisorder`)
/// This prevents OOB SYN-bans before clean/fake attempts and prevents fake groups from burying
/// clean/disorder backups behind TTL-fake probing.
pub fn validate_cascade_order(groups: &[DpiStrategyGenome]) -> Result<(), &'static str> {
    if groups.is_empty() {
        return Err("cascade cannot be empty");
    }
    let mut max_tier = 0u8;
    for g in groups {
        let is_oob = matches!(
            g.split_mode,
            SplitMode::OobAfterCleanFallback | SplitMode::DisoobLowTtl | SplitMode::OobSplitDisorder
        );
        let tier = if is_oob {
            2u8
        } else if g.uses_fake() {
            1u8
        } else {
            0u8
        };
        if tier < max_tier {
            return if max_tier == 2 {
                Err("OOB group cannot precede clean primary group (triggers ISP SYN-ban)")
            } else {
                Err("TTL-fake group cannot precede clean non-fake split group")
            };
        }
        max_tier = max_tier.max(tier);
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, Default)]
struct IpStrikeEntry {
    strikes: u8,
    last_strike_ms: u64,
    quarantined_until_ms: u64,
    last_proven_ok_ms: Option<u64>,
}

/// Multi-strike, burst-deduplicated SYN dead-IP tracker protecting shared Smart-DNS SNI-proxy IPs.
#[derive(Debug, Default)]
pub struct SynDeadIpTracker {
    entries: HashMap<IpAddr, IpStrikeEntry>,
}

impl SynDeadIpTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn mark_proven_ok(&mut self, ip: IpAddr, now_ms: u64) {
        let entry = self.entries.entry(ip).or_default();
        entry.strikes = 0;
        entry.quarantined_until_ms = 0;
        entry.last_proven_ok_ms = Some(now_ms);
    }

    pub fn was_recently_proven_ok(&self, ip: IpAddr, now_ms: u64) -> bool {
        self.entries.get(&ip).is_some_and(|e| {
            e.last_proven_ok_ms
                .is_some_and(|ok_ms| now_ms.saturating_sub(ok_ms) <= SYN_DEAD_PROVEN_OK_WINDOW_MS)
        })
    }

    pub fn is_quarantined(&self, ip: IpAddr, now_ms: u64) -> bool {
        self.entries
            .get(&ip)
            .is_some_and(|e| e.quarantined_until_ms > now_ms)
    }

    /// Records a primary (non-racer) TCP SYN timeout and returns `true` if the IP transitions to quarantine.
    pub fn record_syn_timeout(&mut self, ip: IpAddr, now_ms: u64, is_racer: bool) -> bool {
        if is_racer {
            return false;
        }
        let entry = self.entries.entry(ip).or_default();
        if entry.strikes > 0
            && now_ms.saturating_sub(entry.last_strike_ms) < SYN_DEAD_BURST_DEDUP_MS
        {
            return entry.quarantined_until_ms > now_ms;
        }
        entry.last_strike_ms = now_ms;
        entry.strikes = entry.strikes.saturating_add(1);

        let threshold = match entry.last_proven_ok_ms {
            Some(ok_ms) if now_ms.saturating_sub(ok_ms) <= SYN_DEAD_PROVEN_OK_WINDOW_MS => {
                SYN_DEAD_STRIKES_PROVEN_OK
            }
            _ => SYN_DEAD_STRIKES_DEFAULT,
        };

        if entry.strikes >= threshold {
            entry.quarantined_until_ms = now_ms.saturating_add(SYN_DEAD_TTL_MS);
            entry.strikes = 0;
            true
        } else {
            false
        }
    }

    /// Quarantines an IP for `TLS_BLACKHOLE_TTL_MS` (45 s) after repeated post-ClientHello ServerHello timeouts
    /// so `select_best_candidate_addr` rotates cleanly to healthier IPs.
    pub fn record_tls_blackhole(&mut self, ip: IpAddr, now_ms: u64, is_racer: bool) -> bool {
        if is_racer {
            return false;
        }
        let entry = self.entries.entry(ip).or_default();
        if entry.strikes > 0
            && now_ms.saturating_sub(entry.last_strike_ms) < SYN_DEAD_BURST_DEDUP_MS
        {
            return entry.quarantined_until_ms > now_ms;
        }
        entry.last_strike_ms = now_ms;
        entry.strikes = entry.strikes.saturating_add(1);
        let threshold = match entry.last_proven_ok_ms {
            Some(ok_ms) if now_ms.saturating_sub(ok_ms) <= SYN_DEAD_PROVEN_OK_WINDOW_MS => {
                SYN_DEAD_STRIKES_PROVEN_OK
            }
            _ => SYN_DEAD_STRIKES_DEFAULT,
        };
        if entry.strikes >= threshold {
            entry.quarantined_until_ms = now_ms.saturating_add(TLS_BLACKHOLE_TTL_MS);
            entry.strikes = 0;
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::{TcpListener as StdTcpListener, TcpStream as StdTcpStream};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::thread;

    #[test]
    fn all_builtin_presets_satisfy_russian_isp_cascade_invariants() {
        for code in 0..=3 {
            let preset = DpiProfilePreset::from_code(code);
            let groups = preset.build_cascade();
            assert!(
                validate_cascade_order(&groups).is_ok(),
                "preset {:?} violated cascade order",
                preset
            );
        }
    }

    #[test]
    fn socks5_proxy_desyncs_tls_client_hello_and_fails_over_on_zero_eof() {
        let _cache_guard = HOST_CACHE_TEST_LOCK.lock().unwrap();
        // Mock upstream TLS server: drops connection #1 with 0-byte FIN (simulating TSPU/SNI-proxy 0-EOF
        // on Group 0), then accepts connection #2 (Group 1 failover), verifies split TLS records arrive,
        // replies with valid TLS ServerHello + 32 KiB payload, and echoes cleanly!
        let upstream_listener = StdTcpListener::bind("127.0.0.1:0").unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();
        let attempt_count = Arc::new(AtomicUsize::new(0));
        let attempt_clone = Arc::clone(&attempt_count);

        let server_thread = thread::spawn(move || {
            for _ in 0..2 {
                let (mut conn, _) = upstream_listener.accept().unwrap();
                let n_attempt = attempt_clone.fetch_add(1, Ordering::SeqCst);
                // HomeIsp Group 0 (`TinyMssMultiRec`) = 532B and Group 1 (`HostFakeSplitMidSld`) = 522B
                let expected_rx = if n_attempt == 0 {
                    532
                } else if n_attempt == 1 {
                    522
                } else {
                    517
                };
                let mut total_rx = Vec::with_capacity(600);
                let mut chunk = [0u8; 256];
                while total_rx.len() < expected_rx {
                    let n = conn.read(&mut chunk).unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    total_rx.extend_from_slice(&chunk[..n]);
                }
                assert_eq!(total_rx.len(), expected_rx, "expected ClientHello len on attempt {n_attempt}");

                if n_attempt == 0 {
                    // Simulate TSPU / SNI-proxy silent 0-byte FIN before ServerHello
                    let _ = conn.shutdown(std::net::Shutdown::Write);
                    while conn.read(&mut chunk).unwrap_or(0) > 0 {}
                    continue;
                }
                // Connection #2 succeeds: send TLS ServerHello (0x16 0x03 0x03 .. 0x02) + 32 KiB stream
                let mut reply = vec![0x16, 0x03, 0x03, 0x00, 0x10, 0x02];
                reply.resize(32 * 1024, 0x5A);
                conn.write_all(&reply).unwrap();
                conn.flush().unwrap();
                let _ = conn.shutdown(std::net::Shutdown::Write);
                while conn.read(&mut chunk).unwrap_or(0) > 0 {}
                break;
            }
        });

        let controller = DpiProxyController::new();
        let proxy_port = controller
            .start("127.0.0.1", 0, DpiProfilePreset::HomeIsp, false)
            .expect("SOCKS5 proxy must start");
        assert!(proxy_port > 0);

        let mut client = StdTcpStream::connect(("127.0.0.1", proxy_port)).unwrap();
        // RFC 1928 Greeting
        client.write_all(&[0x05, 0x01, 0x00]).unwrap();
        let mut greet_resp = [0u8; 2];
        client.read_exact(&mut greet_resp).unwrap();
        assert_eq!(greet_resp, [0x05, 0x00]);

        // RFC 1928 CONNECT to numeric IPv4 upstream_addr
        let mut req = vec![0x05, 0x01, 0x00, 0x01];
        if let IpAddr::V4(ip4) = upstream_addr.ip() {
            req.extend_from_slice(&ip4.octets());
        }
        req.extend_from_slice(&upstream_addr.port().to_be_bytes());
        client.write_all(&req).unwrap();

        let mut conn_resp = [0u8; 10];
        client.read_exact(&mut conn_resp).unwrap();
        assert_eq!(&conn_resp[..2], &[0x05, 0x00]);

        // Send synthetic TLS 1.3 ClientHello for rr1.googlevideo.com and half-close client write
        let ch = vela_proto::build_fake_tls_client_hello("rr1.googlevideo.com", 517, 777);
        client.write_all(&ch).unwrap();
        client.shutdown(std::net::Shutdown::Write).unwrap();

        // Read back full 32 KiB response after automatic Group 0 -> Group 1 failover
        let mut received = Vec::new();
        client.read_to_end(&mut received).unwrap();
        assert_eq!(received.len(), 32 * 1024);
        assert_eq!(&received[..6], &[0x16, 0x03, 0x03, 0x00, 0x10, 0x02]);
        assert_eq!(attempt_count.load(Ordering::SeqCst), 2);

        let telem_json = controller.snapshot_telemetry_json();
        assert!(telem_json.contains("\"zeroEof\":1"), "telem={telem_json}");
        assert!(telem_json.contains("\"handshakeOk\":1"), "telem={telem_json}");

        controller.stop();
        assert!(!controller.is_running());
        server_thread.join().unwrap();
    }

    #[test]
    fn record_split_plus_multisplit_and_pq_tls_disorder_preserve_sni_boundaries() {
        // 1. AutoBalanced Group 0 (`FlowsealMultiRecSplit`), Group 1 (`HostFakeSplitMidSld`), Group 2 (`TinyMssMultiRec`), Group 3 (`FullFakeChameleon`)
        let ch = vela_proto::build_fake_tls_client_hello("rr2.googlevideo.com", 517, 42);
        let orig_sni = vela_proto::locate_tls_client_hello_sni(&ch).unwrap();
        let orig_midsld = orig_sni.mid_sld_offset(&ch);
        let auto_cascade = DpiProfilePreset::AutoBalanced.build_cascade();
        assert!(auto_cascade[0].can_happy_eyeballs_race());
        assert!(auto_cascade[1].can_happy_eyeballs_race());
        assert!(auto_cascade[2].uses_tiny_mss());
        assert!(auto_cascade[3].uses_fake());

        let (framed_fs, offsets_fs) = engine::plan_tls_desync_chunks(&ch, &auto_cascade[0]);
        assert!(framed_fs.len() >= ch.len() + 10);
        assert_eq!(offsets_fs[0], orig_sni.start);

        let (framed_hfs0, offsets_hfs0) = engine::plan_tls_desync_chunks(&ch, &auto_cascade[1]);
        assert_eq!(framed_hfs0.len(), ch.len() + 5);
        assert_eq!(
            offsets_hfs0,
            vec![
                1,
                orig_sni.start,
                orig_midsld,
                orig_midsld + 6,
                orig_sni.end + 5,
            ]
        );

        let (framed_tm, offsets_tm) = engine::plan_tls_desync_chunks(&ch, &auto_cascade[2]);
        assert!(framed_tm.len() >= ch.len() + 10);
        assert_eq!(offsets_tm[0], 1);

        let home_cascade = DpiProfilePreset::HomeIsp.build_cascade();
        assert_eq!(home_cascade.len(), 4);
        assert_eq!(home_cascade[0].split_mode, SplitMode::FlowsealMultiRecSplit);
        let aggr_cascade = DpiProfilePreset::Aggressive16KbBypass.build_cascade();
        let (framed_ms, offsets_ms) = engine::plan_tls_desync_chunks(&ch, &aggr_cascade[2]);
        assert_eq!(framed_ms.len(), ch.len() + 5);
        assert_eq!(offsets_ms[0], orig_sni.start);
        assert_eq!(offsets_ms[1], orig_sni.start + 1);
        assert_eq!(offsets_ms[2], orig_sni.start + 8);
        assert!(offsets_ms[3] > orig_sni.start + 8 && offsets_ms[3] <= orig_sni.end + 4);

        // 2. Large 1805B PQ-TLS ClientHello where SNI is preceded by a 1200B ML-KEM-768 key_share
        let mut pq = Vec::with_capacity(1805);
        pq.extend_from_slice(&[0x16, 0x03, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x03, 0x03]);
        pq.extend_from_slice(&[0xABu8; 32]); // Random
        pq.extend_from_slice(&[0x00, 0x00, 0x02, 0x13, 0x01, 0x01, 0x00]); // SID=0, 1 cipher, null comp
        let ext_len_pos = pq.len();
        pq.extend_from_slice(&[0x00, 0x00]); // Extensions length placeholder
        pq.extend_from_slice(&[0x00, 0x33, 0x04, 0xB0]); // key_share (0x0033), len = 1200 bytes
        pq.extend_from_slice(&vec![0x55u8; 1200]);
        let host = b"www.youtube.com";
        let sni_ext_len = (5 + host.len()) as u16;
        let sni_list_len = (3 + host.len()) as u16;
        pq.extend_from_slice(&0x0000u16.to_be_bytes());
        pq.extend_from_slice(&sni_ext_len.to_be_bytes());
        pq.extend_from_slice(&sni_list_len.to_be_bytes());
        pq.push(0x00);
        pq.extend_from_slice(&(host.len() as u16).to_be_bytes());
        pq.extend_from_slice(host);
        while pq.len() < 1805 {
            pq.push(0x00);
        }
        let exts_total = (pq.len() - ext_len_pos - 2) as u16;
        pq[ext_len_pos..ext_len_pos + 2].copy_from_slice(&exts_total.to_be_bytes());
        let hs_len = pq.len() - 9;
        pq[6] = ((hs_len >> 16) & 0xFF) as u8;
        pq[7] = ((hs_len >> 8) & 0xFF) as u8;
        pq[8] = (hs_len & 0xFF) as u8;
        let rec_len = (pq.len() - 5) as u16;
        pq[3..5].copy_from_slice(&rec_len.to_be_bytes());

        let pq_sni = vela_proto::locate_tls_client_hello_sni(&pq).unwrap();
        let pq_midsld = pq_sni.mid_sld_offset(&pq);
        assert!(pq_sni.start > 1200);

        // Standalone PureDisorderS3 (Happy-Eyeballs safe, no tlsrec, #14-style SNI multi-split)
        let pure_dis = DpiStrategyGenome {
            label: "test_pure_dis".into(),
            split_mode: SplitMode::PureDisorderS3,
            tls_record_split: false,
            fake_ttl: FakeTtlMode::None,
            anti_throttle_16kb_window: false,
            drop_sack_cbpf: false,
            quic_v2_upgrade: true,
            custom_plan: None,
        };
        assert!(pure_dis.can_happy_eyeballs_race());
        let (framed_pd, offsets_pd) = engine::plan_tls_desync_chunks(&pq, &pure_dis);
        assert_eq!(framed_pd.len(), pq.len());
        assert_eq!(offsets_pd.first(), Some(&1));
        assert!(offsets_pd.contains(&(pq_sni.start + 1)));
        assert!(offsets_pd.contains(&(pq_sni.start + 3)));
        assert!(offsets_pd.contains(&pq_midsld));

        // AutoBalanced Group 1 is HostFakeSplitMidSld (`sni_double_disorder_clean`)
        let (framed_hfs, offsets_hfs) = engine::plan_tls_desync_chunks(&pq, &auto_cascade[1]);
        assert_eq!(framed_hfs.len(), pq.len() + 5);
        assert_eq!(
            offsets_hfs,
            vec![1, pq_sni.start, pq_midsld, pq_midsld + 6, pq_sni.end + 5]
        );

        // Standalone OobSplitDisorder & HostFakeSniVmsplice & FullFakeChameleon (`-f-1` trailing clean byte) planning
        let oob_split = DpiStrategyGenome {
            label: "test_oob_split".into(),
            split_mode: SplitMode::OobSplitDisorder,
            tls_record_split: true,
            fake_ttl: FakeTtlMode::None,
            anti_throttle_16kb_window: false,
            drop_sack_cbpf: false,
            quic_v2_upgrade: true,
            custom_plan: None,
        };
        assert!(!oob_split.can_happy_eyeballs_race());
        let (framed_osd, offsets_osd) = engine::plan_tls_desync_chunks(&pq, &oob_split);
        assert_eq!(framed_osd.len(), pq.len() + 5);
        assert_eq!(offsets_osd[0], 1);
        assert_eq!(offsets_osd[1], pq_sni.start + 1);
        assert_eq!(offsets_osd[2], pq_sni.start + 8);

        // HostFakeSniVmsplice & FullFakeChameleon (`-f-1` trailing clean byte) planning
        let hfs_vm = DpiStrategyGenome {
            label: "test_hfs_vm".into(),
            split_mode: SplitMode::HostFakeSniVmsplice,
            tls_record_split: false,
            fake_ttl: FakeTtlMode::FixedTtl(4),
            anti_throttle_16kb_window: false,
            drop_sack_cbpf: false,
            quic_v2_upgrade: true,
            custom_plan: None,
        };
        assert!(hfs_vm.uses_fake());
        let (framed_vm, offsets_vm) = engine::plan_tls_desync_chunks(&pq, &hfs_vm);
        assert_eq!(framed_vm.len(), pq.len());
        assert_eq!(offsets_vm, vec![pq_sni.start, pq_sni.end]);

        let cham = DpiStrategyGenome {
            label: "test_cham".into(),
            split_mode: SplitMode::FullFakeChameleon,
            tls_record_split: true,
            fake_ttl: FakeTtlMode::FixedTtl(4),
            anti_throttle_16kb_window: false,
            drop_sack_cbpf: false,
            quic_v2_upgrade: true,
            custom_plan: None,
        };
        assert!(cham.uses_fake());
        let (framed_cham, offsets_cham) = engine::plan_tls_desync_chunks(&pq, &cham);
        assert_eq!(framed_cham.len(), pq.len() + 5);
        assert_eq!(offsets_cham, vec![pq.len() + 5 - 1]);

        let mut ccs_ch2 = vec![0x14, 0x03, 0x03, 0x00, 0x01, 0x01];
        ccs_ch2.extend_from_slice(&ch);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let mut out_bare = Vec::new();
            assert!(write_with_hrr_client_hello_desync(&mut out_bare, &ch).await.unwrap());
            assert_eq!(out_bare.len(), ch.len() + 15);
            assert_eq!(out_bare[0], 0x16);

            let mut out_ccs = Vec::new();
            assert!(write_with_hrr_client_hello_desync(&mut out_ccs, &ccs_ch2).await.unwrap());
            assert_eq!(out_ccs.len(), ccs_ch2.len() + 15);
            assert_eq!(&out_ccs[..6], &[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
            assert_eq!(out_ccs[6], 0x16);
        });
        let hf_mid = DpiStrategyGenome {
            label: "test_hf_mid".into(),
            split_mode: SplitMode::HostFakeSplitMidSld,
            tls_record_split: true,
            fake_ttl: FakeTtlMode::None,
            anti_throttle_16kb_window: true,
            drop_sack_cbpf: false,
            quic_v2_upgrade: true,
            custom_plan: None,
        };
        let (framed_hf, offsets_hf) = engine::plan_tls_desync_chunks(&pq, &hf_mid);
        assert_eq!(framed_hf.len(), pq.len() + 5);
        assert_eq!(
            offsets_hf,
            vec![1, pq_sni.start, pq_midsld, pq_midsld + 6, pq_sni.end + 5]
        );

        // TLS blackhole quarantine triggers on 2 non-racer strikes
        let mut tracker = SynDeadIpTracker::new();
        let bad_ip: IpAddr = "142.251.156.4".parse().unwrap();
        assert!(!tracker.record_tls_blackhole(bad_ip, 1_000, false));
        assert!(tracker.record_tls_blackhole(bad_ip, 5_000, false));
        assert!(tracker.is_quarantined(bad_ip, 10_000));
        assert!(!tracker.is_quarantined(bad_ip, 55_000));
    }

    pub(crate) static HOST_CACHE_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn host_strategy_cache_supports_parent_domain_fallback_and_selective_invalidation() {
        let _guard = HOST_CACHE_TEST_LOCK.lock().unwrap();
        set_host_strategy_cache_enabled(true);
        engine::clear_host_cache_only_for_test();
        assert_eq!(
            engine::parent_domain_key("rr3---sn-n8v7zn7s.googlevideo.com").as_deref(),
            Some("*.googlevideo.com")
        );
        assert_eq!(engine::parent_domain_key("youtube.com"), None);
        assert_eq!(engine::parent_domain_key("a.co.uk"), None);
        assert_eq!(
            engine::parent_domain_key("sub.a.co.uk").as_deref(),
            Some("*.a.co.uk")
        );
        assert_eq!(engine::parent_domain_key("142.251.151.4"), None);

        engine::record_host_strategy("rr1---sn-abc.googlevideo.com", 2);
        assert_eq!(engine::lookup_host_strategy("rr9---sn-xyz.googlevideo.com"), Some(2));
        assert_eq!(engine::lookup_host_strategy("example.co.uk"), None);

        // Mismatched group index must NOT evict the parent entry; matching index clears both
        engine::invalidate_host_strategy("rr9---sn-xyz.googlevideo.com", 0);
        assert_eq!(engine::lookup_host_strategy("rr9---sn-xyz.googlevideo.com"), Some(2));
        engine::invalidate_host_strategy("rr9---sn-xyz.googlevideo.com", 2);
        assert_eq!(engine::lookup_host_strategy("rr9---sn-xyz.googlevideo.com"), None);
    }

    #[test]
    fn pq_tls_early_and_very_late_sni_plan_trailing_chunks_and_host_cache_toggles() {
        let _guard = HOST_CACHE_TEST_LOCK.lock().unwrap();
        set_host_strategy_cache_enabled(true);
        let mut early_pq = vela_proto::build_fake_tls_client_hello("rr5---sn-abc.googlevideo.com", 517, 99);
        // Append 1250-byte ML-KEM key_share extension after early SNI -> ~1767 B PQ-TLS ClientHello
        early_pq.extend_from_slice(&[0x00, 0x33, 0x04, 0xE2]);
        early_pq.extend_from_slice(&vec![0x44u8; 1250]);
        let exts_total = (early_pq.len() - 54) as u16;
        early_pq[52..54].copy_from_slice(&exts_total.to_be_bytes());
        let hs_len = early_pq.len() - 9;
        early_pq[6] = ((hs_len >> 16) & 0xFF) as u8;
        early_pq[7] = ((hs_len >> 8) & 0xFF) as u8;
        early_pq[8] = (hs_len & 0xFF) as u8;
        let rec_len = (early_pq.len() - 5) as u16;
        early_pq[3..5].copy_from_slice(&rec_len.to_be_bytes());

        let early_sni = vela_proto::locate_tls_client_hello_sni(&early_pq).unwrap();
        assert!(early_sni.start < 300);
        let genome = DpiProfilePreset::AutoBalanced.build_cascade()[1].clone();
        let (framed_early, offs_early) = engine::plan_tls_desync_chunks(&early_pq, &genome);
        assert!(framed_early.len() > 1700);
        assert!(offs_early.len() >= 6, "expected extra +320 tail split for early-SNI PQ-TLS, got {offs_early:?}");

        // Disable & re-enable host strategy cache cleanly
        set_host_strategy_cache_enabled(false);
        engine::record_host_strategy("disabled-cache.googlevideo.com", 1);
        assert_eq!(engine::lookup_host_strategy("disabled-cache.googlevideo.com"), None);
        set_host_strategy_cache_enabled(true);

        // Verify TinyMssMultiRec & FlowsealMultiRecSplit segment 1805 B PQ-TLS cleanly in userspace
        // and with_16kb_anti_shaping keeps drop_sack_cbpf=false on TinyMssMultiRec & HostFakeSplitMidSld
        let auto_cascade = DpiProfilePreset::AutoBalanced.build_cascade();
        let home_cascade = DpiProfilePreset::HomeIsp.build_cascade();
        let (framed_pq_tm, offs_pq_tm) = engine::plan_tls_desync_chunks(&early_pq, &auto_cascade[2]);
        let mut prev_tm = 0usize;
        for off in &offs_pq_tm {
            assert!(
                off - prev_tm <= 200,
                "TinyMssMultiRec PQ-TLS segment {}..{} exceeds 200 B",
                prev_tm,
                off
            );
            prev_tm = *off;
        }
        assert!(framed_pq_tm.len() - prev_tm <= 200);
        assert!(!auto_cascade[2].with_16kb_anti_shaping().drop_sack_cbpf);
        assert!(!home_cascade[1].with_16kb_anti_shaping().drop_sack_cbpf);

        let (framed_pq_fs, offs_pq_fs) = engine::plan_tls_desync_chunks(&early_pq, &auto_cascade[0]);
        let mut prev_fs = 0usize;
        for off in &offs_pq_fs {
            assert!(
                off - prev_fs <= 240,
                "FlowsealMultiRecSplit PQ-TLS segment {}..{} exceeds 240 B",
                prev_fs,
                off
            );
            prev_fs = *off;
        }
        assert!(framed_pq_fs.len() - prev_fs <= 240);
    }

    #[test]
    fn tls_record_framing_distinguishes_complete_keepalive_from_mid_record_16kb_cut_and_refused_skips_cascade() {
        // 1. Complete 15.8 KiB TLS 1.3 response (4 records ending cleanly on record boundary)
        let mut complete_stream = Vec::new();
        for body_len in [122usize, 4096, 4096, 7500] {
            complete_stream.extend_from_slice(&[0x17, 0x03, 0x03]);
            complete_stream.extend_from_slice(&(body_len as u16).to_be_bytes());
            complete_stream.resize(complete_stream.len() + body_len, 0xAA);
        }
        let mut framing = TlsRecordFraming::from_initial_bytes(&complete_stream[..200]);
        framing.consume(&complete_stream[200..]);
        assert!(framing.is_valid_tls());
        assert!(
            !framing.has_incomplete_record(),
            "complete HTTP/2 response idling at TLS boundary must not flag incomplete record"
        );

        // 2. TSPU 16,384 B raw TCP payload cap cutting 4 x (5 + 4112) = 16,468 B mid-record
        let mut capped_stream = Vec::new();
        for _ in 0..4 {
            capped_stream.extend_from_slice(&[0x17, 0x03, 0x03]);
            capped_stream.extend_from_slice(&4112u16.to_be_bytes());
            capped_stream.resize(capped_stream.len() + 4112, 0xBB);
        }
        capped_stream.truncate(16_384);
        let mut cut_framing = TlsRecordFraming::from_initial_bytes(&capped_stream[..512]);
        cut_framing.consume(&capped_stream[512..]);
        assert!(cut_framing.is_valid_tls());
        assert!(
            cut_framing.has_incomplete_record(),
            "16,384 B raw TCP cut across TLS records must flag incomplete record"
        );

        // 3. TCP connect-level failure on closed port aborts cascade immediately without evicting HostStrategyCache
        let _guard = HOST_CACHE_TEST_LOCK.lock().unwrap();
        set_host_strategy_cache_enabled(true);
        engine::clear_host_cache_only_for_test();
        engine::record_host_strategy("refused-test.velamirel-unit.example", 2);

        let closed_listener = StdTcpListener::bind("127.0.0.1:0").unwrap();
        let closed_addr = closed_listener.local_addr().unwrap();
        drop(closed_listener);

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let mut cfg = DpiRuntimeConfig::new(DpiProfilePreset::AutoBalanced, false);
        cfg.connect_timeout = std::time::Duration::from_millis(120);
        let telem = DpiTelemetry::default();
        let tracker = Arc::new(parking_lot::Mutex::new(SynDeadIpTracker::new()));
        let ch = vela_proto::build_fake_tls_client_hello("refused-test.velamirel-unit.example", 517, 11);
        let t0 = std::time::Instant::now();
        let res = rt.block_on(establish_desynced_upstream(
            &[closed_addr],
            &ch,
            &cfg,
            &telem,
            &tracker,
        ));
        assert!(res.is_err());
        assert!(
            t0.elapsed() < std::time::Duration::from_millis(350),
            "TCP connect failure must abort remaining 3 groups instead of repeating 4x timeouts"
        );
        assert_eq!(
            engine::lookup_host_strategy("refused-test.velamirel-unit.example"),
            Some(2),
            "TCP connect-level failure must preserve cached SNI strategy"
        );
    }

    #[test]
    fn validate_cascade_order_enforces_monotonic_three_tier_ordering() {
        let mk = |label: &str, split_mode: SplitMode, fake_ttl: FakeTtlMode| DpiStrategyGenome {
            label: label.to_owned(),
            split_mode,
            tls_record_split: true,
            fake_ttl,
            anti_throttle_16kb_window: false,
            drop_sack_cbpf: false,
            quic_v2_upgrade: true,
            custom_plan: None,
        };
        let auto_ttl = FakeTtlMode::AutoTtl {
            delta: 2,
            min_ttl: 3,
            max_ttl: 5,
        };

        // Clean -> Fake -> Clean must be rejected
        let mixed = vec![
            mk("flow", SplitMode::FlowsealMultiRecSplit, FakeTtlMode::None),
            mk("cham", SplitMode::FullFakeChameleon, auto_ttl),
            mk("dis", SplitMode::HostFakeSplitMidSld, FakeTtlMode::None),
        ];
        assert!(validate_cascade_order(&mixed).is_err());

        // Clean -> OOB -> Fake must be rejected
        let oob_mid = vec![
            mk("flow", SplitMode::FlowsealMultiRecSplit, FakeTtlMode::None),
            mk("oob", SplitMode::DisoobLowTtl, FakeTtlMode::FixedTtl(1)),
            mk("cham", SplitMode::FullFakeChameleon, auto_ttl),
        ];
        assert!(validate_cascade_order(&oob_mid).is_err());

        // Monotonic Clean -> Disorder -> Fake -> OOB passes
        let valid_full = vec![
            mk("flow", SplitMode::FlowsealMultiRecSplit, FakeTtlMode::None),
            mk("dis", SplitMode::HostFakeSplitMidSld, FakeTtlMode::None),
            mk("cham", SplitMode::FullFakeChameleon, auto_ttl),
            mk("oob", SplitMode::DisoobLowTtl, FakeTtlMode::FixedTtl(1)),
        ];
        assert!(validate_cascade_order(&valid_full).is_ok());

        // Fake-only -> Fake -> OOB passes
        let valid_fake_only = vec![
            mk("cham", SplitMode::FullFakeChameleon, auto_ttl),
            mk("hfs", SplitMode::HostFakeSniVmsplice, auto_ttl),
            mk("oob", SplitMode::DisoobLowTtl, FakeTtlMode::FixedTtl(1)),
        ];
        assert!(validate_cascade_order(&valid_fake_only).is_ok());
    }
}
