//! Persistent `(network_key, isp_asn)` -> `DpiStrategyGenome` Triplet Memory Store.
//!
//! Uses a compact UTF-8 TSV format with atomic temp-file writes to keep APK size minimal
//! while surviving app restarts and cellular/Wi-Fi handovers.

use crate::connection_quality::ConnectionQuality;
use crate::quality_scope::{Scope, legacy_compatible, scope};
use std::cmp::Reverse;
use std::collections::HashMap;
use std::fs;
use std::io;
use std::net::Ipv4Addr;
use std::path::Path;

use vela_dpi::{DpiProfilePreset, DpiStrategyGenome, FakeTtlMode, SplitMode};

const STORE_HEADER_V1: &str = "VELA_TRIPLET_V1";
const MAX_RECORDS_PER_KEY: usize = 3;
const MAX_NETWORKS: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StrategyTripletRecord {
    pub network_key: String,
    pub isp_asn: String,
    pub preset: DpiProfilePreset,
    pub genome: DpiStrategyGenome,
    /// None denotes a legacy row whose backup order was never recorded.
    pub backups: Option<Vec<DpiStrategyGenome>>,
    pub score_bps: u64,
    pub handshake_ms: u32,
    pub updated_epoch_ms: u64,
    pub quality: ConnectionQuality,
    pub consecutive_failures: u8,
    pub verified_yt_proxy_v4: Option<Ipv4Addr>,
    pub synthesized_dsl: String,
    pub tspu_signature: String,
}

impl StrategyTripletRecord {
    // A verified rescan wins over an older speed peak. Keep the actual measurement
    // intact for diagnostics and use it to break ties within one screening.
    fn priority(&self) -> (Reverse<u8>, u64, u64, Reverse<u32>, &str, &str) {
        (
            Reverse(self.consecutive_failures),
            self.updated_epoch_ms,
            self.score_bps,
            Reverse(self.handshake_ms),
            &self.network_key,
            &self.genome.label,
        )
    }

    fn same_route(&self, other: &Self) -> bool {
        self.preset == other.preset
            && self.genome == other.genome
            && self.backups == other.backups
            && self.verified_yt_proxy_v4 == other.verified_yt_proxy_v4
    }

    fn for_recheck(&self) -> Self {
        let mut candidate = self.clone();
        if candidate.verified_yt_proxy_v4.take().is_some() {
            candidate.tspu_signature.clear();
            candidate.quality = Default::default();
        }
        candidate
    }

    pub(crate) fn restored_cascade(&self) -> Vec<DpiStrategyGenome> {
        if let Some(backups) = &self.backups {
            let groups: Vec<_> = std::iter::once(&self.genome).chain(backups).cloned().collect();
            if vela_dpi::validate_cascade_order(&groups).is_ok() {
                return groups;
            }
        }
        crate::probe::build_full_winning_cascade(self.preset, vec![self.genome.clone()])
    }
}

/// Computes deterministic strategy score weighted by sustained throughput over handshake latency.
pub fn compute_strategy_score(rx_bytes: usize, total_ms: u64, handshake_ms: u32) -> u64 {
    let elapsed = total_ms.max(1);
    let bps = (rx_bytes as u64).saturating_mul(8_000) / elapsed;
    let latency_penalty = u64::from(handshake_ms).saturating_mul(40);
    bps.saturating_sub(latency_penalty).max(1)
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct TripletStore {
    records: HashMap<(String, String), Vec<StrategyTripletRecord>>,
}

impl TripletStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn entry_count(&self) -> usize {
        self.records.values().map(Vec::len).sum()
    }

    /// Looks up the highest-priority healthy triplet for exact `(network_key, isp_asn)`.
    /// Anonymous keys cannot identify a physical network, even on an exact match.
    pub(crate) fn lookup_exact(
        &self,
        network_key: &str,
        isp_asn: &str,
    ) -> Option<&StrategyTripletRecord> {
        let key = (sanitize_key(network_key, "default"), sanitize_key(isp_asn, "unknown"));
        if anonymous_key(&key.0) || scope(&key.0, &key.1) == Scope::Invalid {
            return None;
        }
        self.records.get(&key).and_then(|list| best_healthy(list))
    }

    pub fn lookup(&self, network_key: &str, isp_asn: &str) -> Option<StrategyTripletRecord> {
        if anonymous_key(&sanitize_key(network_key, "default")) {
            return None;
        }
        if let Some(best) = self.lookup_exact(network_key, isp_asn) {
            return Some(best.clone());
        }
        let norm_asn = sanitize_key(isp_asn, "unknown");

        // Only a known carrier/ASN can suggest a candidate for another link.
        let owner = scope(network_key, &norm_asn);
        if owner == Scope::Provider {
            // An exhausted local list must trigger a fresh check. Never revive
            // an older copy of the failed configuration on another handle.
            if self.records.contains_key(&(network_key.to_owned(), norm_asn.clone())) {
                return None;
            }
            return self.provider_hint(&norm_asn);
        }
        if ["AS", "mccmnc_"].iter().any(|prefix| {
            norm_asn.strip_prefix(prefix).is_some_and(|id| {
                !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit())
            })
        }) {
            let mut best_asn: Option<&StrategyTripletRecord> = None;
            for ((source, asn), list) in &self.records {
                if asn == &norm_asn
                    && legacy_compatible(network_key, source)
                    && let Some(cand) = best_healthy(list)
                    && best_asn.is_none_or(|cur| cand.priority() > cur.priority())
                {
                    best_asn = Some(cand);
                }
            }
            if let Some(found) = best_asn {
                return Some(found.for_recheck());
            }
        }

        None
    }

    fn provider_hint(&self, tag: &str) -> Option<StrategyTripletRecord> {
        // Only recent winners on comparable links can compete. A confirmed
        // failure on the newest copy supersedes an older successful sample.
        const COMPARABLE_MS: u64 = 6 * 60 * 60 * 1000;
        let mut latest: Vec<&StrategyTripletRecord> = Vec::new();
        for r in self.records.iter().filter(|((_, t), _)| t == tag).flat_map(|(_, rows)| rows) {
            if let Some(old) = latest.iter_mut().find(|old|
                old.same_route(r)
            ) {
                if (r.updated_epoch_ms, r.consecutive_failures, &r.network_key) >
                    (old.updated_epoch_ms, old.consecutive_failures, &old.network_key) {
                    *old = r;
                }
            } else {
                latest.push(r);
            }
        }
        let newest = latest.iter().map(|r| r.updated_epoch_ms).max()?;
        let winner = latest.into_iter()
            .filter(|r| r.consecutive_failures == 0 && r.quality.last_success()
                && newest - r.updated_epoch_ms <= COMPARABLE_MS)
            .max_by_key(|r| {
                // A single outstanding measurement carries half weight.
                let rating = r.quality.rating().unwrap_or(0);
                let reliable = r.quality.count().saturating_sub(r.quality.failures()) >= 2;
                (if reliable { rating } else { rating / 2 }, r.priority())
            })?;
        Some(winner.for_recheck())
    }

    pub(crate) fn retain_current(&mut self, now: u64, link: &str, tag: &str) -> bool {
        let mut removed_persistent = false;
        const WEEK_MS: u64 = 7 * 24 * 60 * 60 * 1000;
        self.records.retain(|(network, provider), list| {
            match scope(network, provider) {
                Scope::Legacy => return true,
                Scope::Connection if network != link || provider != tag => return false,
                Scope::Invalid => return false,
                _ => {}
            }
            let before = list.len();
            list.retain(|r| now.checked_sub(r.updated_epoch_ms).is_some_and(|age| age < WEEK_MS));
            removed_persistent |= before != list.len() && scope(network, provider) == Scope::Provider;
            !list.is_empty()
        });
        removed_persistent
    }

    // Only the aggregate belongs to a provider. Exact-link timestamps, addresses,
    // rejection streaks, and eligibility for immediate use remain local.
    fn share_quality(&mut self, rec: &StrategyTripletRecord, quality: ConnectionQuality) {
        let provider = scope(&rec.network_key, &rec.isp_asn) == Scope::Provider;
        for row in self.records.iter_mut()
            .filter(|((link, tag), _)| *tag == rec.isp_asn && (provider || *link == rec.network_key))
            .flat_map(|(_, rows)| rows).filter(|r| r.same_route(rec))
        {
            row.quality = quality;
        }
    }

    pub fn record_success(&mut self, mut rec: StrategyTripletRecord) {
        rec.network_key = sanitize_key(&rec.network_key, "default");
        rec.isp_asn = sanitize_key(&rec.isp_asn, "unknown");
        if anonymous_key(&rec.network_key) || scope(&rec.network_key, &rec.isp_asn) == Scope::Invalid {
            return;
        }
        if matches!(scope(&rec.network_key, &rec.isp_asn), Scope::Provider | Scope::Connection) {
            if rec.score_bps == 0 || rec.updated_epoch_ms == 0 {
                return;
            }
            let previous = self.records.iter()
                .filter(|((network, tag), _)| *tag == rec.isp_asn
                    && (*network == rec.network_key || scope(network, tag) == Scope::Provider))
                .flat_map(|(_, rows)| rows)
                .filter(|r| r.same_route(&rec))
                .max_by_key(|r| (r.updated_epoch_ms, r.consecutive_failures));
            if previous.is_some_and(|r| r.updated_epoch_ms > rec.updated_epoch_ms) {
                return;
            }
            rec.quality = previous.map(|r| r.quality).unwrap_or_default();
            rec.quality.success(rec.score_bps, rec.handshake_ms);
            self.share_quality(&rec, rec.quality);
        }
        rec.consecutive_failures = 0;

        let list = self
            .records
            .entry((rec.network_key.clone(), rec.isp_asn.clone()))
            .or_default();
        if let Some(existing) = list.iter_mut().find(|r| r.genome.label == rec.genome.label) {
            *existing = rec;
        } else {
            list.push(rec);
        }
        retain_best(list);
        self.limit_networks();
    }

    // Handles change on reconnect and reboot. Bound both the on-disk history
    // and the snapshot copied into each screening task.
    fn limit_networks(&mut self) {
        if self.records.len() <= MAX_NETWORKS {
            return;
        }
        let mut ages: Vec<_> = self.records.iter().map(|(key, rows)| {
            (rows.iter().map(|r| r.updated_epoch_ms).max().unwrap_or(0), key.clone())
        }).collect();
        ages.sort_unstable();
        for (_, key) in ages.into_iter().take(self.records.len() - MAX_NETWORKS) {
            self.records.remove(&key);
        }
    }

    pub fn record_failure(&mut self, network_key: &str, isp_asn: &str, genome_label: &str) {
        let key = (
            sanitize_key(network_key, "default"),
            sanitize_key(isp_asn, "unknown"),
        );
        let failed = self.records.get(&key)
            .and_then(|rows| rows.iter().find(|r| r.genome.label == genome_label))
            .filter(|r| r.quality.count() > 0).cloned();
        if let Some(row) = failed {
            let mut quality = row.quality;
            quality.failure();
            self.share_quality(&row, quality);
        }
        if let Some(list) = self.records.get_mut(&key) {
            for item in list.iter_mut() {
                if item.genome.label == genome_label {
                    item.consecutive_failures = item.consecutive_failures.saturating_add(1);
                }
            }
            list.retain(|item| item.consecutive_failures < 3);
            retain_best(list);
            if list.is_empty() {
                self.records.remove(&key);
            }
        }
    }

    pub fn serialize(&self) -> String {
        let mut lines = Vec::with_capacity(self.entry_count() + 1);
        lines.push(STORE_HEADER_V1.to_owned());
        for list in self.records.values() {
            for r in list {
                if matches!(scope(&r.network_key, &r.isp_asn), Scope::Connection | Scope::Invalid) {
                    continue;
                }
                let primary = genome_fields(&r.genome);
                let yt_proxy_str = r
                    .verified_yt_proxy_v4
                    .map_or_else(|| "-".to_owned(), |ip| ip.to_string());
                let dsl_str = if r.synthesized_dsl.trim().is_empty() {
                    "-".to_owned()
                } else {
                    escape_tsv(r.synthesized_dsl.trim())
                };
                let sig_str = if r.tspu_signature.trim().is_empty() {
                    "-".to_owned()
                } else {
                    escape_tsv(r.tspu_signature.trim())
                };
                let mut row = format!(
                    "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
                    escape_tsv(&r.network_key),
                    escape_tsv(&r.isp_asn),
                    r.preset as i32,
                    primary,
                    r.score_bps,
                    r.handshake_ms,
                    r.updated_epoch_ms,
                    r.consecutive_failures,
                    yt_proxy_str,
                    dsl_str,
                    sig_str,
                );
                if let Some(backups) = &r.backups {
                    row.push_str(&format!("\t{}", backups.len()));
                    for g in backups {
                        row.push('\t');
                        row.push_str(&genome_fields(g));
                    }
                }
                lines.push(row);
                // Old readers ignore rows shorter than 14 fields. Never extend the
                // profile row: its optional backup groups have a strict length.
                if r.quality.count() > 0 {
                    lines.push(r.quality.encode());
                }
            }
        }
        lines.join("\n")
    }

    pub fn deserialize(raw: &str) -> Self {
        let mut store = Self::new();
        let mut lines = raw.lines().peekable();
        if lines.next().map(str::trim) != Some(STORE_HEADER_V1) {
            return store;
        }
        while let Some(line) = lines.next() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some(mut rec) = parse_line(trimmed) && !anonymous_key(&rec.network_key)
                && !matches!(scope(&rec.network_key, &rec.isp_asn), Scope::Connection | Scope::Invalid)
            {
                if scope(&rec.network_key, &rec.isp_asn) == Scope::Provider
                    && let Some(q) = lines.peek().and_then(|line| ConnectionQuality::decode(line))
                {
                    rec.quality = q;
                    lines.next();
                }
                let list = store
                    .records
                    .entry((rec.network_key.clone(), rec.isp_asn.clone()))
                    .or_default();
                if let Some(existing) = list.iter_mut().find(|r| r.genome.label == rec.genome.label)
                {
                    if rec.priority() >= existing.priority() {
                        *existing = rec;
                    }
                } else {
                    list.push(rec);
                }
                retain_best(list);
            }
        }
        store.limit_networks();
        store
    }

    pub fn load_from_path(path: &Path) -> io::Result<Self> {
        match fs::read_to_string(path) {
            Ok(raw) => Ok(Self::deserialize(&raw)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Self::new()),
            Err(e) => Err(e),
        }
    }

    pub fn save_to_path(&self, path: &Path) -> io::Result<()> {
        use std::sync::atomic::{AtomicU64, Ordering};
        static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("triplets.tsv");
        let tmp_path = path.with_file_name(format!("{file_name}.{}.{}.tmp", std::process::id(), seq));
        fs::write(&tmp_path, self.serialize())?;
        if let Err(err) = fs::rename(&tmp_path, path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }
        Ok(())
    }
}

fn retain_best(list: &mut Vec<StrategyTripletRecord>) {
    list.sort_by(|a, b| b.priority().cmp(&a.priority()));
    list.truncate(MAX_RECORDS_PER_KEY);
}

fn best_healthy(list: &[StrategyTripletRecord]) -> Option<&StrategyTripletRecord> {
    list.first().filter(|r| r.consecutive_failures < 2)
}

fn sanitize_key(raw: &str, fallback: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        fallback.to_owned()
    } else {
        trimmed.replace(['\t', '\n', '\r'], "_")
    }
}

fn escape_tsv(s: &str) -> String {
    s.replace(['\t', '\n', '\r'], "_")
}

fn encode_split_mode(mode: SplitMode) -> u8 {
    match mode {
        SplitMode::MultiSplitSni => 0,
        SplitMode::HostFakeSplitMidSld => 1,
        SplitMode::DisorderByte3 => 2,
        SplitMode::OobAfterCleanFallback => 3,
        SplitMode::HostFakeSniVmsplice => 4,
        SplitMode::FullFakeChameleon => 5,
        SplitMode::DisoobLowTtl => 6,
        SplitMode::MultiDisorderLowTtl => 7,
        SplitMode::PureDisorderS3 => 8,
        SplitMode::OobSplitDisorder => 9,
        SplitMode::FakeOffset1Chameleon => 10,
        SplitMode::TinyMssMultiRec => 11,
        SplitMode::FlowsealMultiRecSplit => 12,
    }
}

fn decode_split_mode(code: u8) -> Option<SplitMode> {
    match code {
        0 => Some(SplitMode::MultiSplitSni),
        1 => Some(SplitMode::HostFakeSplitMidSld),
        2 => Some(SplitMode::DisorderByte3),
        3 => Some(SplitMode::OobAfterCleanFallback),
        4 => Some(SplitMode::HostFakeSniVmsplice),
        5 => Some(SplitMode::FullFakeChameleon),
        6 => Some(SplitMode::DisoobLowTtl),
        7 => Some(SplitMode::MultiDisorderLowTtl),
        8 => Some(SplitMode::PureDisorderS3),
        9 => Some(SplitMode::OobSplitDisorder),
        10 => Some(SplitMode::FakeOffset1Chameleon),
        11 => Some(SplitMode::TinyMssMultiRec),
        12 => Some(SplitMode::FlowsealMultiRecSplit),
        _ => None,
    }
}

fn anonymous_key(key: &str) -> bool {
    matches!(key, "default" | "wifi_0" | "cell_0" | "standalone_wifi" | "standalone_cell")
}

// Preserve the first 17 TSV fields. New rows append a count and seven fields per backup.
fn genome_fields(g: &DpiStrategyGenome) -> String {
    let (ttl_kind, d, min_t, max_t) = match g.fake_ttl {
        FakeTtlMode::None => (0u8, 0u8, 0u8, 0u8),
        FakeTtlMode::AutoTtl {
            delta,
            min_ttl,
            max_ttl,
        } => (1u8, delta, min_ttl, max_ttl),
        FakeTtlMode::FixedTtl(t) => (2u8, t, 0u8, 0u8),
    };
    format!("{}\t{}\t{}\t{ttl_kind},{d},{min_t},{max_t}\t{}\t{}\t{}",
        escape_tsv(&g.label), encode_split_mode(g.split_mode), u8::from(g.tls_record_split),
        u8::from(g.anti_throttle_16kb_window), u8::from(g.drop_sack_cbpf), u8::from(g.quic_v2_upgrade))
}

fn read_genome(cols: &[&str]) -> Option<DpiStrategyGenome> {
    if cols.len() != 7 || cols[0].is_empty()
        || [2, 4, 5, 6].iter().any(|&i| !matches!(cols[i], "0" | "1"))
    {
        return None;
    }
    let ttl_parts: Vec<&str> = cols[3].split(',').collect();
    if ttl_parts.len() != 4 {
        return None;
    }
    let ttl_kind = ttl_parts[0].parse::<u8>().ok()?;
    let d = ttl_parts[1].parse::<u8>().ok()?;
    let min_t = ttl_parts[2].parse::<u8>().ok()?;
    let max_t = ttl_parts[3].parse::<u8>().ok()?;
    let fake_ttl = match ttl_kind {
        0 => FakeTtlMode::None,
        1 => FakeTtlMode::AutoTtl {
            delta: d,
            min_ttl: min_t,
            max_ttl: max_t,
        },
        2 => FakeTtlMode::FixedTtl(d),
        _ => return None,
    };

    Some(DpiStrategyGenome {
        label: cols[0].to_owned(),
        split_mode: decode_split_mode(cols[1].parse::<u8>().ok()?)?,
        tls_record_split: cols[2] == "1",
        fake_ttl,
        anti_throttle_16kb_window: cols[4] == "1",
        drop_sack_cbpf: cols[5] == "1",
        quic_v2_upgrade: cols[6] == "1",
        custom_plan: None,
    })
}

fn parse_line(line: &str) -> Option<StrategyTripletRecord> {
    let cols: Vec<&str> = line.split('\t').collect();
    if cols.len() < 14 {
        return None;
    }
    let genome = read_genome(&cols[3..10])?;
    let backups = if cols.len() > 17 {
        let n = cols[17].parse::<usize>().ok()?;
        if n > 3 || cols.len() != 18 + n * 7 {
            return None;
        }
        let groups = cols[18..].chunks_exact(7).map(read_genome).collect::<Option<Vec<_>>>()?;
        let mut all = vec![genome.clone()];
        all.extend_from_slice(&groups);
        vela_dpi::validate_cascade_order(&all).ok()?;
        Some(groups)
    } else {
        None
    };

    let verified_yt_proxy_v4 = cols
        .get(14)
        .map(|s| s.trim())
        .filter(|s| !s.is_empty() && *s != "-")
        .and_then(|s| s.parse::<Ipv4Addr>().ok());
    let synthesized_dsl = cols
        .get(15)
        .map(|s| s.trim())
        .filter(|s| !s.is_empty() && *s != "-")
        .map(str::to_owned)
        .unwrap_or_default();
    let tspu_signature = cols
        .get(16)
        .map(|s| s.trim())
        .filter(|s| !s.is_empty() && *s != "-")
        .map(str::to_owned)
        .unwrap_or_default();

    Some(StrategyTripletRecord {
        network_key: sanitize_key(cols[0], "default"),
        isp_asn: sanitize_key(cols[1], "unknown"),
        preset: DpiProfilePreset::from_code(cols[2].parse::<i32>().ok()?),
        genome,
        backups,
        score_bps: cols[10].parse::<u64>().ok()?,
        handshake_ms: cols[11].parse::<u32>().ok()?,
        updated_epoch_ms: cols[12].parse::<u64>().ok()?,
        quality: ConnectionQuality::default(),
        consecutive_failures: cols[13].parse::<u8>().ok()?,
        verified_yt_proxy_v4,
        synthesized_dsl,
        tspu_signature,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_record(net: &str, asn: &str, label: &str, score: u64) -> StrategyTripletRecord {
        StrategyTripletRecord {
            network_key: net.to_owned(),
            isp_asn: asn.to_owned(),
            preset: DpiProfilePreset::Aggressive16KbBypass,
            genome: DpiStrategyGenome {
                label: label.to_owned(),
                split_mode: SplitMode::MultiSplitSni,
                tls_record_split: true,
                fake_ttl: FakeTtlMode::AutoTtl {
                    delta: 2,
                    min_ttl: 3,
                    max_ttl: 9,
                },
                anti_throttle_16kb_window: true,
                drop_sack_cbpf: true,
                quic_v2_upgrade: true,
                custom_plan: None,
            },
            score_bps: score,
            handshake_ms: 85,
            updated_epoch_ms: 1_797_300_000_000,
            quality: Default::default(),
            consecutive_failures: 0,
            verified_yt_proxy_v4: None,
            backups: None,
            synthesized_dsl: "-r1+s -s0+sm".to_owned(),
            tspu_signature: "pq_ok|ttl4|clean_split".to_owned(),
        }
    }

    #[test]
    fn roundtrip_serialization_and_asn_fallback_work() {
        let mut store = TripletStore::new();
        store.record_success(sample_record("wifi_home", "AS12389", "s1", 4_200_000));
        store.record_success(sample_record("wifi_home", "AS12389", "s2", 7_500_000));

        let restored = TripletStore::deserialize(&store.serialize());
        let exact = restored.lookup("wifi_home", "AS12389").expect("exact hit");
        assert_eq!(exact.genome.label, "s2");
        assert_eq!(
            exact.genome.fake_ttl,
            FakeTtlMode::AutoTtl {
                delta: 2,
                min_ttl: 3,
                max_ttl: 9
            }
        );

        let asn_fallback = restored
            .lookup("wifi_cafe", "AS12389")
            .expect("asn-wide fallback should match same ISP");
        assert_eq!(asn_fallback.genome.label, "s2");
    }

    #[test]
    fn fresh_rescan_survives_three_faster_old_entries_and_reload() {
        let mut store = TripletStore::new();
        for label in ["a", "b", "c"] {
            store.record_success(sample_record("wifi_home", "wifi", label, 9_000_000));
        }
        let mut winner = sample_record("wifi_home", "wifi", "rescan", 100_000);
        winner.updated_epoch_ms += 1;
        store.record_success(winner.clone());
        assert_eq!(store.entry_count(), MAX_RECORDS_PER_KEY);
        assert_eq!(store.lookup_exact("wifi_home", "wifi"), Some(&winner));
        let loaded = TripletStore::deserialize(&store.serialize());
        assert_eq!(loaded.lookup_exact("wifi_home", "wifi"), Some(&winner));
    }

    #[test]
    fn failed_peak_yields_to_healthy_backup_until_verified_again() {
        let mut store = TripletStore::new();
        let mut peak = sample_record("cell_1", "AS12389", "peak", 9_000_000);
        let backup = sample_record("cell_1", "AS12389", "backup", 300_000);
        peak.updated_epoch_ms += 1;
        store.record_success(backup.clone());
        store.record_success(peak.clone());
        store.record_failure("cell_1", "AS12389", "peak");
        assert_eq!(store.lookup_exact("cell_1", "AS12389"), Some(&backup));
        let mut loaded = TripletStore::deserialize(&store.serialize());
        assert_eq!(loaded.lookup_exact("cell_1", "AS12389"), Some(&backup));
        peak.score_bps = 150_000;
        peak.updated_epoch_ms += 1;
        loaded.record_success(peak.clone());
        assert_eq!(loaded.entry_count(), 2);
        assert_eq!(loaded.lookup_exact("cell_1", "AS12389"), Some(&peak));
    }

    #[test]
    fn carrier_suggestion_respects_recent_results_and_local_failures() {
        let mut store = TripletStore::new();
        let mut latest = sample_record("cell_2", "AS12389", "fresh", 100_000);
        latest.updated_epoch_ms += 1;
        store.record_success(sample_record("cell_1", "AS12389", "old", 9_000_000));
        store.record_success(latest.clone());
        assert_eq!(store.lookup("cell_3", "AS12389"), Some(latest));
        store.record_failure("cell_2", "AS12389", "fresh");
        assert_eq!(store.lookup("cell_3", "AS12389").unwrap().genome.label, "old");
        assert_eq!(store.lookup("cell_2", "AS12389").unwrap().genome.label, "fresh");
    }

    #[test]
    fn only_a_matching_provider_can_suggest_a_profile_without_its_media_address() {
        let mut store = TripletStore::new();
        let tag = format!("p1:cell:vpn:{}", "a".repeat(64));
        let mut r = sample_record("cell_5_b1_vpn", &tag, "stable", 1000);
        r.verified_yt_proxy_v4 = Some(Ipv4Addr::LOCALHOST);
        store.record_success(r);
        let s = TripletStore::deserialize(&store.serialize());
        assert!(s.lookup("cell_5_b1_vpn", &tag).unwrap().verified_yt_proxy_v4.is_some());
        assert!(s.lookup("cell_8_b2_vpn", &tag).unwrap().verified_yt_proxy_v4.is_none());
        assert!(s.lookup("cell_8_b2_standalone", &tag).is_none());
        assert!(s.lookup("wifi_8_b2_vpn", &tag).is_none());
        assert!(s.lookup("cell_8_b2_vpn", &tag.replace("aaaa", "bbbb")).is_none());
        let snap = crate::AutopilotSnapshot { isp_asn: tag.clone(), ..Default::default() };
        assert!(!snap.to_json().contains(&tag));
        assert_eq!(crate::quality_scope::public_tag(&format!("  {tag} ")), "mobile");
        assert!(snap.to_json().contains("\"ispAsn\":\"mobile\""));
    }

    #[test]
    fn connection_only_history_never_reaches_disk_or_other_owners() {
        let mut store = TripletStore::new();
        let tag = format!("s1:ethernet:vpn:{}", "b".repeat(64));
        store.record_success(sample_record("wifi_5_b1_vpn", &tag, "wired", 30));
        assert!(store.lookup("wifi_5_b1_vpn", &tag).is_some());
        assert!(store.lookup("wifi_8_b1_vpn", &tag).is_none());
        assert_eq!(store.serialize(), STORE_HEADER_V1);
        store.record_success(sample_record("cell_2_b1_vpn", "AS123", "lte", 90));
        assert!(store.lookup("cell_3_b1_standalone", "AS123").is_none());
        assert!(store.lookup("wifi_3_b1_vpn", "AS123").is_none());
        store.record_success(sample_record("wifi_5_b1_vpn", "p1:cell:vpn:short", "x", 30));
        assert_eq!(store.entry_count(), 2);
    }

    #[test]
    fn provider_ranks_repeated_results_without_overriding_local_checks_or_reviving_misses() {
        let tag = format!("p1:cell:vpn:{}", "a".repeat(64));
        let current = "cell_3_b1_vpn";
        let other = "cell_4_b1_vpn";
        let fresh = "cell_6_b1_vpn";
        let mut s = TripletStore::new();
        let mut a = sample_record(current, &tag, "steady", 6_000_000);
        s.record_success(a.clone());
        a.updated_epoch_ms += 1;
        s.record_success(a.clone());
        let mut b = sample_record(other, &tag, "peak", 40_000_000);
        b.updated_epoch_ms = a.updated_epoch_ms + 1;
        s.record_success(b.clone());
        let mut s = TripletStore::deserialize(&s.serialize());
        assert_eq!(s.lookup(fresh, &tag).unwrap().genome.label, "steady");
        assert_eq!(s.lookup(other, &tag).unwrap().genome.label, "peak");
        s.record_failure(current, &tag, "steady");
        assert_eq!(s.lookup(fresh, &tag).unwrap().genome.label, "peak");
        s.record_failure(current, &tag, "steady");
        assert!(s.lookup(current, &tag).is_none());
        b.updated_epoch_ms += 24 * 60 * 60 * 1000;
        b.score_bps = 40_000;
        s.record_success(b);
        assert_eq!(s.lookup(fresh, &tag).unwrap().genome.label, "peak");
    }

    #[test]
    fn a_failure_after_returning_to_an_old_link_updates_history_without_extending_its_age() {
        let tag = format!("p1:cell:vpn:{}", "a".repeat(64));
        let (a,b,c) = ("cell_1_b1_vpn", "cell_2_b1_vpn", "cell_3_b1_vpn");
        let mut s = TripletStore::new();
        let mut r = sample_record(a, &tag, "same", 5_000_000);
        let first = r.updated_epoch_ms;
        s.record_success(r.clone());
        r.network_key = b.into();
        r.updated_epoch_ms += 1;
        s.record_success(r.clone());
        s.record_failure(a, &tag, "same");
        let mut s = TripletStore::deserialize(&s.serialize());
        assert_eq!(s.lookup_exact(a, &tag).unwrap().updated_epoch_ms, first);
        assert!(s.lookup(c, &tag).is_none());
        r.network_key = c.into();
        r.updated_epoch_ms += 1;
        s.record_success(r.clone());
        let q = s.lookup_exact(c, &tag).unwrap().quality;
        assert_eq!((q.count(), q.failures()), (4,1));
        r.verified_yt_proxy_v4 = Some(Ipv4Addr::LOCALHOST);
        r.tspu_signature = "smartdns_proxy".into();
        r.updated_epoch_ms += 1;
        s.record_success(r);
        let proxy = s.lookup_exact(c, &tag).unwrap();
        assert_eq!(proxy.quality.count(), 1);
        assert!(proxy.for_recheck().tspu_signature.is_empty());
    }

    #[test]
    fn quality_survives_reload_without_mixing_configs_and_expires() {
        let tag = format!("p1:cell:vpn:{}", "a".repeat(64));
        let link = "cell_3_b1_vpn";
        let mut s = TripletStore::new();
        let mut r = sample_record(link, &tag, "test", 4_000_000);
        s.record_success(r.clone());
        s.record_failure(link, &tag, "test");
        r.updated_epoch_ms += 1;
        s.record_success(r.clone());
        let mut disk = TripletStore::deserialize(&s.serialize());
        let q = disk.lookup_exact(link, &tag).unwrap().quality;
        assert_eq!((q.count(), q.failures()), (3, 1));
        r.genome.tls_record_split = !r.genome.tls_record_split;
        r.updated_epoch_ms += 1;
        disk.record_success(r.clone());
        assert_eq!(disk.lookup_exact(link, &tag).unwrap().quality.count(), 1);
        disk.retain_current(r.updated_epoch_ms + 604_800_000, link, &tag);
        assert_eq!(disk.entry_count(), 0);
        s.retain_current(1, link, &tag);
        assert_eq!(s.entry_count(), 0);
    }

    #[test]
    fn generic_transport_tags_do_not_share_results_between_networks() {
        for tag in ["wifi", "mobile", "unknown", ""] {
            let mut store = TripletStore::new();
            store.record_success(sample_record("wifi_1", tag, "first", 1));
            assert!(store.lookup("wifi_1", tag).is_some());
            assert!(store.lookup("wifi_2", tag).is_none());
            store.record_success(sample_record("standalone_wifi", tag, "other", 2));
            assert!(store.lookup("standalone_wifi", tag).is_none());
        }
    }

    #[test]
    fn repeated_reconnects_keep_only_recent_networks() {
        let mut store = TripletStore::new();
        for i in 0..=MAX_NETWORKS {
            let mut row = sample_record(&format!("wifi_{i}_b1_vpn"), "wifi", "first", 10);
            row.updated_epoch_ms = i as u64;
            store.record_success(row);
        }
        assert_eq!(store.entry_count(), MAX_NETWORKS);
        assert!(store.lookup("wifi_0_b1_vpn", "wifi").is_none());
        assert!(store.lookup("wifi_1_b1_vpn", "wifi").is_some());
        assert_eq!(TripletStore::deserialize(&store.serialize()).entry_count(), MAX_NETWORKS);
    }

    #[test]
    fn persisted_backup_groups_retain_order_and_parameters() {
        let mut store = TripletStore::new();
        let mut rec = sample_record("cell_1", "mccmnc_25001", "test", 42);
        let mut groups = DpiProfilePreset::AutoBalanced.build_cascade();
        groups[1].label = "measured alternate".into();
        groups[1].quic_v2_upgrade = !groups[1].quic_v2_upgrade;
        rec.genome = groups[0].clone();
        rec.backups = Some(groups[1..].to_vec());
        store.record_success(rec);
        let tsv = store.serialize();
        let restored = TripletStore::deserialize(&tsv);
        let hit = restored.lookup("cell_2", "mccmnc_25001").unwrap();
        assert!(restored.lookup("default", "mccmnc_25001").is_none());
        assert_eq!(hit.restored_cascade(), groups);
        assert!(restored.lookup("cell_1", "mccmnc_25002").is_none());
        assert_eq!(TripletStore::deserialize(tsv.rsplit_once('\t').unwrap().0).entry_count(), 0);
    }

    #[test]
    fn repeated_failures_evict_stale_triplet() {
        let mut store = TripletStore::new();
        store.record_success(sample_record("lte_mts", "AS8359", "mts_s1", 3_000_000));
        store.record_failure("lte_mts", "AS8359", "mts_s1");
        assert!(store.lookup("lte_mts", "AS8359").is_some());
        store.record_failure("lte_mts", "AS8359", "mts_s1");
        assert!(store.lookup("lte_mts", "AS8359").is_none());
        store.record_failure("lte_mts", "AS8359", "mts_s1");
        assert_eq!(store.entry_count(), 0);
    }

    #[test]
    fn atomic_disk_save_and_load_succeeds() {
        let dir = std::env::temp_dir().join("vela_triplet_test");
        let path = dir.join("triplets.tsv");
        let _ = fs::remove_dir_all(&dir);

        let mut store = TripletStore::new();
        store.record_success(sample_record("wifi_rt", "AS12389", "rt_best", 9_100_000));
        store.save_to_path(&path).expect("save");

        let loaded = TripletStore::load_from_path(&path).expect("load");
        assert_eq!(
            loaded.lookup("wifi_rt", "AS12389").unwrap().genome.label,
            "rt_best"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn roundtrips_all_thirteen_split_modes() {
        let modes = [
            SplitMode::MultiSplitSni,
            SplitMode::HostFakeSplitMidSld,
            SplitMode::DisorderByte3,
            SplitMode::OobAfterCleanFallback,
            SplitMode::HostFakeSniVmsplice,
            SplitMode::FullFakeChameleon,
            SplitMode::DisoobLowTtl,
            SplitMode::MultiDisorderLowTtl,
            SplitMode::PureDisorderS3,
            SplitMode::OobSplitDisorder,
            SplitMode::FakeOffset1Chameleon,
            SplitMode::TinyMssMultiRec,
            SplitMode::FlowsealMultiRecSplit,
        ];
        for (idx, mode) in modes.into_iter().enumerate() {
            let mut store = TripletStore::new();
            let mut rec = sample_record(&format!("net_{idx}"), "AS12389", &format!("lbl_{idx}"), 1000);
            rec.genome.split_mode = mode;
            store.record_success(rec);
            let restored = TripletStore::deserialize(&store.serialize());
            let hit = restored.lookup(&format!("net_{idx}"), "AS12389").unwrap();
            assert_eq!(hit.genome.split_mode, mode);
        }
    }

    #[test]
    fn roundtrips_15col_yt_proxy_and_parses_legacy_14col_rows() {
        let proxy_ip = Ipv4Addr::new(188, 130, 251, 99);
        let mut store = TripletStore::new();
        let mut rec = sample_record("lte_beeline", "AS3216", "yt_proxy_win", 5_400_000);
        rec.verified_yt_proxy_v4 = Some(proxy_ip);
        store.record_success(rec);

        let tsv = store.serialize();
        let restored = TripletStore::deserialize(&tsv);
        let hit = restored.lookup("lte_beeline", "AS3216").unwrap();
        assert_eq!(hit.verified_yt_proxy_v4, Some(proxy_ip));
        assert_eq!(hit.synthesized_dsl, "-r1+s -s0+sm");
        assert_eq!(hit.tspu_signature, "pq_ok|ttl4|clean_split");

        // Strip 15th..17th columns to simulate legacy 14-column TSV file
        let legacy_tsv = format!(
            "{}\n{}",
            STORE_HEADER_V1,
            tsv.lines()
                .nth(1)
                .unwrap()
                .split('\t')
                .take(14)
                .collect::<Vec<_>>()
                .join("\t")
        );
        let legacy_restored = TripletStore::deserialize(&legacy_tsv);
        let legacy_hit = legacy_restored.lookup("lte_beeline", "AS3216").unwrap();
        assert_eq!(legacy_hit.verified_yt_proxy_v4, None);
        assert!(legacy_hit.synthesized_dsl.is_empty());
        assert!(legacy_hit.tspu_signature.is_empty());
    }

    #[test]
    fn record_failure_uses_cached_network_key_and_asn() {
        let mut store = TripletStore::new();
        store.record_success(sample_record("lte_megafon", "AS25159", "mf_best", 4_200_000));
        // Failure on a different network/ASN must not evict lte_megafon/AS25159
        store.record_failure("wifi_home", "AS12389", "mf_best");
        store.record_failure("wifi_home", "AS12389", "mf_best");
        assert!(store.lookup("lte_megafon", "AS25159").is_some());
        // Two failures on matching (network_key, isp_asn) evict it
        store.record_failure("lte_megafon", "AS25159", "mf_best");
        assert!(store.lookup("lte_megafon", "AS25159").is_some());
        store.record_failure("lte_megafon", "AS25159", "mf_best");
        assert!(store.lookup("lte_megafon", "AS25159").is_none());
    }
}
