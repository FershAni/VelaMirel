//! Persistent `(network_key, isp_asn)` -> `DpiStrategyGenome` Triplet Memory Store.
//!
//! Uses a compact UTF-8 TSV format with atomic temp-file writes to keep APK size minimal
//! while surviving app restarts and cellular/Wi-Fi handovers.

use std::collections::HashMap;
use std::fs;
use std::io;
use std::net::Ipv4Addr;
use std::path::Path;

use vela_dpi::{DpiProfilePreset, DpiStrategyGenome, FakeTtlMode, SplitMode};

const STORE_HEADER_V1: &str = "VELA_TRIPLET_V1";
const MAX_RECORDS_PER_KEY: usize = 3;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StrategyTripletRecord {
    pub network_key: String,
    pub isp_asn: String,
    pub preset: DpiProfilePreset,
    pub genome: DpiStrategyGenome,
    pub score_bps: u64,
    pub handshake_ms: u32,
    pub updated_epoch_ms: u64,
    pub consecutive_failures: u8,
    pub verified_yt_proxy_v4: Option<Ipv4Addr>,
    pub synthesized_dsl: String,
    pub tspu_signature: String,
}

/// Computes deterministic strategy score weighted by sustained throughput over handshake latency.
pub fn compute_strategy_score(rx_bytes: usize, total_ms: u64, handshake_ms: u32) -> u64 {
    let elapsed = total_ms.max(1);
    let bps = (rx_bytes as u64).saturating_mul(8_000) / elapsed;
    let latency_penalty = u64::from(handshake_ms).saturating_mul(40);
    bps.saturating_sub(latency_penalty).max(1)
}

#[derive(Debug, Default, Clone)]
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

    /// Looks up the highest-scoring healthy triplet for exact `(network_key, isp_asn)`,
    /// falling back to any healthy record matching the same non-unknown `isp_asn`.
    pub fn lookup(&self, network_key: &str, isp_asn: &str) -> Option<StrategyTripletRecord> {
        let norm_net = sanitize_key(network_key, "default");
        let norm_asn = sanitize_key(isp_asn, "unknown");

        if let Some(list) = self.records.get(&(norm_net.clone(), norm_asn.clone()))
            && let Some(best) = best_healthy(list)
        {
            return Some(best.clone());
        }

        if norm_asn != "unknown" {
            let mut best_asn: Option<&StrategyTripletRecord> = None;
            for ((_, asn), list) in &self.records {
                if asn == &norm_asn
                    && let Some(cand) = best_healthy(list)
                    && best_asn.is_none_or(|cur| cand.score_bps > cur.score_bps)
                {
                    best_asn = Some(cand);
                }
            }
            if let Some(found) = best_asn {
                return Some(found.clone());
            }
        }

        None
    }

    pub fn record_success(&mut self, mut rec: StrategyTripletRecord) {
        rec.network_key = sanitize_key(&rec.network_key, "default");
        rec.isp_asn = sanitize_key(&rec.isp_asn, "unknown");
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
        list.sort_by(|a, b| b.score_bps.cmp(&a.score_bps));
        if list.len() > MAX_RECORDS_PER_KEY {
            list.truncate(MAX_RECORDS_PER_KEY);
        }
    }

    pub fn record_failure(&mut self, network_key: &str, isp_asn: &str, genome_label: &str) {
        let key = (
            sanitize_key(network_key, "default"),
            sanitize_key(isp_asn, "unknown"),
        );
        if let Some(list) = self.records.get_mut(&key) {
            for item in list.iter_mut() {
                if item.genome.label == genome_label {
                    item.consecutive_failures = item.consecutive_failures.saturating_add(1);
                }
            }
            list.retain(|item| item.consecutive_failures < 3);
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
                let (ttl_kind, d, min_t, max_t) = match r.genome.fake_ttl {
                    FakeTtlMode::None => (0u8, 0u8, 0u8, 0u8),
                    FakeTtlMode::AutoTtl {
                        delta,
                        min_ttl,
                        max_ttl,
                    } => (1u8, delta, min_ttl, max_ttl),
                    FakeTtlMode::FixedTtl(t) => (2u8, t, 0u8, 0u8),
                };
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
                lines.push(format!(
                    "{}\t{}\t{}\t{}\t{}\t{}\t{},{},{},{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
                    escape_tsv(&r.network_key),
                    escape_tsv(&r.isp_asn),
                    r.preset as i32,
                    escape_tsv(&r.genome.label),
                    encode_split_mode(r.genome.split_mode),
                    u8::from(r.genome.tls_record_split),
                    ttl_kind,
                    d,
                    min_t,
                    max_t,
                    u8::from(r.genome.anti_throttle_16kb_window),
                    u8::from(r.genome.drop_sack_cbpf),
                    u8::from(r.genome.quic_v2_upgrade),
                    r.score_bps,
                    r.handshake_ms,
                    r.updated_epoch_ms,
                    r.consecutive_failures,
                    yt_proxy_str,
                    dsl_str,
                    sig_str,
                ));
            }
        }
        lines.join("\n")
    }

    pub fn deserialize(raw: &str) -> Self {
        let mut store = Self::new();
        let mut lines = raw.lines();
        if lines.next().map(str::trim) != Some(STORE_HEADER_V1) {
            return store;
        }
        for line in lines {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some(rec) = parse_line(trimmed) {
                let list = store
                    .records
                    .entry((rec.network_key.clone(), rec.isp_asn.clone()))
                    .or_default();
                if let Some(existing) = list.iter_mut().find(|r| r.genome.label == rec.genome.label)
                {
                    if rec.score_bps >= existing.score_bps {
                        *existing = rec;
                    }
                } else {
                    list.push(rec);
                }
                list.sort_by(|a, b| b.score_bps.cmp(&a.score_bps));
                if list.len() > MAX_RECORDS_PER_KEY {
                    list.truncate(MAX_RECORDS_PER_KEY);
                }
            }
        }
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

fn best_healthy(list: &[StrategyTripletRecord]) -> Option<&StrategyTripletRecord> {
    list.iter()
        .filter(|r| r.consecutive_failures < 2)
        .max_by_key(|r| r.score_bps)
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

fn parse_line(line: &str) -> Option<StrategyTripletRecord> {
    let cols: Vec<&str> = line.split('\t').collect();
    if !(14..=17).contains(&cols.len()) {
        return None;
    }
    let ttl_parts: Vec<&str> = cols[6].split(',').collect();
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

    let genome = DpiStrategyGenome {
        label: cols[3].to_owned(),
        split_mode: decode_split_mode(cols[4].parse::<u8>().ok()?)?,
        tls_record_split: cols[5] == "1",
        fake_ttl,
        anti_throttle_16kb_window: cols[7] == "1",
        drop_sack_cbpf: cols[8] == "1",
        quic_v2_upgrade: cols[9] == "1",
        custom_plan: None,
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
        score_bps: cols[10].parse::<u64>().ok()?,
        handshake_ms: cols[11].parse::<u32>().ok()?,
        updated_epoch_ms: cols[12].parse::<u64>().ok()?,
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
            consecutive_failures: 0,
            verified_yt_proxy_v4: None,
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
