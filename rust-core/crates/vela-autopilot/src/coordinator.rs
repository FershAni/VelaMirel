//! Thread-safe runtime coordinator combining `TripletStore`, 1-wave `probe`,
//! and runtime `StrategyGenomeLearner` behind a single JSON status snapshot.

use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use parking_lot::Mutex;
use rustls::ClientConfig;
use tokio::runtime::{Builder as RuntimeBuilder, Runtime};
use tokio::sync::watch;
use vela_dpi::{DpiCounterSample, DpiProfilePreset, DpiStrategyGenome};

use crate::genome_learner::StrategyGenomeLearner;
use crate::probe::{
    NetworkDiagnosis, ProbeConfig, ScreeningResult, build_production_tls_config,
    run_deterministic_canary_screening,
};
use crate::triplet_store::TripletStore;

const AUTO_RESCAN_COOLDOWN_MS: u64 = 90_000;

pub type ApplyCascadeCallback = Arc<dyn Fn(DpiProfilePreset, &[DpiStrategyGenome]) + Send + Sync>;
pub type DiagnosisCallback = Arc<dyn Fn(NetworkDiagnosis) + Send + Sync>;
pub type YoutubeProxyCallback = Arc<dyn Fn(Option<Ipv4Addr>) + Send + Sync>;

#[derive(Debug, Clone)]
pub struct AutopilotSnapshot {
    pub state: &'static str,
    pub diagnosis: NetworkDiagnosis,
    pub active_label: String,
    pub active_preset: DpiProfilePreset,
    pub score_bps: u64,
    pub handshake_ms: u32,
    pub probe_rx_bytes: usize,
    pub recommend_warp: bool,
    pub from_cache: bool,
    pub mutations_count: u32,
    pub elapsed_ms: u64,
    pub cached_triplets: usize,
    pub network_key: String,
    pub isp_asn: String,
    pub synthesized_args: String,
    pub tspu_profile: String,
}

impl Default for AutopilotSnapshot {
    fn default() -> Self {
        Self {
            state: "idle",
            diagnosis: NetworkDiagnosis::Idle,
            active_label: String::new(),
            active_preset: DpiProfilePreset::AutoBalanced,
            score_bps: 0,
            handshake_ms: 0,
            probe_rx_bytes: 0,
            recommend_warp: false,
            from_cache: false,
            mutations_count: 0,
            elapsed_ms: 0,
            cached_triplets: 0,
            network_key: "default".to_owned(),
            isp_asn: "unknown".to_owned(),
            synthesized_args: String::new(),
            tspu_profile: String::new(),
        }
    }
}

impl AutopilotSnapshot {
    pub fn to_json(&self) -> String {
        format!(
            "{{\"state\":\"{}\",\"diagnosis\":\"{}\",\"activeLabel\":\"{}\",\"activePresetCode\":{},\"scoreBps\":{},\"handshakeMs\":{},\"probeRxBytes\":{},\"recommendWarp\":{},\"fromCache\":{},\"mutationsCount\":{},\"elapsedMs\":{},\"cachedTriplets\":{},\"networkKey\":\"{}\",\"ispAsn\":\"{}\",\"synthesizedArgs\":\"{}\",\"tspuProfile\":\"{}\"}}",
            self.state,
            self.diagnosis.as_str(),
            escape_json(&self.active_label),
            self.active_preset as i32,
            self.score_bps,
            self.handshake_ms,
            self.probe_rx_bytes,
            self.recommend_warp,
            self.from_cache,
            self.mutations_count,
            self.elapsed_ms,
            self.cached_triplets,
            escape_json(&self.network_key),
            escape_json(&self.isp_asn),
            escape_json(&self.synthesized_args),
            escape_json(&self.tspu_profile),
        )
    }
}

struct CoordinatorState {
    store_path: Option<PathBuf>,
    store: TripletStore,
    learner: StrategyGenomeLearner,
    snapshot: AutopilotSnapshot,
    cancel_tx: Option<watch::Sender<bool>>,
    last_auto_rescan_ms: u64,
    healthy_recovery_ticks: u8,
    is_mobile: bool,
    preferred_preset: DpiProfilePreset,
    apply_cb: Option<ApplyCascadeCallback>,
    diag_cb: Option<DiagnosisCallback>,
    yt_proxy_cb: Option<YoutubeProxyCallback>,
}

/// Global-friendly Autopilot coordinator owning an async probe runtime and persistent `TripletStore`.
pub struct AutopilotController {
    boot: Instant,
    probe_gen: Arc<AtomicU64>,
    state: Arc<Mutex<CoordinatorState>>,
    runtime: Mutex<Option<Runtime>>,
    tls_client: Arc<ClientConfig>,
    dns_resolver: Arc<vela_dns::SmartDnsResolver>,
}

impl Default for AutopilotController {
    fn default() -> Self {
        Self::new()
    }
}

impl AutopilotController {
    pub fn new() -> Self {
        let default_preset = DpiProfilePreset::AutoBalanced;
        Self {
            boot: Instant::now(),
            probe_gen: Arc::new(AtomicU64::new(0)),
            state: Arc::new(Mutex::new(CoordinatorState {
                store_path: None,
                store: TripletStore::new(),
                learner: StrategyGenomeLearner::new(default_preset, default_preset.build_cascade()),
                snapshot: AutopilotSnapshot::default(),
                cancel_tx: None,
                last_auto_rescan_ms: 0,
                healthy_recovery_ticks: 0,
                is_mobile: false,
                preferred_preset: default_preset,
                apply_cb: None,
                diag_cb: None,
                yt_proxy_cb: None,
            })),
            runtime: Mutex::new(None),
            tls_client: Arc::new(build_production_tls_config()),
            dns_resolver: Arc::new(vela_dns::SmartDnsResolver::new(
                vela_dns::SmartDnsConfig::default(),
            )),
        }
    }

    pub fn set_apply_callback(&self, cb: ApplyCascadeCallback) {
        self.state.lock().apply_cb = Some(cb);
    }

    pub fn set_diagnosis_callback(&self, cb: DiagnosisCallback) {
        self.state.lock().diag_cb = Some(cb);
    }

    pub fn set_youtube_proxy_callback(&self, cb: YoutubeProxyCallback) {
        self.state.lock().yt_proxy_cb = Some(cb);
    }

    pub fn update_dns_config(&self, cfg: vela_dns::SmartDnsConfig) {
        self.dns_resolver.update_config(cfg);
    }

    /// Cancels any active 1-wave canary screen without tearing down active flows.
    pub fn cancel_probe(&self) {
        self.probe_gen.fetch_add(1, Ordering::AcqRel);
        let mut st = self.state.lock();
        if let Some(tx) = st.cancel_tx.take() {
            let _ = tx.send(true);
        }
        if st.snapshot.state == "probing" {
            st.snapshot.state = "idle";
            st.snapshot.diagnosis = NetworkDiagnosis::Idle;
        }
    }

    /// Cancels any active probe, deletes the persisted store file, and clears in-memory triplets.
    pub fn clear_cache(&self) {
        self.probe_gen.fetch_add(1, Ordering::AcqRel);
        crate::probe::clear_probe_dns_cache();
        let yt_cb = {
            let mut st = self.state.lock();
            if let Some(tx) = st.cancel_tx.take() {
                let _ = tx.send(true);
            }
            if let Some(path) = st.store_path.as_ref() {
                let _ = std::fs::remove_file(path);
            }
            st.store = TripletStore::new();
            st.store_path = None;
            st.last_auto_rescan_ms = 0;
            st.healthy_recovery_ticks = 0;
            let preset = st.preferred_preset;
            st.learner.reset_baseline(preset, preset.build_cascade());
            let saved_net = st.snapshot.network_key.clone();
            let saved_asn = st.snapshot.isp_asn.clone();
            st.snapshot = AutopilotSnapshot {
                network_key: saved_net,
                isp_asn: saved_asn,
                ..AutopilotSnapshot::default()
            };
            st.yt_proxy_cb.clone()
        };
        if let Some(cb) = yt_cb {
            cb(None);
        }
    }

    /// Starts deterministic 1-wave probing for `(network_key, isp_asn)`, immediately priming
    /// active engines with any healthy cached triplet (0 ms cold start) unless `force_rescan`.
    pub fn start_probe(
        &self,
        store_path: &Path,
        network_key: &str,
        isp_asn: &str,
        is_mobile: bool,
        preferred_preset: DpiProfilePreset,
        force_rescan: bool,
    ) {
        let probe_id = self.probe_gen.fetch_add(1, Ordering::AcqRel) + 1;
        let (cancel_tx, cancel_rx) = watch::channel(false);

        let (initial_apply, initial_yt_cb, store_snapshot) = {
            let mut st = self.state.lock();
            if let Some(prev_tx) = st.cancel_tx.take() {
                let _ = prev_tx.send(true);
            }
            if force_rescan || st.snapshot.network_key != network_key {
                crate::probe::clear_probe_dns_cache();
            }
            if st.store_path.as_deref() != Some(store_path) {
                st.store = TripletStore::load_from_path(store_path).unwrap_or_default();
                st.store_path = Some(store_path.to_path_buf());
            }
            st.cancel_tx = Some(cancel_tx);
            st.last_auto_rescan_ms = 0;
            st.healthy_recovery_ticks = 0;
            st.is_mobile = is_mobile;
            st.preferred_preset = preferred_preset;

            let warm_hit = if force_rescan {
                None
            } else {
                st.store.lookup(network_key, isp_asn)
            };

            let (immediate_cb, immediate_yt) = if let Some(ref hit) = warm_hit {
                let cascade =
                    crate::probe::build_full_winning_cascade(hit.preset, vec![hit.genome.clone()]);
                st.learner.reset_baseline(hit.preset, cascade.clone());
                st.snapshot.active_label = hit.genome.label.clone();
                st.snapshot.active_preset = hit.preset;
                st.snapshot.score_bps = hit.score_bps;
                st.snapshot.handshake_ms = hit.handshake_ms;
                st.snapshot.from_cache = true;
                st.snapshot.synthesized_args = if !hit.synthesized_dsl.is_empty() {
                    hit.synthesized_dsl.clone()
                } else {
                    vela_dpi::format_cascade_as_dsl(&cascade)
                };
                st.snapshot.tspu_profile = hit.tspu_signature.clone();
                (
                    if vela_dpi::current_dpi_user_overrides().has_custom_dsl() {
                        None
                    } else {
                        st.apply_cb.clone().map(|cb| (cb, hit.preset, cascade))
                    },
                    hit.verified_yt_proxy_v4
                        .and_then(|ip| st.yt_proxy_cb.clone().map(|cb| (cb, ip))),
                )
            } else {
                (None, None)
            };

            st.snapshot.state = "probing";
            st.snapshot.diagnosis = NetworkDiagnosis::Probing;
            st.snapshot.recommend_warp = false;
            st.snapshot.network_key = network_key.to_owned();
            st.snapshot.isp_asn = isp_asn.to_owned();
            st.snapshot.cached_triplets = st.store.entry_count();
            (immediate_cb, immediate_yt, st.store.clone())
        };

        if let Some((ycb, ip)) = initial_yt_cb {
            ycb(Some(ip));
        }
        if let Some((cb, preset, cascade)) = initial_apply {
            cb(preset, &cascade);
        }

        let mut probe_cfg = ProbeConfig::production_default(
            network_key,
            isp_asn,
            is_mobile,
            preferred_preset,
        );
        probe_cfg.force_rescan = force_rescan;
        self.spawn_screening_task(probe_id, store_path.to_path_buf(), store_snapshot, probe_cfg, cancel_rx);
    }

    fn ensure_runtime_handle(&self) -> tokio::runtime::Handle {
        let mut rt_guard = self.runtime.lock();
        let rt = rt_guard.get_or_insert_with(|| {
            RuntimeBuilder::new_multi_thread()
                .worker_threads(3)
                .thread_name("vela-autopilot")
                .enable_all()
                .build()
                .expect("autopilot tokio runtime")
        });
        rt.handle().clone()
    }

    fn spawn_screening_task(
        &self,
        probe_id: u64,
        store_path: PathBuf,
        mut local_store: TripletStore,
        probe_cfg: ProbeConfig,
        cancel_rx: watch::Receiver<bool>,
    ) {
        let handle = self.ensure_runtime_handle();

        let state_arc = Arc::clone(&self.state);
        let gen_arc = Arc::clone(&self.probe_gen);
        let tls_client = Arc::clone(&self.tls_client);
        let dns_resolver = Arc::clone(&self.dns_resolver);

        handle.spawn(async move {
            let res = run_deterministic_canary_screening(
                &probe_cfg,
                &mut local_store,
                tls_client,
                Some(&dns_resolver),
                cancel_rx,
            )
            .await;

            if gen_arc.load(Ordering::Acquire) != probe_id {
                return;
            }
            let diag = res.diagnosis;
            let yt_proxy = res.verified_youtube_proxy_v4;
            let Some((cb_to_call, diag_cb, yt_cb)) = apply_screening_result(
                &state_arc,
                &gen_arc,
                probe_id,
                &store_path,
                local_store,
                res,
            ) else {
                return;
            };
            if let Some(ycb) = yt_cb {
                if yt_proxy.is_some() {
                    ycb(yt_proxy);
                } else if diag == NetworkDiagnosis::DpiBypassActive {
                    ycb(None);
                }
            }
            if let Some((cb, preset, cascade)) = cb_to_call {
                cb(preset, &cascade);
            }
            if let Some(dcb) = diag_cb {
                dcb(diag);
            }
        });
    }

    /// Runs a blocking (off-UI-thread) live canary test of a user-authored ByeDPI DSL strategy.
    /// Supports both plain DSL strings (fast 2-target probe) and `__VELA_PROBE_V2__\n<args>\n<csv_domains>` envelopes.
    pub fn probe_custom_strategy_json(
        &self,
        raw_args: &str,
        is_mobile: bool,
        timeout_ms: u64,
    ) -> String {
        let (dsl_args, domains, is_v2) = parse_custom_probe_envelope_v2(raw_args);
        if is_v2 && !domains.is_empty() && crate::probe::sanitize_probe_domains(&domains).is_empty()
        {
            return crate::probe::CustomStrategyProbeReport {
                ok: false,
                pq_tls_ok: false,
                http_status: 0,
                body_bytes: 0,
                handshake_ms: 0,
                total_ms: 0,
                groups: 0,
                error: "invalid_probe_domains".to_owned(),
                warnings: Vec::new(),
                domains_passed: 0,
                domains_total: 0,
                domain_results: Vec::new(),
            }
            .to_json();
        }
        let handle = self.ensure_runtime_handle();
        let tls_client = Arc::clone(&self.tls_client);
        let dns_resolver = Arc::clone(&self.dns_resolver);
        let args = dsl_args.to_owned();
        let report = handle.block_on(async move {
            crate::probe::probe_custom_dsl_strategy_with_domains(
                &args,
                &domains,
                is_mobile,
                Some(dns_resolver),
                tls_client,
                timeout_ms,
            )
            .await
        });
        report.to_json()
    }

    /// Evaluates runtime DPI counters against hysteresis learner and returns JSON telemetry snapshot.
    pub fn tick_and_snapshot_json(&self, sample: DpiCounterSample, auto_enabled: bool) -> String {
        let now_ms = self.boot.elapsed().as_millis() as u64;
        let (apply_call, diag_call, silent_rescan) = {
            let mut st = self.state.lock();
            if auto_enabled && st.snapshot.state == "active" {
                let decision = st.learner.evaluate_tick(sample, now_ms);
                st.snapshot.mutations_count = decision.mutation_generation;
                let mut diag_cb_call = None;
                if decision.recommend_warp_rescue {
                    st.healthy_recovery_ticks = 0;
                    st.snapshot.state = "warp_recommended";
                    st.snapshot.diagnosis = NetworkDiagnosis::TspuHardBlock;
                    st.snapshot.recommend_warp = true;
                    diag_cb_call = st
                        .diag_cb
                        .clone()
                        .map(|cb| (cb, NetworkDiagnosis::TspuHardBlock));
                }
                let apply = if decision.mutated && !vela_dpi::current_dpi_user_overrides().has_custom_dsl() {
                    let preset = st.snapshot.active_preset;
                    if let Some(first) = decision.active_cascade.first() {
                        st.snapshot.active_label = first.label.clone();
                    }
                    st.snapshot.synthesized_args =
                        vela_dpi::format_cascade_as_dsl(&decision.active_cascade);
                    st.apply_cb
                        .clone()
                        .map(|cb| (cb, preset, decision.active_cascade))
                } else {
                    None
                };
                let rescan = if decision.request_silent_rescan
                    && !decision.recommend_warp_rescue
                    && st.cancel_tx.is_none()
                    && (st.last_auto_rescan_ms == 0
                        || now_ms.saturating_sub(st.last_auto_rescan_ms) >= AUTO_RESCAN_COOLDOWN_MS)
                    && let Some(store_path) = st.store_path.clone()
                {
                    st.last_auto_rescan_ms = now_ms;
                    let probe_id = self.probe_gen.fetch_add(1, Ordering::AcqRel) + 1;
                    let (cancel_tx, cancel_rx) = watch::channel(false);
                    st.cancel_tx = Some(cancel_tx);
                    let mut cfg = ProbeConfig::production_default(
                        &st.snapshot.network_key,
                        &st.snapshot.isp_asn,
                        st.is_mobile,
                        st.preferred_preset,
                    );
                    cfg.force_rescan = true;
                    vela_dpi::sys::emit_log(
                        0,
                        &format!(
                            "autopilot: silent background rescan triggered ({})",
                            decision.reason
                        ),
                    );
                    Some((probe_id, store_path, st.store.clone(), cfg, cancel_rx))
                } else {
                    None
                };
                (apply, diag_cb_call, rescan)
            } else if auto_enabled
                && st.snapshot.state == "warp_recommended"
                && st.snapshot.diagnosis != NetworkDiagnosis::RegionalWhitelist
            {
                match st.learner.observe_recovery_tick(sample) {
                    Some(true) => {
                        st.healthy_recovery_ticks = st.healthy_recovery_ticks.saturating_add(1);
                        if st.healthy_recovery_ticks >= 2 {
                            st.healthy_recovery_ticks = 0;
                            st.learner.clear_warp_escalation_after_recovery();
                            st.snapshot.state = "active";
                            st.snapshot.diagnosis = NetworkDiagnosis::DpiBypassActive;
                            st.snapshot.recommend_warp = false;
                            st.snapshot.mutations_count = 0;
                            vela_dpi::sys::emit_log(
                                0,
                                "autopilot: live DPI traffic recovered; cleared warp_recommended banner",
                            );
                            let diag_cb_call = st
                                .diag_cb
                                .clone()
                                .map(|cb| (cb, NetworkDiagnosis::DpiBypassActive));
                            (None, diag_cb_call, None)
                        } else {
                            (None, None, None)
                        }
                    }
                    Some(false) => {
                        st.healthy_recovery_ticks = 0;
                        (None, None, None)
                    }
                    None => (None, None, None),
                }
            } else {
                (None, None, None)
            }
        };

        if let Some((cb, preset, cascade)) = apply_call {
            cb(preset, &cascade);
        }
        if let Some((dcb, diag)) = diag_call {
            dcb(diag);
        }
        if let Some((probe_id, store_path, local_store, probe_cfg, cancel_rx)) = silent_rescan {
            self.spawn_screening_task(probe_id, store_path, local_store, probe_cfg, cancel_rx);
        }

        self.state.lock().snapshot.to_json()
    }
}

fn apply_screening_result(
    state_arc: &Arc<Mutex<CoordinatorState>>,
    gen_arc: &Arc<AtomicU64>,
    probe_id: u64,
    store_path: &Path,
    local_store: TripletStore,
    res: ScreeningResult,
) -> Option<(
    Option<(ApplyCascadeCallback, DpiProfilePreset, Vec<DpiStrategyGenome>)>,
    Option<DiagnosisCallback>,
    Option<YoutubeProxyCallback>,
)> {
    let mut st = state_arc.lock();
    if gen_arc.load(Ordering::Acquire) != probe_id {
        return None;
    }
    let _ = local_store.save_to_path(store_path);
    st.store = local_store;
    st.cancel_tx = None;
    st.healthy_recovery_ticks = 0;
    st.snapshot.diagnosis = res.diagnosis;
    st.snapshot.active_preset = res.winning_preset;
    st.snapshot.active_label = res
        .winning_cascade
        .first()
        .map(|g| g.label.clone())
        .unwrap_or_default();
    st.snapshot.synthesized_args = res.synthesized_args;
    st.snapshot.tspu_profile = res.tspu_profile;
    st.snapshot.score_bps = res.score_bps;
    st.snapshot.handshake_ms = res.handshake_ms;
    st.snapshot.probe_rx_bytes = res.probe_rx_bytes;
    st.snapshot.recommend_warp = res.recommend_warp;
    st.snapshot.from_cache = res.from_cache;
    st.snapshot.elapsed_ms = res.elapsed_ms;
    st.snapshot.cached_triplets = st.store.entry_count();
    let diag_cb = st.diag_cb.clone();
    let yt_cb = st.yt_proxy_cb.clone();

    let apply = match res.diagnosis {
        NetworkDiagnosis::DpiBypassActive => {
            st.snapshot.state = "active";
            st.learner
                .reset_baseline(res.winning_preset, res.winning_cascade.clone());
            st.snapshot.mutations_count = 0;
            if vela_dpi::current_dpi_user_overrides().has_custom_dsl() {
                None
            } else {
                st.apply_cb
                    .clone()
                    .map(|cb| (cb, res.winning_preset, res.winning_cascade))
            }
        }
        NetworkDiagnosis::Offline => {
            st.snapshot.state = "offline";
            None
        }
        NetworkDiagnosis::TspuThrottled16Kb
        | NetworkDiagnosis::TspuHardBlock
        | NetworkDiagnosis::RegionalWhitelist => {
            st.snapshot.state = "warp_recommended";
            None
        }
        NetworkDiagnosis::Idle | NetworkDiagnosis::Probing => {
            st.snapshot.state = "idle";
            None
        }
    };
    Some((apply, diag_cb, yt_cb))
}

fn escape_json(raw: &str) -> String {
    crate::probe::escape_json_str(raw)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_json_contains_expected_fields() {
        let ctrl = AutopilotController::new();
        let json = ctrl.tick_and_snapshot_json(DpiCounterSample::default(), true);
        assert!(json.contains("\"state\":\"idle\""));
        assert!(json.contains("\"recommendWarp\":false"));
        assert!(json.contains("\"cachedTriplets\":0"));
    }

    #[test]
    fn clear_cache_resets_snapshot_and_removes_persisted_store() {
        use crate::triplet_store::StrategyTripletRecord;

        let ctrl = AutopilotController::new();
        let tmp = std::env::temp_dir().join("vela_autopilot_clear_test.tsv");
        {
            let mut st = ctrl.state.lock();
            st.store_path = Some(tmp.clone());
            st.store.record_success(StrategyTripletRecord {
                network_key: "wifi:test".to_owned(),
                isp_asn: "AS64512".to_owned(),
                preset: DpiProfilePreset::AutoBalanced,
                genome: DpiProfilePreset::AutoBalanced.build_cascade()[0].clone(),
                score_bps: 2_000_000,
                handshake_ms: 45,
                updated_epoch_ms: 1_000,
                consecutive_failures: 0,
                verified_yt_proxy_v4: None,
                synthesized_dsl: String::new(),
                tspu_signature: String::new(),
            });
            let _ = st.store.save_to_path(&tmp);
            st.snapshot.state = "active";
            st.snapshot.from_cache = true;
            st.snapshot.recommend_warp = true;
            st.snapshot.cached_triplets = st.store.entry_count();
        }
        assert!(tmp.exists());
        ctrl.clear_cache();
        assert!(!tmp.exists());
        let json = ctrl.tick_and_snapshot_json(DpiCounterSample::default(), true);
        assert!(json.contains("\"state\":\"idle\""));
        assert!(json.contains("\"fromCache\":false"));
        assert!(json.contains("\"recommendWarp\":false"));
        assert!(json.contains("\"cachedTriplets\":0"));
    }

    #[test]
    fn concurrent_probe_custom_strategy_json_handles_malformed_without_deadlock() {
        use std::sync::Arc;

        let ctrl = Arc::new(AutopilotController::new());
        let mut joins = Vec::new();
        for i in 0..4 {
            let c = Arc::clone(&ctrl);
            joins.push(std::thread::spawn(move || {
                let bad = format!("-m{} -r1+s", 9 + i);
                let out = c.probe_custom_strategy_json(&bad, false, 2_000);
                assert!(out.contains("\"ok\":false"), "unexpected output: {out}");
                assert!(out.contains("tlsminor"), "expected tlsminor error: {out}");
            }));
        }
        for j in joins {
            j.join().expect("worker thread must complete without deadlock");
        }
    }

    #[test]
    fn parse_custom_probe_envelope_handles_plain_and_v2_domains_payload() {
        let (a1, d1) = parse_custom_probe_envelope("-r1+s -s0+sm");
        assert_eq!(a1, "-r1+s -s0+sm");
        assert!(d1.is_empty());

        let (a2, d2) =
            parse_custom_probe_envelope("__VELA_PROBE_V2__\n-r1+s -s0+sm\nwww.youtube.com, discord.com, ");
        assert_eq!(a2, "-r1+s -s0+sm");
        assert_eq!(d2, vec!["www.youtube.com", "discord.com"]);

        let ctrl = AutopilotController::new();
        let out = ctrl.probe_custom_strategy_json(
            "__VELA_PROBE_V2__\n-m9 -r1+s\nwww.youtube.com,discord.com",
            false,
            2_000,
        );
        assert!(out.contains("\"ok\":false"), "unexpected: {out}");
        assert!(out.contains("\"domainsTotal\":0"), "unexpected: {out}");
        assert!(out.contains("\"domains\":[]"), "unexpected: {out}");
        assert!(out.contains("tlsminor"), "unexpected: {out}");
    }

    #[test]
    fn warp_recommended_recovers_to_active_after_two_clean_healthy_ticks() {
        let ctrl = AutopilotController::new();
        let diags = Arc::new(Mutex::new(Vec::<NetworkDiagnosis>::new()));
        let diags_cb = Arc::clone(&diags);
        ctrl.set_diagnosis_callback(Arc::new(move |diag| {
            diags_cb.lock().push(diag);
        }));
        {
            let mut st = ctrl.state.lock();
            st.snapshot.state = "warp_recommended";
            st.snapshot.diagnosis = NetworkDiagnosis::TspuHardBlock;
            st.snapshot.recommend_warp = true;
            st.snapshot.mutations_count = 3;
        }

        // Baseline capture tick + first healthy tick must keep warp_recommended (hysteresis)
        let mut s = DpiCounterSample::default();
        let j0 = ctrl.tick_and_snapshot_json(s, true);
        assert!(j0.contains("\"state\":\"warp_recommended\""));

        s.total_connections += 3;
        s.handshake_ok += 3;
        let j1 = ctrl.tick_and_snapshot_json(s, true);
        assert!(j1.contains("\"state\":\"warp_recommended\""));
        assert!(j1.contains("\"recommendWarp\":true"));

        // Any failure resets recovery streak
        s.total_connections += 1;
        s.tls_blackhole_count += 1;
        let j_fail = ctrl.tick_and_snapshot_json(s, true);
        assert!(j_fail.contains("\"state\":\"warp_recommended\""));

        // First clean healthy tick after failure still holds
        s.total_connections += 2;
        s.handshake_ok += 2;
        let j2 = ctrl.tick_and_snapshot_json(s, true);
        assert!(j2.contains("\"state\":\"warp_recommended\""));

        // Second consecutive clean healthy tick recovers cleanly
        s.total_connections += 2;
        s.handshake_ok += 2;
        let j3 = ctrl.tick_and_snapshot_json(s, true);
        assert!(j3.contains("\"state\":\"active\""), "unexpected: {j3}");
        assert!(j3.contains("\"diagnosis\":\"dpi_bypass_active\""), "unexpected: {j3}");
        assert!(j3.contains("\"recommendWarp\":false"), "unexpected: {j3}");
        assert!(j3.contains("\"mutationsCount\":0"), "unexpected: {j3}");
        assert_eq!(*diags.lock(), vec![NetworkDiagnosis::DpiBypassActive]);

        // RegionalWhitelist must NOT auto-clear on healthy ticks
        {
            let mut st = ctrl.state.lock();
            st.snapshot.state = "warp_recommended";
            st.snapshot.diagnosis = NetworkDiagnosis::RegionalWhitelist;
            st.snapshot.recommend_warp = true;
            st.healthy_recovery_ticks = 0;
        }
        for _ in 0..3 {
            s.total_connections += 3;
            s.handshake_ok += 3;
            let j_wl = ctrl.tick_and_snapshot_json(s, true);
            assert!(j_wl.contains("\"state\":\"warp_recommended\""), "unexpected: {j_wl}");
            assert!(j_wl.contains("\"diagnosis\":\"regional_whitelist\""), "unexpected: {j_wl}");
        }

        // Active HTTP/2 keep-alive streaming (d_ok == 0, rx_bytes >= 65_536 per tick) must also recover
        {
            let mut st = ctrl.state.lock();
            st.snapshot.state = "warp_recommended";
            st.snapshot.diagnosis = NetworkDiagnosis::TspuHardBlock;
            st.snapshot.recommend_warp = true;
            st.snapshot.mutations_count = 3;
            st.healthy_recovery_ticks = 0;
        }
        s.rx_bytes += 131_072;
        let j_stream1 = ctrl.tick_and_snapshot_json(s, true);
        assert!(j_stream1.contains("\"state\":\"warp_recommended\""), "unexpected: {j_stream1}");
        s.rx_bytes += 131_072;
        let j_stream2 = ctrl.tick_and_snapshot_json(s, true);
        assert!(j_stream2.contains("\"state\":\"active\""), "unexpected: {j_stream2}");
        assert!(j_stream2.contains("\"diagnosis\":\"dpi_bypass_active\""), "unexpected: {j_stream2}");
        assert!(j_stream2.contains("\"recommendWarp\":false"), "unexpected: {j_stream2}");
    }
}

fn parse_custom_probe_envelope_v2(raw: &str) -> (&str, Vec<String>, bool) {
    if let Some(rest) = raw.strip_prefix("__VELA_PROBE_V2__\n") {
        let (args_line, domains_line) = rest.rsplit_once('\n').unwrap_or((rest, ""));
        let domains = domains_line
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .take(24)
            .map(str::to_owned)
            .collect();
        (args_line.trim(), domains, true)
    } else {
        (raw, Vec::new(), false)
    }
}

#[cfg(test)]
fn parse_custom_probe_envelope(raw: &str) -> (&str, Vec<String>) {
    let (args, domains, _) = parse_custom_probe_envelope_v2(raw);
    (args, domains)
}

#[cfg(test)]
mod pack_v29_tests {
    use super::*;

    #[test]
    fn probe_envelope_v2_uses_last_newline_for_multiline_args() {
        let raw = "__VELA_PROBE_V2__\n-r1+s\n-s0+sm\nyoutube.com,googlevideo.com";
        let (args, domains, is_v2) = parse_custom_probe_envelope_v2(raw);
        assert!(is_v2);
        assert_eq!(args, "-r1+s\n-s0+sm");
        assert_eq!(domains, vec!["youtube.com", "googlevideo.com"]);
    }

    #[test]
    fn escape_json_str_escapes_control_characters() {
        let escaped = crate::probe::escape_json_str("a\"b\\c\nd\re\t\u{0007}");
        assert!(escaped.contains("\\\""));
        assert!(escaped.contains("\\\\"));
        assert!(escaped.contains("\\n"));
        assert!(escaped.contains("\\r"));
        assert!(escaped.contains("\\t"));
        assert!(escaped.contains("\\u0007"));
    }
}
