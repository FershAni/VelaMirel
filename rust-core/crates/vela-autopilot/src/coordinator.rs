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
    screen_for_session,
};
use crate::triplet_store::TripletStore;
use crate::runtime_quality::{Decision, Health, QualityWatch, Response};

const AUTO_RESCAN_COOLDOWN_MS: u64 = 90_000;

pub type ApplyCascadeCallback =
    Arc<dyn Fn(DpiProfilePreset, bool, &[DpiStrategyGenome]) -> bool + Send + Sync>;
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
    pub active_since: Option<Instant>,
    pub decision: Decision,
    pub runtime_health: Health,
    pub history: crate::connection_quality::ConnectionQuality,
    pub history_scope: &'static str,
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
            active_since: None,
            decision: Decision::None,
            runtime_health: Health::Unknown,
            history: Default::default(),
            history_scope: "",
        }
    }
}

impl AutopilotSnapshot {
    fn clear_measurements(&mut self) {
        self.history = Default::default();
        self.history_scope = "";
        self.score_bps = 0;
        self.handshake_ms = 0;
        self.probe_rx_bytes = 0;
        self.elapsed_ms = 0;
        self.from_cache = false;
        self.active_since = None;
    }

    pub fn to_json(&self) -> String {
        self.json_with_video(None)
    }

    fn json_with_video(&self, video: Option<vela_dpi::engine::VideoTcpSample>) -> String {
        let (action, reason) = self.decision.codes();
        let seen = self.state == "active" && self.active_since.is_some_and(vela_dpi::video_tcp_seen_since);
        let detail = video
            .filter(|v| seen && self.active_since.is_some_and(|since| v.started > since))
            .and_then(|v| {
                let age = v.last.elapsed().as_millis();
                (age < 30_000).then(|| format!(
                    ",\"videoTcpBytes\":{},\"videoTcpActiveSeconds\":{},\"videoTcpGapSeconds\":{},\"videoTcpAgeMs\":{}",
                    v.bytes, v.active_seconds, v.gap_seconds, age,
                ))
            })
            .unwrap_or_default();
        format!(
            "{{\"state\":\"{}\",\"diagnosis\":\"{}\",\"activeLabel\":\"{}\",\"activePresetCode\":{},\"scoreBps\":{},\"handshakeMs\":{},\"probeRxBytes\":{},\"recommendWarp\":{},\"fromCache\":{},\"mutationsCount\":{},\"elapsedMs\":{},\"cachedTriplets\":{},\"networkKey\":\"{}\",\"ispAsn\":\"{}\",\"synthesizedArgs\":\"{}\",\"tspuProfile\":\"{}\",\"videoTcpSeen\":{}{},\"decisionAction\":\"{}\",\"decisionReason\":\"{}\",\"runtimeHealth\":\"{}\",\"historyScope\":\"{}\",\"historySamples\":{},\"historyFailures\":{},\"historyRating\":{}}}",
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
            escape_json(crate::quality_scope::public_tag(&self.isp_asn)),
            escape_json(&self.synthesized_args),
            escape_json(&self.tspu_profile),
            seen,
            detail,
            action,
            reason,
            self.runtime_health.code(),
            self.history_scope,
            self.history.count(),
            self.history.failures(),
            self.history.rating().map_or(-1, i16::from),
        )
    }
}

#[derive(Clone, Copy, Default)]
enum Recheck {
    #[default]
    Available,
    Pending(Instant),
    Spent,
}

impl Recheck {
    fn schedule(&mut self, now: Instant) {
        if matches!(self, Self::Available) {
            *self = Self::Pending(now + std::time::Duration::from_secs(10));
        }
    }

    fn due(self, now: Instant) -> bool {
        matches!(self, Self::Pending(deadline) if now >= deadline)
    }
}

struct CoordinatorState {
    recheck: Recheck,
    store_path: Option<PathBuf>,
    store_dirty: bool,
    store: TripletStore,
    learner: StrategyGenomeLearner,
    quality: QualityWatch,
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

fn epoch_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default().as_millis() as u64
}

impl CoordinatorState {
    fn clear_decision(&mut self) {
        self.quality = QualityWatch::default();
        self.healthy_recovery_ticks = 0;
        self.snapshot.decision = Decision::None;
        self.snapshot.runtime_health = Health::Unknown;
    }

    fn rejected_change(&mut self) {
        self.clear_decision();
        self.snapshot.clear_measurements();
        self.snapshot.state = "inconclusive";
        self.snapshot.diagnosis = NetworkDiagnosis::CheckIncomplete;
        self.snapshot.active_label.clear();
        self.snapshot.synthesized_args.clear();
        self.snapshot.tspu_profile.clear();
        self.snapshot.recommend_warp = false;
        self.snapshot.mutations_count = 0;
        self.recheck = Recheck::Spent;
        if let Some(tx) = self.cancel_tx.take() {
            let _ = tx.send(true);
        }
        vela_dpi::sys::emit_log(1, "autopilot: configuration not applied");
    }

    fn runtime_change(&mut self, cascade: &[DpiStrategyGenome], decision: Decision) {
        // A scheduled retry belongs to the old configuration.
        self.recheck = Recheck::Available;
        self.snapshot.clear_measurements();
        self.snapshot.tspu_profile.clear();
        self.snapshot.active_label = cascade.first().map(|g| g.label.clone()).unwrap_or_default();
        self.snapshot.synthesized_args = vela_dpi::format_cascade_as_dsl(cascade);
        self.snapshot.decision = decision;
    }
}

/// Global-friendly Autopilot coordinator owning an async probe runtime and persistent `TripletStore`.
pub struct AutopilotController {
    boot: Instant,
    probe_gen: Arc<AtomicU64>,
    // Serializes network transitions with synchronous engine callbacks. Callbacks
    // must not re-enter coordinator methods that take this lock.
    transition: Arc<Mutex<()>>,
    state: Arc<Mutex<CoordinatorState>>,
    runtime: Mutex<Option<Runtime>>,
    tls_client: Arc<ClientConfig>,
    dns_resolver: Arc<vela_dns::SmartDnsResolver>,
    dpi_only_check: Option<fn() -> bool>,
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
            transition: Arc::new(Mutex::new(())),
            state: Arc::new(Mutex::new(CoordinatorState {
                recheck: Recheck::Available,
                store_path: None,
                store_dirty: false,
                store: TripletStore::new(),
                learner: StrategyGenomeLearner::new(default_preset, default_preset.build_cascade()),
                quality: QualityWatch::default(),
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
            dpi_only_check: None,
        }
    }

    pub fn with_dpi_only_check(mut self, check: fn() -> bool) -> Self {
        self.dpi_only_check = Some(check);
        self
    }

    fn can_overlap_control_dns(&self, network_key: &str) -> bool {
        network_key.ends_with("_vpn") && self.dpi_only_check.is_some_and(|check| check())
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

    /// End the current automatic session without tearing down flows or deleting triplets.
    pub fn cancel_probe(&self) {
        let _transition = self.transition.lock();
        self.cancel_session();
    }

    // The caller owns transition, including when a monitor changes ownership.
    fn cancel_session(&self) {
        self.probe_gen.fetch_add(1, Ordering::AcqRel);
        crate::probe::clear_probe_dns_cache();
        let mut st = self.state.lock();
        st.recheck = Recheck::Available;
        if let Some(tx) = st.cancel_tx.take() {
            let _ = tx.send(true);
        }
        st.quality = QualityWatch::default();
        st.healthy_recovery_ticks = 0;
        // A monitor can keep ticking for a manual network profile. It must not
        // evaluate, mutate or rescan the previous session from those counters.
        st.snapshot = AutopilotSnapshot {
            cached_triplets: st.store.entry_count(),
            ..AutopilotSnapshot::default()
        };
        let yt_cb = st.yt_proxy_cb.clone();
        drop(st);
        // A manual profile must not inherit the previous network's temporary
        // redirect. A subsequent warm start can restore its own verified entry.
        if let Some(cb) = yt_cb {
            cb(None);
        }
    }

    /// Cancels any active probe, deletes the persisted store file, and clears in-memory triplets.
    pub fn clear_cache(&self) {
        let _transition = self.transition.lock();
        self.probe_gen.fetch_add(1, Ordering::AcqRel);
        crate::probe::clear_probe_dns_cache();
        self.dns_resolver.clear_cache();
        let yt_cb = {
            let mut st = self.state.lock();
            if let Some(tx) = st.cancel_tx.take() {
                let _ = tx.send(true);
            }
            if let Some(path) = st.store_path.as_ref() {
                let _ = std::fs::remove_file(path);
            }
            st.store = TripletStore::new();
            st.quality = QualityWatch::default();
            st.recheck = Recheck::Available;
            st.store_path = None;
            st.store_dirty = false;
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
        let mut probe_cfg =
            ProbeConfig::production_default(network_key, isp_asn, is_mobile, preferred_preset);
        probe_cfg.force_rescan = force_rescan;
        let (probe_id, store_snapshot, cancel_rx) = self.begin_probe(store_path, &probe_cfg);
        self.spawn_screening_task(
            probe_id,
            store_path.to_path_buf(),
            store_snapshot,
            probe_cfg,
            cancel_rx,
        );
    }

    fn begin_probe(
        &self,
        store_path: &Path,
        cfg: &ProbeConfig,
    ) -> (u64, TripletStore, watch::Receiver<bool>) {
        let _transition = self.transition.lock();
        let probe_id = self.probe_gen.fetch_add(1, Ordering::AcqRel) + 1;
        let (cancel_tx, cancel_rx) = watch::channel(false);

        let (initial_apply, initial_yt_cb, store_snapshot) = {
            let mut st = self.state.lock();
            if let Some(prev_tx) = st.cancel_tx.take() {
                let _ = prev_tx.send(true);
            }
            let link_changed = st.snapshot.network_key != cfg.network_key
                || st.snapshot.isp_asn != cfg.isp_asn
                || st.is_mobile != cfg.is_mobile
                || cfg.network_key == "default";
            if cfg.force_rescan || link_changed {
                crate::probe::clear_probe_dns_cache();
            }
            if st.store_path.as_deref() != Some(store_path) {
                st.store = TripletStore::load_from_path(store_path).unwrap_or_default();
                st.store_path = Some(store_path.to_path_buf());
                st.store_dirty = false;
            }
            st.store_dirty |= st.store.retain_current(epoch_ms(), &cfg.network_key, &cfg.isp_asn);
            st.cancel_tx = Some(cancel_tx);
            st.recheck = Recheck::Available;
            st.last_auto_rescan_ms = 0;
            st.healthy_recovery_ticks = 0;
            st.is_mobile = cfg.is_mobile;
            st.preferred_preset = cfg.preferred_preset;
            st.quality = QualityWatch::default();
            st.snapshot = AutopilotSnapshot {
                state: "probing",
                diagnosis: NetworkDiagnosis::Probing,
                active_preset: cfg.preferred_preset,
                network_key: cfg.network_key.clone(),
                isp_asn: cfg.isp_asn.clone(),
                cached_triplets: st.store.entry_count(),
                ..AutopilotSnapshot::default()
            };

            let manual = vela_dpi::has_custom_dpi_overrides();
            let warm_hit = if cfg.force_rescan || manual || st.apply_cb.is_none() {
                None
            } else {
                st.store.lookup_exact(&cfg.network_key, &cfg.isp_asn)
                    .filter(|r| r.consecutive_failures == 0
                        && (crate::quality_scope::scope(&r.network_key, &r.isp_asn) == crate::quality_scope::Scope::Legacy
                            || (r.quality.last_success() && epoch_ms().saturating_sub(r.updated_epoch_ms) < 6 * 60 * 60 * 1000)))
                    .cloned()
            };

            let (immediate_cb, immediate_yt) = if let Some(ref hit) = warm_hit {
                let cascade = hit.restored_cascade();
                st.learner.reset_baseline(hit.preset, cascade.clone());
                st.snapshot.active_label = hit.genome.label.clone();
                st.snapshot.active_preset = hit.preset;
                st.snapshot.score_bps = hit.score_bps;
                st.snapshot.handshake_ms = hit.handshake_ms;
                st.snapshot.from_cache = true;
                st.snapshot.synthesized_args = vela_dpi::format_cascade_as_dsl(&cascade);
                st.snapshot.tspu_profile = hit.tspu_signature.clone();
                (
                    st.apply_cb.clone().map(|cb| (cb, hit.preset, cascade)),
                    st.yt_proxy_cb.clone().map(|cb| (cb, hit.verified_yt_proxy_v4)),
                )
            } else {
                st.learner.reset_baseline(cfg.preferred_preset, cfg.preferred_preset.build_cascade());
                let clear = st.yt_proxy_cb.clone().filter(|_| link_changed || manual).map(|cb| (cb, None));
                (None, clear)
            };

            (immediate_cb, immediate_yt, st.store.clone())
        };

        let accepted = !vela_dpi::has_custom_dpi_overrides()
            && initial_apply.is_none_or(|(cb, preset, cascade)| cb(preset, cfg.is_mobile, &cascade));
        if !accepted {
            let mut st = self.state.lock();
            st.learner.reset_baseline(cfg.preferred_preset, cfg.preferred_preset.build_cascade());
            st.snapshot.clear_measurements();
            st.snapshot.active_preset = cfg.preferred_preset;
            st.snapshot.active_label.clear();
            st.snapshot.tspu_profile.clear();
            st.snapshot.synthesized_args.clear();
        }
        if let Some((ycb, ip)) = initial_yt_cb {
            ycb(if accepted { ip } else { None });
        }

        (probe_id, store_snapshot, cancel_rx)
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
        let transition = Arc::clone(&self.transition);
        let tls_client = Arc::clone(&self.tls_client);
        let dns_resolver = Arc::clone(&self.dns_resolver);
        let overlap = self.can_overlap_control_dns(&probe_cfg.network_key);

        handle.spawn(async move {
            let res = screen_for_session(
                &probe_cfg,
                &mut local_store,
                tls_client,
                Some(&dns_resolver),
                cancel_rx,
                overlap,
            )
            .await;

            apply_screening_result(
                &transition, &state_arc, &gen_arc, probe_id, &store_path, local_store, res,
            );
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
    fn prepare_rescan(
        &self, st: &mut CoordinatorState, path: PathBuf,
    ) -> (u64, PathBuf, TripletStore, ProbeConfig, watch::Receiver<bool>) {
        let probe_id = self.probe_gen.fetch_add(1, Ordering::AcqRel) + 1;
        let (tx, rx) = watch::channel(false);
        st.cancel_tx = Some(tx);
        let mut cfg = ProbeConfig::production_default(
            &st.snapshot.network_key, &st.snapshot.isp_asn, st.is_mobile, st.preferred_preset,
        );
        cfg.force_rescan = true;
        st.store_dirty |= st.store.retain_current(epoch_ms(), &cfg.network_key, &cfg.isp_asn);
        (probe_id, path, st.store.clone(), cfg, rx)
    }

    /// Lower bound for sampling video flows. The snapshot rechecks it after transitions.
    pub fn video_active_since(&self) -> Option<Instant> {
        let st = self.state.lock();
        st.snapshot
            .active_since
            .filter(|_| st.snapshot.state == "active")
    }

    pub fn tick_and_snapshot_json(&self, sample: DpiCounterSample, auto_enabled: bool) -> String {
        // Never feed display-only data to the learner, checkpoint or quality watch.
        let mut sample = sample;
        let video = sample.video_tcp.take();
        let _transition = self.transition.lock();
        let now_ms = self.boot.elapsed().as_millis() as u64;
        let mut restoring = false;
        let (apply_call, diag_call, silent_rescan) = {
            let mut st = self.state.lock();
            if !auto_enabled || vela_dpi::has_custom_dpi_overrides() {
                if st.snapshot.state != "idle" || st.cancel_tx.is_some() {
                    drop(st);
                    self.cancel_session();
                    st = self.state.lock();
                }
                return st.snapshot.to_json();
            }
            let observation = if st.snapshot.state == "active" || st.snapshot.state == "warp_recommended" {
                let (health, observation) = st.quality.observe(sample, now_ms);
                st.snapshot.runtime_health = health;
                observation
            } else {
                Response::Evaluate
            };
            // Only the current session can own a checkpoint. Do not mix the
            // candidate's counters with the learner's next evaluation.
            if let Response::Restore(previous) = observation {
                let preset = st.snapshot.active_preset;
                let Some(cb) = st.apply_cb.clone() else {
                    st.rejected_change();
                    return st.snapshot.to_json();
                };
                restoring = true;
                (Some((cb, preset, st.is_mobile, previous)), None, None)
            } else if !matches!(observation, Response::Evaluate) {
                st.learner.reanchor(sample);
                st.healthy_recovery_ticks = 0;
                if matches!(observation, Response::Confirm) {
                    st.snapshot.decision = Decision::Confirmed;
                }
                (None, None, None)
            } else if st.cancel_tx.is_none() && st.recheck.due(Instant::now())
                && matches!(st.snapshot.state, "active" | "inconclusive")
                && let Some(path) = st.store_path.clone()
            {
                st.recheck = Recheck::Spent;
                st.learner.reanchor(sample);
                if st.snapshot.state == "inconclusive" {
                    st.snapshot.state = "probing";
                    st.snapshot.diagnosis = NetworkDiagnosis::Probing;
                    st.snapshot.tspu_profile.clear();
                    st.snapshot.probe_rx_bytes = 0;
                    st.snapshot.elapsed_ms = 0;
                }
                vela_dpi::sys::emit_log(0, "autopilot: retrying incomplete check once");
                (None, None, Some(self.prepare_rescan(&mut st, path)))
            } else if st.snapshot.state == "active" && st.cancel_tx.is_some() {
                // Incomplete background checks leave the current profile active.
                // Don't replay the entire check's traffic on the next idle tick.
                st.learner.reanchor(sample);
                (None, None, None)
            } else if st.snapshot.state == "active" {
                let mut previous = (st.quality.current_is_verified(now_ms) && st.apply_cb.is_some())
                    .then(Vec::new);
                let decision = st.learner.monitor_tick(sample, now_ms, previous.as_mut());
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
                let guarded = decision.mutated && !decision.recommend_warp_rescue && previous.is_some();
                let apply = if decision.mutated {
                    let Some(cb) = st.apply_cb.clone() else {
                        st.rejected_change();
                        return st.snapshot.to_json();
                    };
                    let preset = st.snapshot.active_preset;
                    let action = if decision.reason == "anti_16kb_mutated" {
                        Decision::AdjustedData
                    } else {
                        Decision::AdjustedHandshake
                    };
                    st.quality.adjusted(if guarded { previous } else { None }, now_ms);
                    st.runtime_change(&decision.active_cascade, action);
                    Some((cb, preset, st.is_mobile, decision.active_cascade))
                } else {
                    None
                };
                let rescan = if !guarded && decision.request_silent_rescan
                    && !decision.recommend_warp_rescue
                    && st.cancel_tx.is_none()
                    && (st.last_auto_rescan_ms == 0
                        || now_ms.saturating_sub(st.last_auto_rescan_ms) >= AUTO_RESCAN_COOLDOWN_MS)
                    && let Some(store_path) = st.store_path.clone()
                {
                    st.last_auto_rescan_ms = now_ms;
                    st.recheck = Recheck::Available;
                    vela_dpi::sys::emit_log(
                        0,
                        &format!(
                            "autopilot: silent background rescan triggered ({})",
                            decision.reason
                        ),
                    );
                    Some(self.prepare_rescan(&mut st, store_path))
                } else {
                    None
                };
                (apply, diag_cb_call, rescan)
            } else if st.snapshot.state == "warp_recommended"
                && st.snapshot.diagnosis != NetworkDiagnosis::RegionalWhitelist
            {
                match st.learner.observe_recovery_tick(sample) {
                    Some(true) => {
                        st.healthy_recovery_ticks = st.healthy_recovery_ticks.saturating_add(1);
                        if st.healthy_recovery_ticks >= 2 {
                            st.healthy_recovery_ticks = 0;
                            st.learner.clear_warp_escalation_after_recovery();
                            st.quality = QualityWatch::default();
                            st.snapshot.decision = Decision::Recovered;
                            // Recovery is based on live traffic, not the failed probe.
                            st.snapshot.tspu_profile.clear();
                            st.snapshot.probe_rx_bytes = 0;
                            st.snapshot.elapsed_ms = 0;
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
                    Some(false) | None => {
                        st.healthy_recovery_ticks = 0;
                        (None, None, None)
                    }
                }
            } else {
                (None, None, None)
            }
        };

        let applied_change = apply_call.is_some();
        if let Some((cb, preset, is_mobile, cascade)) = apply_call {
            if !cb(preset, is_mobile, &cascade) {
                self.probe_gen.fetch_add(1, Ordering::AcqRel);
                let mut st = self.state.lock();
                st.rejected_change();
                return st.snapshot.to_json();
            }
            if restoring {
                // Commit only after the engine has actually installed the checkpoint.
                let mut st = self.state.lock();
                st.runtime_change(&cascade, Decision::Restored);
                st.learner.reset_baseline(preset, cascade);
                st.learner.reanchor(sample);
                st.snapshot.mutations_count = 0;
            }
            let (action, reason) = self.state.lock().snapshot.decision.codes();
            vela_dpi::sys::emit_log(0, &format!("autopilot: action={action} reason={reason}"));
        }
        if let Some((dcb, diag)) = diag_call {
            dcb(diag);
        }
        if let Some((probe_id, store_path, local_store, probe_cfg, cancel_rx)) = silent_rescan {
            self.spawn_screening_task(probe_id, store_path, local_store, probe_cfg, cancel_rx);
        }

        let mut st = self.state.lock();
        if st.snapshot.state != "active" {
            st.snapshot.active_since = None;
        } else if st.snapshot.active_since.is_none() || applied_change {
            st.snapshot.active_since = Some(Instant::now());
        }
        st.snapshot.json_with_video(video)
    }
}

fn apply_screening_result(
    transition: &Mutex<()>,
    state_arc: &Arc<Mutex<CoordinatorState>>,
    gen_arc: &Arc<AtomicU64>,
    probe_id: u64,
    store_path: &Path,
    local_store: TripletStore,
    res: ScreeningResult,
) {
    let _transition = transition.lock();
    let diag = res.diagnosis;
    let yt_proxy = res.verified_youtube_proxy_v4;
    let mut st = state_arc.lock();
    if gen_arc.load(Ordering::Acquire) != probe_id {
        return;
    }
    if vela_dpi::has_custom_dpi_overrides() {
        st.rejected_change();
        return;
    }
    if matches!(diag, NetworkDiagnosis::DnsFailed | NetworkDiagnosis::CheckIncomplete)
        || (diag == NetworkDiagnosis::Offline && st.snapshot.state == "active")
    {
        st.recheck.schedule(Instant::now());
        // A silent test never switched the engine away from the working cascade.
        // Keep its metrics, learner and disk cache if this test measured nothing.
        if st.snapshot.state != "probing" {
            st.cancel_tx = None;
            st.snapshot.decision = Decision::Kept;
            vela_dpi::sys::emit_log(1, "autopilot: inconclusive background check; keeping current strategy");
            return;
        }
    } else {
        st.recheck = Recheck::Available;
    }
    // Do not publish a result to disk, the status snapshot, or the video
    // callback until the receiving engine accepted it. Keep transition held.
    if diag == NetworkDiagnosis::DpiBypassActive {
        let Some(cb) = st.apply_cb.clone() else {
            st.rejected_change();
            return;
        };
        let is_mobile = st.is_mobile;
        drop(st);
        let accepted = cb(res.winning_preset, is_mobile, &res.winning_cascade);
        st = state_arc.lock();
        if !accepted {
            st.rejected_change();
            return;
        }
    }
    let provider = crate::quality_scope::scope(&st.snapshot.network_key, &st.snapshot.isp_asn);
    let persistent = !matches!(provider, crate::quality_scope::Scope::Connection | crate::quality_scope::Scope::Invalid);
    let write = st.store_dirty || (persistent && (st.store != local_store || !store_path.is_file()));
    st.store_dirty = write && local_store.save_to_path(store_path).is_err();
    let stored = persistent && !st.store_dirty;
    if st.store_dirty {
        vela_dpi::sys::emit_log(1, "autopilot: history write failed, using memory only");
    }
    // A recommendation supplies a diagnostic fallback, never an installed
    // cascade. Keep the current session's identity and provenance through
    // recovery, but discard measurements invalidated by the failed check.
    let was_cached = st.snapshot.from_cache;
    st.snapshot.clear_measurements();
    if diag == NetworkDiagnosis::DpiBypassActive
        && let Some(row) = local_store.lookup_exact(&st.snapshot.network_key, &st.snapshot.isp_asn)
        && row.quality.count() > 0
        && row.preset == res.winning_preset && row.restored_cascade() == res.winning_cascade
    {
        st.snapshot.history = row.quality;
        st.snapshot.history_scope = if stored { "provider" } else { "memory" };
    }
    st.store = local_store;
    st.cancel_tx = None;
    st.clear_decision();
    st.snapshot.diagnosis = res.diagnosis;
    st.snapshot.tspu_profile = res.tspu_profile;
    st.snapshot.probe_rx_bytes = res.probe_rx_bytes;
    st.snapshot.recommend_warp = res.recommend_warp;
    st.snapshot.elapsed_ms = res.elapsed_ms;
    st.snapshot.cached_triplets = st.store.entry_count();
    let diag_cb = st.diag_cb.clone();
    let yt_cb = st.yt_proxy_cb.clone();

    match res.diagnosis {
        NetworkDiagnosis::DpiBypassActive => {
            st.snapshot.state = "active";
            st.snapshot.active_preset = res.winning_preset;
            st.snapshot.active_label = res
                .winning_cascade
                .first()
                .map(|g| g.label.clone())
                .unwrap_or_default();
            st.snapshot.synthesized_args = res.synthesized_args;
            st.snapshot.score_bps = res.score_bps;
            st.snapshot.handshake_ms = res.handshake_ms;
            st.snapshot.from_cache = res.from_cache;
            st.learner
                .reset_baseline(res.winning_preset, res.winning_cascade.clone());
            st.snapshot.mutations_count = 0;
            st.snapshot.decision = Decision::Selected;
        }
        NetworkDiagnosis::DnsFailed | NetworkDiagnosis::CheckIncomplete => {
            st.snapshot.state = "inconclusive";
            st.snapshot.from_cache = was_cached;
        }
        NetworkDiagnosis::Offline => {
            st.snapshot.state = "offline";
            st.snapshot.active_label.clear();
            st.snapshot.synthesized_args.clear();
        }
        NetworkDiagnosis::TspuThrottled16Kb
        | NetworkDiagnosis::TspuHardBlock
        | NetworkDiagnosis::RegionalWhitelist => {
            st.snapshot.state = "warp_recommended";
            st.snapshot.from_cache = was_cached;
        }
        NetworkDiagnosis::Idle | NetworkDiagnosis::Probing => {
            st.snapshot.state = "idle";
        }
    }
    drop(st);
    if let Some(cb) = yt_cb
        && (yt_proxy.is_some() || diag == NetworkDiagnosis::DpiBypassActive)
    {
        cb(yt_proxy);
    }
    if let Some(cb) = diag_cb {
        cb(diag);
    }
    if diag == NetworkDiagnosis::DpiBypassActive {
        state_arc.lock().snapshot.active_since = Some(Instant::now());
    }
}

fn escape_json(raw: &str) -> std::borrow::Cow<'_, str> {
    // UTF-8 bytes above ASCII are never JSON control characters.
    if raw.bytes().any(|b| matches!(b, 0..=31 | b'"' | b'\\')) {
        std::borrow::Cow::Owned(crate::probe::escape_json_str(raw))
    } else {
        std::borrow::Cow::Borrowed(raw)
    }
}

#[cfg(test)]
#[path = "quality_tests.rs"]
mod quality_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_dns_overlap_requires_live_dpi_only_vpn() {
        let ctrl = AutopilotController::new();
        assert!(!ctrl.can_overlap_control_dns("wifi_1_b4_vpn"));
        let ctrl = ctrl.with_dpi_only_check(|| true);
        assert!(ctrl.can_overlap_control_dns("wifi_1_b4_vpn"));
        assert!(ctrl.can_overlap_control_dns("cell_1_b4_vpn"));
        assert!(!ctrl.can_overlap_control_dns("cell_1_b4_standalone"));
        assert!(!ctrl.can_overlap_control_dns("default"));
        let ctrl = ctrl.with_dpi_only_check(|| false);
        assert!(!ctrl.can_overlap_control_dns("cell_1_b4_vpn"));
    }

    #[test]
    fn cancelled_session_stays_idle_on_monitor_ticks() {
        let ctrl = AutopilotController::new();
        ctrl.set_apply_callback(Arc::new(|_, _, _| panic!("cancelled strategy applied")));
        ctrl.set_diagnosis_callback(Arc::new(|_| panic!("cancelled diagnosis applied")));
        for state in ["active", "warp_recommended", "probing", "offline", "inconclusive"] {
            let (tx, rx) = watch::channel(false);
            {
                let mut st = ctrl.state.lock();
                st.cancel_tx = Some(tx);
                st.snapshot = AutopilotSnapshot {
                    state,
                    diagnosis: NetworkDiagnosis::DpiBypassActive,
                    active_label: "old".into(),
                    from_cache: true,
                    recommend_warp: state == "warp_recommended",
                    handshake_ms: 87,
                    network_key: "wifi_previous".into(),
                    synthesized_args: "previous".into(),
                    ..AutopilotSnapshot::default()
                };
            }
            ctrl.cancel_probe();
            assert!(*rx.borrow());
            for enabled in [false, true, true] {
                let status = ctrl.tick_and_snapshot_json(DpiCounterSample::default(), enabled);
                assert_eq!(status, AutopilotSnapshot::default().to_json(), "after {state}");
            }
        }
    }

    #[test]
    fn cancellation_clears_live_video_proxy_but_keeps_warm_start_entry() {
        let ctrl = AutopilotController::new();
        ctrl.set_apply_callback(Arc::new(|_, _, _| true));
        let preset = DpiProfilePreset::AutoBalanced;
        let cfg = ProbeConfig::production_default("wifi_1", "wifi", false, preset);
        let path = std::env::temp_dir().join(format!("vela-cancel-video-{}.tsv", std::process::id()));
        let proxy = Some(Ipv4Addr::new(192, 0, 2, 1));
        let events = Arc::new(Mutex::new(Vec::new()));
        let received = Arc::clone(&events);
        let state = Arc::downgrade(&ctrl.state);
        ctrl.set_youtube_proxy_callback(Arc::new(move |ip| {
            assert!(state.upgrade().unwrap().try_lock().is_some());
            received.lock().push(ip);
        }));
        {
            let mut st = ctrl.state.lock();
            st.store_path = Some(path.clone());
            st.store.record_success(crate::triplet_store::StrategyTripletRecord {
                network_key: cfg.network_key.clone(),
                isp_asn: cfg.isp_asn.clone(),
                preset,
                genome: preset.build_cascade()[0].clone(),
                score_bps: 100,
                handshake_ms: 20,
                updated_epoch_ms: 1000,
                quality: Default::default(),
                consecutive_failures: 0,
                verified_yt_proxy_v4: proxy,
                synthesized_dsl: String::new(),
                backups: None,
                tspu_signature: String::new(),
            });
        }
        let (_, _, cancelled) = ctrl.begin_probe(&path, &cfg);
        ctrl.cancel_probe();
        assert!(*cancelled.borrow());
        assert_eq!(ctrl.state.lock().snapshot.cached_triplets, 1);
        let _restart = ctrl.begin_probe(&path, &cfg);
        assert_eq!(*events.lock(), [proxy, None, proxy]);
    }

    #[test]
    fn handover_clears_previous_metrics_and_rejects_late_results() {
        let ctrl = AutopilotController::new();
        ctrl.set_apply_callback(Arc::new(|_, _, _| panic!("obsolete cascade applied")));
        ctrl.set_youtube_proxy_callback(Arc::new(|ip| assert!(ip.is_none())));
        let diagnoses = Arc::new(Mutex::new(Vec::new()));
        let received = Arc::clone(&diagnoses);
        let transition = Arc::clone(&ctrl.transition);
        ctrl.set_diagnosis_callback(Arc::new(move |diag| {
            assert!(transition.try_lock().is_none());
            received.lock().push(diag);
        }));
        let preset = DpiProfilePreset::AutoBalanced;
        let tmp = std::env::temp_dir().join(format!(
            "vela-autopilot-handover-{}.tsv",
            std::process::id()
        ));
        let path = tmp.as_path();
        assert!(!path.exists());
        let wifi = ProbeConfig::production_default("wifi", "AS1", false, preset);
        let mobile = ProbeConfig::production_default("mobile", "AS1", true, preset);
        let (old_id, old_store, old_cancel) = ctrl.begin_probe(path, &wifi);
        {
            let mut st = ctrl.state.lock();
            st.store.record_success(crate::triplet_store::StrategyTripletRecord {
                network_key: wifi.network_key.clone(),
                isp_asn: wifi.isp_asn.clone(),
                preset,
                genome: preset.build_cascade()[0].clone(),
                score_bps: 700,
                handshake_ms: 80,
                updated_epoch_ms: 1000,
                quality: Default::default(),
                consecutive_failures: 0,
                verified_yt_proxy_v4: None,
                synthesized_dsl: "previous args".into(),
                backups: None,
                tspu_signature: "previous profile".into(),
            });
            st.snapshot.active_label = "previous result".into();
            st.snapshot.synthesized_args = "previous args".into();
            st.snapshot.tspu_profile = "previous profile".into();
            st.snapshot.score_bps = 700;
            st.snapshot.handshake_ms = 80;
            st.snapshot.probe_rx_bytes = 900;
            st.snapshot.elapsed_ms = 100;
            st.snapshot.mutations_count = 2;
            st.snapshot.from_cache = true;
        }
        let proxy_events = Arc::new(Mutex::new(Vec::new()));
        let observed = proxy_events.clone();
        ctrl.set_youtube_proxy_callback(Arc::new(move |ip| observed.lock().push(ip)));
        let (new_id, new_store, _) = ctrl.begin_probe(path, &mobile);
        assert_eq!(*proxy_events.lock(), [None]);
        assert!(*old_cancel.borrow());
        let result = ScreeningResult {
            diagnosis: NetworkDiagnosis::Offline,
            winning_preset: preset,
            winning_cascade: Vec::new(),
            synthesized_args: String::new(),
            tspu_profile: String::new(),
            score_bps: 0,
            handshake_ms: 0,
            probe_rx_bytes: 0,
            recommend_warp: false,
            from_cache: false,
            elapsed_ms: 120,
            verified_youtube_proxy_v4: None,
        };
        let obsolete = ScreeningResult {
            diagnosis: NetworkDiagnosis::DpiBypassActive,
            winning_cascade: preset.build_cascade(),
            verified_youtube_proxy_v4: Some(Ipv4Addr::new(192, 0, 2, 1)),
            ..result.clone()
        };
        apply_screening_result(
            &ctrl.transition, &ctrl.state, &ctrl.probe_gen, old_id, path, old_store, obsolete,
        );
        assert!(diagnoses.lock().is_empty());
        assert_eq!(*proxy_events.lock(), [None]);
        assert!(!path.exists());
        {
            let st = ctrl.state.lock();
            let snap = &st.snapshot;
            assert_eq!(snap.state, "probing");
            assert_eq!(snap.network_key, "mobile");
            assert_eq!(snap.isp_asn, "AS1");
            assert!(snap.active_label.is_empty());
            assert!(snap.synthesized_args.is_empty());
            assert!(snap.tspu_profile.is_empty());
            assert_eq!(snap.score_bps, 0);
            assert_eq!(snap.handshake_ms, 0);
            assert_eq!(snap.probe_rx_bytes, 0);
            assert_eq!(snap.elapsed_ms, 0);
            assert_eq!(snap.mutations_count, 0);
            assert!(!snap.from_cache);
            assert!(st.cancel_tx.is_some());
        }
        apply_screening_result(
            &ctrl.transition, &ctrl.state, &ctrl.probe_gen, new_id, path, new_store, result,
        );
        std::fs::remove_file(&tmp).expect("remove test triplet store");
        assert_eq!(*diagnoses.lock(), [NetworkDiagnosis::Offline]);
        let st = ctrl.state.lock();
        assert_eq!(st.snapshot.state, "offline");
        assert_eq!(st.snapshot.elapsed_ms, 120);
        assert!(st.cancel_tx.is_none());
    }

    #[test]
    fn incomplete_background_recheck_keeps_active_strategy_and_retries_once() {
        let ctrl = AutopilotController::new();
        let path = std::env::temp_dir().join(format!("vela-retry-{}.tsv", std::process::id()));
        let preset = DpiProfilePreset::AutoBalanced;
        let cfg = ProbeConfig::production_default("wifi_1", "wifi", false, preset);
        let (id, store, _rx) = ctrl.begin_probe(&path, &cfg);
        {
            let mut st = ctrl.state.lock();
            st.snapshot.state = "active";
            st.snapshot.active_label = "known".into();
            st.snapshot.handshake_ms = 56;
            st.snapshot.diagnosis = NetworkDiagnosis::DpiBypassActive;
        }
        let failure = ScreeningResult {
            diagnosis: NetworkDiagnosis::DnsFailed,
            winning_preset: preset,
            winning_cascade: Vec::new(),
            synthesized_args: String::new(),
            tspu_profile: String::new(),
            score_bps: 0,
            handshake_ms: 0,
            probe_rx_bytes: 0,
            recommend_warp: false,
            from_cache: false,
            elapsed_ms: 120,
            verified_youtube_proxy_v4: None,
        };
        apply_screening_result(&ctrl.transition, &ctrl.state, &ctrl.probe_gen, id, &path, store, failure);
        let later = Instant::now() + std::time::Duration::from_secs(11);
        {
            let mut st = ctrl.state.lock();
            assert_eq!(st.snapshot.state, "active");
            assert_eq!(st.snapshot.active_label, "known");
            assert_eq!(st.snapshot.handshake_ms, 56);
            assert!(st.cancel_tx.is_none());
            assert!(!st.recheck.due(Instant::now()));
            assert!(st.recheck.due(later));
            st.recheck = Recheck::Spent;
            st.recheck.schedule(later);
            assert!(!st.recheck.due(later + std::time::Duration::from_secs(20)));
            st.recheck = Recheck::Pending(later);
        }
        ctrl.cancel_probe();
        assert!(!ctrl.state.lock().recheck.due(later));
        assert!(!path.exists());
    }

    #[test]
    fn mutation_clears_metrics_measured_on_previous_strategy() {
        let ctrl = AutopilotController::new();
        ctrl.set_apply_callback(Arc::new(|_, _, _| true));
        {
            let mut st = ctrl.state.lock();
            st.snapshot.state = "active";
            st.snapshot.handshake_ms = 45;
            st.snapshot.probe_rx_bytes = 26000;
            st.snapshot.score_bps = 123456;
            st.snapshot.from_cache = true;
        }
        ctrl.tick_and_snapshot_json(DpiCounterSample::default(), true);
        ctrl.tick_and_snapshot_json(DpiCounterSample {
            total_connections: 5, throttled_16kb_flows: 3, ..DpiCounterSample::default()
        }, true);
        let st = ctrl.state.lock();
        assert!(st.snapshot.mutations_count > 0);
        assert_eq!(st.snapshot.handshake_ms, 0);
        assert_eq!(st.snapshot.probe_rx_bytes, 0);
        assert_eq!(st.snapshot.score_bps, 0);
        assert!(!st.snapshot.from_cache);
    }

    #[test]
    fn snapshot_json_contains_expected_fields() {
        let ctrl = AutopilotController::new();
        let json = ctrl.tick_and_snapshot_json(DpiCounterSample::default(), true);
        assert!(json.contains("\"state\":\"idle\""));
        assert!(json.contains("\"recommendWarp\":false"));
        assert!(json.contains("\"cachedTriplets\":0"));
        assert!(json.contains("\"videoTcpSeen\":false"));
    }

    #[test]
    fn video_sampling_requires_an_active_session_with_a_start_time() {
        let ctrl = AutopilotController::new();
        let start = Instant::now();
        ctrl.state.lock().snapshot.state = "active";
        assert_eq!(ctrl.video_active_since(), None);
        ctrl.state.lock().snapshot.active_since = Some(start);
        assert_eq!(ctrl.video_active_since(), Some(start));
        ctrl.state.lock().snapshot.state = "warp_recommended";
        assert_eq!(ctrl.video_active_since(), None);
        ctrl.cancel_probe();
        assert_eq!(ctrl.video_active_since(), None);
    }

    #[test]
    fn video_telemetry_is_scoped_to_the_active_strategy() {
        let start = Instant::now();
        let mut snap = AutopilotSnapshot {
            state: "active",
            active_since: Some(start),
            ..AutopilotSnapshot::default()
        };
        let observed = start + std::time::Duration::from_millis(1);
        vela_dpi::note_video_tcp_transfer(observed);
        assert!(snap.to_json().contains("\"videoTcpSeen\":true"));
        snap.state = "probing";
        assert!(snap.to_json().contains("\"videoTcpSeen\":false"));
        snap.state = "active";
        snap.active_since = Some(observed);
        assert!(snap.to_json().contains("\"videoTcpSeen\":false"));
    }

    #[test]
    fn video_observation_is_transient_and_does_not_change_runtime_decisions() {
        let ctrl = AutopilotController::new();
        let now = Instant::now();
        let start = now - std::time::Duration::from_secs(40);
        {
            let mut st = ctrl.state.lock();
            st.snapshot.state = "active";
            st.snapshot.active_since = Some(start);
        }
        let mut v = vela_dpi::engine::VideoTcpSample {
            started: start + std::time::Duration::from_secs(1), last: now,
            bytes: 1_000_000, active_seconds: 7, gap_seconds: 4,
        };
        vela_dpi::note_video_tcp_transfer(v.started);
        let tick = |video_tcp| ctrl.tick_and_snapshot_json(DpiCounterSample {
            video_tcp, ..Default::default()
        }, true);
        tick(None);
        let baseline = tick(None);
        let json = tick(Some(v));
        assert!(json.contains("\"videoTcpSeen\":true,\"videoTcpBytes\":1000000,\"videoTcpActiveSeconds\":7,\"videoTcpGapSeconds\":4,\"videoTcpAgeMs\":"));
        let mut without = json.clone();
        without.replace_range(json.find(",\"videoTcpBytes\"").unwrap()..json.find(",\"decisionAction\"").unwrap(), "");
        assert_eq!(without, baseline);
        assert_eq!(tick(None), baseline);
        v.last = now - std::time::Duration::from_secs(30);
        assert_eq!(tick(Some(v)), baseline);
        v.last = now;
        v.started = start;
        assert_eq!(tick(Some(v)), baseline);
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
                quality: Default::default(),
                consecutive_failures: 0,
                verified_yt_proxy_v4: None,
                synthesized_dsl: String::new(),
                backups: None,
                tspu_signature: String::new(),
            });
            let _ = st.store.save_to_path(&tmp);
            st.snapshot.state = "active";
            st.snapshot.from_cache = true;
            st.snapshot.recommend_warp = true;
            st.snapshot.cached_triplets = st.store.entry_count();
        }
        assert!(tmp.exists());
        ctrl.cancel_probe();
        assert!(tmp.exists());
        assert_eq!(ctrl.state.lock().store.entry_count(), 1);
        assert_eq!(ctrl.state.lock().snapshot.cached_triplets, 1);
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
    fn recovery_reports_only_the_cascade_accepted_in_this_session() {
        let cached = DpiProfilePreset::MobileLte;
        let preferred = DpiProfilePreset::AutoBalanced;
        let cfg = ProbeConfig::production_default(
            "cell_3_b1_vpn",
            format!("p1:cell:vpn:{}", "a".repeat(64)),
            true,
            preferred,
        );
        let cascade = cached.build_cascade();
        let args = vela_dpi::format_cascade_as_dsl(&cascade);
        let fallback = preferred.build_cascade();
        let fallback_args = vela_dpi::format_cascade_as_dsl(&fallback);
        assert_ne!(args, fallback_args);
        for accepted in [true, false] {
            let ctrl = AutopilotController::new();
            let path = std::env::temp_dir().join(format!(
                "vela-recovery-{}-{accepted}.tsv",
                std::process::id()
            ));
            let calls = Arc::new(Mutex::new(Vec::new()));
            let seen = calls.clone();
            ctrl.set_apply_callback(Arc::new(move |preset, _, groups| {
                seen.lock().push((preset, groups.to_vec()));
                accepted
            }));
            {
                let mut st = ctrl.state.lock();
                st.store_path = Some(path.clone());
                st.store
                    .record_success(crate::triplet_store::StrategyTripletRecord {
                        network_key: cfg.network_key.clone(),
                        isp_asn: cfg.isp_asn.clone(),
                        preset: cached,
                        genome: cascade[0].clone(),
                        score_bps: 100,
                        handshake_ms: 20,
                        updated_epoch_ms: epoch_ms(),
                        quality: Default::default(),
                        consecutive_failures: 0,
                        verified_yt_proxy_v4: None,
                        synthesized_dsl: String::new(),
                        backups: Some(cascade[1..].to_vec()),
                        tspu_signature: "cached".into(),
                    });
            }
            let (id, store, _rx) = ctrl.begin_probe(&path, &cfg);
            let result = ScreeningResult {
                diagnosis: NetworkDiagnosis::TspuHardBlock,
                winning_preset: preferred,
                winning_cascade: fallback.clone(),
                synthesized_args: fallback_args.clone(),
                tspu_profile: "tspu_hard_block".into(),
                score_bps: 0,
                handshake_ms: 0,
                probe_rx_bytes: 19,
                recommend_warp: true,
                from_cache: false,
                elapsed_ms: 100,
                verified_youtube_proxy_v4: None,
            };
            apply_screening_result(
                &ctrl.transition,
                &ctrl.state,
                &ctrl.probe_gen,
                id,
                &path,
                store,
                result,
            );
            std::fs::remove_file(path).unwrap();
            {
                let st = ctrl.state.lock();
                assert_eq!(st.snapshot.state, "warp_recommended");
                assert_eq!(st.snapshot.tspu_profile, "tspu_hard_block");
                assert_ne!(st.snapshot.synthesized_args, fallback_args);
            }
            assert!(ctrl.video_active_since().is_none());
            for n in [0, 2, 4] {
                ctrl.tick_and_snapshot_json(
                    DpiCounterSample {
                        total_connections: n,
                        handshake_ok: n,
                        ..Default::default()
                    },
                    true,
                );
            }
            assert!(ctrl.video_active_since().is_some());
            assert_eq!(*calls.lock(), [(cached, cascade.clone())]);
            let st = ctrl.state.lock();
            let snap = &st.snapshot;
            assert_eq!(snap.state, "active");
            assert_eq!(snap.decision, Decision::Recovered);
            assert_eq!(snap.from_cache, accepted);
            assert!(snap.tspu_profile.is_empty());
            assert_eq!(
                (
                    snap.score_bps,
                    snap.handshake_ms,
                    snap.probe_rx_bytes,
                    snap.elapsed_ms
                ),
                (0, 0, 0, 0)
            );
            if accepted {
                assert_eq!(snap.active_preset, cached);
                assert_eq!(snap.active_label, cascade[0].label);
                assert_eq!(snap.synthesized_args, args);
                assert_eq!(st.learner.active_cascade(), cascade.as_slice());
            } else {
                assert!(snap.active_label.is_empty() && snap.synthesized_args.is_empty());
            }
        }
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
    fn snapshot_borrows_plain_fields_and_preserves_every_json_escape() {
        for plain in ["", "wifi_1_vpn", "Проверка сети 🌐", "a/b"] {
            assert!(matches!(escape_json(plain), std::borrow::Cow::Borrowed(_)));
        }
        for byte in 0..=127u8 {
            let value = format!("тест{}ok", char::from(byte));
            assert_eq!(escape_json(&value), crate::probe::escape_json_str(&value));
        }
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
