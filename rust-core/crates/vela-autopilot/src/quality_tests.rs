use super::*;
use vela_dpi::DpiCounterSample as Sample;

type Changes = Arc<Mutex<Vec<Vec<DpiStrategyGenome>>>>;

fn success() -> ScreeningResult {
    let preset = DpiProfilePreset::AutoBalanced;
    ScreeningResult {
        diagnosis: NetworkDiagnosis::DpiBypassActive,
        winning_preset: preset,
        winning_cascade: preset.build_cascade(),
        synthesized_args: "selected".into(),
        tspu_profile: "test".into(),
        score_bps: 500,
        handshake_ms: 55,
        probe_rx_bytes: 4096,
        recommend_warp: false,
        from_cache: false,
        elapsed_ms: 120,
        verified_youtube_proxy_v4: Some(Ipv4Addr::new(192, 0, 2, 1)),
    }
}

fn cache_entry() -> crate::triplet_store::StrategyTripletRecord {
    let s = success();
    crate::triplet_store::StrategyTripletRecord {
        network_key: "wifi_quality".into(),
        isp_asn: "wifi".into(),
        preset: s.winning_preset,
        genome: s.winning_cascade[0].clone(),
        score_bps: s.score_bps,
        handshake_ms: s.handshake_ms,
        updated_epoch_ms: 1000,
        quality: Default::default(),
        consecutive_failures: 0,
        verified_yt_proxy_v4: s.verified_youtube_proxy_v4,
        synthesized_dsl: s.synthesized_args,
        backups: None,
        tspu_signature: s.tspu_profile,
    }
}

#[test]
fn recovery_hold_survives_partial_counter_regression_but_expires() {
    let mut watch = QualityWatch::default();
    let mut s = Sample::default();
    receive(&mut s);
    watch.observe(s, 0);
    watch.adjusted(Some(DpiProfilePreset::AutoBalanced.build_cascade()), 1);
    failures(&mut s);
    assert!(matches!(watch.observe(s, 2).1, Response::Observe));
    failures(&mut s);
    assert!(matches!(watch.observe(s, 3).1, Response::Restore(_)));
    s.rx_bytes = 0;
    assert!(matches!(watch.observe(s, 4).1, Response::Reset));
    failures(&mut s);
    assert!(matches!(watch.observe(s, 2_000).1, Response::Observe));
    assert!(matches!(watch.observe(s, 30_003).1, Response::Evaluate));
}

#[test]
fn incomplete_recheck_does_not_batch_old_errors_on_an_idle_tick() {
    let (ctrl, calls, mut s) = active(false);
    let path = std::env::temp_dir().join(format!("vela-recheck-{}.tsv", std::process::id()));
    let (id, _, store, _, _rx) = ctrl.prepare_rescan(&mut ctrl.state.lock(), path.clone());
    for _ in 0..3 {
        s.total_connections += 1;
        s.tcp_reset_count += 1;
        ctrl.tick_and_snapshot_json(s, true);
    }
    let mut res = success();
    res.diagnosis = NetworkDiagnosis::CheckIncomplete;
    apply_screening_result(
        &ctrl.transition,
        &ctrl.state,
        &ctrl.probe_gen,
        id,
        &path,
        store,
        res,
    );
    let json = ctrl.tick_and_snapshot_json(s, true);
    assert!(json.contains("check_incomplete"));
    assert!(json.contains("insufficient"));
    assert!(calls.lock().is_empty());
}

#[test]
fn offline_background_probe_keeps_current_profile_and_retries_only_once() {
    let (ctrl, _, _) = active(false);
    let path = std::env::temp_dir().join(format!(
        "vela-offline-background-{}.tsv",
        std::process::id()
    ));
    for retry in [false, true] {
        let (id, _, store, _, _rx) = {
            let mut st = ctrl.state.lock();
            if retry {
                st.recheck = Recheck::Spent;
            }
            ctrl.prepare_rescan(&mut st, path.clone())
        };
        let mut result = success();
        result.diagnosis = NetworkDiagnosis::Offline;
        apply_screening_result(
            &ctrl.transition,
            &ctrl.state,
            &ctrl.probe_gen,
            id,
            &path,
            store,
            result,
        );
        let st = ctrl.state.lock();
        assert_eq!(st.snapshot.state, "active");
        assert_eq!(st.snapshot.decision, Decision::Kept);
        assert!(st.cancel_tx.is_none());
        assert_eq!(
            st.recheck
                .due(Instant::now() + std::time::Duration::from_secs(20)),
            !retry
        );
        assert!(!path.exists());
    }
}

#[test]
fn retry_is_bound_to_the_configuration_that_requested_it() {
    let (ctrl, _, mut s) = active(false);
    let later = Instant::now() + std::time::Duration::from_secs(20);
    ctrl.state.lock().recheck.schedule(Instant::now());
    assert!(ctrl.state.lock().recheck.due(later));
    impaired(&ctrl, &mut s);
    for _ in 0..2 {
        receive(&mut s);
        ctrl.tick_and_snapshot_json(s, true);
    }
    let st = ctrl.state.lock();
    assert_eq!(st.snapshot.decision, Decision::Confirmed);
    assert!(!st.recheck.due(later));
}

#[test]
fn old_streaming_connection_is_not_a_confirmation() {
    let (ctrl, calls, mut s) = active(false);
    impaired(&ctrl, &mut s);
    for _ in 0..3 {
        s.rx_bytes += 65_536;
        let json = ctrl.tick_and_snapshot_json(s, true);
        assert!(json.contains("data_ok"));
        assert!(!json.contains("confirmed"));
    }
    impaired(&ctrl, &mut s);
    assert!(impaired(&ctrl, &mut s).contains("restored"));
    assert_eq!(calls.lock().len(), 2);
}

#[test]
fn manual_tick_revokes_outstanding_probe_before_late_success() {
    let ctrl = AutopilotController::new();
    let path = std::env::temp_dir().join(format!("vela-owner-{}.tsv", std::process::id()));
    let cfg = ProbeConfig::production_default(
        "wifi_quality",
        "wifi",
        false,
        DpiProfilePreset::AutoBalanced,
    );
    let (id, mut store, rx) = ctrl.begin_probe(&path, &cfg);
    store.record_success(cache_entry());
    ctrl.set_apply_callback(Arc::new(|_, _, _| panic!("late change")));
    ctrl.set_youtube_proxy_callback(Arc::new(|ip| assert!(ip.is_none())));
    ctrl.set_diagnosis_callback(Arc::new(|_| panic!("late recommendation")));
    ctrl.tick_and_snapshot_json(Sample::default(), false);
    assert!(*rx.borrow());
    apply_screening_result(
        &ctrl.transition,
        &ctrl.state,
        &ctrl.probe_gen,
        id,
        &path,
        store,
        success(),
    );
    let st = ctrl.state.lock();
    assert_eq!(st.snapshot.state, "idle");
    assert_eq!(st.store.entry_count(), 0);
    assert!(!path.exists());
}

#[test]
fn a_confirmed_miss_or_old_measurement_requires_validation_before_use() {
    let path = std::env::temp_dir().join(format!("vela-precheck-{}.tsv", std::process::id()));
    let tag = format!("p1:wifi:vpn:{}", "a".repeat(64));
    let cfg = ProbeConfig::production_default(
        "wifi_1_b1_vpn",
        &tag,
        false,
        DpiProfilePreset::AutoBalanced,
    );
    for (age, miss, damaged, warm) in [
        (0, false, false, true),
        (0, true, false, false),
        (24 * 60 * 60 * 1000, false, false, false),
        (24 * 60 * 60 * 1000, false, true, false),
    ] {
        let ctrl = AutopilotController::new();
        let mut r = cache_entry();
        r.network_key = cfg.network_key.clone();
        r.isp_asn = tag.clone();
        r.updated_epoch_ms = epoch_ms() - age;
        {
            let mut st = ctrl.state.lock();
            st.store_path = Some(path.clone());
            st.store.record_success(r.clone());
            if damaged {
                st.store = TripletStore::deserialize(&st.store.serialize().replace("Q1", "broken"));
            }
            if miss {
                st.store
                    .record_failure(&r.network_key, &tag, &r.genome.label);
            }
        }
        ctrl.set_apply_callback(Arc::new(move |_, _, _| {
            assert!(warm);
            true
        }));
        let (_, store, _) = ctrl.begin_probe(&path, &cfg);
        assert!(store.lookup(&r.network_key, &tag).is_some());
        assert_eq!(ctrl.state.lock().snapshot.from_cache, warm);
    }
}

#[test]
fn pruning_reaches_disk_even_when_the_new_probe_has_no_data() {
    let path = std::env::temp_dir().join(format!("vela-prune-{}.tsv", std::process::id()));
    let ctrl = AutopilotController::new();
    let mut store = TripletStore::new();
    let mut r = cache_entry();
    r.network_key = "wifi_1_b1_vpn".into();
    r.isp_asn = format!("p1:wifi:vpn:{}", "a".repeat(64));
    let cfg = ProbeConfig::production_default(&r.network_key, &r.isp_asn, false, r.preset);
    store.record_success(r);
    store.save_to_path(&path).unwrap();
    let (id, current, _) = ctrl.begin_probe(&path, &cfg);
    assert_eq!(current.entry_count(), 0);
    let mut failure = success();
    failure.diagnosis = NetworkDiagnosis::DnsFailed;
    apply_screening_result(
        &ctrl.transition,
        &ctrl.state,
        &ctrl.probe_gen,
        id,
        &path,
        current,
        failure,
    );
    assert_eq!(
        TripletStore::load_from_path(&path).unwrap().entry_count(),
        0
    );
    std::fs::remove_file(path).unwrap();
}

#[test]
fn rejecting_warm_start_leaves_probe_running_without_prior_metrics_or_redirect() {
    let ctrl = AutopilotController::new();
    let path = std::env::temp_dir().join(format!("vela-warm-reject-{}.tsv", std::process::id()));
    let cfg = ProbeConfig::production_default(
        "wifi_quality",
        "wifi",
        false,
        DpiProfilePreset::AutoBalanced,
    );
    {
        let mut st = ctrl.state.lock();
        st.store_path = Some(path.clone());
        st.store.record_success(cache_entry());
    }
    ctrl.set_apply_callback(Arc::new(|_, _, _| false));
    ctrl.set_youtube_proxy_callback(Arc::new(|ip| assert!(ip.is_none())));
    let (_, _, rx) = ctrl.begin_probe(&path, &cfg);
    let st = ctrl.state.lock();
    assert_eq!(st.snapshot.state, "probing");
    assert!(!*rx.borrow());
    assert!(st.snapshot.active_label.is_empty() && st.snapshot.synthesized_args.is_empty());
    assert!(!st.snapshot.from_cache);
    assert_eq!(st.snapshot.score_bps, 0);
    assert_eq!(st.store.entry_count(), 1);
}

#[test]
fn candidate_rejected_by_engine_is_not_persisted() {
    let ctrl = AutopilotController::new();
    let path = std::env::temp_dir().join(format!("vela-disk-reject-{}.tsv", std::process::id()));
    let cfg = ProbeConfig::production_default(
        "wifi_quality",
        "wifi",
        false,
        DpiProfilePreset::AutoBalanced,
    );
    let (id, mut store, _rx) = ctrl.begin_probe(&path, &cfg);
    store.record_success(cache_entry());
    ctrl.set_apply_callback(Arc::new(|_, _, _| false));
    ctrl.set_youtube_proxy_callback(Arc::new(|_| panic!("new proxy")));
    ctrl.set_diagnosis_callback(Arc::new(|_| panic!("new diagnosis")));
    apply_screening_result(
        &ctrl.transition,
        &ctrl.state,
        &ctrl.probe_gen,
        id,
        &path,
        store,
        success(),
    );
    let st = ctrl.state.lock();
    assert_eq!(st.snapshot.state, "inconclusive");
    assert_eq!(st.store.entry_count(), 0);
    assert!(!path.exists());
}

fn active(reject_restoration: bool) -> (AutopilotController, Changes, Sample) {
    let ctrl = AutopilotController::new();
    let calls = Changes::default();
    let observed = Arc::clone(&calls);
    ctrl.set_apply_callback(Arc::new(move |_, _, groups| {
        let mut applied = observed.lock();
        applied.push(groups.to_vec());
        !(reject_restoration && applied.len() > 1)
    }));
    {
        let mut st = ctrl.state.lock();
        st.snapshot.state = "active";
        st.snapshot.diagnosis = NetworkDiagnosis::DpiBypassActive;
        st.snapshot.active_label = st.learner.active_cascade()[0].label.clone();
    }
    let mut sample = Sample::default();
    ctrl.tick_and_snapshot_json(sample, true);
    for _ in 0..2 {
        receive(&mut sample);
        assert!(
            ctrl.tick_and_snapshot_json(sample, true)
                .contains("\"runtimeHealth\":\"data_ok\"")
        );
    }
    (ctrl, calls, sample)
}

fn receive(sample: &mut Sample) {
    sample.total_connections += 1;
    sample.handshake_ok += 1;
    sample.rx_bytes += 100_000;
}

#[test]
fn pure_dpi_needs_a_full_response_on_one_flow_to_verify_a_trial() {
    let mut watch = QualityWatch::default();
    let mut s = Sample {
        verified_flows: Some((7, 4)),
        ..Sample::default()
    };
    watch.observe(s, 0);
    watch.adjusted(Some(Vec::new()), 1);
    for now in 2..=4 {
        receive(&mut s);
        assert!(matches!(watch.observe(s, now).1, Response::Observe));
        assert!(!watch.current_is_verified(now));
    }
    // A transfer in a mixed interval cannot validate a trial.
    receive(&mut s);
    s.verified_flows = Some((7, 5));
    s.tcp_reset_count += 1;
    assert!(matches!(
        watch.observe(s, 5),
        (Health::Mixed, Response::Observe)
    ));
    receive(&mut s);
    s.verified_flows = Some((7, 6));
    assert!(matches!(watch.observe(s, 6).1, Response::Observe));
    // Neither the previous response nor its clean interval survives handover.
    s.verified_flows = Some((8, 0));
    for now in 7..=8 {
        receive(&mut s);
        assert!(matches!(watch.observe(s, now).1, Response::Observe));
    }
    s.verified_flows = Some((8, 1));
    receive(&mut s);
    assert!(matches!(watch.observe(s, 9).1, Response::Confirm));
    assert!(watch.current_is_verified(9));
}

fn failures(sample: &mut Sample) {
    sample.total_connections += 3;
    sample.tls_blackhole_count += 3;
}

fn impaired(ctrl: &AutopilotController, sample: &mut Sample) -> String {
    failures(sample);
    ctrl.tick_and_snapshot_json(*sample, true)
}

#[test]
fn restores_exact_verified_configuration_once_and_clears_measurements() {
    let (ctrl, calls, mut s) = active(false);
    let initial = ctrl.state.lock().learner.active_cascade().to_vec();
    let changed = impaired(&ctrl, &mut s);
    assert!(changed.contains("\"decisionAction\":\"adjusted\""));
    assert!(changed.contains("\"decisionReason\":\"handshake_errors\""));
    assert_ne!(calls.lock()[0], initial);
    assert!(!impaired(&ctrl, &mut s).contains("restored"));
    assert_eq!(calls.lock().len(), 1);
    let restored = impaired(&ctrl, &mut s);
    assert!(restored.contains("\"decisionAction\":\"restored\""));
    assert!(restored.contains("\"decisionReason\":\"quality_drop\""));
    assert!(restored.contains("\"scoreBps\":0"));
    assert!(restored.contains("\"mutationsCount\":0"));
    assert_eq!(calls.lock()[1], initial);
    assert_eq!(ctrl.state.lock().learner.active_cascade(), initial);
    for _ in 0..4 {
        assert!(impaired(&ctrl, &mut s).contains("restored"));
    }
    assert_eq!(calls.lock().len(), 2);
}

#[test]
fn mixed_or_idle_intervals_interrupt_recovery_but_keep_alive_counts() {
    let (ctrl, _, mut s) = active(false);
    {
        let mut st = ctrl.state.lock();
        st.snapshot.state = "warp_recommended";
        st.snapshot.diagnosis = NetworkDiagnosis::TspuHardBlock;
        st.snapshot.recommend_warp = true;
    }
    for _ in 0..2 {
        s.syn_timeout_count += 1;
        s.rx_bytes += 65_536;
        assert!(
            ctrl.tick_and_snapshot_json(s, true)
                .contains("\"recommendWarp\":true")
        );
    }
    s.rx_bytes += 65_536;
    ctrl.tick_and_snapshot_json(s, true);
    ctrl.tick_and_snapshot_json(s, true);
    s.rx_bytes += 65_536;
    assert!(
        ctrl.tick_and_snapshot_json(s, true)
            .contains("\"recommendWarp\":true")
    );
    s.rx_bytes += 65_536;
    assert!(
        ctrl.tick_and_snapshot_json(s, true)
            .contains("\"recommendWarp\":false")
    );
}

#[test]
fn timeouts_idle_mixed_and_one_failure_do_not_roll_back() {
    let (ctrl, calls, mut s) = active(false);
    impaired(&ctrl, &mut s);
    for _ in 0..2 {
        impaired(&ctrl, &mut s);
        s.total_connections += 5;
        s.syn_timeout_count += 5;
        assert!(
            ctrl.tick_and_snapshot_json(s, true)
                .contains("connect_timeout")
        );
        assert!(
            ctrl.tick_and_snapshot_json(s, true)
                .contains("insufficient")
        );
        receive(&mut s);
        assert!(impaired(&ctrl, &mut s).contains("mixed"));
    }
    for _ in 0..3 {
        s.total_connections += 1;
        s.tcp_reset_count += 1;
        let json = ctrl.tick_and_snapshot_json(s, true);
        assert!(json.contains("\"decisionAction\":\"adjusted\""));
    }
    assert_eq!(calls.lock().len(), 1);
}

#[test]
fn confirmed_after_clean_data_without_second_application() {
    let (ctrl, calls, mut s) = active(false);
    impaired(&ctrl, &mut s);
    receive(&mut s);
    assert!(!ctrl.tick_and_snapshot_json(s, true).contains("confirmed"));
    receive(&mut s);
    assert!(
        ctrl.tick_and_snapshot_json(s, true)
            .contains("\"decisionAction\":\"confirmed\"")
    );
    assert!(ctrl.tick_and_snapshot_json(s, true).contains("stable_data"));
    assert_eq!(calls.lock().len(), 1);
}

#[test]
fn engine_rejection_never_reports_success_and_never_uses_old_markers() {
    let (ctrl, calls, mut s) = active(true);
    impaired(&ctrl, &mut s);
    impaired(&ctrl, &mut s);
    let json = impaired(&ctrl, &mut s);
    assert!(json.contains("\"state\":\"inconclusive\""));
    assert!(json.contains("\"activeLabel\":\"\""));
    assert!(json.contains("\"decisionAction\":\"\""));
    assert!(!json.contains("restored"));
    for _ in 0..4 {
        assert!(impaired(&ctrl, &mut s).contains("\"state\":\"inconclusive\""));
    }
    assert_eq!(calls.lock().len(), 2);
    assert_eq!(ctrl.state.lock().learner.active_cascade(), calls.lock()[0]);
    let path = std::env::temp_dir().join(format!("vela-restart-{}.tsv", std::process::id()));
    let cfg = ProbeConfig::production_default(
        "wifi_quality",
        "wifi",
        false,
        DpiProfilePreset::AutoBalanced,
    );
    ctrl.begin_probe(&path, &cfg);
    assert_eq!(ctrl.state.lock().snapshot.state, "probing");
}

#[test]
fn manual_override_cancel_and_clear_discard_pending_restore() {
    for mode in 0..3 {
        let (ctrl, calls, mut s) = active(false);
        impaired(&ctrl, &mut s);
        impaired(&ctrl, &mut s);
        match mode {
            0 => {
                ctrl.tick_and_snapshot_json(s, false);
            }
            1 => ctrl.cancel_probe(),
            _ => ctrl.clear_cache(),
        }
        let json = ctrl.tick_and_snapshot_json(s, true);
        assert!(json.contains("\"decisionReason\":\"\""));
        assert!(!impaired(&ctrl, &mut s).contains("restored"));
        assert_eq!(calls.lock().len(), 1);
    }
}

#[test]
fn idle_monitor_ticks_avoid_allocating_both_cascade_copies() {
    let ctrl = AutopilotController::new();
    let mut st = ctrl.state.lock();
    let mut previous = Vec::new();
    for tick in 0..10_000 {
        let result = st
            .learner
            .monitor_tick(Sample::default(), tick, Some(&mut previous));
        assert_eq!(result.active_cascade.capacity(), 0);
        assert_eq!(previous.capacity(), 0);
    }
    let full = st.learner.evaluate_tick(Sample::default(), 10_000);
    assert!(!full.active_cascade.is_empty());
    assert_eq!(full.active_cascade, st.learner.active_cascade());
}

#[test]
fn cold_network_forgets_previous_recovery_sample_and_decision() {
    let (ctrl, calls, mut s) = active(false);
    impaired(&ctrl, &mut s);
    let preset = DpiProfilePreset::MobileLte;
    let cfg = ProbeConfig::production_default("net_b", "mobile", true, preset);
    let path = std::env::temp_dir().join(format!("vela-cold-{}.tsv", std::process::id()));
    let (_, _, _rx) = ctrl.begin_probe(&path, &cfg);
    {
        let mut st = ctrl.state.lock();
        assert_eq!(st.learner.mutation_generation(), 0);
        assert_eq!(st.learner.active_cascade(), preset.build_cascade());
        st.snapshot.state = "warp_recommended";
        st.snapshot.diagnosis = NetworkDiagnosis::TspuHardBlock;
        st.snapshot.recommend_warp = true;
        st.cancel_tx = None;
    }
    for _ in 0..2 {
        receive(&mut s);
        let json = ctrl.tick_and_snapshot_json(s, true);
        assert!(json.contains("\"state\":\"warp_recommended\""));
        assert!(json.contains("\"decisionAction\":\"\""));
    }
    receive(&mut s);
    assert!(
        ctrl.tick_and_snapshot_json(s, true)
            .contains("traffic_recovered")
    );
    assert_eq!(calls.lock().len(), 1);
}

#[test]
fn dpi_handover_with_increasing_counters_invalidates_old_rollback() {
    let mut watch = QualityWatch::default();
    let mut s = Sample {
        dpi_link_generation: Some(11),
        verified_flows: Some((9, 0)),
        ..Default::default()
    };
    watch.observe(s, 0);
    watch.adjusted(Some(DpiProfilePreset::AutoBalanced.build_cascade()), 1);
    failures(&mut s);
    assert!(matches!(watch.observe(s, 2).1, Response::Observe));
    s.dpi_link_generation = Some(12);
    s.verified_flows = Some((10, 0));
    failures(&mut s);
    assert!(matches!(watch.observe(s, 3).1, Response::Reset));
    failures(&mut s);
    assert!(matches!(watch.observe(s, 4).1, Response::Evaluate));
    assert!(!watch.current_is_verified(4));
}

#[test]
fn partial_counter_reset_or_stale_tick_discards_candidate() {
    let mut watch = QualityWatch::default();
    let mut s = Sample::default();
    receive(&mut s);
    watch.observe(s, 0);
    watch.adjusted(Some(DpiProfilePreset::AutoBalanced.build_cascade()), 1);
    failures(&mut s);
    assert!(matches!(watch.observe(s, 2).1, Response::Observe));
    s.rx_bytes = 0;
    failures(&mut s);
    assert!(matches!(watch.observe(s, 3).1, Response::Reset));
    watch.adjusted(Some(DpiProfilePreset::AutoBalanced.build_cascade()), 4);
    failures(&mut s);
    assert!(matches!(watch.observe(s, 5).1, Response::Observe));
    failures(&mut s);
    assert!(matches!(watch.observe(s, 66_000).1, Response::Reset));
    assert!(matches!(watch.observe(s, 66_001).1, Response::Evaluate));
}
