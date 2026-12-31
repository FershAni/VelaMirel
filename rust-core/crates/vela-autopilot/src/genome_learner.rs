//! On-device runtime DPI Strategy Genome Learner with hysteresis cooldown.
//!
//! Consumes delta snapshots from `DpiCounterSample`, mutates ClientHello splits and
//! 16 KiB anti-shaping parameters in-place while preserving `validate_cascade_order`,
//! and escalates to a WARP rescue recommendation when mutated DPI strategies cannot break TSPU.

use vela_dpi::{
    DpiCounterSample, DpiProfilePreset, DpiStrategyGenome, FakeTtlMode, SplitMode,
    validate_cascade_order,
};

/// Minimum cooldown between runtime genome mutations to prevent strategy thrashing.
pub const LEARNER_COOLDOWN_MS: u64 = 12_000;
/// Number of exhausted mutation generations before recommending WARP rescue.
pub const MAX_MUTATIONS_BEFORE_WARP_HINT: u32 = 3;

#[derive(Debug, Clone)]
pub struct LearnerDecision {
    pub mutated: bool,
    pub recommend_warp_rescue: bool,
    pub request_silent_rescan: bool,
    pub reason: &'static str,
    pub active_cascade: Vec<DpiStrategyGenome>,
    pub mutation_generation: u32,
}

#[derive(Debug, Clone)]
pub struct StrategyGenomeLearner {
    last_sample: Option<DpiCounterSample>,
    last_mutation_ms: u64,
    degraded_ticks: u8,
    mutation_generation: u32,
    active_cascade: Vec<DpiStrategyGenome>,
    active_preset: DpiProfilePreset,
    split_phase: usize,
}

impl StrategyGenomeLearner {
    pub fn new(preset: DpiProfilePreset, initial_cascade: Vec<DpiStrategyGenome>) -> Self {
        let cascade = if validate_cascade_order(&initial_cascade).is_ok() {
            initial_cascade
        } else {
            preset.build_cascade()
        };
        Self {
            last_sample: None,
            last_mutation_ms: 0,
            degraded_ticks: 0,
            mutation_generation: 0,
            active_cascade: cascade,
            active_preset: preset,
            split_phase: 0,
        }
    }

    pub fn active_cascade(&self) -> &[DpiStrategyGenome] {
        &self.active_cascade
    }

    pub fn mutation_generation(&self) -> u32 {
        self.mutation_generation
    }

    pub fn reset_baseline(&mut self, preset: DpiProfilePreset, cascade: Vec<DpiStrategyGenome>) {
        self.active_preset = preset;
        self.active_cascade = if validate_cascade_order(&cascade).is_ok() {
            cascade
        } else {
            preset.build_cascade()
        };
        self.last_sample = None;
        self.last_mutation_ms = 0;
        self.degraded_ticks = 0;
        self.mutation_generation = 0;
        self.split_phase = 0;
    }

    pub(crate) fn reanchor(&mut self, sample: DpiCounterSample) {
        self.last_sample = Some(sample);
        self.degraded_ticks = 0;
    }

    pub fn evaluate_tick(&mut self, sample: DpiCounterSample, now_ms: u64) -> LearnerDecision {
        let mut decision = self.monitor_tick(sample, now_ms, None);
        if !decision.mutated {
            decision.active_cascade.clone_from(&self.active_cascade);
        }
        decision
    }

    /// The coordinator needs a copy only when actually applying a change.
    /// Capture the last verified state lazily, before updating the learner.
    pub(crate) fn monitor_tick(
        &mut self, sample: DpiCounterSample, now_ms: u64, checkpoint: Option<&mut Vec<DpiStrategyGenome>>,
    ) -> LearnerDecision {
        let Some(prev) = self.last_sample else {
            self.last_sample = Some(sample);
            return LearnerDecision {
                mutated: false,
                recommend_warp_rescue: false,
                request_silent_rescan: false,
                reason: "baseline_captured",
                active_cascade: Vec::new(),
                mutation_generation: self.mutation_generation,
            };
        };
        self.last_sample = Some(sample);

        // Counter reset (engine restarted) resets deltas cleanly without false alarms
        if crate::runtime_quality::regressed(sample, prev) {
            self.degraded_ticks = 0;
            return LearnerDecision {
                mutated: false,
                recommend_warp_rescue: false,
                request_silent_rescan: false,
                reason: "counters_reset",
                active_cascade: Vec::new(),
                mutation_generation: self.mutation_generation,
            };
        }

        let d_ok = sample.handshake_ok.saturating_sub(prev.handshake_ok);
        let d_zero_eof = sample.zero_eof_count.saturating_sub(prev.zero_eof_count);
        let d_rst = sample.tcp_reset_count.saturating_sub(prev.tcp_reset_count);
        let d_blackhole = sample
            .tls_blackhole_count
            .saturating_sub(prev.tls_blackhole_count);
        let d_throttled = sample
            .throttled_16kb_flows
            .saturating_sub(prev.throttled_16kb_flows);
        let d_rx = sample.rx_bytes.saturating_sub(prev.rx_bytes);

        if (d_ok >= 2 || d_rx >= 65_536)
            && d_throttled == 0
            && d_zero_eof == 0
            && d_rst == 0
            && d_blackhole == 0
        {
            self.degraded_ticks = 0;
            return LearnerDecision {
                mutated: false,
                recommend_warp_rescue: false,
                request_silent_rescan: false,
                reason: "healthy",
                active_cascade: Vec::new(),
                mutation_generation: self.mutation_generation,
            };
        }

        let cooldown_ready = self.mutation_generation == 0
            || now_ms.saturating_sub(self.last_mutation_ms) >= LEARNER_COOLDOWN_MS;

        // Priority 1: Mid-stream 16 KiB shaping detected -> require >= 2 throttled flows on initial
        // unclamped baseline (preventing single-flow transient stalls from clamping Group 0 globally),
        // then rotate/rescan if 16 KiB throttling persists across subsequent ticks.
        if d_throttled >= 2 || (self.mutation_generation > 0 && d_throttled > 0) {
            self.degraded_ticks = self.degraded_ticks.saturating_add(1);
            if cooldown_ready {
                if let Some(previous) = checkpoint {
                    previous.clone_from(&self.active_cascade);
                }
                let (mutated, silent_rescan) = if self.mutation_generation == 0 {
                    (self.apply_16kb_anti_shaping_mutation(), false)
                } else {
                    self.mutate_client_hello_desync();
                    (true, true)
                };
                self.last_mutation_ms = now_ms;
                let recommend = self.mutation_generation >= MAX_MUTATIONS_BEFORE_WARP_HINT
                    && self.degraded_ticks >= 3;
                return LearnerDecision {
                    mutated,
                    recommend_warp_rescue: recommend,
                    request_silent_rescan: silent_rescan && !recommend,
                    reason: "anti_16kb_mutated",
                    active_cascade: if mutated { self.active_cascade.clone() } else { Vec::new() },
                    mutation_generation: self.mutation_generation,
                };
            }
            return LearnerDecision {
                mutated: false,
                recommend_warp_rescue: false,
                request_silent_rescan: false,
                reason: "cooldown_16kb_hold",
                active_cascade: Vec::new(),
                mutation_generation: self.mutation_generation,
            };
        }

        // Priority 2: Handshake stalls (0-byte EOF / RST / ServerHello blackhole bursts, even while unrelated flows succeed)
        let d_hand_fail = d_zero_eof.saturating_add(d_rst).saturating_add(d_blackhole);
        let bulk_streaming_ok = d_rx >= 262_144
            && d_throttled == 0
            && d_zero_eof == 0
            && d_rst == 0
            && d_blackhole < 5;
        let handshake_failing = !bulk_streaming_ok
            && ((d_hand_fail >= 3 && d_ok == 0)
                || (d_blackhole >= 3 && d_blackhole.saturating_mul(2) >= d_ok));
        if handshake_failing {
            self.degraded_ticks = self.degraded_ticks.saturating_add(1);
            if cooldown_ready {
                if let Some(previous) = checkpoint {
                    previous.clone_from(&self.active_cascade);
                }
                self.mutate_client_hello_desync();
                self.last_mutation_ms = now_ms;
                let recommend = self.mutation_generation >= MAX_MUTATIONS_BEFORE_WARP_HINT
                    && self.degraded_ticks >= 3;
                return LearnerDecision {
                    mutated: true,
                    recommend_warp_rescue: recommend,
                    request_silent_rescan: self.mutation_generation >= 2 && !recommend,
                    reason: if recommend {
                        "tspu_exhausted_recommend_warp"
                    } else {
                        "client_hello_mutated"
                    },
                    active_cascade: self.active_cascade.clone(),
                    mutation_generation: self.mutation_generation,
                };
            }
            return LearnerDecision {
                mutated: false,
                recommend_warp_rescue: false,
                request_silent_rescan: false,
                reason: "cooldown_handshake_hold",
                active_cascade: Vec::new(),
                mutation_generation: self.mutation_generation,
            };
        }

        let recommend =
            self.mutation_generation >= MAX_MUTATIONS_BEFORE_WARP_HINT && self.degraded_ticks >= 3;
        LearnerDecision {
            mutated: false,
            recommend_warp_rescue: recommend,
            request_silent_rescan: false,
            reason: "idle_stable",
            active_cascade: Vec::new(),
            mutation_generation: self.mutation_generation,
        }
    }

    /// Observes live counter deltas while in `warp_recommended` without mutating the cascade.
    /// Returns `Some(true)` on a clean healthy tick, `Some(false)` on any failure delta, or `None`
    /// for baseline / counter-reset / idle ticks.
    pub fn observe_recovery_tick(&mut self, sample: DpiCounterSample) -> Option<bool> {
        let Some(prev) = self.last_sample else {
            self.last_sample = Some(sample);
            return None;
        };
        self.last_sample = Some(sample);
        if crate::runtime_quality::regressed(sample, prev) {
            self.degraded_ticks = 0;
            return None;
        }
        let d_ok = sample.handshake_ok.saturating_sub(prev.handshake_ok);
        let d_zero_eof = sample.zero_eof_count.saturating_sub(prev.zero_eof_count);
        let d_rst = sample.tcp_reset_count.saturating_sub(prev.tcp_reset_count);
        let d_blackhole = sample
            .tls_blackhole_count
            .saturating_sub(prev.tls_blackhole_count);
        let d_throttled = sample
            .throttled_16kb_flows
            .saturating_sub(prev.throttled_16kb_flows);
        let d_rx = sample.rx_bytes.saturating_sub(prev.rx_bytes);

        if (d_ok >= 2 || d_rx >= 65_536)
            && d_throttled == 0
            && d_zero_eof == 0
            && d_rst == 0
            && d_blackhole == 0
            && sample.syn_timeout_count == prev.syn_timeout_count
        {
            self.degraded_ticks = 0;
            Some(true)
        } else if d_throttled > 0 || d_zero_eof > 0 || d_rst > 0 || d_blackhole > 0 {
            Some(false)
        } else {
            None
        }
    }

    /// Resets escalation counters after live traffic recovers, preserving active cascade and sample baseline.
    pub fn clear_warp_escalation_after_recovery(&mut self) {
        self.degraded_ticks = 0;
        self.mutation_generation = 0;
        self.last_mutation_ms = 0;
    }

    fn apply_16kb_anti_shaping_mutation(&mut self) -> bool {
        let candidate: Vec<DpiStrategyGenome> = self
            .active_cascade
            .iter()
            .map(DpiStrategyGenome::with_16kb_anti_shaping)
            .collect();
        self.mutation_generation = self.mutation_generation.saturating_add(1);
        if validate_cascade_order(&candidate).is_ok() {
            self.active_cascade = candidate;
            return true;
        }
        false
    }

    fn mutate_client_hello_desync(&mut self) {
        self.split_phase = (self.split_phase + 1) % 3;
        self.mutation_generation = self.mutation_generation.saturating_add(1);

        let fake_primary = self
            .active_cascade
            .first()
            .is_some_and(DpiStrategyGenome::uses_fake);

        if fake_primary {
            // Preserve fake-only strategy family (e.g. Tele2/mobile where non-fake groups are 100% blocked):
            // rotate TTL & vmsplice chameleon variants instead of regressing to dead clean splits.
            let anti_16kb = self
                .active_cascade
                .first()
                .is_some_and(|g| g.anti_throttle_16kb_window)
                || matches!(self.active_preset, DpiProfilePreset::Aggressive16KbBypass);
            let ttl_primary = match self.split_phase {
                0 => FakeTtlMode::AutoTtl {
                    delta: 3,
                    min_ttl: 2,
                    max_ttl: 4,
                },
                1 => FakeTtlMode::FixedTtl(3),
                _ => FakeTtlMode::AutoTtl {
                    delta: 2,
                    min_ttl: 2,
                    max_ttl: 4,
                },
            };
            let (m0, m1, m2) = match self.split_phase {
                0 => (
                    SplitMode::FullFakeChameleon,
                    SplitMode::HostFakeSniVmsplice,
                    SplitMode::FakeOffset1Chameleon,
                ),
                1 => (
                    SplitMode::HostFakeSniVmsplice,
                    SplitMode::FakeOffset1Chameleon,
                    SplitMode::FullFakeChameleon,
                ),
                _ => (
                    SplitMode::FakeOffset1Chameleon,
                    SplitMode::FullFakeChameleon,
                    SplitMode::HostFakeSniVmsplice,
                ),
            };
            let next = vec![
                DpiStrategyGenome {
                    label: format!("learned_fake_p{}_g0", self.split_phase),
                    split_mode: m0,
                    tls_record_split: true,
                    fake_ttl: ttl_primary,
                    anti_throttle_16kb_window: anti_16kb,
                    drop_sack_cbpf: false,
                    quic_v2_upgrade: true,
                    custom_plan: None,
                },
                DpiStrategyGenome {
                    label: format!("learned_fake_p{}_g1", self.split_phase),
                    split_mode: m1,
                    tls_record_split: true,
                    fake_ttl: FakeTtlMode::AutoTtl {
                        delta: 2,
                        min_ttl: 2,
                        max_ttl: 4,
                    },
                    anti_throttle_16kb_window: anti_16kb,
                    drop_sack_cbpf: false,
                    quic_v2_upgrade: true,
                    custom_plan: None,
                },
                DpiStrategyGenome {
                    label: format!("learned_fake_p{}_g2", self.split_phase),
                    split_mode: m2,
                    tls_record_split: true,
                    fake_ttl: FakeTtlMode::FixedTtl(3),
                    anti_throttle_16kb_window: anti_16kb,
                    drop_sack_cbpf: false,
                    quic_v2_upgrade: true,
                    custom_plan: None,
                },
                DpiStrategyGenome {
                    label: format!("learned_disoob_p{}_g3", self.split_phase),
                    split_mode: SplitMode::DisoobLowTtl,
                    tls_record_split: true,
                    fake_ttl: FakeTtlMode::FixedTtl(1),
                    anti_throttle_16kb_window: anti_16kb,
                    drop_sack_cbpf: false,
                    quic_v2_upgrade: true,
                    custom_plan: None,
                },
            ];
            if validate_cascade_order(&next).is_ok() {
                self.active_cascade = next;
            }
            return;
        }

        let (g0_mode, g1_mode, g2_mode, g2_tlsrec) = match self.split_phase {
            0 => (
                SplitMode::FlowsealMultiRecSplit,
                SplitMode::HostFakeSplitMidSld,
                SplitMode::TinyMssMultiRec,
                true,
            ),
            1 => (
                SplitMode::HostFakeSplitMidSld,
                SplitMode::FlowsealMultiRecSplit,
                SplitMode::PureDisorderS3,
                false,
            ),
            _ => (
                SplitMode::TinyMssMultiRec,
                SplitMode::HostFakeSplitMidSld,
                SplitMode::FlowsealMultiRecSplit,
                true,
            ),
        };

        let keep_16kb = self
            .active_cascade
            .first()
            .is_some_and(|g| g.anti_throttle_16kb_window)
            || matches!(self.active_preset, DpiProfilePreset::Aggressive16KbBypass);
        if matches!(self.active_preset, DpiProfilePreset::MobileLte) {
            let (m0, m0_tlsrec, m1, m1_tlsrec) = match self.split_phase {
                0 => (SplitMode::HostFakeSplitMidSld, true, SplitMode::PureDisorderS3, false),
                1 => (SplitMode::PureDisorderS3, false, SplitMode::TinyMssMultiRec, true),
                _ => (SplitMode::TinyMssMultiRec, true, SplitMode::HostFakeSplitMidSld, true),
            };
            let next = vec![
                DpiStrategyGenome {
                    label: format!("learned_p{}_g0", self.split_phase),
                    split_mode: m0,
                    tls_record_split: m0_tlsrec,
                    fake_ttl: FakeTtlMode::None,
                    anti_throttle_16kb_window: keep_16kb,
                    drop_sack_cbpf: false,
                    quic_v2_upgrade: true,
                    custom_plan: None,
                },
                DpiStrategyGenome {
                    label: format!("learned_p{}_g1", self.split_phase),
                    split_mode: m1,
                    tls_record_split: m1_tlsrec,
                    fake_ttl: FakeTtlMode::None,
                    anti_throttle_16kb_window: keep_16kb,
                    drop_sack_cbpf: false,
                    quic_v2_upgrade: true,
                    custom_plan: None,
                },
                DpiStrategyGenome {
                    label: format!("learned_p{}_chameleon_g2", self.split_phase),
                    split_mode: SplitMode::FullFakeChameleon,
                    tls_record_split: true,
                    fake_ttl: FakeTtlMode::AutoTtl {
                        delta: 2,
                        min_ttl: 2,
                        max_ttl: 4,
                    },
                    anti_throttle_16kb_window: keep_16kb,
                    drop_sack_cbpf: false,
                    quic_v2_upgrade: true,
                    custom_plan: None,
                },
                DpiStrategyGenome {
                    label: format!("learned_p{}_disoob_g3", self.split_phase),
                    split_mode: SplitMode::DisoobLowTtl,
                    tls_record_split: true,
                    fake_ttl: FakeTtlMode::FixedTtl(1),
                    anti_throttle_16kb_window: keep_16kb,
                    drop_sack_cbpf: false,
                    quic_v2_upgrade: true,
                    custom_plan: None,
                },
            ];
            if validate_cascade_order(&next).is_ok() {
                self.active_cascade = next;
            }
            return;
        }
        let g0_allows_drop_sack = !matches!(
            g0_mode,
            SplitMode::HostFakeSplitMidSld
                | SplitMode::TinyMssMultiRec
                | SplitMode::PureDisorderS3
                | SplitMode::MultiDisorderLowTtl
                | SplitMode::DisorderByte3
        );
        // Keep Groups 0-2 OOB-free and non-fake so `validate_cascade_order` always passes,
        // and place modern Google-matched `FullFakeChameleon` AutoTTL in Group 3 without drop_sack.
        let mut next = vec![
            DpiStrategyGenome {
                label: format!("learned_p{}_g0", self.split_phase),
                split_mode: g0_mode,
                tls_record_split: true,
                fake_ttl: FakeTtlMode::None,
                anti_throttle_16kb_window: keep_16kb,
                drop_sack_cbpf: keep_16kb && g0_allows_drop_sack,
                quic_v2_upgrade: true,
                custom_plan: None,
            },
            DpiStrategyGenome {
                label: format!("learned_p{}_g1", self.split_phase),
                split_mode: g1_mode,
                tls_record_split: true,
                fake_ttl: FakeTtlMode::None,
                anti_throttle_16kb_window: keep_16kb,
                drop_sack_cbpf: false,
                quic_v2_upgrade: true,
                custom_plan: None,
            },
            DpiStrategyGenome {
                label: format!("learned_p{}_g2", self.split_phase),
                split_mode: g2_mode,
                tls_record_split: g2_tlsrec,
                fake_ttl: FakeTtlMode::None,
                anti_throttle_16kb_window: keep_16kb,
                drop_sack_cbpf: false,
                quic_v2_upgrade: true,
                custom_plan: None,
            },
            DpiStrategyGenome {
                label: format!("learned_p{}_chameleon_g3", self.split_phase),
                split_mode: SplitMode::FullFakeChameleon,
                tls_record_split: true,
                fake_ttl: FakeTtlMode::AutoTtl {
                    delta: 2,
                    min_ttl: 3,
                    max_ttl: 5,
                },
                anti_throttle_16kb_window: keep_16kb,
                drop_sack_cbpf: false,
                quic_v2_upgrade: true,
                custom_plan: None,
            },
        ];

        if validate_cascade_order(&next).is_err() {
            next = DpiProfilePreset::AutoBalanced.build_cascade();
        }
        self.active_cascade = next;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn throttled_16kb_delta_mutates_to_anti_shaping_and_respects_cooldown() {
        let mut learner = StrategyGenomeLearner::new(
            DpiProfilePreset::HomeIsp,
            DpiProfilePreset::HomeIsp.build_cascade(),
        );
        let d0 = learner.evaluate_tick(DpiCounterSample::default(), 1_000);
        assert!(!d0.mutated);

        // Single-flow transient stall must NOT clamp Group 0 globally
        let s_blip = DpiCounterSample {
            total_connections: 2,
            throttled_16kb_flows: 1,
            ..DpiCounterSample::default()
        };
        let d_blip = learner.evaluate_tick(s_blip, 2_000);
        assert!(!d_blip.mutated);

        let s1 = DpiCounterSample {
            total_connections: 5,
            throttled_16kb_flows: 3,
            ..DpiCounterSample::default()
        };
        let d1 = learner.evaluate_tick(s1, 3_000);
        assert!(d1.mutated);
        assert!(!d1.request_silent_rescan);
        assert_eq!(d1.reason, "anti_16kb_mutated");
        assert!(validate_cascade_order(&d1.active_cascade).is_ok());
        // Clean Flowseal (`[0]`) enables drop_sack_cbpf; low-TTL disorder (`[1]`, `[2]`) and vmsplice fake (`[3]`) retain SACK
        assert!(d1.active_cascade[0].anti_throttle_16kb_window);
        assert!(d1.active_cascade[0].drop_sack_cbpf);
        assert!(d1.active_cascade[1].anti_throttle_16kb_window);
        assert!(!d1.active_cascade[1].drop_sack_cbpf);
        assert!(d1.active_cascade[2].anti_throttle_16kb_window);
        assert!(!d1.active_cascade[2].drop_sack_cbpf);
        assert!(d1.active_cascade[3].anti_throttle_16kb_window);
        assert!(!d1.active_cascade[3].drop_sack_cbpf);

        // Second throttle event inside 12s cooldown must hold without thrashing
        let s2 = DpiCounterSample {
            total_connections: 7,
            throttled_16kb_flows: 4,
            ..DpiCounterSample::default()
        };
        let d2 = learner.evaluate_tick(s2, 8_000);
        assert!(!d2.mutated);
        assert_eq!(d2.reason, "cooldown_16kb_hold");
    }

    #[test]
    fn fake_primary_baseline_mutates_within_fake_and_disoob_family() {
        let fake_init = vec![DpiStrategyGenome {
            label: "chameleon_google_autottl5".into(),
            split_mode: SplitMode::FullFakeChameleon,
            tls_record_split: true,
            fake_ttl: FakeTtlMode::AutoTtl {
                delta: 2,
                min_ttl: 3,
                max_ttl: 5,
            },
            anti_throttle_16kb_window: true,
            drop_sack_cbpf: false,
            quic_v2_upgrade: true,
            custom_plan: None,
        }];
        let mut learner = StrategyGenomeLearner::new(DpiProfilePreset::MobileLte, fake_init);
        let _ = learner.evaluate_tick(DpiCounterSample::default(), 1_000);
        let fail_sample = DpiCounterSample {
            total_connections: 5,
            tls_blackhole_count: 4,
            ..DpiCounterSample::default()
        };
        let decision = learner.evaluate_tick(fail_sample, 2_000);
        assert!(decision.mutated);
        assert!(validate_cascade_order(&decision.active_cascade).is_ok());
        assert!(
            decision.active_cascade.iter().all(DpiStrategyGenome::uses_fake),
            "fake-only winner must never regress to dead non-fake groups: {:?}",
            decision.active_cascade.iter().map(|g| &g.label).collect::<Vec<_>>()
        );
    }

    #[test]
    fn repeated_zero_eof_exhausts_mutations_and_recommends_warp() {
        let mut learner = StrategyGenomeLearner::new(
            DpiProfilePreset::AutoBalanced,
            DpiProfilePreset::AutoBalanced.build_cascade(),
        );
        learner.evaluate_tick(DpiCounterSample::default(), 0);

        let mut sample = DpiCounterSample::default();
        let mut last_decision = None;
        for step in 1..=3 {
            sample.total_connections += 3;
            sample.zero_eof_count += 3;
            last_decision = Some(learner.evaluate_tick(sample, step * 15_000));
        }

        let final_d = last_decision.unwrap();
        assert!(final_d.mutated);
        assert!(final_d.recommend_warp_rescue);
        assert_eq!(final_d.mutation_generation, 3);
        assert_eq!(final_d.active_cascade.len(), 4);
        assert!(validate_cascade_order(&final_d.active_cascade).is_ok());
        let unique_modes: std::collections::HashSet<String> = final_d
            .active_cascade
            .iter()
            .map(|g| format!("{:?}", g.split_mode))
            .collect();
        assert_eq!(unique_modes.len(), 4);
    }

    #[test]
    fn unrelated_syn_timeouts_do_not_mutate_healthy_cascade() {
        let initial = DpiProfilePreset::AutoBalanced.build_cascade();
        let mut learner = StrategyGenomeLearner::new(DpiProfilePreset::AutoBalanced, initial.clone());
        learner.evaluate_tick(DpiCounterSample::default(), 0);

        let syn_burst = DpiCounterSample {
            total_connections: 5,
            syn_timeout_count: 5,
            ..DpiCounterSample::default()
        };
        let decision = learner.evaluate_tick(syn_burst, 15_000);
        assert!(!decision.mutated);
        assert_eq!(decision.mutation_generation, 0);
        assert_eq!(decision.active_cascade, initial);

        // Repeated ServerHello blackhole timeouts without completions MUST trigger mutation
        let blackhole_burst = DpiCounterSample {
            total_connections: 9,
            syn_timeout_count: 5,
            tls_blackhole_count: 4,
            ..DpiCounterSample::default()
        };
        let bh_decision = learner.evaluate_tick(blackhole_burst, 16_000);
        assert!(bh_decision.mutated);
        assert_eq!(bh_decision.reason, "client_hello_mutated");
    }

    #[test]
    fn blackhole_burst_triggers_mutation_and_silent_rescan_even_with_background_ok_flows() {
        let mut learner = StrategyGenomeLearner::new(
            DpiProfilePreset::AutoBalanced,
            DpiProfilePreset::AutoBalanced.build_cascade(),
        );
        learner.evaluate_tick(DpiCounterSample::default(), 0);

        let s1 = DpiCounterSample {
            total_connections: 10,
            handshake_ok: 2,
            tls_blackhole_count: 3,
            ..DpiCounterSample::default()
        };
        let d1 = learner.evaluate_tick(s1, 15_000);
        assert!(d1.mutated);
        assert_eq!(d1.mutation_generation, 1);
        assert!(!d1.request_silent_rescan);

        let s2 = DpiCounterSample {
            total_connections: 20,
            handshake_ok: 4,
            tls_blackhole_count: 6,
            ..DpiCounterSample::default()
        };
        let d2 = learner.evaluate_tick(s2, 30_000);
        assert!(d2.mutated);
        assert_eq!(d2.mutation_generation, 2);
        assert!(d2.request_silent_rescan);
    }

    #[test]
    fn non_fake_mutation_preserves_16kb_window_protection() {
        let init = vec![DpiStrategyGenome {
            label: "clean_16kb".into(),
            split_mode: SplitMode::MultiSplitSni,
            tls_record_split: true,
            fake_ttl: FakeTtlMode::FixedTtl(0),
            anti_throttle_16kb_window: true,
            drop_sack_cbpf: true,
            quic_v2_upgrade: true,
            custom_plan: None,
        }];
        let mut learner = StrategyGenomeLearner::new(DpiProfilePreset::AutoBalanced, init);
        learner.evaluate_tick(DpiCounterSample::default(), 0);
        let d = learner.evaluate_tick(
            DpiCounterSample {
                total_connections: 5,
                tls_blackhole_count: 4,
                ..DpiCounterSample::default()
            },
            2_000,
        );
        assert!(d.mutated);
        assert!(
            d.active_cascade.iter().any(|g| g.anti_throttle_16kb_window),
            "expected mutated non-fake cascade to keep 16KB window protection"
        );
    }

    #[test]
    fn mobile_client_hello_mutations_never_set_drop_sack_on_disorder_or_fake() {
        let mut learner = StrategyGenomeLearner::new(
            DpiProfilePreset::MobileLte,
            DpiProfilePreset::MobileLte.build_cascade(),
        );
        learner.evaluate_tick(DpiCounterSample::default(), 0);

        for generation in 1..=3u64 {
            let sample = DpiCounterSample {
                total_connections: generation * 5,
                tls_blackhole_count: generation * 4,
                ..DpiCounterSample::default()
            };
            let d = learner.evaluate_tick(sample, generation * 15_000);
            assert!(d.mutated, "expected mutation at gen {generation}");
            assert_eq!(d.active_cascade.len(), 4);
            assert_eq!(d.active_cascade[3].split_mode, SplitMode::DisoobLowTtl);
            assert!(validate_cascade_order(&d.active_cascade).is_ok());
            for g in &d.active_cascade {
                if g.uses_low_ttl_disorder() || g.uses_fake() {
                    assert!(
                        !g.drop_sack_cbpf,
                        "gen {generation} group {} ({:?}) must not enable drop_sack_cbpf",
                        g.label, g.split_mode
                    );
                }
            }
        }
    }
}
