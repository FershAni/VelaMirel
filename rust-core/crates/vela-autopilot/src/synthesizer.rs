//! Deterministic TSPU Analyzer & Smart ByeDPI Strategy Synthesizer.
//!
//! Classifies observed Russian ISP / TSPU blocking signatures across probe waves
//! (SNI blackhole, RST, 0-EOF, TLS alert, 16 KiB stream shaping, close GGC TTL cap, PQ-TLS)
//! and builds an ordered, invariant-safe multi-group `DpiStrategyGenome` cascade along with
//! its canonical round-trippable ByeDPI CLI string.

use vela_dpi::{
    DpiProfilePreset, DpiStrategyGenome, FakeTtlMode, SplitMode, format_cascade_as_dsl,
    validate_cascade_order,
};

use crate::probe::{ProbeCandidate, ProbeOutcome, build_full_winning_cascade};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TspuBlockKind {
    None,
    SniReset,
    SniZeroEof,
    SniBlackhole,
    TlsAlert,
    HttpRedirect,
    Throttle16Kb,
    HardBlock,
    Offline,
}

impl TspuBlockKind {
    pub fn as_tag(self) -> &'static str {
        match self {
            Self::None => "clean",
            Self::SniReset => "sni_rst",
            Self::SniZeroEof => "zero_eof",
            Self::SniBlackhole => "sni_blackhole",
            Self::TlsAlert => "tls_alert",
            Self::HttpRedirect => "http_redirect",
            Self::Throttle16Kb => "16kb_shaper",
            Self::HardBlock => "hard_block",
            Self::Offline => "offline",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TspuNetworkProfile {
    pub block_kind: TspuBlockKind,
    pub measured_in_ttl: Option<u8>,
    pub safe_fake_ttl_max: u8,
    pub pq_tls_verified: bool,
    pub shaper_16kb_detected: bool,
    pub clean_split_ok: bool,
    pub disorder_ok: bool,
    pub fake_ok: bool,
    pub oob_ok: bool,
}

impl TspuNetworkProfile {
    pub fn compact_tag(&self) -> String {
        let mut tags = Vec::with_capacity(5);
        if self.block_kind != TspuBlockKind::None {
            tags.push(self.block_kind.as_tag().to_owned());
        }
        if self.pq_tls_verified {
            tags.push("pq_ok".to_owned());
        }
        tags.push(format!("ttl{}", self.safe_fake_ttl_max));
        let winner_class = if self.clean_split_ok {
            "clean_split"
        } else if self.disorder_ok {
            "disorder"
        } else if self.fake_ok {
            "chameleon"
        } else if self.oob_ok {
            "disoob"
        } else {
            "fallback"
        };
        tags.push(winner_class.to_owned());
        tags.join("|")
    }
}

#[derive(Debug, Clone)]
pub struct SynthesizedStrategyPlan {
    pub score_bps: u64,
    pub handshake_ms: u32,
    pub probe_rx_bytes: usize,
    pub preset: DpiProfilePreset,
    pub cascade: Vec<DpiStrategyGenome>,
    pub dsl_args: String,
    pub tspu_profile: String,
}

fn is_oob_mode(mode: SplitMode) -> bool {
    matches!(
        mode,
        SplitMode::OobAfterCleanFallback | SplitMode::DisoobLowTtl | SplitMode::OobSplitDisorder
    )
}

fn is_clean_split_mode(mode: SplitMode) -> bool {
    matches!(
        mode,
        SplitMode::FlowsealMultiRecSplit | SplitMode::MultiSplitSni
    )
}

fn safe_ttl_cap(measured_in_ttl: Option<u8>, is_mobile: bool) -> u8 {
    match measured_in_ttl {
        Some(t) if (118..=128).contains(&t) => 4,
        Some(t) if (65..=117).contains(&t) => 5,
        Some(t) if t <= 64 => {
            let hops = 64u8.saturating_sub(t);
            if hops <= 8 { 4 } else { 5 }
        }
        _ if is_mobile => 4,
        _ => 5,
    }
}

fn classify_block_kind(
    observations: &[(ProbeCandidate, ProbeOutcome, u64, u64)],
) -> (TspuBlockKind, bool) {
    let mut saw_16kb = false;
    let mut saw_blackhole = false;
    let mut saw_zero_eof = false;
    let mut saw_reset = false;
    let mut saw_alert = false;
    let mut saw_redirect = false;

    for (_cand, out, _score, _rank) in observations {
        if out.success {
            continue;
        }
        if out.partial_payload(crate::probe::CANARY_MIN_BODY_BYTES) {
            saw_16kb = true;
        } else if out.error == "timeout_tls_hs" || out.error.contains("blackhole") {
            saw_blackhole = true;
        } else if out.error.contains("eof") || out.error == "tls_handshake_failed" {
            if out.init_rx_hex.starts_with("1503") {
                saw_alert = true;
            } else if out.init_rx_hex.starts_with("48545450") {
                saw_redirect = true;
            } else if out.init_rx_bytes == 0 {
                saw_zero_eof = true;
            } else {
                saw_blackhole = true;
            }
        } else if out.error.contains("reset") {
            saw_reset = true;
        } else if out.http_status == 301
            || out.http_status == 302
            || out.http_status == 307
            || out.http_status == 403
            || out.http_status == 451
        {
            saw_redirect = true;
        }
    }

    let kind = if saw_16kb {
        TspuBlockKind::Throttle16Kb
    } else if saw_blackhole {
        TspuBlockKind::SniBlackhole
    } else if saw_reset {
        TspuBlockKind::SniReset
    } else if saw_alert {
        TspuBlockKind::TlsAlert
    } else if saw_redirect {
        TspuBlockKind::HttpRedirect
    } else if saw_zero_eof {
        TspuBlockKind::SniZeroEof
    } else {
        TspuBlockKind::None
    };
    (kind, saw_16kb)
}

/// Analyzes all wave probe observations plus optional ICMP inbound TTL and synthesizes an
/// invariant-safe, orthogonal multi-group cascade and canonical ByeDPI DSL string.
pub fn analyze_and_synthesize(
    observations: &[(ProbeCandidate, ProbeOutcome, u64, u64)],
    measured_in_ttl: Option<u8>,
    preferred: DpiProfilePreset,
    is_mobile: bool,
) -> Option<SynthesizedStrategyPlan> {
    let mut winners: Vec<&(ProbeCandidate, ProbeOutcome, u64, u64)> = observations
        .iter()
        .filter(|(_, out, _, _)| out.success)
        .collect();
    if winners.is_empty() {
        return None;
    }

    // Sort lexicographically by (pq_tls_ok, non_oob_preference, rank_score) so clean/non-OOB
    // strategies always win Group 0 when another clean candidate also passed PQ-TLS.
    let has_non_oob_pq = winners.iter().any(|(c, out, _, _)| {
        out.pq_tls_ok && !c.groups.first().is_some_and(|g| is_oob_mode(g.split_mode))
    });
    let has_non_oob_any = winners
        .iter()
        .any(|(c, _, _, _)| !c.groups.first().is_some_and(|g| is_oob_mode(g.split_mode)));
    let prefer_mobile_disorder = is_mobile
        && winners.iter().any(|(c, out, _, _)| {
            out.pq_tls_ok
                && c.groups.first().is_some_and(|g| {
                    matches!(
                        g.split_mode,
                        SplitMode::HostFakeSplitMidSld | SplitMode::TinyMssMultiRec
                    )
                })
        });

    winners.sort_by(|a, b| {
        let a_non_oob = !a.0.groups.first().is_some_and(|g| is_oob_mode(g.split_mode));
        let b_non_oob = !b.0.groups.first().is_some_and(|g| is_oob_mode(g.split_mode));
        let a_is_disorder = a.0.groups.first().is_some_and(|g| {
            matches!(
                g.split_mode,
                SplitMode::HostFakeSplitMidSld | SplitMode::TinyMssMultiRec
            )
        });
        let b_is_disorder = b.0.groups.first().is_some_and(|g| {
            matches!(
                g.split_mode,
                SplitMode::HostFakeSplitMidSld | SplitMode::TinyMssMultiRec
            )
        });
        let a_key = (
            a.1.pq_tls_ok,
            if has_non_oob_pq || has_non_oob_any {
                a_non_oob
            } else {
                true
            },
            if prefer_mobile_disorder {
                a_is_disorder
            } else {
                true
            },
            a.3,
        );
        let b_key = (
            b.1.pq_tls_ok,
            if has_non_oob_pq || has_non_oob_any {
                b_non_oob
            } else {
                true
            },
            if prefer_mobile_disorder {
                b_is_disorder
            } else {
                true
            },
            b.3,
        );
        b_key.cmp(&a_key)
    });

    let (block_kind, shaper_16kb_detected) = classify_block_kind(observations);
    let safe_max = safe_ttl_cap(measured_in_ttl, is_mobile);
    let min_ttl = if is_mobile { 2 } else { 3 }.min(safe_max);

    let mut clean_split_ok = false;
    let mut disorder_ok = false;
    let mut fake_ok = false;
    let mut oob_ok = false;
    for (cand, _, _, _) in &winners {
        if let Some(g) = cand.groups.first() {
            if is_clean_split_mode(g.split_mode) {
                clean_split_ok = true;
            } else if g.uses_fake() {
                fake_ok = true;
            } else if is_oob_mode(g.split_mode) {
                oob_ok = true;
            } else {
                disorder_ok = true;
            }
        }
    }

    let best = winners[0];
    let primary_genome = best.0.groups.first()?.clone();
    let pq_tls_verified = best.1.pq_tls_ok;

    let profile = TspuNetworkProfile {
        block_kind,
        measured_in_ttl,
        safe_fake_ttl_max: safe_max,
        pq_tls_verified,
        shaper_16kb_detected,
        clean_split_ok,
        disorder_ok,
        fake_ok,
        oob_ok,
    };

    let mut chosen: Vec<DpiStrategyGenome> = Vec::with_capacity(4);
    chosen.push(primary_genome.clone());

    let push_if_valid = |list: &mut Vec<DpiStrategyGenome>, cand: DpiStrategyGenome| {
        if list.len() >= 4 {
            return;
        }
        if list
            .iter()
            .any(|g| g.split_mode == cand.split_mode || g.label == cand.label)
        {
            return;
        }
        list.push(cand);
        if validate_cascade_order(list).is_err() {
            list.pop();
        }
    };

    // 1. Add other orthogonal winning candidates before synthesized fallbacks.
    // On mobile networks where disorder already passed PQ-TLS, pair a NO-TLSREC PureDisorderS3
    // slot next to a TLSREC disorder winner (matching Tele2 GGC results) and skip a 3rd in-order
    // clean split so Chameleon + trailing DisoobLowTtl rescue always fit inside 4 groups.
    for w in winners.iter().skip(1) {
        if let Some(g) = w.0.groups.first() {
            if is_mobile && disorder_ok && chosen.len() >= 2 && is_clean_split_mode(g.split_mode) {
                continue;
            }
            if is_mobile
                && disorder_ok
                && chosen.len() == 1
                && winners.len() >= 3
                && g.split_mode == SplitMode::TinyMssMultiRec
                && !chosen.iter().any(|c| c.split_mode == SplitMode::PureDisorderS3)
            {
                let pure = winners
                    .iter()
                    .filter_map(|(c, _, _, _)| c.groups.first())
                    .find(|cand| cand.split_mode == SplitMode::PureDisorderS3)
                    .cloned()
                    .unwrap_or_else(|| DpiStrategyGenome {
                        label: "synth_pure_disorder_sni".into(),
                        split_mode: SplitMode::PureDisorderS3,
                        tls_record_split: false,
                        fake_ttl: FakeTtlMode::None,
                        anti_throttle_16kb_window: shaper_16kb_detected,
                        drop_sack_cbpf: false,
                        quic_v2_upgrade: true,
                        custom_plan: None,
                    });
                push_if_valid(&mut chosen, pure);
                continue;
            }
            push_if_valid(&mut chosen, g.clone());
        }
    }

    // 2. If 16 KiB stream shaping was observed, guarantee an Anti-16KB window-clamped group
    if shaper_16kb_detected && !chosen.iter().any(|g| g.anti_throttle_16kb_window) {
        let mut clamped = primary_genome.with_16kb_anti_shaping();
        clamped.label = format!("synth_16kb_{}", primary_genome.label);
        if clamped.split_mode == primary_genome.split_mode {
            // Pair window clamp with TinyMss multi-rec or Flowseal when distinct
            clamped.split_mode = if primary_genome.split_mode == SplitMode::TinyMssMultiRec {
                SplitMode::FlowsealMultiRecSplit
            } else {
                SplitMode::TinyMssMultiRec
            };
            clamped.drop_sack_cbpf = !clamped.uses_low_ttl_disorder();
        }
        push_if_valid(&mut chosen, clamped);
    }

    // 3. Guarantee orthogonal non-fake disorder / backup slots strictly BEFORE TTL-fake Chameleon
    // so `validate_cascade_order` stays monotonic (`clean/disorder -> fake -> OOB`).
    if !primary_genome.uses_fake() {
        push_if_valid(
            &mut chosen,
            DpiStrategyGenome {
                label: "synth_sni_disorder".into(),
                split_mode: SplitMode::HostFakeSplitMidSld,
                tls_record_split: true,
                fake_ttl: FakeTtlMode::None,
                anti_throttle_16kb_window: shaper_16kb_detected,
                drop_sack_cbpf: false,
                quic_v2_upgrade: true,
                custom_plan: None,
            },
        );
        if is_mobile && chosen.len() < 2 {
            push_if_valid(
                &mut chosen,
                DpiStrategyGenome {
                    label: "synth_pure_disorder_sni".into(),
                    split_mode: SplitMode::PureDisorderS3,
                    tls_record_split: false,
                    fake_ttl: FakeTtlMode::None,
                    anti_throttle_16kb_window: shaper_16kb_detected,
                    drop_sack_cbpf: false,
                    quic_v2_upgrade: true,
                    custom_plan: None,
                },
            );
        } else if !is_mobile && chosen.len() < 3 {
            push_if_valid(
                &mut chosen,
                DpiStrategyGenome {
                    label: "synth_tiny_mss".into(),
                    split_mode: SplitMode::TinyMssMultiRec,
                    tls_record_split: true,
                    fake_ttl: FakeTtlMode::None,
                    anti_throttle_16kb_window: shaper_16kb_detected,
                    drop_sack_cbpf: false,
                    quic_v2_upgrade: true,
                    custom_plan: None,
                },
            );
        }
    }

    // 4. Add a safe TTL-capped Chameleon backup tuned to the measured ICMP hop distance
    let safe_auto_ttl = FakeTtlMode::AutoTtl {
        delta: 2,
        min_ttl,
        max_ttl: safe_max,
    };
    push_if_valid(
        &mut chosen,
        DpiStrategyGenome {
            label: format!("synth_chameleon_ttl{safe_max}"),
            split_mode: SplitMode::FullFakeChameleon,
            tls_record_split: true,
            fake_ttl: safe_auto_ttl,
            anti_throttle_16kb_window: shaper_16kb_detected,
            drop_sack_cbpf: false,
            quic_v2_upgrade: true,
            custom_plan: None,
        },
    );

    // 5. Add DisOOB trailing rescue strictly last when slots remain
    if is_mobile || oob_ok || !clean_split_ok {
        push_if_valid(
            &mut chosen,
            DpiStrategyGenome {
                label: "synth_disoob_rescue".into(),
                split_mode: SplitMode::DisoobLowTtl,
                tls_record_split: true,
                fake_ttl: FakeTtlMode::FixedTtl(1),
                anti_throttle_16kb_window: shaper_16kb_detected,
                drop_sack_cbpf: false,
                quic_v2_upgrade: true,
                custom_plan: None,
            },
        );
    }

    let final_preset = if shaper_16kb_detected {
        DpiProfilePreset::Aggressive16KbBypass
    } else if is_mobile {
        DpiProfilePreset::MobileLte
    } else {
        best.0.preset
    };

    let cascade = if chosen.is_empty() || validate_cascade_order(&chosen).is_err() {
        build_full_winning_cascade(preferred, vec![primary_genome])
    } else {
        chosen
    };

    let dsl_args = format_cascade_as_dsl(&cascade);
    Some(SynthesizedStrategyPlan {
        score_bps: best.2,
        handshake_ms: best.1.handshake_ms,
        probe_rx_bytes: best.1.body_bytes,
        preset: final_preset,
        cascade,
        dsl_args,
        tspu_profile: profile.compact_tag(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use vela_dpi::parse_byedpi_strategy;

    fn mk_cand(preset: DpiProfilePreset, label: &str, mode: SplitMode, fake_ttl: FakeTtlMode) -> ProbeCandidate {
        ProbeCandidate {
            preset,
            groups: vec![DpiStrategyGenome {
                label: label.to_owned(),
                split_mode: mode,
                tls_record_split: true,
                fake_ttl,
                anti_throttle_16kb_window: false,
                drop_sack_cbpf: false,
                quic_v2_upgrade: true,
                custom_plan: None,
            }],
        }
    }

    fn ok_out(pq_ok: bool, body_bytes: usize) -> ProbeOutcome {
        ProbeOutcome {
            success: true,
            pq_tls_ok: pq_ok,
            body_bytes,
            handshake_ms: 80,
            total_ms: 190,
            http_status: 200,
            ..ProbeOutcome::default()
        }
    }

    fn fail_out(err: &'static str, body_bytes: usize) -> ProbeOutcome {
        ProbeOutcome {
            success: false,
            error: err,
            body_bytes,
            ..ProbeOutcome::default()
        }
    }

    #[test]
    fn server_errors_and_complete_pages_do_not_select_shaping_profile() {
        let cand = mk_cand(DpiProfilePreset::AutoBalanced, "test", SplitMode::FlowsealMultiRecSplit, FakeTtlMode::None);
        for (status, error) in [(429, "http_non_2xx"), (503, "http_non_2xx"), (200, "short_body_complete")] {
            let out = ProbeOutcome { http_status: status, ..fail_out(error, 16_384) };
            let (_, shaping) = classify_block_kind(&[(cand.clone(), out, 0, 0)]);
            assert!(!shaping);
        }
    }

    #[test]
    fn wifi_clean_winner_synthesizes_oob_free_roundtrip_dsl() {
        let obs = vec![
            (
                mk_cand(DpiProfilePreset::AutoBalanced, "flow", SplitMode::FlowsealMultiRecSplit, FakeTtlMode::None),
                ok_out(true, 28_672),
                1_200_000,
                2_400_000,
            ),
            (
                mk_cand(DpiProfilePreset::AutoBalanced, "oob", SplitMode::DisoobLowTtl, FakeTtlMode::FixedTtl(1)),
                ok_out(true, 28_672),
                1_500_000,
                3_000_000,
            ),
        ];
        let plan = analyze_and_synthesize(&obs, Some(54), DpiProfilePreset::AutoBalanced, false)
            .expect("synthesized plan");
        assert_eq!(plan.cascade[0].split_mode, SplitMode::FlowsealMultiRecSplit);
        assert!(validate_cascade_order(&plan.cascade).is_ok());
        assert!(plan.tspu_profile.contains("pq_ok"));
        assert!(plan.tspu_profile.contains("clean_split"));
        let parsed = parse_byedpi_strategy(&plan.dsl_args).expect("dsl roundtrips");
        assert_eq!(parsed.groups.len(), plan.cascade.len());
    }

    #[test]
    fn close_ggc_ttl_and_16kb_shaper_synthesizes_ttl4_and_wssize_group() {
        let obs = vec![
            (
                mk_cand(DpiProfilePreset::MobileLte, "flow_16kb", SplitMode::FlowsealMultiRecSplit, FakeTtlMode::None),
                ProbeOutcome { http_status: 200, ..fail_out("timeout_body_16kb", 16_384) },
                0,
                0,
            ),
            (
                mk_cand(
                    DpiProfilePreset::MobileLte,
                    "chameleon",
                    SplitMode::FullFakeChameleon,
                    FakeTtlMode::AutoTtl {
                        delta: 2,
                        min_ttl: 2,
                        max_ttl: 4,
                    },
                ),
                ok_out(true, 28_672),
                900_000,
                1_800_000,
            ),
        ];
        let plan = analyze_and_synthesize(&obs, Some(119), DpiProfilePreset::MobileLte, true)
            .expect("synthesized mobile plan");
        assert_eq!(plan.preset, DpiProfilePreset::Aggressive16KbBypass);
        assert!(plan.tspu_profile.contains("16kb_shaper"));
        assert!(plan.tspu_profile.contains("ttl4"));
        assert!(plan.dsl_args.contains("--wssize 1024:2097152"));
        assert!(validate_cascade_order(&plan.cascade).is_ok());
        assert!(parse_byedpi_strategy(&plan.dsl_args).is_ok());
    }

    #[test]
    fn mobile_prefers_sni_disorder_over_clean_split_when_both_pass_pq() {
        let mut obs = vec![
            (
                mk_cand(DpiProfilePreset::AutoBalanced, "flow", SplitMode::FlowsealMultiRecSplit, FakeTtlMode::None),
                ok_out(true, 28_672),
                1_200_000,
                2_400_000,
            ),
            (
                mk_cand(DpiProfilePreset::AutoBalanced, "disorder", SplitMode::HostFakeSplitMidSld, FakeTtlMode::None),
                ok_out(true, 28_672),
                1_000_000,
                2_000_000,
            ),
        ];
        obs[1].1.handshake_ms = 321;
        obs[1].1.body_bytes = 26_999;
        let mob = analyze_and_synthesize(&obs, Some(119), DpiProfilePreset::MobileLte, true)
            .expect("mobile plan");
        assert_eq!((mob.score_bps, mob.handshake_ms, mob.probe_rx_bytes), (1_000_000, 321, 26_999));
        assert_eq!(mob.cascade[0].split_mode, SplitMode::HostFakeSplitMidSld);
        assert!(
            mob.cascade
                .iter()
                .any(|g| g.split_mode == SplitMode::FlowsealMultiRecSplit)
        );
        assert!(validate_cascade_order(&mob.cascade).is_ok());

        let wifi = analyze_and_synthesize(&obs, Some(54), DpiProfilePreset::AutoBalanced, false)
            .expect("wifi plan");
        assert_eq!(wifi.cascade[0].split_mode, SplitMode::FlowsealMultiRecSplit);
    }

    #[test]
    fn mobile_wave1_three_winners_keeps_disoob_rescue_and_wifi_stays_oob_free() {
        let obs = vec![
            (
                mk_cand(DpiProfilePreset::AutoBalanced, "flow", SplitMode::FlowsealMultiRecSplit, FakeTtlMode::None),
                ok_out(true, 28_672),
                1_200_000,
                2_400_000,
            ),
            (
                mk_cand(DpiProfilePreset::AutoBalanced, "disorder", SplitMode::HostFakeSplitMidSld, FakeTtlMode::None),
                ok_out(true, 28_672),
                1_000_000,
                2_000_000,
            ),
            (
                mk_cand(DpiProfilePreset::AutoBalanced, "tiny", SplitMode::TinyMssMultiRec, FakeTtlMode::None),
                ok_out(true, 28_672),
                950_000,
                1_900_000,
            ),
        ];
        let mob = analyze_and_synthesize(&obs, Some(119), DpiProfilePreset::MobileLte, true)
            .expect("mobile plan");
        assert_eq!(mob.cascade.len(), 4);
        assert_eq!(mob.cascade[0].split_mode, SplitMode::HostFakeSplitMidSld);
        assert_eq!(mob.cascade[1].split_mode, SplitMode::PureDisorderS3);
        assert!(!mob.cascade[1].tls_record_split);
        assert_eq!(mob.cascade[2].split_mode, SplitMode::FullFakeChameleon);
        assert_eq!(mob.cascade[3].split_mode, SplitMode::DisoobLowTtl);
        assert!(mob.cascade.iter().all(|g| !g.anti_throttle_16kb_window));
        assert!(validate_cascade_order(&mob.cascade).is_ok());
        assert!(parse_byedpi_strategy(&mob.dsl_args).is_ok());

        let wifi = analyze_and_synthesize(&obs, Some(54), DpiProfilePreset::AutoBalanced, false)
            .expect("wifi plan");
        assert!(
            wifi.cascade.iter().all(|g| g.split_mode != SplitMode::DisoobLowTtl),
            "Wi-Fi must stay strictly OOB-free"
        );
    }

    #[test]
    fn single_clean_winner_places_non_fake_disorder_before_chameleon_on_wifi_and_mobile() {
        let obs = vec![(
            mk_cand(
                DpiProfilePreset::AutoBalanced,
                "flowseal_multirec_split",
                SplitMode::FlowsealMultiRecSplit,
                FakeTtlMode::None,
            ),
            ok_out(true, 28_672),
            600_000,
            1_200_000,
        )];

        for is_mobile in [false, true] {
            let plan = analyze_and_synthesize(
                &obs,
                Some(if is_mobile { 119 } else { 54 }),
                if is_mobile {
                    DpiProfilePreset::MobileLte
                } else {
                    DpiProfilePreset::AutoBalanced
                },
                is_mobile,
            )
            .expect("synthesized plan");
            assert!(plan.cascade.len() >= 3);
            assert_eq!(plan.cascade[0].split_mode, SplitMode::FlowsealMultiRecSplit);
            assert_eq!(plan.cascade[1].split_mode, SplitMode::HostFakeSplitMidSld);
            assert!(plan.cascade[0].can_happy_eyeballs_race());
            assert!(plan.cascade[1].can_happy_eyeballs_race());
            let cham_idx = plan
                .cascade
                .iter()
                .position(|g| g.split_mode == SplitMode::FullFakeChameleon)
                .expect("expected FullFakeChameleon backup");
            assert!(cham_idx >= 2, "Chameleon must follow non-fake backups (idx={cham_idx})");
            assert!(validate_cascade_order(&plan.cascade).is_ok());
            assert!(parse_byedpi_strategy(&plan.dsl_args).is_ok());
        }
    }
}
