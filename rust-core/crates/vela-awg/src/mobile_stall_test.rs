mod mobile_stall {
    use super::*;

    // Slots 2 and 6 have different client ports but the same remote IP.
    const FLOWS: &[u8] = &[2, 3, 6];
    const FIRST: u8 = 1;

    fn first_message(v6: bool, offset: u32) -> Vec<u8> {
        let (syn, _) = https_retry_pair(v6, FIRST);
        let (addr, tcp) = if v6 { (8, 40) } else { (12, 20) };
        let mut data = ranking_reply(v6, 6, 512);
        // Keep both addresses and both ports of the original outbound SYN.
        data[addr..tcp + 4].copy_from_slice(&syn[addr..tcp + 4]);
        let isn = u32::from_be_bytes(syn[tcp + 4..tcp + 8].try_into().unwrap());
        data[tcp + 4..tcp + 8].copy_from_slice(&(isn + 1 + offset).to_be_bytes());
        data[tcp + 11] = 1; // ACK the server SYN with ISN 0.
        data
    }

    fn replay(
        v6: bool,
        start: Instant,
        enabled_at: Option<Instant>,
        flows: &[u8],
        retry_syn: bool,
    ) -> HttpsRetries {
        let at = |ms| start + Duration::from_millis(ms);
        let mut watch = HttpsRetries::default();
        if let Some(t) = enabled_at {
            watch.enable_mobile_start(t);
        }
        let (syn, ack) = https_retry_pair(v6, FIRST);
        watch.sent(&syn, start);
        watch.reply(&ack, at(80));
        let data = first_message(v6, 0);
        for delay in [0, 1_000, 3_000] {
            watch.sent(&data, at(100 + delay));
            if retry_syn || delay == 0 {
                for &slot in flows {
                    watch.sent(&https_retry_pair(v6, slot).0, at(110 + delay));
                }
            }
        }
        watch
    }

    #[test]
    fn early_reserve_requires_diverse_live_retries_after_last_progress() {
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        for v6 in [false, true] {
            let simulate = |slots: &[u8], times: &[u64]| {
                let mut watch = HttpsRetries::default();
                let mut window = None;
                // Earlier useful traffic, then HTTPS stops but DNS remains responsive.
                watch.reply(&ranking_reply(v6, 6, 128), start);
                for &delay in times {
                    for &slot in slots {
                        let syn = https_retry_pair(v6, slot).0;
                        UnansweredSyns::record(&mut window, &syn, at(delay));
                        watch.sent(&syn, at(delay));
                    }
                }
                let mut dns = ranking_reply(v6, 17, 24);
                let ip = if v6 { 40 } else { 20 };
                dns[ip..ip + 2].copy_from_slice(&53u16.to_be_bytes());
                UnansweredSyns::awg_reply(&mut window, Some(&dns));
                watch.reply(&dns, at(5_800));
                (watch, window)
            };
            let now = at(6_100);
            let times = [100, 1_100, 3_100];
            let fresh = || simulate(&[1, 2, 3, 4], &times);
            let (mut watch, mut window) = fresh();
            assert!(watch.stalled(now).is_none());
            assert!(!window.as_ref().unwrap().stalled(now));
            assert!(watch.first_reserve_retries(at(6_099), window.as_ref()).is_none());
            assert_eq!(watch.first_reserve_retries(now, window.as_ref()), Some((12, at(100))));
            assert!(watch.first_reserve_retries(at(7_101), window.as_ref()).is_none());
            let ack = ranking_reply(v6, 6, 0);
            UnansweredSyns::awg_reply(&mut window, Some(&ack));
            assert!(watch.first_reserve_retries(now, window.as_ref()).is_none());
            for slots in [&[1, 2, 3][..], &[1, 2, 5, 6], &[1, 5, 9, 13]] {
                let (watch, window) = simulate(slots, &times);
                assert!(watch.first_reserve_retries(now, window.as_ref()).is_none());
            }
            let (watch, window) = simulate(&[1, 2, 3, 4, 5, 6], &[100, 3_100]);
            assert!(watch.first_reserve_retries(now, window.as_ref()).is_none());
            let (mut watch, window) = fresh();
            watch.sent(&first_message(v6, 0), at(5_900));
            assert!(watch.first_reserve_retries(now, window.as_ref()).is_none());
            let (mut watch, window) = fresh();
            for step in 0..=4 {
                watch.sent(&ranking_reply(v6, 17, 64), at(4_900 + step * 250));
            }
            assert!(watch.first_reserve_retries(now, window.as_ref()).is_none());
            let (mut watch, window) = fresh();
            let mut closed = https_retry_pair(v6, 1).0;
            closed[if v6 { 53 } else { 33 }] = 0x14;
            watch.sent(&closed, at(5_900));
            assert!(watch.first_reserve_retries(now, window.as_ref()).is_none());
        }
    }

    #[test]
    fn stalled_first_writes_need_three_distinct_servers_and_no_progress() {
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        for v6 in [false, true] {
            let replay = |slots: &[u8], times: &[u64]| {
                let mut watch = HttpsRetries::default();
                watch.enable_mobile_start(start);
                for &slot in slots {
                    let (syn, reply) = https_retry_pair(v6, slot);
                    watch.sent(&syn, start);
                    watch.reply(&reply, at(70));
                }
                let (addr, tcp) = if v6 { (8, 40) } else { (12, 20) };
                for &time in times {
                    for &slot in slots {
                        let (syn, _) = https_retry_pair(v6, slot);
                        let mut data = first_message(v6, 0);
                        data[addr..tcp + 4].copy_from_slice(&syn[addr..tcp + 4]);
                        data[tcp + 7] = slot + 1;
                        watch.sent(&data, at(time));
                    }
                }
                watch
            };
            let times = [100, 1_100, 3_100];
            let since = Some(at(100));
            let now = at(4_700);
            let mut watch = replay(&[1, 2, 3], &times);
            assert!(watch.mobile_stall(now, since).is_some());
            assert!(watch.mobile_stall(at(4_599), since).is_none());
            assert!(watch.mobile_stall(at(7_500), since).is_none());
            assert!(watch.mobile_stall(now, Some(at(110))).is_none());
            assert!(watch.mobile_stall(now, None).is_none());
            assert!(replay(&[1, 2, 6], &times).mobile_stall(now, since).is_none());
            assert!(replay(&[1, 2, 3], &[100, 1_100]).mobile_stall(now, since).is_none());
            watch.reply(&ranking_reply(v6, 6, 0), at(4_500));
            assert!(watch.mobile_stall(now, since).is_none());
            let mut watch = replay(&[1, 2, 3], &times);
            watch.sent(&first_message(v6, 512), at(3_200));
            assert!(watch.mobile_stall(now, since).is_none());
            let mut watch = replay(&[1, 2, 3], &times);
            for step in 0..=4 {
                watch.sent(&ranking_reply(v6, 17, 64), at(3_400 + step * 250));
            }
            assert!(watch.mobile_stall(now, since).is_none());
        }
    }

    #[test]
    fn retransmitting_first_message_does_not_hide_a_mobile_stall() {
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let since = Some(at(100));
        for v6 in [false, true] {
            let watch = replay(v6, start, Some(start), FLOWS, true);
            assert!(
                watch
                    .handover_stall(at(4_700), Some(start), since)
                    .is_none()
            );
            assert!(watch.mobile_stall(at(4_599), since).is_none());
            assert!(watch.mobile_stall(at(4_700), None).is_none());
            assert!(watch.mobile_stall(at(4_700), since).is_some());

            // Keep the retries fresh when testing expiry of the network window.
            let late = at(26_000);
            let expired = replay(v6, late, Some(start), FLOWS, true);
            assert!(expired.mobile_stall(at(30_700), Some(at(26_100))).is_none());
        }
    }

    #[test]
    fn requires_mobile_permission_and_retransmissions_to_multiple_ips() {
        let start = Instant::now();
        let since = Some(start + Duration::from_millis(100));
        let now = start + Duration::from_millis(4_700);
        for v6 in [false, true] {
            for (enabled, flows, retry) in [
                (None, FLOWS, true),
                (Some(start), &[2, 6, 10][..], true),
                (Some(start), &[2][..], false),
                (Some(start), FLOWS, false),
            ] {
                let watch = replay(v6, start, enabled, flows, retry);
                assert!(watch.mobile_stall(now, since).is_none());
            }
        }
    }

    #[test]
    fn mobile_recovery_needs_recent_proof_and_rejects_live_ack_or_reused_port() {
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let since = Some(at(100));
        for v6 in [false, true] {
            let stalled = || replay(v6, start, Some(start), &[2, 3], true);
            let mut watch = stalled();
            assert!(watch.mobile_stall(at(4_700), since).is_some());
            assert!(watch.mobile_stall(at(7_111), since).is_none());
            assert!(watch.mobile_stall(at(4_700), Some(at(150))).is_none());
            let (syn, mut ack) = https_retry_pair(v6, FIRST);
            ack[if v6 { 53 } else { 33 }] = 0x10;
            watch.reply(&ack, at(3_200));
            assert!(watch.mobile_stall(at(4_700), since).is_none());

            let mut watch = stalled();
            watch.sent(&syn, at(3_300));
            assert!(watch.mobile_stall(at(4_700), since).is_none());
            let mut watch = stalled();
            watch.disable_mobile_start();
            assert!(watch.mobile_stall(at(4_700), since).is_none());
        }
    }

    #[test]
    fn parallel_syns_count_only_retries_after_the_last_authenticated_reply() {
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let since = Some(at(100));
        for v6 in [false, true] {
            let mut watch = HttpsRetries::default();
            watch.enable_mobile_start(start);
            for slot in 1..=3 {
                watch.sent(&https_retry_pair(v6, slot).0, start);
            }
            watch.reply(&https_retry_pair(v6, FIRST).1, at(80));
            watch.sent(&first_message(v6, 0), at(100));
            for delay in [1_000, 3_000] {
                for slot in [2, 3] {
                    watch.sent(&https_retry_pair(v6, slot).0, at(delay));
                }
                watch.sent(&first_message(v6, 0), at(delay + 100));
            }
            assert!(watch.mobile_stall(at(5_499), since).is_none());
            assert_eq!(watch.mobile_stall(at(5_500), since), Some((4, at(1_000))));
            let mut close = https_retry_pair(v6, FIRST).0;
            close[if v6 { 53 } else { 33 }] = 0x14;
            watch.sent(&close, at(5_501));
            assert!(watch.mobile_stall(at(5_502), since).is_none());
        }
    }

    #[test]
    fn old_initial_retransmission_does_not_count_with_new_syns() {
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let mut watch = replay(false, start, Some(start), &[], false);
        for delay in [20_000, 21_000, 23_000] {
            for slot in [2, 3] {
                watch.sent(&https_retry_pair(false, slot).0, at(delay));
            }
        }
        assert!(watch.mobile_stall(at(24_700), Some(at(100))).is_none());
    }

    #[test]
    fn late_control_uses_three_retried_flows_only_after_the_last_reply() {
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        for v6 in [false, true] {
            let build = |slots: &[u8], confirmed: bool| {
                let mut watch = HttpsRetries::default();
                watch.enable_mobile_start(start);
                let (syn, ack) = https_retry_pair(v6, FIRST);
                watch.sent(&syn, start);
                if confirmed {
                    watch.reply(&ack, at(60));
                    watch.sent(&first_message(v6, 0), at(90));
                    watch.reply(&ack, at(1_100));
                }
                // A late control packet invalidates the first client write.
                // New connections follow in two waves, as in the LTE run.
                for (wave, slots) in slots.chunks(2).enumerate() {
                    let first = 1_210 + wave as u64 * 2_000;
                    for delay in [0, 1_000] {
                        for &slot in slots {
                            watch.sent(&https_retry_pair(v6, slot).0, at(first + delay));
                        }
                    }
                }
                watch
            };
            let since = Some(at(1_200));
            let now = at(5_700);
            let mut watch = build(FLOWS, true);
            assert!(watch.mobile_stall(now, since).is_none());
            assert_eq!(watch.control_stall(now, since, 8), Some((6, at(1_210))));
            assert!(watch.control_stall(at(5_699), since, 8).is_none());
            assert!(watch.control_stall(now, since, 7).is_none());
            assert!(watch.control_stall(now, None, 10).is_none());
            assert!(watch.control_stall(now, Some(at(2_210)), 10).is_none());
            assert!(watch.control_stall(at(8_500), since, 10).is_none());
            for (slots, confirmed) in [(FLOWS, false), (&[2, 6, 10][..], true), (&[2, 3][..], true)]
            {
                assert!(
                    build(slots, confirmed)
                        .control_stall(now, since, 10)
                        .is_none()
                );
            }
            let mut close = https_retry_pair(v6, 2).0;
            close[if v6 { 53 } else { 33 }] = 0x11;
            watch.sent(&close, now);
            assert!(watch.control_stall(now, since, 10).is_none());
        }
    }

    #[test]
    fn control_stall_cannot_borrow_old_syns_or_interrupt_a_live_session() {
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let since = Some(at(1_200));
        let now = at(6_900);
        let stalled = || {
            let mut watch = HttpsRetries::default();
            watch.enable_mobile_start(start);
            let (syn, ack) = https_retry_pair(false, FIRST);
            watch.sent(&syn, start);
            watch.reply(&ack, at(50));
            for delay in [100, 1_100, 2_500, 4_600] {
                for &slot in FLOWS {
                    watch.sent(&https_retry_pair(false, slot).0, at(delay));
                }
            }
            watch
        };
        let mut watch = stalled();
        assert_eq!(watch.control_stall(now, since, 12), Some((6, at(2_500))));
        assert!(
            watch
                .control_stall(at(7_500), Some(at(2_501)), 12)
                .is_none()
        );
        watch.reply(&ranking_reply(false, 6, 80), at(5_000));
        assert!(watch.control_stall(now, since, 12).is_none());
        let mut watch = stalled();
        for step in 0..5 {
            watch.sent(&ranking_reply(false, 17, 128), at(5_000 + step * 250));
        }
        assert!(watch.control_stall(now, since, 12).is_none());
        let mut watch = stalled();
        watch.sent(&first_message(false, 0), at(6_000));
        assert!(watch.control_stall(now, since, 12).is_none());
    }

    #[test]
    fn short_connect_timeouts_keep_only_sustained_demand_in_the_current_window() {
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        for v6 in [false, true] {
            let since = Some(at(1_140));
            let mut watch = HttpsRetries::default();
            watch.enable_mobile_start(start);
            let (syn, reply) = https_retry_pair(v6, FIRST);
            watch.sent(&syn, start);
            watch.reply(&reply, at(70));
            watch.sent(&first_message(v6, 0), at(90));
            watch.reply(&reply, at(1_070));
            // Untracked writes keep the TLS-specific shortcut disabled.
            watch.sent(&ranking_reply(v6, 6, 30), at(1_100));
            // A SYN, then a late virtual DNS reply and keepalive. The
            // general TCP watch outlives these replies; the fast one must not.
            watch.sent(&https_retry_pair(v6, 8).0, at(1_105));
            let mut dns = ranking_reply(v6, 17, 18);
            let ip = if v6 { 40 } else { 20 };
            dns[ip..ip + 2].copy_from_slice(&53u16.to_be_bytes());
            watch.reply(&dns, at(1_110));
            let mut single = HttpsRetries::default();
            single.enable_mobile_start(start);
            single.sent(&syn, start);
            single.reply(&reply, at(70));
            single.sent(&https_retry_pair(v6, 8).0, at(1_105));
            single.authenticated();
            for (ms, slot) in [
                (1_150, 2),
                (1_180, 3),
                (2_150, 2),
                (2_180, 3),
                (3_160, 4),
                (4_150, 2),
                (4_180, 3),
                (5_180, 5),
            ] {
                let packet = https_retry_pair(v6, slot).0;
                watch.sent(&packet, at(ms));
                single.sent(&https_retry_pair(v6, slot * 4).0, at(ms));
            }
            let now = at(5_650);
            assert!(single.control_stall(now, since, 36).is_none());
            assert!(watch.control_stall(now, since, 11).is_none());
            assert!(watch.control_stall(at(5_649), since, 36).is_none());
            assert_eq!(watch.control_stall(now, since, 36), Some((8, at(1_150))));
            assert!(watch.control_stall(at(7_500), since, 36).is_none());
            assert!(watch.control_stall(now, Some(at(1_151)), 36).is_none());
            watch.reply(&ranking_reply(v6, 6, 400), now);
            assert!(watch.control_stall(now, since, 36).is_none());
        }
    }

    #[test]
    fn inbound_data_udp_stream_or_progress_beyond_first_window_prevents_rotation() {
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let since = Some(at(100));
        for v6 in [false, true] {
            let stalled = || replay(v6, start, Some(start), FLOWS, true);
            let mut watch = stalled();
            let (addr, tcp) = if v6 { (8, 40) } else { (12, 20) };
            let (_, other) = https_retry_pair(v6, 4);
            let mut inbound = ranking_reply(v6, 6, 64);
            inbound[addr..tcp + 4].copy_from_slice(&other[addr..tcp + 4]);
            watch.reply(&inbound, at(4_200));
            assert!(watch.mobile_stall(at(4_700), since).is_none());

            let mut watch = stalled();
            let mut udp = ranking_reply(v6, 17, 64);
            udp[addr..tcp + 4].copy_from_slice(&https_retry_pair(v6, 4).0[addr..tcp + 4]);
            for step in 0..=4 {
                watch.sent(&udp, at(3_400 + step * 250));
            }
            assert!(watch.mobile_stall(at(4_700), since).is_none());

            let mut watch = stalled();
            watch.sent(&first_message(v6, 4_097), at(4_200));
            assert!(watch.mobile_stall(at(4_700), since).is_none());
        }
    }
}
