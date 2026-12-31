mod retry_waves {
    use super::*;

    // https_retry_pair gives each slot a distinct local port and ISN. Slots
    // four apart share a destination, so each wave here uses exactly two IPs.
    const FIRST: &[u8] = &[0, 1, 4];
    const SECOND: &[u8] = &[8, 9, 12];

    fn waves(start: Instant, v6: bool, first: &[u8], second: &[u8]) -> HttpsRetries {
        let mut watch = HttpsRetries::default();
        for (offset, slots) in [(0, first), (5, second)] {
            for second in [offset, offset + 1] {
                for &slot in slots {
                    let (syn, _) = https_retry_pair(v6, slot);
                    watch.sent(&syn, start + Duration::from_secs(second));
                }
            }
        }
        watch
    }

    #[test]
    fn outbound_udp_stream_defers_two_group_recovery_but_probes_and_dns_do_not() {
        let start = Instant::now();
        let now = start + Duration::from_secs(8);
        for v6 in [false, true] {
            let mut datagram = ranking_reply(v6, 17, 64);
            let mut watch = waves(start, v6, FIRST, SECOND);
            watch.sent(&datagram, now - Duration::from_secs(1));
            assert!(watch.repeated_groups(now).is_some());
            for step in 0..=4 {
                watch.sent(&datagram, now - Duration::from_millis(1_000 - step * 250));
            }
            assert!(watch.repeated_groups(now).is_none());
            let mut dns = waves(start, v6, FIRST, SECOND);
            let offset = if v6 { 40 } else { 20 };
            datagram[offset + 2..offset + 4].copy_from_slice(&53u16.to_be_bytes());
            for step in 0..=4 {
                dns.sent(&datagram, now - Duration::from_millis(1_000 - step * 250));
            }
            assert!(dns.repeated_groups(now).is_some());
        }
    }

    #[test]
    fn two_independent_https_groups_are_detected_on_ipv4_and_ipv6() {
        let start = Instant::now();
        for v6 in [false, true] {
            let watch = waves(start, v6, FIRST, SECOND);
            assert!(
                watch
                    .repeated_groups(start + Duration::from_secs(8))
                    .is_some()
            );
        }
    }

    #[test]
    fn each_group_requires_multiple_destination_ips() {
        let start = Instant::now();
        let at = start + Duration::from_secs(8);
        for v6 in [false, true] {
            let one_ip: &[u8] = &[0, 4, 16];
            for (first, second) in [
                (one_ip, &[8, 12, 20][..]),
                (one_ip, SECOND),
                (FIRST, &[8, 12, 20][..]),
            ] {
                assert!(
                    waves(start, v6, first, second)
                        .repeated_groups(at)
                        .is_none()
                );
            }
        }
    }

    #[test]
    fn neither_one_burst_nor_retries_of_the_same_flows_count_as_two_groups() {
        let start = Instant::now();
        let at = start + Duration::from_secs(8);
        for v6 in [false, true] {
            let burst: &[u8] = &[0, 1, 2, 3, 4, 5];
            for (first, second) in [
                (burst, &[][..]),
                (&[][..], burst),
                (FIRST, FIRST),
                (burst, &[8][..]),
            ] {
                assert!(
                    waves(start, v6, first, second)
                        .repeated_groups(at)
                        .is_none()
                );
            }
        }
    }

    #[test]
    fn expired_retries_cannot_support_a_recent_group() {
        let start = Instant::now();
        for v6 in [false, true] {
            let watch = waves(start, v6, FIRST, SECOND);
            // The first wave's last SYN is nine seconds old, the second's only four.
            assert!(
                watch
                    .repeated_groups(start + Duration::from_secs(10))
                    .is_none()
            );
        }
    }

    #[test]
    fn a_matching_syn_ack_in_either_wave_blocks_recovery() {
        let start = Instant::now();
        for v6 in [false, true] {
            for slot in [FIRST[0], SECOND[0]] {
                let mut watch = waves(start, v6, FIRST, SECOND);
                let (_, ack) = https_retry_pair(v6, slot);
                watch.reply(&ack, start + Duration::from_secs(7));
                assert!(
                    watch
                        .repeated_groups(start + Duration::from_secs(8))
                        .is_none()
                );
            }
        }
    }

    #[test]
    fn healthy_traffic_protects_the_tunnel_even_when_all_six_syns_go_unanswered() {
        let start = Instant::now();
        for v6 in [false, true] {
            for protocol in [6, 17] {
                let mut watch = waves(start, v6, FIRST, SECOND);
                watch.reply(
                    &ranking_reply(v6, protocol, 8),
                    start + Duration::from_secs(7),
                );
                assert!(
                    watch
                        .repeated_groups(start + Duration::from_secs(8))
                        .is_none()
                );
            }
        }
    }
}
