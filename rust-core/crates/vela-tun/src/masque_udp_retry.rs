//! Short-lived, bounded handover retries. The physical network changes,
//! but the original TUN addresses and the native Smart DNS policy stay intact.

use std::net::IpAddr;
use std::time::{Duration, Instant};

use smoltcp::wire::{Ipv4Packet, UdpPacket};
use vela_dns::{
    DNS_QTYPE_A, DNS_QTYPE_AAAA, ParsedDnsQuery, VIRTUAL_TUN_DNS_V4, VIRTUAL_TUN_DNS_V6,
};

use crate::{ParsedL3Udp, parse_l3_udp};

const CAPACITY: usize = 64;
const RECENT: Duration = Duration::from_millis(1500);
const DELAY: Duration = Duration::from_millis(800);
const LAST_CHANCE: Duration = Duration::from_millis(2650);
const WINDOW: Duration = Duration::from_secs(7);
const TTL: Duration = Duration::from_secs(3);

#[derive(Default)]
pub(super) struct UdpRetry {
    pending: Vec<Entry>,
    window_end: Option<Instant>,
}

struct Entry {
    client: IpAddr,
    port: u16,
    resolver: IpAddr,
    question: ParsedDnsQuery,
    sent: Instant,
    retry: Option<Instant>,
    retried: bool,
    // Keep only the transaction key after the last retry, so another handover
    // or a retransmission from Android cannot re-arm the same transaction.
    packet: Option<Vec<u8>>,
}

fn virtual_dns(ip: IpAddr) -> bool {
    ip == VIRTUAL_TUN_DNS_V4 || ip == VIRTUAL_TUN_DNS_V6
}

fn intact(raw: &[u8], udp: &ParsedL3Udp<'_>) -> bool {
    // parse_l3_udp is deliberately tolerant of truncated packet captures.
    // Never replay one, or an IP packet carrying extra options or padding.
    let offset = match raw[0] {
        0x45 if usize::from(u16::from_be_bytes([raw[2], raw[3]])) == raw.len()
            && Ipv4Packet::new_checked(raw).is_ok_and(|ip| ip.verify_checksum()) =>
        {
            20
        }
        x if x >> 4 == 6 && usize::from(u16::from_be_bytes([raw[4], raw[5]])) + 40 == raw.len() => {
            40
        }
        _ => return false,
    };
    let Ok(packet) = UdpPacket::new_checked(&raw[offset..]) else {
        return false;
    };
    usize::from(packet.len()) + offset == raw.len()
        && ((udp.src_ip.is_ipv4() && packet.checksum() == 0)
            || (packet.checksum() != 0
                && packet.verify_checksum(
                    &super::to_smol_ip(udp.src_ip),
                    &super::to_smol_ip(udp.dst_ip),
                )))
}

impl UdpRetry {
    pub(super) fn sent(&mut self, packet: &[u8], now: Instant) {
        let Some(udp) = parse_l3_udp(packet) else {
            return;
        };
        if udp.dst_port != 53
            || udp.src_port == 0
            || !virtual_dns(udp.dst_ip)
            || udp.payload.len() < 12
            || !intact(packet, &udp)
        {
            return;
        }
        let wire = udp.payload;
        let tx_id = u16::from_be_bytes([wire[0], wire[1]]);
        self.pending.retain(|entry| now < entry.sent + TTL);
        if let Some(i) = self.pending.iter().position(|entry| {
            entry.client == udp.src_ip
                && entry.port == udp.src_port
                && entry.resolver == udp.dst_ip
                && entry.question.tx_id == tx_id
        }) {
            // A client retransmission already performs the retry. A different
            // question reusing this tuple and ID supersedes the old one.
            if self.pending[i]
                .packet
                .as_ref()
                .is_none_or(|old| parse_l3_udp(old).is_some_and(|prev| prev.payload == wire))
            {
                self.pending[i].packet = None;
                self.pending[i].retry = None;
                return;
            }
            self.pending.swap_remove(i);
        }
        if self.pending.len() >= CAPACITY
            || wire.len() > 271
            || wire[4..12] != [0, 1, 0, 0, 0, 0, 0, 0]
        {
            return;
        }
        let Some(question) = vela_dns::parse_dns_query(wire) else {
            return;
        };
        if !matches!(question.flags, 0 | 0x0100)
            || question.qclass != 1
            || !matches!(question.qtype, DNS_QTYPE_A | DNS_QTYPE_AAAA)
            || question.question_end != wire.len()
            || question.qname.is_empty()
            || question.qname.len() + 18 != wire.len()
        {
            return;
        }
        self.pending.push(Entry {
            client: udp.src_ip,
            port: udp.src_port,
            resolver: udp.dst_ip,
            question,
            sent: now,
            retried: false,
            packet: Some(packet.to_vec()),
            retry: self
                .window_end
                .filter(|end| now < *end)
                .map(|_| now + DELAY),
        });
    }

    pub(super) fn received(&mut self, packet: &[u8]) {
        if self.pending.is_empty() {
            return;
        }
        let Some(udp) = parse_l3_udp(packet) else {
            return;
        };
        if udp.src_port != 53 || !virtual_dns(udp.src_ip) || !intact(packet, &udp) {
            return;
        }
        self.pending.retain(|entry| {
            entry.client != udp.dst_ip
                || entry.port != udp.dst_port
                || entry.resolver != udp.src_ip
                || !entry.question.matches_reply(udp.payload)
        });
    }

    pub(super) fn handover(&mut self, now: Instant) {
        self.window_end = Some(now + WINDOW);
        for entry in &mut self.pending {
            if entry.packet.is_some() {
                let eligible = entry.retry.is_some() || now < entry.sent + RECENT;
                entry.retry = (eligible && now + DELAY < entry.sent + TTL).then_some(now + DELAY);
            }
        }
    }

    pub(super) fn next_deadline(&self) -> Option<Instant> {
        self.pending
            .iter()
            .map(|entry| entry.retry.unwrap_or(entry.sent + TTL))
            .min()
    }

    pub(super) fn offline(&mut self) {
        self.window_end = None;
        for entry in &mut self.pending {
            entry.retry = None;
        }
    }

    pub(super) fn send_due(&mut self, now: Instant, mut send: impl FnMut(&[u8]) -> bool) {
        self.pending.retain_mut(|entry| {
            if now >= entry.sent + TTL {
                return false;
            }
            if entry.retry.is_some_and(|at| now >= at)
                && entry.packet.as_deref().is_some_and(&mut send)
            {
                // A validated Wi-Fi link can precede MASQUE recovery by several
                // seconds. One last chance, never beyond the original expiry.
                let last = entry.sent + LAST_CHANCE;
                if !entry.retried && now + Duration::from_millis(350) < last {
                    entry.retried = true;
                    entry.retry = Some(last);
                } else {
                    entry.retry = None;
                    entry.packet = None;
                }
            }
            true
        });
    }

    #[cfg(test)]
    fn due(&mut self, now: Instant) -> Vec<Vec<u8>> {
        let mut packets = Vec::new();
        self.send_due(now, |packet| {
            packets.push(packet.to_vec());
            true
        });
        packets
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::build_l3_udp_packet;

    #[test]
    fn late_retry_is_bounded_and_cancelled_by_reply() {
        let now = Instant::now();
        let mut cache = UdpRetry::default();
        cache.handover(now);
        let a = query(10, true);
        let b = query(11, false);
        cache.sent(&a, now);
        cache.sent(&b, now);
        assert_eq!(cache.due(now + DELAY).len(), 2);
        let udp = parse_l3_udp(&a).unwrap();
        let mut response = udp.payload.to_vec();
        response[2] |= 0x80;
        cache.received(
            &build_l3_udp_packet(udp.dst_ip, 53, udp.src_ip, udp.src_port, &response).unwrap(),
        );
        assert_eq!(cache.due(now + LAST_CHANCE), vec![b]);
        assert!(cache.due(now + LAST_CHANCE).is_empty());
        assert!(cache.due(now + TTL).is_empty());
    }

    #[test]
    fn offline_and_backpressure_do_not_consume_a_retry() {
        let now = Instant::now();
        let mut cache = UdpRetry::default();
        let wire = query(10, true);
        cache.sent(&wire, now);
        cache.handover(now);
        cache.offline();
        assert!(cache.due(now + DELAY).is_empty());
        cache.handover(now + DELAY);
        cache.send_due(now + DELAY * 2, |_| false);
        assert_eq!(cache.due(now + DELAY * 2), vec![wire]);
    }

    fn query(id: u16, v6: bool) -> Vec<u8> {
        let (client, resolver, ty) = if v6 {
            ("fd00::2", IpAddr::V6(VIRTUAL_TUN_DNS_V6), DNS_QTYPE_AAAA)
        } else {
            ("172.16.0.2", IpAddr::V4(VIRTUAL_TUN_DNS_V4), DNS_QTYPE_A)
        };
        let wire = vela_dns::build_dns_query(id, "example.org", ty).unwrap();
        build_l3_udp_packet(client.parse().unwrap(), 40600, resolver, 53, &wire).unwrap()
    }

    #[test]
    fn slides_retry_once_per_transaction_without_extending_lifetime() {
        let mut cache = UdpRetry::default();
        let now = Instant::now();
        let packet = query(10, false);
        cache.sent(&packet, now);
        cache.handover(now + Duration::from_secs(1));
        cache.handover(now + Duration::from_millis(1600));
        assert_eq!(
            cache.next_deadline(),
            Some(now + Duration::from_millis(2400))
        );
        assert!(cache.due(now + Duration::from_secs(2)).is_empty());
        assert_eq!(
            cache.due(now + Duration::from_millis(2400)),
            vec![packet.clone()]
        );
        cache.sent(&packet, now + Duration::from_millis(2401));
        cache.handover(now + Duration::from_millis(2402));
        assert!(cache.due(now + TTL).is_empty());
        assert_eq!(cache.next_deadline(), None);
    }

    #[test]
    fn matching_reply_only_cancels_the_right_virtual_dns_transaction() {
        for v6 in [false, true] {
            let now = Instant::now();
            let mut cache = UdpRetry::default();
            cache.handover(now);
            let request = query(42, v6);
            let udp = parse_l3_udp(&request).unwrap();
            let reply = |port, id, name| {
                let mut wire = vela_dns::build_dns_query(
                    id,
                    name,
                    if v6 { DNS_QTYPE_AAAA } else { DNS_QTYPE_A },
                )
                .unwrap();
                wire[2] |= 0x80;
                build_l3_udp_packet(udp.dst_ip, 53, udp.src_ip, port, &wire).unwrap()
            };
            cache.sent(&request, now);
            cache.received(&reply(40601, 42, "example.org"));
            cache.received(&reply(40600, 43, "example.org"));
            cache.received(&reply(40600, 42, "other.test"));
            assert_eq!(cache.next_deadline(), Some(now + DELAY));
            cache.received(&reply(40600, 42, "example.org"));
            assert!(cache.due(now + DELAY).is_empty());
            assert_eq!(cache.next_deadline(), None);
        }
    }

    #[test]
    fn retry_window_and_stale_query_cutoffs_are_strict() {
        let now = Instant::now();
        let mut cache = UdpRetry::default();
        cache.sent(&query(1, false), now);
        cache.handover(now + RECENT);
        assert!(cache.due(now + RECENT + DELAY).is_empty());
        let boundary = now + RECENT + WINDOW;
        cache.sent(&query(2, true), boundary - Duration::from_millis(1));
        cache.sent(&query(3, false), boundary);
        assert_eq!(cache.due(boundary + DELAY), vec![query(2, true)]);
        cache.handover(boundary + DELAY);
        assert!(cache.due(boundary + TTL).is_empty());
    }

    #[test]
    fn excludes_duplicates_malformed_nonstandard_and_nonvirtual_dns() {
        let now = Instant::now();
        let mut cache = UdpRetry::default();
        cache.handover(now);
        let request = query(1, false);
        let udp = parse_l3_udp(&request).unwrap();
        let mut update = udp.payload.to_vec();
        update[2] = 0x28;
        let mut edns = udp.payload.to_vec();
        edns[11] = 1;
        edns.resize(1200, 0);
        for payload in [
            update,
            edns,
            vela_dns::build_dns_query(3, "example.org", 16).unwrap(),
        ] {
            cache.sent(
                &build_l3_udp_packet(udp.src_ip, udp.src_port, udp.dst_ip, 53, &payload).unwrap(),
                now,
            );
        }
        cache.sent(
            &build_l3_udp_packet(
                udp.src_ip,
                udp.src_port,
                "1.1.1.1".parse().unwrap(),
                53,
                udp.payload,
            )
            .unwrap(),
            now,
        );
        cache.sent(
            &build_l3_udp_packet(udp.src_ip, udp.src_port, udp.dst_ip, 443, udp.payload).unwrap(),
            now,
        );
        cache.sent(&request[..request.len() - 1], now);
        assert_eq!(cache.next_deadline(), None);
        cache.sent(&request, now);
        cache.sent(&request, now);
        assert!(cache.due(now + DELAY).is_empty());
        for id in 10..110 {
            cache.sent(&query(id, false), now + DELAY);
        }
        assert!(cache.pending.len() <= CAPACITY);
    }
}
