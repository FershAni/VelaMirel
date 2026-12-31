//! DNS evidence for a disposable personal calibration session only.
use super::RacedEndpoint;
use crate::crypto::fill_random_bytes;
use smoltcp::wire::{IpAddress, IpProtocol, Ipv4Packet, UdpPacket};
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

const SETTLE: Duration = Duration::from_millis(250);
const LIMIT: Duration = Duration::from_millis(1800);
const A_IN: &[u8] = &[0, 1, 0, 1];

#[derive(Clone, Copy)]
struct Canary {
    name: &'static [u8],
    addresses: [[u8; 4]; 2],
}

const FIRST: Canary = Canary {
    name: b"\x03one\x03one\x03one\x03one\x00",
    addresses: [[1, 1, 1, 1], [1, 0, 0, 1]],
};
const SECOND: Canary = Canary {
    name: b"\x03dns\x06google\x00",
    addresses: [[8, 8, 8, 8], [8, 8, 4, 4]],
};

impl Canary {
    fn query(self, id: u16) -> Vec<u8> {
        let mut bytes = vec![0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        bytes[..2].copy_from_slice(&id.to_be_bytes());
        bytes.extend(self.name);
        bytes.extend(A_IN);
        bytes
    }

    // Neither name needs aliases or additional records. Accept only the
    // literal owner or a direct pointer to the one uncompressed question.
    fn valid(self, dns: &[u8]) -> bool {
        let Some((header, body)) = dns.split_at_checked(12) else {
            return false;
        };
        let flags = u16::from_be_bytes([header[2], header[3]]);
        if flags & 0xfa4f != 0x8000 // standard response, TC=Z=RCODE=0
            || header[4..6] != [0, 1]
            || header[8..] != [0; 4]
            || !body.starts_with(self.name)
        {
            return false;
        }
        let Some(mut records) = body[self.name.len()..].strip_prefix(A_IN) else {
            return false;
        };
        let count = u16::from_be_bytes([header[6], header[7]]);
        for _ in 0..count {
            let Some(data) = records
                .strip_prefix(&[0xc0, 12])
                .or_else(|| records.strip_prefix(self.name))
                .and_then(|rr| rr.strip_prefix(A_IN))
            else {
                return false;
            };
            if data.len() < 10
                || data[4..6] != [0, 4]
                || !self.addresses.iter().any(|a| data[6..10] == *a)
            {
                return false;
            }
            records = &data[10..];
        }
        count > 0 && records.is_empty()
    }
}

fn datagram(src: Ipv4Addr, dst: Ipv4Addr, from: u16, to: u16, dns: &[u8]) -> Vec<u8> {
    let len = 28 + dns.len();
    let mut bytes = vec![0; len];
    let mut ip = Ipv4Packet::new_unchecked(&mut bytes[..]);
    ip.set_version(4);
    ip.set_header_len(20);
    ip.set_total_len(len as u16);
    ip.set_hop_limit(64);
    ip.set_next_header(IpProtocol::Udp);
    ip.set_src_addr(src);
    ip.set_dst_addr(dst);
    ip.fill_checksum();
    let mut udp = UdpPacket::new_unchecked(ip.payload_mut());
    udp.set_src_port(from);
    udp.set_dst_port(to);
    udp.set_len((len - 20) as u16);
    udp.payload_mut().copy_from_slice(dns);
    udp.fill_checksum(&IpAddress::Ipv4(src), &IpAddress::Ipv4(dst));
    bytes
}

struct Probe {
    local: Ipv4Addr,
    resolver: Ipv4Addr,
    port: u16,
    id: u16,
    canary: Canary,
}

impl Probe {
    // Ignore unrelated traffic, including any late HTTPS and first-query
    // packets. A matching negative or altered reply fails the measurement.
    fn reply(&self, packet: &[u8]) -> Option<bool> {
        let ip = Ipv4Packet::new_checked(packet).ok()?;
        if ip.version() != 4
            || ip.frag_offset() != 0
            || ip.next_header() != IpProtocol::Udp
            || ip.src_addr() != self.resolver
            || ip.dst_addr() != self.local
        {
            return None;
        }
        // Identify the transaction before trusting the UDP length field.
        let raw = ip.payload();
        if raw.len() < 10
            || raw[..2] != 53u16.to_be_bytes()
            || raw[2..4] != self.port.to_be_bytes()
            || raw[8..10] != self.id.to_be_bytes()
        {
            return None;
        }
        Some(
            ip.header_len() == 20
                && usize::from(ip.total_len()) == packet.len()
                && !ip.more_frags()
                && ip.verify_checksum()
                && UdpPacket::new_checked(raw).is_ok_and(|udp| {
                    usize::from(udp.len()) == raw.len()
                        && (udp.checksum() == 0
                            || udp.verify_checksum(
                                &IpAddress::Ipv4(self.resolver),
                                &IpAddress::Ipv4(self.local),
                            ))
                        && self.canary.valid(udp.payload())
                }),
        )
    }

    async fn exchange(&self, winner: &mut RacedEndpoint) -> Option<Duration> {
        let inner = datagram(
            self.local,
            self.resolver,
            self.port,
            53,
            &self.canary.query(self.id),
        );
        let wire = winner.2.encapsulate_data(&inner).ok()?;
        let start = Instant::now();
        if winner.1.send(&wire).await.ok()? != wire.len() {
            return None;
        }
        let mut buf = [0; 2048];
        loop {
            let n = winner.1.recv(&mut buf).await.ok()?;
            if let Ok(Some(packet)) = winner.2.decapsulate_data(&buf[..n])
                && let Some(valid) = self.reply(&packet)
            {
                return valid.then(|| start.elapsed());
            }
        }
    }
}

/// Slower of the two DNS round trips, excluding the settling delay. Zero
/// means that the pair could not be verified within the shared budget.
pub(super) async fn measure(
    local: Ipv4Addr,
    resolver: Ipv4Addr,
    winner: &mut RacedEndpoint,
    budget: Duration,
) -> u32 {
    if budget <= SETTLE {
        return 0;
    }
    tokio::time::timeout(budget.min(LIMIT), async {
        let mut random = [0; 8];
        fill_random_bytes(&mut random);
        let [a, b, c, d, e, f, g, h] = random;
        let first = Probe {
            local,
            resolver,
            port: 49152 + u16::from_be_bytes([a, b]) % 8192,
            id: u16::from_be_bytes([c, d]),
            canary: FIRST,
        };
        let rtt = first.exchange(winner).await?;
        tokio::time::sleep(SETTLE).await;
        let second = Probe {
            local,
            resolver,
            port: 57344 + u16::from_be_bytes([e, f]) % 8192,
            id: first.id.wrapping_add(u16::from_be_bytes([g, h]).max(1)),
            canary: SECOND,
        };
        let slowest = rtt.max(second.exchange(winner).await?);
        Some(slowest.as_millis().max(1) as u32)
    })
    .await
    .ok()
    .flatten()
    .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{MockWgResponder, NoiseSession, NoiseWireConfig, generate_x25519_keypair};
    use tokio::net::UdpSocket;

    const LOCAL: Ipv4Addr = Ipv4Addr::new(172, 16, 0, 2);
    const DNS: Ipv4Addr = Ipv4Addr::new(9, 9, 9, 9);

    fn answer(mut query: Vec<u8>, addresses: &[[u8; 4]]) -> Vec<u8> {
        query[2..4].copy_from_slice(&[0x81, 0x80]);
        query[7] = addresses.len() as u8;
        for addr in addresses {
            query.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4]);
            query.extend(addr);
        }
        query
    }

    #[test]
    fn only_expected_a_records_for_the_exact_question() {
        for canary in [FIRST, SECOND] {
            let query = canary.query(27);
            let ok = answer(query.clone(), &canary.addresses);
            assert!(canary.valid(&ok));
            for n in 0..ok.len() {
                assert!(!canary.valid(&ok[..n]));
            }
            for (offset, value) in [
                (2, 1),
                (2, 0x83),
                (3, 0x82),
                (3, 0x83),
                (5, 2),
                (7, 1),
                (11, 1),
                (13, b'z'),
                (query.len() - 3, 28),
                (query.len() + 1, 13),
                (query.len() + 1, query.len() as u8),
                (query.len() + 3, 5),
                (query.len() + 5, 3),
                (query.len() + 11, 5),
            ] {
                let mut bad = ok.clone();
                bad[offset] = value;
                assert!(!canary.valid(&bad), "bad offset {offset}");
            }
            assert!(!canary.valid(&answer(query.clone(), &[])));
            for wrong in [[10, 0, 0, 1], [9, 9, 9, 9], [0; 4]] {
                assert!(!canary.valid(&answer(query.clone(), &[wrong])));
                assert!(!canary.valid(&answer(query.clone(), &[canary.addresses[0], wrong])));
            }
        }
    }

    #[test]
    fn ignores_stale_ids_and_unrelated_packets() {
        let probe = Probe {
            local: LOCAL,
            resolver: DNS,
            id: 27,
            port: 51000,
            canary: SECOND,
        };
        let good = answer(SECOND.query(27), &SECOND.addresses);
        let valid = datagram(DNS, LOCAL, 53, 51000, &good);
        assert_eq!(probe.reply(&valid), Some(true));
        for offset in [10, 25, 26] {
            let mut damaged = valid.clone();
            damaged[offset] ^= 1;
            assert_eq!(probe.reply(&damaged), Some(false));
        }
        for n in 0..valid.len() {
            assert_eq!(probe.reply(&valid[..n]), None);
        }
        for unrelated in [
            datagram(
                DNS,
                LOCAL,
                53,
                51000,
                &answer(SECOND.query(26), &SECOND.addresses),
            ),
            datagram(DNS, LOCAL, 54, 51000, &good),
            datagram(DNS, LOCAL, 53, 51001, &good),
            datagram(LOCAL, LOCAL, 53, 51000, &good),
            datagram(DNS, DNS, 53, 51000, &good),
        ] {
            assert_eq!(probe.reply(&unrelated), None);
        }
        assert_eq!(
            probe.reply(&datagram(DNS, LOCAL, 53, 51000, &good[..10])),
            Some(false)
        );
    }

    #[tokio::test]
    async fn encrypted_pair_requires_both_replies_and_rejects_bad_then_good() {
        let (client, client_pub) = generate_x25519_keypair();
        let (server, server_pub) = generate_x25519_keypair();
        let mut session = NoiseSession::new(NoiseWireConfig::for_cloudflare_warp(
            client, server_pub, [0; 3],
        ));
        let mut peer = MockWgResponder::new(server, client_pub, 0, 0, 1, 2, 4);
        let init = session.format_initiation();
        session
            .consume_response(&peer.handle_initiation(&init).unwrap())
            .unwrap();
        let remote = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = remote.local_addr().unwrap();
        socket.connect(addr).await.unwrap();
        let mut winner = (
            addr,
            socket,
            session,
            super::super::WarpCascadePhase::Phase0Standard,
            1,
        );
        for mode in ["success", "bad_then_good", "missing"] {
            let respond = async {
                let mut previous = None;
                for canary in [FIRST, SECOND] {
                    let mut buf = [0; 2048];
                    let (n, src) = remote.recv_from(&mut buf).await.unwrap();
                    let p = peer.decapsulate_from_client(&buf[..n]).unwrap();
                    let id = u16::from_be_bytes([p[28], p[29]]);
                    let port = u16::from_be_bytes([p[20], p[21]]);
                    let query = canary.query(id);
                    assert_eq!(p, datagram(LOCAL, DNS, port, 53, &query));
                    if let Some((old_id, old_port)) = previous {
                        assert_ne!(id, old_id);
                        assert_ne!(port, old_port);
                        if mode == "missing" {
                            break;
                        }
                        if mode == "bad_then_good" {
                            let bad =
                                datagram(DNS, LOCAL, 53, port, &answer(query.clone(), &[[9; 4]]));
                            remote
                                .send_to(&peer.encapsulate_to_client(&bad), src)
                                .await
                                .unwrap();
                        }
                    }
                    previous = Some((id, port));
                    let good = datagram(DNS, LOCAL, 53, port, &answer(query, &canary.addresses));
                    remote
                        .send_to(&peer.encapsulate_to_client(&good), src)
                        .await
                        .unwrap();
                }
            };
            let pair = async {
                tokio::join!(
                    measure(LOCAL, DNS, &mut winner, Duration::from_millis(1000)),
                    respond
                )
            };
            let (ms, ()) = tokio::time::timeout(LIMIT, pair).await.unwrap();
            assert_eq!(ms > 0, mode == "success");
        }
    }
}
