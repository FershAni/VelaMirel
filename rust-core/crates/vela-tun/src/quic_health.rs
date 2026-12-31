//! Network-local observations for direct QUIC. A lost Initial alone cannot select TCP.
use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::time::{Duration, Instant};

use parking_lot::Mutex;

const WINDOW: Duration = Duration::from_secs(30);
const COOLDOWN: Duration = Duration::from_secs(60);
const MAX_PEERS: usize = 256;
const MAX_ATTEMPTS: usize = 8;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Snapshot {
    pub(super) sent: u64,
    pub(super) reply: u64,
    pub(super) data: u64,
    pub(super) timeout: u64,
    pub(super) fallback: u64,
}

struct Attempt {
    token: u64,
    sent: Instant,
    timeout: Option<Instant>,
}

#[derive(Default)]
struct Peer {
    attempts: VecDeque<Attempt>,
    tcp: Option<Instant>,
    last_hint: Option<Instant>,
}

#[derive(Default)]
struct State {
    epoch: u64,
    peers: HashMap<IpAddr, Peer>,
    counts: Snapshot,
}

impl State {
    fn peer(&mut self, ip: IpAddr, now: Instant) -> Option<&mut Peer> {
        if self.peers.len() >= MAX_PEERS && !self.peers.contains_key(&ip) {
            // Never evict a live cooldown. At capacity, leave new addresses on QUIC.
            self.peers.retain(|_, peer| {
                peer.last_hint
                    .is_some_and(|t| now.saturating_duration_since(t) < COOLDOWN)
                    || peer
                        .tcp
                        .is_some_and(|t| now.saturating_duration_since(t) < WINDOW)
                    || peer.attempts.iter().any(|a| {
                        now.saturating_duration_since(a.timeout.unwrap_or(a.sent)) < WINDOW
                    })
            });
            if self.peers.len() >= MAX_PEERS {
                return None;
            }
        }
        Some(self.peers.entry(ip).or_default())
    }
}

#[derive(Default)]
pub(super) struct QuicHealth(Mutex<State>);

impl std::fmt::Debug for QuicHealth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("QuicHealth").field(&self.snapshot()).finish()
    }
}

fn recent(event: Instant, now: Instant) -> bool {
    now.checked_duration_since(event)
        .is_some_and(|age| age < WINDOW)
}

impl QuicHealth {
    pub(super) fn epoch(&self) -> u64 {
        self.0.lock().epoch
    }

    pub(super) fn reset(&self) {
        let mut state = self.0.lock();
        *state = State {
            epoch: state.epoch.wrapping_add(1),
            ..State::default()
        };
    }

    pub(super) fn snapshot(&self) -> Snapshot {
        self.0.lock().counts
    }

    pub(super) fn sent(&self, epoch: u64, ip: IpAddr, token: u64, now: Instant) {
        let mut state = self.0.lock();
        if state.epoch != epoch {
            return;
        }
        if let Some(peer) = state.peer(ip, now) {
            if peer.attempts.iter().any(|a| a.token == token) {
                return;
            }
            if peer.attempts.len() == MAX_ATTEMPTS {
                peer.attempts.pop_front();
            }
            peer.attempts.push_back(Attempt {
                token,
                sent: now,
                timeout: None,
            });
        }
        state.counts.sent += 1;
    }

    pub(super) fn timeout(&self, epoch: u64, ip: IpAddr, token: u64, now: Instant) {
        let mut state = self.0.lock();
        if state.epoch != epoch {
            return;
        }
        // The relay reports each flow once, even if a concurrent reply cleared its evidence.
        state.counts.timeout += 1;
        if let Some(peer) = state.peers.get_mut(&ip)
            && let Some(attempt) = peer.attempts.iter_mut().find(|a| a.token == token)
            && attempt.timeout.is_none()
            && recent(attempt.sent, now)
        {
            attempt.timeout = Some(now);
        }
    }

    pub(super) fn reply(&self, epoch: u64, ip: IpAddr, token: u64, now: Instant) {
        let mut state = self.0.lock();
        if state.epoch == epoch {
            state.counts.reply += 1;
            if let Some(peer) = state.peers.get_mut(&ip) {
                // Even a late reply invalidates overlapping and older failures.
                peer.attempts.retain(|a| a.token != token && a.sent > now);
            }
        }
    }

    pub(super) fn data(&self, epoch: u64, ip: IpAddr) {
        let mut state = self.0.lock();
        if state.epoch == epoch {
            state.counts.data += 1;
            if let Some(peer) = state.peers.get_mut(&ip) {
                peer.attempts.clear();
            }
        }
    }

    /// Called only after a direct TCP video stream delivered at least 16 KiB.
    pub(super) fn tcp_data(&self, epoch: u64, ip: IpAddr, now: Instant) {
        let mut state = self.0.lock();
        if state.epoch == epoch
            && let Some(peer) = state.peer(ip, now)
        {
            peer.tcp = peer.tcp.max(Some(now));
        }
    }

    /// Atomically consume one hint for a new direct flow. Existing relays are never switched.
    pub(super) fn prefer_tcp(&self, epoch: u64, ip: IpAddr, now: Instant) -> bool {
        let mut state = self.0.lock();
        if state.epoch != epoch {
            return false;
        }
        let Some(peer) = state.peers.get_mut(&ip) else {
            return false;
        };
        if !peer.tcp.is_some_and(|t| recent(t, now))
            || peer
                .last_hint
                .is_some_and(|t| now.saturating_duration_since(t) < COOLDOWN)
            || peer
                .attempts
                .iter()
                .filter(|a| a.timeout.is_some_and(|t| recent(t, now)))
                .nth(1)
                .is_none()
        {
            return false;
        }
        peer.attempts.clear();
        peer.last_hint = Some(now);
        state.counts.fallback += 1;
        true
    }
}

// RFC 9000 §16. Reject lengths that cannot fit usize on 32-bit Android.
fn read_length(input: &mut &[u8]) -> Option<usize> {
    let first = *input.first()?;
    let width = 1 << (first >> 6);
    let bytes = input.get(..width)?;
    let value = bytes[1..]
        .iter()
        .fold(u64::from(first & 0x3f), |n, &b| (n << 8) | u64::from(b));
    *input = &input[width..];
    usize::try_from(value).ok()
}

/// First client Initial only (RFC 9000 §§7.2, 14.1, 17.2.2 and RFC 9369 §3.2).
/// Only inspect the unprotected fields. The datagram may contain coalesced packets.
pub(super) fn is_initial(buf: &[u8]) -> bool {
    if buf.len() < 1200 {
        return false;
    }
    let version = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]);
    if !matches!(
        (version, buf[0] & 0xf0),
        (vela_proto::QUIC_V1_VERSION, 0xc0) | (vela_proto::QUIC_V2_VERSION, 0xd0)
    ) {
        return false;
    }
    let dcid = usize::from(buf[5]);
    if !(8..=20).contains(&dcid) {
        return false;
    }
    let scid = usize::from(buf[6 + dcid]);
    if scid > 20 {
        return false;
    }
    let mut rest = &buf[7 + dcid + scid..];
    let Some(token) = read_length(&mut rest) else {
        return false;
    };
    let Some(mut payload) = rest.get(token..) else {
        return false;
    };
    // Four bytes of packet number space plus the 16-byte header protection sample.
    read_length(&mut payload).is_some_and(|n| n >= 20 && n <= payload.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    const IP: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    const WAIT: Duration = Duration::from_millis(2500);

    fn miss(h: &QuicHealth, ip: IpAddr, token: u64, now: Instant) -> Instant {
        let epoch = h.epoch();
        h.sent(epoch, ip, token, now);
        h.timeout(epoch, ip, token, now + WAIT);
        now + WAIT
    }

    #[test]
    fn requires_distinct_sent_flows_and_recent_tcp_on_exact_peer() {
        let h = QuicHealth::default();
        let other: IpAddr = "2001:db8::1".parse().unwrap();
        let start = Instant::now();
        let e = h.epoch();
        h.tcp_data(e, other, start);
        let t = miss(&h, IP, 1, start);
        h.sent(e, IP, 1, t);
        assert_eq!(h.snapshot().sent, 1);
        assert_eq!(h.snapshot().timeout, 1);
        let t = miss(&h, IP, 2, t);
        assert!(!h.prefer_tcp(e, IP, t));
        assert!(!h.prefer_tcp(e, other, t));
        h.tcp_data(e, IP, t);
        assert!(h.prefer_tcp(e, IP, t));
        assert!(!h.prefer_tcp(e, IP, t));
        let t = miss(&h, other, 3, t);
        assert!(!h.prefer_tcp(e, other, t));
        let t = miss(&h, other, 4, t);
        assert!(h.prefer_tcp(e, other, t));
        assert_eq!(h.snapshot().fallback, 2);
    }

    #[test]
    fn late_reply_and_data_cancel_evidence_including_parallel_timeouts() {
        let h = QuicHealth::default();
        let e = h.epoch();
        let start = Instant::now();
        h.tcp_data(e, IP, start);
        for token in 1..=4 {
            h.sent(e, IP, token, start);
        }
        let t = start + WAIT;
        h.timeout(e, IP, 1, t);
        h.timeout(e, IP, 2, t);
        h.reply(e, IP, 1, t);
        h.timeout(e, IP, 3, t);
        h.timeout(e, IP, 4, t);
        assert!(!h.prefer_tcp(e, IP, t));
        let t = miss(&h, IP, 5, t);
        let t = miss(&h, IP, 6, t);
        h.data(e, IP);
        assert!(!h.prefer_tcp(e, IP, t));
        assert_eq!(
            h.snapshot(),
            Snapshot {
                sent: 6,
                reply: 1,
                data: 1,
                timeout: 6,
                fallback: 0
            }
        );
    }

    #[test]
    fn handover_rejects_all_late_events_and_forgets_tcp() {
        let h = QuicHealth::default();
        let stale = h.epoch();
        let start = Instant::now();
        h.tcp_data(stale, IP, start);
        let t = miss(&h, IP, 1, start);
        let t = miss(&h, IP, 2, t);
        h.reset();
        let e = h.epoch();
        assert_ne!(stale, e);
        h.sent(stale, IP, 3, t);
        h.timeout(stale, IP, 3, t);
        h.tcp_data(stale, IP, t);
        assert_eq!(h.snapshot(), Snapshot::default());
        let t = miss(&h, IP, 4, t);
        let t = miss(&h, IP, 5, t);
        assert!(!h.prefer_tcp(e, IP, t));
        h.tcp_data(e, IP, t);
        h.reply(stale, IP, 1, t);
        h.data(stale, IP);
        assert!(!h.prefer_tcp(stale, IP, t));
        assert!(h.prefer_tcp(e, IP, t));
    }

    #[test]
    fn stale_tcp_and_expired_failures_cannot_arm_a_hint() {
        let h = QuicHealth::default();
        let e = h.epoch();
        let start = Instant::now();
        h.tcp_data(e, IP, start);
        let t = miss(&h, IP, 1, start + WINDOW);
        let t = miss(&h, IP, 2, t);
        assert!(!h.prefer_tcp(e, IP, t));
        h.tcp_data(e, IP, t + WINDOW);
        let t = miss(&h, IP, 3, t + WINDOW);
        assert!(!h.prefer_tcp(e, IP, t));
        let t = miss(&h, IP, 4, t);
        assert!(h.prefer_tcp(e, IP, t));
    }

    #[test]
    fn hint_is_one_shot_with_cooldown_even_after_a_reply() {
        let h = QuicHealth::default();
        let e = h.epoch();
        let t = miss(&h, IP, 1, Instant::now());
        let t = miss(&h, IP, 2, t);
        h.tcp_data(e, IP, t);
        assert!(h.prefer_tcp(e, IP, t));
        h.reply(e, IP, 2, t);
        let end = t + COOLDOWN;
        h.tcp_data(e, IP, end - 3 * WAIT);
        let t = miss(&h, IP, 3, end - 3 * WAIT);
        let t = miss(&h, IP, 4, t);
        assert!(!h.prefer_tcp(e, IP, t));
        assert!(h.prefer_tcp(e, IP, end));
        assert_eq!(h.snapshot().fallback, 2);
    }

    #[test]
    fn tracking_is_bounded_and_reclaims_expired_peers() {
        let h = QuicHealth::default();
        let e = h.epoch();
        let t = Instant::now();
        for id in 0..MAX_PEERS + 10 {
            h.sent(e, IpAddr::V4(Ipv4Addr::from(id as u32)), id as u64, t);
        }
        assert_eq!(h.0.lock().peers.len(), MAX_PEERS);
        for id in 0..MAX_ATTEMPTS + 10 {
            h.sent(e, IP, id as u64, t + WINDOW);
        }
        let state = h.0.lock();
        assert_eq!(state.peers.len(), 1);
        assert_eq!(state.peers[&IP].attempts.len(), MAX_ATTEMPTS);
    }

    #[test]
    fn client_initial_checks_version_type_cids_and_declared_lengths() {
        let mut buf = [0u8; 1200];
        buf[..6].copy_from_slice(&[0xcf, 0, 0, 0, 1, 8]);
        buf[16..18].copy_from_slice(&[0x44, 0x9e]); // 1182 bytes, no token
        assert!(is_initial(&buf));
        assert!(!is_initial(&buf[..1199]));
        buf[0] = 0xd1;
        assert!(!is_initial(&buf));
        buf[1..5].copy_from_slice(&vela_proto::QUIC_V2_VERSION.to_be_bytes());
        assert!(is_initial(&buf));
        buf[0] = 0xc1;
        assert!(!is_initial(&buf));
        buf[0] = 0xd1;
        buf[15..21].copy_from_slice(&[0x40, 2, 1, 2, 0x44, 0x9b]);
        assert!(is_initial(&buf));
        for (index, bad) in [
            (0, 0x90),
            (1, 0xfa),
            (5, 0),
            (5, 7),
            (5, 21),
            (14, 21),
            (15, 0xff),
            (19, 19),
            (20, 0x9c),
        ] {
            let mut invalid = buf;
            invalid[index] = bad;
            assert!(!is_initial(&invalid), "index={index} value={bad}");
        }
        buf[15..23].fill(0xff);
        assert!(!is_initial(&buf));
    }
}
