//! Session-local evidence only. A silent relay alone may be an ordinary one-way stream.
use std::net::IpAddr;
use std::time::{Duration, Instant};

const GAP: Duration = Duration::from_secs(3);
const WINDOW: Duration = Duration::from_secs(8);

#[derive(Default)]
pub(super) struct Watch(Option<Burst>, u64);

struct Burst {
    first: Instant,
    last: Instant,
    peers: [Option<(IpAddr, Instant, bool)>; 8],
    sent: u16,
}

impl Watch {
    pub(super) fn reset(&mut self) {
        self.0 = None;
    }

    pub(super) fn sent_in(&mut self, epoch: u64, peer: IpAddr, now: Instant) {
        if self.1 != epoch {
            self.reset();
            self.1 = epoch;
        }
        self.sent(peer, now);
    }

    pub(super) fn stalled_in(&self, epoch: u64, now: Instant) -> Option<(u16, Instant)> {
        if self.1 != epoch {
            return None;
        }
        self.stalled(now)
    }

    fn sent(&mut self, peer: IpAddr, now: Instant) {
        if self
            .0
            .as_ref()
            .is_some_and(|b| now.duration_since(b.last) > GAP)
        {
            self.reset();
        }
        let b = self.0.get_or_insert(Burst {
            first: now,
            last: now,
            peers: [None; 8],
            sent: 0,
        });
        b.last = now;
        b.sent = b.sent.saturating_add(1);
        // Keep only recent destinations. Single probes to different addresses
        // must never count as retries to the same relay.
        let mut oldest = 0;
        for i in 0..b.peers.len() {
            if let Some((ip, last, repeated)) = &mut b.peers[i] {
                if *ip == peer {
                    *repeated = now.duration_since(*last) <= GAP;
                    *last = now;
                    return;
                }
            }
            if b.peers[i].map(|p| p.1) < b.peers[oldest].map(|p| p.1) {
                oldest = i;
            }
        }
        b.peers[oldest] = Some((peer, now, false));
    }

    fn stalled(&self, now: Instant) -> Option<(u16, Instant)> {
        let b = self.0.as_ref()?;
        (b.sent >= 24
            && b.peers
                .iter()
                .flatten()
                .filter(|(_, last, repeated)| *repeated && now.duration_since(*last) <= GAP)
                .count()
                >= 2
            && b.last.duration_since(b.first) >= WINDOW
            && now.duration_since(b.last) <= GAP)
            .then_some((b.sent, b.first))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn burst(w: &mut Watch, start: Instant, seconds: u64, multi: bool) {
        for i in 0..=seconds * 4 {
            let peer = if multi && i % 2 == 1 {
                "2001:db8::1"
            } else {
                "192.0.2.1"
            };
            w.sent(
                peer.parse().unwrap(),
                start + Duration::from_millis(i * 250),
            );
        }
    }

    #[test]
    fn sustained_dual_stack_relay_outage_needs_a_full_window() {
        let mut w = Watch::default();
        let t = Instant::now();
        burst(&mut w, t, 7, true);
        assert!(w.stalled(t + WINDOW).is_none());
        w.sent("192.0.2.1".parse().unwrap(), t + WINDOW);
        assert_eq!(w.stalled(t + WINDOW), Some((30, t)));
        assert!(
            w.stalled(t + WINDOW + GAP + Duration::from_secs(1))
                .is_none()
        );
    }

    #[test]
    fn one_peer_idle_sparse_or_short_bursts_do_not_rotate() {
        let t = Instant::now();
        let mut w = Watch::default();
        burst(&mut w, t, 12, false);
        assert!(w.stalled(t + Duration::from_secs(12)).is_none());
        burst(&mut w, t + Duration::from_secs(16), 4, true);
        assert!(w.stalled(t + Duration::from_secs(20)).is_none());
        w.reset();
        for i in 0..=10 {
            let now = t + Duration::from_secs(i);
            w.sent(IpAddr::from([192, 0, 2, 1 + (i % 2) as u8]), now);
            assert!(w.stalled(now).is_none());
        }
    }

    #[test]
    fn first_peer_may_disappear_but_distinct_single_probes_are_not_retries() {
        let t = Instant::now();
        let mut w = Watch::default();
        w.sent(IpAddr::from([192, 0, 2, 9]), t);
        burst(&mut w, t, 8, true);
        assert!(w.stalled(t + WINDOW).is_some());
        w.reset();
        burst(&mut w, t, 8, false);
        for i in 2..=10 {
            w.sent(IpAddr::from([192, 0, 2, i]), t + WINDOW);
            assert!(w.stalled(t + WINDOW).is_none());
        }
    }

    #[test]
    fn reused_tunnel_must_not_rotate_on_previous_mode_evidence() {
        let t = Instant::now();
        let mut w = Watch::default();
        burst(&mut w, t, 8, true);
        assert!(w.stalled_in(0, t + WINDOW).is_some());
        assert!(w.stalled_in(1, t + WINDOW).is_none());
        w.sent_in(2, IpAddr::from([192, 0, 2, 1]), t + WINDOW);
        assert!(w.stalled_in(2, t + WINDOW).is_none());
    }

    #[test]
    fn reply_or_lifecycle_reset_drops_the_entire_burst() {
        let t = Instant::now();
        let mut w = Watch::default();
        burst(&mut w, t, 7, true);
        w.reset();
        burst(&mut w, t + WINDOW, 7, true);
        assert!(w.stalled(t + Duration::from_secs(15)).is_none());
    }
}
