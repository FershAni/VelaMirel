//! Session-local evidence only. A silent relay alone may be an ordinary one-way stream.
use std::net::IpAddr;
use std::time::{Duration, Instant};

const GAP: Duration = Duration::from_secs(3);
const WINDOW: Duration = Duration::from_secs(8);

const SETUP_GAP: Duration = Duration::from_millis(1500);
const SETUP_WINDOW: Duration = Duration::from_secs(2);

#[derive(Default)]
pub(super) struct Watch {
    epoch: u64,
    all: Option<Burst>,
    setup: Option<Burst>,
}

// Classify only tagged relay traffic after successful transmission.
// No transaction IDs, attributes or packet bytes survive this call.
fn setup_request(packet: &[u8]) -> Option<u16> {
    let (17, udp) = super::endpoint_segment(packet)? else {
        return None;
    };
    if udp.len() < 28 || !super::has_endpoint_payload(17, udp) {
        return None;
    }
    let body = &udp[8..];
    let kind = u16::from_be_bytes([body[0], body[1]]);
    let len = usize::from(u16::from_be_bytes([body[2], body[3]]));
    (matches!(kind, 1 | 3)
        && len % 4 == 0
        && len + 20 == body.len()
        && body[4..8] == vela_proto::STUN_MAGIC_COOKIE.to_be_bytes())
    .then_some(kind)
}

struct Burst {
    first: Instant,
    last: Instant,
    peers: [Option<(IpAddr, Instant, bool)>; 8],
    sent: u16,
}

impl Watch {
    pub(super) fn reset(&mut self) {
        self.all = None;
        self.setup = None;
    }

    pub(super) fn sent_in(&mut self, epoch: u64, peer: IpAddr, now: Instant, packet: &[u8]) {
        if self.epoch != epoch {
            self.reset();
            self.epoch = epoch;
        }
        self.sent(peer, now);
        self.record_setup(peer, now, packet);
    }

    // Before the first normal reply the startup HTTPS exchange can vouch
    // only for this exact session. Never feed the general UDP watchdog here.
    pub(super) fn before_reply(
        &mut self,
        epoch: u64,
        verified: Option<u64>,
        peer: IpAddr,
        now: Instant,
        packet: &[u8],
    ) {
        if verified != Some(epoch) {
            return;
        }
        if self.epoch != epoch {
            self.reset();
            self.epoch = epoch;
        }
        self.record_setup(peer, now, packet);
    }

    fn record_setup(&mut self, peer: IpAddr, now: Instant, packet: &[u8]) {
        if let Some(kind) = setup_request(packet) {
            // Binding counts as demand, but only repeated TURN Allocate
            // requests to two different destinations prove relay retries.
            Burst::record(
                &mut self.setup,
                (kind == 3).then_some(peer),
                now,
                SETUP_GAP,
                Duration::from_millis(250),
            );
        }
    }

    pub(super) fn stalled_in(&self, epoch: u64, now: Instant) -> Option<(u16, Instant)> {
        if self.epoch != epoch {
            return None;
        }
        self.stalled(now)
    }

    fn sent(&mut self, peer: IpAddr, now: Instant) {
        Burst::record(&mut self.all, Some(peer), now, GAP, Duration::ZERO);
    }

    fn stalled(&self, now: Instant) -> Option<(u16, Instant)> {
        if let Some(setup) = self.setup.as_ref()
            && setup.stalled(now, 16, SETUP_WINDOW, SETUP_GAP)
        {
            let b = self.all.as_ref().unwrap_or(setup);
            return Some((b.sent, b.first));
        }
        let b = self.all.as_ref()?;
        b.stalled(now, 24, WINDOW, GAP).then_some((b.sent, b.first))
    }
}

impl Burst {
    fn record(
        slot: &mut Option<Self>,
        peer: Option<IpAddr>,
        now: Instant,
        gap: Duration,
        min_retry: Duration,
    ) {
        if slot
            .as_ref()
            .is_some_and(|b| now.duration_since(b.last) > gap)
        {
            *slot = None;
        }
        // A Binding-only prefix cannot start the Allocate timeout.
        if slot.is_none() && peer.is_none() {
            return;
        }
        let b = slot.get_or_insert(Burst {
            first: now,
            last: now,
            peers: [None; 8],
            sent: 0,
        });
        b.last = now;
        b.sent = b.sent.saturating_add(1);
        let Some(peer) = peer else { return };
        // Keep only recent destinations. Single probes to different addresses
        // must never count as retries to the same relay.
        let mut oldest = 0;
        for i in 0..b.peers.len() {
            if let Some((ip, last, repeated)) = &mut b.peers[i] {
                if *ip == peer {
                    let elapsed = now.duration_since(*last);
                    if elapsed < min_retry {
                        return;
                    }
                    *repeated = elapsed <= gap;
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

    fn stalled(&self, now: Instant, minimum: u16, window: Duration, gap: Duration) -> bool {
        self.sent >= minimum
            && self.last.duration_since(self.first) >= window
            && now.duration_since(self.last) <= gap
            && self
                .peers
                .iter()
                .flatten()
                .filter(|(_, last, repeated)| *repeated && now.duration_since(*last) <= gap)
                .count()
                >= 2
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
        w.sent_in(2, IpAddr::from([192, 0, 2, 1]), t + WINDOW, &[]);
        assert!(w.stalled_in(2, t + WINDOW).is_none());
    }

    fn request(kind: u8) -> [u8; 68] {
        let mut p = [0; 68];
        p[0] = 0x60;
        p[5] = 28;
        p[6] = 17;
        p[40..46].copy_from_slice(&[0x90, 1, 13, 150, 0, 28]);
        p[49] = kind;
        p[52..56].copy_from_slice(&vela_proto::STUN_MAGIC_COOKIE.to_be_bytes());
        p
    }

    #[test]
    fn setup_checks_both_lengths_cookie_method_and_protocol() {
        let p = request(3);
        assert_eq!(setup_request(&p), Some(3));
        for n in 0..p.len() {
            assert_eq!(setup_request(&p[..n]), None);
        }
        for (i, value) in [(6, 6), (45, 27), (48, 1), (49, 4), (51, 4), (52, 0)] {
            let mut bad = p;
            bad[i] = value;
            assert_eq!(setup_request(&bad), None);
        }
    }

    #[test]
    fn early_setup_requires_live_repeated_allocations_and_same_session() {
        let t = Instant::now();
        for case in [
            "binding", "single", "once", "sparse", "reset", "mode", "pause", "ok",
        ] {
            let mut w = Watch::default();
            for i in 0..=16 {
                if case == "sparse" && i % 2 == 1 {
                    continue;
                }
                let delay = if case == "pause" && i >= 8 { 1600 } else { 0 };
                let now = t + Duration::from_millis(i * 125 + delay);
                if case == "reset" && i == 8 {
                    w.reset();
                }
                let epoch = u64::from(case == "mode" && i >= 8);
                let second = i % 2 == 1 && case != "single";
                let dst = IpAddr::from([192, 0, 2, 1 + u8::from(second)]);
                let allocate =
                    case != "binding" && (case != "once" || !second || i == 1) && i % 8 < 2;
                w.sent_in(epoch, dst, now, &request(if allocate { 3 } else { 1 }));
                let expected = case == "ok" && i == 16;
                assert_eq!(
                    w.stalled_in(epoch, now).is_some(),
                    expected,
                    "{case} at {i}"
                );
                assert!(w.stalled_in(epoch + 1, now).is_none());
            }
            assert!(w.stalled(t + Duration::from_secs(6)).is_none());
        }
    }

    #[test]
    fn binding_history_and_simultaneous_allocations_do_not_fast_track() {
        let t = Instant::now();
        let mut w = Watch::default();
        for i in 0..16 {
            w.sent_in(
                0,
                IpAddr::from([192, 0, 2, 1]),
                t + Duration::from_millis(i * 125),
                &request(1),
            );
        }
        for ms in [2000, 2010, 4000, 4010] {
            let now = t + Duration::from_millis(ms);
            for host in [1, 2] {
                w.sent_in(0, IpAddr::from([192, 0, 2, host]), now, &request(3));
                assert!(w.stalled(now).is_none());
            }
            if ms == 2010 {
                for i in 1..16 {
                    w.sent_in(
                        0,
                        IpAddr::from([192, 0, 2, 1]),
                        now + Duration::from_millis(i * 125),
                        &request(1),
                    );
                }
            }
        }
    }

    #[test]
    fn first_call_before_regular_rx_only_allows_authenticated_startup_and_setup_retries() {
        let start = Instant::now();
        for (verified, kind, expected) in [(false, 3, false), (true, 1, false), (true, 3, true)] {
            let mut w = Watch::default();
            for i in 0..=16 {
                let t = start + Duration::from_millis(i * 125);
                let ip = IpAddr::from([192, 0, 2, 1 + (i % 2) as u8]);
                w.before_reply(4, verified.then_some(4), ip, t, &request(kind));
            }
            assert_eq!(w.stalled_in(4, start + SETUP_WINDOW).is_some(), expected);
            assert!(w.stalled_in(5, start + SETUP_WINDOW).is_none());
            assert!(w.all.is_none());
            w.reset();
            for i in 0..=40 {
                let t = start + Duration::from_millis(i * 250);
                let ip = IpAddr::from([192, 0, 2, 1 + (i % 2) as u8]);
                w.before_reply(4, Some(4), ip, t, &[0; 48]);
                w.before_reply(4, Some(3), ip, t, &request(3));
                assert!(w.stalled_in(4, t).is_none());
            }
        }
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
