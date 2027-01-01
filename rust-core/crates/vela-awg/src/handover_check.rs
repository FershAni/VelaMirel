//! One follow-up to the existing in-tunnel HTTPS readiness exchange. The
//! application keeps owning the main receive loop and every non-probe packet.
use super::{NoiseSession, emit_log, mobile_start::ProbeRoute, readiness};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;

const IDLE: Duration = Duration::from_secs(4);
const START_LIMIT: Duration = Duration::from_secs(35);
const TIMEOUT: Duration = Duration::from_millis(2800);

pub(super) struct FollowUp {
    epoch: u64,
    armed: Instant,
    delivered: bool,
    demand: bool,
    active: Option<Box<Exchange>>,
}

struct Exchange {
    check: readiness::Check,
    started: Instant,
    sent: u16,
    last_send: Instant,
    replied: bool,
}

impl FollowUp {
    pub(super) fn arm(epoch: u64, now: Instant) -> Self {
        Self {
            epoch,
            armed: now,
            delivered: false,
            demand: false,
            active: None,
        }
    }

    // Delivery counts only successful writes of application IP packets.
    // Probe and keepalive traffic cannot supply demand. Do not latch a stale
    // series across an authenticated reply, which clears Delivery::since.
    pub(super) fn unanswered(&mut self, now: Instant, count: u32, since: Option<Instant>) {
        self.demand = count >= 3
            && since.is_some_and(|first| now.duration_since(first) >= Duration::from_secs(1));
    }

    pub(super) fn application_reply(&mut self) {
        self.delivered = true;
    }

    pub(super) fn reply(&mut self, packet: Vec<u8>) {
        if let Some(active) = &mut self.active {
            active.replied = true;
            active.check.push(packet);
        }
    }

    fn poll(
        &mut self,
        now: Instant,
        last_rx: Instant,
        route: ProbeRoute,
    ) -> Option<readiness::Status> {
        if self.active.is_none() {
            if now.duration_since(self.armed) > START_LIMIT {
                return Some(readiness::Status::Inconclusive);
            }
            // The first endpoint timed out but its replacement completed TLS
            // and HTTP on this same socket. In a quiet hybrid tunnel this is
            // the only evidence available before the first application flow.
            if !(self.delivered || self.demand || route.verified_alternate())
                || now.duration_since(last_rx.max(self.armed)) < IDLE
            {
                return None;
            }
            let Some(check) = route.follow_up() else {
                return Some(readiness::Status::Inconclusive);
            };
            self.active = Some(Box::new(Exchange {
                check,
                started: now,
                sent: 0,
                last_send: now,
                replied: false,
            }));
            emit_log(
                0,
                if route.alternate {
                    "vela-awg: hybrid_check started alternate"
                } else {
                    "vela-awg: hybrid_check started primary"
                },
            );
        }
        let active = self.active.as_mut()?;
        if last_rx >= active.started {
            active.replied = true;
            return Some(readiness::Status::Inconclusive);
        }
        if now.duration_since(active.started) >= TIMEOUT {
            return Some(readiness::Status::Pending);
        }
        match active.check.poll() {
            readiness::Status::Pending => None,
            result => Some(result),
        }
    }
}

impl Exchange {
    fn timeout(&self, now: Instant) -> Option<(u16, Instant, &'static str)> {
        let age = now.duration_since(self.started);
        (!self.replied
            && self.sent >= 2
            && age >= TIMEOUT
            && age <= TIMEOUT + Duration::from_secs(1)
            && self.last_send.duration_since(self.started) >= Duration::from_millis(400)
            && now.duration_since(self.last_send) >= Duration::from_millis(200))
        .then_some((self.sent, self.started, "hybrid_check"))
    }

    async fn flush(&mut self, noise: &mut NoiseSession, udp: &UdpSocket) -> Option<()> {
        while let Some(packet) = self.check.pop() {
            let wire = noise.encapsulate_data(&packet).ok()?;
            if udp.send(&wire).await.ok()? != wire.len() {
                return None;
            }
            self.sent = self.sent.saturating_add(1);
            self.last_send = Instant::now();
        }
        Some(())
    }
}

pub(super) fn yield_to_app(slot: &mut Option<FollowUp>, relay: bool, reserved: bool) {
    if relay || !reserved {
        if slot.is_some() {
            emit_log(0, "vela-awg: hybrid_check yielded");
        }
        *slot = None;
    }
}

pub(super) async fn tick(
    slot: &mut Option<FollowUp>,
    route: Option<ProbeRoute>,
    epoch: u64,
    now: Instant,
    last_rx: Instant,
    noise: &mut NoiseSession,
    udp: &UdpSocket,
) -> Option<(u16, Instant, &'static str)> {
    let pending = slot.as_mut()?;
    if pending.epoch != epoch || route.is_none() || noise.has_pending_handshake() {
        emit_log(0, "vela-awg: hybrid_check cancelled");
        *slot = None;
        return None;
    }
    let status = pending.poll(now, last_rx, route?);
    if let Some(result) = status {
        let mut active = slot.take()?.active?;
        let stall = if result == readiness::Status::Pending {
            active.timeout(now)
        } else {
            None
        };
        active.check.abort();
        let _ = active.flush(noise, udp).await;
        let outcome = match result {
            readiness::Status::Http => "confirmed",
            _ if stall.is_some() => "silent",
            _ => "inconclusive",
        };
        emit_log(0, &format!("vela-awg: hybrid_check result={outcome}"));
        return stall;
    }
    if let Some(active) = pending.active.as_mut()
        && active.flush(noise, udp).await.is_none()
    {
        emit_log(0, "vela-awg: hybrid_check send_failed");
        *slot = None;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn idle_or_one_transmission_cannot_rotate_and_real_traffic_cancels() {
        let t = Instant::now();
        let route = ProbeRoute::new(Ipv4Addr::new(192, 0, 2, 1));
        let mut f = FollowUp::arm(4, t);
        f.application_reply();
        assert!(f.poll(t + IDLE, t + IDLE, route).is_none());
        assert!(f.active.is_none());
        let start = t + IDLE + IDLE;
        assert!(f.poll(start, t + IDLE, route).is_none());
        let a = f.active.as_mut().unwrap();
        let packet = a.check.pop().unwrap();
        assert!(route.claimed_by_app(&packet));
        let deadline = start + TIMEOUT;
        a.sent = 1;
        assert!(a.timeout(deadline).is_none());
        a.sent = 2;
        assert!(a.timeout(deadline).is_none());
        a.last_send = start + Duration::from_secs(1);
        assert!(a.timeout(deadline - Duration::from_millis(1)).is_none());
        assert!(a.timeout(deadline + Duration::from_secs(4)).is_none());
        assert_eq!(a.timeout(deadline), Some((2, start, "hybrid_check")));
        assert_eq!(
            f.poll(deadline, start + Duration::from_secs(1), route),
            Some(readiness::Status::Inconclusive)
        );
        assert!(f.active.unwrap().timeout(deadline).is_none());
    }

    #[test]
    fn readiness_retransmits_on_the_reserved_route_before_timeout() {
        let start = Instant::now();
        let route = ProbeRoute::new(Ipv4Addr::new(192, 0, 2, 1));
        let mut f = FollowUp::arm(1, start - IDLE);
        f.application_reply();
        loop {
            let now = Instant::now();
            let status = f.poll(now, start - IDLE, route);
            let active = f.active.as_mut().unwrap();
            while let Some(packet) = active.check.pop() {
                assert!(route.claimed_by_app(&packet));
                active.sent += 1;
                active.last_send = now;
            }
            if let Some(result) = status {
                assert_eq!(result, readiness::Status::Pending);
                assert!(
                    active.timeout(now).is_some(),
                    "sent={}, last={:?}",
                    active.sent,
                    active.last_send.duration_since(start)
                );
                break;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    #[test]
    fn first_relay_before_any_reply_or_port_takeover_cancels_the_check() {
        for (relay, reserved) in [(true, true), (false, false)] {
            let mut slot = Some(FollowUp::arm(1, Instant::now()));
            yield_to_app(&mut slot, false, true);
            assert!(slot.is_some());
            yield_to_app(&mut slot, relay, reserved);
            assert!(slot.is_none());
        }
    }

    #[tokio::test]
    async fn stale_epoch_does_not_send_or_rotate() {
        let start = Instant::now();
        let route = ProbeRoute::new(Ipv4Addr::new(192, 0, 2, 1));
        let mut slot = Some(FollowUp::arm(1, start - IDLE));
        let cfg = super::super::tests::cloudflare_test_config();
        let mut noise = NoiseSession::new(cfg.into_noise_config());
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        assert!(
            tick(
                &mut slot,
                Some(route),
                2,
                start,
                start - IDLE,
                &mut noise,
                &udp
            )
            .await
            .is_none()
        );
        assert!(slot.is_none());
    }

    #[test]
    fn keepalive_and_silence_without_an_application_reply_never_start_the_check() {
        let t = Instant::now();
        let route = ProbeRoute::new(Ipv4Addr::new(192, 0, 2, 1));
        let mut f = FollowUp::arm(1, t);
        let last_rx = t + Duration::from_secs(1);
        assert!(f.poll(last_rx + IDLE, last_rx, route).is_none());
        assert!(f.active.is_none());
    }

    #[test]
    fn first_ip_response_missing_requires_real_repeated_application_demand() {
        let start = Instant::now();
        let route = ProbeRoute::new(Ipv4Addr::new(192, 0, 2, 1));
        let now = start + IDLE;
        for (sent, since, expect) in [
            (0, None, false),
            (1, Some(start), false),
            (3, None, false),
            (3, Some(now), false),
            (3, Some(start), true),
        ] {
            let mut f = FollowUp::arm(1, start);
            f.unanswered(now, sent, since);
            assert!(f.poll(now, start, route).is_none());
            assert_eq!(f.active.is_some(), expect);
        }
    }

    #[test]
    fn only_a_verified_alternate_allows_one_idle_recheck_without_app_packets() {
        let start = Instant::now();
        for (alternate, verified) in [(false, false), (true, false), (false, true), (true, true)] {
            let route =
                ProbeRoute::new(Ipv4Addr::new(192, 0, 2, 1)).test_result(alternate, verified);
            let mut f = FollowUp::arm(1, start);
            assert!(
                f.poll(start + IDLE - Duration::from_millis(1), start, route)
                    .is_none()
            );
            assert!(f.active.is_none());
            assert!(f.poll(start + IDLE, start, route).is_none());
            assert_eq!(f.active.is_some(), alternate && verified);
        }
    }

    #[test]
    fn activity_beyond_deadline_prevents_a_late_check() {
        let t = Instant::now();
        let route = ProbeRoute::new(Ipv4Addr::new(192, 0, 2, 1));
        let mut f = FollowUp::arm(9, t);
        assert_eq!(
            f.poll(t + START_LIMIT + IDLE, t, route),
            Some(readiness::Status::Inconclusive)
        );
        assert!(f.active.is_none());
    }
}
