//! A short DNS grace period for mobile FullTunnel AWG startup and handover. A physical
//! handover keeps the handle and warp_gen, but always advances direct_udp_gen.
use super::{
    FullWarpDnsNatEntry, TunSharedContext, TunWarpMode, allocate_full_warp_dns_nat_port,
    build_l3_udp_packet, emit_log, synthesize_servfail_wire,
};
use parking_lot::Mutex;
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

const LIMIT: usize = 64;
// Cover the first mobile race (2.35 s), the bounded HTTPS check (2.4 s)
// and scheduling. The enclosing TCP client deadline stays at 8 s.
const GRACE: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) struct Epoch {
    pub(super) warp: u64,
    pub(super) udp: u64,
}

#[derive(Default)]
pub(super) struct Window(Mutex<Option<(Epoch, Instant, u64)>>);

impl Window {
    pub(super) fn clear(&self) {
        *self.0.lock() = None;
    }

    pub(super) fn begin(&self, epoch: Epoch, now: Instant, previous: u64) {
        *self.0.lock() = Some((epoch, now + GRACE, previous));
    }

    fn transition(&self, warp: u64) -> Option<(Epoch, Instant, u64)> {
        self.0.lock().filter(|(active, _, _)| active.warp == warp)
    }
}

#[derive(PartialEq, Eq, Debug)]
enum State {
    Ready,
    Waiting,
    Offline,
    Superseded,
}

impl Epoch {
    pub(super) fn capture(ctx: &TunSharedContext) -> Self {
        Self {
            warp: ctx.warp_gen.load(Ordering::Acquire),
            udp: ctx.direct_udp_gen.load(Ordering::Acquire),
        }
    }

    pub(super) fn current(self, ctx: &TunSharedContext) -> bool {
        ctx.current_warp_mode() == TunWarpMode::FullTunnel && self == Self::capture(ctx)
    }

    fn state(self, ctx: &TunSharedContext, now: Instant) -> State {
        // Startup and handover publish the window under the same lock order.
        let _cfg = ctx.warp_cfg.read();
        let handle = ctx.warp_handle.lock();
        if !self.current(ctx) {
            return State::Superseded;
        }
        let Some(h) = handle.as_ref() else {
            return State::Offline;
        };
        // The worker may still report the old connection before consuming
        // Handover. Require a fresh handshake during this transition.
        // A deadline or offline UDP reset ends waiting, but the same tunnel
        // still needs a fresh handshake. A new tunnel has its own counter.
        let transition = ctx.dns_window.transition(self.warp);
        if h.telemetry.connected.load(Ordering::Acquire)
            && transition.is_none_or(|(_, _, previous)| {
                h.telemetry.handshakes_ok.load(Ordering::Acquire) != previous
            })
        {
            State::Ready
        } else if transition.is_some_and(|(active, end, _)| active == self && now < end) {
            State::Waiting
        } else {
            State::Offline
        }
    }

    // Only the DNS task waits. Its existing TCP reply lease bounds concurrency.
    pub(super) async fn wait_tcp(self, ctx: &TunSharedContext) -> bool {
        let mut waited = false;
        loop {
            let state = self.state(ctx, Instant::now());
            if state != State::Waiting {
                if waited {
                    emit_log(
                        0,
                        &format!("vela-tun: dns_window transport=tcp result={state:?}"),
                    );
                }
                return state == State::Ready;
            }
            waited = true;
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

pub(super) struct Request {
    pub(super) epoch: Epoch,
    pub(super) client_ip: IpAddr,
    pub(super) client_port: u16,
    pub(super) server_ip: IpAddr,
    pub(super) query_bytes: Vec<u8>,
    pub(super) question: vela_dns::ParsedDnsQuery,
    pub(super) cache_generation: Option<u64>,
}

type Nat = HashMap<u16, FullWarpDnsNatEntry>;
type Output = mpsc::Sender<Vec<u8>>;

impl Request {
    fn duplicate_of(&self, other: &Self) -> bool {
        self.epoch == other.epoch
            && self.client_ip == other.client_ip
            && self.client_port == other.client_port
            && self.server_ip == other.server_ip
            && self.query_bytes == other.query_bytes
    }

    fn fail(&self, ctx: &TunSharedContext, out: &Output) {
        if self.epoch.current(ctx)
            && let Some(wire) = synthesize_servfail_wire(&self.query_bytes)
            && let Some(packet) =
                build_l3_udp_packet(self.server_ip, 53, self.client_ip, self.client_port, &wire)
            && out.try_send(packet).is_ok()
        {
            ctx.tun_telemetry
                .tun_tx_packets
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    fn try_route(self, ctx: &TunSharedContext, nat: &mut Nat) -> Option<(Self, State)> {
        let state = self.epoch.state(ctx, Instant::now());
        if state != State::Ready {
            return Some((self, state));
        }
        let rejected = self.forward(ctx, nat)?;
        // A disconnect can race the initial check. Never claim a failed send.
        let state = rejected.epoch.state(ctx, Instant::now());
        Some((rejected, state))
    }

    fn forward(self, ctx: &TunSharedContext, nat: &mut Nat) -> Option<Self> {
        // Same lock order as configure_warp. No caller waits or changes route.
        let cfg = ctx.warp_cfg.read();
        let Some(config) = cfg.as_ref() else {
            return Some(self);
        };
        let dns = config.dns_v4.unwrap_or(Ipv4Addr::new(1, 1, 1, 1));
        let port = allocate_full_warp_dns_nat_port(nat, self.client_port);
        let sent = build_l3_udp_packet(
            config.address_v4.into(),
            port,
            dns.into(),
            53,
            &self.query_bytes,
        )
        .is_some_and(|packet| {
            ctx.warp_handle.lock().as_ref().is_some_and(|h| {
                self.epoch.current(ctx)
                    && h.telemetry.connected.load(Ordering::Acquire)
                    && h.try_send_outbound(packet)
            })
        });
        if !sent {
            return Some(self);
        }
        if nat.len() >= 128 {
            nat.retain(|_, entry| entry.ts.elapsed() < Duration::from_secs(15));
            if nat.len() >= 128
                && let Some((&old, _)) = nat.iter().min_by_key(|(_, entry)| entry.ts)
            {
                nat.remove(&old);
            }
        }
        nat.insert(
            port,
            FullWarpDnsNatEntry {
                epoch: self.epoch,
                client_ip: self.client_ip,
                client_port: self.client_port,
                server_ip: self.server_ip,
                target_dns_v4: dns,
                question: self.question,
                cache_generation: self.cache_generation,
                ts: Instant::now(),
            },
        );
        ctx.tun_telemetry
            .warp_routed_packets
            .fetch_add(1, Ordering::Relaxed);
        None
    }
}

#[derive(Default)]
pub(super) struct Pending(VecDeque<Request>);

impl Pending {
    pub(super) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(super) fn submit(
        &mut self,
        req: Request,
        ctx: &TunSharedContext,
        nat: &mut Nat,
        out: &Output,
    ) {
        if self.0.iter().any(|old| req.duplicate_of(old)) {
            return;
        }
        let Some((req, state)) = req.try_route(ctx, nat) else {
            return;
        };
        if state == State::Waiting
            && self.0.len() < LIMIT
            && req.query_bytes.len() <= 4096
            && req.question.flags & 0xF800 == 0
        {
            self.0.push_back(req);
        } else {
            req.fail(ctx, out);
        }
    }

    // Called on the router's existing wakeups (at most 50 ms apart).
    pub(super) fn poll(&mut self, ctx: &TunSharedContext, nat: &mut Nat, out: &Output) {
        if self.0.is_empty() {
            return;
        }
        let (mut sent, mut failed, mut stale) = (0, 0, 0);
        while let Some(req) = self.0.pop_front() {
            let Some((req, state)) = req.try_route(ctx, nat) else {
                sent += 1;
                continue;
            };
            match state {
                State::Waiting => {
                    self.0.push_front(req);
                    break;
                }
                State::Superseded => stale += 1,
                _ => {
                    req.fail(ctx, out);
                    failed += 1;
                }
            }
        }
        if sent + failed + stale > 0 {
            emit_log(
                0,
                &format!(
                    "vela-tun: dns_window transport=udp sent={sent} failed={failed} stale={stale}"
                ),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::{TunRouterConfig, tests::handover_test_config};
    use super::*;
    use vela_awg::AwgControlEvent;

    fn setup() -> TunSharedContext {
        let ctx = TunSharedContext::new(TunRouterConfig::default());
        ctx.configure_warp(
            TunWarpMode::FullTunnel,
            Some(handover_test_config()),
            vec![],
        );
        let (tx, _rx) = mpsc::channel(1);
        ctx.start_configured_warp_tunnel(tx, Default::default());
        ctx.notify_warp_control(AwgControlEvent::Handover {
            network_key: "cell_22".into(),
        });
        ctx
    }

    fn query(epoch: Epoch, id: u16) -> Request {
        let query_bytes =
            vela_dns::build_dns_query(id, "standard.test", vela_dns::DNS_QTYPE_A).unwrap();
        Request {
            epoch,
            client_ip: Ipv4Addr::new(172, 16, 0, 2).into(),
            client_port: 52000,
            server_ip: vela_dns::VIRTUAL_TUN_DNS_V4.into(),
            question: vela_dns::parse_dns_query(&query_bytes).unwrap(),
            query_bytes,
            cache_generation: None,
        }
    }

    #[tokio::test]
    async fn dns_window_bounds_duplicates_pressure_and_deadline() {
        let ctx = setup();
        let epoch = Epoch::capture(&ctx);
        let mut pending = Pending::default();
        let mut nat = Nat::default();
        let (out, mut rx) = mpsc::channel(128);
        for id in 0..LIMIT {
            pending.submit(query(epoch, id as u16), &ctx, &mut nat, &out);
        }
        pending.submit(query(epoch, 0), &ctx, &mut nat, &out);
        assert!(rx.try_recv().is_err());
        assert_eq!(pending.0.len(), LIMIT);
        pending.submit(query(epoch, 99), &ctx, &mut nat, &out);
        let failure = rx.try_recv().unwrap();
        let udp = super::super::parse_l3_udp(&failure).unwrap();
        assert_eq!(&udp.payload[..2], &99u16.to_be_bytes());
        assert_eq!(udp.payload[3] & 15, 2);
        ctx.dns_window.begin(epoch, Instant::now() - GRACE, 0);
        pending.poll(&ctx, &mut nat, &out);
        assert_eq!(rx.len(), LIMIT);
        assert!(pending.0.is_empty() && nat.is_empty());
        assert!(!epoch.wait_tcp(&ctx).await);
        ctx.stop_warp_tunnel();
    }

    #[tokio::test]
    async fn dns_window_repeated_network_drops_stale_queries_and_waits_for_fresh_handshake() {
        let ctx = setup();
        let epoch = Epoch::capture(&ctx);
        let mut pending = Pending::default();
        let mut nat = Nat::default();
        let (out, mut rx) = mpsc::channel(4);
        pending.submit(query(epoch, 1), &ctx, &mut nat, &out);
        ctx.notify_warp_control(AwgControlEvent::Handover {
            network_key: "cell_22".into(),
        });
        let next = Epoch::capture(&ctx);
        let telemetry = ctx.warp_handle.lock().as_ref().unwrap().telemetry.clone();
        telemetry.connected.store(true, Ordering::Release);
        assert_eq!(epoch.state(&ctx, Instant::now()), State::Superseded);
        assert_eq!(next.state(&ctx, Instant::now()), State::Waiting);
        assert_eq!(next.state(&ctx, Instant::now() + GRACE), State::Offline);
        pending.submit(query(next, 2), &ctx, &mut nat, &out);
        pending.poll(&ctx, &mut nat, &out);
        assert_eq!(pending.0.len(), 1);
        assert!(nat.is_empty());
        telemetry.handshakes_ok.fetch_add(1, Ordering::Release);
        pending.poll(&ctx, &mut nat, &out);
        assert!(pending.0.is_empty());
        assert_eq!(nat.len(), 1);
        assert_eq!(nat[&52000].question.tx_id, 2);
        assert_eq!(nat[&52000].epoch, next);
        assert_eq!(next.state(&ctx, Instant::now() + GRACE), State::Ready);
        assert!(rx.try_recv().is_err());
        ctx.stop_warp_tunnel();
    }

    #[tokio::test]
    async fn dns_window_second_race_at_three_seconds_still_releases_pending_query() {
        let ctx = setup();
        let epoch = Epoch::capture(&ctx);
        let mut pending = Pending::default();
        let mut nat = Nat::default();
        let (out, mut rx) = mpsc::channel(4);
        // POCO took 2950 ms to find a peer after the first group timed out.
        ctx.dns_window
            .begin(epoch, Instant::now() - Duration::from_secs(3), 0);
        pending.submit(query(epoch, 8), &ctx, &mut nat, &out);
        pending.poll(&ctx, &mut nat, &out);
        assert!(nat.is_empty() && rx.try_recv().is_err());
        assert_eq!(pending.0.len(), 1);
        let telemetry = ctx.warp_handle.lock().as_ref().unwrap().telemetry.clone();
        telemetry.handshakes_ok.fetch_add(1, Ordering::Release);
        telemetry.connected.store(true, Ordering::Release);
        pending.poll(&ctx, &mut nat, &out);
        assert!(pending.0.is_empty() && rx.try_recv().is_err());
        assert_eq!(nat[&52000].question.tx_id, 8);
        ctx.stop_warp_tunnel();
    }

    #[tokio::test]
    async fn dns_start_waits_once_only_while_a_mobile_handle_is_present() {
        let ctx = TunSharedContext::new(TunRouterConfig::default());
        let mut cfg = handover_test_config();
        cfg.network_key = "cell_20".into();
        ctx.configure_warp(TunWarpMode::FullTunnel, Some(cfg.clone()), vec![]);
        let epoch = Epoch::capture(&ctx);
        assert_eq!(epoch.state(&ctx, Instant::now()), State::Offline);
        let (tx, _rx) = mpsc::channel(1);
        ctx.start_configured_warp_tunnel(tx, Default::default());
        let (_, end, previous) = ctx.dns_window.transition(epoch.warp).expect("mobile start");
        assert_eq!(previous, 0);
        let telemetry = ctx.warp_handle.lock().as_ref().unwrap().telemetry.clone();
        telemetry.connected.store(true, Ordering::Release);
        assert_eq!(
            epoch.state(&ctx, end - Duration::from_millis(1)),
            State::Waiting
        );
        cfg.screen_on = !cfg.screen_on;
        ctx.configure_warp(TunWarpMode::FullTunnel, Some(cfg), vec![]);
        assert_eq!(ctx.dns_window.transition(epoch.warp), Some((epoch, end, 0)));
        assert_eq!(epoch.state(&ctx, end), State::Offline);
        telemetry.handshakes_ok.store(1, Ordering::Release);
        assert_eq!(epoch.state(&ctx, end), State::Ready);
        ctx.stop_warp_tunnel();
        assert_eq!(epoch.state(&ctx, end), State::Offline);
    }

    #[tokio::test]
    async fn dns_start_same_network_split_upgrade_only_waits_for_a_pending_mobile_start() {
        for (network, ready, expected) in [
            ("cell_20", false, State::Waiting),
            ("cell_20", true, State::Ready),
            ("wifi_20", false, State::Offline),
            ("cell_0", false, State::Offline),
        ] {
            let ctx = TunSharedContext::new(TunRouterConfig::default());
            let mut cfg = handover_test_config();
            cfg.network_key = network.into();
            ctx.configure_warp(TunWarpMode::SelectiveSplit, Some(cfg.clone()), vec![]);
            let (tx, _rx) = mpsc::channel(1);
            ctx.start_configured_warp_tunnel(tx, Default::default());
            let before = Epoch::capture(&ctx);
            assert!(ctx.dns_window.transition(before.warp).is_none());
            if ready {
                let telemetry = ctx.warp_handle.lock().as_ref().unwrap().telemetry.clone();
                telemetry.handshakes_ok.store(1, Ordering::Release);
                telemetry.connected.store(true, Ordering::Release);
            }
            ctx.configure_warp(TunWarpMode::FullTunnel, Some(cfg), vec![]);
            let after = Epoch::capture(&ctx);
            assert_eq!(after.warp, before.warp);
            assert_eq!(after.udp, before.udp + 1);
            assert_eq!(after.state(&ctx, Instant::now()), expected);
            ctx.stop_warp_tunnel();
        }
    }

    #[tokio::test]
    async fn dns_start_offline_and_handover_invalidate_the_first_queue() {
        let ctx = TunSharedContext::new(TunRouterConfig::default());
        let mut cfg = handover_test_config();
        cfg.network_key = "cell_20".into();
        ctx.configure_warp(TunWarpMode::FullTunnel, Some(cfg), vec![]);
        let (tx, _rx) = mpsc::channel(1);
        ctx.start_configured_warp_tunnel(tx, Default::default());
        let epoch = Epoch::capture(&ctx);
        let mut pending = Pending::default();
        let mut nat = Nat::default();
        let (out, mut rx) = mpsc::channel(4);
        pending.submit(query(epoch, 1), &ctx, &mut nat, &out);
        assert_eq!(pending.0.len(), 1);
        // A connected flag alone must not release DNS if the physical link
        // disappears between publication and the first completed handshake.
        let telemetry = ctx.warp_handle.lock().as_ref().unwrap().telemetry.clone();
        telemetry.connected.store(true, Ordering::Release);
        ctx.reset_direct_udp();
        assert_eq!(
            Epoch::capture(&ctx).state(&ctx, Instant::now()),
            State::Offline
        );
        ctx.notify_warp_control(AwgControlEvent::Handover {
            network_key: "wifi_21".into(),
        });
        assert_eq!(epoch.state(&ctx, Instant::now()), State::Superseded);
        assert_eq!(
            Epoch::capture(&ctx).state(&ctx, Instant::now()),
            State::Waiting
        );
        pending.poll(&ctx, &mut nat, &out);
        assert!(pending.0.is_empty() && nat.is_empty() && rx.try_recv().is_err());
        ctx.stop_warp_tunnel();
    }

    #[tokio::test]
    async fn dns_start_restart_does_not_inherit_the_previous_handle_counter() {
        let ctx = setup();
        let old = ctx.warp_handle.lock().as_ref().unwrap().telemetry.clone();
        old.handshakes_ok.store(1, Ordering::Release);
        ctx.notify_warp_control(AwgControlEvent::Handover {
            network_key: "wifi_19".into(),
        });
        let epoch = Epoch::capture(&ctx);
        assert_eq!(epoch.state(&ctx, Instant::now()), State::Waiting);
        ctx.stop_warp_tunnel();
        let (tx, _rx) = mpsc::channel(1);
        ctx.start_configured_warp_tunnel(tx, Default::default());
        assert_eq!(Epoch::capture(&ctx), epoch);
        assert_eq!(epoch.state(&ctx, Instant::now()), State::Offline);
        let new = ctx.warp_handle.lock().as_ref().unwrap().telemetry.clone();
        new.handshakes_ok.store(1, Ordering::Release);
        new.connected.store(true, Ordering::Release);
        assert_eq!(epoch.state(&ctx, Instant::now()), State::Ready);
        ctx.stop_warp_tunnel();
    }

    #[tokio::test]
    async fn dns_start_loss_during_handover_keeps_the_handshake_barrier() {
        let ctx = setup();
        let telemetry = ctx.warp_handle.lock().as_ref().unwrap().telemetry.clone();
        telemetry.handshakes_ok.store(3, Ordering::Release);
        telemetry.connected.store(true, Ordering::Release);
        ctx.notify_warp_control(AwgControlEvent::Handover {
            network_key: "cell_23".into(),
        });
        let switching = Epoch::capture(&ctx);
        assert_eq!(switching.state(&ctx, Instant::now()), State::Waiting);
        ctx.reset_direct_udp();
        let offline = Epoch::capture(&ctx);
        assert_eq!(switching.state(&ctx, Instant::now()), State::Superseded);
        assert_eq!(offline.state(&ctx, Instant::now()), State::Offline);
        ctx.notify_warp_control(AwgControlEvent::Handover {
            network_key: "wifi_24".into(),
        });
        let recovered = Epoch::capture(&ctx);
        assert_eq!(recovered.state(&ctx, Instant::now()), State::Waiting);
        telemetry.handshakes_ok.fetch_add(1, Ordering::Release);
        assert_eq!(recovered.state(&ctx, Instant::now()), State::Ready);
        ctx.stop_warp_tunnel();
    }

    #[tokio::test]
    async fn dns_window_combined_mode_and_network_change_uses_one_generation() {
        let ctx = TunSharedContext::new(TunRouterConfig::default());
        let mut cfg = handover_test_config();
        cfg.network_key = "wifi_15".into();
        ctx.configure_warp(TunWarpMode::SelectiveSplit, Some(cfg.clone()), vec![]);
        let (tx, _) = mpsc::channel(1);
        ctx.start_configured_warp_tunnel(tx, Default::default());
        let before = Epoch::capture(&ctx);
        cfg.network_key = "cell_15".into();
        ctx.configure_warp(TunWarpMode::FullTunnel, Some(cfg), vec![]);
        let now = Epoch::capture(&ctx);
        assert_eq!(now.warp, before.warp);
        assert_eq!(now.udp, before.udp + 1);
        assert_eq!(now.state(&ctx, Instant::now()), State::Waiting);
        ctx.stop_warp_tunnel();
        assert_eq!(now.state(&ctx, Instant::now()), State::Offline);
    }
}
