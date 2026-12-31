//! Quiescent DPI routers can wait for an event instead of polling at 40 Hz.

use super::TunSharedContext;
use std::time::Duration;

pub(super) fn router_delay(
    ctx: &TunSharedContext,
    deadline: Option<Duration>,
    queues_idle: bool,
) -> Option<Duration> {
    match deadline {
        Some(delay) => Some(delay.min(Duration::from_millis(50))),
        None if queues_idle && ctx.is_dpi_only() => None,
        None => Some(Duration::from_millis(25)),
    }
}

#[cfg(test)]
mod tests {
    use super::super::{TunRouterConfig, TunWarpMode, build_l3_udp_packet, run_tun_packet_router};
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::task::{Context, Wake, Waker};
    use tokio::sync::{mpsc, watch};

    fn pure_dpi() -> TunRouterConfig {
        TunRouterConfig {
            dpi_only: true,
            ..Default::default()
        }
    }

    #[test]
    fn park_only_idle_dpi_and_preserve_every_deadline() {
        let ctx = TunSharedContext::new(pure_dpi());
        let regular = Some(Duration::from_millis(25));
        assert_eq!(router_delay(&ctx, None, true), None);
        assert_eq!(router_delay(&ctx, None, false), regular);
        for ms in [0, 3, 25, 50, 900] {
            let deadline = Some(Duration::from_millis(ms));
            let expected = Some(Duration::from_millis(ms.min(50)));
            assert_eq!(router_delay(&ctx, deadline, true), expected);
            assert_eq!(router_delay(&ctx, deadline, false), expected);
        }
        for mode in [TunWarpMode::SelectiveSplit, TunWarpMode::FullTunnel] {
            ctx.configure_warp(mode, None, vec![]);
            assert_eq!(router_delay(&ctx, None, true), regular);
        }
        let no_split = TunSharedContext::new(TunRouterConfig::default());
        assert_eq!(router_delay(&no_split, None, true), regular);
    }

    #[derive(Default)]
    struct Signal(AtomicBool);

    impl Wake for Signal {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::Release);
        }
    }

    // Poll manually on a single-thread runtime. Each wake must come from the
    // event under test, without waiting for any timer or scheduling a task.
    #[tokio::test]
    async fn parked_router_wakes_for_packet_handover_reload_and_shutdown() {
        for close in 0..4 {
            let ctx = Arc::new(TunSharedContext::new(pure_dpi()));
            let (input, inbound) = mpsc::channel(2);
            let (outbound, mut output) = mpsc::channel(2);
            let (stop, shutdown) = watch::channel(false);
            let mut router = Box::pin(run_tun_packet_router(
                inbound,
                outbound,
                Arc::clone(&ctx),
                shutdown,
            ));
            let signal = Arc::new(Signal::default());
            let waker = Waker::from(Arc::clone(&signal));
            let mut cx = Context::from_waker(&waker);
            assert!(router.as_mut().poll(&mut cx).is_pending());
            assert!(ctx.tun_telemetry.running.load(Ordering::Acquire));

            signal.0.store(false, Ordering::Release);
            ctx.reset_direct_udp();
            assert!(signal.0.load(Ordering::Acquire));
            assert!(router.as_mut().poll(&mut cx).is_pending());

            // The default QUIC policy returns a local ICMP packet. No remote
            // socket is needed to exercise a complete TUN receive/send cycle.
            let packet = build_l3_udp_packet(
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
                51000,
                IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
                443,
                &[1; 16],
            )
            .unwrap();
            signal.0.store(false, Ordering::Release);
            input.try_send(packet).unwrap();
            assert!(signal.0.load(Ordering::Acquire));
            assert!(router.as_mut().poll(&mut cx).is_pending());
            assert_eq!(output.try_recv().unwrap()[9], 1);

            signal.0.store(false, Ordering::Release);
            ctx.configure_warp(TunWarpMode::Disabled, None, vec![]);
            assert!(signal.0.load(Ordering::Acquire));
            assert!(router.as_mut().poll(&mut cx).is_pending());

            signal.0.store(false, Ordering::Release);
            match close {
                0 => stop.send(true).unwrap(),
                1 => drop(stop),
                2 => output.close(),
                _ => drop(input),
            }
            assert!(signal.0.load(Ordering::Acquire));
            assert!(router.as_mut().poll(&mut cx).is_ready());
            assert!(!ctx.tun_telemetry.running.load(Ordering::Acquire));
        }
    }
}
