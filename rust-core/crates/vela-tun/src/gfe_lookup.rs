//! DNS candidates for a degraded Google frontend. Both requests belong to the TCP flow.
use super::{TunSharedContext, tun_now_ms};
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::Ordering;
use std::time::Duration;

const RESERVE: &str = "www.youtube.com";
const STAGGER: Duration = Duration::from_millis(150);
const BUDGET: Duration = Duration::from_millis(1_100);

pub(super) fn ensure_current(ctx: &TunSharedContext, epoch: u64) -> io::Result<()> {
    // A handover invalidates candidates. A QUIC statistics reset alone does not.
    if ctx.direct_udp_gen.load(Ordering::Acquire) != epoch {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "stale GFE lookup",
        ));
    }
    Ok(())
}

pub(super) async fn discover(
    ctx: &TunSharedContext,
    epoch: u64,
    sni: &str,
    destination: Ipv4Addr,
) -> io::Result<Vec<Ipv4Addr>> {
    let start = tokio::time::Instant::now();
    race(
        sni,
        |host| async move {
            let mut ips = ctx.dns_resolver.resolve_diverse_ipv4_addrs(host).await;
            let now = tun_now_ms();
            ips.retain(|&ip| {
                ip != destination
                    && !ctx.dns_resolver.is_google_gfe_ip_effectively_degraded(ip)
                    && !ctx.syn_tracker.lock().is_quarantined(IpAddr::V4(ip), now)
            });
            ips
        },
        || ensure_current(ctx, epoch),
        tokio::time::sleep_until(start + STAGGER),
        tokio::time::sleep_until(start + BUDGET),
    )
    .await
}

// Each lookup yields only usable candidates. Dropping this future, reaching the
// deadline or accepting a winner drops both requests without detached workers.
async fn race<'a, F: Future<Output = Vec<Ipv4Addr>>>(
    sni: &'a str,
    query: impl Fn(&'a str) -> F,
    current: impl Fn() -> io::Result<()>,
    stagger: impl Future<Output = ()>,
    deadline: impl Future<Output = ()>,
) -> io::Result<Vec<Ipv4Addr>> {
    current()?;
    let primary = query(sni);
    let reserve = async {
        // A synthetic Smart DNS proxy for YouTube is not a frontend for a different SNI.
        let mut ips = query(RESERVE).await;
        ips.retain(|&ip| vela_dns::is_google_owned_ipv4(ip));
        ips
    };
    tokio::pin!(primary, reserve, stagger, deadline);
    let mut primary_pending = true;
    let mut reserve_pending = !sni
        .trim()
        .trim_end_matches('.')
        .eq_ignore_ascii_case(RESERVE);
    let mut reserve_started = false;
    loop {
        let ips = tokio::select! {
            biased;
            () = &mut deadline => {
                current()?;
                return Ok(Vec::new());
            }
            ips = &mut primary, if primary_pending => {
                primary_pending = false;
                reserve_started = true;
                ips
            }
            ips = &mut reserve, if reserve_started && reserve_pending => {
                reserve_pending = false;
                ips
            }
            () = &mut stagger, if !reserve_started && reserve_pending => {
                reserve_started = true;
                Vec::new()
            }
        };
        current()?;
        if !ips.is_empty() || (!primary_pending && !reserve_pending) {
            return Ok(ips);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::future::{pending, ready};
    use std::pin::Pin;
    use std::task::{Context, Poll, Waker};
    use tokio::sync::Notify;

    const HOST: &str = "youtubei.googleapis.com";
    const IP: Ipv4Addr = Ipv4Addr::new(64, 233, 161, 102);

    // Signal the two timers independently. No wall-clock sleeps or live DNS.
    fn poll<F: Future>(f: Pin<&mut F>) -> Poll<F::Output> {
        f.poll(&mut Context::from_waker(Waker::noop()))
    }

    #[test]
    fn fast_primary_wins_even_when_stagger_is_ready() {
        let query = |host: &str| {
            assert_eq!(host, HOST);
            ready(vec![IP])
        };
        let mut lookup = Box::pin(race(HOST, query, || Ok(()), ready(()), pending()));
        assert!(matches!(poll(lookup.as_mut()), Poll::Ready(Ok(ips)) if ips == [IP]));
    }

    #[test]
    fn youtube_proxy_is_never_reused_for_another_sni() {
        let proxy = Ipv4Addr::new(95, 164, 11, 20);
        let query = |name: &str| {
            ready(if name == RESERVE {
                vec![proxy, IP]
            } else {
                Vec::new()
            })
        };
        let mut alternate = Box::pin(race(HOST, query, || Ok(()), pending(), pending()));
        assert!(matches!(poll(alternate.as_mut()), Poll::Ready(Ok(ips)) if ips == [IP]));
        let mut primary = Box::pin(race(RESERVE, query, || Ok(()), pending(), pending()));
        assert!(matches!(poll(primary.as_mut()), Poll::Ready(Ok(ips)) if ips == [proxy, IP]));
    }

    #[test]
    fn empty_primary_starts_reserve_immediately_but_never_repeats_same_name() {
        for (host, expected_calls) in [(HOST, 2), ("WWW.YouTube.COM.", 1)] {
            let calls = Cell::new(0);
            let query = |name: &str| {
                calls.set(calls.get() + 1);
                ready(if name == RESERVE {
                    vec![IP]
                } else {
                    Vec::new()
                })
            };
            let mut lookup = Box::pin(race(host, query, || Ok(()), pending(), pending()));
            let Poll::Ready(Ok(ips)) = poll(lookup.as_mut()) else {
                panic!("unexpected wait for stagger");
            };
            assert_eq!(calls.get(), expected_calls);
            assert_eq!(
                ips,
                if expected_calls == 2 {
                    vec![IP]
                } else {
                    Vec::new()
                }
            );
        }
    }

    #[derive(Default)]
    struct Queries {
        primary: Notify,
        reserve: Notify,
        active: Cell<usize>,
    }

    impl Queries {
        async fn lookup(&self, name: &str) -> Vec<Ipv4Addr> {
            struct Active<'a>(&'a Cell<usize>);
            impl Drop for Active<'_> {
                fn drop(&mut self) {
                    self.0.set(self.0.get() - 1);
                }
            }
            self.active.set(self.active.get() + 1);
            let _guard = Active(&self.active);
            if name == RESERVE {
                self.reserve.notified().await;
            } else {
                self.primary.notified().await;
            }
            vec![IP]
        }
    }

    #[test]
    fn stagger_starts_second_lookup_and_winner_cancels_loser() {
        for reserve_wins in [false, true] {
            let q = Queries::default();
            let stagger = Notify::new();
            let mut lookup = Box::pin(race(
                HOST,
                |h| q.lookup(h),
                || Ok(()),
                stagger.notified(),
                pending(),
            ));
            assert!(poll(lookup.as_mut()).is_pending());
            assert_eq!(q.active.get(), 1);
            stagger.notify_one();
            assert!(poll(lookup.as_mut()).is_pending());
            assert_eq!(q.active.get(), 2);
            if reserve_wins {
                q.reserve.notify_one();
            } else {
                q.primary.notify_one();
            }
            assert!(matches!(poll(lookup.as_mut()), Poll::Ready(Ok(ips)) if ips == [IP]));
            assert_eq!(q.active.get(), 0);
        }
    }

    #[test]
    fn one_deadline_or_flow_teardown_drops_both_lookups() {
        for timeout in [false, true] {
            let q = Queries::default();
            let deadline = Notify::new();
            let mut lookup = Box::pin(race(
                HOST,
                |h| q.lookup(h),
                || Ok(()),
                ready(()),
                deadline.notified(),
            ));
            assert!(poll(lookup.as_mut()).is_pending());
            assert_eq!(q.active.get(), 2);
            if timeout {
                deadline.notify_one();
                assert!(matches!(poll(lookup.as_mut()), Poll::Ready(Ok(ips)) if ips.is_empty()));
            } else {
                drop(lookup);
            }
            assert_eq!(q.active.get(), 0);
        }
    }

    #[test]
    fn quic_statistics_reset_keeps_pending_tcp_lookup_alive() {
        let ctx = TunSharedContext::new(Default::default());
        let epoch = ctx.direct_udp_gen.load(Ordering::Acquire);
        let q = Queries::default();
        let mut lookup = Box::pin(race(
            HOST,
            |h| q.lookup(h),
            || ensure_current(&ctx, epoch),
            ready(()),
            pending(),
        ));
        assert!(poll(lookup.as_mut()).is_pending());
        ctx.tun_telemetry.direct_quic.reset();
        q.primary.notify_one();
        assert!(matches!(poll(lookup.as_mut()), Poll::Ready(Ok(ips)) if ips == [IP]));
        assert_eq!(q.active.get(), 0);
    }

    #[test]
    fn handover_rejects_late_answers_instead_of_returning_empty_fallback() {
        let ctx = TunSharedContext::new(Default::default());
        let epoch = ctx.direct_udp_gen.load(Ordering::Acquire);
        let q = Queries::default();
        let mut lookup = Box::pin(race(
            HOST,
            |h| q.lookup(h),
            || ensure_current(&ctx, epoch),
            ready(()),
            pending(),
        ));
        assert!(poll(lookup.as_mut()).is_pending());
        assert_eq!(q.active.get(), 2);
        ctx.reset_direct_udp();
        q.reserve.notify_one();
        assert!(
            matches!(poll(lookup.as_mut()), Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::Interrupted)
        );
        assert_eq!(q.active.get(), 0);
    }
}
