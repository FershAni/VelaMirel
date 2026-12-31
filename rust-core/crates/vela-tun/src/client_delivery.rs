//! Payload accepted by smoltcp and acknowledged by the Android TCP stack.
//! Neither counter measures consumption by the application.
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Instant;

#[derive(Clone, Default)]
pub(super) struct Handle(Arc<State>);

#[derive(Default)]
struct State {
    counters: OnceLock<Counters>,
    fin: OnceLock<Instant>,
}

struct Counters {
    started: Instant,
    tun_tx: AtomicU64,
    acked: AtomicU64,
    last_ack_ms: AtomicU64,
}

impl Handle {
    pub(super) fn activate(&self, started: Instant) {
        self.0.counters.get_or_init(|| Counters {
            started,
            tun_tx: AtomicU64::new(0),
            acked: AtomicU64::new(0),
            last_ack_ms: AtomicU64::new(0),
        });
    }

    // CloseWait can be seen with unread data before the upstream task
    // has even finished its handshake. Record it independently of the writer.
    pub(super) fn note_fin(&self, now: Instant) {
        let _ = self.0.fin.set(now);
    }

    pub(super) fn client_fin_ms(&self) -> i64 {
        match (self.0.counters.get(), self.0.fin.get()) {
            (Some(c), Some(fin)) => fin.saturating_duration_since(c.started).as_millis() as i64,
            _ => -1,
        }
    }

    // The router is the only writer. smoltcp retains both unsent and in-flight
    // payload until the peer ACKs it. Never sample after a reset clears a socket.
    pub(super) fn observe(&self, accepted: usize, queued: usize, now: Instant) -> bool {
        let Some(c) = self.0.counters.get() else {
            return false;
        };
        let total = c
            .tun_tx
            .load(Ordering::Relaxed)
            .saturating_add(accepted as u64);
        if accepted != 0 {
            c.tun_tx.store(total, Ordering::Relaxed);
        }
        let acked = total.saturating_sub(queued as u64);
        if acked > c.acked.load(Ordering::Relaxed) {
            let elapsed = now.saturating_duration_since(c.started).as_millis() as u64;
            c.last_ack_ms.store(elapsed, Ordering::Relaxed);
            c.acked.store(acked, Ordering::Release);
            return true;
        }
        false
    }

    pub(super) fn summary(&self) -> String {
        let Some(c) = self.0.counters.get() else {
            return String::new();
        };
        let acked = c.acked.load(Ordering::Acquire);
        let tun_tx = c.tun_tx.load(Ordering::Relaxed);
        let last_ack_ms = if acked == 0 {
            -1
        } else {
            c.last_ack_ms.load(Ordering::Relaxed) as i64
        };
        format!("tun_tx={tun_tx} acked={acked} last_ack_ms={last_ack_ms}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tcp_stack::{
        ActiveFlowBridge, HardwareAddress, IfaceConfig, Interface, IpCidr, Ipv4Address,
        LocalTcpFlows, Notify, QueuePhyDevice, Semaphore, SmolInstant, SmolSocketBuffer,
        SmolTcpSocket, SmolTcpState, SocketSet, TunRouterConfig, TunSharedContext, TunWarpMode,
        mpsc, oneshot, service_active_tcp_flows,
    };
    use std::time::Duration;

    #[test]
    fn fin_is_observed_even_before_activation_and_is_not_retimed_by_the_writer() {
        let start = Instant::now();
        let handle = Handle::default();
        assert_eq!(handle.client_fin_ms(), -1);
        handle.note_fin(start + Duration::from_millis(32));
        handle.activate(start);
        handle.note_fin(start + Duration::from_secs(8));
        assert_eq!(handle.client_fin_ms(), 32);
    }

    #[test]
    fn counts_partial_and_late_acks_without_refreshing_time_on_retransmit() {
        let handle = Handle::default();
        let reader = handle.clone();
        let start = Instant::now();
        assert!(!handle.observe(70, 0, start));
        assert!(reader.summary().is_empty());
        reader.activate(start);
        handle.observe(80_000, 80_000, start);
        assert_eq!(reader.summary(), "tun_tx=80000 acked=0 last_ack_ms=-1");
        assert!(handle.observe(40_000, 70_000, start + Duration::from_millis(100)));
        assert!(!handle.observe(0, 70_000, start + Duration::from_millis(500)));
        assert_eq!(
            reader.summary(),
            "tun_tx=120000 acked=50000 last_ack_ms=100"
        );
        handle.observe(0, 0, start + Duration::from_millis(807));
        assert_eq!(
            reader.summary(),
            "tun_tx=120000 acked=120000 last_ack_ms=807"
        );
    }

    #[test]
    fn only_sent_slices_count_and_reset_does_not_ack_the_tail() {
        exercise_delivery(None, true);
    }

    #[test]
    fn only_dpi_counts_new_video_acks_as_progress_after_eof() {
        for mode in [
            TunWarpMode::Disabled,
            TunWarpMode::SelectiveSplit,
            TunWarpMode::FullTunnel,
        ] {
            exercise_delivery(Some(mode), true);
        }
        // A hybrid session waiting for credentials also has no active WARP transport.
        exercise_delivery(Some(TunWarpMode::Disabled), false);
    }

    fn exercise_delivery(closing: Option<TunWarpMode>, dpi_only: bool) {
        let now = SmolInstant::from_millis(0);
        let ip = Ipv4Address::new(10, 0, 0, 1);
        let mut phy = QueuePhyDevice::new(1500);
        let mut iface = Interface::new(IfaceConfig::new(HardwareAddress::Ip), &mut phy, now);
        iface.update_ip_addrs(|ips| ips.push(IpCidr::new(ip.into(), 24)).unwrap());
        let mut sockets = SocketSet::new(Vec::new());
        let buf = || SmolSocketBuffer::new(vec![0u8; 128]);
        let mut server = SmolTcpSocket::new(buf(), buf());
        server.listen((ip, 443)).unwrap();
        let server_id = sockets.add(server);
        let mut client = SmolTcpSocket::new(buf(), buf());
        client.set_ack_delay(None);
        client.connect(iface.context(), (ip, 443), 50001).unwrap();
        sockets.add(client);
        let mut exchange = |sockets: &mut SocketSet<'static>| {
            for _ in 0..4 {
                phy.rx_queue.append(&mut phy.tx_queue);
                let _ = iface.poll(now, &mut phy, sockets);
            }
        };
        exchange(&mut sockets);
        assert_eq!(
            sockets.get::<SmolTcpSocket>(server_id).state(),
            SmolTcpState::Established
        );

        let mut flow = ActiveFlowBridge::new(crate::ParsedTcpSyn {
            src_ip: [10, 0, 0, 1].into(),
            src_port: 50001,
            dst_ip: [10, 0, 0, 1].into(),
            dst_port: 443,
        });
        let (lifetime, _ended) = oneshot::channel();
        flow.upstream_lifetime = Some(lifetime);
        let (tx, rx) = mpsc::channel(1);
        flow.down_rx = rx;
        let handle = Handle::default();
        handle.activate(Instant::now());
        flow.delivery = Some(handle.clone());
        let mut flows = LocalTcpFlows::default();
        flows.insert(server_id, flow);
        let ctx = Arc::new(TunSharedContext::new(TunRouterConfig {
            dpi_only,
            ..Default::default()
        }));
        let wake = Arc::new(Notify::new());
        let sem = Arc::new(Semaphore::new(1));
        let service = |sockets: &mut SocketSet<'static>, flows: &mut LocalTcpFlows| {
            service_active_tcp_flows(sockets, flows, &ctx, &wake, &sem)
        };
        if let Some(mode) = closing {
            ctx.warp_mode.store(mode as u8, Ordering::Release);
            tx.try_send(vec![1; 96]).unwrap();
            drop(tx);
            assert!(service(&mut sockets, &mut flows).is_empty());
            assert!(flows.bridges[&server_id].upstream_eof);
            exchange(&mut sockets);
            // The very last payload was delivered while no further writes occurred.
            let stale = Instant::now() - Duration::from_secs(16);
            flows.bridges.get_mut(&server_id).unwrap().last_activity = stale;
            let aborted = service(&mut sockets, &mut flows);
            assert!(handle.summary().starts_with("tun_tx=96 acked=96 "));
            if dpi_only && mode == TunWarpMode::Disabled {
                assert!(aborted.is_empty());
                assert!(flows.bridges[&server_id].last_activity > stale);
                // A duplicate sample with no new ACK cannot keep a stalled flow alive.
                flows.bridges.get_mut(&server_id).unwrap().last_activity = stale;
                assert_eq!(service(&mut sockets, &mut flows), [server_id]);
            } else {
                assert_eq!(aborted, [server_id]);
            }
            return;
        }
        tx.try_send(vec![1; 200]).unwrap();
        service(&mut sockets, &mut flows);
        assert_eq!(handle.summary(), "tun_tx=128 acked=0 last_ack_ms=-1");
        exchange(&mut sockets);
        service(&mut sockets, &mut flows);
        let before_reset = handle.summary();
        assert!(
            before_reset.starts_with("tun_tx=200 acked=128 last_ack_ms="),
            "{before_reset}"
        );
        sockets.get_mut::<SmolTcpSocket>(server_id).abort();
        exchange(&mut sockets);
        service(&mut sockets, &mut flows);
        assert_eq!(handle.summary(), before_reset);
    }
}
