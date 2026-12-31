//! A split decision made from ClientHello arrives after the phone has already
//! completed its TCP handshake with smoltcp. Relay that stream over the existing
//! AWG session. Subsequent connections use the normal packet path.
use super::{QueuePhyDevice, TunSharedContext, TunWarpMode, dns_window::Epoch, l3_nat, route_log};
use crate::ParsedTcpSyn;
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::socket::tcp::{Socket, SocketBuffer, State};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpCidr};
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::{Notify, mpsc};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(8);
const CLOSE_TIMEOUT: Duration = Duration::from_secs(30);

pub(super) struct Target<'a> {
    pub remote: (Ipv4Addr, u16),
    pub client_port: u16,
    pub sni: &'a str,
    pub dns_generation: u64,
}

fn current(ctx: &TunSharedContext, epoch: Epoch) -> bool {
    // Keep an established connection through a physical handover on the
    // same AWG handle. A profile change must never write to the old handle.
    ctx.current_warp_mode() == TunWarpMode::SelectiveSplit
        && ctx.warp_gen.load(Ordering::Acquire) == epoch.warp
        && ctx.published_warp_gen.load(Ordering::Acquire) == epoch.warp
}

// Dropping the outer flow cancels its task immediately. Signal a reset to the
// peer while we still own its reply route. Never reset a replacement socket.
struct Peer<'a> {
    ctx: &'a TunSharedContext,
    epoch: Epoch,
    lease: super::hybrid_replies::Lease<'a>,
    dev: QueuePhyDevice,
    iface: Interface,
    sockets: SocketSet<'static>,
    handle: SocketHandle,
    start: Instant,
}

impl Drop for Peer<'_> {
    fn drop(&mut self) {
        let socket = self.sockets.get_mut::<Socket>(self.handle);
        if self.lease.rx.is_closed()
            || !current(self.ctx, self.epoch)
            || matches!(
                socket.state(),
                State::Closed | State::TimeWait | State::SynSent
            )
        {
            return;
        }
        self.dev.rx_queue.clear();
        self.dev.tx_queue.clear();
        socket.abort();
        let now = SmolInstant::from_micros(self.start.elapsed().as_micros() as i64);
        self.iface.poll(now, &mut self.dev, &mut self.sockets);
        let _ = flush(self.ctx, self.epoch, &mut self.dev);
    }
}

fn flush(ctx: &TunSharedContext, epoch: Epoch, dev: &mut QueuePhyDevice) -> io::Result<()> {
    if dev.tx_queue.is_empty() {
        return Ok(());
    }
    // Same lock order as configure_warp. No locks span an await.
    let cfg = ctx.warp_cfg.read();
    let local = cfg.as_ref().ok_or(io::ErrorKind::NotConnected)?.address_v4;
    let handle = ctx.warp_handle.lock();
    let handle = handle.as_ref().ok_or(io::ErrorKind::NotConnected)?;
    while let Some(mut pkt) = dev.tx_queue.pop_front() {
        if !current(ctx, epoch) {
            return Err(io::ErrorKind::NotConnected.into());
        }
        if !l3_nat::translate_outbound_for_warp(
            &mut pkt,
            local,
            None,
            &ctx.tun_telemetry.warp_mss_clamped,
        ) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        if handle.try_send_outbound(pkt) {
            ctx.tun_telemetry
                .warp_routed_packets
                .fetch_add(1, Ordering::Relaxed);
        }
        // On a full tunnel queue smoltcp retains unacknowledged TCP data.
    }
    Ok(())
}

fn drain_reply(
    sock: &mut Socket<'_>,
    down: &mut Option<mpsc::Sender<Vec<u8>>>,
    wake: &Notify,
    closing: &mut Option<Instant>,
) -> io::Result<bool> {
    if let Some(tx) = down.as_ref() {
        while sock.can_recv() {
            let permit = match tx.try_reserve() {
                Ok(permit) => permit,
                Err(mpsc::error::TrySendError::Full(_)) => return Ok(false),
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    return Err(io::ErrorKind::BrokenPipe.into());
                }
            };
            let data = sock
                .recv(|bytes| {
                    let len = bytes.len().min(32 * 1024);
                    (len, bytes[..len].to_vec())
                })
                .map_err(|_| io::ErrorKind::ConnectionReset)?;
            permit.send(data);
            if closing.is_some() {
                *closing = Some(Instant::now());
            }
            wake.notify_one();
        }
        if !sock.may_recv() {
            *down = None;
            *closing = Some(Instant::now());
            wake.notify_one();
        }
    }
    // TimeWait can still hold an ACKed payload bundled with the peer FIN.
    Ok(matches!(sock.state(), State::TimeWait | State::Closed) && down.is_none())
}

pub(super) async fn relay(
    ctx: &TunSharedContext,
    target: Target<'_>,
    first: &[u8],
    mut up: mpsc::Receiver<Vec<u8>>,
    down: mpsc::Sender<Vec<u8>>,
    wake: &Notify,
    abort: &AtomicBool,
) -> io::Result<()> {
    let Target {
        remote,
        client_port,
        sni,
        dns_generation,
    } = target;
    let dst = SocketAddr::from(remote);
    let mut down = Some(down);
    let result = async {
        let epoch = Epoch::capture(ctx);
        let local = ctx
            .warp_cfg
            .read()
            .as_ref()
            .ok_or(io::ErrorKind::NotConnected)?
            .address_v4;
        let key = ParsedTcpSyn {
            src_ip: remote.0.into(),
            src_port: remote.1,
            dst_ip: local.into(),
            dst_port: client_port,
        };
        let lease = ctx.hybrid_tcp.reserve(key, epoch.warp)?;
        let mut dev = QueuePhyDevice::new(1280);
        dev.mtu = usize::from(crate::WARP_SAFE_TCP_MSS) + 40;
        let start = Instant::now();
        let now = || SmolInstant::from_micros(start.elapsed().as_micros() as i64);
        let mut cfg = Config::new(HardwareAddress::Ip);
        cfg.random_seed = super::tun_now_ms() ^ u64::from(client_port);
        let mut iface = Interface::new(cfg, &mut dev, now());
        iface.update_ip_addrs(|ips| {
            let _ = ips.push(IpCidr::new(local.into(), 32));
        });
        iface
            .routes_mut()
            .add_default_ipv4_route(remote.0)
            .map_err(|_| io::ErrorKind::InvalidInput)?;
        let buffer = || SocketBuffer::new(vec![0; 64 * 1024]);
        let mut sock = Socket::new(buffer(), buffer());
        sock.set_nagle_enabled(false);
        sock.set_ack_delay(None);
        sock.set_timeout(Some(smoltcp::time::Duration::from_secs(60)));
        sock.set_keep_alive(Some(smoltcp::time::Duration::from_secs(30)));
        sock.connect(iface.context(), remote, (local, client_port))
            .map_err(|_| io::ErrorKind::InvalidInput)?;
        let mut sockets = SocketSet::new(Vec::new());
        let h = sockets.add(sock);
        let mut peer = Peer {
            ctx,
            epoch,
            lease,
            dev,
            iface,
            sockets,
            handle: h,
            start,
        };
        let Peer {
            lease,
            dev,
            iface,
            sockets,
            ..
        } = &mut peer;
        let mut established = false;
        let mut chunk = first;
        let mut next;
        let mut client_fin = false;
        let mut closing = None;
        loop {
            if !current(ctx, epoch) {
                return Err(io::ErrorKind::NotConnected.into());
            }
            iface.poll(now(), dev, sockets);
            flush(ctx, epoch, dev)?;
            let sock = sockets.get_mut::<Socket>(h);
            if sock.state() == State::Closed && !sock.can_recv() {
                return if down.is_none() && client_fin {
                    Ok(())
                } else {
                    Err(io::ErrorKind::ConnectionReset.into())
                };
            }
            if !established && sock.may_send() {
                established = true;
                if current(ctx, epoch) && epoch == Epoch::capture(ctx) {
                    ctx.dns_resolver
                        .learn_warp_split_ip(sni, remote.0, dns_generation);
                }
                route_log::tcp(dst, "warp", "split_domain_sni", Some(sni), "connected");
            }
            if (!established && start.elapsed() >= CONNECT_TIMEOUT)
                || closing.is_some_and(|t: Instant| t.elapsed() >= CLOSE_TIMEOUT)
            {
                return Err(io::ErrorKind::TimedOut.into());
            }
            if sock.can_send() && !chunk.is_empty() {
                let sent = sock
                    .send_slice(chunk)
                    .map_err(|_| io::ErrorKind::BrokenPipe)?;
                chunk = &chunk[sent..];
                if closing.is_some() && sent > 0 {
                    closing = Some(Instant::now());
                }
            }
            if established && drain_reply(sock, &mut down, wake, &mut closing)? {
                return Ok(());
            }
            let blocked = down.as_ref().filter(|_| sock.can_recv());
            let ready = chunk.is_empty() && !client_fin;
            // Publish data, window updates and FIN before waiting for a peer.
            iface.poll(now(), dev, sockets);
            flush(ctx, epoch, dev)?;
            let delay = iface
                .poll_delay(now(), sockets)
                .map(|d| Duration::from_micros(d.total_micros()))
                .unwrap_or(Duration::from_millis(250))
                .clamp(Duration::from_millis(1), Duration::from_millis(250));
            tokio::select! {
                packet = lease.rx.recv() => {
                    dev.rx_queue.push_back(packet.ok_or(io::ErrorKind::NotConnected)?);
                    for _ in 1..32 {
                        let Ok(packet) = lease.rx.try_recv() else { break };
                        dev.rx_queue.push_back(packet);
                    }
                }
                data = up.recv(), if ready => {
                    if let Some(data) = data {
                        next = data;
                        chunk = &next;
                    } else {
                        client_fin = true;
                        closing = Some(Instant::now());
                        sockets.get_mut::<Socket>(h).close();
                    }
                }
                permit = async {
                    match blocked {
                        Some(tx) => tx.reserve().await,
                        None => std::future::pending().await,
                    }
                } => {
                    drop(permit.map_err(|_| io::ErrorKind::BrokenPipe)?);
                }
                () = tokio::time::sleep(delay) => {}
            }
        }
    }
    .await;
    if result.is_err() && down.is_some() {
        abort.store(true, Ordering::Release);
        route_log::tcp(dst, "warp", "split_domain_sni", Some(sni), "failed");
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TunRouterConfig;

    #[test]
    fn a_reused_handle_survives_handover_but_an_unpublished_replacement_is_ineligible() {
        let ctx = TunSharedContext::new(TunRouterConfig::default());
        ctx.warp_mode
            .store(TunWarpMode::SelectiveSplit as u8, Ordering::Release);
        let old = Epoch::capture(&ctx);
        assert!(!current(&ctx, old));
        ctx.published_warp_gen.store(old.warp, Ordering::Release);
        ctx.reset_direct_udp();
        assert!(current(&ctx, old));
        ctx.warp_gen.fetch_add(1, Ordering::Release);
        assert!(!current(&ctx, old));
        assert!(!current(&ctx, Epoch::capture(&ctx)));
    }

    #[test]
    fn client_fin_and_full_queue_do_not_discard_last_reply() {
        let mut dev = QueuePhyDevice::new(1280);
        let now = SmolInstant::from_millis(0);
        let ip = Ipv4Addr::new(10, 0, 0, 1);
        let mut iface = Interface::new(Config::new(HardwareAddress::Ip), &mut dev, now);
        iface.update_ip_addrs(|ips| ips.push(IpCidr::new(ip.into(), 24)).unwrap());
        let mut sockets = SocketSet::new(Vec::new());
        let buf = || SocketBuffer::new(vec![0; 128]);
        let mut server = Socket::new(buf(), buf());
        server.listen((ip, 443)).unwrap();
        let server = sockets.add(server);
        let mut client = Socket::new(buf(), buf());
        client.connect(iface.context(), (ip, 443), 50990).unwrap();
        let client = sockets.add(client);
        let mut pump = |sockets: &mut SocketSet<'_>| {
            for _ in 0..5 {
                dev.rx_queue.append(&mut dev.tx_queue);
                iface.poll(now, &mut dev, sockets);
            }
        };
        pump(&mut sockets);
        sockets.get_mut::<Socket>(client).close();
        pump(&mut sockets);
        sockets
            .get_mut::<Socket>(server)
            .send_slice(b"tail")
            .unwrap();
        sockets.get_mut::<Socket>(server).close();
        pump(&mut sockets);
        let client = sockets.get_mut::<Socket>(client);
        assert_eq!(client.state(), State::TimeWait);
        let (tx, mut rx) = mpsc::channel(1);
        tx.try_send(vec![1]).unwrap();
        let mut down = Some(tx);
        let mut closing = Some(Instant::now());
        let wake = Notify::new();
        assert!(!drain_reply(client, &mut down, &wake, &mut closing).unwrap());
        assert_eq!(rx.try_recv().unwrap(), vec![1]);
        assert!(drain_reply(client, &mut down, &wake, &mut closing).unwrap());
        assert_eq!(rx.try_recv().unwrap(), b"tail");
        assert!(rx.is_closed());
    }
}
