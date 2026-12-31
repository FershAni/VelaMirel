//! Bounded TCP DNS client over AWG and MASQUE. It owns no physical socket.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use smoltcp::iface::{Config, Interface, SocketSet};
use smoltcp::socket::tcp::{Socket, SocketBuffer, State};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpCidr, IpProtocol, Ipv4Packet, TcpPacket};
use tokio::sync::mpsc;

use super::{QueuePhyDevice, TunSharedContext, dns_window::Epoch, to_smol_ip};

const FIRST_CLIENT_PORT: u16 = 20_000;
const CLIENT_PORT_COUNT: u16 = 512;
const MAX_ACTIVE_QUERIES: usize = 32;
const QUERY_TIMEOUT: Duration = Duration::from_secs(5);

struct ReplyRoute {
    local_ip: IpAddr,
    resolver_ip: IpAddr,
    generation: u64,
    packets: mpsc::Sender<Vec<u8>>,
}

#[derive(Default)]
struct ReplyRoutes {
    next: u16,
    entries: HashMap<u16, ReplyRoute>,
}

#[derive(Default)]
pub(super) struct WarpDnsTcp {
    routes: Mutex<ReplyRoutes>,
}

struct ReplyLease<'a> {
    relay: &'a WarpDnsTcp,
    port: u16,
    packets: mpsc::Receiver<Vec<u8>>,
}

impl Drop for ReplyLease<'_> {
    fn drop(&mut self) {
        self.relay.routes.lock().entries.remove(&self.port);
    }
}

impl WarpDnsTcp {
    fn reserve(
        &self,
        local_ip: impl Into<IpAddr>,
        resolver_ip: impl Into<IpAddr>,
        generation: u64,
    ) -> Option<ReplyLease<'_>> {
        let mut routes = self.routes.lock();
        if routes.entries.len() >= MAX_ACTIVE_QUERIES {
            return None;
        }
        for _ in 0..CLIENT_PORT_COUNT {
            let port = FIRST_CLIENT_PORT + routes.next;
            routes.next = (routes.next + 1) % CLIENT_PORT_COUNT;
            if let std::collections::hash_map::Entry::Vacant(slot) = routes.entries.entry(port) {
                let (tx, packets) = mpsc::channel(16);
                slot.insert(ReplyRoute { local_ip: local_ip.into(), resolver_ip: resolver_ip.into(), generation, packets: tx });
                return Some(ReplyLease { relay: self, port, packets });
            }
        }
        None
    }

    pub(super) fn take_reply(&self, packet: &mut Vec<u8>, generation: u64) -> bool {
        let Ok(ip) = Ipv4Packet::new_checked(packet.as_slice()) else { return false };
        if ip.version() != 4 || ip.next_header() != IpProtocol::Tcp || ip.more_frags() || ip.frag_offset() != 0 {
            return false;
        }
        let Ok(tcp) = TcpPacket::new_checked(ip.payload()) else { return false };
        if tcp.src_port() != 53 {
            return false;
        }
        self.deliver(ip.src_addr().into(), ip.dst_addr().into(), tcp.dst_port(), packet, generation)
    }

    pub(super) fn deliver(&self, remote: IpAddr, local: IpAddr, port: u16, packet: &mut Vec<u8>, generation: u64) -> bool {
        let routes = self.routes.lock();
        let Some(route) = routes.entries.get(&port) else { return false };
        if remote != route.resolver_ip || local != route.local_ip {
            return false;
        }
        if route.generation == generation {
            let _ = route.packets.try_send(std::mem::take(packet));
        }
        true
    }

    #[cfg(unix)]
    pub(super) async fn masque_query(
        &self, local: IpAddr, remote: IpAddr, query: &[u8], generation: u64,
        output: &mpsc::Sender<(u64, Vec<u8>)>,
    ) -> Option<Vec<u8>> {
        if query.len() > u16::MAX as usize || vela_dns::parse_dns_query(query).is_none() {
            return None;
        }
        let mut lease = self.reserve(local, remote, generation)?;
        let mut tail = std::collections::VecDeque::new();
        let reply = tokio::time::timeout(QUERY_TIMEOUT, exchange(
            local, remote, &mut lease, query, CloseMode::FinAfterReply, || !output.is_closed(),
            |device| {
                while let Some(packet) = device.tx_queue.pop_front() {
                    if let Err(error) = output.try_send((generation, packet)) {
                        tail.push_back(error.into_inner().1);
                        tail.append(&mut device.tx_queue);
                        return None;
                    }
                }
                Some(())
            },
        )).await.ok().flatten()?;
        // The last flush follows a verified answer. Preserve its ACK/FIN order
        // under backpressure without discarding the answer on a close error.
        if !tail.is_empty() {
            let cleanup = tokio::time::timeout(Duration::from_millis(250), async {
                for packet in tail { output.send((generation, packet)).await.ok()?; }
                Some(())
            }).await;
            if !matches!(cleanup, Ok(Some(()))) {
                super::emit_log(1, "masque_dns upstream=reply cleanup_failed=1");
            }
        }
        Some(reply)
    }

    pub(super) async fn query(&self, ctx: &TunSharedContext, query: &[u8]) -> Option<Vec<u8>> {
        let epoch = Epoch::capture(ctx);
        if query.len() > u16::MAX as usize || !epoch.current(ctx) {
            return None;
        }
        let question = vela_dns::parse_dns_query(query)?;
        let (local, remote) = {
            let cfg = ctx.warp_cfg.read();
            let cfg = cfg.as_ref()?;
            (cfg.address_v4, cfg.dns_v4.unwrap_or(Ipv4Addr::new(1, 1, 1, 1)))
        };
        // Waiting clients share the same bounded route budget as live exchanges.
        // The lease owns a channel, never a lock across the readiness wait.
        let mut lease = self.reserve(local, remote, epoch.warp)?;
        if !epoch.wait_tcp(ctx).await {
            return None;
        }
        let reply = tokio::time::timeout(
            QUERY_TIMEOUT,
            exchange(
                local,
                remote,
                &mut lease,
                query,
                CloseMode::AbortAfterReply,
                || epoch.current(ctx) && ctx.is_awg_connected(),
                |device| send_packets(ctx, epoch, device),
            ),
        )
        .await
        .ok()??;
        // A live handover can keep the same AWG handle and warp generation.
        (question.matches_reply(&reply) && epoch.current(ctx)).then_some(reply)
    }
}

fn send_packets(ctx: &TunSharedContext, epoch: Epoch, device: &mut QueuePhyDevice) -> Option<()> {
    // Serialize the last epoch check and enqueue with dispatch_warp_control.
    // Match the publisher's lock order (configuration, then handle).
    let _cfg = ctx.warp_cfg.read();
    let handle = ctx.warp_handle.lock();
    let handle = handle.as_ref()?;
    if !epoch.current(ctx) || !handle.telemetry.connected.load(Ordering::Acquire) {
        return None;
    }
    while let Some(packet) = device.tx_queue.pop_front() {
        if !epoch.current(ctx) || !handle.try_send_outbound(packet) {
            return None;
        }
        ctx.tun_telemetry.warp_routed_packets.fetch_add(1, Ordering::Relaxed);
    }
    Some(())
}

#[derive(Clone, Copy, PartialEq)]
enum CloseMode {
    AbortAfterReply,
    FinAfterReply,
    #[cfg(test)]
    FinAfterRequest,
}

async fn exchange(
    local: impl Into<IpAddr>,
    remote: impl Into<IpAddr>,
    lease: &mut ReplyLease<'_>,
    query: &[u8],
    close_mode: CloseMode,
    is_active: impl Fn() -> bool,
    mut flush: impl FnMut(&mut QueuePhyDevice) -> Option<()>,
) -> Option<Vec<u8>> {
    let (local, remote) = (local.into(), remote.into());
    let mut device = QueuePhyDevice::new(1280);
    // Keep the same payload ceiling with either IP header.
    device.mtu = usize::from(crate::WARP_SAFE_TCP_MSS) + if local.is_ipv4() { 40 } else { 60 };
    let boot = Instant::now();
    let now = || SmolInstant::from_micros(boot.elapsed().as_micros() as i64);
    let mut cfg = Config::new(HardwareAddress::Ip);
    cfg.random_seed = super::tun_now_ms() ^ u64::from(lease.port);
    let mut iface = Interface::new(cfg, &mut device, now());
    iface.update_ip_addrs(|ips| {
        let _ = ips.push(IpCidr::new(to_smol_ip(local), if local.is_ipv4() { 32 } else { 128 }));
    });
    match remote {
        IpAddr::V4(ip) => iface.routes_mut().add_default_ipv4_route(ip).ok()?,
        IpAddr::V6(ip) => iface.routes_mut().add_default_ipv6_route(ip).ok()?,
    };
    let mut socket = Socket::new(SocketBuffer::new(vec![0; 8192]), SocketBuffer::new(vec![0; 8192]));
    socket.set_nagle_enabled(false);
    socket.connect(iface.context(), (remote, 53), (local, lease.port)).ok()?;
    let mut sockets = SocketSet::new(Vec::new());
    let handle = sockets.add(socket);
    let mut request = (query.len() as u16).to_be_bytes().to_vec();
    request.extend_from_slice(query);
    let mut sent = 0;
    let mut received = Vec::new();
    loop {
        if !is_active() {
            return None;
        }
        iface.poll(now(), &mut device, &mut sockets);
        flush(&mut device)?;
        let socket = sockets.get_mut::<Socket>(handle);
        if socket.can_send() && sent < request.len() {
            sent += socket.send_slice(&request[sent..]).ok()?;
            #[cfg(test)]
            if close_mode == CloseMode::FinAfterRequest && sent == request.len() {
                // Mirror send() immediately followed by shutdown(SHUT_WR).
                // Hand off the data segment before queuing FIN, without waiting for an ACK.
                iface.poll(now(), &mut device, &mut sockets);
                flush(&mut device)?;
                sockets.get_mut::<Socket>(handle).close();
            }
        }
        let socket = sockets.get_mut::<Socket>(handle);
        if socket.can_recv() {
            socket.recv(|bytes| {
                received.extend_from_slice(bytes);
                (bytes.len(), ())
            }).ok()?;
            if received.len() >= 2 {
                let len = u16::from_be_bytes([received[0], received[1]]) as usize;
                if len < 12 {
                    return None;
                }
                if received.len() >= len + 2 {
                    let response = &received[2..len + 2];
                    if response[0..2] != query[0..2] || response[2] & 0x80 == 0 {
                        return None;
                    }
                    if close_mode == CloseMode::FinAfterReply && !vela_dns::parse_dns_query(query)?.matches_reply(response) {
                        return None;
                    }
                    if close_mode == CloseMode::AbortAfterReply {
                        socket.abort();
                    } else {
                        socket.close();
                    }
                    iface.poll(now(), &mut device, &mut sockets);
                    let _ = flush(&mut device);
                    return Some(response.to_vec());
                }
            }
        }
        // After our FIN, a peer FIN moves directly to Closing or TimeWait.
        // Drain queued bytes first. FinWait1/2 alone still permit a reply.
        if matches!(socket.state(), State::Closed | State::CloseWait | State::Closing | State::TimeWait)
            && !socket.can_recv()
        {
            return None;
        }
        iface.poll(now(), &mut device, &mut sockets);
        flush(&mut device)?;
        let delay = iface.poll_delay(now(), &sockets)
            .map(|delay| Duration::from_micros(delay.total_micros().max(1_000)))
            .unwrap_or(Duration::from_millis(50))
            .min(Duration::from_millis(50));
        tokio::select! {
            packet = lease.packets.recv() => device.rx_queue.push_back(packet?),
            () = tokio::time::sleep(delay) => {},
        }
    }
}

/// One DNS exchange on a dedicated diagnostic CONNECT-IP. The client queues
/// its FIN only after reassembling the full reply. No live TUN or cache access.
pub async fn probe_masque_dns(tunnel: vela_masque::ConnectIp, local: Ipv4Addr) -> String {
    let (mut send, mut receive) = tunnel.split();
    let relay = WarpDnsTcp::default();
    let remote = Ipv4Addr::new(1, 1, 1, 1);
    let Some(mut lease) = relay.reserve(local, remote, 1) else {
        return "connected dns=unavailable".into();
    };
    let port = lease.port;
    let Some(query) = vela_dns::build_dns_query(port, "example.org", vela_dns::DNS_QTYPE_A) else {
        return "connected dns=invalid_query".into();
    };
    let (tx, mut outgoing) = mpsc::channel(16);
    let client = exchange(local, remote, &mut lease, &query, CloseMode::FinAfterReply, || true, |device| {
        while let Some(packet) = device.tx_queue.pop_front() {
            tx.try_send(packet).ok()?;
        }
        Some(())
    });
    let mut response_bytes = 0usize;
    let mut peer_fin = false;
    let mut reset = false;
    let start = Instant::now();
    let result = tokio::time::timeout(QUERY_TIMEOUT, async {
        tokio::pin!(client);
        loop {
            tokio::select! {
                // Drain queued TCP input before a following HTTP/2 END_STREAM.
                biased;
                reply = &mut client => {
                    break match reply {
                        Some(data) if data[3] & 15 == 0 && !vela_dns::extract_ipv4_answers(&data).is_empty() => "reply",
                        Some(_) => "dns_error",
                        None if peer_fin && response_bytes == 0 => "peer_eof",
                        None => "no_reply",
                    };
                }
                Some(packet) = outgoing.recv() => {
                    if is_tcp_fin(&packet) { break "premature_fin"; }
                    if send.send_packet(&packet).await.is_err() { break "send_error"; }
                }
                packet = receive.receive_packet() => {
                    let Ok(Some(packet)) = packet else { break "tunnel_closed" };
                    if let Ok(ip) = Ipv4Packet::new_checked(packet.as_ref())
                        && ip.next_header() == IpProtocol::Tcp
                        && ip.src_addr() == remote && ip.dst_addr() == local
                        && let Ok(tcp) = TcpPacket::new_checked(ip.payload())
                        && tcp.src_port() == 53 && tcp.dst_port() == port
                    {
                        peer_fin |= tcp.fin();
                        reset |= tcp.rst();
                        response_bytes += tcp.payload().len();
                    }
                    relay.take_reply(&mut packet.to_vec(), 1);
                }
            }
        }
    }).await.unwrap_or("timeout");
    let dns_ms = start.elapsed().as_millis();
    // Only a completed exchange may flush the final ACK/FIN. Never resume
    // an interrupted capsule write or turn a cleanup error into a DNS failure.
    let mut fin_sent = false;
    let close = if matches!(result, "reply" | "dns_error") {
        let cleanup = tokio::time::timeout(Duration::from_millis(250), async {
            while let Ok(packet) = outgoing.try_recv() {
                send.send_packet(&packet).await?;
                fin_sent |= is_tcp_fin(&packet);
            }
            Ok::<(), std::io::Error>(())
        }).await;
        match cleanup {
            Ok(Ok(())) if fin_sent => "after_reply",
            Ok(Ok(())) => "missing",
            Ok(Err(_)) => "send_error",
            Err(_) => "timeout",
        }
    } else {
        "skipped"
    };
    format!(
        "connected dns={result} dns_ms={dns_ms} fin={close} fin_sent={fin_sent} rst={reset} peer_fin={peer_fin} rx_bytes={response_bytes} h2_bytes={}",
        receive.data_bytes(),
    )
}

fn is_tcp_fin(packet: &[u8]) -> bool {
    Ipv4Packet::new_checked(packet).is_ok_and(|ip| {
        ip.next_header() == IpProtocol::Tcp && TcpPacket::new_checked(ip.payload()).is_ok_and(|tcp| tcp.fin())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn repeated_handover_cancels_waiting_tcp_dns_on_the_same_awg_handle() {
        use super::super::{TunRouterConfig, TunWarpMode, tests::handover_test_config};
        use vela_awg::AwgControlEvent;

        let ctx = TunSharedContext::new(TunRouterConfig::default());
        ctx.configure_warp(TunWarpMode::FullTunnel, Some(handover_test_config()), vec![]);
        let (tx, _rx) = mpsc::channel(1);
        ctx.start_configured_warp_tunnel(tx, Default::default());
        let handover = || ctx.notify_warp_control(AwgControlEvent::Handover {
            network_key: "cell_2".into(),
        });
        handover();
        let epoch = Epoch::capture(&ctx);
        let relay = &ctx.warp_dns_tcp;
        let query = vela_dns::build_dns_query(7, "handover.test", vela_dns::DNS_QTYPE_A).unwrap();
        let pending = relay.query(&ctx, &query);
        tokio::pin!(pending);
        // Poll once before the background worker can open a physical socket.
        tokio::select! {
            biased;
            _ = &mut pending => panic!("a live handover must wait for AWG"),
            () = async {} => {}
        }
        assert_eq!(relay.routes.lock().entries.len(), 1);
        handover();
        let next = Epoch::capture(&ctx);
        assert_eq!(epoch.warp, next.warp);
        assert_ne!(epoch.udp, next.udp);
        {
            let handle = ctx.warp_handle.lock();
            let handle = handle.as_ref().unwrap();
            handle.stop();
            handle.telemetry.connected.store(true, Ordering::Release);
        }
        // Even a ready handle cannot accept a SYN belonging to the previous link.
        let mut device = QueuePhyDevice::new(1280);
        device.tx_queue.push_back(vec![0; 40]);
        assert!(send_packets(&ctx, epoch, &mut device).is_none());
        assert_eq!(device.tx_queue.len(), 1);
        assert!(tokio::time::timeout(Duration::from_secs(1), pending).await.unwrap().is_none());
        assert!(relay.routes.lock().entries.is_empty());
        assert_eq!(ctx.tun_telemetry.warp_routed_packets.load(Ordering::Relaxed), 0);
        ctx.stop_warp_tunnel();
    }

    #[tokio::test]
    async fn queries_resolver_over_tcp_and_reassembles_reply_bigger_than_udp_default() {
        check_exchange(CloseMode::AbortAfterReply, true, false).await;
    }

    #[tokio::test]
    async fn early_fin_still_receives_response_after_peer_observes_close() {
        check_exchange(CloseMode::FinAfterRequest, true, false).await;
    }

    #[tokio::test]
    async fn peer_fin_without_dns_data_finishes_read_before_timeout() {
        check_exchange(CloseMode::FinAfterRequest, false, false).await;
    }

    #[tokio::test]
    async fn full_reply_with_peer_fin_reaches_client_before_close() {
        check_exchange(CloseMode::FinAfterReply, true, false).await;
    }

    #[tokio::test]
    async fn warp_defers_fin_until_last_dns_byte_even_after_partial_reply_ack() {
        check_exchange(CloseMode::FinAfterReply, true, true).await;
    }

    async fn check_exchange(close_mode: CloseMode, send_response: bool, split_last_byte: bool) {
        let early_fin = close_mode == CloseMode::FinAfterRequest;
        let relay = WarpDnsTcp::default();
        let local = Ipv4Addr::new(192, 0, 2, 1);
        let remote = Ipv4Addr::new(192, 0, 2, 53);
        let mut lease = relay.reserve(local, remote, 1).unwrap();
        let query = vela_dns::build_dns_query(7, "example.test", vela_dns::DNS_QTYPE_A).unwrap();
        let mut response = query.clone();
        response[2] = 0x81;
        response[3] = 0x80;
        response[6..8].copy_from_slice(&40u16.to_be_bytes());
        for i in 1..=40 {
            response.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, i]);
        }
        assert!(response.len() > 512);

        let (to_peer, mut from_client) = mpsc::unbounded_channel();
        let last_byte_sent = std::cell::Cell::new(false);
        let fin_seen = std::cell::Cell::new(false);
        let client = exchange(local, remote, &mut lease, &query, close_mode, || true, |device| {
            while let Some(packet) = device.tx_queue.pop_front() {
                if is_tcp_fin(&packet) {
                    let ip = Ipv4Packet::new_checked(packet.as_slice()).unwrap();
                    let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
                    assert!(close_mode != CloseMode::AbortAfterReply && tcp.payload().is_empty());
                    assert!(!split_last_byte || last_byte_sent.get());
                    fin_seen.set(true);
                }
                to_peer.send(packet).ok()?;
            }
            Some(())
        });

        let peer = async {
            let mut device = QueuePhyDevice::new(1280);
            let mut cfg = Config::new(HardwareAddress::Ip);
            cfg.random_seed = 19;
            let start = Instant::now();
            let now = || SmolInstant::from_micros(start.elapsed().as_micros() as i64);
            let mut iface = Interface::new(cfg, &mut device, now());
            iface.update_ip_addrs(|ips| {
                ips.push(IpCidr::new(to_smol_ip(remote.into()), 32)).unwrap();
            });
            iface.routes_mut().add_default_ipv4_route(local).unwrap();
            let mut server = Socket::new(SocketBuffer::new(vec![0; 4096]), SocketBuffer::new(vec![0; 4096]));
            server.set_nagle_enabled(false);
            server.listen((remote, 53)).unwrap();
            let mut sockets = SocketSet::new(Vec::new());
            let handle = sockets.add(server);
            let mut request = Vec::new();
            let mut reply_started = false;
            loop {
                if let Ok(Some(packet)) = tokio::time::timeout(Duration::from_millis(10), from_client.recv()).await {
                    device.rx_queue.push_back(packet);
                }
                iface.poll(now(), &mut device, &mut sockets);
                let server = sockets.get_mut::<Socket>(handle);
                if server.can_recv() {
                    server.recv(|data| {
                        request.extend_from_slice(data);
                        (data.len(), ())
                    }).unwrap();
                }
                if !reply_started && request.len() >= query.len() + 2
                    && (!early_fin || server.state() == State::CloseWait) {
                    assert_eq!(&request[2..], &query);
                    if send_response {
                        let mut frame = (response.len() as u16).to_be_bytes().to_vec();
                        frame.extend_from_slice(&response);
                        let n = frame.len() - usize::from(split_last_byte);
                        assert_eq!(server.send_slice(&frame[..n]).unwrap(), n);
                    }
                    if !split_last_byte { server.close(); }
                    reply_started = true;
                } else if split_last_byte && reply_started && !last_byte_sent.get() && server.send_queue() == 0 {
                    // The client has ACKed the first fragment and must still be writable.
                    assert_eq!(server.state(), State::Established);
                    assert_eq!(server.send_slice(&response[response.len()-1..]).unwrap(), 1);
                    last_byte_sent.set(true);
                }
                iface.poll(now(), &mut device, &mut sockets);
                while let Some(mut reply) = device.tx_queue.pop_front() {
                    assert!(relay.take_reply(&mut reply, 1));
                }
            }
        };
        let result = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::select! {
                response = client => response,
                () = peer => None,
            }
        }).await.unwrap();
        assert_eq!(fin_seen.get(), close_mode != CloseMode::AbortAfterReply);
        assert_eq!(result, send_response.then_some(response));
        drop(lease);
        assert!(relay.routes.lock().entries.is_empty());
    }
}
