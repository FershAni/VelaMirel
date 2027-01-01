//! Bidirectional packet adapter between the Android TUN and the existing
//! MASQUE transport. Only TCP DNS terminates here. All other packets retain
//! the original routing, Smart DNS policy and socket protection in MASQUE.
use std::cell::RefCell;
use std::collections::HashMap;
use std::fs::File;
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::os::fd::{AsRawFd, BorrowedFd, RawFd};
use std::os::unix::net::UnixDatagram;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;
use std::time::Instant;

use parking_lot::Mutex;
use smoltcp::wire::{IpProtocol, Ipv4Packet, Ipv6Packet, TcpPacket};
use tokio::io::unix::AsyncFd;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;
use vela_awg::tunnel::UnansweredSyns;

use super::{
    emit_log,
    masque_dns_server::{self, Link},
    masque_udp_retry::UdpRetry,
    warp_dns_tcp::WarpDnsTcp,
};

pub struct MasqueBridge {
    native: UnixDatagram,
    control: watch::Sender<Link>,
    stall: Arc<StallWatch>,
    worker: Option<thread::JoinHandle<()>>,
}

#[derive(Default)]
struct StallWatch {
    active: AtomicBool,
    epoch: AtomicUsize,
    pending: Mutex<Option<UnansweredSyns>>,
}

impl StallWatch {
    fn reset(&self) {
        self.clear(&mut self.pending.lock());
    }

    fn clear(&self, pending: &mut Option<UnansweredSyns>) {
        self.epoch.fetch_add(1, Ordering::Release);
        *pending = None;
        self.active.store(false, Ordering::Release);
    }

    fn incoming(&self, tcp: Option<&Segment>) {
        // DNS travels on a separate path. UDP and DNS traffic cannot prove
        // progress on the public TCP connections being monitored here.
        if self.active.load(Ordering::Acquire)
            && tcp.is_some_and(|s| s.src.port() != 53 && !s.syn)
        {
            self.reset();
        }
    }

    fn before_write(&self, seg: Option<&Segment>, packet: &[u8], online: bool) -> Option<usize> {
        (online && seg.is_some_and(|s| s.syn && s.dst.port() != 53) && !crate::l3_nat::is_disallowed_warp_dst(packet))
            .then(|| self.epoch.load(Ordering::Acquire))
    }

    fn sent(&self, epoch: usize, packet: &[u8], now: Instant) {
        let mut pending = self.pending.lock();
        // A reset may have occurred while the native socket was not writable.
        if self.epoch.load(Ordering::Acquire) != epoch {
            return;
        }
        UnansweredSyns::record(&mut pending, packet, now);
        self.active.store(pending.is_some(), Ordering::Release);
    }

    fn take(&self, now: Instant) -> bool {
        let mut pending = self.pending.lock();
        if !pending.as_ref().is_some_and(|w| w.masque_stalled(now)) {
            return false;
        }
        self.clear(&mut pending);
        true
    }
}

impl MasqueBridge {
    pub fn start(tun: BorrowedFd<'_>) -> io::Result<Self> {
        let tun = File::from(tun.try_clone_to_owned()?);
        // Builder.setBlocking(false) is required. Do not change flags on a
        // dup of Android's shared descriptor if the caller violates this.
        let flags = unsafe { libc::fcntl(tun.as_raw_fd(), libc::F_GETFL) };
        if flags < 0 || flags & libc::O_NONBLOCK == 0 {
            return Err(io::Error::other("nonblocking TUN required"));
        }
        let (native, local) = UnixDatagram::pair()?;
        native.set_nonblocking(true)?;
        local.set_nonblocking(true)?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let (control, mut commands) = watch::channel(Link::INITIAL);
        let (tun, local) = {
            let _guard = runtime.enter();
            // Both exclusively owned Files outlive their registrations.
            unsafe {
                (
                    AsyncFd::register(tun)?,
                    AsyncFd::register(File::from(std::os::fd::OwnedFd::from(local)))?,
                )
            }
        };
        let stall = Arc::new(StallWatch::default());
        let worker_stall = stall.clone();
        let worker = thread::Builder::new()
            .name("vela-masque-dns".into())
            .spawn(move || {
                runtime.block_on(async move {
                    // Keep the upstream port cursor advancing across handovers.
                    let client = Arc::new(WarpDnsTcp::default());
                    let epoch = commands.clone();
                    tokio::select! {
                        biased;
                        _ = commands.wait_for(|link| *link == Link::STOP) => {}
                        result = pump(&tun, &local, client, epoch, &worker_stall) => {
                            if result.is_err() { emit_log(2, "masque_dns bridge=io_failed"); }
                        }
                    }
                });
            })?;
        Ok(Self {
            native,
            control,
            stall,
            worker: Some(worker),
        })
    }

    pub fn fd(&self) -> RawFd {
        self.native.as_raw_fd()
    }
    pub fn alive(&self) -> bool {
        self.worker.as_ref().is_some_and(|h| !h.is_finished())
    }
    pub fn take_stall(&self) -> bool {
        self.alive() && self.control.borrow().online && self.stall.take(Instant::now())
    }
    pub fn reset_stall(&self) {
        self.stall.reset();
    }
    pub fn network_changed(&self, online: bool) {
        self.control.send_modify(|link| {
            self.reset_stall();
            link.generation = link.generation.wrapping_add(1).max(1);
            link.online = online;
        });
    }
}

impl Drop for MasqueBridge {
    fn drop(&mut self) {
        let _ = self.control.send(Link::STOP);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

struct Segment {
    src: SocketAddr,
    dst: SocketAddr,
    syn: bool,
    fin: bool,
}

fn segment(packet: &[u8]) -> Option<Segment> {
    let (src, dst, payload): (IpAddr, IpAddr, _) = match packet.first()? >> 4 {
        4 => {
            let ip = Ipv4Packet::new_checked(packet).ok()?;
            if ip.next_header() != IpProtocol::Tcp || ip.more_frags() || ip.frag_offset() != 0 {
                return None;
            }
            (ip.src_addr().into(), ip.dst_addr().into(), ip.payload())
        }
        6 => {
            let ip = Ipv6Packet::new_checked(packet).ok()?;
            if ip.next_header() != IpProtocol::Tcp {
                return None;
            }
            (ip.src_addr().into(), ip.dst_addr().into(), ip.payload())
        }
        _ => return None,
    };
    let tcp = TcpPacket::new_checked(payload).ok()?;
    Some(Segment {
        src: SocketAddr::new(src, tcp.src_port()),
        dst: SocketAddr::new(dst, tcp.dst_port()),
        syn: tcp.syn() && !tcp.ack(),
        fin: tcp.fin(),
    })
}

type PacketTx = mpsc::Sender<Vec<u8>>;

async fn flow(
    peer: SocketAddr,
    resolver: IpAddr,
    input: mpsc::Receiver<Vec<u8>>,
    to_app: PacketTx,
    to_native: mpsc::Sender<(u64, Vec<u8>)>,
    client: Arc<WarpDnsTcp>,
    mut epoch: watch::Receiver<Link>,
) {
    let (queries, mut requests) = mpsc::channel(1);
    let (answers, replies) = mpsc::channel(1);
    let server = masque_dns_server::serve(peer, resolver, input, to_app, queries, replies);
    let upstream = async move {
        while let Some(query) = requests.recv().await {
            let Some(answer) =
                masque_dns_server::across_networks(&mut epoch, &query, |generation| {
                    client.masque_query(peer.ip(), resolver, &query, generation, &to_native)
                })
                .await
            else {
                emit_log(1, "masque_dns upstream=no_reply");
                break;
            };
            if answers.send(answer).await.is_err() {
                break;
            }
        }
    };
    // A client RST must cancel an outstanding query. A failed query must
    // close the answer channel so the server can send a reset.
    tokio::pin!(server);
    tokio::select! {
        () = &mut server => (),
        () = upstream => server.await,
    }
}

async fn read_packet(fd: &AsyncFd<File>, buf: &mut [u8]) -> io::Result<usize> {
    loop {
        let mut ready = fd.readable().await?;
        match ready.try_io(|inner| inner.get_ref().read(buf)) {
            Ok(Ok(0)) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(Err(e)) if e.kind() == io::ErrorKind::Interrupted => continue,
            Ok(result) => return result,
            Err(_) => continue,
        }
    }
}

async fn write_packet(fd: &AsyncFd<File>, packet: &[u8]) -> io::Result<()> {
    loop {
        let mut ready = fd.writable().await?;
        match ready.try_io(|inner| inner.get_ref().write(packet)) {
            Ok(Ok(n)) if n == packet.len() => return Ok(()),
            Ok(Ok(_)) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(Err(e)) if e.kind() == io::ErrorKind::Interrupted => continue,
            Ok(Err(e)) => return Err(e),
            Err(_) => continue,
        }
    }
}

async fn pump(
    tun: &AsyncFd<File>,
    native: &AsyncFd<File>,
    client: Arc<WarpDnsTcp>,
    mut epoch: watch::Receiver<Link>,
    stall: &StallWatch,
) -> io::Result<()> {
    let (to_app, mut answers) = mpsc::channel::<Vec<u8>>(256);
    let (to_native, mut requests) = mpsc::channel::<(u64, Vec<u8>)>(256);
    let incoming_epoch = epoch.clone();
    // Both halves are polled on this one worker. No borrow spans an await.
    let retry = &RefCell::new(UdpRetry::default());
    let calls = &RefCell::new((Link::INITIAL, super::call_udp::Calls::default()));
    let routes = client.clone();
    let outbound = async move {
        let mut buffer = vec![0; 65575];
        let mut flows = HashMap::<(SocketAddr, IpAddr), PacketTx>::new();
        let mut tasks = JoinSet::new();
        let mut current = Link::INITIAL;
        loop {
            let link = *epoch.borrow_and_update();
            if link == Link::STOP {
                return Ok(());
            }
            if current != link {
                current = link;
                calls.replace((link, super::call_udp::Calls::default()));
                if link.online {
                    retry.borrow_mut().handover(Instant::now());
                } else {
                    retry.borrow_mut().offline();
                }
                emit_log(
                    0,
                    &format!(
                        "masque_dns reset=network keep_app_tcp=1 online={}",
                        link.online
                    ),
                );
            }
            let deadline = retry.borrow().next_deadline();
            tokio::select! {
                _ = epoch.changed() => continue,
                () = async {
                    if let Some(at) = deadline { tokio::time::sleep_until(at.into()).await; }
                }, if deadline.is_some() => {
                    let mut ready = native.writable().await?;
                    let mut sent = 0;
                    let mut error = None;
                    retry.borrow_mut().send_due(Instant::now(), |packet| {
                        let guard = epoch.borrow();
                        if *guard != link || !link.online || error.is_some() { return false; }
                        match ready.try_io(|inner| inner.get_ref().write(packet)) {
                            Ok(Ok(n)) if n == packet.len() => { sent += 1; true }
                            Ok(Ok(_)) => { error = Some(io::ErrorKind::WriteZero.into()); false }
                            Ok(Err(e)) if e.kind() != io::ErrorKind::Interrupted => { error = Some(e); false }
                            _ => false,
                        }
                    });
                    if let Some(e) = error { return Err(e); }
                    if sent != 0 { emit_log(0, &format!("masque_dns udp_retry={sent}")); }
                }
                Some((generation, packet)) = requests.recv() => {
                    let written = loop {
                        let mut ready = native.writable().await?;
                        let guard = epoch.borrow();
                        if guard.generation != generation || !guard.online { break false; }
                        match ready.try_io(|inner| inner.get_ref().write(&packet)) {
                            Ok(Ok(n)) if n == packet.len() => break true,
                            Ok(Ok(_)) => return Err(io::ErrorKind::WriteZero.into()),
                            Ok(Err(e)) if e.kind() != io::ErrorKind::Interrupted => return Err(e),
                            _ => continue,
                        }
                    };
                    if written && segment(&packet).is_some_and(|s| s.fin) {
                        emit_log(0, "masque_dns upstream=reply fin=after_reply");
                    }
                }
                Some(_) = tasks.join_next(), if !tasks.is_empty() => {
                    flows.retain(|_, tx| !tx.is_closed());
                }
                size = read_packet(tun, &mut buffer) => {
                    let packet = &buffer[..size?];
                    let seg = segment(packet);
                    if let Some(seg) = seg.as_ref().filter(|s| s.dst.port() == 53) {
                        let key = (seg.src, seg.dst.ip());
                        if seg.syn {
                            flows.retain(|_, tx| !tx.is_closed());
                            if flows.len() < 32 && !flows.contains_key(&key) {
                                let (tx, rx) = mpsc::channel(32);
                                tasks.spawn(flow(key.0, key.1, rx, to_app.clone(), to_native.clone(), client.clone(), epoch.clone()));
                                flows.insert(key, tx);
                            }
                        }
                        if let Some(tx) = flows.get(&key).filter(|tx| !tx.is_closed()) {
                            // TCP handles retransmits. A slow DNS peer must not stall unrelated traffic.
                            let _ = tx.try_send(packet.to_vec());
                        } else if let Some(reset) = masque_dns_server::reject(key.0.ip(), key.1, packet) {
                            let _ = to_app.try_send(reset);
                        }
                    } else {
                        let token = stall.before_write(seg.as_ref(), packet, link.online);
                        retry.borrow_mut().sent(packet, Instant::now());
                        let result = write_packet(native, packet).await;
                        if link.online && *epoch.borrow() == link
                            && let Some(udp) = crate::parse_l3_udp(packet)
                        {
                            let now = Instant::now();
                            let trace = &mut calls.borrow_mut().1;
                            if let Some(c) = trace.outgoing(&udp, now) {
                                trace.sent("masque", c, result.is_ok(), now);
                            }
                        }
                        result?;
                        if let Some(token) = token && *epoch.borrow() == link {
                            stall.sent(token, packet, Instant::now());
                        }
                    }
                }
            }
        }
    };
    let inbound = async move {
        let mut buffer = vec![0; 65575];
        loop {
            tokio::select! {
                Some(packet) = answers.recv() => write_packet(tun, &packet).await?,
                size = read_packet(native, &mut buffer) => {
                    let packet = &buffer[..size?];
                    let tcp = segment(packet);
                    stall.incoming(tcp.as_ref());
                    if let Some(seg) = tcp.filter(|s| s.src.port() == 53) {
                        // Never inject a late upstream segment into Android's TCP stack.
                        routes.deliver(seg.src.ip(), seg.dst.ip(), seg.dst.port(), &mut packet.to_vec(), incoming_epoch.borrow().generation);
                    } else {
                        retry.borrow_mut().received(packet);
                        let link = *incoming_epoch.borrow();
                        if link.online && let Some(udp) = crate::parse_l3_udp(packet) {
                            let mut trace = calls.borrow_mut();
                            if trace.0 == link {
                                trace.1.received("masque", &udp, Instant::now());
                            }
                        }
                        write_packet(tun, packet).await?;
                    }
                }
            }
        }
    };
    tokio::select! { result = outbound => result, result = inbound => result }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn syn(host: u8) -> [u8; 40] {
        let mut packet = [0; 40];
        packet[0] = 0x45;
        packet[3] = 40;
        packet[9] = 6;
        packet[12..16].copy_from_slice(&[172, 16, 0, 2]);
        packet[16..20].copy_from_slice(&[203, 0, 113, host]);
        packet[20..22].copy_from_slice(&12345u16.to_be_bytes());
        packet[22..24].copy_from_slice(&443u16.to_be_bytes());
        packet[32] = 0x50;
        packet[33] = 2;
        packet
    }

    fn unanswered(watch: &StallWatch, start: Instant) {
        for i in 0..6u8 {
            let packet = syn(i + 1);
            let token = watch
                .before_write(segment(&packet).as_ref(), &packet, true)
                .unwrap();
            watch.sent(
                token,
                &packet,
                start + Duration::from_secs(u64::from(i) * 2),
            );
        }
    }

    #[test]
    fn only_a_fresh_stall_can_be_taken_once() {
        let start = Instant::now();
        let watch = StallWatch::default();
        unanswered(&watch, start);
        assert!(!watch.take(start + Duration::from_secs(11)));
        assert!(watch.take(start + Duration::from_secs(12)));
        assert!(!watch.take(start + Duration::from_secs(12)));
        unanswered(&watch, start + Duration::from_secs(20));
        assert!(!watch.take(start + Duration::from_secs(35)));
    }

    #[test]
    fn dense_syn_retries_can_recover_before_connect_timeout_unless_tcp_replies() {
        let start = Instant::now();
        for reply in [false, true] {
            let watch = StallWatch::default();
            for second in [0, 1, 3] {
                for host in 1..=4 {
                    let packet = syn(host);
                    let token = watch
                        .before_write(segment(&packet).as_ref(), &packet, true)
                        .unwrap();
                    watch.sent(token, &packet, start + Duration::from_secs(second));
                }
            }
            assert!(!watch.take(start + Duration::from_secs(5)));
            if reply {
                let mut packet = syn(4);
                packet[33] = 0x12;
                watch.incoming(segment(&packet).as_ref());
            }
            assert_eq!(watch.take(start + Duration::from_secs(6)), !reply);
            assert!(!watch.take(start + Duration::from_secs(7)));
        }
    }

    #[test]
    fn inbound_and_network_change_clear_stalls_and_invalidate_pending_writes() {
        let start = Instant::now();
        let mut reply = syn(4);
        reply[33] = 0x12;
        for inbound in [true, false] {
            let watch = StallWatch::default();
            unanswered(&watch, start);
            let packet = syn(7);
            let token = watch
                .before_write(segment(&packet).as_ref(), &packet, true)
                .unwrap();
            if inbound {
                watch.incoming(segment(&reply).as_ref());
            } else {
                watch.reset();
            }
            watch.sent(token, &packet, start + Duration::from_secs(11));
            assert!(!watch.take(start + Duration::from_secs(12)));
            assert!(watch.pending.lock().is_none());
        }
    }

    #[test]
    fn unrelated_udp_and_dns_do_not_hide_a_tcp_stall() {
        let start = Instant::now();
        let watch = StallWatch::default();
        unanswered(&watch, start);
        let mut packet = syn(1);
        packet[9] = 17;
        watch.incoming(segment(&packet).as_ref());
        packet[9] = 6;
        packet[20..22].copy_from_slice(&53u16.to_be_bytes());
        packet[33] = 0x12;
        watch.incoming(segment(&packet).as_ref());
        assert!(watch.take(start + Duration::from_secs(12)));
        assert!(!watch.take(start + Duration::from_secs(12)));
    }

    #[test]
    fn ignore_offline_private_and_acknowledged_connections() {
        let watch = StallWatch::default();
        let mut packet = syn(1);
        assert!(
            watch
                .before_write(segment(&packet).as_ref(), &packet, false)
                .is_none()
        );
        packet[16] = 10;
        assert!(
            watch
                .before_write(segment(&packet).as_ref(), &packet, true)
                .is_none()
        );
        packet[16] = 203;
        packet[33] = 0x12;
        assert!(
            watch
                .before_write(segment(&packet).as_ref(), &packet, true)
                .is_none()
        );
    }
}
