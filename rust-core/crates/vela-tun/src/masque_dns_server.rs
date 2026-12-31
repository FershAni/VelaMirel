//! App-facing half of a MASQUE DNS splice. The app's FIN only ends its
//! request stream. It must not close the independent upstream TCP socket.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use smoltcp::iface::{Config, Interface, SocketSet};
use smoltcp::socket::tcp::{Socket, SocketBuffer, State};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpCidr};
use tokio::sync::mpsc;
use tokio::time::{Instant, sleep, sleep_until, timeout_at};

use super::{QueuePhyDevice, to_smol_ip};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Link {
    pub generation: u64,
    pub online: bool,
}

impl Link {
    pub const INITIAL: Self = Self {
        generation: 1,
        online: true,
    };
    pub const STOP: Self = Self {
        generation: 0,
        online: false,
    };
}

/// Keep the Android TCP stream alive. Drop only the upstream attempt and its
/// reply lease on a new network. Zero denotes the end of the MASQUE session.
pub(super) async fn across_networks<F, Fut>(
    epoch: &mut tokio::sync::watch::Receiver<Link>,
    wire: &[u8],
    mut attempt: F,
) -> Option<Vec<u8>>
where
    F: FnMut(u64) -> Fut,
    Fut: std::future::Future<Output = Option<Vec<u8>>>,
{
    let may_repeat = vela_dns::parse_dns_query(wire).is_some_and(|q| {
        matches!(q.flags, 0 | 0x0100)
            && q.qclass == 1
            && matches!(q.qtype, vela_dns::DNS_QTYPE_A | vela_dns::DNS_QTYPE_AAAA)
            && wire[4..12] == [0, 1, 0, 0, 0, 0, 0, 0]
            && q.question_end == wire.len()
    });
    let started = Instant::now();
    let mut retries = 0;
    let mut transient_retry = false;
    loop {
        let current = *epoch.borrow_and_update();
        if current == Link::STOP {
            return None;
        }
        if !current.online {
            epoch.changed().await.ok()?;
            continue;
        }
        tokio::select! {
            biased;
            changed = epoch.changed() => {
                if changed.is_err() || !may_repeat || retries >= 2 { return None; }
                retries += 1;
            }
            reply = async {
                // Allow the offline/online pair to settle without delaying normal lookups.
                if retries != 0 { sleep(Duration::from_millis(450)).await; }
                attempt(current.generation).await
            } => {
                if *epoch.borrow() == current {
                    // Retry a premature close once on a fresh lease. Never replay
                    // a DNS error response or spend the client's entire deadline.
                    if reply.is_some() || transient_retry || started.elapsed() >= Duration::from_secs(4) {
                        return reply;
                    }
                    transient_retry = true;
                }
                if !may_repeat || retries >= 2 { return None; }
                retries += 1;
            }
        }
    }
}

const IDLE: Duration = Duration::from_secs(15);
const MAX_REPLY_WAIT: Duration = Duration::from_secs(7);

fn endpoint(local: IpAddr, remote: IpAddr, seed: u64) -> (QueuePhyDevice, Interface) {
    let mut device = QueuePhyDevice::new(1280);
    let mut cfg = Config::new(HardwareAddress::Ip);
    cfg.random_seed = seed;
    let mut iface = Interface::new(cfg, &mut device, SmolInstant::from_millis(0));
    iface.update_ip_addrs(|ips| {
        let prefix = if local.is_ipv4() { 32 } else { 128 };
        let _ = ips.push(IpCidr::new(to_smol_ip(local), prefix));
    });
    match remote {
        IpAddr::V4(ip) => {
            let _ = iface.routes_mut().add_default_ipv4_route(ip);
        }
        IpAddr::V6(ip) => {
            let _ = iface.routes_mut().add_default_ipv6_route(ip);
        }
    }
    (device, iface)
}

fn tcp_socket() -> Socket<'static> {
    let mut socket = Socket::new(
        SocketBuffer::new(vec![0; 8192]),
        SocketBuffer::new(vec![0; 8192]),
    );
    socket.set_nagle_enabled(false);
    socket.set_ack_delay(None);
    socket
}

/// Let smoltcp generate the normal closed-port RST for a stale app socket
/// (e.g. after network handover), including TCP sequence and checksum checks.
#[cfg(unix)]
pub(super) fn reject(peer: IpAddr, resolver: IpAddr, packet: &[u8]) -> Option<Vec<u8>> {
    let (mut device, mut iface) = endpoint(resolver, peer, super::tun_now_ms());
    device.rx_queue.push_back(packet.to_vec());
    let mut sockets = SocketSet::new(Vec::new());
    iface.poll(SmolInstant::from_millis(0), &mut device, &mut sockets);
    device.tx_queue.pop_front()
}

pub(super) async fn serve(
    peer: SocketAddr,
    resolver: IpAddr,
    mut input: mpsc::Receiver<Vec<u8>>,
    output: mpsc::Sender<Vec<u8>>,
    queries: mpsc::Sender<Vec<u8>>,
    mut replies: mpsc::Receiver<Vec<u8>>,
) {
    let mut socket = tcp_socket();
    if socket.listen((to_smol_ip(resolver), 53)).is_err() {
        return;
    }
    let seed = super::tun_now_ms() ^ u64::from(peer.port());
    let (mut device, mut iface) = endpoint(resolver, peer.ip(), seed);
    let mut sockets = SocketSet::new(Vec::new());
    let handle = sockets.add(socket);
    let start = Instant::now();
    let now = || SmolInstant::from_micros(start.elapsed().as_micros() as i64);
    let mut deadline = start + IDLE;
    let mut frame = Vec::new();
    let mut pending = None;
    let mut response = Vec::new();
    let mut sent = 0;
    loop {
        iface.poll(now(), &mut device, &mut sockets);
        let socket = sockets.get_mut::<Socket>(handle);
        if socket.can_send() && sent < response.len() {
            let Ok(n) = socket.send_slice(&response[sent..]) else {
                return;
            };
            sent += n;
        }

        // One in-flight question per connection. Pipelined frames stay in
        // the bounded TCP receive buffer while the first answer is pending.
        if pending.is_none() && sent == response.len() {
            while socket.can_recv() {
                let target = if frame.len() < 2 {
                    2
                } else {
                    2 + usize::from(u16::from_be_bytes([frame[0], frame[1]]))
                };
                if socket
                    .recv(|bytes| {
                        let n = (target - frame.len()).min(bytes.len());
                        frame.extend_from_slice(&bytes[..n]);
                        (n, ())
                    })
                    .is_err()
                {
                    return;
                }
                if frame.len() < 2 {
                    continue;
                }
                let len = usize::from(u16::from_be_bytes([frame[0], frame[1]]));
                if len < 12 {
                    socket.abort();
                    break;
                }
                if frame.len() == len + 2 {
                    let query = &frame[2..];
                    let Some(question) = vela_dns::parse_dns_query(query) else {
                        socket.abort();
                        break;
                    };
                    if query[4..6] != [0, 1] || queries.try_send(query.to_vec()).is_err() {
                        socket.abort();
                        break;
                    }
                    pending = Some(question);
                    frame.clear();
                    deadline = Instant::now() + MAX_REPLY_WAIT;
                    break;
                }
            }
            if socket.state() == State::CloseWait && pending.is_none() && !socket.can_recv() {
                // close() drains queued response bytes before sending FIN.
                socket.close();
            }
        }
        iface.poll(now(), &mut device, &mut sockets);
        while let Some(packet) = device.tx_queue.pop_front() {
            if !matches!(timeout_at(deadline, output.send(packet)).await, Ok(Ok(()))) {
                return;
            }
        }
        if matches!(
            sockets.get::<Socket>(handle).state(),
            State::Closed | State::TimeWait
        ) {
            return;
        }
        let delay = iface
            .poll_delay(now(), &sockets)
            .map(|t| Duration::from_micros(t.total_micros().max(1_000)))
            .unwrap_or(IDLE);
        tokio::select! {
            () = sleep_until(deadline) => {
                sockets.get_mut::<Socket>(handle).abort();
                iface.poll(now(), &mut device, &mut sockets);
                while let Some(packet) = device.tx_queue.pop_front() {
                    let _ = output.try_send(packet);
                }
                return;
            }
            packet = input.recv() => {
                let Some(packet) = packet else { return };
                device.rx_queue.push_back(packet);
            }
            reply = replies.recv(), if pending.is_some() => {
                let Some(question) = pending.take() else { return };
                let Some(data) = reply.filter(|d| d.len() <= u16::MAX as usize && question.matches_reply(d)) else {
                    sockets.get_mut::<Socket>(handle).abort();
                    continue;
                };
                response.clear();
                response.extend_from_slice(&(data.len() as u16).to_be_bytes());
                response.extend_from_slice(&data);
                sent = 0;
                deadline = Instant::now() + IDLE;
            }
            () = sleep(delay) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn early_close_gets_only_one_new_attempt_on_the_same_link() {
        let (_tx, mut epoch) = tokio::sync::watch::channel(Link::INITIAL);
        let mut calls = 0;
        let query = vela_dns::build_dns_query(7, "example.org", vela_dns::DNS_QTYPE_A).unwrap();
        let answer = across_networks(&mut epoch, &query, |_| {
            calls += 1;
            std::future::ready(None)
        })
        .await;
        assert!(answer.is_none());
        assert_eq!(calls, 2);
    }

    #[tokio::test]
    async fn handover_restarts_only_the_upstream_and_rejects_late_answers() {
        let (tx, mut epoch) = tokio::sync::watch::channel(Link::INITIAL);
        let query = vela_dns::build_dns_query(7, "example.org", vela_dns::DNS_QTYPE_A).unwrap();
        let answer = across_networks(&mut epoch, &query, |n| {
            if n == 1 {
                tx.send(Link {
                    generation: 2,
                    online: true,
                })
                .unwrap();
            }
            std::future::ready(Some(vec![n as u8]))
        })
        .await;
        assert_eq!(answer, Some(vec![2]));
        let mut update = query;
        update[2] = 0x28;
        assert!(
            across_networks(&mut epoch, &update, |_| {
                tx.send(Link {
                    generation: 3,
                    online: false,
                })
                .unwrap();
                std::future::pending()
            })
            .await
            .is_none()
        );
        tx.send(Link::STOP).unwrap();
        assert!(
            across_networks(&mut epoch, &update, |_| std::future::ready(Some(vec![])))
                .await
                .is_none()
        );
    }

    #[tokio::test]
    async fn app_fin_preserves_both_pipelined_dns_answers_v4_and_v6() {
        for (peer, resolver) in [
            ("172.16.0.2:57000", "192.0.2.3"),
            ("[fd00:7761:7270::2]:57000", "2001:db8:1111::3"),
        ] {
            let peer: SocketAddr = peer.parse().unwrap();
            let resolver: IpAddr = resolver.parse().unwrap();
            let (app_tx, app_rx) = mpsc::channel(16);
            let (net_tx, mut net_rx) = mpsc::channel(16);
            let (query_tx, mut query_rx) = mpsc::channel(1);
            let (reply_tx, reply_rx) = mpsc::channel(1);
            let server = serve(peer, resolver, app_rx, net_tx, query_tx, reply_rx);
            let client = async {
                let mut requests = Vec::new();
                let mut expected = Vec::new();
                for id in [5, 6] {
                    let mut query =
                        vela_dns::build_dns_query(id, "example.org", vela_dns::DNS_QTYPE_A)
                            .unwrap();
                    let length = (query.len() as u16).to_be_bytes();
                    requests.extend_from_slice(&length);
                    requests.extend_from_slice(&query);
                    query[2] |= 0x80;
                    expected.extend_from_slice(&length);
                    expected.extend_from_slice(&query);
                }
                let (mut device, mut iface) = endpoint(peer.ip(), resolver, 27);
                let mut socket = tcp_socket();
                socket
                    .connect(
                        iface.context(),
                        (to_smol_ip(resolver), 53),
                        (to_smol_ip(peer.ip()), peer.port()),
                    )
                    .unwrap();
                let mut sockets = SocketSet::new(Vec::new());
                let handle = sockets.add(socket);
                let start = Instant::now();
                let now = || SmolInstant::from_micros(start.elapsed().as_micros() as i64);
                let mut received = Vec::new();
                let mut sent = false;
                loop {
                    iface.poll(now(), &mut device, &mut sockets);
                    let socket = sockets.get_mut::<Socket>(handle);
                    if !sent && socket.can_send() {
                        assert_eq!(socket.send_slice(&requests).unwrap(), requests.len());
                        socket.close();
                        sent = true;
                    }
                    while socket.can_recv() {
                        socket
                            .recv(|data| {
                                received.extend_from_slice(data);
                                (data.len(), ())
                            })
                            .unwrap();
                    }
                    if socket.state() == State::TimeWait {
                        assert_eq!(received, expected);
                        return;
                    }
                    iface.poll(now(), &mut device, &mut sockets);
                    while let Some(packet) = device.tx_queue.pop_front() {
                        app_tx.send(packet).await.unwrap();
                    }
                    tokio::select! {
                        Some(packet) = net_rx.recv() => device.rx_queue.push_back(packet),
                        Some(mut question) = query_rx.recv() => {
                            assert!(sent);
                            question[2] |= 0x80;
                            reply_tx.send(question).await.unwrap();
                        }
                        () = sleep(Duration::from_millis(5)) => {}
                    }
                }
            };
            tokio::select! {
                () = client => {}
                () = server => panic!("server ended before reply"),
                () = sleep(Duration::from_secs(2)) => panic!("no response after FIN"),
            }
        }
    }
}
