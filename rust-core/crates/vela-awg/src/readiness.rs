//! One in-memory HTTPS exchange. The owning AWG session transports the IP
//! packets, tracks the port and enforces the deadline. No host socket or DNS.

use std::collections::VecDeque;
use std::io::{Read, Write};
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Instant;

use ring::rand::{SecureRandom, SystemRandom};
use rustls::{ClientConfig, ClientConnection, RootCertStore};
use rustls_pki_types::ServerName;
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{Socket, SocketBuffer, State};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpCidr, IpProtocol, Ipv4Packet, TcpPacket};

const REMOTE: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);
const REQUEST: &[u8] =
    b"HEAD /cdn-cgi/trace HTTP/1.1\r\nHost: one.one.one.one\r\nConnection: close\r\n\r\n";
const MAX_PACKETS: usize = 32;
const MAX_LINE: usize = 512;

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub(super) enum Status {
    Pending,
    Http,
    Inconclusive,
}

pub(super) struct Check {
    local: Ipv4Addr,
    port: u16,
    start: Instant,
    wire: Wire,
    iface: Interface,
    sockets: SocketSet<'static>,
    handle: SocketHandle,
    tls: ClientConnection,
    requested: bool,
    line: Vec<u8>,
    status: Status,
    aborted: bool,
}

impl Check {
    pub(super) fn new(local: Ipv4Addr, port: u16) -> Option<Self> {
        if port == 0
            || local == REMOTE
            || local.is_unspecified()
            || local.is_broadcast()
            || local.is_multicast()
        {
            return None;
        }
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .ok()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let name = ServerName::try_from("one.one.one.one").ok()?;
        let mut tls = ClientConnection::new(Arc::new(config), name).ok()?;
        tls.set_buffer_limit(Some(32 * 1024));

        let mut seed = [0; 8];
        SystemRandom::new().fill(&mut seed).ok()?;
        let mut cfg = Config::new(HardwareAddress::Ip);
        cfg.random_seed = u64::from_ne_bytes(seed);
        let mut wire = Wire::default();
        let mut iface = Interface::new(cfg, &mut wire, SmolInstant::from_micros(0));
        iface.update_ip_addrs(|ips| {
            let _ = ips.push(IpCidr::new(local.into(), 32));
        });
        iface.routes_mut().add_default_ipv4_route(REMOTE).ok()?;
        let mut tcp = Socket::new(
            SocketBuffer::new(vec![0; 16384]),
            SocketBuffer::new(vec![0; 8192]),
        );
        tcp.set_nagle_enabled(false);
        tcp.connect(iface.context(), (REMOTE, 443), (local, port))
            .ok()?;
        let mut sockets = SocketSet::new(Vec::new());
        let handle = sockets.add(tcp);
        Some(Self {
            local,
            port,
            start: Instant::now(),
            wire,
            iface,
            sockets,
            handle,
            tls,
            requested: false,
            line: Vec::new(),
            status: Status::Pending,
            aborted: false,
        })
    }

    pub(super) fn push(&mut self, packet: Vec<u8>) {
        if self.status != Status::Pending
            || self.wire.rx.len() >= MAX_PACKETS
            || packet.len() > 2048
        {
            return;
        }
        let Ok(ip) = Ipv4Packet::new_checked(packet.as_slice()) else {
            return;
        };
        if ip.version() != 4
            || ip.header_len() < 20
            || ip.next_header() != IpProtocol::Tcp
            || ip.more_frags()
            || ip.frag_offset() != 0
            || ip.src_addr() != REMOTE
            || ip.dst_addr() != self.local
        {
            return;
        }
        let Ok(tcp) = TcpPacket::new_checked(ip.payload()) else {
            return;
        };
        if tcp.src_port() == 443 && tcp.dst_port() == self.port {
            self.wire.rx.push_back(packet);
        }
    }

    pub(super) fn pop(&mut self) -> Option<Vec<u8>> {
        self.wire.tx.pop_front()
    }

    fn poll_ip(&mut self) {
        let now = SmolInstant::from_micros(self.start.elapsed().as_micros() as i64);
        self.iface.poll(now, &mut self.wire, &mut self.sockets);
    }

    pub(super) fn poll(&mut self) -> Status {
        if self.status == Status::Pending {
            self.poll_ip();
            self.status = self.drive_tls().unwrap_or(Status::Inconclusive);
            if self.status == Status::Pending {
                self.poll_ip();
            }
        }
        self.status
    }

    fn drive_tls(&mut self) -> Option<Status> {
        let tcp = self.sockets.get_mut::<Socket>(self.handle);
        let tls = &mut self.tls;
        while tcp.can_recv() {
            let n = tcp
                .recv(|bytes| {
                    let n = tls.read_tls(&mut &bytes[..]).unwrap_or(0);
                    (n, n)
                })
                .ok()?;
            if n == 0 {
                return None;
            }
            let state = tls.process_new_packets().ok()?;
            let available = state.plaintext_bytes_to_read();
            if available > 0 {
                if !self.requested || tls.is_handshaking() {
                    return None;
                }
                let mut buf = [0; MAX_LINE];
                let n = available.min(MAX_LINE);
                tls.reader().read_exact(&mut buf[..n]).ok()?;
                let status = read_status(&mut self.line, &buf[..n]);
                if status != Status::Pending {
                    return Some(status);
                }
            }
            if state.peer_has_closed() {
                return None;
            }
        }
        if tcp.state() == State::SynSent {
            return Some(Status::Pending);
        }
        if tcp.state() != State::Established {
            return None;
        }
        if !self.requested && !tls.is_handshaking() {
            if tls.peer_certificates()?.is_empty()
                || tls.alpn_protocol().is_some_and(|p| p != b"http/1.1")
            {
                return None;
            }
            tls.writer().write_all(REQUEST).ok()?;
            self.requested = true;
        }
        while tcp.can_send() && tls.wants_write() {
            let n = tcp
                .send(|mut bytes| {
                    let n = tls.write_tls(&mut bytes).unwrap_or(0);
                    (n, n)
                })
                .ok()?;
            if n == 0 {
                return None;
            }
        }
        Some(Status::Pending)
    }

    pub(super) fn abort(&mut self) {
        if self.aborted {
            return;
        }
        self.aborted = true;
        if self.status == Status::Pending {
            self.status = Status::Inconclusive;
        }
        self.wire.rx.clear();
        self.wire.tx.clear();
        self.sockets.get_mut::<Socket>(self.handle).abort();
        self.poll_ip();
    }
}

// Keep only the first line. Any valid code, including a 4xx or 5xx, shows
// the authenticated HTTP endpoint could reply through this session.
fn read_status(line: &mut Vec<u8>, bytes: &[u8]) -> Status {
    for &byte in bytes {
        line.push(byte);
        if byte == b'\n' {
            let Some(status) = line.strip_suffix(b"\r\n") else {
                return Status::Inconclusive;
            };
            if status.len() >= 13
                && (status.starts_with(b"HTTP/1.1 ") || status.starts_with(b"HTTP/1.0 "))
                && matches!(status[9], b'1'..=b'5')
                && status[10..12].iter().all(u8::is_ascii_digit)
                && status[12] == b' '
                && status[13..]
                    .iter()
                    .all(|b| matches!(b, b'\t' | 32..=126 | 128..=255))
            {
                return Status::Http;
            }
            return Status::Inconclusive;
        }
        if line.len() >= MAX_LINE {
            return Status::Inconclusive;
        }
    }
    Status::Pending
}

#[derive(Default)]
struct Wire {
    rx: VecDeque<Vec<u8>>,
    tx: VecDeque<Vec<u8>>,
}

struct Rx(Vec<u8>);
struct Tx<'a>(&'a mut VecDeque<Vec<u8>>);

impl RxToken for Rx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

impl TxToken for Tx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut packet = vec![0; len];
        let result = f(&mut packet);
        self.0.push_back(packet);
        result
    }
}

impl Device for Wire {
    type RxToken<'a> = Rx;
    type TxToken<'a> = Tx<'a>;

    fn receive(&mut self, _: SmolInstant) -> Option<(Rx, Tx<'_>)> {
        if self.tx.len() >= MAX_PACKETS {
            return None;
        }
        Some((Rx(self.rx.pop_front()?), Tx(&mut self.tx)))
    }

    fn transmit(&mut self, _: SmolInstant) -> Option<Tx<'_>> {
        (self.tx.len() < MAX_PACKETS).then_some(Tx(&mut self.tx))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = 1180;
        caps
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use smoltcp::wire::TcpSeqNumber;

    const LOCAL: Ipv4Addr = Ipv4Addr::new(172, 16, 0, 2);
    const PORT: u16 = 45123;

    fn start() -> (Check, TcpSeqNumber) {
        fn require_send<T: Send>() {}
        require_send::<Check>();
        let mut check = Check::new(LOCAL, PORT).unwrap();
        assert_eq!(check.poll(), Status::Pending);
        let syn = check.pop().unwrap();
        let ip = Ipv4Packet::new_checked(syn.as_slice()).unwrap();
        assert_eq!((ip.src_addr(), ip.dst_addr()), (LOCAL, REMOTE));
        let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
        assert_eq!((tcp.src_port(), tcp.dst_port()), (PORT, 443));
        assert!(tcp.syn() && !tcp.ack());
        (check, tcp.seq_number() + 1)
    }

    fn reply(port: u16, ack: TcpSeqNumber, syn: bool, data: &[u8]) -> Vec<u8> {
        let mut packet = vec![0; 40 + data.len()];
        let mut ip = Ipv4Packet::new_unchecked(&mut packet[..]);
        ip.set_version(4);
        ip.set_header_len(20);
        ip.set_total_len((40 + data.len()) as u16);
        ip.set_hop_limit(64);
        ip.set_next_header(IpProtocol::Tcp);
        ip.set_src_addr(REMOTE);
        ip.set_dst_addr(LOCAL);
        ip.fill_checksum();
        let mut tcp = TcpPacket::new_unchecked(ip.payload_mut());
        tcp.set_header_len(20);
        tcp.set_src_port(443);
        tcp.set_dst_port(port);
        tcp.set_seq_number(TcpSeqNumber(if syn { 100 } else { 101 }));
        tcp.set_syn(syn);
        tcp.set_ack(true);
        tcp.set_ack_number(ack);
        tcp.set_window_len(8192);
        tcp.payload_mut().copy_from_slice(data);
        tcp.fill_checksum(&REMOTE.into(), &LOCAL.into());
        packet
    }

    #[test]
    fn syn_rejects_foreign_and_stale_ack() {
        let (mut check, ack) = start();
        check.push(reply(PORT + 1, ack, true, &[]));
        let mut malformed = reply(PORT, ack, true, &[]);
        malformed[0] = 0x44;
        check.push(malformed);
        assert!(check.wire.rx.is_empty());
        check.push(reply(PORT, ack + 1, true, &[]));
        assert_eq!(check.poll(), Status::Pending);
        assert_eq!(
            check.sockets.get::<Socket>(check.handle).state(),
            State::SynSent
        );
    }

    #[test]
    fn abort_removes_unsent_client_hello_and_emits_reset_once() {
        let (mut check, ack) = start();
        check.push(reply(PORT, ack, true, &[]));
        assert_eq!(check.poll(), Status::Pending);
        assert_eq!(
            check.sockets.get::<Socket>(check.handle).state(),
            State::Established
        );
        assert!(!check.wire.tx.is_empty());
        check.abort();
        check.abort();
        let reset = check.pop().unwrap();
        let ip = Ipv4Packet::new_checked(reset.as_slice()).unwrap();
        let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
        assert!(tcp.rst() && tcp.payload().is_empty());
        assert_eq!(check.poll(), Status::Inconclusive);
        assert!(check.pop().is_none());
    }

    #[test]
    fn plaintext_status_cannot_pass_tls() {
        let (mut check, ack) = start();
        check.push(reply(PORT, ack, true, &[]));
        assert_eq!(check.poll(), Status::Pending);
        check.push(reply(PORT, ack, false, b"HTTP/1.1 200 OK\r\n\r\n"));
        assert_eq!(check.poll(), Status::Inconclusive);
    }

    #[test]
    fn only_a_complete_valid_status_line_counts() {
        let mut line = Vec::new();
        assert_eq!(read_status(&mut line, b"HTTP/1.1 20"), Status::Pending);
        assert_eq!(read_status(&mut line, b"0 OK\r"), Status::Pending);
        assert_eq!(read_status(&mut line, b"\nOther: header\r\n"), Status::Http);
        assert_eq!(line, b"HTTP/1.1 200 OK\r\n");
        assert_eq!(
            read_status(&mut Vec::new(), b"HTTP/1.1 503 Busy\r\n"),
            Status::Http
        );
        for bad in [
            b"HTTP/1.1 600 Invalid\r\n".as_slice(),
            b"HTTP/1.1 2a0 OK\r\n",
            b"HTTP/1.1 200\n",
            b"HTTP/2 200 OK\r\n",
            b"HTTP/1.1 2007 OK\r\n",
            b"HTTP/1.1 200 \0\r\n",
        ] {
            assert_eq!(read_status(&mut Vec::new(), bad), Status::Inconclusive);
        }
        assert_eq!(
            read_status(&mut Vec::new(), &[b'X'; MAX_LINE]),
            Status::Inconclusive
        );
    }
}
