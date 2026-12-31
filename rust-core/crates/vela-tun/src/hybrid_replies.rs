//! Demultiplex the upstream half of a split TCP stream before inbound NAT.
use crate::{ParsedTcpSyn, l3_udp::tcp_tuple};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

const MAX_RELAYS: usize = 64;
const MAX_RETIRED: usize = 256;
const LINGER: Duration = Duration::from_secs(20);

struct Route {
    generation: u64,
    id: u64,
    tx: mpsc::Sender<Vec<u8>>,
}

#[derive(Default)]
struct Routes {
    live: HashMap<ParsedTcpSyn, Route>,
    retired: HashMap<ParsedTcpSyn, Instant>,
    next_expiry: Option<Instant>,
    next_id: u64,
}

impl Routes {
    fn expire(&mut self, now: Instant) {
        if self.next_expiry.is_some_and(|at| at <= now) {
            self.retired.retain(|_, until| *until > now);
            self.next_expiry = self.retired.values().copied().min();
        }
    }

    fn retire(&mut self, key: ParsedTcpSyn, now: Instant) {
        self.expire(now);
        if self.retired.len() >= MAX_RETIRED
            && let Some((&oldest, _)) = self.retired.iter().min_by_key(|(_, until)| **until)
        {
            self.retired.remove(&oldest);
        }
        let until = now + LINGER;
        self.retired.insert(key, until);
        self.next_expiry.get_or_insert(until);
    }
}

#[derive(Default)]
pub(super) struct Replies {
    routes: Mutex<Routes>,
    active: AtomicBool,
}

pub(super) struct Lease<'a> {
    owner: &'a Replies,
    key: ParsedTcpSyn,
    id: u64,
    pub(super) rx: mpsc::Receiver<Vec<u8>>,
}

impl Drop for Lease<'_> {
    fn drop(&mut self) {
        let mut routes = self.owner.routes.lock();
        if routes.live.get(&self.key).is_some_and(|r| r.id == self.id) {
            routes.live.remove(&self.key);
            routes.retire(self.key, Instant::now());
        }
    }
}

impl Replies {
    pub(super) fn reserve(&self, key: ParsedTcpSyn, generation: u64) -> io::Result<Lease<'_>> {
        let mut routes = self.routes.lock();
        if routes.live.contains_key(&key) {
            return Err(io::ErrorKind::AddrInUse.into());
        }
        if routes.live.len() >= MAX_RELAYS {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let (tx, rx) = mpsc::channel(128);
        let id = routes.next_id;
        routes.next_id = id.wrapping_add(1);
        routes.retired.remove(&key);
        routes.live.insert(key, Route { generation, id, tx });
        self.active.store(true, Ordering::Release);
        Ok(Lease {
            owner: self,
            key,
            id,
            rx,
        })
    }

    // A new native SYN owns the tuple, even if a cancelled relay is still unwinding.
    pub(super) fn on_native_syn(&self, outgoing: &[u8]) {
        if !self.active.load(Ordering::Acquire) {
            return;
        }
        let Some((syn, flags, _)) = tcp_tuple(outgoing) else {
            return;
        };
        if flags & 0x12 != 0x02 || !syn.src_ip.is_ipv4() {
            return;
        }
        let key = ParsedTcpSyn {
            src_ip: syn.dst_ip,
            src_port: syn.dst_port,
            dst_ip: syn.src_ip,
            dst_port: syn.src_port,
        };
        let mut routes = self.routes.lock();
        routes.expire(Instant::now());
        routes.live.remove(&key);
        routes.retired.remove(&key);
        self.active.store(
            !routes.live.is_empty() || !routes.retired.is_empty(),
            Ordering::Release,
        );
    }

    pub(super) fn take_reply(&self, pkt: &mut Vec<u8>, generation: u64) -> bool {
        if !self.active.load(Ordering::Acquire) {
            return false;
        }
        let Some((key, _, _)) = tcp_tuple(pkt) else {
            return false;
        };
        let mut routes = self.routes.lock();
        if let Some(route) = routes.live.get(&key) {
            // Stale generations and queue overflow must never expose upstream
            // sequence numbers to Android. TCP can retransmit a dropped packet.
            if generation == route.generation {
                let _ = route.tx.try_send(std::mem::take(pkt));
            }
            return true;
        }
        if routes.retired.is_empty() {
            return false;
        }
        routes.expire(Instant::now());
        if routes.live.is_empty() && routes.retired.is_empty() {
            self.active.store(false, Ordering::Release);
        }
        routes.retired.contains_key(&key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packet(port: u16, outgoing: bool) -> Vec<u8> {
        let mut p = vec![0; 40];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&40u16.to_be_bytes());
        p[9] = 6;
        let client = [192, 0, 2, 1];
        let server = [198, 51, 100, 2];
        p[12..16].copy_from_slice(if outgoing { &client } else { &server });
        p[16..20].copy_from_slice(if outgoing { &server } else { &client });
        p[20..22].copy_from_slice(&if outgoing { port } else { 443 }.to_be_bytes());
        p[22..24].copy_from_slice(&if outgoing { 443 } else { port }.to_be_bytes());
        p[32] = 0x50;
        p[33] = if outgoing { 0x02 } else { 0x12 };
        p
    }

    fn key(port: u16) -> ParsedTcpSyn {
        tcp_tuple(&packet(port, false)).unwrap().0
    }

    #[test]
    fn stale_and_overflow_never_fall_through_to_nat() {
        let r = Replies::default();
        let mut lease = r.reserve(key(1000), 2).unwrap();
        assert!(r.take_reply(&mut packet(1000, false), 1));
        assert!(lease.rx.try_recv().is_err());
        assert!(!r.take_reply(&mut packet(1001, false), 2));
        for _ in 0..=128 {
            assert!(r.take_reply(&mut packet(1000, false), 2));
        }
        assert_eq!(lease.rx.len(), 128);
    }

    #[test]
    fn native_syn_and_late_drop_do_not_steal_a_new_connection() {
        let r = Replies::default();
        let old = r.reserve(key(1000), 1).unwrap();
        assert!(r.reserve(key(1000), 1).is_err());
        let mut ack = packet(1000, true);
        ack[33] = 0x10;
        r.on_native_syn(&ack);
        assert!(r.take_reply(&mut packet(1000, false), 1));
        r.on_native_syn(&packet(1000, true));
        assert!(!r.take_reply(&mut packet(1000, false), 1));
        let mut new = r.reserve(key(1000), 1).unwrap();
        drop(old);
        assert!(r.take_reply(&mut packet(1000, false), 1));
        assert_eq!(new.rx.try_recv().unwrap(), packet(1000, false));
        drop(new);
        assert!(r.take_reply(&mut packet(1000, false), 2));
        r.on_native_syn(&packet(1000, true));
        assert!(!r.active.load(Ordering::Acquire));
    }

    #[test]
    fn retired_routes_expire_are_bounded_and_do_not_consume_live_slots() {
        let r = Replies::default();
        for port in 1000..=1000 + MAX_RETIRED as u16 {
            drop(r.reserve(key(port), 1).unwrap());
        }
        assert_eq!(r.routes.lock().retired.len(), MAX_RETIRED);
        let mut new = r.reserve(key(1100), 2).unwrap();
        assert!(r.take_reply(&mut packet(1100, false), 2));
        assert!(new.rx.try_recv().is_ok());
        drop(new);
        let mut routes = r.routes.lock();
        assert!(routes.retired.contains_key(&key(1100)));
        let now = Instant::now();
        routes.expire(now + LINGER);
        assert!(routes.retired.is_empty());
    }
}
