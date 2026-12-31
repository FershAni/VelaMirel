//! Cumulative counters for one established AWG socket. No packet data or
//! endpoint identifiers are retained. Queuing is not a TUN write confirmation.
use super::{emit_log, has_endpoint_payload, transport_segment};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

const MARKS: [u64; 4] = [2, 5, 10, 15];

#[derive(Default)]
struct Counts {
    tx: u64,
    tx_err: u64,
    wire: u64,
    rx_err: u64,
    rejected: u64,
    filtered: u64,
    keepalive: u64,
    inner: u64,
    syn_ack: u64,
    tcp_data: u64,
    udp_data: u64,
    dns_syn_ack: u64,
    dns_tcp: u64,
    dns_udp: u64,
    queued: u64,
    queue_err: u64,
}

pub(super) struct PathTrace {
    generation: u64,
    session: u64,
    started: Instant,
    next: usize,
    counts: Counts,
}

impl PathTrace {
    pub(super) fn new(generation: u64, started: Instant) -> Self {
        // A rotation can replace the socket without changing the network.
        static NEXT_SESSION: AtomicU64 = AtomicU64::new(1);
        Self {
            generation,
            session: NEXT_SESSION.fetch_add(1, Ordering::Relaxed),
            started,
            next: 0,
            counts: Counts::default(),
        }
    }

    pub(super) fn sent(&mut self, ok: bool) {
        if ok {
            self.counts.tx += 1;
        } else {
            self.counts.tx_err += 1;
        }
    }

    pub(super) fn wire(&mut self) {
        self.counts.wire += 1;
    }

    pub(super) fn error(&mut self) {
        self.counts.rx_err += 1;
    }

    pub(super) fn rejected(&mut self) {
        self.counts.rejected += 1;
    }

    pub(super) fn filtered(&mut self) {
        self.counts.filtered += 1;
    }

    pub(super) fn keepalive(&mut self) {
        self.counts.keepalive += 1;
    }

    pub(super) fn inner(&mut self, packet: &[u8]) {
        let c = &mut self.counts;
        c.inner += 1;
        let Some((protocol, segment)) = transport_segment(packet) else {
            return;
        };
        if segment.len() < 8 {
            return;
        }
        let src = u16::from_be_bytes([segment[0], segment[1]]);
        let dst = u16::from_be_bytes([segment[2], segment[3]]);
        if matches!(src, 0 | 853 | 5353) || matches!(dst, 0 | 53 | 853 | 5353) {
            return;
        }
        let dns = src == 53;
        if protocol == 6
            && segment.len() >= 20
            && segment[13] & 0x17 == 0x12
            && (20..=segment.len()).contains(&(usize::from(segment[12] >> 4) * 4))
        {
            if dns {
                c.dns_syn_ack += 1;
            } else {
                c.syn_ack += 1;
            }
        } else if has_endpoint_payload(protocol, segment) {
            match (protocol, dns) {
                (6, true) => c.dns_tcp += 1,
                (17, true) => c.dns_udp += 1,
                (6, false) => c.tcp_data += 1,
                (17, false) => c.udp_data += 1,
                _ => {}
            }
        }
    }

    pub(super) fn queued(&mut self, ok: bool) {
        if ok {
            self.counts.queued += 1;
        } else {
            self.counts.queue_err += 1;
        }
    }

    // A delayed timer does not reconstruct earlier samples using later counters.
    fn snapshot(&mut self, now: Instant, ending: bool) -> Option<String> {
        let elapsed = now.saturating_duration_since(self.started);
        if self.next == MARKS.len() || (!ending && elapsed.as_secs() < MARKS[self.next]) {
            return None;
        }
        while self.next < MARKS.len() && (ending || elapsed.as_secs() >= MARKS[self.next]) {
            self.next += 1;
        }
        let c = &self.counts;
        Some(format!(
            "vela-awg: awg_path gen={} session={} ms={} final={} tx={} tx_err={} wire={} rx_err={} rejected={} filtered={} keepalive={} inner={} syn_ack={} tcp_data={} udp_data={} dns_syn_ack={} dns_tcp={} dns_udp={} queued={} queue_err={}",
            self.generation,
            self.session,
            elapsed.as_millis(),
            u8::from(self.next == MARKS.len()),
            c.tx,
            c.tx_err,
            c.wire,
            c.rx_err,
            c.rejected,
            c.filtered,
            c.keepalive,
            c.inner,
            c.syn_ack,
            c.tcp_data,
            c.udp_data,
            c.dns_syn_ack,
            c.dns_tcp,
            c.dns_udp,
            c.queued,
            c.queue_err
        ))
    }

    /// True once the final summary has been emitted.
    pub(super) fn tick(&mut self, now: Instant) -> bool {
        if let Some(line) = self.snapshot(now, false) {
            emit_log(0, &line);
        }
        self.next == MARKS.len()
    }
}

impl Drop for PathTrace {
    fn drop(&mut self) {
        if let Some(line) = self.snapshot(Instant::now(), true) {
            emit_log(0, &line);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn packet(v6: bool, protocol: u8, src: u16, flags: u8, data: usize) -> Vec<u8> {
        let ip = if v6 { 40 } else { 20 };
        let len = (if protocol == 6 { 20 } else { 8 }) + data;
        let mut p = vec![0; ip + len];
        if v6 {
            p[0] = 0x60;
            p[4..6].copy_from_slice(&(len as u16).to_be_bytes());
            p[6] = protocol;
        } else {
            p[0] = 0x45;
            p[2..4].copy_from_slice(&((ip + len) as u16).to_be_bytes());
            p[9] = protocol;
        }
        p[ip..ip + 2].copy_from_slice(&src.to_be_bytes());
        p[ip + 2..ip + 4].copy_from_slice(&25001u16.to_be_bytes());
        if protocol == 6 {
            p[ip + 12] = 5 << 4;
            p[ip + 13] = flags;
        } else {
            p[ip + 4..ip + 6].copy_from_slice(&(len as u16).to_be_bytes());
        }
        p
    }

    #[test]
    fn separates_application_and_dns_data_from_control_packets() {
        let start = Instant::now();
        let mut path = PathTrace::new(9, start);
        for v6 in [false, true] {
            for src in [443, 53, 853, 5353] {
                path.inner(&packet(v6, 6, src, 0x12, 0));
                path.inner(&packet(v6, 6, src, 0x10, 0));
                path.inner(&packet(v6, 6, src, 0x18, 30));
                path.inner(&packet(v6, 17, src, 0, 0));
                path.inner(&packet(v6, 17, src, 0, 30));
            }
        }
        path.inner(&[]);
        let c = &path.counts;
        assert_eq!(c.inner, 41);
        assert_eq!((c.syn_ack, c.tcp_data, c.udp_data), (2, 2, 2));
        assert_eq!((c.dns_syn_ack, c.dns_tcp, c.dns_udp), (2, 2, 2));
        let line = path.snapshot(start, true).unwrap();
        assert!(!line.contains("port="));
        assert!(line.split_whitespace().skip(2).all(|field| {
            field
                .split_once('=')
                .is_some_and(|(_, value)| value.parse::<u64>().is_ok())
        }));
    }

    #[test]
    fn cumulative_windows_and_early_exit_are_bounded_per_session() {
        let start = Instant::now();
        let at = |s| start + Duration::from_secs(s);
        let mut path = PathTrace::new(7, start);
        assert!(path.snapshot(at(1), false).is_none());
        path.sent(true);
        path.sent(false);
        path.error();
        path.wire();
        path.rejected();
        let first = path.snapshot(at(2), false).unwrap();
        assert!(first.contains("tx=1 tx_err=1 wire=1 rx_err=1 rejected=1"));
        assert!(path.snapshot(at(2), false).is_none());
        path.filtered();
        path.keepalive();
        path.queued(false);
        path.queued(true);
        let next = path.snapshot(at(5), false).unwrap();
        assert!(next.contains("rejected=1 filtered=1 keepalive=1"));
        assert!(next.contains("queued=1 queue_err=1"));
        assert!(path.snapshot(at(10), false).is_some());
        assert!(path.snapshot(at(15), false).unwrap().contains("final=1"));
        assert!(path.snapshot(at(16), true).is_none());
        let mut rotated = PathTrace::new(7, start);
        assert_ne!(rotated.session, path.session);
        assert!(rotated.snapshot(at(6), false).is_some());
        assert!(rotated.snapshot(at(6), false).is_none());
        assert!(
            rotated
                .snapshot(at(7), true)
                .unwrap()
                .contains("final=1 tx=0")
        );
        assert!(rotated.snapshot(at(8), true).is_none());
    }
}
