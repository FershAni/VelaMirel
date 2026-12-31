//! Passive, bounded trace of one TCP/443 attempt per five seconds.  No addresses,
//! payload, ports, network handles or packet identifiers are written to the log.
use super::{
    AwgDataTrace, AwgNetworkSample, AwgTunnelTelemetry, UnansweredSyns, emit_log, endpoint_segment,
    has_endpoint_payload,
};
use parking_lot::Mutex;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

const INTERVAL: Duration = Duration::from_secs(5);
// A slow response can arrive later than the normal sampling interval.
const RESPONSE_LIMIT: Duration = Duration::from_secs(15);

#[derive(Clone, Copy, PartialEq, Eq)]
struct Flow {
    server: IpAddr,
    client_port: u16,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Reply {
    flow: Flow,
    // DNAT changes the local IP and checksum, and may clamp MSS. These fields survive.
    sequence: [u8; 8],
    kind: &'static str,
}

impl Reply {
    fn parse(packet: &[u8]) -> Option<Self> {
        let (6, tcp) = endpoint_segment(packet)? else {
            return None;
        };
        if tcp.len() < 20
            || tcp[..2] != 443u16.to_be_bytes()
            || !(20..=tcp.len()).contains(&(usize::from(tcp[12] >> 4) * 4))
        {
            return None;
        }
        let kind = match tcp[13] & 0x17 {
            0x12 => "syn_ack",
            0x14 => "rst",
            _ if has_endpoint_payload(6, tcp) => "data",
            0x10 => "ack",
            _ => return None,
        };
        let server = if packet[0] >> 4 == 4 {
            IpAddr::from(<[u8; 4]>::try_from(&packet[12..16]).ok()?)
        } else {
            IpAddr::from(<[u8; 16]>::try_from(&packet[8..24]).ok()?)
        };
        let flow = Flow {
            server,
            client_port: u16::from_be_bytes([tcp[2], tcp[3]]),
        };
        Some(Self {
            flow,
            sequence: tcp[4..12].try_into().ok()?,
            kind,
        })
    }
}

// Only the sequence range of the first ordinary write after the handshake.
// No payload copies and no extra work for unsampled or completed connections.
struct WriteTrace {
    start: u32,
    server_seq: u32,
    end: Option<u32>,
    retried: bool,
    acknowledged: bool,
    failed: bool,
}

impl WriteTrace {
    fn new(reply: Reply) -> Self {
        let [a, b, c, d, e, f, g, h] = reply.sequence;
        Self {
            start: u32::from_be_bytes([e, f, g, h]),
            server_seq: u32::from_be_bytes([a, b, c, d]).wrapping_add(1),
            end: None,
            retried: false,
            acknowledged: false,
            failed: false,
        }
    }

    fn observe_send(&mut self, flow: Flow, packet: &[u8], sent: bool) -> Option<&'static str> {
        if self.acknowledged || self.retried {
            return None;
        }
        let (6, tcp) = endpoint_segment(packet)? else {
            return None;
        };
        if !has_endpoint_payload(6, tcp)
            || tcp[..2] != flow.client_port.to_be_bytes()
            || tcp[2..4] != 443u16.to_be_bytes()
            || tcp[4..8] != self.start.to_be_bytes()
            || tcp[8..12] != self.server_seq.to_be_bytes()
            || !match (packet[0] >> 4, flow.server) {
                (4, IpAddr::V4(addr)) => packet[16..20] == addr.octets(),
                (6, IpAddr::V6(addr)) => packet[24..40] == addr.octets(),
                _ => false,
            }
        {
            return None;
        }
        if !sent {
            let kind = if self.end.is_some() {
                "write_retry"
            } else {
                "first_write"
            };
            return (!std::mem::replace(&mut self.failed, true)).then_some(kind);
        }
        if self.end.is_some() {
            self.retried = true;
            return Some("write_retry");
        }
        let header = usize::from(tcp[12] >> 4) * 4;
        self.end = Some(self.start.wrapping_add((tcp.len() - header) as u32));
        Some("first_write")
    }

    fn plausible_response(&self, reply: Reply) -> bool {
        // Until the first response the peer's stream is near its initial
        // sequence. Allow reordered segments, but not another incarnation
        // of the same four-tuple. This is diagnostic only.
        let [a, b, c, d, e, f, g, h] = reply.sequence;
        u32::from_be_bytes([a, b, c, d]).wrapping_sub(self.server_seq) < 1 << 20
            && u32::from_be_bytes([e, f, g, h]).wrapping_sub(self.start) < 1 << 20
    }

    fn observe_ack(&mut self, reply: Reply) -> bool {
        let Some(end) = self.end else {
            return false;
        };
        let [a, b, c, d, e, f, g, h] = reply.sequence;
        // Allow a cumulative ACK for adjacent segments. Ignore stale port reuse,
        // old sequence space and duplicates (also across a sequence wrap).
        if self.acknowledged
            || !matches!(reply.kind, "ack" | "data")
            || u32::from_be_bytes([a, b, c, d]) != self.server_seq
            || u32::from_be_bytes([e, f, g, h]).wrapping_sub(end) > 65535
        {
            return false;
        }
        self.acknowledged = true;
        true
    }
}

#[derive(Clone, Copy)]
struct Attempt {
    generation: u64,
    id: u64,
    network: &'static str,
    started: Instant,
    flow: Flow,
    syn_ack_number: u32,
    fast_open_len: u32,
    syn_ack: bool,
    done: bool,
}

impl Attempt {
    fn log(&self, stage: &str, kind: &str) {
        let family = if self.flow.server.is_ipv4() { 4 } else { 6 };
        emit_log(
            0,
            &format!(
                "vela-awg: awg_delivery net={} gen={} attempt={} v={} stage={stage} type={kind} ms={}",
                self.network,
                self.generation,
                self.id,
                family,
                self.started.elapsed().as_millis(),
            ),
        );
    }
}

/// Shared only by one TUN instance and its AWG sessions.  No work on the TUN
/// hot path apart from the atomic check unless a sampled reply is in flight.
#[derive(Default)]
pub struct AwgWriteWatch {
    pending: AtomicBool,
    slots: Mutex<[Option<(Attempt, Reply)>; 2]>,
}

impl std::fmt::Debug for AwgWriteWatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AwgWriteWatch").finish_non_exhaustive()
    }
}

impl AwgWriteWatch {
    fn expect(&self, request: Attempt, reply: Reply) {
        let mut slots = self.slots.lock();
        slots[usize::from(reply.kind != "syn_ack")] = Some((request, reply));
        self.pending.store(true, Ordering::Release);
    }

    fn expire(&self, id: u64) {
        if !self.pending.load(Ordering::Acquire) {
            return;
        }
        let mut slots = self.slots.lock();
        for slot in &mut *slots {
            if slot.is_some_and(|(request, _)| request.id == id) {
                *slot = None;
            }
        }
        self.pending
            .store(slots.iter().any(Option::is_some), Ordering::Release);
    }

    /// Call only after a final write result, never for a transient WouldBlock.
    pub fn written(&self, packet: &[u8], complete: bool) -> bool {
        if !self.pending.load(Ordering::Acquire) {
            return false;
        }
        let Some(reply) = Reply::parse(packet) else {
            return false;
        };
        let mut slots = self.slots.lock();
        let slot = &mut slots[usize::from(reply.kind != "syn_ack")];
        let Some((request, expected)) = *slot else {
            return false;
        };
        if reply != expected {
            return false;
        }
        *slot = None;
        self.pending
            .store(slots.iter().any(Option::is_some), Ordering::Release);
        drop(slots);
        request.log(
            if complete {
                "tun_written"
            } else {
                "tun_write_error"
            },
            reply.kind,
        );
        true
    }
}

pub(super) struct Delivery {
    pub(super) path: Option<super::path_trace::PathTrace>,
    pub(super) tx: AwgDataTrace,
    pub(super) rx: AwgDataTrace,
    pub(super) since: Option<Instant>,
    pub(super) unanswered: u32,
    generation: u64,
    network: &'static str,
    writes: Arc<AwgWriteWatch>,
    attempt: Option<Attempt>,
    write: Option<WriteTrace>,
    queued_at: Option<Instant>,
    rejected: bool,
    got_wire: bool,
}

impl Delivery {
    pub(super) fn new(sample: &AwgNetworkSample, writes: Arc<AwgWriteWatch>) -> Self {
        let network = match sample.network.split_once('_') {
            Some(("cell", _)) => "cell",
            Some(("wifi", _)) => "wifi",
            _ => "other",
        };
        Self {
            path: None,
            tx: AwgDataTrace::default(),
            rx: AwgDataTrace::default(),
            since: None,
            unanswered: 0,
            generation: sample.generation,
            network,
            writes,
            attempt: None,
            write: None,
            queued_at: None,
            rejected: false,
            got_wire: false,
        }
    }

    pub(super) fn transmitted(
        &mut self,
        packet: &[u8],
        sent: bool,
        len: usize,
        telemetry: &AwgTunnelTelemetry,
        now: Instant,
    ) {
        let stage = if sent { "socket_sent" } else { "socket_error" };
        if let Some(trace) = &mut self.path {
            trace.sent(sent);
        }
        self.tx.record("tx", Some(packet), stage);
        if sent {
            telemetry.tx_bytes.fetch_add(len as u64, Ordering::Relaxed);
            self.since.get_or_insert(now);
            self.unanswered = self.unanswered.saturating_add(1);
        }
        if let Some(request) = &self.attempt {
            if !request.done
                && now.duration_since(request.started) < Self::limit(&self.write)
                && let Some(write) = &mut self.write
                && let Some(kind) = write.observe_send(request.flow, packet, sent)
            {
                request.log(stage, kind);
            }
            return;
        }
        let Some((server, ports)) = UnansweredSyns::syn_flow(packet) else {
            return;
        };
        if ports[2..] != 443u16.to_be_bytes() {
            return;
        }
        // syn_flow already validated the TCP header and flags. Match the SYN's
        // sequence space, not just a local port reused after a handover.
        let Some((6, tcp)) = endpoint_segment(packet) else {
            return;
        };
        let isn = u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]);
        let header = usize::from(tcp[12] >> 4) * 4;
        static NEXT_ATTEMPT: AtomicU64 = AtomicU64::new(1);
        let request = Attempt {
            generation: self.generation,
            network: self.network,
            id: NEXT_ATTEMPT.fetch_add(1, Ordering::Relaxed),
            started: now,
            flow: Flow {
                server,
                client_port: u16::from_be_bytes([ports[0], ports[1]]),
            },
            syn_ack_number: isn.wrapping_add(1),
            fast_open_len: (tcp.len() - header) as u32,
            syn_ack: false,
            done: !sent,
        };
        self.rejected = false;
        self.got_wire = false;
        request.log(stage, "syn");
        self.attempt = Some(request);
    }

    pub(super) fn authenticated_reply(&mut self) {
        self.unanswered = 0;
        self.since = None;
        if !self.got_wire
            && let Some(request) = self.attempt
            && !request.done
        {
            request.log("wire_authenticated", "any");
            self.got_wire = true;
        }
    }

    pub(super) fn rejected(&mut self) {
        if let Some(trace) = &mut self.path {
            trace.rejected();
        }
        self.rx.record("rx", None, "wire_rejected");
        if !self.rejected
            && let Some(request) = self.attempt
            && !request.done
        {
            request.log("wire_rejected", "any");
            self.rejected = true;
        }
    }

    pub(super) fn reply(&mut self, packet: &[u8], queued: bool, now: Instant) {
        let stage = if queued {
            "tun_queued"
        } else {
            "tun_queue_error"
        };
        if let Some(trace) = &mut self.path {
            trace.inner(packet);
            trace.queued(queued);
        }
        self.rx.record("rx", Some(packet), stage);
        let Some(request) = &mut self.attempt else {
            return;
        };
        if request.done || now.duration_since(request.started) >= Self::limit(&self.write) {
            return;
        }
        let Some(reply) = Reply::parse(packet) else {
            return;
        };
        if reply.flow != request.flow || (request.syn_ack && reply.kind == "syn_ack") {
            return;
        }
        if let Some(write) = &mut self.write {
            if !write.plausible_response(reply) {
                return;
            }
            if write.observe_ack(reply) {
                request.log("wire_ack", "first_write");
            }
        }
        if reply.kind == "ack" {
            return;
        }
        if !request.syn_ack {
            let [_, _, _, _, a, b, c, d] = reply.sequence;
            let ack = u32::from_be_bytes([a, b, c, d]);
            // A peer may decline Fast Open and acknowledge just the SYN.
            if reply.kind == "data"
                || (ack != request.syn_ack_number
                    && ack != request.syn_ack_number.wrapping_add(request.fast_open_len))
            {
                return;
            }
        }
        request.syn_ack = reply.kind == "syn_ack";
        request.done = !request.syn_ack;
        if request.syn_ack && queued {
            self.write = Some(WriteTrace::new(reply));
        }
        request.log(stage, reply.kind);
        if queued {
            self.queued_at = Some(now);
            self.writes.expect(*request, reply);
        }
    }

    fn limit(write: &Option<WriteTrace>) -> Duration {
        if write.as_ref().is_some_and(|w| w.end.is_some()) {
            RESPONSE_LIMIT
        } else {
            INTERVAL
        }
    }

    pub(super) fn tick(&mut self, now: Instant) {
        if self.path.as_mut().is_some_and(|trace| trace.tick(now)) {
            self.path = None;
        }
        if let Some(request) = self.attempt
            && now.duration_since(request.started) >= INTERVAL
        {
            // A timer may run between queueing a late response and the
            // independent TUN writer. Keep its slot for one bounded grace.
            if self
                .queued_at
                .is_some_and(|at| now.duration_since(at) < Duration::from_secs(1))
            {
                return;
            }
            if !request.done && now.duration_since(request.started) < Self::limit(&self.write) {
                // Expire the original SYN-ACK write slot at the usual deadline.
                self.writes.expire(request.id);
                return;
            }
            if !request.done {
                request.log(
                    "sample_end",
                    match &self.write {
                        Some(write) if write.acknowledged => "await_data",
                        Some(write) if write.end.is_some() => "await_ack",
                        Some(_) => "await_write",
                        None => "await_syn_ack",
                    },
                );
            }
            self.writes.expire(request.id);
            self.attempt = None;
            self.write = None;
            self.queued_at = None;
        }
    }
}

impl Drop for Delivery {
    fn drop(&mut self) {
        if let Some(request) = self.attempt {
            self.writes.expire(request.id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{https_retry_pair, ranking_reply};
    use super::*;

    fn first_data(v6: bool, header: usize, syn: &[u8]) -> Vec<u8> {
        let mut data = ranking_reply(v6, 6, 16);
        data[..header].copy_from_slice(&syn[..header]);
        let len = if v6 { 36u16 } else { 56u16 };
        let pos = if v6 { 4 } else { 2 };
        data[pos..pos + 2].copy_from_slice(&len.to_be_bytes());
        data[header..header + 4].copy_from_slice(&syn[header..header + 4]);
        data[header + 7] = syn[header + 7] + 1;
        data[header + 11] = 1;
        data
    }

    #[test]
    fn late_reply_after_write_still_reaches_tun_trace_but_plain_ack_does_not() {
        for (v6, h) in [(false, 20), (true, 40)] {
            let telemetry = AwgTunnelTelemetry::default();
            let sample = telemetry.reset_sample("cell_test");
            let mut d = Delivery::new(&sample, Arc::clone(&telemetry.writes));
            let now = Instant::now();
            let (syn, mut server) = https_retry_pair(v6, 5);
            d.transmitted(&syn, true, 72, &telemetry, now);
            d.reply(&server, true, now);
            assert!(telemetry.writes.written(&server, true));
            let mut data = first_data(v6, h, &syn);
            data[h - 1] ^= 1;
            d.transmitted(&data, true, 88, &telemetry, now);
            assert_eq!(d.write.as_ref().unwrap().end, None);
            data[h - 1] ^= 1;
            d.transmitted(&data, false, 88, &telemetry, now);
            assert_eq!(d.write.as_ref().unwrap().end, None);
            d.transmitted(&data, true, 88, &telemetry, now);
            assert_eq!(d.write.as_ref().unwrap().end, Some(22));
            server[h + 13] = 0x10;
            server[h + 7] = 1;
            server[h + 11] = 21;
            d.reply(&server, true, now);
            assert!(!d.write.as_ref().unwrap().acknowledged);
            d.transmitted(&data, true, 88, &telemetry, now);
            assert!(d.write.as_ref().unwrap().retried);
            server[h + 11] = 22;
            d.reply(&server, true, now);
            assert!(d.write.as_ref().unwrap().acknowledged);
            assert!(!telemetry.writes.written(&server, true));
            let later = now + Duration::from_secs(7);
            d.tick(later);
            let mut response = ranking_reply(v6, 6, 1);
            let addr = if v6 { 23 } else { 15 };
            response[addr] = server[addr];
            response[h..h + 12].copy_from_slice(&server[h..h + 12]);
            let mut stale = response.clone();
            stale[h + 7] = 0;
            stale[h + 11] = 0;
            d.reply(&stale, true, later);
            assert!(!telemetry.writes.written(&stale, true));
            response[h + 7] = 17; // response segments can arrive out of order
            d.reply(&response, true, later);
            d.tick(later);
            assert!(telemetry.writes.written(&response, true));
            d.tick(later + Duration::from_secs(1));
            assert!(d.attempt.is_none() && d.write.is_none());
        }
    }

    #[test]
    fn stalled_write_expires_and_late_ack_cannot_mark_new_attempt() {
        let now = Instant::now();
        let telemetry = AwgTunnelTelemetry::default();
        let sample = telemetry.reset_sample("cell_test");
        let mut d = Delivery::new(&sample, Arc::clone(&telemetry.writes));
        let (syn, mut reply) = https_retry_pair(false, 5);
        d.transmitted(&syn, true, 72, &telemetry, now);
        d.reply(&reply, true, now);
        d.transmitted(&first_data(false, 20, &syn), true, 88, &telemetry, now);
        let at = now + RESPONSE_LIMIT;
        d.tick(at);
        assert!(d.attempt.is_none() && d.write.is_none());
        assert!(!telemetry.writes.written(&reply, true));
        d.transmitted(&syn, true, 72, &telemetry, at);
        reply[33] = 0x10;
        reply[27] = 1;
        reply[31] = 22;
        d.reply(&reply, true, at);
        assert!(d.write.is_none() && !d.attempt.unwrap().syn_ack);
    }
}
