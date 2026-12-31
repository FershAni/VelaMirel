//! Retransmitted TCP/443 SYNs can distinguish a partial stall from a silent
//! transport immediately after a network handover.
use super::{emit_log, endpoint_segment, has_endpoint_payload};
use std::net::IpAddr;
use std::time::{Duration, Instant};

const GAP: Duration = Duration::from_secs(8);
const FRESH: Duration = Duration::from_secs(4);
const GRACE: Duration = Duration::from_secs(2);
const MAX_AGE: Duration = Duration::from_secs(40);

#[derive(Clone, Copy, PartialEq, Eq)]
struct Key {
    local: IpAddr,
    remote: IpAddr,
    port: u16,
}

impl Key {
    // Called after endpoint_segment, before inbound DNAT. Remote port is always 443.
    fn parse(packet: &[u8], port: [u8; 2], inbound: bool) -> Self {
        let (src, dst) = if packet[0] >> 4 == 4 {
            let ip =
                |i: usize| IpAddr::from([packet[i], packet[i + 1], packet[i + 2], packet[i + 3]]);
            (ip(12), ip(16))
        } else {
            let ip = |i: usize| {
                let mut addr = [0; 16];
                addr.copy_from_slice(&packet[i..i + 16]);
                IpAddr::from(addr)
            };
            (ip(8), ip(24))
        };
        let (local, remote) = if inbound { (dst, src) } else { (src, dst) };
        Self {
            local,
            remote,
            port: u16::from_be_bytes(port),
        }
    }
}

#[derive(Clone, Copy)]
struct Pending {
    key: Key,
    ack: u32,
    fast_open_len: u32,
    first: Instant,
    last: Instant,
    first_retry: Option<Instant>,
    previous: Option<Instant>,
    closed: bool,
    sent: u16,
}

// A successful server check is not proof of progress on application sockets.
// Track sequence ranges only, and only on the first eligible mobile connection.
// The first write may be split over several TCP segments. Later growth or an
// unmatched upload disqualifies this session from accelerated recovery.
struct Opening {
    key: Key,
    seq: u32,
    first: Option<Instant>,
    end: usize,
    retried: Option<Instant>,
    last_retry: Option<Instant>,
}

struct MobileStart {
    started: Instant,
    openings: Vec<Opening>,
    saw_syn_ack: bool,
    track_openings: bool,
    demand: Option<super::UnansweredSyns>,
}

impl MobileStart {
    fn accepted(&mut self, item: Pending) {
        self.saw_syn_ack = true;
        if self.track_openings && self.openings.len() < 8 && item.fast_open_len == 0 {
            self.openings.push(Opening {
                key: item.key,
                seq: item.ack,
                first: None,
                end: 0,
                retried: None,
                last_retry: None,
            });
        }
    }

    // If every SYN was accepted, no pending SYN can trigger silent_retries.
    // Require two fresh retransmissions per initial write on three independent
    // servers. An ACK, a new upload or loss of flow identity disarms this path.
    fn blocked_openings(&self, now: Instant, since: Instant) -> Option<(u16, Instant)> {
        const WAIT: Duration = Duration::from_millis(4_500);
        if !self.track_openings
            || since < self.started
            || now.duration_since(self.started) > Duration::from_secs(30)
            || now.duration_since(since) < WAIT
        {
            return None;
        }
        let mut servers = [None; 3];
        let mut count = 0;
        let mut first = now;
        for flow in &self.openings {
            let (Some(sent), Some(retry), Some(last)) = (flow.first, flow.retried, flow.last_retry)
            else {
                continue;
            };
            let server = Some(flow.key.remote.to_canonical());
            if sent < since
                || now.duration_since(sent) < WAIT
                || now.duration_since(retry) < GRACE
                || last.duration_since(retry) < Duration::from_millis(500)
                || now.duration_since(last) > FRESH
                || servers.contains(&server)
            {
                continue;
            }
            first = first.min(sent);
            servers[count] = server;
            count += 1;
            if count == servers.len() {
                // Three initial writes, each sent at least three times.
                return Some((9, first));
            }
        }
        None
    }

    fn initial_write(&mut self, packet: &[u8], tcp: &[u8], now: Instant) -> bool {
        if tcp[2..4] != 443u16.to_be_bytes()
            || tcp[13] & 0x17 != 0x10
            || now.duration_since(self.started) > Duration::from_secs(30)
        {
            return false;
        }
        let key = Key::parse(packet, [tcp[0], tcp[1]], false);
        let Some(open) = self.openings.iter_mut().find(|f| f.key == key) else {
            return false;
        };
        let seq = u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]);
        let offset = seq.wrapping_sub(open.seq) as usize;
        let size = tcp.len() - usize::from(tcp[12] >> 4) * 4;
        if offset > open.end || offset + size > 4096 {
            return false;
        }
        let elapsed = now.duration_since(*open.first.get_or_insert(now));
        if offset + size > open.end {
            if elapsed >= Duration::from_millis(250) {
                return false;
            }
            open.end = offset + size;
        } else if offset == 0 && elapsed >= Duration::from_millis(250) {
            open.retried.get_or_insert(now);
            open.last_retry = Some(now);
        }
        true
    }
}

#[derive(Default)]
pub(super) struct HttpsRetries {
    mobile: Option<MobileStart>,
    pending: [Option<Pending>; 16],
    last_retry: Option<Instant>,
    last_live: Option<Instant>,
    armed: Option<Instant>,
    last_log: Option<Instant>,
    udp_burst: Option<(Instant, Instant)>,
    last_udp_stream: Option<Instant>,
}

impl HttpsRetries {
    pub(super) fn enable_mobile_start(&mut self, started: Instant) {
        self.mobile = Some(MobileStart {
            started,
            openings: Vec::new(),
            saw_syn_ack: false,
            track_openings: true,
            demand: None,
        });
    }

    pub(super) fn disable_mobile_start(&mut self) {
        self.mobile = None;
    }

    fn live(&mut self, now: Instant) {
        self.last_live = Some(now);
        self.armed = None;
    }

    pub(super) fn sent(&mut self, packet: &[u8], now: Instant) {
        if let Some(mobile) = &mut self.mobile {
            if now.duration_since(mobile.started) > Duration::from_secs(30) {
                self.disable_mobile_start();
            } else if mobile.saw_syn_ack {
                super::UnansweredSyns::record(&mut mobile.demand, packet, now);
            }
        }
        let Some((protocol, segment)) = endpoint_segment(packet) else {
            return;
        };
        if protocol != 6 {
            // A one-way upload has no ACKs. Ignore isolated probes and DNS,
            // but don't let the two-group shortcut interrupt a steady stream.
            if protocol == 17 && has_endpoint_payload(protocol, segment) {
                let (first, last) = self.udp_burst.get_or_insert((now, now));
                if now.duration_since(*last) > Duration::from_millis(500) {
                    *first = now;
                }
                *last = now;
                if now.duration_since(*first) >= Duration::from_secs(1) {
                    self.last_udp_stream = Some(now);
                }
            }
            return;
        }
        let tcp = segment;
        if tcp.len() < 20 {
            return;
        }
        if tcp[2..4] == 443u16.to_be_bytes() && tcp[13] & 0x05 != 0 {
            // A closed connection cannot support a later recovery decision.
            let key = Key::parse(packet, [tcp[0], tcp[1]], false);
            if let Some(mobile) = &mut self.mobile {
                mobile.openings.retain(|f| f.key != key);
            }
            for attempt in self.pending.iter_mut().flatten().filter(|p| p.key == key) {
                attempt.closed = true;
            }
        }
        // Protect ongoing uploads, even if replies are mostly plain ACKs.
        if has_endpoint_payload(6, tcp) {
            if let Some(mobile) = &mut self.mobile
                && mobile.track_openings
                && !mobile.initial_write(packet, tcp, now)
            {
                // Losing the identity of the first write must not erase
                // evidence about unrelated connection attempts. Outgoing
                // traffic still postpones the control-only check via live().
                mobile.track_openings = false;
                mobile.openings.clear();
            }
            self.live(now);
            return;
        }
        let header = usize::from(tcp[12] >> 4) * 4;
        if tcp[2..4] != 443u16.to_be_bytes()
            || tcp[13] & 0x3f != 2
            || !(20..=tcp.len()).contains(&header)
        {
            return;
        }
        let key = Key::parse(packet, [tcp[0], tcp[1]], false);
        if let Some(mobile) = &mut self.mobile {
            mobile.openings.retain(|f| f.key != key);
        }
        let ack = u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]).wrapping_add(1);
        let fast_open_len = (tcp.len() - header) as u32;
        if self.last_retry.is_some_and(|t| now.duration_since(t) > GAP) {
            self.pending.fill(None);
            self.last_retry = None;
            self.armed = None;
        }
        let mut oldest = 0;
        for i in 0..self.pending.len() {
            let Some(mut item) = self.pending[i] else {
                oldest = i;
                continue;
            };
            if item.key == key {
                if item.ack != ack
                    || now.duration_since(item.first) > MAX_AGE
                    || now.duration_since(item.last) > GAP
                {
                    // A reused local port starts a new connection, not a retransmission.
                    oldest = i;
                    self.armed = None;
                    break;
                }
                if now.duration_since(item.last) < Duration::from_millis(250) {
                    return;
                }
                item.sent = item.sent.saturating_add(1);
                item.previous = Some(item.last);
                item.last = now;
                item.first_retry.get_or_insert(now);
                self.pending[i] = Some(item);
                if self
                    .last_retry
                    .is_some_and(|t| now.duration_since(t) > FRESH)
                {
                    self.armed = None;
                }
                self.last_retry = Some(now);
                if self.evidence(now).is_ok() {
                    self.armed.get_or_insert(now);
                }
                return;
            }
            if self.pending[oldest].is_some_and(|old| item.last < old.last) {
                oldest = i;
            }
        }
        self.pending[oldest] = Some(Pending {
            key,
            ack,
            fast_open_len,
            first: now,
            last: now,
            first_retry: None,
            previous: None,
            closed: false,
            sent: 1,
        });
    }

    // Keep this separate from the long TCP watch, which deliberately
    // survives DNS replies. Match Delivery::since on every authenticated RX.
    pub(super) fn authenticated(&mut self) {
        if let Some(mobile) = &mut self.mobile {
            mobile.demand = None;
        }
    }

    pub(super) fn reply(&mut self, packet: &[u8], now: Instant) {
        self.authenticated();
        let Some((proto, segment)) = endpoint_segment(packet) else {
            return;
        };
        // A plain ACK may be the only feedback during a healthy upload.
        if self.mobile.is_some() && (proto != 6 || segment.len() < 20 || segment[13] & 0x17 != 0x12)
        {
            self.disable_mobile_start();
        }
        if has_endpoint_payload(proto, segment) {
            self.live(now);
            return;
        }
        if proto != 6
            || segment.len() < 20
            || segment[..2] != 443u16.to_be_bytes()
            || !matches!(segment[13] & 0x17, 0x12 | 0x14)
            || !(20..=segment.len()).contains(&(usize::from(segment[12] >> 4) * 4))
        {
            return;
        }
        let key = Key::parse(packet, [segment[2], segment[3]], true);
        let ack = u32::from_be_bytes([segment[8], segment[9], segment[10], segment[11]]);
        for slot in &mut self.pending {
            if let Some(item) = slot
                && item.key == key
                && (ack == item.ack || ack == item.ack.wrapping_add(item.fast_open_len))
            {
                let accepted = *item;
                *slot = None;
                self.armed = None;
                // Give a newly accepted connection time to exchange data.
                if segment[13] & 2 != 0 {
                    if let Some(mobile) = &mut self.mobile
                        && !accepted.closed
                    {
                        mobile.accepted(accepted);
                    }
                    self.last_live = Some(now);
                }
                return;
            }
        }
    }

    /// Only after a real handover and a working transport. An authenticated
    /// reply (even DNS or a keepalive) resets the caller's silence interval.
    pub(super) fn handover_stall(
        &self,
        now: Instant,
        changed_at: Option<Instant>,
        silent_since: Option<Instant>,
    ) -> Option<(u16, Instant)> {
        let since = silent_since?;
        if self.last_live.is_some_and(|t| t >= since) {
            return None;
        }
        self.silent_retries(now, changed_at?, since, false)
    }

    /// Require three separate stalled connections, including an acknowledged
    /// SYN followed by a retransmitted first write. The other two must have
    /// either silent SYNs or repeated first writes to independent servers.
    /// Only actual sends count. Every authenticated reply restarts silence.
    pub(super) fn mobile_stall(
        &self,
        now: Instant,
        silent_since: Option<Instant>,
    ) -> Option<(u16, Instant)> {
        let mobile = self.mobile.as_ref()?;
        let since = silent_since?;
        if self.last_udp_stream.is_some_and(|t| t >= mobile.started)
            || !mobile.openings.iter().any(|f| {
                f.first.is_some_and(|first| first >= since)
                    && f.retried.is_some_and(|t| now.duration_since(t) >= GRACE)
                    && f.last_retry.is_some_and(|t| now.duration_since(t) <= FRESH)
            })
        {
            return None;
        }
        self.silent_retries(now, mobile.started, since, true)
            .or_else(|| mobile.blocked_openings(now, since))
    }

    /// On LTE the last reply can be a duplicate SYN-ACK or DNS control
    /// packet *after* the first TLS write. Never borrow that earlier write
    /// as evidence. Instead require three independently retried connections
    /// entirely within the current silence interval, plus sustained demand.
    pub(super) fn control_stall(
        &self,
        now: Instant,
        silent_since: Option<Instant>,
        unanswered: u32,
    ) -> Option<(u16, Instant)> {
        let mobile = self.mobile.as_ref()?;
        let since = silent_since?;
        if !mobile.saw_syn_ack
            || unanswered < 8
            || since < mobile.started
            || now.duration_since(mobile.started) > Duration::from_secs(30)
            || now.duration_since(since) < Duration::from_millis(4500)
            || self.last_udp_stream.is_some_and(|t| t >= mobile.started)
            || self
                .last_live
                .is_some_and(|t| now.duration_since(t) < GRACE)
        {
            return None;
        }
        let mut first = now;
        let mut last = since;
        let mut remote = None;
        let mut diverse = false;
        let mut flows = 0;
        for attempt in self.pending.iter().flatten() {
            if attempt.closed || now.duration_since(attempt.last) > FRESH {
                continue;
            }
            let Some(previous) = attempt.previous.filter(|p| *p >= since) else {
                continue;
            };
            // Count only a pair from this silence interval, including when
            // the original SYN and the first retry predated a late reply.
            let start = if attempt.first >= since {
                attempt.first
            } else {
                previous
            };
            if now.duration_since(start) < GRACE {
                continue;
            }
            first = first.min(start);
            last = last.max(attempt.last);
            let ip = attempt.key.remote.to_canonical();
            diverse |= *remote.get_or_insert(ip) != ip;
            flows += 1;
        }
        if flows >= 3 && diverse && last.duration_since(first) >= GRACE {
            return Some((flows * 2, first));
        }
        // Short-lived clients cancel their connects before a 4.5 s sample.
        // Require stronger sustained demand since the last authenticated
        // reply instead of three simultaneously pending HTTPS connections.
        let w = mobile.demand.as_ref()?;
        (unanswered >= 12
            && w.count >= 8
            && w.flow_count == w.flows.len()
            && w.multiple_ips
            && w.first >= since
            && w.last.duration_since(w.first) >= Duration::from_secs(3)
            && now.duration_since(w.first) >= Duration::from_millis(4500)
            && now.duration_since(w.last) <= GRACE)
            .then_some((w.count, w.first))
    }

    fn silent_retries(
        &self,
        now: Instant,
        changed: Instant,
        since: Instant,
        mobile: bool,
    ) -> Option<(u16, Instant)> {
        const MIN_SILENCE: Duration = Duration::from_millis(4_500);
        if since < changed
            || now.duration_since(changed) > Duration::from_secs(30)
            || now.duration_since(since) < MIN_SILENCE
            || now.duration_since(self.last_retry?) > FRESH
        {
            return None;
        }

        let mut first = now;
        let mut count = 0u16;
        let mut flows = 0;
        let mut remote = None;
        let mut diverse = false;
        for item in self.pending.iter().flatten() {
            // Neither old queued packets nor a late group of new attempts
            // may borrow time from an earlier DNS request or connection.
            // Parallel SYNs can precede the sole SYN-ACK. In that case
            // measure only from a new retry and require another one.
            if mobile && item.closed {
                continue;
            }
            let attempt = if mobile && item.first < since {
                let Some(retry) = item.first_retry.filter(|t| *t >= since && *t < item.last) else {
                    continue;
                };
                retry
            } else {
                item.first
            };
            if attempt < since
                || now.duration_since(attempt) < MIN_SILENCE
                || now.duration_since(item.last) > FRESH
                || item
                    .first_retry
                    .is_none_or(|t| now.duration_since(t) < GRACE)
            {
                continue;
            }
            first = first.min(attempt);
            count = count.saturating_add(item.sent - u16::from(attempt != item.first));
            flows += 1;
            let ip = item.key.remote.to_canonical();
            diverse |= *remote.get_or_insert(ip) != ip;
        }
        let minimum_flows = if mobile { 2 } else { 3 };
        (flows >= minimum_flows && diverse).then_some((count, first))
    }

    /// The initial burst can exhaust Android's connect deadline before
    /// the general watch arms. Count only live, repeatedly sent SYNs from
    /// the current unanswered window. DNS and keepalives are not progress.
    pub(super) fn first_reserve_retries(
        &self,
        now: Instant,
        window: Option<&super::UnansweredSyns>,
    ) -> Option<(u16, Instant)> {
        const WAIT: Duration = Duration::from_secs(6);
        let since = window?.first;
        if now.duration_since(since) < WAIT
            || self.last_udp_stream.is_some_and(|t| now.duration_since(t) < GAP)
        {
            return None;
        }
        let mut servers = [None; 3];
        let mut distinct = 0;
        let mut flows = 0;
        let mut count = 0u16;
        let mut first = now;
        for item in self.pending.iter().flatten() {
            if item.closed
                || item.sent < 3
                || item.first < since
                || self.last_live.is_some_and(|t| t >= item.first)
                || now.duration_since(item.first) < WAIT
                || item.last.duration_since(item.first) < Duration::from_millis(2_500)
                || !(Duration::from_secs(1)..=FRESH).contains(&now.duration_since(item.last))
            {
                continue;
            }
            let server = Some(item.key.remote.to_canonical());
            if distinct < servers.len() && !servers.contains(&server) {
                servers[distinct] = server;
                distinct += 1;
            }
            first = first.min(item.first);
            count = count.saturating_add(item.sent);
            flows += 1;
        }
        (flows >= 4 && distinct == servers.len()).then_some((count, first))
    }

    /// Two independent groups of failed connections. Unrelated transport
    /// replies may arrive between them, but real traffic invalidates both.
    pub(super) fn repeated_groups(&self, now: Instant) -> Option<(u16, Instant)> {
        if now.duration_since(self.last_retry?) > FRESH
            || self
                .last_udp_stream
                .is_some_and(|t| now.duration_since(t) < GAP)
            || self.last_live.is_some_and(|t| now.duration_since(t) < GAP)
        {
            return None;
        }
        let retries = self.pending.iter().flatten().filter(|item| {
            item.first_retry
                .is_some_and(|t| now.duration_since(t) >= GRACE)
                && self.last_live.is_none_or(|t| item.first > t)
                && now.duration_since(item.last) <= GAP
                && now.duration_since(item.first) <= GAP + FRESH
        });
        let newest = retries
            .clone()
            .filter(|item| now.duration_since(item.last) <= FRESH)
            .map(|item| item.first)
            .max()?;
        let mut first = newest;
        let mut count = 0u16;
        let mut flows = [0u8; 2];
        let mut remote = [None; 2];
        let mut diverse = [false; 2];
        for item in retries {
            let group = if newest.duration_since(item.first) >= FRESH {
                0
            } else if newest.duration_since(item.first) <= Duration::from_secs(1)
                && now.duration_since(item.last) <= FRESH
            {
                1
            } else {
                continue;
            };
            flows[group] += 1;
            diverse[group] |= *remote[group].get_or_insert(item.key.remote) != item.key.remote;
            first = first.min(item.first);
            count = count.saturating_add(item.sent);
        }
        (flows[0] >= 3 && flows[1] >= 3 && diverse[0] && diverse[1]).then_some((count, first))
    }

    fn evidence(&self, now: Instant) -> Result<(u16, Instant), &'static str> {
        let mut first = now;
        let mut count = 0u16;
        let mut flows = 0;
        let mut remote = None;
        let mut diverse = false;
        for item in self.pending.iter().flatten() {
            if item.sent < 2
                || now.duration_since(item.first) > MAX_AGE
                || self.last_live.is_some_and(|t| item.last <= t)
            {
                continue;
            }
            // Older waves establish duration only. A single struggling connection
            // cannot borrow expired or pre-success flows to reach the quorum.
            first = first.min(item.first);
            if now.duration_since(item.last) > GAP {
                continue;
            }
            count = count.saturating_add(item.sent);
            flows += 1;
            diverse |= *remote.get_or_insert(item.key.remote) != item.key.remote;
        }
        if flows < 3 || count < 6 {
            return Err("few_retries");
        }
        if !diverse {
            return Err("single_destination");
        }
        if now.duration_since(first) < Duration::from_secs(10) {
            return Err("short_window");
        }
        if self.last_live.is_some_and(|t| now.duration_since(t) < GAP) {
            return Err("recent_traffic");
        }
        Ok((count, first))
    }

    pub(super) fn stalled(&mut self, now: Instant) -> Option<(u16, Instant)> {
        let last = self.last_retry?;
        if now.duration_since(last) > FRESH {
            return None;
        }
        if self.armed.is_some_and(|at| now.duration_since(at) >= GRACE) {
            return self.evidence(now).ok();
        }
        if self
            .last_log
            .is_none_or(|t| now.duration_since(t) >= Duration::from_secs(12))
            && self
                .pending
                .iter()
                .flatten()
                .any(|p| p.sent >= 2 && now.duration_since(p.first) >= Duration::from_secs(10))
        {
            let reason = self.evidence(now).err().unwrap_or("await_fresh_retry");
            self.hold(reason, now);
        }
        None
    }

    pub(super) fn hold(&mut self, reason: &str, now: Instant) {
        if self
            .last_log
            .is_none_or(|t| now.duration_since(t) >= Duration::from_secs(12))
        {
            self.last_log = Some(now);
            emit_log(
                0,
                &format!("vela-awg: https_watch action=hold reason={reason}"),
            );
        }
    }
}
