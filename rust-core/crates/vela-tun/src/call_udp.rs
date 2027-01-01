//! Short-lived UDP observations. Never persist addresses, payloads or individual call identifiers.
//! "out" means admitted to AWG's queue or written to the MASQUE bridge, not delivered remotely.
use crate::{ParsedL3Udp, is_telegram_dc_ip, l3_nat};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::{Duration, Instant};
use vela_dpi::sys::emit_log;

const TTL: Duration = Duration::from_secs(30);
const CAP: usize = 128;
const INTERVAL: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Telegram,
    Stun,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Flow(SocketAddr, SocketAddr);

impl Flow {
    fn from(u: &ParsedL3Udp<'_>) -> Self {
        Self(
            SocketAddr::new(u.src_ip, u.src_port),
            SocketAddr::new(u.dst_ip, u.dst_port),
        )
    }
}

#[derive(Clone, Copy)]
pub(super) struct Candidate {
    flow: Flow,
    kind: Kind,
    epoch: u64,
    channel: Option<u16>,
    signal: Signal,
}

#[derive(Clone, Copy)]
enum Signal {
    Binding,
    Allocate,
    Bound,
    Allocated,
    Error,
    Send,
    Data,
    Control,
    Other,
}

impl Signal {
    // Only the fixed STUN header. No transaction IDs, credentials or attributes in telemetry.
    fn read(data: &[u8]) -> Self {
        if !stun(data) {
            return Self::Other;
        }
        match u16::from_be_bytes([data[0], data[1]]) {
            0x0001 => Self::Binding,
            0x0003 => Self::Allocate,
            0x0101 => Self::Bound,
            0x0103 => Self::Allocated,
            0x0016 => Self::Send,
            0x0017 => Self::Data,
            ty if ty & 0x0110 == 0x0110 => Self::Error,
            _ => Self::Control,
        }
    }
}

#[derive(Default)]
struct Family {
    out: u64,
    back: u64,
    binding: u64,
    bound: u64,
    allocate: u64,
    allocated: u64,
    errors: u64,
    send: u64,
    data: u64,
    control: u64,
    other_out: u64,
    other_back: u64,
}

impl Family {
    fn record(&mut self, signal: Signal, incoming: bool) -> bool {
        if incoming {
            self.back += 1;
        } else {
            self.out += 1;
        }
        let count = match (signal, incoming) {
            (Signal::Binding, false) => &mut self.binding,
            (Signal::Bound, true) => &mut self.bound,
            (Signal::Allocate, false) => &mut self.allocate,
            (Signal::Allocated, true) => &mut self.allocated,
            (Signal::Error, true) => &mut self.errors,
            (Signal::Send, false) => &mut self.send,
            (Signal::Data, true) => &mut self.data,
            (Signal::Other, false) => &mut self.other_out,
            (Signal::Other, true) => &mut self.other_back,
            _ => &mut self.control,
        };
        *count += 1;
        *count == 1 || (incoming && self.back == 1) || (!incoming && self.out == 1)
    }

    fn detail(&self, prefix: &str) -> String {
        if self.out == 0 && self.back == 0 {
            return String::new();
        }
        format!(
            " {prefix}_out={} {prefix}_back={} {prefix}_bind={} {prefix}_bound={} {prefix}_alloc={} {prefix}_allocated={} {prefix}_errors={} {prefix}_send={} {prefix}_data={} {prefix}_control={} {prefix}_other_out={} {prefix}_other_back={}",
            self.out,
            self.back,
            self.binding,
            self.bound,
            self.allocate,
            self.allocated,
            self.errors,
            self.send,
            self.data,
            self.control,
            self.other_out,
            self.other_back
        )
    }
}

#[derive(Default)]
struct Counts {
    out: u64,
    back: u64,
    rejected: u64,
    last: Option<Instant>,
    family: [Family; 2],
}

impl Counts {
    fn summary(&self, path: &str, label: &str) -> String {
        format!(
            "call_udp path={path} kind={label} out={} back={} rejected={} call_quality=not_tested{}{}",
            self.out,
            self.back,
            self.rejected,
            self.family[0].detail("v4"),
            self.family[1].detail("v6")
        )
    }
}

struct Active {
    kind: Kind,
    channels: Vec<(u16, Instant)>,
}

#[derive(Default)]
pub(super) struct Calls {
    // Only successful outbound admission opens an observation window.
    flows: HashMap<Flow, (Active, Instant)>,
    epoch: u64,
    counts: [Counts; 2],
    swept: Option<Instant>,
}

fn stun(data: &[u8]) -> bool {
    l3_nat::is_stun_voip_packet(data)
        && 20 + usize::from(u16::from_be_bytes([data[2], data[3]])) == data.len()
}

// A TURN ChannelData header can resemble a QUIC short header. Only accept
// the channel number explicitly requested by ChannelBind on this tuple.
fn channel_bind(data: &[u8]) -> Option<u16> {
    if !data.starts_with(&[0, 9]) {
        return None;
    }
    let mut attrs = data.get(20..)?;
    while attrs.len() >= 4 {
        let n = usize::from(u16::from_be_bytes([attrs[2], attrs[3]]));
        let value = attrs.get(4..4 + n)?;
        if attrs.starts_with(&[0, 12]) && n == 4 && (0x40..=0x7f).contains(&value[0]) {
            return Some(u16::from_be_bytes([value[0], value[1]]));
        }
        attrs = attrs.get(4 + n.next_multiple_of(4)..)?;
    }
    None
}

fn media(data: &[u8], channel: Option<u16>) -> bool {
    match data.first() {
        // DTLS record, TURN ChannelData, RTP/RTCP. Never admit a QUIC long header.
        Some(20..=25) if data.len() >= 13 => {
            data[1] == 0xfe
                && matches!(data[2], 0xff | 0xfd | 0xfc)
                && 13 + usize::from(u16::from_be_bytes([data[11], data[12]])) <= data.len()
        }
        Some(0x40..=0x7f) if data.len() > 4 => {
            let size = 4 + usize::from(u16::from_be_bytes([data[2], data[3]]));
            size > 4
                && channel == Some(u16::from_be_bytes([data[0], data[1]]))
                && (data.len() == size || data.len() == size.next_multiple_of(4))
        }
        Some(0x80..=0xbf) if data.len() >= 8 && (192..=223).contains(&data[1]) => {
            (usize::from(u16::from_be_bytes([data[2], data[3]])) + 1) * 4 <= data.len()
        }
        Some(0x80..=0xbf) => data.len() >= 12 + 4 * usize::from(data[0] & 15),
        _ => false,
    }
}

impl Calls {
    pub(super) fn reset(&mut self) {
        *self = Self {
            epoch: self.epoch.wrapping_add(1),
            ..Self::default()
        };
    }

    pub(super) fn outgoing(&self, udp: &ParsedL3Udp<'_>, now: Instant) -> Option<Candidate> {
        if udp.dst_port == 53 || udp.src_port == 0 || udp.dst_port == 0 || udp.payload.is_empty() {
            return None;
        }
        let flow = Flow::from(udp);
        let (kind, channel) = if is_telegram_dc_ip(udp.dst_ip) {
            (Kind::Telegram, None)
        } else {
            if stun(udp.payload) {
                (Kind::Stun, channel_bind(udp.payload))
            } else {
                let previous = self.active(flow, now)?;
                let channel = previous
                    .channels
                    .iter()
                    .find(|(number, seen)| {
                        now.duration_since(*seen) < TTL
                            && udp.payload.starts_with(&number.to_be_bytes())
                    })
                    .map(|(number, _)| *number);
                if !media(udp.payload, channel) {
                    return None;
                }
                (Kind::Stun, channel)
            }
        };
        Some(Candidate {
            flow,
            kind,
            epoch: self.epoch,
            channel,
            signal: Signal::read(udp.payload),
        })
    }

    fn active(&self, flow: Flow, now: Instant) -> Option<&Active> {
        self.flows
            .get(&flow)
            .filter(|(_, seen)| now.duration_since(*seen) < TTL)
            .map(|p| &p.0)
    }

    pub(super) fn sent(&mut self, path: &'static str, c: Candidate, accepted: bool, now: Instant) {
        if self.epoch != c.epoch {
            return;
        }
        if accepted {
            if self.swept.is_none_or(|t| now.duration_since(t) >= INTERVAL) {
                self.swept = Some(now);
                self.flows
                    .retain(|_, (_, seen)| now.duration_since(*seen) < TTL);
            }
            if self.flows.len() >= CAP
                && !self.flows.contains_key(&c.flow)
                && let Some(oldest) = self
                    .flows
                    .iter()
                    .min_by_key(|(_, (entry, seen))| (entry.kind == Kind::Stun, *seen))
                    .map(|(key, _)| *key)
            {
                self.flows.remove(&oldest);
            }
            let (entry, last) = self.flows.entry(c.flow).or_insert_with(|| {
                (
                    Active {
                        kind: c.kind,
                        channels: Vec::new(),
                    },
                    now,
                )
            });
            *last = now;
            if let Some(number) = c.channel {
                // A TURN allocation can multiplex channels for several peers.
                entry
                    .channels
                    .retain(|(id, seen)| *id != number && now.duration_since(*seen) < TTL);
                if entry.channels.len() >= 16 {
                    entry.channels.remove(0);
                }
                entry.channels.push((number, now));
            }
        }
        self.observe(
            path,
            c.kind,
            if accepted {
                Event::Out(c.flow.1.is_ipv6(), c.signal)
            } else {
                Event::Rejected
            },
            now,
        );
    }

    pub(super) fn received(&mut self, path: &'static str, udp: &ParsedL3Udp<'_>, now: Instant) {
        let Flow(src, dst) = Flow::from(udp);
        if !udp.payload.is_empty()
            && let Some(entry) = self.active(Flow(dst, src), now)
        {
            self.observe(
                path,
                entry.kind,
                Event::Back(udp.src_ip.is_ipv6(), Signal::read(udp.payload)),
                now,
            );
        }
    }

    fn observe(&mut self, path: &'static str, kind: Kind, event: Event, now: Instant) {
        let (i, label) = match kind {
            Kind::Telegram => (0, "telegram_dc"),
            Kind::Stun => (1, "stun_peer"),
        };
        let c = &mut self.counts[i];
        let first = match event {
            Event::Out(v6, signal) => {
                c.out += 1;
                c.family[usize::from(v6)].record(signal, false)
            }
            Event::Back(v6, signal) => {
                c.back += 1;
                c.family[usize::from(v6)].record(signal, true)
            }
            Event::Rejected => {
                c.rejected += 1;
                c.rejected == 1
            }
        };
        if first || c.last.is_none_or(|t| now.duration_since(t) >= INTERVAL) {
            c.last = Some(now);
            emit_log(0, &c.summary(path, label));
        }
    }
}

enum Event {
    Out(bool, Signal),
    Back(bool, Signal),
    Rejected,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;
    fn sample(payload: &[u8]) -> ParsedL3Udp<'_> {
        ParsedL3Udp {
            src_ip: "2001:db8::1".parse::<IpAddr>().unwrap(),
            dst_ip: "2001:db8::2".parse().unwrap(),
            src_port: 50000,
            dst_port: 443,
            payload,
        }
    }

    #[test]
    fn telegram_call_control_frames_are_distinct_from_unknown_udp() {
        let mut calls = Calls::default();
        let now = Instant::now();
        let mut msg = [
            0, 3, 0, 0, 0x21, 0x12, 0xa4, 0x42, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12,
        ];
        let peer = "2001:b28:f23c::1".parse().unwrap();
        let request = ParsedL3Udp {
            dst_ip: peer,
            ..sample(&msg)
        };
        let c = calls.outgoing(&request, now).unwrap();
        calls.sent("masque", c, true, now);
        let remote = request.src_ip;
        for ty in [0x0113u16, 0x0103, 0x0101, 0x0111, 0x0017, 0x0044] {
            msg[..2].copy_from_slice(&ty.to_be_bytes());
            let reply = ParsedL3Udp {
                src_ip: peer,
                src_port: 443,
                dst_ip: remote,
                dst_port: 50000,
                payload: &msg,
            };
            calls.received("masque", &reply, now);
        }
        let counts = &calls.counts[0];
        let v6 = &counts.family[1];
        assert_eq!(
            (
                v6.out,
                v6.back,
                v6.allocate,
                v6.allocated,
                v6.errors,
                v6.bound,
                v6.data,
                v6.control
            ),
            (1, 6, 1, 1, 2, 1, 1, 1)
        );
        assert_eq!(counts.family[0].back, 0);
        assert_eq!((v6.send, v6.other_out, v6.other_back), (0, 0, 0));
        let mut detail = Family::default();
        for ty in [0x0001u16, 0x0004, 0x0008, 0x0009] {
            msg[..2].copy_from_slice(&ty.to_be_bytes());
            detail.record(Signal::read(&msg), true);
        }
        msg[..2].copy_from_slice(&0x0016u16.to_be_bytes());
        detail.record(Signal::read(&msg), false);
        detail.record(Signal::read(b"other"), true);
        assert_eq!(
            (
                detail.control,
                detail.send,
                detail.data,
                detail.other_out,
                detail.other_back
            ),
            (4, 1, 0, 0, 1)
        );
        let text = counts.summary("masque", "telegram_dc");
        assert!(text.contains("v6_out=1 v6_back=6"));
        assert!(!text.contains("2001:"));
        assert!(!text.contains("50000"));
        calls.reset();
        assert_eq!(calls.counts[0].family[1].out, 0);
    }

    #[test]
    fn telegram_call_media_requires_accepted_stun_and_recent_exact_tuple() {
        let mut calls = Calls::default();
        let now = Instant::now();
        let stun = [
            0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12,
        ];
        let peer = calls.outgoing(&sample(&stun), now).unwrap();
        let frame = sample(&[0x80; 12]);
        calls.sent("full_tunnel", peer, false, now);
        assert!(calls.outgoing(&frame, now).is_none());
        calls.sent("full_tunnel", peer, true, now);
        assert!(calls.outgoing(&frame, now).is_some());
        assert!(calls.outgoing(&sample(&[0xc0; 16]), now).is_none());
        assert!(calls.outgoing(&sample(&[0x40; 16]), now).is_none());
        let data = sample(&[0x40, 1, 0, 2, 1, 2]);
        assert!(calls.outgoing(&data, now).is_none());
        let bind = [
            0, 9, 0, 8, 0x21, 0x12, 0xa4, 0x42, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 0, 12, 0, 4,
            0x40, 1, 0, 0,
        ];
        let binding = calls.outgoing(&sample(&bind), now).unwrap();
        calls.sent("full_tunnel", binding, true, now);
        assert!(calls.outgoing(&data, now).is_some());
        assert!(
            calls
                .outgoing(&sample(&[0x40, 1, 0, 2, 1, 2, 0, 0]), now)
                .is_some()
        );
        assert!(
            calls
                .outgoing(&sample(&[0x40, 2, 0, 2, 1, 2]), now)
                .is_none()
        );
        assert!(
            calls
                .outgoing(
                    &sample(&[22, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 9]),
                    now
                )
                .is_some()
        );
        assert!(calls.outgoing(&frame, now + TTL).is_none());
        assert!(
            calls
                .outgoing(
                    &ParsedL3Udp {
                        dst_port: 53,
                        ..frame.clone()
                    },
                    now
                )
                .is_none()
        );
        assert!(
            calls
                .outgoing(
                    &ParsedL3Udp {
                        src_port: 50001,
                        ..frame
                    },
                    now
                )
                .is_none()
        );
    }

    #[test]
    fn telegram_call_turn_channels_have_independent_lifetimes() {
        let start = Instant::now();
        let mut calls = Calls::default();
        for ch in [1, 2] {
            let time = start + Duration::from_secs(u64::from(ch));
            let bind = [
                0, 9, 0, 8, 0x21, 0x12, 0xa4, 0x42, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 0, 12,
                0, 4, 0x40, ch, 0, 0,
            ];
            let setup = calls.outgoing(&sample(&bind), time).unwrap();
            calls.sent("full_tunnel", setup, true, time);
        }
        let first = sample(&[0x40, 1, 0, 2, 1, 2]);
        let second = sample(&[0x40, 2, 0, 2, 1, 2]);
        let active = start + Duration::from_secs(3);
        assert!(calls.outgoing(&first, active).is_some());
        assert!(calls.outgoing(&second, active).is_some());
        let later = start + Duration::from_secs(1) + TTL;
        assert!(calls.outgoing(&first, later).is_none());
        assert!(calls.outgoing(&second, later).is_some());
    }

    #[test]
    fn telegram_call_bridge_counts_only_matching_reverse_udp_without_assuming_audio() {
        let now = Instant::now();
        let mut calls = Calls::default();
        let mut request = sample(b"test");
        request.dst_ip = "2001:b28:f23c::1".parse().unwrap();
        let mut reply = ParsedL3Udp {
            src_ip: request.dst_ip,
            dst_ip: request.src_ip,
            src_port: 443,
            dst_port: 50000,
            payload: b"reply",
        };
        calls.received("masque", &reply, now);
        let candidate = calls.outgoing(&request, now).unwrap();
        calls.sent("masque", candidate, true, now);
        calls.received("masque", &reply, now);
        calls.received("masque", &reply, now + TTL);
        reply.dst_port += 1;
        calls.received("masque", &reply, now);
        assert_eq!((calls.counts[0].out, calls.counts[0].back), (1, 1));
        assert_eq!(calls.counts[1].back, 0);
        for port in 1000..1300 {
            request.src_port = port;
            let c = calls.outgoing(&request, now).unwrap();
            calls.sent("masque", c, true, now);
        }
        assert_eq!(calls.flows.len(), CAP);
        let fresh = calls
            .outgoing(
                &sample(&[
                    0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12,
                ]),
                now,
            )
            .unwrap();
        calls.sent("masque", fresh, true, now);
        assert!(calls.outgoing(&sample(&[0x80; 12]), now).is_some());
        assert_eq!(calls.flows.len(), CAP);
        calls.sent("masque", candidate, true, now + TTL);
        assert!(calls.flows.len() < CAP);
    }
}
