//! Observations only for new direct QUIC relays. No domain is inferred from UDP.
use super::{
    TunSharedContext, TunWarpMode, UdpNatMap,
    quic_health::{self, QuicHealth},
};
use crate::is_telegram_dc_ip;
use crate::l3_udp::{ParsedL3Udp, build_l3_icmp_port_unreachable};
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use vela_dpi::sys::emit_log;

const REPLY_WINDOW: Duration = Duration::from_millis(2500);
const TRANSFER_BYTES: usize = 16 * 1024;

/// At most one local signal. The application still chooses its transport.
/// Only a live Autopilot cascade can use this; a user rule always takes priority.
pub(super) fn try_tcp_hint(
    ctx: &TunSharedContext,
    udp: &ParsedL3Udp<'_>,
    packet: &[u8],
    nat: &UdpNatMap,
    output: &mpsc::Sender<Vec<u8>>,
) -> bool {
    if udp.dst_port != 443
        || !quic_health::is_initial(udp.payload)
        || is_telegram_dc_ip(udp.dst_ip)
        || ctx.current_warp_mode() == TunWarpMode::FullTunnel
        || !ctx.custom_cascade_active.load(Ordering::Acquire)
        || !vela_dpi::host_strategy_cache_enabled()
        || vela_dpi::current_dpi_user_overrides().has_custom_dsl()
        || nat
            .lock()
            .contains_key(&(udp.src_ip, udp.src_port, udp.dst_ip, udp.dst_port))
    {
        return false;
    }
    let health = &ctx.tun_telemetry.direct_quic;
    let epoch = health.epoch();
    let Ok(slot) = output.try_reserve() else {
        return false;
    };
    let Some(icmp) = build_l3_icmp_port_unreachable(packet) else {
        return false;
    };
    if !health.prefer_tcp(epoch, udp.dst_ip, Instant::now()) {
        return false;
    }
    slot.send(icmp);
    ctx.tun_telemetry
        .tun_tx_packets
        .fetch_add(1, Ordering::Relaxed);
    emit_log(
        0,
        "direct_quic event=tcp_hint reason=repeated_timeout_same_peer_tcp_video_16k",
    );
    true
}

pub(super) struct VideoPeer {
    pub(super) health: Arc<QuicHealth>,
    pub(super) epoch: u64,
    pub(super) ip: IpAddr,
}

impl VideoPeer {
    pub(super) fn confirm(&self) {
        self.health.tcp_data(self.epoch, self.ip, Instant::now());
    }
}

pub(super) struct Watch {
    epoch: u64,
    ip: IpAddr,
    token: u64,
    version: [u8; 4],
    cid: [u8; 20],
    cid_len: usize,
    original_dst: [u8; 20],
    original_len: usize,
    negotiating: bool,
    answered: bool,
    bytes: usize,
    pub(super) deadline: Option<tokio::time::Instant>,
}

impl Watch {
    pub(super) fn new(
        health: &QuicHealth,
        ip: IpAddr,
        port: u16,
        token: u64,
        packet: &[u8],
    ) -> Option<Self> {
        if port != 443 || !quic_health::is_initial(packet) || is_telegram_dc_ip(ip) {
            return None;
        }
        let length_offset = 6 + usize::from(packet[5]);
        let cid_len = usize::from(packet[length_offset]);
        let mut cid = [0; 20];
        cid[..cid_len].copy_from_slice(&packet[length_offset + 1..][..cid_len]);
        let mut original_dst = [0; 20];
        let original_len = usize::from(packet[5]);
        original_dst[..original_len].copy_from_slice(&packet[6..length_offset]);
        Some(Self {
            epoch: health.epoch(),
            ip,
            token,
            version: packet[1..5].try_into().ok()?,
            cid,
            cid_len,
            original_dst,
            original_len,
            negotiating: false,
            answered: false,
            bytes: 0,
            deadline: None,
        })
    }

    pub(super) fn sent(&mut self, health: &QuicHealth) {
        health.sent(self.epoch, self.ip, self.token, Instant::now());
        self.deadline = Some(tokio::time::Instant::now() + REPLY_WINDOW);
        report(health, self.epoch, "sent");
    }

    pub(super) fn timeout(&mut self, health: &QuicHealth) {
        self.deadline = None;
        health.timeout(self.epoch, self.ip, self.token, Instant::now());
        report(health, self.epoch, "timeout");
    }

    // A client can retry with a different version and CIDs on the same socket.
    // It is still one observed flow, not a second timeout opportunity.
    pub(super) fn after_negotiation(&mut self, packet: &[u8]) {
        if self.negotiating && quic_health::is_initial(packet) {
            let n = usize::from(packet[5]);
            self.original_dst[..n].copy_from_slice(&packet[6..6 + n]);
            self.original_len = n;
            self.cid_len = usize::from(packet[6 + n]);
            self.cid[..self.cid_len].copy_from_slice(&packet[7 + n..][..self.cid_len]);
            self.version.copy_from_slice(&packet[1..5]);
            self.negotiating = false;
        }
    }

    // The UDP socket is connected. Match the first server long header to the
    // client's version and source CID. A UDP reply alone is not an HTTP/3 result.
    pub(super) fn received(&mut self, health: &QuicHealth, packet: &[u8]) -> bool {
        if packet.len() < 7 + self.cid_len {
            return false;
        }
        if packet[0] & 0x80 != 0 {
            let rest = &packet[6 + self.cid_len..];
            let source_len = usize::from(rest[0]);
            if usize::from(packet[5]) != self.cid_len
                || packet[6..6 + self.cid_len] != self.cid[..self.cid_len]
                || source_len > 20
                || rest.len() <= source_len + 1
            {
                return false;
            }
            if packet[1..5] == [0; 4] {
                // Version Negotiation has no fixed bit. Require both echoed CIDs
                // and a non-empty list that doesn't include the offered version.
                let versions = &rest[1 + source_len..];
                if self.answered
                    || source_len != self.original_len
                    || rest[1..1 + source_len] != self.original_dst[..self.original_len]
                    || !versions.len().is_multiple_of(4)
                    || versions.chunks_exact(4).any(|v| v == self.version)
                {
                    return false;
                }
                self.negotiating = true;
            } else if packet[0] & 0x40 == 0 || packet[1..5] != self.version || self.negotiating {
                return false;
            }
        } else if self.bytes == 0
            || packet[0] & 0x40 == 0
            || !packet[1..].starts_with(&self.cid[..self.cid_len])
        {
            return false;
        }
        if !self.answered {
            self.answered = true;
            self.deadline = None;
            health.reply(self.epoch, self.ip, self.token, Instant::now());
            report(health, self.epoch, "reply");
        }
        if self.negotiating {
            return false;
        }
        self.bytes += packet.len();
        if self.bytes < TRANSFER_BYTES {
            return false;
        }
        health.data(self.epoch, self.ip);
        report(health, self.epoch, "transfer");
        true
    }
}

// Bounded logs per network. Do not put destinations or connection IDs in the journal.
fn report(health: &QuicHealth, epoch: u64, event: &str) {
    let c = health.snapshot();
    if health.epoch() == epoch && (c.sent <= 4 || c.sent.is_power_of_two()) {
        emit_log(
            0,
            &format!(
                "direct_quic event={event} epoch={epoch} sent={} reply={} data16k={} timeout={} hint={}",
                c.sent, c.reply, c.data, c.timeout, c.fallback
            ),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::super::{TunRouterConfig, UdpNatEntry};
    use super::*;
    use crate::l3_udp::{build_l3_udp_packet, parse_l3_udp};

    fn initial() -> Vec<u8> {
        let mut buf = vec![0; 1200];
        buf[..6].copy_from_slice(&[0xc0, 0, 0, 0, 1, 8]);
        buf[6..14].fill(42);
        buf[14..20].copy_from_slice(&[2, 17, 18, 0, 0x44, 0x9c]);
        buf
    }

    #[test]
    fn matching_version_negotiation_stops_timer_without_claiming_data() {
        let h = QuicHealth::default();
        let mut w = Watch::new(&h, "192.0.2.5".parse().unwrap(), 443, 1, &initial()).unwrap();
        w.sent(&h);
        let mut vn = vec![0x80, 0, 0, 0, 0, 2, 17, 18, 8];
        vn.extend_from_slice(&[42; 8]);
        vn.extend_from_slice(&vela_proto::QUIC_V2_VERSION.to_be_bytes());
        vn[10] ^= 1;
        assert!(!w.received(&h, &vn));
        assert!(w.deadline.is_some());
        vn[10] ^= 1;
        assert!(!w.received(&h, &vn));
        assert!(w.deadline.is_none());
        assert_eq!((h.snapshot().reply, h.snapshot().data), (1, 0));
        let mut v2 = initial();
        v2[0] = 0xd0;
        v2[1..5].copy_from_slice(&vela_proto::QUIC_V2_VERSION.to_be_bytes());
        v2[15] = 22;
        w.after_negotiation(&v2);
        let mut answer = vec![0; 1200];
        answer[..5].copy_from_slice(&v2[..5]);
        answer[5..8].copy_from_slice(&[2, 22, 18]);
        assert!(!w.received(&h, &answer));
        assert_eq!(w.bytes, 1200);
        assert_eq!((h.snapshot().sent, h.snapshot().reply), (1, 1));
    }

    #[test]
    fn same_relay_counts_one_late_answer_and_one_transfer_then_resets() {
        let ctx = TunSharedContext::new(TunRouterConfig::default());
        let h = &ctx.tun_telemetry.direct_quic;
        let ip = "2001:db8::8".parse().unwrap();
        assert!(Watch::new(h, ip, 8443, 1, &initial()).is_none());
        assert!(Watch::new(h, "149.154.167.50".parse().unwrap(), 443, 1, &initial()).is_none());
        let mut w = Watch::new(h, ip, 443, 1, &initial()).unwrap();
        w.sent(h);
        let mut response = vec![0; 1024];
        response[..8].copy_from_slice(&[0xc0, 0, 0, 0, 1, 2, 17, 19]);
        assert!(!w.received(h, &response));
        assert!(w.deadline.is_some());
        w.timeout(h);
        response[7] = 18;
        assert!(!w.received(h, &response));
        response[..3].copy_from_slice(&[0x40, 17, 18]);
        for _ in 0..14 {
            assert!(!w.received(h, &response));
        }
        assert_eq!(h.snapshot().data, 0);
        assert!(w.received(h, &response));
        let json = ctx.snapshot_json();
        for name in ["Sent", "Reply", "Data", "Timeout"] {
            assert!(json.contains(&format!("\"directQuic{name}\":1")));
        }
        ctx.reset_direct_udp();
        assert_eq!(h.snapshot(), Default::default());
    }

    #[test]
    fn auto_only_new_initial_with_tcp_video_evidence_can_signal_once() {
        let cfg = TunRouterConfig {
            drop_quic_on_443: false,
            ..Default::default()
        };
        let ctx = TunSharedContext::new(cfg);
        let h = &ctx.tun_telemetry.direct_quic;
        let src = "192.0.2.1".parse().unwrap();
        let dst = "203.0.113.12".parse().unwrap();
        let packet = build_l3_udp_packet(src, 54321, dst, 443, &initial()).unwrap();
        let udp = parse_l3_udp(&packet).unwrap();
        let (output, mut rx) = mpsc::channel(1);
        let nat = UdpNatMap::default();
        let hint = || try_tcp_hint(&ctx, &udp, &packet, &nat, &output);
        let failures = || {
            for token in [1, 2] {
                h.sent(h.epoch(), dst, token, Instant::now());
                h.timeout(h.epoch(), dst, token, Instant::now());
            }
        };
        let enable = || {
            let groups = ctx.dpi_cfg.read().groups.clone();
            ctx.apply_custom_dpi_cascade(vela_dpi::DpiProfilePreset::AutoBalanced, groups)
                .unwrap();
        };
        failures();
        h.tcp_data(h.epoch(), dst, Instant::now());
        assert!(!hint());
        enable();
        assert_eq!(h.snapshot(), Default::default());
        failures();
        enable();
        assert!(!hint());
        VideoPeer {
            health: Arc::clone(h),
            epoch: h.epoch(),
            ip: dst,
        }
        .confirm();
        let (tx, _reader) = mpsc::channel(1);
        nat.lock().insert(
            (src, 54321, dst, 443),
            UdpNatEntry {
                tx,
                last_active: Instant::now(),
                token: 8,
                discord_ssrc: None,
                task: None,
            },
        );
        assert!(!hint());
        nat.lock().clear();
        let blocked = output.try_reserve().unwrap();
        assert!(!hint());
        drop(blocked);
        assert!(hint());
        let icmp = rx.try_recv().unwrap();
        assert_eq!((icmp[9], icmp[20], icmp[21]), (1, 3, 3));
        assert!(!hint());
        assert_eq!(h.snapshot().fallback, 1);
        assert_eq!(
            ctx.tun_telemetry
                .dropped_quic_packets
                .load(Ordering::Relaxed),
            0
        );
        ctx.reapply_dpi_config();
        assert_eq!(h.snapshot(), Default::default());
    }
}
