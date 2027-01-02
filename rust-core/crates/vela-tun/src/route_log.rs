use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use vela_dpi::sys::emit_log;

const L3_LOG_WINDOW: Duration = Duration::from_secs(30);
const MAX_L3_LOG_EVENTS: usize = 128;
static NEXT_EVENT_ID: AtomicU64 = AtomicU64::new(1);

pub(super) fn youtube_service(sni: Option<&str>) -> Option<&'static str> {
    let host = sni?;
    if host.eq_ignore_ascii_case("googlevideo.com")
        || host.to_ascii_lowercase().ends_with(".googlevideo.com")
    {
        Some("youtube_video")
    } else if vela_dns::is_youtube_ecosystem_domain(host) {
        Some("youtube")
    } else {
        None
    }
}

pub(super) struct MediaFlowTiming {
    pub id: u64,
    pub service: &'static str,
    pub started: Instant,
    pub observation: super::video_trial::Observation,
    pub(super) video_window: Option<std::sync::Arc<super::video_window::Flow>>,
    pub(super) video_peer: Option<super::direct_quic::VideoPeer>,
    pub(super) relay: Option<super::relay_timing::RelayTiming>,
}

impl MediaFlowTiming {
    pub(super) fn for_youtube(sni: Option<&str>, started: Instant) -> Option<Self> {
        Some(Self {
            service: youtube_service(sni)?,
            id: NEXT_EVENT_ID.fetch_add(1, Ordering::Relaxed),
            started,
            observation: Default::default(),
            video_window: None,
            video_peer: None,
            relay: None,
        })
    }

    pub(super) fn progress(&self, stage: &str, bytes: usize) {
        if self.service == "youtube_video" && stage == "relay_16k" && bytes >= 16 * 1024 {
            let _ = self.observation.first_16k.set(Instant::now());
            if let Some(peer) = &self.video_peer {
                peer.confirm();
            }
            vela_dpi::note_video_tcp_transfer(self.started);
        }
        emit_log(0, &format!(
            "media_timing id={} stage={stage} service={} elapsed_ms={} rx_bytes={bytes}",
            self.id, self.service, self.started.elapsed().as_millis(),
        ));
    }

    pub(super) fn end(&self, reason: &str, bytes: usize, error: Option<std::io::ErrorKind>) {
        let error = error.map_or_else(|| "-".to_owned(), |kind| format!("{kind:?}"));
        let elapsed = self.started.elapsed().as_millis();
        let extra = self.relay.as_ref().filter(|_| elapsed >= 1_000).map(|relay| {
            let since_16k = self.observation.first_16k.get()
                .map_or(-1, |at| at.elapsed().as_millis() as i64);
            format!(" since_16k_ms={since_16k} reset_candidate={} {}",
                self.observation.short_reset.get().is_some(), relay.summary())
        }).unwrap_or_default();
        emit_log(0, &format!(
            "media_timing id={} stage=relay_end service={} reason={reason} elapsed_ms={elapsed} rx_bytes={bytes} error={error}{extra}",
            self.id, self.service,
        ));
    }
}

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
pub(super) struct WarpFlow {
    protocol: &'static str,
    src: SocketAddr,
    dst: SocketAddr,
}

impl WarpFlow {
    pub(super) fn selective_relay(&self, reason: &str) -> Option<std::net::IpAddr> {
        (matches!(reason, "static_realtime_udp" | "telegram_socks5_failover")
            && self.queued_telegram_udp(true) && !matches!(self.dst.port(), 0 | 853 | 5353))
            .then_some(self.dst.ip())
    }

    // Evidence of local queue admission only. A Telegram DC datagram is not proof of a call.
    pub(super) fn queued_telegram_udp(&self, queued: bool) -> bool {
        queued && self.protocol == "udp" && self.dst.port() != 53 && crate::is_telegram_dc_ip(self.dst.ip())
    }

    pub(super) fn from_packet(packet: &[u8]) -> Option<Self> {
        if let Some(udp) = crate::l3_udp::parse_l3_udp(packet) {
            return Some(Self {
                protocol: "udp",
                src: SocketAddr::new(udp.src_ip, udp.src_port),
                dst: SocketAddr::new(udp.dst_ip, udp.dst_port),
            });
        }
        crate::l3_udp::parse_l3_tcp_initial_syn(packet).map(|tcp| Self {
            protocol: "tcp",
            src: SocketAddr::new(tcp.src_ip, tcp.src_port),
            dst: SocketAddr::new(tcp.dst_ip, tcp.dst_port),
        })
    }
}

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
struct WarpEvent {
    flow: WarpFlow,
    reason: &'static str,
    queued: bool,
}

struct RecentEvents {
    since: Instant,
    events: HashSet<WarpEvent>,
}

impl RecentEvents {
    fn record(&mut self, now: Instant, event: WarpEvent) -> bool {
        if now.duration_since(self.since) >= L3_LOG_WINDOW {
            self.since = now;
            self.events.clear();
        }
        self.events.len() < MAX_L3_LOG_EVENTS && self.events.insert(event)
    }
}

pub(super) struct WarpRouteLog(Mutex<RecentEvents>);

impl Default for WarpRouteLog {
    fn default() -> Self {
        Self(Mutex::new(RecentEvents {
            since: Instant::now(),
            events: HashSet::new(),
        }))
    }
}

impl WarpRouteLog {
    pub(super) fn record(&self, flow: WarpFlow, reason: &'static str, queued: bool) {
        let should_log = self
            .0
            .try_lock()
            .is_some_and(|mut recent| recent.record(Instant::now(), WarpEvent { flow, reason, queued }));
        if should_log {
            let service = if crate::is_telegram_dc_ip(flow.dst.ip()) {
                "telegram"
            } else {
                "unknown"
            };
            let status = if queued { "queued" } else { "not_queued" };
            log(flow.protocol, flow.dst, "warp", reason, service, status);
        }
    }
}

pub(super) fn tcp(
    dst: SocketAddr,
    route: &str,
    reason: &str,
    sni: Option<&str>,
    status: &str,
) {
    let service = if crate::is_telegram_dc_ip(dst.ip()) {
        "telegram"
    } else if sni.is_some_and(|host| vela_dns::is_telegram_web_https(host, dst.port())) {
        "telegram_web"
    } else {
        youtube_service(sni).unwrap_or("unknown")
    };
    log("tcp", dst, route, reason, service, status);
}

fn log(protocol: &str, dst: SocketAddr, route: &str, reason: &str, service: &str, status: &str) {
    let event = NEXT_EVENT_ID.fetch_add(1, Ordering::Relaxed);
    let family = if dst.is_ipv4() { 4 } else { 6 };
    emit_log(
        0,
        &format!(
            "flow_route event={event} proto={protocol} ip={family} port={} route={route} reason={reason} service={service} status={status}",
            dst.port()
        ),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn media_timing_only_classifies_known_youtube_services() {
        assert_eq!(youtube_service(Some("rr1.GOOGLEVIDEO.com")), Some("youtube_video"));
        assert_eq!(youtube_service(Some("m.youtube.com")), Some("youtube"));
        assert_eq!(youtube_service(Some("googlevideo.com.example.org")), None);
        assert_eq!(youtube_service(None), None);
    }

    #[test]
    fn only_a_new_video_relay_can_confirm_media_traffic() {
        let boundary = Instant::now();
        let earlier = boundary - Duration::from_millis(1);
        let newer = boundary + Duration::from_millis(1);
        let stale = MediaFlowTiming::for_youtube(Some("rr1.googlevideo.com"), earlier).unwrap();
        let page = MediaFlowTiming::for_youtube(Some("www.youtube.com"), newer).unwrap();
        let video = MediaFlowTiming::for_youtube(Some("rr1.googlevideo.com"), newer).unwrap();
        stale.progress("relay_16k", 20_000);
        page.progress("relay_16k", 20_000);
        video.progress("first_relay_bytes", 100);
        assert!(!vela_dpi::video_tcp_seen_since(boundary));
        video.progress("relay_16k", 16 * 1024);
        stale.progress("relay_16k", 20_000);
        assert!(vela_dpi::video_tcp_seen_since(boundary));
        assert!(!vela_dpi::video_tcp_seen_since(newer));
    }

    #[test]
    fn only_queued_telegram_dc_udp_counts_as_route_evidence() {
        let flow = WarpFlow {
            protocol: "udp",
            src: "192.0.2.2:61000".parse().unwrap(),
            dst: "149.154.167.51:443".parse().unwrap(),
        };
        assert!(flow.queued_telegram_udp(true));
        assert_eq!(flow.selective_relay("static_realtime_udp"), Some(flow.dst.ip()));
        assert_eq!(flow.selective_relay("telegram_socks5_failover"), Some(flow.dst.ip()));
        assert_eq!(WarpFlow { protocol: "tcp", ..flow }.selective_relay("telegram_socks5_failover"), None);
        assert_eq!(flow.selective_relay("full_awg_mode"), None);
        assert_eq!(flow.selective_relay("split_domain_ip"), None);
        assert!(!flow.queued_telegram_udp(false));
        assert!(!WarpFlow { protocol: "tcp", ..flow }.queued_telegram_udp(true));
        for (addr, expected) in [
            ("149.154.167.51:53", false),
            ("149.154.167.99:443", false),
            ("192.0.2.1:3478", false),
            ("[2001:67c:4e8:f002::a]:3478", true),
        ] {
            let other = WarpFlow { dst: addr.parse().unwrap(), ..flow };
            assert_eq!(other.queued_telegram_udp(true), expected);
        }
    }

    #[test]
    fn warp_log_deduplicates_but_records_queue_recovery_and_expires() {
        let since = Instant::now();
        let mut recent = RecentEvents {
            since,
            events: HashSet::new(),
        };
        let event = WarpEvent {
            flow: WarpFlow {
                protocol: "udp",
                src: "192.0.2.2:61000".parse().unwrap(),
                dst: "[2001:db8::1]:3478".parse().unwrap(),
            },
            reason: "static_realtime_udp",
            queued: false,
        };
        assert!(recent.record(since, event));
        assert!(!recent.record(since, event));
        let queued = WarpEvent { queued: true, ..event };
        assert!(recent.record(since, queued));
        assert!(!recent.record(since, queued));
        assert!(recent.record(since + L3_LOG_WINDOW, queued));
    }
}
