//! A short, address-scoped TCP trial. An encrypted EOF is evidence, never proof of Onesie.
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use vela_dpi::sys::emit_log;

use super::{TunSharedContext, TunWarpMode};
use crate::l3_udp::{ParsedTcpSyn, tcp_tuple};

const WINDOW: Duration = Duration::from_secs(120);
const TRIAL: Duration = Duration::from_secs(90);
const IDLE: Duration = Duration::from_secs(180);
const MAX_TARGETS: usize = 32;
const MAX_PINS: usize = 128;

#[derive(Default)]
pub(super) struct Observation {
    pub first_16k: OnceLock<Instant>,
    pub peer_eof: OnceLock<(Instant, usize)>,
    pub short_reset: OnceLock<()>,
}

impl Observation {
    // Distinct from a clean EOF. Only a short transfer followed by a peer
    // reset around 8 seconds can release a video DNS preference.
    pub(super) fn note_reset(&self, started: Instant, now: Instant, bytes: usize) {
        if (64 * 1024..=128 * 1024).contains(&bytes)
            && let Some(&first) = self.first_16k.get()
            && (Duration::from_secs(6)..=Duration::from_secs(10)).contains(&now.saturating_duration_since(first))
            && now.saturating_duration_since(started) <= Duration::from_secs(12)
        {
            let _ = self.short_reset.set(());
        }
    }

    fn candidate(&self, started: Instant) -> Option<Instant> {
        let (end, bytes) = *self.peer_eof.get()?;
        let elapsed = end.checked_duration_since(*self.first_16k.get()?)?;
        // CHG-071: 3.99–4.01 s from 16 KiB to peer EOF, 274576–389210 bytes.
        // Ignore small control replies, long transfers and idle pooled connections.
        ((128 * 1024..=512 * 1024).contains(&bytes)
            && (3700..=4400).contains(&elapsed.as_millis())
            && end.checked_duration_since(started)? <= Duration::from_secs(7))
        .then_some(end)
    }
}

#[derive(Clone, Copy)]
enum Target {
    Seen(Instant),
    Trial(Instant),
}

struct Pin {
    seq: u32,
    last: Instant,
    queued: bool,
}

#[derive(Default)]
struct State {
    reset_at: Option<Instant>,
    targets: HashMap<IpAddr, Target>,
    pins: HashMap<ParsedTcpSyn, Pin>,
}

#[derive(Default)]
pub(super) struct Routes {
    active: AtomicBool,
    state: Mutex<State>,
}

impl Routes {
    pub fn reset(&self, forget_connections: bool) {
        let mut state = self.state.lock();
        state.reset_at = Some(Instant::now());
        state.targets.clear();
        if forget_connections {
            state.pins.clear();
        }
        self.active.store(!state.pins.is_empty(), Ordering::Release);
    }

    fn observe(&self, ip: IpAddr, start: Instant, end: Instant) -> Option<bool> {
        let mut state = self.state.lock();
        if state.reset_at.is_some_and(|t| start <= t) {
            return None;
        }
        state.targets.retain(|_, entry| match entry {
            Target::Seen(t) => end.saturating_duration_since(*t) <= WINDOW,
            Target::Trial(until) => end < *until,
        });
        match state.targets.get(&ip) {
            Some(Target::Trial(_)) => None,
            // Parallel connections for one player startup count only once.
            Some(Target::Seen(t)) if start <= *t => None,
            Some(Target::Seen(_)) => {
                state.targets.insert(ip, Target::Trial(end + TRIAL));
                self.active.store(true, Ordering::Release);
                Some(true)
            }
            None if state.targets.len() < MAX_TARGETS => {
                state.targets.insert(ip, Target::Seen(end));
                Some(false)
            }
            None => None,
        }
    }

    fn route(
        &self,
        packet: &[u8],
        now: Instant,
        eligible: impl FnOnce(ParsedTcpSyn) -> bool,
    ) -> bool {
        if !self.active.load(Ordering::Acquire) {
            return false;
        }
        let Some((key, flags, seq)) = tcp_tuple(packet) else {
            return false;
        };
        if key.dst_port != 443 {
            return false;
        }
        let syn = flags & 0x17 == 0x02;
        let mut state = self.state.lock();
        if let Some(pin) = state.pins.get_mut(&key) {
            if now.saturating_duration_since(pin.last) > IDLE || (syn && pin.seq != seq) {
                state.pins.remove(&key);
            } else {
                pin.last = now;
                if flags & 4 != 0 {
                    state.pins.remove(&key);
                } else if syn {
                    // A retransmitted SYN may indicate an unhealthy trial. Do not recruit more.
                    state.targets.remove(&key.dst_ip);
                }
                return true;
            }
        }
        if !syn {
            return false;
        }
        state
            .pins
            .retain(|_, pin| now.saturating_duration_since(pin.last) < IDLE);
        if !state
            .targets
            .values()
            .any(|entry| matches!(entry, Target::Trial(t) if now < *t))
            && state.pins.is_empty()
        {
            self.active.store(false, Ordering::Release);
            return false;
        }
        if !matches!(state.targets.get(&key.dst_ip), Some(Target::Trial(t)) if now < *t)
            || state.pins.len() >= MAX_PINS
            || !eligible(key)
        {
            return false;
        }
        state.pins.insert(
            key,
            Pin {
                seq,
                last: now,
                queued: false,
            },
        );
        true
    }

    pub fn syn_result(&self, key: ParsedTcpSyn, queued: bool) {
        let mut state = self.state.lock();
        if let Some(pin) = state.pins.get_mut(&key) {
            if queued {
                pin.queued = true;
            } else if !pin.queued {
                // No SYN left the device. Let the client's retransmission use ordinary DPI.
                state.pins.remove(&key);
                state.targets.remove(&key.dst_ip);
            }
        }
    }
}

impl TunSharedContext {
    fn video_trial_allowed(&self) -> bool {
        self.current_warp_mode() == TunWarpMode::SelectiveSplit
            && self.allow_youtube_warp_failover.load(Ordering::Acquire)
            && !self.force_hybrid_youtube_warp.load(Ordering::Acquire)
            && self.is_awg_connected()
            && !self.is_warp_udp_blocked()
            && {
                // At SYN time the host is unknown. A shared IP must not override a bypass rule.
                let cfg = self.router_cfg.read();
                !cfg.dns_config.hybrid_youtube_warp_failover
                    && cfg.dns_config.custom_bypass_domains.is_empty()
            }
    }

    pub(super) fn observe_video_eof(
        &self,
        dst: SocketAddr,
        timing: &super::route_log::MediaFlowTiming,
    ) {
        if dst.port() != 443 || timing.service != "youtube_video" || !self.video_trial_allowed() {
            return;
        }
        if let Some(end) = timing.observation.candidate(timing.started)
            && let Some(armed) = self.video_routes.observe(dst.ip(), timing.started, end)
        {
            let action = if armed { "trial_awg" } else { "observe" };
            emit_log(
                0,
                &format!(
                    "video_trial id={} signal=short_peer_eof action={action} ttl_s={}",
                    timing.id,
                    if armed {
                        TRIAL.as_secs()
                    } else {
                        WINDOW.as_secs()
                    }
                ),
            );
        }
    }

    pub(super) fn video_trial_packet(
        &self,
        packet: &[u8],
        direct: impl FnOnce(ParsedTcpSyn) -> bool,
    ) -> bool {
        self.video_routes.route(packet, Instant::now(), |key| {
            self.video_trial_allowed() && !crate::is_telegram_dc_ip(key.dst_ip) && !direct(key)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::super::{TunRouterConfig, route_log::MediaFlowTiming};
    use super::*;

    fn observation(start: Instant, first: u64, end: u64, bytes: usize) -> Observation {
        let obs = Observation::default();
        obs.first_16k
            .set(start + Duration::from_millis(first))
            .unwrap();
        obs.peer_eof
            .set((start + Duration::from_millis(end), bytes))
            .unwrap();
        obs
    }

    #[test]
    fn short_reset_cannot_arm_a_trial_or_act_on_idle_or_long_transfers() {
        let start = Instant::now();
        for (elapsed, bytes, expected) in [
            (8180, 108206, true), (8608, 81462, true), (8754, 83571, true),
            (8000, 5964, false), (8100, 400000, false), (22000, 83571, false),
            (800, 83571, false),
        ] {
            let obs = Observation::default();
            obs.first_16k.set(start + Duration::from_millis(500)).unwrap();
            obs.note_reset(start, start + Duration::from_millis(elapsed), bytes);
            assert_eq!(obs.short_reset.get().is_some(), expected);
            assert_eq!(obs.candidate(start), None);
        }
    }

    fn packet(v6: bool, port: u16, flags: u8) -> Vec<u8> {
        let offset = if v6 { 40 } else { 20 };
        let mut p = vec![0; offset + 20];
        p[0] = if v6 { 0x60 } else { 0x45 };
        p[if v6 { 6 } else { 9 }] = 6;
        p[offset - 1] = 7;
        p[offset..offset + 2].copy_from_slice(&port.to_be_bytes());
        p[offset + 2..offset + 4].copy_from_slice(&443u16.to_be_bytes());
        p[offset + 12] = 0x50;
        p[offset + 13] = flags;
        p
    }

    fn arm(routes: &Routes, ip: IpAddr, start: Instant) -> Instant {
        let end = start + Duration::from_secs(11);
        assert_eq!(
            routes.observe(ip, start, start + Duration::from_secs(4)),
            Some(false)
        );
        assert_eq!(
            routes.observe(ip, start + Duration::from_secs(7), end),
            Some(true)
        );
        end
    }

    #[test]
    fn matches_all_five_observed_samples_but_not_long_downloads_or_short_replies() {
        let start = Instant::now();
        for (first, end, bytes) in [
            (179, 4241, 389210),
            (299, 4282, 274576),
            (1069, 5061, 389210),
            (199, 4185, 389210),
            (216, 4209, 389210),
        ] {
            assert!(
                observation(start, first, end, bytes)
                    .candidate(start)
                    .is_some()
            );
        }
        for (first, end, bytes) in [
            (100, 4100, 8192),
            (100, 4100, 8000000),
            (100, 3500, 389210),
            (100, 4850, 389210),
            (6000, 10000, 389210),
        ] {
            assert!(
                observation(start, first, end, bytes)
                    .candidate(start)
                    .is_none()
            );
        }
        let obs = Observation::default();
        obs.first_16k.set(start).unwrap();
        assert!(obs.candidate(start).is_none());
    }

    #[test]
    fn concurrent_flows_different_addresses_and_old_events_cannot_combine() {
        let routes = Routes::default();
        let ip = "192.0.2.1".parse().unwrap();
        let start = Instant::now();
        let end = start + Duration::from_secs(4);
        assert_eq!(routes.observe(ip, start, end), Some(false));
        assert_eq!(
            routes.observe(ip, start, end + Duration::from_secs(1)),
            None
        );
        assert_eq!(
            routes.observe(
                "192.0.2.2".parse().unwrap(),
                end + Duration::from_secs(1),
                end + Duration::from_secs(5)
            ),
            Some(false)
        );
        assert_eq!(
            routes.observe(
                ip,
                start + WINDOW + Duration::from_secs(1),
                end + WINDOW + Duration::from_secs(1)
            ),
            Some(false)
        );
        assert!(!routes.active.load(Ordering::Acquire));
    }

    #[test]
    fn only_new_matching_connections_take_the_trial_and_keep_their_route_after_expiry() {
        for v6 in [false, true] {
            let routes = Routes::default();
            let syn = packet(v6, 1234, 2);
            let ip = tcp_tuple(&syn).unwrap().0.dst_ip;
            let now = arm(&routes, ip, Instant::now());
            assert!(!routes.route(&packet(v6, 999, 16), now, |_| true));
            assert!(!routes.route(&syn, now, |_| false));
            let mut other = syn.clone();
            let n = other.len();
            other[n - 21] = 8;
            assert!(!routes.route(&other, now, |_| true));
            let mut port = syn.clone();
            port[n - 17] = 1;
            assert!(!routes.route(&port, now, |_| true));
            assert!(routes.route(&syn, now, |_| true));
            assert!(!routes.route(&packet(v6, 1235, 2), now + TRIAL, |_| true));
            assert!(routes.route(&packet(v6, 1234, 16), now + TRIAL, |_| false));
            assert!(routes.route(&packet(v6, 1234, 4), now + TRIAL, |_| false));
            assert!(!routes.route(&packet(v6, 1234, 16), now + TRIAL, |_| true));
        }
    }

    #[test]
    fn rejected_first_syn_releases_the_pin_but_a_queued_flow_stays_pinned() {
        for accepted in [false, true] {
            let routes = Routes::default();
            let syn = packet(false, 1234, 2);
            let key = tcp_tuple(&syn).unwrap().0;
            let now = arm(&routes, key.dst_ip, Instant::now());
            assert!(routes.route(&syn, now, |_| true));
            routes.syn_result(key, accepted);
            routes.syn_result(key, false);
            assert_eq!(routes.route(&syn, now, |_| true), accepted);
        }
    }

    #[test]
    fn retransmission_keeps_its_pin_and_cancels_further_trials() {
        let routes = Routes::default();
        let mut syn = packet(false, 1234, 2);
        let now = arm(&routes, tcp_tuple(&syn).unwrap().0.dst_ip, Instant::now());
        assert!(routes.route(&syn, now, |_| true));
        assert!(routes.route(&syn, now + Duration::from_secs(1), |_| true));
        assert!(!routes.route(
            &packet(false, 1235, 2),
            now + Duration::from_secs(2),
            |_| true
        ));
        syn[27] = 5;
        assert!(!routes.route(&syn, now + Duration::from_secs(2), |_| true));
    }

    #[tokio::test]
    async fn relay_observes_peer_eof_only_when_client_did_not_send_fin_first() {
        use super::super::{Notify, TlsRecordFraming, bridge_channels_and_tcp};
        use std::sync::Arc;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, TcpStream};
        use tokio::sync::mpsc;

        for client_first in [true, false] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut socket = TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            let (mut peer, _) = listener.accept().await.unwrap();
            let (tx, mut requests) = mpsc::channel(1);
            let (responses, mut rx) = mpsc::channel(16);
            let timing =
                MediaFlowTiming::for_youtube(Some("rr1.googlevideo.com"), Instant::now()).unwrap();
            let ctx = TunSharedContext::new(TunRouterConfig::default());
            let wake = Arc::new(Notify::new());
            let abort = Arc::new(AtomicBool::new(false));
            let relay = bridge_channels_and_tcp(
                &mut requests,
                responses,
                &mut socket,
                &ctx.dpi_telemetry,
                &wake,
                0,
                TlsRecordFraming::new(),
                None,
                true,
                None,
                &abort,
                Some(&timing),
            );
            let endpoints = async move {
                let mut tx = Some(tx);
                if client_first {
                    drop(tx.take());
                    assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
                }
                peer.write_all(&[1; 32768]).await.unwrap();
                peer.shutdown().await.unwrap();
                let mut bytes = 0;
                while let Some(data) = rx.recv().await {
                    bytes += data.len();
                }
                drop(tx);
                assert_eq!(bytes, 32768);
            };
            tokio::time::timeout(Duration::from_secs(3), async {
                let (result, ()) = tokio::join!(relay, endpoints);
                result.unwrap();
            })
            .await
            .unwrap();
            assert!(timing.observation.first_16k.get().is_some());
            assert_eq!(timing.observation.peer_eof.get().is_some(), !client_first);
        }
    }

    #[tokio::test]
    async fn hybrid_gate_honours_manual_settings_and_drops_stale_eof_after_handover() {
        let ctx = TunSharedContext::new(TunRouterConfig::default());
        assert!(!ctx.video_trial_allowed());
        ctx.configure_warp(TunWarpMode::SelectiveSplit, None, vec![]);
        assert!(!ctx.video_trial_allowed());
        super::super::tests::attach_test_awg(&ctx);
        assert!(ctx.video_trial_allowed());
        ctx.set_force_hybrid_youtube_warp(true);
        assert!(!ctx.video_trial_allowed());
        ctx.set_force_hybrid_youtube_warp(false);
        ctx.set_allow_youtube_warp_failover(false);
        assert!(!ctx.video_trial_allowed());
        ctx.set_allow_youtube_warp_failover(true);
        ctx.set_custom_bypass_domains(vec!["example.org".into()]);
        assert!(!ctx.video_trial_allowed());
        ctx.set_custom_bypass_domains(vec![]);
        let syn = packet(false, 1234, 2);
        let dst = SocketAddr::new(tcp_tuple(&syn).unwrap().0.dst_ip, 443);
        let start = Instant::now();
        let sample = |t| {
            let mut timing = MediaFlowTiming::for_youtube(Some("rr1.googlevideo.com"), t).unwrap();
            timing.observation = observation(t, 200, 4200, 389210);
            timing
        };
        ctx.observe_video_eof(dst, &sample(start));
        assert!(!ctx.video_trial_packet(&syn, |_| false));
        ctx.observe_video_eof(dst, &sample(start + Duration::from_secs(8)));
        assert!(!ctx.video_trial_packet(&syn, |_| true));
        assert!(ctx.video_trial_packet(&syn, |_| false));
        assert!(
            !ctx.router_cfg
                .read()
                .dns_config
                .hybrid_youtube_warp_failover
        );
        ctx.notify_warp_control(super::super::AwgControlEvent::Handover {
            network_key: "other".into(),
        });
        ctx.observe_video_eof(dst, &sample(start));
        assert!(ctx.video_routes.state.lock().targets.is_empty());
        assert!(!ctx.video_trial_packet(&packet(false, 1235, 2), |_| false));
        assert!(ctx.video_trial_packet(&packet(false, 1234, 16), |_| false));
        ctx.stop_warp_tunnel();
        assert!(!ctx.video_trial_packet(&packet(false, 1234, 16), |_| false));
    }
}
