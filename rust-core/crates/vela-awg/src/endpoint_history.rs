//! Short-lived ordering hints for the existing automatic WARP pool. A race
//! still uses four candidates, with a bounded tie-break for personal profiles.
use std::cmp::Reverse;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::LazyLock;
use std::time::{Duration, Instant};

use parking_lot::Mutex;

use crate::{AwgTunnelConfig, VERIFIED_RU_WARP_ENDPOINTS, emit_log};

const MAX_SAMPLES: usize = 32 * VERIFIED_RU_WARP_ENDPOINTS.len();
const PERSONAL_GROUP_SIZE: usize = 4;
const SAMPLE_TTL: Duration = Duration::from_secs(10 * 60);
pub(crate) const FAILURE_TTL: Duration = Duration::from_secs(30);
pub(crate) const DATA_BLACKHOLE_PENALTY: Duration = Duration::from_secs(90);

static HISTORY: LazyLock<Mutex<History>> = LazyLock::new(Mutex::default);

/// Invalidate observations from in-flight races as well as previous samples.
pub fn clear_endpoint_history() {
    HISTORY.lock().clear();
}

/// Replace the current automatic profile hint on configuration or handover.
/// A missing or invalid preference must also retire the previous network's hint.
pub fn set_personal_warp_hint(network_key: &str, endpoint: &str) {
    HISTORY.lock().set_hint(network_key, endpoint);
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Network {
    mobile: bool,
    handle: u64,
}

impl Network {
    fn parse(key: &str) -> Option<Self> {
        let (kind, raw) = key.split_once('_')?;
        let mobile = match kind {
            "cell" => true,
            "wifi" => false,
            _ => return None,
        };
        let handle = raw.parse().ok()?;
        (handle != 0).then_some(Self { mobile, handle })
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Round {
    network: Network,
    generation: u64,
    observed: bool,
    personal_head: Option<SocketAddr>,
    proven_mobile_head: Option<SocketAddr>,
}

pub(crate) enum Observation {
    Handshake(u32),
    Payload,
    Failed,
    Blackhole,
}

#[derive(Default, Clone, Copy)]
struct Sample {
    updated: Option<Instant>,
    payload_at: Option<Instant>,
    rtt: Option<u32>,
    confirmed_sessions: u8,
    retry_after: Option<Instant>,
}

impl Sample {
    fn observe(&mut self, event: Observation, now: Instant) {
        self.updated = Some(now);
        match event {
            Observation::Handshake(ms) => {
                self.rtt = Some(
                    self.rtt
                        .map_or(ms, |old| ((3 * u64::from(old) + u64::from(ms)) / 4) as u32),
                );
            }
            Observation::Payload => {
                self.payload_at = Some(now);
                self.confirmed_sessions = (self.confirmed_sessions + 1).min(4);
                self.retry_after = None;
            }
            Observation::Failed => {
                self.confirmed_sessions = self.confirmed_sessions.saturating_sub(1);
                self.retry_after = self.retry_after.max(Some(now + FAILURE_TTL));
            }
            Observation::Blackhole => {
                self.confirmed_sessions = 0;
                self.rtt = None;
                self.retry_after = Some(now + DATA_BLACKHOLE_PENALTY);
            }
        }
    }

    fn priority(self, now: Instant) -> (u8, Reverse<u8>, u32) {
        let tier = if self.retry_after.is_some_and(|until| until > now) {
            3
        } else if self.confirmed_sessions > 0 {
            0
        } else if self.rtt.is_some() {
            1
        } else {
            2
        };
        (
            tier,
            Reverse(self.confirmed_sessions),
            self.rtt.unwrap_or(u32::MAX),
        )
    }
}

#[derive(Default)]
struct History {
    generation: u64,
    samples: HashMap<(Network, SocketAddr), Sample>,
    hint: Option<(Network, SocketAddr)>,
}

impl History {
    fn clear(&mut self) {
        self.generation = self.generation.wrapping_add(1);
        self.samples.clear();
        self.hint = None;
    }

    fn set_hint(&mut self, network_key: &str, endpoint: &str) {
        self.hint = Network::parse(network_key)
            .filter(|_| VERIFIED_RU_WARP_ENDPOINTS.contains(&endpoint))
            .zip(endpoint.parse().ok());
    }

    fn personal_grace(&self, round: Round, key: &str, batch: &[SocketAddr], now: Instant) -> bool {
        if batch.len() != PERSONAL_GROUP_SIZE
            || round.personal_head != Some(batch[0])
            || Network::parse(key) != Some(round.network)
            || self.generation != round.generation
            || self.hint != Some((round.network, batch[0]))
        {
            return false;
        }
        if !round.observed {
            return true; // Cold personal leader on either link. LTE still uses select().
        }
        // The ranked leader must still have unpenalised payload evidence.
        self.samples
            .get(&(round.network, batch[0]))
            .is_some_and(|s| {
                s.updated
                    .is_some_and(|t| now.duration_since(t) < SAMPLE_TTL)
                    && s.priority(now).0 == 0
            })
    }

    fn proven_grace(&self, round: Round, key: &str, batch: &[SocketAddr], now: Instant) -> bool {
        batch.len() == PERSONAL_GROUP_SIZE
            && round.proven_mobile_head == Some(batch[0])
            && Network::parse(key) == Some(round.network)
            && self.generation == round.generation
            && self.samples.get(&(round.network, batch[0])).is_some_and(|s| {
                s.priority(now).0 == 0
                    && s.payload_at.is_some_and(|t| now.duration_since(t) < SAMPLE_TTL)
            })
    }

    fn observe(&mut self, round: Round, ep: SocketAddr, event: Observation, now: Instant) {
        if self.generation != round.generation {
            return;
        }
        let key = (round.network, ep);
        if self.samples.len() >= MAX_SAMPLES
            && !self.samples.contains_key(&key)
            && let Some(&oldest) = self
                .samples
                .iter()
                .min_by_key(|(_, s)| s.updated)
                .map(|(k, _)| k)
        {
            self.samples.remove(&oldest);
        }
        self.samples.entry(key).or_default().observe(event, now);
    }

    fn order(
        &mut self,
        network: Network,
        pool: &mut [SocketAddr],
        now: Instant,
    ) -> (Round, Sample) {
        self.samples.retain(|_, s| {
            s.updated
                .is_some_and(|t| now.duration_since(t) < SAMPLE_TTL)
        });
        let sample = |addr: &SocketAddr| {
            self.samples
                .get(&(network, *addr))
                .copied()
                .unwrap_or_default()
        };
        // A penalised suffix or a proven leader can leave the default order intact.
        // Capture the active priorities before any later race updates the history.
        let neutral = Sample::default().priority(now);
        let observed = pool
            .iter()
            .any(|addr| sample(addr).priority(now) != neutral);
        pool.sort_by_key(|addr| sample(addr).priority(now));
        // Wi-Fi needs prefix diversity *after* promoting a measured point.
        // On LTE, mobile_start::prepare needs the untouched default tail.
        if !observed
            && let Some((owner, preferred)) = self.hint
            && network == owner
            && let Some(index) = pool.iter().position(|&ep| ep == preferred)
        {
            pool[..=index].rotate_right(1);
        }
        // Prefer four distinct /24s on the first attempt without losing any
        // backup ports. Never promote penalised candidates over fresh ones.
        let group = if !observed && network.mobile {
            1
        } else {
            pool.len().min(PERSONAL_GROUP_SIZE)
        };
        for i in 1..group {
            if let Some(offset) = pool[i..].iter().position(|addr| {
                sample(addr).priority(now).0 < 3
                    && !pool[..i].iter().any(|other| {
                        matches!((addr, other), (SocketAddr::V4(a), SocketAddr::V4(b))
                        if a.ip().octets()[..3] == b.ip().octets()[..3])
                    })
            }) {
                pool[i..=i + offset].rotate_right(1);
            }
        }
        let first = pool.first().map(sample).unwrap_or_default();
        // On return, preserve the ranking. Only a proven personal leader can
        // get the same bounded handshake grace as a cold Wi-Fi preference.
        let personal_head = pool.first().copied().filter(|&ep| {
            self.hint == Some((network, ep)) && (!observed || first.priority(now).0 == 0)
        });
        (
            Round {
                network,
                generation: self.generation,
                observed,
                personal_head,
                proven_mobile_head: pool.first().copied().filter(|_| {
                    network.mobile && first.priority(now).0 == 0
                }),
            },
            first,
        )
    }
}

impl Round {
    pub(crate) fn prefers_personal_head(self, key: &str, batch: &[SocketAddr]) -> bool {
        // Skip the shared lock entirely for ordinary races.
        self.personal_head.is_some()
            && HISTORY
                .lock()
                .personal_grace(self, key, batch, Instant::now())
    }

    pub(crate) fn prefers_proven_mobile_head(self, key: &str, batch: &[SocketAddr]) -> bool {
        self.proven_mobile_head.is_some()
            && HISTORY.lock().proven_grace(self, key, batch, Instant::now())
    }

    pub(crate) fn has_observations(self) -> bool {
        self.observed
    }

    pub(crate) fn observe(self, ep: SocketAddr, event: Observation) {
        HISTORY.lock().observe(self, ep, event, Instant::now());
    }

    pub(crate) fn was_reset(self) -> bool {
        HISTORY.lock().generation != self.generation
    }
}

pub(crate) fn candidates(cfg: &AwgTunnelConfig) -> (Vec<SocketAddr>, Option<Round>) {
    if !cfg.endpoints.is_empty() {
        return (cfg.endpoints.clone(), None);
    }
    let mut endpoints = AwgTunnelConfig::default_ru_endpoints();
    let Some(network) = Network::parse(&cfg.network_key).filter(|_| cfg.is_cloudflare_anycast)
    else {
        return (endpoints, None);
    };
    let now = Instant::now();
    let (round, best) = HISTORY.lock().order(network, &mut endpoints, now);
    let source = match best.priority(now).0 {
        0 => "payload",
        1 => "handshake",
        2 if round.personal_head.is_some() => "personal",
        2 => "default",
        _ => "retry",
    };
    emit_log(
        0,
        &format!(
            "vela-awg: endpoint_order first={source} sessions={} handshake_ms={}",
            best.confirmed_sessions,
            best.rtt.unwrap_or_default(),
        ),
    );
    (endpoints, Some(round))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn order(history: &mut History, key: &str, now: Instant) -> (Round, Vec<SocketAddr>) {
        let mut pool = AwgTunnelConfig::default_ru_endpoints();
        let (round, _) = history.order(Network::parse(key).unwrap(), &mut pool, now);
        (round, pool)
    }

    #[test]
    fn personal_hint_supports_entire_builtin_pool_and_four_wifi_prefixes() {
        let now = Instant::now();
        let mut history = History::default();
        let defaults = AwgTunnelConfig::default_ru_endpoints();
        for &preferred in &defaults {
            for key in ["cell_33", "wifi_19"] {
                history.set_hint(key, &preferred.to_string());
                let (round, pool) = order(&mut history, key, now);
                assert_eq!(round.personal_head, Some(preferred));
                assert_eq!(pool[0], preferred);
                assert_eq!(pool.len(), defaults.len());
                assert!(defaults.iter().all(|ep| pool.contains(ep)));
                if key.starts_with("cell_") {
                    assert!(pool[1..].iter().eq(defaults.iter().filter(|&&ep| ep != preferred)));
                } else {
                    let mut prefixes = std::collections::HashSet::new();
                    for ep in &pool[..4] {
                        let SocketAddr::V4(addr) = ep else { unreachable!() };
                        assert!(prefixes.insert(addr.ip().octets()[..3].to_vec()));
                    }
                }
            }
        }
    }

    #[test]
    fn personal_hint_keeps_the_unranked_mobile_pool_and_every_fallback() {
        let now = Instant::now();
        let mut h = History::default();
        let defaults = AwgTunnelConfig::default_ru_endpoints();
        for &preferred in &defaults[..4] {
            h.set_hint("cell_3", &preferred.to_string());
            let mut pool = defaults.clone();
            let (round, _) = h.order(Network::parse("cell_3").unwrap(), &mut pool, now);
            assert_eq!(round.personal_head, Some(preferred));
            assert!(!round.has_observations());
            assert_eq!(pool[0], preferred);
            assert!(
                pool[1..]
                    .iter()
                    .eq(defaults.iter().filter(|&&ep| ep != preferred))
            );
            assert_eq!(order(&mut h, "wifi_3", now).1, defaults);
            assert_eq!(order(&mut h, "cell_4", now).1, defaults);
        }
        assert!(h.samples.is_empty());
    }

    #[test]
    fn cold_grace_requires_current_network_and_matching_head() {
        let now = Instant::now();
        let mut h = History::default();
        let key = "wifi_8";
        let hint = VERIFIED_RU_WARP_ENDPOINTS[2];
        let (ordinary, _) = order(&mut h, key, now);
        h.set_hint(key, hint);
        let (round, pool) = order(&mut h, key, now);
        let first = &pool[..4];
        assert!(h.personal_grace(round, key, first, now));
        assert!(!h.personal_grace(ordinary, key, first, now));
        assert!(!h.personal_grace(round, "wifi_9", first, now));
        assert!(!h.personal_grace(round, key, &pool[1..5], now));
        assert!(!h.personal_grace(round, key, &pool[..3], now));
        h.set_hint(key, "");
        assert!(!h.personal_grace(round, key, first, now));
        h.clear();
        h.set_hint(key, hint);
        assert!(!h.personal_grace(round, key, first, now));

        h.set_hint("cell_8", hint);
        let (cell, _) = order(&mut h, "cell_8", now);
        assert!(h.personal_grace(cell, "cell_8", first, now));
        assert!(!h.personal_grace(cell, "wifi_8", first, now));
    }

    #[test]
    fn returning_personal_leader_requires_current_unpenalised_payload() {
        let now = Instant::now();
        for key in ["cell_8", "wifi_8"] {
            let mut h = History::default();
            let hint = VERIFIED_RU_WARP_ENDPOINTS[0];
            h.set_hint(key, hint);
            let (cold, pool) = order(&mut h, key, now);
            let head = pool[0];
            h.observe(cold, *pool.last().unwrap(), Observation::Failed, now);
            let (ranked_only, unchanged) = order(&mut h, key, now);
            assert_eq!(unchanged[0], head);
            assert!(!h.personal_grace(ranked_only, key, &unchanged[..4], now));
            h.observe(cold, head, Observation::Handshake(5), now);
            let (handshake, batch) = order(&mut h, key, now);
            assert_eq!(batch[0], head);
            assert!(!h.personal_grace(handshake, key, &batch[..4], now));

            h.observe(cold, head, Observation::Payload, now);
            h.observe(cold, head, Observation::Payload, now);
            let (ranked, batch) = order(&mut h, key, now);
            assert!(ranked.has_observations());
            assert_eq!(batch, pool);
            let first = &batch[..4];
            assert!(h.personal_grace(ranked, key, first, now));
            assert!(!h.personal_grace(handshake, key, first, now));
            assert!(!h.personal_grace(ranked, key, first, now + SAMPLE_TTL));
            h.set_hint(key, VERIFIED_RU_WARP_ENDPOINTS[2]);
            assert!(!h.personal_grace(ranked, key, first, now));
            let (other, unchanged) = order(&mut h, key, now);
            assert_eq!(unchanged, batch);
            assert!(!h.personal_grace(other, key, first, now));

            h.set_hint(key, hint);
            h.observe(ranked, head, Observation::Failed, now);
            assert!(!h.personal_grace(ranked, key, first, now));
            let (penalised, changed) = order(&mut h, key, now);
            assert_ne!(changed[0], head);
            assert!(!h.personal_grace(penalised, key, &changed[..4], now));
            h.clear();
            h.set_hint(key, hint);
            let (fresh, _) = order(&mut h, key, now);
            h.observe(fresh, head, Observation::Payload, now);
            assert!(!h.personal_grace(ranked, key, first, now));
        }
    }

    #[test]
    fn switching_or_clearing_profiles_retires_the_prior_hint() {
        let now = Instant::now();
        let mut h = History::default();
        let defaults = AwgTunnelConfig::default_ru_endpoints();
        let preferred = VERIFIED_RU_WARP_ENDPOINTS[2];
        for (key, endpoint) in [
            ("wifi_0", preferred),
            ("unknown", preferred),
            ("wifi_1", ""),
            ("wifi_1", "192.0.2.1:1234"),
            ("wifi_1", "162.159.192.2:2408"),
        ] {
            h.set_hint("wifi_1", preferred);
            assert_eq!(order(&mut h, "wifi_1", now).1[0], defaults[2]);
            h.set_hint(key, endpoint);
            assert!(h.hint.is_none());
            assert_eq!(order(&mut h, "wifi_1", now).1, defaults);
        }
        h.set_hint("wifi_1", preferred);
        h.set_hint("cell_2", VERIFIED_RU_WARP_ENDPOINTS[1]);
        assert_eq!(order(&mut h, "wifi_1", now).1, defaults);
        assert_eq!(order(&mut h, "cell_2", now).1[0], defaults[1]);
        h.clear();
        assert_eq!(order(&mut h, "cell_2", now).1, defaults);
    }

    #[test]
    fn proven_mobile_grace_requires_current_ranked_payload_without_a_hint() {
        let start = Instant::now();
        for key in ["cell_33", "wifi_33"] {
            let mut h = History::default();
            let (cold, defaults) = order(&mut h, key, start);
            let leader = defaults[6];
            h.observe(cold, leader, Observation::Handshake(80), start);
            let (handshake, _) = order(&mut h, key, start);
            h.observe(cold, defaults[2], Observation::Handshake(12), start);
            h.observe(cold, leader, Observation::Payload, start);
            let (round, ranked) = order(&mut h, key, start);
            let group = &ranked[..4];
            assert_eq!(group[0], leader);
            assert!(!h.personal_grace(round, key, group, start));
            assert_eq!(h.proven_grace(round, key, group, start), key == "cell_33");
            assert!(!h.proven_grace(handshake, key, group, start));
            assert!(!h.proven_grace(round, "cell_34", group, start));
            assert!(!h.proven_grace(round, key, &ranked[1..5], start));
            assert!(!h.proven_grace(round, key, &ranked[..3], start));
            assert_eq!(order(&mut h, key, start).1, ranked);
            h.observe(round, leader, Observation::Handshake(20), start + FAILURE_TTL);
            assert!(!h.proven_grace(round, key, group, start + SAMPLE_TTL));
            h.observe(round, leader, Observation::Payload, start + SAMPLE_TTL);
            h.observe(round, leader, Observation::Failed, start + SAMPLE_TTL);
            assert!(!h.proven_grace(round, key, group, start + SAMPLE_TTL));
            h.clear();
            assert!(!h.proven_grace(round, key, group, start + SAMPLE_TTL));
        }
    }

    #[test]
    fn active_network_evidence_always_precedes_personal_hint() {
        let now = Instant::now();
        let mut h = History::default();
        let network = Network::parse("wifi_1").unwrap();
        let defaults = AwgTunnelConfig::default_ru_endpoints();
        h.set_hint("wifi_1", VERIFIED_RU_WARP_ENDPOINTS[2]);
        let (round, _) = order(&mut h, "wifi_1", now);
        h.observe(round, defaults[2], Observation::Blackhole, now);
        let mut pool = defaults.clone();
        let (ranked, _) = h.order(network, &mut pool, now);
        assert!(ranked.has_observations());
        assert!(ranked.personal_head.is_none());
        assert_eq!(pool.last(), Some(&defaults[2]));
        h.observe(round, defaults[3], Observation::Payload, now);
        assert_eq!(order(&mut h, "wifi_1", now).1[0], defaults[3]);
        assert_eq!(order(&mut h, "wifi_1", now + SAMPLE_TTL).1[0], defaults[2]);
    }

    #[test]
    fn data_then_stability_then_rtt_decide_priority_without_losing_backups() {
        let now = Instant::now();
        let mut h = History::default();
        let (round, original) = order(&mut h, "wifi_5", now);
        assert_eq!(original, AwgTunnelConfig::default_ru_endpoints());
        let fast = original[6];
        let stable = original[8];
        h.observe(round, original[1], Observation::Handshake(5), now);
        for (addr, ms) in [(fast, 40), (stable, 100)] {
            h.observe(round, addr, Observation::Handshake(ms), now);
            h.observe(round, addr, Observation::Payload, now);
        }
        assert_eq!(order(&mut h, "wifi_5", now).1[0], fast);
        h.observe(round, stable, Observation::Handshake(80), now);
        h.observe(round, stable, Observation::Payload, now);
        let (_, ranked) = order(&mut h, "wifi_5", now);
        assert_eq!(ranked[0], stable);
        assert!(original.iter().all(|ep| ranked.contains(ep)));
        assert_eq!(ranked.len(), original.len());
        let subnets: std::collections::HashSet<_> = ranked[..4]
            .iter()
            .map(|ep| {
                let std::net::IpAddr::V4(ip) = ep.ip() else {
                    panic!("expected IPv4")
                };
                u32::from(ip) >> 8
            })
            .collect();
        assert_eq!(subnets.len(), 4);
    }

    #[test]
    fn unchanged_order_preserves_active_priority_and_ignores_expired_penalties() {
        let start = Instant::now();
        let mut h = History::default();
        let (initial, pool) = order(&mut h, "cell_3", start);
        for &ep in pool.iter().rev().take(3) {
            h.observe(initial, ep, Observation::Blackhole, start);
        }
        let (penalised, ranked) = order(&mut h, "cell_3", start);
        assert_eq!(ranked, pool);
        assert!(penalised.has_observations());
        assert!(!initial.has_observations());
        assert!(!order(&mut h, "wifi_3", start).0.has_observations());

        let later = start + DATA_BLACKHOLE_PENALTY;
        assert!(!order(&mut h, "cell_3", later).0.has_observations());
        h.observe(initial, pool[0], Observation::Handshake(20), later);
        let (leader, ranked) = order(&mut h, "cell_3", later);
        assert_eq!(ranked, pool);
        assert!(leader.has_observations());
        assert!(
            !order(&mut h, "cell_3", later + SAMPLE_TTL)
                .0
                .has_observations()
        );
    }

    #[test]
    fn failures_are_temporary_and_blackhole_needs_payload_to_recover_early() {
        let mut h = History::default();
        let now = Instant::now();
        let (round, pool) = order(&mut h, "cell_3", now);
        let endpoint = pool[0];
        h.observe(round, endpoint, Observation::Failed, now);
        assert!(!order(&mut h, "cell_3", now).1[..4].contains(&endpoint));
        let later = now + FAILURE_TTL;
        assert_eq!(order(&mut h, "cell_3", later).1, pool);
        h.observe(round, endpoint, Observation::Blackhole, later);
        h.observe(round, endpoint, Observation::Handshake(3), later);
        assert!(!order(&mut h, "cell_3", later).1[..4].contains(&endpoint));
        h.observe(round, endpoint, Observation::Payload, later);
        assert_eq!(order(&mut h, "cell_3", later).1[0], endpoint);
    }

    #[test]
    fn physical_networks_are_isolated_and_old_feedback_cannot_repopulate_after_reset() {
        let mut h = History::default();
        let now = Instant::now();
        let (first, original) = order(&mut h, "wifi_7", now);
        h.observe(first, original[9], Observation::Handshake(60), now);
        assert_eq!(order(&mut h, "wifi_7", now).1[0], original[9]);
        assert_eq!(order(&mut h, "cell_7", now).1, original);
        assert_eq!(order(&mut h, "wifi_8", now).1, original);
        h.clear();
        h.observe(first, original[9], Observation::Payload, now);
        assert!(h.samples.is_empty());
        assert_eq!(order(&mut h, "wifi_7", now).1, original);
        for key in ["", "wifi_0", "cell_0", "default", "net_test", "cell_1_vpn"] {
            assert!(Network::parse(key).is_none());
        }
    }

    #[test]
    fn sample_count_and_age_are_bounded() {
        let mut h = History::default();
        let now = Instant::now();
        let ep = AwgTunnelConfig::default_ru_endpoints()[5];
        for id in 1..=MAX_SAMPLES + 4 {
            let round = Round {
                network: Network {
                    mobile: true,
                    handle: id as u64,
                },
                generation: 0,
                observed: false,
                personal_head: None,
                proven_mobile_head: None,
            };
            h.observe(
                round,
                ep,
                Observation::Handshake(10),
                now + Duration::from_millis(id as u64),
            );
        }
        assert_eq!(h.samples.len(), MAX_SAMPLES);
        assert!(
            !h.samples
                .contains_key(&(Network::parse("cell_1").unwrap(), ep))
        );
        order(&mut h, "cell_3", now + SAMPLE_TTL + Duration::from_secs(1));
        assert!(h.samples.is_empty());
    }
}
