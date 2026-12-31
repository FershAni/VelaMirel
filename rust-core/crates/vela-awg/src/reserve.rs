use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

/// Consumed by the next race only. A different network always starts from its
/// own profile. The second race cannot grant another early retry.
pub(super) struct ReserveRace {
    pub generation: u64,
    pub batch: Vec<SocketAddr>,
    pub first: bool,
    pub primary_grace: bool,
}

pub(super) struct FirstReserve {
    available: bool,
    first_data: Option<Instant>,
}

impl FirstReserve {
    pub fn new(first: bool) -> Self {
        Self {
            available: first,
            first_data: None,
        }
    }

    pub fn pending(&self) -> bool {
        self.available
    }

    pub fn observe(&mut self, now: Instant) {
        if self.available
            && now.duration_since(*self.first_data.get_or_insert(now)) >= Duration::from_secs(5)
        {
            self.available = false;
        }
    }

    pub fn allows(
        &self,
        now: Instant,
        previous: Instant,
        silent: Option<Instant>,
        https: bool,
    ) -> bool {
        let age = now.duration_since(previous);
        self.available
            && (Duration::from_secs(12)..Duration::from_secs(60)).contains(&age)
            && (https
                || silent.is_some_and(|since| {
                    since >= previous && now.duration_since(since) >= Duration::from_secs(10)
                }))
    }
}

/// Keep the profile's order and exact socket addresses within each priority.
/// A port change (or an IPv4-mapped IPv6 spelling) is not a different server.
pub(super) fn reserve_batch(
    pool: &[SocketAddr],
    previous: &[SocketAddr],
    current: SocketAddr,
    penalties: &HashMap<SocketAddr, Instant>,
    now: Instant,
) -> Vec<SocketAddr> {
    let mut batch: Vec<SocketAddr> = Vec::with_capacity(pool.len().min(4));
    let current_ip = current.ip().to_canonical();
    for previously_raced in [false, true] {
        for &candidate in pool {
            let ip = candidate.ip().to_canonical();
            let same_ip = |addr: &SocketAddr| addr.ip().to_canonical() == ip;
            if ip == current_ip
                || previous.iter().any(same_ip) != previously_raced
                || batch.iter().any(same_ip)
                || penalties
                    .iter()
                    .any(|(addr, until)| *until > now && same_ip(addr))
            {
                continue;
            }
            batch.push(candidate);
            if batch.len() == 4 {
                return batch;
            }
        }
    }
    batch
}

/// Only for a verified startup stall on a non-primary port. All addresses
/// (including previously raced but unused ones) must pass the same IP and
/// penalty checks. Keep at least two slots for the ordinary diverse reserve.
pub(super) fn mobile_reserve(
    pool: &[SocketAddr],
    previous: &[SocketAddr],
    current: SocketAddr,
    penalties: &HashMap<SocketAddr, Instant>,
    now: Instant,
) -> (Vec<SocketAddr>, bool) {
    let ordinary = reserve_batch(pool, previous, current, penalties, now);
    let defaults = super::AwgTunnelConfig::default_ru_endpoints();
    let Some(primary) = defaults.first() else {
        return (ordinary, false);
    };
    if current.port() == primary.port() {
        return (ordinary, false);
    }
    let primary_pool: Vec<_> = pool
        .iter()
        .copied()
        .filter(|ep| ep.port() == primary.port() && defaults.contains(ep))
        .collect();
    let mut next = reserve_batch(&primary_pool, previous, current, penalties, now);
    if next.is_empty() {
        return (ordinary, false);
    }
    next.truncate(2);
    for ep in ordinary {
        if next.len() == 4 {
            break;
        }
        if !next
            .iter()
            .any(|prior| prior.ip().to_canonical() == ep.ip().to_canonical())
        {
            next.push(ep);
        }
    }
    (next, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mobile_reserve_stays_in_profile_and_excludes_failed_ips_across_ports() {
        let now = Instant::now();
        let pool = super::super::AwgTunnelConfig::default_ru_endpoints();
        let primary = pool[0];
        let current = *pool.iter().find(|p| p.port() == 500).unwrap();
        let (batch, prefer) =
            mobile_reserve(&pool, &[primary, current], current, &HashMap::new(), now);
        assert!(prefer);
        assert_eq!(batch.len(), 4);
        assert_eq!(batch[0].port(), primary.port());
        assert_eq!(batch[1].port(), primary.port());
        for (index, ep) in batch.iter().enumerate() {
            assert!(pool.contains(ep));
            assert_ne!(ep.ip(), current.ip());
            assert!(batch[..index].iter().all(|other| other.ip() != ep.ip()));
        }

        let mut penalized = primary;
        penalized.set_port(4500);
        let penalties = HashMap::from([(penalized, now + Duration::from_secs(30))]);
        let (batch, _) = mobile_reserve(&pool, &[], current, &penalties, now);
        assert!(!batch.iter().any(|ep| ep.ip() == primary.ip()));
        let custom = [current, ep(7, primary.port()), ep(8, 500)];
        assert_eq!(
            mobile_reserve(&custom, &[], current, &penalties, now),
            (custom[1..].to_vec(), false)
        );
        assert_eq!(
            mobile_reserve(&pool, &[], primary, &penalties, now),
            (reserve_batch(&pool, &[], primary, &penalties, now), false)
        );
    }

    #[test]
    fn first_reserve_requires_a_separate_outage_and_stops_after_stable_delivery() {
        let start = Instant::now();
        let at = |s| start + Duration::from_secs(s);
        let mut reserve = FirstReserve::new(true);
        reserve.observe(at(1));
        assert!(!reserve.allows(at(11), start, Some(at(1)), true));
        assert!(!reserve.allows(at(12), start, Some(at(3)), false));
        assert!(reserve.allows(at(12), start, Some(at(2)), false));
        assert!(reserve.allows(at(12), start, None, true));
        assert!(!reserve.allows(at(60), start, Some(at(2)), true));
        assert!(!FirstReserve::new(false).allows(at(12), start, Some(at(2)), true));
        reserve.observe(at(6));
        assert!(!reserve.allows(at(25), start, Some(at(8)), true));
    }

    fn ep(host: u8, port: u16) -> SocketAddr {
        SocketAddr::from(([192, 0, 2, host], port))
    }

    #[test]
    fn reserve_batch_prefers_fresh_ips_then_reuses_only_profile_entries() {
        let current = ep(1, 500);
        let previous = [current, ep(2, 500), ep(4, 500), ep(9, 500)];
        let pool = [
            ep(2, 859),
            current,
            ep(3, 500),
            ep(4, 890),
            ep(3, 890),
            ep(5, 500),
        ];
        assert_eq!(
            reserve_batch(&pool, &previous, current, &HashMap::new(), Instant::now()),
            [pool[2], pool[5], pool[0], pool[3]],
        );
    }

    #[test]
    fn reserve_batch_caps_at_four_distinct_new_ips() {
        let pool = [1, 2, 3, 3, 4, 5, 6, 7].map(|host| ep(host, 443));
        assert_eq!(
            reserve_batch(&pool, &pool[..2], pool[0], &HashMap::new(), Instant::now()),
            [pool[2], pool[4], pool[5], pool[6]],
        );
    }

    #[test]
    fn reserve_batch_skips_current_and_all_active_penalties_on_every_port() {
        let now = Instant::now();
        let current = ep(1, 500);
        let pool = [ep(1, 890), ep(2, 859), ep(2, 500)];
        let until = now + Duration::from_secs(90);
        let penalties = HashMap::from([(ep(2, 4500), until), (ep(2, 500), now)]);
        assert!(reserve_batch(&pool, &pool, current, &penalties, now).is_empty());
        assert!(reserve_batch(&[], &pool, current, &penalties, now).is_empty());
        assert_eq!(
            reserve_batch(&pool, &pool, current, &penalties, until),
            [pool[1]]
        );
    }

    #[test]
    fn reserve_batch_matches_mapped_ipv4_and_keeps_native_ipv6() {
        let now = Instant::now();
        let pool = [
            "[::ffff:192.0.2.1]:890",
            "[::ffff:192.0.2.2]:500",
            "[2001:db8::1]:4500",
            "[2001:db8::1]:859",
            "[2001:db8::2]:500",
        ]
        .map(|address| address.parse::<SocketAddr>().unwrap());
        let penalties = HashMap::from([(ep(2, 443), now + Duration::from_secs(1))]);
        assert_eq!(
            reserve_batch(&pool, &[pool[3]], ep(1, 500), &penalties, now),
            [pool[4], pool[2]],
        );
    }
}
