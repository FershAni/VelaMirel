use super::AwgTunnelConfig;
use std::net::{IpAddr, SocketAddr};

fn same_v4_prefix(a: SocketAddr, b: SocketAddr, octets: usize) -> bool {
    match (a.ip().to_canonical(), b.ip().to_canonical()) {
        (IpAddr::V4(x), IpAddr::V4(y)) => x.octets()[..octets] == y.octets()[..octets],
        _ => false,
    }
}

/// One unranked mobile race. Keep the profile intact for subsequent attempts.
pub(super) fn initial_batch(pool: &[SocketAddr], ranked: bool) -> Option<Vec<SocketAddr>> {
    if ranked {
        return None;
    }
    let (&first, rest) = pool.split_first()?;
    let defaults = AwgTunnelConfig::default_ru_endpoints();
    // The FFI prepends explicit endpoints, then appends missing defaults in order.
    // Defer to the original race if there may be more than one explicit choice.
    if rest.iter().ne(defaults.iter().filter(|&&ep| ep != first)) {
        return None;
    }

    let primary = *defaults.first()?;
    let mut batch = Vec::with_capacity(4);
    batch.push(first);
    for port in [500, 4500, 1014] {
        // Prefer the other /16 for the first two ports and keep a distinct
        // /24 available for the final alternative on the primary network.
        let candidate = rest
            .iter()
            .copied()
            .filter(|ep| ep.port() == port)
            .filter(|&ep| !batch.iter().any(|&used| same_v4_prefix(ep, used, 3)))
            .min_by_key(|&ep| same_v4_prefix(ep, primary, 2))?;
        batch.push(candidate);
    }
    Some(batch)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check_batch(pool: &[SocketAddr]) -> Vec<SocketAddr> {
        let batch = initial_batch(pool, false).unwrap();
        assert_eq!(batch.len(), 4);
        assert_eq!(batch[0], pool[0]);
        for (i, &ep) in batch.iter().enumerate() {
            assert!(pool.contains(&ep));
            for &previous in &batch[..i] {
                assert_ne!(ep.ip().to_canonical(), previous.ip().to_canonical());
                assert!(!same_v4_prefix(ep, previous, 3));
            }
        }
        batch
    }

    #[test]
    fn default_mobile_race_spans_four_subnets_and_three_ports() {
        let pool = AwgTunnelConfig::default_ru_endpoints();
        let batch = check_batch(&pool);
        assert_eq!(
            batch.iter().map(SocketAddr::port).collect::<Vec<_>>(),
            [1014, 500, 4500, 1014]
        );
        assert!(same_v4_prefix(batch[1], batch[2], 2));
        assert!(same_v4_prefix(batch[0], batch[3], 2));
        assert!(!same_v4_prefix(batch[0], batch[1], 2));
    }

    #[test]
    fn explicit_endpoint_keeps_first_place_even_when_already_in_the_pool() {
        let defaults = AwgTunnelConfig::default_ru_endpoints();
        let extra = [
            SocketAddr::from(([192, 0, 2, 1], 51820)),
            "[2001:db8::1]:51820".parse().unwrap(),
            SocketAddr::new(defaults[1].ip(), 51820),
        ];
        for first in defaults.iter().copied().chain(extra) {
            let mut pool = vec![first];
            pool.extend(defaults.iter().copied().filter(|&ep| ep != first));
            check_batch(&pool);
        }
    }

    #[test]
    fn ranked_partial_duplicate_and_ambiguous_pools_are_untouched() {
        let mut pool = AwgTunnelConfig::default_ru_endpoints();
        assert!(initial_batch(&pool, true).is_none());
        assert!(initial_batch(&[], false).is_none());
        assert!(initial_batch(&pool[..1], false).is_none());
        assert!(initial_batch(&pool[1..], false).is_none());
        pool.swap(2, 3);
        assert!(initial_batch(&pool, false).is_none());
        pool.swap(2, 3);
        pool.insert(0, pool[1]);
        assert!(initial_batch(&pool, false).is_none());
        pool.remove(0);
        pool.insert(0, SocketAddr::from(([192, 0, 2, 1], 51820)));
        pool.insert(0, SocketAddr::from(([192, 0, 2, 2], 51820)));
        assert!(initial_batch(&pool, false).is_none());
    }
}
