//! Bounded foreground check on a winning socket. No Android socket, DNS,
//! application packet, endpoint history entry or additional TUN is involved.
use super::{
    AwgTunnelConfig, AwgTunnelTelemetry, Initiations, RacedEndpoint, WarpCascadePhase, emit_log,
    endpoint_segment, mobile_batch, race_awg_endpoints, readiness,
};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::watch;

// A personal first group gets one isolated attempt through the first
// fresh-socket retry. All alternatives stay inside the existing race deadline.
const PERSONAL_START: Duration = Duration::from_millis(1150);
pub(super) const RACE_LIMIT: Duration =
    Duration::from_millis(super::PHASE1_DECOY_BURST_TIMEOUT_MS + 350);
const PRIMARY_GRACE: Duration = Duration::from_millis(120);
const CHECK_LIMIT: Duration = Duration::from_millis(1150);
const TOTAL_LIMIT: Duration = Duration::from_millis(2400);

/// Reorder a local copy once. Advancing by four on handshake failure will
/// still visit every displaced endpoint, including those from a profile.
pub(super) fn prepare(cfg: &AwgTunnelConfig, pool: &mut Vec<SocketAddr>, ranked: bool) -> bool {
    if cfg.multiple_profile_endpoints
        || !cfg.screen_on
        || !cfg.is_cloudflare_anycast
        || !cfg.allow_endpoint_fallback
    {
        return false;
    }
    // A previous handshake or penalty is not proof of working HTTPS on
    // this generation. Keep the ranked first group intact, including any
    // exclusions, and retain its bounded readiness and first-flight checks.
    if ranked {
        let defaults = AwgTunnelConfig::default_ru_endpoints();
        return cfg.endpoints.is_empty()
            && pool.len() == defaults.len()
            && defaults.iter().all(|ep| pool.contains(ep));
    }
    let Some(front) = mobile_batch::initial_batch(pool, ranked) else {
        return false;
    };
    pool.retain(|ep| !front.contains(ep));
    pool.splice(..0, front);
    true
}

/// Only the first established server in an eligible generation can use
/// startup recovery. An empty race is not a publication. The actual
/// application SYN-ACK is checked independently by HttpsRetries.
pub(super) fn take_first(eligible: &mut Option<u64>, generation: u64, remote: SocketAddr) -> bool {
    eligible.take() == Some(generation) && AwgTunnelConfig::default_ru_endpoints().contains(&remote)
}

/// Carry the unspent check across empty automatic races. take_first()
/// consumes the same generation token at publication, never at timeout.
pub(super) fn check_after_empty(
    cfg: &AwgTunnelConfig,
    eligible: Option<u64>,
    generation: u64,
    batch: &[SocketAddr],
) -> bool {
    if eligible != Some(generation)
        || !cfg.screen_on
        || !cfg.network_key.starts_with("cell_")
        || !cfg.is_cloudflare_anycast
        || !cfg.allow_endpoint_fallback
        || cfg.multiple_profile_endpoints
        || !cfg.endpoints.is_empty()
        || batch.is_empty()
    {
        return false;
    }
    let defaults = AwgTunnelConfig::default_ru_endpoints();
    batch.iter().all(|ep| defaults.contains(ep))
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Race {
    Personal,
    Preferred,
    Proven,
    Ranked,
    Deferred,
}

/// Give the head one bounded tie-break. For a proven automatic leader
/// all other candidates race equally, independent of their port.
pub(super) async fn first(
    cfg: &AwgTunnelConfig,
    batch: &[SocketAddr],
    phase: WarpCascadePhase,
    seed: u64,
    telemetry: &Arc<AwgTunnelTelemetry>,
    sent: &Initiations,
    order: Race,
) -> Option<RacedEndpoint> {
    let (preferred, others) = batch.split_at(1);
    let primary_port = AwgTunnelConfig::default_ru_endpoints().first()?.port();
    let (backup, rest): (Vec<_>, Vec<_>) = others
        .iter()
        .copied()
        .partition(|ep| order != Race::Proven && ep.port() == primary_port);
    let head = race_awg_endpoints(cfg, preferred, phase, seed, Arc::clone(telemetry), sent);
    let alt = race_awg_endpoints(
        cfg,
        &backup,
        phase,
        seed.wrapping_add(1),
        Arc::clone(telemetry),
        sent,
    );
    let tail = race_awg_endpoints(
        cfg,
        &rest,
        phase,
        seed.wrapping_add(1 + backup.len() as u64),
        Arc::clone(telemetry),
        sent,
    );
    tokio::pin!(head, alt, tail);
    let (mut leading, mut secondary, mut remaining) = (true, !backup.is_empty(), !rest.is_empty());
    if order == Race::Personal {
        // Do not initiate competing sessions for the same identity until
        // the saved point has had a chance to establish its own session.
        match tokio::time::timeout(PERSONAL_START, &mut head).await {
            Ok(Some(winner)) => return Some(winner),
            Ok(None) => leading = false,
            Err(_) => {} // keep polling the original head alongside the alternatives
        }
        if !leading && !secondary && !remaining {
            return None;
        }
    }
    // Personal already spent its grace. Never hold a usable alternative
    // for a second tie-break near the shared deadline.
    let mut best = None;
    let mut until = tokio::time::Instant::now();
    loop {
        tokio::select! {
            biased;
            winner = &mut head, if leading => {
                if winner.is_some() { return winner; }
                leading = false;
            }
            _ = tokio::time::sleep_until(until), if best.is_some() => return best,
            winner = &mut alt, if secondary => {
                secondary = false;
                if winner.is_some() {
                    if order == Race::Personal { return winner; }
                    if best.is_none() { until = tokio::time::Instant::now() + PRIMARY_GRACE; }
                    best = winner;
                    remaining = false;
                }
            }
            winner = &mut tail, if remaining => {
                remaining = false;
                if winner.is_some() {
                    if order == Race::Personal { return winner; }
                    until = tokio::time::Instant::now() + PRIMARY_GRACE;
                    best = winner;
                }
            }
        }
        if !leading && !secondary && !remaining {
            return best;
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct ProbeRoute {
    pub(super) verified_http: bool,
    pub(super) alternate: bool,
    local: Ipv4Addr,
    port: u16,
}

impl ProbeRoute {
    pub(super) fn verified_alternate(self) -> bool {
        self.alternate && self.verified_http
    }

    pub(super) fn follow_up(self) -> Option<readiness::Check> {
        readiness::Check::new(self.local, self.port)
    }

    #[cfg(test)]
    pub(super) fn test_result(mut self, alternate: bool, verified: bool) -> Self {
        self.alternate = alternate;
        self.verified_http = verified;
        self
    }

    pub(super) fn new(local: Ipv4Addr) -> Self {
        Self {
            verified_http: false,
            alternate: false,
            local,
            port: 20_000
                + (std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .subsec_nanos()
                    % 8000) as u16,
        }
    }

    fn matches(self, packet: &[u8], reply: bool) -> bool {
        if packet.len() < 40 || packet[9] != 6 || packet[0] >> 4 != 4 {
            return false;
        }
        let Some((6, tcp)) = endpoint_segment(packet) else {
            return false;
        };
        if tcp.len() < 20 {
            return false;
        }
        let (local, remote, sport, dport) = if reply {
            (16, 12, 2, 0)
        } else {
            (12, 16, 0, 2)
        };
        packet[local..local + 4] == self.local.octets()
            && packet[remote..remote + 4] == [1, 1, 1, 1]
            && tcp[sport..sport + 2] == self.port.to_be_bytes()
            && tcp[dport..dport + 2] == 443u16.to_be_bytes()
    }

    pub(super) fn reply(self, packet: &[u8]) -> bool {
        // An ICMP error only has to quote the original IP header and eight bytes.
        if packet.len() >= 56 && packet[0] >> 4 == 4 && packet[9] == 1 {
            let outer = usize::from(packet[0] & 15) * 4;
            if outer < 20 || !matches!(packet.get(outer), Some(3 | 11 | 12)) {
                return false;
            }
            let Some(inner) = packet.get(outer + 8..) else {
                return false;
            };
            if inner.len() < 28
                || inner[0] >> 4 != 4
                || inner[9] != 6
                || inner[12..16] != self.local.octets()
                || inner[16..20] != [1, 1, 1, 1]
            {
                return false;
            }
            let ip = usize::from(inner[0] & 15) * 4;
            return ip >= 20
                && inner.get(ip..ip + 2) == Some(self.port.to_be_bytes().as_slice())
                && inner.get(ip + 2..ip + 4) == Some(443u16.to_be_bytes().as_slice());
        }
        self.matches(packet, true)
    }

    pub(super) fn claimed_by_app(self, packet: &[u8]) -> bool {
        self.matches(packet, false)
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Evidence {
    Http,
    Timeout,
    Inconclusive,
    ScreenOff,
}

async fn flush(check: &mut readiness::Check, winner: &mut RacedEndpoint) -> Option<()> {
    while let Some(inner) = check.pop() {
        let wire = winner.2.encapsulate_data(&inner).ok()?;
        if winner.1.send(&wire).await.ok()? != wire.len() {
            return None;
        }
    }
    Some(())
}

async fn exchange(
    check: &mut readiness::Check,
    winner: &mut RacedEndpoint,
    route: ProbeRoute,
) -> Evidence {
    let mut buf = [0; 2048];
    loop {
        let status = check.poll();
        if flush(check, winner).await.is_none() {
            return Evidence::Inconclusive;
        }
        match status {
            readiness::Status::Http => return Evidence::Http,
            readiness::Status::Inconclusive => return Evidence::Inconclusive,
            readiness::Status::Pending => {}
        }
        tokio::select! {
            result = winner.1.recv(&mut buf) => {
                let Ok(n) = result else { return Evidence::Inconclusive };
                if let Ok(Some(packet)) = winner.2.decapsulate_data(&buf[..n])
                    && route.reply(&packet)
                {
                    check.push(packet);
                }
            }
            () = tokio::time::sleep(Duration::from_millis(20)) => {}
        }
    }
}

async fn verify(
    winner: &mut RacedEndpoint,
    route: ProbeRoute,
    screen: &mut watch::Receiver<bool>,
    remaining: Duration,
) -> Evidence {
    if !*screen.borrow() {
        return Evidence::ScreenOff;
    }
    if remaining.is_zero() {
        return Evidence::Inconclusive;
    }
    let Some(mut check) = route.follow_up() else {
        return Evidence::Inconclusive;
    };
    let outcome = tokio::select! {
        biased;
        _ = screen.wait_for(|on| !*on) => Evidence::ScreenOff,
        result = tokio::time::timeout(remaining.min(CHECK_LIMIT), exchange(&mut check, winner, route)) => {
            result.unwrap_or(Evidence::Timeout)
        }
    };
    check.abort();
    let _ = tokio::time::timeout(Duration::from_millis(15), flush(&mut check, winner)).await;
    outcome
}

/// A single, already established measurement socket. This never updates
/// endpoint history or counts the diagnostic response as application data.
pub(super) async fn personal_http_ms(
    local: Ipv4Addr,
    winner: &mut RacedEndpoint,
    remaining: Duration,
) -> u32 {
    let (_tx, mut screen) = watch::channel(true);
    let route = ProbeRoute::new(local);
    let started = Instant::now();
    if verify(winner, route, &mut screen, remaining).await == Evidence::Http {
        return started.elapsed().as_millis().clamp(1, u32::MAX as u128) as u32;
    }
    0
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn select(
    cfg: &AwgTunnelConfig,
    batch: &[SocketAddr],
    phase: WarpCascadePhase,
    seed: u64,
    telemetry: &Arc<AwgTunnelTelemetry>,
    sent: &Initiations,
    mut screen: watch::Receiver<bool>,
    order: Race,
) -> (Option<RacedEndpoint>, Option<ProbeRoute>) {
    let race = async {
        if matches!(order, Race::Personal | Race::Preferred | Race::Proven) {
            first(cfg, batch, phase, seed, telemetry, sent, order).await
        } else {
            race_awg_endpoints(cfg, batch, phase, seed, Arc::clone(telemetry), sent).await
        }
    };
    // A follow-up batch retains its existing handshake deadline, with no
    // extra tie-break or network checks until a socket actually succeeds.
    let winner = if order == Race::Deferred {
        race.await
    } else {
        tokio::time::timeout(RACE_LIMIT, race).await.ok().flatten()
    };
    let Some(mut winner) = winner else {
        return (None, None);
    };
    let builtins = AwgTunnelConfig::default_ru_endpoints();
    if !*screen.borrow() || !builtins.contains(&winner.0) {
        return (Some(winner), None);
    }
    let started = Instant::now();
    let mut route = ProbeRoute::new(cfg.address_v4);
    let result = verify(&mut winner, route, &mut screen, CHECK_LIMIT).await;
    route.verified_http = result == Evidence::Http;
    emit_log(
        0,
        &format!(
            "vela-awg: mobile_check attempt=1 result={result:?} elapsed_ms={}",
            started.elapsed().as_millis()
        ),
    );
    if result == Evidence::Timeout && *screen.borrow() {
        let remaining: Vec<_> = batch
            .iter()
            .copied()
            .filter(|ep| ep.ip() != winner.0.ip() && builtins.contains(ep))
            .collect();
        if !remaining.is_empty() {
            // No simultaneous data-bearing sessions. Do not lose the original
            // established socket when the alternate handshake is unavailable.
            let limit = TOTAL_LIMIT
                .saturating_sub(started.elapsed())
                .min(Duration::from_millis(800));
            let alternate = tokio::select! {
                biased;
                _ = screen.wait_for(|on| !*on) => None,
                next = tokio::time::timeout(limit, race_awg_endpoints(
                    cfg, &remaining, phase, seed.wrapping_add(5), Arc::clone(telemetry), sent
                )) => next.ok().flatten(),
            };
            if let Some(other) = alternate {
                winner = other;
                let budget = TOTAL_LIMIT.saturating_sub(started.elapsed());
                let status = verify(&mut winner, route, &mut screen, budget).await;
                route.alternate = true;
                route.verified_http = status == Evidence::Http;
                emit_log(
                    0,
                    &format!(
                        "vela-awg: mobile_check attempt=2 result={status:?} elapsed_ms={}",
                        started.elapsed().as_millis()
                    ),
                );
            }
        }
    }
    (Some(winner), Some(route))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{MockWgResponder, generate_x25519_keypair};
    use tokio::net::UdpSocket;

    #[test]
    fn returning_mobile_keeps_ranking_and_checks_first_group() {
        let mut cfg = super::super::tests::cloudflare_test_config();
        cfg.endpoints.clear();
        let mut pool = AwgTunnelConfig::default_ru_endpoints();
        pool.swap(0, 5);
        let before = pool.clone();
        assert!(prepare(&cfg, &mut pool, true));
        assert_eq!(pool, before);
        for case in 0..5 {
            let mut profile = cfg.clone();
            match case {
                0 => profile.screen_on = false,
                1 => profile.allow_endpoint_fallback = false,
                2 => profile.is_cloudflare_anycast = false,
                3 => profile.multiple_profile_endpoints = true,
                _ => profile.endpoints = pool.clone(),
            }
            assert!(!prepare(&profile, &mut pool, true));
            assert_eq!(pool, before);
        }
        pool.pop();
        assert!(!prepare(&cfg, &mut pool, true));
    }

    #[test]
    fn mobile_order_preserves_profiles_policies_and_active_history() {
        let defaults = AwgTunnelConfig::default_ru_endpoints();
        let mut cfg = super::super::tests::cloudflare_test_config();
        cfg.endpoints = defaults.clone();
        for case in 0..5 {
            let mut profile = cfg.clone();
            match case {
                0 => profile.screen_on = false,
                1 => profile.allow_endpoint_fallback = false,
                2 => profile.is_cloudflare_anycast = false,
                3 => profile.multiple_profile_endpoints = true,
                _ => profile.endpoints.clear(),
            }
            let mut pool = defaults.clone();
            // The ranked pool remains untouched, but is still checked.
            assert_eq!(prepare(&profile, &mut pool, case == 4), case == 4);
            assert_eq!(pool, defaults);
        }
        let mut pool = defaults.clone();
        assert!(prepare(&cfg, &mut pool, false));
        assert_eq!(cfg.endpoints, defaults);
        assert_eq!(pool.len(), defaults.len());
        assert!(defaults.iter().all(|ep| pool.contains(ep)));
        assert_eq!(pool[0], defaults[0]);
    }

    #[test]
    fn empty_mobile_group_defers_check_only_until_first_automatic_publication() {
        let mut cfg = super::super::tests::cloudflare_test_config();
        cfg.endpoints.clear();
        cfg.network_key = "cell_33".into();
        let mut pool = AwgTunnelConfig::default_ru_endpoints();
        let generation = 33;
        let mut eligible = prepare(&cfg, &mut pool, false).then_some(generation);
        let batch = &pool[4..8];
        let before = batch.to_vec();
        assert!(check_after_empty(&cfg, eligible, generation, batch));
        assert_eq!(batch, before.as_slice());
        assert!(!check_after_empty(&cfg, eligible, generation + 1, batch));
        assert!(!check_after_empty(&cfg, eligible, generation, &[]));
        let foreign = "192.0.2.1:500".parse().unwrap();
        assert!(!check_after_empty(&cfg, eligible, generation, &[foreign]));
        for case in 0..6 {
            let mut denied = cfg.clone();
            match case {
                0 => denied.endpoints = vec![batch[0]],
                1 => denied.allow_endpoint_fallback = false,
                2 => denied.multiple_profile_endpoints = true,
                3 => denied.screen_on = false,
                4 => denied.is_cloudflare_anycast = false,
                _ => denied.network_key = "wifi_33".into(),
            }
            assert!(!check_after_empty(&denied, eligible, generation, batch));
        }
        // Another empty race still consumes no slot. A publication consumes it.
        assert!(check_after_empty(&cfg, eligible, generation, &pool[8..12]));
        assert!(take_first(&mut eligible, generation, pool[10]));
        assert!(!check_after_empty(&cfg, eligible, generation, batch));
    }

    #[test]
    fn mobile_startup_recovery_consumes_first_publication_not_first_batch() {
        let mut cfg = super::super::tests::cloudflare_test_config();
        cfg.endpoints = AwgTunnelConfig::default_ru_endpoints();
        let mut pool = cfg.endpoints.clone();
        assert!(prepare(&cfg, &mut pool, false));
        let generation = 7;
        let mut eligible = Some(generation);
        // No winner in the first batch. Publish the next batch's winner.
        assert!(take_first(&mut eligible, generation, pool[4]));
        assert!(!take_first(&mut eligible, generation, pool[5]));
        let mut eligible = Some(generation);
        assert!(!take_first(&mut eligible, generation + 1, pool[4]));
        assert!(!take_first(&mut eligible, generation, pool[4]));
        let mut eligible = Some(generation);
        let explicit = SocketAddr::from(([192, 0, 2, 1], 500));
        assert!(!take_first(&mut eligible, generation, explicit));
        assert!(!take_first(&mut eligible, generation, pool[4]));
    }

    #[test]
    fn mobile_filter_checks_both_addresses_and_ports_and_icmp_quote() {
        let r = ProbeRoute {
            verified_http: false,
            alternate: false,
            local: Ipv4Addr::new(172, 16, 0, 2),
            port: 22001,
        };
        let mut p = [0u8; 40];
        p[0] = 0x45;
        p[3] = 40;
        p[9] = 6;
        p[12..16].copy_from_slice(&r.local.octets());
        p[16..20].copy_from_slice(&[1, 1, 1, 1]);
        p[20..22].copy_from_slice(&r.port.to_be_bytes());
        p[22..24].copy_from_slice(&443u16.to_be_bytes());
        p[32] = 0x50;
        assert!(r.claimed_by_app(&p));
        assert!(!r.reply(&p));
        let mut icmp = [0u8; 56];
        icmp[0] = 0x45;
        icmp[9] = 1;
        icmp[20] = 3;
        icmp[28..].copy_from_slice(&p[..28]);
        assert!(r.reply(&icmp));
        icmp[48] ^= 1;
        assert!(!r.reply(&icmp));
        p[12..20].rotate_left(4);
        p[20..24].rotate_left(2);
        assert!(r.reply(&p));
        assert!(!r.claimed_by_app(&p));
        for index in [9, 12, 16, 20, 22] {
            let mut other = p;
            other[index] ^= 1;
            assert!(!r.reply(&other));
        }
        for len in 0..p.len() {
            assert!(!r.reply(&p[..len]));
        }
    }

    #[tokio::test]
    async fn personal_first_attempt_is_isolated_but_a_silent_head_keeps_the_backup() {
        for responds in [true, false] {
            let mut cfg = super::super::tests::cloudflare_test_config();
            let (private, public) = generate_x25519_keypair();
            let (peer, remote) = generate_x25519_keypair();
            cfg.local_private_key = private;
            cfg.peer_public_key = remote;
            cfg.disable_junk = true;
            cfg.disable_i1_decoy = true;
            let head = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let alt = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let batch = [head.local_addr().unwrap(), alt.local_addr().unwrap()];
            let (_tx, rx) = watch::channel(true);
            let telemetry = Arc::new(AwgTunnelTelemetry::default());
            let sent = Initiations::default();
            let respond = async {
                let mut buf = [0; 2048];
                let (n, src) = head.recv_from(&mut buf).await.unwrap();
                if responds {
                    tokio::time::sleep(Duration::from_millis(180)).await;
                }
                let (socket, n, src) = if responds {
                    (&head, n, src)
                } else {
                    let (n, src) = alt.recv_from(&mut buf).await.unwrap();
                    (&alt, n, src)
                };
                let mut server = MockWgResponder::new(peer, public, 0, 0, 1, 2, 4);
                let reply = server.handle_initiation(&buf[..n]).unwrap();
                socket.send_to(&reply, src).await.unwrap();
            };
            let race = select(&cfg, &batch, WarpCascadePhase::Phase0Standard, 123,
                &telemetry, &sent, rx, Race::Personal);
            let ((winner, _), ()) = tokio::time::timeout(Duration::from_secs(3), async {
                tokio::join!(race, respond)
            }).await.unwrap();
            assert_eq!(winner.unwrap().0, batch[usize::from(!responds)]);
            assert_eq!(sent.snapshot().contains(&batch[1]), !responds);
        }
    }

    #[tokio::test]
    async fn mobile_parallel_race_grants_a_short_tie_break_but_does_not_wait_for_silence() {
        for (order, replies) in [
            (Race::Preferred, true),
            (Race::Preferred, false),
            (Race::Proven, true),
            (Race::Proven, false),
        ] {
            let mut cfg = super::super::tests::cloudflare_test_config();
            let (client_private, client_public) = generate_x25519_keypair();
            let (server_private, server_public) = generate_x25519_keypair();
            cfg.local_private_key = client_private;
            cfg.peer_public_key = server_public;
            cfg.disable_junk = true;
            cfg.disable_i1_decoy = true;
            let primary = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let backup = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let batch = [primary.local_addr().unwrap(), backup.local_addr().unwrap()];
            let (_tx, rx) = watch::channel(true);
            let telemetry = Arc::new(AwgTunnelTelemetry::default());
            let respond = async {
                for (socket, is_primary) in [(&backup, false), (&primary, true)] {
                    let mut buf = [0u8; 2048];
                    let (n, src) = socket.recv_from(&mut buf).await.unwrap();
                    if is_primary && !replies {
                        break;
                    }
                    let mut peer =
                        MockWgResponder::new(server_private, client_public, 0, 0, 1, 2, 4);
                    let answer = peer.handle_initiation(&buf[..n]).unwrap();
                    if is_primary {
                        tokio::time::sleep(Duration::from_millis(15)).await;
                    }
                    socket.send_to(&answer, src).await.unwrap();
                }
            };
            let sent = Initiations::default();
            let timed = async {
                tokio::join!(
                    select(
                        &cfg,
                        &batch,
                        WarpCascadePhase::Phase0Standard,
                        123,
                        &telemetry,
                        &sent,
                        rx,
                        order,
                    ),
                    respond
                )
            };
            let ((winner, route), ()) = tokio::time::timeout(Duration::from_millis(1100), timed)
                .await
                .unwrap();
            assert_eq!(winner.unwrap().0, batch[usize::from(!replies)]);
            assert!(sent.snapshot().contains(&batch[usize::from(!replies)]));
            assert!(route.is_none());
            assert!(
                !telemetry
                    .connected
                    .load(std::sync::atomic::Ordering::Relaxed)
            );
        }
    }
}
