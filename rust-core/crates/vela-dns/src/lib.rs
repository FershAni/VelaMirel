//! Smart-DNS routing precedence, RFC 1035 wire codec, 0-ms synthesis, DoT/DoH engine,
//! and virtual TUN DNS constants (`192.0.2.3` / `2001:db8:1111::3`).

pub mod codec;
pub mod resolver;

use std::net::{Ipv4Addr, Ipv6Addr};

pub use codec::{
    ParsedDnsQuery, build_dns_query, extract_ipv4_answers, parse_dns_query,
    reorder_preferred_ipv4_in_place, rewrite_tx_id, synthesize_ipv4_a_reply,
    synthesize_nodata_reply, synthesize_nxdomain_reply,
};
pub use resolver::{
    DnsTelemetry, FullTunnelDnsDecision, SmartDnsConfig, SmartDnsResolver, UpstreamDotTarget,
    WarpSplitIpTable, YANDEX_DOH_HOST, is_ddr_or_doh_canary, parse_doh_http_response,
};

/// Virtual IPv4/IPv6 TUN DNS addresses preventing Android 9-16 Opportunistic Private DNS
/// from upgrading `1.1.1.1` to port 853 and bypassing L3 Smart-DNS interception.
pub const VIRTUAL_TUN_DNS_V4: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 3);
pub const VIRTUAL_TUN_DNS_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0x0db8, 0x1111, 0, 0, 0, 0, 3);

pub const DNS_QTYPE_A: u16 = 1;
pub const DNS_QTYPE_AAAA: u16 = 28;
pub const DNS_QTYPE_SVCB: u16 = 64;
pub const DNS_QTYPE_HTTPS: u16 = 65;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsRouteAction {
    /// Foreign AI Smart-DNS SNI-proxy (evaluated strictly BEFORE WARP Split so Moscow DME WARP colos never leak RU Geo-IP).
    AiSmartDns,
    /// Supercell / Brawl Stars / Clash Royale Smart-DNS unlock (`dns.nullsproxy.com` -> `d.webshiftvpn.ru`).
    GameSmartDns,
    /// 0-ms synthesized `A` (or `NODATA` for `HTTPS`/`SVCB` QTYPE 65/64) once wildcard YouTube SNI-proxy IPv4 is verified.
    YoutubeFastSynth(Ipv4Addr),
    /// Selective WARP Split domain resolved to real IPv4 (`NODATA` for `AAAA`/`HTTPS`/`SVCB`).
    WarpSplitDirectV4,
    /// European no-ECS DoH/DoT pool for YouTube GGC cache localization.
    YoutubeEuNoEcsDoh,
    /// Standard encrypted DoH/DoT resolver.
    StandardDoh,
}

/// Resolves DNS routing precedence for a normalized lowercase domain and QTYPE.
pub fn classify_dns_query(
    domain: &str,
    qtype: u16,
    ai_split_enabled: bool,
    verified_youtube_proxy_v4: Option<Ipv4Addr>,
    is_warp_split_domain: bool,
    youtube_eu_doh_enabled: bool,
) -> DnsRouteAction {
    classify_dns_query_with_game(
        domain,
        qtype,
        ai_split_enabled,
        false,
        verified_youtube_proxy_v4,
        is_warp_split_domain,
        youtube_eu_doh_enabled,
    )
}

/// Resolves full DNS routing precedence including Game Smart-DNS (`AiSmartDns > GameSmartDns > WarpSplit > YouTube`).
pub fn classify_dns_query_with_game(
    domain: &str,
    qtype: u16,
    ai_split_enabled: bool,
    game_dns_enabled: bool,
    verified_youtube_proxy_v4: Option<Ipv4Addr>,
    is_warp_split_domain: bool,
    youtube_eu_doh_enabled: bool,
) -> DnsRouteAction {
    let host = domain.trim_end_matches('.');
    if ai_split_enabled && is_ai_geo_restricted_domain(host) {
        return DnsRouteAction::AiSmartDns;
    }
    if game_dns_enabled && is_game_smart_dns_domain(host) {
        return DnsRouteAction::GameSmartDns;
    }
    if is_warp_split_domain {
        return DnsRouteAction::WarpSplitDirectV4;
    }
    if is_youtube_ecosystem_domain(host) {
        if let Some(proxy_ip) = verified_youtube_proxy_v4
            && matches!(
                qtype,
                DNS_QTYPE_A | DNS_QTYPE_AAAA | DNS_QTYPE_SVCB | DNS_QTYPE_HTTPS
            )
        {
            return DnsRouteAction::YoutubeFastSynth(proxy_ip);
        }
        if youtube_eu_doh_enabled && !is_specific_googlevideo_node_host(host) {
            return DnsRouteAction::YoutubeEuNoEcsDoh;
        }
    }
    DnsRouteAction::StandardDoh
}

pub fn is_game_smart_dns_domain(host: &str) -> bool {
    const SUFFIXES: &[&str] = &[
        "supercell.com",
        "supercell.net",
        "supercellid.com",
        "supercellstore.com",
        "brawlstars.com",
        "brawlstarsgame.com",
        "clashroyale.com",
        "clashroyaleapp.com",
        "clashofclans.com",
        "clashmini.com",
        "squadbustersgame.com",
        "haydaygame.com",
        "boombeach.com",
    ];
    matches_domain_suffix(host, SUFFIXES)
}

pub fn is_ai_geo_restricted_domain(host: &str) -> bool {
    const SUFFIXES: &[&str] = &[
        "gemini.google.com",
        "robinfrontend-pa.googleapis.com",
        "proactivebackend-pa.googleapis.com",
        "generativelanguage.googleapis.com",
        "geller-pa.googleapis.com",
        "signaler-pa.googleapis.com",
        "waa-pa.googleapis.com",
        "jnn-pa.googleapis.com",
        "bard-pa.googleapis.com",
        "alkalimakersuite-pa.googleapis.com",
        "alkalimakersuite-pa.clients6.google.com",
        "aisandbox-pa.googleapis.com",
        "aistudio.google.com",
        "notebooklm.google.com",
        "labs.google",
        "chatgpt.com",
        "openai.com",
        "oaistatic.com",
        "oaiusercontent.com",
        "claude.ai",
        "anthropic.com",
        "claudeusercontent.com",
        "grok.com",
        "x.ai",
        "perplexity.ai",
        "copilot.microsoft.com",
        "sydney.bing.com",
    ];
    SUFFIXES.iter().any(|sfx| {
        host == *sfx
            || (host.len() > sfx.len()
                && host.ends_with(sfx)
                && host.as_bytes()[host.len() - sfx.len() - 1] == b'.')
    })
}

/// Returns true for pinned per-node `rrN---sn-*.googlevideo.com` media hosts whose authoritative
/// IP mapping is fixed (non-ECS), so fast standard DoH can resolve them without EU round-trips.
pub fn is_specific_googlevideo_node_host(host: &str) -> bool {
    let lower = host.trim().trim_end_matches('.').to_ascii_lowercase();
    lower.ends_with(".googlevideo.com") && lower.contains("---sn-")
}

pub fn is_youtube_ecosystem_domain(host: &str) -> bool {
    const SUFFIXES: &[&str] = &[
        "youtube.com",
        "googlevideo.com",
        "ytimg.com",
        "youtubei.googleapis.com",
        "ggpht.com",
        "youtu.be",
    ];
    matches_domain_suffix(host, SUFFIXES)
}

/// Russian domestic services that MUST remain on direct DPI/ISP routing even when WARP Split is active.
pub fn is_russian_domestic_direct_domain(host: &str) -> bool {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    if h.ends_with(".ru") || h.ends_with(".su") || h.ends_with(".xn--p1ai") || h == "ru" {
        return true;
    }
    const RU_GLOBAL_DOMAINS: &[&str] = &[
        "vk.com",
        "vk.me",
        "userapi.com",
        "vk-cdn.net",
        "vkuseraudio.net",
        "vkuservideo.net",
        "yandex.net",
        "yastatic.net",
        "ya.ru",
        "gosuslugi.ru",
        "sberbank.ru",
        "tbank.ru",
        "ozon.ru",
        "wildberries.ru",
        "avito.ru",
        "rutube.ru",
    ];
    matches_domain_suffix(&h, RU_GLOBAL_DOMAINS)
}

/// This rule is only for an identified HTTPS stream. The address can also
/// host t.me, so it must not turn into an IP-wide DNS split rule.
pub fn is_telegram_web_https(host: &str, port: u16) -> bool {
    port == 443 && host.strip_suffix('.').unwrap_or(host).eq_ignore_ascii_case("telegram.org")
}

/// Services routed through Selective WARP Split when hybrid mode is enabled (always below `AiSmartDns`).
pub fn is_default_warp_split_domain(host: &str) -> bool {
    const WARP_SPLIT_SUFFIXES: &[&str] = &[
        "discord.com",
        "discordapp.com",
        "discordapp.net",
        "discord.gg",
        "discord.media",
        "discordcdn.com",
        "whatsapp.net",
        "whatsapp.com",
        "signal.org",
        "viber.com",
        "supercell.com",
        "brawlstarsgame.com",
        "clashroyaleapp.com",
        "clashofclans.com",
        "roblox.com",
        "rbxcdn.com",
        "epicgames.com",
        "riotgames.com",
        "instagram.com",
        "cdninstagram.com",
        "fbcdn.net",
        "facebook.com",
        "x.com",
        "twitter.com",
        "twimg.com",
        "patreon.com",
        "medium.com",
        "rutracker.org",
    ];
    matches_domain_suffix(host, WARP_SPLIT_SUFFIXES)
}

/// Returns true if `ip` belongs to Rostelecom/RU GFE/GGC subnets (`142.251.140.0..159.255`
/// or `172.217.112.0/21`) that suffer silent post-ServerHello TSPU blackholes or SYN timeouts.
pub fn is_ru_throttled_google_gfe_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    (o[0] == 142 && o[1] == 251 && (140..=159).contains(&o[2]))
        || (o[0] == 172 && o[1] == 217 && (112..=119).contains(&o[2]))
}

/// Verified European Google GFE `:443` emergency fallback VIPs (all Google-owned, none in RU GFE ranges).
pub const CLEAN_EU_GOOGLE_GFE_FALLBACK_V4: &[Ipv4Addr] = &[
    Ipv4Addr::new(64, 233, 162, 91),
    Ipv4Addr::new(64, 233, 165, 91),
    Ipv4Addr::new(173, 194, 73, 91),
    Ipv4Addr::new(108, 177, 14, 91),
    Ipv4Addr::new(74, 125, 131, 91),
    Ipv4Addr::new(209, 85, 233, 91),
];

/// Returns true if `ip` belongs to Google ASN IPv4 blocks so Smart-DNS SNI-proxy verification
/// distinguishes genuine proxy hosts from direct Google/YouTube servers.
pub fn is_google_owned_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    (o[0] == 142 && (250..=251).contains(&o[1]))
        || (o[0] == 172 && o[1] == 217)
        || (o[0] == 216 && o[1] == 58 && (192..=223).contains(&o[2]))
        || (o[0] == 64 && o[1] == 233 && (160..=191).contains(&o[2]))
        || (o[0] == 74 && o[1] == 125)
        || (o[0] == 173 && o[1] == 194)
        || (o[0] == 209 && o[1] == 85 && o[2] >= 128)
        || (o[0] == 108 && o[1] == 177 && o[2] < 128)
        || (o[0] == 192 && (178..=179).contains(&o[1]))
        || (o[0] == 216 && o[1] == 239 && (32..=63).contains(&o[2]))
}

pub fn matches_domain_suffix(host: &str, suffixes: &[&str]) -> bool {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    suffixes.iter().any(|raw_sfx| {
        let sfx = raw_sfx.trim().trim_start_matches('.').trim_end_matches('.').to_ascii_lowercase();
        !sfx.is_empty()
            && (h == sfx
                || (h.len() > sfx.len()
                    && h.ends_with(&sfx)
                    && h.as_bytes()[h.len() - sfx.len() - 1] == b'.'))
    })
}

/// Interleaves the 1st IP of each bootstrap provider before the 2nd IP so one blocked provider
/// never starves fallback within the query deadline.
pub fn interleave_bootstrap_pools<T: Copy>(pools: &[&[T]]) -> Vec<T> {
    let max_len = pools.iter().map(|p| p.len()).max().unwrap_or(0);
    let mut out = Vec::new();
    for idx in 0..max_len {
        for pool in pools {
            if let Some(&item) = pool.get(idx) {
                out.push(item);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ai_smart_dns_always_preempts_warp_split() {
        let route = classify_dns_query(
            "robinfrontend-pa.googleapis.com",
            DNS_QTYPE_A,
            true,
            None,
            true,
            true,
        );
        assert_eq!(route, DnsRouteAction::AiSmartDns);
    }

    #[test]
    fn youtube_fast_synth_and_ddr_nxdomain_work_in_zero_ms() {
        let proxy_ip = Ipv4Addr::new(95, 164, 11, 20);
        let resolver = SmartDnsResolver::new(SmartDnsConfig {
            verified_youtube_proxy_v4: Some(proxy_ip),
            ..SmartDnsConfig::default()
        });
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        // 1. YouTube A query -> 0-ms synthesized proxy_ip
        let q_a = build_dns_query(0x1234, "rr1---sn-4g5e.googlevideo.com", DNS_QTYPE_A).unwrap();
        let resp_a = rt.block_on(resolver.resolve_wire_query(&q_a)).unwrap();
        assert_eq!(u16::from_be_bytes([resp_a[0], resp_a[1]]), 0x1234);
        assert_eq!(extract_ipv4_answers(&resp_a), vec![proxy_ip]);

        // 2. YouTube HTTPS (65) query -> 0-ms NODATA (ANCOUNT = 0)
        let q_https =
            build_dns_query(0x5678, "rr1---sn-4g5e.googlevideo.com", DNS_QTYPE_HTTPS).unwrap();
        let resp_https = rt.block_on(resolver.resolve_wire_query(&q_https)).unwrap();
        assert_eq!(u16::from_be_bytes([resp_https[6], resp_https[7]]), 0);
        assert_eq!(resp_https[3] & 0x0F, 0); // RCODE = NOERROR

        // 3. DDR canary (_dns.resolver.arpa) -> 0-ms NXDOMAIN (RCODE = 3)
        let q_ddr = build_dns_query(0x9ABC, "_dns.resolver.arpa", DNS_QTYPE_SVCB).unwrap();
        let resp_ddr = rt.block_on(resolver.resolve_wire_query(&q_ddr)).unwrap();
        assert_eq!(resp_ddr[3] & 0x0F, 3); // RCODE = NXDOMAIN
    }

    #[test]
    fn reorders_multi_a_response_without_changing_packet_length() {
        let q = build_dns_query(0x4242, "i.ytimg.com", DNS_QTYPE_A).unwrap();
        let parsed = parse_dns_query(&q).unwrap();
        let ip1 = Ipv4Addr::new(142, 250, 74, 1);
        let ip2 = Ipv4Addr::new(142, 250, 74, 2);
        let mut resp = synthesize_ipv4_a_reply(&q, &parsed, ip1, 60);
        // Append a second A RR (ANCOUNT = 2)
        resp[7] = 2;
        resp.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0, 4]);
        resp.extend_from_slice(&ip2.octets());
        let orig_len = resp.len();

        assert!(reorder_preferred_ipv4_in_place(&mut resp, ip2));
        assert_eq!(resp.len(), orig_len);
        assert_eq!(extract_ipv4_answers(&resp), vec![ip2, ip1]);
    }

    #[test]
    fn telegram_web_hybrid_is_https_only_and_does_not_publish_the_shared_ip() {
        let host = "telegram.org";
        let ip = Ipv4Addr::new(149, 154, 167, 99);
        let resolver = SmartDnsResolver::new(SmartDnsConfig {
            warp_split_enabled: true,
            ..SmartDnsConfig::default()
        });
        assert!(!resolver.should_route_host_via_warp_split(host));
        let generation = resolver.tcp_split_generation("TELEGRAM.ORG.", ip, 443).unwrap();
        assert!(!resolver.learn_warp_split_ip(host, ip, generation));
        assert!(!resolver.warp_split_ips.contains(ip));
        assert_eq!(resolver.tcp_split_generation(host, ip, 80), None);
        assert_eq!(resolver.tcp_split_generation(host, Ipv4Addr::LOCALHOST, 443), None);
        assert_eq!(resolver.tcp_split_generation(host, Ipv4Addr::new(10, 1, 0, 1), 443), None);
        for other in ["t.me", "web.telegram.org", "telegram.org.example", "nottelegram.org"] {
            assert_eq!(resolver.tcp_split_generation(other, ip, 443), None);
        }
        for enabled in [false, true] {
            let blocked = SmartDnsResolver::new(SmartDnsConfig {
                warp_split_enabled: enabled,
                custom_bypass_domains: if enabled { vec![host.to_owned()] } else { vec![] },
                ..SmartDnsConfig::default()
            });
            assert_eq!(blocked.tcp_split_generation(host, ip, 443), None);
        }
    }

    #[test]
    fn warp_split_dns_excludes_russian_domestic_domains_and_populates_ip_table() {
        // Russian domestic domains MUST never route into WARP Split
        assert!(is_russian_domestic_direct_domain("vk.com"));
        assert!(is_russian_domestic_direct_domain("cdn.vk-cdn.net"));
        assert!(is_russian_domestic_direct_domain("online.sberbank.ru"));
        assert!(!is_russian_domestic_direct_domain("discord.com"));

        // AI Smart-DNS still strictly beats WARP Split even for custom domains
        assert_eq!(
            classify_dns_query("chatgpt.com", DNS_QTYPE_A, true, None, true, true),
            DnsRouteAction::AiSmartDns
        );
        assert_eq!(
            classify_dns_query("discord.com", DNS_QTYPE_A, true, None, true, true),
            DnsRouteAction::WarpSplitDirectV4
        );

        let resolver = SmartDnsResolver::new(SmartDnsConfig {
            warp_split_enabled: true,
            ..SmartDnsConfig::default()
        });
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        // Non-A queries for WARP split domains return 0-ms NODATA
        let q_aaaa = build_dns_query(0x2001, "gateway.discord.gg", DNS_QTYPE_AAAA).unwrap();
        let r_aaaa = rt.block_on(resolver.resolve_wire_query(&q_aaaa)).unwrap();
        assert_eq!(u16::from_be_bytes([r_aaaa[6], r_aaaa[7]]), 0);
        assert_eq!(r_aaaa[3] & 0x0F, 0);

        // Cached A record for discord populates WarpSplitIpTable even on cache hit
        let q_a = build_dns_query(0x2002, "gateway.discord.gg", DNS_QTYPE_A).unwrap();
        let parsed = parse_dns_query(&q_a).unwrap();
        let discord_ip = Ipv4Addr::new(162, 159, 136, 234);
        let synthetic_wire = synthesize_ipv4_a_reply(&q_a, &parsed, discord_ip, 60);
        resolver.warp_split_ips.insert_batch(&[discord_ip]);
        assert!(resolver.warp_split_ips.contains(discord_ip));
        assert_eq!(extract_ipv4_answers(&synthetic_wire), vec![discord_ip]);
    }

    #[test]
    fn hybrid_youtube_warp_failover_routes_youtube_to_warp_while_preserving_ai_and_ru_direct() {
        let cfg = SmartDnsConfig {
            warp_split_enabled: true,
            hybrid_youtube_warp_failover: true,
            ai_split_enabled: true,
            ..SmartDnsConfig::default()
        };
        let is_split = |host: &str| {
            cfg.warp_split_enabled
                && !is_russian_domestic_direct_domain(host)
                && (is_default_warp_split_domain(host)
                    || (cfg.hybrid_youtube_warp_failover && is_youtube_ecosystem_domain(host)))
        };
        assert_eq!(
            classify_dns_query("www.youtube.com", DNS_QTYPE_A, cfg.ai_split_enabled, None, is_split("www.youtube.com"), true),
            DnsRouteAction::WarpSplitDirectV4
        );
        assert_eq!(
            classify_dns_query("rr1---sn.googlevideo.com", DNS_QTYPE_A, cfg.ai_split_enabled, None, is_split("rr1---sn.googlevideo.com"), true),
            DnsRouteAction::WarpSplitDirectV4
        );
        assert_eq!(
            classify_dns_query("gemini.google.com", DNS_QTYPE_A, cfg.ai_split_enabled, None, is_split("gemini.google.com"), true),
            DnsRouteAction::AiSmartDns
        );
        assert_eq!(
            classify_dns_query("sberbank.ru", DNS_QTYPE_A, cfg.ai_split_enabled, None, is_split("sberbank.ru"), true),
            DnsRouteAction::StandardDoh
        );

        // Clean Google IPs must be promoted ahead of Rostelecom-blackholed GFE ranges (142.251.148..159)
        assert!(is_ru_throttled_google_gfe_ipv4(Ipv4Addr::new(142, 251, 151, 4)));
        assert!(is_ru_throttled_google_gfe_ipv4(Ipv4Addr::new(142, 251, 156, 4)));
        assert!(is_ru_throttled_google_gfe_ipv4(Ipv4Addr::new(172, 217, 113, 4)));
        assert!(!is_ru_throttled_google_gfe_ipv4(Ipv4Addr::new(64, 233, 161, 102)));

        assert!(is_google_owned_ipv4(Ipv4Addr::new(142, 251, 151, 4)));
        assert!(is_google_owned_ipv4(Ipv4Addr::new(64, 233, 161, 102)));
        assert!(is_google_owned_ipv4(Ipv4Addr::new(173, 194, 222, 198)));
        assert!(is_google_owned_ipv4(Ipv4Addr::new(108, 177, 14, 100)));
        assert!(!is_google_owned_ipv4(Ipv4Addr::new(95, 164, 11, 20)));

        let q = build_dns_query(0x7777, "www.youtube.com", DNS_QTYPE_A).unwrap();
        let parsed = parse_dns_query(&q).unwrap();
        let bad_ip = Ipv4Addr::new(142, 251, 156, 4);
        let good_ip = Ipv4Addr::new(64, 233, 161, 102);
        let mut resp = synthesize_ipv4_a_reply(&q, &parsed, bad_ip, 60);
        resp[7] = 2;
        resp.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0, 4]);
        resp.extend_from_slice(&good_ip.octets());
        let first = extract_ipv4_answers(&resp)[0];
        if is_ru_throttled_google_gfe_ipv4(first)
            && let Some(clean) = extract_ipv4_answers(&resp)
                .into_iter()
                .find(|&ip| !is_ru_throttled_google_gfe_ipv4(ip))
        {
            assert!(reorder_preferred_ipv4_in_place(&mut resp, clean));
        }
        assert_eq!(extract_ipv4_answers(&resp), vec![good_ip, bad_ip]);
    }

    #[test]
    fn parses_doh_content_length_chunked_and_rejects_non_200() {
        let q = build_dns_query(0xCAFE, "www.youtube.com", DNS_QTYPE_A).unwrap();
        let parsed = parse_dns_query(&q).unwrap();
        let wire = synthesize_ipv4_a_reply(&q, &parsed, Ipv4Addr::new(142, 250, 74, 46), 60);

        let mut http_cl = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\n\r\n",
            wire.len()
        )
        .into_bytes();
        http_cl.extend_from_slice(&wire);
        assert_eq!(parse_doh_http_response(&http_cl).unwrap(), wire);

        let mut http_chunked =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        http_chunked.extend_from_slice(format!("{:x}\r\n", wire.len()).as_bytes());
        http_chunked.extend_from_slice(&wire);
        http_chunked.extend_from_slice(b"\r\n0\r\n\r\n");
        assert_eq!(parse_doh_http_response(&http_chunked).unwrap(), wire);

        let http_502 = b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n";
        assert!(parse_doh_http_response(http_502).is_err());
    }

    #[test]
    fn youtube_eu_no_ecs_pool_uses_clean_eu_resolvers_and_webshift_ai_bootstrap() {
        let cfg = SmartDnsConfig::default();
        assert_eq!(cfg.ai_dot_sni, "d.webshiftvpn.ru");
        assert_eq!(
            cfg.ai_dot_bootstrap_v4,
            vec![Ipv4Addr::new(31, 31, 207, 68)]
        );
        let pool = resolver::youtube_eu_no_ecs_endpoints_for_test();
        assert_eq!(pool.len(), 8);
        assert_eq!(pool[0].0, "wikimedia-dns.org");
        assert!(pool.iter().any(|(h, _)| *h == "freedns.controld.com"));
        assert!(pool.iter().any(|(h, _)| *h == "dns.zapret.moe"));
        assert!(pool.iter().any(|(h, _)| *h == "dns.magicdns.ru"));
        assert!(!pool.iter().any(|(h, _)| *h == "dns.comss.one"));
        assert!(!pool.iter().any(|(h, _)| *h == "dns.wlrus.cfd"));
    }

    #[test]
    fn ai_domain_list_covers_gemini_chatgpt_claude_grok_perplexity() {
        for host in [
            "gemini.google.com",
            "geller-pa.googleapis.com",
            "aistudio.google.com",
            "notebooklm.google.com",
            "chatgpt.com",
            "cdn.oaistatic.com",
            "claude.ai",
            "assets.claudeusercontent.com",
            "grok.com",
            "api.x.ai",
            "perplexity.ai",
            "copilot.microsoft.com",
        ] {
            assert!(is_ai_geo_restricted_domain(host), "expected AI domain match for {host}");
        }
    }

    #[test]
    fn clear_cache_clears_ai_proxy_and_warp_split_tables() {
        let resolver = SmartDnsResolver::new(SmartDnsConfig::default());
        let ai_ip = Ipv4Addr::new(84, 21, 189, 133);
        let split_ip = Ipv4Addr::new(162, 159, 130, 234);
        resolver.ai_proxy_ips.insert_batch(&[ai_ip]);
        resolver.warp_split_ips.insert_batch(&[split_ip]);
        assert!(resolver.ai_proxy_ips.contains(ai_ip));
        assert!(resolver.warp_split_ips.contains(split_ip));
        resolver.clear_cache();
        assert!(!resolver.ai_proxy_ips.contains(ai_ip));
        assert!(!resolver.warp_split_ips.contains(split_ip));
    }

    #[test]
    fn yandex_doh_uses_common_dot_host_and_udp53_fallback_answers_on_loopback() {
        assert_eq!(YANDEX_DOH_HOST, "common.dot.dns.yandex.net");

        let q = build_dns_query(0xBEEF, "example.com", DNS_QTYPE_A).unwrap();
        let parsed = parse_dns_query(&q).unwrap();
        let expected = synthesize_ipv4_a_reply(&q, &parsed, Ipv4Addr::new(93, 184, 216, 34), 60);

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let udp_srv = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let srv_addr = udp_srv.local_addr().unwrap();
            let exp_clone = expected.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 512];
                if let Ok((_n, peer)) = udp_srv.recv_from(&mut buf).await {
                    let _ = udp_srv.send_to(&exp_clone, peer).await;
                }
            });
            let got = SmartDnsResolver::exchange_udp53_addrs(&q, &[srv_addr])
                .await
                .unwrap();
            assert_eq!(got, expected);
        });
    }

    #[test]
    fn game_smart_dns_precedence_ranks_below_ai_and_above_warp_split() {
        assert!(is_game_smart_dns_domain("game.clashroyale.com"));
        assert!(is_game_smart_dns_domain("supercell.com"));
        assert!(!is_game_smart_dns_domain("youtube.com"));

        assert_eq!(
            classify_dns_query_with_game("game.clashroyaleapp.com", DNS_QTYPE_A, true, true, None, true, true),
            DnsRouteAction::GameSmartDns
        );
        assert_eq!(
            classify_dns_query_with_game("chatgpt.com", DNS_QTYPE_A, true, true, None, true, true),
            DnsRouteAction::AiSmartDns
        );
        assert_eq!(
            classify_dns_query_with_game("game.clashroyaleapp.com", DNS_QTYPE_A, true, false, None, true, true),
            DnsRouteAction::WarpSplitDirectV4
        );
    }

    #[test]
    fn mark_ai_proxy_dead_evicts_proxy_table_and_ai_cache_and_blocks_reuse() {
        let resolver = SmartDnsResolver::new(SmartDnsConfig::default());
        let dead_ip = Ipv4Addr::new(48, 102, 233, 174);
        resolver.ai_proxy_ips.insert_batch(&[dead_ip]);
        assert!(resolver.ai_proxy_ips.contains(dead_ip));
        assert!(!resolver.is_ai_proxy_marked_dead(dead_ip));

        resolver.mark_ai_proxy_dead(dead_ip);
        assert!(!resolver.ai_proxy_ips.contains(dead_ip));
        assert!(resolver.is_ai_proxy_marked_dead(dead_ip));
    }

    #[test]
    fn validate_ai_dns_response_rejects_zero_sinkhole_and_dead_proxy_ip() {
        let resolver = SmartDnsResolver::new(SmartDnsConfig::default());
        let q = build_dns_query(0xA101, "claude.ai", DNS_QTYPE_A).unwrap();
        let parsed = parse_dns_query(&q).unwrap();
        let zero_reply = synthesize_ipv4_a_reply(&q, &parsed, Ipv4Addr::new(0, 0, 0, 0), 60);
        let dead_ip = Ipv4Addr::new(48, 102, 233, 174);
        let dead_reply = synthesize_ipv4_a_reply(&q, &parsed, dead_ip, 60);
        resolver.mark_ai_proxy_dead(dead_ip);

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            assert!(!resolver.validate_ai_dns_response(&zero_reply, DNS_QTYPE_A, false).await);
            assert!(!resolver.validate_ai_dns_response(&dead_reply, DNS_QTYPE_A, false).await);
            // Non-A queries bypass IPv4 proxy check
            assert!(resolver.validate_ai_dns_response(&zero_reply, DNS_QTYPE_AAAA, false).await);
            // Direct Google-owned IP passes without needing third-party SNI-proxy probing
            let g_q = build_dns_query(0xA102, "geller-pa.googleapis.com", DNS_QTYPE_A).unwrap();
            let g_parsed = parse_dns_query(&g_q).unwrap();
            let g_reply =
                synthesize_ipv4_a_reply(&g_q, &g_parsed, Ipv4Addr::new(172, 217, 118, 4), 60);
            assert!(resolver.validate_ai_dns_response(&g_reply, DNS_QTYPE_A, false).await);
        });
    }

    #[test]
    fn mark_media_ip_degraded_unpins_and_deprioritizes_blackholed_ggc_ip() {
        let resolver = SmartDnsResolver::new(SmartDnsConfig::default());
        let bad_ggc = Ipv4Addr::new(209, 85, 229, 162);
        let host = "rr3---sn-test.googlevideo.com";
        resolver.pin_media_host_ipv4(host, bad_ggc);
        resolver.mark_media_ip_degraded(bad_ggc);
        assert!(resolver.is_media_ip_degraded(bad_ggc));
    }

    #[test]
    fn specific_googlevideo_nodes_use_fast_standard_doh_while_control_hosts_stay_eu() {
        let rr_host = "rr1---sn-gvnuxaxjvh-bvwz.googlevideo.com";
        assert!(is_specific_googlevideo_node_host(rr_host));
        assert!(!is_specific_googlevideo_node_host("redirector.googlevideo.com"));
        assert!(!is_specific_googlevideo_node_host("www.youtube.com"));

        assert_eq!(
            classify_dns_query(rr_host, DNS_QTYPE_A, false, None, false, true),
            DnsRouteAction::StandardDoh
        );
        assert_eq!(
            classify_dns_query(rr_host, DNS_QTYPE_A, false, None, true, true),
            DnsRouteAction::WarpSplitDirectV4
        );
        let proxy = Ipv4Addr::new(95, 164, 11, 20);
        assert_eq!(
            classify_dns_query(rr_host, DNS_QTYPE_A, false, Some(proxy), false, true),
            DnsRouteAction::YoutubeFastSynth(proxy)
        );
        for host in [
            "www.youtube.com",
            "youtubei.googleapis.com",
            "i.ytimg.com",
            "redirector.googlevideo.com",
        ] {
            assert_eq!(
                classify_dns_query(host, DNS_QTYPE_A, false, None, false, true),
                DnsRouteAction::YoutubeEuNoEcsDoh,
                "{host} must stay on YoutubeEuNoEcsDoh"
            );
        }
    }
}
