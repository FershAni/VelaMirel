//! Protocol parsers and packet synthesizers for Vela Mirel (`TLS`, `HTTP`, `QUIC`, `STUN`).

pub mod http;
pub mod quic;
pub mod tls;

pub use http::{
    HttpHostSpan, is_plaintext_http_request, locate_http_host_header, mutate_http_host_mixed_case,
    mutate_http_request,
};
pub use quic::{
    QUIC_V1_VERSION, QUIC_V2_VERSION, build_quic_v2_decoy, is_quic_initial_packet,
    is_quic_short_header_1rtt,
};
pub use tls::{
    FakeTlsModOptions, HostFakeAnchor, HostFakeSplitPlan, ServerFirstReply, SniSpan,
    build_fake_tls_client_hello, build_hostfakesplit_plan, build_hostfakesplit_plan_opts,
    build_pq_tls_probe_client_hello, choose_fake_sni_for_seed, choose_fake_sni_for_target,
    classify_server_first_reply, clone_tls_client_hello_with_fake_sni,
    clone_tls_client_hello_with_mods, extract_sni_hostname, is_tls13_post_hello_fatal_alert,
    locate_tls_client_hello_sni, split_tls_client_hello_multi_record, split_tls_client_hello_record,
};

/// Magic cookie defined by RFC 5389 for STUN packets.
pub const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;
/// STUN Binding Request message type.
pub const STUN_BINDING_REQUEST: u16 = 0x0001;

/// Generates a low-entropy (`~1.5..2.2 bits/byte`) RFC 5389 STUN Binding Request UDP decoy packet
/// of `total_len` bytes (`60..=552`) designed to reset TSPU flow classifiers without triggering
/// high-entropy (`~7.99 bits/byte`) random-noise ML filters.
pub fn build_low_entropy_stun_decoy(tx_seed: u64, total_len: usize) -> Vec<u8> {
    let clamped = total_len.clamp(60, 552);
    let attr_payload_len = (clamped - 20) & !0x03;
    let final_len = 20 + attr_payload_len;
    let mut pkt = Vec::with_capacity(final_len);

    pkt.extend_from_slice(&STUN_BINDING_REQUEST.to_be_bytes());
    pkt.extend_from_slice(&(attr_payload_len as u16).to_be_bytes());
    pkt.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());

    for i in 0..12usize {
        let shift = ((i % 8) * 8) as u32;
        let byte = 0x40u8 | (((tx_seed.wrapping_shr(shift)) as u8) & 0x03);
        pkt.push(byte);
    }

    if attr_payload_len >= 4 {
        let val_len = attr_payload_len - 4;
        pkt.extend_from_slice(&0x8022u16.to_be_bytes());
        pkt.extend_from_slice(&(val_len as u16).to_be_bytes());
        const PATTERN: [u8; 4] = [b'w', b'e', b'b', b'0'];
        for i in 0..val_len {
            pkt.push(PATTERN[i & 3]);
        }
    }
    pkt
}

/// Computes Shannon entropy in bits per byte (`0.0..=8.0`).
pub fn shannon_entropy_bits_per_byte(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    let mut entropy = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = (c as f64) / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_tls_sni_mid_sld_record_split_and_hostfakesplit() {
        let fake_ch = build_fake_tls_client_hello("rr2.googlevideo.com", 320, 42);
        assert_eq!(fake_ch.len(), 320);
        assert_eq!(extract_sni_hostname(&fake_ch), Some("rr2.googlevideo.com"));

        let span = locate_tls_client_hello_sni(&fake_ch).unwrap();
        let sld_start = span.sld_start_offset(&fake_ch);
        assert_eq!(&fake_ch[sld_start..span.end], b"googlevideo.com");
        let midsld = span.mid_sld_offset(&fake_ch);
        // Must split inside "googlevideo", not inside "rr2." or ".com"
        let left_str = std::str::from_utf8(&fake_ch[span.start..midsld]).unwrap();
        assert!(left_str.starts_with("rr2.googl"), "unexpected midsld left={left_str}");

        // TLS record split produces 2 valid 0x16 records whose concatenated bodies equal original body
        let split_records = split_tls_client_hello_record(&fake_ch, midsld - 5).unwrap();
        assert_eq!(split_records.len(), fake_ch.len() + 5);
        assert_eq!(split_records[0], 0x16);
        let len1 = u16::from_be_bytes([split_records[3], split_records[4]]) as usize;
        assert_eq!(split_records[5 + len1], 0x16);

        // HostFakeSplit preserves exact SNI length and reconstructs original ClientHello
        let plan = build_hostfakesplit_plan(&fake_ch, "max.ru").unwrap();
        assert_eq!(plan.fake_sni_exact_len.len(), span.len());
        let mut reassembled = Vec::new();
        reassembled.extend_from_slice(&plan.prefix);
        reassembled.extend_from_slice(&plan.real_sni_left);
        reassembled.extend_from_slice(&plan.real_sni_right);
        reassembled.extend_from_slice(&plan.suffix);
        assert_eq!(reassembled, fake_ch);

        // Chameleon clone preserves exact length, replaces Random & SNI, preserves SessionID & extensions
        let chameleon =
            clone_tls_client_hello_with_fake_sni(&fake_ch, choose_fake_sni_for_seed(0), 12345)
                .unwrap();
        assert_eq!(chameleon.len(), fake_ch.len());
        assert_ne!(&chameleon[11..43], &fake_ch[11..43]);
        assert!(extract_sni_hostname(&chameleon).unwrap().ends_with("mail.ru"));

        // Google-targeted decoy selection & 3-4-way multi-record TLS splitting
        assert_eq!(
            choose_fake_sni_for_target(Some("www.youtube.com"), 0, true),
            "www.google.com"
        );
        assert_eq!(
            choose_fake_sni_for_target(Some("discord.com"), 0, true),
            choose_fake_sni_for_seed(0)
        );
        let cuts3 = [
            (span.start + 1).saturating_sub(5),
            midsld.saturating_sub(5),
            span.end.saturating_sub(6),
        ];
        let multi4 = split_tls_client_hello_multi_record(&fake_ch, &cuts3).unwrap();
        assert_eq!(multi4.len(), fake_ch.len() + 3 * 5);
        let mut cursor = 0usize;
        let mut reassembled_body = Vec::new();
        for _ in 0..4 {
            assert_eq!(multi4[cursor], 0x16);
            assert_eq!(multi4[cursor + 1], 0x03);
            let rlen = u16::from_be_bytes([multi4[cursor + 3], multi4[cursor + 4]]) as usize;
            assert!(rlen > 0);
            reassembled_body.extend_from_slice(&multi4[cursor + 5..cursor + 5 + rlen]);
            cursor += 5 + rlen;
        }
        assert_eq!(cursor, multi4.len());
        assert_eq!(reassembled_body, fake_ch[5..]);

        let pq_probe = build_pq_tls_probe_client_hello("rr2---sn-n8v7.googlevideo.com", 42);
        assert_eq!(pq_probe.len(), 1_820);
        assert_eq!(extract_sni_hostname(&pq_probe), Some("rr2---sn-n8v7.googlevideo.com"));
        let pq_sni = locate_tls_client_hello_sni(&pq_probe).unwrap();
        assert!(pq_sni.start > 1_100, "expected late-SNI Chrome PQ layout, got {}", pq_sni.start);
        let pq_rec_len = u16::from_be_bytes([pq_probe[3], pq_probe[4]]) as usize;
        assert_eq!(pq_rec_len + 5, pq_probe.len());

        // Also check 4 cuts -> 5 valid TLS records
        let cuts4 = [
            (span.start + 1).saturating_sub(5),
            (span.start + 3).saturating_sub(5),
            midsld.saturating_sub(5),
            span.end.saturating_sub(6),
        ];
        let multi5 = split_tls_client_hello_multi_record(&fake_ch, &cuts4).unwrap();
        assert_eq!(multi5.len(), fake_ch.len() + 4 * 5);
    }

    #[test]
    fn classifies_server_replies_and_tls13_fatal_alert() {
        assert_eq!(
            classify_server_first_reply(b"\x16\x03\x03\x00\x50\x02\x00"),
            ServerFirstReply::TlsServerHello
        );
        assert_eq!(
            classify_server_first_reply(b"\x15\x03\x03\x00\x02\x02\x28"),
            ServerFirstReply::TlsAlert
        );
        assert_eq!(
            classify_server_first_reply(b"HTTP/1.1 302 Found\r\nLocation: http://block.isp\r\n\r\n"),
            ServerFirstReply::HttpIspBlockOrRedirect
        );

        let mut raw_alert = [0u8; 19];
        raw_alert[..5].copy_from_slice(b"\x17\x03\x03\x00\x13");
        assert!(is_tls13_post_hello_fatal_alert(&raw_alert));
    }

    #[test]
    fn mutates_http_host_mixed_case_and_quic_v2_decoy() {
        let req = b"GET /videoplayback HTTP/1.1\r\nHost: manifest.googlevideo.com\r\nConnection: keep-alive\r\n\r\n";
        let mutated = mutate_http_host_mixed_case(req).unwrap();
        assert_eq!(mutated.len(), req.len());
        let s = std::str::from_utf8(&mutated).unwrap();
        assert!(s.contains("hOsT: mAnIfEsT.GoOgLeViDeO.CoM"));

        let mut quic_init = vec![0u8; 120];
        quic_init[0] = 0xC3; // Long Header Initial
        quic_init[1..5].copy_from_slice(&QUIC_V1_VERSION.to_be_bytes());
        quic_init[5] = 8; // 8-byte DCID
        assert!(is_quic_initial_packet(&quic_init));
        let decoy = build_quic_v2_decoy(&quic_init, 99).unwrap();
        assert_eq!(&decoy[1..5], &QUIC_V2_VERSION.to_be_bytes());

        let mut short_1rtt = vec![0u8; 50];
        short_1rtt[0] = 0x43;
        assert!(is_quic_short_header_1rtt(&short_1rtt));
    }

    #[test]
    fn stun_decoy_has_valid_magic_cookie_and_low_entropy() {
        let pkt = build_low_entropy_stun_decoy(0xDEAD_BEEF_CAFE_1234, 217);
        assert!((60..=552).contains(&pkt.len()));
        assert_eq!(&pkt[0..2], &STUN_BINDING_REQUEST.to_be_bytes());
        assert_eq!(&pkt[4..8], &STUN_MAGIC_COOKIE.to_be_bytes());
        let entropy = shannon_entropy_bits_per_byte(&pkt);
        assert!(
            (1.2..=3.0).contains(&entropy),
            "expected low entropy STUN decoy, got {entropy:.2} bits/byte"
        );
    }

    #[test]
    fn independent_http_mods_and_tls_mods_preserve_contracts() {
        let req = b"GET /test HTTP/1.1\r\nHost: Example.Org\r\nConnection: close\r\n\r\nBODY\r\nEND";
        let only_dom = mutate_http_request(req, false, true, false, false, false);
        let s_dom = std::str::from_utf8(&only_dom).unwrap();
        assert!(s_dom.contains("Host: eXaMpLe.oRg"));

        let full = mutate_http_request(req, true, true, true, true, true);
        let s_full = std::str::from_utf8(&full).unwrap();
        assert!(s_full.starts_with("\nGET  /test HTTP/1.1\n"));
        assert!(s_full.contains("hOsT: eXaMpLe.oRg\n"));
        assert!(s_full.ends_with("\n\nBODY\r\nEND"), "body CRLF must remain untouched: {s_full:?}");

        let ch = build_fake_tls_client_hello("rr2.googlevideo.com", 320, 42);
        let no_rand = clone_tls_client_hello_with_mods(
            &ch,
            "www.google.com",
            77,
            FakeTlsModOptions {
                orig: true,
                rand: false,
                dupsid: true,
                grease: true,
                padencap: true,
                rndsni: true,
                randext: false,
            },
        )
        .unwrap();
        assert_eq!(no_rand.len(), ch.len());
        assert_eq!(&no_rand[11..43], &ch[11..43], "rand=false must preserve original random");
        let fake_sni = extract_sni_hostname(&no_rand).unwrap();
        assert!(fake_sni.ends_with("google.com") && fake_sni.starts_with('s'), "got {fake_sni}");

        let hfs_host = build_hostfakesplit_plan_opts(&ch, "max.ru", HostFakeAnchor::Host).unwrap();
        assert_eq!(hfs_host.real_sni_left.len(), 1);
        assert_eq!(hfs_host.fake_sni_exact_len.len(), locate_tls_client_hello_sni(&ch).unwrap().len());
    }
}
