//! Stateless 1:1 L3 SNAT/DNAT, bidirectional IPv4/IPv6 `MSS <= 1140` clamping with full
//! L3/L4 checksum recomputation, LAN exclusion guards, and Discord Voice / WebRTC split classifiers.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::{WARP_SAFE_TCP_MSS, clamp_ipv4_tcp_syn_mss, is_telegram_dc_ip};

pub fn extract_dst_ipv4(pkt: &[u8]) -> Option<Ipv4Addr> {
    if pkt.len() >= 20 && (pkt[0] >> 4) == 4 {
        Some(Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]))
    } else {
        None
    }
}

pub fn extract_ip_proto(pkt: &[u8]) -> Option<u8> {
    if pkt.len() >= 20 && (pkt[0] >> 4) == 4 {
        Some(pkt[9])
    } else if pkt.len() >= 40 && (pkt[0] >> 4) == 6 {
        Some(pkt[6])
    } else {
        None
    }
}

/// Returns `true` if `pkt` targets loopback, unspecified, multicast, RFC 1918, CGNAT, link-local,
/// ULA, or Virtual TUN DNS addresses that must never be forwarded into a remote WARP peer.
pub fn is_disallowed_warp_dst(pkt: &[u8]) -> bool {
    is_disallowed_warp_dst_allowing_dns(pkt, None)
}

/// Same safety check as [`is_disallowed_warp_dst`], except UDP port 53 targeting the exact
/// tunnel-configured DNS server (`allowed_private_dns_v4`) is permitted even in RFC 1918/CGNAT
/// ranges (e.g. `10.8.0.1` or `100.64.0.1` inside custom AmneziaWG tunnels).
pub fn is_disallowed_warp_dst_allowing_dns(
    pkt: &[u8],
    allowed_private_dns_v4: Option<Ipv4Addr>,
) -> bool {
    if pkt.len() >= 20 && (pkt[0] >> 4) == 4 {
        let dst = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
        let o = dst.octets();
        let is_cgnat = o[0] == 100 && (o[1] & 0xC0) == 64; // 100.64.0.0/10
        if dst.is_loopback()
            || dst.is_unspecified()
            || dst.is_multicast()
            || dst.is_broadcast()
            || dst.is_link_local()
            || dst == vela_dns::VIRTUAL_TUN_DNS_V4
        {
            return true;
        }
        if dst.is_private() || is_cgnat {
            let is_allowed_dns = allowed_private_dns_v4 == Some(dst)
                && crate::parse_l3_udp(pkt).is_some_and(|u| u.dst_port == 53);
            return !is_allowed_dns;
        }
        return false;
    }
    if pkt.len() >= 40 && (pkt[0] >> 4) == 6 {
        let mut oct = [0u8; 16];
        oct.copy_from_slice(&pkt[24..40]);
        let dst = Ipv6Addr::from(oct);
        let seg0 = dst.segments()[0];
        let is_ula = (seg0 & 0xFE00) == 0xFC00;
        let is_ll = (seg0 & 0xFFC0) == 0xFE80;
        return dst.is_loopback()
            || dst.is_unspecified()
            || dst.is_multicast()
            || is_ula
            || is_ll
            || dst == vela_dns::VIRTUAL_TUN_DNS_V6;
    }
    true
}

pub fn is_discord_voice_ip_discovery(payload: &[u8]) -> bool {
    payload.len() == 74
        && payload[0] == 0x00
        && payload[1] == 0x01
        && payload[2] == 0x00
        && payload[3] == 0x46
}

/// Matches RFC 5389 STUN / TURN VoIP control packets (top 2 bits `00`, 32-bit magic cookie
/// `0x2112A442`, 4-byte aligned length within payload). Disjoint from QUIC (`0x40`/`0xC0`), DTLS, and RTP.
pub fn is_stun_voip_packet(payload: &[u8]) -> bool {
    if payload.len() < 20 || (payload[0] & 0xC0) != 0 {
        return false;
    }
    if payload[4..8] != [0x21, 0x12, 0xA4, 0x42] {
        return false;
    }
    let msg_len = u16::from_be_bytes([payload[2], payload[3]]) as usize;
    (msg_len & 0x03) == 0 && 20 + msg_len <= payload.len()
}

/// Static L3 UDP bypass into WARP Split for Telegram VoIP reflectors, RFC 5389 STUN/TURN, Discord Voice servers, and WebRTC ports (`3478`, `5349`, `19302..=19309`).
pub fn is_static_warp_split_l3_packet(pkt: &[u8]) -> bool {
    let Some(udp) = crate::parse_l3_udp(pkt) else {
        return false;
    };
    if is_disallowed_warp_dst(pkt) || udp.dst_port == 53 {
        return false;
    }
    // Telegram VoIP UDP reflectors live on Telegram DC ranges; TCP stays on `libmirrlyengine.so`.
    if is_telegram_dc_ip(udp.dst_ip) {
        return true;
    }
    if is_stun_voip_packet(udp.payload) {
        return true;
    }
    if matches!(udp.dst_port, 3478 | 5349 | 19302..=19309) {
        return true;
    }
    if udp.dst_port >= 1024 && is_discord_voice_ip_discovery(udp.payload) {
        return true;
    }
    if let IpAddr::V4(v4) = udp.dst_ip {
        let u = u32::from_be_bytes(v4.octets());
        // Discord Voice Anycast CIDRs: 66.22.192.0/18, 162.159.128.0/19, 138.128.136.0/21
        let in_66 = (u & (!0u32 << 14)) == (u32::from_be_bytes([66, 22, 192, 0]) & (!0u32 << 14));
        let in_162 = (u & (!0u32 << 13)) == (u32::from_be_bytes([162, 159, 128, 0]) & (!0u32 << 13));
        let in_138 = (u & (!0u32 << 11)) == (u32::from_be_bytes([138, 128, 136, 0]) & (!0u32 << 11));
        return in_66 || in_162 || in_138;
    }
    false
}

/// Clamps TCP `MSS` option in-place on an IPv6 TCP `SYN` / `SYN-ACK` packet to `max_mss`
/// and recomputes the RFC 8200 / RFC 793 IPv6 TCP checksum.
pub fn clamp_ipv6_tcp_syn_mss(pkt: &mut [u8], max_mss: u16) -> bool {
    if pkt.len() < 60 || (pkt[0] >> 4) != 6 || pkt[6] != 6 {
        return false;
    }
    let payload_len = (u16::from_be_bytes([pkt[4], pkt[5]]) as usize).min(pkt.len() - 40);
    if payload_len < 20 {
        return false;
    }
    let tcp_start = 40usize;
    let total_end = 40 + payload_len;
    let flags = pkt[tcp_start + 13];
    if (flags & 0x02) == 0 {
        return false;
    }
    let data_offset = ((pkt[tcp_start + 12] >> 4) as usize) * 4;
    if data_offset <= 20 || tcp_start + data_offset > total_end {
        return false;
    }

    let mut opt_pos = tcp_start + 20;
    let opt_end = tcp_start + data_offset;
    let mut changed = false;

    while opt_pos < opt_end {
        let kind = pkt[opt_pos];
        if kind == 0 {
            break;
        }
        if kind == 1 {
            opt_pos += 1;
            continue;
        }
        if opt_pos + 2 > opt_end {
            break;
        }
        let opt_len = pkt[opt_pos + 1] as usize;
        if opt_len < 2 || opt_pos + opt_len > opt_end {
            break;
        }
        if kind == 2 && opt_len == 4 {
            let cur_mss = u16::from_be_bytes([pkt[opt_pos + 2], pkt[opt_pos + 3]]);
            if cur_mss > max_mss {
                pkt[opt_pos + 2..opt_pos + 4].copy_from_slice(&max_mss.to_be_bytes());
                changed = true;
            }
            break;
        }
        opt_pos += opt_len;
    }

    if changed {
        recompute_ipv6_l4_checksum(&mut pkt[..total_end], 6);
    }
    changed
}

/// Prepares an outbound TUN L3 packet for WARP encapsulation:
/// rejects disallowed destinations, clamps `MSS <= 1140`, SNATs `src_ip` -> `warp_v4` / `warp_v6`,
/// and recomputes full L3+L4 checksums.
pub fn translate_outbound_for_warp(
    pkt: &mut [u8],
    warp_v4: Ipv4Addr,
    warp_v6: Option<Ipv6Addr>,
    mss_clamp_counter: &AtomicU64,
) -> bool {
    translate_outbound_for_warp_allowing_dns(pkt, warp_v4, warp_v6, None, mss_clamp_counter)
}

/// Same as [`translate_outbound_for_warp`], while permitting UDP port 53 to `allowed_private_dns_v4`.
pub fn translate_outbound_for_warp_allowing_dns(
    pkt: &mut [u8],
    warp_v4: Ipv4Addr,
    warp_v6: Option<Ipv6Addr>,
    allowed_private_dns_v4: Option<Ipv4Addr>,
    mss_clamp_counter: &AtomicU64,
) -> bool {
    if is_disallowed_warp_dst_allowing_dns(pkt, allowed_private_dns_v4) {
        return false;
    }
    if pkt.len() >= 20 && (pkt[0] >> 4) == 4 {
        if clamp_ipv4_tcp_syn_mss(pkt, WARP_SAFE_TCP_MSS) {
            mss_clamp_counter.fetch_add(1, Ordering::Relaxed);
        }
        return rewrite_ipv4_nat(pkt, warp_v4, true);
    }
    if pkt.len() >= 40 && (pkt[0] >> 4) == 6 {
        let Some(w6) = warp_v6 else {
            return false; // Drop outbound IPv6 when WARP registration lacks IPv6 instead of leaking
        };
        if clamp_ipv6_tcp_syn_mss(pkt, WARP_SAFE_TCP_MSS) {
            mss_clamp_counter.fetch_add(1, Ordering::Relaxed);
        }
        return rewrite_ipv6_nat(pkt, w6, true);
    }
    false
}

/// Restores an inbound decrypted L3 packet from WARP back to local Android `tun0` client addresses:
/// clamps `SYN-ACK` `MSS <= 1140`, DNATs `dst_ip` -> `tun_v4` / `tun_v6`, and recomputes checksums.
pub fn translate_inbound_from_warp(
    pkt: &mut [u8],
    tun_v4: Ipv4Addr,
    tun_v6: Ipv6Addr,
    mss_clamp_counter: &AtomicU64,
) -> bool {
    if pkt.len() >= 20 && (pkt[0] >> 4) == 4 {
        if clamp_ipv4_tcp_syn_mss(pkt, WARP_SAFE_TCP_MSS) {
            mss_clamp_counter.fetch_add(1, Ordering::Relaxed);
        }
        return rewrite_ipv4_nat(pkt, tun_v4, false);
    }
    if pkt.len() >= 40 && (pkt[0] >> 4) == 6 {
        if clamp_ipv6_tcp_syn_mss(pkt, WARP_SAFE_TCP_MSS) {
            mss_clamp_counter.fetch_add(1, Ordering::Relaxed);
        }
        return rewrite_ipv6_nat(pkt, tun_v6, false);
    }
    false
}

pub fn rewrite_ipv4_dst(pkt: &mut [u8], new_dst: Ipv4Addr) -> bool {
    if pkt.len() >= 20 && (pkt[0] >> 4) == 4 {
        rewrite_ipv4_nat(pkt, new_dst, false)
    } else {
        false
    }
}

pub fn rewrite_ipv4_src(pkt: &mut [u8], new_src: Ipv4Addr) -> bool {
    if pkt.len() >= 20 && (pkt[0] >> 4) == 4 {
        rewrite_ipv4_nat(pkt, new_src, true)
    } else {
        false
    }
}

fn rewrite_ipv4_nat(pkt: &mut [u8], new_ip: Ipv4Addr, rewrite_src: bool) -> bool {
    let ihl = ((pkt[0] & 0x0F) as usize) * 4;
    let total_len = (u16::from_be_bytes([pkt[2], pkt[3]]) as usize).min(pkt.len());
    if ihl < 20 || total_len < ihl {
        return false;
    }
    let slice = &mut pkt[..total_len];
    let old_ip = if rewrite_src {
        [slice[12], slice[13], slice[14], slice[15]]
    } else {
        [slice[16], slice[17], slice[18], slice[19]]
    };
    let new_oct = new_ip.octets();
    if old_ip == new_oct {
        return true;
    }
    let frag_field = u16::from_be_bytes([slice[6], slice[7]]);
    let frag_offset = frag_field & 0x1FFF;
    let more_frags = (frag_field & 0x2000) != 0;

    if rewrite_src {
        slice[12..16].copy_from_slice(&new_oct);
    } else {
        slice[16..20].copy_from_slice(&new_oct);
    }

    // Recompute IPv4 header checksum
    slice[10..12].copy_from_slice(&[0, 0]);
    let ip_csum = ones_complement_checksum(&slice[..ihl]);
    slice[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    // Never touch L4 header bytes on non-first fragments (`offset > 0`).
    if frag_offset != 0 {
        return true;
    }

    let proto = slice[9];
    match proto {
        6 if total_len >= ihl + 20 => {
            if more_frags {
                update_l4_checksum_ip4_incremental(slice, ihl + 16, old_ip, new_oct, false);
            } else {
                recompute_ipv4_l4_checksum(slice, ihl, 6, 16);
            }
        }
        17 if total_len >= ihl + 8 => {
            if u16::from_be_bytes([slice[ihl + 6], slice[ihl + 7]]) != 0 {
                if more_frags {
                    update_l4_checksum_ip4_incremental(slice, ihl + 6, old_ip, new_oct, true);
                } else {
                    recompute_ipv4_l4_checksum(slice, ihl, 17, 6);
                }
            }
        }
        _ => {}
    }
    true
}

fn update_l4_checksum_ip4_incremental(
    slice: &mut [u8],
    csum_pos: usize,
    old_ip: [u8; 4],
    new_ip: [u8; 4],
    is_udp: bool,
) {
    if csum_pos + 2 > slice.len() {
        return;
    }
    let old_csum = u16::from_be_bytes([slice[csum_pos], slice[csum_pos + 1]]);
    let mut sum = (!old_csum) as u32;
    for (o, n) in [
        (
            u16::from_be_bytes([old_ip[0], old_ip[1]]),
            u16::from_be_bytes([new_ip[0], new_ip[1]]),
        ),
        (
            u16::from_be_bytes([old_ip[2], old_ip[3]]),
            u16::from_be_bytes([new_ip[2], new_ip[3]]),
        ),
    ] {
        sum += (!o) as u32;
        sum += n as u32;
    }
    let mut csum = fold_ones(sum);
    if is_udp && csum == 0 {
        csum = 0xFFFF;
    }
    slice[csum_pos..csum_pos + 2].copy_from_slice(&csum.to_be_bytes());
}

fn rewrite_ipv6_nat(pkt: &mut [u8], new_ip: Ipv6Addr, rewrite_src: bool) -> bool {
    let payload_len = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let total_len = (40 + payload_len).min(pkt.len());
    if total_len < 40 {
        return false;
    }
    let slice = &mut pkt[..total_len];
    let cur = if rewrite_src {
        &slice[8..24]
    } else {
        &slice[24..40]
    };
    if cur == new_ip.octets() {
        return true;
    }
    if rewrite_src {
        slice[8..24].copy_from_slice(&new_ip.octets());
    } else {
        slice[24..40].copy_from_slice(&new_ip.octets());
    }
    let next_hdr = slice[6];
    if matches!(next_hdr, 6 | 17 | 58) {
        recompute_ipv6_l4_checksum(slice, next_hdr);
    }
    true
}

fn recompute_ipv4_l4_checksum(slice: &mut [u8], ihl: usize, proto: u8, csum_offset: usize) {
    let l4_len = slice.len() - ihl;
    slice[ihl + csum_offset] = 0;
    slice[ihl + csum_offset + 1] = 0;

    let mut sum = 0u32;
    for chunk in slice[12..20].chunks_exact(2) {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    sum += proto as u32;
    sum += l4_len as u32;
    sum = add_bytes_sum(sum, &slice[ihl..]);
    let mut csum = fold_ones(sum);
    if proto == 17 && csum == 0 {
        csum = 0xFFFF;
    }
    slice[ihl + csum_offset..ihl + csum_offset + 2].copy_from_slice(&csum.to_be_bytes());
}

fn recompute_ipv6_l4_checksum(slice: &mut [u8], proto: u8) {
    let l4_len = slice.len() - 40;
    let csum_offset = match proto {
        6 if l4_len >= 20 => 16,
        17 if l4_len >= 8 => 6,
        58 if l4_len >= 4 => 2,
        _ => return,
    };
    slice[40 + csum_offset] = 0;
    slice[40 + csum_offset + 1] = 0;

    let mut sum = 0u32;
    for chunk in slice[8..40].chunks_exact(2) {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    let len32 = l4_len as u32;
    sum += len32 >> 16;
    sum += len32 & 0xFFFF;
    sum += proto as u32;
    sum = add_bytes_sum(sum, &slice[40..]);
    let mut csum = fold_ones(sum);
    if proto == 17 && csum == 0 {
        csum = 0xFFFF;
    }
    slice[40 + csum_offset..40 + csum_offset + 2].copy_from_slice(&csum.to_be_bytes());
}

fn ones_complement_checksum(buf: &[u8]) -> u16 {
    fold_ones(add_bytes_sum(0, buf))
}

fn add_bytes_sum(mut sum: u32, buf: &[u8]) -> u32 {
    let mut chunks = buf.chunks_exact(2);
    for chunk in &mut chunks {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    if let Some(&rem) = chunks.remainder().first() {
        sum += (rem as u32) << 8;
    }
    sum
}

fn fold_ones(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snat_dnat_and_ipv6_mss_1140_clamp_keep_checksums_valid_and_block_lan() {
        let cnt = AtomicU64::new(0);
        // 1. Disallowed LAN 192.168.1.5 is rejected
        let mut lan_pkt = vec![0u8; 44];
        lan_pkt[0] = 0x45;
        lan_pkt[2..4].copy_from_slice(&44u16.to_be_bytes());
        lan_pkt[9] = 6;
        lan_pkt[12..16].copy_from_slice(&[10, 10, 10, 1]);
        lan_pkt[16..20].copy_from_slice(&[192, 168, 1, 5]);
        assert!(!translate_outbound_for_warp(
            &mut lan_pkt,
            Ipv4Addr::new(172, 16, 0, 2),
            None,
            &cnt,
        ));

        // 2. IPv6 TCP SYN MSS 1400 -> 1140 + SNAT fd00:... -> WARP v6
        let mut v6_syn = vec![0u8; 64];
        v6_syn[0] = 0x60;
        v6_syn[4..6].copy_from_slice(&24u16.to_be_bytes());
        v6_syn[6] = 6;
        v6_syn[7] = 64;
        let tun_v6: Ipv6Addr = "fd00:7665:6c61::1".parse().unwrap();
        let dst_v6: Ipv6Addr = "2606:4700:4700::1111".parse().unwrap();
        let warp_v6: Ipv6Addr = "2606:4700:110::2".parse().unwrap();
        v6_syn[8..24].copy_from_slice(&tun_v6.octets());
        v6_syn[24..40].copy_from_slice(&dst_v6.octets());
        v6_syn[40..42].copy_from_slice(&50000u16.to_be_bytes());
        v6_syn[42..44].copy_from_slice(&443u16.to_be_bytes());
        v6_syn[52] = 6 << 4;
        v6_syn[53] = 0x02; // SYN
        v6_syn[60..64].copy_from_slice(&[2, 4, 0x05, 0x78]); // MSS 1400

        assert!(translate_outbound_for_warp(
            &mut v6_syn,
            Ipv4Addr::new(172, 16, 0, 2),
            Some(warp_v6),
            &cnt,
        ));
        assert_eq!(&v6_syn[8..24], &warp_v6.octets());
        assert_eq!(u16::from_be_bytes([v6_syn[62], v6_syn[63]]), WARP_SAFE_TCP_MSS);
        assert_eq!(cnt.load(Ordering::Relaxed), 1);

        // Verify inbound DNAT restores tun_v6
        v6_syn[8..24].copy_from_slice(&dst_v6.octets());
        v6_syn[24..40].copy_from_slice(&warp_v6.octets());
        assert!(translate_inbound_from_warp(
            &mut v6_syn,
            Ipv4Addr::new(10, 10, 10, 1),
            tun_v6,
            &cnt,
        ));
        assert_eq!(&v6_syn[24..40], &tun_v6.octets());

        // 3. Static Discord Voice UDP classification (subnet + 74-byte IP Discovery on any server IP)
        let discord_udp = crate::build_l3_udp_packet(
            IpAddr::V4(Ipv4Addr::new(10, 10, 10, 1)),
            50001,
            IpAddr::V4(Ipv4Addr::new(66, 22, 196, 12)),
            50002,
            b"VOICE",
        )
        .unwrap();
        assert!(is_static_warp_split_l3_packet(&discord_udp));

        let mut discovery = [0u8; 74];
        discovery[0..4].copy_from_slice(&[0x00, 0x01, 0x00, 0x46]);
        let gcp_voice = crate::build_l3_udp_packet(
            IpAddr::V4(Ipv4Addr::new(10, 10, 10, 1)),
            50005,
            IpAddr::V4(Ipv4Addr::new(34, 117, 59, 81)),
            50123,
            &discovery,
        )
        .unwrap();
        assert!(is_discord_voice_ip_discovery(&discovery));
        assert!(is_static_warp_split_l3_packet(&gcp_voice));
    }

    #[test]
    fn telegram_voip_udp_and_stun_route_via_warp_while_tcp_quic_and_dns_stay_out() {
        let tg_dc2_udp = crate::build_l3_udp_packet(
            IpAddr::V4(Ipv4Addr::new(10, 10, 10, 1)),
            50010,
            IpAddr::V4(Ipv4Addr::new(149, 154, 167, 51)),
            599,
            b"REFLECTOR",
        )
        .unwrap();
        assert!(is_static_warp_split_l3_packet(&tg_dc2_udp));

        let tg_dc5_udp = crate::build_l3_udp_packet(
            IpAddr::V4(Ipv4Addr::new(10, 10, 10, 1)),
            50011,
            IpAddr::V4(Ipv4Addr::new(91, 108, 56, 130)),
            1400,
            b"REFLECTOR",
        )
        .unwrap();
        assert!(is_static_warp_split_l3_packet(&tg_dc5_udp));

        let tg_v6_udp = crate::build_l3_udp_packet(
            IpAddr::V6("fd00:7665:6c61::1".parse().unwrap()),
            50012,
            IpAddr::V6("2001:b28:f23f::1".parse().unwrap()),
            599,
            b"REFLECTOR6",
        )
        .unwrap();
        assert!(is_static_warp_split_l3_packet(&tg_v6_udp));

        // Telegram DC TCP SYN must never match UDP WARP split classifier
        let mut tg_tcp_syn = vec![0u8; 40];
        tg_tcp_syn[0] = 0x45;
        tg_tcp_syn[2..4].copy_from_slice(&40u16.to_be_bytes());
        tg_tcp_syn[9] = 6;
        tg_tcp_syn[12..16].copy_from_slice(&[10, 10, 10, 1]);
        tg_tcp_syn[16..20].copy_from_slice(&[149, 154, 167, 51]);
        tg_tcp_syn[20..22].copy_from_slice(&50013u16.to_be_bytes());
        tg_tcp_syn[22..24].copy_from_slice(&443u16.to_be_bytes());
        tg_tcp_syn[32] = 5 << 4;
        tg_tcp_syn[33] = 0x02;
        assert!(!is_static_warp_split_l3_packet(&tg_tcp_syn));

        // Telegram web frontend (149.154.167.99) QUIC UDP must stay out
        let mut quic_long = [0u8; 24];
        quic_long[0] = 0xC0;
        let tg_web_quic = crate::build_l3_udp_packet(
            IpAddr::V4(Ipv4Addr::new(10, 10, 10, 1)),
            50014,
            IpAddr::V4(crate::TELEGRAM_WEB_FRONTEND_V4),
            443,
            &quic_long,
        )
        .unwrap();
        assert!(!is_static_warp_split_l3_packet(&tg_web_quic));

        // RFC 5389 STUN Binding Request to arbitrary public IP routes via WARP
        let mut stun = [0u8; 20];
        stun[0..2].copy_from_slice(&[0x00, 0x01]);
        stun[2..4].copy_from_slice(&[0x00, 0x00]);
        stun[4..8].copy_from_slice(&[0x21, 0x12, 0xA4, 0x42]);
        assert!(is_stun_voip_packet(&stun));
        let stun_udp = crate::build_l3_udp_packet(
            IpAddr::V4(Ipv4Addr::new(10, 10, 10, 1)),
            50015,
            IpAddr::V4(Ipv4Addr::new(95, 161, 76, 100)),
            32100,
            &stun,
        )
        .unwrap();
        assert!(is_static_warp_split_l3_packet(&stun_udp));

        // QUIC Long Header on :443 and DNS :53 must stay out
        let quic_443 = crate::build_l3_udp_packet(
            IpAddr::V4(Ipv4Addr::new(10, 10, 10, 1)),
            50016,
            IpAddr::V4(Ipv4Addr::new(95, 161, 76, 100)),
            443,
            &quic_long,
        )
        .unwrap();
        assert!(!is_stun_voip_packet(&quic_long));
        assert!(!is_static_warp_split_l3_packet(&quic_443));

        let dns_53 = crate::build_l3_udp_packet(
            IpAddr::V4(Ipv4Addr::new(10, 10, 10, 1)),
            50017,
            IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            53,
            &stun,
        )
        .unwrap();
        assert!(!is_static_warp_split_l3_packet(&dns_53));
    }
}
