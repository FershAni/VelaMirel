//! Fast-path L3 IPv4/IPv6 UDP packet inspection and synthesis for DNS (`:53`) and QUIC (`:443`).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone)]
pub struct ParsedL3Udp<'a> {
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub src_port: u16,
    pub dst_port: u16,
    pub payload: &'a [u8],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ParsedTcpSyn {
    pub src_ip: IpAddr,
    pub src_port: u16,
    pub dst_ip: IpAddr,
    pub dst_port: u16,
}

/// Inspects a raw L3 IPv4 or IPv6 packet and extracts UDP endpoints + payload if protocol == UDP (17).
pub fn parse_l3_udp(pkt: &[u8]) -> Option<ParsedL3Udp<'_>> {
    if pkt.len() < 28 {
        return None;
    }
    match pkt[0] >> 4 {
        4 => {
            let ihl = ((pkt[0] & 0x0F) as usize) * 4;
            let total_len = (u16::from_be_bytes([pkt[2], pkt[3]]) as usize).min(pkt.len());
            if ihl < 20 || pkt[9] != 17 || total_len < ihl + 8 {
                return None;
            }
            // Ignore fragmented IPv4 packets
            let frag = u16::from_be_bytes([pkt[6], pkt[7]]);
            if (frag & 0x3FFF) != 0 {
                return None;
            }
            let src_ip = IpAddr::V4(Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]));
            let dst_ip = IpAddr::V4(Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]));
            let udp = &pkt[ihl..total_len];
            let src_port = u16::from_be_bytes([udp[0], udp[1]]);
            let dst_port = u16::from_be_bytes([udp[2], udp[3]]);
            let udp_len = (u16::from_be_bytes([udp[4], udp[5]]) as usize).min(udp.len());
            if udp_len < 8 {
                return None;
            }
            Some(ParsedL3Udp {
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                payload: &udp[8..udp_len],
            })
        }
        6 => {
            if pkt.len() < 48 || pkt[6] != 17 {
                return None;
            }
            let payload_len = (u16::from_be_bytes([pkt[4], pkt[5]]) as usize)
                .min(pkt.len().saturating_sub(40));
            if payload_len < 8 {
                return None;
            }
            let mut s_oct = [0u8; 16];
            let mut d_oct = [0u8; 16];
            s_oct.copy_from_slice(&pkt[8..24]);
            d_oct.copy_from_slice(&pkt[24..40]);
            let udp = &pkt[40..40 + payload_len];
            let src_port = u16::from_be_bytes([udp[0], udp[1]]);
            let dst_port = u16::from_be_bytes([udp[2], udp[3]]);
            let udp_len = (u16::from_be_bytes([udp[4], udp[5]]) as usize).min(udp.len());
            if udp_len < 8 {
                return None;
            }
            Some(ParsedL3Udp {
                src_ip: IpAddr::V6(Ipv6Addr::from(s_oct)),
                dst_ip: IpAddr::V6(Ipv6Addr::from(d_oct)),
                src_port,
                dst_port,
                payload: &udp[8..udp_len],
            })
        }
        _ => None,
    }
}

/// Extracts `(dst_ip, dst_port)` if `pkt` is an initial TCP `SYN` (`SYN == 1 && ACK == 0`).
pub fn parse_l3_tcp_initial_syn(pkt: &[u8]) -> Option<ParsedTcpSyn> {
    let (tuple, flags, _) = tcp_tuple(pkt)?;
    (flags & 0x12 == 0x02).then_some(tuple)
}

/// Shares the SYN parser's IPv4/IPv6 bounds checks with the per-connection route table.
pub(crate) fn tcp_tuple(pkt: &[u8]) -> Option<(ParsedTcpSyn, u8, u32)> {
    if pkt.len() < 40 {
        return None;
    }
    match pkt[0] >> 4 {
        4 => {
            if (u16::from_be_bytes([pkt[6], pkt[7]]) & 0x1FFF) != 0 {
                return None;
            }
            let ihl = ((pkt[0] & 0x0F) as usize) * 4;
            if ihl < 20 || pkt[9] != 6 || pkt.len() < ihl + 20 {
                return None;
            }
            let flags = pkt[ihl + 13];
            let seq = u32::from_be_bytes(pkt[ihl + 4..ihl + 8].try_into().ok()?);
            let src_ip = IpAddr::V4(Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]));
            let dst_ip = IpAddr::V4(Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]));
            let src_port = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
            let dst_port = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
            Some((ParsedTcpSyn {
                src_ip,
                src_port,
                dst_ip,
                dst_port,
            }, flags, seq))
        }
        6 => {
            if pkt.len() < 60 || pkt[6] != 6 {
                return None;
            }
            let flags = pkt[40 + 13];
            let seq = u32::from_be_bytes(pkt[44..48].try_into().ok()?);
            let mut s_oct = [0u8; 16];
            let mut d_oct = [0u8; 16];
            s_oct.copy_from_slice(&pkt[8..24]);
            d_oct.copy_from_slice(&pkt[24..40]);
            let src_ip = IpAddr::V6(Ipv6Addr::from(s_oct));
            let dst_ip = IpAddr::V6(Ipv6Addr::from(d_oct));
            let src_port = u16::from_be_bytes([pkt[40], pkt[41]]);
            let dst_port = u16::from_be_bytes([pkt[42], pkt[43]]);
            Some((ParsedTcpSyn {
                src_ip,
                src_port,
                dst_ip,
                dst_port,
            }, flags, seq))
        }
        _ => None,
    }
}

/// Wraps a UDP payload into a valid checksummed L3 IPv4 or IPv6 UDP packet (`src -> dst`).
pub fn build_l3_udp_packet(
    src_ip: IpAddr,
    src_port: u16,
    dst_ip: IpAddr,
    dst_port: u16,
    payload: &[u8],
) -> Option<Vec<u8>> {
    match (src_ip, dst_ip) {
        (IpAddr::V4(s4), IpAddr::V4(d4)) => {
            let udp_len = 8 + payload.len();
            let total_len = 20 + udp_len;
            if total_len > 65_535 {
                return None;
            }
            let mut pkt = Vec::with_capacity(total_len);
            pkt.push(0x45); // IPv4, IHL=20
            pkt.push(0x00);
            pkt.extend_from_slice(&(total_len as u16).to_be_bytes());
            pkt.extend_from_slice(&0u16.to_be_bytes());
            pkt.extend_from_slice(&0x4000u16.to_be_bytes()); // DF
            pkt.push(64); // TTL
            pkt.push(17); // UDP
            pkt.extend_from_slice(&0u16.to_be_bytes()); // Header checksum placeholder
            pkt.extend_from_slice(&s4.octets());
            pkt.extend_from_slice(&d4.octets());

            let ip_csum = ipv4_header_checksum(&pkt[..20]);
            pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

            // UDP header (checksum 0 is valid for IPv4 UDP, but we compute full RFC 768 checksum)
            pkt.extend_from_slice(&src_port.to_be_bytes());
            pkt.extend_from_slice(&dst_port.to_be_bytes());
            pkt.extend_from_slice(&(udp_len as u16).to_be_bytes());
            pkt.extend_from_slice(&0u16.to_be_bytes());
            pkt.extend_from_slice(payload);

            let u_csum = udp_v4_checksum(s4, d4, &pkt[20..]);
            pkt[26..28].copy_from_slice(&u_csum.to_be_bytes());
            Some(pkt)
        }
        (IpAddr::V6(s6), IpAddr::V6(d6)) => {
            let udp_len = 8 + payload.len();
            if udp_len > 65_535 {
                return None;
            }
            let mut pkt = Vec::with_capacity(40 + udp_len);
            pkt.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]); // IPv6 version 6
            pkt.extend_from_slice(&(udp_len as u16).to_be_bytes());
            pkt.push(17); // Next Header = UDP
            pkt.push(64); // Hop Limit
            pkt.extend_from_slice(&s6.octets());
            pkt.extend_from_slice(&d6.octets());

            pkt.extend_from_slice(&src_port.to_be_bytes());
            pkt.extend_from_slice(&dst_port.to_be_bytes());
            pkt.extend_from_slice(&(udp_len as u16).to_be_bytes());
            pkt.extend_from_slice(&0u16.to_be_bytes());
            pkt.extend_from_slice(payload);

            let u_csum = udp_v6_checksum(s6, d6, &pkt[40..]);
            pkt[46..48].copy_from_slice(&u_csum.to_be_bytes());
            Some(pkt)
        }
        _ => None,
    }
}

fn ipv4_header_checksum(hdr: &[u8]) -> u16 {
    let mut sum = 0u32;
    for chunk in hdr.chunks_exact(2) {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    fold_ones_complement(sum)
}

fn udp_v4_checksum(src: Ipv4Addr, dst: Ipv4Addr, udp_segment: &[u8]) -> u16 {
    let mut sum = 0u32;
    for chunk in src.octets().chunks_exact(2) {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    for chunk in dst.octets().chunks_exact(2) {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    sum += 17u32;
    sum += udp_segment.len() as u32;
    sum = add_slice_checksum(sum, udp_segment);
    let c = fold_ones_complement(sum);
    if c == 0 { 0xFFFF } else { c }
}

fn udp_v6_checksum(src: Ipv6Addr, dst: Ipv6Addr, udp_segment: &[u8]) -> u16 {
    let mut sum = 0u32;
    for chunk in src.octets().chunks_exact(2) {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    for chunk in dst.octets().chunks_exact(2) {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    let len = udp_segment.len() as u32;
    sum += len >> 16;
    sum += len & 0xFFFF;
    sum += 17u32;
    sum = add_slice_checksum(sum, udp_segment);
    let c = fold_ones_complement(sum);
    if c == 0 { 0xFFFF } else { c }
}

fn add_slice_checksum(mut sum: u32, buf: &[u8]) -> u32 {
    let mut chunks = buf.chunks_exact(2);
    for chunk in &mut chunks {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    if let Some(&rem) = chunks.remainder().first() {
        sum += (rem as u32) << 8;
    }
    sum
}

fn fold_ones_complement(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// Extracts TCP destination port from a raw L3 IPv4 or IPv6 packet if protocol == TCP (6).
pub fn extract_l3_tcp_dst_port(pkt: &[u8]) -> Option<u16> {
    if pkt.len() < 40 {
        return None;
    }
    match pkt[0] >> 4 {
        4 => {
            if (u16::from_be_bytes([pkt[6], pkt[7]]) & 0x1FFF) != 0 {
                return None;
            }
            let ihl = ((pkt[0] & 0x0F) as usize) * 4;
            if ihl < 20 || pkt[9] != 6 || pkt.len() < ihl + 4 {
                return None;
            }
            Some(u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]))
        }
        6 => {
            if pkt.len() < 44 || pkt[6] != 6 {
                return None;
            }
            Some(u16::from_be_bytes([pkt[42], pkt[43]]))
        }
        _ => None,
    }
}

/// Synthesizes a valid RFC 792 IPv4 (`type=3, code=3`) or RFC 4443 IPv6 (`type=1, code=4`)
/// ICMP Port Unreachable reply so UDP:443 QUIC sockets fall back to TCP in 0 ms.
pub fn build_l3_icmp_port_unreachable(orig_pkt: &[u8]) -> Option<Vec<u8>> {
    if orig_pkt.len() < 28 {
        return None;
    }
    match orig_pkt[0] >> 4 {
        4 => {
            let ihl = ((orig_pkt[0] & 0x0F) as usize) * 4;
            if ihl < 20 || orig_pkt[9] != 17 || orig_pkt.len() < ihl + 8 {
                return None;
            }
            let quote_len = (ihl + 8).min(orig_pkt.len());
            let total_len = 20 + 8 + quote_len;
            let mut pkt = Vec::with_capacity(total_len);
            pkt.push(0x45);
            pkt.push(0xC0);
            pkt.extend_from_slice(&(total_len as u16).to_be_bytes());
            pkt.extend_from_slice(&0u16.to_be_bytes());
            pkt.extend_from_slice(&0x4000u16.to_be_bytes());
            pkt.push(64);
            pkt.push(1); // ICMP
            pkt.extend_from_slice(&0u16.to_be_bytes());
            pkt.extend_from_slice(&orig_pkt[16..20]); // src = orig_dst
            pkt.extend_from_slice(&orig_pkt[12..16]); // dst = orig_src
            let ip_csum = ipv4_header_checksum(&pkt[..20]);
            pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

            // ICMP Type 3 (Destination Unreachable), Code 3 (Port Unreachable)
            pkt.extend_from_slice(&[3, 3, 0, 0, 0, 0, 0, 0]);
            pkt.extend_from_slice(&orig_pkt[..quote_len]);
            let icmp_csum = fold_ones_complement(add_slice_checksum(0, &pkt[20..]));
            pkt[22..24].copy_from_slice(&icmp_csum.to_be_bytes());
            Some(pkt)
        }
        6 => {
            if orig_pkt.len() < 48 || orig_pkt[6] != 17 {
                return None;
            }
            let quote_len = orig_pkt.len().min(1232);
            let icmp_len = 8 + quote_len;
            let mut pkt = Vec::with_capacity(40 + icmp_len);
            pkt.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
            pkt.extend_from_slice(&(icmp_len as u16).to_be_bytes());
            pkt.push(58); // ICMPv6
            pkt.push(64);
            pkt.extend_from_slice(&orig_pkt[24..40]); // src = orig_dst
            pkt.extend_from_slice(&orig_pkt[8..24]);  // dst = orig_src

            // ICMPv6 Type 1 (Destination Unreachable), Code 4 (Port Unreachable)
            pkt.extend_from_slice(&[1, 4, 0, 0, 0, 0, 0, 0]);
            pkt.extend_from_slice(&orig_pkt[..quote_len]);

            let mut sum = 0u32;
            for chunk in pkt[8..24].chunks_exact(2) {
                sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
            }
            for chunk in pkt[24..40].chunks_exact(2) {
                sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
            }
            sum += (icmp_len as u32) >> 16;
            sum += (icmp_len as u32) & 0xFFFF;
            sum += 58u32;
            sum = add_slice_checksum(sum, &pkt[40..]);
            let icmp6_csum = fold_ones_complement(sum);
            pkt[42..44].copy_from_slice(&icmp6_csum.to_be_bytes());
            Some(pkt)
        }
        _ => None,
    }
}
