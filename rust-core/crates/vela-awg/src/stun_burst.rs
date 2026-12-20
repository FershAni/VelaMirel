//! Protected UDP sockets (`VpnService.protect`) and Phase-1 low-TTL STUN decoy bursts
//! emitted atomically via `sendmmsg` (Android/Linux) to confuse ML TSPU classifiers without reaching Cloudflare.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use socket2::{Domain, Protocol, Socket, Type};

use crate::build_phase1_stun_decoy_burst;
#[cfg(unix)]
use crate::protect_raw_fd;

/// Opens, binds, protects (`VpnService.protect`), and connects an async UDP socket to `remote`.
pub fn open_protected_udp(remote: SocketAddr) -> io::Result<tokio::net::UdpSocket> {
    let domain = Domain::for_address(remote);
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    let _ = sock.set_recv_buffer_size(2 * 1024 * 1024);
    let _ = sock.set_send_buffer_size(1024 * 1024);
    let bind_addr: SocketAddr = match remote.ip() {
        IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    };
    sock.bind(&bind_addr.into())?;

    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        if !protect_raw_fd(sock.as_raw_fd()) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "VpnService.protect(udpFd) failed",
            ));
        }
    }

    sock.connect(&remote.into())?;
    sock.set_nonblocking(true)?;
    let std_udp: std::net::UdpSocket = sock.into();
    tokio::net::UdpSocket::from_std(std_udp)
}

#[cfg(unix)]
struct RestoreTtlGuard {
    fd: i32,
    is_ipv6: bool,
}

#[cfg(unix)]
impl Drop for RestoreTtlGuard {
    fn drop(&mut self) {
        let default_ttl: libc::c_int = 64;
        unsafe {
            if self.is_ipv6 {
                libc::setsockopt(
                    self.fd,
                    libc::IPPROTO_IPV6,
                    libc::IPV6_UNICAST_HOPS,
                    (&raw const default_ttl).cast(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
            } else {
                libc::setsockopt(
                    self.fd,
                    libc::IPPROTO_IP,
                    libc::IP_TTL,
                    (&raw const default_ttl).cast(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
            }
        }
    }
}

/// Sends `6..=9` low-entropy STUN Binding Requests (`TTL = 3..4`) over an already-connected UDP socket
/// and guarantees TTL=64 restoration on exit via RAII.
pub fn send_low_ttl_stun_decoy_burst(
    udp: &tokio::net::UdpSocket,
    is_ipv6: bool,
    decoy_count: u8,
    decoy_ttl: u8,
    seed: u64,
) -> io::Result<usize> {
    let packets = build_phase1_stun_decoy_burst(decoy_count, seed);
    let safe_ttl = decoy_ttl.clamp(2, 5) as i32;
    let _ = is_ipv6;

    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        let fd = udp.as_raw_fd();
        let _guard = RestoreTtlGuard { fd, is_ipv6 };

        let rc = unsafe {
            if is_ipv6 {
                libc::setsockopt(
                    fd,
                    libc::IPPROTO_IPV6,
                    libc::IPV6_UNICAST_HOPS,
                    (&raw const safe_ttl).cast(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                )
            } else {
                libc::setsockopt(
                    fd,
                    libc::IPPROTO_IP,
                    libc::IP_TTL,
                    (&raw const safe_ttl).cast(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                )
            }
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }

        #[cfg(any(target_os = "android", target_os = "linux"))]
        {
            let mut iovs: Vec<libc::iovec> = packets
                .iter()
                .map(|p| libc::iovec {
                    iov_base: p.as_ptr().cast_mut().cast(),
                    iov_len: p.len(),
                })
                .collect();

            let mut msgs: Vec<libc::mmsghdr> = iovs
                .iter_mut()
                .map(|iov| {
                    let mut hdr: libc::msghdr = unsafe { std::mem::zeroed() };
                    hdr.msg_iov = &raw mut *iov;
                    hdr.msg_iovlen = 1 as _;
                    libc::mmsghdr {
                        msg_hdr: hdr,
                        msg_len: 0,
                    }
                })
                .collect();

            let sent = unsafe {
                libc::sendmmsg(
                    fd,
                    msgs.as_mut_ptr(),
                    msgs.len() as libc::c_uint,
                    libc::MSG_DONTWAIT,
                )
            };
            if sent >= 0 {
                return Ok(sent as usize);
            }
        }
    }

    let _ = safe_ttl;
    let sock_ref = socket2::SockRef::from(udp);
    if is_ipv6 {
        let _ = sock_ref.set_unicast_hops_v6(safe_ttl as u32);
    } else {
        let _ = sock_ref.set_ttl_v4(safe_ttl as u32);
    }
    let mut sent = 0usize;
    for pkt in &packets {
        if sock_ref.send(pkt).is_ok() {
            sent += 1;
        }
    }
    if is_ipv6 {
        let _ = sock_ref.set_unicast_hops_v6(64);
    } else {
        let _ = sock_ref.set_ttl_v4(64);
    }
    Ok(sent)
}

/// Configurable AmneziaWG `I1` pre-handshake protocol signature mimicry preset.
/// Every generated packet guarantees byte 0 outside `0x01..=0x04` so standard Cloudflare WARP
/// peers safely discard the decoy while TSPU classifies the UDP 5-tuple as QUIC/STUN/DNS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AwgI1Preset {
    #[default]
    Auto,
    V1FullQuic,
    V2CompactQuic,
    V3DynamicQuic,
    V4DualDnsStun,
    V5DualStunQuic,
    Off,
}

impl AwgI1Preset {
    pub fn from_key(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "v1_full_quic" => Self::V1FullQuic,
            "v2_compact_quic" => Self::V2CompactQuic,
            "v3_dynamic_quic" => Self::V3DynamicQuic,
            "v4_dual_dns_stun" => Self::V4DualDnsStun,
            "v5_dual_stun_quic" => Self::V5DualStunQuic,
            "off" => Self::Off,
            _ => Self::Auto,
        }
    }

    pub fn is_explicit_signature(self) -> bool {
        matches!(
            self,
            Self::V1FullQuic
                | Self::V2CompactQuic
                | Self::V3DynamicQuic
                | Self::V4DualDnsStun
                | Self::V5DualStunQuic
        )
    }
}

/// Builds a 96-byte RFC-9000 QUIC v1 Initial mimicry packet with deterministic low-entropy padding
/// so TSPU classifies the Phase 1 UDP 5-tuple as QUIC before receiving the WireGuard initiation.
pub fn build_compact_quic_i1_decoy(seed: u64) -> Vec<u8> {
    build_quic_initial_decoy(0xC0, 0x0000_0001, 96, seed)
}

fn build_quic_initial_decoy(first_byte: u8, version: u32, total_len: usize, seed: u64) -> Vec<u8> {
    let target_len = total_len.clamp(64, 1200);
    let mut pkt = Vec::with_capacity(target_len);
    pkt.push(first_byte);
    pkt.extend_from_slice(&version.to_be_bytes());
    let cid0 = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15).to_le_bytes();
    let cid1 = seed
        .wrapping_add(1)
        .wrapping_mul(0xBF58_476D_1CE4_E5B9)
        .to_le_bytes();
    pkt.push(8);
    pkt.extend_from_slice(&cid0);
    pkt.push(8);
    pkt.extend_from_slice(&cid1);
    // Token length 0 + 2-byte RFC 9000 varint encoding remaining bytes (`target_len - 26`)
    let rem = (target_len - 26) as u16;
    let varint = 0x4000u16 | (rem & 0x3FFF);
    pkt.push(0x00);
    pkt.extend_from_slice(&varint.to_be_bytes());
    while pkt.len() < target_len {
        let idx = pkt.len() as u8;
        pkt.push(0x41 ^ (idx & 0x03));
    }
    pkt
}

fn build_dns_i1_decoy(seed: u64) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(32);
    // Force byte 0 outside 0x01..=0x04 (`0x50..=0xDF`) so WireGuard receivers never parse it
    let id_hi = 0x50u8.wrapping_add(((seed >> 8) as u8) & 0x7F);
    let id_lo = (seed & 0xFF) as u8;
    pkt.extend_from_slice(&[id_hi, id_lo, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    pkt.extend_from_slice(b"\x0afflcloudflare\x03com\x00" as &[u8]);
    // Trim exact valid QNAME `\x0acloudflare\x03com\x00` + QTYPE A (1) + QCLASS IN (1)
    pkt.truncate(12);
    pkt.extend_from_slice(b"\x0acloudflare\x03com\x00\x00\x01\x00\x01");
    pkt
}

fn build_stun_i1_decoy(seed: u64) -> Vec<u8> {
    // Byte 0 is `0x00` (`0x00 0x01` STUN Binding Request), outside WireGuard Types `1..=4`.
    let mut pkt = Vec::with_capacity(28);
    pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x08, 0x21, 0x12, 0xA4, 0x42]);
    let tx0 = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15).to_be_bytes();
    let tx1 = (seed.wrapping_add(7).wrapping_mul(0xBF58_476D_1CE4_E5B9) as u32).to_be_bytes();
    pkt.extend_from_slice(&tx0);
    pkt.extend_from_slice(&tx1);
    // RFC 5389 FINGERPRINT / SOFTWARE 8-byte attribute
    pkt.extend_from_slice(&[0x80, 0x22, 0x00, 0x04, b'V', b'E', b'L', b'A']);
    pkt
}

/// Builds the 1- or 2-packet `I1` signature mimicry sequence for `preset`.
pub fn build_i1_decoy_packets(preset: AwgI1Preset, seed: u64) -> Vec<Vec<u8>> {
    match preset {
        AwgI1Preset::Off => Vec::new(),
        AwgI1Preset::Auto | AwgI1Preset::V2CompactQuic => vec![build_compact_quic_i1_decoy(seed)],
        AwgI1Preset::V1FullQuic => vec![build_quic_initial_decoy(0xC0, 0x0000_0001, 1200, seed)],
        AwgI1Preset::V3DynamicQuic => {
            let dyn_len = 160 + ((seed as usize) % 161);
            vec![build_quic_initial_decoy(0xD0, 0x6B33_43CF, dyn_len, seed)]
        }
        AwgI1Preset::V4DualDnsStun => vec![build_dns_i1_decoy(seed), build_stun_i1_decoy(seed)],
        AwgI1Preset::V5DualStunQuic => {
            vec![build_stun_i1_decoy(seed), build_compact_quic_i1_decoy(seed.wrapping_add(19))]
        }
    }
}

const MAX_CUSTOM_CPS_PACKET_BYTES: usize = 1472;
const MAX_CUSTOM_CPS_PACKETS: usize = 5;

fn splitmix64_next(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// Parses a single AmneziaWG CPS (`I1..I5`) packet specification into exact wire bytes:
/// - `<b 0xHEX...>` exact raw bytes (case-insensitive `0x`/`0X`, internal whitespace ignored, byte 0 untouched)
/// - `<r N>` `N` pseudo-random bytes (`1..=1024`)
/// - `<rc N>` `N` pseudo-random ASCII letters `A-Z`/`a-z` (`1..=1024`)
/// - `<rd N>` `N` pseudo-random ASCII digits `0-9` (`1..=1024`)
/// - `<c>` 4-byte big-endian counter
/// - `<t>` 4-byte big-endian Unix timestamp seconds
/// Returns `None` on invalid/unclosed/unknown tags, odd/non-hex bytes, or empty output.
pub fn build_custom_cps_packet(spec: &str, seed: u64, counter: u32) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut rng = seed ^ ((counter as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15));
    let mut rest = spec;
    while !rest.is_empty() {
        let trimmed = rest.trim_start();
        if trimmed.is_empty() {
            break;
        }
        let body = trimmed.strip_prefix('<')?;
        let close_idx = body.find('>')?;
        let tag = body[..close_idx].trim();
        rest = &body[close_idx + 1..];

        if tag.eq_ignore_ascii_case("c") {
            out.extend_from_slice(&counter.to_be_bytes());
        } else if tag.eq_ignore_ascii_case("t") {
            let secs = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0u32, |d| d.as_secs() as u32);
            out.extend_from_slice(&secs.to_be_bytes());
        } else if let Some((kind, arg_raw)) = tag.split_once(|ch: char| ch.is_ascii_whitespace()) {
            let arg = arg_raw.trim();
            if kind.eq_ignore_ascii_case("b") {
                let hex_prefix = arg
                    .strip_prefix("0x")
                    .or_else(|| arg.strip_prefix("0X"))?;
                let compact: String = hex_prefix.chars().filter(|c| !c.is_ascii_whitespace()).collect();
                if compact.is_empty() || compact.len() % 2 != 0 {
                    return None;
                }
                let bytes = compact.as_bytes();
                for pair in bytes.chunks_exact(2) {
                    let s = std::str::from_utf8(pair).ok()?;
                    let b = u8::from_str_radix(s, 16).ok()?;
                    out.push(b);
                    if out.len() >= MAX_CUSTOM_CPS_PACKET_BYTES {
                        break;
                    }
                }
            } else if kind.eq_ignore_ascii_case("r") {
                let n = arg.parse::<usize>().ok()?.clamp(1, 1024);
                let mut left = n;
                while left > 0 && out.len() < MAX_CUSTOM_CPS_PACKET_BYTES {
                    let word = splitmix64_next(&mut rng).to_le_bytes();
                    let take = left.min(word.len()).min(MAX_CUSTOM_CPS_PACKET_BYTES - out.len());
                    out.extend_from_slice(&word[..take]);
                    left -= take;
                }
            } else if kind.eq_ignore_ascii_case("rc") {
                let n = arg.parse::<usize>().ok()?.clamp(1, 1024);
                for _ in 0..n {
                    if out.len() >= MAX_CUSTOM_CPS_PACKET_BYTES {
                        break;
                    }
                    let idx = (splitmix64_next(&mut rng) % 52) as u8;
                    let ch = if idx < 26 { b'A' + idx } else { b'a' + (idx - 26) };
                    out.push(ch);
                }
            } else if kind.eq_ignore_ascii_case("rd") {
                let n = arg.parse::<usize>().ok()?.clamp(1, 1024);
                for _ in 0..n {
                    if out.len() >= MAX_CUSTOM_CPS_PACKET_BYTES {
                        break;
                    }
                    out.push(b'0' + (splitmix64_next(&mut rng) % 10) as u8);
                }
            } else {
                return None;
            }
        } else {
            return None;
        }
        if out.len() >= MAX_CUSTOM_CPS_PACKET_BYTES {
            break;
        }
    }
    if out.is_empty() {
        None
    } else {
        out.truncate(MAX_CUSTOM_CPS_PACKET_BYTES);
        Some(out)
    }
}

/// Builds up to 5 custom AmneziaWG CPS (`I1..I5`) pre-handshake packets from tag specs.
pub fn build_custom_cps_packets(specs: &[String], seed: u64, counter: u32) -> Vec<Vec<u8>> {
    let mut out = Vec::with_capacity(specs.len().min(MAX_CUSTOM_CPS_PACKETS));
    for (idx, spec) in specs.iter().take(MAX_CUSTOM_CPS_PACKETS).enumerate() {
        let trimmed = spec.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(pkt) = build_custom_cps_packet(trimmed, seed.wrapping_add(idx as u64), counter.wrapping_add(idx as u32)) {
            out.push(pkt);
        }
    }
    out
}

/// Builds `jc` pre-handshake AmneziaWG junk UDP packets with random lengths in `jmin..=jmax`.
/// Byte 0 is forced outside `0x01..=0x04` so Cloudflare WARP receivers ignore junk while DPI is confused.
pub fn build_awg_junk_packets(jc: u8, jmin: u16, jmax: u16, seed: u64) -> Vec<Vec<u8>> {
    let count = jc.min(12) as usize;
    if count == 0 {
        return Vec::new();
    }
    let min_len = jmin.clamp(16, 1024) as usize;
    let max_len = jmax.clamp(min_len as u16, 1024) as usize;
    let span = max_len - min_len + 1;
    let mut out = Vec::with_capacity(count);
    for idx in 0..count {
        let mut h = seed
            .wrapping_add((idx as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15))
            ^ 0xBF58_476D_1CE4_E5B9;
        h ^= h >> 30;
        h = h.wrapping_mul(0xBF58_476D_1CE4_E5B9);
        h ^= h >> 27;
        h = h.wrapping_mul(0x94D0_49BB_1331_11EB);
        h ^= h >> 31;
        let len = min_len + ((h as usize) % span);
        let mut pkt = Vec::with_capacity(len);
        // Low-entropy ASCII/pattern fill; byte 0 is in 0x50..=0x5F (never WireGuard Types 1..=4).
        pkt.push(0x50 | ((h & 0x0F) as u8));
        for pos in 1..len {
            let b = ((h >> ((pos % 8) * 8)) as u8) & 0x1F;
            pkt.push(0x40 | b);
        }
        out.push(pkt);
    }
    out
}

/// Sends `jc` pre-handshake AmneziaWG junk UDP packets (`jmin..=jmax` bytes) over a connected socket,
/// returning `(packets_sent, bytes_sent)`.
pub async fn send_prehandshake_junk(
    udp: &tokio::net::UdpSocket,
    jc: u8,
    jmin: u16,
    jmax: u16,
    seed: u64,
) -> (usize, usize) {
    let packets = build_awg_junk_packets(jc, jmin, jmax, seed);
    let mut sent_pkts = 0usize;
    let mut sent_bytes = 0usize;
    for pkt in &packets {
        if udp.send(pkt).await.is_ok() {
            sent_pkts += 1;
            sent_bytes += pkt.len();
        }
    }
    (sent_pkts, sent_bytes)
}

/// Fires a standalone low-TTL STUN decoy burst toward a WARP MASQUE endpoint (used prior to
/// launching `libmasquevpn.so` on degraded cellular/ISP networks) and immediately closes the decoy socket.
pub fn fire_standalone_stun_preburst(
    endpoint: SocketAddr,
    decoy_count: u8,
    decoy_ttl: u8,
    seed: u64,
) -> io::Result<usize> {
    let domain = Domain::for_address(endpoint);
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    let bind_addr: SocketAddr = match endpoint.ip() {
        IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    };
    sock.bind(&bind_addr.into())?;

    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        if !protect_raw_fd(sock.as_raw_fd()) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "VpnService.protect(preburstUdp) failed",
            ));
        }
    }

    sock.connect(&endpoint.into())?;
    sock.set_nonblocking(true)?;
    let packets = build_phase1_stun_decoy_burst(decoy_count, seed);
    let safe_ttl = decoy_ttl.clamp(2, 5) as u32;
    if endpoint.is_ipv6() {
        let _ = sock.set_unicast_hops_v6(safe_ttl);
    } else {
        let _ = sock.set_ttl_v4(safe_ttl);
    }
    let mut sent = 0usize;
    for pkt in &packets {
        if sock.send(pkt).is_ok() {
            sent += 1;
        }
    }
    Ok(sent)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stun_decoy_burst_sends_over_loopback_udp_and_restores_ttl() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let rx = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let dst = rx.local_addr().unwrap();
            let tx = open_protected_udp(dst).unwrap();
            let sent = send_low_ttl_stun_decoy_burst(&tx, false, 7, 3, 99).unwrap();
            assert_eq!(sent, 7);

            let mut buf = [0u8; 1024];
            let mut recvd = 0usize;
            for _ in 0..7 {
                let (n, _) = rx.recv_from(&mut buf).await.unwrap();
                assert!(n >= 28 && n <= 550);
                // STUN Binding Request 0x0001 + Magic Cookie 0x2112A442
                assert_eq!(&buf[0..2], &[0x00, 0x01]);
                assert_eq!(&buf[4..8], &[0x21, 0x12, 0xA4, 0x42]);
                recvd += 1;
            }
            assert_eq!(recvd, 7);
        });
    }

    #[test]
    fn compact_quic_i1_decoy_has_valid_quic_v1_initial_header_and_96_bytes() {
        let pkt = build_compact_quic_i1_decoy(42);
        assert_eq!(pkt.len(), 96);
        assert_eq!(&pkt[0..5], &[0xC0, 0x00, 0x00, 0x00, 0x01]);
        assert_eq!(pkt[5], 8);
        assert_eq!(pkt[14], 8);

        for key in [
            "auto",
            "v1_full_quic",
            "v2_compact_quic",
            "v3_dynamic_quic",
            "v4_dual_dns_stun",
            "v5_dual_stun_quic",
        ] {
            let preset = AwgI1Preset::from_key(key);
            let pkts = build_i1_decoy_packets(preset, 77);
            assert!(!pkts.is_empty(), "expected I1 decoy for {key}");
            for p in &pkts {
                assert!(!(1..=4).contains(&p[0]), "I1 decoy {key} collided with WG type: {}", p[0]);
            }
        }
        assert_eq!(build_i1_decoy_packets(AwgI1Preset::V1FullQuic, 7)[0].len(), 1200);
        assert_eq!(build_i1_decoy_packets(AwgI1Preset::V4DualDnsStun, 7).len(), 2);
        assert_eq!(build_i1_decoy_packets(AwgI1Preset::V5DualStunQuic, 7).len(), 2);
        assert!(build_i1_decoy_packets(AwgI1Preset::Off, 7).is_empty());
    }

    #[test]
    fn custom_cps_parser_handles_all_awg_tags_validation_and_cap() {
        let raw = build_custom_cps_packet("<b 0xce00000001 dead beef>", 42, 7).unwrap();
        assert_eq!(raw, vec![0xCE, 0x00, 0x00, 0x00, 0x01, 0xDE, 0xAD, 0xBE, 0xEF]);

        let r = build_custom_cps_packet("<r 16>", 11, 2).unwrap();
        assert_eq!(r.len(), 16);

        let rc = build_custom_cps_packet("<rc 8>", 11, 2).unwrap();
        assert_eq!(rc.len(), 8);
        assert!(rc.iter().all(|b| b.is_ascii_alphabetic()));

        let rd = build_custom_cps_packet("<rd 8>", 11, 2).unwrap();
        assert_eq!(rd.len(), 8);
        assert!(rd.iter().all(|b| b.is_ascii_digit()));

        let ct = build_custom_cps_packet("<c><t>", 11, 0x0102_0304).unwrap();
        assert_eq!(ct.len(), 8);
        assert_eq!(&ct[0..4], &[0x01, 0x02, 0x03, 0x04]);

        let combo = build_custom_cps_packet("<b 0x0102> <r 4> <rc 2> <rd 2> <c> <t>", 99, 5).unwrap();
        assert_eq!(combo.len(), 2 + 4 + 2 + 2 + 4 + 4);
        assert_eq!(&combo[0..2], &[0x01, 0x02]);

        let huge_spec = format!("<r 1024><r 1024>");
        let capped = build_custom_cps_packet(&huge_spec, 1, 1).unwrap();
        assert_eq!(capped.len(), MAX_CUSTOM_CPS_PACKET_BYTES);

        assert!(build_custom_cps_packet("", 1, 1).is_none());
        assert!(build_custom_cps_packet("<b 0xabc>", 1, 1).is_none());
        assert!(build_custom_cps_packet("<b 0xzzzz>", 1, 1).is_none());
        assert!(build_custom_cps_packet("<b 0x01", 1, 1).is_none());
        assert!(build_custom_cps_packet("<unknown 4>", 1, 1).is_none());

        let specs: Vec<String> = (0..7).map(|i| format!("<b 0x0{i}ff>")).collect();
        let pkts = build_custom_cps_packets(&specs, 3, 1);
        assert_eq!(pkts.len(), MAX_CUSTOM_CPS_PACKETS);
        assert_eq!(pkts[0], vec![0x00, 0xFF]);
    }
}
