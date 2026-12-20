//! Non-root unprivileged ICMP `AutoTTL` hop-distance measurement, asymmetric GFE/GGC correction,
//! bounded cache, and adaptive fake-leak TTL cap tightening.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use parking_lot::Mutex;

use crate::FakeTtlMode;
use crate::sys::emit_log;

const MAX_AUTOTTL_CACHE: usize = 256;
const MAX_SUBNET_CAP_CACHE: usize = 128;
const AUTOTTL_POS_TTL: Duration = Duration::from_secs(600);
const AUTOTTL_NEG_TTL: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum SubnetPrefix {
    V4([u8; 3]), // /24
    V6([u8; 6]), // /48
}

#[derive(Debug, Clone, Copy)]
struct SubnetCapEntry {
    max_safe_ttl: u8,
    expires_at: Instant,
}

#[derive(Debug, Clone, Copy)]
struct AutoTtlEntry {
    in_ttl: Option<u8>,
    max_safe_ttl: Option<u8>,
    expires_at: Instant,
}

struct AutoTtlState {
    by_ip: HashMap<IpAddr, AutoTtlEntry>,
    by_subnet: HashMap<SubnetPrefix, SubnetCapEntry>,
}

static AUTOTTL_CACHE: OnceLock<Mutex<AutoTtlState>> = OnceLock::new();

fn cache() -> &'static Mutex<AutoTtlState> {
    AUTOTTL_CACHE.get_or_init(|| {
        Mutex::new(AutoTtlState {
            by_ip: HashMap::with_capacity(64),
            by_subnet: HashMap::with_capacity(32),
        })
    })
}

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    }
}

fn subnet_prefix_for(ip: IpAddr) -> SubnetPrefix {
    match normalize_ip(ip) {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            SubnetPrefix::V4([o[0], o[1], o[2]])
        }
        IpAddr::V6(v6) => {
            let o = v6.octets();
            SubnetPrefix::V6([o[0], o[1], o[2], o[3], o[4], o[5]])
        }
    }
}

/// Clears cached per-IP hop measurements and leak caps (e.g. on network transition).
pub fn clear_autottl_cache() {
    let mut guard = cache().lock();
    guard.by_ip.clear();
    guard.by_subnet.clear();
}

/// Computes safe outbound fake TTL from an observed server inbound `in_ttl`.
/// Applies extra safety margin + cap `5` when `in_ttl in 65..=128` (asymmetric Google GFE/GGC routes).
pub fn calc_safe_auto_ttl(in_ttl: u8, delta: u8, min_ttl: u8, max_ttl: u8) -> u8 {
    if in_ttl == 0 {
        return 1;
    }
    let init_ttl: u8 = if in_ttl <= 64 {
        64
    } else if in_ttl <= 128 {
        128
    } else {
        255
    };
    let hops = init_ttl.saturating_sub(in_ttl);
    if hops <= 1 {
        return 1;
    }
    let asym_128 = (65..=128).contains(&in_ttl);
    let eff_delta = if asym_128 {
        delta.saturating_add(2)
    } else {
        delta
    };
    let eff_max = if in_ttl >= 118 && in_ttl <= 128 {
        // Close local ISP/mobile GGC caches (<= 10 hops from 128): cap initial fake TTL at 4
        // so decoys do not leak into the real origin on first handshake.
        let base_cap = if max_ttl == 0 { 4 } else { max_ttl };
        base_cap.min(4)
    } else if asym_128 && (max_ttl == 0 || max_ttl > 5) {
        5
    } else if max_ttl == 0 {
        16
    } else {
        max_ttl
    };
    let low = min_ttl.max(1);
    let high = eff_max.max(low);
    hops.saturating_sub(eff_delta)
        .max(low)
        .min(hops.saturating_sub(1).max(1))
        .min(high)
        .max(1)
}

/// Tightens `max_safe_ttl` when a fake packet reached the real origin server (`TLS Alert` / `RST`).
pub fn record_fake_leak(ip: IpAddr, leaked_ttl: u8) {
    let norm_ip = normalize_ip(ip);
    let prefix = subnet_prefix_for(norm_ip);
    let new_cap = leaked_ttl.saturating_sub(1).max(1);
    let now = Instant::now();
    let mut guard = cache().lock();
    trim_cache_if_needed(&mut guard.by_ip, now);
    let entry = guard.by_ip.entry(norm_ip).or_insert(AutoTtlEntry {
        in_ttl: None,
        max_safe_ttl: None,
        expires_at: now + AUTOTTL_NEG_TTL,
    });
    let updated = match entry.max_safe_ttl {
        Some(prev) => prev.min(new_cap),
        None => new_cap,
    };
    if entry.max_safe_ttl != Some(updated) {
        entry.max_safe_ttl = Some(updated);
        entry.expires_at = entry.expires_at.max(now + AUTOTTL_POS_TTL);
        emit_log(
            1,
            &format!("autottl: fake leaked to {norm_ip} at ttl={leaked_ttl} -> cap={updated}"),
        );
    }

    trim_subnet_cache_if_needed(&mut guard.by_subnet, now);
    let subnet_exp = now + AUTOTTL_POS_TTL;
    guard
        .by_subnet
        .entry(prefix)
        .and_modify(|s| {
            s.max_safe_ttl = s.max_safe_ttl.min(new_cap);
            s.expires_at = s.expires_at.max(subnet_exp);
        })
        .or_insert(SubnetCapEntry {
            max_safe_ttl: new_cap,
            expires_at: subnet_exp,
        });
}

fn trim_cache_if_needed(map: &mut HashMap<IpAddr, AutoTtlEntry>, now: Instant) {
    if map.len() >= MAX_AUTOTTL_CACHE {
        map.retain(|_, v| v.expires_at > now);
        if map.len() >= MAX_AUTOTTL_CACHE
            && let Some(k) = map.keys().next().copied()
        {
            map.remove(&k);
        }
    }
}

fn trim_subnet_cache_if_needed(map: &mut HashMap<SubnetPrefix, SubnetCapEntry>, now: Instant) {
    if map.len() >= MAX_SUBNET_CAP_CACHE {
        map.retain(|_, v| v.expires_at > now);
        if map.len() >= MAX_SUBNET_CAP_CACHE
            && let Some(&oldest) = map
                .iter()
                .min_by_key(|(_, v)| v.expires_at)
                .map(|(k, _)| k)
        {
            map.remove(&oldest);
        }
    }
}

/// Resolves the effective fake TTL for `ip` using `FakeTtlMode`, probing via unprivileged
/// `SOCK_DGRAM` ICMP (`IP_RECVTTL` / `IPV6_RECVHOPLIMIT`) on cache miss.
pub async fn resolve_effective_fake_ttl(ip: IpAddr, mode: FakeTtlMode) -> u8 {
    let norm_ip = normalize_ip(ip);
    let prefix = subnet_prefix_for(norm_ip);
    let cached_cap = {
        let now = Instant::now();
        let mut guard = cache().lock();
        let ip_cap = if let Some(entry) = guard.by_ip.get(&norm_ip).copied() {
            if entry.expires_at > now {
                entry.max_safe_ttl
            } else {
                guard.by_ip.remove(&norm_ip);
                None
            }
        } else {
            None
        };
        let subnet_cap = if let Some(entry) = guard.by_subnet.get(&prefix).copied() {
            if entry.expires_at > now {
                Some(entry.max_safe_ttl)
            } else {
                guard.by_subnet.remove(&prefix);
                None
            }
        } else {
            None
        };
        match (ip_cap, subnet_cap) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    };

    let raw_ttl = match mode {
        FakeTtlMode::None => 1,
        FakeTtlMode::FixedTtl(t) => t.clamp(1, 16),
        FakeTtlMode::AutoTtl {
            delta,
            min_ttl,
            max_ttl,
        } => {
            let cached_in_ttl = {
                let now = Instant::now();
                let guard = cache().lock();
                guard
                    .by_ip
                    .get(&norm_ip)
                    .filter(|e| e.expires_at > now)
                    .map(|e| e.in_ttl)
            };
            let in_ttl_opt = match cached_in_ttl {
                Some(v) => v,
                None => {
                    let measured = probe_icmp_in_ttl(norm_ip).await;
                    let now = Instant::now();
                    let mut guard = cache().lock();
                    trim_cache_if_needed(&mut guard.by_ip, now);
                    let prev_cap = guard.by_ip.get(&norm_ip).and_then(|e| e.max_safe_ttl);
                    guard.by_ip.insert(
                        norm_ip,
                        AutoTtlEntry {
                            in_ttl: measured,
                            max_safe_ttl: prev_cap,
                            expires_at: now
                                + if measured.is_some() {
                                    AUTOTTL_POS_TTL
                                } else {
                                    AUTOTTL_NEG_TTL
                                },
                        },
                    );
                    if let Some(in_ttl) = measured {
                        let computed = calc_safe_auto_ttl(in_ttl, delta, min_ttl, max_ttl);
                        emit_log(
                            0,
                            &format!(
                                "autottl: measured ip={norm_ip} in_ttl={in_ttl} -> fake_ttl={computed}"
                            ),
                        );
                    }
                    measured
                }
            };
            match in_ttl_opt {
                Some(in_ttl) => calc_safe_auto_ttl(in_ttl, delta, min_ttl, max_ttl),
                None => 4u8.clamp(min_ttl.max(2), max_ttl.max(min_ttl.max(2))),
            }
        }
    };

    match cached_cap {
        Some(cap) => raw_ttl.min(cap).max(1),
        None => raw_ttl.max(1),
    }
}

/// Probes `ip` with a lightweight unprivileged 16-byte ICMP Echo packet protected via `VpnService.protect`
/// and returns the inbound `IP_TTL` / `IPV6_HOPLIMIT` control message value if supported.
pub async fn probe_icmp_in_ttl(ip: IpAddr) -> Option<u8> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        probe_icmp_in_ttl_unix(ip).await
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = ip;
        None
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
async fn probe_icmp_in_ttl_unix(ip: IpAddr) -> Option<u8> {
    use std::os::fd::{FromRawFd, OwnedFd};

    const IP_TTL_OPT: libc::c_int = 2;
    const IP_RECVTTL_OPT: libc::c_int = 12;
    const IPV6_RECVHOPLIMIT_OPT: libc::c_int = 51;
    const IPV6_HOPLIMIT_OPT: libc::c_int = 52;

    let norm_ip = match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    };

    if match norm_ip {
        IpAddr::V4(v4) => v4.is_unspecified() || v4.is_loopback(),
        IpAddr::V6(v6) => v6.is_unspecified() || v6.is_loopback(),
    } {
        return None;
    }

    let (family, proto) = match norm_ip {
        IpAddr::V4(_) => (libc::AF_INET, libc::IPPROTO_ICMP),
        IpAddr::V6(_) => (libc::AF_INET6, libc::IPPROTO_ICMPV6),
    };

    let raw_fd = unsafe { libc::socket(family, libc::SOCK_DGRAM | libc::SOCK_NONBLOCK, proto) };
    if raw_fd < 0 {
        return None;
    }
    let fd_guard = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    use std::os::fd::AsRawFd;
    let fd = fd_guard.as_raw_fd();

    let on: libc::c_int = 1;
    let opt_rc = unsafe {
        match norm_ip {
            IpAddr::V4(_) => libc::setsockopt(
                fd,
                libc::IPPROTO_IP,
                IP_RECVTTL_OPT,
                (&raw const on).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            ),
            IpAddr::V6(_) => libc::setsockopt(
                fd,
                libc::IPPROTO_IPV6,
                IPV6_RECVHOPLIMIT_OPT,
                (&raw const on).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            ),
        }
    };
    if opt_rc < 0 || !crate::sys::protect_fd_if_needed(fd) {
        return None;
    }

    let seq: u16 = 0x564D;
    let mut pkt = [0u8; 16];
    pkt[0] = match norm_ip {
        IpAddr::V4(_) => 8,
        IpAddr::V6(_) => 128,
    };
    pkt[6..8].copy_from_slice(&seq.to_be_bytes());
    pkt[8..16].copy_from_slice(b"VELATTL!");
    if let IpAddr::V4(_) = norm_ip {
        let cs = icmp_checksum(&pkt);
        pkt[2..4].copy_from_slice(&cs.to_be_bytes());
    }

    let send_rc = unsafe {
        match norm_ip {
            IpAddr::V4(v4) => {
                let mut sa: libc::sockaddr_in = std::mem::zeroed();
                sa.sin_family = libc::AF_INET as libc::sa_family_t;
                sa.sin_addr = libc::in_addr {
                    s_addr: u32::from_ne_bytes(v4.octets()),
                };
                libc::sendto(
                    fd,
                    pkt.as_ptr().cast(),
                    pkt.len(),
                    0,
                    (&raw const sa).cast(),
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                )
            }
            IpAddr::V6(v6) => {
                let mut sa: libc::sockaddr_in6 = std::mem::zeroed();
                sa.sin6_family = libc::AF_INET6 as libc::sa_family_t;
                sa.sin6_addr = libc::in6_addr {
                    s6_addr: v6.octets(),
                };
                libc::sendto(
                    fd,
                    pkt.as_ptr().cast(),
                    pkt.len(),
                    0,
                    (&raw const sa).cast(),
                    std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                )
            }
        }
    };
    if send_rc < 0 {
        return None;
    }

    let expected_type: u8 = match norm_ip {
        IpAddr::V4(_) => 0,
        IpAddr::V6(_) => 129,
    };

    for _ in 0..12 {
        tokio::time::sleep(Duration::from_millis(15)).await;
        let mut rbuf = [0u8; 128];
        let mut from: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let mut ctrl = [0u64; 16]; // 128 bytes 8-byte aligned
        let mut iov = libc::iovec {
            iov_base: rbuf.as_mut_ptr().cast(),
            iov_len: rbuf.len(),
        };
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_name = (&raw mut from).cast();
        msg.msg_namelen = std::mem::size_of::<libc::sockaddr_storage>() as _;
        msg.msg_iov = &raw mut iov;
        msg.msg_iovlen = 1 as _;
        msg.msg_control = ctrl.as_mut_ptr().cast();
        msg.msg_controllen = std::mem::size_of_val(&ctrl) as _;

        let n = unsafe { libc::recvmsg(fd, &raw mut msg, libc::MSG_DONTWAIT) };
        if n < 8 {
            continue;
        }
        if rbuf[0] != expected_type || u16::from_be_bytes([rbuf[6], rbuf[7]]) != seq {
            continue;
        }

        let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(&raw const msg) };
        while !cmsg.is_null() {
            let hdr = unsafe { &*cmsg };
            let is_v4_ttl = matches!(norm_ip, IpAddr::V4(_))
                && hdr.cmsg_level == libc::IPPROTO_IP
                && (hdr.cmsg_type == IP_TTL_OPT || hdr.cmsg_type == IP_RECVTTL_OPT);
            let is_v6_ttl = matches!(norm_ip, IpAddr::V6(_))
                && hdr.cmsg_level == libc::IPPROTO_IPV6
                && hdr.cmsg_type == IPV6_HOPLIMIT_OPT;
            if is_v4_ttl || is_v6_ttl {
                let data_ptr = unsafe { libc::CMSG_DATA(cmsg) };
                let hdr_offset = (data_ptr as usize).saturating_sub(cmsg as usize);
                let avail = (hdr.cmsg_len as usize).saturating_sub(hdr_offset);
                let in_ttl: i32 = if avail >= std::mem::size_of::<libc::c_int>() {
                    let mut val: libc::c_int = 0;
                    unsafe {
                        std::ptr::copy_nonoverlapping(
                            data_ptr,
                            (&raw mut val).cast::<u8>(),
                            std::mem::size_of::<libc::c_int>(),
                        );
                    }
                    val
                } else if avail >= 1 {
                    unsafe { *data_ptr as i32 }
                } else {
                    0
                };
                if (1..=255).contains(&in_ttl) {
                    return Some(in_ttl as u8);
                }
            }
            cmsg = unsafe { libc::CMSG_NXTHDR(&raw const msg, cmsg) };
        }
    }
    None
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn icmp_checksum(buf: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < buf.len() {
        sum += u16::from_be_bytes([buf[i], buf[i + 1]]) as u32;
        i += 2;
    }
    if i < buf.len() {
        sum += (buf[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    static TEST_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn calc_safe_auto_ttl_handles_symmetric_and_asymmetric_google_routes() {
        let _guard = TEST_LOCK.lock();
        // Symmetric Linux server (init_ttl=64, in_ttl=55 -> 9 hops, delta=3 -> 6, clamped to max=5 -> 5)
        assert_eq!(calc_safe_auto_ttl(55, 3, 2, 5), 5);
        // Very close server (3 hops, delta=2 -> clamped to min_ttl=2 and < hops)
        assert_eq!(calc_safe_auto_ttl(61, 2, 2, 5), 2);
        // Asymmetric GFE/GGC return path (in_ttl=114 -> 14 hops, delta=2 -> eff_delta=4, capped at 5)
        assert_eq!(calc_safe_auto_ttl(114, 2, 2, 8), 5);
        // Very close local ISP/mobile GGC cache (in_ttl=119 -> 9 hops, capped at 4)
        assert_eq!(calc_safe_auto_ttl(119, 2, 3, 5), 4);
        // Fake leak tightens cap for the affected IP
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77));
        clear_autottl_cache();
        record_fake_leak(ip, 5);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let ttl = rt.block_on(resolve_effective_fake_ttl(ip, FakeTtlMode::FixedTtl(6)));
        assert_eq!(ttl, 4);
        // Tightened leak cap stays valid for AUTOTTL_POS_TTL (600 s), not short negative TTL (60 s)
        {
            let guard = cache().lock();
            let entry = guard.by_ip.get(&ip).expect("leak entry present");
            assert_eq!(entry.max_safe_ttl, Some(4));
            let remaining = entry.expires_at.saturating_duration_since(Instant::now());
            assert!(
                remaining > Duration::from_secs(300),
                "expected leak cap TTL > 300s, got {remaining:?}"
            );
        }
        clear_autottl_cache();
    }

    #[test]
    fn record_fake_leak_shares_cap_across_v4_24_and_v6_48_subnets_and_clears_on_reset() {
        let _guard = TEST_LOCK.lock();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        clear_autottl_cache();

        let v4_a = IpAddr::V4(Ipv4Addr::new(178, 49, 157, 12));
        let v4_sibling = IpAddr::V4(Ipv4Addr::new(178, 49, 157, 204));
        let v4_other = IpAddr::V4(Ipv4Addr::new(178, 49, 158, 12));
        record_fake_leak(v4_a, 5);
        assert_eq!(
            rt.block_on(resolve_effective_fake_ttl(v4_sibling, FakeTtlMode::FixedTtl(6))),
            4
        );
        assert_eq!(
            rt.block_on(resolve_effective_fake_ttl(v4_other, FakeTtlMode::FixedTtl(6))),
            6
        );

        let v6_a: IpAddr = "2001:4860:4826:400::1".parse().unwrap();
        let v6_sibling: IpAddr = "2001:4860:4826:500::2".parse().unwrap();
        let v6_other: IpAddr = "2001:4860:4827:400::1".parse().unwrap();
        record_fake_leak(v6_a, 4);
        assert_eq!(
            rt.block_on(resolve_effective_fake_ttl(v6_sibling, FakeTtlMode::FixedTtl(5))),
            3
        );
        assert_eq!(
            rt.block_on(resolve_effective_fake_ttl(v6_other, FakeTtlMode::FixedTtl(5))),
            5
        );

        clear_autottl_cache();
        assert_eq!(
            rt.block_on(resolve_effective_fake_ttl(v4_sibling, FakeTtlMode::FixedTtl(6))),
            6
        );
        assert_eq!(
            rt.block_on(resolve_effective_fake_ttl(v6_sibling, FakeTtlMode::FixedTtl(5))),
            5
        );
    }
}
