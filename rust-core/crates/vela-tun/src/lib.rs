//! L3/L4 userspace `smoltcp` TUN router, DNS/QUIC fast-path interceptors,
//! Telegram IPv4/IPv6 CIDR classification, and WARP TCP MSS clamping.

pub mod l3_nat;
pub mod l3_udp;
pub mod tcp_stack;

#[cfg(test)]
mod hybrid_first_tests;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub use l3_udp::{ParsedL3Udp, ParsedTcpSyn, build_l3_udp_packet, parse_l3_tcp_initial_syn, parse_l3_udp};
pub use tcp_stack::{
    TunEngineController, TunRouterConfig, TunSharedContext, TunTelemetry, TunWarpMode,
    run_tun_packet_router,
};

/// Maximum TCP MSS permitted over Cloudflare MASQUE / WireGuard (`1280` tunnel MTU headroom).
pub const WARP_SAFE_TCP_MSS: u16 = 1_140;

/// Telegram web frontend IP (`t.me` / `telegram.org`) which must remain on standard HTTPS DPI
/// rather than MTProto/SOCKS5 DC proxy transport.
pub const TELEGRAM_WEB_FRONTEND_V4: Ipv4Addr = Ipv4Addr::new(149, 154, 167, 99);

/// Returns true if an IPv4 UDP packet targets the virtual Smart-DNS TUN resolver (`192.0.2.3:53`).
pub fn is_virtual_tun_dns_ipv4_query(dst_ip: Ipv4Addr, dst_port: u16) -> bool {
    dst_port == 53 && dst_ip == vela_dns::VIRTUAL_TUN_DNS_V4
}

/// Classifies whether an IPv4 or IPv6 destination belongs to Telegram DC infrastructure
/// (unwrapping `::ffff:0:0/96` IPv4-mapped IPv6 addresses and excluding web frontend `149.154.167.99`).
pub fn is_telegram_dc_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_telegram_dc_ipv4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped_v4) = v6.to_ipv4_mapped() {
                return is_telegram_dc_ipv4(mapped_v4);
            }
            is_telegram_dc_ipv6(v6)
        }
    }
}

/// Classifies whether an IPv4 destination belongs to Telegram DC infrastructure (excluding web frontend).
pub fn is_telegram_dc_ipv4(ip: Ipv4Addr) -> bool {
    if ip == TELEGRAM_WEB_FRONTEND_V4 {
        return false;
    }
    let u = u32::from_be_bytes(ip.octets());
    const CIDRS: &[(u32, u8)] = &[
        (u32::from_be_bytes([149, 154, 160, 0]), 20),
        (u32::from_be_bytes([91, 108, 4, 0]), 22),
        (u32::from_be_bytes([91, 108, 8, 0]), 22),
        (u32::from_be_bytes([91, 108, 12, 0]), 22),
        (u32::from_be_bytes([91, 108, 16, 0]), 22),
        (u32::from_be_bytes([91, 108, 20, 0]), 22),
        (u32::from_be_bytes([91, 108, 56, 0]), 22),
        (u32::from_be_bytes([91, 105, 192, 0]), 23),
        (u32::from_be_bytes([185, 76, 151, 0]), 24),
    ];
    CIDRS.iter().any(|&(net, prefix)| {
        let mask = if prefix == 0 { 0 } else { !0u32 << (32 - prefix) };
        (u & mask) == (net & mask)
    })
}

pub fn is_telegram_dc_ipv6(ip: Ipv6Addr) -> bool {
    let seg = ip.segments();
    // 2001:b28:f23c::/48, 2001:b28:f23d::/48, 2001:b28:f23f::/48,
    // 2001:67c:4e8::/48 (DC2-DC4), 2a0a:f280::/29 (DC5 & DC203)
    (seg[0] == 0x2001 && seg[1] == 0x0b28 && matches!(seg[2], 0xf23c | 0xf23d | 0xf23f))
        || (seg[0] == 0x2001 && seg[1] == 0x067c && seg[2] == 0x04e8)
        || (seg[0] == 0x2a0a && (seg[1] & 0xFFF8) == 0xf280)
}

/// Clamps TCP `MSS` option in-place on an IPv4 TCP `SYN` / `SYN-ACK` packet to `max_mss`
/// and recomputes the full RFC 793 TCP checksum so MASQUE/AWG tunnels never drop oversized TLS certificates.
pub fn clamp_ipv4_tcp_syn_mss(pkt: &mut [u8], max_mss: u16) -> bool {
    if pkt.len() < 40 || (pkt[0] >> 4) != 4 {
        return false;
    }
    if (u16::from_be_bytes([pkt[6], pkt[7]]) & 0x3FFF) != 0 {
        return false;
    }
    let ihl = ((pkt[0] & 0x0F) as usize) * 4;
    let total_len = (u16::from_be_bytes([pkt[2], pkt[3]]) as usize).min(pkt.len());
    if ihl < 20 || pkt[9] != 6 || total_len < ihl + 20 {
        return false;
    }
    let tcp_hdr_start = ihl;
    let flags = pkt[tcp_hdr_start + 13];
    if (flags & 0x02) == 0 {
        return false;
    }
    let data_offset = ((pkt[tcp_hdr_start + 12] >> 4) as usize) * 4;
    if data_offset <= 20 || tcp_hdr_start + data_offset > total_len {
        return false;
    }

    let mut opt_pos = tcp_hdr_start + 20;
    let opt_end = tcp_hdr_start + data_offset;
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
                let clamped = max_mss.to_be_bytes();
                pkt[opt_pos + 2] = clamped[0];
                pkt[opt_pos + 3] = clamped[1];
                changed = true;
            }
            break;
        }
        opt_pos += opt_len;
    }

    if changed {
        recompute_ipv4_tcp_checksum(&mut pkt[..total_len], ihl);
    }
    changed
}

fn recompute_ipv4_tcp_checksum(pkt: &mut [u8], ihl: usize) {
    let tcp_len = pkt.len() - ihl;
    pkt[ihl + 16] = 0;
    pkt[ihl + 17] = 0;

    let mut sum: u32 = 0;
    for chunk in pkt[12..20].chunks_exact(2) {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    sum += 6u32;
    sum += tcp_len as u32;

    let tcp_slice = &pkt[ihl..];
    let mut chunks = tcp_slice.chunks_exact(2);
    for chunk in &mut chunks {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    if let Some(&rem) = chunks.remainder().first() {
        sum += (rem as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    let csum = !(sum as u16);
    let bytes = csum.to_be_bytes();
    pkt[ihl + 16] = bytes[0];
    pkt[ihl + 17] = bytes[1];
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener as StdTcpListener;
    use std::sync::Arc;
    use std::thread;
    use std::time::Duration;
    use tokio::sync::{mpsc, watch};
    use vela_dns::{DNS_QTYPE_A, SmartDnsConfig, build_dns_query, extract_ipv4_answers};

    #[test]
    fn matches_telegram_ipv4_ipv6_and_excludes_web_frontend() {
        assert!(is_telegram_dc_ip(IpAddr::V4(Ipv4Addr::new(149, 154, 167, 220))));
        assert!(is_telegram_dc_ip(IpAddr::V6("2001:67c:4e8:f002::a".parse().unwrap())));
        assert!(is_telegram_dc_ip(IpAddr::V6("::ffff:149.154.167.51".parse().unwrap())));
        assert!(!is_telegram_dc_ip(IpAddr::V4(TELEGRAM_WEB_FRONTEND_V4)));
        assert!(!is_telegram_dc_ip(IpAddr::V6("::ffff:149.154.167.99".parse().unwrap())));
    }

    #[test]
    fn clamps_tcp_syn_mss_to_1140_with_valid_checksum() {
        let mut pkt = vec![0u8; 44];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&44u16.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 6;
        pkt[12..16].copy_from_slice(&[10, 10, 10, 1]);
        pkt[16..20].copy_from_slice(&[162, 159, 198, 1]);
        pkt[20..22].copy_from_slice(&51234u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&443u16.to_be_bytes());
        pkt[32] = 6 << 4;
        pkt[33] = 0x02;
        pkt[40..44].copy_from_slice(&[2, 4, 0x05, 0xB4]);

        assert!(clamp_ipv4_tcp_syn_mss(&mut pkt, WARP_SAFE_TCP_MSS));
        assert_eq!(u16::from_be_bytes([pkt[42], pkt[43]]), WARP_SAFE_TCP_MSS);
        assert_ne!(u16::from_be_bytes([pkt[36], pkt[37]]), 0);
    }

    #[test]
    fn tun_router_intercepts_l3_dns_and_routes_smoltcp_tls_stream_via_vela_dpi() {
        // 1. Start mock upstream HTTPS server receiving split TLS ClientHello directly from `vela-tun` -> `vela-dpi`
        let upstream_listener = StdTcpListener::bind("127.0.0.1:0").unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();
        let server_thread = thread::spawn(move || {
            let (mut conn, _) = upstream_listener.accept().unwrap();
            let mut total_rx = Vec::new();
            let mut buf = [0u8; 256];
            while total_rx.len() < 335 {
                let n = conn.read(&mut buf).unwrap_or(0);
                if n == 0 {
                    break;
                }
                total_rx.extend_from_slice(&buf[..n]);
            }
            assert_eq!(total_rx.len(), 335);
            // Reply with TLS ServerHello + payload
            let mut reply = vec![0x16, 0x03, 0x03, 0x00, 0x08, 0x02];
            reply.extend_from_slice(b"VELA_TUN_OK");
            conn.write_all(&reply).unwrap();
            conn.flush().unwrap();
            let _ = conn.shutdown(std::net::Shutdown::Write);
            while conn.read(&mut buf).unwrap_or(0) > 0 {}
        });

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();

        rt.block_on(async {
            let yt_proxy = Ipv4Addr::new(95, 164, 11, 20);
            let cfg = TunRouterConfig {
                dns_config: SmartDnsConfig {
                    verified_youtube_proxy_v4: Some(yt_proxy),
                    ..SmartDnsConfig::default()
                },
                ..TunRouterConfig::default()
            };
            let ctx = Arc::new(TunSharedContext::new(cfg));
            let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(128);
            let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(128);
            let (shut_tx, shut_rx) = watch::channel(false);

            let router_handle = tokio::spawn(run_tun_packet_router(
                in_rx,
                out_tx,
                Arc::clone(&ctx),
                shut_rx,
            ));

            // A. Test raw L3 UDP :53 Smart-DNS query to virtual TUN DNS 192.0.2.3:53
            let dns_wire = build_dns_query(0x7788, "www.youtube.com", DNS_QTYPE_A).unwrap();
            let l3_dns = build_l3_udp_packet(
                IpAddr::V4(Ipv4Addr::new(10, 10, 10, 1)),
                53000,
                IpAddr::V4(vela_dns::VIRTUAL_TUN_DNS_V4),
                53,
                &dns_wire,
            )
            .unwrap();
            in_tx.send(l3_dns).await.unwrap();

            let l3_dns_reply = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
                .await
                .unwrap()
                .unwrap();
            let parsed_udp = parse_l3_udp(&l3_dns_reply).unwrap();
            assert_eq!(parsed_udp.src_port, 53);
            assert_eq!(parsed_udp.dst_port, 53000);
            assert_eq!(extract_ipv4_answers(parsed_udp.payload), vec![yt_proxy]);

            // B. Test raw L3 QUIC UDP :443 suppression
            let mut quic_init = vec![0u8; 96];
            quic_init[0] = 0xC3;
            quic_init[1..5].copy_from_slice(&1u32.to_be_bytes());
            let l3_quic = build_l3_udp_packet(
                IpAddr::V4(Ipv4Addr::new(10, 10, 10, 1)),
                54000,
                IpAddr::V4(Ipv4Addr::new(142, 250, 74, 14)),
                443,
                &quic_init,
            )
            .unwrap();
            in_tx.send(l3_quic).await.unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
            assert_eq!(ctx.tun_telemetry.dropped_quic_packets.load(std::sync::atomic::Ordering::Relaxed), 1);

            // C. Drive a client smoltcp TCP stack over L3 packets into `vela-tun` -> `vela-dpi` -> `upstream_addr`!
            use smoltcp::iface::{Config as ClientIfaceCfg, Interface as ClientIface, SocketSet as ClientSet};
            use smoltcp::socket::tcp::{Socket as ClientTcp, SocketBuffer as ClientBuf};
            use smoltcp::time::Instant as SmolInstant;
            use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, Ipv4Address};

            // Minimal client-side smoltcp stack exchanging L3 packets with `in_tx` / `out_rx`
            struct ClientPhy {
                rx: std::collections::VecDeque<Vec<u8>>,
                tx: std::collections::VecDeque<Vec<u8>>,
            }
            struct CRx(Vec<u8>);
            impl smoltcp::phy::RxToken for CRx {
                fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R { f(&self.0) }
            }
            struct CTx<'a>(&'a mut std::collections::VecDeque<Vec<u8>>);
            impl smoltcp::phy::TxToken for CTx<'_> {
                fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
                    let mut b = vec![0u8; len];
                    let r = f(&mut b);
                    self.0.push_back(b);
                    r
                }
            }
            impl smoltcp::phy::Device for ClientPhy {
                type RxToken<'a> = CRx;
                type TxToken<'a> = CTx<'a>;
                fn receive(&mut self, _: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
                    Some((CRx(self.rx.pop_front()?), CTx(&mut self.tx)))
                }
                fn transmit(&mut self, _: SmolInstant) -> Option<Self::TxToken<'_>> {
                    Some(CTx(&mut self.tx))
                }
                fn capabilities(&self) -> smoltcp::phy::DeviceCapabilities {
                    let mut c = smoltcp::phy::DeviceCapabilities::default();
                    c.medium = smoltcp::phy::Medium::Ip;
                    c.max_transmission_unit = 1280;
                    c
                }
            }

            let mut c_phy = ClientPhy {
                rx: std::collections::VecDeque::new(),
                tx: std::collections::VecDeque::new(),
            };
            let boot = std::time::Instant::now();
            let c_now = || SmolInstant::from_micros(boot.elapsed().as_micros() as i64);
            let mut c_iface = ClientIface::new(ClientIfaceCfg::new(HardwareAddress::Ip), &mut c_phy, c_now());
            c_iface.update_ip_addrs(|a| {
                let _ = a.push(IpCidr::new(IpAddress::Ipv4(Ipv4Address::new(10, 10, 10, 1)), 30));
            });
            let _ = c_iface.routes_mut().add_default_ipv4_route(Ipv4Address::new(10, 10, 10, 2));

            let mut c_set = ClientSet::new(vec![]);
            let mut c_tcp = ClientTcp::new(ClientBuf::new(vec![0u8; 16384]), ClientBuf::new(vec![0u8; 16384]));
            let IpAddr::V4(up_v4) = upstream_addr.ip() else { unreachable!() };
            let o = up_v4.octets();
            c_tcp
                .connect(
                    c_iface.context(),
                    (IpAddress::Ipv4(Ipv4Address::new(o[0], o[1], o[2], o[3])), upstream_addr.port()),
                    49152,
                )
                .unwrap();
            let c_handle = c_set.add(c_tcp);

            let ch_payload = vela_proto::build_fake_tls_client_hello("rr2.googlevideo.com", 320, 123);
            let mut sent_ch = false;
            let mut collected_reply = Vec::new();

            for _ in 0..80 {
                let _ = c_iface.poll(c_now(), &mut c_phy, &mut c_set);
                while let Some(p) = c_phy.tx.pop_front() {
                    in_tx.send(p).await.unwrap();
                }
                {
                    let sock = c_set.get_mut::<ClientTcp>(c_handle);
                    if !sent_ch && sock.can_send() {
                        sock.send_slice(&ch_payload).unwrap();
                        sent_ch = true;
                    }
                    if sock.can_recv() {
                        let _ = sock.recv(|s| {
                            collected_reply.extend_from_slice(s);
                            (s.len(), ())
                        });
                    }
                }
                let _ = c_iface.poll(c_now(), &mut c_phy, &mut c_set);
                while let Some(p) = c_phy.tx.pop_front() {
                    in_tx.send(p).await.unwrap();
                }
                if collected_reply.len() >= 17 {
                    break;
                }
                if let Ok(Some(resp_pkt)) =
                    tokio::time::timeout(Duration::from_millis(25), out_rx.recv()).await
                {
                    c_phy.rx.push_back(resp_pkt);
                }
            }

            assert!(
                collected_reply.ends_with(b"VELA_TUN_OK"),
                "unexpected TUN TCP reply len={}",
                collected_reply.len()
            );

            let snap = ctx.snapshot_json();
            assert!(snap.contains("\"dnsFastSynth\":1"), "snap={snap}");
            assert!(snap.contains("\"dpiFlows\":1"), "snap={snap}");

            let _ = shut_tx.send(true);
            let _ = router_handle.await;
        });

        server_thread.join().unwrap();
    }

    #[test]
    fn tun_router_routes_telegram_dc_tcp_stream_via_local_mirrly_socks5_uplink() {
        // Mock local `libmirrlyengine.so` SOCKS5 listener verifying target 149.154.167.51:443
        let mirrly_listener = StdTcpListener::bind("127.0.0.1:0").unwrap();
        let mirrly_port = mirrly_listener.local_addr().unwrap().port();
        let mirrly_thread = thread::spawn(move || {
            let (mut conn, _) = mirrly_listener.accept().unwrap();
            let mut greet = [0u8; 3];
            conn.read_exact(&mut greet).unwrap();
            assert_eq!(greet, [0x05, 0x01, 0x00]);
            conn.write_all(&[0x05, 0x00]).unwrap();

            let mut req = [0u8; 10];
            conn.read_exact(&mut req).unwrap();
            assert_eq!(
                req,
                [0x05, 0x01, 0x00, 0x01, 149, 154, 167, 51, 0x01, 0xBB]
            );
            conn.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x05, 0xA3])
                .unwrap();

            let mut frame = [0u8; 16];
            conn.read_exact(&mut frame).unwrap();
            assert_eq!(&frame, b"TG_MTPROTO_FRAME");
            conn.write_all(b"MIRRLY_WS_OK").unwrap();
            conn.flush().unwrap();
            let _ = conn.shutdown(std::net::Shutdown::Write);
            let mut drain = [0u8; 64];
            while conn.read(&mut drain).unwrap_or(0) > 0 {}
        });

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();

        rt.block_on(async {
            let ctx = Arc::new(TunSharedContext::new(TunRouterConfig {
                mirrly_socks5_port: mirrly_port,
                ..TunRouterConfig::default()
            }));
            let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(128);
            let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(128);
            let (shut_tx, shut_rx) = watch::channel(false);

            let router_handle = tokio::spawn(run_tun_packet_router(
                in_rx,
                out_tx,
                Arc::clone(&ctx),
                shut_rx,
            ));

            use smoltcp::iface::{Config as ClientIfaceCfg, Interface as ClientIface, SocketSet as ClientSet};
            use smoltcp::socket::tcp::{Socket as ClientTcp, SocketBuffer as ClientBuf};
            use smoltcp::time::Instant as SmolInstant;
            use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, Ipv4Address};

            struct ClientPhy {
                rx: std::collections::VecDeque<Vec<u8>>,
                tx: std::collections::VecDeque<Vec<u8>>,
            }
            struct CRx(Vec<u8>);
            impl smoltcp::phy::RxToken for CRx {
                fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
                    f(&self.0)
                }
            }
            struct CTx<'a>(&'a mut std::collections::VecDeque<Vec<u8>>);
            impl smoltcp::phy::TxToken for CTx<'_> {
                fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
                    let mut b = vec![0u8; len];
                    let r = f(&mut b);
                    self.0.push_back(b);
                    r
                }
            }
            impl smoltcp::phy::Device for ClientPhy {
                type RxToken<'a> = CRx;
                type TxToken<'a> = CTx<'a>;
                fn receive(
                    &mut self,
                    _: SmolInstant,
                ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
                    Some((CRx(self.rx.pop_front()?), CTx(&mut self.tx)))
                }
                fn transmit(&mut self, _: SmolInstant) -> Option<Self::TxToken<'_>> {
                    Some(CTx(&mut self.tx))
                }
                fn capabilities(&self) -> smoltcp::phy::DeviceCapabilities {
                    let mut c = smoltcp::phy::DeviceCapabilities::default();
                    c.medium = smoltcp::phy::Medium::Ip;
                    c.max_transmission_unit = 1280;
                    c
                }
            }

            let mut c_phy = ClientPhy {
                rx: std::collections::VecDeque::new(),
                tx: std::collections::VecDeque::new(),
            };
            let boot = std::time::Instant::now();
            let c_now = || SmolInstant::from_micros(boot.elapsed().as_micros() as i64);
            let mut c_iface = ClientIface::new(
                ClientIfaceCfg::new(HardwareAddress::Ip),
                &mut c_phy,
                c_now(),
            );
            c_iface.update_ip_addrs(|a| {
                let _ = a.push(IpCidr::new(
                    IpAddress::Ipv4(Ipv4Address::new(10, 10, 10, 1)),
                    30,
                ));
            });
            let _ = c_iface
                .routes_mut()
                .add_default_ipv4_route(Ipv4Address::new(10, 10, 10, 2));

            let mut c_set = ClientSet::new(vec![]);
            let mut c_tcp = ClientTcp::new(
                ClientBuf::new(vec![0u8; 16384]),
                ClientBuf::new(vec![0u8; 16384]),
            );
            c_tcp
                .connect(
                    c_iface.context(),
                    (IpAddress::Ipv4(Ipv4Address::new(149, 154, 167, 51)), 443),
                    49200,
                )
                .unwrap();
            let c_handle = c_set.add(c_tcp);

            let mut sent_tg = false;
            let mut reply = Vec::new();
            for _ in 0..80 {
                let _ = c_iface.poll(c_now(), &mut c_phy, &mut c_set);
                while let Some(p) = c_phy.tx.pop_front() {
                    in_tx.send(p).await.unwrap();
                }
                {
                    let sock = c_set.get_mut::<ClientTcp>(c_handle);
                    if !sent_tg && sock.can_send() {
                        sock.send_slice(b"TG_MTPROTO_FRAME").unwrap();
                        sent_tg = true;
                    }
                    if sock.can_recv() {
                        let _ = sock.recv(|s| {
                            reply.extend_from_slice(s);
                            (s.len(), ())
                        });
                    }
                }
                if reply.len() >= 12 {
                    break;
                }
                if let Ok(Some(resp_pkt)) =
                    tokio::time::timeout(Duration::from_millis(25), out_rx.recv()).await
                {
                    c_phy.rx.push_back(resp_pkt);
                }
            }

            assert_eq!(&reply, b"MIRRLY_WS_OK");
            let snap = ctx.snapshot_json();
            assert!(snap.contains("\"telegramFlows\":1"), "snap={snap}");

            let _ = shut_tx.send(true);
            let _ = router_handle.await;
        });

        mirrly_thread.join().unwrap();
    }

    #[test]
    fn tun_router_selective_warp_split_clamps_mss_snats_and_tunnels_l3_over_vela_awg() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();

        rt.block_on(async {
            let (c_priv, c_pub) = vela_awg::generate_x25519_keypair();
            let (s_priv, s_pub) = vela_awg::generate_x25519_keypair();
            let mock_wg_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let mock_wg_addr = mock_wg_udp.local_addr().unwrap();

            let warp_v4 = Ipv4Addr::new(172, 16, 0, 2);
            let tun_v4 = Ipv4Addr::new(10, 10, 10, 1);
            let discord_ip = Ipv4Addr::new(162, 159, 136, 234);

            // Mock WireGuard/WARP peer validating WARP Reserved + MSS<=1140 + SNAT 172.16.0.2,
            // then returning SYN-ACK with MSS=1400 so `vela-tun` clamps inbound MSS to 1140 + DNAT 10.10.10.1!
            let wg_server = tokio::spawn(async move {
                let mut responder =
                    vela_awg::crypto::MockWgResponder::new(s_priv, c_pub, 0, 0, 1, 2, 4);
                let mut buf = [0u8; 2048];
                let mut peer_addr: Option<std::net::SocketAddr> = None;

                loop {
                    let (n, peer) =
                        tokio::time::timeout(Duration::from_secs(3), mock_wg_udp.recv_from(&mut buf))
                            .await
                            .unwrap()
                            .unwrap();
                    let p = &buf[..n];
                    if p.len() == 148 && p[0] == 0x01 {
                        let resp = responder.handle_initiation(p).unwrap();
                        assert_eq!(responder.observed_reserved, [108, 125, 1]);
                        mock_wg_udp.send_to(&resp, peer).await.unwrap();
                        peer_addr = Some(peer);
                    } else if p[0] == 0x04 && Some(peer) == peer_addr {
                        let mut inner = responder.decapsulate_from_client(p).unwrap();
                        if !inner.is_empty() {
                            // Verify outbound TCP SYN SNAT + MSS <= 1140 clamp
                            assert_eq!(&inner[12..16], &warp_v4.octets());
                            assert_eq!(&inner[16..20], &discord_ip.octets());
                            assert_eq!(u16::from_be_bytes([inner[42], inner[43]]), WARP_SAFE_TCP_MSS);

                            // Flip into SYN-ACK with MSS=1400 -> verify `vela-tun` clamps to 1140 and DNATs to 10.10.10.1
                            inner[12..16].copy_from_slice(&discord_ip.octets());
                            inner[16..20].copy_from_slice(&warp_v4.octets());
                            inner[20..22].copy_from_slice(&443u16.to_be_bytes());
                            inner[22..24].copy_from_slice(&51000u16.to_be_bytes());
                            inner[33] = 0x12; // SYN-ACK
                            inner[42..44].copy_from_slice(&1400u16.to_be_bytes());
                            let wire = responder.encapsulate_to_client(&inner);
                            mock_wg_udp.send_to(&wire, peer).await.unwrap();
                            break;
                        }
                    }
                }
            });

            let ctx = Arc::new(TunSharedContext::new(TunRouterConfig::default()));
            ctx.dns_resolver.warp_split_ips.insert_batch(&[discord_ip]);
            ctx.configure_warp(
                TunWarpMode::SelectiveSplit,
                Some(vela_awg::AwgTunnelConfig {
                    endpoints: vec![mock_wg_addr],
                    local_private_key: c_priv,
                    peer_public_key: s_pub,
                    preshared_key: [0u8; 32],
                    warp_reserved: [108, 125, 1],
                    address_v4: warp_v4,
                    address_v6: None,
                    network_key: "wifi_split_test".into(),
                    is_cloudflare_anycast: true,
                    allow_endpoint_fallback: false,
                    multiple_profile_endpoints: false,
                    s1: 0,
                    s2: 0,
                    s3: 0,
                    s4: 0,
                    jc: 0,
                    jmin: 0,
                    jmax: 0,
                    h1: 1,
                    h1_max: 1,
                    h2: 2,
                    h2_max: 2,
                    h3: 3,
                    h3_max: 3,
                    h4: 4,
                    h4_max: 4,
                    dns_v4: None,
                    screen_on: true,
                    i1_preset: vela_awg::AwgI1Preset::Auto,
                    custom_i_packets: Vec::new(),
                    disable_i1_decoy: false,
                    disable_junk: false,
                }),
                vec!["custom-split.example".into()],
            );

            let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(64);
            let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(64);
            let (shut_tx, shut_rx) = watch::channel(false);
            let router = tokio::spawn(run_tun_packet_router(
                in_rx,
                out_tx,
                Arc::clone(&ctx),
                shut_rx,
            ));

            // Inject outbound L3 IPv4 TCP SYN targeting DNS-learned `discord_ip:443` with MSS=1460
            let mut syn = vec![0u8; 44];
            syn[0] = 0x45;
            syn[2..4].copy_from_slice(&44u16.to_be_bytes());
            syn[8] = 64;
            syn[9] = 6;
            syn[12..16].copy_from_slice(&tun_v4.octets());
            syn[16..20].copy_from_slice(&discord_ip.octets());
            syn[20..22].copy_from_slice(&51000u16.to_be_bytes());
            syn[22..24].copy_from_slice(&443u16.to_be_bytes());
            syn[32] = 6 << 4;
            syn[33] = 0x02; // SYN
            syn[40..44].copy_from_slice(&[2, 4, 0x05, 0xB4]); // MSS=1460
            in_tx.send(syn).await.unwrap();

            let syn_ack = tokio::time::timeout(Duration::from_secs(3), out_rx.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&syn_ack[12..16], &discord_ip.octets());
            assert_eq!(&syn_ack[16..20], &tun_v4.octets());
            assert_eq!(
                u16::from_be_bytes([syn_ack[42], syn_ack[43]]),
                WARP_SAFE_TCP_MSS
            );

            let snap = ctx.snapshot_json();
            assert!(snap.contains("\"warpMode\":\"selective_split\""), "snap={snap}");
            assert!(snap.contains("\"awgConnected\":true"), "snap={snap}");
            assert!(snap.contains("\"warpSplitPkts\":1"), "snap={snap}");
            assert!(snap.contains("\"warpMssClamped\":2"), "snap={snap}");

            let _ = shut_tx.send(true);
            let _ = router.await;
            wg_server.await.unwrap();
        });
    }

    #[test]
    fn parallel_syn_burst_to_same_destination_establishes_all_flows() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let ctx = Arc::new(TunSharedContext::new(TunRouterConfig::default()));
            let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(64);
            let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(64);
            let (shut_tx, shut_rx) = watch::channel(false);
            let router = tokio::spawn(run_tun_packet_router(in_rx, out_tx, Arc::clone(&ctx), shut_rx));

            let dst = Ipv4Addr::new(142, 250, 74, 14);
            for src_port in [52001u16, 52002u16] {
                let mut syn = vec![0u8; 40];
                syn[0] = 0x45;
                syn[2..4].copy_from_slice(&40u16.to_be_bytes());
                syn[8] = 64;
                syn[9] = 6;
                syn[12..16].copy_from_slice(&[10, 10, 10, 1]);
                syn[16..20].copy_from_slice(&dst.octets());
                syn[20..22].copy_from_slice(&src_port.to_be_bytes());
                syn[22..24].copy_from_slice(&443u16.to_be_bytes());
                syn[32] = 5 << 4;
                syn[33] = 0x02;
                let ip_csum = !{
                    let mut s = 0u32;
                    for c in syn[..20].chunks_exact(2) {
                        s += u16::from_be_bytes([c[0], c[1]]) as u32;
                    }
                    while (s >> 16) != 0 {
                        s = (s & 0xFFFF) + (s >> 16);
                    }
                    s as u16
                };
                syn[10..12].copy_from_slice(&ip_csum.to_be_bytes());
                recompute_ipv4_tcp_checksum(&mut syn, 20);
                in_tx.send(syn).await.unwrap();
            }

            let mut acked_ports = Vec::new();
            for _ in 0..8 {
                let Ok(Some(pkt)) = tokio::time::timeout(Duration::from_millis(200), out_rx.recv()).await else {
                    break;
                };
                if pkt.len() >= 40 && pkt[9] == 6 && (pkt[33] & 0x12) == 0x12 {
                    acked_ports.push(u16::from_be_bytes([pkt[22], pkt[23]]));
                }
                if acked_ports.len() >= 2 {
                    break;
                }
            }
            assert!(acked_ports.contains(&52001), "missing SYN-ACK 52001: {acked_ports:?}");
            assert!(acked_ports.contains(&52002), "missing SYN-ACK 52002: {acked_ports:?}");

            let _ = shut_tx.send(true);
            let _ = router.await;
        });
    }

    #[test]
    fn reassembles_two_segment_pq_client_hello_across_mtu_1280() {
        let upstream_listener = StdTcpListener::bind("127.0.0.1:0").unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();
        // Expand a valid ClientHello with extra RFC 7685 padding (~1,750 B) so it spans >= 2 MTU-1280 TCP segments
        let mut ch_payload = vela_proto::build_fake_tls_client_hello("www.youtube.com", 512, 77);
        let pad_val_len = 1234usize;
        let added_ext_bytes = 4 + pad_val_len;
        ch_payload.extend_from_slice(&0x0015u16.to_be_bytes());
        ch_payload.extend_from_slice(&(pad_val_len as u16).to_be_bytes());
        ch_payload.resize(ch_payload.len() + pad_val_len, 0x00);
        let new_rec_len = (ch_payload.len() - 5) as u16;
        ch_payload[3..5].copy_from_slice(&new_rec_len.to_be_bytes());
        let new_hs_len = (ch_payload.len() - 9) as u32;
        ch_payload[6] = ((new_hs_len >> 16) & 0xFF) as u8;
        ch_payload[7] = ((new_hs_len >> 8) & 0xFF) as u8;
        ch_payload[8] = (new_hs_len & 0xFF) as u8;
        let old_exts_len = u16::from_be_bytes([ch_payload[52], ch_payload[53]]) as usize;
        let new_exts_len = (old_exts_len + added_ext_bytes) as u16;
        ch_payload[52..54].copy_from_slice(&new_exts_len.to_be_bytes());
        assert!(vela_proto::locate_tls_client_hello_sni(&ch_payload).is_some());

        let expected_len = ch_payload.len();
        assert!(
            expected_len >= 1700,
            "PQ-sized ClientHello must exceed single 1280-MTU TCP MSS (len={expected_len})"
        );

        let server_thread = thread::spawn(move || {
            let (mut conn, _) = upstream_listener.accept().unwrap();
            let framed_expected_len = expected_len + 15;
            let mut total_rx = Vec::with_capacity(framed_expected_len);
            let mut buf = [0u8; 2048];
            while total_rx.len() < framed_expected_len {
                let n = conn.read(&mut buf).unwrap_or(0);
                if n == 0 {
                    break;
                }
                total_rx.extend_from_slice(&buf[..n]);
            }
            assert_eq!(total_rx.len(), framed_expected_len);
            let mut reply = vec![0x16, 0x03, 0x03, 0x00, 0x08, 0x02];
            reply.extend_from_slice(b"PQ_CH_REASSEMBLED");
            conn.write_all(&reply).unwrap();
            conn.flush().unwrap();
            let _ = conn.shutdown(std::net::Shutdown::Write);
            while conn.read(&mut buf).unwrap_or(0) > 0 {}
        });

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();

        rt.block_on(async {
            let ctx = Arc::new(TunSharedContext::new(TunRouterConfig::default()));
            let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(128);
            let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(128);
            let (shut_tx, shut_rx) = watch::channel(false);

            let router_handle = tokio::spawn(run_tun_packet_router(
                in_rx,
                out_tx,
                Arc::clone(&ctx),
                shut_rx,
            ));

            use smoltcp::iface::{Config as ClientIfaceCfg, Interface as ClientIface, SocketSet as ClientSet};
            use smoltcp::socket::tcp::{Socket as ClientTcp, SocketBuffer as ClientBuf};
            use smoltcp::time::Instant as SmolInstant;
            use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, Ipv4Address};

            struct ClientPhy {
                rx: std::collections::VecDeque<Vec<u8>>,
                tx: std::collections::VecDeque<Vec<u8>>,
            }
            struct CRx(Vec<u8>);
            impl smoltcp::phy::RxToken for CRx {
                fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R { f(&self.0) }
            }
            struct CTx<'a>(&'a mut std::collections::VecDeque<Vec<u8>>);
            impl smoltcp::phy::TxToken for CTx<'_> {
                fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
                    let mut b = vec![0u8; len];
                    let r = f(&mut b);
                    self.0.push_back(b);
                    r
                }
            }
            impl smoltcp::phy::Device for ClientPhy {
                type RxToken<'a> = CRx;
                type TxToken<'a> = CTx<'a>;
                fn receive(&mut self, _: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
                    Some((CRx(self.rx.pop_front()?), CTx(&mut self.tx)))
                }
                fn transmit(&mut self, _: SmolInstant) -> Option<Self::TxToken<'_>> {
                    Some(CTx(&mut self.tx))
                }
                fn capabilities(&self) -> smoltcp::phy::DeviceCapabilities {
                    let mut c = smoltcp::phy::DeviceCapabilities::default();
                    c.medium = smoltcp::phy::Medium::Ip;
                    c.max_transmission_unit = 1280;
                    c
                }
            }

            let mut c_phy = ClientPhy {
                rx: std::collections::VecDeque::new(),
                tx: std::collections::VecDeque::new(),
            };
            let boot = std::time::Instant::now();
            let c_now = || SmolInstant::from_micros(boot.elapsed().as_micros() as i64);
            let mut c_iface = ClientIface::new(ClientIfaceCfg::new(HardwareAddress::Ip), &mut c_phy, c_now());
            c_iface.update_ip_addrs(|a| {
                let _ = a.push(IpCidr::new(IpAddress::Ipv4(Ipv4Address::new(10, 10, 10, 1)), 30));
            });
            let _ = c_iface.routes_mut().add_default_ipv4_route(Ipv4Address::new(10, 10, 10, 2));

            let mut c_set = ClientSet::new(vec![]);
            let mut c_tcp = ClientTcp::new(ClientBuf::new(vec![0u8; 16384]), ClientBuf::new(vec![0u8; 16384]));
            let IpAddr::V4(up_v4) = upstream_addr.ip() else { unreachable!() };
            let o = up_v4.octets();
            c_tcp
                .connect(
                    c_iface.context(),
                    (IpAddress::Ipv4(Ipv4Address::new(o[0], o[1], o[2], o[3])), upstream_addr.port()),
                    49155,
                )
                .unwrap();
            let c_handle = c_set.add(c_tcp);

            let mut sent_offset = 0usize;
            let mut collected_reply = Vec::new();
            for _ in 0..120 {
                let _ = c_iface.poll(c_now(), &mut c_phy, &mut c_set);
                while let Some(p) = c_phy.tx.pop_front() {
                    in_tx.send(p).await.unwrap();
                }
                {
                    let sock = c_set.get_mut::<ClientTcp>(c_handle);
                    if sent_offset < ch_payload.len() && sock.can_send() {
                        if let Ok(n) = sock.send_slice(&ch_payload[sent_offset..]) {
                            sent_offset += n;
                        }
                    }
                    if sock.can_recv() {
                        let _ = sock.recv(|s| {
                            collected_reply.extend_from_slice(s);
                            (s.len(), ())
                        });
                    }
                }
                let _ = c_iface.poll(c_now(), &mut c_phy, &mut c_set);
                while let Some(p) = c_phy.tx.pop_front() {
                    in_tx.send(p).await.unwrap();
                }
                if collected_reply.ends_with(b"PQ_CH_REASSEMBLED") {
                    break;
                }
                if let Ok(Some(resp_pkt)) =
                    tokio::time::timeout(Duration::from_millis(25), out_rx.recv()).await
                {
                    c_phy.rx.push_back(resp_pkt);
                }
            }

            assert!(
                collected_reply.ends_with(b"PQ_CH_REASSEMBLED"),
                "failed PQ ClientHello reassembly across MTU 1280, reply={}",
                collected_reply.len()
            );

            let _ = shut_tx.send(true);
            let _ = router_handle.await;
        });

        server_thread.join().unwrap();
    }

    static GLOBAL_CACHE_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn tun_shared_context_preserves_custom_cascade_and_async_hybrid_failover() {
        let _guard = GLOBAL_CACHE_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut init_cfg = TunRouterConfig::default();
        init_cfg.dpi_preset = vela_dpi::DpiProfilePreset::AutoBalanced;
        let ctx = TunSharedContext::new(init_cfg.clone());

        // Apply custom cascade (HomeIsp group order) while keeping AutoBalanced preset code
        let mut custom = vela_dpi::DpiProfilePreset::HomeIsp.build_cascade();
        custom[0].label = "autopilot_custom_g0".into();
        ctx.apply_custom_dpi_cascade(vela_dpi::DpiProfilePreset::AutoBalanced, custom)
            .unwrap();
        // Reload with SAME preset and is_mobile -> custom cascade must survive!
        ctx.reload(init_cfg.clone());
        assert_eq!(ctx.dpi_cfg.read().groups[0].label, "autopilot_custom_g0");

        // Reload with DIFFERENT preset -> resets to requested preset cascade
        let mut changed_cfg = init_cfg;
        changed_cfg.dpi_preset = vela_dpi::DpiProfilePreset::MobileLte;
        ctx.reload(changed_cfg);
        assert_eq!(ctx.dpi_cfg.read().groups[0].label, "lte_sni_double_disorder");

        // Async hybrid failover race: Autopilot flags failover BEFORE enroll finishes
        assert!(!ctx.set_hybrid_youtube_warp_failover(true));
        ctx.configure_warp(TunWarpMode::SelectiveSplit, None, vec![]);
        assert!(ctx.router_cfg.read().dns_config.hybrid_youtube_warp_failover);

        // Latched googlevideo.com media failover resists Autopilot DpiBypassActive clear,
        // and clears cleanly when WARP leaves SelectiveSplit (`Disabled`).
        *ctx.yt_media_failover_latched_until.lock() =
            Some(std::time::Instant::now() + Duration::from_secs(600));
        assert!(!ctx.set_hybrid_youtube_warp_failover(false));
        assert!(ctx.router_cfg.read().dns_config.hybrid_youtube_warp_failover);
        ctx.configure_warp(TunWarpMode::Disabled, None, vec![]);
        assert!(!ctx.router_cfg.read().dns_config.hybrid_youtube_warp_failover);
        assert!(ctx.yt_media_failover_latched_until.lock().is_none());
    }

    #[test]
    fn full_warp_dns_nat_rewrites_dst_and_src_with_valid_checksums() {
        let mut pkt = build_l3_udp_packet(
            IpAddr::V4(Ipv4Addr::new(10, 10, 10, 1)),
            54321,
            IpAddr::V4(vela_dns::VIRTUAL_TUN_DNS_V4),
            53,
            b"DNSQUERY",
        )
        .unwrap();
        let cnt = std::sync::atomic::AtomicU64::new(0);
        assert!(l3_nat::rewrite_ipv4_dst(&mut pkt, Ipv4Addr::new(1, 1, 1, 1)));
        assert!(l3_nat::translate_outbound_for_warp(
            &mut pkt,
            Ipv4Addr::new(172, 16, 0, 2),
            None,
            &cnt,
        ));
        let parsed_out = parse_l3_udp(&pkt).unwrap();
        assert_eq!(parsed_out.src_ip, IpAddr::V4(Ipv4Addr::new(172, 16, 0, 2)));
        assert_eq!(parsed_out.dst_ip, IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));

        // Simulated reply from 1.1.1.1:53 -> rewrite dst via translate_inbound and restore src 192.0.2.3
        let mut reply = build_l3_udp_packet(
            IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            53,
            IpAddr::V4(Ipv4Addr::new(172, 16, 0, 2)),
            54321,
            b"DNSREPLY",
        )
        .unwrap();
        assert!(l3_nat::translate_inbound_from_warp(
            &mut reply,
            Ipv4Addr::new(10, 10, 10, 1),
            Ipv6Addr::new(0xfd00, 0x7665, 0x6c61, 0, 0, 0, 0, 1),
            &cnt,
        ));
        assert!(l3_nat::rewrite_ipv4_src(&mut reply, vela_dns::VIRTUAL_TUN_DNS_V4));
        let parsed_in = parse_l3_udp(&reply).unwrap();
        assert_eq!(parsed_in.src_ip, IpAddr::V4(vela_dns::VIRTUAL_TUN_DNS_V4));
        assert_eq!(parsed_in.dst_ip, IpAddr::V4(Ipv4Addr::new(10, 10, 10, 1)));
    }

    #[test]
    fn full_tunnel_drops_ipv6_when_warp_v6_is_none() {
        let mut v6_pkt = vec![0u8; 64];
        v6_pkt[0] = 0x60;
        v6_pkt[4..6].copy_from_slice(&24u16.to_be_bytes());
        v6_pkt[6] = 6;
        v6_pkt[7] = 64;
        let src_v6: Ipv6Addr = "fd00:7665:6c61::1".parse().unwrap();
        let dst_v6: Ipv6Addr = "2606:4700:4700::1111".parse().unwrap();
        v6_pkt[8..24].copy_from_slice(&src_v6.octets());
        v6_pkt[24..40].copy_from_slice(&dst_v6.octets());
        let cnt = std::sync::atomic::AtomicU64::new(0);
        assert!(!l3_nat::translate_outbound_for_warp(
            &mut v6_pkt,
            Ipv4Addr::new(172, 16, 0, 2),
            None,
            &cnt,
        ));
    }

    #[test]
    fn builds_valid_icmp_port_unreachable_for_ipv4_and_ipv6_quic() {
        let udp4 = build_l3_udp_packet(
            IpAddr::V4(Ipv4Addr::new(10, 10, 10, 1)),
            55555,
            IpAddr::V4(Ipv4Addr::new(142, 251, 151, 4)),
            443,
            b"\xC3\x00\x00\x00\x01",
        )
        .unwrap();
        let icmp4 = crate::l3_udp::build_l3_icmp_port_unreachable(&udp4).unwrap();
        assert_eq!(icmp4[9], 1); // ICMPv4
        assert_eq!(&icmp4[12..16], &[142, 251, 151, 4]);
        assert_eq!(&icmp4[16..20], &[10, 10, 10, 1]);
        assert_eq!(icmp4[20], 3); // Destination Unreachable
        assert_eq!(icmp4[21], 3); // Port Unreachable

        let udp6 = build_l3_udp_packet(
            IpAddr::V6("fd00:7665:6c61::1".parse().unwrap()),
            55556,
            IpAddr::V6("2a00:1450:4001::1".parse().unwrap()),
            443,
            b"\xC3\x00\x00\x00\x01",
        )
        .unwrap();
        let icmp6 = crate::l3_udp::build_l3_icmp_port_unreachable(&udp6).unwrap();
        assert_eq!(icmp6[6], 58); // ICMPv6
        assert_eq!(icmp6[40], 1); // Destination Unreachable
        assert_eq!(icmp6[41], 4); // Port Unreachable
    }

    #[test]
    fn unchanged_cascade_preserves_host_and_autottl_caches_and_dsl_drop_quic_wires_tun_and_dns() {
        let _guard = GLOBAL_CACHE_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();

        rt.block_on(async {
            let ctx = Arc::new(TunSharedContext::new(TunRouterConfig {
                drop_quic_on_443: false,
                dns_config: vela_dns::SmartDnsConfig {
                    drop_quic_https_svcb: false,
                    suppress_aaaa_and_https_svcb: false,
                    ..vela_dns::SmartDnsConfig::default()
                },
                ..TunRouterConfig::default()
            }));

            // 1. Seed AutoTTL leak cap and verify unchanged custom cascade preserves both AutoTTL & cascade state
            let test_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99));
            vela_dpi::clear_autottl_cache();
            vela_dpi::record_fake_leak(test_ip, 4);
            let base = vela_dpi::DpiProfilePreset::AutoBalanced.build_cascade();
            ctx.apply_custom_dpi_cascade(vela_dpi::DpiProfilePreset::AutoBalanced, base.clone())
                .unwrap();
            let mut renamed = base.clone();
            renamed[0].label = "learned_p1_g0".into();
            ctx.apply_custom_dpi_cascade(vela_dpi::DpiProfilePreset::AutoBalanced, renamed)
                .unwrap();
            let kept_ttl =
                vela_dpi::resolve_effective_fake_ttl(test_ip, vela_dpi::FakeTtlMode::FixedTtl(6))
                    .await;
            assert_eq!(kept_ttl, 3, "unchanged cascade must preserve AutoTTL leak cap");

            // 2. Apply custom DSL with `--drop-quic` while global `drop_quic_on_443 == false`
            let ov = vela_dpi::DpiUserOverrides {
                custom_args: "-r1+s -s0+sm --drop-quic".into(),
                ..vela_dpi::DpiUserOverrides::default()
            };
            let dsl_groups = vela_dpi::apply_user_overrides(base, &ov);
            ctx.apply_custom_dpi_cascade(vela_dpi::DpiProfilePreset::AutoBalanced, dsl_groups)
                .unwrap();
            let kept_ttl_after_change =
                vela_dpi::resolve_effective_fake_ttl(test_ip, vela_dpi::FakeTtlMode::FixedTtl(6))
                    .await;
            assert_eq!(
                kept_ttl_after_change, 3,
                "changed cascade on same network must still preserve AutoTTL leak cap"
            );

            // Verify DNS HTTPS (65) query now synthesizes 0-ms NODATA via synced drop_quic_https_svcb
            let q_https =
                vela_dns::build_dns_query(0x7777, "www.youtube.com", vela_dns::DNS_QTYPE_HTTPS)
                    .unwrap();
            let dns_resp = ctx.dns_resolver.resolve_wire_query(&q_https).await.unwrap();
            assert_eq!(u16::from_be_bytes([dns_resp[6], dns_resp[7]]), 0);
            assert_eq!(dns_resp[3] & 0x0F, 0);

            // Verify UDP:443 packet is dropped with ICMP Port Unreachable inside TUN router
            let (in_tx, in_rx) = tokio::sync::mpsc::channel(16);
            let (out_tx, mut out_rx) = tokio::sync::mpsc::channel(16);
            let (shut_tx, shut_rx) = tokio::sync::watch::channel(false);
            let ctx_clone = Arc::clone(&ctx);
            let router = tokio::spawn(async move {
                run_tun_packet_router(in_rx, out_tx, ctx_clone, shut_rx).await;
            });

            let quic_pkt = build_l3_udp_packet(
                IpAddr::V4(Ipv4Addr::new(10, 10, 10, 1)),
                55123,
                IpAddr::V4(Ipv4Addr::new(142, 251, 151, 4)),
                443,
                b"\xC3\x00\x00\x00\x01\x08testquic",
            )
            .unwrap();
            in_tx.send(quic_pkt).await.unwrap();
            let reply = tokio::time::timeout(Duration::from_millis(500), out_rx.recv())
                .await
                .expect("expected ICMP reject")
                .expect("channel open");
            assert_eq!(reply[9], 1); // ICMPv4
            assert_eq!(reply[20], 3); // Dest unreachable
            assert_eq!(reply[21], 3); // Port unreachable
            assert_eq!(
                ctx.tun_telemetry
                    .dropped_quic_packets
                    .load(std::sync::atomic::Ordering::Relaxed),
                1
            );

            let _ = shut_tx.send(true);
            let _ = router.await;
            vela_dpi::clear_autottl_cache();
        });
    }

    #[test]
    fn dead_video_cdn_ip_emits_zero_ms_tcp_rst_and_clears_on_reload() {
        let _guard = GLOBAL_CACHE_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        fn build_ipv4_tcp_syn(
            src: Ipv4Addr,
            src_port: u16,
            dst: Ipv4Addr,
            dst_port: u16,
            seq: u32,
        ) -> Vec<u8> {
            let mut pkt = vec![0u8; 40];
            pkt[0] = 0x45; // IPv4, IHL=5 (20B)
            pkt[2..4].copy_from_slice(&40u16.to_be_bytes());
            pkt[8] = 64; // TTL
            pkt[9] = 6; // TCP
            pkt[12..16].copy_from_slice(&src.octets());
            pkt[16..20].copy_from_slice(&dst.octets());
            // TCP header at offset 20
            pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
            pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
            pkt[24..28].copy_from_slice(&seq.to_be_bytes());
            pkt[32] = 0x50; // data offset = 5 (20B)
            pkt[33] = 0x02; // SYN
            pkt[34..36].copy_from_slice(&65_535u16.to_be_bytes());
            // IPv4 header checksum
            let ip_csum = smoltcp::wire::Ipv4Packet::new_unchecked(&mut pkt[..20]).fill_checksum();
            let _ = ip_csum;
            // TCP checksum via pseudo-header
            let mut sum = 0u32;
            for chunk in src.octets().chunks_exact(2) {
                sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
            }
            for chunk in dst.octets().chunks_exact(2) {
                sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
            }
            sum += 6u32; // TCP proto
            sum += 20u32; // TCP len
            for chunk in pkt[20..40].chunks_exact(2) {
                sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
            }
            while (sum >> 16) != 0 {
                sum = (sum & 0xFFFF) + (sum >> 16);
            }
            let tcp_csum = !(sum as u16);
            pkt[36..38].copy_from_slice(&tcp_csum.to_be_bytes());
            pkt
        }

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let ctx = Arc::new(TunSharedContext::new(TunRouterConfig::default()));
            let proven_ip = IpAddr::V4(Ipv4Addr::new(176, 59, 127, 16));
            // Proven-working IP requires 2 failures before entering dead cache
            assert!(!ctx.record_dead_video_cdn_failure(
                proven_ip,
                "rr5---sn-uxaxufvg0-bvwl.googlevideo.com",
                true
            ));
            assert!(!ctx.is_dead_video_cdn_ip(proven_ip));
            assert!(ctx.record_dead_video_cdn_failure(
                proven_ip,
                "rr5---sn-uxaxufvg0-bvwl.googlevideo.com",
                true
            ));
            assert!(ctx.is_dead_video_cdn_ip(proven_ip));

            // Unproven dead GGC marks on 1st failure
            let dead_v4 = Ipv4Addr::new(176, 59, 127, 15);
            let dead_ip = IpAddr::V4(dead_v4);
            assert!(ctx.record_dead_video_cdn_failure(
                dead_ip,
                "rr4---sn-uxaxufvg0-bvwl.googlevideo.com",
                false
            ));
            assert!(ctx.is_dead_video_cdn_ip(dead_ip));

            let (in_tx, in_rx) = tokio::sync::mpsc::channel(16);
            let (out_tx, mut out_rx) = tokio::sync::mpsc::channel(16);
            let (shut_tx, shut_rx) = tokio::sync::watch::channel(false);
            let router = tokio::spawn(run_tun_packet_router(
                in_rx,
                out_tx,
                Arc::clone(&ctx),
                shut_rx,
            ));

            let syn_pkt = build_ipv4_tcp_syn(
                Ipv4Addr::new(10, 10, 10, 1),
                54321,
                dead_v4,
                443,
                0x1122_3344,
            );
            in_tx.send(syn_pkt).await.unwrap();

            let reply = tokio::time::timeout(Duration::from_millis(500), out_rx.recv())
                .await
                .expect("expected immediate TCP RST+ACK")
                .expect("channel open");
            assert_eq!(reply[9], 6, "expected TCP protocol");
            let tcp_flags = reply[33];
            assert_eq!(
                tcp_flags & 0x14,
                0x14,
                "expected RST+ACK flags (0x14), got 0x{tcp_flags:02x}"
            );
            assert_eq!(
                ctx.tun_telemetry
                    .active_tcp_flows
                    .load(std::sync::atomic::Ordering::Relaxed),
                0,
                "dead video CDN SYN must not spawn an upstream flow"
            );

            ctx.apply_custom_dpi_cascade(
                vela_dpi::DpiProfilePreset::MobileLte,
                vela_dpi::DpiProfilePreset::MobileLte.build_cascade(),
            )
            .unwrap();
            assert!(
                ctx.is_dead_video_cdn_ip(dead_ip),
                "Autopilot cascade mutation must preserve dead video CDN IP cache"
            );

            ctx.reload(TunRouterConfig::default());
            assert!(!ctx.is_dead_video_cdn_ip(dead_ip));
            assert!(!ctx.is_dead_video_cdn_ip(proven_ip));

            let _ = shut_tx.send(true);
            let _ = router.await;
        });
    }

    #[test]
    fn dead_video_cdn_cluster_fast_fails_sibling_rr_hosts_and_respects_proven_and_cap() {
        let _guard = GLOBAL_CACHE_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(
            tcp_stack::extract_googlevideo_cluster("rr1---sn-uxaxufvg0-bvwl.googlevideo.com"),
            Some("sn-uxaxufvg0-bvwl.googlevideo.com".to_owned())
        );
        assert_eq!(
            tcp_stack::extract_googlevideo_cluster("RR5---SN-UXAXUFVG0-BVWL.GOOGLEVIDEO.COM."),
            Some("sn-uxaxufvg0-bvwl.googlevideo.com".to_owned())
        );
        assert_eq!(tcp_stack::extract_googlevideo_cluster("redirector.googlevideo.com"), None);
        assert_eq!(tcp_stack::extract_googlevideo_cluster("manifest.googlevideo.com"), None);
        assert_eq!(tcp_stack::extract_googlevideo_cluster("www.youtube.com"), None);

        let ctx = TunSharedContext::new(TunRouterConfig::default());
        let ip1 = IpAddr::V4(Ipv4Addr::new(176, 59, 127, 12));
        let ip2 = IpAddr::V4(Ipv4Addr::new(176, 59, 127, 16));
        let proven_ip = IpAddr::V4(Ipv4Addr::new(213, 59, 237, 151));
        let cluster2_ip = IpAddr::V4(Ipv4Addr::new(176, 59, 127, 20));
        let cluster3_ip = IpAddr::V4(Ipv4Addr::new(176, 59, 127, 30));

        // Failure on rr1 marks cluster so sibling rr5 matches immediately while other clusters do not
        assert!(ctx.record_dead_video_cdn_failure(
            ip1,
            "rr1---sn-uxaxufvg0-bvwl.googlevideo.com",
            false
        ));
        assert_eq!(
            ctx.is_dead_video_cdn_cluster("rr5---sn-uxaxufvg0-bvwl.googlevideo.com"),
            Some("sn-uxaxufvg0-bvwl.googlevideo.com".to_owned())
        );
        assert_eq!(
            ctx.is_dead_video_cdn_cluster("rr4---sn-gvnuxaxjvh-bvwz.googlevideo.com"),
            None
        );
        assert_eq!(ctx.is_dead_video_cdn_cluster("redirector.googlevideo.com"), None);

        // Sibling mark adds IP to dead cache for future 0-ms SYN RST
        ctx.mark_dead_video_cdn_ip_from_cluster(
            ip2,
            "rr5---sn-uxaxufvg0-bvwl.googlevideo.com",
            "sn-uxaxufvg0-bvwl.googlevideo.com",
        );
        assert!(ctx.is_dead_video_cdn_ip(ip2));

        // Proven-OK cluster resists a single dead IP, then evicts cleanly after 2 distinct dead IPs
        let proven_ip_2 = IpAddr::V4(Ipv4Addr::new(213, 59, 237, 152));
        ctx.mark_video_cdn_ip_ok(
            proven_ip,
            Some("rr4---sn-gvnuxaxjvh-bvwz.googlevideo.com"),
        );
        assert!(ctx.record_dead_video_cdn_failure(
            proven_ip,
            "rr9---sn-gvnuxaxjvh-bvwz.googlevideo.com",
            false
        ));
        assert_eq!(
            ctx.is_dead_video_cdn_cluster("rr9---sn-gvnuxaxjvh-bvwz.googlevideo.com"),
            None
        );
        assert!(ctx.record_dead_video_cdn_failure(
            proven_ip_2,
            "rr8---sn-gvnuxaxjvh-bvwz.googlevideo.com",
            false
        ));
        assert!(
            ctx.is_dead_video_cdn_cluster("rr2---sn-gvnuxaxjvh-bvwz.googlevideo.com")
                .is_some(),
            "proven cluster must evict after 2 distinct dead IPs"
        );

        // Safety cap: max 2 dead clusters (3rd cluster must never be cluster-blocked)
        assert!(ctx.record_dead_video_cdn_failure(
            cluster3_ip,
            "rr1---sn-third-cluster.googlevideo.com",
            false
        ));
        assert_eq!(
            ctx.is_dead_video_cdn_cluster("rr2---sn-third-cluster.googlevideo.com"),
            None
        );

        // Unused variable guard
        let _ = cluster2_ip;

        // Cascade mutation preserves dead clusters; reload clears them
        ctx.apply_custom_dpi_cascade(
            vela_dpi::DpiProfilePreset::MobileLte,
            vela_dpi::DpiProfilePreset::MobileLte.build_cascade(),
        )
        .unwrap();
        assert!(ctx.is_dead_video_cdn_cluster("rr5---sn-uxaxufvg0-bvwl.googlevideo.com").is_some());

        ctx.reload(TunRouterConfig::default());
        assert_eq!(ctx.is_dead_video_cdn_cluster("rr5---sn-uxaxufvg0-bvwl.googlevideo.com"), None);
        assert_eq!(ctx.is_dead_video_cdn_cluster("rr2---sn-gvnuxaxjvh-bvwz.googlevideo.com"), None);
    }

    #[test]
    fn dead_video_cdn_cluster_abort_on_eof_emits_real_tcp_rst_on_wire() {
        let _guard = GLOBAL_CACHE_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        fn build_ipv4_tcp_pkt(
            src: Ipv4Addr,
            src_port: u16,
            dst: Ipv4Addr,
            dst_port: u16,
            seq: u32,
            ack: u32,
            flags: u8,
            payload: &[u8],
        ) -> Vec<u8> {
            let total_len = 40 + payload.len();
            let mut pkt = vec![0u8; total_len];
            pkt[0] = 0x45; // IPv4, IHL=5 (20B)
            pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
            pkt[8] = 64; // TTL
            pkt[9] = 6; // TCP
            pkt[12..16].copy_from_slice(&src.octets());
            pkt[16..20].copy_from_slice(&dst.octets());
            pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
            pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
            pkt[24..28].copy_from_slice(&seq.to_be_bytes());
            pkt[28..32].copy_from_slice(&ack.to_be_bytes());
            pkt[32] = 0x50; // data offset = 5 (20B)
            pkt[33] = flags;
            pkt[34..36].copy_from_slice(&65_535u16.to_be_bytes());
            pkt[40..].copy_from_slice(payload);
            smoltcp::wire::Ipv4Packet::new_unchecked(&mut pkt[..20]).fill_checksum();
            let mut sum = 0u32;
            for chunk in src.octets().chunks_exact(2) {
                sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
            }
            for chunk in dst.octets().chunks_exact(2) {
                sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
            }
            sum += 6u32;
            sum += (20 + payload.len()) as u32;
            let tcp_slice = &pkt[20..];
            let mut i = 0;
            while i + 1 < tcp_slice.len() {
                sum += u16::from_be_bytes([tcp_slice[i], tcp_slice[i + 1]]) as u32;
                i += 2;
            }
            if i < tcp_slice.len() {
                sum += (tcp_slice[i] as u32) << 8;
            }
            while (sum >> 16) != 0 {
                sum = (sum & 0xFFFF) + (sum >> 16);
            }
            let tcp_csum = !(sum as u16);
            pkt[36..38].copy_from_slice(&tcp_csum.to_be_bytes());
            pkt
        }

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let ctx = Arc::new(TunSharedContext::new(TunRouterConfig::default()));
            let ip1 = IpAddr::V4(Ipv4Addr::new(176, 59, 127, 12));
            let ip2_v4 = Ipv4Addr::new(176, 59, 127, 13);
            let ip2 = IpAddr::V4(ip2_v4);
            let client_v4 = Ipv4Addr::new(10, 10, 10, 1);

            assert!(ctx.record_dead_video_cdn_failure(
                ip1,
                "rr1---sn-uxaxufvg0-bvwl.googlevideo.com",
                false
            ));
            assert!(
                ctx.is_dead_video_cdn_cluster("rr7---sn-uxaxufvg0-bvwl.googlevideo.com")
                    .is_some()
            );

            let (in_tx, in_rx) = tokio::sync::mpsc::channel(32);
            let (out_tx, mut out_rx) = tokio::sync::mpsc::channel(32);
            let (shut_tx, shut_rx) = tokio::sync::watch::channel(false);
            let router = tokio::spawn(run_tun_packet_router(
                in_rx,
                out_tx,
                Arc::clone(&ctx),
                shut_rx,
            ));

            // 1. Send SYN to sibling IP `ip2` (not yet in IP cache, so smoltcp accepts it)
            let client_seq = 0x1000_0001u32;
            in_tx
                .send(build_ipv4_tcp_pkt(
                    client_v4,
                    55555,
                    ip2_v4,
                    443,
                    client_seq,
                    0,
                    0x02,
                    &[],
                ))
                .await
                .unwrap();

            let syn_ack = tokio::time::timeout(Duration::from_millis(500), out_rx.recv())
                .await
                .expect("expected SYN+ACK")
                .expect("channel open");
            assert_eq!(syn_ack[9], 6);
            assert_eq!(syn_ack[33] & 0x12, 0x12, "expected SYN+ACK flags");
            let srv_seq = u32::from_be_bytes([syn_ack[24], syn_ack[25], syn_ack[26], syn_ack[27]]);

            // 2. Complete handshake and push ClientHello with dead-cluster SNI
            let ch = vela_proto::build_fake_tls_client_hello(
                "rr7---sn-uxaxufvg0-bvwl.googlevideo.com",
                517,
                21,
            );
            assert_eq!(
                vela_proto::extract_sni_hostname(&ch),
                Some("rr7---sn-uxaxufvg0-bvwl.googlevideo.com")
            );
            in_tx
                .send(build_ipv4_tcp_pkt(
                    client_v4,
                    55555,
                    ip2_v4,
                    443,
                    client_seq + 1,
                    srv_seq + 1,
                    0x18, // PSH + ACK
                    &ch,
                ))
                .await
                .unwrap();

            // 3. Expect a real TCP RST packet on the wire (ignoring any intermediate pure ACK)
            let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
            let mut got_rst = false;
            while tokio::time::Instant::now() < deadline {
                match tokio::time::timeout_at(deadline, out_rx.recv()).await {
                    Ok(Some(pkt)) => {
                        if pkt.len() >= 40 && pkt[9] == 6 && (pkt[33] & 0x04) != 0 {
                            got_rst = true;
                            break;
                        }
                    }
                    _ => break,
                }
            }
            assert!(
                got_rst,
                "abort_on_eof must emit a real TCP RST packet via smoltcp iface.poll() before socket removal"
            );
            assert!(ctx.is_dead_video_cdn_ip(ip2));
            assert_eq!(
                ctx.tun_telemetry
                    .active_tcp_flows
                    .load(std::sync::atomic::Ordering::Relaxed),
                0
            );

            let _ = shut_tx.send(true);
            let _ = router.await;
        });
    }

    #[test]
    fn upstream_fin_propagates_immediately_without_client_close_and_midstream_rst_aborts_client() {
        let _guard = GLOBAL_CACHE_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        fn build_ipv4_tcp_pkt(
            src: Ipv4Addr,
            src_port: u16,
            dst: Ipv4Addr,
            dst_port: u16,
            seq: u32,
            ack: u32,
            flags: u8,
            payload: &[u8],
        ) -> Vec<u8> {
            let total_len = 40 + payload.len();
            let mut pkt = vec![0u8; total_len];
            pkt[0] = 0x45;
            pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
            pkt[8] = 64;
            pkt[9] = 6;
            pkt[12..16].copy_from_slice(&src.octets());
            pkt[16..20].copy_from_slice(&dst.octets());
            pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
            pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
            pkt[24..28].copy_from_slice(&seq.to_be_bytes());
            pkt[28..32].copy_from_slice(&ack.to_be_bytes());
            pkt[32] = 0x50;
            pkt[33] = flags;
            pkt[34..36].copy_from_slice(&65_535u16.to_be_bytes());
            pkt[40..].copy_from_slice(payload);
            smoltcp::wire::Ipv4Packet::new_unchecked(&mut pkt[..20]).fill_checksum();
            let mut sum = 0u32;
            for chunk in src.octets().chunks_exact(2) {
                sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
            }
            for chunk in dst.octets().chunks_exact(2) {
                sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
            }
            sum += 6u32;
            sum += (20 + payload.len()) as u32;
            let tcp_slice = &pkt[20..];
            let mut i = 0;
            while i + 1 < tcp_slice.len() {
                sum += u16::from_be_bytes([tcp_slice[i], tcp_slice[i + 1]]) as u32;
                i += 2;
            }
            if i < tcp_slice.len() {
                sum += (tcp_slice[i] as u32) << 8;
            }
            while (sum >> 16) != 0 {
                sum = (sum & 0xFFFF) + (sum >> 16);
            }
            let tcp_csum = !(sum as u16);
            pkt[36..38].copy_from_slice(&tcp_csum.to_be_bytes());
            pkt
        }

        let ch = vela_proto::build_fake_tls_client_hello("example.com", 517, 21);

        // Part A: Upstream sends ServerHello + payload then FIN (Shutdown::Write) while keeping read open
        let listener_a = StdTcpListener::bind("127.0.0.1:0").unwrap();
        let addr_a = listener_a.local_addr().unwrap();
        let ch_len_a = ch.len();
        let server_a = thread::spawn(move || {
            let (mut conn, _) = listener_a.accept().unwrap();
            let _ = conn.set_read_timeout(Some(Duration::from_millis(500)));
            let mut received = Vec::new();
            let mut buf = [0u8; 1024];
            while received.len() < ch_len_a {
                match conn.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => received.extend_from_slice(&buf[..n]),
                    Err(_) => break,
                }
            }
            let mut reply = vec![0x16, 0x03, 0x03, 0x00, 0x04, 0x02, 0x00, 0x00, 0x00];
            reply.extend_from_slice(b"CHUNK_OK");
            conn.write_all(&reply).unwrap();
            conn.flush().unwrap();
            let _ = conn.shutdown(std::net::Shutdown::Write);
            // Hold read side open so upstream only half-closed its write side
            thread::sleep(Duration::from_secs(2));
        });

        // Part B: Upstream replies with ServerHello + "PART", waits for unread client data, then drops -> TCP RST
        let listener_b = StdTcpListener::bind("127.0.0.1:0").unwrap();
        let addr_b = listener_b.local_addr().unwrap();
        let ch_len_b = ch.len();
        let (b_rst_tx, b_rst_rx) = std::sync::mpsc::channel::<()>();
        let server_b = thread::spawn(move || {
            let (mut conn, _) = listener_b.accept().unwrap();
            let _ = conn.set_read_timeout(Some(Duration::from_millis(500)));
            let mut received = Vec::new();
            let mut buf = [0u8; 1024];
            while received.len() < ch_len_b {
                match conn.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => received.extend_from_slice(&buf[..n]),
                    Err(_) => break,
                }
            }
            let mut reply = vec![0x16, 0x03, 0x03, 0x00, 0x04, 0x02, 0x00, 0x00, 0x00];
            reply.extend_from_slice(b"PART");
            conn.write_all(&reply).unwrap();
            conn.flush().unwrap();
            // Wait until client pushes extra unread bytes into our recv buffer, then drop to trigger OS RST
            let _ = b_rst_rx.recv_timeout(Duration::from_millis(500));
            drop(conn);
        });

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let ctx = Arc::new(TunSharedContext::new(TunRouterConfig::default()));
            let (in_tx, in_rx) = mpsc::channel(64);
            let (out_tx, mut out_rx) = mpsc::channel(64);
            let (shut_tx, shut_rx) = watch::channel(false);
            let router = tokio::spawn(run_tun_packet_router(
                in_rx,
                out_tx,
                Arc::clone(&ctx),
                shut_rx,
            ));

            let client_v4 = Ipv4Addr::new(10, 10, 10, 1);

            // --- Execute Part A ---
            let dst_a_v4 = match addr_a.ip() {
                IpAddr::V4(v4) => v4,
                IpAddr::V6(_) => unreachable!(),
            };
            let sport_a = 56101u16;
            let cseq_a = 0x2000_0001u32;
            in_tx
                .send(build_ipv4_tcp_pkt(client_v4, sport_a, dst_a_v4, addr_a.port(), cseq_a, 0, 0x02, &[]))
                .await
                .unwrap();
            let syn_ack_a = tokio::time::timeout(Duration::from_millis(500), out_rx.recv())
                .await
                .expect("Part A SYN+ACK")
                .unwrap();
            assert_eq!(syn_ack_a[33] & 0x12, 0x12);
            let srv_seq_a = u32::from_be_bytes([syn_ack_a[24], syn_ack_a[25], syn_ack_a[26], syn_ack_a[27]]);

            in_tx
                .send(build_ipv4_tcp_pkt(
                    client_v4,
                    sport_a,
                    dst_a_v4,
                    addr_a.port(),
                    cseq_a + 1,
                    srv_seq_a + 1,
                    0x18,
                    &ch,
                ))
                .await
                .unwrap();

            let mut got_payload_a = Vec::new();
            let mut got_fin_a = false;
            let deadline_a = tokio::time::Instant::now() + Duration::from_secs(1);
            while tokio::time::Instant::now() < deadline_a {
                match tokio::time::timeout_at(deadline_a, out_rx.recv()).await {
                    Ok(Some(pkt)) if pkt.len() >= 40 && pkt[9] == 6 => {
                        let ihl = ((pkt[0] & 0x0F) as usize) * 4;
                        let thl = ((pkt[ihl + 12] >> 4) as usize) * 4;
                        let flags = pkt[ihl + 13];
                        let seq = u32::from_be_bytes([pkt[ihl + 4], pkt[ihl + 5], pkt[ihl + 6], pkt[ihl + 7]]);
                        let payload = &pkt[ihl + thl..];
                        if !payload.is_empty() {
                            got_payload_a.extend_from_slice(payload);
                            let ack_a = seq.wrapping_add(payload.len() as u32);
                            let _ = in_tx
                                .send(build_ipv4_tcp_pkt(
                                    client_v4,
                                    sport_a,
                                    dst_a_v4,
                                    addr_a.port(),
                                    cseq_a + 1 + ch.len() as u32,
                                    ack_a,
                                    0x10,
                                    &[],
                                ))
                                .await;
                        }
                        if (flags & 0x01) != 0 {
                            got_fin_a = true;
                            break;
                        }
                    }
                    Ok(Some(_)) => {}
                    _ => break,
                }
            }
            assert!(
                got_payload_a.windows(8).any(|w| w == b"CHUNK_OK"),
                "Part A expected CHUNK_OK payload, got {:?}",
                got_payload_a
            );
            assert!(
                got_fin_a,
                "Part A: upstream FIN must propagate immediately to client without waiting for client close"
            );

            // --- Execute Part B ---
            let dst_b_v4 = match addr_b.ip() {
                IpAddr::V4(v4) => v4,
                IpAddr::V6(_) => unreachable!(),
            };
            let sport_b = 56102u16;
            let cseq_b = 0x3000_0001u32;
            in_tx
                .send(build_ipv4_tcp_pkt(client_v4, sport_b, dst_b_v4, addr_b.port(), cseq_b, 0, 0x02, &[]))
                .await
                .unwrap();
            let mut srv_seq_b = None;
            let deadline_syn_b = tokio::time::Instant::now() + Duration::from_millis(500);
            while tokio::time::Instant::now() < deadline_syn_b {
                match tokio::time::timeout_at(deadline_syn_b, out_rx.recv()).await {
                    Ok(Some(pkt)) if pkt.len() >= 40 && pkt[9] == 6 => {
                        let ihl = ((pkt[0] & 0x0F) as usize) * 4;
                        let dst_p = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
                        let flags = pkt[ihl + 13];
                        if dst_p == sport_b && (flags & 0x12) == 0x12 {
                            srv_seq_b = Some(u32::from_be_bytes([
                                pkt[ihl + 4],
                                pkt[ihl + 5],
                                pkt[ihl + 6],
                                pkt[ihl + 7],
                            ]));
                            break;
                        }
                    }
                    Ok(Some(_)) => {}
                    _ => break,
                }
            }
            let srv_seq_b = srv_seq_b.expect("Part B SYN+ACK");
            in_tx
                .send(build_ipv4_tcp_pkt(
                    client_v4,
                    sport_b,
                    dst_b_v4,
                    addr_b.port(),
                    cseq_b + 1,
                    srv_seq_b + 1,
                    0x18,
                    &ch,
                ))
                .await
                .unwrap();

            let mut sent_extra = false;
            let mut got_rst_b = false;
            let mut got_fin_b = false;
            let mut got_payload_b = Vec::new();
            let deadline_b = tokio::time::Instant::now() + Duration::from_secs(1);
            while tokio::time::Instant::now() < deadline_b {
                match tokio::time::timeout_at(deadline_b, out_rx.recv()).await {
                    Ok(Some(pkt)) if pkt.len() >= 40 && pkt[9] == 6 => {
                        let ihl = ((pkt[0] & 0x0F) as usize) * 4;
                        let dst_p = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
                        if dst_p != sport_b {
                            continue;
                        }
                        let thl = ((pkt[ihl + 12] >> 4) as usize) * 4;
                        let flags = pkt[ihl + 13];
                        let seq = u32::from_be_bytes([pkt[ihl + 4], pkt[ihl + 5], pkt[ihl + 6], pkt[ihl + 7]]);
                        let payload = &pkt[ihl + thl..];
                        if !payload.is_empty() {
                            got_payload_b.extend_from_slice(payload);
                            let ack_b = seq.wrapping_add(payload.len() as u32);
                            let _ = in_tx
                                .send(build_ipv4_tcp_pkt(
                                    client_v4,
                                    sport_b,
                                    dst_b_v4,
                                    addr_b.port(),
                                    cseq_b + 1 + ch.len() as u32,
                                    ack_b,
                                    0x10,
                                    &[],
                                ))
                                .await;
                            if !sent_extra && got_payload_b.windows(4).any(|w| w == b"PART") {
                                sent_extra = true;
                                // Push unread bytes to upstream so OS TCP emits RST on `drop(conn)`
                                let _ = in_tx
                                    .send(build_ipv4_tcp_pkt(
                                        client_v4,
                                        sport_b,
                                        dst_b_v4,
                                        addr_b.port(),
                                        cseq_b + 1 + ch.len() as u32,
                                        ack_b,
                                        0x18,
                                        b"EXTRA_REQ_DATA",
                                    ))
                                    .await;
                                tokio::time::sleep(Duration::from_millis(50)).await;
                                let _ = b_rst_tx.send(());
                            }
                        }
                        if (flags & 0x04) != 0 {
                            got_rst_b = true;
                            break;
                        }
                        if (flags & 0x01) != 0 {
                            got_fin_b = true;
                            break;
                        }
                    }
                    Ok(Some(_)) => {}
                    _ => break,
                }
            }
            assert!(
                got_payload_b.windows(4).any(|w| w == b"PART"),
                "Part B expected PART payload"
            );
            assert!(
                got_rst_b,
                "Part B expected real TCP RST on mid-stream upstream reset (got_fin_b={got_fin_b})"
            );

            let _ = shut_tx.send(true);
            let _ = router.await;
        });

        let _ = server_b.join();
        let _ = server_a.join();
    }

    #[test]
    fn hybrid_mode_uses_dead_video_cdn_rst_and_requires_three_distinct_clusters_before_warp_failover() {
        let _guard = GLOBAL_CACHE_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let ctx = TunSharedContext::new(TunRouterConfig::default());

        // DPI-only always uses dead video-CDN 0-ms RST fast-failover
        assert!(ctx.should_use_dead_video_cdn_fast_failover());

        // Hybrid (`SelectiveSplit`) without active YouTube->AWG failover keeps dead video-CDN RST enabled
        ctx.configure_warp(TunWarpMode::SelectiveSplit, None, vec![]);
        assert!(ctx.should_use_dead_video_cdn_fast_failover());

        // Full WARP disables dead video-CDN RST
        ctx.configure_warp(TunWarpMode::FullTunnel, None, vec![]);
        assert!(!ctx.should_use_dead_video_cdn_fast_failover());

        // Back to SelectiveSplit with no AWG connected -> still true even if failover flag set
        ctx.configure_warp(TunWarpMode::SelectiveSplit, None, vec![]);
        assert!(ctx.set_hybrid_youtube_warp_failover(true));
        assert!(
            ctx.should_use_dead_video_cdn_fast_failover(),
            "when AWG is not connected, Hybrid must keep dead video-CDN 0-ms RST active"
        );
    }

    #[test]
    fn tun_router_works_with_unified_172_16_0_2_client_ip_for_dpi_and_warp() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let unified_tun_v4 = Ipv4Addr::new(172, 16, 0, 2);
            let discord_ip = Ipv4Addr::new(66, 22, 196, 12);
            let warp_v4 = Ipv4Addr::new(172, 16, 0, 2);

            let mock_wg_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let mock_wg_addr = mock_wg_udp.local_addr().unwrap();
            let (c_priv, c_pub) = vela_awg::generate_x25519_keypair();
            let (s_priv, s_pub) = vela_awg::generate_x25519_keypair();
            let mut responder =
                vela_awg::crypto::MockWgResponder::new(s_priv, c_pub, 0, 0, 1, 2, 4);

            let wg_server = tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let mut peer_addr: Option<std::net::SocketAddr> = None;
                loop {
                    let (n, peer) =
                        tokio::time::timeout(Duration::from_secs(3), mock_wg_udp.recv_from(&mut buf))
                            .await
                            .unwrap()
                            .unwrap();
                    let pkt = &buf[..n];
                    if n == 148 && pkt[0] == 1 {
                        let resp = responder.handle_initiation(pkt).unwrap();
                        mock_wg_udp.send_to(&resp, peer).await.unwrap();
                        peer_addr = Some(peer);
                    } else if n >= 32 && pkt[0] == 4 && Some(peer) == peer_addr {
                        if let Ok(inner) = responder.decapsulate_from_client(pkt) {
                            if inner.len() >= 28 && inner[9] == 17 {
                                assert_eq!(&inner[12..16], &warp_v4.octets());
                                assert_eq!(&inner[16..20], &discord_ip.octets());
                                let reply = crate::build_l3_udp_packet(
                                    IpAddr::V4(discord_ip),
                                    50002,
                                    IpAddr::V4(warp_v4),
                                    50001,
                                    b"PONG",
                                )
                                .unwrap();
                                let wire = responder.encapsulate_to_client(&reply);
                                mock_wg_udp.send_to(&wire, peer).await.unwrap();
                                break;
                            }
                        }
                    }
                }
            });

            let ctx = Arc::new(TunSharedContext::new(TunRouterConfig::default()));
            ctx.configure_warp(
                TunWarpMode::SelectiveSplit,
                Some(vela_awg::AwgTunnelConfig {
                    endpoints: vec![mock_wg_addr],
                    local_private_key: c_priv,
                    peer_public_key: s_pub,
                    preshared_key: [0u8; 32],
                    warp_reserved: [108, 125, 1],
                    address_v4: warp_v4,
                    address_v6: None,
                    network_key: "cell_unified_test".into(),
                    is_cloudflare_anycast: true,
                    allow_endpoint_fallback: false,
                    multiple_profile_endpoints: false,
                    s1: 0,
                    s2: 0,
                    s3: 0,
                    s4: 0,
                    jc: 0,
                    jmin: 0,
                    jmax: 0,
                    h1: 1,
                    h1_max: 1,
                    h2: 2,
                    h2_max: 2,
                    h3: 3,
                    h3_max: 3,
                    h4: 4,
                    h4_max: 4,
                    dns_v4: None,
                    screen_on: true,
                    i1_preset: vela_awg::AwgI1Preset::Auto,
                    custom_i_packets: Vec::new(),
                    disable_i1_decoy: false,
                    disable_junk: false,
                }),
                vec![],
            );

            let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(64);
            let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(64);
            let (shut_tx, shut_rx) = watch::channel(false);
            let router = tokio::spawn(run_tun_packet_router(
                in_rx,
                out_tx,
                Arc::clone(&ctx),
                shut_rx,
            ));

            // 1. smoltcp TCP SYN sourced from unified 172.16.0.2 gets SYN-ACK back to 172.16.0.2
            let dst = Ipv4Addr::new(142, 250, 74, 14);
            let mut syn = vec![0u8; 40];
            syn[0] = 0x45;
            syn[2..4].copy_from_slice(&40u16.to_be_bytes());
            syn[8] = 64;
            syn[9] = 6;
            syn[12..16].copy_from_slice(&unified_tun_v4.octets());
            syn[16..20].copy_from_slice(&dst.octets());
            syn[20..22].copy_from_slice(&53001u16.to_be_bytes());
            syn[22..24].copy_from_slice(&443u16.to_be_bytes());
            syn[32] = 5 << 4;
            syn[33] = 0x02;
            let ip_csum = !{
                let mut s = 0u32;
                for c in syn[..20].chunks_exact(2) {
                    s += u16::from_be_bytes([c[0], c[1]]) as u32;
                }
                while (s >> 16) != 0 {
                    s = (s & 0xFFFF) + (s >> 16);
                }
                s as u16
            };
            syn[10..12].copy_from_slice(&ip_csum.to_be_bytes());
            recompute_ipv4_tcp_checksum(&mut syn, 20);
            in_tx.send(syn).await.unwrap();

            // 2. WARP UDP packet sourced from unified 172.16.0.2 gets PONG back with dst=172.16.0.2
            let voice_udp = crate::build_l3_udp_packet(
                IpAddr::V4(unified_tun_v4),
                50001,
                IpAddr::V4(discord_ip),
                50002,
                b"PING",
            )
            .unwrap();
            in_tx.send(voice_udp).await.unwrap();

            let mut saw_tcp_syn_ack = false;
            let mut saw_udp_pong = false;
            for _ in 0..8 {
                let Ok(Some(pkt)) = tokio::time::timeout(Duration::from_secs(3), out_rx.recv()).await else {
                    break;
                };
                if pkt.len() >= 40 && pkt[9] == 6 && (pkt[33] & 0x12) == 0x12 {
                    assert_eq!(&pkt[16..20], &unified_tun_v4.octets());
                    saw_tcp_syn_ack = true;
                } else if let Some(u) = parse_l3_udp(&pkt)
                    && u.payload == b"PONG"
                {
                    assert_eq!(u.dst_ip, IpAddr::V4(unified_tun_v4));
                    saw_udp_pong = true;
                }
                if saw_tcp_syn_ack && saw_udp_pong {
                    break;
                }
            }
            assert!(saw_tcp_syn_ack, "expected smoltcp SYN-ACK to 172.16.0.2");
            assert!(saw_udp_pong, "expected WARP UDP PONG to 172.16.0.2");

            let _ = shut_tx.send(true);
            let _ = router.await;
            wg_server.await.unwrap();
        });
    }

    #[test]
    fn full_tunnel_drop_quic_emits_icmp_port_unreachable() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let mut router_cfg = TunRouterConfig::default();
            router_cfg.drop_quic_on_443 = true;
            let ctx = Arc::new(TunSharedContext::new(router_cfg));
            ctx.configure_warp(TunWarpMode::FullTunnel, None, vec![]);

            let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(32);
            let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(32);
            let (shut_tx, shut_rx) = watch::channel(false);
            let router = tokio::spawn(run_tun_packet_router(
                in_rx,
                out_tx,
                Arc::clone(&ctx),
                shut_rx,
            ));

            let quic_pkt = build_l3_udp_packet(
                IpAddr::V4(Ipv4Addr::new(172, 16, 0, 2)),
                55432,
                IpAddr::V4(Ipv4Addr::new(142, 251, 157, 4)),
                443,
                &[0xC0, 0x00, 0x00, 0x00, 0x01, 0x08, 0x01, 0x02],
            )
            .unwrap();
            in_tx.send(quic_pkt).await.unwrap();

            let reply = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(reply[9], 1, "expected ICMPv4 protocol=1");
            assert_eq!(reply[20], 3, "expected ICMP Destination Unreachable type=3");
            assert_eq!(reply[21], 3, "expected ICMP Port Unreachable code=3");
            assert_eq!(ctx.tun_telemetry.dropped_quic_packets.load(std::sync::atomic::Ordering::Relaxed), 1);

            let _ = shut_tx.send(true);
            let _ = router.await;
        });
    }

    #[test]
    fn google_gfe_failover_skips_googlevideo_and_prioritizes_clean_ips() {
        use std::net::SocketAddr;
        assert!(tcp_stack::is_google_gfe_failover_host("youtubei.googleapis.com"));
        assert!(tcp_stack::is_google_gfe_failover_host("www.youtube.com."));
        assert!(tcp_stack::is_google_gfe_failover_host("i.ytimg.com"));
        assert!(tcp_stack::is_google_gfe_failover_host("www.google.com"));
        assert!(!tcp_stack::is_google_gfe_failover_host("rr1---sn-gvnuxaxjvh-bvwz.googlevideo.com"));
        assert!(!tcp_stack::is_google_gfe_failover_host("googlevideo.com"));
        assert!(!tcp_stack::is_google_gfe_failover_host("example.com"));

        let degraded = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 217, 113, 4)), 443);
        let proven = [Ipv4Addr::new(142, 250, 185, 78)];
        let diverse = [
            Ipv4Addr::new(172, 217, 114, 4),
            Ipv4Addr::new(142, 250, 186, 46),
            Ipv4Addr::new(216, 58, 210, 142),
        ];

        let healthy_list = tcp_stack::build_google_gfe_candidates(degraded, false, &proven, &diverse);
        assert_eq!(healthy_list[0], degraded);
        assert_eq!(healthy_list[1], SocketAddr::new(IpAddr::V4(proven[0]), 443));
        assert_eq!(healthy_list[2], SocketAddr::new(IpAddr::V4(Ipv4Addr::new(142, 250, 186, 46)), 443));
        assert_eq!(healthy_list.len(), 4);

        let failover_list = tcp_stack::build_google_gfe_candidates(degraded, true, &proven, &diverse);
        assert_eq!(failover_list[0], SocketAddr::new(IpAddr::V4(proven[0]), 443));
        assert_eq!(failover_list[1], SocketAddr::new(IpAddr::V4(Ipv4Addr::new(142, 250, 186, 46)), 443));
        assert_eq!(failover_list[2], SocketAddr::new(IpAddr::V4(Ipv4Addr::new(216, 58, 210, 142)), 443));
        assert_eq!(failover_list[3], SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 217, 114, 4)), 443));
        assert!(!failover_list.contains(&degraded));
    }
}
