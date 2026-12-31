//! A cached address can reach the Hybrid router before it has seen any DNS traffic.
use crate::{
    TunRouterConfig, TunSharedContext, TunWarpMode, l3_udp::tcp_tuple, run_tun_packet_router,
};
use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    net::UdpSocket,
    sync::{mpsc, watch},
    time::{sleep, timeout},
};
use vela_awg::{AwgI1Preset, AwgTunnelConfig, crypto::MockWgResponder};

type Endpoint = (Ipv4Addr, u16);
const CLIENT: Endpoint = (Ipv4Addr::new(10, 10, 10, 1), 51483);
const WARP: Ipv4Addr = Ipv4Addr::new(172, 16, 0, 2);
// TEST-NET-3 is used only inside synthetic IP packets. The actual peer is on loopback.
const SITE: Endpoint = (Ipv4Addr::new(203, 0, 113, 43), 443);
const REPLY: &[u8] = b"HTTP/1.1 204 No Content\r\n\r\n";
const NEXT: &[u8] = b"second request on the original connection";
const FINAL: &[u8] = b"response after client half-close";

fn tcp(src: Endpoint, dst: Endpoint, seq: u32, ack: u32, flags: u8, data: &[u8]) -> Vec<u8> {
    let len = 40 + data.len();
    let mut p = vec![0; len];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(len as u16).to_be_bytes());
    p[8] = 64;
    p[9] = 6;
    p[12..16].copy_from_slice(&src.0.octets());
    p[16..20].copy_from_slice(&dst.0.octets());
    p[20..22].copy_from_slice(&src.1.to_be_bytes());
    p[22..24].copy_from_slice(&dst.1.to_be_bytes());
    p[24..28].copy_from_slice(&seq.to_be_bytes());
    p[28..32].copy_from_slice(&ack.to_be_bytes());
    p[32] = 0x50;
    p[33] = flags;
    p[34..36].copy_from_slice(&u16::MAX.to_be_bytes());
    p[40..].copy_from_slice(data);
    smoltcp::wire::Ipv4Packet::new_unchecked(&mut p[..20]).fill_checksum();
    crate::recompute_ipv4_tcp_checksum(&mut p, 20);
    p
}

fn payload(p: &[u8]) -> &[u8] {
    let ip = usize::from(p[0] & 15) * 4;
    &p[ip + usize::from(p[ip + 12] >> 4) * 4..]
}

async fn from_awg(udp: &UdpSocket, remote: SocketAddr, peer: &MockWgResponder) -> Vec<u8> {
    let mut wire = [0; 2048];
    loop {
        let (n, from) = udp.recv_from(&mut wire).await.unwrap();
        assert_eq!(from, remote);
        let p = peer.decapsulate_from_client(&wire[..n]).unwrap();
        if !p.is_empty() {
            return p;
        }
    }
}

async fn read_reply(output: &mut mpsc::Receiver<Vec<u8>>, seq_start: u32, expected: &[u8]) {
    let mut received = Vec::new();
    while received.len() < expected.len() {
        let p = output.recv().await.unwrap();
        let (flow, flags, seq) = tcp_tuple(&p).unwrap();
        assert_eq!(flow.src_ip, SITE.0);
        assert_eq!(flow.src_port, SITE.1);
        assert_eq!(flow.dst_ip, CLIENT.0);
        assert_eq!(flow.dst_port, CLIENT.1);
        assert_eq!(flags & 0x04, 0, "client TCP reset during Hybrid relay");
        let data = payload(&p);
        if !data.is_empty() {
            assert_eq!(seq, seq_start.wrapping_add(received.len() as u32));
            received.extend_from_slice(data);
        }
        assert!(
            flags & 0x01 == 0 || received.len() == expected.len(),
            "premature FIN"
        );
    }
    assert_eq!(received, expected);
}

async fn first_connection(host: &str, reset_after_reply: bool) {
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (client_key, client_pub) = vela_awg::generate_x25519_keypair();
    let (server_key, server_pub) = vela_awg::generate_x25519_keypair();
    let mut peer = MockWgResponder::new(server_key, client_pub, 0, 0, 1, 2, 4);
    let ctx = Arc::new(TunSharedContext::new(TunRouterConfig::default()));
    ctx.configure_warp(
        TunWarpMode::SelectiveSplit,
        Some(AwgTunnelConfig {
            endpoints: vec![udp.local_addr().unwrap()],
            local_private_key: client_key,
            peer_public_key: server_pub,
            preshared_key: [0; 32],
            warp_reserved: [0; 3],
            address_v4: WARP,
            address_v6: None,
            network_key: "wifi_first_hello".into(),
            is_cloudflare_anycast: false,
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
            i1_preset: AwgI1Preset::Auto,
            custom_i_packets: Vec::new(),
            disable_i1_decoy: true,
            disable_junk: true,
        }),
        Vec::new(),
    );
    let (input, in_rx) = mpsc::channel(32);
    let (out_tx, mut output) = mpsc::channel(32);
    let (stop, stop_rx) = watch::channel(false);
    let router = tokio::spawn(run_tun_packet_router(in_rx, out_tx, ctx.clone(), stop_rx));
    let mut wire = [0; 2048];
    let (n, remote) = udp.recv_from(&mut wire).await.unwrap();
    let response = peer.handle_initiation(&wire[..n]).unwrap();
    udp.send_to(&response, remote).await.unwrap();
    while !ctx.is_awg_connected() {
        sleep(Duration::from_millis(5)).await;
    }

    assert!(ctx.dns_resolver.should_route_host_via_warp_split(host));
    assert!(!ctx.dns_resolver.warp_split_ips.contains(SITE.0));
    let mut burst = vela_proto::build_fake_tls_client_hello(host, 517, 21);
    burst.extend_from_slice(b"coalesced bytes");
    assert_eq!(vela_proto::extract_sni_hostname(&burst), Some(host));

    // Exactly one SYN from the application. Its TCP handshake completes locally before SNI.
    input
        .send(tcp(CLIENT, SITE, 100, 0, 0x02, &[]))
        .await
        .unwrap();
    let syn_ack = output.recv().await.unwrap();
    let (flow, flags, seq) = tcp_tuple(&syn_ack).unwrap();
    assert_eq!(flags & 0x16, 0x12);
    assert_eq!(flow.dst_port, CLIENT.1);
    let local_next = seq.wrapping_add(1);
    input
        .send(tcp(CLIENT, SITE, 101, local_next, 0x18, &burst))
        .await
        .unwrap();

    let server = async {
        let mut connection = None;
        let mut received = Vec::new();
        let expected = [burst.as_slice(), NEXT].concat();
        loop {
            let p = from_awg(&udp, remote, &peer).await;
            let (flow, flags, seq) = tcp_tuple(&p).unwrap();
            assert_eq!(flow.src_ip, WARP);
            assert_eq!(flow.dst_ip, SITE.0);
            assert_eq!(flow.dst_port, SITE.1);
            assert_eq!(flags & 0x04, 0, "{host}: upstream reset");
            let src = (WARP, flow.src_port);
            let reply = if flags & 0x02 != 0 {
                assert_eq!(flags & 0x10, 0);
                assert!(
                    connection.is_none(),
                    "{host}: unexpected second upstream SYN"
                );
                connection = Some((src, seq.wrapping_add(1)));
                tcp(SITE, src, 700, seq.wrapping_add(1), 0x12, &[])
            } else {
                let (endpoint, first) = connection.expect("AWG must start with its own SYN");
                assert_eq!(src, endpoint);
                let data = payload(&p);
                if data.is_empty() {
                    continue;
                }
                assert_eq!(seq, first.wrapping_add(received.len() as u32));
                let second = received.len() >= burst.len();
                received.extend_from_slice(data);
                assert!(
                    expected.starts_with(&received),
                    "{host}: upstream bytes changed"
                );
                let body = if received == burst {
                    REPLY
                } else if received == expected {
                    FINAL
                } else {
                    &[]
                };
                tcp(
                    SITE,
                    src,
                    701 + if second { REPLY.len() as u32 } else { 0 },
                    seq.wrapping_add(data.len() as u32 + u32::from(flags & 1)),
                    if received == expected { 0x19 } else { 0x18 },
                    body,
                )
            };
            udp.send_to(&peer.encapsulate_to_client(&reply), remote)
                .await
                .unwrap();
            if reset_after_reply && received == burst {
                let (_, first) = connection.unwrap();
                loop {
                    let p = from_awg(&udp, remote, &peer).await;
                    let (rst, flags, seq) = tcp_tuple(&p).unwrap();
                    assert_eq!(rst, flow);
                    if flags & 0x04 != 0 {
                        assert_eq!(seq, first.wrapping_add(burst.len() as u32));
                        return flow.src_port;
                    }
                    assert_eq!(flags & 0x17, 0x10, "only pure ACK may precede reset");
                    assert!(payload(&p).is_empty());
                }
            }
            if received == expected {
                break flow.src_port;
            }
        }
    };
    let client = async {
        read_reply(&mut output, local_next, REPLY).await;
        assert!(ctx.dns_resolver.warp_split_ips.contains(SITE.0));
        let ack = local_next.wrapping_add(REPLY.len() as u32);
        if reset_after_reply {
            input
                .send(tcp(CLIENT, SITE, 101 + burst.len() as u32, ack, 0x14, &[]))
                .await
                .unwrap();
            return;
        }
        // Learning the address must not steal an established local flow from smoltcp.
        // Send the final request and FIN together, before its reply exists.
        input
            .send(tcp(CLIENT, SITE, 101 + burst.len() as u32, ack, 0x19, NEXT))
            .await
            .unwrap();
        read_reply(&mut output, ack, FINAL).await;
    };
    let (virtual_port, ()) = tokio::join!(server, client);
    if reset_after_reply {
        stop.send(true).unwrap();
        router.await.unwrap();
        return;
    }

    // A fresh flow must instead pass its original SYN (port and ISN intact) through WARP.
    let new_port = if virtual_port == CLIENT.1 + 1 {
        CLIENT.1 + 2
    } else {
        CLIENT.1 + 1
    };
    input
        .send(tcp((CLIENT.0, new_port), SITE, 900, 0, 0x02, &[]))
        .await
        .unwrap();
    loop {
        let p = from_awg(&udp, remote, &peer).await;
        let (flow, flags, seq) = tcp_tuple(&p).unwrap();
        if flow.src_port == virtual_port {
            continue; // final ACK or FIN from the first relay
        }
        assert_eq!(flow.src_ip, WARP);
        assert_eq!(flow.dst_ip, SITE.0);
        assert_eq!(flow.dst_port, SITE.1);
        assert_eq!((flow.src_port, flags & 0x17, seq), (new_port, 0x02, 900));
        break;
    }
    stop.send(true).unwrap();
    router.await.unwrap();
}

#[tokio::test]
async fn hybrid_first_client_hello_reaches_awg_without_dns_or_reset() {
    for host in ["discord.com", "signal.org"] {
        timeout(Duration::from_secs(5), first_connection(host, false))
            .await
            .unwrap_or_else(|_| panic!("{host}: no response to the first TCP connection"));
    }
}

#[tokio::test]
async fn hybrid_first_client_reset_reaches_awg_after_reply() {
    timeout(
        Duration::from_secs(5),
        first_connection("discord.com", true),
    )
    .await
    .expect("client reset did not close the established upstream AWG connection");
}
