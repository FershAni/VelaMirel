use std::io;
use std::time::Duration;

use bytes::Bytes;
use http::{Method, Response, StatusCode};
use tokio::io::duplex;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio::time::timeout;
use vela_masque::{ConnectIp, PacketReader, PacketWriter, forward_packets};

const URI: &str = "https://proxy.example/.well-known/masque/ip/*/*/";

fn ipv4_tcp_fin() -> [u8; 40] {
    let mut packet = [0; 40];
    packet[0] = 0x45;
    packet[3] = 40;
    packet[8] = 64;
    packet[9] = 6;
    packet[12..16].copy_from_slice(&[192, 0, 2, 1]);
    packet[16..20].copy_from_slice(&[192, 0, 2, 2]);
    packet[20..24].copy_from_slice(&[0x90, 0x00, 0x00, 53]);
    packet[32] = 0x50;
    packet[33] = 0x11;
    packet
}

fn ipv6_packet() -> [u8; 40] {
    let mut packet = [0; 40];
    packet[0] = 0x60;
    packet[6] = 59;
    packet[7] = 64;
    packet
}

fn capsule(packet: &[u8]) -> Vec<u8> {
    let mut wire = vec![0, (packet.len() + 1) as u8, 0];
    wire.extend_from_slice(packet);
    wire
}

fn peer(
    io: tokio::io::DuplexStream,
    extended_connect: bool,
    status: StatusCode,
    capsule_header: bool,
    content_length: bool,
    downstream_gate: Option<oneshot::Receiver<()>>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut builder = h2::server::Builder::new();
        builder.initial_window_size(17);
        if extended_connect {
            builder.enable_connect_protocol();
        }
        let mut connection = builder.handshake::<_, Bytes>(io).await.unwrap();
        let mut exchange = None;
        if let Some(Ok((mut request, mut reply))) = connection.accept().await {
            exchange = Some(tokio::spawn(async move {
                assert_eq!(request.method(), Method::CONNECT);
                assert_eq!(request.uri(), URI);
                assert_eq!(
                    request
                        .extensions()
                        .get::<h2::ext::Protocol>()
                        .unwrap()
                        .as_str(),
                    "connect-ip"
                );
                assert_eq!(request.headers()["capsule-protocol"], "?1");
                let mut response = Response::builder().status(status);
                if capsule_header {
                    response = response.header("capsule-protocol", "?1");
                }
                if content_length {
                    response = response.header("content-length", "0");
                }
                let accepted = status == StatusCode::OK && capsule_header && !content_length;
                let mut writer = reply
                    .send_response(response.body(()).unwrap(), !accepted)
                    .unwrap();
                if !accepted {
                    return;
                }
                let mut input = Vec::new();
                if let Some(gate) = downstream_gate {
                    let first = request.body_mut().data().await.unwrap().unwrap();
                    assert!(!first.is_empty() && first.len() <= 17);
                    // Keep the remaining request window closed until TUN sees an inbound packet.
                    writer
                        .send_data(Bytes::from(capsule(&ipv6_packet())), false)
                        .unwrap();
                    gate.await.unwrap();
                    input.extend_from_slice(&first);
                    request
                        .body_mut()
                        .flow_control()
                        .release_capacity(first.len())
                        .unwrap();
                }
                while let Some(frame) = request.body_mut().data().await {
                    let frame = frame.unwrap();
                    input.extend_from_slice(&frame);
                    request
                        .body_mut()
                        .flow_control()
                        .release_capacity(frame.len())
                        .unwrap();
                }
                assert_eq!(input, capsule(&ipv4_tcp_fin()));
                // Include an unknown capsule and a DATAGRAM with an unknown context.
                let mut output = vec![63, 2, 0xff, 0xff, 0, 1, 1];
                output.extend_from_slice(&capsule(&ipv6_packet()));
                for (offset, chunk) in output.chunks(7).enumerate() {
                    let last = (offset + 1) * 7 >= output.len();
                    writer
                        .send_data(Bytes::copy_from_slice(chunk), last)
                        .unwrap();
                }
            }));
        }
        while connection.accept().await.is_some() {}
        if let Some(exchange) = exchange {
            exchange.await.unwrap();
        }
    })
}

#[tokio::test]
async fn connect_ip_roundtrip_after_client_send_half_closes() {
    timeout(Duration::from_secs(5), async {
        let (client_io, server_io) = duplex(4096);
        let server = peer(server_io, true, StatusCode::OK, true, false, None);
        let mut client = ConnectIp::open(client_io, URI.parse().unwrap())
            .await
            .unwrap();
        client.send_packet(&ipv4_tcp_fin()).await.unwrap();
        client.finish_sending().unwrap();
        assert_eq!(
            client.receive_packet().await.unwrap().unwrap().as_ref(),
            ipv6_packet()
        );
        assert!(client.receive_packet().await.unwrap().is_none());
        drop(client);
        server.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn connect_ip_rejects_missing_extended_connect_or_capsule_agreement() {
    timeout(Duration::from_secs(5), async {
        for (setting, status, header, content_length, kind) in [
            (
                false,
                StatusCode::OK,
                true,
                false,
                io::ErrorKind::Unsupported,
            ),
            (
                true,
                StatusCode::FORBIDDEN,
                true,
                false,
                io::ErrorKind::Other,
            ),
            (true, StatusCode::OK, false, false, io::ErrorKind::Other),
            (
                true,
                StatusCode::NO_CONTENT,
                true,
                false,
                io::ErrorKind::Other,
            ),
            (true, StatusCode::OK, true, true, io::ErrorKind::Other),
        ] {
            let (client, server) = duplex(4096);
            let server = peer(server, setting, status, header, content_length, None);
            let error = ConnectIp::open(client, URI.parse().unwrap())
                .await
                .err()
                .unwrap();
            assert_eq!(error.kind(), kind);
            server.await.unwrap();
        }
    })
    .await
    .unwrap();
}

struct TestTunRead {
    packet: Option<Vec<u8>>,
    idle_after_packet: bool,
}

impl PacketReader for TestTunRead {
    async fn read_packet(&mut self, packet: &mut [u8]) -> io::Result<usize> {
        let Some(next) = self.packet.take() else {
            return if self.idle_after_packet {
                std::future::pending().await
            } else {
                Ok(0)
            };
        };
        packet[..next.len()].copy_from_slice(&next);
        Ok(next.len())
    }
}

struct TestTunWrite<'a> {
    packets: &'a mut Vec<Vec<u8>>,
    first_packet: Option<oneshot::Sender<()>>,
}

impl PacketWriter for TestTunWrite<'_> {
    async fn write_packet(&mut self, packet: &[u8]) -> io::Result<()> {
        self.packets.push(packet.to_vec());
        if let Some(first) = self.first_packet.take() {
            first.send(()).unwrap();
        }
        Ok(())
    }
}

#[tokio::test]
async fn tun_receives_while_its_sender_waits_for_window_and_after_local_eof() {
    timeout(Duration::from_secs(5), async {
        let (client_io, server_io) = duplex(4096);
        let (first_packet, gate) = oneshot::channel();
        let server = peer(server_io, true, StatusCode::OK, true, false, Some(gate));
        let client = ConnectIp::open(client_io, URI.parse().unwrap())
            .await
            .unwrap();
        let mut packets = Vec::new();
        forward_packets(
            client,
            TestTunRead {
                packet: Some(ipv4_tcp_fin().to_vec()),
                idle_after_packet: false,
            },
            TestTunWrite {
                packets: &mut packets,
                first_packet: Some(first_packet),
            },
        )
        .await
        .unwrap();
        assert_eq!(packets, [ipv6_packet(), ipv6_packet()]);
        server.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn inner_tcp_dns_fin_does_not_close_the_connect_ip_request() {
    timeout(Duration::from_secs(5), async {
        let (client_io, server_io) = duplex(4096);
        let mut query = ipv4_tcp_fin().to_vec();
        query.extend_from_slice(&[
            0, 17, 0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1,
        ]);
        query[3] = query.len() as u8;
        let mut answer = query.clone();
        answer[15] = 2;
        answer[19] = 1;
        answer[20..24].copy_from_slice(&[0, 53, 0x90, 0]);
        answer[33] = 0x18;
        answer[44..46].copy_from_slice(&[0x81, 0x80]);
        let wire_query = capsule(&query);
        let wire_answer = capsule(&answer);
        let server = tokio::spawn(async move {
            let mut builder = h2::server::Builder::new();
            builder.enable_connect_protocol();
            let mut connection = builder.handshake::<_, Bytes>(server_io).await.unwrap();
            let (mut request, mut reply) = connection.accept().await.unwrap().unwrap();
            let handler = tokio::spawn(async move {
                let mut stream = reply
                    .send_response(
                        Response::builder()
                            .header("capsule-protocol", "?1")
                            .body(())
                            .unwrap(),
                        false,
                    )
                    .unwrap();
                let mut input = Vec::new();
                while input.len() < wire_query.len() {
                    let frame = request.body_mut().data().await.unwrap().unwrap();
                    input.extend_from_slice(&frame);
                    request
                        .body_mut()
                        .flow_control()
                        .release_capacity(frame.len())
                        .unwrap();
                }
                assert_eq!(input, wire_query);
                assert!(!request.body().is_end_stream());
                stream.send_data(Bytes::from(wire_answer), true).unwrap();
                // Keep the request receive half alive until the client closes it.
                while request
                    .body_mut()
                    .data()
                    .await
                    .is_some_and(|frame| frame.is_ok())
                {}
            });
            while connection.accept().await.is_some() {}
            handler.await.unwrap();
        });
        let tunnel = ConnectIp::open(client_io, URI.parse().unwrap())
            .await
            .unwrap();
        let mut received = Vec::new();
        forward_packets(
            tunnel,
            TestTunRead {
                packet: Some(query),
                idle_after_packet: true,
            },
            TestTunWrite {
                packets: &mut received,
                first_packet: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(received, [answer]);
        server.await.unwrap();
    })
    .await
    .unwrap();
}
