//! HTTP/2 CONNECT-IP prototype for a preconfigured IP link. The caller supplies
//! an authenticated HTTP/2 transport and is responsible for interface routes.

use std::future::poll_fn;
use std::io;
use std::sync::Arc;

use bytes::{Buf, Bytes, BytesMut};
use h2::{Ping, RecvStream, SendStream};
use http::{Method, Request, StatusCode, Uri, header};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::task::JoinHandle;

mod link;
pub use link::{PacketReader, PacketWriter, forward_packets};
mod warp_h2;
pub use warp_h2::{open_warp_h2, probe_warp_h2};
#[cfg(unix)]
mod unix_tun;
#[cfg(unix)]
pub use unix_tun::UnixTun;

const CAP_DATAGRAM: u64 = 0;
const MAX_IP_PACKET: usize = 9000;
const CAPSULE_PROTOCOL: &str = "capsule-protocol";

#[derive(Debug)]
struct ConnectRejected(StatusCode);

impl std::fmt::Display for ConnectRejected {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(out, "CONNECT-IP rejected ({})", self.0)
    }
}

impl std::error::Error for ConnectRejected {}

/// A fixed-address CONNECT-IP stream. Address and route capsules are skipped.
pub struct ConnectIp {
    send: PacketSend,
    receive: PacketReceive,
}

pub struct PacketSend {
    raw_ip: bool,
    send: SendStream<Bytes>,
    sending: bool,
    _driver: Arc<Driver>,
}

pub struct PacketReceive {
    data_bytes: u64,
    receive: RecvStream,
    decoder: CapsuleDecoder,
    driver: Arc<Driver>,
}

struct Driver(JoinHandle<Result<(), h2::Error>>);

impl Drop for Driver {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl ConnectIp {
    /// Opens an IP-proxying request over an already established transport.
    /// For remote use, provide TLS with server authentication and the h2 ALPN.
    /// Apply a connection deadline when opening against a remote peer.
    pub async fn open(
        transport: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
        uri: Uri,
    ) -> io::Result<Self> {
        if uri.scheme_str() != Some("https") || uri.authority().is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected absolute HTTPS URI",
            ));
        }
        Self::open_request(transport, uri, true).await
    }

    async fn open_request(
        transport: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
        uri: Uri,
        extended: bool,
    ) -> io::Result<Self> {
        let (client, mut connection) = h2::client::handshake(transport)
            .await
            .map_err(io::Error::other)?;
        let ping = connection.ping_pong();
        let driver = Arc::new(Driver(tokio::spawn(connection)));
        let mut client = client.ready().await.map_err(io::Error::other)?;
        let request = Request::builder().method(Method::CONNECT).uri(uri);
        let request = if extended {
            // The peer's initial SETTINGS precedes its PING acknowledgement.
            ping.ok_or_else(|| io::Error::other("h2 ping unavailable"))?
                .ping(Ping::opaque())
                .await
                .map_err(io::Error::other)?;
            if !client.is_extended_connect_protocol_enabled() {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "peer disabled Extended CONNECT",
                ));
            }
            request
                .extension(h2::ext::Protocol::from_static("connect-ip"))
                .header(CAPSULE_PROTOCOL, "?1")
        } else {
            request.header("cf-connect-proto", "cf-connect-ip")
        };
        let request = request.body(()).map_err(io::Error::other)?;
        let (response, send) = client
            .send_request(request, false)
            .map_err(io::Error::other)?;
        let response = response.await.map_err(io::Error::other)?;
        let mut capsule_headers = response.headers().get_all(CAPSULE_PROTOCOL).iter();
        let status = response.status();
        if !status.is_success()
            || matches!(
                status,
                StatusCode::NO_CONTENT | StatusCode::RESET_CONTENT | StatusCode::PARTIAL_CONTENT
            )
            || [
                header::CONTENT_LENGTH,
                header::CONTENT_TYPE,
                header::TRANSFER_ENCODING,
            ]
            .iter()
            .any(|name| response.headers().contains_key(name))
            || (extended
                && (!capsule_headers.next().is_some_and(capsules_enabled)
                    || capsule_headers.next().is_some()))
        {
            return Err(io::Error::other(ConnectRejected(status)));
        }
        Ok(Self {
            send: PacketSend {
                raw_ip: !extended,
                send,
                sending: false,
                _driver: Arc::clone(&driver),
            },
            receive: PacketReceive {
                data_bytes: 0,
                receive: response.into_body(),
                decoder: CapsuleDecoder {
                    raw_ip: !extended,
                    ..Default::default()
                },
                driver,
            },
        })
    }

    pub fn split(self) -> (PacketSend, PacketReceive) {
        (self.send, self.receive)
    }

    pub async fn send_packet(&mut self, packet: &[u8]) -> io::Result<()> {
        self.send.send_packet(packet).await
    }

    pub fn finish_sending(&mut self) -> io::Result<()> {
        self.send.finish_sending()
    }

    pub async fn receive_packet(&mut self) -> io::Result<Option<Bytes>> {
        self.receive.receive_packet().await
    }
}

impl PacketSend {
    /// Sends one complete IP packet. If the future is cancelled, close the
    /// stream, since the peer may have received a partial capsule.
    pub async fn send_packet(&mut self, packet: &[u8]) -> io::Result<()> {
        if packet.len() > MAX_IP_PACKET || !is_ip_packet(packet) || self.sending {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid packet or interrupted write",
            ));
        }
        self.sending = true;
        let mut frame = BytesMut::with_capacity(packet.len() + 4);
        frame.extend_from_slice(&[0]);
        // WARP H2 places the IP header directly after the capsule length.
        // RFC Extended CONNECT additionally carries Context ID zero.
        let length = packet.len() + usize::from(!self.raw_ip);
        if length < 64 {
            frame.extend_from_slice(&[length as u8]);
        } else {
            frame.extend_from_slice(&((length as u16) | 0x4000).to_be_bytes());
        }
        if !self.raw_ip {
            frame.extend_from_slice(&[0]);
        }
        frame.extend_from_slice(packet);
        let mut frame = frame.freeze();
        while !frame.is_empty() {
            self.send.reserve_capacity(frame.len());
            if self.send.capacity() == 0 {
                poll_fn(|cx| self.send.poll_capacity(cx))
                    .await
                    .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "CONNECT-IP closed"))?
                    .map_err(io::Error::other)?;
            }
            let count = frame.len().min(self.send.capacity());
            if count > 0 {
                self.send
                    .send_data(frame.split_to(count), false)
                    .map_err(io::Error::other)?;
            }
        }
        self.sending = false;
        Ok(())
    }

    /// Continues reading responses after ending the local HTTP/2 send half.
    pub fn finish_sending(&mut self) -> io::Result<()> {
        if self.sending {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "interrupted capsule write",
            ));
        }
        self.send
            .send_data(Bytes::new(), true)
            .map_err(io::Error::other)
    }
}

impl PacketReceive {
    /// HTTP/2 DATA octets received before capsule decoding, including skipped capsules.
    pub fn data_bytes(&self) -> u64 {
        self.data_bytes
    }

    pub async fn receive_packet(&mut self) -> io::Result<Option<Bytes>> {
        loop {
            match self.decoder.next_packet() {
                Ok(Some(packet)) => return Ok(Some(packet)),
                Ok(None) => {}
                Err(error) => {
                    // This connection owns only the CONNECT-IP request.
                    self.driver.0.abort();
                    return Err(error);
                }
            }
            let Some(frame) = self.receive.data().await else {
                return if self.decoder.buffer.is_empty() && self.decoder.skip == 0 {
                    Ok(None)
                } else {
                    Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "partial capsule",
                    ))
                };
            };
            let frame = frame.map_err(io::Error::other)?;
            let size = frame.len();
            self.data_bytes = self.data_bytes.saturating_add(size as u64);
            self.decoder.buffer.extend_from_slice(&frame);
            self.receive
                .flow_control()
                .release_capacity(size)
                .map_err(io::Error::other)?;
        }
    }
}

fn capsules_enabled(value: &http::HeaderValue) -> bool {
    sfv::Parser::new(value.as_bytes())
        .parse::<sfv::Item>()
        .is_ok_and(|item| matches!(item.bare_item, sfv::BareItem::Boolean(true)))
}

#[derive(Default)]
struct CapsuleDecoder {
    raw_ip: bool,
    buffer: BytesMut,
    skip: u64,
}

impl CapsuleDecoder {
    fn next_packet(&mut self) -> io::Result<Option<Bytes>> {
        loop {
            if self.skip != 0 {
                let count = self.skip.min(self.buffer.len() as u64) as usize;
                self.buffer.advance(count);
                self.skip -= count as u64;
                if self.skip != 0 {
                    return Ok(None);
                }
            }
            let Some((kind, kind_size)) = varint(&self.buffer) else {
                return Ok(None);
            };
            let Some((length, length_size)) = varint(&self.buffer[kind_size..]) else {
                return Ok(None);
            };
            let header = kind_size + length_size;
            if kind != CAP_DATAGRAM || length > (MAX_IP_PACKET + 8) as u64 {
                self.buffer.advance(header);
                self.skip = length;
                continue;
            }
            let length = length as usize;
            if self.buffer.len() < header + length {
                return Ok(None);
            }
            self.buffer.advance(header);
            let payload = self.buffer.split_to(length).freeze();
            if self.raw_ip {
                if payload.len() <= MAX_IP_PACKET && is_ip_packet(&payload) {
                    return Ok(Some(payload));
                }
                continue;
            }
            let (context, context_size) = varint(&payload).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "DATAGRAM is missing its Context ID",
                )
            })?;
            if context == 0 {
                let packet = payload.slice(context_size..);
                if packet.len() <= MAX_IP_PACKET && is_ip_packet(&packet) {
                    return Ok(Some(packet));
                }
            }
        }
    }
}

fn varint(bytes: &[u8]) -> Option<(u64, usize)> {
    let first = *bytes.first()?;
    let length = 1 << (first >> 6);
    let bytes = bytes.get(..length)?;
    let value = bytes[1..]
        .iter()
        .fold(u64::from(first & 0x3f), |value, &byte| {
            (value << 8) | u64::from(byte)
        });
    Some((value, length))
}

fn is_ip_packet(bytes: &[u8]) -> bool {
    match bytes.first().map(|byte| byte >> 4) {
        Some(4) if bytes.len() >= 20 => {
            let header = usize::from(bytes[0] & 15) * 4;
            let length = usize::from(u16::from_be_bytes([bytes[2], bytes[3]]));
            header >= 20 && header <= length && length == bytes.len()
        }
        Some(6) if bytes.len() >= 40 => {
            usize::from(u16::from_be_bytes([bytes[4], bytes[5]])) + 40 == bytes.len()
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn skips_large_unknown_capsule_in_bounded_chunks() {
        let mut decoder = CapsuleDecoder::default();
        // Unknown type 63, followed by a four-byte varint length of 65536.
        decoder.buffer.extend_from_slice(&[63, 0x80, 0x01, 0, 0]);
        assert!(decoder.next_packet().unwrap().is_none());
        assert_eq!(decoder.skip, 65_536);
        for _ in 0..64 {
            decoder.buffer.extend_from_slice(&[0; 1024]);
            assert!(decoder.next_packet().unwrap().is_none());
            assert!(decoder.buffer.is_empty());
        }
        assert_eq!(decoder.skip, 0);

        let mut packet = [0; 20];
        packet[0] = 0x45;
        packet[3] = 20;
        decoder.buffer.extend_from_slice(&[0, 21, 0]);
        decoder.buffer.extend_from_slice(&packet);
        assert_eq!(decoder.next_packet().unwrap().unwrap().as_ref(), packet);
    }

    #[test]
    fn rejects_inconsistent_ip_lengths() {
        let mut v4 = [0; 20];
        v4[0] = 0x46;
        v4[3] = 20;
        assert!(!is_ip_packet(&v4));

        let mut v6 = [0; 41];
        v6[0] = 0x60;
        assert!(!is_ip_packet(&v6));
        v6[5] = 1;
        assert!(is_ip_packet(&v6));
    }

    #[test]
    fn rejects_a_datagram_with_a_truncated_context_id() {
        let mut decoder = CapsuleDecoder::default();
        decoder.buffer.extend_from_slice(&[0, 1, 0x40]);
        assert_eq!(
            decoder.next_packet().unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn negotiates_capsules_with_valid_unknown_parameters() {
        for value in ["?1", "?1;x=2"] {
            assert!(capsules_enabled(&http::HeaderValue::from_static(value)));
        }
        for value in ["?0", "?1;", "?1, ?0"] {
            assert!(!capsules_enabled(&http::HeaderValue::from_static(value)));
        }
    }
}
