use std::future::Future;
use std::io;

use crate::{ConnectIp, MAX_IP_PACKET};

/// A packet-oriented reader that returns zero on orderly end of input.
pub trait PacketReader {
    fn read_packet(&mut self, packet: &mut [u8]) -> impl Future<Output = io::Result<usize>> + Send;
}

/// A packet-oriented writer. A short write is an error, not another packet.
pub trait PacketWriter {
    fn write_packet(&mut self, packet: &[u8]) -> impl Future<Output = io::Result<()>> + Send;
}

/// Relays packets in both directions. Local EOF ends the HTTP request body but
/// continues draining replies. Peer EOF ends the session. Dropping this
/// future closes the connection and releases the packet endpoints.
pub async fn forward_packets(
    tunnel: ConnectIp,
    mut reader: impl PacketReader,
    mut writer: impl PacketWriter,
) -> io::Result<()> {
    let (mut send, mut receive) = tunnel.split();
    let upstream = async move {
        let mut packet = vec![0; MAX_IP_PACKET + 1];
        loop {
            let size = reader.read_packet(&mut packet).await?;
            if size == 0 {
                return send.finish_sending();
            }
            if size > MAX_IP_PACKET {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "oversized TUN packet",
                ));
            }
            send.send_packet(&packet[..size]).await?;
        }
    };
    let downstream = async move {
        while let Some(packet) = receive.receive_packet().await? {
            writer.write_packet(&packet).await?;
        }
        Ok(())
    };
    tokio::pin!(downstream);
    tokio::select! {
        result = &mut downstream => result,
        result = upstream => {
            result?;
            downstream.await
        }
    }
}
