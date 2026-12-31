use std::io;
use tokio::io::AsyncReadExt;
use tokio::net::tcp::ReadHalf;
use tokio::time::{Instant, timeout_at};

use crate::sys::{ConnectedSocketOptions, release_post_handshake_clamps};

/// Keep the relay's read pending when the temporary TCP tuning expires.
/// The caller owns the byte threshold and the independent FIN/stall timeouts.
pub async fn read_with_clamp_deadline(
    reader: &mut ReadHalf<'_>,
    buf: &mut [u8],
    pending: &mut Option<ConnectedSocketOptions>,
    deadline: Instant,
) -> io::Result<usize> {
    if let Some(opts) = *pending {
        if let Ok(result) = timeout_at(deadline, reader.read(buf)).await {
            return result;
        }
        // TcpStream reads are cancellation safe. Resume without resetting the
        // absolute deadline or making the timer look like an EOF to the relay.
        release_post_handshake_clamps(reader.as_ref(), opts);
        *pending = None;
    }
    reader.read(buf).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::io::AsyncWriteExt;
    use tokio::net::{TcpListener, TcpStream};
    use tokio::time::timeout;

    async fn pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        (listener.accept().await.unwrap().0, peer)
    }

    #[tokio::test]
    async fn idle_read_releases_clamp_before_data_without_returning_eof() {
        let (mut stream, mut peer) = pair().await;
        let (mut reader, _) = stream.split();
        let mut pending = Some(ConnectedSocketOptions::default());
        let mut buf = [0; 1];
        let deadline = Instant::now();
        // The socket stays silent. Only the enclosing cancellation can end this read.
        let read = read_with_clamp_deadline(&mut reader, &mut buf, &mut pending, deadline);
        assert!(timeout(Duration::from_millis(30), read).await.is_err());
        assert!(pending.is_none());
        peer.write_all(b"a").await.unwrap();
        let next = read_with_clamp_deadline(&mut reader, &mut buf, &mut pending, deadline);
        assert_eq!(
            timeout(Duration::from_secs(2), next)
                .await
                .unwrap()
                .unwrap(),
            1
        );
        assert_eq!(buf, *b"a");
    }

    #[tokio::test]
    async fn early_data_and_fin_are_forwarded_without_waiting_for_clamp() {
        let (mut stream, mut peer) = pair().await;
        let (mut reader, _) = stream.split();
        let mut pending = Some(ConnectedSocketOptions::default());
        let mut buf = [0; 1];
        let deadline = Instant::now() + Duration::from_secs(60);
        peer.write_all(b"b").await.unwrap();
        peer.shutdown().await.unwrap();
        for expected in [1, 0] {
            let read = read_with_clamp_deadline(&mut reader, &mut buf, &mut pending, deadline);
            let n = timeout(Duration::from_secs(2), read)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(n, expected);
            assert!(pending.is_some());
        }
        assert_eq!(buf, *b"b");
    }
}
