//! Protected passthrough for streams that do not need a strategy handshake.
//! Only TCP establishment may race. The selected stream owns all user data.

use super::{
    ConnectedSocketOptions, DpiRuntimeConfig, DpiTelemetry, EstablishedUpstream, SynDeadIpTracker,
    UpstreamTimings, connect_protected_tcp, is_private_or_lan_ip, now_epoch_ms,
};
use parking_lot::Mutex;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

fn backup_address(
    first: SocketAddr,
    candidates: &[SocketAddr],
    tracker: &Mutex<SynDeadIpTracker>,
) -> Option<SocketAddr> {
    if candidates.len() < 2 {
        return None;
    }
    let tracker = tracker.lock();
    let now = now_epoch_ms();
    let ip = first.ip().to_canonical();
    candidates.iter().copied().find(|other| {
        let alt = other.ip().to_canonical();
        alt != ip
            && !alt.is_unspecified()
            && !alt.is_multicast()
            && !matches!(alt, std::net::IpAddr::V4(v4) if v4.is_broadcast())
            && other.port() == first.port()
            && alt.is_loopback() == ip.is_loopback()
            && is_private_or_lan_ip(alt) == is_private_or_lan_ip(ip)
            && !tracker.is_quarantined(other.ip(), now)
    })
}

async fn connect(
    first: SocketAddr,
    backup: Option<SocketAddr>,
    budget: Duration,
    opts: ConnectedSocketOptions,
) -> io::Result<(TcpStream, SocketAddr)> {
    let dial = async |addr| {
        connect_protected_tcp(addr, budget, opts)
            .await
            .map(|socket| (socket, addr))
    };
    let Some(second) = backup else {
        return dial(first).await;
    };

    let race = async {
        let primary = dial(first);
        tokio::pin!(primary);
        let stagger = Duration::from_millis(250).min(budget / 3);
        tokio::select! {
            biased;
            result = &mut primary => return match result {
                Err(e) if retryable(&e) => dial(second).await,
                other => other,
            },
            _ = tokio::time::sleep(stagger) => {}
        }
        let alternate = dial(second);
        tokio::pin!(alternate);
        tokio::select! {
            biased;
            result = &mut primary => match result {
                Err(e) if retryable(&e) => alternate.await,
                other => other,
            },
            result = &mut alternate => match result {
                Ok(winner) => Ok(winner),
                Err(_) => primary.await,
            },
        }
    };
    tokio::time::timeout(budget, race)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TCP SYN connect timed out"))?
}

fn retryable(error: &io::Error) -> bool {
    super::is_tcp_connect_level_failure(error)
        || matches!(
            error.kind(),
            io::ErrorKind::ConnectionReset
                | io::ErrorKind::ConnectionAborted
                | io::ErrorKind::TimedOut
        )
}

// The TUN may try a fresh address on a connect timeout. Once a write has
// started, an OS timeout can mean that part of the request was delivered.
fn after_write_started(err: io::Error) -> io::Error {
    if err.kind() == io::ErrorKind::TimedOut {
        io::Error::new(io::ErrorKind::ConnectionAborted, err)
    } else {
        err
    }
}

pub(super) async fn establish(
    first: SocketAddr,
    candidates: &[SocketAddr],
    payload: &[u8],
    cfg: &DpiRuntimeConfig,
    telemetry: &DpiTelemetry,
    tracker: &Mutex<SynDeadIpTracker>,
) -> io::Result<EstablishedUpstream> {
    let opts = ConnectedSocketOptions {
        is_mobile: cfg.is_mobile,
        ..ConnectedSocketOptions::default()
    };
    let started = Instant::now();
    let backup = backup_address(first, candidates, tracker);
    let (mut stream, selected) = connect(first, backup, cfg.connect_timeout, opts).await?;
    let connected = Instant::now();
    // Never retry after a write, including a partial write followed by a reset.
    if !payload.is_empty() {
        stream
            .write_all(payload)
            .await
            .map_err(after_write_started)?;
        stream.flush().await.map_err(after_write_started)?;
        telemetry
            .tx_bytes
            .fetch_add(payload.len() as u64, Ordering::Relaxed);
    }
    if payload.first() != Some(&0x16) || super::complete_first_client_hello(payload) {
        tracker.lock().mark_proven_ok(selected.ip(), now_epoch_ms());
    }
    Ok(EstablishedUpstream {
        stream,
        initial_server_bytes: Vec::new(),
        winning_group_idx: 0,
        pending_window_release: None,
        timings: UpstreamTimings {
            connect_ms: connected.duration_since(started).as_millis() as u64,
            initial_write_ms: connected.elapsed().as_millis() as u64,
            first_reply_ms: None,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_timeouts_are_not_connect_timeouts_to_the_outer_router() {
        let error = after_write_started(io::Error::from(io::ErrorKind::TimedOut));
        assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
        assert_eq!(
            after_write_started(io::ErrorKind::BrokenPipe.into()).kind(),
            io::ErrorKind::BrokenPipe
        );
    }

    #[test]
    fn backup_preserves_destination_scope_and_respects_quarantine() {
        let first = "192.0.2.1:443".parse().unwrap();
        let other = "192.0.2.2:443".parse().unwrap();
        let candidates = [
            first,
            "[::ffff:192.0.2.1]:443".parse().unwrap(),
            "192.0.2.2:80".parse().unwrap(),
            "127.0.0.1:443".parse().unwrap(),
            "10.0.0.1:443".parse().unwrap(),
            other,
        ];
        let tracker = Mutex::new(SynDeadIpTracker::new());
        assert_eq!(backup_address(first, &candidates, &tracker), Some(other));
        let now = now_epoch_ms();
        for i in (0..crate::SYN_DEAD_STRIKES_DEFAULT).rev() {
            tracker.lock().record_syn_timeout(
                other.ip(),
                now - u64::from(i) * crate::SYN_DEAD_BURST_DEDUP_MS,
                false,
            );
        }
        assert_eq!(backup_address(first, &candidates, &tracker), None);
        assert!(!retryable(&io::ErrorKind::PermissionDenied.into()));
    }

    #[tokio::test]
    async fn successful_primary_never_sends_to_the_alternate() {
        let primary = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backup = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a = primary.local_addr().unwrap();
        let b = backup.local_addr().unwrap();
        let (socket, winner) = connect(
            a,
            Some(b),
            Duration::from_secs(2),
            ConnectedSocketOptions::default(),
        )
        .await
        .unwrap();
        assert_eq!(winner, a);
        drop(socket);
        assert!(
            tokio::time::timeout(Duration::from_millis(40), backup.accept())
                .await
                .is_err()
        );
    }
}
