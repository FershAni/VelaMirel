//! Bound the wait for each ready source to two other batches. Lifecycle
//! notifications are polled first by the enclosing session select.
use tokio::{net::UdpSocket, sync::mpsc, time::Interval};

#[derive(Default)]
pub(super) struct Outbound {
    pub(super) packet: Vec<u8>,
    pub(super) relay: Option<(std::net::IpAddr, u64)>,
}

pub(super) enum Work {
    Inbound(std::io::Result<usize>),
    Outbound(Option<Outbound>),
    Timer,
}

#[derive(Default)]
pub(super) enum Turn {
    #[default]
    Read,
    Write,
    Tick,
}

impl Turn {
    pub(super) async fn next(
        &mut self,
        outbound: &mut mpsc::Receiver<Outbound>,
        socket: &UdpSocket,
        buf: &mut [u8],
        timer: &mut Interval,
    ) -> Work {
        // All three operations are cancel-safe. Advance only after one
        // completes, including when a preferred operation was not ready.
        let read = socket.recv(buf);
        let write = outbound.recv();
        let tick = timer.tick();
        let work = match self {
            Self::Read => tokio::select! {
                biased;
                result = read => Work::Inbound(result),
                packet = write => Work::Outbound(packet),
                _ = tick => Work::Timer,
            },
            Self::Write => tokio::select! {
                biased;
                packet = write => Work::Outbound(packet),
                _ = tick => Work::Timer,
                result = read => Work::Inbound(result),
            },
            Self::Tick => tokio::select! {
                biased;
                _ = tick => Work::Timer,
                result = read => Work::Inbound(result),
                packet = write => Work::Outbound(packet),
            },
        };
        *self = match work {
            Work::Inbound(_) => Self::Write,
            Work::Outbound(_) => Self::Tick,
            Work::Timer => Self::Read,
        };
        work
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::time::{Duration, Instant, interval_at, timeout};

    #[tokio::test]
    async fn busy_sender_cannot_starve_replies_or_due_timers() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        socket.connect(socket.local_addr().unwrap()).await.unwrap();
        let (tx, mut rx) = mpsc::channel(16);
        let mut buf = [0; 8];
        let mut turn = Turn::Write;
        for i in 0..8 {
            tx.try_send(super::Outbound {
                packet: vec![i],
                relay: None,
            })
            .unwrap();
            socket.send(&[i]).await.unwrap();
        }
        let mut timer = interval_at(
            Instant::now() - Duration::from_secs(2),
            Duration::from_millis(100),
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
        for i in 0..6 {
            timeout(Duration::from_secs(2), socket.readable())
                .await
                .unwrap()
                .unwrap();
            let mut seen = [false; 3];
            for _ in 0..3 {
                match turn.next(&mut rx, &socket, &mut buf, &mut timer).await {
                    Work::Inbound(Ok(1)) => {
                        assert_eq!(buf[0], i);
                        seen[0] = true;
                    }
                    Work::Outbound(Some(packet)) => {
                        assert_eq!(packet.packet, [i]);
                        seen[1] = true;
                    }
                    Work::Timer => seen[2] = true,
                    _ => panic!("unexpected batch"),
                }
            }
            assert_eq!(seen, [true; 3]);
        }
    }

    #[tokio::test]
    async fn cancelled_wait_preserves_turn_and_closed_sender_is_visible() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (tx, mut rx) = mpsc::channel(1);
        let mut buf = [0; 8];
        let mut turn = Turn::default();
        let later = Duration::from_secs(30);
        let mut timer = interval_at(Instant::now() + later, later);
        assert!(
            timeout(
                Duration::from_millis(5),
                turn.next(&mut rx, &socket, &mut buf, &mut timer)
            )
            .await
            .is_err()
        );
        assert!(matches!(turn, Turn::Read));
        drop(tx);
        assert!(matches!(
            turn.next(&mut rx, &socket, &mut buf, &mut timer).await,
            Work::Outbound(None)
        ));
    }
}
