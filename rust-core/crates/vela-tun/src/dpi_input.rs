//! The TUN reader and writer share one task. Never block its writer waiting
//! for the router to drain input when the router itself is blocked on output.
use std::future::Future;
use tokio::sync::mpsc;

pub(super) async fn read_batch<G>(
    input: &mpsc::Sender<Vec<u8>>,
    readable: impl Future<Output = std::io::Result<G>>,
    is_dpi_only: impl FnOnce() -> bool,
) -> Option<(G, usize)> {
    let guard = readable.await.ok()?;
    // Sample after waking: a live mode change can happen while TUN is idle.
    if !is_dpi_only() {
        return Some((guard, 32));
    }
    if input.is_closed() {
        return None;
    }
    // This task owns the only sender. Free capacity cannot decrease between
    // this check and the batch. Waiting here is cancellable by either the
    // writer or shutdown in the enclosing select, before consuming a packet.
    let free = input.capacity();
    if free != 0 {
        return Some((guard, free.min(32)));
    }
    drop(input.reserve().await.ok()?);
    Some((guard, 1))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::ready;

    #[tokio::test]
    async fn saturated_input_leaves_writer_and_shutdown_runnable() {
        let (input, mut router) = mpsc::channel(1);
        let (output, mut writer) = mpsc::channel(1);
        input.try_send(vec![1]).unwrap();
        output.try_send(vec![2]).unwrap();
        let read = || read_batch(&input, ready(Ok(())), || true);
        tokio::select! {
            biased;
            _ = read() => panic!("read while the input queue was full"),
            packet = writer.recv() => assert_eq!(packet, Some(vec![2])),
        }
        output.try_send(vec![3]).unwrap();
        tokio::select! {
            biased;
            _ = read() => panic!("a cancelled read cannot free a slot"),
            () = ready(()) => {}
        }
        assert_eq!(router.recv().await, Some(vec![1]));
        assert_eq!(read().await, Some(((), 1)));
        input.try_send(vec![4]).unwrap();
        assert_eq!(writer.recv().await, Some(vec![3]));
        let pending = read();
        tokio::pin!(pending);
        tokio::select! {
            biased;
            _ = &mut pending => panic!("expected backpressure"),
            () = ready(()) => {}
        }
        assert_eq!(router.recv().await, Some(vec![4]));
        assert_eq!(pending.await, Some(((), 1)));
        input.try_send(vec![5]).unwrap();
        drop(router);
        assert!(read().await.is_none());
    }

    #[tokio::test]
    async fn budget_tracks_live_mode_and_available_capacity() {
        let (input, _router) = mpsc::channel(64);
        for (used, expected) in [(0, 32), (61, 3)] {
            for _ in 0..used {
                input.try_send(vec![1]).unwrap();
            }
            for dpi_only in [true, false, true] {
                let count = read_batch(&input, ready(Ok(())), || dpi_only)
                    .await
                    .unwrap()
                    .1;
                assert_eq!(count, if dpi_only { expected } else { 32 });
            }
        }
    }
}
