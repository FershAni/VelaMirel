//! Evidence belongs to one race, even when a cancelled task outlives a handover.
use parking_lot::Mutex;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

#[derive(Clone, Default)]
pub(super) struct Initiations(Arc<Mutex<Vec<SocketAddr>>>);

impl Initiations {
    // Called only after the actual initiation datagram was accepted by send().
    pub(super) fn record(&self, remote: SocketAddr) {
        let mut sent = self.0.lock();
        if !sent.contains(&remote) {
            sent.push(remote);
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.0.lock().is_empty()
    }

    pub(super) fn snapshot(&self) -> Vec<SocketAddr> {
        self.0.lock().clone()
    }
}

#[derive(Default)]
pub(super) struct LocalRetry(u32);

impl LocalRetry {
    pub(super) fn pause(&mut self) -> Duration {
        self.0 = self.0.saturating_add(1);
        Duration::from_millis(match self.0 {
            1 => 500,
            2 => 1000,
            _ => 2000,
        })
    }

    pub(super) fn first(&self) -> bool {
        self.0 == 1
    }

    pub(super) fn reset(&mut self) {
        self.0 = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn awg_local_failure_does_not_count_unsent_duplicate_or_stale_candidates() {
        let first = Initiations::default();
        let old_worker = first.clone();
        let addr = "127.0.0.1:10001".parse().unwrap();
        let second = "127.0.0.1:10002".parse().unwrap();
        assert!(first.snapshot().is_empty());
        first.record(addr);
        old_worker.record(addr);
        assert_eq!(first.snapshot(), [addr]);
        let fresh = Initiations::default();
        old_worker.record(second);
        assert!(fresh.snapshot().is_empty());
        fresh.record(second);
        assert_eq!(fresh.snapshot(), [second]);
    }

    #[test]
    fn awg_local_failure_retry_is_bounded_and_resets() {
        let mut retry = LocalRetry::default();
        for ms in [500, 1000, 2000, 2000] {
            assert_eq!(retry.pause(), Duration::from_millis(ms));
        }
        retry.reset();
        assert_eq!(retry.pause(), Duration::from_millis(500));
    }
}
