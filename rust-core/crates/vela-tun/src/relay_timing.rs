//! Relative timestamps only. A successful socket write isn't proof of an HTTP request.
use super::client_delivery;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering::Relaxed};
use std::time::Instant;

pub(super) struct RelayTiming {
    delivery: client_delivery::Handle,
    started: Instant,
    first_tx: AtomicI64,
    last_tx: AtomicI64,
    last_rx: AtomicI64,
    fin: AtomicI64,
    tx_bytes: AtomicU64,
    max_write: AtomicI64,
    max_queue: AtomicI64,
    first_gap: AtomicI64,
}

impl RelayTiming {
    pub(super) fn new(
        delivery: client_delivery::Handle,
        started: Instant,
        ready: Option<Instant>,
    ) -> Self {
        delivery.activate(started);
        Self {
            delivery,
            started,
            first_tx: AtomicI64::new(-1),
            last_tx: AtomicI64::new(-1),
            // The first upstream bytes are returned with the connected socket.
            last_rx: AtomicI64::new(ready.map_or(-1, |t| {
                t.saturating_duration_since(started).as_millis() as i64
            })),
            fin: AtomicI64::new(-1),
            tx_bytes: AtomicU64::new(0),
            max_write: AtomicI64::new(0),
            max_queue: AtomicI64::new(0),
            first_gap: AtomicI64::new(-1),
        }
    }

    pub(super) fn ms(&self) -> i64 {
        self.started.elapsed().as_millis() as i64
    }

    pub(super) fn written(&self, before: i64, done: i64, bytes: usize) {
        self.max_write
            .fetch_max(done.saturating_sub(before), Relaxed);
        let _ = self.first_tx.compare_exchange(-1, done, Relaxed, Relaxed);
        self.last_tx.store(done, Relaxed);
        self.tx_bytes.fetch_add(bytes as u64, Relaxed);
    }

    pub(super) fn tx_drained(&self, at: i64) {
        self.fin.store(at, Relaxed);
    }

    pub(super) fn client_fin_seen(&self) -> bool {
        self.delivery.client_fin_ms() >= 0
    }

    pub(super) fn queued(&self, received: i64, done: i64) {
        self.max_queue
            .fetch_max(done.saturating_sub(received), Relaxed);
    }

    // Only one snapshot of a late read per starting stream. No periodic wakeups.
    pub(super) fn received(&self, now: i64) -> Option<i64> {
        let previous = self.last_rx.swap(now, Relaxed);
        let gap = now.saturating_sub(previous.max(0));
        (gap >= 1_000
            && now <= 30_000
            && self
                .first_gap
                .compare_exchange(-1, gap, Relaxed, Relaxed)
                .is_ok())
        .then_some(previous)
    }

    pub(super) fn summary(&self) -> String {
        format!(
            "tx_bytes={} first_tx_ms={} last_tx_ms={} last_rx_ms={} tx_drained_ms={} max_write_ms={} max_queue_ms={} client_fin_ms={} {}",
            self.tx_bytes.load(Relaxed),
            self.first_tx.load(Relaxed),
            self.last_tx.load(Relaxed),
            self.last_rx.load(Relaxed),
            self.fin.load(Relaxed),
            self.max_write.load(Relaxed),
            self.max_queue.load(Relaxed),
            self.delivery.client_fin_ms(),
            self.delivery.summary()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn client_fin_is_visible_before_the_writer_drains() {
        let start = Instant::now();
        let delivery = client_delivery::Handle::default();
        let trace = RelayTiming::new(delivery.clone(), start, None);
        assert!(!trace.client_fin_seen());
        delivery.note_fin(start);
        assert!(trace.client_fin_seen());
        assert!(trace.summary().contains("tx_drained_ms=-1"));
        trace.tx_drained(8);
        assert!(trace.client_fin_seen());
    }

    #[test]
    fn quiet_period_is_measured_from_last_read_not_first_threshold() {
        let start = Instant::now();
        let delivery = client_delivery::Handle::default();
        let trace = RelayTiming::new(
            delivery.clone(),
            start,
            Some(start + Duration::from_millis(65)),
        );
        trace.written(90, 93, 412);
        assert_eq!(trace.received(429), None);
        trace.queued(429, 431);
        assert_eq!(trace.received(612), None);
        trace.queued(612, 613);
        delivery.observe(119353, 0, start + Duration::from_millis(647));
        assert_eq!(trace.received(8478), Some(612));
        let snapshot = trace.summary();
        assert!(snapshot.contains("max_write_ms=3 max_queue_ms=2"));
        assert!(snapshot.contains("last_tx_ms=93 last_rx_ms=8478 tx_drained_ms=-1"));
        assert!(snapshot.contains("tun_tx=119353 acked=119353 last_ack_ms=647"));
        assert_eq!(trace.received(12000), None);
    }

    #[test]
    fn a_late_client_write_is_distinct_from_a_long_wait_for_the_first_byte() {
        let start = Instant::now();
        let trace = RelayTiming::new(Default::default(), start, None);
        assert!(
            trace
                .summary()
                .contains("first_tx_ms=-1 last_tx_ms=-1 last_rx_ms=-1")
        );
        trace.written(9190, 9220, 72);
        trace.written(9230, 9231, 21);
        trace.tx_drained(9232);
        assert_eq!(trace.received(9290), Some(-1));
        let s = trace.summary();
        assert!(s.contains(
            "tx_bytes=93 first_tx_ms=9220 last_tx_ms=9231 last_rx_ms=9290 tx_drained_ms=9232"
        ));
        assert!(s.contains("max_write_ms=30"));
        let idle = RelayTiming::new(Default::default(), start, Some(start));
        assert_eq!(idle.received(31000), None);
    }
}
