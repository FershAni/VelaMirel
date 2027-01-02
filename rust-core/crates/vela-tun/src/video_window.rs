//! Observational only. Count encrypted bytes admitted to the client queue,
//! never ACKs, decoded frames, goodput, or failure of a pending request.
use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Instant;

use parking_lot::Mutex;
use vela_dpi::engine::VideoTcpSample;

const SECONDS: usize = 30;
const FLOWS: usize = 32;
const MARKER: usize = 16 * 1024;

#[derive(Default)]
struct Series {
    // At most 30 one-second bins, including the current partial second.
    bytes: [u64; SECONDS],
    last: Option<Instant>,
}

pub(super) struct Flow {
    epoch: u64,
    started: Instant,
    series: Mutex<Series>,
}

impl Flow {
    fn second(&self, now: Instant) -> u64 {
        now.saturating_duration_since(self.started).as_secs()
    }

    pub(super) fn queued(&self, previous: usize, chunk: usize, now: Instant) {
        // The relay's lifetime usize counter saturates at 4 GiB on 32-bit Android.
        // Use it only to locate the marker, never to measure a subsequent read.
        let added = chunk.saturating_sub(MARKER.saturating_sub(previous));
        if added == 0 {
            return;
        }
        let mut series = self.series.lock();
        if let Some(last) = series.last {
            let advance = self
                .second(now)
                .saturating_sub(self.second(last))
                .min(SECONDS as u64) as usize;
            if advance > 0 {
                series.bytes.rotate_left(advance);
                series.bytes[SECONDS - advance..].fill(0);
            }
        }
        let current = &mut series.bytes[SECONDS - 1];
        *current = current.saturating_add(added as u64);
        series.last = Some(now);
    }

    fn sample(&self, now: Instant) -> Option<VideoTcpSample> {
        let (last, bins) = {
            let series = self.series.lock();
            (series.last?, series.bytes)
        };
        let skip = self.second(now).saturating_sub(self.second(last));
        if skip >= SECONDS as u64 {
            return None;
        }
        let mut sample = VideoTcpSample {
            started: self.started,
            last,
            bytes: 0,
            active_seconds: 0,
            gap_seconds: 0,
        };
        let mut empty = 0;
        for &bytes in &bins[skip as usize..] {
            if bytes > 0 {
                sample.bytes = sample.bytes.saturating_add(bytes);
                sample.active_seconds += 1;
                sample.gap_seconds = sample.gap_seconds.max(empty);
                empty = 0;
            } else if sample.active_seconds > 0 {
                empty += 1;
            }
        }
        Some(sample)
    }
}

// One writer per flow. No registry lock, formatting or allocation per chunk.
// Retain closed flows briefly so a transfer between two ticks remains observable.
#[derive(Default)]
pub(super) struct Windows(Mutex<VecDeque<Arc<Flow>>>);

impl Windows {
    pub(super) fn clear(&self) {
        self.0.lock().clear();
    }

    pub(super) fn track(&self, epoch: u64, started: Instant) -> Arc<Flow> {
        let flow = Arc::new(Flow {
            epoch,
            started,
            series: Mutex::default(),
        });
        let mut recent = self.0.lock();
        if recent.len() == FLOWS {
            // Prefer a previous generation, then a completed connection, before
            // evicting an active relay. Keep a hard bound even under churn.
            let index = recent
                .iter()
                .position(|f| f.epoch < epoch)
                .or_else(|| recent.iter().position(|f| Arc::strong_count(f) == 1))
                .unwrap_or(0);
            recent.remove(index);
        }
        recent.push_back(Arc::clone(&flow));
        flow
    }

    pub(super) fn latest(
        &self,
        epoch: u64,
        now: Instant,
        active_since: Option<Instant>,
    ) -> Option<VideoTcpSample> {
        let mut latest = None;
        self.0.lock().retain(|flow| {
            if flow.epoch != epoch {
                // A concurrent handover can already have registered a newer epoch.
                return flow.epoch > epoch;
            }
            // Check before sampling. The last writer may publish and close during this tick.
            let has_writer = Arc::strong_count(flow) > 1;
            if let Some(sample) = flow.sample(now) {
                // Older connections may still receive data after a strategy switch.
                // Filter before ranking, without changing retention for other readers.
                if active_since.is_none_or(|since| sample.started > since)
                    && latest.is_none_or(|old: VideoTcpSample| sample.last > old.last)
                {
                    latest = Some(sample);
                }
                true
            } else {
                has_writer
            }
        });
        latest
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn only_bytes_queued_beyond_the_marker_count_and_empty_time_is_not_a_stall() {
        let start = Instant::now();
        let at = |s| start + Duration::from_secs(s);
        let windows = Windows::default();
        let stream = windows.track(1, start);
        stream.queued(0, 16_384, at(0));
        assert_eq!(windows.latest(1, at(0), None), None);
        stream.queued(16_384, 1000, at(1));
        stream.queued(17_384, 1000, at(1));
        stream.queued(18_384, 2000, at(5));
        let sample = windows.latest(1, at(11), None).unwrap();
        assert_eq!(sample.bytes, 4_000);
        assert_eq!(sample.active_seconds, 2);
        assert_eq!(sample.gap_seconds, 3);
        assert_eq!(sample.last, at(5));
        let partial = windows.latest(1, at(31), None).unwrap();
        assert_eq!(
            (partial.bytes, partial.active_seconds, partial.gap_seconds),
            (2_000, 1, 0)
        );
        assert_eq!(windows.latest(1, at(35), None), None);
        stream.queued(20_384, 1, at(65));
        assert_eq!(windows.latest(1, at(65), None).unwrap().bytes, 1);
    }

    #[test]
    fn observation_survives_saturated_connection_counter() {
        let windows = Windows::default();
        let start = Instant::now();
        let stream = windows.track(1, start);
        stream.queued(usize::MAX - 1, 8192, start);
        stream.queued(usize::MAX, 4096, start + Duration::from_secs(1));
        let sample = windows
            .latest(1, start + Duration::from_secs(2), None)
            .unwrap();
        assert_eq!((sample.bytes, sample.active_seconds), (12288, 2));
    }

    #[test]
    fn bounded_windows_roll_over_without_borrowing_old_bytes() {
        let windows = Windows::default();
        let start = Instant::now();
        let stream = windows.track(1, start);
        let mut total = MARKER;
        for i in 0..75 {
            let now = start + Duration::from_secs(i);
            stream.queued(total, 10, now);
            total += 10;
            let s = windows.latest(1, now, None).unwrap();
            assert_eq!(s.bytes, (i + 1).min(30) * 10);
            assert_eq!(s.active_seconds as u64, (i + 1).min(30));
            assert_eq!(s.gap_seconds, 0);
        }
        for _ in 0..FLOWS * 2 {
            let closed = windows.track(1, start);
            closed.queued(0, MARKER + 1, start);
        }
        let now = start + Duration::from_secs(76);
        stream.queued(total, 99, now);
        assert_eq!(windows.latest(1, now, None).unwrap().last, now);
        for _ in 0..FLOWS {
            windows.track(2, start);
        }
        assert_eq!(windows.0.lock().len(), FLOWS);
        windows.clear();
        assert!(windows.0.lock().is_empty());
    }

    #[test]
    fn last_connection_is_not_a_sum_and_delayed_old_writes_stay_in_their_epoch() {
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let windows = Windows::default();
        let a = windows.track(7, start);
        let b = windows.track(7, at(10));
        a.queued(8192, 8193, at(200));
        b.queued(0, 150_000, at(300));
        assert_eq!(
            windows.latest(7, at(400), None).unwrap().bytes,
            150_000 - 16_384
        );
        a.queued(16_385, 5, at(500));
        assert_eq!(windows.latest(7, at(600), None).unwrap().bytes, 6);
        assert_eq!(windows.latest(8, at(600), None), None);
        let fresh = windows.track(8, at(650));
        fresh.queued(1, 16_399, at(700));
        b.queued(150_000, 999_999, at(800));
        assert_eq!(windows.latest(8, at(900), None).unwrap().bytes, 16);
        assert_eq!(windows.latest(9, at(901), None), None);
    }
}
