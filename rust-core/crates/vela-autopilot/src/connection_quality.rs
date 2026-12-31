//! Aggregate confirmed transfers, never idle ticks or user cancellations.
//! One byte per check. Zero denotes a confirmed failure. Missing evidence
//! doesn't occupy a slot, so an unavailable sample has no cost.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct ConnectionQuality {
    samples: u64,
    count: u8,
}

impl ConnectionQuality {
    pub fn success(&mut self, score_bps: u64, handshake_ms: u32) {
        if score_bps == 0 {
            return;
        }
        // The probe's existing score includes a small handshake penalty.
        // Saturate the transfer component so one fast outlier cannot win forever.
        let rate = score_bps.min(100_000_000);
        let speed = 100 * rate / (rate + 2_000_000);
        let score = if handshake_ms == 0 {
            speed
        } else {
            let latency = 30_000 / (300 + u64::from(handshake_ms));
            (3 * speed + latency) / 4
        };
        self.push(score.max(1));
    }

    pub fn failure(&mut self) {
        self.push(0);
    }

    fn push(&mut self, score: u64) {
        self.samples = (self.samples << 8) | score;
        self.count = (self.count + 1).min(8);
    }

    pub fn count(self) -> u8 {
        self.count
    }

    fn values(self) -> impl Iterator<Item = u8> {
        (0..self.count).map(move |i| (self.samples >> (8 * i)) as u8)
    }

    pub fn last_success(self) -> bool {
        self.count != 0 && self.samples as u8 > 0
    }

    pub fn failures(self) -> u8 {
        self.values().filter(|v| *v == 0).count() as u8
    }

    pub fn rating(self) -> Option<u8> {
        if self.count == 0 {
            return None;
        }
        let n = u16::from(self.count);
        let sum: u16 = self
            .values()
            .zip((1..=n).rev())
            .map(|(x, weight)| u16::from(x) * weight)
            .sum();
        Some((sum * 2 / (n * (n + 1))) as u8)
    }

    pub fn encode(self) -> String {
        format!("Q1\t{}\t{:x}", self.count, self.samples)
    }

    pub fn decode(line: &str) -> Option<Self> {
        let (count, bits) = line.strip_prefix("Q1\t")?.split_once('\t')?;
        let q = Self {
            samples: u64::from_str_radix(bits, 16).ok()?,
            count: count.parse().ok()?,
        };
        (matches!(q.count, 1..=8)
            && (q.count == 8 || q.samples >> (q.count * 8) == 0)
            && q.values().all(|x| x <= 100))
        .then_some(q)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn slow_handshake_and_confirmed_failure_lower_rating_but_missing_data_does_not() {
        let mut fast = ConnectionQuality::default();
        fast.success(0, 1000);
        assert_eq!(fast.rating(), None);
        fast.success(4_000_000, 30);
        let mut slow = ConnectionQuality::default();
        slow.success(4_000_000, 1800);
        assert!(fast.rating() > slow.rating());
        let before = fast;
        fast.success(0, 1);
        assert_eq!(fast, before);
        fast.failure();
        assert!(fast.rating() < slow.rating());
        assert_eq!(fast.failures(), 1);
    }

    #[test]
    fn bounded_recency_and_corrupt_history() {
        let mut q = ConnectionQuality::default();
        q.failure();
        q.success(u64::MAX, u32::MAX);
        for _ in 0..8 {
            q.success(2_000_000, 0);
        }
        assert_eq!((q.count(), q.failures(), q.rating()), (8, 0, Some(50)));
        assert_eq!(ConnectionQuality::decode(&q.encode()), Some(q));
        for s in ["Q1\t9\t1", "Q1\t1\tff", "Q1\t1\t100", "Q1\t1\t", "Q1\t0\t0"] {
            assert!(ConnectionQuality::decode(s).is_none());
        }
    }
}
