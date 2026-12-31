//! Session-local observation of completed work. This never selects a new
//! strategy, interprets a network symptom as censorship or starts a probe.
use vela_dpi::{DpiCounterSample as Sample, DpiStrategyGenome};

const WINDOW_MS: u64 = 60_000;
const HOLD_MS: u64 = 30_000;

#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub enum Decision {
    #[default]
    None,
    Selected,
    AdjustedHandshake,
    AdjustedData,
    Restored,
    Confirmed,
    Kept,
    Recovered,
}

impl Decision {
    pub(super) fn codes(self) -> (&'static str, &'static str) {
        match self {
            Self::None => ("", ""),
            Self::Selected => ("selected", "probe_ok"),
            Self::AdjustedHandshake => ("adjusted", "handshake_errors"),
            Self::AdjustedData => ("adjusted", "data_stalls"),
            Self::Restored => ("restored", "quality_drop"),
            Self::Confirmed => ("confirmed", "stable_data"),
            Self::Kept => ("kept", "check_incomplete"),
            Self::Recovered => ("recovered", "traffic_recovered"),
        }
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub enum Health {
    #[default]
    Unknown,
    Insufficient,
    DataOk,
    ConnectTimeout,
    HandshakeErrors,
    DataStalls,
    Mixed,
}
impl Health {
    pub(super) fn code(self) -> &'static str {
        match self {
            Self::Unknown => "",
            Self::Insufficient => "insufficient",
            Self::DataOk => "data_ok",
            Self::ConnectTimeout => "connect_timeout",
            Self::HandshakeErrors => "handshake_errors",
            Self::DataStalls => "data_stalls",
            Self::Mixed => "mixed",
        }
    }
}

pub(super) fn regressed(s: Sample, p: Sample) -> bool {
    // A handover can leave all cumulative counters increasing. Do not
    // combine failures across links or roll a new link back to an old trial.
    s.dpi_link_generation != p.dpi_link_generation
        || s.total_connections < p.total_connections
        || s.handshake_ok < p.handshake_ok
        || s.syn_timeout_count < p.syn_timeout_count
        || s.zero_eof_count < p.zero_eof_count
        || s.tcp_reset_count < p.tcp_reset_count
        || s.tls_blackhole_count < p.tls_blackhole_count
        || s.throttled_16kb_flows < p.throttled_16kb_flows
        || s.rx_bytes < p.rx_bytes
}

#[derive(Clone, Copy, Default)]
struct Interval {
    health: Health,
    good: bool,
    bad: bool,
}

impl Interval {
    fn between(s: Sample, p: Sample) -> Self {
        let failures = (s.tls_blackhole_count - p.tls_blackhole_count)
            .saturating_add(s.zero_eof_count - p.zero_eof_count)
            .saturating_add(s.tcp_reset_count - p.tcp_reset_count);
        let stalls = s.throttled_16kb_flows - p.throttled_16kb_flows;
        let timeout = s.syn_timeout_count > p.syn_timeout_count;
        let ok = s.handshake_ok - p.handshake_ok;
        let rx = s.rx_bytes - p.rx_bytes;
        let has_data = rx >= 65_536;
        let health = if (failures != 0 || stalls != 0 || timeout)
            && (has_data
                || ok > 0
                || (timeout && (failures != 0 || stalls != 0))
                || (stalls != 0 && failures != 0))
        {
            Health::Mixed
        } else if timeout {
            Health::ConnectTimeout
        } else if stalls != 0 {
            Health::DataStalls
        } else if failures != 0 {
            Health::HandshakeErrors
        } else if has_data {
            Health::DataOk
        } else {
            Health::Insufficient
        };
        // A quiet network, a SYN timeout, a lone failed connection, or a
        // continuing transfer on an older connection cannot warrant rollback.
        Self {
            health,
            good: health == Health::DataOk,
            bad: !timeout
                && !has_data
                && ok == 0
                && s.total_connections - p.total_connections >= 2
                && (failures >= 2 || stalls >= 2),
        }
    }
}

struct Trial {
    previous: Vec<DpiStrategyGenome>,
    started: u64,
    failures: u8,
}

#[derive(Default)]
pub(super) struct QualityWatch {
    last: Option<(Sample, u64)>,
    clean: u8,
    fresh_handshake: bool,
    fresh_transfer: bool,
    verified_at: Option<u64>,
    trial: Option<Trial>,
    hold_until: u64,
}

pub(super) enum Response {
    Evaluate,
    Observe,
    Confirm,
    Restore(Vec<DpiStrategyGenome>),
    Reset,
}

impl QualityWatch {
    pub(super) fn current_is_verified(&self, now: u64) -> bool {
        self.verified_at
            .is_some_and(|at| now.saturating_sub(at) <= WINDOW_MS)
    }

    pub(super) fn adjusted(&mut self, previous: Option<Vec<DpiStrategyGenome>>, now: u64) {
        self.trial = previous.map(|previous| Trial {
            previous,
            started: now,
            failures: 0,
        });
        self.clean = 0;
        self.fresh_handshake = false;
        self.fresh_transfer = false;
        self.verified_at = None;
    }

    pub(super) fn observe(&mut self, sample: Sample, now: u64) -> (Health, Response) {
        let Some((prev, at)) = self.last.replace((sample, now)) else {
            return (Health::Insufficient, Response::Evaluate);
        };
        if regressed(sample, prev) || now.saturating_sub(at) > WINDOW_MS {
            *self = Self {
                last: Some((sample, now)),
                hold_until: self.hold_until,
                ..Self::default()
            };
            return (Health::Insufficient, Response::Reset);
        }
        // A routing epoch change invalidates positive evidence, including
        // when the next cascade starts while a guarded trial is active.
        let changed = sample.verified_flows.map(|v| v.0) != prev.verified_flows.map(|v| v.0);
        if changed {
            self.clean = 0;
            self.fresh_handshake = false;
            self.fresh_transfer = false;
            self.verified_at = None;
        }
        let interval = Interval::between(sample, prev);
        let health = interval.health;
        if interval.good {
            self.clean = self.clean.saturating_add(1);
            // An old, still streaming connection cannot validate a new configuration.
            self.fresh_handshake |= sample.total_connections > prev.total_connections
                && sample.handshake_ok > prev.handshake_ok;
            // A handshake on one stream and small reads on unrelated
            // streams must not validate the current pure DPI configuration.
            if let Some((epoch, count)) = sample.verified_flows {
                let old = prev.verified_flows.filter(|v| v.0 == epoch);
                self.fresh_transfer |= count > old.map_or(0, |v| v.1);
            }
        } else {
            self.clean = 0;
            self.fresh_handshake = false;
            self.fresh_transfer = false;
        }
        let verified = self.clean >= 2
            && self.fresh_handshake
            && (sample.verified_flows.is_none() || self.fresh_transfer);
        if verified {
            self.verified_at = Some(now);
        }
        if let Some(trial) = &mut self.trial {
            if now.saturating_sub(trial.started) > WINDOW_MS {
                self.trial = None;
            } else if verified {
                self.trial = None;
                return (health, Response::Confirm);
            } else {
                trial.failures = if interval.bad { trial.failures + 1 } else { 0 };
                if trial.failures >= 2 {
                    let previous = self.trial.take().unwrap().previous;
                    self.hold_until = now.saturating_add(HOLD_MS);
                    return (health, Response::Restore(previous));
                }
                return (health, Response::Observe);
            }
        }
        if now < self.hold_until {
            (health, Response::Observe)
        } else {
            (health, Response::Evaluate)
        }
    }
}
