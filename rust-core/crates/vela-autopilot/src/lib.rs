//! Deterministic Autopilot policies, QoS thresholds, and CGNAT pool tuning.

/// Hard ceiling (ms) for a complete Autopilot rescue cycle on degraded cellular networks.
pub const TOTAL_RESCUE_HARD_CAP_MS: u64 = 52_000;
/// Mobile carrier CGNAT idle socket max age (seconds).
pub const ZOMBIE_POOL_MOBILE_MAX_AGE_SECS: i32 = 25;
/// Fixed Wi-Fi/Ethernet standby socket max age (seconds).
pub const ZOMBIE_POOL_WIFI_MAX_AGE_SECS: i32 = 75;

/// Resolves `libmirrlyengine.so` `SetBatteryQoSLevel` (`0..=2`) without ever clamping an interactive
/// `screen_on == true` session into `SEVERE (2)` (which would shrink socket buffers to 128 KiB and
/// disable `WarmupWsPool()`).
pub const fn resolve_host_battery_qos_level(screen_on: bool, power_save_mode: bool) -> i32 {
    if !screen_on {
        2
    } else if power_save_mode {
        1
    } else {
        0
    }
}

/// Resolves standby socket max age for `SetZombiePoolMaxAgeSecs`.
pub const fn resolve_zombie_pool_max_age_secs(is_mobile: bool) -> i32 {
    if is_mobile {
        ZOMBIE_POOL_MOBILE_MAX_AGE_SECS
    } else {
        ZOMBIE_POOL_WIFI_MAX_AGE_SECS
    }
}

/// Normalizes Android `BATTERY_PROPERTY_CURRENT_NOW` microamps into positive discharge milliamps (`0..=20000`)
/// required by `SetDevicePowerTelemetry`.
pub fn normalize_discharge_current_ma(raw_micro_amps: i32, is_charging: bool) -> i32 {
    if is_charging || raw_micro_amps == i32::MIN {
        return 0;
    }
    let abs_ua = (raw_micro_amps as i64).abs();
    ((abs_ua / 1_000) as i32).clamp(0, 20_000)
}

/// Summarizes a unified 3-engine runtime plan (`DPI + DNS + WARP`) for an ISP/network profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnifiedProfilePlan {
    pub profile_key: String,
    pub primary_dpi: vela_dpi::DpiStrategyGenome,
    pub youtube_dns_route: vela_dns::DnsRouteAction,
    pub initial_warp_phase: vela_awg::WarpCascadePhase,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qos_and_cgnat_contracts_hold() {
        assert_eq!(resolve_host_battery_qos_level(false, false), 2);
        assert_eq!(resolve_host_battery_qos_level(false, true), 2);
        assert_eq!(resolve_host_battery_qos_level(true, true), 1);
        assert_eq!(resolve_host_battery_qos_level(true, false), 0);

        assert_eq!(resolve_zombie_pool_max_age_secs(true), 25);
        assert_eq!(resolve_zombie_pool_max_age_secs(false), 75);

        assert_eq!(normalize_discharge_current_ma(-420_000, false), 420);
        assert_eq!(normalize_discharge_current_ma(-420_000, true), 0);
        assert_eq!(normalize_discharge_current_ma(i32::MIN, false), 0);
    }
}

pub mod coordinator;
pub mod genome_learner;
mod runtime_quality;
mod quality_scope;
pub mod connection_quality;
pub mod probe;
pub mod synthesizer;
pub mod triplet_store;

pub use coordinator::{
    ApplyCascadeCallback, AutopilotController, AutopilotSnapshot, DiagnosisCallback,
    YoutubeProxyCallback,
};
pub use genome_learner::{LEARNER_COOLDOWN_MS, LearnerDecision, StrategyGenomeLearner};
pub use probe::{
    CANARY_MIN_BODY_BYTES, CustomStrategyProbeReport, NetworkDiagnosis, ProbeConfig, ProbeTarget,
    ScreeningResult, probe_custom_dsl_strategy,
};
pub use synthesizer::{SynthesizedStrategyPlan, TspuBlockKind, TspuNetworkProfile};
pub use triplet_store::{StrategyTripletRecord, TripletStore, compute_strategy_score};
