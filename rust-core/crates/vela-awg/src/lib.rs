//! Pure-Rust Cloudflare WARP WireGuard/AmneziaWG engine: Noise IKpsk2, 3-byte `Reserved`,
//! clean-room `/v0a5641/reg` enrollment, and 3-phase low-TTL STUN decoy burst anti-ML TSPU cascade.

pub mod crypto;
mod endpoint_history;
pub mod enroll;
pub mod stun_burst;
pub mod tunnel;

use std::sync::RwLock;

pub use crypto::{
    NoiseSession, NoiseWireConfig, decode_b64_key32, encode_b64, generate_x25519_keypair,
    parse_client_id_reserved,
};
pub use endpoint_history::{clear_endpoint_history, set_personal_warp_hint};
pub use enroll::{
    AwgEnrolledIdentity, VERIFIED_CF_REG_BOOTSTRAP_V4, enroll_warp_account,
    enroll_warp_account_blocking, parse_reg_response,
};
pub use stun_burst::{
    AwgI1Preset, build_awg_junk_packets, build_custom_cps_packet, build_custom_cps_packets,
    build_i1_decoy_packets, fire_standalone_stun_preburst, open_protected_udp,
    send_low_ttl_stun_decoy_burst, send_prehandshake_junk,
};
pub use tunnel::{
    AwgControlEvent, AwgStandaloneSession, AwgTunnelConfig, AwgTunnelHandle, AwgTunnelTelemetry,
    CachedWarpPhase, VERIFIED_RU_WARP_ENDPOINTS, WarpDegradationCache, probe_awg_handshake,
    probe_awg_handshake_blocking, spawn_awg_tunnel_on_current_runtime,
};

/// Callback invoked BEFORE `connect()`/`sendto()` on every outbound WARP/enroll socket (`VpnService.protect`).
pub type AwgSocketProtector = fn(i32) -> bool;
/// Registered host diagnostic log callback `(level, msg)`.
pub type AwgLogFn = fn(i32, &str);

static SOCKET_PROTECTOR: RwLock<Option<AwgSocketProtector>> = RwLock::new(None);
static LOG_SINK: RwLock<Option<AwgLogFn>> = RwLock::new(None);

pub fn set_socket_protector(protector: Option<AwgSocketProtector>) {
    if let Ok(mut guard) = SOCKET_PROTECTOR.write() {
        *guard = protector;
    }
}

pub fn set_log_sink(sink: Option<AwgLogFn>) {
    if let Ok(mut guard) = LOG_SINK.write() {
        *guard = sink;
    }
}

pub fn emit_log(level: i32, msg: &str) {
    if let Ok(guard) = LOG_SINK.read()
        && let Some(cb) = *guard
    {
        cb(level, msg);
    }
}

pub fn protect_raw_fd(fd: i32) -> bool {
    let cb = SOCKET_PROTECTOR.read().ok().and_then(|g| *g);
    match cb {
        Some(f) => f(fd),
        None => true, // Standalone host test without Android VpnService
    }
}

/// Phase 0 -> Phase 1 transition threshold (ms) when standard QUIC/WG Initial gets no reply.
pub const PHASE0_STANDARD_TIMEOUT_MS: u64 = 800;
/// Phase 1 -> Phase 2 HTTP/2 TCP fallback threshold (ms) when UDP is hard-blocked.
pub const PHASE1_DECOY_BURST_TIMEOUT_MS: u64 = 2_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WarpCascadePhase {
    /// 0..800 ms: Standard zero-overhead MASQUE HTTP/3 or WireGuard handshake.
    Phase0Standard,
    /// 800..2000 ms: Fresh protected UDP socket (new SrcPort) + 6..9 low-entropy STUN packets at TTL 3..4.
    Phase1FreshSocketStunBurst { decoy_count: u8, decoy_ttl: u8 },
    /// > 2000 ms: HTTP/2 CONNECT-IP over TCP with TLS ClientHello fragmentation.
    Phase2Http2TcpFallback,
}

/// Resolves the initial or escalated WARP connection phase for a network.
pub fn select_warp_phase(elapsed_ms: u64, network_cached_phase1: bool, seed: u64) -> WarpCascadePhase {
    if elapsed_ms >= PHASE1_DECOY_BURST_TIMEOUT_MS {
        return WarpCascadePhase::Phase2Http2TcpFallback;
    }
    if network_cached_phase1 || elapsed_ms >= PHASE0_STANDARD_TIMEOUT_MS {
        let decoy_count = 6 + ((seed % 4) as u8); // 6..=9 packets
        let decoy_ttl = 3 + (((seed >> 4) & 1) as u8); // TTL 3 or 4
        return WarpCascadePhase::Phase1FreshSocketStunBurst {
            decoy_count,
            decoy_ttl,
        };
    }
    WarpCascadePhase::Phase0Standard
}

/// Builds the Phase 1 low-entropy STUN decoy UDP burst (`6..=9` ragged-length packets) to send at `TTL = 3..4`
/// right before the real QUIC/WireGuard Initial handshake.
pub fn build_phase1_stun_decoy_burst(decoy_count: u8, seed: u64) -> Vec<Vec<u8>> {
    let count = decoy_count.clamp(6, 9) as usize;
    let mut batch = Vec::with_capacity(count);
    for idx in 0..count {
        let step_seed = seed.wrapping_add((idx as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let ragged_len = 64 + (((step_seed >> 8) as usize) % 460); // 64..523 -> aligned inside builder
        batch.push(vela_proto::build_low_entropy_stun_decoy(step_seed, ragged_len));
    }
    batch
}

/// AmneziaWG (AWG) packet-level obfuscation parameters defeating stateful WireGuard length/header DPI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AwgObfuscationConfig {
    pub jc: u8,
    pub jmin: u16,
    pub jmax: u16,
    pub s1: u16,
    pub s2: u16,
    pub h1: u32,
    pub h2: u32,
    pub h3: u32,
    pub h4: u32,
    pub warp_reserved: [u8; 3],
}

impl AwgObfuscationConfig {
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.jc > 16 {
            return Err("AWG Jc must be <= 16 to avoid cellular battery/UDP storm");
        }
        if self.jmin > self.jmax || self.jmax > 1280 {
            return Err("AWG Jmin..=Jmax out of bounds");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn warp_cascade_transitions_across_phases_and_honors_network_cache() {
        assert_eq!(select_warp_phase(0, false, 7), WarpCascadePhase::Phase0Standard);
        assert!(matches!(
            select_warp_phase(0, true, 7),
            WarpCascadePhase::Phase1FreshSocketStunBurst {
                decoy_count: 6..=9,
                decoy_ttl: 3..=4
            }
        ));
        assert!(matches!(
            select_warp_phase(850, false, 11),
            WarpCascadePhase::Phase1FreshSocketStunBurst {
                decoy_count: 6..=9,
                decoy_ttl: 3..=4
            }
        ));
        assert_eq!(select_warp_phase(2_100, true, 11), WarpCascadePhase::Phase2Http2TcpFallback);
    }
}
