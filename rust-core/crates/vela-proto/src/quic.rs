//! QUIC v1/v2 Initial & 1-RTT Short Header classification and QUIC v2 decoy synthesis.

/// RFC 9000 QUIC v1 version tag.
pub const QUIC_V1_VERSION: u32 = 0x0000_0001;
/// RFC 9369 QUIC v2 version tag.
pub const QUIC_V2_VERSION: u32 = 0x6b33_43cf;

/// Matches QUIC Long Header Initial datagrams (`>= 64` bytes, Fixed Bit + Long Header `0xC0`).
pub fn is_quic_initial_packet(buf: &[u8]) -> bool {
    if buf.len() < 64 || (buf[0] & 0xC0) != 0xC0 {
        return false;
    }
    let ver = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]);
    ver == QUIC_V1_VERSION || ver == QUIC_V2_VERSION || (ver & 0x0F0F_0F0F) == 0x0A0A_0A0A
}

/// Matches resumed QUIC 1-RTT Short Header packets (`0x40..=0x7F`) on UDP `:443`
/// so QUIC drop rules don't leak resumed 1-RTT UDP streams into ISP blackholes.
pub fn is_quic_short_header_1rtt(buf: &[u8]) -> bool {
    buf.len() >= 24 && (buf[0] & 0xC0) == 0x40
}

/// Synthesizes a QUIC v2 (`0x6b3343cf`) decoy header packet from an outbound QUIC Initial packet
/// to confuse stateless UDP:443 TSPU classifiers without completely disabling HTTP/3 when reachable.
pub fn build_quic_v2_decoy(initial_pkt: &[u8], seed: u64) -> Option<Vec<u8>> {
    if !is_quic_initial_packet(initial_pkt) {
        return None;
    }
    let dcid_len = initial_pkt[5] as usize;
    if 6 + dcid_len > initial_pkt.len() {
        return None;
    }
    let out_len = initial_pkt.len().min(192);
    let mut decoy = initial_pkt[..out_len].to_vec();
    // QUIC v2 encodes Initial packet type as 0b01 in long-header type bits (bits 4..5)
    decoy[0] = (decoy[0] & 0xCF) | 0x10;
    decoy[1..5].copy_from_slice(&QUIC_V2_VERSION.to_be_bytes());
    for i in 0..dcid_len.min(out_len.saturating_sub(6)) {
        decoy[6 + i] ^= ((seed.wrapping_shr(((i % 8) * 8) as u32)) as u8) | 0x01;
    }
    Some(decoy)
}
