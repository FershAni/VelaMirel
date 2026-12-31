//! WireGuard (`Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s`), Cloudflare WARP 3-byte `Reserved`,
//! AmneziaWG header/padding/junk obfuscation, and constant-time anti-replay tracking.

use std::time::{Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as B64_STD, STANDARD_NO_PAD as B64_NO_PAD};
use parking_lot::Mutex;
use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use ring::rand::{SecureRandom, SystemRandom};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroize;

const NOISE_CONSTRUCTION: &[u8] = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
const WG_IDENTIFIER: &[u8] = b"WireGuard v1 zx2c4 Jason@zx2c4.com";
const LABEL_MAC1: &[u8] = b"mac1----";
const LABEL_COOKIE: &[u8] = b"cookie--";

static LAST_TAI64N: Mutex<[u8; 12]> = Mutex::new([0u8; 12]);

// --- RFC 7693 BLAKE2s (32-bit little-endian words) ---

const BLAKE2S_IV: [u32; 8] = [
    0x6A09_E667,
    0xBB67_AE85,
    0x3C6E_F372,
    0xA54F_F53A,
    0x510E_527F,
    0x9B05_688C,
    0x1F83_D9AB,
    0x5BE0_CD19,
];

const BLAKE2S_SIGMA: [[usize; 16]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

struct Blake2sState {
    h: [u32; 8],
    t: u64,
    buf: [u8; 64],
    buf_len: usize,
}

impl Blake2sState {
    fn new(out_len: usize, key: &[u8]) -> Self {
        assert!((1..=32).contains(&out_len));
        assert!(key.len() <= 32);
        let mut h = BLAKE2S_IV;
        h[0] ^= 0x0101_0000 | ((key.len() as u32) << 8) | (out_len as u32);
        let mut st = Self {
            h,
            t: 0,
            buf: [0u8; 64],
            buf_len: 0,
        };
        if !key.is_empty() {
            st.buf[..key.len()].copy_from_slice(key);
            st.buf_len = 64;
        }
        st
    }

    fn update(&mut self, mut input: &[u8]) {
        while !input.is_empty() {
            if self.buf_len == 64 {
                self.t = self.t.wrapping_add(64);
                let block = self.buf;
                self.compress(&block, false);
                self.buf_len = 0;
            }
            let take = (64 - self.buf_len).min(input.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&input[..take]);
            self.buf_len += take;
            input = &input[take..];
        }
    }

    fn finalize(mut self) -> [u8; 32] {
        self.t = self.t.wrapping_add(self.buf_len as u64);
        if self.buf_len < 64 {
            self.buf[self.buf_len..].fill(0);
        }
        let last_block = self.buf;
        self.compress(&last_block, true);
        let mut out = [0u8; 32];
        for (i, w) in self.h.iter().enumerate() {
            out[i * 4..(i + 1) * 4].copy_from_slice(&w.to_le_bytes());
        }
        self.buf.zeroize();
        out
    }

    fn compress(&mut self, block: &[u8; 64], is_last: bool) {
        let mut m = [0u32; 16];
        for (i, chunk) in block.chunks_exact(4).enumerate() {
            m[i] = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        }
        let mut v = [0u32; 16];
        v[0..8].copy_from_slice(&self.h);
        v[8..16].copy_from_slice(&BLAKE2S_IV);
        v[12] ^= self.t as u32;
        v[13] ^= (self.t >> 32) as u32;
        if is_last {
            v[14] = !v[14];
        }

        for r in 0..10 {
            let s = &BLAKE2S_SIGMA[r];
            Self::g(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
            Self::g(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
            Self::g(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
            Self::g(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
            Self::g(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
            Self::g(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
            Self::g(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
            Self::g(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
        }

        for i in 0..8 {
            self.h[i] ^= v[i] ^ v[i + 8];
        }
    }

    #[inline(always)]
    fn g(v: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, x: u32, y: u32) {
        v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
        v[d] = (v[d] ^ v[a]).rotate_right(16);
        v[c] = v[c].wrapping_add(v[d]);
        v[b] = (v[b] ^ v[c]).rotate_right(12);
        v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
        v[d] = (v[d] ^ v[a]).rotate_right(8);
        v[c] = v[c].wrapping_add(v[d]);
        v[b] = (v[b] ^ v[c]).rotate_right(7);
    }
}

pub fn blake2s_256(chunks: &[&[u8]]) -> [u8; 32] {
    let mut st = Blake2sState::new(32, &[]);
    for chunk in chunks {
        st.update(chunk);
    }
    st.finalize()
}

pub fn blake2s_keyed_128(key: &[u8], data: &[u8]) -> [u8; 16] {
    let mut st = Blake2sState::new(16, key);
    st.update(data);
    let full = st.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&full[..16]);
    out
}

fn hmac_blake2s(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k_pad = [0u8; 64];
    if key.len() > 64 {
        let hashed = blake2s_256(&[key]);
        k_pad[..32].copy_from_slice(&hashed);
    } else {
        k_pad[..key.len()].copy_from_slice(key);
    }

    let mut i_pad = [0x36u8; 64];
    let mut o_pad = [0x5Cu8; 64];
    for i in 0..64 {
        i_pad[i] ^= k_pad[i];
        o_pad[i] ^= k_pad[i];
    }

    let inner = blake2s_256(&[&i_pad, data]);
    let res = blake2s_256(&[&o_pad, &inner]);
    k_pad.zeroize();
    i_pad.zeroize();
    o_pad.zeroize();
    res
}

fn kdf1(key: &[u8; 32], input: &[u8]) -> [u8; 32] {
    let t0 = hmac_blake2s(key, input);
    hmac_blake2s(&t0, &[0x01])
}

fn kdf2(key: &[u8; 32], input: &[u8]) -> ([u8; 32], [u8; 32]) {
    let t0 = hmac_blake2s(key, input);
    let t1 = hmac_blake2s(&t0, &[0x01]);
    let mut t2_in = [0u8; 33];
    t2_in[..32].copy_from_slice(&t1);
    t2_in[32] = 0x02;
    let t2 = hmac_blake2s(&t0, &t2_in);
    (t1, t2)
}

fn kdf3(key: &[u8; 32], input: &[u8]) -> ([u8; 32], [u8; 32], [u8; 32]) {
    let t0 = hmac_blake2s(key, input);
    let t1 = hmac_blake2s(&t0, &[0x01]);
    let mut buf = [0u8; 33];
    buf[..32].copy_from_slice(&t1);
    buf[32] = 0x02;
    let t2 = hmac_blake2s(&t0, &buf);
    buf[..32].copy_from_slice(&t2);
    buf[32] = 0x03;
    let t3 = hmac_blake2s(&t0, &buf);
    (t1, t2, t3)
}

// --- ChaCha20-Poly1305 & XChaCha20-Poly1305 ---

fn aead_seal_nonce12(key: &[u8; 32], nonce12: [u8; 12], plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
    let unbound = UnboundKey::new(&CHACHA20_POLY1305, key).expect("valid 32B ChaCha20 key");
    let less_safe = LessSafeKey::new(unbound);
    let mut out = Vec::with_capacity(plaintext.len() + 16);
    out.extend_from_slice(plaintext);
    let nonce = Nonce::assume_unique_for_key(nonce12);
    less_safe
        .seal_in_place_append_tag(nonce, Aad::from(aad), &mut out)
        .expect("aead seal");
    out
}

fn aead_open_nonce12(
    key: &[u8; 32],
    nonce12: [u8; 12],
    ciphertext_with_tag: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, &'static str> {
    let unbound = UnboundKey::new(&CHACHA20_POLY1305, key).map_err(|_| "invalid key")?;
    let less_safe = LessSafeKey::new(unbound);
    let mut buf = ciphertext_with_tag.to_vec();
    let nonce = Nonce::assume_unique_for_key(nonce12);
    let pt_len = less_safe
        .open_in_place(nonce, Aad::from(aad), &mut buf)
        .map_err(|_| "AEAD authentication failed")?
        .len();
    buf.truncate(pt_len);
    Ok(buf)
}

#[inline]
fn wg_nonce(counter: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[4..12].copy_from_slice(&counter.to_le_bytes());
    n
}

pub fn hchacha20(key: &[u8; 32], nonce16: &[u8; 16]) -> [u8; 32] {
    let mut s = [0u32; 16];
    s[0] = 0x6170_7865;
    s[1] = 0x3320_646e;
    s[2] = 0x7962_2d32;
    s[3] = 0x6b20_6574;
    for i in 0..8 {
        s[4 + i] = u32::from_le_bytes([key[i * 4], key[i * 4 + 1], key[i * 4 + 2], key[i * 4 + 3]]);
    }
    for i in 0..4 {
        s[12 + i] = u32::from_le_bytes([
            nonce16[i * 4],
            nonce16[i * 4 + 1],
            nonce16[i * 4 + 2],
            nonce16[i * 4 + 3],
        ]);
    }

    #[inline(always)]
    fn qr(x: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
        x[a] = x[a].wrapping_add(x[b]);
        x[d] = (x[d] ^ x[a]).rotate_left(16);
        x[c] = x[c].wrapping_add(x[d]);
        x[b] = (x[b] ^ x[c]).rotate_left(12);
        x[a] = x[a].wrapping_add(x[b]);
        x[d] = (x[d] ^ x[a]).rotate_left(8);
        x[c] = x[c].wrapping_add(x[d]);
        x[b] = (x[b] ^ x[c]).rotate_left(7);
    }

    for _ in 0..10 {
        qr(&mut s, 0, 4, 8, 12);
        qr(&mut s, 1, 5, 9, 13);
        qr(&mut s, 2, 6, 10, 14);
        qr(&mut s, 3, 7, 11, 15);
        qr(&mut s, 0, 5, 10, 15);
        qr(&mut s, 1, 6, 11, 12);
        qr(&mut s, 2, 7, 8, 13);
        qr(&mut s, 3, 4, 9, 14);
    }

    let mut out = [0u8; 32];
    for i in 0..4 {
        out[i * 4..(i + 1) * 4].copy_from_slice(&s[i].to_le_bytes());
        out[16 + i * 4..16 + (i + 1) * 4].copy_from_slice(&s[12 + i].to_le_bytes());
    }
    out
}

pub fn xaead_open(
    key: &[u8; 32],
    nonce24: &[u8; 24],
    ciphertext_with_tag: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, &'static str> {
    let mut n16 = [0u8; 16];
    n16.copy_from_slice(&nonce24[..16]);
    let mut subkey = hchacha20(key, &n16);
    let mut subnonce = [0u8; 12];
    subnonce[4..12].copy_from_slice(&nonce24[16..24]);
    let res = aead_open_nonce12(&subkey, subnonce, ciphertext_with_tag, aad);
    subkey.zeroize();
    res
}

pub fn xaead_seal(key: &[u8; 32], nonce24: &[u8; 24], plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
    let mut n16 = [0u8; 16];
    n16.copy_from_slice(&nonce24[..16]);
    let mut subkey = hchacha20(key, &n16);
    let mut subnonce = [0u8; 12];
    subnonce[4..12].copy_from_slice(&nonce24[16..24]);
    let res = aead_seal_nonce12(&subkey, subnonce, plaintext, aad);
    subkey.zeroize();
    res
}

// --- Keys, Reserved & Monotonic TAI64N ---

pub fn fill_random_bytes(dst: &mut [u8]) {
    let rng = SystemRandom::new();
    rng.fill(dst).expect("OS CSPRNG failure");
}

pub fn clamp_x25519_scalar(scalar: &mut [u8; 32]) {
    scalar[0] &= 248;
    scalar[31] &= 127;
    scalar[31] |= 64;
}

pub fn generate_x25519_keypair() -> ([u8; 32], [u8; 32]) {
    let mut raw = [0u8; 32];
    fill_random_bytes(&mut raw);
    clamp_x25519_scalar(&mut raw);
    let secret = StaticSecret::from(raw);
    let public = PublicKey::from(&secret);
    (*secret.as_bytes(), *public.as_bytes())
}

pub fn x25519_public_from_private(priv_bytes: &[u8; 32]) -> [u8; 32] {
    let secret = StaticSecret::from(*priv_bytes);
    *PublicKey::from(&secret).as_bytes()
}

pub fn decode_b64_key32(raw: &str) -> Result<[u8; 32], &'static str> {
    let trimmed = raw.trim();
    let decoded = B64_STD
        .decode(trimmed)
        .or_else(|_| B64_NO_PAD.decode(trimmed))
        .map_err(|_| "invalid base64 32-byte WireGuard key")?;
    if decoded.len() != 32 {
        return Err("WireGuard key must decode to 32 bytes");
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&decoded);
    Ok(out)
}

pub fn encode_b64(bytes: &[u8]) -> String {
    B64_STD.encode(bytes)
}

/// Parses Cloudflare `client_id` / `reserved` from `"12,34,56"`, Base64 (`AAAA`), or 6-char hex (`012345`).
pub fn parse_client_id_reserved(raw: &str) -> Option<[u8; 3]> {
    let t = raw.trim().trim_start_matches('[').trim_end_matches(']').trim();
    if t.is_empty() {
        return None;
    }
    if t.contains(',') {
        let parts: Vec<u8> = t
            .split(',')
            .filter_map(|p| p.trim().parse::<u8>().ok())
            .collect();
        if parts.len() == 3 {
            return Some([parts[0], parts[1], parts[2]]);
        }
    }
    if t.len() == 6 && t.bytes().all(|b| b.is_ascii_hexdigit()) {
        let b0 = u8::from_str_radix(&t[0..2], 16).ok()?;
        let b1 = u8::from_str_radix(&t[2..4], 16).ok()?;
        let b2 = u8::from_str_radix(&t[4..6], 16).ok()?;
        return Some([b0, b1, b2]);
    }
    let decoded = B64_STD.decode(t).or_else(|_| B64_NO_PAD.decode(t)).ok()?;
    if decoded.len() == 3 {
        return Some([decoded[0], decoded[1], decoded[2]]);
    }
    None
}

fn next_monotonic_tai64n() -> [u8; 12] {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let tai_secs = (1u64 << 62).wrapping_add(10).wrapping_add(dur.as_secs());
    let nanos = dur.subsec_nanos();
    let mut candidate = [0u8; 12];
    candidate[0..8].copy_from_slice(&tai_secs.to_be_bytes());
    candidate[8..12].copy_from_slice(&nanos.to_be_bytes());

    let mut guard = LAST_TAI64N.lock();
    if candidate <= *guard {
        let prev_secs = u64::from_be_bytes(guard[0..8].try_into().unwrap());
        let prev_nanos = u32::from_be_bytes(guard[8..12].try_into().unwrap());
        let (next_secs, next_nanos) = if prev_nanos < 999_999_999 {
            (prev_secs, prev_nanos + 1)
        } else {
            (prev_secs.wrapping_add(1), 0)
        };
        candidate[0..8].copy_from_slice(&next_secs.to_be_bytes());
        candidate[8..12].copy_from_slice(&next_nanos.to_be_bytes());
    }
    *guard = candidate;
    candidate
}

// --- 2048-bit Anti-Replay Sliding Window (RFC 6479 / WireGuard §5.4.6) ---

#[derive(Debug, Clone)]
pub struct ReplayWindow {
    last_counter: u64,
    bitmap: [u64; 32], // 32 * 64 = 2048 counters
}

impl Default for ReplayWindow {
    fn default() -> Self {
        Self {
            last_counter: 0,
            bitmap: [0u64; 32],
        }
    }
}

impl ReplayWindow {
    pub fn check_before_commit(&self, counter: u64) -> bool {
        if counter > self.last_counter {
            return true;
        }
        let diff = self.last_counter - counter;
        if diff >= 2048 {
            return false;
        }
        let word = (diff / 64) as usize;
        let bit = diff % 64;
        (self.bitmap[word] & (1u64 << bit)) == 0
    }

    pub fn commit(&mut self, counter: u64) {
        if counter > self.last_counter {
            let shift = counter - self.last_counter;
            if shift >= 2048 {
                self.bitmap.fill(0);
            } else {
                let word_shift = (shift / 64) as usize;
                let bit_shift = (shift % 64) as u32;
                let mut next = [0u64; 32];
                for i in 0..32 {
                    if i + word_shift < 32 {
                        next[i + word_shift] |= self.bitmap[i] << bit_shift;
                    }
                    if bit_shift > 0 && i + word_shift + 1 < 32 {
                        next[i + word_shift + 1] |= self.bitmap[i] >> (64 - bit_shift);
                    }
                }
                self.bitmap = next;
            }
            self.last_counter = counter;
            self.bitmap[0] |= 1;
        } else {
            let diff = self.last_counter - counter;
            if diff < 2048 {
                let word = (diff / 64) as usize;
                let bit = diff % 64;
                self.bitmap[word] |= 1u64 << bit;
            }
        }
    }
}

// --- Noise_IKpsk2 + AmneziaWG + WARP Session ---

#[derive(Debug, Clone)]
pub struct NoiseWireConfig {
    pub local_private_key: [u8; 32],
    pub peer_public_key: [u8; 32],
    pub preshared_key: [u8; 32],
    pub warp_reserved: [u8; 3],
    pub s1: u16,
    pub s2: u16,
    pub s3: u16,
    pub s4: u16,
    pub h1: u32,
    pub h1_max: u32,
    pub h2: u32,
    pub h2_max: u32,
    pub h3: u32,
    pub h3_max: u32,
    pub h4: u32,
    pub h4_max: u32,
}

impl NoiseWireConfig {
    pub fn for_cloudflare_warp(
        local_private_key: [u8; 32],
        peer_public_key: [u8; 32],
        warp_reserved: [u8; 3],
    ) -> Self {
        Self {
            local_private_key,
            peer_public_key,
            preshared_key: [0u8; 32],
            warp_reserved,
            s1: 0,
            s2: 0,
            s3: 0,
            s4: 0,
            h1: 1,
            h1_max: 1,
            h2: 2,
            h2_max: 2,
            h3: 3,
            h3_max: 3,
            h4: 4,
            h4_max: 4,
        }
    }
}

fn pick_magic_header(min: u32, max: u32) -> u32 {
    if max <= min {
        return min;
    }
    let span = (max - min) as u64 + 1;
    let mut rnd = [0u8; 8];
    fill_random_bytes(&mut rnd);
    let offset = u64::from_le_bytes(rnd) % span;
    min.wrapping_add(offset as u32)
}

fn matches_magic_header(hdr_u32: u32, byte0: u8, min: u32, max: u32, std_type: u8) -> bool {
    let eff_max = max.max(min);
    if min == std_type as u32 && eff_max == std_type as u32 {
        byte0 == std_type
    } else {
        (min..=eff_max).contains(&hdr_u32)
    }
}

struct PrevTransportSlot {
    local_index: u32,
    recv_key: [u8; 32],
    replay: ReplayWindow,
    replaced_at: Instant,
}

impl Drop for PrevTransportSlot {
    fn drop(&mut self) {
        self.recv_key.zeroize();
    }
}

pub struct NoiseSession {
    cfg: NoiseWireConfig,
    local_public_key: [u8; 32],
    mac1_send_key: [u8; 32],
    mac1_recv_key: [u8; 32],
    cookie_dec_key: [u8; 32],

    // Active handshake state (kept separate from active transport keys for zero-drop soft rekey)
    handshake_sender_index: u32,
    pending_handshake: bool,
    e_priv: [u8; 32],
    chaining_key: [u8; 32],
    hash: [u8; 32],
    last_mac1_sent: [u8; 16],

    // Cookie DoS state
    cookie: Option<[u8; 16]>,
    cookie_set_at: Option<Instant>,

    // Established transport keys
    transport_local_index: u32,
    peer_index: u32,
    send_key: [u8; 32],
    recv_key: [u8; 32],
    tx_counter: u64,
    replay: ReplayWindow,
    established_at: Option<Instant>,
    prev_transport: Option<PrevTransportSlot>,
}

impl Drop for NoiseSession {
    fn drop(&mut self) {
        self.cfg.local_private_key.zeroize();
        self.cfg.preshared_key.zeroize();
        self.e_priv.zeroize();
        self.chaining_key.zeroize();
        self.send_key.zeroize();
        self.recv_key.zeroize();
        self.prev_transport = None;
    }
}

impl NoiseSession {
    pub fn new(mut cfg: NoiseWireConfig) -> Self {
        clamp_x25519_scalar(&mut cfg.local_private_key);
        let local_public_key = x25519_public_from_private(&cfg.local_private_key);
        let mac1_send_key = blake2s_256(&[LABEL_MAC1, &cfg.peer_public_key]);
        let mac1_recv_key = blake2s_256(&[LABEL_MAC1, &local_public_key]);
        let cookie_dec_key = blake2s_256(&[LABEL_COOKIE, &cfg.peer_public_key]);
        Self {
            cfg,
            local_public_key,
            mac1_send_key,
            mac1_recv_key,
            cookie_dec_key,
            handshake_sender_index: 0,
            pending_handshake: false,
            e_priv: [0u8; 32],
            chaining_key: [0u8; 32],
            hash: [0u8; 32],
            last_mac1_sent: [0u8; 16],
            cookie: None,
            cookie_set_at: None,
            transport_local_index: 0,
            peer_index: 0,
            send_key: [0u8; 32],
            recv_key: [0u8; 32],
            tx_counter: 0,
            replay: ReplayWindow::default(),
            established_at: None,
            prev_transport: None,
        }
    }

    pub fn is_established(&self) -> bool {
        self.established_at.is_some()
    }

    pub fn has_pending_handshake(&self) -> bool {
        self.pending_handshake
    }

    pub fn established_age_secs(&self) -> u64 {
        self.established_at
            .map(|t| t.elapsed().as_secs())
            .unwrap_or(0)
    }

    pub fn reset_for_rehandshake(&mut self) {
        self.established_at = None;
        self.pending_handshake = false;
        self.transport_local_index = 0;
        self.e_priv.zeroize();
        self.chaining_key.zeroize();
        self.send_key.zeroize();
        self.recv_key.zeroize();
        self.prev_transport = None;
        self.tx_counter = 0;
        self.replay = ReplayWindow::default();
    }

    /// Formats WireGuard/AWG Type 1 (`Initiation`, 148 + `s1` bytes) with Cloudflare WARP 3-byte `Reserved`.
    pub fn format_initiation(&mut self) -> Vec<u8> {
        let mut idx_bytes = [0u8; 4];
        fill_random_bytes(&mut idx_bytes);
        let mut idx = u32::from_le_bytes(idx_bytes);
        if idx == 0 {
            idx = 1;
        }
        if idx == self.transport_local_index {
            idx = idx.wrapping_add(1);
            if idx == 0 {
                idx = 1;
            }
        }
        self.handshake_sender_index = idx;
        self.pending_handshake = true;

        let (e_priv, e_pub) = generate_x25519_keypair();
        self.e_priv = e_priv;

        let mut c = blake2s_256(&[NOISE_CONSTRUCTION]);
        let mut h = blake2s_256(&[&c, WG_IDENTIFIER]);
        h = blake2s_256(&[&h, &self.cfg.peer_public_key]);

        // Ephemeral mix
        c = kdf1(&c, &e_pub);
        h = blake2s_256(&[&h, &e_pub]);

        // e_priv * S_r^pub
        let peer_pub_obj = PublicKey::from(self.cfg.peer_public_key);
        let e_secret = StaticSecret::from(self.e_priv);
        let shared_es = e_secret.diffie_hellman(&peer_pub_obj);
        let (c2, k_static) = kdf2(&c, shared_es.as_bytes());
        c = c2;

        let enc_static = aead_seal_nonce12(&k_static, [0u8; 12], &self.local_public_key, &h);
        h = blake2s_256(&[&h, &enc_static]);

        // s_priv * S_r^pub
        let s_secret = StaticSecret::from(self.cfg.local_private_key);
        let shared_ss = s_secret.diffie_hellman(&peer_pub_obj);
        let (c3, k_ts) = kdf2(&c, shared_ss.as_bytes());
        c = c3;

        let ts = next_monotonic_tai64n();
        let enc_ts = aead_seal_nonce12(&k_ts, [0u8; 12], &ts, &h);
        h = blake2s_256(&[&h, &enc_ts]);

        self.chaining_key = c;
        self.hash = h;

        let s1 = self.cfg.s1 as usize;
        let mut out = Vec::with_capacity(s1 + 148);
        if s1 > 0 {
            let mut pad = vec![0u8; s1];
            fill_random_bytes(&mut pad);
            out.extend_from_slice(&pad);
        }

        let mut body = [0u8; 148];
        let h1_hdr = pick_magic_header(self.cfg.h1, self.cfg.h1_max);
        body[0..4].copy_from_slice(&h1_hdr.to_le_bytes());
        body[4..8].copy_from_slice(&self.handshake_sender_index.to_le_bytes());
        body[8..40].copy_from_slice(&e_pub);
        body[40..88].copy_from_slice(&enc_static);
        body[88..116].copy_from_slice(&enc_ts);

        let mac1 = blake2s_keyed_128(&self.mac1_send_key, &body[0..116]);
        body[116..132].copy_from_slice(&mac1);
        self.last_mac1_sent = mac1;

        if let (Some(cookie), Some(set_at)) = (self.cookie, self.cookie_set_at) {
            if set_at.elapsed().as_secs() < 120 {
                let mac2 = blake2s_keyed_128(&cookie, &body[0..132]);
                body[132..148].copy_from_slice(&mac2);
            } else {
                self.cookie = None;
                self.cookie_set_at = None;
            }
        }

        // Stamp Cloudflare WARP 3-byte client_id AFTER MAC1 (per Cloudflare WARP ECMP spec)
        if self.cfg.h1 == 1
            && self.cfg.h1_max <= 1
            && self.cfg.s1 == 0
            && self.cfg.warp_reserved != [0, 0, 0]
        {
            body[1..4].copy_from_slice(&self.cfg.warp_reserved);
        }

        out.extend_from_slice(&body);
        out
    }

    /// Consumes WireGuard/AWG Type 2 (`Response`, `s2 + 92` bytes) and derives transport keys.
    pub fn consume_response(&mut self, pkt: &[u8]) -> Result<(), &'static str> {
        if !self.pending_handshake {
            return Err("no pending handshake");
        }
        let s2 = self.cfg.s2 as usize;
        if pkt.len() != s2 + 92 {
            return Err("unexpected WireGuard handshake response length");
        }
        let body = &pkt[s2..];
        let hdr_u32 = u32::from_le_bytes([body[0], body[1], body[2], body[3]]);
        if !matches_magic_header(hdr_u32, body[0], self.cfg.h2, self.cfg.h2_max, 2) {
            return Err("AWG H2 header mismatch");
        }

        // Verify MAC1 (with zeroed reserved bytes for WARP compatibility, or raw header)
        let mut mac_check_buf = [0u8; 60];
        mac_check_buf.copy_from_slice(&body[0..60]);
        if self.cfg.h2 == 2 && self.cfg.h2_max <= 2 {
            mac_check_buf[1..4].fill(0);
        }
        let expected_mac1_zero = blake2s_keyed_128(&self.mac1_recv_key, &mac_check_buf);
        let expected_mac1_raw = blake2s_keyed_128(&self.mac1_recv_key, &body[0..60]);
        if body[60..76] != expected_mac1_zero && body[60..76] != expected_mac1_raw {
            return Err("handshake response MAC1 verification failed");
        }

        let peer_idx = u32::from_le_bytes([body[4], body[5], body[6], body[7]]);
        let recv_idx = u32::from_le_bytes([body[8], body[9], body[10], body[11]]);
        if recv_idx != self.handshake_sender_index {
            return Err("handshake response receiver index mismatch");
        }

        let mut e_peer = [0u8; 32];
        e_peer.copy_from_slice(&body[12..44]);
        let enc_nothing = &body[44..60];

        let mut c = kdf1(&self.chaining_key, &e_peer);
        let mut h = blake2s_256(&[&self.hash, &e_peer]);

        let e_peer_pub = PublicKey::from(e_peer);
        let e_priv = StaticSecret::from(self.e_priv);
        let shared_ee = e_priv.diffie_hellman(&e_peer_pub);
        c = kdf1(&c, shared_ee.as_bytes());

        let s_priv = StaticSecret::from(self.cfg.local_private_key);
        let shared_se = s_priv.diffie_hellman(&e_peer_pub);
        c = kdf1(&c, shared_se.as_bytes());

        let (c4, tau, k_nothing) = kdf3(&c, &self.cfg.preshared_key);
        c = c4;
        h = blake2s_256(&[&h, &tau]);

        let _ = aead_open_nonce12(&k_nothing, [0u8; 12], enc_nothing, &h)?;

        // Derive initiator transport keys: T_send = T1, T_recv = T2.
        // Preserve previous RX key briefly so in-flight packets survive soft rekey with zero drops.
        let (send_k, recv_k) = kdf2(&c, &[]);
        if self.established_at.is_some() {
            let prev_replay = std::mem::take(&mut self.replay);
            let prev_slot = PrevTransportSlot {
                local_index: self.transport_local_index,
                recv_key: self.recv_key,
                replay: prev_replay,
                replaced_at: Instant::now(),
            };
            self.prev_transport = Some(prev_slot);
        }
        self.transport_local_index = self.handshake_sender_index;
        self.peer_index = peer_idx;
        self.send_key = send_k;
        self.recv_key = recv_k;
        self.tx_counter = 0;
        self.replay = ReplayWindow::default();
        self.established_at = Some(Instant::now());
        self.pending_handshake = false;
        self.e_priv.zeroize();
        self.chaining_key.zeroize();
        Ok(())
    }

    /// Handles Type 3 Cookie Reply (`s3 + 64` bytes) to survive Anycast load-shedding and AWG 2.0 padding.
    pub fn consume_cookie_reply(&mut self, pkt: &[u8]) -> Result<(), &'static str> {
        let s3 = self.cfg.s3 as usize;
        if pkt.len() != s3 + 64 {
            return Err("unexpected cookie reply length");
        }
        let body = &pkt[s3..];
        let hdr_u32 = u32::from_le_bytes([body[0], body[1], body[2], body[3]]);
        if !matches_magic_header(hdr_u32, body[0], self.cfg.h3, self.cfg.h3_max, 3) {
            return Err("AWG H3 header mismatch");
        }
        let recv_idx = u32::from_le_bytes([body[4], body[5], body[6], body[7]]);
        if recv_idx != self.handshake_sender_index {
            return Err("cookie reply receiver index mismatch");
        }
        let mut nonce24 = [0u8; 24];
        nonce24.copy_from_slice(&body[8..32]);
        let decrypted = xaead_open(&self.cookie_dec_key, &nonce24, &body[32..64], &self.last_mac1_sent)?;
        if decrypted.len() != 16 {
            return Err("invalid decrypted cookie length");
        }
        let mut cookie = [0u8; 16];
        cookie.copy_from_slice(&decrypted);
        self.cookie = Some(cookie);
        self.cookie_set_at = Some(Instant::now());
        Ok(())
    }

    /// Encapsulates an L3 IP packet (padded to 16-byte multiple) or empty slice (Keepalive) into a Type 4 packet
    /// with optional AmneziaWG 2.0 `S4` random prefix and `H4` range selection.
    pub fn encapsulate_data(&mut self, inner_ip: &[u8]) -> Result<Vec<u8>, &'static str> {
        if !self.is_established() {
            return Err("Noise session not established");
        }
        let padded_len = if inner_ip.is_empty() {
            0
        } else {
            ((inner_ip.len() + 15) / 16) * 16
        };
        let mut pt = vec![0u8; padded_len];
        if !inner_ip.is_empty() {
            pt[..inner_ip.len()].copy_from_slice(inner_ip);
        }

        let counter = self.tx_counter;
        self.tx_counter = self.tx_counter.wrapping_add(1);
        let sealed = aead_seal_nonce12(&self.send_key, wg_nonce(counter), &pt, &[]);

        let s4 = self.cfg.s4 as usize;
        let mut pkt = Vec::with_capacity(s4 + 16 + sealed.len());
        if s4 > 0 {
            let mut pad = vec![0u8; s4];
            fill_random_bytes(&mut pad);
            pkt.extend_from_slice(&pad);
        }
        let mut type_hdr = pick_magic_header(self.cfg.h4, self.cfg.h4_max).to_le_bytes();
        if self.cfg.h4 == 4
            && self.cfg.h4_max <= 4
            && self.cfg.s4 == 0
            && self.cfg.warp_reserved != [0, 0, 0]
        {
            type_hdr[1..4].copy_from_slice(&self.cfg.warp_reserved);
        }
        pkt.extend_from_slice(&type_hdr);
        pkt.extend_from_slice(&self.peer_index.to_le_bytes());
        pkt.extend_from_slice(&counter.to_le_bytes());
        pkt.extend_from_slice(&sealed);
        Ok(pkt)
    }

    /// Decapsulates Type 4 Transport Data (`s4 + >=32` bytes), checks anti-replay, and strips 16-byte WireGuard padding.
    /// Returns `Ok(None)` for empty Keepalive packets.
    pub fn decapsulate_data(&mut self, pkt: &[u8]) -> Result<Option<Vec<u8>>, &'static str> {
        if !self.is_established() {
            return Err("Noise session not established");
        }
        let s4 = self.cfg.s4 as usize;
        if pkt.len() < s4 + 32 {
            return Err("transport packet too short");
        }
        let body = &pkt[s4..];
        let hdr_u32 = u32::from_le_bytes([body[0], body[1], body[2], body[3]]);
        if !matches_magic_header(hdr_u32, body[0], self.cfg.h4, self.cfg.h4_max, 4) {
            return Err("AWG H4 header mismatch");
        }

        let recv_idx = u32::from_le_bytes([body[4], body[5], body[6], body[7]]);
        let counter = u64::from_le_bytes(body[8..16].try_into().unwrap());
        let mut plaintext = if recv_idx == self.transport_local_index {
            if !self.replay.check_before_commit(counter) {
                return Err("replay or stale counter rejected");
            }
            let pt = aead_open_nonce12(&self.recv_key, wg_nonce(counter), &body[16..], &[])?;
            self.replay.commit(counter);
            pt
        } else if let Some(ref mut prev) = self.prev_transport
            && recv_idx == prev.local_index
            && prev.replaced_at.elapsed() < std::time::Duration::from_secs(15)
        {
            if !prev.replay.check_before_commit(counter) {
                return Err("replay or stale counter rejected");
            }
            let pt = aead_open_nonce12(&prev.recv_key, wg_nonce(counter), &body[16..], &[])?;
            prev.replay.commit(counter);
            pt
        } else {
            return Err("transport receiver index mismatch");
        };

        if plaintext.is_empty() {
            return Ok(None); // WireGuard Keepalive
        }
        let ip_len = match plaintext[0] >> 4 {
            4 if plaintext.len() >= 20 => u16::from_be_bytes([plaintext[2], plaintext[3]]) as usize,
            6 if plaintext.len() >= 40 => {
                40usize.saturating_add(u16::from_be_bytes([plaintext[4], plaintext[5]]) as usize)
            }
            _ => return Err("unknown inner L3 version in WireGuard payload"),
        };
        if ip_len > plaintext.len() {
            return Err("truncated inner L3 packet inside WireGuard payload");
        }
        plaintext.truncate(ip_len);
        Ok(Some(plaintext))
    }

    /// Detects Cloudflare `responder-gone` notification (packet length 12, `[0x00, ...]`, or invalid short control)
    /// when a Cloudflare Anycast edge node drains and signals fast re-handshake (`mirrly-warp` §6.3).
    pub fn is_likely_responder_gone(&self, pkt: &[u8]) -> bool {
        if !self.is_established() || pkt.len() != 12 {
            return false;
        }
        let idx = u32::from_le_bytes([pkt[0], pkt[1], pkt[2], pkt[3]]);
        idx == self.transport_local_index
    }

    pub fn is_handshake_response(&self, pkt: &[u8]) -> bool {
        let s2 = self.cfg.s2 as usize;
        if pkt.len() != s2 + 92 {
            return false;
        }
        let body = &pkt[s2..];
        let hdr_u32 = u32::from_le_bytes([body[0], body[1], body[2], body[3]]);
        matches_magic_header(hdr_u32, body[0], self.cfg.h2, self.cfg.h2_max, 2)
    }

    pub fn is_cookie_reply(&self, pkt: &[u8]) -> bool {
        let s3 = self.cfg.s3 as usize;
        if pkt.len() != s3 + 64 {
            return false;
        }
        let body = &pkt[s3..];
        let hdr_u32 = u32::from_le_bytes([body[0], body[1], body[2], body[3]]);
        matches_magic_header(hdr_u32, body[0], self.cfg.h3, self.cfg.h3_max, 3)
    }
}

/// Pure-Rust WireGuard/AWG test responder verifying exact cryptographic interoperability.
pub struct MockWgResponder {
    local_private_key: [u8; 32],
    local_public_key: [u8; 32],
    peer_public_key: [u8; 32],
    preshared_key: [u8; 32],
    s1: u16,
    s2: u16,
    s4: u16,
    h1: u32,
    h1_max: u32,
    h2: u32,
    h2_max: u32,
    h4: u32,
    h4_max: u32,
    pub observed_reserved: [u8; 3],
    pub sender_index: u32,
    pub peer_index: u32,
    pub send_key: [u8; 32],
    pub recv_key: [u8; 32],
    pub tx_counter: u64,
}

impl MockWgResponder {
    pub fn new(
        local_private_key: [u8; 32],
        peer_public_key: [u8; 32],
        s1: u16,
        s2: u16,
        h1: u32,
        h2: u32,
        h4: u32,
    ) -> Self {
        let local_public_key = x25519_public_from_private(&local_private_key);
        Self {
            local_private_key,
            local_public_key,
            peer_public_key,
            preshared_key: [0u8; 32],
            s1,
            s2,
            s4: 0,
            h1,
            h1_max: h1,
            h2,
            h2_max: h2,
            h4,
            h4_max: h4,
            observed_reserved: [0u8; 3],
            sender_index: 0x1122_3344,
            peer_index: 0,
            send_key: [0u8; 32],
            recv_key: [0u8; 32],
            tx_counter: 0,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn with_awg2_params(
        mut self,
        s4: u16,
        h1_max: u32,
        h2_max: u32,
        h4_max: u32,
    ) -> Self {
        self.s4 = s4;
        self.h1_max = h1_max;
        self.h2_max = h2_max;
        self.h4_max = h4_max;
        self
    }

    pub fn handle_initiation(&mut self, pkt: &[u8]) -> Result<Vec<u8>, &'static str> {
        let s1 = self.s1 as usize;
        if pkt.len() != s1 + 148 {
            return Err("invalid initiation len");
        }
        let body = &pkt[s1..];
        let hdr_u32 = u32::from_le_bytes([body[0], body[1], body[2], body[3]]);
        if self.h1 == 1 && self.h1_max <= 1 {
            if body[0] != 0x01 {
                return Err("bad type 1");
            }
            self.observed_reserved = [body[1], body[2], body[3]];
        } else if !matches_magic_header(hdr_u32, body[0], self.h1, self.h1_max, 1) {
            return Err("bad h1");
        }

        let peer_idx = u32::from_le_bytes([body[4], body[5], body[6], body[7]]);
        self.peer_index = peer_idx;
        let mut e_peer = [0u8; 32];
        e_peer.copy_from_slice(&body[8..40]);

        let mac_key = blake2s_256(&[LABEL_MAC1, &self.local_public_key]);
        let mut zeroed_init = body[0..116].to_vec();
        if self.h1 == 1 && self.h1_max <= 1 {
            zeroed_init[1..4].fill(0);
        }
        if body[116..132] != blake2s_keyed_128(&mac_key, &zeroed_init) {
            return Err("bad initiation mac1");
        }

        let mut c = blake2s_256(&[NOISE_CONSTRUCTION]);
        let mut h = blake2s_256(&[&c, WG_IDENTIFIER]);
        h = blake2s_256(&[&h, &self.local_public_key]);
        c = kdf1(&c, &e_peer);
        h = blake2s_256(&[&h, &e_peer]);

        let s_priv = StaticSecret::from(self.local_private_key);
        let e_peer_pub = PublicKey::from(e_peer);
        let shared_es = s_priv.diffie_hellman(&e_peer_pub);
        let (c2, k_static) = kdf2(&c, shared_es.as_bytes());
        c = c2;
        let static_pub = aead_open_nonce12(&k_static, [0u8; 12], &body[40..88], &h)?;
        if static_pub.as_slice() != self.peer_public_key {
            return Err("unexpected peer static key");
        }
        h = blake2s_256(&[&h, &body[40..88]]);

        let peer_pub_obj = PublicKey::from(self.peer_public_key);
        let shared_ss = s_priv.diffie_hellman(&peer_pub_obj);
        let (c3, k_ts) = kdf2(&c, shared_ss.as_bytes());
        c = c3;
        let _ts = aead_open_nonce12(&k_ts, [0u8; 12], &body[88..116], &h)?;
        h = blake2s_256(&[&h, &body[88..116]]);

        // Construct Type 2 Response
        let (e_resp_priv_bytes, e_resp_pub) = generate_x25519_keypair();
        let e_resp_priv = StaticSecret::from(e_resp_priv_bytes);
        c = kdf1(&c, &e_resp_pub);
        h = blake2s_256(&[&h, &e_resp_pub]);
        c = kdf1(&c, e_resp_priv.diffie_hellman(&e_peer_pub).as_bytes());
        c = kdf1(&c, e_resp_priv.diffie_hellman(&peer_pub_obj).as_bytes());
        let (c4, tau, k_nothing) = kdf3(&c, &self.preshared_key);
        c = c4;
        h = blake2s_256(&[&h, &tau]);
        let enc_nothing = aead_seal_nonce12(&k_nothing, [0u8; 12], &[], &h);

        let (init_send, init_recv) = kdf2(&c, &[]);
        self.recv_key = init_send;
        self.send_key = init_recv;
        self.tx_counter = 0;

        let mut out = Vec::with_capacity(self.s2 as usize + 92);
        if self.s2 > 0 {
            out.extend(std::iter::repeat_n(0xAAu8, self.s2 as usize));
        }
        let mut resp = [0u8; 92];
        let resp_h2 = pick_magic_header(self.h2, self.h2_max);
        resp[0..4].copy_from_slice(&resp_h2.to_le_bytes());
        resp[4..8].copy_from_slice(&self.sender_index.to_le_bytes());
        resp[8..12].copy_from_slice(&self.peer_index.to_le_bytes());
        resp[12..44].copy_from_slice(&e_resp_pub);
        resp[44..60].copy_from_slice(&enc_nothing);
        let mac1_resp_key = blake2s_256(&[LABEL_MAC1, &self.peer_public_key]);
        let mac1 = blake2s_keyed_128(&mac1_resp_key, &resp[0..60]);
        resp[60..76].copy_from_slice(&mac1);
        out.extend_from_slice(&resp);
        Ok(out)
    }

    pub fn decapsulate_from_client(&self, pkt: &[u8]) -> Result<Vec<u8>, &'static str> {
        let s4 = self.s4 as usize;
        if pkt.len() < s4 + 32 {
            return Err("short");
        }
        let body = &pkt[s4..];
        let hdr_u32 = u32::from_le_bytes([body[0], body[1], body[2], body[3]]);
        if !matches_magic_header(hdr_u32, body[0], self.h4, self.h4_max, 4) {
            return Err("bad h4");
        }
        let counter = u64::from_le_bytes(body[8..16].try_into().unwrap());
        let mut pt = aead_open_nonce12(&self.recv_key, wg_nonce(counter), &body[16..], &[])?;
        if pt.is_empty() {
            return Ok(Vec::new());
        }
        let ip_len = match pt[0] >> 4 {
            4 => u16::from_be_bytes([pt[2], pt[3]]) as usize,
            6 => 40 + u16::from_be_bytes([pt[4], pt[5]]) as usize,
            _ => return Err("unknown L3"),
        };
        pt.truncate(ip_len);
        Ok(pt)
    }

    pub fn encapsulate_to_client(&mut self, inner_ip: &[u8]) -> Vec<u8> {
        let padded_len = if inner_ip.is_empty() {
            0
        } else {
            ((inner_ip.len() + 15) / 16) * 16
        };
        let mut pt = vec![0u8; padded_len];
        if !inner_ip.is_empty() {
            pt[..inner_ip.len()].copy_from_slice(inner_ip);
        }
        let counter = self.tx_counter;
        self.tx_counter += 1;
        let sealed = aead_seal_nonce12(&self.send_key, wg_nonce(counter), &pt, &[]);
        let s4 = self.s4 as usize;
        let mut pkt = Vec::with_capacity(s4 + 16 + sealed.len());
        if s4 > 0 {
            pkt.extend(std::iter::repeat_n(0xBBu8, s4));
        }
        pkt.extend_from_slice(&self.h4_max.to_le_bytes());
        pkt.extend_from_slice(&self.peer_index.to_le_bytes());
        pkt.extend_from_slice(&counter.to_le_bytes());
        pkt.extend_from_slice(&sealed);
        pkt
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blake2s_256_and_hchacha20_match_rfc_vectors() {
        // RFC 7693 Appendix B: BLAKE2s-256("abc")
        let digest = blake2s_256(&[b"abc"]);
        assert_eq!(
            digest,
            [
                0x50, 0x8C, 0x5E, 0x8C, 0x32, 0x7C, 0x14, 0xE2, 0xE1, 0xA7, 0x2B, 0xA3, 0x4E, 0xEB,
                0x45, 0x2F, 0x37, 0x45, 0x8B, 0x20, 0x9E, 0xD6, 0x3A, 0x29, 0x4D, 0x99, 0x9B, 0x4C,
                0x86, 0x67, 0x59, 0x82
            ]
        );

        // draft-irtf-cfrg-xchacha §2.2.1 test vector
        let key: [u8; 32] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b,
            0x1c, 0x1d, 0x1e, 0x1f,
        ];
        let nonce16: [u8; 16] = [
            0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x4a, 0x00, 0x00, 0x00, 0x00, 0x31, 0x41,
            0x59, 0x27,
        ];
        assert_eq!(
            hchacha20(&key, &nonce16),
            [
                0x82, 0x41, 0x3b, 0x42, 0x27, 0xb2, 0x7b, 0xfe, 0xd3, 0x0e, 0x42, 0x50, 0x8a, 0x87,
                0x7d, 0x73, 0xa0, 0xf9, 0xe4, 0xd5, 0x8a, 0x74, 0xa8, 0x53, 0xc1, 0x2e, 0xc4, 0x13,
                0x26, 0xd3, 0xec, 0xdc
            ]
        );
    }

    #[test]
    fn noise_ikpsk2_warp_reserved_padding_cookie_and_antireplay_roundtrip() {
        let (c_priv, c_pub) = generate_x25519_keypair();
        let (s_priv, s_pub) = generate_x25519_keypair();
        let reserved = [0x6c, 0x7d, 0x01];

        let mut client = NoiseSession::new(NoiseWireConfig::for_cloudflare_warp(
            c_priv, s_pub, reserved,
        ));
        let mut server = MockWgResponder::new(s_priv, c_pub, 0, 0, 1, 2, 4);

        let init = client.format_initiation();
        assert_eq!(init.len(), 148);
        assert_eq!(&init[0..4], &[0x01, 0x6c, 0x7d, 0x01]);

        let resp = server.handle_initiation(&init).unwrap();
        assert_eq!(server.observed_reserved, reserved);
        client.consume_response(&resp).unwrap();
        assert!(client.is_established());

        // Encapsulate 23-byte mock IPv4 packet -> padded internally to 32 bytes -> recovered as exact 23 bytes
        let mut inner_v4 = vec![0x45u8; 23];
        inner_v4[2..4].copy_from_slice(&23u16.to_be_bytes());
        let wire_up = client.encapsulate_data(&inner_v4).unwrap();
        assert_eq!(&wire_up[0..4], &[0x04, 0x6c, 0x7d, 0x01]);
        assert_eq!(server.decapsulate_from_client(&wire_up).unwrap(), inner_v4);

        let wire_down = server.encapsulate_to_client(&inner_v4);
        assert_eq!(client.decapsulate_data(&wire_down).unwrap(), Some(inner_v4));
        assert!(client.decapsulate_data(&wire_down).is_err()); // Replay rejected

        // Keepalive (0-len plaintext) returns Ok(None)
        let keepalive = server.encapsulate_to_client(&[]);
        assert_eq!(client.decapsulate_data(&keepalive).unwrap(), None);

        // Cookie Reply (Type 3) decrypts cleanly and arms MAC2 on next initiation
        let cookie_key = blake2s_256(&[LABEL_COOKIE, &s_pub]);
        let cookie_secret = [0x5Au8; 16];
        let nonce24 = [0x33u8; 24];
        let enc_cookie = xaead_seal(&cookie_key, &nonce24, &cookie_secret, &init[116..132]);
        let mut cookie_pkt = Vec::with_capacity(64);
        cookie_pkt.extend_from_slice(&3u32.to_le_bytes());
        cookie_pkt.extend_from_slice(&server.peer_index.to_le_bytes());
        cookie_pkt.extend_from_slice(&nonce24);
        cookie_pkt.extend_from_slice(&enc_cookie);
        client.consume_cookie_reply(&cookie_pkt).unwrap();
        let init2 = client.format_initiation();
        assert_ne!(&init2[132..148], &[0u8; 16]);
    }

    #[test]
    fn custom_amneziawg_padding_and_magic_headers_roundtrip() {
        let (c_priv, c_pub) = generate_x25519_keypair();
        let (s_priv, s_pub) = generate_x25519_keypair();
        let cfg = NoiseWireConfig {
            local_private_key: c_priv,
            peer_public_key: s_pub,
            preshared_key: [0u8; 32],
            warp_reserved: [0u8; 3],
            s1: 20,
            s2: 12,
            s3: 0,
            s4: 0,
            h1: 0x1010_2020,
            h1_max: 0x1010_2020,
            h2: 0x2020_3030,
            h2_max: 0x2020_3030,
            h3: 0x3030_4040,
            h3_max: 0x3030_4040,
            h4: 0x4040_5050,
            h4_max: 0x4040_5050,
        };
        let mut client = NoiseSession::new(cfg);
        let mut server = MockWgResponder::new(s_priv, c_pub, 20, 12, 0x1010_2020, 0x2020_3030, 0x4040_5050);
        let init = client.format_initiation();
        assert_eq!(init.len(), 168);
        let resp = server.handle_initiation(&init).unwrap();
        assert_eq!(resp.len(), 104);
        client.consume_response(&resp).unwrap();

        let mut inner_v6 = vec![0x60u8; 48];
        inner_v6[4..6].copy_from_slice(&8u16.to_be_bytes());
        let wire_down = server.encapsulate_to_client(&inner_v6);
        assert_eq!(client.decapsulate_data(&wire_down).unwrap(), Some(inner_v6));
    }

    #[test]
    fn amneziawg_v2_s3_s4_and_header_ranges_roundtrip() {
        let (c_priv, c_pub) = generate_x25519_keypair();
        let (s_priv, s_pub) = generate_x25519_keypair();
        let cfg = NoiseWireConfig {
            local_private_key: c_priv,
            peer_public_key: s_pub,
            preshared_key: [0u8; 32],
            warp_reserved: [0u8; 3],
            s1: 31,
            s2: 19,
            s3: 11,
            s4: 27,
            h1: 1000,
            h1_max: 1999,
            h2: 2000,
            h2_max: 2999,
            h3: 3000,
            h3_max: 3999,
            h4: 4000,
            h4_max: 4999,
        };
        let mut client = NoiseSession::new(cfg);
        let mut server = MockWgResponder::new(s_priv, c_pub, 31, 19, 1000, 2000, 4000)
            .with_awg2_params(27, 1999, 2999, 4999);

        let init = client.format_initiation();
        assert_eq!(init.len(), 31 + 148);
        let init_hdr = u32::from_le_bytes(init[31..35].try_into().unwrap());
        assert!((1000..=1999).contains(&init_hdr), "init_hdr={init_hdr}");

        let resp = server.handle_initiation(&init).unwrap();
        assert!(client.is_handshake_response(&resp));
        client.consume_response(&resp).unwrap();

        let mut inner_v4 = vec![0x45u8; 28];
        inner_v4[2..4].copy_from_slice(&28u16.to_be_bytes());
        let wire_up = client.encapsulate_data(&inner_v4).unwrap();
        assert!(wire_up.len() > 27 + 32);
        let up_hdr = u32::from_le_bytes(wire_up[27..31].try_into().unwrap());
        assert!((4000..=4999).contains(&up_hdr), "up_hdr={up_hdr}");
        assert_eq!(server.decapsulate_from_client(&wire_up).unwrap(), inner_v4);

        let wire_down = server.encapsulate_to_client(&inner_v4);
        assert_eq!(client.decapsulate_data(&wire_down).unwrap(), Some(inner_v4));

        // Verify AWG 2.0 Cookie Reply with S3 prefix + H3 range
        let cookie_key = blake2s_256(&[LABEL_COOKIE, &s_pub]);
        let nonce24 = [0x44u8; 24];
        let enc_cookie = xaead_seal(&cookie_key, &nonce24, &[0x77u8; 16], &init[31 + 116..31 + 132]);
        let mut cookie_pkt = vec![0xCCu8; 11];
        cookie_pkt.extend_from_slice(&3500u32.to_le_bytes());
        cookie_pkt.extend_from_slice(&server.peer_index.to_le_bytes());
        cookie_pkt.extend_from_slice(&nonce24);
        cookie_pkt.extend_from_slice(&enc_cookie);
        assert!(client.is_cookie_reply(&cookie_pkt));
        client.consume_cookie_reply(&cookie_pkt).unwrap();
        let init2 = client.format_initiation();
        assert_ne!(&init2[31 + 132..31 + 148], &[0u8; 16]);
    }

    #[test]
    fn parses_warp_client_id_formats() {
        assert_eq!(parse_client_id_reserved("108, 125, 1"), Some([108, 125, 1]));
        assert_eq!(parse_client_id_reserved("bH0B"), Some([108, 125, 1]));
        assert_eq!(parse_client_id_reserved("6c7d01"), Some([108, 125, 1]));
        assert_eq!(parse_client_id_reserved(""), None);
    }

    #[test]
    fn soft_rekey_keeps_active_session_alive_and_decrypts_inflight_previous_key_packets() {
        let (c_priv, c_pub) = generate_x25519_keypair();
        let (s_priv, s_pub) = generate_x25519_keypair();
        let mut client = NoiseSession::new(NoiseWireConfig::for_cloudflare_warp(
            c_priv,
            s_pub,
            [1, 2, 3],
        ));
        let mut server = MockWgResponder::new(s_priv, c_pub, 0, 0, 1, 2, 4);

        // 1. Establish session #1
        let init1 = client.format_initiation();
        assert!(client.has_pending_handshake());
        let resp1 = server.handle_initiation(&init1).unwrap();
        client.consume_response(&resp1).unwrap();
        assert!(client.is_established());
        assert!(!client.has_pending_handshake());

        let mut pkt1 = vec![0x45u8; 24];
        pkt1[2..4].copy_from_slice(&24u16.to_be_bytes());
        let up1 = client.encapsulate_data(&pkt1).unwrap();
        assert_eq!(server.decapsulate_from_client(&up1).unwrap(), pkt1);
        let down1_inflight = server.encapsulate_to_client(&pkt1);

        // 2. Snapshot server #1 before rekey and initiate soft rekey on client
        let init2 = client.format_initiation();
        assert!(client.is_established(), "soft rekey must keep session #1 active");
        assert!(client.has_pending_handshake());
        let up1_during_rekey = client.encapsulate_data(&pkt1).unwrap();
        assert_eq!(server.decapsulate_from_client(&up1_during_rekey).unwrap(), pkt1);
        let down1_during_rekey = server.encapsulate_to_client(&pkt1);
        assert_eq!(client.decapsulate_data(&down1_during_rekey).unwrap(), Some(pkt1.clone()));

        // 3. Complete session #2 handshake; in-flight packet from session #1 MUST still decrypt
        let resp2 = server.handle_initiation(&init2).unwrap();
        client.consume_response(&resp2).unwrap();
        assert!(client.is_established());
        assert!(!client.has_pending_handshake());
        assert_eq!(
            client.decapsulate_data(&down1_inflight).unwrap(),
            Some(pkt1.clone()),
            "in-flight packet encrypted with session #1 must decrypt via prev_transport"
        );

        // 4. New traffic uses session #2 keys cleanly
        let mut pkt2 = vec![0x45u8; 28];
        pkt2[2..4].copy_from_slice(&28u16.to_be_bytes());
        let up2 = client.encapsulate_data(&pkt2).unwrap();
        assert_eq!(server.decapsulate_from_client(&up2).unwrap(), pkt2);
        let down2 = server.encapsulate_to_client(&pkt2);
        assert_eq!(client.decapsulate_data(&down2).unwrap(), Some(pkt2));
    }
}
