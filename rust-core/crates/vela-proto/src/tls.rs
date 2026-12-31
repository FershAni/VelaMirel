//! TLS 1.2/1.3 ClientHello/ServerHello inspection, TLS record splitting, SNI `midsld` calculation,
//! `HostFakeSplit` segmentation, chameleon ClientHello cloning, and fake TLS 1.3 generation.

// Local DPI templates only. No DNS lookups or connections to these names.
const FAKE_SNI_POOL: &[&str] = &[
    "mail.ru", "max.ru", "www.google.com", "vk.com",
    "ya.ru", "yandex.ru", "2gis.com", "vk.ru",
    "rutube.ru", "telemost.yandex.ru", "ozon.ru", "gosuslugi.ru",
    "apteka.ru", "2gis.ru", "avito.ru", "auto.ru",
    "dzen.ru", "kinopoisk.ru", "hh.ru", "lenta.ru",
    "gazeta.ru", "championat.com", "live.vkvideo.ru", "vk.me",
    "web.max.ru", "yandex.com", "yandex.net", "fd.oneme.ru",
    "chatgpt.com", "www.apple.com", "www.cloudflare.com", "cdn.jsdelivr.net",
    "cloudflare-dns.com", "example.org", "www.microsoft.com", "www.bing.com",
    "www.wikipedia.org", "aws.amazon.com", "deepseek.com", "cdnjs.cloudflare.com",
    "google.com", "googleapis.com",
];

/// Plain HTTP has no TLS name field. Keep its previous five Host templates
/// and the original per-platform index calculation separate from TLS.
pub fn choose_http_host_for_seed(seed: u64) -> &'static str {
    const HTTP_HOSTS: &[&str] = &["mail.ru", "max.ru", "www.google.com", "vk.com", "ya.ru"];
    HTTP_HOSTS[(seed as usize) % HTTP_HOSTS.len()]
}

/// Stable across 32- and 64-bit builds for the same input.
pub fn choose_fake_sni_for_seed(seed: u64) -> &'static str {
    FAKE_SNI_POOL[(seed % FAKE_SNI_POOL.len() as u64) as usize]
}

/// Selects a decoy SNI tailored to `target_sni`, returning `"www.google.com"` for Google/YouTube
/// targets when `prefer_google_for_google` is true (Flowseal `-n www.google.com` parity).
pub fn choose_fake_sni_for_target(
    target_sni: Option<&str>,
    seed: u64,
    prefer_google_for_google: bool,
) -> &'static str {
    if prefer_google_for_google
        && let Some(raw) = target_sni
    {
        let h = raw.trim().trim_end_matches('.').to_ascii_lowercase();
        const GOOGLE_TARGETS: &[&str] = &[
            "youtube.com",
            "googlevideo.com",
            "ytimg.com",
            "googleapis.com",
            "ggpht.com",
        ];
        if GOOGLE_TARGETS.iter().any(|sfx| {
            h == *sfx
                || (h.len() > sfx.len()
                    && h.ends_with(sfx)
                    && h.as_bytes()[h.len() - sfx.len() - 1] == b'.')
        }) {
            return "www.google.com";
        }
    }
    let first = choose_fake_sni_for_seed(seed);
    let Some(host) = target_sni else { return first };
    let fits = |name: &str| {
        let room = host.len().checked_sub(name.len());
        matches!(room, Some(0 | 2..)) && !name.eq_ignore_ascii_case(host)
    };
    if fits(first) {
        return first;
    }

    // Prefer an intact name, then a base with room for a label and its dot.
    let start = (seed % FAKE_SNI_POOL.len() as u64) as usize;
    let mut shorter = None;
    for &name in FAKE_SNI_POOL[start..].iter().chain(&FAKE_SNI_POOL[..start]) {
        if fits(name) {
            if name.len() == host.len() {
                return name;
            }
            shorter.get_or_insert(name);
        }
    }
    shorter.unwrap_or(first)
}

/// Byte range (`start..end`) of the SNI hostname inside a TLS ClientHello payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SniSpan {
    pub start: usize,
    pub end: usize,
}

impl SniSpan {
    pub fn len(self) -> usize {
        self.end.saturating_sub(self.start)
    }

    pub fn is_empty(self) -> bool {
        self.len() == 0
    }

    /// Raw midpoint split offset inside the full SNI hostname.
    pub fn midpoint(self) -> usize {
        self.start + self.len() / 2
    }

    /// Computes the byte offset where the Second-Level Domain (SLD) label starts (`+sd`),
    /// e.g. for `rr2.googlevideo.com` returns the offset of `googlevideo.com`.
    pub fn sld_start_offset(self, packet: &[u8]) -> usize {
        if self.end > packet.len() || self.len() < 4 {
            return self.start;
        }
        let host = &packet[self.start..self.end];
        let mut dot_positions = [0usize; 16];
        let mut dot_count = 0usize;
        for (idx, &b) in host.iter().enumerate() {
            if b == b'.' && dot_count < dot_positions.len() {
                dot_positions[dot_count] = idx;
                dot_count += 1;
            }
        }
        if dot_count == 0 {
            return self.start;
        }
        let sld_start = if dot_count >= 2 {
            dot_positions[dot_count - 2] + 1
        } else {
            0
        };
        self.start + sld_start
    }

    /// Computes the midpoint inside the Second-Level Domain (SLD) label (`midsld`),
    /// e.g. for `rr2.googlevideo.com` splits right inside `googlevideo` rather than `.com`.
    pub fn mid_sld_offset(self, packet: &[u8]) -> usize {
        if self.end > packet.len() || self.len() < 4 {
            return self.midpoint();
        }
        let host = &packet[self.start..self.end];
        let mut dot_positions = [0usize; 16];
        let mut dot_count = 0usize;
        for (idx, &b) in host.iter().enumerate() {
            if b == b'.' && dot_count < dot_positions.len() {
                dot_positions[dot_count] = idx;
                dot_count += 1;
            }
        }
        if dot_count == 0 {
            return self.midpoint();
        }
        // SLD sits between the second-to-last dot (or start) and the last dot
        let last_dot = dot_positions[dot_count - 1];
        let sld_start = if dot_count >= 2 {
            dot_positions[dot_count - 2] + 1
        } else {
            0
        };
        if last_dot > sld_start + 1 {
            let sld_mid = sld_start + (last_dot - sld_start) / 2;
            self.start + sld_mid
        } else {
            self.midpoint()
        }
    }
}

/// Extracts the exact byte range of the first `host_name` (type `0x00`) inside a TLS `ClientHello`
/// record (`0x16 0x03 ..`). Handles large `2272+ B` PQ-TLS ClientHello records without heap allocation.
pub fn locate_tls_client_hello_sni(buf: &[u8]) -> Option<SniSpan> {
    if buf.len() < 43 || buf[0] != 0x16 || buf[1] != 0x03 {
        return None;
    }
    let record_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    let record_end = (5 + record_len).min(buf.len());
    if record_end < 43 || buf[5] != 0x01 {
        return None;
    }
    let hs_len = ((buf[6] as usize) << 16) | ((buf[7] as usize) << 8) | (buf[8] as usize);
    let hs_end = (9 + hs_len).min(record_end);

    let mut pos = 9 + 34; // ClientVersion(2) + Random(32)
    if pos >= hs_end {
        return None;
    }
    let sid_len = buf[pos] as usize;
    pos = pos.checked_add(1 + sid_len)?;
    if pos + 2 > hs_end {
        return None;
    }
    let cs_len = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
    pos = pos.checked_add(2 + cs_len)?;
    if pos + 1 > hs_end {
        return None;
    }
    let comp_len = buf[pos] as usize;
    pos = pos.checked_add(1 + comp_len)?;
    if pos + 2 > hs_end {
        return None;
    }
    let ext_total_len = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
    pos += 2;
    let ext_end = pos.saturating_add(ext_total_len).min(hs_end);

    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let ext_len = u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > ext_end {
            return None;
        }
        if ext_type == 0x0000 && ext_len >= 5 {
            let mut sni_pos = pos + 2;
            let sni_block_end = pos + ext_len;
            while sni_pos + 3 <= sni_block_end {
                let name_type = buf[sni_pos];
                let name_len = u16::from_be_bytes([buf[sni_pos + 1], buf[sni_pos + 2]]) as usize;
                sni_pos += 3;
                if sni_pos + name_len > sni_block_end {
                    return None;
                }
                if name_type == 0x00 && name_len > 0 {
                    return Some(SniSpan {
                        start: sni_pos,
                        end: sni_pos + name_len,
                    });
                }
                sni_pos += name_len;
            }
        }
        pos += ext_len;
    }
    None
}

pub fn extract_sni_hostname(buf: &[u8]) -> Option<&str> {
    let span = locate_tls_client_hello_sni(buf)?;
    std::str::from_utf8(buf.get(span.start..span.end)?).ok()
}

/// Splits a single TLS Handshake (`0x16`) record into two valid back-to-back TLS `0x16` records
/// at `record_body_split_pos` (`1..record_len`). Any trailing bytes after the first TLS record
/// are preserved verbatim.
pub fn split_tls_client_hello_record(buf: &[u8], record_body_split_pos: usize) -> Option<Vec<u8>> {
    if buf.len() < 7 || buf[0] != 0x16 || buf[1] != 0x03 {
        return None;
    }
    let rec_ver_minor = buf[2];
    let rec_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    if 5 + rec_len > buf.len() || record_body_split_pos == 0 || record_body_split_pos >= rec_len {
        return None;
    }
    let first_body = &buf[5..5 + record_body_split_pos];
    let second_body = &buf[5 + record_body_split_pos..5 + rec_len];
    let trailing = &buf[5 + rec_len..];

    let mut out = Vec::with_capacity(buf.len() + 5);
    out.extend_from_slice(&[0x16, 0x03, rec_ver_minor]);
    out.extend_from_slice(&(first_body.len() as u16).to_be_bytes());
    out.extend_from_slice(first_body);

    out.extend_from_slice(&[0x16, 0x03, rec_ver_minor]);
    out.extend_from_slice(&(second_body.len() as u16).to_be_bytes());
    out.extend_from_slice(second_body);

    out.extend_from_slice(trailing);
    Some(out)
}

/// Splits a single TLS Handshake (`0x16`) record into multiple valid back-to-back TLS `0x16` records
/// at strictly increasing offsets in `1..rec_len`, preserving any trailing bytes verbatim.
pub fn split_tls_client_hello_multi_record(buf: &[u8], body_splits: &[usize]) -> Option<Vec<u8>> {
    if buf.len() < 7 || buf[0] != 0x16 || buf[1] != 0x03 {
        return None;
    }
    let rec_ver_minor = buf[2];
    let rec_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    if 5 + rec_len > buf.len() || rec_len < 2 {
        return None;
    }

    let mut clean = Vec::with_capacity(body_splits.len());
    for &pos in body_splits {
        if pos > 0 && pos < rec_len && clean.last().copied().unwrap_or(0) < pos {
            clean.push(pos);
        }
    }
    if clean.is_empty() {
        return None;
    }

    let body = &buf[5..5 + rec_len];
    let trailing = &buf[5 + rec_len..];
    let mut out = Vec::with_capacity(buf.len() + clean.len() * 5);

    let mut prev = 0usize;
    for cut in clean {
        let slice = &body[prev..cut];
        out.extend_from_slice(&[0x16, 0x03, rec_ver_minor]);
        out.extend_from_slice(&(slice.len() as u16).to_be_bytes());
        out.extend_from_slice(slice);
        prev = cut;
    }
    let tail_slice = &body[prev..];
    out.extend_from_slice(&[0x16, 0x03, rec_ver_minor]);
    out.extend_from_slice(&(tail_slice.len() as u16).to_be_bytes());
    out.extend_from_slice(tail_slice);
    out.extend_from_slice(trailing);
    Some(out)
}

/// Anchor inside the SNI hostname used by `--hostfakesplit` (`midsld`, `mid`, or `host`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HostFakeAnchor {
    #[default]
    MidSld,
    Mid,
    Host,
}

/// Exact TCP sequence-aligned `HostFakeSplit` layout:
/// `[prefix] -> (fake_sni at short TTL / MD5SIG) -> [real_sni_part1] -> [real_sni_part2] -> [suffix]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostFakeSplitPlan {
    pub prefix: Vec<u8>,
    pub fake_sni_exact_len: Vec<u8>,
    pub real_sni_left: Vec<u8>,
    pub real_sni_right: Vec<u8>,
    pub suffix: Vec<u8>,
}

/// Builds a sequence-aligned `HostFakeSplit` plan where `fake_sni_exact_len.len() == sni_span.len()`.
pub fn build_hostfakesplit_plan(buf: &[u8], template_host: &str) -> Option<HostFakeSplitPlan> {
    build_hostfakesplit_plan_opts(buf, template_host, HostFakeAnchor::MidSld)
}

/// Builds a sequence-aligned `HostFakeSplit` plan honoring the chosen anchor (`midsld`, `mid`, `host`).
pub fn build_hostfakesplit_plan_opts(
    buf: &[u8],
    template_host: &str,
    anchor: HostFakeAnchor,
) -> Option<HostFakeSplitPlan> {
    let span = locate_tls_client_hello_sni(buf)?;
    if span.len() < 2 || span.end > buf.len() {
        return None;
    }
    let mid_abs = match anchor {
        HostFakeAnchor::MidSld => span.mid_sld_offset(buf),
        HostFakeAnchor::Mid => span.midpoint(),
        HostFakeAnchor::Host => span.start + 1,
    }
    .clamp(span.start + 1, span.end - 1);
    let fake_bytes = synthesize_same_length_host(span.len(), template_host);

    Some(HostFakeSplitPlan {
        prefix: buf[..span.start].to_vec(),
        fake_sni_exact_len: fake_bytes,
        real_sni_left: buf[span.start..mid_abs].to_vec(),
        real_sni_right: buf[mid_abs..span.end].to_vec(),
        suffix: buf[span.end..].to_vec(),
    })
}

/// Modifiers applied to a cloned fake TLS `ClientHello` while keeping exact byte length
/// for `vmsplice` TCP sequence alignment (`-Q` / `--tls-mod`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FakeTlsModOptions {
    pub orig: bool,
    pub rand: bool,
    pub dupsid: bool,
    pub grease: bool,
    pub padencap: bool,
    pub rndsni: bool,
    pub randext: bool,
}

fn next_xorshift64(state: &mut u64) -> u64 {
    let mut x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    x
}

// Both clone modes and HostFakeSplit must respect the original field width.
// Preserve the template when it fits. A shortened suffix may start on a dot.
fn fit_sni_width(width: usize, template: &str, mut letter: impl FnMut(usize) -> u8) -> Vec<u8> {
    let bytes = template.as_bytes();
    if bytes.len() >= width {
        let mut suffix = bytes[bytes.len() - width..].to_vec();
        if matches!(suffix.first(), Some(b'.' | b'-')) {
            suffix[0] = letter(0);
        }
        return suffix;
    }
    let mut out = Vec::with_capacity(width);
    let mut pad = width - bytes.len();
    if pad == 1 {
        out.push(letter(0));
    } else {
        while pad > 0 {
            // Leave at least two bytes for the next label, including its separator.
            let chunk = if pad == 65 { 63 } else { pad.min(64) };
            out.extend((0..chunk - 1).map(&mut letter));
            out.push(b'.');
            pad -= chunk;
        }
    }
    out.extend_from_slice(bytes);
    out
}

fn synthesize_random_subdomain_host(target_len: usize, base_host: &str, seed: u64) -> Vec<u8> {
    let mut s = seed ^ 0xD1B5_4A32_D192_ED03;
    if s == 0 {
        s = 0x94D0_49BB_1331_11EB;
    }
    let base = base_host.trim().trim_end_matches('.');
    let clean_base = if base.is_empty() { "google.com" } else { base };
    const HEX: &[u8] = b"0123456789abcdef";
    fit_sni_width(target_len, clean_base, |i| {
        if i == 0 { b's' } else { HEX[(next_xorshift64(&mut s) as usize) & 0x0F] }
    })
}

/// Clones a genuine TLS `ClientHello` with fine-grained decoy modifiers (`orig`, `rand`, `dupsid`,
/// `grease`, `padencap`, `rndsni`, `randext`) without altering `orig.len()` or TLS record headers.
/// Legacy `padencap` and `randext` normalize existing padding to zeros (RFC 7685 §3).
pub fn clone_tls_client_hello_with_mods(
    orig: &[u8],
    fake_sni: &str,
    seed: u64,
    mods: FakeTlsModOptions,
) -> Option<Vec<u8>> {
    let span = locate_tls_client_hello_sni(orig)?;
    if span.end > orig.len() || span.is_empty() {
        return None;
    }
    let mut out = orig.to_vec();
    let mut s = seed ^ 0x9E37_79B9_7F4A_7C15;
    if s == 0 {
        s = 0x517C_C1B7_2722_0A95;
    }

    if mods.rand && out.len() >= 43 {
        for b in &mut out[11..43] {
            *b = (next_xorshift64(&mut s) & 0xFF) as u8;
        }
    }

    // Mutate SessionID bytes safely in-place when `dupsid` is false & `rand` is set;
    // when `dupsid` is true, explicitly preserve the original SessionID bytes verbatim.
    if !mods.dupsid && mods.rand && out.len() > 44 {
        let sid_len = out[43] as usize;
        if sid_len > 0 && 44 + sid_len <= out.len() {
            for b in &mut out[44..44 + sid_len] {
                *b = (next_xorshift64(&mut s) & 0xFF) as u8;
            }
        }
    }

    let fake_bytes = if mods.rndsni {
        synthesize_random_subdomain_host(span.len(), fake_sni, next_xorshift64(&mut s))
    } else {
        synthesize_same_length_host(span.len(), fake_sni)
    };
    out[span.start..span.end].copy_from_slice(&fake_bytes);

    // Optional in-place decoy extension tweaks strictly preserving TLS framing length.
    if (mods.grease || mods.padencap || mods.randext) && out.len() >= 50 {
        let record_len = u16::from_be_bytes([out[3], out[4]]) as usize;
        let record_end = (5 + record_len).min(out.len());
        let hs_len = ((out[6] as usize) << 16) | ((out[7] as usize) << 8) | (out[8] as usize);
        let hs_end = (9 + hs_len).min(record_end);
        let mut pos = 43usize;
        if pos < hs_end {
            let sid_len = out[pos] as usize;
            pos = pos.saturating_add(1 + sid_len);
            if pos + 2 <= hs_end {
                let cs_len = u16::from_be_bytes([out[pos], out[pos + 1]]) as usize;
                let cs_start = pos + 2;
                let cs_end = cs_start.saturating_add(cs_len).min(hs_end);
                if mods.grease && cs_start + 2 <= cs_end {
                    let g = ((next_xorshift64(&mut s) as u8) & 0xF0) | 0x0A;
                    // Update first cipher suite slot to valid RFC 8701 GREASE pair (0x?a?a)
                    if (out[cs_start] & 0x0F) == 0x0A && out[cs_start] == out[cs_start + 1] {
                        out[cs_start] = g;
                        out[cs_start + 1] = g;
                    }
                }
                pos = cs_end;
                if pos + 1 <= hs_end {
                    let comp_len = out[pos] as usize;
                    pos = pos.saturating_add(1 + comp_len);
                    if pos + 2 <= hs_end {
                        let ext_total = u16::from_be_bytes([out[pos], out[pos + 1]]) as usize;
                        pos += 2;
                        let ext_end = pos.saturating_add(ext_total).min(hs_end);
                        while pos + 4 <= ext_end {
                            let ext_type = u16::from_be_bytes([out[pos], out[pos + 1]]);
                            let ext_len = u16::from_be_bytes([out[pos + 2], out[pos + 3]]) as usize;
                            let data_start = pos + 4;
                            // A record may end inside an extension. Never modify its prefix.
                            let data_end = data_start.saturating_add(ext_len);
                            if data_end > ext_end {
                                break;
                            }
                            if mods.grease
                                && (ext_type & 0x0F0F) == 0x0A0A
                                && (ext_type >> 8) == (ext_type & 0xFF)
                            {
                                let g = ((next_xorshift64(&mut s) as u8) & 0xF0) | 0x0A;
                                out[pos] = g;
                                out[pos + 1] = g;
                            } else if ext_type == 0x0015 && (mods.padencap || mods.randext) {
                                out[data_start..data_end].fill(0);
                            }
                            pos = data_end;
                        }
                    }
                }
            }
        }
    }

    Some(out)
}

fn synthesize_same_length_host(target_len: usize, template: &str) -> Vec<u8> {
    let clean_tpl = if template.is_empty() { "max.ru" } else { template };
    const LABELS: &[u8] = b"cdnstaticmedia";
    fit_sni_width(target_len, clean_tpl, |i| {
        if target_len == clean_tpl.len() + 1 { b'm' } else { LABELS[i % LABELS.len()] }
    })
}

/// Clones a genuine TLS `ClientHello` (preserving exact byte length, cipher suites, `SessionID`,
/// and PQ-TLS `X25519MLKEM768` extensions), randomizes the 32-byte `ClientHello.random`, and replaces
/// the `SNI` hostname in-place with an exact-length decoy domain so TCP sequence alignment for
/// `vmsplice` fake injection stays byte-identical.
pub fn clone_tls_client_hello_with_fake_sni(
    orig: &[u8],
    fake_sni: &str,
    seed: u64,
) -> Option<Vec<u8>> {
    let span = locate_tls_client_hello_sni(orig)?;
    if span.end > orig.len() || span.is_empty() {
        return None;
    }
    let mut out = orig.to_vec();
    let mut s = seed ^ 0x9E37_79B9_7F4A_7C15;
    if s == 0 {
        s = 0x517C_C1B7_2722_0A95;
    }
    for b in &mut out[11..43] {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        *b = (s & 0xFF) as u8;
    }
    let fake_bytes = synthesize_same_length_host(span.len(), fake_sni);
    out[span.start..span.end].copy_from_slice(&fake_bytes);
    Some(out)
}

/// Generates a clean-room RFC 8446 TLS 1.3 `ClientHello` decoy packet for `fake_sni`,
/// strictly capped at `max_len` bytes so fake injection never exceeds actual transmit slice length.
pub fn build_fake_tls_client_hello(fake_sni: &str, max_len: usize, seed: u64) -> Vec<u8> {
    let host_bytes = fake_sni.trim().as_bytes();
    let sni = if host_bytes.is_empty() {
        &b"max.ru"[..]
    } else {
        host_bytes
    };

    // Keep complete fields in a short synthetic record. Callers pad the
    // transmit buffer themselves when no complete template fits.
    const HEADERS: usize = 5 + 4 + 2 + 32 + 1 + 6 + 2 + 2;
    const VERSIONS: &[u8] = &[0x00, 0x2B, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03];
    const GROUPS: &[u8] = &[0x00, 0x0A, 0x00, 0x04, 0x00, 0x02, 0x00, 0x1D];
    const GREASE: &[u8] = &[0x1A, 0x1A, 0x00, 0x00];
    let required = HEADERS + 9 + sni.len();
    if required > max_len || sni.len() > 253 {
        return Vec::new();
    }
    let room = max_len - required;
    let mut exts = Vec::with_capacity(128);
    if room >= VERSIONS.len() + GROUPS.len() + GREASE.len() {
        exts.extend_from_slice(GREASE);
    }
    // server_name extension (0x0000)
    let sni_list_len = (3 + sni.len()) as u16;
    let sni_ext_len = 2 + sni_list_len;
    exts.extend_from_slice(&0x0000u16.to_be_bytes());
    exts.extend_from_slice(&sni_ext_len.to_be_bytes());
    exts.extend_from_slice(&sni_list_len.to_be_bytes());
    exts.push(0x00);
    exts.extend_from_slice(&(sni.len() as u16).to_be_bytes());
    exts.extend_from_slice(sni);
    if room >= VERSIONS.len() {
        exts.extend_from_slice(VERSIONS);
    }
    if room >= VERSIONS.len() + GROUPS.len() {
        exts.extend_from_slice(GROUPS);
    }
    let base_total = HEADERS + exts.len();
    let desired = max_len.min(1024);
    if desired > base_total + 4 {
        let pad_len = desired - base_total - 4;
        exts.extend_from_slice(&0x0015u16.to_be_bytes());
        exts.extend_from_slice(&(pad_len as u16).to_be_bytes());
        exts.resize(exts.len() + pad_len, 0x00);
    }

    let hs_body_len = 2 + 32 + 1 + 6 + 2 + 2 + exts.len();
    let rec_len = 4 + hs_body_len;

    let mut pkt = Vec::with_capacity(5 + rec_len);
    pkt.extend_from_slice(&[0x16, 0x03, 0x01]);
    pkt.extend_from_slice(&(rec_len as u16).to_be_bytes());
    pkt.push(0x01); // ClientHello
    pkt.extend_from_slice(&[
        ((hs_body_len >> 16) & 0xFF) as u8,
        ((hs_body_len >> 8) & 0xFF) as u8,
        (hs_body_len & 0xFF) as u8,
    ]);
    pkt.extend_from_slice(&[0x03, 0x03]);
    // Deterministic low-cost pseudo-random 32 bytes from seed
    let mut s = seed ^ 0xA5A5_5A5A_F0F0_0F0F;
    for _ in 0..32 {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        pkt.push((s & 0xFF) as u8);
    }
    pkt.push(0x00); // SessionID len 0
    pkt.extend_from_slice(&[0x00, 0x04, 0x13, 0x01, 0x13, 0x02]); // TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384
    pkt.extend_from_slice(&[0x01, 0x00]); // null compression
    pkt.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    pkt.extend_from_slice(&exts);

    debug_assert!(pkt.len() <= max_len);
    pkt
}

/// Builds a 1,820-byte RFC 8446 TLS 1.3 `ClientHello` for `sni_host` simulating a Chrome
/// post-quantum (`X25519MLKEM768` size) handshake so Autopilot can verify PQ-TLS ServerHello
/// survival directly against servers like Google/YouTube.
pub fn build_pq_tls_probe_client_hello(sni_host: &str, seed: u64) -> Vec<u8> {
    let host_bytes = sni_host.trim().trim_end_matches('.').as_bytes();
    let sni = if host_bytes.is_empty() {
        &b"www.youtube.com"[..]
    } else {
        host_bytes
    };

    let mut exts = Vec::with_capacity(1800);
    // Place RFC 7685 padding (0x0015) BEFORE server_name (0x0000) to faithfully match
    // Chrome post-quantum (X25519MLKEM768) late-SNI wire layout (sni.start > 1100).
    let mut non_pad_len = 0usize;
    non_pad_len += 4 + 2 + 3 + sni.len(); // server_name (0x0000)
    non_pad_len += 7; // supported_versions (0x002b)
    non_pad_len += 8; // supported_groups (0x000a)
    non_pad_len += 12; // signature_algorithms (0x000d)
    non_pad_len += 42; // key_share (0x0033)
    // 5 (record) + 4 (hs) + 2 (ver) + 32 (rand) + 1 (sid=0) + 8 (3 ciphers) + 2 (comp) + 2 (ext_len) = 56
    const TARGET_LEN: usize = 1_820;
    let base_total = 56 + non_pad_len;
    if TARGET_LEN > base_total + 4 {
        let pad_len = TARGET_LEN - base_total - 4;
        exts.extend_from_slice(&0x0015u16.to_be_bytes());
        exts.extend_from_slice(&(pad_len as u16).to_be_bytes());
        exts.resize(exts.len() + pad_len, 0x00);
    }
    // server_name (0x0000)
    let sni_list_len = (3 + sni.len()) as u16;
    let sni_ext_len = 2 + sni_list_len;
    exts.extend_from_slice(&0x0000u16.to_be_bytes());
    exts.extend_from_slice(&sni_ext_len.to_be_bytes());
    exts.extend_from_slice(&sni_list_len.to_be_bytes());
    exts.push(0x00);
    exts.extend_from_slice(&(sni.len() as u16).to_be_bytes());
    exts.extend_from_slice(sni);
    // supported_versions (0x002b) -> TLS 1.3 (0x0304)
    exts.extend_from_slice(&[0x00, 0x2B, 0x00, 0x03, 0x02, 0x03, 0x04]);
    // supported_groups (0x000a) -> x25519 (0x001d)
    exts.extend_from_slice(&[0x00, 0x0A, 0x00, 0x04, 0x00, 0x02, 0x00, 0x1D]);
    // signature_algorithms (0x000d)
    exts.extend_from_slice(&[
        0x00, 0x0D, 0x00, 0x08, 0x00, 0x06, 0x04, 0x03, 0x08, 0x04, 0x08, 0x07,
    ]);
    // key_share (0x0033) -> x25519 canonical generator u=9 (valid in rustls & BoringSSL)
    exts.extend_from_slice(&[0x00, 0x33, 0x00, 0x26, 0x00, 0x24, 0x00, 0x1D, 0x00, 0x20]);
    let mut x25519_key = [0u8; 32];
    x25519_key[0] = 9;
    exts.extend_from_slice(&x25519_key);

    let hs_body_len = 2 + 32 + 1 + 8 + 2 + 2 + exts.len();
    let rec_len = 4 + hs_body_len;
    let mut pkt = Vec::with_capacity(5 + rec_len);
    pkt.extend_from_slice(&[0x16, 0x03, 0x01]);
    pkt.extend_from_slice(&(rec_len as u16).to_be_bytes());
    pkt.push(0x01);
    pkt.extend_from_slice(&[
        ((hs_body_len >> 16) & 0xFF) as u8,
        ((hs_body_len >> 8) & 0xFF) as u8,
        (hs_body_len & 0xFF) as u8,
    ]);
    pkt.extend_from_slice(&[0x03, 0x03]);
    let mut s = seed ^ 0xA5A5_5A5A_F0F0_0F0F;
    if s == 0 {
        s = 0x517C_C1B7_2722_0A95;
    }
    for _ in 0..32 {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        pkt.push((s & 0xFF) as u8);
    }
    pkt.push(0x00); // SessionID len 0
    pkt.extend_from_slice(&[0x00, 0x06, 0x13, 0x01, 0x13, 0x02, 0x13, 0x03]);
    pkt.extend_from_slice(&[0x01, 0x00]);
    pkt.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    pkt.extend_from_slice(&exts);
    pkt
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerFirstReply {
    TlsServerHello,
    TlsAlert,
    HttpIspBlockOrRedirect,
    ApplicationBytes,
}

/// Classifies the first server response packet to trigger immediate cascade failover on
/// TLS fatal alerts (`0x15`) or injected ISP HTTP `302/307/403/451` block redirects.
pub fn classify_server_first_reply(buf: &[u8]) -> ServerFirstReply {
    if buf.len() >= 6 && buf[0] == 0x16 && buf[1] == 0x03 && buf[5] == 0x02 {
        return ServerFirstReply::TlsServerHello;
    }
    if buf.len() >= 7 && buf[0] == 0x15 && buf[1] == 0x03 {
        return ServerFirstReply::TlsAlert;
    }
    if buf.starts_with(b"HTTP/1.") && buf.len() >= 12 {
        let code = &buf[9..12];
        if matches!(code, b"301" | b"302" | b"307" | b"403" | b"451") {
            return ServerFirstReply::HttpIspBlockOrRedirect;
        }
    }
    ServerFirstReply::ApplicationBytes
}

/// Detects a 19-byte encrypted TLS 1.3 fatal alert sent right after a poisoned TTL-fake ServerHello
/// (optionally preceded by a 6-byte ChangeCipherSpec record).
pub fn is_tls13_post_hello_fatal_alert(buf: &[u8]) -> bool {
    let slice = if buf.len() == 25 && &buf[..6] == b"\x14\x03\x03\x00\x01\x01" {
        &buf[6..]
    } else {
        buf
    };
    slice.len() == 19
        && slice[0] == 0x17
        && slice[1] == 0x03
        && slice[2] == 0x03
        && slice[3] == 0x00
        && slice[4] == 0x13
}
