//! Bounds-checked RFC 1035 DNS wire parser, 0-ms response synthesizer (`A`, `NODATA`, `NXDOMAIN`),
//! and compression-preserving `A`-record reordering (`Lesson #63`).

use std::net::{Ipv4Addr, Ipv6Addr};

use crate::DNS_QTYPE_A;

const MAX_DNS_NAME_LEN: usize = 253;
const MAX_COMPRESSION_HOPS: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedDnsQuery {
    pub tx_id: u16,
    pub flags: u16,
    pub qname: String,
    pub qtype: u16,
    pub qclass: u16,
    pub question_end: usize,
}

impl ParsedDnsQuery {
    /// Validates that a DNS response belongs to this outstanding request.
    pub fn matches_reply(&self, pkt: &[u8]) -> bool {
        pkt.starts_with(&self.tx_id.to_be_bytes())
            && pkt.get(4..6) == Some(&[0, 1])
            && parse_dns_question(pkt, true).is_some_and(|reply| {
                reply.qname == self.qname
                    && reply.qtype == self.qtype
                    && reply.qclass == self.qclass
                    && (reply.flags & 0x7800) == (self.flags & 0x7800)
            })
    }
}

/// Parses the first question of a DNS wire request (`>= 17` bytes, `QR == 0`, `QDCOUNT >= 1`).
pub fn parse_dns_query(pkt: &[u8]) -> Option<ParsedDnsQuery> {
    parse_dns_question(pkt, false)
}

fn parse_dns_question(pkt: &[u8], is_reply: bool) -> Option<ParsedDnsQuery> {
    if pkt.len() < 17 {
        return None;
    }
    let tx_id = u16::from_be_bytes([pkt[0], pkt[1]]);
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    if ((flags & 0x8000) != 0) != is_reply {
        return None;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    if qdcount == 0 {
        return None;
    }
    let (qname, after_name) = decode_dns_name(pkt, 12)?;
    if after_name + 4 > pkt.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([pkt[after_name], pkt[after_name + 1]]);
    let qclass = u16::from_be_bytes([pkt[after_name + 2], pkt[after_name + 3]]);

    Some(ParsedDnsQuery {
        tx_id,
        flags,
        qname,
        qtype,
        qclass,
        question_end: after_name + 4,
    })
}

pub(crate) fn is_cacheable_dns_query(pkt: &[u8], question: &ParsedDnsQuery) -> bool {
    // This cache key only represents an ordinary recursive IN query.
    question.flags == 0x0100
        && question.qclass == 1
        && pkt[4..12] == [0, 1, 0, 0, 0, 0, 0, 0]
        && pkt.len() == question.question_end
}

pub(crate) struct DnsCacheTtls {
    pub(crate) lifetime_secs: u32,
    fields: Vec<(usize, u32)>,
}

impl DnsCacheTtls {
    pub(crate) fn age_reply(&self, reply: &mut [u8], elapsed_secs: u32) {
        for &(offset, ttl) in &self.fields {
            reply[offset..offset + 4].copy_from_slice(&ttl.saturating_sub(elapsed_secs).to_be_bytes());
        }
    }
}

/// Inspects a complete reply for whole-packet caching. OPT and transaction
/// signatures are request-specific and cannot be replayed for another query.
pub(crate) fn inspect_dns_reply_for_cache(
    pkt: &[u8],
    max_ttl_secs: u32,
) -> Option<(ParsedDnsQuery, DnsCacheTtls)> {
    let question = parse_dns_question(pkt, true)?;
    let rcode = question.flags & 0x000f;
    if question.flags & 0x7b10 != 0x0100 // Ordinary recursive QUERY, not truncated or CD.
        || !matches!(rcode, 0 | 3)
        || question.qclass != 1
        || pkt[4..6] != [0, 1]
    {
        return None;
    }
    let answer_count = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
    let authority_count = u16::from_be_bytes([pkt[8], pkt[9]]) as usize;
    let additional_count = u16::from_be_bytes([pkt[10], pkt[11]]) as usize;
    let authority_end = answer_count + authority_count;
    let mut pos = question.question_end;
    let mut fields = Vec::new();
    let mut answers_question = false;
    let mut has_negative_soa = false;
    let mut lifetime_secs = max_ttl_secs;
    for index in 0..authority_end + additional_count {
        let (owner, header) = decode_dns_name(pkt, pos)?;
        let rr = pkt.get(header..header + 10)?;
        let rr_type = u16::from_be_bytes([rr[0], rr[1]]);
        let rr_class = u16::from_be_bytes([rr[2], rr[3]]);
        let record_ttl = u32::from_be_bytes([rr[4], rr[5], rr[6], rr[7]]);
        let rdata_start = header + 10;
        let rdata_end = rdata_start + u16::from_be_bytes([rr[8], rr[9]]) as usize;
        pkt.get(rdata_start..rdata_end)?;
        // SIG/SIG(0), OPT, RRSIG, TKEY, and TSIG are outside whole-packet caching.
        if matches!(rr_type, 24 | 41 | 46 | 249 | 250)
            || rr_class != question.qclass
            || record_ttl > i32::MAX as u32
        {
            return None;
        }
        let mut ttl = record_ttl.min(max_ttl_secs);
        if index < answer_count {
            answers_question |= rr_type == question.qtype || question.qtype == 255;
        } else if index < authority_end && answer_count == 0 && rr_type == 6 {
            let owner_matches = owner.is_empty()
                || question.qname == owner
                || question.qname.strip_suffix(&owner).is_some_and(|prefix| prefix.ends_with('.'));
            if !owner_matches || has_negative_soa {
                return None;
            }
            // SOA RDATA ends with five u32 fields, the last of which is MINIMUM.
            let (_, after_mname) = decode_dns_name(pkt.get(..rdata_end)?, rdata_start)?;
            let (_, after_rname) = decode_dns_name(pkt.get(..rdata_end)?, after_mname)?;
            if after_rname + 20 != rdata_end {
                return None;
            }
            let minimum = u32::from_be_bytes(pkt[rdata_end - 4..rdata_end].try_into().ok()?);
            ttl = ttl.min(minimum);
            has_negative_soa = true;
        }
        lifetime_secs = lifetime_secs.min(ttl);
        fields.push((header + 4, ttl));
        pos = rdata_end;
    }
    let positive = rcode == 0 && answers_question;
    // Alias-only negative replies require following the alias chain to its SOA owner.
    let negative = answer_count == 0 && has_negative_soa;
    if pos != pkt.len() || lifetime_secs == 0 || !(positive || negative) {
        return None;
    }
    Some((question, DnsCacheTtls { lifetime_secs, fields }))
}

/// Encodes a standard recursive DNS wire query for `domain` and `qtype`.
pub fn build_dns_query(tx_id: u16, domain: &str, qtype: u16) -> Option<Vec<u8>> {
    let trimmed = domain.trim().trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > MAX_DNS_NAME_LEN {
        return None;
    }
    let mut pkt = Vec::with_capacity(32 + trimmed.len());
    pkt.extend_from_slice(&tx_id.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // RD = 1
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    pkt.extend_from_slice(&[0u8; 6]); // ANCOUNT, NSCOUNT, ARCOUNT = 0

    for label in trimmed.split('.') {
        let lb = label.as_bytes();
        if lb.is_empty() || lb.len() > 63 {
            return None;
        }
        pkt.push(lb.len() as u8);
        for &b in lb {
            pkt.push(b.to_ascii_lowercase());
        }
    }
    pkt.push(0x00);
    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
    Some(pkt)
}

/// Synthesizes a 0-ms `NOERROR` IPv4 `A` response preserving the original question bytes.
pub fn synthesize_ipv4_a_reply(
    query_pkt: &[u8],
    parsed: &ParsedDnsQuery,
    ipv4: Ipv4Addr,
    ttl_secs: u32,
) -> Vec<u8> {
    let q_end = parsed.question_end.min(query_pkt.len());
    let mut out = Vec::with_capacity(q_end + 16);
    out.extend_from_slice(&parsed.tx_id.to_be_bytes());
    let rd = parsed.flags & 0x0100;
    out.extend_from_slice(&(0x8080u16 | rd).to_be_bytes()); // QR=1, RA=1, RCODE=0
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    out.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT = 1
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
    out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT = 0
    out.extend_from_slice(&query_pkt[12..q_end]);

    // Answer RR pointing to QNAME at offset 12 (0xC00C)
    out.extend_from_slice(&[0xC0, 0x0C]);
    out.extend_from_slice(&DNS_QTYPE_A.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
    out.extend_from_slice(&ttl_secs.to_be_bytes());
    out.extend_from_slice(&4u16.to_be_bytes());
    out.extend_from_slice(&ipv4.octets());
    out
}

/// Synthesizes a 0-ms `NOERROR` empty answer (`ANCOUNT = 0`) forcing instant TCP/IPv4 fallback
/// on `HTTPS`/`SVCB` (QTYPE 65/64) and suppressed `AAAA` queries (`Lesson #12`).
pub fn synthesize_nodata_reply(query_pkt: &[u8], parsed: &ParsedDnsQuery) -> Vec<u8> {
    synthesize_empty_with_rcode(query_pkt, parsed, 0)
}

/// Synthesizes a 0-ms `NXDOMAIN` (`RCODE = 3`) response blocking DDR/DoH bypass probes (`MBC-003`).
pub fn synthesize_nxdomain_reply(query_pkt: &[u8], parsed: &ParsedDnsQuery) -> Vec<u8> {
    synthesize_empty_with_rcode(query_pkt, parsed, 3)
}

fn synthesize_empty_with_rcode(query_pkt: &[u8], parsed: &ParsedDnsQuery, rcode: u16) -> Vec<u8> {
    let q_end = parsed.question_end.min(query_pkt.len());
    let mut out = Vec::with_capacity(q_end);
    out.extend_from_slice(&parsed.tx_id.to_be_bytes());
    let rd = parsed.flags & 0x0100;
    out.extend_from_slice(&(0x8080u16 | rd | (rcode & 0x000F)).to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    out.extend_from_slice(&[0u8; 6]); // AN/NS/AR = 0
    out.extend_from_slice(&query_pkt[12..q_end]);
    out
}

/// Rewrites the 2-byte transaction ID of a cached DNS wire response in-place.
pub fn rewrite_tx_id(resp_pkt: &mut [u8], tx_id: u16) {
    if resp_pkt.len() >= 2 {
        let b = tx_id.to_be_bytes();
        resp_pkt[0] = b[0];
        resp_pkt[1] = b[1];
    }
}

/// Extracts all IPv4 `A` record addresses from the Answer section of a DNS wire response.
pub fn extract_ipv4_answers(resp_pkt: &[u8]) -> Vec<Ipv4Addr> {
    let offsets = locate_ipv4_rdata_offsets(resp_pkt);
    offsets
        .into_iter()
        .map(|off| {
            Ipv4Addr::new(
                resp_pkt[off],
                resp_pkt[off + 1],
                resp_pkt[off + 2],
                resp_pkt[off + 3],
            )
        })
        .collect()
}

/// Swaps the 4-byte `RDATA` of `preferred_ip` into the first `A` answer slot in-place,
/// preserving exact packet length and all RFC 1035 compression pointers (`Lesson #63`).
pub fn reorder_preferred_ipv4_in_place(resp_pkt: &mut [u8], preferred_ip: Ipv4Addr) -> bool {
    let offsets = locate_ipv4_rdata_offsets(resp_pkt);
    if offsets.len() < 2 {
        return false;
    }
    let target_octets = preferred_ip.octets();
    let Some(found_idx) = offsets
        .iter()
        .position(|&off| resp_pkt[off..off + 4] == target_octets)
    else {
        return false;
    };
    if found_idx == 0 {
        return false;
    }
    let first_off = offsets[0];
    let match_off = offsets[found_idx];
    let mut first_orig = [0u8; 4];
    first_orig.copy_from_slice(&resp_pkt[first_off..first_off + 4]);
    resp_pkt[first_off..first_off + 4].copy_from_slice(&target_octets);
    resp_pkt[match_off..match_off + 4].copy_from_slice(&first_orig);
    true
}

pub(crate) fn extract_ipv6_answers(packet: &[u8]) -> Vec<Ipv6Addr> {
    locate_address_offsets(packet, crate::DNS_QTYPE_AAAA, 16)
        .into_iter()
        .map(|offset| {
            let mut addr = [0; 16];
            addr.copy_from_slice(&packet[offset..offset + 16]);
            Ipv6Addr::from(addr)
        })
        .collect()
}

fn locate_ipv4_rdata_offsets(pkt: &[u8]) -> Vec<usize> {
    locate_address_offsets(pkt, DNS_QTYPE_A, 4)
}

fn locate_address_offsets(pkt: &[u8], record_type: u16, size: usize) -> Vec<usize> {
    if pkt.len() < 12 {
        return Vec::new();
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
    if ancount == 0 {
        return Vec::new();
    }
    let mut pos = 12usize;
    for _ in 0..qdcount {
        let Some(next) = skip_dns_name(pkt, pos) else {
            return Vec::new();
        };
        if next + 4 > pkt.len() {
            return Vec::new();
        }
        pos = next + 4;
    }
    let mut out = Vec::new();
    for _ in 0..ancount.min(64) {
        let Some(after_name) = skip_dns_name(pkt, pos) else {
            break;
        };
        if after_name + 10 > pkt.len() {
            break;
        }
        let rtype = u16::from_be_bytes([pkt[after_name], pkt[after_name + 1]]);
        let rclass = u16::from_be_bytes([pkt[after_name + 2], pkt[after_name + 3]]);
        let rdlen = u16::from_be_bytes([pkt[after_name + 8], pkt[after_name + 9]]) as usize;
        let rdata_start = after_name + 10;
        if rdata_start + rdlen > pkt.len() {
            break;
        }
        if rtype == record_type && rclass == 1 && rdlen == size {
            out.push(rdata_start);
        }
        pos = rdata_start + rdlen;
    }
    out
}

#[test]
fn encrypted_bootstrap_reads_only_complete_in_aaaa_answers() {
    let mut wire = build_dns_query(7, "example.com", crate::DNS_QTYPE_AAAA).unwrap();
    wire[2..4].copy_from_slice(&[0x81, 0x80]);
    wire[7] = 2;
    wire.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1]);
    let record = wire.len();
    wire.extend([0xc0, 12, 0, 28, 0, 1, 0, 0, 0, 60, 0, 16]);
    let v6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
    wire.extend(v6.octets());
    assert_eq!(extract_ipv6_answers(&wire), [v6]);
    assert_eq!(extract_ipv4_answers(&wire), [Ipv4Addr::new(192, 0, 2, 1)]);
    for n in 0..wire.len() {
        assert!(extract_ipv6_answers(&wire[..n]).is_empty());
    }
    for (offset, bad) in [(3, 1), (5, 3), (11, 15)] {
        let mut wrong = wire.clone();
        wrong[record + offset] = bad;
        assert!(extract_ipv6_answers(&wrong).is_empty());
    }
}

fn skip_dns_name(pkt: &[u8], mut pos: usize) -> Option<usize> {
    let mut steps = 0usize;
    while pos < pkt.len() && steps < 128 {
        steps += 1;
        let len = pkt[pos];
        if len == 0 {
            return Some(pos + 1);
        }
        if (len & 0xC0) == 0xC0 {
            return if pos + 2 <= pkt.len() {
                Some(pos + 2)
            } else {
                None
            };
        }
        if (len & 0xC0) != 0 {
            return None;
        }
        pos = pos.checked_add(1 + (len as usize))?;
    }
    None
}

fn decode_dns_name(pkt: &[u8], start: usize) -> Option<(String, usize)> {
    let mut out = String::with_capacity(32);
    let mut pos = start;
    let mut end_after_first = None;
    let mut hops = 0usize;

    loop {
        if pos >= pkt.len() {
            return None;
        }
        let len = pkt[pos];
        if len == 0 {
            let final_end = end_after_first.unwrap_or(pos + 1);
            return Some((out, final_end));
        }
        if (len & 0xC0) == 0xC0 {
            if pos + 1 >= pkt.len() || hops >= MAX_COMPRESSION_HOPS {
                return None;
            }
            if end_after_first.is_none() {
                end_after_first = Some(pos + 2);
            }
            let ptr = (((len & 0x3F) as usize) << 8) | (pkt[pos + 1] as usize);
            if ptr >= pos && hops == 0 && ptr >= start {
                return None; // Forward/self pointer loop guard
            }
            pos = ptr;
            hops += 1;
            continue;
        }
        if (len & 0xC0) != 0 {
            return None;
        }
        let label_len = len as usize;
        pos += 1;
        if pos + label_len > pkt.len() {
            return None;
        }
        if !out.is_empty() {
            out.push('.');
        }
        if out.len() + label_len > MAX_DNS_NAME_LEN {
            return None;
        }
        for &b in &pkt[pos..pos + label_len] {
            if !b.is_ascii() {
                return None;
            }
            out.push((b as char).to_ascii_lowercase());
        }
        pos += label_len;
    }
}
