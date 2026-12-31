//! Clean-room ByeDPI / ByeByeDPI / Flowseal-compatible CLI strategy parser, AST, offset resolver,
//! host/port target matcher, canonical DSL formatter, and genome compiler.

use std::sync::Arc;

use vela_proto::{HostFakeAnchor, SniSpan};

use crate::engine::DpiUserOverrides;
use crate::{DpiStrategyGenome, FakeTtlMode, SplitMode};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PosAnchor {
    Start,
    End,
    PacketMid,
    HostStart,
    HostSldStart,
    HostMidSld,
    HostEnd,
    HeaderEnd,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PosSpec {
    pub offset: i32,
    pub repeats: u8,
    pub skip: u16,
    pub anchor: PosAnchor,
}

impl Default for PosSpec {
    fn default() -> Self {
        Self {
            offset: 1,
            repeats: 1,
            skip: 0,
            anchor: PosAnchor::Start,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProtoMask {
    pub tls: bool,
    pub http: bool,
    pub udp: bool,
}

impl Default for ProtoMask {
    fn default() -> Self {
        Self {
            tls: true,
            http: true,
            udp: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HttpModFlags {
    pub host_case: bool,
    pub dom_case: bool,
    pub method_space: bool,
    pub unix_eol: bool,
    pub method_eol: bool,
}

impl HttpModFlags {
    pub fn any(self) -> bool {
        self.host_case || self.dom_case || self.method_space || self.unix_eol || self.method_eol
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AutoTriggerMask {
    pub torst: bool,
    pub redirect: bool,
    pub ssl_err: bool,
    pub conn: bool,
    pub none: bool,
}

impl AutoTriggerMask {
    pub fn blocks_failover(self) -> bool {
        self.none && !(self.torst || self.redirect || self.ssl_err || self.conn)
    }

    pub fn has_any(self) -> bool {
        self.torst || self.redirect || self.ssl_err || self.conn || self.none
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DesyncStep {
    TlsRec(PosSpec),
    Split(PosSpec),
    Disorder(PosSpec),
    Oob(PosSpec),
    Disoob(PosSpec),
    Fake(PosSpec),
    HostFakeSplit {
        fake_sni: Option<String>,
        disorder: bool,
        anchor: HostFakeAnchor,
        chunks: u8,
        nofake1: bool,
        nofake2: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustomGroupSpec {
    pub label: String,
    pub steps: Vec<DesyncStep>,
    pub proto: ProtoMask,
    pub host_filters: Vec<String>,
    pub port_filters: Vec<u16>,
    pub triggers: AutoTriggerMask,
    pub http_mod: HttpModFlags,
    pub oob_data: u8,
    pub fake_ttl: FakeTtlMode,
    pub disorder_ttl: Option<u8>,
    pub fake_offset: Option<PosSpec>,
    pub fake_sni: Option<String>,
    pub fake_tls_orig: bool,
    pub fake_tls_rand: bool,
    pub fake_tls_dupsid: bool,
    pub fake_tls_grease: bool,
    pub fake_tls_padencap: bool,
    pub fake_tls_rndsni: bool,
    pub fake_tls_randext: bool,
    pub anti_16kb_window: bool,
    pub wssize_clamp: Option<u32>,
    pub wssize_restore: Option<u32>,
    pub rcvbuf_init: Option<u32>,
    pub rcvbuf_restore: Option<u32>,
    pub drop_sack: Option<bool>,
    pub tiny_mss: bool,
    pub custom_mss: Option<u16>,
    pub no_tlsrec: bool,
    pub timeout_ms: Option<u64>,
    pub handshake_cap_bytes: Option<usize>,
    pub drop_quic: bool,
    pub quic_v2_upgrade: bool,
    pub quic_rand: bool,
    pub udp_fake_count: u8,
    pub auto_mode_swap: bool,
    pub circular: bool,
    pub circular_fails: u8,
    pub circular_cooldown_secs: u16,
    pub host_cache: Option<bool>,
    pub tls_minor_ver: Option<u8>,
}

impl CustomGroupSpec {
    pub fn new(idx: usize) -> Self {
        Self {
            label: format!("custom_g{idx}"),
            steps: Vec::new(),
            proto: ProtoMask::default(),
            host_filters: Vec::new(),
            port_filters: Vec::new(),
            triggers: AutoTriggerMask::default(),
            http_mod: HttpModFlags::default(),
            oob_data: b'!',
            fake_ttl: FakeTtlMode::None,
            disorder_ttl: None,
            fake_offset: None,
            fake_sni: None,
            fake_tls_orig: true,
            fake_tls_rand: true,
            fake_tls_dupsid: false,
            fake_tls_grease: false,
            fake_tls_padencap: false,
            fake_tls_rndsni: false,
            fake_tls_randext: false,
            anti_16kb_window: false,
            wssize_clamp: None,
            wssize_restore: None,
            rcvbuf_init: None,
            rcvbuf_restore: None,
            drop_sack: None,
            tiny_mss: false,
            custom_mss: None,
            no_tlsrec: false,
            timeout_ms: None,
            handshake_cap_bytes: None,
            drop_quic: false,
            quic_v2_upgrade: true,
            quic_rand: false,
            udp_fake_count: 0,
            auto_mode_swap: false,
            circular: false,
            circular_fails: 2,
            circular_cooldown_secs: 120,
            host_cache: None,
            tls_minor_ver: None,
        }
    }

    pub fn has_actions(&self) -> bool {
        !self.steps.is_empty()
            || self.http_mod.any()
            || self.anti_16kb_window
            || self.rcvbuf_init.is_some()
            || self.drop_sack.is_some()
            || self.tiny_mss
            || self.drop_quic
            || self.udp_fake_count > 0
            || self.quic_rand
            || self.tls_minor_ver.is_some()
    }

    pub fn uses_fake(&self) -> bool {
        !matches!(self.fake_ttl, FakeTtlMode::None)
            || self
                .steps
                .iter()
                .any(|s| matches!(s, DesyncStep::Fake(_) | DesyncStep::HostFakeSplit { .. }))
    }

    pub fn uses_oob(&self) -> bool {
        self.steps
            .iter()
            .any(|s| matches!(s, DesyncStep::Oob(_) | DesyncStep::Disoob(_)))
    }

    pub fn uses_low_ttl_disorder(&self) -> bool {
        self.steps.iter().any(|s| {
            matches!(
                s,
                DesyncStep::Disorder(_)
                    | DesyncStep::Disoob(_)
                    | DesyncStep::HostFakeSplit { disorder: true, .. }
            )
        })
    }

    pub fn has_tlsrec(&self) -> bool {
        !self.no_tlsrec
            && self
                .steps
                .iter()
                .any(|s| matches!(s, DesyncStep::TlsRec(_)))
    }

    pub fn primary_split_mode(&self) -> SplitMode {
        if self.steps.iter().any(|s| matches!(s, DesyncStep::Fake(_))) {
            SplitMode::FullFakeChameleon
        } else if self
            .steps
            .iter()
            .any(|s| matches!(s, DesyncStep::HostFakeSplit { .. }))
        {
            SplitMode::HostFakeSplitMidSld
        } else if self.steps.iter().any(|s| matches!(s, DesyncStep::Disoob(_))) {
            SplitMode::DisoobLowTtl
        } else if self.steps.iter().any(|s| matches!(s, DesyncStep::Oob(_))) {
            SplitMode::OobSplitDisorder
        } else if self
            .steps
            .iter()
            .any(|s| matches!(s, DesyncStep::Disorder(_)))
        {
            SplitMode::PureDisorderS3
        } else if self.tiny_mss {
            SplitMode::TinyMssMultiRec
        } else {
            SplitMode::FlowsealMultiRecSplit
        }
    }

    /// Returns true if this group applies to the given destination port, hostname, and protocol.
    pub fn matches_target(
        &self,
        dst_port: u16,
        host: Option<&str>,
        is_tls: bool,
        is_http: bool,
    ) -> bool {
        if is_tls && !self.proto.tls {
            return false;
        }
        if is_http && !self.proto.http {
            return false;
        }
        if !self.port_filters.is_empty() && !self.port_filters.contains(&dst_port) {
            return false;
        }
        if !self.host_filters.is_empty() {
            let Some(raw_host) = host else {
                return false;
            };
            let clean = raw_host.trim().trim_end_matches('.').to_ascii_lowercase();
            let matched = self.host_filters.iter().any(|pat| {
                clean == *pat
                    || (clean.len() > pat.len()
                        && clean.ends_with(pat)
                        && clean.as_bytes()[clean.len() - pat.len() - 1] == b'.')
            });
            if !matched {
                return false;
            }
        }
        true
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedStrategyDsl {
    pub groups: Vec<CustomGroupSpec>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct StrategyInspection {
    pub groups: usize,
    pub accepted: Vec<String>,
    pub effective: Vec<Vec<String>>,
    pub inactive: Vec<String>,
    pub http_replacements: Vec<HttpModReplacement>,
    pub warnings: Vec<String>,
    pub error: Option<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct HttpModReplacement {
    pub group: usize,
    pub option: String,
    pub removed: Vec<&'static str>,
}

#[derive(Default)]
struct InspectionTrace {
    accepted: Vec<(usize, String)>,
    udp_options: Vec<(usize, String)>,
    http_replacements: Vec<HttpModReplacement>,
    warnings: Vec<String>,
}

/// Inspects the same input parser used at runtime, without applying the strategy.
pub fn inspect_byedpi_strategy(raw: &str) -> StrategyInspection {
    let mut trace = InspectionTrace::default();
    let parsed = parse_byedpi_strategy_inner(raw, Some(&mut trace));
    let mut inspection = StrategyInspection {
        warnings: trace.warnings,
        ..StrategyInspection::default()
    };
    match parsed {
        Ok(parsed) => {
            inspection.groups = parsed.groups.len();
            let udp_group = if parsed.groups.iter().any(|group| group.drop_quic) {
                None
            } else {
                select_udp_decoy_group(parsed.groups.iter())
            };
            inspection.effective = parsed.groups.iter().map(|group| {
                describe_effective_group(group, udp_group.is_some_and(|active| std::ptr::eq(active, group)))
            }).collect();
            inspection.http_replacements = trace
                .http_replacements
                .into_iter()
                .filter(|entry| entry.group <= inspection.groups)
                .collect();
            for (group_index, option) in trace.accepted {
                if group_index < inspection.groups {
                    inspection.accepted.push(option);
                } else {
                    inspection.warnings.push(format!(
                        "{option}: ignored because its group has no actions"
                    ));
                }
            }
            for (group_index, option) in trace.udp_options {
                if parsed.groups.get(group_index).is_some_and(|group| {
                    udp_group.is_some_and(|active| std::ptr::eq(active, group))
                }) {
                    inspection.accepted.push(option);
                } else {
                    inspection.inactive.push(option);
                }
            }
            for warning in parsed.warnings {
                if !inspection.warnings.contains(&warning) {
                    inspection.warnings.push(warning);
                }
            }
        }
        Err(error) => {
            inspection.error = Some(error);
            inspection.inactive = trace.udp_options.into_iter().map(|(_, option)| option).collect();
        }
    }
    inspection
}

/// Domain rules cannot be applied to this outer-header-only UDP classification.
pub fn select_udp_decoy_group<'a>(
    groups: impl IntoIterator<Item = &'a CustomGroupSpec>,
) -> Option<&'a CustomGroupSpec> {
    groups.into_iter().find(|group| {
        (group.udp_fake_count > 0 || group.quic_rand)
            && group.host_filters.is_empty()
            && (group.port_filters.is_empty() || group.port_filters.contains(&443))
            && (group.proto == ProtoMask::default() || group.proto.udp)
    })
}

fn describe_effective_group(group: &CustomGroupSpec, udp_applies: bool) -> Vec<String> {
    let defaults = CustomGroupSpec::new(0);
    let mut values = Vec::new();
    // Report the final parsed settings rather than the tokens that wrote them.
    // Flow-dependent values and Android socket limits are determined later.
    macro_rules! changed {
        ($($field:ident),* $(,)?) => {
            $(
                if group.$field != defaults.$field {
                    values.push(format!("{} = {:?}", stringify!($field), group.$field));
                }
            )*
        };
    }
    macro_rules! optional {
        ($($field:ident),* $(,)?) => {
            $(
                if let Some(value) = &group.$field {
                    values.push(format!("{} = {value}", stringify!($field)));
                }
            )*
        };
    }
    changed!(
        steps, proto, host_filters, port_filters, triggers, http_mod,
        oob_data, fake_ttl, fake_offset, fake_tls_orig, fake_tls_rand,
        fake_tls_dupsid, fake_tls_grease, fake_tls_padencap, fake_tls_rndsni,
        fake_tls_randext, anti_16kb_window, tiny_mss, no_tlsrec, drop_quic,
        quic_v2_upgrade, auto_mode_swap, circular,
        circular_fails, circular_cooldown_secs,
    );
    optional!(
        disorder_ttl, fake_sni, wssize_clamp, wssize_restore, rcvbuf_init,
        rcvbuf_restore, drop_sack, custom_mss, timeout_ms, handshake_cap_bytes,
        host_cache, tls_minor_ver,
    );
    if udp_applies {
        changed!(udp_fake_count, quic_rand);
    }
    values
}

fn inspect_http_mod_replacement(
    trace: &mut InspectionTrace,
    input: &[String],
    group_index: usize,
    before: HttpModFlags,
    after: HttpModFlags,
) {
    let removed: Vec<_> = [
        ("hostcase", before.host_case, after.host_case),
        ("domcase", before.dom_case, after.dom_case),
        ("methodspace", before.method_space, after.method_space),
        ("unixeol", before.unix_eol, after.unix_eol),
        ("methodeol", before.method_eol, after.method_eol),
    ]
    .into_iter()
    .filter_map(|(name, was_set, is_set)| (was_set && !is_set).then_some(name))
    .collect();
    if !removed.is_empty() {
        trace.http_replacements.push(HttpModReplacement {
            group: group_index + 1,
            option: input.join(" "),
            removed,
        });
    }
}

fn inspect_option(
    trace: &mut InspectionTrace,
    input: &[String],
    group_index: usize,
    changed: bool,
    warnings: &[String],
) {
    if changed {
        trace.accepted.push((group_index, input.join(" ")));
    } else if warnings.is_empty() {
        trace.warnings.push(format!(
            "{}: no change (missing/invalid value, compatibility marker, or repeated setting)",
            input[0],
        ));
    }
    trace.warnings.extend_from_slice(warnings);
}

/// Tokenizes a ByeDPI command-line string honoring whitespace, single quotes, and double quotes.
pub fn tokenize_args(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut escaped = false;

    for ch in raw.chars() {
        if escaped {
            cur.push(ch);
            escaped = false;
            continue;
        }
        if let Some(q) = quote {
            if ch == '\\' && q == '"' {
                escaped = true;
            } else if ch == q {
                quote = None;
            } else {
                cur.push(ch);
            }
            continue;
        }
        match ch {
            '\'' | '"' => quote = Some(ch),
            '\\' => escaped = true,
            c if c.is_whitespace() => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            other => cur.push(other),
        }
    }
    if escaped {
        cur.push('\\');
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// Parses ByeDPI `offset[:repeats[:skip]][+flags]` or symbolic aliases (`midsld`, `endsld`,
/// `host`, `endhost`, `sniext`, optionally with `+N` / `-N` adjustments).
pub fn parse_pos_spec(raw: &str) -> Result<PosSpec, String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        return Err("empty position spec".to_owned());
    }

    for (alias, anchor, base_off) in [
        ("midsld", PosAnchor::HostMidSld, 0i32),
        ("endsld", PosAnchor::HostEnd, -4i32),
        ("endhost", PosAnchor::HostEnd, 0i32),
        ("sniext", PosAnchor::HostStart, 1i32),
        ("host", PosAnchor::HostStart, 0i32),
    ] {
        if let Some(rest) = trimmed.strip_prefix(alias) {
            if rest.is_empty() {
                return Ok(PosSpec {
                    offset: base_off,
                    repeats: 1,
                    skip: 0,
                    anchor,
                });
            }
            if rest.starts_with('+') || rest.starts_with('-') {
                let delta = rest
                    .parse::<i32>()
                    .map_err(|_| format!("invalid symbolic offset '{raw}'"))?;
                return Ok(PosSpec {
                    offset: base_off.saturating_add(delta),
                    repeats: 1,
                    skip: 0,
                    anchor,
                });
            }
        }
    }

    let (num_part, flags_part) = if let Some(plus_idx) = trimmed.find('+') {
        (&trimmed[..plus_idx], &trimmed[plus_idx + 1..])
    } else {
        (trimmed.as_str(), "")
    };

    let mut parts = num_part.split(':');
    let off_str = parts.next().unwrap_or("");
    let offset = off_str
        .parse::<i32>()
        .map_err(|_| format!("invalid position offset '{raw}'"))?;
    let repeats = match parts.next() {
        Some(r) if !r.is_empty() => r
            .parse::<u8>()
            .map_err(|_| format!("invalid repeats in '{raw}'"))?
            .clamp(1, 16),
        _ => 1,
    };
    let skip = match parts.next() {
        Some(s) if !s.is_empty() => s
            .parse::<u16>()
            .map_err(|_| format!("invalid skip in '{raw}'"))?
            .min(1024),
        _ => 0,
    };

    let mut anchor = if offset < 0 {
        PosAnchor::End
    } else {
        PosAnchor::Start
    };
    if !flags_part.is_empty() {
        anchor = parse_pos_flags(flags_part)?;
    }

    Ok(PosSpec {
        offset,
        repeats,
        skip,
        anchor,
    })
}

fn parse_pos_flags(flags: &str) -> Result<PosAnchor, String> {
    match flags {
        "sm" | "sl" | "m" | "midsld" | "hm" => Ok(PosAnchor::HostMidSld),
        "sd" => Ok(PosAnchor::HostSldStart),
        "nm" => Ok(PosAnchor::PacketMid),
        "se" | "e" | "endhost" => Ok(PosAnchor::HostEnd),
        "s" | "h" | "host" => Ok(PosAnchor::HostStart),
        "he" => Ok(PosAnchor::HeaderEnd),
        "n" => Ok(PosAnchor::End),
        _ => {
            if flags.contains("nm") {
                Ok(PosAnchor::PacketMid)
            } else if flags.contains("sl") || flags.contains("sm") || flags.contains("hm") {
                Ok(PosAnchor::HostMidSld)
            } else if flags.contains("sd") {
                Ok(PosAnchor::HostSldStart)
            } else if flags.contains("se") {
                Ok(PosAnchor::HostEnd)
            } else if flags.contains("he") {
                Ok(PosAnchor::HeaderEnd)
            } else if flags.contains('s') || flags.contains('h') {
                Ok(PosAnchor::HostStart)
            } else if flags.contains('m') {
                Ok(PosAnchor::HostMidSld)
            } else if flags.contains('e') {
                Ok(PosAnchor::HostEnd)
            } else if flags.contains('n') {
                Ok(PosAnchor::End)
            } else {
                Err(format!("unknown position anchor '+{flags}'"))
            }
        }
    }
}

/// Resolves a `PosSpec` into strictly in-bounds (`1..len`) byte offsets, honoring `repeats` & `skip`.
pub fn resolve_pos_offsets(
    len: usize,
    host_span: Option<SniSpan>,
    header_end: usize,
    spec: &PosSpec,
) -> Vec<usize> {
    if len < 2 {
        return Vec::new();
    }
    let max_cut = len - 1;
    let base_opt: Option<i64> = match spec.anchor {
        PosAnchor::Start => Some(0),
        PosAnchor::End => Some(len as i64),
        PosAnchor::PacketMid => Some((len / 2) as i64),
        PosAnchor::HostStart | PosAnchor::HostSldStart => host_span.map(|s| s.start as i64),
        PosAnchor::HostEnd => host_span.map(|s| s.end as i64),
        PosAnchor::HostMidSld => host_span.map(|s| s.midpoint() as i64),
        PosAnchor::HeaderEnd => Some(header_end.min(max_cut) as i64),
    };
    let Some(base) = base_opt else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(spec.repeats as usize);
    let step = spec.skip as i64;
    for i in 0..(spec.repeats as i64) {
        let candidate = base + (spec.offset as i64) + i * step;
        if candidate >= 1 && candidate <= max_cut as i64 {
            let cut = candidate as usize;
            if out.last().copied() != Some(cut) {
                out.push(cut);
            }
        }
        if step == 0 {
            break;
        }
    }
    out
}

/// Resolves a `PosSpec` with packet bytes available so `+sm`/`+sl`/`midsld` and `+sd` use true SLD offsets.
pub fn resolve_pos_offsets_for_payload(
    payload: &[u8],
    host_span: Option<SniSpan>,
    header_end: usize,
    spec: &PosSpec,
) -> Vec<usize> {
    if matches!(spec.anchor, PosAnchor::HostMidSld | PosAnchor::HostSldStart)
        && let Some(s) = host_span
    {
        let anchor_pos = if spec.anchor == PosAnchor::HostMidSld {
            s.mid_sld_offset(payload)
        } else {
            s.sld_start_offset(payload)
        };
        let synthetic = SniSpan {
            start: anchor_pos,
            end: anchor_pos,
        };
        let adjusted = PosSpec {
            anchor: PosAnchor::HostStart,
            ..*spec
        };
        return resolve_pos_offsets(payload.len(), Some(synthetic), header_end, &adjusted);
    }
    resolve_pos_offsets(payload.len(), host_span, header_end, spec)
}

fn parse_auto_triggers(raw: &str) -> AutoTriggerMask {
    let mut mask = AutoTriggerMask::default();
    let lower = raw.trim().to_ascii_lowercase();
    if lower.is_empty() {
        mask.torst = true;
        mask.redirect = true;
        mask.ssl_err = true;
        return mask;
    }
    for tok in lower.split([',', '|', '+']) {
        match tok.trim() {
            "t" | "torst" | "rst" | "timeout" => mask.torst = true,
            "r" | "redirect" | "redir" => mask.redirect = true,
            "s" | "ssl" | "ssl_err" | "alert" => mask.ssl_err = true,
            "c" | "conn" => mask.conn = true,
            "n" | "none" => mask.none = true,
            "" => {}
            _ => {
                for ch in tok.chars() {
                    match ch {
                        't' => mask.torst = true,
                        'r' => mask.redirect = true,
                        's' => mask.ssl_err = true,
                        'c' => mask.conn = true,
                        'n' => mask.none = true,
                        _ => {}
                    }
                }
            }
        }
    }
    mask
}

fn parse_proto_mask(raw: &str) -> ProtoMask {
    let mut mask = ProtoMask {
        tls: false,
        http: false,
        udp: false,
    };
    let lower = raw.trim().to_ascii_lowercase();
    for tok in lower.split([',', '|', '+']) {
        match tok.trim() {
            "t" | "tls" | "https" | "tls_client_hello" => mask.tls = true,
            "h" | "http" | "http_req" => mask.http = true,
            "u" | "udp" | "q" | "quic" | "quic_initial" | "d" | "discord" | "s" | "stun" | "w"
            | "wg" | "wireguard" | "l" | "dtls" => mask.udp = true,
            "i" | "ipv4" => {
                mask.tls = true;
                mask.http = true;
            }
            "" => {}
            other => {
                for ch in other.chars() {
                    match ch {
                        't' => mask.tls = true,
                        'h' => mask.http = true,
                        'u' | 'q' | 'd' | 's' | 'w' | 'l' => mask.udp = true,
                        'i' => {
                            mask.tls = true;
                            mask.http = true;
                        }
                        _ => {}
                    }
                }
            }
        }
    }
    if !mask.tls && !mask.http && !mask.udp {
        ProtoMask::default()
    } else {
        mask
    }
}

fn parse_host_filters(raw: &str, grp: &mut CustomGroupSpec) {
    for tok in raw.split([',', ';', ' ']) {
        let mut clean = tok.trim().trim_end_matches('.').to_ascii_lowercase();
        if let Some(stripped) = clean.strip_prefix("*.") {
            clean = stripped.to_owned();
        }
        if !clean.is_empty() && !grp.host_filters.contains(&clean) && grp.host_filters.len() < 32 {
            grp.host_filters.push(clean);
        }
    }
}

fn parse_port_filters(raw: &str, grp: &mut CustomGroupSpec) {
    for tok in raw.split([',', ';']) {
        let t = tok.trim();
        if let Some((a, b)) = t.split_once('-') {
            if let (Ok(lo), Ok(hi)) = (a.trim().parse::<u16>(), b.trim().parse::<u16>()) {
                let start = lo.min(hi).max(1);
                let end = lo.max(hi);
                // Cap range expansion tightly to prevent abusive inputs
                for p in start..=end.min(start.saturating_add(15)) {
                    if !grp.port_filters.contains(&p) && grp.port_filters.len() < 32 {
                        grp.port_filters.push(p);
                    }
                }
            }
        } else if let Ok(p) = t.parse::<u16>()
            && p >= 1
            && !grp.port_filters.contains(&p)
            && grp.port_filters.len() < 32
        {
            grp.port_filters.push(p);
        }
    }
}

fn parse_http_mods(raw: &str) -> HttpModFlags {
    let mut m = HttpModFlags::default();
    let lower = raw.trim().to_ascii_lowercase();
    for tok in lower.split([',', '|', '+']) {
        match tok.trim() {
            "h" | "hostcase" => m.host_case = true,
            "d" | "domcase" => m.dom_case = true,
            "r" | "methodspace" => m.method_space = true,
            "e" | "unixeol" => m.unix_eol = true,
            "methodeol" => m.method_eol = true,
            "" => {}
            other => {
                for ch in other.chars() {
                    match ch {
                        'h' => m.host_case = true,
                        'd' => m.dom_case = true,
                        'r' => m.method_space = true,
                        'e' => m.unix_eol = true,
                        _ => {}
                    }
                }
            }
        }
    }
    m
}

fn parse_autottl_spec(raw: &str) -> Result<FakeTtlMode, String> {
    let clean = raw.trim();
    if clean.is_empty() {
        return Ok(FakeTtlMode::AutoTtl {
            delta: 2,
            min_ttl: 3,
            max_ttl: 5,
        });
    }
    let (delta_s, range_s) = if let Some((d, r)) = clean.split_once(':') {
        (d, Some(r))
    } else {
        (clean, None)
    };
    let delta = delta_s
        .trim()
        .parse::<u8>()
        .map_err(|_| format!("invalid autottl delta '{raw}'"))?
        .clamp(1, 8);
    let (min_ttl, max_ttl) = if let Some(r) = range_s {
        if let Some((a, b)) = r.split_once('-') {
            let lo = a.trim().parse::<u8>().unwrap_or(2).clamp(1, 12);
            let hi = b.trim().parse::<u8>().unwrap_or(5).clamp(lo, 16);
            (lo, hi)
        } else {
            let v = r.trim().parse::<u8>().unwrap_or(5).clamp(1, 16);
            (v.min(3), v.max(2))
        }
    } else {
        (2, 5)
    };
    Ok(FakeTtlMode::AutoTtl {
        delta,
        min_ttl,
        max_ttl,
    })
}

fn parse_oob_byte(raw: &str) -> u8 {
    let s = raw.trim();
    if let Some(hex) = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .or_else(|| s.strip_prefix("\\x"))
        .or_else(|| s.strip_prefix("\\X"))
        && let Ok(v) = u8::from_str_radix(hex, 16)
    {
        return v;
    }
    match s {
        "\\0" => 0,
        "\\n" => b'\n',
        "\\r" => b'\r',
        "\\t" => b'\t',
        _ => s.bytes().next().unwrap_or(b'!'),
    }
}

fn normalize_fake_sni_token(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("{sni}") {
        "www.google.com".to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn parse_fake_tls_mods(raw: &str, grp: &mut CustomGroupSpec) {
    let lower = raw.trim().to_ascii_lowercase();
    for tok in lower.split([',', '|', '+']) {
        let t = tok.trim();
        if let Some(sni) = t.strip_prefix("sni=") {
            if !sni.trim().is_empty() {
                grp.fake_sni = Some(normalize_fake_sni_token(sni));
            }
            continue;
        }
        if t.starts_with("msize=") {
            continue;
        }
        match t {
            "orig" | "o" => grp.fake_tls_orig = true,
            "none" => {
                grp.fake_tls_orig = false;
                grp.fake_tls_rand = false;
            }
            "rand" | "rnd" | "r" => grp.fake_tls_rand = true,
            "dupsid" | "d" => grp.fake_tls_dupsid = true,
            "hostfake" | "h" => grp.fake_tls_orig = true,
            "grease" | "g" => grp.fake_tls_grease = true,
            "padencap" | "p" => {
                grp.fake_tls_orig = true;
                grp.fake_tls_padencap = true;
            }
            "rndsni" => grp.fake_tls_rndsni = true,
            "randext" => grp.fake_tls_randext = true,
            "" => {}
            other if other.len() > 1 && other.chars().all(|c| matches!(c, 'o' | 'r' | 'd' | 'h' | 'g' | 'p')) => {
                for ch in other.chars() {
                    match ch {
                        'o' | 'h' => grp.fake_tls_orig = true,
                        'r' => grp.fake_tls_rand = true,
                        'd' => grp.fake_tls_dupsid = true,
                        'g' => grp.fake_tls_grease = true,
                        'p' => {
                            grp.fake_tls_orig = true;
                            grp.fake_tls_padencap = true;
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
}

fn parse_wssize_value(raw: &str, grp: &mut CustomGroupSpec, warnings: &mut Vec<String>) {
    grp.anti_16kb_window = true;
    let clean = raw.trim();
    if clean.is_empty() {
        return;
    }
    if let Some((a, b)) = clean.split_once(':') {
        let clamp = a.trim().parse::<u32>().unwrap_or(0);
        let restore = b.trim().parse::<u32>().unwrap_or(0);
        if clamp <= 30 && restore <= 32 {
            // Zapret-style `--wssize 1:6` (window=1, scale=6) auto-adapted for non-root Android
            grp.wssize_clamp = Some(1_024);
            grp.wssize_restore = Some(2_097_152);
            let msg = format!(
                "--wssize {clean} adapted to --wssize 1024:2097152 for non-root Android"
            );
            if !warnings.contains(&msg) {
                warnings.push(msg);
            }
        } else {
            grp.wssize_clamp = Some(clamp.clamp(512, 65_536));
            grp.wssize_restore = Some(if restore >= 65_536 {
                restore.min(16_777_216)
            } else {
                2_097_152
            });
        }
    } else if let Ok(clamp) = clean.parse::<u32>() {
        if clamp <= 30 {
            grp.wssize_clamp = Some(1_024);
            grp.wssize_restore = Some(2_097_152);
            let msg = format!(
                "--wssize {clean} adapted to --wssize 1024:2097152 for non-root Android"
            );
            if !warnings.contains(&msg) {
                warnings.push(msg);
            }
        } else {
            grp.wssize_clamp = Some(clamp.clamp(512, 65_536));
            grp.wssize_restore = Some(2_097_152);
        }
    }
}

fn parse_rcvbuf_value(raw: &str, grp: &mut CustomGroupSpec) {
    let clean = raw.trim();
    if let Some((a, b)) = clean.split_once(':') {
        if let Ok(init) = a.trim().parse::<u32>() {
            grp.rcvbuf_init = Some(init.clamp(256, 1_048_576));
        }
        if let Ok(restore) = b.trim().parse::<u32>() {
            grp.rcvbuf_restore = Some(restore.clamp(65_536, 4_194_304));
        }
    } else if let Ok(init) = clean.parse::<u32>() {
        grp.rcvbuf_init = Some(init.clamp(256, 1_048_576));
        grp.rcvbuf_restore = Some(262_144);
    }
}

fn parse_timeout_spec(raw: &str, grp: &mut CustomGroupSpec) {
    let clean = raw.trim();
    let parts: Vec<&str> = clean.split(':').collect();
    if let Some(sec_str) = parts.first()
        && let Ok(secs) = sec_str.trim().parse::<f64>()
        && secs.is_finite()
        && secs > 0.0
    {
        grp.timeout_ms = Some(((secs * 1_000.0).round() as u64).clamp(300, 15_000));
    }
    if let Some(cap_str) = parts.last()
        && parts.len() >= 2
        && let Ok(cap) = cap_str.trim().parse::<usize>()
        && cap >= 512
    {
        grp.handshake_cap_bytes = Some(cap.min(65_536));
    }
}

fn is_pos_token(s: &str) -> bool {
    let lower = s.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    let first = lower.as_bytes()[0];
    first.is_ascii_digit()
        || (first == b'-' && lower.len() >= 2 && lower.as_bytes()[1].is_ascii_digit())
        || matches!(
            lower.as_str(),
            "midsld" | "endsld" | "host" | "endhost" | "sniext"
        )
        || lower.starts_with("midsld+")
        || lower.starts_with("midsld-")
        || lower.starts_with("endsld+")
        || lower.starts_with("endsld-")
        || lower.starts_with("sniext+")
        || lower.starts_with("sniext-")
        || lower.starts_with("host+")
        || lower.starts_with("host-")
        || lower.starts_with("endhost+")
        || lower.starts_with("endhost-")
}

/// Parses a ByeDPI / ByeByeDPI / Flowseal-compatible CLI strategy string into ordered
/// `CustomGroupSpec` entries plus non-fatal warnings for unsupported root/WinDivert flags.
pub fn parse_byedpi_strategy(raw: &str) -> Result<ParsedStrategyDsl, String> {
    parse_byedpi_strategy_inner(raw, None)
}

fn parse_byedpi_strategy_inner(
    raw: &str,
    mut inspection: Option<&mut InspectionTrace>,
) -> Result<ParsedStrategyDsl, String> {
    let tokens = tokenize_args(raw);
    if tokens.is_empty() {
        return Err("strategy is empty".to_owned());
    }

    let mut groups: Vec<CustomGroupSpec> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    let mut cur = CustomGroupSpec::new(0);
    let mut i = 0usize;

    let push_warning = |ws: &mut Vec<String>, msg: String| {
        if !ws.contains(&msg) {
            ws.push(msg);
        }
    };

    let flush_group = |groups: &mut Vec<CustomGroupSpec>,
                       cur: &mut CustomGroupSpec,
                       triggers: AutoTriggerMask,
                       ws: &mut Vec<String>| {
        if cur.circular && cur.auto_mode_swap {
            cur.auto_mode_swap = false;
            let msg = "--circular conflicts with -Ls; ignoring -Ls".to_owned();
            if !ws.contains(&msg) {
                ws.push(msg);
            }
        }
        if cur.has_actions() {
            cur.triggers = triggers;
            let next_idx = groups.len() + 1;
            let mut finished = std::mem::replace(cur, CustomGroupSpec::new(next_idx));
            if finished.steps.iter().any(|s| matches!(s, DesyncStep::Fake(_)))
                && matches!(finished.fake_ttl, FakeTtlMode::None)
            {
                finished.fake_ttl = FakeTtlMode::AutoTtl {
                    delta: 2,
                    min_ttl: 3,
                    max_ttl: 5,
                };
            }
            groups.push(finished);
        } else {
            cur.triggers = triggers;
        }
    };

    while i < tokens.len() {
        let token_start = i;
        let tok = tokens[i].trim();
        i += 1;

        if tok.is_empty() {
            continue;
        }
        let prior = inspection
            .as_ref()
            .map(|_| (cur.clone(), groups.len(), warnings.len()));

        // Long flags (`--name` or `--name=value`)
        if let Some(long_body) = tok.strip_prefix("--") {
            let (name_raw, eq_val) = match long_body.split_once('=') {
                Some((k, v)) => (k, Some(v)),
                None => (long_body, None),
            };
            let name = name_raw.to_ascii_lowercase();
            let take_val = |idx: &mut usize| -> Option<String> {
                if let Some(v) = eq_val {
                    return Some(v.to_owned());
                }
                if *idx < tokens.len() && !tokens[*idx].starts_with('-') {
                    let v = tokens[*idx].clone();
                    *idx += 1;
                    Some(v)
                } else {
                    None
                }
            };
            let take_pos_val = |idx: &mut usize, default_raw: &str| -> Result<PosSpec, String> {
                if let Some(v) = eq_val {
                    return parse_pos_spec(v);
                }
                if *idx < tokens.len() && is_pos_token(&tokens[*idx]) {
                    let v = tokens[*idx].clone();
                    *idx += 1;
                    parse_pos_spec(&v)
                } else {
                    parse_pos_spec(default_raw)
                }
            };

            match name.as_str() {
                "auto" => {
                    let trig_raw = take_val(&mut i).unwrap_or_else(|| "t,r,s".to_owned());
                    let trig = parse_auto_triggers(&trig_raw);
                    if !trig.none || cur.has_actions() {
                        flush_group(&mut groups, &mut cur, trig, &mut warnings);
                    }
                }
                "new" => {
                    let trig = parse_auto_triggers("t,r,s");
                    flush_group(&mut groups, &mut cur, trig, &mut warnings);
                    push_warning(
                        &mut warnings,
                        "--new mapped to -At,r,s group separator".to_owned(),
                    );
                }
                "auto-mode" => {
                    if let Some(v) = take_val(&mut i) {
                        let lower = v.trim().to_ascii_lowercase();
                        cur.auto_mode_swap = lower == "s" || lower == "swop" || lower == "swap";
                    }
                }
                "circular" => {
                    cur.circular = true;
                }
                "circular-cfg" => {
                    cur.circular = true;
                    if let Some(v) = take_val(&mut i)
                        && let Some((f_s, c_s)) = v.split_once(':')
                    {
                        if let Ok(f) = f_s.trim().parse::<u8>() {
                            cur.circular_fails = f.clamp(1, 10);
                        }
                        if let Ok(cd) = c_s.trim().parse::<u16>() {
                            cur.circular_cooldown_secs = cd.clamp(10, 3_600);
                        }
                    }
                }
                "host-cache" => {
                    cur.host_cache = Some(true);
                }
                "no-host-cache" => {
                    cur.host_cache = Some(false);
                }
                "proto" | "payload" => {
                    let v = take_val(&mut i)
                        .ok_or_else(|| format!("missing value for --{name}"))?;
                    cur.proto = parse_proto_mask(&v);
                }
                "hosts" => {
                    if let Some(v) = take_val(&mut i) {
                        parse_host_filters(&v, &mut cur);
                    }
                }
                "pf" => {
                    if let Some(v) = take_val(&mut i) {
                        parse_port_filters(&v, &mut cur);
                    }
                }
                "tlsrec" => {
                    cur.no_tlsrec = false;
                    let pos = take_pos_val(&mut i, "1+s")?;
                    cur.steps.push(DesyncStep::TlsRec(pos));
                }
                "no-tlsrec" => {
                    cur.no_tlsrec = true;
                    cur.steps.retain(|s| !matches!(s, DesyncStep::TlsRec(_)));
                }
                "split" | "multisplit" => {
                    let pos = take_pos_val(&mut i, "1+s")?;
                    cur.steps.push(DesyncStep::Split(pos));
                }
                "disorder" | "multidisorder" => {
                    let pos = take_pos_val(&mut i, "1")?;
                    cur.steps.push(DesyncStep::Disorder(pos));
                }
                "oob" => {
                    let pos = take_pos_val(&mut i, "1")?;
                    cur.steps.push(DesyncStep::Oob(pos));
                }
                "disoob" => {
                    let pos = take_pos_val(&mut i, "1")?;
                    cur.steps.push(DesyncStep::Disoob(pos));
                }
                "fake" => {
                    let pos = take_pos_val(&mut i, "-1")?;
                    cur.steps.push(DesyncStep::Fake(pos));
                }
                "chameleon" => {
                    let pos = parse_pos_spec("-1")?;
                    cur.steps.push(DesyncStep::Fake(pos));
                    cur.fake_tls_orig = true;
                    cur.fake_tls_rand = true;
                    if matches!(cur.fake_ttl, FakeTtlMode::None) {
                        cur.fake_ttl = FakeTtlMode::AutoTtl {
                            delta: 2,
                            min_ttl: 3,
                            max_ttl: 5,
                        };
                    }
                }
                "hostfakesplit" => {
                    let mut disorder = false;
                    let mut fake_sni = None;
                    let mut anchor = HostFakeAnchor::MidSld;
                    let mut chunks = 2u8;
                    let mut nofake1 = false;
                    let mut nofake2 = false;
                    if let Some(opt) = take_val(&mut i) {
                        for part in opt.split(',') {
                            let p = part.trim().to_ascii_lowercase();
                            if p == "disorder" {
                                disorder = true;
                            } else if p == "midsld" {
                                anchor = HostFakeAnchor::MidSld;
                            } else if p == "mid" {
                                anchor = HostFakeAnchor::Mid;
                            } else if p == "host" {
                                anchor = HostFakeAnchor::Host;
                            } else if p == "nofake1" {
                                nofake1 = true;
                            } else if p == "nofake2" {
                                nofake2 = true;
                            } else if let Some(ch_s) = p.strip_prefix("chunks=") {
                                if let Ok(c) = ch_s.parse::<u8>() {
                                    chunks = c.clamp(2, 3);
                                }
                            } else if let Some(s) = p.strip_prefix("mod=") {
                                if s.contains("disorder") {
                                    disorder = true;
                                }
                                if s.contains("host") {
                                    anchor = HostFakeAnchor::Host;
                                } else if s.contains("mid") && !s.contains("midsld") {
                                    anchor = HostFakeAnchor::Mid;
                                }
                            } else if p.contains('.') {
                                fake_sni = Some(p);
                            }
                        }
                    }
                    cur.steps.push(DesyncStep::HostFakeSplit {
                        fake_sni,
                        disorder,
                        anchor,
                        chunks,
                        nofake1,
                        nofake2,
                    });
                }
                "ttl" => {
                    let v =
                        take_val(&mut i).ok_or_else(|| "missing value for --ttl".to_owned())?;
                    let n = v
                        .trim()
                        .parse::<u8>()
                        .map_err(|_| format!("invalid TTL '{v}'"))?;
                    cur.fake_ttl = FakeTtlMode::FixedTtl(n.clamp(1, 16));
                }
                "disorder-ttl" => {
                    let v = take_val(&mut i)
                        .ok_or_else(|| "missing value for --disorder-ttl".to_owned())?;
                    let n = v
                        .trim()
                        .parse::<u8>()
                        .map_err(|_| format!("invalid disorder-ttl '{v}'"))?;
                    if !(1..=16).contains(&n) {
                        return Err(format!("invalid disorder-ttl '{v}' (expected 1..=16)"));
                    }
                    cur.disorder_ttl = Some(n);
                }
                "autottl" => {
                    let v = take_val(&mut i).unwrap_or_default();
                    cur.fake_ttl = parse_autottl_spec(&v)?;
                }
                "fake-sni" | "fake-host" => {
                    if let Some(v) = take_val(&mut i)
                        && !v.trim().is_empty()
                    {
                        cur.fake_sni = Some(normalize_fake_sni_token(&v));
                    }
                }
                "fake-offset" => {
                    let pos = take_pos_val(&mut i, "0")?;
                    cur.fake_offset = Some(pos);
                }
                "fake-tls-mod" | "tls-mod" => {
                    if let Some(v) = take_val(&mut i) {
                        parse_fake_tls_mods(&v, &mut cur);
                    }
                }
                "tlsminor" | "tls-minor" => {
                    let v = take_val(&mut i)
                        .ok_or_else(|| "missing value for --tlsminor".to_owned())?;
                    let n = v
                        .trim()
                        .parse::<u8>()
                        .map_err(|_| format!("invalid tlsminor '{v}'"))?;
                    if n > 4 {
                        return Err(format!("invalid tlsminor '{v}' (expected 0..=4)"));
                    }
                    cur.tls_minor_ver = Some(n);
                }
                "mod-http" => {
                    if let Some(v) = take_val(&mut i) {
                        cur.http_mod = parse_http_mods(&v);
                    }
                }
                "methodeol" => {
                    cur.http_mod.method_eol = true;
                }
                "oob-data" => {
                    if let Some(v) = take_val(&mut i) {
                        cur.oob_data = parse_oob_byte(&v);
                    }
                }
                "wssize" | "anti-16kb" => {
                    let v = take_val(&mut i).unwrap_or_default();
                    parse_wssize_value(&v, &mut cur, &mut warnings);
                }
                "rcvbuf" => {
                    if let Some(v) = take_val(&mut i) {
                        parse_rcvbuf_value(&v, &mut cur);
                    }
                }
                "drop-sack" => {
                    cur.drop_sack = Some(true);
                }
                "no-drop-sack" => {
                    cur.drop_sack = Some(false);
                }
                "tiny-mss" | "mss" => {
                    cur.tiny_mss = true;
                    if let Some(v) = take_val(&mut i)
                        && let Ok(n) = v.trim().parse::<u16>()
                    {
                        cur.custom_mss = Some(n.clamp(88, 1_460));
                    } else if cur.custom_mss.is_none() {
                        cur.custom_mss = Some(216);
                    }
                }
                "drop-quic" => {
                    cur.drop_quic = true;
                }
                "quic-upgrade" => {
                    cur.quic_v2_upgrade = true;
                }
                "quic-rand" => {
                    cur.quic_rand = true;
                }
                "udp-fake" => {
                    let v = take_val(&mut i).unwrap_or_else(|| "4".to_owned());
                    let n = v.trim().parse::<u8>().unwrap_or(4);
                    cur.udp_fake_count = n.clamp(1, 16);
                }
                "md5sig" | "badsum" | "badseq" | "seqovl" | "tcp-ts" | "ip-id" | "ip-id-seq"
                | "repeats" | "dup" | "dup-ttl" | "dpi-desync-fooling" | "filter-tcp"
                | "filter-udp" | "filter-l7" | "wf-tcp" | "wf-udp" => {
                    let _ = take_val(&mut i);
                    let hint = match name.as_str() {
                        "md5sig" | "badsum" | "badseq" | "seqovl" | "tcp-ts"
                        | "dpi-desync-fooling" => "use --wssize 1024:2097152 -Y --tlsrec 1+s or --autottl",
                        "filter-tcp" | "filter-udp" | "wf-tcp" | "wf-udp" => "use -V443 / -Kt / -Kq",
                        "filter-l7" => "use --payload",
                        _ => "skipped on non-root Android",
                    };
                    push_warning(
                        &mut warnings,
                        format!("--{name} requires raw sockets/root/WinDivert ({hint})"),
                    );
                }
                "fake-tls" | "fake-http" | "fake-data" => {
                    let _ = take_val(&mut i);
                    push_warning(
                        &mut warnings,
                        format!("--{name} external blob is replaced with synthesized TLS/HTTP decoy"),
                    );
                }
                other => {
                    let _ = eq_val;
                    push_warning(&mut warnings, format!("unknown option '--{other}' ignored"));
                }
            }
            if let Some((before, group_count, warning_count)) = prior
                && let Some(inspection) = inspection.as_deref_mut()
            {
                let changed = cur != before || groups.len() != group_count;
                let option = &tokens[token_start..i];
                if matches!(name.as_str(), "udp-fake" | "quic-rand") {
                    inspection.udp_options.push((group_count, option.join(" ")));
                    continue;
                }
                if name == "mod-http" {
                    inspect_http_mod_replacement(inspection, option, group_count, before.http_mod, cur.http_mod);
                }
                if name == "rcvbuf" {
                    let value = eq_val.or_else(|| option.get(1).map(String::as_str));
                    if value.is_none_or(|value| {
                        value.split(':').any(|value| value.trim().parse::<u32>().is_err())
                    }) {
                        inspection.warnings.push(
                            "--rcvbuf: missing or invalid buffer size; expected unsigned integers"
                                .to_owned(),
                        );
                        if changed {
                            inspection.accepted.push((group_count, option.join(" ")));
                        }
                        continue;
                    }
                }
                inspect_option(
                    inspection,
                    option,
                    group_count,
                    changed,
                    &warnings[warning_count..],
                );
            }
            continue;
        }

        // Short flags (`-s1`, `-s 1+s`, `-At,r`, `-f-1`, `-H`, `-V`, `-Y`, `-S`, etc.)
        if let Some(short_body) = tok.strip_prefix('-')
            && !short_body.is_empty()
        {
            let mut chars = short_body.chars();
            let flag = chars.next().unwrap();
            let attached = chars.as_str().trim();

            let mut take_short_arg = |allow_negative: bool| -> Option<String> {
                if !attached.is_empty() {
                    return Some(attached.to_owned());
                }
                if i < tokens.len()
                    && (allow_negative && is_pos_token(&tokens[i])
                        || (!tokens[i].starts_with('-')))
                {
                    let v = tokens[i].clone();
                    i += 1;
                    Some(v)
                } else {
                    None
                }
            };

            match flag {
                'A' => {
                    let trig_raw = if !attached.is_empty() {
                        attached.to_owned()
                    } else if i < tokens.len() && !tokens[i].starts_with('-') {
                        let v = tokens[i].clone();
                        i += 1;
                        v
                    } else {
                        "t,r,s".to_owned()
                    };
                    let trig = parse_auto_triggers(&trig_raw);
                    if !trig.none || cur.has_actions() {
                        flush_group(&mut groups, &mut cur, trig, &mut warnings);
                    }
                }
                'L' => {
                    if let Some(v) = take_short_arg(false) {
                        let lower = v.trim().to_ascii_lowercase();
                        cur.auto_mode_swap = lower.starts_with('s');
                    }
                }
                'K' => {
                    let v = take_short_arg(false)
                        .ok_or_else(|| "missing value for -K".to_owned())?;
                    cur.proto = parse_proto_mask(&v);
                }
                'H' => {
                    if let Some(v) = take_short_arg(false) {
                        parse_host_filters(&v, &mut cur);
                    }
                }
                'V' => {
                    if let Some(v) = take_short_arg(false) {
                        parse_port_filters(&v, &mut cur);
                    }
                }
                'r' => {
                    cur.no_tlsrec = false;
                    let arg = take_short_arg(true).unwrap_or_else(|| "1+s".to_owned());
                    cur.steps.push(DesyncStep::TlsRec(parse_pos_spec(&arg)?));
                }
                's' => {
                    let arg = take_short_arg(true).unwrap_or_else(|| "1+s".to_owned());
                    cur.steps.push(DesyncStep::Split(parse_pos_spec(&arg)?));
                }
                'd' => {
                    let arg = take_short_arg(true).unwrap_or_else(|| "1".to_owned());
                    cur.steps.push(DesyncStep::Disorder(parse_pos_spec(&arg)?));
                }
                'o' => {
                    let arg = take_short_arg(true).unwrap_or_else(|| "1".to_owned());
                    cur.steps.push(DesyncStep::Oob(parse_pos_spec(&arg)?));
                }
                'q' => {
                    let arg = take_short_arg(true).unwrap_or_else(|| "1".to_owned());
                    cur.steps.push(DesyncStep::Disoob(parse_pos_spec(&arg)?));
                }
                'f' => {
                    let arg = take_short_arg(true).unwrap_or_else(|| "-1".to_owned());
                    cur.steps.push(DesyncStep::Fake(parse_pos_spec(&arg)?));
                }
                't' => {
                    let arg = take_short_arg(false)
                        .ok_or_else(|| "missing value for -t".to_owned())?;
                    let n = arg
                        .trim()
                        .parse::<u8>()
                        .map_err(|_| format!("invalid TTL '{arg}'"))?;
                    cur.fake_ttl = FakeTtlMode::FixedTtl(n.clamp(1, 16));
                }
                'n' => {
                    if let Some(arg) = take_short_arg(false)
                        && !arg.trim().is_empty()
                    {
                        cur.fake_sni = Some(normalize_fake_sni_token(&arg));
                    }
                }
                'O' => {
                    let arg = take_short_arg(true).unwrap_or_else(|| "0".to_owned());
                    cur.fake_offset = Some(parse_pos_spec(&arg)?);
                }
                'Q' => {
                    if let Some(arg) = take_short_arg(false) {
                        parse_fake_tls_mods(&arg, &mut cur);
                    }
                }
                'm' => {
                    let arg = take_short_arg(false)
                        .ok_or_else(|| "missing value for -m".to_owned())?;
                    let n = arg
                        .trim()
                        .parse::<u8>()
                        .map_err(|_| format!("invalid tlsminor '{arg}'"))?;
                    if n > 4 {
                        return Err(format!("invalid tlsminor '{arg}' (expected 0..=4)"));
                    }
                    cur.tls_minor_ver = Some(n);
                }
                'M' => {
                    if let Some(arg) = take_short_arg(false) {
                        cur.http_mod = parse_http_mods(&arg);
                    }
                }
                'e' => {
                    if let Some(arg) = take_short_arg(false) {
                        cur.oob_data = parse_oob_byte(&arg);
                    }
                }
                'a' => {
                    let arg = take_short_arg(false).unwrap_or_else(|| "4".to_owned());
                    cur.udp_fake_count = arg.trim().parse::<u8>().unwrap_or(4).clamp(1, 16);
                }
                'T' => {
                    if let Some(arg) = take_short_arg(false) {
                        parse_timeout_spec(&arg, &mut cur);
                    }
                }
                'W' => {
                    if let Some(arg) = take_short_arg(false) {
                        // Distinguish ByeDPI `-W<secs>:<count>[:bytes]` timers from window clamps
                        let colon_count = arg.chars().filter(|&c| c == ':').count();
                        if arg.contains('.') || colon_count >= 2 {
                            parse_timeout_spec(&arg, &mut cur);
                        } else {
                            parse_wssize_value(&arg, &mut cur, &mut warnings);
                        }
                    } else {
                        cur.anti_16kb_window = true;
                    }
                }
                'Y' => {
                    cur.drop_sack = Some(true);
                }
                'S' => {
                    push_warning(
                        &mut warnings,
                        "-S (--md5sig) requires raw sockets/root (use --autottl or --wssize -Y)"
                            .to_owned(),
                    );
                }
                'E' | 'g' => {
                    let _ = take_short_arg(false);
                }
                other => {
                    push_warning(&mut warnings, format!("unknown flag '-{other}' ignored"));
                }
            }
            if let Some((before, group_count, warning_count)) = prior
                && let Some(inspection) = inspection.as_deref_mut()
            {
                let option = &tokens[token_start..i];
                if flag == 'a' {
                    inspection.udp_options.push((group_count, option.join(" ")));
                    continue;
                }
                if flag == 'M' {
                    inspect_http_mod_replacement(inspection, option, group_count, before.http_mod, cur.http_mod);
                }
                inspect_option(
                    inspection,
                    option,
                    group_count,
                    cur != before || groups.len() != group_count,
                    &warnings[warning_count..],
                );
            }
            continue;
        }

        if tok == "+n" {
            if i < tokens.len()
                && matches!(
                    tokens[i].to_ascii_lowercase().as_str(),
                    "endsld" | "endhost" | "midsld" | "host" | "sld" | "sniext" | "extlen" | "method"
                )
            {
                i += 1;
            }
            continue;
        }
        if matches!(
            tok.to_ascii_lowercase().as_str(),
            "endsld" | "endhost" | "midsld" | "host" | "sld" | "sniext" | "extlen" | "method"
        ) {
            continue;
        }

        let warning = format!("unexpected token '{tok}' ignored");
        if let Some(inspection) = inspection.as_deref_mut() {
            inspection.warnings.push(warning.clone());
        }
        push_warning(&mut warnings, warning);
    }

    let final_triggers = cur.triggers;
    flush_group(&mut groups, &mut cur, final_triggers, &mut warnings);
    if groups.is_empty() {
        return Err("no desync actions found in strategy".to_owned());
    }

    Ok(ParsedStrategyDsl { groups, warnings })
}

/// Compiles a parsed ByeDPI strategy AST into ordered `DpiStrategyGenome` entries,
/// applying optional explicit user override toggles only when not already specified per-group.
pub fn build_genomes_from_dsl(
    parsed: &ParsedStrategyDsl,
    ov: &DpiUserOverrides,
) -> Vec<DpiStrategyGenome> {
    parsed
        .groups
        .iter()
        .map(|spec| {
            let mut resolved = spec.clone();
            if ov.anti_16kb_enabled {
                resolved.anti_16kb_window = true;
            }
            let drop_sack_cbpf = match resolved.drop_sack {
                Some(explicit) => explicit,
                None => ov.drop_sack_enabled && !resolved.uses_low_ttl_disorder(),
            };
            let tls_record_split = resolved.has_tlsrec();
            let anti_throttle = resolved.anti_16kb_window;
            let fake_ttl = resolved.fake_ttl;
            let split_mode = resolved.primary_split_mode();
            let label = resolved.label.clone();

            DpiStrategyGenome {
                label,
                split_mode,
                tls_record_split,
                fake_ttl,
                anti_throttle_16kb_window: anti_throttle,
                drop_sack_cbpf,
                quic_v2_upgrade: resolved.quic_v2_upgrade,
                custom_plan: Some(Arc::new(resolved)),
            }
        })
        .collect()
}

fn format_pos_spec(spec: &PosSpec) -> String {
    let rep_skip = if spec.skip > 0 {
        format!(":{}:{}", spec.repeats, spec.skip)
    } else if spec.repeats > 1 {
        format!(":{}", spec.repeats)
    } else {
        String::new()
    };
    let anchor_suffix = match spec.anchor {
        PosAnchor::Start | PosAnchor::End => "",
        PosAnchor::PacketMid => "+nm",
        PosAnchor::HostStart => "+s",
        PosAnchor::HostSldStart => "+sd",
        PosAnchor::HostMidSld => "+sm",
        PosAnchor::HostEnd => "+se",
        PosAnchor::HeaderEnd => "+he",
    };
    format!("{}{rep_skip}{anchor_suffix}", spec.offset)
}

fn format_triggers(mask: AutoTriggerMask) -> String {
    let mut parts = Vec::new();
    if mask.torst {
        parts.push("t");
    }
    if mask.redirect {
        parts.push("r");
    }
    if mask.ssl_err {
        parts.push("s");
    }
    if mask.conn {
        parts.push("c");
    }
    if mask.none && parts.is_empty() {
        parts.push("n");
    }
    if parts.is_empty() {
        "t,r".to_owned()
    } else {
        parts.join(",")
    }
}

fn format_fake_ttl(mode: FakeTtlMode) -> Option<String> {
    match mode {
        FakeTtlMode::None => None,
        FakeTtlMode::FixedTtl(t) => Some(format!("-t{}", t.clamp(1, 16))),
        FakeTtlMode::AutoTtl {
            delta,
            min_ttl,
            max_ttl,
        } => Some(format!("--autottl {delta}:{min_ttl}-{max_ttl}")),
    }
}

/// Formats a single `DpiStrategyGenome` as a valid, round-trippable ByeDPI CLI strategy string.
pub fn format_genome_as_dsl(genome: &DpiStrategyGenome) -> String {
    if let Some(ref plan) = genome.custom_plan {
        let mut out: Vec<String> = Vec::new();
        if !plan.host_filters.is_empty() {
            out.push(format!("-H {}", plan.host_filters.join(",")));
        }
        if !plan.port_filters.is_empty() {
            let ps: Vec<String> = plan.port_filters.iter().map(u16::to_string).collect();
            out.push(format!("-V {}", ps.join(",")));
        }
        for step in &plan.steps {
            match step {
                DesyncStep::TlsRec(p) => out.push(format!("-r{}", format_pos_spec(p))),
                DesyncStep::Split(p) => out.push(format!("-s{}", format_pos_spec(p))),
                DesyncStep::Disorder(p) => out.push(format!("-d{}", format_pos_spec(p))),
                DesyncStep::Oob(p) => out.push(format!("-o{}", format_pos_spec(p))),
                DesyncStep::Disoob(p) => out.push(format!("-q{}", format_pos_spec(p))),
                DesyncStep::Fake(p) => out.push(format!("-f{}", format_pos_spec(p))),
                DesyncStep::HostFakeSplit {
                    fake_sni,
                    disorder,
                    anchor,
                    chunks,
                    nofake1,
                    nofake2,
                } => {
                    let mut opts = Vec::new();
                    opts.push(match anchor {
                        HostFakeAnchor::MidSld => "midsld",
                        HostFakeAnchor::Mid => "mid",
                        HostFakeAnchor::Host => "host",
                    });
                    if *disorder {
                        opts.push("disorder");
                    }
                    if *chunks == 3 {
                        opts.push("chunks=3");
                    }
                    if *nofake1 {
                        opts.push("nofake1");
                    }
                    if *nofake2 {
                        opts.push("nofake2");
                    }
                    if let Some(h) = fake_sni {
                        opts.push(h.as_str());
                    }
                    out.push(format!("--hostfakesplit {}", opts.join(",")));
                }
            }
        }
        if let Some(ttl_tok) = format_fake_ttl(plan.fake_ttl) {
            out.push(ttl_tok);
        }
        if let Some(d_ttl) = plan.disorder_ttl {
            out.push(format!("--disorder-ttl {}", d_ttl.clamp(1, 16)));
        }
        if let Some(ref sni) = plan.fake_sni {
            out.push(format!("-n {sni}"));
        }
        if let Some(minor) = plan.tls_minor_ver {
            out.push(format!("-m{minor}"));
        }
        if plan.anti_16kb_window {
            let clamp = plan.wssize_clamp.unwrap_or(1_024);
            let restore = plan.wssize_restore.unwrap_or(2_097_152);
            out.push(format!("--wssize {clamp}:{restore}"));
        }
        if let Some(init) = plan.rcvbuf_init {
            let restore = plan.rcvbuf_restore.unwrap_or(262_144);
            out.push(format!("--rcvbuf {init}:{restore}"));
        }
        if plan.tiny_mss {
            out.push(format!("--mss {}", plan.custom_mss.unwrap_or(216)));
        }
        if plan.drop_sack == Some(true) {
            out.push("-Y".to_owned());
        } else if plan.drop_sack == Some(false) {
            out.push("--no-drop-sack".to_owned());
        }
        if plan.http_mod.host_case
            || plan.http_mod.dom_case
            || plan.http_mod.method_space
            || plan.http_mod.unix_eol
        {
            let mut m = String::new();
            if plan.http_mod.host_case {
                m.push('h');
            }
            if plan.http_mod.dom_case {
                m.push('d');
            }
            if plan.http_mod.method_space {
                m.push('r');
            }
            if plan.http_mod.unix_eol {
                m.push('e');
            }
            out.push(format!("-M{m}"));
        }
        if plan.http_mod.method_eol {
            out.push("--methodeol".to_owned());
        }
        if plan.drop_quic {
            out.push("--drop-quic".to_owned());
        }
        if plan.quic_rand {
            out.push("--quic-rand".to_owned());
        }
        if plan.udp_fake_count > 0 {
            out.push(format!("-a{}", plan.udp_fake_count));
        }
        if plan.circular {
            out.push("--circular".to_owned());
        }
        return out.join(" ");
    }

    let mut out: Vec<String> = Vec::new();
    match genome.split_mode {
        SplitMode::FlowsealMultiRecSplit => {
            if genome.tls_record_split {
                out.push("-r1+s -r1+sm -s0+s -s0+sm -s0+se".to_owned());
            } else {
                out.push("-s0+s -s0+sm -s0+se".to_owned());
            }
        }
        SplitMode::HostFakeSplitMidSld => {
            if genome.tls_record_split {
                out.push("-r1+sm".to_owned());
            }
            out.push("-d1 -s0+sm -s3+s".to_owned());
        }
        SplitMode::TinyMssMultiRec => {
            if genome.tls_record_split {
                out.push("-r1+s -r1+sm".to_owned());
            }
            out.push("--mss 216 -d1 -s0+sm".to_owned());
        }
        SplitMode::PureDisorderS3 => {
            out.push("-d1 -s3+s".to_owned());
        }
        SplitMode::MultiDisorderLowTtl => {
            if genome.tls_record_split {
                out.push("-r1+sm".to_owned());
            }
            out.push("-d1 -d0+s -d0+sm".to_owned());
        }
        SplitMode::DisorderByte3 => {
            if genome.tls_record_split {
                out.push("-r1+s".to_owned());
            }
            out.push("-d3".to_owned());
        }
        SplitMode::MultiSplitSni => {
            if genome.tls_record_split {
                out.push("-r1+s".to_owned());
            }
            out.push("-s2 -s0+s -s0+sm".to_owned());
        }
        SplitMode::FullFakeChameleon => {
            out.push("-f-1".to_owned());
            if genome.tls_record_split {
                out.push("-r1+s".to_owned());
            }
            out.push("-n www.google.com -Q orig,rand".to_owned());
        }
        SplitMode::FakeOffset1Chameleon => {
            out.push("-s1 -O1 -f-1".to_owned());
            if genome.tls_record_split {
                out.push("-r1+s".to_owned());
            }
            out.push("-n www.google.com -Q orig,rand".to_owned());
        }
        SplitMode::HostFakeSniVmsplice => {
            out.push("--hostfakesplit midsld,disorder".to_owned());
        }
        SplitMode::DisoobLowTtl => {
            out.push("-q1".to_owned());
            if genome.tls_record_split {
                out.push("-r1+s".to_owned());
            }
        }
        SplitMode::OobSplitDisorder => {
            out.push("-o1 -s1+s -d3+s".to_owned());
            if genome.tls_record_split {
                out.push("-r1+s".to_owned());
            }
        }
        SplitMode::OobAfterCleanFallback => {
            out.push("-o3".to_owned());
            if genome.tls_record_split {
                out.push("-r1+s".to_owned());
            }
        }
    }

    if let Some(ttl_tok) = format_fake_ttl(genome.fake_ttl) {
        out.push(ttl_tok);
    } else if matches!(genome.split_mode, SplitMode::DisoobLowTtl) {
        out.push("-t1".to_owned());
    }

    if genome.anti_throttle_16kb_window {
        out.push("--wssize 1024:2097152".to_owned());
    }
    if genome.drop_sack_cbpf && !genome.uses_low_ttl_disorder() {
        out.push("-Y".to_owned());
    }

    out.join(" ")
}

/// Formats a full multi-group DPI cascade as a single ByeDPI `-A`-chained CLI string.
pub fn format_cascade_as_dsl(groups: &[DpiStrategyGenome]) -> String {
    let mut parts = Vec::with_capacity(groups.len() * 2);
    for (idx, g) in groups.iter().enumerate() {
        let g_str = format_genome_as_dsl(g);
        if g_str.is_empty() {
            continue;
        }
        if idx > 0 && !parts.is_empty() {
            let trig = groups[idx - 1]
                .custom_plan
                .as_ref()
                .map(|p| p.triggers)
                .filter(|t| t.has_any())
                .map(format_triggers)
                .unwrap_or_else(|| "t,r".to_owned());
            parts.push(format!("-A{trig}"));
        }
        parts.push(g_str);
    }
    parts.join(" ")
}

#[cfg(test)]
mod tests {
    #[test]
    fn inspection_separates_udp_flags_when_quic_is_blocked() {
        let args = "-s1 --drop-quic -a1 --udp-fake=2 --quic-rand --quic-rand";
        let report = inspect_byedpi_strategy(args);
        assert_eq!(report.accepted, ["-s1", "--drop-quic"]);
        assert_eq!(report.inactive, ["-a1", "--udp-fake=2", "--quic-rand", "--quic-rand"]);
        assert!(report.warnings.is_empty());
        assert!(!report.effective[0].iter().any(|entry| {
            entry.starts_with("udp_fake_count") || entry.starts_with("quic_rand")
        }));
        let parsed = parse_byedpi_strategy(args).unwrap();
        assert_eq!(parsed.groups[0].udp_fake_count, 2);
        assert!(parsed.groups[0].quic_rand);
    }

    #[test]
    fn inspection_exposes_only_the_matching_udp_group() {
        let report = inspect_byedpi_strategy("-s1 -H example.test -a1 -Ac -s2 -a3 --quic-rand -Ac -s3 -a4");
        assert_eq!(report.inactive, ["-a1", "-a4"]);
        assert!(report.effective[0].iter().all(|value| !value.contains("udp_fake_count")));
        assert!(report.effective[1].contains(&"udp_fake_count = 3".to_owned()));
        assert!(report.effective[1].contains(&"quic_rand = true".to_owned()));
        assert!(report.effective[2].iter().all(|value| !value.contains("udp_fake_count")));
    }

    #[test]
    fn inspection_reports_http_modifiers_removed_within_each_group() {
        let args = "-s1 -Mhd --mod-http d,e -Me -Ac -s2 -Mr -Mr";
        let report = inspect_byedpi_strategy(args);
        assert_eq!(report.groups, 2);
        assert_eq!(report.http_replacements, [
            HttpModReplacement {
                group: 1,
                option: "--mod-http d,e".into(),
                removed: vec!["hostcase"],
            },
            HttpModReplacement {
                group: 1,
                option: "-Me".into(),
                removed: vec!["domcase"],
            },
        ]);
        let parsed = parse_byedpi_strategy(args).unwrap();
        assert!(parsed.groups[0].http_mod.unix_eol);
        assert!(!parsed.groups[0].http_mod.host_case);
        assert!(!parsed.groups[0].http_mod.dom_case);
        assert!(parsed.groups[1].http_mod.method_space);
    }
    use super::*;

    #[test]
    fn inspection_reports_accepted_options_and_why_others_were_skipped() {
        let raw = "-s1 --rcvbuf invalid --seqovl=12 --unknown-option --rcvbuf 4096";
        let parsed = parse_byedpi_strategy(raw).expect("strategy with valid actions");
        let report = inspect_byedpi_strategy(raw);

        assert_eq!(report.groups, parsed.groups.len());
        assert_eq!(report.accepted, ["-s1", "--rcvbuf 4096"]);
        assert_eq!(parsed.groups[0].rcvbuf_init, Some(4096));
        assert!(report.error.is_none());
        assert!(report
            .warnings
            .iter()
            .any(|w| w.contains("--rcvbuf") && w.contains("invalid")));
        assert!(report
            .warnings
            .iter()
            .any(|w| w.contains("--seqovl") && w.contains("raw sockets")));
        assert!(report
            .warnings
            .iter()
            .any(|w| w.contains("--unknown-option") && w.contains("ignored")));
    }

    #[test]
    fn inspection_preserves_skip_reason_when_no_strategy_can_be_applied() {
        let raw = "--rcvbuf invalid";
        let report = inspect_byedpi_strategy(raw);

        assert_eq!(report.groups, 0);
        assert!(report.accepted.is_empty());
        assert_eq!(report.error, parse_byedpi_strategy(raw).err());
        assert!(report.warnings.iter().any(|w| w.contains("--rcvbuf")));
    }

    #[test]
    fn inspection_marks_discarded_trailing_group_options() {
        let report = inspect_byedpi_strategy("-s1 --auto --no-host-cache");

        assert_eq!(report.groups, 1);
        assert_eq!(report.accepted, ["-s1", "--auto"]);
        assert!(report
            .warnings
            .iter()
            .any(|w| w.contains("--no-host-cache") && w.contains("group has no actions")));
    }
    use crate::DpiProfilePreset;

    #[test]
    fn parses_multi_group_byedpi_cascade_verbatim() {
        let raw = "-s1 -o1 -Ar -o1 -At -f-1 -r1+s -As -s1 -o1+s -s-1";
        let parsed = parse_byedpi_strategy(raw).expect("valid multi-group strategy");
        assert_eq!(parsed.groups.len(), 4);
        assert!(parsed.warnings.is_empty(), "warnings={:?}", parsed.warnings);

        assert_eq!(
            parsed.groups[0].steps,
            vec![
                DesyncStep::Split(PosSpec {
                    offset: 1,
                    repeats: 1,
                    skip: 0,
                    anchor: PosAnchor::Start,
                }),
                DesyncStep::Oob(PosSpec {
                    offset: 1,
                    repeats: 1,
                    skip: 0,
                    anchor: PosAnchor::Start,
                }),
            ]
        );
        assert!(parsed.groups[0].triggers.redirect);

        assert_eq!(parsed.groups[1].steps.len(), 1);
        assert!(matches!(parsed.groups[1].steps[0], DesyncStep::Oob(_)));
        assert!(parsed.groups[1].triggers.torst);

        assert!(parsed.groups[2].uses_fake());
        assert!(parsed.groups[2].has_tlsrec());
        assert!(parsed.groups[2].triggers.ssl_err);

        assert_eq!(parsed.groups[3].steps.len(), 3);
        assert!(matches!(
            parsed.groups[3].steps[2],
            DesyncStep::Split(p) if p.anchor == PosAnchor::End && p.offset == -1
        ));
    }

    #[test]
    fn parses_flowseal_pq_tls_and_chameleon_flags_and_warns_on_root_flags() {
        let flow = "-r1+s -r1+sm -s0+s -s0+sm -s0+se --wssize 1:6 -Y";
        let parsed = parse_byedpi_strategy(flow).expect("flowseal valid");
        assert_eq!(parsed.groups.len(), 1);
        assert_eq!(parsed.groups[0].steps.len(), 5);
        assert!(parsed.groups[0].anti_16kb_window);
        assert_eq!(parsed.groups[0].wssize_clamp, Some(1_024));
        assert_eq!(parsed.groups[0].wssize_restore, Some(2_097_152));
        assert_eq!(parsed.groups[0].drop_sack, Some(true));
        assert!(parsed.warnings.iter().any(|w| w.contains("1024:2097152")));

        let cham = "-f-1 -r1+s --autottl 2:3-5 -n www.google.com -Q orig,rand -S --seqovl 2";
        let parsed_cham = parse_byedpi_strategy(cham).expect("chameleon valid");
        assert_eq!(parsed_cham.groups.len(), 1);
        assert_eq!(
            parsed_cham.groups[0].fake_ttl,
            FakeTtlMode::AutoTtl {
                delta: 2,
                min_ttl: 3,
                max_ttl: 5,
            }
        );
        assert_eq!(parsed_cham.groups[0].fake_sni.as_deref(), Some("www.google.com"));
        assert_eq!(parsed_cham.warnings.len(), 2, "warnings={:?}", parsed_cham.warnings);
        assert!(parsed_cham.warnings.iter().any(|w| w.contains("-S")));
        assert!(parsed_cham.warnings.iter().any(|w| w.contains("--seqovl")));
    }

    #[test]
    fn parses_all_extended_byedpi_and_zapret_adapted_flags() {
        let raw = "-H googlevideo.com,youtube.com -V 80,443 --payload tls_client_hello \
            --hostfakesplit midsld,disorder,chunks=3,mail.ru \
            -Q orig,rand,dupsid,grease,padencap,rndsni,randext \
            -M h,d,r,e --methodeol --rcvbuf 512:262144 --mss 200 \
            --drop-quic --quic-upgrade --quic-rand -a4 \
            --circular --circular-cfg 3:90 -Ls -T1.5:16384 --no-host-cache --new -s1+s";
        let parsed = parse_byedpi_strategy(raw).expect("extended DSL valid");
        assert_eq!(parsed.groups.len(), 2);

        let g0 = &parsed.groups[0];
        assert_eq!(g0.host_filters, vec!["googlevideo.com", "youtube.com"]);
        assert_eq!(g0.port_filters, vec![80, 443]);
        assert!(g0.matches_target(443, Some("rr2.googlevideo.com"), true, false));
        assert!(!g0.matches_target(443, Some("discord.com"), true, false));
        assert!(!g0.matches_target(8443, Some("youtube.com"), true, false));
        assert!(g0.fake_tls_dupsid && g0.fake_tls_grease && g0.fake_tls_padencap);
        assert!(g0.fake_tls_rndsni && g0.fake_tls_randext);
        assert!(g0.http_mod.host_case && g0.http_mod.dom_case && g0.http_mod.method_space && g0.http_mod.unix_eol && g0.http_mod.method_eol);
        assert_eq!(g0.rcvbuf_init, Some(512));
        assert_eq!(g0.rcvbuf_restore, Some(262_144));
        assert_eq!(g0.custom_mss, Some(200));
        assert!(g0.drop_quic && g0.quic_v2_upgrade && g0.quic_rand);
        assert_eq!(g0.udp_fake_count, 4);
        assert!(g0.circular && !g0.auto_mode_swap);
        assert_eq!(g0.circular_fails, 3);
        assert_eq!(g0.circular_cooldown_secs, 90);
        assert_eq!(g0.timeout_ms, Some(1_500));
        assert_eq!(g0.handshake_cap_bytes, Some(16_384));
        assert_eq!(g0.host_cache, Some(false));
        assert!(parsed.warnings.iter().any(|w| w.contains("conflicts with -Ls")));
        assert!(parsed.warnings.iter().any(|w| w.contains("--new")));
    }

    #[test]
    fn format_cascade_as_dsl_roundtrips_all_builtin_presets() {
        for code in 0..=3 {
            let preset = DpiProfilePreset::from_code(code);
            let cascade = preset.build_cascade();
            let dsl = format_cascade_as_dsl(&cascade);
            let parsed = parse_byedpi_strategy(&dsl)
                .unwrap_or_else(|e| panic!("preset {preset:?} DSL failed: {e} | dsl={dsl}"));
            assert_eq!(
                parsed.groups.len(),
                cascade.len(),
                "roundtrip group count mismatch for {preset:?}: dsl={dsl}"
            );
            assert!(
                parsed.warnings.is_empty(),
                "unexpected warnings for {preset:?}: {:?} | dsl={dsl}",
                parsed.warnings
            );
        }
    }

    #[test]
    fn resolves_offsets_on_short_and_late_sni_pq_client_hello() {
        let short_ch = vela_proto::build_fake_tls_client_hello("www.youtube.com", 180, 1);
        let short_sni = vela_proto::locate_tls_client_hello_sni(&short_ch).unwrap();
        let off_s = resolve_pos_offsets_for_payload(
            &short_ch,
            Some(short_sni),
            0,
            &parse_pos_spec("0+s").unwrap(),
        );
        assert_eq!(off_s, vec![short_sni.start]);

        let off_sm = resolve_pos_offsets_for_payload(
            &short_ch,
            Some(short_sni),
            0,
            &parse_pos_spec("0+sm").unwrap(),
        );
        assert_eq!(off_sm, vec![short_sni.mid_sld_offset(&short_ch)]);

        let pq_ch = vela_proto::build_pq_tls_probe_client_hello("rr2.googlevideo.com", 7);
        let pq_sni = vela_proto::locate_tls_client_hello_sni(&pq_ch).unwrap();
        let pq_end = resolve_pos_offsets_for_payload(
            &pq_ch,
            Some(pq_sni),
            0,
            &parse_pos_spec("-1").unwrap(),
        );
        assert_eq!(pq_end, vec![pq_ch.len() - 1]);
        let pq_se = resolve_pos_offsets_for_payload(
            &pq_ch,
            Some(pq_sni),
            0,
            &parse_pos_spec("0+se").unwrap(),
        );
        assert_eq!(pq_se, vec![pq_sni.end]);
    }

    #[test]
    fn parses_byebyedpi_proxytest_tlsminor_anchors_and_sni_placeholder() {
        let p1 = parse_byedpi_strategy("-r1+s -m1 -s0+sm").expect("p1");
        assert!(p1.warnings.is_empty());
        assert_eq!(p1.groups[0].tls_minor_ver, Some(1));
        let g1 = build_genomes_from_dsl(&p1, &DpiUserOverrides::default());
        let formatted = format_genome_as_dsl(&g1[0]);
        assert!(formatted.contains("-m1"), "expected -m1 in '{formatted}'");

        let p2 = parse_byedpi_strategy("-m3 -f-1 -n {sni} -Qr -At,r,s,c -s3:5:2+sm -d3:5:3+s")
            .expect("p2");
        assert!(p2.warnings.is_empty());
        assert_eq!(p2.groups.len(), 2);
        assert_eq!(p2.groups[0].tls_minor_ver, Some(3));
        assert_eq!(p2.groups[0].fake_sni.as_deref(), Some("www.google.com"));

        let p3 = parse_byedpi_strategy("-f1+nm -q5+hm -t5").expect("p3");
        assert!(p3.warnings.is_empty());
        match &p3.groups[0].steps[0] {
            DesyncStep::Fake(spec) => assert_eq!(spec.anchor, PosAnchor::PacketMid),
            other => panic!("expected Fake step, got {other:?}"),
        }
        match &p3.groups[0].steps[1] {
            DesyncStep::Disoob(spec) => assert_eq!(spec.anchor, PosAnchor::HostMidSld),
            other => panic!("expected Disoob step, got {other:?}"),
        }

        let p4 = parse_byedpi_strategy("-f-200 -r-5+se -a2 -O1").expect("p4");
        assert!(p4.warnings.is_empty());

        let p5 = parse_byedpi_strategy("-s1 -o1 -S").expect("p5");
        assert_eq!(p5.groups.len(), 1);
        assert!(p5.warnings.iter().any(|w| w.contains("-S")));

        let p6 = parse_byedpi_strategy("--tls-minor 2 -r1+s").expect("p6");
        assert_eq!(p6.groups[0].tls_minor_ver, Some(2));

        assert!(parse_byedpi_strategy("-m9 -r1+s").is_err());
        assert!(parse_byedpi_strategy("--tlsminor 5 -r1+s").is_err());
        assert!(parse_byedpi_strategy("--disorder-ttl 0 -d1").is_err());
        assert!(parse_byedpi_strategy("--disorder-ttl 17 -d1").is_err());
    }

    #[test]
    fn resolves_byedpi_h_sd_sl_nm_anchors_and_disorder_ttl_roundtrip() {
        let host = "rr5---sn-uxaxufvg0-bvwl.googlevideo.com";
        let tls_ch = vela_proto::build_fake_tls_client_hello(host, 517, 19);
        let sni = vela_proto::locate_tls_client_hello_sni(&tls_ch).unwrap();

        let off_h = resolve_pos_offsets_for_payload(
            &tls_ch,
            Some(sni),
            0,
            &parse_pos_spec("0+h").unwrap(),
        );
        assert_eq!(off_h, vec![sni.start]);

        let off_sd = resolve_pos_offsets_for_payload(
            &tls_ch,
            Some(sni),
            0,
            &parse_pos_spec("0+sd").unwrap(),
        );
        assert_eq!(off_sd, vec![sni.sld_start_offset(&tls_ch)]);
        assert_eq!(&tls_ch[off_sd[0]..sni.end], b"googlevideo.com");

        let off_sl = resolve_pos_offsets_for_payload(
            &tls_ch,
            Some(sni),
            0,
            &parse_pos_spec("0+sl").unwrap(),
        );
        assert_eq!(off_sl, vec![sni.mid_sld_offset(&tls_ch)]);

        let off_nm = resolve_pos_offsets_for_payload(
            &tls_ch,
            Some(sni),
            0,
            &parse_pos_spec("1+nm").unwrap(),
        );
        assert_eq!(off_nm, vec![tls_ch.len() / 2 + 1]);

        let http_req = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let h_span = vela_proto::locate_http_host_header(http_req).unwrap();
        let http_host = SniSpan {
            start: h_span.value_start,
            end: h_span.value_end,
        };
        let hdr_end = http_req.len();
        assert_eq!(
            resolve_pos_offsets_for_payload(
                http_req,
                Some(http_host),
                hdr_end,
                &parse_pos_spec("0+h").unwrap(),
            ),
            vec![h_span.value_start]
        );

        let parsed = parse_byedpi_strategy("-d1 -s0+sd -r1+sl --disorder-ttl 2 -t8")
            .expect("disorder-ttl strategy");
        assert!(parsed.warnings.is_empty(), "warnings={:?}", parsed.warnings);
        assert_eq!(parsed.groups[0].disorder_ttl, Some(2));
        assert_eq!(parsed.groups[0].fake_ttl, FakeTtlMode::FixedTtl(8));
        let g = build_genomes_from_dsl(&parsed, &DpiUserOverrides::default());
        let formatted = format_genome_as_dsl(&g[0]);
        assert!(formatted.contains("--disorder-ttl 2"), "got '{formatted}'");
        assert!(formatted.contains("-t8"), "got '{formatted}'");
        assert!(formatted.contains("+sd"), "got '{formatted}'");
        let reparsed = parse_byedpi_strategy(&formatted).expect("reparse");
        assert_eq!(reparsed.groups[0].disorder_ttl, Some(2));
        assert_eq!(reparsed.groups[0].fake_ttl, FakeTtlMode::FixedTtl(8));
    }

    #[test]
    fn parses_oob_escape_sequences_and_endsld_sniext_tokens() {
        assert_eq!(parse_oob_byte(r"\x00"), 0x00);
        assert_eq!(parse_oob_byte(r"\X41"), 0x41);
        assert_eq!(parse_oob_byte(r"\0"), 0x00);
        assert_eq!(parse_oob_byte(r"\n"), b'\n');
        assert_eq!(parse_oob_byte(r"\r"), b'\r');
        assert_eq!(parse_oob_byte(r"\t"), b'\t');
        assert!(is_pos_token("endsld+1"));
        assert!(is_pos_token("endsld-1"));
        assert!(is_pos_token("sniext+2"));
        assert!(is_pos_token("sniext-1"));
    }

    #[test]
    fn accepts_byedpi_standalone_marker_tokens_without_unexpected_warnings() {
        let parsed = parse_byedpi_strategy(
            "-r1+s -d1 -s0+se --hostfakesplit host,chunks=3 --autottl 2:3-4 -e a -Me endsld +n endhost +n midsld -H googlevideo.com --drop-quic",
        )
        .expect("byedpi marker strategy");
        assert!(
            parsed
                .warnings
                .iter()
                .all(|w| !w.contains("unexpected token")),
            "unexpected token warning found: {:?}",
            parsed.warnings
        );
    }
}
    #[test]
    fn inspection_reports_final_numbers_after_clamping_and_overwriting() {
        let report = inspect_byedpi_strategy("-s1 --rcvbuf 512 --rcvbuf 1:32 -Ac -s2 --rcvbuf 4096");
        assert_eq!(report.groups, 2);
        assert!(report.effective[0].contains(&"rcvbuf_init = 256".to_owned()));
        assert!(report.effective[0].contains(&"rcvbuf_restore = 65536".to_owned()));
        assert!(!report.effective[0].contains(&"rcvbuf_init = 512".to_owned()));
        assert!(report.effective[1].contains(&"rcvbuf_init = 4096".to_owned()));
    }
