//! Plaintext HTTP request detection, `Host:` header extraction, and case-mix desync mutation.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HttpHostSpan {
    pub header_name_start: usize,
    pub value_start: usize,
    pub value_end: usize,
}

impl HttpHostSpan {
    pub fn midpoint(self) -> usize {
        self.value_start + (self.value_end.saturating_sub(self.value_start)) / 2
    }
}

pub fn is_plaintext_http_request(buf: &[u8]) -> bool {
    const METHODS: &[&[u8]] = &[
        b"GET ",
        b"POST ",
        b"HEAD ",
        b"PUT ",
        b"DELETE ",
        b"OPTIONS ",
        b"PATCH ",
        b"CONNECT ",
    ];
    METHODS.iter().any(|m| buf.starts_with(m))
}

/// Locates the `Host:` header name and trimmed value byte offsets inside an HTTP/1.x request.
pub fn locate_http_host_header(buf: &[u8]) -> Option<HttpHostSpan> {
    if !is_plaintext_http_request(buf) {
        return None;
    }
    let header_limit = find_double_crlf(buf).unwrap_or(buf.len().min(8192));
    let slice = &buf[..header_limit];

    let mut line_start = 0usize;
    while line_start < slice.len() {
        let rel_end = slice[line_start..]
            .iter()
            .position(|&b| b == b'\n')
            .map(|i| line_start + i)
            .unwrap_or(slice.len());
        let line = &slice[line_start..rel_end];
        if line.len() >= 5 && line[..5].eq_ignore_ascii_case(b"host:") {
            let mut v_start = line_start + 5;
            while v_start < rel_end && (slice[v_start] == b' ' || slice[v_start] == b'\t') {
                v_start += 1;
            }
            let mut v_end = rel_end;
            while v_end > v_start && matches!(slice[v_end - 1], b'\r' | b' ' | b'\t') {
                v_end -= 1;
            }
            if v_end > v_start {
                return Some(HttpHostSpan {
                    header_name_start: line_start,
                    value_start: v_start,
                    value_end: v_end,
                });
            }
        }
        line_start = rel_end.saturating_add(1);
    }
    None
}

/// Rewrites `Host:` -> `hOsT:` and alternates hostname ASCII letter casing in-place without changing length.
pub fn mutate_http_host_mixed_case(buf: &[u8]) -> Option<Vec<u8>> {
    let span = locate_http_host_header(buf)?;
    let mut out = buf.to_vec();
    if span.header_name_start + 4 <= out.len() {
        out[span.header_name_start..span.header_name_start + 4].copy_from_slice(b"hOsT");
    }
    for (idx, byte) in out[span.value_start..span.value_end].iter_mut().enumerate() {
        if byte.is_ascii_alphabetic() {
            *byte = if idx % 2 == 0 {
                byte.to_ascii_lowercase()
            } else {
                byte.to_ascii_uppercase()
            };
        }
    }
    Some(out)
}

/// Applies independent clean-room plaintext HTTP header evasion transforms (`-M h,d,r,e` / `--methodeol`).
/// Preserves any HTTP body bytes verbatim.
pub fn mutate_http_request(
    buf: &[u8],
    host_case: bool,
    dom_case: bool,
    method_space: bool,
    unix_eol: bool,
    method_eol: bool,
) -> Vec<u8> {
    let mut out = buf.to_vec();

    // 1. Apply Host header name and hostname casing independently before offsets shift.
    if (host_case || dom_case)
        && let Some(span) = locate_http_host_header(&out)
    {
        if host_case && span.header_name_start + 4 <= out.len() {
            out[span.header_name_start..span.header_name_start + 4].copy_from_slice(b"hOsT");
        }
        if dom_case {
            for (idx, byte) in out[span.value_start..span.value_end].iter_mut().enumerate() {
                if byte.is_ascii_alphabetic() {
                    *byte = if idx % 2 == 0 {
                        byte.to_ascii_lowercase()
                    } else {
                        byte.to_ascii_uppercase()
                    };
                }
            }
        }
    }

    // 2. Method space (`-Mr`): duplicate the space separating HTTP method from request target.
    if method_space
        && let Some(sp) = out.iter().position(|&b| b == b' ')
    {
        out.insert(sp, b' ');
    }

    // 3. Unix EOL (`-Me`): rewrite `\r\n` -> `\n` strictly within the HTTP header block.
    if unix_eol {
        let hdr_end = find_double_crlf(&out).unwrap_or(out.len());
        let mut rewritten = Vec::with_capacity(out.len());
        let mut i = 0usize;
        while i < hdr_end {
            if i + 1 < hdr_end && out[i] == b'\r' && out[i + 1] == b'\n' {
                rewritten.push(b'\n');
                i += 2;
            } else {
                rewritten.push(out[i]);
                i += 1;
            }
        }
        rewritten.extend_from_slice(&out[hdr_end..]);
        out = rewritten;
    }

    // 4. Method EOL (`--methodeol`): prepend a single line break before the HTTP method line.
    if method_eol {
        let prefix: &[u8] = if unix_eol { b"\n" } else { b"\r\n" };
        let mut with_prefix = Vec::with_capacity(out.len() + prefix.len());
        with_prefix.extend_from_slice(prefix);
        with_prefix.extend_from_slice(&out);
        out = with_prefix;
    }

    out
}

fn find_double_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|idx| idx + 4)
}
