//! Clean-room Cloudflare WARP device enrollment (`POST /v0a5641/reg`) over direct
//! protected TLS 1.3 bootstrap Anycast IPs (`mirrly-warp` §4).

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpSocket, TcpStream};
use tokio_rustls::TlsConnector;

use crate::crypto::{encode_b64, generate_x25519_keypair, parse_client_id_reserved};
use crate::emit_log;
#[cfg(unix)]
use crate::protect_raw_fd;

pub const ZERO_TRUST_HOST: &str = "zero-trust-client.cloudflareclient.com";
pub const CF_API_HOST: &str = "api.cloudflareclient.com";
pub const CF_REG_PATH_V2158: &str = "/v0a2158/reg";

/// Official Cloudflare Zero-Trust WARP Anycast IPs supporting SNI-less TLS 1.3 (`ByeByeDPI WarpConfig.kt`).
pub const ZERO_TRUST_BOOTSTRAP_V4: &[Ipv4Addr] = &[
    Ipv4Addr::new(162, 159, 137, 105),
    Ipv4Addr::new(162, 159, 138, 105),
];

/// Verified Cloudflare `/reg` Anycast bootstrap IPs (Phase 2 standard HTTPS fallback).
pub const VERIFIED_CF_REG_BOOTSTRAP_V4: &[Ipv4Addr] = &[
    Ipv4Addr::new(162, 159, 197, 3),
    Ipv4Addr::new(162, 159, 197, 4),
    Ipv4Addr::new(162, 159, 36, 1),
    Ipv4Addr::new(162, 159, 46, 1),
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AwgEnrolledIdentity {
    pub private_key_b64: String,
    pub public_key_b64: String,
    pub peer_public_key_b64: String,
    pub client_id_b64: String,
    pub client_id_reserved: [u8; 3],
    pub address_v4: Ipv4Addr,
    pub address_v6: Option<Ipv6Addr>,
    pub reg_id: String,
    pub token: String,
    pub account_type: String,
}

impl AwgEnrolledIdentity {
    pub fn to_json_string(&self) -> String {
        let v6_str = self
            .address_v6
            .map(|v| v.to_string())
            .unwrap_or_default();
        format!(
            "{{\"ok\":true,\"privateKey\":\"{}\",\"publicKey\":\"{}\",\"peerPublicKey\":\"{}\",\"clientId\":\"{}\",\"reserved\":[{},{},{}],\"addressV4\":\"{}\",\"addressV6\":\"{}\",\"regId\":\"{}\",\"token\":\"{}\",\"accountType\":\"{}\"}}",
            escape_json(&self.private_key_b64),
            escape_json(&self.public_key_b64),
            escape_json(&self.peer_public_key_b64),
            escape_json(&self.client_id_b64),
            self.client_id_reserved[0],
            self.client_id_reserved[1],
            self.client_id_reserved[2],
            self.address_v4,
            escape_json(&v6_str),
            escape_json(&self.reg_id),
            escape_json(&self.token),
            escape_json(&self.account_type),
        )
    }
}

/// Synchronous blocking wrapper around `enroll_warp_account` for JNI/FFI callers outside Tokio.
pub fn enroll_warp_account_blocking(device_model: &str) -> Result<AwgEnrolledIdentity, String> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("rt_build_err: {e}"))?;
    rt.block_on(enroll_warp_account(device_model))
}

/// Formats current UTC timestamp as `YYYY-MM-DDTHH:MM:SS.000Z` without external crates.
pub fn utc_now_iso8601() -> String {
    let total_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1_767_225_600);
    let days = (total_secs / 86_400) as i64;
    let sod = total_secs % 86_400;
    let hour = sod / 3_600;
    let min = (sod % 3_600) / 60;
    let sec = sod % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(month <= 2);

    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}.000Z")
}

fn make_reg_payload(_device_model: &str) -> (String, String, String) {
    let (priv_bytes, pub_bytes) = generate_x25519_keypair();
    let priv_b64 = encode_b64(&priv_bytes);
    let pub_b64 = encode_b64(&pub_bytes);

    let tos = utc_now_iso8601();
    let body = format!(
        "{{\"key\":\"{}\",\"install_id\":\"\",\"fcm_token\":\"\",\"tos\":\"{}\",\"model\":\"Android\",\"type\":\"Android\",\"locale\":\"en_US\"}}",
        escape_json(&pub_b64),
        escape_json(&tos),
    );
    (priv_b64, pub_b64, body)
}

/// Formats Cloudflare WARP HTTP/1.1 registration request with mandatory `CF-Client-Version`.
pub fn format_reg_http_request(
    method: &str,
    path: &str,
    http_host: &str,
    auth_token: Option<&str>,
    json_body: &str,
) -> String {
    let auth_hdr = auth_token
        .map(|tok| format!("Authorization: Bearer {tok}\r\n"))
        .unwrap_or_default();
    format!(
        "{method} {path} HTTP/1.1\r\n\
         Host: {http_host}\r\n\
         User-Agent: okhttp/3.12.1\r\n\
         CF-Client-Version: a-6.11-2223\r\n\
         {auth_hdr}\
         Content-Type: application/json; charset=UTF-8\r\n\
         Accept: application/json\r\n\
         Accept-Encoding: identity\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n{}",
        json_body.len(),
        json_body
    )
}

/// Splits the first outbound TLS write (`ClientHello`) at 2 bytes when TCP-split enroll is enabled.
struct SplitFirstTlsWriteStream {
    inner: TcpStream,
    did_split_first: bool,
}

impl SplitFirstTlsWriteStream {
    fn new(inner: TcpStream, enable_split: bool) -> Self {
        Self {
            inner,
            did_split_first: !enable_split,
        }
    }
}

impl AsyncRead for SplitFirstTlsWriteStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for SplitFirstTlsWriteStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if !self.did_split_first && buf.len() >= 10 {
            match Pin::new(&mut self.inner).poll_write(cx, &buf[..2]) {
                Poll::Ready(Ok(n)) => {
                    self.did_split_first = true;
                    Poll::Ready(Ok(n))
                }
                other => other,
            }
        } else {
            self.did_split_first = true;
            Pin::new(&mut self.inner).poll_write(cx, buf)
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Registers a fresh Curve25519 identity with Cloudflare WARP (`POST /v0a2158/reg` + `PATCH warp_enabled=true`)
/// preferring Zero-Trust No-SNI TLS 1.3 to evade TSPU SNI filtering, with standard HTTPS fallback.
pub async fn enroll_warp_account(device_model: &str) -> Result<AwgEnrolledIdentity, String> {
    let mut root_store = RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    #[expect(
        deprecated,
        reason = "ring provider compiles cleanly across all 4 Android NDK ABIs without CMake/NASM"
    )]
    let provider = Arc::new(rustls::crypto::ring::default_provider());

    let mut no_sni_cfg = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("tls_cfg_err: {e}"))?
        .with_root_certificates(root_store.clone())
        .with_no_client_auth();
    no_sni_cfg.enable_sni = false;
    let no_sni_connector = TlsConnector::from(Arc::new(no_sni_cfg));

    let std_cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("tls_cfg_err: {e}"))?
        .with_root_certificates(root_store)
        .with_no_client_auth();
    let std_connector = TlsConnector::from(Arc::new(std_cfg));

    let mut last_err = String::from("no bootstrap IP succeeded");

    // Phase 1: SNI-less TLS 1.3 directly to Zero-Trust WARP Anycast IPs (straight + TCP-split ClientHello)
    let phase1_attempts = [
        (ZERO_TRUST_BOOTSTRAP_V4[0], false, "No-SNI"),
        (ZERO_TRUST_BOOTSTRAP_V4[1], false, "No-SNI"),
        (ZERO_TRUST_BOOTSTRAP_V4[0], true, "No-SNI Split"),
        (ZERO_TRUST_BOOTSTRAP_V4[1], true, "No-SNI Split"),
    ];
    for (ip4, split_hello, label) in phase1_attempts {
        let (priv_b64, pub_b64, body) = make_reg_payload(device_model);
        let addr = SocketAddr::new(IpAddr::V4(ip4), 443);
        match send_reg_http_once(
            addr,
            &no_sni_connector,
            ZERO_TRUST_HOST,
            "POST",
            CF_REG_PATH_V2158,
            None,
            &body,
            split_hello,
        )
        .await
        {
            Ok(resp_json) => {
                match parse_reg_response(&resp_json, &priv_b64, &pub_b64) {
                    Ok(identity) => {
                        let already_enabled = find_json_bool(&resp_json, "warp_enabled").unwrap_or(false);
                        if !already_enabled && !identity.reg_id.is_empty() && !identity.token.is_empty() {
                            let patch_path = format!("{CF_REG_PATH_V2158}/{}", identity.reg_id);
                            let mut activated = false;
                            let sibling = if ip4 == ZERO_TRUST_BOOTSTRAP_V4[0] {
                                ZERO_TRUST_BOOTSTRAP_V4[1]
                            } else {
                                ZERO_TRUST_BOOTSTRAP_V4[0]
                            };
                            for p_ip in [ip4, sibling] {
                                let p_addr = SocketAddr::new(IpAddr::V4(p_ip), 443);
                                match send_reg_http_once(
                                    p_addr,
                                    &no_sni_connector,
                                    ZERO_TRUST_HOST,
                                    "PATCH",
                                    &patch_path,
                                    Some(&identity.token),
                                    "{\"warp_enabled\":true}",
                                    split_hello,
                                )
                                .await
                                {
                                    Ok(_) => {
                                        emit_log(0, &format!("vela-awg: enroll {label} {ip4} + PATCH ok ({p_ip})"));
                                        activated = true;
                                        break;
                                    }
                                    Err(pe) => {
                                        emit_log(1, &format!("vela-awg: enroll PATCH {p_ip} failed: {pe}"));
                                    }
                                }
                            }
                            if !activated {
                                last_err = format!("{ip4} ({label}): PATCH warp_enabled=true failed");
                                continue;
                            }
                        } else {
                            emit_log(0, &format!("vela-awg: enroll {label} {ip4} ok (already active)"));
                        }
                        return Ok(identity);
                    }
                    Err(parse_err) => {
                        last_err = format!(
                            "{ip4} ({label}): parse /reg failed ({parse_err}, len={})",
                            resp_json.len()
                        );
                        emit_log(2, &format!("vela-awg: enroll {last_err}"));
                    }
                }
            }
            Err(e) => {
                last_err = format!("{ip4} ({label}): {e}");
                emit_log(1, &format!("vela-awg: enroll attempt {last_err}"));
            }
        }
    }

    // Phase 2: Standard HTTPS bootstrap fallback on /v0a2158/reg
    for &ip4 in VERIFIED_CF_REG_BOOTSTRAP_V4.iter().take(2) {
        let (priv_b64, pub_b64, body) = make_reg_payload(device_model);
        let addr = SocketAddr::new(IpAddr::V4(ip4), 443);
        match send_reg_http_once(
            addr,
            &std_connector,
            CF_API_HOST,
            "POST",
            CF_REG_PATH_V2158,
            None,
            &body,
            false,
        )
        .await
        {
            Ok(resp_json) => {
                match parse_reg_response(&resp_json, &priv_b64, &pub_b64) {
                    Ok(identity) => {
                        let already_enabled = find_json_bool(&resp_json, "warp_enabled").unwrap_or(false);
                        if !already_enabled && !identity.reg_id.is_empty() && !identity.token.is_empty() {
                            let patch_path = format!("{CF_REG_PATH_V2158}/{}", identity.reg_id);
                            match send_reg_http_once(
                                addr,
                                &std_connector,
                                CF_API_HOST,
                                "PATCH",
                                &patch_path,
                                Some(&identity.token),
                                "{\"warp_enabled\":true}",
                                false,
                            )
                            .await
                            {
                                Ok(_) => {
                                    emit_log(0, &format!("vela-awg: enroll Phase2 HTTPS {ip4} + PATCH ok"));
                                }
                                Err(pe) => {
                                    last_err = format!("{ip4}: Phase2 PATCH warp_enabled=true failed ({pe})");
                                    emit_log(1, &format!("vela-awg: {last_err}"));
                                    continue;
                                }
                            }
                        } else {
                            emit_log(0, &format!("vela-awg: enroll Phase2 HTTPS {ip4} ok"));
                        }
                        return Ok(identity);
                    }
                    Err(parse_err) => {
                        last_err = format!(
                            "{ip4}: parse /reg failed ({parse_err}, len={})",
                            resp_json.len()
                        );
                        emit_log(2, &format!("vela-awg: enroll Phase2 {last_err}"));
                    }
                }
            }
            Err(e) => {
                last_err = format!("{ip4}: {e}");
                emit_log(1, &format!("vela-awg: enroll Phase2 {last_err}"));
            }
        }
    }
    Err(last_err)
}

#[allow(clippy::too_many_arguments)]
async fn send_reg_http_once(
    addr: SocketAddr,
    connector: &TlsConnector,
    http_host: &str,
    method: &str,
    path: &str,
    auth_token: Option<&str>,
    json_body: &str,
    split_hello: bool,
) -> io::Result<String> {
    let deadline = Duration::from_millis(5_500);
    let sni = ServerName::try_from(http_host.to_owned())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad SNI"))?;

    tokio::time::timeout(deadline, async {
        let sock = TcpSocket::new_v4()?;
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            if !protect_raw_fd(sock.as_raw_fd()) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "VpnService.protect failed for /reg socket",
                ));
            }
        }
        let stream = sock.connect(addr).await?;
        let _ = stream.set_nodelay(true);
        let wrapped = SplitFirstTlsWriteStream::new(stream, split_hello);
        let mut tls = connector.connect(sni, wrapped).await?;

        let req = format_reg_http_request(method, path, http_host, auth_token, json_body);
        tls.write_all(req.as_bytes()).await?;
        tls.flush().await?;

        let mut raw = Vec::with_capacity(4096);
        let mut buf = [0u8; 2048];
        loop {
            match tls.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => {
                    if raw.len() + n > 65_536 {
                        raw.extend_from_slice(&buf[..n.min(65_536 - raw.len())]);
                        break;
                    }
                    raw.extend_from_slice(&buf[..n]);
                }
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof && !raw.is_empty() => break,
                Err(e) => return Err(e),
            }
        }
        extract_http_json_body(&raw)
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "/reg request timeout"))?
}

pub fn extract_http_json_body(raw: &[u8]) -> io::Result<String> {
    let Some(hdr_end) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "missing HTTP header terminator",
        ));
    };
    let hdr_str = String::from_utf8_lossy(&raw[..hdr_end]);
    let status_ok = hdr_str
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .is_some_and(|code| code == "200" || code == "201");
    if !status_ok {
        let code = hdr_str.lines().next().unwrap_or("HTTP ?");
        return Err(io::Error::other(format!("HTTP error: {code}")));
    }
    let body_raw = &raw[hdr_end + 4..];
    if hdr_str
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        Ok(decode_chunked_body(body_raw))
    } else {
        Ok(String::from_utf8_lossy(body_raw).into_owned())
    }
}

fn decode_chunked_body(mut data: &[u8]) -> String {
    let mut out = Vec::with_capacity(data.len());
    while let Some(pos) = data.windows(2).position(|w| w == b"\r\n") {
        let size_line = String::from_utf8_lossy(&data[..pos]);
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let Ok(chunk_len) = usize::from_str_radix(size_hex, 16) else {
            break;
        };
        data = &data[pos + 2..];
        if chunk_len == 0 || chunk_len > data.len() {
            break;
        }
        out.extend_from_slice(&data[..chunk_len]);
        data = if data.len() >= chunk_len + 2 {
            &data[chunk_len + 2..]
        } else {
            &[]
        };
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn strip_cidr_and_port(raw: &str, is_v6: bool) -> &str {
    let no_cidr = raw.split('/').next().unwrap_or(raw).trim();
    if is_v6 {
        if let Some(after_open) = no_cidr.strip_prefix('[') {
            return after_open.split(']').next().unwrap_or(after_open).trim();
        }
        no_cidr
    } else {
        no_cidr.split(':').next().unwrap_or(no_cidr).trim()
    }
}

pub fn parse_reg_response(
    json: &str,
    private_key_b64: &str,
    public_key_b64: &str,
) -> Result<AwgEnrolledIdentity, String> {
    if find_json_bool(json, "success") == Some(false) {
        return Err("Cloudflare /reg returned success=false".to_owned());
    }
    let reg_id = find_json_string(json, "id").unwrap_or_default();
    let token = find_json_string(json, "token").unwrap_or_default();
    if reg_id.trim().is_empty() || token.trim().is_empty() {
        return Err("missing required registration id/token in /reg response".to_owned());
    }
    let raw_cid = find_json_string(json, "client_id").unwrap_or_default();
    let (client_id_b64, reserved) = if raw_cid.trim().is_empty() {
        emit_log(1, "vela-awg: /reg response omitted client_id; defaulting reserved=[0,0,0]");
        (String::new(), [0u8; 3])
    } else if let Some(res) = parse_client_id_reserved(&raw_cid) {
        (raw_cid, res)
    } else {
        emit_log(1, "vela-awg: non-3B client_id in /reg response; defaulting reserved=[0,0,0]");
        (String::new(), [0u8; 3])
    };

    let peers_scope = find_json_object_slice(json, "config").unwrap_or(json);
    let peer_pub = find_json_string(peers_scope, "public_key")
        .unwrap_or_else(|| "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=".to_owned());

    // Scope v4/v6 extraction strictly to interface.addresses so peers[].endpoint.v4:2408 never shadows it
    let iface_scope = find_json_object_slice(json, "interface").unwrap_or(peers_scope);
    let addrs_scope = find_json_object_slice(iface_scope, "addresses")
        .or_else(|| find_json_object_slice(json, "addresses"));

    let v4_raw = addrs_scope
        .and_then(|s| find_json_string(s, "v4"))
        .ok_or_else(|| "missing interface.addresses.v4 in /reg response".to_owned())?;
    let address_v4: Ipv4Addr = strip_cidr_and_port(&v4_raw, false)
        .parse()
        .map_err(|_| format!("invalid assigned WARP IPv4 ({v4_raw})"))?;

    let address_v6 = addrs_scope
        .and_then(|s| find_json_string(s, "v6"))
        .and_then(|s| strip_cidr_and_port(&s, true).parse::<Ipv6Addr>().ok());

    let account_type = find_json_string(json, "account_type")
        .unwrap_or_else(|| "free".to_owned());

    Ok(AwgEnrolledIdentity {
        private_key_b64: private_key_b64.to_owned(),
        public_key_b64: public_key_b64.to_owned(),
        peer_public_key_b64: peer_pub,
        client_id_b64,
        client_id_reserved: reserved,
        address_v4,
        address_v6,
        reg_id,
        token,
        account_type,
    })
}

fn find_json_object_slice<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("\"{key}\"");
    let mut search_from = 0usize;
    while let Some(rel) = json[search_from..].find(&needle) {
        let after_key = search_from + rel + needle.len();
        let rest = &json[after_key..];
        let trimmed = rest.trim_start();
        if let Some(after_colon) = trimmed.strip_prefix(':') {
            let val_area = after_colon.trim_start();
            if val_area.starts_with('{') {
                let start_off = json.len() - val_area.len();
                let mut depth = 0usize;
                let mut in_str = false;
                let mut escaped = false;
                for (idx, ch) in val_area.char_indices() {
                    if in_str {
                        if escaped {
                            escaped = false;
                        } else if ch == '\\' {
                            escaped = true;
                        } else if ch == '"' {
                            in_str = false;
                        }
                    } else {
                        match ch {
                            '"' => in_str = true,
                            '{' => depth += 1,
                            '}' => {
                                depth = depth.saturating_sub(1);
                                if depth == 0 {
                                    return Some(&json[start_off..start_off + idx + ch.len_utf8()]);
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
        search_from = after_key;
    }
    None
}

fn find_json_bool(json: &str, key: &str) -> Option<bool> {
    let needle = format!("\"{key}\"");
    let mut search_from = 0usize;
    while let Some(rel) = json[search_from..].find(&needle) {
        let after_key = search_from + rel + needle.len();
        let rest = json[after_key..].trim_start();
        if let Some(after_colon) = rest.strip_prefix(':') {
            let val_area = after_colon.trim_start();
            if val_area.starts_with("true") {
                return Some(true);
            }
            if val_area.starts_with("false") {
                return Some(false);
            }
        }
        search_from = after_key;
    }
    None
}

fn find_json_string(json: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let mut search_from = 0usize;
    while let Some(rel) = json[search_from..].find(&needle) {
        let after_key = search_from + rel + needle.len();
        let rest = json[after_key..].trim_start();
        if let Some(after_colon) = rest.strip_prefix(':') {
            let val_area = after_colon.trim_start();
            if let Some(inner) = val_area.strip_prefix('"') {
                let mut out = String::new();
                let mut chars = inner.chars();
                while let Some(ch) = chars.next() {
                    if ch == '\\' {
                        match chars.next()? {
                            'n' => out.push('\n'),
                            'r' => out.push('\r'),
                            't' => out.push('\t'),
                            c => out.push(c),
                        }
                    } else if ch == '"' {
                        return Some(out);
                    } else {
                        out.push(ch);
                    }
                }
            }
        }
        search_from = after_key;
    }
    None
}

fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            _ => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_wrapped_and_flat_cloudflare_reg_responses() {
        let wrapped = r#"{
          "result": {
            "id": "e2b9c7a1-4321",
            "token": "tok_abc",
            "config": {
              "client_id": "bH0B",
              "interface": {
                "addresses": {
                  "v4": "172.16.0.2/32",
                  "v6": "2606:4700:110:8780::2/128"
                }
              },
              "peers": [{
                "public_key": "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="
              }]
            }
          },
          "success": true
        }"#;
        let id = parse_reg_response(wrapped, "PRIV", "PUB").unwrap();
        assert_eq!(id.client_id_reserved, [108, 125, 1]);
        assert_eq!(id.address_v4, Ipv4Addr::new(172, 16, 0, 2));
        assert_eq!(
            id.address_v6,
            Some("2606:4700:110:8780::2".parse().unwrap())
        );
        assert_eq!(id.token, "tok_abc");
        let serialized = id.to_json_string();
        assert!(serialized.contains("\"ok\":true"));
        assert!(serialized.contains("\"reserved\":[108,125,1]"));
    }

    #[test]
    fn extracts_chunked_http_json_body() {
        let http = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n12\r\n{\"client_id\":\"AA\"}\r\n0\r\n\r\n";
        let body = extract_http_json_body(http).unwrap();
        assert_eq!(body, "{\"client_id\":\"AA\"}");
    }

    #[test]
    fn formats_utc_iso8601_timestamp() {
        let ts = utc_now_iso8601();
        assert_eq!(ts.len(), 24);
        assert!(ts.ends_with(".000Z"), "ts={ts}");
        assert_eq!(&ts[4..5], "-");
        assert_eq!(&ts[7..8], "-");
        assert_eq!(&ts[10..11], "T");
    }

    #[test]
    fn parses_real_cloudflare_order_where_peers_endpoint_precedes_interface_addresses() {
        let real_order = r#"{
          "id": "dev-123",
          "type": "Android",
          "token": "tok_real",
          "warp_enabled": false,
          "config": {
            "client_id": "bH0B",
            "peers": [{
              "public_key": "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
              "endpoint": {
                "v4": "162.159.192.1:2408",
                "v6": "[2606:4700:d0::a29f:c001]:2408",
                "host": "engage.cloudflareclient.com:2408"
              }
            }],
            "interface": {
              "addresses": {
                "v4": "172.16.0.2/32",
                "v6": "2606:4700:110:8914:18e9:8c80:fe8:529e/128"
              }
            }
          }
        }"#;
        let id = parse_reg_response(real_order, "PRIV", "PUB").unwrap();
        assert_eq!(id.address_v4, Ipv4Addr::new(172, 16, 0, 2));
        assert_eq!(
            id.address_v6,
            Some("2606:4700:110:8914:18e9:8c80:fe8:529e".parse().unwrap())
        );
        assert_eq!(id.client_id_reserved, [108, 125, 1]);
        assert_eq!(id.reg_id, "dev-123");

        let no_cid = r#"{"id":"dev-nocid","token":"tok-nocid","config":{"peers":[{"public_key":"bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=","endpoint":{"v4":"162.159.192.1:2408"}}],"interface":{"addresses":{"v4":"172.16.0.3/32"}}}}"#;
        let fallback_id = parse_reg_response(no_cid, "PRIV", "PUB").unwrap();
        assert_eq!(fallback_id.client_id_reserved, [0, 0, 0]);
        assert_eq!(fallback_id.address_v4, Ipv4Addr::new(172, 16, 0, 3));
    }

    #[test]
    fn enroll_http_request_includes_cloudflare_warp_client_headers() {
        let req = format_reg_http_request(
            "POST",
            "/v0a2158/reg",
            ZERO_TRUST_HOST,
            None,
            "{\"model\":\"Android\"}",
        );
        assert!(req.contains("User-Agent: okhttp/3.12.1\r\n"));
        assert!(req.contains("CF-Client-Version: a-6.11-2223\r\n"));
        assert!(req.contains("Accept-Encoding: identity\r\n"));
        assert!(req.contains("Host: zero-trust-client.cloudflareclient.com\r\n"));
    }

    #[test]
    fn parse_reg_response_rejects_invalid_or_incomplete_payloads() {
        let err_false = r#"{"success":false,"errors":[{"message":"denied"}]}"#;
        assert!(parse_reg_response(err_false, "PRIV", "PUB").is_err());

        let missing_id = r#"{"token":"tok","config":{"peers":[{"public_key":"bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=","endpoint":{"v4":"162.159.192.1:2408"}}],"interface":{"addresses":{"v4":"172.16.0.2/32"}}}}"#;
        assert!(parse_reg_response(missing_id, "PRIV", "PUB").is_err());

        let missing_v4 = r#"{"id":"dev-1","token":"tok","config":{"peers":[{"public_key":"bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=","endpoint":{"v4":"162.159.192.1:2408"}}],"interface":{"addresses":{}}}}"#;
        assert!(parse_reg_response(missing_v4, "PRIV", "PUB").is_err());

        let html_body = "<html><body>503 Service Unavailable</body></html>";
        assert!(parse_reg_response(html_body, "PRIV", "PUB").is_err());
    }
}
