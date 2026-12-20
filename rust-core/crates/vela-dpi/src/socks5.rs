//! High-performance RFC 1928 local SOCKS5 proxy server driving `vela-dpi` cascades
//! with bounded concurrency (`Semaphore`), optimistic 0-ms local replies, live atomic config reload,
//! and pure 64 KiB L4 streaming pass-through.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::time::Duration;

use parking_lot::{Mutex, RwLock};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, lookup_host};
use tokio::runtime::{Builder as RuntimeBuilder, Runtime};
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinHandle;

use crate::engine::{
    ANTI_16KB_RELEASE_BYTES, ANTI_16KB_RELEASE_TIMEOUT_MS, DpiCounterSample, DpiProfilePreset,
    DpiRuntimeConfig, DpiTelemetry, clear_host_strategy_cache, establish_desynced_upstream,
};
use crate::sys::{ConnectedSocketOptions, release_post_handshake_clamps};
use crate::{DpiStrategyGenome, SynDeadIpTracker};

const MAX_CONCURRENT_SOCKS5_SESSIONS: usize = 512;
const L4_STREAM_CHUNK_BYTES: usize = 64 * 1024;
const INITIAL_CLIENT_PEEK_TIMEOUT_443_MS: u64 = 75;
const INITIAL_CLIENT_PEEK_TIMEOUT_OTHER_MS: u64 = 35;

struct RunningServer {
    runtime: Runtime,
    shutdown_tx: watch::Sender<bool>,
    accept_task: JoinHandle<()>,
}

/// Thread-safe controller managing the local `vela-dpi` SOCKS5 listener, live profile reloads,
/// and lock-free JSON telemetry readback.
pub struct DpiProxyController {
    config: Arc<RwLock<Arc<DpiRuntimeConfig>>>,
    telemetry: Arc<DpiTelemetry>,
    syn_tracker: Arc<Mutex<SynDeadIpTracker>>,
    listen_port: Arc<AtomicU16>,
    custom_cascade_active: AtomicBool,
    server: Mutex<Option<RunningServer>>,
}

impl Default for DpiProxyController {
    fn default() -> Self {
        Self::new()
    }
}

impl DpiProxyController {
    pub fn new() -> Self {
        Self {
            config: Arc::new(RwLock::new(Arc::new(DpiRuntimeConfig::new(
                DpiProfilePreset::AutoBalanced,
                false,
            )))),
            telemetry: Arc::new(DpiTelemetry::default()),
            syn_tracker: Arc::new(Mutex::new(SynDeadIpTracker::new())),
            listen_port: Arc::new(AtomicU16::new(0)),
            custom_cascade_active: AtomicBool::new(false),
            server: Mutex::new(None),
        }
    }

    pub fn listen_port(&self) -> u16 {
        self.listen_port.load(Ordering::Acquire)
    }

    pub fn is_running(&self) -> bool {
        self.listen_port() > 0
    }

    /// Hot-reloads the active DPI cascade preset & network profile in-place without dropping sessions,
    /// preserving an Autopilot custom cascade when `preset` and `is_mobile` remain unchanged.
    pub fn reload_config(&self, preset: DpiProfilePreset, is_mobile: bool) {
        let has_custom_dsl = crate::current_dpi_user_overrides().has_custom_dsl();
        let preserve_custom = !has_custom_dsl
            && self.custom_cascade_active.load(Ordering::Acquire)
            && {
                let cur = self.config.read();
                cur.preset == preset && cur.is_mobile == is_mobile
            };
        if preserve_custom {
            return;
        }
        self.custom_cascade_active.store(false, Ordering::Release);
        let next = Arc::new(DpiRuntimeConfig::new(preset, is_mobile));
        *self.config.write() = next;
        // Clear SYN quarantines and per-domain/AutoTTL caches on profile/network transition
        *self.syn_tracker.lock() = SynDeadIpTracker::new();
        clear_host_strategy_cache();
    }

    /// Re-applies `DpiRuntimeConfig` using the active preset and updated `DpiUserOverrides`.
    pub fn reapply_dpi_config(&self) {
        self.custom_cascade_active.store(false, Ordering::Release);
        let (preset, is_mobile) = {
            let cur = self.config.read();
            (cur.preset, cur.is_mobile)
        };
        *self.config.write() = Arc::new(DpiRuntimeConfig::new(preset, is_mobile));
        *self.syn_tracker.lock() = SynDeadIpTracker::new();
        crate::clear_host_strategy_cache_only();
    }

    /// Hot-swaps an exact validated strategy genome cascade (driven by `vela-autopilot`).
    pub fn apply_custom_cascade(
        &self,
        preset: DpiProfilePreset,
        is_mobile: bool,
        groups: Vec<DpiStrategyGenome>,
    ) -> Result<(), &'static str> {
        let next = Arc::new(DpiRuntimeConfig::with_custom_groups(
            preset,
            is_mobile,
            groups,
        )?);
        let unchanged = {
            let cur = self.config.read();
            cur.preset == preset
                && cur.is_mobile == is_mobile
                && cur.groups.len() == next.groups.len()
                && cur
                    .groups
                    .iter()
                    .zip(&next.groups)
                    .all(|(a, b)| a.same_behavior(b))
        };
        *self.config.write() = next;
        self.custom_cascade_active.store(true, Ordering::Release);
        if !unchanged {
            *self.syn_tracker.lock() = SynDeadIpTracker::new();
            crate::clear_host_strategy_cache_only();
        }
        Ok(())
    }

    pub fn sample_counters(&self) -> DpiCounterSample {
        self.telemetry.sample_counters()
    }

    pub fn snapshot_telemetry_json(&self) -> String {
        let port = self.listen_port();
        let preset = self.config.read().preset;
        self.telemetry.format_json(port > 0, port, preset)
    }

    /// Starts the local SOCKS5 DPI server, falling back across candidate ports (`preferred_port`, `10808`, `10809`, `0`).
    /// Returns the bound TCP port on success.
    pub fn start(
        &self,
        bind_host: &str,
        preferred_port: u16,
        preset: DpiProfilePreset,
        is_mobile: bool,
    ) -> io::Result<u16> {
        let mut guard = self.server.lock();
        if guard.is_some() {
            let existing = self.listen_port();
            if existing > 0 {
                self.reload_config(preset, is_mobile);
                return Ok(existing);
            }
        }

        self.reload_config(preset, is_mobile);

        let rt = RuntimeBuilder::new_multi_thread()
            .worker_threads(2)
            .thread_name("vela-dpi-worker")
            .enable_all()
            .build()?;

        let clean_host = if bind_host.trim().is_empty() {
            "127.0.0.1"
        } else {
            bind_host.trim()
        };

        let candidates = [preferred_port, 10808, 10809, 0];
        let mut bound_listener: Option<(TcpListener, u16)> = None;
        let mut last_bind_err: Option<io::Error> = None;

        for &port in &candidates {
            let bind_spec = format!("{clean_host}:{port}");
            match rt.block_on(TcpListener::bind(&bind_spec)) {
                Ok(listener) => {
                    let actual_port = listener.local_addr()?.port();
                    bound_listener = Some((listener, actual_port));
                    break;
                }
                Err(e) => last_bind_err = Some(e),
            }
        }

        let (listener, actual_port) =
            bound_listener.ok_or_else(|| last_bind_err.unwrap_or_else(|| io::Error::other("bind failed")))?;

        self.listen_port.store(actual_port, Ordering::Release);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let cfg_holder = Arc::clone(&self.config);
        let telemetry = Arc::clone(&self.telemetry);
        let syn_tracker = Arc::clone(&self.syn_tracker);
        let port_ref = Arc::clone(&self.listen_port);

        let accept_task = rt.spawn(async move {
            run_accept_loop(listener, cfg_holder, telemetry, syn_tracker, shutdown_rx).await;
            port_ref.store(0, Ordering::Release);
        });

        *guard = Some(RunningServer {
            runtime: rt,
            shutdown_tx,
            accept_task,
        });
        Ok(actual_port)
    }

    /// Gracefully stops the SOCKS5 listener and drains background workers without blocking UI callers indefinitely.
    pub fn stop(&self) {
        let running = self.server.lock().take();
        self.listen_port.store(0, Ordering::Release);
        self.custom_cascade_active.store(false, Ordering::Release);
        if let Some(srv) = running {
            let _ = srv.shutdown_tx.send(true);
            let _ = srv.runtime.block_on(async {
                let _ = tokio::time::timeout(Duration::from_millis(250), srv.accept_task).await;
            });
            srv.runtime.shutdown_timeout(Duration::from_millis(250));
        }
    }
}

async fn run_accept_loop(
    listener: TcpListener,
    cfg_holder: Arc<RwLock<Arc<DpiRuntimeConfig>>>,
    telemetry: Arc<DpiTelemetry>,
    syn_tracker: Arc<Mutex<SynDeadIpTracker>>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_SOCKS5_SESSIONS));

    loop {
        tokio::select! {
            biased;
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            accept_res = listener.accept() => {
                let Ok((client_stream, _peer)) = accept_res else {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    continue;
                };
                let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                    drop(client_stream);
                    continue;
                };
                let _ = client_stream.set_nodelay(true);
                let snap_cfg = Arc::clone(&cfg_holder.read());
                let telem = Arc::clone(&telemetry);
                let tracker = Arc::clone(&syn_tracker);
                let mut child_shutdown = shutdown_rx.clone();

                tokio::spawn(async move {
                    let _permit = permit;
                    telem.total_connections.fetch_add(1, Ordering::Relaxed);
                    telem.active_connections.fetch_add(1, Ordering::Relaxed);
                    tokio::select! {
                        _ = handle_socks5_client(client_stream, snap_cfg, &telem, &tracker) => {}
                        _ = child_shutdown.changed() => {}
                    }
                    telem.active_connections.fetch_sub(1, Ordering::Relaxed);
                });
            }
        }
    }
}

enum Socks5Target {
    Direct(SocketAddr),
    Domain(String, u16),
}

impl Socks5Target {
    fn port(&self) -> u16 {
        match self {
            Self::Direct(sa) => sa.port(),
            Self::Domain(_, p) => *p,
        }
    }

    async fn resolve(&self) -> io::Result<Vec<SocketAddr>> {
        match self {
            Self::Direct(sa) => Ok(vec![*sa]),
            Self::Domain(host, port) => {
                let addrs: Vec<SocketAddr> = tokio::time::timeout(
                    Duration::from_millis(2_500),
                    lookup_host((host.as_str(), *port)),
                )
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DNS lookup timed out"))??
                .collect();
                if addrs.is_empty() {
                    Err(io::Error::new(
                        io::ErrorKind::AddrNotAvailable,
                        "DNS returned 0 addresses",
                    ))
                } else {
                    // Prioritize IPv4 ahead of IPv6 against TSPU Cloudflare Anycast v6 blackholes
                    let mut v4: Vec<SocketAddr> =
                        addrs.iter().copied().filter(SocketAddr::is_ipv4).collect();
                    let v6: Vec<SocketAddr> =
                        addrs.into_iter().filter(SocketAddr::is_ipv6).collect();
                    v4.extend(v6);
                    Ok(v4)
                }
            }
        }
    }
}

async fn handle_socks5_client(
    mut client: TcpStream,
    cfg: Arc<DpiRuntimeConfig>,
    telemetry: &DpiTelemetry,
    syn_tracker: &Arc<Mutex<SynDeadIpTracker>>,
) -> io::Result<()> {
    // 1. Greeting: [VER=0x05, NMETHODS, METHODS...]
    let mut hdr = [0u8; 2];
    tokio::time::timeout(Duration::from_secs(4), client.read_exact(&mut hdr))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 greeting timeout"))??;

    if hdr[0] != 0x05 {
        if matches!(hdr[0], b'G' | b'P' | b'H' | b'O' | b'C') {
            let _ = client
                .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                .await;
        }
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "not SOCKS5 protocol",
        ));
    }
    let nmethods = hdr[1] as usize;
    if nmethods == 0 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "0 SOCKS5 methods"));
    }
    let mut methods = vec![0u8; nmethods];
    tokio::time::timeout(Duration::from_secs(4), client.read_exact(&mut methods))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 methods timeout"))??;

    if !methods.contains(&0x00) {
        let _ = client.write_all(&[0x05, 0xFF]).await;
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "SOCKS5 NO_AUTH not offered",
        ));
    }
    client.write_all(&[0x05, 0x00]).await?;

    // 2. Request: [VER=0x05, CMD, RSV=0x00, ATYP, DST.ADDR, DST.PORT]
    let mut req_head = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(4), client.read_exact(&mut req_head))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 request timeout"))??;

    if req_head[0] != 0x05 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid SOCKS5 request version",
        ));
    }
    if req_head[1] != 0x01 {
        // Only TCP CONNECT (0x01) in Stage 2; reply Command Not Supported (0x07)
        let _ = client
            .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "unsupported SOCKS5 command",
        ));
    }

    let target = match req_head[3] {
        0x01 => {
            let mut buf = [0u8; 6];
            tokio::time::timeout(Duration::from_secs(4), client.read_exact(&mut buf))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 IPv4 timeout"))??;
            let ip = Ipv4Addr::new(buf[0], buf[1], buf[2], buf[3]);
            let port = u16::from_be_bytes([buf[4], buf[5]]);
            Socks5Target::Direct(SocketAddr::new(IpAddr::V4(ip), port))
        }
        0x03 => {
            let mut len_b = [0u8; 1];
            tokio::time::timeout(Duration::from_secs(4), client.read_exact(&mut len_b))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 domain len timeout"))??;
            let dlen = len_b[0] as usize;
            if dlen == 0 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "empty FQDN"));
            }
            let mut dbuf = vec![0u8; dlen + 2];
            tokio::time::timeout(Duration::from_secs(4), client.read_exact(&mut dbuf))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 domain timeout"))??;
            let domain = String::from_utf8(dbuf[..dlen].to_vec())
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8 FQDN"))?;
            let port = u16::from_be_bytes([dbuf[dlen], dbuf[dlen + 1]]);
            Socks5Target::Domain(domain, port)
        }
        0x04 => {
            let mut buf = [0u8; 18];
            tokio::time::timeout(Duration::from_secs(4), client.read_exact(&mut buf))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 IPv6 timeout"))??;
            let mut oct = [0u8; 16];
            oct.copy_from_slice(&buf[..16]);
            let ip = Ipv6Addr::from(oct);
            let port = u16::from_be_bytes([buf[16], buf[17]]);
            Socks5Target::Direct(SocketAddr::new(IpAddr::V6(ip), port))
        }
        _ => {
            let _ = client
                .write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unsupported ATYP",
            ));
        }
    };

    let candidates = match target.resolve().await {
        Ok(c) => c,
        Err(e) => {
            let _ = client
                .write_all(&[0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return Err(e);
        }
    };

    // 3. Optimistic 0-ms SOCKS5 success reply (`Lesson #54`: once 05 00 .. is sent, NEVER inject
    // raw SOCKS5 error bytes into the stream on upstream cascade failures — just close cleanly!)
    client
        .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await?;
    client.flush().await?;

    // 4. Peek initial client burst (TLS ClientHello / HTTP request)
    let peek_ms = if matches!(target.port(), 80 | 443 | 8080 | 8443) {
        INITIAL_CLIENT_PEEK_TIMEOUT_443_MS
    } else {
        INITIAL_CLIENT_PEEK_TIMEOUT_OTHER_MS
    };
    let mut initial_payload = vec![0u8; 8192];
    let mut init_len = match tokio::time::timeout(
        Duration::from_millis(peek_ms),
        client.read(&mut initial_payload),
    )
    .await
    {
        Ok(Ok(0)) => return Ok(()), // Client closed immediately after CONNECT
        Ok(Ok(n)) => n,
        Ok(Err(e)) => return Err(e),
        Err(_) => 0, // Server-speaks-first protocol
    };
    if init_len >= 5
        && initial_payload[0] == 0x16
        && initial_payload[1] == 0x03
        && initial_payload[2] <= 0x04
    {
        let expected_len =
            (5 + u16::from_be_bytes([initial_payload[3], initial_payload[4]]) as usize).min(16_384);
        if init_len < expected_len {
            if initial_payload.len() < expected_len {
                initial_payload.resize(expected_len, 0);
            }
            let deadline = tokio::time::Instant::now() + Duration::from_millis(200);
            while init_len < expected_len {
                let now = tokio::time::Instant::now();
                if now >= deadline {
                    break;
                }
                match tokio::time::timeout(
                    deadline - now,
                    client.read(&mut initial_payload[init_len..expected_len]),
                )
                .await
                {
                    Ok(Ok(n)) if n > 0 => init_len += n,
                    _ => break,
                }
            }
        }
    }
    initial_payload.truncate(init_len);

    // 5. Establish desynchronized upstream stream across cascade groups
    let established = establish_desynced_upstream(
        &candidates,
        &initial_payload,
        &cfg,
        telemetry,
        syn_tracker,
    )
    .await?;

    let mut upstream = established.stream;
    let initial_tls = crate::TlsRecordFraming::from_initial_bytes(&established.initial_server_bytes);
    let mut rx_from_server = established.initial_server_bytes.len() as u64;
    if !established.initial_server_bytes.is_empty() {
        client.write_all(&established.initial_server_bytes).await?;
        client.flush().await?;
    }

    // 6. Pure 64 KiB L4 bidirectional streaming + non-destructive 16 KiB TSPU stall telemetry + two-phase clamp release
    pump_bidirectional_l4(
        &mut client,
        &mut upstream,
        telemetry,
        &mut rx_from_server,
        initial_tls,
        established.pending_window_release,
    )
    .await
}

async fn pump_bidirectional_l4(
    client: &mut TcpStream,
    upstream: &mut TcpStream,
    telemetry: &DpiTelemetry,
    rx_total: &mut u64,
    mut tls_framing: crate::TlsRecordFraming,
    mut pending_clamp: Option<ConnectedSocketOptions>,
) -> io::Result<()> {
    let clamp_armed_at = tokio::time::Instant::now();
    let entered_16kb_window = std::sync::atomic::AtomicBool::new((15_000..=17_600).contains(&(*rx_total)));
    let tx_after_16kb_entry = std::sync::atomic::AtomicBool::new(false);
    if (*rx_total as usize) >= ANTI_16KB_RELEASE_BYTES
        && let Some(opts) = pending_clamp.take()
    {
        release_post_handshake_clamps(upstream, opts);
    }
    let (mut c_read, mut c_write) = client.split();
    let (mut u_read, mut u_write) = upstream.split();
    let client_eof_flag = std::sync::atomic::AtomicBool::new(false);
    let upstream_eof_flag = std::sync::atomic::AtomicBool::new(false);
    let client_eof_notify = tokio::sync::Notify::new();
    let upstream_eof_notify = tokio::sync::Notify::new();

    let c_to_u = async {
        let mut buf = vec![0u8; L4_STREAM_CHUNK_BYTES];
        let mut hrr_tx_seen = 0usize;
        loop {
            let n = if upstream_eof_flag.load(Ordering::Acquire) {
                match tokio::time::timeout(Duration::from_secs(5), c_read.read(&mut buf)).await {
                    Ok(Ok(bytes)) => bytes,
                    Ok(Err(e)) => return Err(e),
                    Err(_) => {
                        let _ = u_write.shutdown().await;
                        return Ok::<(), io::Error>(());
                    }
                }
            } else {
                tokio::select! {
                    biased;
                    _ = upstream_eof_notify.notified() => {
                        continue;
                    }
                    r = c_read.read(&mut buf) => r?,
                }
            };
            if n == 0 {
                client_eof_flag.store(true, Ordering::Release);
                client_eof_notify.notify_waiters();
                let _ = u_write.shutdown().await;
                return Ok::<(), io::Error>(());
            }
            if entered_16kb_window.load(Ordering::Acquire) && n > 64 {
                tx_after_16kb_entry.store(true, Ordering::Release);
            }
            telemetry.tx_bytes.fetch_add(n as u64, Ordering::Relaxed);
            if hrr_tx_seen < 4096 {
                if crate::write_with_hrr_client_hello_desync(&mut u_write, &buf[..n]).await? {
                    hrr_tx_seen = 4096;
                } else {
                    hrr_tx_seen = hrr_tx_seen.saturating_add(n);
                }
            } else {
                u_write.write_all(&buf[..n]).await?;
            }
        }
    };

    let u_to_c = async {
        let mut buf = vec![0u8; L4_STREAM_CHUNK_BYTES];
        let mut stall_probed = false;
        loop {
            // Observe mid-stream TSPU 16 KiB stalls non-destructively without killing healthy HTTP/2 keep-alives.
            let in_16kb_probe_window = !stall_probed
                && (15_000..=17_600).contains(&(*rx_total))
                && clamp_armed_at.elapsed() < Duration::from_secs(12);
            let read_res = if client_eof_flag.load(Ordering::Acquire) {
                match tokio::time::timeout(Duration::from_secs(15), u_read.read(&mut buf)).await {
                    Ok(r) => r,
                    Err(_) => {
                        let _ = c_write.shutdown().await;
                        return Ok::<(), io::Error>(());
                    }
                }
            } else if in_16kb_probe_window {
                tokio::select! {
                    biased;
                    _ = client_eof_notify.notified() => {
                        continue;
                    }
                    r = tokio::time::timeout(Duration::from_secs(7), u_read.read(&mut buf)) => {
                        match r {
                            Ok(res) => res,
                            Err(_) => {
                                stall_probed = true;
                                if tls_framing.has_incomplete_record()
                                    || tx_after_16kb_entry.load(Ordering::Acquire)
                                {
                                    telemetry.throttled_16kb_flows.fetch_add(1, Ordering::Relaxed);
                                }
                                if let Some(opts) = pending_clamp.take() {
                                    release_post_handshake_clamps(u_read.as_ref(), opts);
                                }
                                continue;
                            }
                        }
                    }
                }
            } else {
                tokio::select! {
                    biased;
                    _ = client_eof_notify.notified() => {
                        continue;
                    }
                    r = u_read.read(&mut buf) => r,
                }
            };

            let n = match read_res {
                Ok(0) => {
                    upstream_eof_flag.store(true, Ordering::Release);
                    upstream_eof_notify.notify_waiters();
                    let _ = c_write.shutdown().await;
                    return Ok::<(), io::Error>(());
                }
                Ok(bytes) => bytes,
                Err(e) => {
                    if in_16kb_probe_window && !stall_probed {
                        telemetry.throttled_16kb_flows.fetch_add(1, Ordering::Relaxed);
                    }
                    return Err(e);
                }
            };

            if *rx_total <= 20_480 {
                tls_framing.consume(&buf[..n]);
            }
            *rx_total += n as u64;
            entered_16kb_window.store((15_000..=17_600).contains(&(*rx_total)), Ordering::Release);
            if let Some(opts) = pending_clamp
                && ((*rx_total as usize) >= ANTI_16KB_RELEASE_BYTES
                    || clamp_armed_at.elapsed() >= Duration::from_millis(ANTI_16KB_RELEASE_TIMEOUT_MS))
            {
                release_post_handshake_clamps(u_read.as_ref(), opts);
                pending_clamp = None;
            }
            telemetry.rx_bytes.fetch_add(n as u64, Ordering::Relaxed);
            c_write.write_all(&buf[..n]).await?;
        }
    };

    let _ = tokio::try_join!(c_to_u, u_to_c);
    Ok(())
}
