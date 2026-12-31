//! High-performance RFC 1928 local SOCKS5 proxy server driving `vela-dpi` cascades
//! with bounded concurrency (`Semaphore`), optimistic 0-ms local replies, live atomic config reload,
//! and pure 64 KiB L4 streaming pass-through.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::Duration;

use parking_lot::{Mutex, RwLock};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, lookup_host};
#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};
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
    #[cfg(unix)]
    socket_file: Option<SocketFile>,
}

// A reserved host must never fall back to a TCP listener, including on Windows.
fn private_socket_path(host: &str, port: u16) -> io::Result<Option<&str>> {
    let Some(path) = host.trim().strip_prefix("unix:") else {
        return Ok(None);
    };
    if port != 0
        || host.trim() != host
        || !path.starts_with('/')
        || path.len() > 107
        || path.contains('\0')
        || path[1..]
            .split('/')
            .any(|part| matches!(part, "" | "." | ".."))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid private SOCKS5 path",
        ));
    }
    Ok(Some(path))
}

#[cfg(unix)]
struct SocketFile {
    path: std::path::PathBuf,
    dev: u64,
    ino: u64,
}

#[cfg(unix)]
impl SocketFile {
    fn bind(rt: &Runtime, name: &str) -> io::Result<(UnixListener, Self)> {
        use socket2::{Domain, SockAddr, Socket, Type};
        use std::os::fd::OwnedFd;
        use std::os::unix::fs::MetadataExt;
        let path = std::path::PathBuf::from(name);
        let dir = std::fs::symlink_metadata(path.parent().ok_or(io::ErrorKind::InvalidInput)?)?;
        // The host creates the directory in app-private storage. Never follow a
        // symlink in place of it or unlink an existing socket to steal its name.
        if !dir.is_dir() || dir.uid() != unsafe { libc::geteuid() } || dir.mode() & 0o777 != 0o700 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let listener = Socket::new(Domain::UNIX, Type::STREAM, None)?;
        listener.bind(&SockAddr::unix(&path)?)?;
        // Establish ownership before listen or Tokio registration can fail.
        let metadata = std::fs::symlink_metadata(&path)?;
        let file = Self {
            path,
            dev: metadata.dev(),
            ino: metadata.ino(),
        };
        listener.listen(128)?;
        listener.set_nonblocking(true)?;
        let _entered = rt.enter();
        let listener = std::os::unix::net::UnixListener::from(OwnedFd::from(listener));
        Ok((UnixListener::from_std(listener)?, file))
    }
}

#[cfg(unix)]
impl Drop for SocketFile {
    fn drop(&mut self) {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        if let Ok(meta) = std::fs::symlink_metadata(&self.path)
            && meta.file_type().is_socket()
            && meta.dev() == self.dev
            && meta.ino() == self.ino
        {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// Thread-safe controller managing the local `vela-dpi` SOCKS5 listener, live profile reloads,
/// and lock-free JSON telemetry readback.
pub struct DpiProxyController {
    config: Arc<RwLock<Arc<DpiRuntimeConfig>>>,
    telemetry: Arc<DpiTelemetry>,
    syn_tracker: Arc<Mutex<SynDeadIpTracker>>,
    // A single snapshot distinguishes stopped (0), TCP (1..=65535) and Unix (65536).
    binding: AtomicU32,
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
            binding: AtomicU32::new(0),
            custom_cascade_active: AtomicBool::new(false),
            server: Mutex::new(None),
        }
    }

    pub fn listen_port(&self) -> u16 {
        u16::try_from(self.binding.load(Ordering::Acquire)).unwrap_or_default()
    }

    pub fn is_running(&self) -> bool {
        self.binding.load(Ordering::Acquire) != 0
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
        let binding = self.binding.load(Ordering::Acquire);
        let port = u16::try_from(binding).unwrap_or_default();
        let preset = self.config.read().preset;
        self.telemetry.format_json(binding != 0, port, preset)
    }

    /// Starts the local SOCKS5 DPI server, falling back across candidate ports (`preferred_port`, `10808`, `10809`, `0`).
    /// Returns the bound TCP port. An explicit `unix:/path` with port zero is exclusive and returns
    /// status 1 on success, without opening a TCP port.
    pub fn start(
        &self,
        bind_host: &str,
        preferred_port: u16,
        preset: DpiProfilePreset,
        is_mobile: bool,
    ) -> io::Result<u16> {
        let private_path = private_socket_path(bind_host, preferred_port)?;
        let mut guard = self.server.lock();
        if guard.is_some() {
            let existing = self.listen_port();
            if private_path.is_some() || existing == 0 {
                return Err(io::ErrorKind::AddrInUse.into());
            }
            self.reload_config(preset, is_mobile);
            return Ok(existing);
        }

        #[cfg(not(unix))]
        if private_path.is_some() {
            return Err(io::ErrorKind::Unsupported.into());
        }

        let rt = RuntimeBuilder::new_multi_thread()
            .worker_threads(2)
            .thread_name("vela-dpi-worker")
            .enable_all()
            .build()?;

        #[cfg(unix)]
        if let Some(path) = private_path {
            let (listener, file) = SocketFile::bind(&rt, path)?;
            self.reload_config(preset, is_mobile);
            let mut server = self.spawn::<UnixStream>(rt, listener);
            server.socket_file = Some(file);
            *guard = Some(server);
            self.binding.store(u32::from(u16::MAX) + 1, Ordering::Release);
            return Ok(1);
        }

        self.reload_config(preset, is_mobile);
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

        *guard = Some(self.spawn::<TcpStream>(rt, listener));
        self.binding.store(u32::from(actual_port), Ordering::Release);
        Ok(actual_port)
    }

    fn spawn<C: LocalClient>(&self, rt: Runtime, listener: C::Listener) -> RunningServer {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let cfg_holder = Arc::clone(&self.config);
        let telemetry = Arc::clone(&self.telemetry);
        let syn_tracker = Arc::clone(&self.syn_tracker);
        let accept_task = rt.spawn(run_accept_loop::<C>(
            listener,
            cfg_holder,
            telemetry,
            syn_tracker,
            shutdown_rx,
        ));
        RunningServer {
            runtime: rt,
            shutdown_tx,
            accept_task,
            #[cfg(unix)]
            socket_file: None,
        }
    }

    /// Gracefully stops the SOCKS5 listener and drains background workers without blocking UI callers indefinitely.
    pub fn stop(&self) {
        let mut guard = self.server.lock();
        self.binding.store(0, Ordering::Release);
        self.custom_cascade_active.store(false, Ordering::Release);
        if let Some(srv) = guard.take() {
            let _ = srv.shutdown_tx.send(true);
            #[cfg(unix)]
            drop(srv.socket_file);
            let _ = srv.runtime.block_on(async {
                let _ = tokio::time::timeout(Duration::from_millis(250), srv.accept_task).await;
            });
            srv.runtime.shutdown_timeout(Duration::from_millis(250));
        }
    }
}

// Use each stream's native borrowed halves, keeping the standalone TCP relay lock-free.
trait LocalClient: AsyncRead + AsyncWrite + Unpin + Send + Sized + 'static {
    type Listener: Send + Sync + 'static;
    const NUMERIC_ONLY: bool;
    fn accept(listener: &Self::Listener) -> impl Future<Output = io::Result<Self>> + Send;
    fn halves(&mut self) -> (impl AsyncRead + Unpin + Send, impl AsyncWrite + Unpin + Send);
}

impl LocalClient for TcpStream {
    type Listener = TcpListener;
    const NUMERIC_ONLY: bool = false;

    async fn accept(listener: &TcpListener) -> io::Result<Self> {
        let (client, _) = listener.accept().await?;
        let _ = client.set_nodelay(true);
        Ok(client)
    }

    fn halves(&mut self) -> (impl AsyncRead + Unpin + Send, impl AsyncWrite + Unpin + Send) {
        self.split()
    }
}

#[cfg(unix)]
impl LocalClient for UnixStream {
    type Listener = UnixListener;
    const NUMERIC_ONLY: bool = true;

    async fn accept(listener: &UnixListener) -> io::Result<Self> {
        let (client, _) = listener.accept().await?;
        if client.peer_cred()?.uid() != unsafe { libc::geteuid() } {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(client)
    }

    fn halves(&mut self) -> (impl AsyncRead + Unpin + Send, impl AsyncWrite + Unpin + Send) {
        self.split()
    }
}

// Runtime shutdown can cancel a connection before its shutdown branch is polled.
struct ActiveConnection<'a>(&'a DpiTelemetry);

impl Drop for ActiveConnection<'_> {
    fn drop(&mut self) {
        self.0.active_connections.fetch_sub(1, Ordering::Relaxed);
    }
}

async fn run_accept_loop<C: LocalClient>(
    listener: C::Listener,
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
            accept_res = C::accept(&listener) => {
                let Ok(client_stream) = accept_res else {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    continue;
                };
                let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                    drop(client_stream);
                    continue;
                };
                let snap_cfg = Arc::clone(&cfg_holder.read());
                let telem = Arc::clone(&telemetry);
                let tracker = Arc::clone(&syn_tracker);
                let mut child_shutdown = shutdown_rx.clone();

                tokio::spawn(async move {
                    let _permit = permit;
                    telem.total_connections.fetch_add(1, Ordering::Relaxed);
                    telem.active_connections.fetch_add(1, Ordering::Relaxed);
                    let _active = ActiveConnection(&telem);
                    tokio::select! {
                        _ = handle_socks5_client(client_stream, snap_cfg, &telem, &tracker) => {}
                        _ = child_shutdown.changed() => {}
                    }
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

async fn read_initial_payload(
    client: &mut (impl tokio::io::AsyncRead + Unpin),
    peek: Duration,
) -> io::Result<Option<Vec<u8>>> {
    let mut payload = vec![0u8; 8192];
    let mut len = match tokio::time::timeout(peek, client.read(&mut payload)).await {
        Ok(Ok(0)) => return Ok(None),
        Ok(Ok(n)) => n,
        Ok(Err(err)) => return Err(err),
        Err(_) => return Ok(Some(Vec::new())), // server speaks first
    };
    let deadline = tokio::time::Instant::now() + crate::INITIAL_TLS_READ_BUDGET;
    while let Some(end) = crate::initial_tls_read_target(&payload[..len]) {
        if len >= end || tokio::time::Instant::now() >= deadline {
            break;
        }
        if payload.len() < end {
            payload.resize(end, 0);
        }
        match tokio::time::timeout_at(deadline, client.read(&mut payload[len..end])).await {
            Ok(Ok(0)) | Err(_) => break,
            Ok(Ok(n)) => len += n,
            Ok(Err(err)) => return Err(err),
        }
    }
    payload.truncate(len);
    Ok(Some(payload))
}

async fn read_socks5_request(
    client: &mut (impl AsyncRead + AsyncWrite + Unpin),
    numeric_only: bool,
) -> io::Result<Socks5Target> {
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

    if req_head[0] != 0x05 || (numeric_only && req_head[2] != 0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid SOCKS5 request header",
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
        0x03 if !numeric_only => {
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

    if numeric_only && target.port() == 0 {
        client
            .write_all(&[0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await?;
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(target)
}

async fn handle_socks5_client<C: LocalClient>(
    mut client: C,
    cfg: Arc<DpiRuntimeConfig>,
    telemetry: &DpiTelemetry,
    syn_tracker: &Arc<Mutex<SynDeadIpTracker>>,
) -> io::Result<()> {
    let target = read_socks5_request(&mut client, C::NUMERIC_ONLY).await?;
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
    let Some(initial_payload) = read_initial_payload(&mut client, Duration::from_millis(peek_ms)).await? else {
        return Ok(());
    };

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
    client: &mut impl LocalClient,
    upstream: &mut TcpStream,
    telemetry: &DpiTelemetry,
    rx_total: &mut u64,
    mut tls_framing: crate::TlsRecordFraming,
    mut pending_clamp: Option<ConnectedSocketOptions>,
) -> io::Result<()> {
    let clamp_armed_at = tokio::time::Instant::now();
    let clamp_deadline = clamp_armed_at + Duration::from_millis(ANTI_16KB_RELEASE_TIMEOUT_MS);
    // Plain TCP has no first response from the DPI handshake.
    let dpi_response = *rx_total != 0;
    let entered_16kb_window = std::sync::atomic::AtomicBool::new((15_000..=17_600).contains(&(*rx_total)));
    let tx_after_16kb_entry = std::sync::atomic::AtomicBool::new(false);
    if (*rx_total as usize) >= ANTI_16KB_RELEASE_BYTES
        && let Some(opts) = pending_clamp.take()
    {
        release_post_handshake_clamps(upstream, opts);
    }
    let (mut c_read, mut c_write) = client.halves();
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
            let read = crate::read_with_clamp_deadline(
                &mut u_read, &mut buf, &mut pending_clamp, clamp_deadline,
            );
            let read_res = if client_eof_flag.load(Ordering::Acquire) {
                match tokio::time::timeout(Duration::from_secs(15), read).await {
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
                    r = tokio::time::timeout(Duration::from_secs(7), read) => {
                        match r {
                            Ok(res) => res,
                            Err(_) => {
                                stall_probed = true;
                                if tls_framing.has_incomplete_record()
                                    || tx_after_16kb_entry.load(Ordering::Acquire)
                                {
                                    telemetry.record_16kb_stall(dpi_response, client_eof_flag.load(Ordering::Acquire));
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
                    r = read => r,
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
                        telemetry.record_16kb_stall(dpi_response, client_eof_flag.load(Ordering::Acquire));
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
            telemetry.record_rx_bytes(n, dpi_response);
            c_write.write_all(&buf[..n]).await?;
        }
    };

    let _ = tokio::try_join!(c_to_u, u_to_c);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_path_requires_an_absolute_unix_name_and_zero_port() {
        assert_eq!(private_socket_path("127.0.0.1", 0).unwrap(), None);
        assert_eq!(
            private_socket_path("unix:/app/p/s", 0).unwrap(),
            Some("/app/p/s")
        );
        assert!(private_socket_path("unix:/app/p/s", 1080).is_err());
        for invalid in [
            "unix:",
            "unix:relative",
            "unix:/",
            "unix:/p/",
            "unix:/p//s",
            "unix:/p/./s",
            "unix:/p/../s",
            "unix:/p/\0s",
            " unix:/p/s",
            "unix:/p/s ",
        ] {
            assert!(private_socket_path(invalid, 0).is_err());
        }
        assert!(private_socket_path(&format!("unix:/{}", "x".repeat(106)), 0).is_ok());
        assert!(private_socket_path(&format!("unix:/{}", "x".repeat(107)), 0).is_err());
    }

    #[cfg(not(unix))]
    #[test]
    fn private_proxy_never_falls_back_to_tcp_on_unsupported_platforms() {
        let proxy = DpiProxyController::new();
        let result = proxy.start("unix:/app/p/s", 0, DpiProfilePreset::HomeIsp, true);
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::Unsupported);
        assert!(!proxy.is_running());
        assert_eq!(proxy.listen_port(), 0);
    }

    #[test]
    fn private_start_cannot_claim_or_reconfigure_a_standalone_listener() {
        let _cache_guard = crate::tests::HOST_CACHE_TEST_LOCK.lock().unwrap();
        let proxy = DpiProxyController::new();
        let port = proxy
            .start("127.0.0.1", 0, DpiProfilePreset::HomeIsp, false)
            .unwrap();
        let err = proxy.start("unix:/app/p/s", 0, DpiProfilePreset::AutoBalanced, true);
        assert_eq!(err.unwrap_err().kind(), io::ErrorKind::AddrInUse);
        assert_eq!(proxy.listen_port(), port);
        assert_eq!(proxy.config.read().preset, DpiProfilePreset::HomeIsp);
        assert!(!proxy.config.read().is_mobile);
        assert_eq!(
            proxy
                .start("127.0.0.1", 0, DpiProfilePreset::AutoBalanced, true)
                .unwrap(),
            port
        );
        assert!(proxy.config.read().is_mobile);
        proxy.stop();
    }

    async fn request(numeric_only: bool, bytes: &[u8]) -> (io::Result<Socks5Target>, Vec<u8>) {
        let (mut client, mut server) = tokio::io::duplex(128);
        client.write_all(&[5, 1, 0]).await.unwrap();
        client.write_all(bytes).await.unwrap();
        client.shutdown().await.unwrap();
        let result = read_socks5_request(&mut server, numeric_only).await;
        drop(server);
        let mut reply = Vec::new();
        client.read_to_end(&mut reply).await.unwrap();
        (result, reply)
    }

    #[tokio::test]
    async fn private_requests_accept_only_numeric_tcp_destinations_without_dns() {
        let domain = [5, 1, 0, 3, 3, b'a', b'.', b'b', 1, 187];
        let (target, reply) = request(false, &domain).await;
        assert!(matches!(target, Ok(Socks5Target::Domain(host, 443)) if host == "a.b"));
        assert_eq!(reply, [5, 0]);
        for (invalid, code) in [
            (&domain[..], 8),
            (&[5, 3, 0, 1][..], 7),
            (&[5, 1, 0, 1, 192, 0, 2, 9, 0, 0][..], 2),
        ] {
            let (target, reply) = request(true, invalid).await;
            assert!(target.is_err());
            assert_eq!(reply, [5, 0, 5, code, 0, 1, 0, 0, 0, 0, 0, 0]);
        }
        for addr in ["192.0.2.9:443", "[2001:db8::9]:80"] {
            let addr: SocketAddr = addr.parse().unwrap();
            let mut wire = vec![5, 1, 0];
            match addr.ip() {
                IpAddr::V4(ip) => {
                    wire.push(1);
                    wire.extend(ip.octets());
                }
                IpAddr::V6(ip) => {
                    wire.push(4);
                    wire.extend(ip.octets());
                }
            }
            wire.extend(addr.port().to_be_bytes());
            let (target, reply) = request(true, &wire).await;
            assert!(matches!(target, Ok(Socks5Target::Direct(got)) if got == addr));
            assert_eq!(reply, [5, 0]);
        }
    }

    #[cfg(unix)]
    #[test]
    fn private_unix_listener_is_exclusive_and_removes_only_its_own_socket() {
        use std::fs;
        use std::io::{Read, Write};
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        use std::time::{SystemTime, UNIX_EPOCH};

        let _cache_guard = crate::tests::HOST_CACHE_TEST_LOCK.lock().unwrap();
        let id = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("dpi-{}-{id}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let path = dir.join("s");
        let host = format!("unix:{}", path.display());
        let proxy = DpiProxyController::new();
        let start = || proxy.start(&host, 0, DpiProfilePreset::HomeIsp, false);

        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(start().unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        assert!(!path.exists());
        assert!(!proxy.is_running());
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(&path, b"existing").unwrap();
        assert!(start().is_err());
        assert_eq!(fs::read(&path).unwrap(), b"existing");
        fs::remove_file(&path).unwrap();

        assert_eq!(start().unwrap(), 1);
        assert!(proxy.is_running());
        assert_eq!(proxy.listen_port(), 0);
        assert!(
            proxy
                .snapshot_telemetry_json()
                .contains(r#""running":true,"listenPort":0"#)
        );
        assert_eq!(start().unwrap_err().kind(), io::ErrorKind::AddrInUse);
        let err = proxy.start("127.0.0.1", 0, DpiProfilePreset::AutoBalanced, true);
        assert_eq!(err.unwrap_err().kind(), io::ErrorKind::AddrInUse);
        assert_eq!(proxy.config.read().preset, DpiProfilePreset::HomeIsp);
        let mut client = std::os::unix::net::UnixStream::connect(&path).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        client.write_all(&[5, 1, 0, 5, 1, 0, 3]).unwrap();
        let mut reply = [0; 12];
        client.read_exact(&mut reply).unwrap();
        assert_eq!(reply, [5, 0, 5, 8, 0, 1, 0, 0, 0, 0, 0, 0]);
        let mut idle = std::os::unix::net::UnixStream::connect(&path).unwrap();
        idle.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        idle.write_all(&[5, 1, 0]).unwrap();
        let mut greeting = [0; 2];
        idle.read_exact(&mut greeting).unwrap();
        assert_eq!(greeting, [5, 0]);
        proxy.stop();
        assert!(!path.exists());
        assert!(!proxy.is_running());
        assert_eq!(proxy.telemetry.active_connections.load(Ordering::Relaxed), 0);

        assert_eq!(start().unwrap(), 1);
        fs::remove_file(&path).unwrap();
        fs::write(&path, b"replacement").unwrap();
        proxy.stop();
        assert_eq!(fs::read(&path).unwrap(), b"replacement");
        fs::remove_file(&path).unwrap();
        fs::remove_dir(&dir).unwrap();
    }

    #[tokio::test]
    async fn socks_tcp_reassembles_one_byte_header_reads_without_eating_the_tail() {
        let (mut client, mut peer) = tokio::io::duplex(1);
        let record = b"\x16\x03\x03\x00\x06abcdef";
        let send = async {
            client.write_all(record).await.unwrap();
            client.write_all(b"tail").await.unwrap();
            client.shutdown().await.unwrap();
        };
        let read = async {
            let first = read_initial_payload(&mut peer, Duration::from_secs(1)).await.unwrap().unwrap();
            assert_eq!(first, record);
            let mut tail = Vec::new();
            peer.read_to_end(&mut tail).await.unwrap();
            assert_eq!(tail, b"tail");
        };
        tokio::join!(send, read);
    }

    #[tokio::test]
    async fn socks_tcp_preserves_partial_record_after_deadline() {
        let (mut client, mut peer) = tokio::io::duplex(64);
        let prefix = b"\x16\x03\x03\x00\x08abc";
        client.write_all(prefix).await.unwrap();
        let first = tokio::time::timeout(
            Duration::from_secs(1), read_initial_payload(&mut peer, Duration::from_secs(1)),
        ).await.unwrap().unwrap().unwrap();
        assert_eq!(first, prefix);
        client.write_all(b"defgh").await.unwrap();
        let mut tail = [0; 5];
        peer.read_exact(&mut tail).await.unwrap();
        assert_eq!(&tail, b"defgh");
    }

    async fn tcp_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (client, server) = tokio::join!(
            TcpStream::connect(listener.local_addr().unwrap()), listener.accept()
        );
        (client.unwrap(), server.unwrap().0)
    }

    #[tokio::test]
    async fn socks_reset_after_client_fin_is_not_a_16kb_stall() {
        let (mut client, mut inbound) = tcp_pair().await;
        let (mut outbound, mut server) = tcp_pair().await;
        let telemetry = DpiTelemetry::default();
        let mut rx = 16_384;
        let relay = pump_bidirectional_l4(
            &mut inbound, &mut outbound, &telemetry, &mut rx,
            crate::TlsRecordFraming::default(), None,
        );
        let endpoints = async move {
            client.shutdown().await.unwrap();
            // Seeing EOF here guarantees that the relay has already forwarded FIN.
            assert_eq!(server.read(&mut [0]).await.unwrap(), 0);
            socket2::SockRef::from(&server).set_linger(Some(Duration::ZERO)).unwrap();
            drop(server);
        };
        let (result, ()) = tokio::time::timeout(Duration::from_secs(3), async {
            tokio::join!(relay, endpoints)
        }).await.unwrap();
        result.unwrap();
        assert_eq!(telemetry.sample_counters().throttled_16kb_flows, 0);
    }

    #[tokio::test]
    async fn socks_tcp_slow_reader_keeps_entire_response_after_client_fin() {
        let (mut client, mut inbound) = tcp_pair().await;
        let (mut outbound, mut server) = tcp_pair().await;
        let telemetry = DpiTelemetry::default();
        let mut rx = 0;
        let response: Vec<u8> = (0..512 * 1024).map(|i| (i % 251) as u8).collect();
        let relay = pump_bidirectional_l4(
            &mut inbound, &mut outbound, &telemetry, &mut rx,
            crate::TlsRecordFraming::default(), None,
        );
        let caller = async {
            client.write_all(b"request").await.unwrap();
            client.shutdown().await.unwrap();
            tokio::time::sleep(Duration::from_millis(40)).await;
            let mut data = Vec::new();
            client.read_to_end(&mut data).await.unwrap();
            assert_eq!(data, response);
        };
        let service = async {
            let mut request = Vec::new();
            server.read_to_end(&mut request).await.unwrap();
            assert_eq!(request, b"request");
            tokio::time::sleep(Duration::from_millis(15)).await;
            for block in response.chunks(8191) {
                server.write_all(block).await.unwrap();
            }
            server.shutdown().await.unwrap();
        };
        let (result, (), ()) = tokio::time::timeout(Duration::from_secs(4), async {
            tokio::join!(relay, caller, service)
        }).await.unwrap();
        result.unwrap();
        assert_eq!(rx, response.len() as u64);
        assert_eq!(telemetry.rx_bytes.load(Ordering::Relaxed), rx);
        assert_eq!(telemetry.sample_counters().rx_bytes, 0);
    }
}
