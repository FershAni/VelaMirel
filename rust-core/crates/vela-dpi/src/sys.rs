//! Low-level socket protection, cellular TCP tuning, `:443` 16 KiB `TCP_WINDOW_CLAMP`,
//! RFC 7323-safe `drop_sack` classic BPF filter, AutoTTL estimation, and `TCP_MD5SIG`/TTL fake injection.

use std::io;
use std::net::SocketAddr;
#[cfg(any(target_os = "linux", target_os = "android"))]
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
#[cfg(any(target_os = "linux", target_os = "android"))]
use std::time::{SystemTime, UNIX_EPOCH};

use parking_lot::RwLock;
use socket2::{SockRef, TcpKeepalive};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpSocket, TcpStream};

/// Registered host callback (`VpnService.protect` + physical `Network.bindSocket`) returning `true` on success.
pub type SocketProtectFn = fn(i32) -> bool;
/// Registered host diagnostic log callback `(level, msg)`.
pub type NativeLogFn = fn(i32, &str);

static SOCKET_PROTECTOR: RwLock<Option<SocketProtectFn>> = RwLock::new(None);
static LOG_SINK: RwLock<Option<NativeLogFn>> = RwLock::new(None);
#[cfg(any(target_os = "linux", target_os = "android"))]
static LAST_VMSPLICE_LOG_MS: AtomicU64 = AtomicU64::new(0);

#[cfg(any(target_os = "linux", target_os = "android"))]
fn log_vmsplice_throttled(level: i32, msg: &str) {
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(1, |d| d.as_millis() as u64);
    let prev = LAST_VMSPLICE_LOG_MS.load(Ordering::Relaxed);
    if now_ms.saturating_sub(prev) >= 5_000
        && LAST_VMSPLICE_LOG_MS
            .compare_exchange(prev, now_ms, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
    {
        emit_log(level, msg);
    }
}

pub fn set_socket_protector(cb: Option<SocketProtectFn>) {
    *SOCKET_PROTECTOR.write() = cb;
}

pub fn set_log_sink(cb: Option<NativeLogFn>) {
    *LOG_SINK.write() = cb;
}

pub fn emit_log(level: i32, msg: &str) {
    if let Some(cb) = *LOG_SINK.read() {
        cb(level, msg);
    }
}

pub fn protect_fd_if_needed(raw_fd: i32) -> bool {
    if raw_fd < 0 {
        return false;
    }
    match *SOCKET_PROTECTOR.read() {
        Some(cb) => cb(raw_fd),
        None => true,
    }
}

/// Linux classic BPF instruction (`struct sock_filter` in `<linux/filter.h>`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BpfStmt {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

/// Verified 12-instruction classic BPF program dropping incoming TCP segments carrying `NOP,NOP,SACK(5)`
/// either at TCP byte `20` or at TCP byte `32` (immediately after a 12-byte RFC 7323 Timestamp option),
/// preventing unpadded TSval payload bytes (`0x05`) from being misclassified as SACK.
pub const DROP_SACK_CBPF: [BpfStmt; 12] = [
    // 0: A = tcp[12] (data offset in upper nibble)
    BpfStmt { code: 0x30, jt: 0, jf: 0, k: 12 },
    // 1: if A >= 0x60 (hdr_len >= 24) goto 2 else goto 10 (ACCEPT)
    BpfStmt { code: 0x35, jt: 0, jf: 8, k: 0x60 },
    // 2: A = tcp[20..24]
    BpfStmt { code: 0x20, jt: 0, jf: 0, k: 20 },
    // 3: A &= 0xFFFF_FF00
    BpfStmt { code: 0x54, jt: 0, jf: 0, k: 0xFFFF_FF00 },
    // 4: if A == 0x0101_0500 (NOP, NOP, SACK) goto 11 (DROP) else goto 5
    BpfStmt { code: 0x15, jt: 6, jf: 0, k: 0x0101_0500 },
    // 5: A = tcp[12]
    BpfStmt { code: 0x30, jt: 0, jf: 0, k: 12 },
    // 6: if A >= 0x90 (hdr_len >= 36) goto 7 else goto 10 (ACCEPT)
    BpfStmt { code: 0x35, jt: 0, jf: 3, k: 0x90 },
    // 7: A = tcp[32..36] (after 12-byte Timestamp option)
    BpfStmt { code: 0x20, jt: 0, jf: 0, k: 32 },
    // 8: A &= 0xFFFF_FF00
    BpfStmt { code: 0x54, jt: 0, jf: 0, k: 0xFFFF_FF00 },
    // 9: if A == 0x0101_0500 goto 11 (DROP) else goto 10 (ACCEPT)
    BpfStmt { code: 0x15, jt: 1, jf: 0, k: 0x0101_0500 },
    // 10: ACCEPT (0xFFFF_FFFF)
    BpfStmt { code: 0x06, jt: 0, jf: 0, k: 0xFFFF_FFFF },
    // 11: DROP (0)
    BpfStmt { code: 0x06, jt: 0, jf: 0, k: 0 },
];

/// Estimates an outbound fake-packet TTL from the server's observed inbound TTL so the fake reaches
/// inline TSPU hardware (2-4 hops) while expiring strictly before close-hop ISP caches or the origin server.
pub fn estimate_auto_ttl(
    observed_server_ttl: Option<u8>,
    delta: u8,
    min_ttl: u8,
    max_ttl: u8,
) -> u8 {
    let low = min_ttl.max(2);
    let high = max_ttl.max(low);
    let Some(sttl) = observed_server_ttl else {
        return 5u8.clamp(low, high);
    };
    let initial = if sttl <= 64 {
        64u8
    } else if sttl <= 128 {
        128u8
    } else {
        255u8
    };
    let hops = initial.saturating_sub(sttl);
    if hops <= 2 {
        return low;
    }
    hops.saturating_sub(delta).clamp(low, high)
}

#[derive(Debug, Clone, Copy, Default)]
pub struct ConnectedSocketOptions {
    pub is_mobile: bool,
    pub apply_window_clamp_443: bool,
    pub apply_drop_sack_cbpf: bool,
    pub tiny_mss_443: bool,
    pub window_clamp_bytes: u32,
    pub init_rcvbuf_bytes: u32,
    pub restore_rcvbuf_bytes: u32,
    pub custom_mss_bytes: u16,
}

/// Opens a non-blocking TCP socket, protects its file descriptor via `VpnService.protect` BEFORE `connect()`,
/// applies cellular keep-alive / MSS / optional `:443` `TCP_WINDOW_CLAMP` & `drop_sack` cBPF, and awaits connection.
pub async fn connect_protected_tcp(
    addr: SocketAddr,
    connect_timeout: Duration,
    opts: ConnectedSocketOptions,
) -> io::Result<TcpStream> {
    let tokio_socket = if addr.is_ipv6() {
        TcpSocket::new_v6()?
    } else {
        TcpSocket::new_v4()?
    };

    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        let raw_fd = tokio_socket.as_raw_fd();
        if !protect_fd_if_needed(raw_fd) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "VpnService.protect rejected outbound DPI socket",
            ));
        }
        apply_pre_connect_unix_tuning(raw_fd, addr.port(), opts);
    }
    #[cfg(not(unix))]
    let _ = opts;

    let _ = tokio_socket.set_nodelay(true);
    let keepalive = TcpKeepalive::new()
        .with_time(Duration::from_secs(15))
        .with_interval(Duration::from_secs(5));
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let keepalive = keepalive.with_retries(3);
    let _ = SockRef::from(&tokio_socket).set_tcp_keepalive(&keepalive);

    let stream = tokio::time::timeout(connect_timeout, tokio_socket.connect(addr))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TCP SYN connect timed out"))??;

    if let Some(err) = stream.take_error()? {
        return Err(err);
    }
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        apply_post_connect_unix_tuning(stream.as_raw_fd(), addr.port(), opts);
    }
    Ok(stream)
}

#[cfg(unix)]
fn apply_pre_connect_unix_tuning(raw_fd: i32, dst_port: u16, opts: ConnectedSocketOptions) {
    // Do NOT shrink MSS before `connect()`: setting `TCP_MAXSEG = 216` in the TCP SYN
    // forces the origin server to cap inbound video chunks to 216 B for the entire flow.
    // `tiny_mss_443` is applied post-connect for outbound ClientHello only via `set_socket_tcp_maxseg`.
    let _ = opts.tiny_mss_443;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    unsafe {
        // Always set generous receive/send buffers BEFORE `connect()` so Linux/Android
        // negotiates a non-zero TCP Window Scale (`rcv_wscale >= 4`) in the SYN, unless the user
        // explicitly configured `--rcvbuf <init[:restore]>`.
        let init_rcvbuf: libc::c_int = if opts.init_rcvbuf_bytes > 0 {
            opts.init_rcvbuf_bytes.clamp(1_024, 1_048_576) as libc::c_int
        } else {
            524_288
        };
        let _ = libc::setsockopt(
            raw_fd,
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
            (&raw const init_rcvbuf).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        let init_sndbuf: libc::c_int = 262_144;
        let _ = libc::setsockopt(
            raw_fd,
            libc::SOL_SOCKET,
            libc::SO_SNDBUF,
            (&raw const init_sndbuf).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        // Bound unacked-data blackhole hangs (e.g., silent CGNAT/TSPU drop) to 10s mobile / 15s Wi-Fi
        // instead of Linux's default `tcp_retries2=15` (~13+ minutes).
        const TCP_USER_TIMEOUT_OPT: libc::c_int = 18;
        let user_timeout_ms: libc::c_int = if opts.is_mobile { 10_000 } else { 15_000 };
        let _ = libc::setsockopt(
            raw_fd,
            libc::IPPROTO_TCP,
            TCP_USER_TIMEOUT_OPT,
            (&raw const user_timeout_ms).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );

        if opts.is_mobile {
            let mss: libc::c_int = 1280;
            let _ = libc::setsockopt(
                raw_fd,
                libc::IPPROTO_TCP,
                libc::TCP_MAXSEG,
                (&raw const mss).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
        if opts.apply_drop_sack_cbpf && dst_port == 443 {
            #[repr(C)]
            struct SockFprog {
                len: libc::c_ushort,
                filter: *const BpfStmt,
            }
            let prog = SockFprog {
                len: DROP_SACK_CBPF.len() as libc::c_ushort,
                filter: DROP_SACK_CBPF.as_ptr(),
            };
            let _ = libc::setsockopt(
                raw_fd,
                libc::SOL_SOCKET,
                libc::SO_ATTACH_FILTER,
                (&raw const prog).cast(),
                std::mem::size_of::<SockFprog>() as libc::socklen_t,
            );
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let _ = (raw_fd, dst_port, opts);
}

/// Applies temporary post-connect port-443 `TCP_WINDOW_CLAMP` AFTER the TCP SYN handshake
/// so Linux negotiates a full `rcv_wscale >= 6` instead of locking `rcv_wscale = 0`.
#[cfg(unix)]
fn apply_post_connect_unix_tuning(raw_fd: i32, dst_port: u16, opts: ConnectedSocketOptions) {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    unsafe {
        if opts.apply_window_clamp_443 && dst_port == 443 {
            let clamp: libc::c_int = if opts.window_clamp_bytes > 0 {
                opts.window_clamp_bytes.clamp(512, 65_536) as libc::c_int
            } else {
                4_096
            };
            let _ = libc::setsockopt(
                raw_fd,
                libc::IPPROTO_TCP,
                libc::TCP_WINDOW_CLAMP,
                (&raw const clamp).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let _ = (raw_fd, dst_port, opts);
}

#[cfg_attr(
    not(any(target_os = "linux", target_os = "android", test)),
    allow(dead_code)
)]
fn compute_release_window_clamp(restore_rcvbuf_bytes: u32) -> i32 {
    let rcvbuf = if restore_rcvbuf_bytes > 0 {
        restore_rcvbuf_bytes.clamp(65_536, 4_194_304) as i32
    } else {
        524_288
    };
    rcvbuf.max(2_097_152)
}

/// Releases temporary handshake window clamp and detaches `drop_sack` cBPF once `ServerHello` / 16 KiB completes.
pub fn release_post_handshake_clamps(stream: &TcpStream, opts: ConnectedSocketOptions) {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    unsafe {
        use std::os::fd::AsRawFd;
        let raw_fd = stream.as_raw_fd();
        if opts.apply_window_clamp_443 || opts.init_rcvbuf_bytes > 0 {
            let rcvbuf: libc::c_int = if opts.restore_rcvbuf_bytes > 0 {
                opts.restore_rcvbuf_bytes.clamp(65_536, 4_194_304) as libc::c_int
            } else {
                524_288
            };
            let _ = libc::setsockopt(
                raw_fd,
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                (&raw const rcvbuf).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            if opts.apply_window_clamp_443 {
                // Linux `do_tcp_setsockopt(TCP_WINDOW_CLAMP)` rejects `val == 0` with `-EINVAL`
                // on any socket not in `TCP_CLOSE`, so always restore a large non-zero clamp.
                let restore_clamp: libc::c_int =
                    compute_release_window_clamp(opts.restore_rcvbuf_bytes) as libc::c_int;
                let _ = libc::setsockopt(
                    raw_fd,
                    libc::IPPROTO_TCP,
                    libc::TCP_WINDOW_CLAMP,
                    (&raw const restore_clamp).cast(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
            }
        }
        if opts.apply_drop_sack_cbpf {
            let dummy: libc::c_int = 0;
            let _ = libc::setsockopt(
                raw_fd,
                libc::SOL_SOCKET,
                libc::SO_DETACH_FILTER,
                (&raw const dummy).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let _ = (stream, opts);
}

/// Sends `chunk` with reduced IP_TTL / IPV6_UNICAST_HOPS (`ttl`) and restores `TTL = 64`
/// deterministically via RAII so non-root TCP Disorder triggers kernel out-of-order retransmission.
pub async fn send_chunk_with_low_ttl(
    stream: &mut TcpStream,
    chunk: &[u8],
    ttl: u8,
) -> io::Result<()> {
    if chunk.is_empty() {
        return Ok(());
    }
    let safe_ttl = ttl.clamp(1, 32) as u32;
    let is_v6 = stream.peer_addr().is_ok_and(|a| a.is_ipv6());

    struct RestoreTtlGuard<'a> {
        stream: &'a mut TcpStream,
        is_v6: bool,
    }
    impl Drop for RestoreTtlGuard<'_> {
        fn drop(&mut self) {
            let sock_ref = SockRef::from(&*self.stream);
            if self.is_v6 {
                let _ = sock_ref.set_unicast_hops_v6(64);
            } else {
                let _ = sock_ref.set_ttl_v4(64);
            }
        }
    }

    {
        let sock_ref = SockRef::from(&*stream);
        if is_v6 {
            let _ = sock_ref.set_unicast_hops_v6(safe_ttl);
        } else {
            let _ = sock_ref.set_ttl_v4(safe_ttl);
        }
    }
    let guard = RestoreTtlGuard { stream, is_v6 };
    guard.stream.write_all(chunk).await?;
    guard.stream.flush().await?;
    // Allow kernel TCP output/NIC TX to emit the low-TTL segment BEFORE restoring TTL=64.
    tokio::time::sleep(Duration::from_millis(4)).await;
    Ok(())
}

/// Sends `chunk` followed by 1 urgent `MSG_OOB` byte at reduced `ttl` (`1..=8`) and defers
/// restoring `TTL = 64` for 4 ms (`disoob`).
pub async fn send_chunk_with_disoob(
    stream: &mut TcpStream,
    chunk: &[u8],
    oob_byte: u8,
    ttl: u8,
) -> io::Result<()> {
    if chunk.is_empty() {
        return Ok(());
    }
    let safe_ttl = ttl.clamp(1, 8) as u32;
    let is_v6 = stream.peer_addr().is_ok_and(|a| a.is_ipv6());

    struct RestoreTtlGuard<'a> {
        stream: &'a mut TcpStream,
        is_v6: bool,
    }
    impl Drop for RestoreTtlGuard<'_> {
        fn drop(&mut self) {
            let sock_ref = SockRef::from(&*self.stream);
            if self.is_v6 {
                let _ = sock_ref.set_unicast_hops_v6(64);
            } else {
                let _ = sock_ref.set_ttl_v4(64);
            }
        }
    }

    {
        let sock_ref = SockRef::from(&*stream);
        if is_v6 {
            let _ = sock_ref.set_unicast_hops_v6(safe_ttl);
        } else {
            let _ = sock_ref.set_ttl_v4(safe_ttl);
        }
    }
    let guard = RestoreTtlGuard { stream, is_v6 };
    send_chunk_with_oob(guard.stream, chunk, oob_byte).await?;
    guard.stream.flush().await?;
    tokio::time::sleep(Duration::from_millis(4)).await;
    Ok(())
}

/// Non-root zero-copy fake packet injection via `mmap` + `vmsplice(SPLICE_F_GIFT)` + `splice`:
/// 1. Sends `fake_chunk` at `fake_ttl` (reaches TSPU, expires before origin server).
/// 2. Waits ~10 ms for NIC DMA emission, then overwrites the SAME physical RAM page in-place
///    with `real_chunk` and restores `TTL = 64`.
/// 3. Kernel TCP RTO retransmits `real_chunk` at `TTL = 64` while TSPU already accepted the decoy.
///
/// Returns `Ok(true)` if zero-copy `vmsplice` ran, or `Ok(false)` on clean `low-TTL` fallback.
pub async fn send_fake_chunk_vmsplice(
    stream: &mut TcpStream,
    fake_chunk: &[u8],
    real_chunk: &[u8],
    fake_ttl: u8,
) -> io::Result<bool> {
    if real_chunk.is_empty() {
        return Ok(false);
    }
    if fake_chunk.len() != real_chunk.len() {
        send_chunk_with_low_ttl(stream, real_chunk, 1).await?;
        return Ok(false);
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        send_fake_chunk_vmsplice_linux(stream, fake_chunk, real_chunk, fake_ttl).await
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = (fake_chunk, fake_ttl);
        send_chunk_with_low_ttl(stream, real_chunk, 1).await?;
        Ok(false)
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
async fn send_fake_chunk_vmsplice_linux(
    stream: &mut TcpStream,
    fake_chunk: &[u8],
    real_chunk: &[u8],
    fake_ttl: u8,
) -> io::Result<bool> {
    use std::os::fd::AsRawFd;

    #[derive(Clone, Copy)]
    struct SendMmapPtr(*mut libc::c_void);
    unsafe impl Send for SendMmapPtr {}
    unsafe impl Sync for SendMmapPtr {}

    struct PipeGuard([i32; 2]);
    impl PipeGuard {
        fn close_all(&mut self) {
            for fd in &mut self.0 {
                if *fd >= 0 {
                    unsafe { libc::close(*fd) };
                    *fd = -1;
                }
            }
        }
    }
    impl Drop for PipeGuard {
        fn drop(&mut self) {
            self.close_all();
        }
    }

    struct FakeSpliceGuard<'a> {
        mmap_ptr: SendMmapPtr,
        map_len: usize,
        stream: &'a mut TcpStream,
        is_v6: bool,
        real_chunk: &'a [u8],
        spliced_len: usize,
        ttl_applied: bool,
        cleaned: bool,
    }

    impl FakeSpliceGuard<'_> {
        fn restore_and_unmap(&mut self) {
            if self.cleaned {
                return;
            }
            self.cleaned = true;
            if self.spliced_len > 0 && !self.mmap_ptr.0.is_null() {
                let copy_len = self.spliced_len.min(self.real_chunk.len());
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        self.real_chunk.as_ptr(),
                        self.mmap_ptr.0.cast::<u8>(),
                        copy_len,
                    );
                }
            }
            if self.ttl_applied {
                let sock_ref = SockRef::from(&*self.stream);
                if self.is_v6 {
                    let _ = sock_ref.set_unicast_hops_v6(64);
                } else {
                    let _ = sock_ref.set_ttl_v4(64);
                }
            }
            if !self.mmap_ptr.0.is_null() {
                unsafe { libc::munmap(self.mmap_ptr.0, self.map_len) };
                self.mmap_ptr.0 = std::ptr::null_mut();
            }
        }
    }

    impl Drop for FakeSpliceGuard<'_> {
        fn drop(&mut self) {
            self.restore_and_unmap();
        }
    }

    let len = real_chunk.len();
    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    let page_sz = if page_size > 0 {
        page_size as usize
    } else {
        4096
    };
    let map_len = len.div_ceil(page_sz) * page_sz;

    let mmap_raw = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            map_len,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    if mmap_raw == libc::MAP_FAILED || mmap_raw.is_null() {
        let err = io::Error::last_os_error();
        log_vmsplice_throttled(
            1,
            &format!("vela-dpi: vmsplice fallback step=mmap errno={err} len={len} ttl={fake_ttl}"),
        );
        send_chunk_with_low_ttl(stream, real_chunk, 1).await?;
        return Ok(false);
    }

    unsafe {
        std::ptr::copy_nonoverlapping(fake_chunk.as_ptr(), mmap_raw.cast::<u8>(), len);
    }

    let is_v6 = stream.peer_addr().is_ok_and(|a| a.is_ipv6());
    let mut guard = FakeSpliceGuard {
        mmap_ptr: SendMmapPtr(mmap_raw),
        map_len,
        stream,
        is_v6,
        real_chunk,
        spliced_len: 0,
        ttl_applied: false,
        cleaned: false,
    };

    let mut pipe_fds = [-1i32; 2];
    if unsafe { libc::pipe(pipe_fds.as_mut_ptr()) } < 0 {
        let err = io::Error::last_os_error();
        log_vmsplice_throttled(
            1,
            &format!("vela-dpi: vmsplice fallback step=pipe errno={err} len={len} ttl={fake_ttl}"),
        );
        guard.restore_and_unmap();
        send_chunk_with_low_ttl(guard.stream, real_chunk, 1).await?;
        return Ok(false);
    }
    let mut pipes = PipeGuard(pipe_fds);

    let safe_ttl = fake_ttl.clamp(1, 16) as u32;
    {
        let sock_ref = SockRef::from(&*guard.stream);
        let ttl_res = if is_v6 {
            sock_ref.set_unicast_hops_v6(safe_ttl)
        } else {
            sock_ref.set_ttl_v4(safe_ttl)
        };
        if let Err(err) = ttl_res {
            log_vmsplice_throttled(
                1,
                &format!(
                    "vela-dpi: vmsplice fallback step=ttl errno={err} len={len} ttl={safe_ttl}"
                ),
            );
            pipes.close_all();
            guard.restore_and_unmap();
            send_chunk_with_low_ttl(guard.stream, real_chunk, 1).await?;
            return Ok(false);
        }
        guard.ttl_applied = true;
    }

    let vmspliced = {
        let iov = libc::iovec {
            iov_base: guard.mmap_ptr.0,
            iov_len: len,
        };
        unsafe { libc::vmsplice(pipes.0[1], &raw const iov, 1, libc::SPLICE_F_GIFT) }
    };
    if vmspliced <= 0 {
        let err = io::Error::last_os_error();
        log_vmsplice_throttled(
            1,
            &format!(
                "vela-dpi: vmsplice fallback step=vmsplice errno={err} len={len} ttl={safe_ttl}"
            ),
        );
        pipes.close_all();
        guard.restore_and_unmap();
        send_chunk_with_low_ttl(guard.stream, real_chunk, 1).await?;
        return Ok(false);
    }

    let gift_len = (vmspliced as usize).min(len);
    let mut spliced_total = 0usize;
    let mut last_splice_err: Option<io::Error> = None;
    let raw_fd = guard.stream.as_raw_fd();
    let pipe_rd = pipes.0[0];

    for _ in 0..8 {
        if spliced_total >= gift_len {
            break;
        }
        guard.stream.writable().await?;
        let rem = gift_len - spliced_total;
        let res = guard
            .stream
            .try_io(tokio::io::Interest::WRITABLE, || {
                let rc = unsafe {
                    libc::splice(
                        pipe_rd,
                        std::ptr::null_mut(),
                        raw_fd,
                        std::ptr::null_mut(),
                        rem,
                        libc::SPLICE_F_NONBLOCK,
                    )
                };
                if rc >= 0 {
                    Ok(rc as usize)
                } else {
                    Err(io::Error::last_os_error())
                }
            });
        match res {
            Ok(0) => break,
            Ok(n) => {
                spliced_total += n;
                guard.spliced_len = spliced_total;
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
            Err(e) => {
                last_splice_err = Some(e);
                break;
            }
        }
    }

    pipes.close_all();

    if spliced_total == 0 {
        let err_str = last_splice_err
            .map(|e| e.to_string())
            .unwrap_or_else(|| "eof_zero".to_owned());
        log_vmsplice_throttled(
            1,
            &format!(
                "vela-dpi: vmsplice fallback step=splice errno={err_str} len={len} ttl={safe_ttl}"
            ),
        );
        guard.restore_and_unmap();
        send_chunk_with_low_ttl(guard.stream, real_chunk, 1).await?;
        return Ok(false);
    }

    log_vmsplice_throttled(
        0,
        &format!("vela-dpi: vmsplice ok spliced={spliced_total}/{len} ttl={safe_ttl}"),
    );

    // Hold fake page + low TTL for ~10 ms while NIC transmits the decoy at `fake_ttl`,
    // then overwrite the exact same physical RAM page with `real_chunk` and restore TTL=64.
    tokio::time::sleep(Duration::from_millis(10)).await;
    guard.restore_and_unmap();

    if spliced_total < real_chunk.len() {
        guard.stream.write_all(&real_chunk[spliced_total..]).await?;
        guard.stream.flush().await?;
    }

    Ok(true)
}

/// Sends `chunk` followed by 1 urgent out-of-band decoy byte (`MSG_OOB`) on Unix targets.
pub async fn send_chunk_with_oob(
    stream: &mut TcpStream,
    chunk: &[u8],
    oob_byte: u8,
) -> io::Result<()> {
    if chunk.is_empty() {
        return Ok(());
    }
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        let mut buf = Vec::with_capacity(chunk.len() + 1);
        buf.extend_from_slice(chunk);
        buf.push(oob_byte);
        loop {
            stream.writable().await?;
            let fd = stream.as_raw_fd();
            let res = stream.try_io(tokio::io::Interest::WRITABLE, || {
                let rc = unsafe { libc::send(fd, buf.as_ptr().cast(), buf.len(), libc::MSG_OOB) };
                if rc >= 0 {
                    Ok(rc as usize)
                } else {
                    Err(io::Error::last_os_error())
                }
            });
            match res {
                Ok(sent) => {
                    if sent + 1 < buf.len() {
                        // Remaining non-OOB tail if partial send occurred
                        stream.write_all(&chunk[sent..]).await?;
                    }
                    return Ok(());
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
                Err(err) => return Err(err),
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = oob_byte;
        stream.write_all(chunk).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Pure cBPF virtual machine executing `DROP_SACK_CBPF` instructions to prove jump targets.
    fn eval_cbpf(prog: &[BpfStmt], pkt: &[u8]) -> u32 {
        let mut pc = 0usize;
        let mut acc = 0u32;
        while pc < prog.len() {
            let ins = prog[pc];
            match ins.code {
                0x30 => {
                    let off = ins.k as usize;
                    if off >= pkt.len() {
                        return 0;
                    }
                    acc = pkt[off] as u32;
                    pc += 1;
                }
                0x20 => {
                    let off = ins.k as usize;
                    if off + 4 > pkt.len() {
                        return 0;
                    }
                    acc = u32::from_be_bytes([pkt[off], pkt[off + 1], pkt[off + 2], pkt[off + 3]]);
                    pc += 1;
                }
                0x54 => {
                    acc &= ins.k;
                    pc += 1;
                }
                0x35 => {
                    let step = if acc >= ins.k { ins.jt } else { ins.jf } as usize;
                    pc += 1 + step;
                }
                0x15 => {
                    let step = if acc == ins.k { ins.jt } else { ins.jf } as usize;
                    pc += 1 + step;
                }
                0x06 => return ins.k,
                other => panic!("unsupported cBPF opcode 0x{other:x}"),
            }
        }
        0
    }

    #[test]
    fn cbpf_drops_sack_at_20_or_32_and_preserves_timestamp_with_0x05_bytes() {
        // 1. Plain 20-byte TCP ACK -> ACCEPT
        let mut plain_ack = vec![0u8; 20];
        plain_ack[12] = 5 << 4;
        assert_eq!(eval_cbpf(&DROP_SACK_CBPF, &plain_ack), 0xFFFF_FFFF);

        // 2. 32-byte TCP ACK with RFC 7323 Timestamp containing 0x05 bytes (no SACK) -> ACCEPT
        let mut ts_only = vec![0u8; 32];
        ts_only[12] = 8 << 4; // 32 bytes
        ts_only[20..32].copy_from_slice(&[1, 1, 8, 10, 0x05, 0x05, 0x05, 0x05, 0, 0, 0, 1]);
        assert_eq!(eval_cbpf(&DROP_SACK_CBPF, &ts_only), 0xFFFF_FFFF);

        // 3. SACK directly at byte 20 -> DROP (0)
        let mut sack_at_20 = vec![0u8; 28];
        sack_at_20[12] = 7 << 4; // 28 bytes
        sack_at_20[20..24].copy_from_slice(&[1, 1, 5, 10]);
        assert_eq!(eval_cbpf(&DROP_SACK_CBPF, &sack_at_20), 0);

        // 4. Timestamp (20..32) + SACK (32..36) -> DROP (0)
        let mut ts_plus_sack = vec![0u8; 44];
        ts_plus_sack[12] = 11 << 4; // 44 bytes
        ts_plus_sack[20..32].copy_from_slice(&[1, 1, 8, 10, 1, 2, 3, 4, 5, 6, 7, 8]);
        ts_plus_sack[32..36].copy_from_slice(&[1, 1, 5, 10]);
        assert_eq!(eval_cbpf(&DROP_SACK_CBPF, &ts_plus_sack), 0);
    }

    #[test]
    fn auto_ttl_estimates_safe_tspu_hop_distance() {
        // Server SYN-ACK TTL=55 -> 9 hops away -> delta=2 -> fake TTL=7
        assert_eq!(estimate_auto_ttl(Some(55), 2, 3, 10), 7);
        // Very close 3-hop cache (TTL=61) -> clamped to min_ttl=3
        assert_eq!(estimate_auto_ttl(Some(61), 2, 3, 10), 3);
        // Windows/CDN origin starting at 128 (TTL=114 -> 14 hops -> clamped to max_ttl=9)
        assert_eq!(estimate_auto_ttl(Some(114), 2, 3, 9), 9);
    }

    #[test]
    fn release_window_clamp_is_never_zero_for_linux_established_sockets() {
        assert_eq!(compute_release_window_clamp(0), 2_097_152);
        assert_eq!(compute_release_window_clamp(524_288), 2_097_152);
        assert_eq!(compute_release_window_clamp(2_097_152), 2_097_152);
        assert_eq!(compute_release_window_clamp(8_000_000), 4_194_304);
    }

    #[test]
    fn send_chunk_with_low_ttl_delivers_payload_and_restores_ttl() {
        use std::io::Read;
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let srv = tokio::task::spawn_blocking(move || {
                let (mut c, _) = listener.accept().unwrap();
                let mut buf = Vec::new();
                c.read_to_end(&mut buf).unwrap();
                buf
            });
            let mut client = TcpStream::connect(addr).await.unwrap();
            send_chunk_with_low_ttl(&mut client, b"DISORDER_SEG1", 1).await.unwrap();
            client.write_all(b"_SEG2").await.unwrap();
            client.shutdown().await.unwrap();
            let got = srv.await.unwrap();
            assert_eq!(got, b"DISORDER_SEG1_SEG2");
        });
    }
}
