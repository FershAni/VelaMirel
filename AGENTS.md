# AGENTS.md — Vela Mirel (`app.velamirel.client`)

**Vela Mirel** (`DPI · WARP · Smart DNS`) is a clean-room Android & Android TV anti-censorship client powered by a unified 100% Rust core (`libvelacore.so`: L3/L4 `smoltcp` TUN router, TCP/UDP DPI desynchronizer, Smart-DNS/DoH/DoT synthesis, pure-Rust WireGuard/AmneziaWG, and deterministic Autopilot) paired with prebuilt `libmirrlyengine.so` (Telegram WS/SOCKS5) and `libmasquevpn.so` (WARP MASQUE HTTP/3 & HTTP/2).

## Repository Map

- `rust-core/` — Cargo workspace producing `libvelacore.so`:
  - `crates/vela-proto/` — TLS 1.2/1.3 (incl. PQ-TLS), HTTP, QUIC v1/v2, STUN low-entropy decoy, and DNS wire codecs.
  - `crates/vela-dpi/` — Cascade TCP/UDP DPI desynchronizer, 16 KiB anti-shaping, AutoTTL fakes, Happy Eyeballs racer, `syn_dead_ip`, and SOCKS5 mode.
  - `crates/vela-dns/` — DoH/DoT, Smart-DNS 0-ms synthesis, AI Geo-IP split, European no-ECS pool, media IP pinning.
  - `crates/vela-awg/` — Pure-Rust WireGuard + AmneziaWG (`Jc`/`S1`/`H1..H4`) + 3-phase STUN decoy burst.
  - `crates/vela-tun/` — `smoltcp` L3/L4 TUN router (`MSS <= 1140` clamp, `::/0` IPv6 leak guard, per-flow dispatch).
  - `crates/vela-autopilot/` — 1-wave canary screener (`<= 52 s`), On-Device Strategy Genome Learner, ISP/ASN triplet cache.
  - `crates/velacore-ffi/` — Panic-safe (`catch_unwind`) JNI boundary (`VelaNative`) + RAII `dlopen` C-ABI binding to `libmirrlyengine.so`.
- `app/` — Kotlin + Material 3 Android & Android TV client (`app.velamirel.client`), plus ABI-required `com.mirrly.tgproxy.service.masque.MasqueNativeEngine` for `libmasquevpn.so`.
- `app/src/main/prebuiltLibs/<abi>/` — Immutable prebuilt `libmirrlyengine.so` and `libmasquevpn.so`.
- `scripts/verify_native_16kb.ps1` — ELF 16 KiB LOAD alignment, build-ID, symbol boundary, and `zipalign -c -P 16 4` verifier.
- `docs/SESSION_STATE.md` & `docs/LESSONS.md` — Persistent milestone state and verified TSPU/Android engineering lessons.
- `docs/LOCKED_WORKING.md` & `docs/CHANGE_LEDGER.md` — Verified working invariants (`LOCK-NN`) and `BEFORE -> CHANGE -> AFTER` ledger (`CHG-NNN`).

## Exact Commands (Windows PowerShell 5.1)

```powershell
# 1. Host Rust unit & integration tests + strict zero-warning check
Set-Location "rust-core"
$env:CARGO_BUILD_WARNINGS = "deny"
cargo test --workspace --locked
cargo check --workspace --all-targets --locked
Remove-Item Env:\CARGO_BUILD_WARNINGS -ErrorAction SilentlyContinue

# 2. Full Android unit tests, 4-ABI Rust NDK build, R8/Lint, and Release APKs (requires JDK 21)
$env:JAVA_HOME = '<path-to-jdk-21>'
$env:PATH = "$env:JAVA_HOME\bin;$env:PATH"
Set-Location ".."
.\gradlew.bat testDebugUnitTest assembleRelease testReleaseUnitTest lintVitalRelease --no-daemon

# 3. 16 KiB ELF + APK alignment & symbol boundary gate
powershell -ExecutionPolicy Bypass -File ".\scripts\verify_native_16kb.ps1"
```

## Hard Invariants

1. **Zero Legacy/GPL Contamination:** Never copy code from `romanvht`, C `byedpi`, or C `hev-socks5-tunnel`. All new code in this repository is original clean-room Kotlin & Rust.
2. **Prebuilt Binary Contract:** Never modify, patch, disassemble, or rebuild `libmirrlyengine.so` or `libmasquevpn.so`. Preserve `com.mirrly.tgproxy.service.masque.MasqueNativeEngine` + R8 `-keep` rules for its 5 `serviceCallback` methods, default TG transport to HTTP:80 (`SetTlsEnabled(0)`), enforce `SetAutoPilotEnabled(0)` single authority, cap foreground `screenOn == true` QoS at `<= 1`, and keep virtual TUN DNS `192.0.2.3` / `2001:db8:1111::3` for Smart-DNS.
3. **16 KiB Page Size & Rust Flags:** Never set `RUSTFLAGS` or `CARGO_ENCODED_RUSTFLAGS` in the environment when invoking Cargo for Android (it overrides `.cargo/config.toml` `-Wl,--build-id=sha1` and `-Wl,-z,max-page-size=16384`).
4. **Socket Protection:** Every outbound physical socket in Rust or prebuilt engines MUST invoke `VpnService.protect(fd)` + physical `Network.bindSocket` BEFORE `connect()`/`sendto()`; never pin `VpnService.Builder.setUnderlyingNetworks` to a single network snapshot (pass `null`).
5. **Regression Guard & Change Ledger:** Before editing any code in this repository, read `docs/LOCKED_WORKING.md` (skill `vela-regression-guard`), avoid modifying locked `LOCK-NN` hot paths without isolating the fix or confirming with the user, and record every change in `docs/CHANGE_LEDGER.md` (`BEFORE -> CHANGE -> TESTS -> AFTER`).
