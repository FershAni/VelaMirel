# Vela Mirel — Clean-Room DPI Strategy Guide (`ByeDPI` / `Flowseal` DSL)

Vela Mirel's `vela-dpi` engine includes a clean-room Rust parser and executor (`crates/vela-dpi/src/strategy_dsl.rs`) compatible with `ByeDPI` / `ByeByeDPI` / `Flowseal`-style CLI strategies. User-authored strategies run verbatim in **DPI**, **Hybrid**, and **Standalone SOCKS5** modes.

When **Use manual strategy** (`dpiManualStrategyActive`) is enabled, **Autopilot pauses automatically** (Single Authority rule) so your strategy is never overwritten on startup, handover, or live ticks. Turning Autopilot back on clears the active flag while preserving your saved strategy library.

## 1. Multi-Group Cascades (`-A` / `--auto` / `--new`)

Separate fallback groups with `-A` (or `--auto`, or Zapret-style `--new` which maps to `-At,r,s`). Triggers specify when to fail over to the next matching group:
- `t` / `torst`: TCP RST, timeout, or 0-byte EOF
- `r` / `redirect`: HTTP ISP block/redirect (`301`/`302`/`307`/`403`/`451`)
- `s` / `ssl_err`: TLS fatal alert
- `c` / `conn`: TCP connect failure
- `n` / `none`: disable failover

Example 4-group circular cascade:
```text
-r1+s -r1+sm -s0+s -s0+sm -s0+se --circular --host-cache -At,r -d1 -s0+sm -s3+s -At,r --hostfakesplit midsld,disorder -n www.google.com -At,s -f-1 -r1+s --autottl 2:3-4 -n www.google.com
```

> **Note:** Putting `-o` / `-q` (OOB) in Group 1 can trigger short SYN-bans on Rostelecom AS12389. Prefer clean `-r` / `-s` splits first. Never combine `--circular` with `-Ls` (Strategy Studio warns and ignores `-Ls`).

## 2. Supported Flags

| Flag | Long Alias | Behavior on Non-Root Android |
| :--- | :--- | :--- |
| `-r <pos>` | `--tlsrec <pos>` | Splits TLS ClientHello into valid back-to-back `0x16` records (preserves wire offsets for later steps) |
| `--no-tlsrec` | — | Disables TLS record splitting in the active group |
| `-s <pos>` | `--split`, `--multisplit` | Clean userspace TCP segmentation with 2–3 ms pacing |
| `-d <pos>` | `--disorder`, `--multidisorder` | Low-TTL (`TTL = 1` or explicit `-t`) slice triggering out-of-order retransmit |
| `-o <pos>` | `--oob` | Sends urgent `MSG_OOB` byte (`-e` / `--oob-data`, default `'!'`) |
| `-q <pos>` | `--disoob` | Combined low-TTL + `MSG_OOB` slice |
| `-f <pos>` | `--fake` | Sequence-aligned `vmsplice` chameleon decoy (auto-clamped around late PQ-TLS SNI to `<= 800 B` window) |
| `--chameleon` | — | Alias for `-f-1` with cloned ClientHello (`orig,rand`) and `AutoTTL(2:3-5)` |
| `--hostfakesplit [opts]` | — | Sequence-aligned `HostFakeSplit` (`midsld`, `mid`, `host`, `disorder`, `chunks=2\|3`, `nofake1`, `nofake2`, custom decoy domain) |
| `-t <1..16>` | `--ttl <1..16>` | Fixed fake/disorder TTL |
| `--autottl <d[:min[-max]]>` | — | Unprivileged ICMP hop-distance estimation (caps `in_ttl >= 118` close local GGC caches at TTL `<= 4`) |
| `-n <host>` | `--fake-sni`, `--fake-host` | Custom decoy SNI hostname (e.g. `www.google.com`) |
| `-O <pos>` | `--fake-offset <pos>` | Start offset for `vmsplice` fake window |
| `-Q <mods>` | `--fake-tls-mod`, `--tls-mod` | `orig`/`o`, `rand`/`rnd`/`r`, `dupsid`/`d`, `grease`/`g`, `padencap`/`p`, `rndsni`, `randext`, `msize=<N>`, `sni=<host>`, `none` |
| `-M <mods>` | `--mod-http` | Independent plaintext HTTP mods: `h` (`hOsT:`), `d` (domain case), `r` (method space), `e` (Unix LF EOLs in headers only) |
| `--methodeol` | — | Prepends CRLF/LF before the HTTP request line |
| `--wssize <clamp[:restore]>` | `-W`, `--anti-16kb` | Two-phase port-443 `TCP_WINDOW_CLAMP` against 16 KiB shaping (Zapret `1:6` auto-adapts to `1024:2097152`) |
| `--rcvbuf <init[:restore]>` | — | Pre-connect `SO_RCVBUF` clamp restored after 20 KiB / 500 ms |
| `--mss <bytes>` | `--tiny-mss` | Small `:443` `TCP_MAXSEG` ClientHello slicing (`88..=1460`, default `216`) |
| `-Y` | `--drop-sack` / `--no-drop-sack` | Attach/disable `SO_ATTACH_FILTER` SACK-drop cBPF during handshake |
| `-K <mask>` | `--proto`, `--payload` | Protocol filter (`t`/`tls_client_hello`, `h`/`http_req`, `u`/`q`/`quic_initial`, `d`, `s`, `w`, `l`) |
| `-H <domains>` | `--hosts <domains>` | Comma-separated domain suffix filters (e.g. `-H googlevideo.com,youtube.com`); non-matching hosts pass through untouched |
| `-V <ports>` | `--pf <ports>` | Port filter(s) or range (e.g. `-V443`, `-V 80,443`) |
| `--drop-quic` | — | Flags UDP/QUIC suppression for fast TCP fallback |
| `--quic-upgrade`, `--quic-rand` | `-a <n>`, `--udp-fake <n>` | QUIC v2 decoy upgrade, randomized CID, and UDP fake repeat count |
| `--circular`, `--circular-cfg <f:cd>` | `--host-cache`, `--no-host-cache`, `-L <s\|o\|n>` | Circular rotation across groups and host-cache toggle |
| `-T <secs[:bytes]>` | `-W <secs:cnt[:bytes]>` | Per-group reply timeout and handshake byte cap (e.g. `-T1.5:16384`) |

## 3. Position Expressions (`pos_t`)

Syntax: `offset[:repeats[:skip]][+flags]` or symbolic aliases:
- `+s` / `+sl` / `+sd`: relative to SNI / HTTP `Host:` start
- `+sm` / `+m` / `midsld`: midpoint of the Second-Level Domain (e.g. inside `googlevideo`)
- `+se` / `+e` / `endhost`: end of SNI / HTTP `Host:` value
- `+h` / `+he`: HTTP header start / end
- `+n` or negative offset (e.g. `-1`): relative to payload end

## 4. Non-Root Android Constraints (Warnings, Never Silent Crashes)

Flags requiring raw sockets, root, or Windows WinDivert are reported as live warnings with non-root replacements and safely skipped without aborting valid neighboring flags:
- `-S` / `--md5sig`, `--badsum`, `--badseq`, `--seqovl`, `--tcp-ts`, `--ip-id`, `--dpi-desync-fooling` -> use `--wssize 1024:2097152 -Y --tlsrec 1+s` or `--autottl`
- `--filter-tcp`, `--filter-udp`, `--wf-tcp`, `--wf-udp` -> use `-V443` / `-Kt` / `-Kq`
- `--filter-l7` -> use `--payload`

## 5. Autopilot TSPU Analyzer & Strategy Synthesizer

When Autopilot runs its canary wave screening, it concurrently measures inbound ICMP `TTL` (`<= 250 ms`), collects failure signatures across probes (`sni_blackhole`, `sni_rst`, `zero_eof`, `tls_alert`, `http_redirect`, `16kb_shaper`), and synthesizes an orthogonal multi-group cascade (`vela-autopilot/src/synthesizer.rs`):
1. **Group 0:** Highest-ranked clean/PQ-TLS winner (never puts OOB in Group 0 if a non-OOB winner succeeded).
2. **Group 1–2:** Complementary orthogonal fallback + Anti-16KB (`--wssize 1024:2097152`, preserving SACK on disorder modes) if 16 KiB shaping was detected.
3. **Deep Backup:** `FullFakeChameleon` with safe ICMP-derived `AutoTTL` (`ttl4` on close `in_ttl >= 118` GGC caches), plus trailing `DisOOB` on mobile/hard-blocked networks.

The resulting **TSPU profile** and **synthesized ByeDPI DSL string** appear directly on the **Autopilot** screen and can be opened in **Strategy Studio** in one tap (`Edit in Studio`), copied, or tested live against `www.youtube.com` (`24 KiB + PQ-TLS` canary probe).
