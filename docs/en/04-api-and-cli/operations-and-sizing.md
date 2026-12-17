# Operations, Sizing, and Target Platforms

> **Language:** [Русский](../../04-api-and-cli/operations-and-sizing.md) · **English**

This document covers resource sizing across hardware classes, the target platform and release artifact matrix (v0.7.7), build profiles (`full`, `light`, `client`), binary size budgets, troubleshooting methodology for common issues, and an operational checklist.

---

## 1. Sizing by Device Class (RAM / CPU / Flash)

`tachyon-core` automatically computes its subsystem profile at startup (see [Hardware Adaptation and Memory Management](../01-architecture/memory-and-hardware.md)), while protocol selection, traffic interception method, and rule-set format determine actual RAM and CPU headroom.

| Device Class | Typical Hardware | RAM / CPU / ISA | Recommended Operating Profile | Resource Guidelines |
|---|---|---|---|---|
| **Ultra-compact routers** | OpenWrt `ath79`, `ramips` (`MT7620`, `AR9331`, `QCA9531`), `ARMv6` | `16-32 MiB` RAM, 1 core, `mips`/`mipsel` soft-float or `armv6` without AES | 1 worker (`current_thread`); **ChaCha20-Poly1305** cipher; `tproxy`/`ebpf` interception instead of `tun`; `mmap` `.trs` only in `/tmp/tachyon-rulesets/`; disable `store_dns` (`state.persist` without `dns`); `cache.db` in `/tmp/` or with `.ephemeral` offloaded to `/tmp/tachyon-core/`. | Critical RSS threshold: `6-14 MiB`; `udp_nat_max_sessions = 128`; `HardwareProfile::dns_cache_capacity = 512` (lower bound of `ShardedCache` in `DnsService` is `1024`). |
| **Mobile extensions (iOS)** | iPhone / iPad `NEPacketTunnelProvider` | `50 MiB` Jetsam ceiling (regardless of physical DRAM), `aarch64` ARMv8 AES+PMULL+NEON | `TachyonCore.xcframework` build; embedded C ABI caps workers at `<= 2`; `tun` via passed `tun_fd`; compact `.trs` via `mmap`; `smoltcp` max buffer `<= 384 KiB`. | Critical RSS threshold: `22 MiB` (`Elevated` threshold: `16.5 MiB`); `fakeip` LRU `4096`. |
| **Entry-level OpenWrt routers** | `MT7621` (`mipsel`), `IPQ40xx` (`armv7`), `Cortex-A53` without Crypto Ext (`aarch64`) | `64-128 MiB` RAM, 2-4 cores; no hardware AES -> prefer **ChaCha20-Poly1305** | `1-2` workers; `tproxy` or `tun` (`smoltcp` + GSO/GRO); at `64 MiB` set `TACHYON_MEMLIMIT_MB=36` or use auto-profile; `rule_set` in `.trs` (`mmap`); `cache.db` on `/etc/tachyon-core/` (`.ephemeral` goes to `/tmp`). | Critical RSS threshold: `35-70 MiB`; `h2_stream_window = 1-2 MiB`; `quic_conn_window = 5 MiB`. |
| **Mid-range and high-end routers** | MediaTek Filogic 820 / 830 (`MT7981`, `MT7986`), Qualcomm IPQ60xx/IPQ807x, x86 mini-PCs (`J4125`, `N100`) | `256-512 MiB` RAM, 2-4 cores, `ARMv8 AES+PMULL` or `x86_64 AES-NI` | `2-4` workers; prefer **AES-128-GCM**; full `tun` / `tproxy` stack, QUIC (`hysteria2`, `tuic`), `vless` + REALITY + Vision, `wireguard`/`amneziawg`, multiple `.trs` rule-sets, and `api` (`clash_api`). | Critical RSS threshold: `115-230 MiB`; `relay_buf = 120 KiB`; `splice_pipe = 512 KiB-1 MiB`. |
| **10G+ servers and gateways** | VPS / dedicated Linux servers (`x86_64` AVX2/VAES, `aarch64` Neoverse), Windows/macOS hosts | `1-64+ GiB` RAM, 4-64+ cores, `VAES+VPCLMULQDQ` / `AVX2` / `ARMv8` | All available cores (or cgroup `cpu.max`); server listeners with `splice(2)` and `TACHYON_TCP_CONGESTION=bbr`; BDP H2 windows up to `32 MiB` and QUIC up to `64 MiB`; `udp_socket_buffer = 16 MiB` (raise OS `net.core.rmem_max`/`wmem_max`). | Critical RSS threshold: `256-512 MiB` (or `45%` when `<= 2 GiB`); `dns_cache = 8192`; `udp_nat = 8192`. |

### Impact of Hardware AES on Protocol Selection

On `Cortex-A55` under OpenWrt, enabling ARMv8 Crypto instructions (`--cfg aes_armv8 --cfg polyval_armv8`) increases `AES-GCM` throughput from **0.03 GiB/s** (software path) to **0.22 GiB/s** (~7x). If the target router lacks hardware AES instructions (all `mips`/`mipsel`, `armv6`, most `armv7`, some `Cortex-A53`, `riscv64`), prefer `chacha20-poly1305` / `2022-blake3-chacha20-poly1305` ciphers (in TLS 1.3 and QUIC, `core-crypto` automatically prioritizes ChaCha20 when `!has_hw_aes_gcm()`).

---

## 2. Target Platforms and Release Artifacts

The release pipeline (`.github/workflows/release.yml`) builds artifacts for **16 target triples** across 14 matrix jobs. Starting with `v0.7.0`, OpenWrt architectures and static `musl` builds additionally ship lightweight **`_light`** packages (`light` profile without server inbounds) with `_light.tar.gz`, `_light.ipk`, and `_light.apk` suffixes for flash-constrained devices, while mobile/desktop libraries use the `client` profile. A unified `SHA256SUMS` checksum file is generated for all archives and packages.

### Target Platform Summary Matrix

| Group | Build Name | Target Triple | Linking and ISA Details | Size Budget | Published Artifacts |
|---|---|---|---|---|---|
| OpenWrt (static musl) | `x86_64` | `x86_64-unknown-linux-musl` | `rust-lld`, static CRT, `target-cpu=x86-64` (v1 baseline), runtime CPUID (`SSE2`/`AES-NI`/`AVX2`/`VAES`) | `14 MiB` (`14 680 064 B`; local gate `<= 12 MiB`) | `tachyon-core-x86_64-<ver>.tar.gz`, `.ipk`, `.apk` |
| OpenWrt (static musl) | `i386_pentium4` | `i686-unknown-linux-musl` | `rust-lld`, static CRT, `target-cpu=pentium4` (SSE2) | `14 MiB` | `tachyon-core-i386_pentium4-<ver>.tar.gz`, `.ipk`, `.apk` |
| OpenWrt (static musl) | `aarch64` | `aarch64-unknown-linux-musl` | `rust-lld`, `--cfg aes_armv8 polyval_armv8 chacha20_force_neon` (runtime `AT_HWCAP`) | `14 MiB` | `tachyon-core-aarch64-<ver>.tar.gz`, `.ipk`, `.apk` |
| OpenWrt (static musl) | `armv7` | `armv7-unknown-linux-musleabihf` | `rust-lld`, baseline `v7a + vfp3-d16` (no forced `+neon`) | `14 MiB` | `tachyon-core-armv7-<ver>.tar.gz`, `.ipk`, `.apk` |
| OpenWrt (static musl) | `armv6` | `arm-unknown-linux-musleabi` | `rust-lld`, soft-float without FPU/SIMD, built-in `fmaximum_num` shim | `14 MiB` | `tachyon-core-armv6-<ver>.tar.gz`, `.ipk`, `.apk` |
| OpenWrt (static musl) | `riscv64` | `riscv64gc-unknown-linux-musl` | `rust-lld`, static CRT, `rv64gc` | `14 MiB` | `tachyon-core-riscv64-<ver>.tar.gz`, `.ipk`, `.apk` |
| OpenWrt (tier-3 MIPS) | `mipsel` | `mipsel-unknown-linux-musl` | Nightly `-Z build-std=std,panic_abort`, `mips32r2 +soft-float`, `musl 1.2.5` + `libunwind.a` with `-mips32r2 -msoft-float` | `16 MiB` (`16 777 216 B`) | `tachyon-core-mipsel-<ver>.tar.gz`, `.ipk`, `.apk` |
| OpenWrt (tier-3 MIPS) | `mips` | `mips-unknown-linux-musl` | Big-endian `mips32r2 +soft-float`, `musl 1.2.5` + `libunwind.a` with `-mips32r2 -msoft-float` | `16 MiB` | `tachyon-core-mips-<ver>.tar.gz`, `.ipk`, `.apk` |
| Linux Desktop/Server | `linux-amd64` | `x86_64-unknown-linux-gnu` | Dynamic glibc, runtime CPUID dispatch | `16 MiB` | `tachyon-core-linux-amd64-<ver>.tar.gz` |
| Windows Desktop/Server | `windows-amd64` | `x86_64-pc-windows-msvc` | MSVC `link.exe`, runtime CPUID dispatch | `20 MiB` (`20 971 520 B`) | `tachyon-core-windows-amd64-<ver>.zip` |
| Apple macOS / iOS | `apple` (4 targets) | `aarch64-apple-darwin`, `x86_64-apple-darwin`, `aarch64-apple-ios`, `aarch64-apple-ios-sim` | ARMv8 crypto cfgs on `aarch64`; CLI binaries + `staticlib` `core-runtime` in `XCFramework` | `16 MiB` per binary | `tachyon-core-darwin-{arm64,amd64}-<ver>.tar.gz`, `tachyon-core-ios-arm64-<ver>.tar.gz`, `tachyon-core-ios-xcframework-<ver>.tar.gz` |
| Android NDK (API 24+) | `aarch64-linux-android` | `aarch64-linux-android` | Bionic PIE + JNI `cdylib` (`core-ffi`), ARMv8 crypto cfgs, `-Wl,-z,max-page-size=16384` | `16 MiB` | `tachyon-core-aarch64-linux-android-<ver>.tar.gz`, `libtachyon-arm64-v8a.so` |
| Android NDK (API 24+) | `armv7-linux-androideabi` | `armv7-linux-androideabi` | Bionic PIE + JNI `cdylib`, `-Wl,-z,max-page-size=16384` | `16 MiB` | `tachyon-core-armv7-linux-androideabi-<ver>.tar.gz`, `libtachyon-armeabi-v7a.so` |
| Android NDK (API 24+) | `x86_64-linux-android` | `x86_64-linux-android` | Bionic PIE + JNI `cdylib`, `target-cpu=x86-64`, `-Wl,-z,max-page-size=16384` | `16 MiB` | `tachyon-core-x86_64-linux-android-<ver>.tar.gz`, `libtachyon-x86_64.so` |

### Platform Build and Packaging Details

- **MIPS / MIPSEL soft-float**: OpenWrt routers based on `24Kc`, `24KEc`, and `1004Kc` cores (`ath79`/`ramips`) lack a hardware FPU. Any COP1 coprocessor instruction causes immediate process termination with `SIGILL` (exit code `132`). Therefore, both MIPS targets must always be built with `-C target-cpu=mips32r2 -C target-feature=+crt-static,+soft-float`, as well as `musl 1.2.5` and `libunwind.a` compiled with `-mips32r2 -msoft-float`.
- **OpenWrt packages (`.ipk` and `.apk`, `full` and `light`)**: built deterministically by `scripts/build_openwrt_pkg.py` for all 8 musl architectures simultaneously in both formats: classic `.ipk` (`opkg`) and `.apk` (`apk-tools v2` for OpenWrt 25+, with `APK-TOOLS.checksum.SHA1` PAX headers), in standard and lightweight (`_light`) editions. Packages declare no external `Depends` (static binary with embedded root CAs), allowing offline installation. Package contents: `/usr/bin/tachyon-core`, `/etc/init.d/tachyon-core`, `/etc/config/tachyon-core`, `/etc/tachyon-core/config.json` (the init script automatically picks up `config.yaml` / `config.yml` when migrating to `tachyon/v1`).
- **Android JNI and 16 KB page alignment**: all 3 Android targets are linked with `-Wl,-z,max-page-size=16384`, meeting Android 15/16 requirements for 16 KiB ELF segment alignment without losing compatibility with 4 KiB page devices. `noseparate-code` is not used for dynamic Bionic PIEs. Crate `core-ffi` builds into `libtachyon-<abi>.so` (`arm64-v8a`, `armeabi-v7a`, `x86_64`) for class `org.tachyon.vpn.TachyonCore`.
- **iOS XCFramework**: two static libraries of `core-runtime` (`aarch64-apple-ios` and `aarch64-apple-ios-sim`) are built and combined with `xcodebuild -create-xcframework` alongside header `include/tachyon_core.h` and `module.modulemap` (module `TachyonCore`).

---

## 3. Binary Size Budgets and Linker Flags

To reduce executable size without sacrificing hot-path speed, the build applies:

1. **Release profile**: `opt-level = "z"` by default + targeted `opt-level = 3` for cryptography and the network stack (`Cargo.toml`), `lto = true`, `codegen-units = 1`, `panic = "abort"`, `strip = "symbols"`.
2. **Compiler flags (`.cargo/config.toml`)**:
   - `-C force-unwind-tables=no`: removes `.eh_frame`/`.eh_frame_hdr` (saves ~400 KiB on `mips32`).
   - `-Z location-detail=none`, `-Z fmt-debug=shallow`, `-Z remap-cwd-prefix=.`: strips source path strings and verbose `Debug` formatting from the binary.
3. **`rust-lld` linker flags (for static musl)**:
   - `--icf=safe`: identical code folding. `--icf=all` is prohibited: it merges byte-identical statics with observable addresses, breaking `std::any::TypeId` uniqueness and `Any::downcast_ref` when detecting `TcpStream` for `splice(2)`.
   - `-z noseparate-code` and `-z norelro`: removes extra segment alignment and RELRO unused in static builds.
4. **Reasons for budget differences**:
   - The local Docker gate enforces `x86_64-unknown-linux-musl <= 12 MiB` (`12 582 912 B`).
   - `release.yml` sets an upper bound of `14 MiB` for musl targets, `16 MiB` for `mips`/`mipsel` (~350 KiB of `.pdr` descriptors remain on MIPS after `strip`, and cross-linking via GNU `ld` lacks `--icf=safe`), and `20 MiB` for `windows-amd64`.
5. **No UPX**: UPX binary packing is not used; `.tar.gz`/`.ipk`/`.apk` package compression already shrinks download size, whereas UPX forces decompression into RAM on every router boot and triggers false positives in security software.
6. **`RUSTFLAGS` trap**: when building manually, do not set the `RUSTFLAGS=...` environment variable; Cargo replaces the entire `rustflags` array from `.cargo/config.toml`, silently dropping `--cfg aes_armv8` / `polyval_armv8` / `chacha20_force_neon` on `aarch64` and `+soft-float` flags on `mips`. All target flags must live in `.cargo/config.toml` or be repeated in full.

---

## 4. Troubleshooting Common Issues

### Logging and Observability

- **`RUST_LOG` is unused**: the core does not include `env_logger`, and `tracing`/`log` levels are compiled with `max_level_off`. Logging is controlled exclusively via the `log` section in the configuration (`level`: `trace`/`debug`/`info`/`warn`/`error`, `output`: `stderr`/`stdout`/file path, `timestamp`, `disabled`) or dynamically via Clash API (`PATCH /configs` -> `log-level`, with optional 5-300 s TTL).
- **Log file and rotation**: the standard verbose log path is `/tmp/tachyon-core/tachyon-core.log`. When exceeding `2 MiB` (`MAX_LOG_FILE_BYTES`), the file is automatically truncated to zero, preventing `tmpfs` exhaustion on the router. Recent entries (`256`/`512`/`1024` depending on RAM size) are retained in an in-memory ring buffer for `GET /logs`.
- **Prometheus metrics (`GET /metrics`)**: available when `api` (`experimental.clash_api`) is enabled and export:
  - `tachyon_memory_rss_bytes`: current process RSS;
  - `tachyon_process_open_fds`, `tachyon_process_max_fds`: open file descriptors and soft limit;
  - `tachyon_traffic_upload_bytes_total`, `tachyon_traffic_download_bytes_total`, `tachyon_outbound_connections_active`;
  - `tachyon_udp_nat_active`, `tachyon_udp_nat_evictions_total`, `tachyon_inbound_cap_drops_total`;
  - `tachyon_fakeip_v4_used`, `tachyon_fakeip_v4_capacity`, `tachyon_fakeip_evictions_total`;
  - `tachyon_dns_cache_hits_total`, `tachyon_dns_cache_misses_total`;
  - failure and reload counters (`telemetry.rs`).
- **Network error classification (`DialErrorClass`)**: telemetry automatically categorizes failure reasons into classes: `dns_fail`, `connect_timeout`, `tcp_reset`, `tls_handshake_fail`, `reality_auth_fail`, `quic_timeout`, `auth_rejected`, `eof_early`, `cert_pin_mismatch`, `io_other` (detail strings are sanitized and truncated to 160 characters, without secrets or query parameters).

### Common Symptoms and Remedies

| Symptom | Likely Cause | Check and Resolution |
|---|---|---|
| Process crashes on startup with `SIGILL` (exit code `132`) on a MIPS or older ARM router | Binary for the wrong architecture installed, or built without `+soft-float` / with forced `+neon`. | Check `uname -m` and `cat /proc/cpuinfo`; use the `mipsel`/`mips` (soft-float) or `armv6`/`armv7` (no `+neon`) release artifact. |
| No log output when `RUST_LOG=debug` is set | `RUST_LOG` is ignored; or `log.disabled: true`, or `log.output` points to a file (leaving console empty). | Set `log: { level: debug, output: /tmp/tachyon-core/tachyon-core.log }` in the configuration or inspect `GET /logs`. |
| `EMFILE: Too many open files` under load | Inherited hard `RLIMIT_NOFILE` limit is too low (`core-cli` raises soft to `min(hard, 65535)`). | Check `tachyon_process_open_fds` / `tachyon_process_max_fds`; in the OpenWrt `procd` init script set `procd_set_param limits nofile="65535 65535"` (in systemd: `LimitNOFILE=65535`). |
| OOM Killer on router or Jetsam termination on iOS | Large JSON/SRS `rule_set` loaded onto the heap, memory limit unset, or too many concurrent streams. | Switch rule-sets to `.trs` (`mmap`); check `TACHYON_MEMLIMIT_MB` / `GOMEMLIMIT`; monitor `tachyon_memory_rss_bytes` and `tachyon_pool_purges_total`; omit `dns` from `state.persist` (`store_dns`) on `< 64 MiB`. |
| `EADDRINUSE` on manual restart or config change | Previous process is still closing sockets or an external process owns the port. | Use `SIGHUP` (`reload_in_place` hot reload does not close unchanged listeners); verify eligibility beforehand via `tachyon-core reload-preview --current ...` or `tachyon-core reload-plan -c ... -n ...`. |
| REALITY completes TLS, but traffic fails to tunnel (reaches masking site) | Mismatched `public_key`, `short_id`, `server_name`, or router system clock drift (common after cold boot without an RTC battery). | Check `reality_auth_fail` and `RealityVerifier` logs; enable `system.ntp` (`ntp` in Legacy JSON), as `NTP_OFFSET_MS` automatically adjusts TLS/REALITY time validation. |
| Sites fail to open via FakeIP after reboot ("missing fakeip record") | FakeIP persistence is disabled, or `cache.db` resides in `/tmp/` and is wiped on reboot while clients still hold cached DNS answers. | Enable `state` (`enabled: true`, `persist: [fakeip]`, `path: /etc/tachyon-core/cache.db`; in Legacy JSON: `experimental.cache_file` with `store_fakeip: true`); `.ephemeral` will still stay in `/tmp/tachyon-core/`. |
| Core refuses to start on a router without internet at boot | Soft-start disabled via `TACHYON_RULESET_SOFT_START=0` while remote rule-sets exist. | Remove `TACHYON_RULESET_SOFT_START=0` (soft-start is enabled by default: the core starts immediately and fetches rule-sets once WAN comes up). |
| Low QUIC speed (`hysteria2`, `tuic`, `masque`) on Linux | OS UDP buffer limits (`rmem_max`/`wmem_max`) are smaller than `udp_socket_buffer`. | Increase `net.core.rmem_max` and `net.core.wmem_max` (e.g., to `4194304` on a 256+ MiB router or `16777216` on a server). |

---

## 5. Operations Checklist

### Before Deploying on a Router (OpenWrt)

1. Verify architecture (`uname -m`, MIPS endianness, FPU/AES flags in `/proc/cpuinfo`) and validate the binary/package checksum against `SHA256SUMS`.
2. Validate the configuration before starting: `tachyon-core check -c /etc/tachyon-core/config.yaml`.
3. Place `log.output` in `/tmp/tachyon-core/tachyon-core.log` (on `tmpfs`, never on flash).
4. When using `state` (`experimental.cache_file` in Legacy JSON), ensure `path` points to `/etc/tachyon-core/cache.db` (main file and `.volatile` persist across reboots, while `EPHEMERAL_BUCKETS` and `.lock` automatically go to `/tmp/tachyon-core/`).
5. Use binary `.trs` rule-sets in `mmap` mode (default cache `/tmp/tachyon-rulesets/`).
6. Enable `system.ntp` (`ntp` in Legacy JSON) on routers without a hardware RTC so TLS and REALITY work immediately after boot.
7. Raise `nofile` in `procd` (`limits nofile="65535 65535"`) and on `<= 128 MiB` RAM optionally cap memory via `TACHYON_MEMLIMIT_MB`.
8. For rule and upstream updates without dropping sessions, run `tachyon-core reload-preview` / `tachyon-core reload-plan`, then `SIGHUP` (or `PUT /configs`) and optionally `POST /tachyon/route-recheck`.

### Before Deploying on a Server (Linux 10G+)

1. Raise system limits: `LimitNOFILE=65535`, `net.core.rmem_max=16777216`, `net.core.wmem_max=16777216`, `net.ipv4.tcp_congestion_control=bbr` (or `TACHYON_TCP_CONGESTION=bbr`).
2. Check the startup `HardwareProfile` log line: confirm `workers`, hardware ISA (`vaes+vpclmulqdq` / `aes+pmull`), and `crypto` GiB/s.
3. If running in Docker/Kubernetes with resource limits, verify `memory.max` and `cpu.max` in cgroup v2 (or explicitly set `TACHYON_MEMLIMIT_MB` and `TACHYON_WORKERS`).
4. When enabling `api` (`experimental.clash_api`), bind `listen` (`external_controller`) to `127.0.0.1` (or a protected interface) and always configure `secret`.
5. Configure metric scraping from `GET /metrics` (RSS, open FDs, UDP NAT, DNS cache hit ratio, active connections).

---

## Navigation

- [Documentation Index](../README.md)
- [CLI and Runtime Parameters](./cli-and-runtime.md)
- [Clash API and Tachyon REST API](./clash-and-tachyon-api.md)
- [Hardware Adaptation, Memory Management, and Flash Protection](../01-architecture/memory-and-hardware.md)
- [Cryptography, TLS, uTLS, REALITY, ECH, and QUIC](../01-architecture/crypto-and-tls.md)
- [OpenWrt Integration](../05-integration/openwrt.md)
- [Mobile Platforms (iOS and Android)](../05-integration/mobile-ios-android.md)
- [Configuration Examples](../06-examples/README.md)
