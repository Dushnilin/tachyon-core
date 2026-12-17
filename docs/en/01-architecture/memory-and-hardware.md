# Hardware Adaptation, Memory Management, and Flash Protection

> **Language:** [Русский](../../01-architecture/memory-and-hardware.md) · **English**

`tachyon-core` (`v0.7.7`) is designed to run from a single build across the full hardware spectrum: from embedded MIPS/ARMv6 routers with 16-32 MiB of RAM and iOS NetworkExtension extensions (strict 50 MiB Jetsam ceiling) to Filogic 820/830 OpenWrt routers (256-512 MiB) and 10+ Gbit/s servers with tens of gigabytes of memory. Instead of hardcoded constants, the core builds a continuous hardware profile (`HardwareProfile`) at startup, dynamically adjusts windows from measured BDP, tracks memory pressure (including actual RSS on Windows and macOS, `cgroup memory.current` on Linux, and `phys_footprint` on iOS), and isolates frequent state writes from non-volatile NAND/NOR flash storage. On OS kernels without `splice` support, buffered TCP relay is used automatically.

---

## 1. Continuous Hardware Adaptation (`hardware.rs`)

At process startup, `HardwareProfile::detect()` collects host telemetry once and computes parameters for all subsystems. A single-line profile summary is logged on the first start of `BoxInstance`:

```text
[INFO] workers=2 (cpu.max 1.5) crypto=0.22 GiB/s (armv8 aes+pmull) link=1 Gbit/s bdp=250 KiB h2win=1024 KiB relay=120 KiB
```

### Host Telemetry Sources

| Subsystem | Platform | Data Source | Override (env) |
|---|---|---|---|
| Available RAM (`total_ram_mb`) | Linux / Android | `/proc/meminfo` (`MemTotal`), capped by cgroup v2 (`/sys/fs/cgroup/memory.max`), cgroup v1 (`/sys/fs/cgroup/memory/memory.limit_in_bytes`), and `2 × memlimit` (if `TACHYON_MEMLIMIT_MB` or `GOMEMLIMIT` is set). Minimum 16 MiB. | `TACHYON_RAM_MB`, `TACHYON_MEMLIMIT_MB`, `GOMEMLIMIT` |
| Available RAM | iOS | `sysctlbyname("hw.memsize")`, forcibly capped at **50 MiB** (the Jetsam limit for `NEPacketTunnelProvider`), even if the device has 6-8 GiB of physical DRAM. | `TACHYON_RAM_MB`, `TACHYON_MEMLIMIT_MB` |
| Available RAM | macOS / FreeBSD / DragonFly | `sysctlbyname("hw.memsize")` (macOS) or `sysctlbyname("hw.physmem")` (BSD). | `TACHYON_RAM_MB`, `TACHYON_MEMLIMIT_MB` |
| Available RAM | OpenBSD / NetBSD | `sysctl(CTL_HW, HW_PHYSMEM64)`. | `TACHYON_RAM_MB`, `TACHYON_MEMLIMIT_MB` |
| Available RAM | Windows | Win32 API `GlobalMemoryStatusEx` (`ullTotalPhys`). | `TACHYON_RAM_MB`, `TACHYON_MEMLIMIT_MB` |
| Memory page size | Unix / Linux / Android / Apple | `libc::sysconf(_SC_PAGESIZE)` - detects the actual page size **4 KiB**, **16 KiB** (Apple Silicon, Android 15+), or **64 KiB** (server ARM64). Used to accurately convert pages from `/proc/self/statm` and `vm_statistics64` into bytes. | - |
| CPU topology and quotas | Linux / Android | Allowed CPU mask `sched_getaffinity`, cgroup v2 (`cpu.max`) / v1 (`cpu.cfs_quota_us` / `cpu.cfs_period_us`) quota, frequencies from `/sys/devices/system/cpu/cpuN/cpufreq/{cpuinfo_max_freq,scaling_max_freq}` or `cpu_capacity`. If the fastest core is `>= 15%` faster than the slowest, `heterogeneous` mode activates (`fast_cpus` for Tokio workers, `slow_cpus` for `spawn_blocking`). | `TACHYON_WORKERS` |
| Crypto throughput | All | Startup microbenchmark (~6 ms: 3 runs of ~2 ms, keeping the best result for resilience against scheduler jitter) on 1400-byte records of `AES-128-GCM` and `ChaCha20-Poly1305`. Computes per-core throughput estimate `per_core_gbit = max(aes, chacha) × 2.5`. | - |
| Network link speed (`link_mbps`) | Linux / Android | `/sys/class/net/<iface>/speed` with fallback to `ioctl(SIOCETHTOOL, ETHTOOL_GSET)` across active (`operstate != down`) physical interfaces (excluding `lo` and virtual buses `vmbus`, `virtio`, `xen`, `virtual`). Virtual environments default to `(1000 Mbit/s, link_is_virtual = true)`. | `TACHYON_LINK_MBPS` |
| Baseline and observed RTT | All | Baseline RTT: `20 ms` when `link_mbps < 1000`, otherwise `2 ms`. Updated at runtime from real TCP/TLS/QUIC handshakes (loopback `< 100 us` and outliers `> 1 s` are filtered out; jumps `> 2x` switch immediately, otherwise smoothed via `EWMA (3·prev + cur) / 4`). | `TACHYON_RTT_MS` |

---

## 2. Continuous Parameter Scaling by RAM Class

All limits are calculated by continuous formulas from `total_ram_mb`, `workers`, `per_core_gbit`, and `bdp_bytes`, capped by the memory budget (`total_ram_bytes / 16`). The table shows computed values for representative device classes (in `PressureLevel::Normal` at baseline RTT):

| Parameter | 16-32 MiB (MIPS / ARMv6) | 50 MiB (iOS Jetsam) | 64 MiB (OpenWrt) | 256-512 MiB (Filogic 820/830) | 4-64 GiB (Server 10G+) |
|---|---|---|---|---|---|
| `workers` (Tokio) | `1` (`current_thread`) | `1` (C ABI cap `<= 2`) | `1` (`current_thread`) | `2-4` (by cores and `RAM/48`) | All available cores / quota |
| `max_blocking_threads` | `2` | `2` | `2` | `8-16` | up to `16 × workers` |
| `relay_buf_size` | `64 KiB` | `64 KiB` | `64 KiB` | `120 KiB` | `120 KiB` |
| `splice_pipe_size` | `256 KiB` | `256 KiB` | `256 KiB` | `512 KiB-1 MiB` | `1 MiB` |
| `stream_max_buf` | `32-48 KiB` | `56 KiB` | `128 KiB` | `200-256 KiB` | `256 KiB` |
| `smoltcp` init / max TCP | `16 KiB` / `128-240 KiB` | `64 KiB` / `368 KiB` | `64 KiB` / `2 MiB` | `64 KiB` / `4 MiB` | `64 KiB` / `4 MiB` |
| `h2_stream_window` / `conn` | `512 KiB-1 MiB` / `1-2 MiB` | `1.5 MiB` / `3 MiB` | `1 MiB` / `4 MiB` | `1-2 MiB` / `4-8 MiB` | `8-32 MiB` / `32-128 MiB` |
| `h2_pool` (sessions × streams) | `1 × 2` | `2 × 2` | `2 × 2` | `4-8 × 2` (`×1` at `>= 512M`) | `4-8 × 1` |
| `quic_stream` / `conn` / `dg` | `0.5-1 MiB` / `1.5-3 MiB` / `256 KiB` | `1.5 MiB` / `4.5 MiB` / `384 KiB` | `2 MiB` / `5 MiB` / `512 KiB` | `2-3 MiB` / `5-6 MiB` / `1 MiB` | `8-32 MiB` / `20-64 MiB` / `2-4 MiB` |
| `quic_pool` (conns × streams) | `1 × 8` | `1 × 16` | `1 × 16` | `2-8 × 8` | `2-8 × 8` |
| `udp_socket_buffer` | `256 KiB` | `512 KiB` | `512 KiB` | `2-4 MiB` | `16 MiB` |
| `dns_cache_capacity` (profile / `DnsService` min `1024`) | `512` (`1024`) | `512` (`1024`) | `512` (`1024`) | `2048-4096` | `8192` |
| `fakeip` LRU capacity (v4 / v6) | `4096` | `4096` | `4096` | `8192-16384` | `32768` |
| `udp_nat_max_sessions` | `128` | `128` | `128` | `512-1024` | `8192` |
| `tun_max_tcp_sessions` | `256` | `256` | `256` | `1024-2048` | `8192` |
| `ruleset_fetch_concurrency` | `1` | `1` | `1` | `1` (`< 320M`) / `2` | `2-4` |
| `wg_rx_batch_len` | `128` | `128` | `128` | `128-256` | `256` |

### Why `relay_buf_size` Is Capped at 120 KiB

On static musl builds, the `mallocng` allocator promotes allocations starting at `128 KiB` (`131 052 B`) into individual `mmap`/`munmap` syscalls, causing cross-core TLB shootdowns and RSS fragmentation. The `120 KiB` value (and the analogous `7 × TLS 1.3 record ≈ 114.8 KiB` batch in `tls_utls.rs`) stays strictly below this threshold and is reused inside slabs/pools without syscalls.

### Dynamic BDP Scaling

The bandwidth-delay product is calculated as:

```text
BDP (bytes) = max(16 KiB, (effective_link_mbps * observed_rtt_us / 8000) * 1024)
```

At observed WAN RTTs (`>= 5 ms` for HTTP/2 and `>= 10 ms` for QUIC), `current_h2_windows()` and `current_quic_windows()` dynamically expand stream and connection windows up to `2 × BDP` (rounded to a power of two), while never exceeding the memory budget of the RAM class or the current memory pressure valve limits.

For the `smoltcp` userspace TCP stack (`tun`, `wireguard`, `masque`), a fair budget split across `N` concurrent streams (`smol_tcp_fair_max_buf(active_streams)`) is used: each socket starts at `16 KiB` (`< 48 MiB`) or `64 KiB` (`>= 48 MiB`), and the per-stream auto-tune ceiling divides the total stack cap (`0.25-1 MiB` at `< 56 MiB`, `4 MiB` at `<= 160 MiB`, `8 MiB` at `< 512 MiB`, `16 MiB` at `>= 512 MiB`), preventing memory exhaustion across hundreds of parallel connections.

---

## 3. Memory Pressure Valve (`PressureLevel`)

The `memory-pressure` background task in `BoxInstance` samples the process's current RSS (`process_memory_bytes()` accounting for real `page_size`) and system available physical memory (`MemAvailable` on Linux/Android, `GlobalMemoryStatusEx` on Windows, `host_statistics64` on macOS/iOS) every **5 seconds**, updating the lock-free atomic `MEMORY_PRESSURE` indicator.

```mermaid
stateDiagram-v2
    [*] --> Normal
    Normal --> Elevated : RSS >= 75% crit or MemAvail below 1.5 * crit_kb
    Elevated --> Critical : RSS >= 100% crit or MemAvail below crit_kb
    Normal --> Critical : Sharp spike in RSS or drop in MemAvail
    Critical --> Elevated : RSS and MemAvail returned to Elevated zone
    Elevated --> Normal : Pressure relieved
    Critical --> Normal : Pressure relieved
```

### RSS and `MemAvailable` Thresholds

| Device RAM Class | Critical RSS Threshold (`rss_crit_mb`) | `Elevated` RSS Threshold | Critical `MemAvailable` (`crit_kb`) |
|---|---|---|---|
| `< 56 MiB` | `45%` RAM (clamped `6..25 MiB`) | `75%` of `rss_crit_mb` | `ram_mb × 96 KiB` (`min 1.5 MiB`) |
| `56..=192 MiB` | `55%` RAM (clamped `32..96 MiB`) | `75%` of `rss_crit_mb` | `ram_mb × 96 KiB` |
| `193..=512 MiB` | `28%` RAM (clamped `72..140 MiB`) | `75%` of `rss_crit_mb` | `ram_mb × 96 KiB` (`max 48 MiB`) |
| `513..=2048 MiB` | `140 MiB + (RAM − 512) × 116 / 1536` (clamped `140..256 MiB`) | `75%` of `rss_crit_mb` | `48 MiB` |
| `> 2048 MiB` | `RAM / 16` (clamped `256..512 MiB`) | `75%` of `rss_crit_mb` | `32 MiB` |

The class in the table is evaluated from the device's real RAM (`MemTotal`, capped by cgroup), not from `total_ram_mb` clamped to `2 × memlimit`: automatic memory limits must not lower thresholds below the device class. If `TACHYON_MEMLIMIT_MB` or `GOMEMLIMIT` is set, `rss_crit_mb` is additionally capped by that limit (no lower than 6 MiB for `< 56 MiB` and 24 MiB for other devices).

### Subsystem Response to Pressure and Idle

| State / Trigger | Runtime Actions |
|---|---|
| `Normal -> Elevated` transition or staying in `Critical` | Calls `purge_all_runtime_pools()`: drains thread-local and global buffer pools (`inbound`, `tls_utls`, `h2io`, `shadowsocks`, `anytls`, `vmess`), trims `clash_state`, clears DNS transport pools, invokes `SLAB_PURGE_HOOK`, `malloc_trim(0)` on Linux glibc, increments `tachyon_pool_purges_total`. |
| `Elevated` | Buffers stop returning to pools (freed immediately); H2/QUIC windows and pools are halved; `smoltcp` max buffer is divided by 4 (`min 64/128 KiB`); mux queues and `tun_max_tcp_sessions` are halved; `splice_pipe_size` is capped at `64 KiB`; `splice` idle timeout drops from 900 s to 180 s; XHTTP `packet-up` trims pipe to `64 KiB`, packet to `120 KiB`, inflight to 8. |
| `Critical` | H2 windows shrink to `256 KiB / 1 MiB`, QUIC to `512 KiB / 2 MiB`, pools to 1 connection; `smoltcp` max buffer `32/64 KiB`; mux queues and `tun_max_tcp_sessions` divided by 4; XHTTP pipe `32 KiB`, packet `64 KiB`, inflight 4; additionally calls `DnsService::trim_caches()`. |
| Background cleanup every `30 s` | Periodic cleanup of idle background sessions and returning empty large TLS buffers to the pool (on devices up to 512 MiB) to keep background RSS low; soft compaction of the `FakeIP` table under elevated memory load without evicting active TCP/UDP flows. |
| Idle without traffic `>= 15 s` | One-shot `purge_all_runtime_pools()` to return memory to the OS while idle. |
| Idle without traffic `>= 60 s` | One-shot `DnsService::trim_caches()`. |

---

## 4. NAND/NOR Flash Protection (`cache.db` and Sidecar Files)

Embedded OpenWrt routers use SPI NOR/NAND flash with a limited erase/write endurance (P/E cycles). Frequent synchronous writes of DNS caches, latencies, devices, and FakeIP under `/etc/` or `/usr/` prematurely wear out storage and degrade overlayfs. `tachyon-core` implements multi-tier flash protection.

### Pure Streaming `bbolt` Writer (`core-runtime` Module)

`experimental.cache_file` storage is binary-compatible with `go.etcd.io/bbolt` (version 2, 4 KiB pages, dual meta pages with FNV-1a64 checksum). Writing is streamed through a 32 KiB `BufWriter` to a temporary file `<target>.tmp.<pid>.<seq>` followed by an atomic `rename` - without allocating a full database image in RAM and without risking file corruption on sudden power loss.

### Three-Tier Bucket Separation

When working with `cache.db`, all buckets are assigned to three independent tiers (`BucketTier`), each with its own `dirty_*` flag and separate flush schedule:

```mermaid
flowchart TD
    cf["In-memory CacheFile mirror"] --> m["Tier: Main -> cache.db (e.g. /etc/tachyon-core/cache.db)"]
    cf --> v["Tier: Volatile -> cache.db.volatile"]
    cf --> e{"Tier: Ephemeral (Linux and path in /etc/ or /usr/?)"}
    e -->|yes| tmp["/tmp/tachyon-core/cache.db.ephemeral (tmpfs / RAM)"]
    e -->|no| local["cache.db.ephemeral"]
```

| Tier | File on Disk | Buckets | Change Frequency and Write Policy |
|---|---|---|---|
| `Main` | `<path>` (`cache.db`) | `selected`, `group_expand`, `clash_mode`, `rule_set`, `chain_disabled_lx`, `_id`, other external buckets | Infrequent changes (user group selection, `rule_set` metadata updates). Flushing `Ephemeral` never touches the main file. For remote `rule_set` > 64 KiB, `rule_set` stores only a 48-byte metadata header (`last_updated`, `etag`, `url_hash`), while the `.trs` body is placed in `/tmp/tachyon-rulesets/`. |
| `Volatile` | `<path>.volatile` | `fakeip`, `fakeip_address`, `fakeip_domain4`, `fakeip_domain6`, `desync_adaptive` | State that should survive device reboot but changes more often than `Main`. A separate file avoids rewriting the main `cache.db`. |
| `Ephemeral` | `/tmp/tachyon-core/<file>.ephemeral` (if `<path>` is under `/etc/` or `/usr/` on Linux), otherwise `<path>.ephemeral` | `dns_cache`, `rdrc2`, `tachyon_devices`, `tachyon_delays` | High-frequency caches and telemetry. When `cache.db` is placed on flash (`/etc/`, `/usr/`), these are automatically redirected to `tmpfs` (`/tmp/tachyon-core/`), achieving **zero flash wear** from DNS, RDRC, latencies, and the device table. The lock file `<hash>-<file>.lock` is placed there as well. |

When opening an older `cache.db` created by another implementation, `Volatile` and `Ephemeral` buckets are transparently read from the main file and migrated to their sidecar files on the next flush.

### Redundant Write Suppression (`write_if_changed` and Batching)

1. **Value deduplication on write**: `CacheFile::put` and `CacheFile::apply_changes` compare the new value with the current in-memory value (`existing == &value`). If the bytes are identical, `dirty_*` is not set, `pending` does not increment, and no disk write is scheduled.
2. **FakeIP metadata quantization**: in addition to skipping unchanged `domain <-> IP` mappings, updating the `fakeip_metadata` entry (allocation cursor position) is performed only once every **128 new allocations** (`FAKEIP_CURSOR_CHECKPOINT_STRIDE`) or on graceful shutdown.
3. **Byte-for-byte `.trs` check**: before atomically writing a compiled `.trs` to disk, a byte-by-byte comparison with the existing file (`file_equals`) is performed; if identical, the file is not rewritten.
4. **Deferred flush (`flush_interval` and `buffer_size`)**: defaults to `flush_interval = 60s`, `buffer_size = 0` (time-based flush only, not per change). The `cache-flush` background task checks whether a flush is needed every 1-3 s; on write errors (e.g., full filesystem or read-only overlayfs), the core logs a warning and continues operating in memory.
5. **Safe in-process lock handoff**: on instance recreation (for example, in FFI or during a cold restart), the new `CacheFile` takes over the OS lock handle and transfers in-memory FakeIP tables, marking the old handle as `retired` (so an outdated handle cannot overwrite disk over the new one).

---

## 5. Hardware Tuning Environment Variables

| Variable | Range / Format | Purpose |
|---|---|---|
| `TACHYON_RAM_MB` | `>= 16` (integer, MiB) | Force `total_ram_mb` for all profiling formulas. |
| `TACHYON_MEMLIMIT_MB` / `GOMEMLIMIT` | `>= 16`, suffixes `KiB`/`MiB`/`GiB`/`MB`/`GB` or bytes; `off` | Process RSS ceiling for the memory pressure valve and capping `total_ram_mb` in containers without cgroup `memory.max`. |
| `TACHYON_WORKERS` | `>= 1` | Fixed Tokio worker thread count (`1` enables `current_thread`). |
| `TACHYON_RELAY_BUF` | `4096..=1048576` (bytes) | Userspace relay buffer size. |
| `TACHYON_RELAY_QUANTUM_KIB` | `0` (disabled) or KiB (default `4096`) | Transfer quantum in `splice(2)` before `yield_now()`. |
| `TACHYON_SMOL_TCP_BUF` | `64..=4096` (KiB, rounded to power of 2) | Explicit TCP socket buffer size for the `smoltcp` userspace stack. |
| `TACHYON_LINK_MBPS` | `1..=100000` (Mbit/s) | Manual network link speed for BDP calculation. |
| `TACHYON_RTT_MS` | `1..=1000` (ms) | Manual baseline RTT for BDP calculation. |
| `TACHYON_AF_ALG` | `0`/`off`, `1`/`on`/`force` | Control the kernel `AF_ALG` accelerator. |
| `TACHYON_VMESS_BATCH` | integer | Control VMess record batching. |
| `TACHYON_RULESET_SOFT_START` | `0`/`false`/`no` (enabled by default) | Disable soft-start for remote `rule_set`s (make initial fetch failure fatal). |
| `TACHYON_TCP_CONGESTION` | string (e.g. `bbr`, `cubic`) | TCP congestion control algorithm (`TCP_CONGESTION`) for outbound sockets. |

---

## Navigation

- [Documentation Index](../README.md)
- [Core Architecture](./overview.md)
- [Routing, Sniffing, FakeIP, DNS, and Rule Sets](./routing-and-dns.md)
- [`experimental` Section (`cache_file`, `clash_api`)](../02-config/experimental.md)
- [Operations, Sizing, and Target Platforms](../04-api-and-cli/operations-and-sizing.md)
- [OpenWrt Integration](../05-integration/openwrt.md)
- [Mobile Platforms (iOS and Android)](../05-integration/mobile-ios-android.md)
