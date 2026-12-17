# `tachyon-core` Core Architecture

> **Language:** [Русский](../../01-architecture/overview.md) · **English**

`tachyon-core` (`v0.7.7`) is a standalone traffic routing and tunneling core written in Rust (edition 2024, MSRV 1.89), compiled into a single static executable or embeddable library (C ABI / JNI). Three input configuration formats are supported: native [`tachyon/v1`](../02-config/tachyon-v1-yaml.md) YAML (primary), classic JSON (`sing-box` schema-compatible), and direct execution of Clash / Mihomo YAML profiles, while the core always identifies itself as `tachyon-core` in all outputs and logs and has no dependency on C cryptography libraries (`ring`, `aws-lc-rs`, `openssl`).

### Build Profiles (`full`, `light`, `client`)

The workspace defines three Cargo feature profiles:
- **`full`** (default): full set of inbound/outbound protocols, router interceptors (`router-inbounds`: `tun`, `tproxy`, `ebpf`), server handlers (`server-inbounds`), and `clash-api`.
- **`light`**: router profile (`clash-api` + `router-inbounds`) without server inbounds for devices with minimal flash storage (shipped as `_light.ipk`, `_light.apk`, `_light.tar.gz` packages).
- **`client`**: client profile (`clash-api` + client inbounds `mixed`/`socks`/`http`/`tun` and all outbounds/endpoints) for mobile and desktop embedded libraries.

---

## 1. Cargo Workspace Structure

The workspace consists of six crates with a unidirectional dependency graph: the CLI and FFI layer uses the schema validator and asynchronous runtime, while cryptography and TLS are isolated into dedicated modules.

```mermaid
flowchart TD
    cli["core-cli (CLI and entrypoint)"] --> cfg["core-config (schema, validation, SRS, subscriptions)"]
    cli --> rt["core-runtime (data plane, routing, DNS, API, C ABI)"]
    ffi["core-ffi (Android JNI libtachyon.so)"] --> cfg
    ffi --> rt
    rt --> cfg
    rt --> tls["core-tls (TLS 1.3, uTLS, REALITY, ECH, QUIC)"]
    tls --> crypto["core-crypto (pure-Rust CryptoProvider, ISA SIMD, AF_ALG)"]
```

| Crate | Purpose and Responsibilities | Key Features |
|---|---|---|
| `core-cli` | Entrypoint of the `tachyon-core` binary: argument parsing, loading/merging YAML/JSON configs (`-c`, `-c -`, `-C`, `--overlay`), `check`, `run`, `reload-plan`, `reload-preview`, `generate`, `rule-set`, `fptn`, `subscription`, `probe-tls`, `desync`, `inspect`. | Single Tokio runtime construction site for the CLI; raises soft `RLIMIT_NOFILE` (up to `min(rlim_max, 65535)`); `fmaximum_num` shim for soft-float `arm`/`mips`; optional `allocstat` feature. |
| `core-config` | `tachyon/v1` YAML compiler, direct Clash/Mihomo YAML importer, strict configuration validation, diagnostic normalization, binary `.srs` rule-set decoder/encoder (v1-v5), subscription/URI parser, `Happ`/`v2raytun`/`incy` decryption, `fptn:`/`fptnb:` parsing, `desync` and VLESS `encryption` schema. | Does not emit Go `encoding/json` style messages - normalizes diagnostics to its own format specifying the path (and YAML line), expected type, and actual type. |
| `core-runtime` | Data and control plane: all inbound and outbound handlers, router, DNS service, FakeIP, zero-copy `mmap` `.trs` rule sets, hardware adaptation, `cache_file`, Clash/Tachyon REST API, telemetry, logging, NTP, Linux network namespaces, C ABI (`ffi`). | Single `BoxInstance`; atomic hot reload `reload_in_place`; per-router state isolation; `bbolt` module - byte-compatible `cache.db` storage with `go.etcd.io/bbolt`; builds as `staticlib` for Apple `TachyonCore.xcframework`. |
| `core-crypto` | `no_std + alloc` cryptographic provider for `rustls` and `quinn` built on RustCrypto with no C dependencies. | Runtime ISA dispatch (`VAES`/`VPCLMULQDQ`, `AES-NI`/`PCLMULQDQ`, `AVX2`/`SSE2`, `ARMv8` AES/PMULL/`NEON`), self-calibrating Linux `AF_ALG`, post-quantum key exchange `X25519MLKEM768`, and FIPS 204 signature verification (`ML-DSA-44/65/87`). |
| `core-tls` | Custom asynchronous TLS 1.3 stack (client and server), uTLS ClientHello fingerprint tables, REALITY protocol, ECH (RFC 9849 + pure-Rust HPKE RFC 9180), certificate compression (RFC 8879), ring-free QUIC backend for `quinn`. | Support for ephemeral X.509 v1 REALITY certificates, two-generation lock-free Bloom filter for replay protection (16 KiB), clock adjustment via NTP offset. |
| `core-ffi` | Native JNI wrapper (`cdylib`, `libtachyon.so`) for embedding the core into an Android `VpnService` process (`org.tachyon.vpn.TachyonCore`). | Injects platform parameters (`tun` `fd`, `protect_path`, `log.output`) after strict `core-config` validation; automatically excludes `ntp` without `protect_path` to prevent a TUN routing loop. |

### Vendored Transport Patches

Five local forks of transport crates are pinned in `[patch.crates-io]` (excluded from workspace members, built as dependencies):

| Crate | Purpose of Modification |
|---|---|
| `vendor/h2` | Increased `UNCLAIMED_DENOMINATOR` (`2 -> 32`): `WINDOW_UPDATE` frames are sent every `window/32` instead of `window/2`, eliminating stalls on single-stream gRPC/HTTP2 flows when operating with a 64 KiB server-side send quota. |
| `vendor/h3` | Fixed leak of buffered QUIC chunks in `BufList` inside `FrameStream::poll_next` / `poll_data`, which previously caused flow-control bypass and RSS growth on HTTP/3 traffic. |
| `vendor/quinn`, `vendor/quinn-proto` | Adaptation for the ring-free `core-tls::quic` crypto backend and pacing/window control. |
| `vendor/smoltcp` | Auto-tuning of TCP buffers (`set_auto_tune_max`) for userspace IP stacks (`tun`, `wireguard`, `masque`) with a low initial size and growth on high-bandwidth, high-RTT WAN connections. |

---

## 2. Connection Processing Pipeline

Every incoming TCP connection or UDP flow passes through a unified pipeline from the accepting listener to bidirectional data relay.

```mermaid
flowchart LR
    inb["Inbound (TCP / UDP / TUN / TPROXY / Proxy)"] --> ctx["ConnContext (metadata, process, neighbor)"]
    ctx --> fip{"FakeIP / Reverse DNS?"}
    fip -->|yes| unmap["Restore domain (FakeIP / reverse_mapping)"]
    fip -->|no| rules
    unmap --> rules["Router::route_walk (sequential rule walk)"]
    rules --> act_sniff["Action: sniff (PeekStream / PeekPacket)"]
    act_sniff --> rules
    rules --> act_res["Action: resolve (DnsService)"]
    act_res --> rules
    rules --> dec{"Terminal decision"}
    dec -->|"reject"| rej["Close / drop / RST"]
    dec -->|"hijack-dns"| dns["DnsService::exchange"]
    dec -->|"outbound / tunnel / final"| dial["Outbound::connect / connect_udp"]
    dial --> relay{"Stream type (TCP)"}
    relay -->|"TcpStream <-> TcpStream (Linux)"| splice["Kernel splice(2) (zero-copy pipe)"]
    relay -->|"TLS / Proxy / Mux / non-Linux"| copy["Userspace buffered relay + buffer pools"]
```

### Main Pipeline Stages

1. **Inbound Acceptance (`inbound/*`)**: the listener opens a socket with `SO_REUSEADDR` (on Unix) and dual-stack for `[::]` (unless `ipv6_only: true` is set). On `accept` errors (such as transient descriptor exhaustion `EMFILE`), the loop does not exit: the error is logged, a 1 s pause occurs, and the listener continues running.
2. **Building `ConnContext`**: captures the inbound tag and type, source and destination addresses (`Target::Ip` or `Target::Domain`), transport (`tcp`/`udp`), authenticated user, and, when enabled, process metadata (`route.find_process`) and neighbor table entries (`route.find_neighbor`).
3. **Pre-Routing Domain Restoration**: if the destination address belongs to the FakeIP range, the domain is substituted from `FakeIpStore`. If the entry is missing from the cache (e.g., after a flush), automatic first-packet sniffing runs and restores the `IP -> domain` mapping via `restore_fakeip`.
4. **Router Rule Walk (`RouterInner::route_walk`)**:
   - Rules are evaluated strictly from top to bottom.
   - Non-terminal actions (`sniff`, `resolve`, `route-options`) enrich `ConnContext` (protocol, SNI/Host, resolved IPs, domain strategy, address override) and pass control to the next rule.
   - Terminal actions (`route`, `bypass` with a specified `outbound`, `reject`, `hijack-dns`) finish the walk.
   - If no rule matches, dynamic routes of active tunnels (`OpenConnect`, `WireGuard`, `Tailscale`) are checked, followed by `route.final` (or the first outbound by default).
5. **Outbound Dialing (`Outbound`)**: resolves groups (`selector`, `urltest`) and `detour` chains, optionally resolves domains via `DnsService` (with forced FakeIP bypass to prevent loops), and applies `DialOptions` (`bind_interface`, `routing_mark`, `netns`, `protect_path`, `tcp_fast_open`, `tcp_multi_path`).
6. **Registration in `clash_state`**: the connection receives a `ConnHandle` with atomic upload/download counters, a forced-close signal (`CloseSignal`), an optional per-device rate limiter, and a saved copy of the initial `ConnContext` for subsequent route revalidation.
7. **Data Relay (Relay / Splice)**:
   - **Kernel zero-copy `splice(2)` (Linux / Android)**: for a pair of raw `TcpStream <-> TcpStream` (detected via `ProxyStream::as_any()` downcast, including `direct` and streams after skipping the VLESS header / switching Vision to direct mode), data moves between sockets through a non-blocking `pipe2` in kernel space without copying into userspace. The `pipe` is allocated lazily - only after the first byte arrives - so idle connections consume no pipe file descriptors. The `pipe` size (`F_SETPIPE_SZ`) scales from `HardwareProfile::splice_pipe_size` (256 KiB-1 MiB) and automatically shrinks under high concurrency (`> 64` -> `<= 128 KiB`, `> 256` -> `<= 64 KiB`) or memory pressure (`<= 64 KiB`). On file descriptor exhaustion, the direction falls back to a small buffered loop (16 KiB) without dropping the connection. For fair full-duplex scheduling, `yield_now()` runs every `TACHYON_RELAY_QUANTUM_KIB` (default 4 MiB).
   - **Userspace relay**: for encrypted and encapsulated streams, bidirectional forwarding uses reusable buffers from thread-local and global pools (buffer size - `HardwareProfile::relay_buf_size`, defaulting to 64 KiB at `< 96 MiB` RAM and 120 KiB at `>= 96 MiB` RAM, below the 128 KiB `mmap` threshold in musl `mallocng`).
   - **Half-close limit (`HALF_CLOSE_TIMEOUT = 15 s`)**: after EOF in one direction, the opposite direction is bounded to 15 seconds, preventing socket accumulation in `CLOSE_WAIT`. Idle `splice` connections have an idle limit (900 s normally, 180 s under memory pressure).

---

## 3. `BoxInstance` Lifecycle

`BoxInstance` encapsulates a running core instance: the active `Arc<Router>`, listener and background service tasks, weak references to UDP sockets and QUIC endpoints, `DnsService`, the `clash_api` address, and the `CacheFile` handle.

### Startup Sequence (`start`)

Startup is transactional ("all or nothing"): during initialization, all spawned tasks are held in `TaskGuard` and global references in `StartRollback`. If an error occurs at any stage, all already opened listeners, QUIC endpoints, background tasks, and tunnels are immediately canceled and release their ports.

1. Installing the global pure-Rust `CryptoProvider` in `rustls`.
2. Warnings for dialer options accepted by the validator but unsupported on the current OS (e.g., `netns` outside Linux).
3. Initializing logging (`log.output`, `log.level`, `log.timestamp`, `log.disabled`).
4. On Linux - configuring `network_namespaces` before the first outbound connection.
5. Opening `experimental.cache_file` (with an OS file lock and safe in-process lock handoff on instance recreation) and binding storage to `clash_mode`, `clash_state`, and `desync`.
6. Building `Router::new(root)` and `DnsService::build_with_registry(root, &router.rule_sets())`; mutual `Router <-> DnsService` linkage via `Weak` to avoid reference cycles.
7. Starting tunnel endpoints (`WireGuard`, `Tailscale`), initial fetch, and background refresh loops for remote `rule_set`s.
8. Starting the `clash_api` controller, `ntp` client, and `subscription-watcher`.
9. Binding and starting all configured `inbounds`.
10. Starting two system background tasks:
    - `memory-pressure` (5 s interval): memory pressure evaluation, pool purging after `>= 15 s` idle, and DNS cache trimming after `>= 60 s` idle or at `Critical` level.
    - `cache-flush` (tick `flush_interval.clamp(1s, 3s)`): flushing dirty `cache.db` buckets when time or volume limits trigger.
11. Recording the initial configuration revision (`revision = 1`, SHA-256 `digest`) and startup telemetry.

### Controlled Shutdown (`shutdown_wait`)

Simply calling `abort()` on async tasks is insufficient: a task whose `Drop` has not completed continues holding its socket, causing `EADDRINUSE` on restart. Therefore, `shutdown_wait` performs deterministic resource release:

1. Closing all QUIC endpoints (`endpoint.close`) and flushing `cache_file` to disk.
2. Waiting in parallel for:
   - tunnel endpoint shutdown (`Tailscale::shutdown`, `WireGuard::quiesce`);
   - actual completion of all task `JoinHandle`s;
   - `Weak::strong_count()` reaching zero for each UDP socket (2 s timeout) and each QUIC socket after `endpoint.wait_idle()` (5 s + 5 s timeout).
3. Watchdog timer (`SHUTDOWN_WATCHDOG_TIMEOUT = 20 s`): if a resource is not released, a summary of stuck components (`endpoints`, `tasks`, `udp_sockets`, `quic_endpoints`) is logged every 20 s.
4. Releasing the `cache_file.release_lock()` file lock and clearing global `dns` / `router` references.

In `core-cli`, after exiting the async loop, `runtime.shutdown_timeout(250 ms)` is called so blocked background threads (such as system DNS or network calls) do not delay service restarts by a service manager (`procd`, `systemd`).

---

## 4. Hot Reload (`reload_in_place`)

In `run` mode on Unix systems, `SIGHUP` as well as REST requests `PUT /configs` and `PUT /tachyon/v1/config` trigger configuration reload. Before stopping anything, the new document always undergoes compilation and strict validation (including excluding `tachyon/v1` Control Plane sections from Data Plane digest calculation).

Hot-reload eligibility can be previewed without modifying the running instance via CLI or API (`POST /tachyon/reload-plan`, `POST /tachyon/v1/reload-plan`):

```sh
tachyon-core reload-preview --current /etc/tachyon-core/config.yaml /tmp/candidate.yaml
# or inspect the full diff/reload plan as JSON:
tachyon-core reload-plan -c /etc/tachyon-core/config.yaml -n /tmp/candidate.yaml
```

The command outputs JSON containing `in_place` (`true`/`false`), `current_digest`, and `candidate_digest` (SHA-256 of the canonical Data Plane document). The currently applied state of the running process is available via `GET /tachyon/config-state` (`ready`, `revision`, `digest`, `pid`, applied configuration acknowledgment).

### `can_reload_in_place` Eligibility Matrix

| Modified Section / Parameter | Applied via `reload_in_place` | Behavior on Change |
|---|---|---|
| `route` (rules, `final`, `rule_set`, `default_*`) | Yes | Full `RouterInner` rebuild in staging and atomic pointer swap of `RwLock<Arc<RouterInner>>` followed by route revalidation. |
| `outbounds` (protocols, `selector`/`urltest` groups, chains) | Yes | Outbound table swap; unchanged groups preserve current `selector` selection, `urltest` latencies and selection, and latency history. For changed leaf outbounds, active connections are closed via `close_by_tag`. |
| `endpoints` (`wireguard`, `tailscale`) | Yes | Unchanged tunnels are inherited without interruption (`inherit`); new ones are started in staging before switching; tunnels conflicting on static `listen_port`/`relay_server_port` are stopped beforehand; unused old tunnels are stopped after commit. |
| `dns` (servers, rules, cache, FakeIP, strategies) | Yes | When `dns` is unchanged, DNS group state and statistics are preserved; on change, a new `DnsService` is built while valid cache entries, `fastest_ip`, `reverse_mapping`, and FakeIP state migrate from the old service (`migrate_from`). |
| `log.level`, `log.disabled` | Yes | Applied atomically to the global log-level filter. |
| `inbounds[].users` for `vless`, `trojan`, `vmess`, `hysteria2`, `tuic`, `anytls` | Yes | If `users` remains non-empty in both old and new configs, the user list is updated on the running listener via `reload_inbound_users` without rebinding the socket. |
| Server TLS certificates (`certificate_path`/`key_path`, inline `certificate`/`key`) | Yes | The new certificate and key pair is checked for cryptographic match and applied to active listeners (`vless`, `trojan`, `vmess`, `anytls`, `shadowsocks`, `mixed`, `hysteria2`, `tuic`, `masque`, `naive`, `trusttunnel`, `tewfai`, `fptn`, `openconnect`) on the fly without restarting sockets or dropping other connections; on validation error, the previous certificate is kept. |
| Inbound tagged `direct-proxy-in` (`mixed` / `socks` / `http`) | Yes | Special dynamic listener recreated in isolation without restarting other inbounds. |
| Any other changes in `inbounds` (ports, addresses, type change) | No (cold restart) | Full `shutdown_wait` -> `start(new_root)` cycle; if startup fails, automatic rollback to `old_root` occurs. |
| `experimental.clash_api` / `api` | No (cold restart) | Requires rebinding the HTTP controller. |
| `experimental.cache_file` / `state` | No (cold restart) | Storage and its file lock are protected from live replacement and are opened once at instance startup. |
| `network_namespaces` (Linux), `ntp` | No (cold restart) | Initialized during `BoxInstance` startup. |

### Transactional Staging and Rollback

```mermaid
flowchart TD
    chk["1. check_str and can_reload_in_place validation"] --> build["2. Build new RouterInner and DnsService in memory"]
    build --> stage["3. Staging: inherit unchanged endpoints, start new endpoints, remote rule_set"]
    stage --> users["4. Update inbound users and direct-proxy-in"]
    users -->|error at steps 2-4| rb["StageRollback: stop only new tasks and endpoints; running instance untouched"]
    users -->|success| commit["5. Migrate DNS cache, atomic RouterInner swap, publish DnsService, update log and revision"]
```

If an error occurs while building `RouterInner`, `DnsService`, starting new endpoints, fetching remote rule sets, or updating users, `StageRollback` cancels only the staged objects; the running instance continues serving traffic, and `revision` and `digest` in `/tachyon/config-state` remain unchanged.

### Active TCP/UDP Route Revalidation (`recheck_routes`)

After a hot configuration reload (on `POST /tachyon/route-recheck` request) and automatically after background updates of remote `rule_set`s (with a 150 ms debounce and DNS cache flush), all active connections are re-evaluated:

- Open TCP and UDP connections with a saved original `ConnContext` (prior to `resolve`/`unmap` rewrites) are selected from the `clash_state` registry.
- Re-evaluation runs in parallel waves of 16 tasks with a 2 s timeout per connection against a single `Arc<RouterInner>` snapshot.
- A connection is closed (`CloseSignal`) if:
  - the new resulting outbound tag differs from the original one;
  - the resolved destination address changed;
  - the connection now matches a `reject` or `hijack-dns` rule;
  - the connection previously matched a specific rule and now fell through to `final` (even if the `final` tag matches).
- If another reload occurred during re-evaluation (`!Arc::ptr_eq(&snapshot, &router.inner())`), the result is marked `stale: true` and no connections are closed based on the outdated snapshot.

---

## 5. Tokio Threading Model

`tachyon-core` does not use the `#[tokio::main]` macro. The runtime is constructed manually in `core-cli` (and similarly in `core-ffi` / `core-runtime::ffi`) with parameters computed at startup by `HardwareProfile::detect()`:

| Runtime Parameter | Source and Selection Rule |
|---|---|
| Scheduler mode | `workers == 1` -> `Builder::new_current_thread()` (eliminates work-stealing queue overhead and cross-thread synchronization on single-core and low-RAM devices); `workers >= 2` -> `Builder::new_multi_thread().worker_threads(workers)`. |
| Worker count (`workers`) | `min(allowed_cpus, ceil(cgroup_cpu_quota), max(1, total_ram_mb / 48))`, where `allowed_cpus` is read via `sched_getaffinity`. Overridden by `TACHYON_WORKERS`. Embedded C ABI on iOS additionally caps workers at `2` (unless `TACHYON_WORKERS` is set) due to the Jetsam limit. |
| `event_interval` | Fixed at `31` - reduces I/O and timer polling latency under dense compute load. |
| `max_blocking_threads` | `(total_ram_mb / 32).clamp(2, 16 * workers)` - bounds the blocking thread pool (`spawn_blocking` for system DNS, disk I/O, heavy parsers) to prevent exhausting RAM on routers. |
| Core affinity (`on_thread_start`) | On heterogeneous SoCs (big.LITTLE, where the max frequency of fast cores is `>= 15%` higher than slow cores), the first `workers` Tokio threads are pinned (`sched_setaffinity`) to `fast_cpus`, while `spawn_blocking` pool threads are pinned to `slow_cpus`. |

Certain subsystems with synchronous polling (for example, the WireGuard userspace stack) may run on a dedicated OS thread via `Handle::block_on`; on runtime shutdown, a standard panic hook intercepts the Tokio timer-context shutdown message and turns it into an informational thread exit.

---

## Navigation

- [Documentation Index](../README.md)
- [Cryptography, TLS, uTLS, REALITY, ECH, and QUIC](./crypto-and-tls.md)
- [Hardware Adaptation, Memory Management, and Flash Protection](./memory-and-hardware.md)
- [Routing, Sniffing, FakeIP, DNS, and Rule Sets](./routing-and-dns.md)
- [Configuration Schema Overview](../02-config/schema-overview.md)
- [Operations, Sizing, and Target Platforms](../04-api-and-cli/operations-and-sizing.md)
