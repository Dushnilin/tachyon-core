# Embedding `tachyon-core` as a Library (C ABI and Rust)

> **Language:** [Русский](../../05-integration/embedding-rust-and-c.md) · **English**

`tachyon-core` (v0.7.7) can be embedded directly into a host application process in two ways:
1. via the stable **C ABI** (`include/tachyon_core.h`): for C, C++, Swift, Objective-C, Go (`cgo`), C# (P/Invoke), Python (`ctypes`), and other languages;
2. directly in **Rust** through the public API of the `core-config` and `core-runtime` crates.

---

## Part 1. Embedding via C ABI (`include/tachyon_core.h`)

### Building a Static or Dynamic Library

The C ABI symbols are exported by the `core-runtime` crate:

```bash
# Static library (libcore_runtime.a / core_runtime.lib)
cargo rustc -p core-runtime --release --crate-type staticlib

# Dynamic library (libcore_runtime.so / libcore_runtime.dylib / core_runtime.dll)
cargo rustc -p core-runtime --release --crate-type cdylib
```

The header file is located at `include/tachyon_core.h`. Android JNI uses a separate `core-ffi` crate (`libtachyon.so`), documented in [Mobile Integration](mobile-ios-android.md).

### Exported Functions

| C Signature | Return Value | Description |
|---|---|---|
| `const char *tachyon_core_version(void)` | Static NUL-terminated string (e.g., `"0.7.7"`) | Returns the engine version. **Do not pass** to `tachyon_core_string_free`. |
| `char *tachyon_core_last_error(void)` | Heap string or `NULL` | Returns a copy of the last error message, or `NULL` if no error occurred. **Must be freed** via `tachyon_core_string_free`. |
| `void tachyon_core_string_free(char *ptr)` | `void` | Frees a string returned by `tachyon_core_last_error`, `tachyon_core_fetch_subscription`, or `tachyon_core_parse_subscription`. Safe for `NULL`. |
| `int32_t tachyon_core_check(const char *config_json)` | `0` (valid) or `-1` (error) | Validates a JSON configuration (including `subscription` and `fptn` expansion) without starting listeners. |
| `int32_t tachyon_core_start(const char *config_json, int32_t tun_fd)` | `0` (success) or `-1` (error) | Validates a JSON configuration, injects `tun_fd` (if `>= 0`) into `tun` inbounds, and starts the engine on the embedded Tokio runtime. |
| `int32_t tachyon_core_reload(const char *config_json)` | `0` (success) or `-1` (error) | Updates the configuration of a running instance while preserving the original `tun_fd`. Uses `reload_in_place` if listeners have not changed; otherwise performs a clean restart on the same runtime. |
| `int32_t tachyon_core_stop(void)` | `0` | Stops the running instance and shuts down the embedded runtime. Idempotent (calling again on a stopped engine returns `0`). |
| `int32_t tachyon_core_is_running(void)` | `1` (running) or `0` (stopped) | Checks whether an embedded session is currently active. |
| `char *tachyon_core_fetch_subscription(const char *url, const char *custom_ua, int32_t send_hwid, const char *custom_hwid, int32_t insecure)` | Heap JSON string (`{"ok":true,...}` / `{"ok":false,"error":"..."}`) or `NULL` | Fetches a subscription over HTTPS/HTTP with optional HWID/User-Agent headers, decrypts (`happ://crypt*`, `incy://crypt1`, `v2raytun://crypt`), and parses the profile into `tachyon-core` JSON. **Free** via `tachyon_core_string_free`. |
| `char *tachyon_core_parse_subscription(const char *payload)` | Heap JSON string or `NULL` | Parses and decrypts an already fetched subscription (Base64, URI lists, `happ://crypt*`, `incy://crypt1`, `v2raytun://crypt`, Clash YAML, Xray JSON, SIP008, `tachyon/v1`). **Free** via `tachyon_core_string_free`. |
| `int32_t tachyon_core_set_network_state(const char *json)` | `0` (success) or `-1` (error) | Updates the platform network metadata snapshot (`network_type`, `is_expensive`, `is_constrained`, `wifi_ssid`, `wifi_bssid`, `interface_name`, `dns_servers`). |
| `int32_t tachyon_core_set_uid_packages(const char *json)` | Mapped UID count (`>= 0`) or `-1` | Updates the UID-to-package-name map used by `package_name` and `package_name_regex` rules. |
| `int32_t tachyon_core_apply_delta(const uint8_t *base, size_t base_len, const uint8_t *patch, size_t patch_len, uint8_t **out_ptr, size_t *out_len)` | `0` (success) or `-1` (error) | Applies a binary TDLT delta patch (`patch[..patch_len]`) to `base[..base_len]`, writing the patched buffer to `*out_ptr` / `*out_len`. **Free** `*out_ptr` via `tachyon_core_bytes_free`. |
| `void tachyon_core_bytes_free(uint8_t *ptr, size_t len)` | `void` | Frees a byte buffer allocated by `tachyon_core_apply_delta`. |

> **C ABI configuration input format:** `tachyon_core_check`, `tachyon_core_start`, and `tachyon_core_reload` decode `config_json` via `serde_json::from_str`, so they expect compiled or legacy JSON. To parse `tachyon/v1` YAML, Clash YAML, or subscription payloads into JSON over the C ABI, use `tachyon_core_parse_subscription` (or `tachyon_core_fetch_subscription`). In Rust, `core_config::parse_and_check_warnings(&raw_yaml)` natively compiles `tachyon/v1` YAML, Clash/Mihomo YAML, and Legacy JSON into an IR `Value` ready for `core_runtime::start(&root)` or `core_runtime::run_reloadable_with_initial`.

### Memory Ownership, Errors, and Thread Safety

1. **String and buffer ownership**:
   - Input `config_json`, `payload`, `url`, and `json` pointers must point to a valid NUL-terminated UTF-8 string and are borrowed only for the duration of the call (the caller may free the buffer once the function returns).
   - The pointer returned by `tachyon_core_version()` points to static memory; attempting to free it with `free()` or `tachyon_core_string_free()` causes undefined behavior.
   - Pointers returned by `tachyon_core_last_error()`, `tachyon_core_fetch_subscription()`, and `tachyon_core_parse_subscription()` are owned by the caller and must be freed strictly with `tachyon_core_string_free()` (never system `free()`).
   - Buffers `*out_ptr` allocated by `tachyon_core_apply_delta()` must be freed strictly with `tachyon_core_bytes_free(*out_ptr, *out_len)`.
2. **Error handling**:
   - Each call to `tachyon_core_check`, `tachyon_core_start`, `tachyon_core_reload`, `tachyon_core_stop`, `tachyon_core_fetch_subscription`, `tachyon_core_parse_subscription`, `tachyon_core_set_network_state`, `tachyon_core_set_uid_packages`, and `tachyon_core_apply_delta` clears the last-error buffer at entry.
   - When `-1` (or `{"ok":false,...}`) is returned, retrieve the reason via `tachyon_core_last_error()`. Any interior NUL bytes in the message are replaced with spaces.
3. **Single instance per process and thread safety**:
   - Exactly one global session exists per process (the DNS service, Clash connection registry, and log sink are process-global).
   - Internal state is protected by mutexes, but the `LAST_ERROR` buffer is shared per process. Serialize all control calls (`check`, `start`, `reload`, `stop`, `last_error`) on a dedicated control thread.
   - `tachyon_core_start`, `tachyon_core_reload`, and `tachyon_core_stop` are **blocking** (they call `block_on` on the embedded Tokio runtime): never call them from the UI thread.
   - If `tachyon_core_start` is called while a session is already active, the previous session is stopped first (with a 250 ms runtime shutdown timeout) before starting the new one.

### C Integration Example (C11)

```c
#include <stdio.h>
#include <stdlib.h>
#include "tachyon_core.h"

static void print_last_error(const char *op) {
    char *err = tachyon_core_last_error();
    if (err != NULL) {
        fprintf(stderr, "%s failed: %s\n", op, err);
        tachyon_core_string_free(err);
    } else {
        fprintf(stderr, "%s failed: unknown error\n", op);
    }
}

int main(void) {
    printf("Embedded tachyon-core version: %s\n", tachyon_core_version());

    const char *cfg_v1 =
        "{"
        "  \"log\": {\"level\": \"info\"},"
        "  \"inbounds\": [{\"type\": \"mixed\", \"tag\": \"in\", \"listen\": \"127.0.0.1\", \"listen_port\": 2080}],"
        "  \"outbounds\": [{\"type\": \"direct\", \"tag\": \"direct\"}]"
        "}";

    if (tachyon_core_check(cfg_v1) != 0) {
        print_last_error("check");
        return EXIT_FAILURE;
    }

    /* tun_fd = -1: mode without external TUN descriptor */
    if (tachyon_core_start(cfg_v1, -1) != 0) {
        print_last_error("start");
        return EXIT_FAILURE;
    }

    printf("is_running = %d\n", tachyon_core_is_running());

    const char *cfg_v2 =
        "{"
        "  \"log\": {\"level\": \"warn\"},"
        "  \"inbounds\": [{\"type\": \"mixed\", \"tag\": \"in\", \"listen\": \"127.0.0.1\", \"listen_port\": 2080}],"
        "  \"outbounds\": [{\"type\": \"direct\", \"tag\": \"direct\"}]"
        "}";

    if (tachyon_core_reload(cfg_v2) != 0) {
        print_last_error("reload");
    }

    tachyon_core_stop();
    printf("stopped, is_running = %d\n", tachyon_core_is_running());
    return EXIT_SUCCESS;
}
```

Example linking on Linux (with `libcore_runtime.a`):

```bash
cc -std=c11 -Iinclude main.c target/release/libcore_runtime.a -lpthread -ldl -lm -o host_app
```

---

## Part 2. Direct Embedding in Rust (`core-config` and `core-runtime`)

### Dependencies and Cargo Features

```toml
[dependencies]
core-config = { path = "crates/core-config" }
core-runtime = { path = "crates/core-runtime" }
serde_json = "1"
tokio = { version = "1", features = ["rt-multi-thread", "signal"] }
anyhow = "1"
```

Features of the `core-runtime` (and `core-cli`) crate:
- `full` (enabled by default): enables `clash-api` and the full `core-config/full` protocol set;
- `light`: lightweight build with essential protocols and without rarely used components (used for `_light` router packages);
- `client`: client profile without server inbounds (optimal for desktop and mobile apps);
- `clash-api`: built-in Clash and `/tachyon/*` HTTP/WebSocket controller;
- `legacy-openvpn-ciphers`: additional legacy OpenVPN ciphers (Blowfish, CAST5, DES, Camellia, ARIA, SM4, SEED, RIPEMD);
- `allocstat`: diagnostic allocation counter (profiling only).

### `core-config` Public API

| Function | Signature | Purpose |
|---|---|---|
| `parse_and_check_warnings` | `pub fn parse_and_check_warnings(raw: &str) -> Result<(Value, Vec<String>), String>` | Compiles `tachyon/v1` YAML, Clash/Mihomo YAML, or Legacy JSON, runs full validation (including `subscription` and `fptn`), and returns both the compiled IR `Value` and deprecation warnings. |
| `parse_and_check_warnings_with_mode` | `pub fn parse_and_check_warnings_with_mode(raw: &str, mode: ReloadMode) -> Result<(Value, Vec<String>), String>` | Same as above, with an explicit `ReloadMode`. |
| `parse_and_check_with_overlay` | `pub fn parse_and_check_with_overlay(raw: &str, overlay_raw: Option<&str>) -> Result<(Value, Vec<String>), String>` | Same as above, merging an optional YAML or JSON overlay before compiling and validating. |
| `check_str` | `pub fn check_str(raw: &str) -> Result<(), String>` | Full configuration validation (`tachyon/v1` YAML, Clash/Mihomo YAML, or Legacy JSON). |
| `check_str_warnings` | `pub fn check_str_warnings(raw: &str) -> Result<Vec<String>, String>` | Same as above, additionally returning a list of deprecation warnings. |
| `humanize_config_error` | `pub fn humanize_config_error(err: String) -> String` | Normalizes a schema error diagnostic message into a consistent human-readable format. |
| `import_profile_to_config` | `pub use subscription::import_profile_to_config` | Converts an external profile/subscription into a `tachyon-core` JSON configuration. |
| `convert_clash_yaml_config` | `pub use subscription::convert_clash_yaml_config` | Converts a Clash YAML configuration into the `tachyon-core` IR schema. |
| `convert_xray_json_config` | `pub use subscription::convert_xray_json_config` | Converts an Xray JSON configuration into the `tachyon-core` IR schema. |

### `core-runtime` Public API

#### Startup, Reload, and `BoxInstance` Lifecycle

| Item | Signature | Purpose |
|---|---|---|
| `start` | `pub async fn start(root: &Value) -> anyhow::Result<BoxInstance>` | Starts all subsystems (logging, `cache_file`, router, DNS, Clash API, endpoints, inbounds). Rolls back already started tasks if any stage fails. |
| `run` | `pub async fn run(config_path: &Path) -> anyhow::Result<()>` | Reads a JSON file, starts `BoxInstance`, and blocks until `SIGTERM` / `SIGINT`. |
| `run_str` | `pub async fn run_str(raw: &str) -> anyhow::Result<()>` | Same as above, from a JSON string. |
| `run_reloadable` | `pub async fn run_reloadable<F>(load: F) -> anyhow::Result<()>` | Runs from a JSON loader with full `SIGHUP` support (`in_place` hot reload or listener restart with automatic rollback). |
| `run_reloadable_with_initial` | `pub async fn run_reloadable_with_initial<F>(initial: Value, load: F) -> anyhow::Result<()>` | Same as above, starting from an already compiled IR `Value` (for example from `core_config::parse_and_check_warnings`) to avoid re-parsing on cold startup. |
| `can_reload_in_place` | `pub fn can_reload_in_place(old_root: &Value, new_root: &Value) -> bool` | Determines whether `new_root` can be applied without recreating listeners. |
| `reload_router_in_place` | `pub async fn reload_router_in_place(router: &Arc<Router>, new_root: &Value) -> anyhow::Result<()>` | Atomically updates router, DNS, and outbounds on top of a shared `Arc<Router>`. |
| `config_digest` | `pub fn config_digest(root: &Value) -> String` | Computes the SHA-256 digest (64 hex chars) of the serialized JSON document. |

`BoxInstance` methods:

| Method | Signature | Purpose |
|---|---|---|
| `inbound_addrs` | `pub fn inbound_addrs(&self) -> &[(String, SocketAddr)]` | List of `(tag, local_addr)` for all active inbounds. |
| `clash_api_addr` | `pub fn clash_api_addr(&self) -> Option<SocketAddr>` | Listening address of the Clash/Tachyon API (if enabled). |
| `router` | `pub fn router(&self) -> Arc<Router>` | Handle to the active router. |
| `dns` | `pub fn dns(&self) -> Option<Arc<dns::DnsService>>` | Handle to the active DNS service (if configured). |
| `cache_file` | `pub fn cache_file(&self) -> Option<cache_file::SharedCacheFile>` | Handle to the open `cache.db` store. |
| `reload_in_place` | `pub async fn reload_in_place(&mut self, new_root: &Value) -> anyhow::Result<()>` | Updates router, DNS, rule sets, outbounds, and log level without stopping inbounds or dropping active connections. |
| `shutdown` | `pub fn shutdown(&self)` | Immediately cancels listener tasks and flushes cache (also invoked in `Drop`). |
| `shutdown_wait` | `pub async fn shutdown_wait(&mut self)` | Graceful shutdown: cancels tasks, awaits release of all UDP/QUIC sockets, shuts down endpoints, and unlocks `cache.db`. |

#### Telemetry, Hardware Profile, and Logging

| Module | Key Public APIs | Purpose |
|---|---|---|
| `core_runtime::hardware` | `HardwareProfile::detect()`, `pin_runtime_thread()`, `process_memory_bytes()`, `system_available_ram_bytes()`, `memory_pressure_level()`, `purge_all_runtime_pools()`, `HardwareIdentity::detect()` | Hardware-tuned worker/buffer sizing, RSS and memory-pressure monitoring, pool purging. |
| `core_runtime::clash_state` | `traffic_totals() -> (u64, u64)`, `snapshot()`, `stats_snapshot(reset)`, `device_traffic_snapshot()`, `set_device_rate_limit(ip, up, down)`, `close(id)`, `close_all()`, `recheck_routes(&router)` | Live traffic counters, connection registry, per-device QoS, and route revalidation. |
| `core_runtime::telemetry` | `uptime_secs()`, `reload_totals()`, `last_reload_info()`, `process_fd_stats()`, `udp_nat_active()`, `dns_cache_counters()`, `outbound_metrics_snapshot()`, `dns_metrics_snapshot()`, `anomalies_snapshot(min_fail, min_rate)` | System and protocol telemetry without HTTP requests. |
| `core_runtime::logging` | `subscribe() -> (u64, Receiver<(Level, String)>)`, `unsubscribe(id)`, `recent(level)`, `recent_structured(level, limit)`, `set_level(raw)`, `set_level_with_ttl(raw, ttl_sec)` | Subscribing to the live log stream and dynamic log-level control. |

> **Global state constraint:** the DNS, `clash_state`, and `logging` subsystems maintain process-wide state. At most one active `BoxInstance` should run in a process at a time; in integration tests, serialize instance startup with a mutex.

### Rust Embedding Example

```rust
use std::time::Duration;

fn build_runtime() -> anyhow::Result<tokio::runtime::Runtime> {
    let hw = core_runtime::hardware::HardwareProfile::detect();
    let rt = if hw.workers == 1 {
        tokio::runtime::Builder::new_current_thread()
            .event_interval(31)
            .max_blocking_threads(hw.max_blocking_threads)
            .on_thread_start(core_runtime::hardware::pin_runtime_thread)
            .enable_all()
            .build()?
    } else {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(hw.workers)
            .event_interval(31)
            .max_blocking_threads(hw.max_blocking_threads)
            .on_thread_start(core_runtime::hardware::pin_runtime_thread)
            .enable_all()
            .build()?
    };
    Ok(rt)
}

fn main() -> anyhow::Result<()> {
    let raw_v1 = r#"
schema: tachyon/v1

log:
  level: info
  timestamp: true

listeners:
  - id: mixed-in
    type: mixed
    listen: 127.0.0.1:2080

upstreams:
  - id: direct
    type: direct
"#;

    // 1. Compile tachyon/v1 YAML into IR Value and validate before startup
    let (root_v1, warnings) = core_config::parse_and_check_warnings(raw_v1)
        .map_err(|e| anyhow::anyhow!("config check failed: {e}"))?;
    for w in warnings {
        eprintln!("[WARN] {w}");
    }

    let rt = build_runtime()?;
    let run_res: anyhow::Result<()> = rt.block_on(async {
        // 2. Subscribe to log events (optional)
        let (log_sub_id, mut log_rx) = core_runtime::logging::subscribe();
        let log_task = tokio::spawn(async move {
            while let Some((lvl, msg)) = log_rx.recv().await {
                eprintln!("[embedded:{}] {msg}", lvl.as_str());
            }
        });

        // 3. Start instance from compiled IR Value
        let mut instance = core_runtime::start(&root_v1).await?;
        println!("Started inbounds: {:?}", instance.inbound_addrs());

        // 4. Read telemetry directly in-process
        let (up, down) = core_runtime::clash_state::traffic_totals();
        let (rss, _) = core_runtime::hardware::process_memory_bytes();
        println!("uptime={}s up={up} down={down} rss={rss}", core_runtime::telemetry::uptime_secs());

        // 5. Hot-reload configuration (example)
        let raw_v2 = raw_v1.replace("level: info", "level: warn");
        let (root_v2, _) = core_config::parse_and_check_warnings(&raw_v2)
            .map_err(|e| anyhow::anyhow!("{e}"))?;

        if core_runtime::can_reload_in_place(&root_v1, &root_v2) {
            instance.reload_in_place(&root_v2).await?;
        } else {
            instance.shutdown_wait().await;
            instance = core_runtime::start(&root_v2).await?;
        }

        // 6. Wait for termination signal and shut down cleanly
        let _ = tokio::signal::ctrl_c().await;
        instance.shutdown_wait().await;

        core_runtime::logging::unsubscribe(log_sub_id);
        log_task.abort();
        Ok(())
    });

    rt.shutdown_timeout(Duration::from_millis(250));
    run_res
}
```
