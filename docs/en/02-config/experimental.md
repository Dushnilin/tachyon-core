# `state`, `api`, and `experimental` Sections

> **Language:** [Русский](../../02-config/experimental.md) · **English**

In [`tachyon/v1` YAML](tachyon-v1-yaml.md) (`v0.7.7`), local state storage and the HTTP/WebSocket control API live at the top level as **`state`** and **`api`**. In Legacy JSON, these settings are grouped inside `experimental` (`experimental.cache_file` and `experimental.clash_api`).

In Legacy JSON, the validator accepts strictly two keys inside `experimental`:

| Field (`tachyon/v1` / Legacy JSON) | Type | Default | Description |
|---|---|---|---|
| `state` (`experimental.cache_file`) | `object` | - | Settings for the local bbolt cache, FakeIP, and selector state storage. |
| `api` (`experimental.clash_api`) | `object` | - | Settings for the built-in Clash-compatible REST and WebSocket API. |

The `v2ray_api` key is **not supported** and is absent from the `experimental` schema: specifying it causes the validation error `experimental.v2ray_api: unknown field "v2ray_api"`.

---

## `state` (`experimental.cache_file`)

Persistent storage in bbolt format compatible with sing-box. Saves selections in `select` (`selector`) groups, group expansion state, current `clash_mode`, remote `rulesets` (`rule_set`) metadata, FakeIP mappings, adaptive state, and DNS cache.

### `state` (`experimental.cache_file`) Fields

| Field | Type | Default | Description |
|---|---|---|---|
| `enabled` | `bool` | `true` in `tachyon/v1` `state` (`false` in Legacy JSON) | Enables file storage. A non-empty `path` is also required to activate on disk. |
| `path` | `string` | `""` | Path to the primary database file (for example, `"/tmp/tachyon-core/cache.db"` on OpenWrt or `"/var/lib/tachyon-core/cache.db"`). Parent directories are created automatically. If `path` is empty, storage is not opened. |
| `cache_id` | `string` | `""` | Cache profile identifier. Stored in the internal `_id` bucket. If non-empty and different from the value stored in the file, existing data is cleared and the `.volatile` and `.ephemeral` files are removed. |
| `persist` | `array<string>` | `[]` | *(`tachyon/v1` only)* List of persisted categories: `"fakeip"`, `"rdrc"`, `"dns"`, `"selectors"`. Expands to the corresponding `store_*` flags. |
| `store_fakeip` | `bool` | `false` | Persists the `FakeIP <-> domain` mapping table across core restarts (enabled via `persist: [fakeip]`). |
| `store_rdrc` | `bool` | `false` | Enables persisting rejected DNS response cache (RDRC) in the ephemeral sidecar (enabled via `persist: [rdrc]`). |
| `rdrc_timeout` | `Duration` | - | Retention period for RDRC entries (`Duration` string, for example `"7d"`). |
| `store_dns` | `bool` | `false` | Persists DNS cache entries across restarts in the ephemeral sidecar (enabled via `persist: [dns]`). |
| `buffer_size` | `int \| string` | `0` | Accumulated-change threshold for immediate flush to disk: non-negative integer bytes or string with unit `b`, `k`, `kb`, `m`, `mb`, `g`, `gb` (case-insensitive, e.g., `"64k"` or `"1mb"`). `0` flushes only on the `flush_interval` timer. |
| `flush_interval` | `Duration` | `"60s"` | Maximum interval between atomic flushes of modified buckets to disk. |

### Three-Tier File Split (Flash Storage Protection)

To minimize write cycles on embedded routers (NAND/NOR SPI flash), `tachyon-core` automatically separates buckets by update frequency and atomically rewrites files only when values actually change:

| File | Location | Contents (buckets) | Purpose |
|---|---|---|---|
| Primary (`<path>`) | Configured in `path` | `_id`, `selected`, `group_expand`, `clash_mode`, `rule_set`, `chain_disabled_lx` | Infrequently modified persistent state (user selections, rule-set metadata). |
| `.volatile` sidecar (`<path>.volatile`) | Next to `<path>` | `fakeip`, `fakeip_address`, `fakeip_domain4`, `fakeip_domain6`, `desync_adaptive` | Medium-frequency state important to carry across restarts without rewriting the primary `cache.db`. |
| `.ephemeral` sidecar | On Linux when `<path>` is inside `/etc/` or `/usr/`: `/tmp/tachyon-core/<filename>.ephemeral`; otherwise `<path>.ephemeral` | `dns_cache`, `rdrc2`, `tachyon_devices`, `tachyon_delays` | High-frequency caches and latency measurements. Placing them in `/tmp/tachyon-core/` (RAM-backed tmpfs) completely eliminates flash writes for them. |
| `.lock` file | On Linux when `<path>` is inside `/etc/` or `/usr/`: `/tmp/tachyon-core/<hash>-<filename>.lock`; otherwise `<path>.lock` | OS file lock | Prevents concurrent writes to the same `cache.db` by two separate processes. |

When the primary `<path>` file is deleted, stale `.volatile` and `.ephemeral` sidecars are automatically cleaned up on the next open.

---

## `api` (`experimental.clash_api`)

Built-in HTTP/WebSocket server compatible with Clash / Yacd / MetaCubeX dashboards. The server starts only when a non-empty `listen` (`external_controller` in Legacy JSON) is specified.

### `api` (`experimental.clash_api`) Fields

| `tachyon/v1` Field | Legacy JSON Field | Type | Default | Description |
|---|---|---|---|---|
| `listen` | `external_controller` | `string` | `""` (disabled) | Listen address and port for the API (for example, `"127.0.0.1:9090"` or `":9090"`). If empty, the controller does not start. |
| `ui` | `external_ui` | `string` | - | Local directory with static web UI files (mounted at `/ui/`). If missing or empty, the core creates it and extracts the archive from `ui_url` once. |
| `ui_url` | `external_ui_download_url` | `string` | `"https://github.com/MetaCubeX/Yacd-meta/archive/gh-pages.zip"` | URL of the web UI ZIP archive for automatic download when `ui` is empty. |
| `ui_via` | `external_ui_download_detour` | `string` | - | Outbound id/tag used to download `ui_url`. |
| `secret` | `secret` | `string` | `""` | Secret key for request authorization (passed in `Authorization: Bearer <secret>` header or `?token=<secret>` query parameter for WebSocket; in `tachyon/v1` supports `env://`, `file://`, `secret://`). When unset, authentication is not required. |
| `default_mode` | `default_mode` | `string` | `"rule"` | Initial routing mode (validated as a string). Valid runtime modes: `"rule"`, `"global"`, `"direct"`. If a previously selected mode is saved in `state` (`experimental.cache_file`), it is restored at startup; live switching uses `PATCH /configs {"mode": "..."}`. |
| `cors_origins` | `access_control_allow_origin` | `Listable<string>` | `["*"]` | Allowed CORS origins (`Access-Control-Allow-Origin`). Accepts a single string or a list of URLs. |
| `cors_private` | `access_control_allow_private_network` | `bool` | `false` | Adds `Access-Control-Allow-Private-Network: true` for browser CORS preflight requests to local addresses. |
| `compat_clash` | - | `bool` | - | *(`tachyon/v1` only)* Informational Clash REST API compatibility flag. |

### Deprecated `experimental.clash_api` Fields (Forbidden)

The following fields are recognized by the decoder solely for diagnostics: passing `true` for booleans or a non-empty string for string fields fails `check` and `run` with `create clash-server: cache_file and related fields in Clash API is deprecated in tachyon-core, use experimental.cache_file instead.`:

- `store_mode`
- `store_selected`
- `store_fakeip`
- `cache_file`
- `cache_id`

All state persistence features have moved to `state` (`experimental.cache_file`).

### Supported Controller Endpoints

When `listen` (`external_controller`) is active, the following endpoints are served:
- `GET /version`: core version (`tachyon-core`).
- `GET /proxies`, `GET /proxies/{name}`, `PUT /proxies/{name}`, `GET /proxies/{name}/delay`: inspect nodes/groups, switch `select`/`selector`, and measure latency.
- `GET /logs`, `GET /traffic`, `GET /connections` (HTTP chunked or WebSocket via `Upgrade: websocket`), `DELETE /connections/{id}`.
- `GET /rules`, `GET /configs`, `PATCH /configs` (including switching `mode` and `log-level`).
- `GET /ui/`: serves static files from `ui` / `external_ui` (maximum single file size 16 MiB, concurrent API connection limit 128).

---

## Example `state` and `api` Configuration (`tachyon/v1` YAML)

```yaml
schema: tachyon/v1

state:
  enabled: true
  path: /tmp/tachyon-core/cache.db
  cache_id: router-main
  persist:
    - fakeip
    - rdrc
    - dns
    - selectors
  rdrc_timeout: 7d
  buffer_size: 64k
  flush_interval: 60s

api:
  listen: 127.0.0.1:9090
  ui: /var/lib/tachyon-core/ui
  ui_url: https://github.com/MetaCubeX/Yacd-meta/archive/gh-pages.zip
  ui_via: proxy-out
  secret: change-me-secret
  default_mode: rule
  cors_origins:
    - http://127.0.0.1:9090
    - https://yacd.metacubex.one
  cors_private: true
```
