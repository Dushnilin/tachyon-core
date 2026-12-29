# HTTP and WebSocket API Specification (Clash API and `/tachyon/*`)

> **Language:** [Русский](../../04-api-and-cli/clash-and-tachyon-api.md) · **English**

The `tachyon-core` (v0.7.7) management controller combines a Clash-compatible REST/WebSocket API for monitoring dashboards (Yacd, Metacubexd, Zashboard, etc.), Prometheus metrics (`/metrics`), and an extended set of native `/tachyon/*` endpoints for diagnostics, LAN device management, live route verification, adaptive packet desynchronization, and resource control. In [`tachyon/v1` YAML](../02-config/tachyon-v1-yaml.md), the controller is enabled via the `api` section.

## Enabling and Configuration

The controller is configured in the `api` section of [`tachyon/v1` YAML](../02-config/tachyon-v1-yaml.md) (equivalent to `experimental.clash_api` in Legacy JSON, see [Experimental Parameters](../02-config/experimental.md)):

```yaml
schema: tachyon/v1
api:
  listen: 127.0.0.1:9090
  secret: replace-with-strong-token
  ui: /usr/share/tachyon-core/ui
  ui_url: https://github.com/MetaCubeX/Yacd-meta/archive/gh-pages.zip
  ui_via: proxy
  cors_origins:
    - "*"
  cors_private: false
```

- A shorthand `listen` (`external_controller` in Legacy JSON) address like `:9090` is automatically normalized to `0.0.0.0:9090`. If `listen` / `external_controller` is empty or omitted, the HTTP controller is not started.
- Legacy fields `cache_file`, `cache_id`, `store_mode`, `store_selected`, `store_fakeip` inside `clash_api` are rejected at startup: use the top-level `state` section (`experimental.cache_file` in Legacy JSON) for persistence.
- If `ui` (`external_ui` in Legacy JSON) is set and the specified directory is empty, the engine downloads and extracts the ZIP archive from `ui_url` (`external_ui_download_url`, Yacd-meta by default) once at startup via `ui_via` (`external_ui_download_detour`, or directly).
- `cors_origins` and `cors_private` correspond to `access_control_allow_origin` and `access_control_allow_private_network` in Legacy JSON.

---

## Transport, Authentication, CORS, and Errors

### HTTP/1.1 Parameters and Limits

| Parameter | Value |
|---|---|
| Keep-Alive | Supported; idle timeout between requests: `60 s` |
| Header and body read timeout | `10 s` |
| Streaming response write timeout (WS / chunked) | `15 s` |
| Maximum concurrent API connections | `128` |
| Maximum request headers size | `16 KiB` |
| Maximum JSON request body size | `64 KiB` (`512 KiB` for `POST /tachyon/delay-batch`, `1 MiB` for `PUT /configs`) |
| Maximum config file size in `PUT /configs` (`path`) | `16 MiB` |
| Maximum `/ui/*` static asset size | `16 MiB` (`413 Payload Too Large` if exceeded) |

### Authentication

When a non-empty string is set in `api.secret` (`experimental.clash_api.secret` in Legacy JSON):
- Standard HTTP requests require the header:
  ```http
  Authorization: Bearer <secret>
  ```
- WebSocket connections (`Upgrade: websocket`) may additionally pass the secret in a query parameter:
  ```text
  ws://127.0.0.1:9090/traffic?token=<secret>
  ```
- Only the web UI routes `/ui`, `/ui/*`, and browser `GET /` (without `Content-Type: application/json`) remain accessible without authentication when `api.ui` (`external_ui`) is configured.
- Missing or mismatched tokens return `401 Unauthorized` with body `{"message":"Unauthorized"}`.

### CORS and Preflight

- Every response includes `Vary: Origin`, and when the `Origin` header matches `api.cors_origins` (`access_control_allow_origin`, default `["*"]`), `Access-Control-Allow-Origin` is added.
- `OPTIONS` requests carrying `Access-Control-Request-Method` are handled before authentication checks. Allowed methods: `GET, POST, PUT, PATCH, DELETE`; allowed headers: `Content-Type`, `Authorization`; `Access-Control-Max-Age: 300`.
- When `api.cors_private: true` (`access_control_allow_private_network: true`) is enabled and the client sends `Access-Control-Request-Private-Network: true`, `Access-Control-Allow-Private-Network: true` is returned.

### Error Format

| HTTP Status | Response Body | When Returned |
|---|---|---|
| `400 Bad Request` | `{"message":"Body invalid"}` or detailed description | Malformed JSON, missing required parameter, invalid mode/log level, or config rejection in `PUT /configs`. |
| `401 Unauthorized` | `{"message":"Unauthorized"}` | Invalid or missing authentication token. |
| `404 Not Found` | `{"message":"Resource not found"}` (for entities) or `404 page not found\n` (`text/plain`, for unknown paths) | Unknown route, proxy, connection, provider, or static asset. |
| `405 Method Not Allowed` | Empty body + `Allow` headers | Unsupported HTTP method for an existing route. |
| `413 Payload Too Large` | `asset too large\n` (`text/plain`) | Asset size under `/ui/*` exceeds `16 MiB`. |
| `502 Bad Gateway` | `{"message":"..."}` | External API call failure (e.g., `/tachyon/warp/register`). |
| `503 Service Unavailable` | `{"message":"...","reason":"..."}` | Failed latency/reachability probe or rule-set provider update failure. |
| `504 Gateway Timeout` | `{"message":"Timeout"}` | Timeout exceeded during latency test, exit-IP check, or Tailscale ping. |

---

## Clash-Compatible Endpoints Summary

| Method | Path | Protocol | Purpose |
|---|---|---|---|
| `GET` | `/` | HTTP | Greeting `{"hello":"clash"}` or redirect `307 -> /ui/` |
| `GET` | `/ui`, `/ui/*` | HTTP | Static web UI files (`api.ui` / `external_ui`) |
| `GET` | `/version` | HTTP | Engine version and compatibility flags |
| `GET` | `/configs` | HTTP | Current controller, mode, and log level settings |
| `PATCH` | `/configs` | HTTP | Switch `mode` and/or `log-level` (with optional `ttl_sec`) |
| `PUT` | `/configs` (alias `/tachyon/v1/config`) | HTTP | Hot in-place configuration reload (`path` or `payload`) |
| `GET` | `/proxies` | HTTP | List all outbounds and groups (including synthetic `GLOBAL`) |
| `GET` | `/proxies/{name}` | HTTP | Status of a single outbound or group |
| `PUT` | `/proxies/{name}` | HTTP | Switch the active node in a `Selector` group |
| `GET` | `/proxies/{name}/delay` | HTTP | Measure delay of a node or all members of a group |
| `GET` | `/group/{name}/delay` | HTTP | Alias for `/proxies/{name}/delay` for groups |
| `GET` | `/proxies/{name}/exit` | HTTP | Detect external IPv4/IPv6 address and country of a node |
| `GET` | `/proxies/{name}/link` | HTTP | Export share-link URI for an outbound |
| `GET` | `/providers/proxies` | HTTP | List subscription providers |
| `GET` | `/providers/proxies/{name}` | HTTP | Information on a single subscription provider |
| `PUT` | `/providers/proxies/{name}` | HTTP | Force update of a subscription provider |
| `GET` | `/providers/proxies/{name}/links` | HTTP | Export all provider node URIs (alias `/link`) |
| `GET` | `/providers/rules` | HTTP | List all rule-sets (`rule_set`) and global revision |
| `PUT` | `/providers/rules` | HTTP | Force update of all remote rule-sets |
| `GET` | `/providers/rules/events` | HTTP | Long-poll notifications for rule-set updates |
| `GET` | `/providers/rules/{name}` | HTTP | Information on a single rule-set |
| `PUT` | `/providers/rules/{name}` | HTTP | Force update of a single rule-set |
| `GET` | `/rules` | HTTP | List active routing rules |
| `GET` | `/connections` | HTTP / WS | Snapshot or stream of active connections, traffic, and RSS |
| `DELETE` | `/connections` | HTTP | Close all active connections |
| `GET` | `/connections/{id}` | HTTP | Details of a single active connection |
| `DELETE` | `/connections/{id}` | HTTP | Close a single active connection |
| `GET` | `/traffic` | HTTP chunked / WS | Stream of `up`/`down` rates (bytes/s) once per second |
| `GET` | `/logs` | HTTP chunked / WS | Buffer of recent logs and stream of new events |
| `GET` | `/tailscale` | HTTP | Status of all Tailscale endpoints |
| `GET` | `/tailscale/{tag}/ping` | HTTP | Measure latency to a node in a Tailscale network |
| `GET` | `/metrics` | HTTP | Metrics in Prometheus format |

> **Compatibility note regarding other Clash API implementations:** routes `/memory`, `/dns/query`, and `/cache/fakeip/flush` are not used in `tachyon-core`; instead, extended native routes `GET /tachyon/memory`, `POST /tachyon/dns-check`, and `POST /tachyon/dns/flush` are provided. Hot configuration reload is performed via `PUT /configs`.

---

## Detailed Clash Endpoint Reference

### `GET /` and `/ui/*`

- If `api.ui` (`external_ui`) is unset or the client sent `Content-Type: application/json`, `GET /` returns `200 OK`:
  ```json
  {"hello": "clash"}
  ```
- If `api.ui` is set and `Content-Type` is not `application/json`, `GET /` returns `307 Temporary Redirect` to `/ui/`.
- `GET /ui` returns `301 Moved Permanently` to `/ui/`.
- `GET /ui/<asset>` serves a static file from `api.ui` (`index.html` for directories). `..` path traversals are rejected with `404`.

### `GET /version`

```bash
curl -H "Authorization: Bearer mysecret" http://127.0.0.1:9090/version
```

```json
{
  "version": "tachyon-core 0.7.7",
  "premium": true,
  "meta": true
}
```

### `GET /configs`, `PATCH /configs`, `PUT /configs`

#### `GET /configs`

Returns the current routing mode, log level, IPv6 enabled flag, and controller settings:

```json
{
  "port": 0,
  "socks-port": 0,
  "redir-port": 0,
  "tproxy-port": 0,
  "mixed-port": 0,
  "mode": "rule",
  "log-level": "info",
  "ipv6": true,
  "allow-lan": false,
  "external-controller": "127.0.0.1:9090",
  "external-ui": "/usr/share/tachyon-core/ui",
  "external-ui-download-url": null
}
```

#### `PATCH /configs`

Accepts JSON with `mode` and/or `log-level` fields (at least one field is required). Returns `204 No Content`.

| Field | Allowed Values | Description |
|---|---|---|
| `mode` | `rule`, `global`, `direct` (empty string resets to `rule`) | Switches Clash mode (persisted to `cache.db` if enabled). |
| `log-level` | `trace`, `debug`, `info`, `warn`, `warning`, `error`, `fatal` | Changes the log level on the fly and re-enables a disabled logger. |
| `ttl_sec` | Integer (clamped to `5..=300`) | Optional lifetime in seconds for the new `log-level`, after which the previous level is restored. |

```bash
curl -X PATCH http://127.0.0.1:9090/configs \
  -H "Authorization: Bearer mysecret" \
  -H "Content-Type: application/json" \
  -d '{"mode":"rule","log-level":"debug","ttl_sec":60}'
```

#### `PUT /configs` (alias `PUT /tachyon/v1/config`)

Performs a hot in-place configuration reload (`reload_in_place`) without stopping inbound listeners or dropping active connections.

| Body Field | Description |
|---|---|
| `path` | Path to a configuration file (`tachyon/v1` YAML, Clash YAML, or Legacy JSON) on disk (up to `16 MiB`). |
| `payload` | Configuration text (YAML or JSON) as a string (takes priority over `path`; request body up to `1 MiB`). |

Full configuration validation runs before applying. Returns `204 No Content` on success (passing `?ack=1` returns `200 OK` with `{"applied": true, "config_state": ...}`). If the configuration is invalid or affects sections requiring listener restart (`listeners`/`inbounds`, `api`/`clash_api`, `state`/`cache_file`, `system.ntp`/`ntp`), returns `400 Bad Request` with the reason in `{"message": "..."}`.

```bash
curl -X PUT http://127.0.0.1:9090/configs \
  -H "Authorization: Bearer mysecret" \
  -H "Content-Type: application/json" \
  -d '{"path":"/etc/tachyon-core/config.yaml"}'
```

### `GET /proxies`, `GET /proxies/{name}`, `PUT /proxies/{name}`

- `GET /proxies` returns a JSON object `{"proxies": {...}}` (`Content-Type: text/plain; charset=utf-8` for Clash client compatibility). Includes the synthetic `GLOBAL` entry (type `Fallback`, containing all non-direct and non-block outbounds) and an entry for every outbound.
- `GET /proxies/{name}` returns the card for a single outbound (`404` if the tag is not found). For `Selector` and `URLTest` groups, `now` and `all` fields are included; for `URLTest`, `mode` and `telemetry` are also emitted.

```json
{
  "type": "URLTest",
  "name": "auto",
  "udp": true,
  "history": [
    {
      "time": "2026-11-21T15:30:01.123456Z",
      "delay": 42
    }
  ],
  "now": "de-vless",
  "all": ["de-vless", "nl-hy2"],
  "mode": "urltest",
  "telemetry": {}
}
```

- `PUT /proxies/{name}` switches the active member of a `Selector` group:

```bash
curl -X PUT http://127.0.0.1:9090/proxies/proxy \
  -H "Authorization: Bearer mysecret" \
  -H "Content-Type: application/json" \
  -d '{"name":"de-vless"}'
```

Returns `204 No Content`, or `400 Bad Request` (`"Must be a Selector"` / `"Selector update error: not found"`).

### `GET /proxies/{name}/delay` and `GET /group/{name}/delay`

Measures latency via an HTTP `HEAD` request (for `FPTN`, the protocol's built-in probe is used).

| Query Parameter | Required | Default | Description |
|---|---|---|---|
| `timeout` | Yes | - | Probe timeout in milliseconds (`i16` integer; values `<= 0` return `504`). |
| `url` | No | `https://www.gstatic.com/generate_204` | Target HTTP/HTTPS URL for probing. |

Behavior:
- For a single outbound, returns `{"delay": 45}`.
- For a `Selector` or `URLTest` group, probes all leaf nodes of the group in parallel (up to `32` concurrent probes), updates delay history and `URLTest` selection, and returns a map of delays by tag plus a summary `"delay"` field.
- On timeout: `504 Gateway Timeout`; on connection/TLS error: `503 Service Unavailable` with `message` and `reason` fields.

```bash
curl -H "Authorization: Bearer mysecret" \
  "http://127.0.0.1:9090/proxies/de-vless/delay?timeout=5000&url=https://www.gstatic.com/generate_204"
```

### `GET /proxies/{name}/exit`

Detects the external IPv4/IPv6 address and two-letter country code (`loc`) when exiting via the specified outbound (`Selector`/`URLTest` groups are recursively resolved to the active leaf node). Always sets `Cache-Control: no-store`.

| Query Parameter | Required | Description |
|---|---|---|
| `timeout` | Yes | Timeout in milliseconds (`> 0`). |

```bash
curl -H "Authorization: Bearer mysecret" \
  "http://127.0.0.1:9090/proxies/proxy/exit?timeout=5000"
```

```json
{
  "outbound": "de-vless",
  "ipv4": {
    "address": "203.0.113.10",
    "country": "DE"
  },
  "ipv6": {
    "error": "Timeout"
  }
}
```

If both address families fail, returns `504` (when IPv4 timed out) or `503` (with the error message).

### `GET /proxies/{name}/link`

Exports a share-link URI for the specified outbound.

| Query Parameter / Header | Default | Description |
|---|---|---|
| `resolve` | `true` | Resolve `Selector`/`URLTest` groups to the active node (`resolve=false` / `0` / `no` disables). |
| `format=raw` / `raw=1` / `Accept: text/plain` | JSON | Return the plain URI string with `Content-Type: text/plain; charset=utf-8`. |

JSON response:

```json
{
  "name": "de-vless",
  "type": "vless",
  "link": "vless://..."
}
```

### Subscription Providers (`/providers/proxies*`)

- `GET /providers/proxies`: returns `{"providers": {"<tag>": {...}}}`. Each provider includes `name`, `type: "Proxy"`, `vehicleType`, `proxies` (array of objects in `/proxies/{name}` format), `updatedAt`, and optional `subscriptionInfo` (`upload`, `download`, `total`, `expire`).
- `GET /providers/proxies/{name}`: returns the card for a single provider (`404` if not found).
- `PUT /providers/proxies/{name}`: forces fetching the remote subscription and applies the update on the fly (`204 No Content` on success, `404` if provider is missing or fetch fails).
- `GET /providers/proxies/{name}/links` (alias `/providers/proxies/{name}/link`): exports all provider node URIs. Supports `?format=raw` / `?raw=1` / `Accept: text/plain`, otherwise returns JSON:
  ```json
  {
    "name": "my-sub",
    "count": 3,
    "links": ["vless://...", "hy2://..."],
    "base64": "dmxlc3M6Ly8uLi4="
  }
  ```

### Rule-Set Providers (`/providers/rules*`)

- `GET /providers/rules`: returns a map of all configured `rule_set` items and the global monotonically increasing revision:
  ```json
  {
    "providers": {
      "geo-domains": {
        "type": "Rule",
        "vehicleType": "HTTP",
        "name": "geo-domains",
        "format": "binary",
        "updatedAt": "2026-11-21T15:00:00Z",
        "revision": 2,
        "ip_cidr": []
      }
    },
    "revision": 2
  }
  ```
- `PUT /providers/rules`: updates all remote rule-sets (`204 No Content` or `503 Service Unavailable`).
- `GET /providers/rules/{name}`: information on a single rule-set (`404` if not found).
- `PUT /providers/rules/{name}`: forces update of a single rule-set (`204`, `404`, or `503`).
- `GET /providers/rules/events?since=<revision>`: long-poll wait for rule-set updates. If the current revision already differs from `since`, responds immediately with `{"revision": N}`; otherwise holds the request until the next update and returns `{"name": "<tag>", "revision": N}`.

### `GET /rules`

Returns the list of active routing rules:

```json
{
  "rules": [
    {
      "type": "RuleSet",
      "payload": "rule_set=geo-direct",
      "proxy": "direct"
    }
  ]
}
```

### Streaming Endpoints: `/connections`, `/traffic`, `/logs`

All three routes support standard WebSocket upgrade (`Upgrade: websocket`, RFC 6455). Without an `Upgrade` header:
- `GET /connections` returns a one-shot JSON snapshot;
- `GET /traffic` and `GET /logs` return a streaming HTTP response (`Transfer-Encoding: chunked`, one JSON object per line).

#### `GET|DELETE /connections` and `GET|DELETE /connections/{id}`

- `GET /connections` (for WebSocket, `?interval=<ms>` is supported, default `1000`, minimum `1`):
  ```json
  {
    "downloadTotal": 104857600,
    "uploadTotal": 12582912,
    "connections": [
      {
        "id": "42",
        "metadata": {
          "network": "tcp",
          "type": "tproxy/tproxy-in",
          "sourceIP": "192.168.1.50",
          "sourcePort": "54321",
          "destinationIP": "93.184.216.34",
          "destinationPort": "443",
          "host": "example.com",
          "dnsMode": "normal",
          "processPath": ""
        },
        "upload": 4096,
        "download": 65536,
        "start": "2026-11-21T15:25:10Z",
        "chains": ["proxy", "de-vless"],
        "rule": "domain_suffix=example.com => proxy",
        "rulePayload": "example.com"
      }
    ],
    "memory": 18874368,
    "reverseDns": {}
  }
  ```
- `DELETE /connections`: closes all active connections (`204 No Content`).
- `GET /connections/{id}`: details of a single connection by numeric `id` (`200` or `404`).
- `DELETE /connections/{id}`: terminates the specified connection (`204` or `404`).

#### `GET /traffic`

Sends traffic delta in bytes for the last second, once per second:

```json
{"up": 14336, "down": 1048576}
```

#### `GET /logs`

Query parameter `?level=` accepts `trace`, `debug`, `info`, `warn`/`warning`, `error`/`fatal` (default `trace`; invalid values return `400 Bad Request` before completing the WebSocket handshake). Buffered entries from the ring buffer are sent first, followed by live messages in real time:

```json
{"type": "info", "payload": "clash-api: restful api listening at 127.0.0.1:9090"}
```

### Tailscale (`/tailscale*`)

- `GET /tailscale`: returns `{"endpoints": [...]}` with the status of each configured Tailscale endpoint.
- `GET /tailscale/{tag}/ping?address=<ip>&timeout=<ms>`: pings a Tailscale node (`200 {"latency": ...}`, `400`, `404`, `503`, `504`; `Cache-Control: no-store`).

### `GET /metrics` (Prometheus)

Returns metrics in `text/plain; version=0.0.4; charset=utf-8` format:

| Metric | Type | Description |
|---|---|---|
| `tachyon_connections_active` | gauge | Current number of active connections |
| `tachyon_traffic_upload_bytes_total` | counter | Total outbound traffic (bytes) |
| `tachyon_traffic_download_bytes_total` | counter | Total inbound traffic (bytes) |
| `tachyon_memory_rss_bytes` | gauge | Process resident set size (RSS, bytes) |
| `tachyon_outbound_connections_active{outbound}` | gauge | Active connections per outbound tag |
| `tachyon_outbound_traffic_upload_bytes{outbound}` | gauge | Outbound bytes of active connections per outbound |
| `tachyon_outbound_traffic_download_bytes{outbound}` | gauge | Inbound bytes of active connections per outbound |
| `tachyon_process_open_fds` / `tachyon_process_max_fds` | gauge | Open file descriptors and soft limit |
| `tachyon_udp_nat_active` / `tachyon_udp_nat_evictions_total` | gauge / counter | Active UDP NAT sessions and capacity evictions |
| `tachyon_fakeip_v4_used` / `tachyon_fakeip_v4_capacity` / `tachyon_fakeip_evictions_total` | gauge / counter | FakeIP IPv4 pool state |
| `tachyon_dns_cache_hits_total` / `tachyon_dns_cache_misses_total` | counter | DNS cache hits and misses |
| `tachyon_inbound_cap_drops_total` | counter | Connections rejected upon reaching inbound cap |
| `tachyon_reloads_total` | counter | Total configuration loads/reloads |
| `tachyon_pool_purges_total` | counter | Buffer pool purges under memory pressure |
| `tachyon_outbound_dial_errors_total{outbound,class}` | counter | Connection dial errors by tag and error class |
| `tachyon_dns_upstream_errors_total{server}` | counter | Errors and `SERVFAIL` counts by upstream DNS server |

---

## Native `/tachyon/*` Endpoints

All native routes accept an optional trailing `/` (for example, `/tachyon/health` and `/tachyon/health/` are equivalent) and are protected by the shared Bearer authentication.

### `/tachyon/*` Summary Table

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/tachyon/config-state` | PID, revision, and SHA-256 of the applied configuration |
| `POST` | `/tachyon/reload-plan` (alias `/tachyon/v1/reload-plan`) | Check eligibility for reload without dropping connections (`in_place`) for a given config |
| `POST` | `/tachyon/route-recheck` | Re-evaluate routes of all active connections |
| `POST` | `/tachyon/delay-batch` | Batch latency measurement of up to 64 nodes concurrently |
| `GET`, `POST` | `/tachyon/stats` | Traffic counters by inbound, user, and IP (with `?reset=1` option) |
| `POST` | `/tachyon/kick` | Force-close connections matching a filter |
| `GET` | `/tachyon/neighbors` | Discovered LAN devices (ARP/NDP + DHCP leases) |
| `GET` | `/tachyon/devices` | Per-LAN-device traffic accounting, rates, and 60-second history |
| `POST` | `/tachyon/devices/limit` | Upload/download rate limit for a specific LAN IP |
| `POST` | `/tachyon/wol` | Send a Wake-on-LAN Magic Packet onto the local network |
| `POST` | `/tachyon/route-check` | Trace routing rule + dual reachability probe |
| `POST` | `/tachyon/connection-test` | 8-stage connection diagnostics (alias `POST /connections/test`) |
| `POST` | `/tachyon/warp/register` | Auto-register Cloudflare WARP / MASQUE credentials |
| `POST` | `/tachyon/dns-check` | Compare engine DNS against direct UDP/53 and detect interception |
| `GET`, `POST` | `/tachyon/failover` | Status and restore of primary/backup groups (`POST /tachyon/failover/restore`), including `last_switch` for `priority` |
| `GET` | `/tachyon/memory` | RSS, VM, available system RAM, memory pressure level, and cache sizes |
| `POST` | `/tachyon/memory/trim` | Force-purge caches and buffer pools |
| `GET`, `DELETE` | `/tachyon/flight` | Ring log of the last 256 completed/failed connections (+ separate 128-entry ring for `block`/`reject`) |
| `GET`, `POST` | `/tachyon/leak` | Audit IPv4, IPv6, WebRTC STUN, and DNS routes for `direct` leaks |
| `GET` | `/tachyon/health` | Consolidated core health and telemetry snapshot |
| `GET` | `/tachyon/anomalies` | Hosts with anomalously high error rates over the last 5 minutes |
| `POST` | `/tachyon/dns/flush` | Flush DNS cache and/or upstream server address cache |
| `POST` | `/tachyon/outbound/reset` | Reset outbound sockets/sessions (WireGuard rebind, URLTest re-probe) |
| `GET` | `/tachyon/logs/recent` | Recent structured log entries without opening a stream |
| `GET`, `DELETE` | `/tachyon/addresses` | Destination IP health state (`address_health`) and quarantine reset |
| `POST` | `/tachyon/address-check` | Active probing and attribution of destination IPs (honoring `routing_mark`/`bind_interface`) |
| `GET`, `POST`, `DELETE` | `/tachyon/desync/domains` | View learned strategies/path profiling results, pin, or clear for a domain/entire cache |
| `POST` | `/tachyon/desync/probe` | Active probing and verification of packet desynchronization strategies for a target host |
| `POST` | `/tachyon/desync/calibrate-ttl` | Calibrate minimum safe `fake_ttl` to a target node |
| `POST` | `/tachyon/desync/diagnose` | Preliminary diagnosis of path network constraints (IP filtering, DNS spoofing, TLS reset, 16 KiB threshold) |

---

### `GET /tachyon/config-state`

Allows an external controller to verify whether a configuration has been applied after `SIGHUP` or `PUT /configs`.

```bash
curl -H "Authorization: Bearer mysecret" http://127.0.0.1:9090/tachyon/config-state
```

```json
{
  "pid": 1482,
  "revision": 3,
  "digest": "8f434346648f6b96df89dda901c5176b10a6d83961dd3c1ac88b59b2dc327aa4",
  "ready": true
}
```

### `POST /tachyon/route-recheck`

Re-evaluates all active routed connections against the current rule table (in batches of 16 tasks) and closes connections whose target outbound changed, whose rule became blocking, or that degraded to `final`. If another configuration reload occurs during the sweep, results are discarded (`"stale": true`) and connections are not closed.

```bash
curl -X POST -H "Authorization: Bearer mysecret" http://127.0.0.1:9090/tachyon/route-recheck
```

```json
{
  "checked": 124,
  "closed": 5,
  "failed": 0,
  "stale": false
}
```

### `POST /tachyon/delay-batch`

Measures latency for a list of outbounds in parallel (up to `64` concurrent probes). Request body limit is `512 KiB`.

| Body Field | Required | Default | Description |
|---|---|---|---|
| `names` | Yes | - | Array of outbound or group tags. |
| `url` | No | `https://www.gstatic.com/generate_204` | Target HTTP/HTTPS URL. |
| `timeout` | No | `5000` | Timeout in ms (clamped to `100..=30000`). |
| `record_health` | No | `true` (or `!ephemeral`) | Whether to record the result in latency history and `urltest`. |
| `expected_status` | No | - | Expected HTTP status or ranges (number `200`, string `"200..399,204"`, or array). If another status is returned, reports an error (`reason: "unexpected http status <code>"`, `http_status: <code>`). |
| `min_body_bytes` | No | `0` | Minimum response body size in bytes (`0..=262144`). When `> 0`, performs a `GET` with `Accept-Encoding: identity` and verifies reading at least that many bytes. |

Each result entry returns `http_status` (when the server sent an HTTP status line) and `body_bytes` (when `min_body_bytes > 0` is set). For group tags (`Selector`/`URLTest`), if a cached latency is available, the group's last known value is returned; pass a leaf outbound tag to probe a specific node directly.

```bash
curl -X POST http://127.0.0.1:9090/tachyon/delay-batch \
  -H "Authorization: Bearer mysecret" \
  -H "Content-Type: application/json" \
  -d '{"names":["de-vless","nl-hy2","auto"],"timeout":4000,"expected_status":"200..399"}'
```

```json
{
  "results": {
    "de-vless": { "delay": 38, "http_status": 204 },
    "nl-hy2": { "message": "Timeout" },
    "auto": { "delay": 38 }
  }
}
```

### `GET|POST /tachyon/stats`

Returns traffic statistics broken down by inbound and authenticated user (useful for server accounting and panels). Query parameter `?reset=1` (or `true`/`yes`) atomically resets accumulated inbound and user counters, returning the delta since the previous reset.

```bash
curl -H "Authorization: Bearer mysecret" "http://127.0.0.1:9090/tachyon/stats?reset=1"
```

```json
{
  "total": { "up": 5242880, "down": 83886080, "active": 14 },
  "inbounds": {
    "vless-in": { "up": 5242880, "down": 83886080, "active": 14 }
  },
  "users": {
    "alice": { "up": 1048576, "down": 20971520, "active": 4, "ips": ["198.51.100.7"] }
  },
  "inbound_users": [
    {
      "inbound": "vless-in",
      "user": "alice",
      "up": 1048576,
      "down": 20971520,
      "active": 4,
      "ips": ["198.51.100.7"]
    }
  ]
}
```

### `POST /tachyon/kick`

Force-closes active connections matching the supplied filter (at least one field must be specified).

| Body Field | Type | Description |
|---|---|---|
| `user` | `string` | Authenticated username. |
| `inbound` | `string` | Inbound tag. |
| `outbound` | `string` | Outbound tag. |
| `only_stalled_ms` | `u64` | Close only connections idle longer than the specified milliseconds. |

```bash
curl -X POST http://127.0.0.1:9090/tachyon/kick \
  -H "Authorization: Bearer mysecret" \
  -H "Content-Type: application/json" \
  -d '{"user":"alice","inbound":"vless-in"}'
```

Response: `{"closed": 4}`.

### `GET /tachyon/neighbors`

Returns the list of LAN devices discovered from the kernel neighbor table (`/proc/net/arp` and RTNETLINK `RTM_GETNEIGH` / `RTM_NEWNEIGH` subscription) and DHCP lease files (`/tmp/dhcp.leases`, `/tmp/hosts/odhcpd`, ISC DHCP, Kea), merged with traffic counters.

```bash
curl -H "Authorization: Bearer mysecret" http://127.0.0.1:9090/tachyon/neighbors
```

```json
{
  "neighbors": [
    {
      "mac": "aa:bb:cc:11:22:33",
      "ips": ["192.168.1.50"],
      "hostname": "workstation",
      "active_connections": 6,
      "upload": 1048576,
      "download": 16777216,
      "proxied_upload": 524288,
      "proxied_download": 12582912,
      "direct_upload": 524288,
      "direct_download": 4194304,
      "upload_bps": 8192,
      "download_bps": 262144,
      "last_seen_ago_ms": 120
    }
  ]
}
```

### `GET /tachyon/devices` and `POST /tachyon/devices/limit`

#### `GET /tachyon/devices`

Merges the LAN neighbor table with all active and `cache.db`-persisted IP traffic buckets (up to `512` devices). Query parameter `?history=0` (or `false`/`no`) omits the 60-second `[upload_bytes, download_bytes]` array from the response.

```json
{
  "devices": [
    {
      "mac": "aa:bb:cc:11:22:33",
      "ips": ["192.168.1.50"],
      "hostname": "workstation",
      "active_connections": 6,
      "upload": 1048576,
      "download": 16777216,
      "proxied_upload": 524288,
      "proxied_download": 12582912,
      "direct_upload": 524288,
      "direct_download": 4194304,
      "upload_bps": 8192,
      "download_bps": 262144,
      "limit_up_bps": 0,
      "limit_down_bps": 2500000,
      "last_seen_ago_ms": 120,
      "history": [[0, 0], [8192, 262144]]
    }
  ],
  "summary": {
    "total_devices": 1,
    "active_connections": 6,
    "upload": 1048576,
    "download": 16777216,
    "proxied_upload": 524288,
    "proxied_download": 12582912,
    "direct_upload": 524288,
    "direct_download": 4194304,
    "upload_bps": 8192,
    "download_bps": 262144
  }
}
```

#### `POST /tachyon/devices/limit`

Sets a rate limit for a specific LAN IP address (`0` removes the limit). Limits are persisted in `cache.db` (if caching is enabled).

| Body Field | Description |
|---|---|
| `ip` | Required IPv4 or IPv6 device address. |
| `limit_up_bps` / `limit_down_bps` | Limit in bytes/s (`u64`). |
| `upload_mbps` / `download_mbps` | Alternative in Mbit/s (`f64`, converted as `mbps * 125_000` bytes/s when `*_bps` are not provided). |

```bash
curl -X POST http://127.0.0.1:9090/tachyon/devices/limit \
  -H "Authorization: Bearer mysecret" \
  -H "Content-Type: application/json" \
  -d '{"ip":"192.168.1.50","upload_mbps":10,"download_mbps":20}'
```

```json
{
  "ok": true,
  "ip": "192.168.1.50",
  "limit_up_bps": 1250000,
  "limit_down_bps": 2500000
}
```

### `POST /tachyon/wol`

Sends a Wake-on-LAN Magic Packet (`6 x 0xFF` + `16 x MAC` + optional SecureOn password, 3 UDP packets per target broadcast/port combination).

| Body Field | Required | Default | Description |
|---|---|---|---|
| `mac` | Yes | - | Device MAC address (`aa:bb:cc:dd:ee:ff` or `-`-separated). |
| `interface` | No | All non-loopback | Interface name (e.g., `br-lan`); on Linux binds socket via `SO_BINDTODEVICE`. |
| `address` (or `broadcast`) | No | Subnet broadcast addresses + `255.255.255.255` | Target IPv4 broadcast address. |
| `port` | No | Ports `9` and `7` | Target UDP port (`1..=65535`). |
| `password` | No | None | SecureOn password: 4 bytes (IPv4 or 8 hex chars) or 6 bytes (MAC or 12 hex chars). |

```bash
curl -X POST http://127.0.0.1:9090/tachyon/wol \
  -H "Authorization: Bearer mysecret" \
  -H "Content-Type: application/json" \
  -d '{"mac":"aa:bb:cc:11:22:33","interface":"br-lan","port":9}'
```

```json
{
  "ok": true,
  "mac": "aa:bb:cc:11:22:33",
  "sent_packets": 6,
  "targets": ["192.168.1.255:9", "255.255.255.255:9"]
}
```

### `POST /tachyon/route-check`

Traces a target through the routing table and (by default for TCP) probes reachability in parallel via the selected outbound and the alternative path (`direct` or `proxy`), producing a `probe.advice` recommendation.

| Body Field | Required | Default | Description |
|---|---|---|---|
| `target` / `url` / `domain` / `host` | Yes (any of the 4) | - | URL (`https://...`), `host:port`, domain, or IP. |
| `port` | No | From URL or `443` | Target port (`1..=65535`). |
| `network` | No | `tcp` | `tcp` or `udp`. |
| `source_ip`, `source_mac`, `source_hostname` | No | - | Simulated LAN client attributes for `source_*` rules. |
| `inbound`, `protocol` | No | - | Simulated inbound tag and sniffed protocol. |
| `probe` | No | `true` for TCP | Whether to run parallel HTTP probing. |
| `timeout` | No | `5000` | Probe timeout in ms (`200..=15000`). |

Possible `probe.advice` values: `ok`, `ok_also_direct`, `route_via_proxy`, `route_direct`, `target_unreachable`, `blocked_by_rule`.

```bash
curl -X POST http://127.0.0.1:9090/tachyon/route-check \
  -H "Authorization: Bearer mysecret" \
  -H "Content-Type: application/json" \
  -d '{"target":"https://example.com","source_ip":"192.168.1.50","probe":true}'
```

```json
{
  "target": "example.com:443",
  "host": "example.com",
  "port": 443,
  "network": "tcp",
  "source": { "ip": "192.168.1.50", "mac": null, "hostname": null },
  "action": "route",
  "matched_rule": "rule_set=proxy-list => proxy",
  "rule_evidence": "proxy-list",
  "outbound": "proxy",
  "effective_outbound": "de-vless",
  "outbound_type": "VLESS",
  "is_direct": false,
  "fakeip": false,
  "origin_destination": null,
  "fakeip_domain": null,
  "destination_addresses": ["93.184.216.34"],
  "probe": {
    "routed": { "outbound": "de-vless", "ok": true, "delay": 47 },
    "direct": { "outbound": "direct", "ok": true, "delay": 18 },
    "advice": "ok_also_direct"
  }
}
```

### `POST /tachyon/connection-test` (alias `POST /connections/test`)

Runs step-by-step connection diagnostics across 8 stages (`dns -> rule -> outbound -> detour -> resolve -> tcp -> tls -> http`), reporting exact failure code, duration, and details at each stage.

| Body Field | Required | Default | Description |
|---|---|---|---|
| `url` / `target` / `host` / `domain` | Yes (any of the 4) | - | Resource to test. |
| `port`, `tls`, `path` | No | From URL (`443`/`true`/`/` or `80`/`false`) | Explicit override of port, TLS, and path. |
| `method` | No | `HEAD` | HTTP method (ASCII letters only, up to 16 chars). |
| `skip_http` | No | `false` | Stop after TCP/TLS without an HTTP request. |
| `outbound` | No | From rules | Force testing a specific outbound, ignoring rules. |
| `inbound`, `protocol`, `source_ip`, `source_mac`, `source_hostname` | No | - | Context for the `rule` stage. |
| `timeout_ms` (or `timeout`) | No | `5000` | Total time budget in ms (`100..=30000`). |

```bash
curl -X POST http://127.0.0.1:9090/tachyon/connection-test \
  -H "Authorization: Bearer mysecret" \
  -H "Content-Type: application/json" \
  -d '{"url":"https://example.com","timeout_ms":6000}'
```

The response includes top-level fields `ok`, `target`, `host`, `port`, `scheme`, `network`, `failed_stage`, `code`, `summary`, `duration_ms`, `timeout_ms`, an object per stage by name (`dns`, `rule`, ..., `http`), and an ordered `stages` array (`{stage, status, ok, code, duration_ms, detail}`).

### `POST /tachyon/warp/register`

Generates fresh Curve25519 (WireGuard) and P-256 (MASQUE) keys, registers the device with the Cloudflare WARP API, and returns ready-to-use JSON outbound objects for `wireguard` (with `reserved`, `jc`/`jmin`/`jmax` options, and `server_ports` rotation) and `masque` (usable directly in Legacy JSON or placed under `upstreams:` in `tachyon/v1`).

| Body Field | Default | Description |
|---|---|---|
| `tag` | `warp-out` | Tag for WireGuard (MASQUE gets `<tag>-masque`). |
| `device_model` (or `model`) | `Pixel 9 Pro` | Device model for registration. |
| `locale` | `en_US` | Device locale. |
| `offline` | `false` | Do not contact the network; generate local keys and template. |
| `fallback_offline` | `false` | Return an offline template on network error instead of `502`. |
| `api_url` | `https://api.cloudflareclient.com/v0a5641/reg` | Custom registration URL. |

Response: `{"account": {...}, "wireguard_outbound": {...}, "masque_outbound": {...}}`.

### `POST /tachyon/dns-check`

Concurrently resolves a domain through the built-in DNS engine and a direct UDP query to port 53, detecting spoofing to private/bogon addresses or UDP/53 filtering.

| Body Field | Default | Description |
|---|---|---|
| `domain` (or `host`) | `example.com` | Domain to test. |
| `udp_server` (or `server`) | `1.1.1.1:53` | Direct UDP DNS server (port 53 appended by default). |
| `timeout` | `2500` | Timeout in ms (`200..=10000`). |

```bash
curl -X POST http://127.0.0.1:9090/tachyon/dns-check \
  -H "Authorization: Bearer mysecret" \
  -H "Content-Type: application/json" \
  -d '{"domain":"example.com","udp_server":"1.1.1.1:53"}'
```

Possible `(status, advice)` pairs:
- `("ok", "ok")`: both paths work properly;
- `("udp53_intercepted", "enable_encrypted_dns_and_hijack")`: direct UDP/53 returned a bogon/sinkhole address;
- `("udp53_blocked_engine_ok", "hijack_lan_udp53_to_engine")`: direct UDP/53 is unreachable, but the engine resolves the domain;
- `("engine_dns_failed", "check_upstream_dns_servers")`: configured DNS engine failed while UDP/53 works;
- `("dns_unreachable", "check_wan_and_dns_servers")`: both paths are unreachable.

### `GET|POST /tachyon/failover` and `POST /tachyon/failover/restore`

- `GET /tachyon/failover`: returns the status of all `URLTest` and `Selector` groups: `any_on_backup` and a `groups` array (`tag`, `type`, `mode`, `primary`, `current`, `on_backup`, `primary_healthy`, `members`). For `priority`-mode groups (as well as in `/proxies` and `/proxies/{name}`), `switch_generation`, `switch_sequence`, and the `last_switch` object (`from`, `to`, `reason`, `timestamp`, `trigger`) are also returned.
- `POST /tachyon/failover` (or `POST /tachyon/failover/restore`): restores the selected group (or all groups) back to the `primary` node. Optional body: `{"group": "auto", "probe": true}` (`tag` key also accepted). Returns `restored_groups`, `any_on_backup`, and the updated `groups` list.

### `GET /tachyon/memory` and `POST /tachyon/memory/trim`

- `GET /tachyon/memory`: current memory and cache snapshot:
  ```json
  {
    "rss_bytes": 16777216,
    "vm_bytes": 134217728,
    "system_available_bytes": 104857600,
    "total_ram_mb": 256,
    "pressure_level": "normal",
    "under_pressure": false,
    "connections": {
      "active_connections": 12,
      "device_buckets": 4,
      "inbound_buckets": 2,
      "user_buckets": 0
    },
    "dns": {
      "cache_entries": 180,
      "reverse_entries": 64,
      "fakeip_entries": 0
    }
  }
  ```
  `pressure_level` values: `normal`, `elevated`, `critical`.
- `POST /tachyon/memory/trim`: evicts inactive device buckets, trims DNS caches, and clears global buffer pools. Returns `{"trimmed": true, "evicted": {...}, "remaining": {...}, "rss_bytes": ..., "pressure_level": ..., "under_pressure": ...}`.

### `GET|DELETE /tachyon/flight`

Ring log of closed and failed connections (flight recorder): the main ring stores the last `256` entries, while `block` / `reject` entries are written to a separate `128`-entry ring so background telemetry and ad blocking do not evict real `direct` and proxy events.

- `GET /tachyon/flight` supports query parameters:
  - `only_failed=1|true|yes`: failed connections only;
  - `outbound=<tag>`: filter by outbound tag;
  - `exclude_outbound=<tag1,tag2>`: exclude specified tags (`outbound` or `leaf_outbound`);
  - `include_blocked=0|false|no`: exclude the separate `block`/`reject` ring (default `true`);
  - `inbound=<tag>`: filter by inbound tag;
  - `host=<substr>`: substring match in `host` or `destination`;
  - `auth_user=<user>`: filter by user;
  - `since_ms=<unix_ms>`: only entries at or after the specified timestamp;
  - `limit=<1..256>`: maximum entries returned (default `128`).
  Each entry contains `id`, `timestamp_ms`, `network`, `inbound`, `source`, `host`, `destination`, `outbound`, `leaf_outbound`, `rule`, `stage`, `auth_user`, `resolved_ips`, `dns_upstream`, `upload`, `download`, `duration_ms`, `status`, `error_kind`, `error_detail`, `dial_ms`, `ttfb_ms`, `desync_strategy`. The response also includes `total_in_ring`, `main_ring_total`, and `blocked_ring_total`.
  Possible `status` values: `completed`, `error`, `dial_failed`, `rejected`, `closed_by_api`, `zero_transfer`. A `zero_transfer` status with an empty `error_kind` means the TCP connection opened and closed with a clean FIN/EOF without data transfer in either direction (for example, a speculative client preconnect or a port check), and is not itself an RST reset or timeout.
- `DELETE /tachyon/flight`: clears both log rings and returns `{"cleared": N}`.

### `GET|POST /tachyon/leak`

Traces test destinations (`1.1.1.1:443/tcp`, `[2606:4700:4700::1111]:443/tcp`, `stun.l.google.com:19302/udp`) and checks whether the DNS engine is active. If IPv4 routes through a proxy while IPv6 or WebRTC STUN hits `direct`, sets `leak_risk: true`.

Possible `status` values: `ok`, `ipv6_direct_leak`, `webrtc_udp_direct_leak`, `dns_engine_disabled`.

### `GET /tachyon/health`

Unified state snapshot for monitoring systems and dashboards:
- `uptime_secs`, `last_reload_unix`, `last_reload_mode`, `reload_count`, `reload_in_place_total`, `reload_cold_total`;
- `config_state` (same as `/tachyon/config-state`);
- `memory` (`rss_bytes`, `vm_bytes`, `system_available_bytes`, `total_ram_mb`, `pressure_level`, `under_pressure`, `pool_purges_total`);
- `fds` (`open`, `soft_limit`, `usage_pct`);
- `connections` (`active`, `inbound_cap_drops`, `upload_total`, `download_total`);
- `udp_nat` (`active`, `evictions_total`);
- `dns` (`cache_entries`, `cache_hits`, `cache_stale_hits`, `cache_misses`, `reverse_entries`, `fakeip`, `servers`);
- `outbounds` (`dial_ok`, `dial_fail`, `ewma_handshake_ms`, `last_err_class`, `errors_by_class`; for WireGuard additionally `wg_up`, `wg_last_handshake_age_secs`, `wg_rx_bytes`, `wg_tx_bytes`; for `Selector`/`URLTest`: `selected`).

### `GET /tachyon/anomalies`

Returns up to 32 `(host, port, network)` endpoints with high connection failure rates over a sliding 5-minute window (`window_secs`). Different ports and protocols of the same host (for example, `f-droid.org:81/tcp` and `f-droid.org:443/tcp`) are tracked separately.

| Query Parameter | Default | Description |
|---|---|---|
| `min_failures` | `3` (minimum `1`) | Minimum number of failures for an endpoint. |
| `min_rate_pct` | `50` (`1..=100`) | Minimum failure percentage out of total attempts. |
| `port`, `ports` | - | Filter by one or more comma-separated ports (for example, `ports=80,443`). |
| `network` | - | Filter by transport protocol (`tcp` or `udp`). |

```json
{
  "window_secs": 300,
  "count": 1,
  "hosts": [
    {
      "host": "unreachable.example",
      "port": 443,
      "network": "tcp",
      "ok_count": 0,
      "fail_count": 5,
      "fail_rate_pct": 100,
      "last_outbound": "de-vless",
      "last_err_class": "timeout",
      "last_seen_unix": 1795275000
    }
  ]
}
```

### `POST /tachyon/dns/flush`

Flushes caches of the DNS subsystem.

| Body Field | Values | Default | Description |
|---|---|---|---|
| `scope` | `cache`, `upstream`, `all` | `all` | `cache`: response and reverse DNS cache; `upstream`: resolved upstream server address cache; `all`: both caches. |

```bash
curl -X POST http://127.0.0.1:9090/tachyon/dns/flush \
  -H "Authorization: Bearer mysecret" \
  -H "Content-Type: application/json" \
  -d '{"scope":"all"}'
```

### `POST /tachyon/outbound/reset`

Resets the state of the specified outbound without reloading the configuration: rebinds the WireGuard UDP socket (`rebound: true`), triggers an immediate `URLTest` probe (`probed: true`), and optionally closes active sessions on that tag.

| Body Field | Required | Default | Description |
|---|---|---|---|
| `tag` | Yes | - | Tag of the outbound to reset (`404` if not found). |
| `close_sessions` | No | `true` | Whether to close active connections using this tag. |
| `stalled_only_ms` | No | `null` | If set, closes only sessions idle longer than the threshold. |

```bash
curl -X POST http://127.0.0.1:9090/tachyon/outbound/reset \
  -H "Authorization: Bearer mysecret" \
  -H "Content-Type: application/json" \
  -d '{"tag":"wg-main","close_sessions":true}'
```

```json
{
  "ok": true,
  "tag": "wg-main",
  "rebound": true,
  "probed": false,
  "closed_sessions": 3
}
```

### `GET /tachyon/logs/recent`

Returns a slice of recent entries from the log ring buffer in a single JSON response (convenient for periodic polling from UI or CLI scripts).

| Query Parameter | Default | Description |
|---|---|---|
| `level` | `warn` | Minimum level (`trace`, `debug`, `info`, `warn`/`warning`, `error`/`fatal`). |
| `limit` | `50` (`1..=256`) | Maximum number of lines returned (newest last). |

```bash
curl -H "Authorization: Bearer mysecret" \
  "http://127.0.0.1:9090/tachyon/logs/recent?level=warn&limit=20"
```

```json
{
  "level": "warning",
  "current_level": "info",
  "count": 1,
  "entries": [
    {
      "level": "WARN",
      "message": "inbound tun[tun-in]: IPv6 requires MTU >= 1280 (RFC 8200), clamping 1200 -> 1280"
    }
  ]
}
```

### `POST /tachyon/reload-plan` (alias `/tachyon/v1/reload-plan`)

Accepts a candidate configuration and evaluates whether it can be applied without dropping active connections (`in_place: true/false`), comparing the normalized Data Plane digest against the current state.

### `GET|DELETE /tachyon/addresses` and `POST /tachyon/address-check`

- `GET /tachyon/addresses`: outputs the destination IP health state table (`address_health`) and list of quarantined addresses; `DELETE` clears the address health cache.
- `POST /tachyon/address-check`: checks reachability of specified `ips` or `host` (`port`, `timeout_ms`, `outbound`, `routing_mark`, `bind_interface`) directly over WAN without looping through TUN/TProxy.

### `GET|POST|DELETE /tachyon/desync/domains`, `POST /tachyon/desync/probe`, `POST /tachyon/desync/calibrate-ttl`, `POST /tachyon/desync/diagnose`

- `GET /tachyon/desync/domains`: returns the table of learned `desync` strategies and per-domain path profiling results; `POST` pins or resets a strategy for `host`; `DELETE ?host=<name>` (or without parameters) removes a domain entry or resets the adaptive cache.
- `POST /tachyon/desync/probe`: tests packet desynchronization strategies against the specified `host` (`port`, `ip`, `timeout_ms`).
- `POST /tachyon/desync/calibrate-ttl`: determines the minimum safe `fake_ttl` value to the target node.
- `POST /tachyon/desync/diagnose`: performs preliminary diagnosis of path network constraints for `host` (`port`, `ip`, `timeout_ms`) and returns a structured `report` (`{"ok": true, "report": ...}`).
