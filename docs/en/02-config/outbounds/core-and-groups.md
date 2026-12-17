# Core Outbounds and Balancing Groups

> **Language:** [Русский](../../../02-config/outbounds/core-and-groups.md) · **English**

This section describes the core system upstreams (`direct`, `block`, `dns`), classic proxy clients (`socks`, `http`), selection and balancing groups (`select` / `selector`, `auto` / `urltest`, `priority`, `fallback`, `balance`), multi-hop chains (`chain`), and the bridge upstream (`bridge`) for `tachyon-core` (`v0.7.7`) in native `tachyon/v1` YAML (`upstreams:`).

Common connection parameters (`dial` / `dialer`), `tls`, and `udp_over_tcp` are described in [Common Configuration Objects](../common-objects.md).

---

## `direct`

Sends TCP connections and UDP datagrams directly to the target host without an intermediate proxy.

### Supported Fields

| Field | Type | Default | Description |
|---|---|---|---|
| `type` | `string` | - | Required: `direct`. |
| `id` (`tag` in Legacy JSON) | `string` | `""` | Unique upstream identifier. |
| `override_address` | `string` | `""` | **Deprecated and removed.** Any non-empty value is rejected by the validator; use `route-options` in routing rules. |
| `override_port` | `integer` | `0` | **Deprecated and removed.** Any non-zero value is rejected by the validator; use `route-options`. |
| `proxy_protocol` | `integer` | `0` | **Deprecated and removed.** Any non-zero value is rejected by the validator. |
| *`dial` / `dialer` fields* | - | - | All dialer fields from [Common Objects](../common-objects.md), **except `via` (`detour`)**. |

### Limitations and Specifics

- Using `via` (`detour`) in `direct` is prohibited and rejected during configuration validation.
- Supports TCP and UDP, as well as system domain resolution via `domain_resolver` / `domain_strategy`.

### Example

```yaml
upstreams:
  - id: direct
    type: direct
    routing_mark: 255
    connect_timeout: 5s
```

---

## `block`

Immediately rejects all TCP and UDP connections routed to it (`ConnectionRefused` error).

### Supported Fields

| Field | Type | Default | Description |
|---|---|---|---|
| `type` | `string` | - | Required: `block`. |
| `id` (`tag`) | `string` | `""` | Unique upstream identifier. |

Additional fields (including `dialer` fields) are not permitted.

### Example

```yaml
upstreams:
  - id: block
    type: block
```

---

## `dns`

**Deprecated and removed in `tachyon-core`.**

Presence of an entry with `type: dns` in `upstreams` (`outbounds`) causes a configuration validation error. To intercept DNS requests, use the `hijack-dns` routing action in `routing.rules` (for example, `"protocol:dns -> hijack-dns"`, see [Routing and Rule Sets](../route-and-rulesets.md)).

---

## `socks`

Client for the SOCKS4, SOCKS4a, and SOCKS5 protocols. Supports TCP connections, UDP relay via `UDP ASSOCIATE` (SOCKS5 only), and UDP-over-TCP encapsulation (`udp_over_tcp`).

### Supported Fields

| Field | Type | Default | Description |
|---|---|---|---|
| `type` | `string` | - | Required: `socks`. |
| `id` (`tag`) | `string` | `""` | Unique upstream identifier. |
| `server` | `string` | - | Required: SOCKS server address (in `tachyon/v1`, `host:port` shorthand is supported). |
| `server_port` (`port`) | `integer` | - | Required (unless specified in `server: host:port`): server port (`1..=65535`). |
| `version` | `string` | `"5"` | Protocol version: `"4"`, `"4a"`, or `"5"`. At runtime, `"4"` automatically falls back to the 4a extension if local IPv4 domain resolution is unavailable. |
| `username` | `string` | `""` | Authentication username (for SOCKS5 `0x02`, used together with `password`). |
| `password` | `string` | `""` | Authentication password (maximum 255 bytes per field). |
| `network` | `string` \| `string[]` | `["tcp", "udp"]` | Transport protocol restriction: `"tcp"`, `"udp"`, or both. |
| `udp_over_tcp` | `boolean` \| `object` | `false` | Enables UDP over TCP transmission (UoT v1/v2). See [Common Objects](../common-objects.md) for details. |
| *`dial` / `dialer` fields* | - | - | Standard dialer fields. |

### Behavior Specifics

- In SOCKS4/4a mode, only TCP is supported; attempting a UDP connection returns an error unless `udp_over_tcp` is enabled.
- For SOCKS5 UDP ASSOCIATE, IPv4, IPv6, and domain name addresses (RFC 1928) are supported; the control TCP connection is kept open for the lifetime of the UDP session.
- The `tls` object is not supported for `socks`.

### Example

```yaml
upstreams:
  - id: socks-out
    type: socks
    server: 127.0.0.1:1080
    version: "5"
    username: user
    password: secret
    udp_over_tcp:
      enabled: true
      version: 2
```

---

## `http`

HTTP/1.1 `CONNECT` proxy client. Supports TCP only; optionally secured with an outer TLS layer (HTTPS proxy).

### Supported Fields

| Field | Type | Default | Description |
|---|---|---|---|
| `type` | `string` | - | Required: `http`. |
| `id` (`tag`) | `string` | `""` | Unique upstream identifier. |
| `server` | `string` | - | Required: proxy server address (in `tachyon/v1`, `host:port` shorthand is supported). |
| `server_port` (`port`) | `integer` | - | Required (unless specified in `server: host:port`): proxy server port (`1..=65535`). |
| `username` | `string` | `""` | Username for the `Proxy-Authorization: Basic` header (set together with `password`). |
| `password` | `string` | `""` | Password for the `Proxy-Authorization: Basic` header. |
| `path` | `string` | `""` | Optional path (accepted by the validator for schema compatibility). |
| `headers` | `object` | `{}` | Additional HTTP headers (`map[string]string` or `map[string]string[]`). |
| `tls` | `object` | - | Optional client TLS object (in `tachyon/v1`, `enabled: true` is implied automatically and `sni` maps to `server_name`; see [Common Objects](../common-objects.md)). |
| *`dial` / `dialer` fields* | - | - | Standard dialer fields. |

### Behavior Specifics

- Properly skips intermediate `1xx` responses (e.g., `100 Continue`) and preserves data for protocols where the server transmits first (e.g., an SSH banner), even if it arrives in the same TCP segment as the `200 OK` header.
- UDP is not supported.

### Example

```yaml
upstreams:
  - id: https-proxy
    type: http
    server: proxy.example.com:8443
    username: client
    password: password123
    tls:
      sni: proxy.example.com
```

---

## `selector`

Manual selection group choosing a single active upstream identifier from a given list. In `tachyon/v1` YAML, the native type `select` (alias `selector`) is used. The active item can be switched in real time via the REST API (`PUT /proxies/{name}`), and the selection is persisted across restarts when `state` with `persist: [selectors]` (`experimental.cache_file` in Legacy JSON) is enabled.

### Supported Fields

| Field | Type | Default | Description |
|---|---|---|---|
| `type` | `string` | - | Required: `select` (or `selector`). |
| `id` (`tag`) | `string` | - | Unique group identifier. |
| `members` (`outbounds`) | `string[]` | - | Required: non-empty list of member identifiers (other `upstreams` entries, including endpoints and `source:<id>` groups). |
| `default` | `string` | `members[0]` | Identifier of the member selected by default on first launch. Must be included in `members`. |
| `interrupt_exist_connections` | `boolean` | `false` | If `true`, manually switching the active member forcibly closes existing connections using the previous node. |
| `auto_failover` | `boolean` | `false` | If `true`, when the active member fails health checks, the group automatically switches to an available backup member from `members`. Default is `false`: the group stays on the user-selected node. |

### Example

```yaml
upstreams:
  - id: proxy
    type: select
    members:
      - auto
      - eu-vless
      - us-hy2
      - direct
    default: auto
    interrupt_exist_connections: true
    auto_failover: false
```

---

## `urltest`

Automatic testing and load-balancing group for outbound connections. In `tachyon/v1` YAML, the native type `auto` (alias `urltest`) is used, along with direct mode aliases `priority` (`mode: priority`), `fallback` (`mode: failover`), and `balance` (`mode: round_robin`). Supports 12 operating modes: from classic lowest-latency selection to weighted distribution, consistent flow hashing, multi-tier priorities, request hedging, throughput tracking, and traffic quotas.

### Core Fields

| Field | Type | Default | Description |
|---|---|---|---|
| `type` | `string` | - | Required: `auto` (or `urltest`, `priority`, `fallback`, `balance`). |
| `id` (`tag`) | `string` | - | Unique group identifier. |
| `members` (`outbounds`) | `string[]` | - | Required: non-empty list of member identifiers. Nesting other `auto`/`urltest` and `select`/`selector` groups is permitted. |
| `probe` (`url`, `interval`, `tolerance`) | `object` | - | In `tachyon/v1`, check parameters can be grouped under `probe: { url, interval, tolerance }` or specified as flat fields. |
| `url` (`probe.url`) | `string` | `"https://www.gstatic.com/generate_204"` | HTTP/HTTPS URL for active reachability and RTT checks. |
| `interval` (`probe.interval`) | `duration` | `"3m"` (`180s`) | Interval for background member checks. On cold start without live measurements, the interval is temporarily shortened to `min(interval, 15s)` for fast warm-up. |
| `tolerance` (`probe.tolerance`) | `integer` | `50` | Hysteresis threshold in milliseconds (`0..=65535`): a new node becomes active only if its latency (or composite metric in `stability`) is better than the current one by more than `tolerance` ms. |
| `idle_timeout` | `duration` | `"30m"` (`1800s`) | Idle period without new connections through the group after which scheduled checks are paused; the next connection resumes them. `0` disables pausing. |
| `interrupt_exist_connections` | `boolean` | `false` | If `true`, switching away from an unreachable or quarantined member closes existing connections on the old node. |
| `mode` | `string` | `"least_test"` | Selection and balancing mode (see table below). |
| `balancer` | `object` | - | Additional settings for pool, priority tiers, hashing, and quotas (see below). |
| `passive_check` | `boolean` | `true` | Incorporates passive telemetry from real connections to reject non-working nodes. |
| `early_abort` | `boolean` | `true` | Aborts stalled checks/connections early on consecutive node failures. |
| `early_abort_threshold` | `integer` | `3` | Number of consecutive failures (`>= 1`) before placing a node in quarantine. |
| `early_abort_quarantine` | `duration` | `"30s"` | Quarantine duration for a node after `early_abort` triggers. Target-specific failures on individual domains while incoming RX traffic is alive do not quarantine the primary route. |

### All Supported Modes (`mode`)

| Mode (`mode`) | `balancer` Allowed | Selection Algorithm and Behavior |
|---|---|---|
| `least_test` *(or `""`)* | No | Default mode. Measures HTTP RTT of all members in parallel and selects the node with the lowest latency subject to `tolerance` hysteresis. When connections are active on the current node, smooths RTT spikes via EWMA. |
| `failover` | No | Measures all members on initial startup and pins the fastest one. Thereafter checks **only** the active member once per `interval`. Switching to the next node occurs exclusively when the current one fails. |
| `round_robin` | Yes | Distributes new connections cyclically across the active candidate pool (`balancer.pool`, `balancer.pool_tolerance`). If a non-empty `balancer.sticky_hash` (other than `["none"]`) is set, automatically uses consistent hashing. |
| `stability` | Yes | Selects the single most stable node by a composite score factoring in current RTT, smoothed EWMA RTT, jitter (RFC 3550), and accumulated loss/timeout penalty, with `tolerance` hysteresis. |
| `sticky` | Yes | Consistent stream distribution (Rendezvous / HRW hashing) across the candidate pool based on `balancer.sticky_hash` keys. By default binds a flow to the `["source_ip", "domain", "dest_ip"]` tuple, grouping subdomains by registrable domain (`eTLD+1`) and IPv6 clients by `/64` prefix. |
| `least_load` | Yes | Routes each new connection to the node in the candidate pool with the lowest load estimate `(active_conns + 1) * RTT`, balancing concurrent stream count weighted by latency. |
| `weighted` | Yes | Smooth Weighted Round-Robin (SWRR) within the candidate pool: each node's weight is inversely proportional to the square of its latency (`(best_rtt / rtt)^2`), giving faster servers a larger share of traffic. |
| `passive` | Yes | Uses passive telemetry from real connections: time to first response byte, connection failures, and stalls without incoming data (`zero-RX stall`), without relying solely on active probes. |
| `priority` | Yes | Strict priority by order in `members` (`outbounds`) or by `balancer.tiers` levels: selects the **first** available member in the list with acceptable stability, automatically falling back to it upon recovery. REST API (`/proxies`, `/proxies/{name}`, `/tachyon/failover`) exports switch history `last_switch` (`from`, `to`, `reason`, `timestamp`, `trigger`) and `switch_generation` / `switch_sequence` counters. |
| `hedged` | Yes | TCP connection hedging to reduce tail latency: starts dialing through the primary candidate and, if setup latency exceeds an adaptive threshold (`1.5 * EWMA RTT`, clamped to `80..600` ms), launches a parallel attempt via a backup candidate and uses the first successful connection. |
| `throughput` | Yes | Estimates actual transfer rate on live streams (EWMA KiB/s) and selects the node with the best ratio of stability to observed throughput, penalizing severely bandwidth-constrained links (`< 32 KiB/s`). |
| `quota` | Yes | Distributes traffic accounting for cumulative transferred data volume and `balancer.quota_mib`: prefers nodes that have not exhausted their quota, balancing load based on already transferred volume and stability. |

In all modes, on a connection error (TCP or UDP), the group automatically tries up to 8 backup members within a single call, and a passive circuit breaker temporarily quarantines nodes with repeated failures or early drops (`< 64 KiB`) across different destination hosts so that an outage of a single external site does not take down a healthy proxy. Health checks for identical nodes across multiple auto-selection groups are coalesced via a shared probe cache, and availability checks for `desync` upstreams are executed using their active desynchronization strategy.

### `balancer` Object Fields

The `balancer` object is permitted for all modes except `least_test` (and empty `mode`) and `failover`. An empty object `{}` is ignored. In addition to the parameters listed below, the `balancer` object also supports `passive_check`, `early_abort`, `early_abort_threshold`, and `early_abort_quarantine`.

| Field | Type | Default | Description |
|---|---|---|---|
| `pool` | `integer` | `0` (unlimited, up to 64) | Maximum number of top candidates included in the active balancing pool. The validator requires a non-negative integer (`>= 1` to limit). |
| `pool_tolerance` | `integer` | `max(tolerance, 150)` | Maximum allowed latency deviation (in milliseconds) of a candidate from the best node to enter the pool. Range: `0..=15000`. |
| `sticky_hash` | `string[]` | `["source_ip", "domain", "dest_ip"]` (for `sticky`) | Stream binding key components: `"source_ip"`, `"domain"`, `"dest_ip"`, `"dest_port"`, `"process"`. The value `["none"]` disables binding and cannot be combined with other components. |
| `quota_mib` | `integer` | `0` | Target transferred traffic threshold per member in MiB (used in `quota` mode; `0`: even volume balancing without a hard ceiling). |
| `tiers` | `string[][]` | `[]` | Multi-level priority groups: an array of arrays of identifiers from `members`. As long as at least one healthy member exists in a higher tier, selection and balancing are restricted to that tier; fallback to the next tier happens only when all nodes in the previous tier degrade. |

### Examples

Pool balancing with session stickiness (`sticky`):

```yaml
upstreams:
  - id: auto-sticky
    type: auto
    members:
      - nl-1
      - de-1
      - fi-1
      - se-1
    probe:
      url: https://www.gstatic.com/generate_204
      interval: 3m
      tolerance: 50
    mode: sticky
    balancer:
      pool: 3
      pool_tolerance: 120
      sticky_hash:
        - source_ip
        - domain
```

Tiered priority failover (`priority` + `tiers`):

```yaml
upstreams:
  - id: tiered-failover
    type: priority
    members:
      - primary-1
      - primary-2
      - backup-1
      - backup-2
    probe:
      interval: 1m
    interrupt_exist_connections: true
    balancer:
      tiers:
        - [primary-1, primary-2]
        - [backup-1, backup-2]
```

---

## `chain`

Organizes a sequential multi-hop outbound connection chain: traffic passes from the first element to the last (`members[0]` -> `members[1]` -> ... -> `members[N-1]` -> target address) without duplicating configurations with hardcoded `via` (`detour`) fields.

### Supported Fields

| Field | Type | Default | Description |
|---|---|---|---|
| `type` | `string` | - | Required: `chain`. |
| `id` (`tag`) | `string` | `"chain"` | Unique chain identifier. |
| `members` (`outbounds`) | `string[]` | - | Required: at least 2 member identifiers ordered from entry hop to exit hop. |
| `idle_timeout` | `duration` | - | Idle timeout (accepted by validator for schema compatibility). |
| `strip_evasion` | `boolean` | `false` | Simplified flag to strip redundant obfuscation on inner chain hops (for example, clamps padding length in XHTTP hops to the lower bound). |
| `strip` | `object` | `{}` | Fine-grained control over stripping parameters on inner hops (`map[string]bool`). Allowed keys: `"multiplex.padding"`, `"tls.fragment"`, `"tls.utls"`, `"xhttp.padding"`. |
| `rewrite` | `object` | `{}` | Hop parameter rewrite rules (accepted by validator for schema compatibility). |
| `interrupt_exist_connections` | `boolean` | `false` | Close active connections when members inside the chain switch. |

### Behavior Specifics

- The last element of `members` acts as the exit node (connects to the target address), while all preceding ones form the stack of intermediate `via` (`detour`) hops.
- Supports both TCP and UDP (provided the exit and intermediate nodes support the corresponding transport).
- Keys in `strip` override the global `strip_evasion` value for the corresponding parameter.

### Example

```yaml
upstreams:
  - id: double-hop
    type: chain
    members:
      - entry-vless
      - exit-socks
    strip_evasion: true
    strip:
      xhttp.padding: true
      multiplex.padding: false
    interrupt_exist_connections: false
```

---

## `bridge`

Bridge upstream for binding traffic to a Linux network bridge and `iproute2` routing rules.

> **Support status:** the `bridge` type and its fields are fully validated by the configuration validator (`tachyon-core check`), but are not implemented in the current `v0.7.7` runtime: attempting to run a configuration with `bridge` returns an initialization error.

### Supported Fields (Schema Validation)

| Field | Type | Default | Description |
|---|---|---|---|
| `type` | `string` | - | Required: `bridge`. |
| `id` (`tag`) | `string` | `""` | Unique upstream identifier. |
| `interface` | `string` | `""` | Network interface name. |
| `bridge_name` | `string` | `""` | Network bridge name. |
| `iproute2_table_index` | `integer` | `0` | `iproute2` routing table number. |
| `iproute2_rule_index` | `integer` | `0` | `iproute2` rule priority. |

`dial` / `dialer` fields are not supported for `bridge`.
