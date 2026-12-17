# `tachyon-core` Configuration Schema Overview

> **Language:** [Русский](../../02-config/schema-overview.md) · **English**

Starting with `v0.7.2`, `tachyon-core` (`v0.7.7`) accepts three input configuration formats:
1. **Native YAML `tachyon/v1`** (`schema: tachyon/v1`, primary recommended format, e.g. `config.yaml` or `conf.d/*.yaml`): a declarative format with profiles (`profiles`), a compact rule DSL, secret references (`env://`, `file://`, `secret://`), and a unified file for both the core and frontends (see [tachyon-v1-yaml.md](tachyon-v1-yaml.md)).
2. **Legacy JSON** (UTF-8, without comments or trailing commas), compatible with the `sing-box` schema.
3. **Direct Clash / Mihomo YAML profiles** (`proxies`, `proxy-groups`, `rules`, `mixed-port`/`tproxy-port`, etc.) without prior conversion.

In all formats, before startup the configuration is compiled into a unified internal representation and validated with `tachyon-core check -c config.yaml` (supports `--overlay <path>`, `-c -` for `stdin`, and `-C <dir>` to merge `.yaml`/`.yml`/`.json` files).

## Top-Level Sections in `tachyon/v1` YAML

In `tachyon/v1`, the root document is a YAML mapping (or a JSON object with `"schema": "tachyon/v1"`). Data Plane sections are processed by the core:

| Key | Type | Purpose | Detailed Documentation |
|---|---|---|---|
| `schema` | `string` | Schema identifier (strictly `"tachyon/v1"`). | [tachyon-v1-yaml.md](tachyon-v1-yaml.md) |
| `log` | `object` | Logging parameters (`disabled`, `level`, `output`, `timestamp`, `time`). | Section [`log` Section](#log-section) |
| `api` | `object` | REST/WebSocket controller settings (Clash API and `/tachyon/*`). | [experimental.md](experimental.md) |
| `state` | `object` | Persistent bbolt cache storage (`cache.db`). | [experimental.md](experimental.md) |
| `profiles` | `object` | Reusable parameter templates (`tls`, `transport`, `mux`, `dial`, `desync`, `listener`). | [tachyon-v1-yaml.md](tachyon-v1-yaml.md#reusable-profiles-profiles-and-use) |
| `sources` | `array<object>` | Remote and local subscription sources. | [tachyon-v1-yaml.md](tachyon-v1-yaml.md#sources-subscriptions) |
| `listeners` | `array<object>` | Inbound listeners and traffic interceptors (`id`, `listen`, `tun`, `tproxy`, `mixed`, etc.). | [inbounds/README.md](inbounds/README.md) |
| `upstreams` | `array<object>` | Unified list of outbound proxies, load-balancing groups (`select`, `auto`), chains, and tunnel endpoints (`awg`/`wireguard`, `tailscale`, `openvpn-client`, `openconnect`). | [outbounds/README.md](outbounds/README.md), [endpoints.md](endpoints.md) |
| `dns` | `object` | Configuration for DNS servers, name resolution rules, caching, and FakeIP. | [dns.md](dns.md) |
| `routing` | `object` | Rule sets (`rulesets`), routing rules (`rules`, `default`, `default_resolver`), and FullCone NAT. | [route-and-rulesets.md](route-and-rulesets.md) |
| `system` | `object` | System settings (`ntp`, `http_clients`). | Sections [`system.ntp`](#systemntp-section-ntp-in-legacy-json), [`system.http_clients`](#systemhttp_clients-section-http_clients-in-legacy-json) |

Control Plane keys (`meta`, `router`, `devices`, `policies`, `panel`, `telegram`, `desktop`, and any custom keys prefixed with `x-`) are preserved in the YAML file without affecting the Data Plane or `in-place` hot-reload eligibility.

## Legacy JSON Compatibility

Classic `sing-box`-shaped JSON configurations (`config.json`) also work cleanly without conversion. For a Legacy JSON root object, the validator accepts a fixed set of top-level keys:

| Legacy JSON Key | Type | Purpose | `tachyon/v1` Equivalent / Documentation |
|---|---|---|---|
| `log` | `object` | Logging parameters (`disabled`, `level`, `output`, `timestamp`, `time`). | `log` |
| `dns` | `object` | DNS servers, rules, caching, and FakeIP configuration. | `dns` ([dns.md](dns.md)) |
| `ntp` | `object` | Periodic time synchronization over SNTP (RFC 5905). | `system.ntp` |
| `certificate` | `object` | Additional root CA certificates for HTTPS checks. | Legacy JSON root only |
| `endpoints` | `array<object>` | Tunnel-layer network endpoints (`wireguard`, `tailscale`, `openvpn-client`, `openconnect`). | `upstreams` ([endpoints.md](endpoints.md)) |
| `inbounds` | `array<object>` | Inbound traffic handlers (`tun`, `tproxy`, `ebpf`, `mixed`, `socks`, `http`, proxy servers). | `listeners` ([inbounds/README.md](inbounds/README.md)) |
| `outbounds` | `array<object>` | Outbound connections and load-balancing groups (`direct`, `block`, `selector`, `urltest`, proxies). | `upstreams` ([outbounds/README.md](outbounds/README.md)) |
| `route` | `object` | Routing table, rule sets (`rule_set`), default options, and FullCone NAT. | `routing` ([route-and-rulesets.md](route-and-rulesets.md)) |
| `services` | `array<object>` | Reserved schema key (accepted by the validator in `v0.7.7`; no separate services subsystem is started). | Legacy JSON root only |
| `experimental` | `object` | Cache file (`cache_file`) and REST controller (`clash_api`). | `state` and `api` ([experimental.md](experimental.md)) |
| `http_clients` | `array<object>` | Named registry of HTTP clients for downloads (remote `rule_set` and auxiliary requests). | `system.http_clients` |
| `network_namespaces` | `array<object>` | Linux network namespaces (`default`, `unshare`) referenced by `netns`. | Legacy JSON root only |
| `lx` | `object` | Extended parameters for tunnel lifecycle management and packet handling (`wg`, `masque`, `sniff_guard`, `mtu_align`). | Legacy JSON root only |

Additionally, during the pre-expansion stage in Legacy JSON, the root keys `subscriptions` and `outbound_providers` (corresponding to `sources` in `tachyon/v1`) are supported: their nodes and groups are automatically expanded into outbounds.

## Strict Validation Policy

Configuration validation runs in two passes - syntactic/structural parsing and semantic relationship checks:

1. **Rejecting unknown fields.** Any key absent from the list of allowed fields for a given section or object immediately raises an error of the form:
   ```text
   <path>: unknown field "<field_name>"
   ```
   For example, passing an unsupported root section `futureSection` or a typo in a parameter name aborts `tachyon-core check` and `tachyon-core run` with a non-zero exit code.
2. **Pruning empty containers.** Inside `inbounds[]`, `outbounds[]`, `endpoints[]`, and nested containers (such as `tls`), empty objects `{}` and empty arrays `[]` (including nested empty structures) are recursively treated as an omitted field; `null` values and scalars are preserved.
3. **Rejecting deprecated formats.** Removed constructs are not silently ignored; they are rejected with a diagnostic message:
   - deprecated inbound fields (`sniff`, `sniff_override_destination`, `sniff_timeout`, `domain_strategy`, `udp_disable_domain_unmapping` with non-zero values):
     `legacy inbound fields are deprecated and removed in tachyon-core, use route rule actions instead`;
   - deprecated `tun` address fields (`inet4_address`, `inet6_address`, `inet4_route_address`, `inet6_route_address`, `inet4_route_exclude_address`, `inet6_route_exclude_address`):
     `legacy tun address fields are deprecated and removed in tachyon-core, use \`address\` array instead`;
   - deprecated DNS servers without a `type` field:
     `legacy DNS server formats are deprecated and removed in tachyon-core, use typed DNS server objects instead`;
   - deprecated caching fields inside `experimental.clash_api` (`store_mode`, `store_selected`, `store_fakeip`, `cache_file`, `cache_id`):
     `create clash-server: cache_file and related fields in Clash API is deprecated in tachyon-core, use experimental.cache_file instead.`;
   - missing `route.default_domain_resolver` or `domain_resolver` on outbounds when two or more DNS servers are present:
     `missing \`route.default_domain_resolver\` or \`domain_resolver\` in dial fields is deprecated and removed in tachyon-core, specify \`route.default_domain_resolver\` or outbound \`domain_resolver\``.
4. **Error message format.** `tachyon-core` produces its own error messages specifying the JSON path, expected type, and actual received value, without Go-style phrasing:
   ```text
   outbounds[0].server_port: expected port/integer (0..65535), got string
   route.rules[2].time_window: expected string or array of strings, got number
   ```
5. **Tag uniqueness.** Duplicate non-empty `tag` values are forbidden within `inbounds`, across the shared namespace `outbounds` + `endpoints`, within `dns.servers`, and within `http_clients`.
6. **Non-fatal warnings.** Deprecated aliases (for example, `route.lx_idle_suspend` instead of `lx.wg.idle_suspend`) do not stop startup, but emit a warning as long as they do not conflict with the canonical field. Fields accepted by the validator for schema compatibility but not applicable on the current platform (for example, `netns` outside Linux) log a warning at startup.

## Core Data Types

The configuration reference uses the following composite types:

### `Duration`

A string with syntax `[-+]?(<number><unit>)+`, allowing unit combinations and fractional values (for example, `"5s"`, `"300ms"`, `"1h30m"`, `"0.5s"`, `"7d"`), or the string `"0"` / `"+0"` / `"-0"`.

| Unit | Meaning |
|---|---|
| `ns` | nanoseconds |
| `us`, `µs`, `μs` | microseconds |
| `ms` | milliseconds |
| `s` | seconds |
| `m` | minutes |
| `h` | hours |
| `d` | days (24 hours) |

For most fields, `null` in a duration field is rejected as an invalid empty duration unless noted otherwise in a specific field's table. Some fields (such as `udp_timeout`) also accept a numeric value in seconds.

### Memory Sizes (`MemoryBytes`) and Bandwidth (`NetworkBytes`)

- **`MemoryBytes`** (for example, `stream_receive_window`, `connection_receive_window`): non-negative integer number of bytes or string `<digits><unit>` (case-insensitive): `b`, `k`, `kb`, `mb`, `gb`, `tb`.
- **`state.buffer_size`** (`experimental.cache_file.buffer_size` in Legacy JSON): non-negative integer number of bytes or string with a number (decimal point allowed) and unit (case-insensitive): `b`, `k`, `kb`, `m`, `mb`, `g`, `gb`.
- **`NetworkBytes`** (for example, link speed in QUIC protocols): integer bytes/s or string `<digits><unit>` (**case-sensitive**): `Bps`, `Kbps`, `KBps`, `Mbps`, `MBps`, `Gbps`, `GBps`, `Tbps`, `TBps`, `Pbps`, `PBps`, `Ebps`, `EBps`.

### `Listable<T>`

A field accepting either a single value of type `T` or a JSON array `array<T>` (or `null` to reset). For example, `"domain_suffix": "example.com"` and `"domain_suffix": ["example.com", "example.org"]` are equivalent.

### IP Addresses and CIDR Prefixes (`IP`, `CIDR`)

- **`IP`**: string representation of IPv4 (`"127.0.0.1"`, `"0.0.0.0"`) or IPv6 (`"::1"`, `"::"`, `"2001:db8::1"`). For `listen` fields, IPv6 addresses in square brackets (`"[::1]"`) are allowed.
- **`CIDR`**: string `<ip>/<prefix_len>` (`"192.168.1.0/24"`, `"10.0.0.1/32"`, `"fc00::/18"`). Prefix length: `0..32` for IPv4, `0..128` for IPv6 (for FakeIP pools - no longer than `/30` for IPv4 and `/125` for IPv6).

### Port Ranges (`port_range`)

A string of the form `"<start>:<end>"`, where `<start>` and `<end>` are integers in `0..65535` or an empty bound (`":1024"` is treated as `0..1024`, `"10000:"` - from 10000). In port-hopping fields (`server_ports` for WireGuard, etc.), a hyphen (`"20000-30000"`, `"20000:30000"`) and a single port (`"51820"`) are also accepted.

### Routing Mark (`FwMark` / `routing_mark`)

A non-negative 32-bit integer (`0..4294967295`) or a string containing a number in decimal (`"255"`), hexadecimal (`"0xff"`), octal (`"0o377"`, `"0377"`), or binary (`"0b11111111"`) notation. Supported only on Linux and Android.

---

## `log` Section

Controls logging verbosity and output destination. Environment variables such as `RUST_LOG` are not used - all logging is configured exclusively via the `log` section.

| Field | Type | Default | Description |
|---|---|---|---|
| `disabled` | `bool` | `false` | Completely disables recording and output of logs at all levels. |
| `level` | `string` | `"info"` | Minimum message level: `"trace"`, `"debug"`, `"info"`, `"warn"`, `"error"`, `"fatal"` (internally `fatal` maps to `error`; the `"warning"` alias is also accepted via Clash API). |
| `output` | `string` | `""` (`stderr`) | Output sink: `""` or `"stderr"` - standard error; `"stdout"` - standard output; any other path - writes to a file (in append mode with automatic truncation when exceeding 2 MiB; when using a file, console output is not duplicated). On OpenWrt, the standard log path is `/tmp/tachyon-core/tachyon-core.log`. |
| `timestamp` | `bool` | `false` | Prepends a local timestamp formatted as `YYYY-MM-DD HH:MM:SS ` to the start of each line. |
| `time` | `any` | - | Accepted by the validator for schema compatibility; use `timestamp` to enable timestamps. |

### `log` Example (`tachyon/v1` YAML)

```yaml
log:
  disabled: false
  level: info
  output: /tmp/tachyon-core/tachyon-core.log
  timestamp: true
```

---

## `system.ntp` Section (`ntp` in Legacy JSON)

Built-in SNTP client (RFC 5905, 48-byte UDP request). In `tachyon/v1` YAML it is placed under `system:` (`system.ntp`), while in Legacy JSON it sits at the top level as `ntp`. When enabled, it performs an immediate sync at startup and repeats it at the configured interval. The computed offset is passed to the TLS certificate validity checker (useful for routers without a battery-backed RTC).

| Field | Type | Default | Description |
|---|---|---|---|
| `enabled` | `bool` | `false` | Enables the time synchronization service. When `false`, the section is inactive. |
| `server` | `string` | - | Address or domain name of the NTP server (required when `enabled: true`). |
| `server_port` | `uint16` | `123` | UDP port of the NTP server. |
| `interval` | `Duration` | `"30m"` | Periodic polling interval. A zero value is replaced with `30m`. The single SNTP request timeout is fixed (5 seconds). |
| `write_to_system` | `bool` | `false` | Attempts to apply the offset to the system clock (`CLOCK_REALTIME`, requires `CAP_SYS_TIME` on Unix; unsupported on Windows and iOS). On error or `false`, the offset is used only inside the `tachyon-core` TLS stack. |
| *(dialer fields)* | - | - | The validation schema accepts all fields of the [dialer](common-objects.md#dialer-object-outbound-connection-parameters) object (`detour`, `bind_interface`, `inet4_bind_address`, `inet6_bind_address`, `bind_address_no_port`, `protect_path`, `routing_mark`, `reuse_addr`, `netns`, `connect_timeout`, `tcp_fast_open`, `tcp_multi_path`, `disable_tcp_keep_alive`, `tcp_keep_alive`, `tcp_keep_alive_interval`, `udp_fragment`, `domain_resolver`, `network_strategy`, `network_type`, `fallback_network_type`, `fallback_delay`, `domain_strategy`, `tcp_profile`, `ip_ttl`, `tcp_mss`, `tcp_rcvbuf`, `preconnect`, `warm_pool`, `fragment`, `tcp_fragment`, `finalmask`). |

### `system.ntp` Example (`tachyon/v1` YAML)

```yaml
system:
  ntp:
    enabled: true
    server: time.cloudflare.com
    server_port: 123
    interval: 30m
    write_to_system: false
```

---

## `certificate` Section (Legacy JSON Only)

Adds custom root PEM certificates to the built-in Mozilla trusted CA store (used, for example, for HTTPS checks in `urltest`, so checks work on OpenWrt without the system `ca-certificates` package). In `tachyon/v1`, it is not compiled from `system` and is configured only as a Legacy JSON root section.

| Field | Type | Default | Description |
|---|---|---|---|
| `certificate` | `Listable<string>` | - | Inline PEM certificate block(s) or an array of PEM strings (joined with `\n`). |
| `certificate_path` | `Listable<string>` | - | Path or array of paths to PEM files containing root certificates. |

### `certificate` Example (Legacy JSON)

```json
{
  "certificate": {
    "certificate_path": [
      "/etc/ssl/certs/corp-root-ca.pem"
    ]
  }
}
```

---

## `system.http_clients` Section (`http_clients` in Legacy JSON)

List of named HTTP clients. In `tachyon/v1` YAML it is placed under `system.http_clients`, and in Legacy JSON at the top level as `http_clients`. Tags `tag` from this section can be referenced in `routing.default_http_client` (`route.default_http_client`), in the `http_client` field of remote rule sets, and in auxiliary client settings.

Each list element is an object with strict field checking depending on the HTTP version (`version`):

| Field | Type | Default | Description |
|---|---|---|---|
| `tag` | `string` | *(required)* | Unique non-empty HTTP client identifier (the `tag` key is also used inside `system.http_clients`). |
| `engine` | `string` | `""` | HTTP client engine identifier (schema compatibility field). |
| `version` | `int` | `0` (auto / HTTP/2) | HTTP version: `0` (default), `1` (HTTP/1.1), `2` (HTTP/2), `3` (HTTP/3 / QUIC). Other values are rejected with `unknown HTTP version`. |
| `disable_version_fallback` | `bool` | `false` | Disables automatic protocol version fallback. |
| `headers` | `object \| array` | `{}` | Additional HTTP headers: object `{"Header": "Value"}` or array `[{"key": "...", "value": "..."}]`. |
| `tls` | `object` | - | Client TLS settings ([common-objects.md](common-objects.md#tls-object-client)). |
| `idle_timeout` | `Duration` | - | Connection idle timeout (available when `version` is `0`, `2`, `3`). |
| `keep_alive_period` | `Duration` | - | Interval for sending ping/keep-alive frames (available when `version` is `0`, `2`, `3`). |
| `stream_receive_window` | `MemoryBytes` | - | Per-stream receive window size (available when `version` is `0`, `2`, `3`). |
| `connection_receive_window` | `MemoryBytes` | - | Per-connection receive window size (available when `version` is `0`, `2`, `3`). |
| `max_concurrent_streams` | `int` | - | Maximum concurrent streams per connection (available when `version` is `0`, `2`, `3`). |
| `initial_packet_size` | `int` | - | Initial QUIC packet size (only when `version: 3`). |
| `disable_path_mtu_discovery` | `bool` | `false` | Disables PMTUD for QUIC (only when `version: 3`). |
| *(dialer fields)* | - | - | All fields of the [dialer](common-objects.md#dialer-object-outbound-connection-parameters) object, including `detour` for routing HTTP downloads through a specific outbound. |

Runtime note: the built-in auxiliary download client (`rulesets`/`rule_set`, Clash API UI) uses `detour`, `tls`, and `headers`, speaks HTTP/1.1 with support for up to 10 redirects (forbidding `https` -> `http` downgrades), a 30 s connect timeout, a 60 s I/O timeout, and a 64 MiB response body limit.

### `system.http_clients` Example (`tachyon/v1` YAML)

```yaml
system:
  http_clients:
    - tag: proxy-fetch
      version: 2
      detour: proxy-out
      headers:
        User-Agent: tachyon-core/0.7.7
      idle_timeout: 30s
```

---

## `network_namespaces` Section (Legacy JSON Only)

Array of network namespace definitions (Linux-only). If non-empty on non-Linux platforms, the validator returns `network namespaces are only supported on Linux`. In `tachyon/v1`, it is not compiled from `system` and is configured only as a Legacy JSON root section. The `tag` is referenced by `netns` fields in `listen` and `dialer`.

| Field | Type | Default | Description |
|---|---|---|---|
| `tag` | `string` | *(required)* | Non-empty network namespace tag. |
| `type` | `string` | `"default"` | Mode: `""` / `"default"` (attach to an existing netns by path) or `"unshare"` (create a new isolated namespace). |
| `path` | `string` | - | Path to the network namespace file (for example, `"/run/netns/wan2"`). Required for `type: "default"`, forbidden for `type: "unshare"`. |
| `pid_file` | `string` | - | Non-empty path to a PID file (allowed only for `type: "unshare"`, forbidden for `type: "default"`). |

### `network_namespaces` Example (Legacy JSON)

```json
{
  "network_namespaces": [
    {
      "tag": "wan-ns",
      "type": "default",
      "path": "/run/netns/wan2"
    }
  ]
}
```

---

## `services` Section (Legacy JSON Only)

The top-level `services` key is included in the list of allowed Legacy JSON root keys for schema compatibility. In `tachyon-core` `v0.7.7`, the validator accepts the presence of this section without error, but no separate services subsystem (such as `resolved` / `derp` / `ssm-api` inside `services`) is started at runtime.

Also, legacy Hysteria v1 profiles (`"type": "hysteria"`) are rejected during `tachyon-core check` with a diagnostic message; use `type: hysteria2`.

---

## `lx` Section (Legacy JSON Only)

Extended Legacy JSON root section for controlling tunnel behavior, MTU alignment, and adaptive initial-packet fragmentation. In `tachyon/v1` YAML, these settings are configured directly on `upstreams` and `profiles.desync`. All subsections are optional.

| Field | Type | Default | Description |
|---|---|---|---|
| `wg` | `object` | - | Idle suspension and lazy initialization controls for WireGuard tunnels. |
| `masque` | `object` | - | Idle parameters for MASQUE tunnels. |
| `sniff_guard` | `bool \| object` | `false` | Policy for fragmenting initial TLS/QUIC packets on outbound connections. |
| `mtu_align` | `bool \| string \| object` | - | Automatic MTU negotiation for nested (`detour`) tunnels. |

### `lx.wg`

| Field | Type | Default | Description |
|---|---|---|---|
| `idle_suspend` | `Duration` | `"0s"` | Idle time before suspending the tunnel (`>= 0`). Required if `idle_suspend_reachable`, `idle_teardown`, or `lazy_build: true` is set. |
| `idle_suspend_reachable` | `Duration` | `"0s"` | Idle time before suspension while the peer remains reachable (`>= idle_suspend`). |
| `idle_teardown` | `Duration` | - | Idle time before full session teardown (`>= 0`, requires `idle_suspend`). |
| `lazy_build` | `bool` | `false` | Defers tunnel initialization until the first connection (requires `idle_suspend`). |
| `build_max` | `int` | `0` | Maximum number of tunnels being brought up concurrently (`>= 0`). |
| `build_overflow` | `string` | `""` | Behavior when `build_max` is exceeded: `""`, `"wait"`, or `"build"`. |

Deprecated fields `route.lx_idle_suspend`, `route.lx_idle_suspend_reachable`, and `route.lx_idle_teardown` are folded into `lx.wg.*` with a warning (conflicting values with `lx.wg.*` produce an error).

### `lx.masque`

| Field | Type | Default | Description |
|---|---|---|---|
| `idle_timeout` | `Duration` | - | Idle timeout for a MASQUE session (`>= 0`). |

### `lx.sniff_guard`

Accepts a `bool` or an object:

| Field | Type | Default | Description |
|---|---|---|---|
| `enabled` | `bool` | `false` | Enables the mechanism. |
| `mode` | `string` | `""` | Operating mode: `"off"`, `"disabled"`, `"never"`, `"auto"`, `"on"`, `"force"`, `"clean"`, `"suspect"`. |
| `persist` | `bool` | `false` | Persists state across sessions. |
| `detour_type` | `Listable<string>` | - | Outbound protocol types to which the rule applies. |
| `nodes` | `Listable<string> \| object` | - | Node filter: list of tags or object `{ "sni_mismatch": bool, "outbound_type": Listable<string>, "detour_type": Listable<string>, "except": Listable<string>, "include": Listable<string>, "exclude": Listable<string> }`. |
| `tls` | `object` | - | TLS settings: `enabled`, `mode`, `method` (`"auto"`, `"none"`, `"tls_record"`, `"record"`, `"record_fragment"`, `"tcp_fragment"`, `"fragment"`, `"tls_fragment"`, `"both"`, `"split"`, `"delay"`, `"desync"`), `record_fragment` (`bool`), `fragment` (`bool \| object`), `lengths` / `length` (`int \| "min-max" \| [min, max]`, `>= 1`), `record_size` (`1..=16384`), `delays` / `delay` / `fallback_delay` (`int \| Duration \| "min-max"`), `persist`, `detour_type`, `nodes`. |
| `quic` | `object` | - | QUIC settings: `enabled`, `mode`, `method` (`"auto"`, `"none"`, `"decoy_first_byte"`, `"decoy"`, `"delay"`), `decoy_first_byte` (`bool`), `delays` / `delay` / `fallback_delay`, `persist`, `detour_type`, `nodes`. |

### `lx.mtu_align`

Accepts a `bool`, a mode string (`"clamp"`, `"fill"`, `"off"`), or an object `{ "mode": "clamp" | "fill" | "off", "except": Listable<string> }`. Automatically computes and adjusts MTU for tunnel chains (for example, WireGuard over another tunnel), excluding tags listed in `except`.

### `lx` Example (Legacy JSON)

```json
{
  "lx": {
    "wg": {
      "idle_suspend": "30s",
      "idle_teardown": "5m",
      "lazy_build": true
    },
    "mtu_align": {
      "mode": "clamp",
      "except": ["tun-in"]
    }
  }
}
```

---

## Minimal Valid Configuration (`tachyon/v1` YAML)

```yaml
schema: tachyon/v1

log:
  level: warn
  timestamp: true

listeners:
  - id: mixed-in
    type: mixed
    listen: 127.0.0.1:1080

upstreams:
  - id: direct
    type: direct

routing:
  default: direct
```
