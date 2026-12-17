# Native YAML Format (`tachyon/v1`) and Clash / Mihomo Profiles

> **Language:** [Русский](../../02-config/tachyon-v1-yaml.md) · **English**

Starting with `v0.7.2`, `tachyon-core` (`v0.7.7`) alongside classic JSON supports its own declarative configuration format **Tachyon Config v1** (`schema: tachyon/v1`) in YAML or JSON, as well as direct execution of **Clash / Mihomo** YAML profiles without manual conversion.

---

## Contents

- [Automatic Format Detection](#automatic-format-detection)
- [Top-Level Structure (Data Plane and Control Plane)](#top-level-structure-data-plane-and-control-plane)
- [Secret References and Redaction](#secret-references-and-redaction)
- [Reusable Profiles (`profiles`) and `use`](#reusable-profiles-profiles-and-use)
- [`tachyon/v1` Section Reference](#tachyonv1-section-reference)
  - [`log`, `api`, and `state`](#log-api-and-state)
  - [`sources` (Subscriptions)](#sources-subscriptions)
  - [`listeners` (Inbound Connections)](#listeners-inbound-connections)
  - [`upstreams` (Outbound Nodes, Groups, and Endpoints)](#upstreams-outbound-nodes-groups-and-endpoints)
  - [`dns`](#dns)
  - [`routing`, Rule Sets, and Compact DSL](#routing-rule-sets-and-compact-dsl)
  - [`system`](#system)
- [Overlays (`--overlay`) and Standard Input (`-c -`)](#overlays---overlay-and-standard-input--c--)
- [Direct Execution of Clash / Mihomo YAML Profiles](#direct-execution-of-clash--mihomo-yaml-profiles)
- [CLI Commands for `tachyon/v1`](#cli-commands-for-tachyonv1)

---

## Automatic Format Detection

At startup (`run`) and validation (`check`), the core automatically detects the format of the input document:

1. **Legacy JSON**: if the document starts with `{`, does not contain `"schema": "tachyon/v1"`, and contains classic keys (`inbounds`, `outbounds`, `route`, `experimental`, `endpoints`).
2. **Clash / Mihomo YAML**: if the YAML document contains Clash/Mihomo root markers (`proxies:`, `proxy-groups:`, `proxy-providers:`, `rule-providers:`, `mixed-port:`, `socks-port:`, `redir-port:`, `tproxy-port:`).
3. **Tachyon Config v1 (`tachyon/v1`)**: a YAML document or JSON object with `"schema": "tachyon/v1"` (or native keys `listeners`, `upstreams`, `routing`, `api`, `state`, `profiles`, `sources`, `system` without legacy keys).

Syntax errors and unknown sections in `tachyon/v1` are reported with exact line and column numbers (`line L:C`) and a suggestion for the closest valid key.

---

## Top-Level Structure (Data Plane and Control Plane)

The `tachyon/v1` format lets you store settings for the network core itself and user-facing frontends in a single YAML file without duplication. All root keys fall into two groups:

### Data Plane Sections (processed by the core)

| Key | Purpose | Legacy JSON Equivalent |
|---|---|---|
| `schema` | Schema identifier (strictly `"tachyon/v1"`). | - |
| `log` | Logging parameters (`disabled`, `level`, `output`, `timestamp`). | `log` |
| `api` | REST / WebSocket controller settings (Clash API and `/tachyon/*`). | `experimental.clash_api` |
| `state` | Persistent cache storage (`cache.db`). | `experimental.cache_file` |
| `profiles` | Reusable parameter templates (`tls`, `transport`, `mux`, `dial`, `desync`, `listener`). | - |
| `sources` | Remote and local subscription sources. | `subscriptions` |
| `listeners` | Inbound listeners and traffic interceptors. | `inbounds` |
| `upstreams` | Unified list of outbound proxies, load-balancing groups, chains, and tunnel endpoints. | `outbounds` + `endpoints` |
| `dns` | Smart DNS, FakeIP, `hosts`, and name resolution rules configuration. | `dns` |
| `routing` | Rule sets (`rulesets`) and routing rules (`rules`, `default`). | `route` |
| `system` | System settings (`ntp`, `http_clients`). | `ntp`, `http_clients` |

### Control Plane Sections (stored in the file, do not affect the Data Plane)

The keys `meta`, `router`, `devices`, `policies`, `panel`, `telegram`, `desktop`, as well as any custom sections prefixed with `x-` (for example, `x-notes`), pass top-level validation, but are **excluded** before computing the Data Plane digest and determining whether a hot reload without dropping connections (`in-place`) is possible. User comments in YAML are preserved when storing the file.

---

## Secret References and Redaction

Any string value in a `tachyon/v1` document can reference an external secret instead of storing plaintext in the config:

| Reference Scheme | Value Source | Note |
|---|---|---|
| `env://VAR_NAME` | Environment variable `VAR_NAME` | If the variable is missing, validation/startup fails with the path and line number. |
| `file:///path/to/file` | File contents on disk | Trailing `\r` and `\n` characters are trimmed automatically. |
| `secret://name` | `$TACHYON_SECRET_<NAME>` or `/etc/tachyon/secrets/<name>` | In the environment variable name, hyphens `-` and dots `.` are replaced with `_`, and letters are uppercased. For example, `secret://api-token` looks up `$TACHYON_SECRET_API_TOKEN`, and if missing, `/etc/tachyon/secrets/api-token`. |

For safe configuration inspection and diagnostics (via the `redact_config_value` helper in the `core-config` crate), sensitive fields (`secret`, `password`, `uuid`, `private_key`, `token`, `auth`, `psk`, `short_id`, `admin_pass_hash`, `admin_pass_salt`, `session_secret`, `bot_token`, `api_key`, `access_key`, `secret_key`, `credentials`, `pre_shared_key`, `obfuscator_key`, `header_protection_key`) are automatically replaced with `***REDACTED***`.

---

## Reusable Profiles (`profiles`) and `use`

The `profiles` section defines named templates by category:
- `profiles.tls.<name>` - TLS / uTLS / REALITY settings (referenced in `listeners[].tls.use`, `upstreams[].tls.use`, `dns.servers[].tls.use`).
- `profiles.transport.<name>` - transport settings (`ws`, `grpc`, `http`, `httpupgrade`, `xhttp`, `quic`), referenced via `transport.use`.
- `profiles.mux.<name>` - multiplexing settings (`h2mux`, `smux`, `yamux`), referenced via `upstreams[].mux.use`.
- `profiles.dial.<name>` - dialer settings (`connect_timeout`, `bind_interface`, `routing_mark`, `tcp_fast_open`, `domain_resolver`, etc.), referenced via `dial: <name>` or `dial: { use: <name>, ... }`.
- `profiles.desync.<name>` - packet desynchronization settings, referenced via `desync: <name>` or `desync: { use: <name>, ... }`. Short aliases are supported: `mode: "tls_record"`, `mode: "tls_fragment"` / `"tcp_fragment"`, `split` / `length` (map to `tls_fragment_size`), `delay` (maps to `tls_fragment_fallback_delay`), and any fragmentation/header-substitution fields.
- `profiles.listener.<name>` - shared listener parameters, referenced via `listeners[].use`.

When applying a profile, local object fields deep-merge over profile fields and take precedence.

---

## `tachyon/v1` Section Reference

### `log`, `api`, and `state`

The `log` section is identical to legacy JSON (`disabled`, `level`, `output`, `timestamp`).

`api` section fields:

| `tachyon/v1` Field | Alias | Purpose |
|---|---|---|
| `listen` | `external_controller` | Controller address and port, for example `127.0.0.1:9090`. |
| `secret` | - | `Bearer` authorization token (supports `env://`, `file://`, `secret://`). |
| `ui` | `external_ui` | Directory or built-in web panel. |
| `ui_url` | `external_ui_download_url` | URL for downloading the web panel. |
| `ui_via` | `external_ui_download_detour` | Upstream tag used to download the web panel. |
| `default_mode` | - | Default routing mode (`rule`, `global`, `direct`). |
| `cors_origins` | `access_control_allow_origin` | Allowed CORS origins. |
| `cors_private` | `access_control_allow_private_network` | `Access-Control-Allow-Private-Network` header. |
| `compat_clash` | - | Informational Clash REST API compatibility flag. |

`state` section fields (`enabled: true` by default when the section is present):

| Field | Type | Purpose |
|---|---|---|
| `enabled` | `boolean` | Enables/disables `cache.db`. |
| `path` | `string` | Path to the state file (on OpenWrt, `/tmp/tachyon-core/cache.db` in `tmpfs` is recommended). |
| `cache_id` | `string` | Record isolation identifier inside the database. |
| `rdrc_timeout` | `string` | RDRC cache time-to-live. |
| `persist` | `array<string>` | Convenient list of persisted categories: `"fakeip"`, `"dns"`, `"rdrc"`, `"selectors"`. Direct flags `store_fakeip`, `store_dns`, `store_rdrc` are also accepted. |
| `buffer_size` | `integer` | Cache write buffer size. |
| `flush_interval` | `string` | Interval for flushing the buffer to disk/flash to reduce memory wear. |

### `sources` (Subscriptions)

Each element of the `sources` array describes a subscription source:
- `id` (alias `tag`) - unique source identifier;
- `url` - download URL or local path;
- `refresh` (alias `interval`) - refresh interval;
- `include` / `exclude` - filter string or array of strings (array elements are automatically joined with `|`);
- `group` - `true` by default (creates a group from the fetched nodes).

In `upstreams[].members`, nodes from a subscription can be referenced as `source:<id>` (or directly by `<id>`).

### `listeners` (Inbound Connections)

Each element of the `listeners` array supports all parameters of the corresponding [inbound](inbounds/README.md), plus `tachyon/v1` shortcuts:
- `id` - converted to `tag`.
- `listen: "addr:port"` or standalone `port` - automatically split into `listen` and `listen_port` (IPv6 addresses like `[::]:7893` or `:7893` are supported).
- `sniff: true` - automatically prepends `{ "inbound": "<id>", "action": "sniff" }` to routing rules (if a global `sniff` rule is not already defined).
- `tls`: `enabled` defaults to `true`; short keys `sni` (`server_name`), `cert` (`certificate_path`), `key` (`key_path`), `fingerprint` (automatically enables `utls.enabled: true`), `use` (reference to `profiles.tls`), and `reality` (automatically sets `reality.enabled: true`) are available.
- `transport.use` - attaches a profile from `profiles.transport`.

### `upstreams` (Outbound Nodes, Groups, and Endpoints)

In `tachyon/v1`, all outbound proxies, load balancers, chains, and tunnel endpoints (`wireguard`/`awg`, `tailscale`, `openvpn-client`, `openconnect` in system tunnel mode) are declared in a single `upstreams` list:

- **Direct URI import**: if `type` is omitted (or `type: uri`), you can specify `uri: "vless://..."` (or another supported link) - node fields are extracted from the URI, and remaining YAML keys supplement or override them.
- **Field shortcuts**:
  - `id` → `tag`;
  - `via` → `detour`;
  - `port` → `server_port`;
  - `server: "host:port"` (including `[ipv6]:port`) → split into `server` and `server_port`;
  - `flow: vision` → `flow: xtls-rprx-vision`;
  - `members` → `outbounds` (prefix `source:<id>` expands to `<id>`);
  - `probe: { url, interval, tolerance, ... }` → mapped to group probe parameters;
  - `mux` (supports `use: <name>` and automatically enables `enabled: true`) → `multiplex`;
  - `dial` / `desync` → expanded from `profiles.dial` / `profiles.desync`;
  - `tls` / `transport` → support `use` and all `normalize_tls` shortcuts.
- **`type` aliases**:

| Type in `tachyon/v1` | Target Core Type |
|---|---|
| `select` | `selector` |
| `auto` | `urltest` |
| `fallback` | `urltest` (`mode: "failover"`) |
| `balance` | `urltest` (`mode: "round_robin"`) |
| `priority` | `urltest` (`mode: "priority"`) |
| `awg` | `wireguard` |

- **Automatic classification into `endpoints`**: entries with `type: tailscale | openvpn-client`, `wireguard` (or `awg`) entries with `peers` / `address` / `local_address` / `private_key`, and `openconnect` entries with system-tunnel parameters (`system`, `name`, `udp_mapping`, `auth_group`, `token`, etc.) are automatically compiled as `endpoints`; all others compile as `outbounds`. `masque` entries with `uri` and client `openconnect` entries with `cookie` / `flavor` stay in `outbounds`.

### `dns`

- `servers[]`: support `id` (`tag`), `via` (`detour`), `dial`, `tls`, and compact `url:`:
  - `local`, `dhcp`, `fakeip`, `mdns` set the corresponding `type`;
  - `udp://`, `tcp://`, `tls://` (`dot://`), `https://` (`doh://`), `h3://` (`doh3://`), `quic://` (`doq://`), `tdns://` are automatically parsed into `type`, `server`, `server_port`, and `path`.
- `fakeip`: shorthand block `{ enabled: true, id: fakeip, cidr4: "198.18.0.0/15", cidr6: "fc00::/18" }`.
- `hosts`: dictionary of static records, automatically compiled into a `type: hosts` server.
- `default` (alias `final`): default DNS server.
- `cache`: boolean flag (`false` compiles to `disable_cache: true`).
- `rules`: DNS rules in the compact DSL or structured `when`/`to` format.

### `routing`, Rule Sets, and Compact DSL

- `default` (`final`), `default_resolver` (`default_domain_resolver`), and remaining fields of the `route` section (`auto_detect_interface`, `default_interface`, `default_mark`, `fullcone`, `smart_queue`).
- `rulesets`: can be specified as a list of objects or a map `tag: spec`:
  - `trs://<name>` expands to a remote binary `.trs` rule set;
  - `http://...` / `https://...` become `type: remote` (`source` format for `.json` or `binary` for others);
  - local paths become `type: local`;
  - when specifying an object, the `tag` field is populated from the map key.
- **Compact rule DSL** (a string of the form `"<predicates> -> <target>"`):
  - Predicates are joined with `&` or `+` (logical AND); values within a predicate are comma-separated `,` (for example, `"port:80,443"` or `"suffix:example.com,example.org"`).
  - Supported short predicate names: `ruleset` (`rule_set`), `suffix` (`domain_suffix`), `keyword` (`domain_keyword`), `regex` (`domain_regex`), `cidr` (`ip_cidr`), `src_cidr` (`source_ip_cidr`), `listener` (`inbound`), `src_port` (`source_port`), `ip_private` (valueless → `ip_is_private: true`), `src_ip_private` (valueless → `source_ip_is_private: true`), as well as any standard matcher keys (`protocol`, `domain`, `network`, `port`, `clash_mode`, `process_name`, etc.).
  - Targets after `->`: in routing - `reject`, `hijack-dns`, `sniff`, `resolve` (compiled into `action`) or an outbound tag (`outbound`); in DNS - `reject` (`action`) or a DNS server tag (`server`).
- **Structured rules**: an object with fields `when` (supports logical blocks `any`, `all`, `not`, aliases `ruleset`, `cidr`, `src_cidr`, `listener`, `ip_private`, `src_ip_private`, and `device` by IP, CIDR, MAC address, or hostname), `match` (DSL condition string without `->`), and `to` (target/action).

### `system`

Groups system configuration sections supported in `tachyon/v1`:
- `system.ntp` -> `ntp`;
- `system.http_clients` -> `http_clients`.

The `certificate`, `network_namespaces`, `services`, and `lx` sections are Legacy JSON root sections only and are not compiled from `system` in `tachyon/v1`.

---

## Overlays (`--overlay`) and Standard Input (`-c -`)

Validation (`check`), reload preview (`reload-preview`), and startup (`run`) support:
- **`--overlay <path>`** (or `--overlay=<path>`): overlays an additional YAML/JSON file on top of the main config. Plain objects are merged recursively, while lists `listeners`, `upstreams`, `sources`, and `servers` are merged by `id` (or `tag`) - allowing you to keep the base config on flash storage while placing dynamic subscription nodes, temporary routes, and toggles in `tmpfs`.
- **`-c -`**: reads configuration from standard input (`stdin`), such as from a generator pipeline.
- **`-C <dir>`**: loads and merges all `.yaml`, `.yml`, and `.json` files from a directory in alphabetical order.

---

## Direct Execution of Clash / Mihomo YAML Profiles

The core can run Clash / Mihomo format profiles directly without prior manual conversion (`tachyon-core check -c clash.yaml` and `tachyon-core run -c clash.yaml`):

- **Automatic inbound ports**:
  - `mixed-port`: `mixed` inbound (`mixed-in`);
  - `socks-port`: `socks` inbound (`socks-in`);
  - `port`: `http` inbound (`http-in`);
  - `tproxy-port`: `tproxy` inbound (`tproxy-in`, listens on `::`).
  - Listen address for `mixed`/`socks`/`http`: `0.0.0.0` when `allow-lan: true`, otherwise `127.0.0.1`.
- **Proxies and groups**: imports `proxies` (placing tunnel nodes into `endpoints`), `proxy-groups` (selectors, urltests, fallback, load balancing), `rules` (`DOMAIN`, `DOMAIN-SUFFIX`, `DOMAIN-KEYWORD`, `DOMAIN-REGEX`, `IP-CIDR`, `IP-CIDR6`, `SRC-IP-CIDR`, `DST-PORT`, `SRC-PORT`, `NETWORK`, `PROCESS-NAME`, `MATCH`), `sniffer` settings (IP and domain exclusions), and `dns` (`nameserver`, `default-nameserver`, `enhanced-mode: fake-ip`, `fake-ip-range`, `fake-ip-range6`).
- Supports YAML anchors and merges (`&anchor`, `*alias`, `<<:`), as well as `--overlay` layering.

Working example: [`09-clash-profile-direct.yaml`](../../06-examples/09-clash-profile-direct.yaml).

---

## CLI Commands for `tachyon/v1`

Core `tachyon-core` commands for validating, running, and inspecting reloads of YAML/JSON configurations:

```bash
# Validate syntax, profiles, and semantics (with --overlay support)
tachyon-core check -c /etc/tachyon/config.yaml --overlay /tmp/tachyon/override.yaml

# Start the core with a tachyon/v1 config and optional overlay
tachyon-core run -c /etc/tachyon/config.yaml --overlay /tmp/tachyon/override.yaml

# Read configuration from stdin or load a directory of configs (01..09.yaml)
tachyon-core check -c - < /etc/tachyon/config.yaml
tachyon-core run -C /etc/tachyon/conf.d

# Compute a reload plan between two configuration files (JSON report)
tachyon-core reload-plan -c /etc/tachyon/active.yaml -n /etc/tachyon/new.yaml

# Preview whether hot reload is possible without dropping active connections
tachyon-core reload-preview --current /etc/tachyon/active.yaml /etc/tachyon/new.yaml
```

> Note: an automatic migration helper from Legacy JSON to `tachyon/v1` (`migrate_legacy_json_to_tachyon_v1`) currently exists in the `core-config` Rust crate.

Working example of a `tachyon/v1` configuration: [`08-tachyon-v1-router.yaml`](../../06-examples/08-tachyon-v1-router.yaml).
