# `routing` Section and Rule Sets (`rulesets`)

> **Language:** [Русский](../../02-config/route-and-rulesets.md) · **English**

The `routing` section in [`tachyon/v1` YAML](tachyon-v1-yaml.md) (`route` in Legacy JSON) for `tachyon-core` (`v0.7.7`) defines the traffic classification and routing pipeline: DNS hijacking, protocol inspection (`sniff`), forced name resolution (`resolve`), matching rules and rule sets (`rulesets` / `rule_set`), as well as global outbound interface settings, FullCone NAT, and interactive stream prioritization.

---

## Global Fields of the `routing` (`route`) Section

| Field (`tachyon/v1` / Legacy JSON) | Type | Default | Description |
|---|---|---|---|
| `rules` | `array<string \| object>` | `[]` | List of routing rules evaluated sequentially top-to-bottom (supports compact string DSL, structured `when`/`to` rules, and classic rule objects). |
| `default` (`final`) | `string` | first upstream | Default upstream identifier (`id` / `tag`) when no terminal rule matches. |
| `rulesets` (`rule_set`) | `object \| array<object>` | `{}` / `[]` | Rule set declarations (`inline`, `local`, `remote`, as well as shorthand strings `trs://<name>`, URLs, or local paths). |
| `auto_detect_interface` | `bool` | `false` | Automatically detects the outbound WAN interface from the OS routing table (Linux; disabled on Android to avoid conflicting with `VpnService.protect`). Lower priority than `default_interface`. |
| `default_interface` | `string` | - | Default outbound network interface for all `upstreams` without their own `bind_interface`. |
| `default_mark` | `uint32` | - | Default Linux routing mark (`SO_MARK`) for all outbound sockets without their own `routing_mark`. |
| `default_resolver` (`default_domain_resolver`) | `string \| object` | - | DNS server identifier (or object `{ server: "<id>", strategy: "...", timeout: "..." }`) for resolving server addresses in `upstreams[]`. Required when `dns.servers` has >= 2 servers and not every upstream defines its own `domain_resolver`. |
| `default_http_client` | `string` | - | Identifier of a named client from `system.http_clients` (`http_clients` in Legacy JSON) used by default when fetching remote rule sets. |
| `find_process` | `bool` | `false` | Enables local socket-owning process lookup for all connections (also activated automatically when any rule uses `process_*`, `user`, or `user_id`). |
| `find_neighbor` | `bool` | `false` | Enables collecting neighbor tables (ARP/NDP and DHCP leases) to resolve client MAC addresses and hostnames (activated automatically when rules use `source_mac_address`, `source_hostname`, or `device`). |
| `dhcp_lease_files` | `Listable<string>` | system paths | Custom paths to DHCP lease files (for example, `/tmp/dhcp.leases` on OpenWrt) for `find_neighbor`. |
| `fullcone` | `bool` | `false` | Globally enables FullCone NAT (EIM/EIF) for UDP sessions. |
| `udp_nat_mode` | `string` | `"default"` | Global UDP NAT mode: `"fullcone"`, `"full_cone"`, `"full-cone"`, `"eim_eif"`, `"endpoint_independent"`, `"symmetric"`, `"default"`. |
| `udp_fullcone_max_bindings` | `int` | `4096` | Maximum concurrent FullCone UDP bindings (`64..=65536`). |
| `smart_queue` | `bool \| object` | `false` | Prioritization of interactive streams over background bulk downloads (CAKE-lite). Accepts `bool` or an object: `enabled` (`bool`, default `true`), `bulk_threshold_bytes` (`uint64 >= 1024`, default `1048576` - 1 MiB), `interactive_max_packet_size` (`64..=16384`, default `1024`), `bulk_quantum_kib` (`4..=1024`, default `32`). |
| `override_android_vpn` | `bool` | `false` | Schema compatibility field for Android VPN. |
| `default_network_strategy` | `string` | - | Default network selection strategy (schema compatibility field). |
| `default_network_type` | `Listable<string>` | - | Default network types (schema compatibility field). |
| `default_fallback_network_type` | `Listable<string>` | - | Default fallback network types (schema compatibility field). |
| `default_fallback_delay` | `Duration` | - | Default fallback delay (schema compatibility field). |
| `interface_addresses` | `object` | - | Interface address map (schema compatibility field). |
| `lx_idle_suspend`, `lx_idle_suspend_reachable`, `lx_idle_teardown` | `Duration` | - | Deprecated aliases for `lx.wg.idle_suspend*` in Legacy JSON (emit a warning; a conflicting value with `lx.wg.*` raises an error). |
| `geoip`, `geosite` | `object` | - | Legacy GeoIP/GeoSite databases have been removed; using them in rules fails with an error. Use `rulesets` / `rule_set`. |

---

## Rule Matching (`routing.rules[]`)

In `tachyon/v1` YAML, routing rules support three interchangeable forms:

1. **Compact string DSL** (`"<predicates> -> <target>"`): predicates combine with `&` or `+` (logical AND), while values inside a predicate are comma-separated `,` (logical OR), for example `"ruleset:tunnel & port:80,443 -> proxy-out"` or `"ip_private -> direct"`. After `->`, specify an action (`reject`, `hijack-dns`, `sniff`, `resolve`) or an upstream `id`.
2. **Structured rule** (`when:` / `match:` and `to:`): the `when:` block supports nested logical groups `any:` (`or`), `all:` (`and`), and `not:`, as well as shorthand aliases (`ruleset`, `cidr`, `src_cidr`, `listener`, `ip_private`, `ip_local`, `src_ip_private`, `src_ip_local`, `device`). The `to:` field specifies the target upstream or action (`reject`, `hijack-dns`, `sniff`, `resolve`); additional option fields (`timeout`, `sniffer`, `tls_record_fragment`, etc.) are also accepted.
3. **Classic rule object**:
   - **Standard rule** (`type: "default"` or `type` omitted): all conditions listed in the object combine with logical **AND**; values inside each listable field combine with logical **OR**. Must contain at least one condition (besides `invert` and `type`).
   - **Logical rule** (`type: "logical"`): combines an array of nested `rules` using `mode: "and"` or `mode: "or"`. Nested rules are pure conditions and **cannot** contain action fields (`action`, `outbound`, `to`, `override_address`, `override_port`, `method`, `no_drop`, `sniffer`, `timeout`, `server`, `strategy`, `disable_cache`, `disable_optimistic_cache`, `rewrite_ttl`, `client_subnet`, `network_strategy`, `fallback_delay`, `udp_timeout`, `udp_connect`, `udp_disable_domain_unmapping`, `tls_fragment`, `tls_fragment_fallback_delay`, `tls_record_fragment`, `tls_spoof`, `tls_spoof_method`, `ips_excluded`, `ipsExcluded`, `domains_excluded`, `domainsExcluded`).

### Complete Table of `routing.rules[]` Matchers

| Field (and `tachyon/v1` alias) | Type | Description |
|---|---|---|
| `type` | `string` | `""` / `"default"` or `"logical"`. |
| `mode` | `string` | Logical rule mode: `"and"` or `"or"` (required when `type: "logical"`). |
| `rules` | `array<object>` | Non-empty array of nested condition rules (only when `type: "logical"`). |
| `invert` | `bool` | Inverts the final match result of the rule's conditions. |
| `inbound` (`listener`) | `Listable<string>` | Listener identifier (`listeners[].id`). |
| `ip_version` | `int` | Destination IP protocol version: `4` or `6`. |
| `network` | `Listable<string>` | Transport protocol: `"tcp"`, `"udp"`. |
| `auth_user` | `Listable<string>` | Authenticated listener user name (`users[].name` / `username`). |
| `protocol` | `Listable<string>` | Protocol detected by inspection (`sniff`): `"tls"`, `"http"`, `"quic"`, `"dns"`, `"stun"`, `"bittorrent"`, `"dtls"`, `"ssh"`, `"rdp"`, `"ntp"`. |
| `client` | `Listable<string>` | Client application identifier (if detected by inspection, such as a BitTorrent client). |
| `domain` | `Listable<string>` | Exact destination domain match (case-insensitive, empty strings forbidden). |
| `domain_suffix` (`suffix` in DSL) | `Listable<string>` | Matches the destination domain or its subdomains (empty strings forbidden). |
| `domain_keyword` (`keyword` in DSL) | `Listable<string>` | Substring match inside the destination domain. |
| `domain_regex` (`regex` in DSL) | `Listable<string>` | RE2 regular expression for the destination domain (validated during `check`). |
| `ip_cidr` (`cidr`) | `Listable<CIDR>` | Destination IP address or subnet (IPv4/IPv6). |
| `ip_is_private` (`ip_private`) | `bool` | `true` if the destination IP belongs to private/reserved ranges (RFC 1918, loopback, link-local, CGNAT, ULA, etc.). |
| `source_ip_cidr` (`src_cidr`) | `Listable<CIDR>` | Source (client) IP address or subnet. |
| `source_ip_is_private` (`src_ip_private`) | `bool` | `true` if the source IP is private. |
| `port` | `Listable<uint16>` | Exact destination port (`0..65535`). |
| `port_range` | `Listable<port_range>` | Destination port range formatted as `"start:end"` (for example, `"10000:20000"`, `":1024"`). |
| `source_port` (`src_port` in DSL) | `Listable<uint16>` | Exact source port. |
| `source_port_range` | `Listable<port_range>` | Source port range formatted as `"start:end"`. |
| `clash_mode` | `Listable<string>` | Current Clash API mode: `"rule"`, `"global"`, `"direct"`. |
| `rule_set` (`ruleset`) | `Listable<string>` | Reference to rule set tag(s) from `routing.rulesets` (`route.rule_set` in Legacy JSON). |
| `rule_set_ip_cidr_match_source` (`rule_set_ipcidr_match_source`) | `bool` | Matches IP entries in the referenced rule sets against the client source IP instead of the destination IP. |
| `process_name` | `Listable<string>` | Executable name of the socket-owning process (path basename). |
| `process_path` | `Listable<string>` | Full path to the process executable. |
| `process_path_regex` | `Listable<string>` | RE2 regular expression for the process path (validated during `check`). |
| `user` | `Listable<string>` | System username of the process owner. |
| `user_id` | `Listable<int32>` | Numeric UID of the process owner (`-1` is reserved as "unknown" and never matches). |
| `source_mac_address` | `Listable<string>` | Client MAC address (from `find_neighbor` neighbor table). |
| `source_hostname` | `Listable<string>` | Client hostname from DHCP leases (`find_neighbor`). |
| `device` *(inside `when`)* | `string` | Universal `tachyon/v1` matcher: IP/CIDR maps to `source_ip_cidr`, MAC address containing `:` maps to `source_mac_address`, and hostname maps to `source_hostname`. |
| `time_window` | `Listable<string>` | Rule active schedule (see section below). |
| `interface_address` | `object` | Map `{"<iface>": Listable<CIDR>}`: matches if the specified host interface has an address within the given CIDR. |
| `network_interface_address` | `object` | Map `{"<network_type>": Listable<CIDR>}`: matches by interface type (`wifi`, `ethernet`, etc.). |
| `default_interface_address` | `Listable<CIDR>` | Matches if the current default WAN interface has an address in the specified CIDR. |
| `preferred_by` | `Listable<string>` | Matches connections preferred by the listed `upstreams[]` identifiers (for example, `tailscale` subnets). |
| `dns_server_address` | `Listable<CIDR> \| object` | Matches the DNS server address (flat IP/CIDR list or map `{"<dns_id>": Listable<CIDR>}`). |
| `dns_search_domain` | `Listable<string> \| object` | Matches the DNS search domain (string list or map `{"<dns_id>": Listable<string>}`). |
| `package_name`, `package_name_regex`, `network_type`, `network_is_expensive`, `network_is_constrained`, `wifi_ssid`, `wifi_bssid` | - | Accepted by the validator for mobile profile compatibility; not matched at runtime on desktop/router OSes (always return `false` with a log warning). |

### `time_window` Format

The `time_window` matcher is supported in both `routing.rules[]` and `dns.rules[]`. Each string uses the syntax:

```text
[days] HH:MM-HH:MM [timezone]
```

- **`days`** (optional; defaults to all days): comma-separated list, `-` ranges supported:
  - English: `mon`/`monday`, `tue`/`tues`/`tuesday`, `wed`/`wednesday`, `thu`/`thur`/`thurs`/`thursday`, `fri`/`friday`, `sat`/`saturday`, `sun`/`sunday`;
  - Russian: `пн`, `вт`, `ср`, `чт`, `пт`, `сб`, `вс`;
  - numbers: `1` (Mon) .. `7` / `0` (Sun);
  - groups: `*`, `all`, `daily`, `everyday`, `weekdays`, `workdays`, `weekends`, `weekend`.
- **`HH:MM-HH:MM`** (required): time interval from `00:00` to `24:00`. If the start time is greater than the end time (for example, `"mon-fri 22:00-06:00"`), the interval automatically wraps past midnight.
- **`timezone`** (optional; defaults to `local`): `"local"`, `"UTC"`, `"GMT"`, `"Z"`, or a fixed offset `±HH` / `±HH:MM` / `UTC±HH` / `UTC±HH:MM` (within `-14:00` to `+14:00`).

---

## Rule Actions (`routing.rules[].action` / `to`)

Actions are divided into **intermediate** (`sniff`, `resolve`, `route-options`), which enrich metadata or modify parameters and pass control to the next rule, and **terminal** (`route`, `direct`, `bypass`, `reject`, `hijack-dns`), which terminate table traversal.

| `action` | Action Fields | Default | Description |
|---|---|---|---|
| `route` *(default)* | `to` / `outbound` *(required)* + all `route-options` fields | - | Routes the connection to the specified `upstreams[]` identifier (`outbounds` or `endpoints` in Legacy JSON). |
| `route-options` | `override_address` (`string`), `override_port` (`uint16`), `udp_timeout` (`Duration`), `udp_disable_domain_unmapping` (`bool`), `tls_fragment` (`bool`), `tls_fragment_fallback_delay` (`Duration`), `tls_record_fragment` (`bool`), `tls_spoof` (`string`), `tls_spoof_method` (`string`), `network_strategy` (`string`), `fallback_delay` (`Duration`), `udp_connect` (`bool`) | - | Applies routing options to the connection and continues rule evaluation. Note: `override_address` changes only the host (an embedded port in the string is ignored); `network_strategy`, `fallback_delay`, and `udp_connect` are schema-validated, but log a warning and are ignored at runtime. |
| `direct` | - | - | Direct outbound connection (equivalent to routing to `direct`). |
| `bypass` | `outbound` (optional) + `route-options` fields | - | Alternate routing action: when `outbound` is specified, sends traffic there with the applied options. |
| `reject` | `method` (`"default"`, `"drop"`, `"reply"`), `no_drop` (`bool`, forbidden when `method: "drop"`) | `method: "default"`, `no_drop: false` | Rejects the connection. In `"default"` mode, sends a rejection; if the threshold is exceeded (>50 triggers of the rule within 30 s), automatically escalates to `"drop"` (unless `no_drop` is `true`). `"drop"` silently discards packets/connections. |
| `hijack-dns` | - | - | Intercepts DNS traffic (TCP/UDP) and passes the query to the built-in `dns` service. |
| `sniff` | `sniffer` (`Listable<string>`), `timeout` (`Duration`), `ips_excluded` / `ipsExcluded` (`Listable<string>`), `domains_excluded` / `domainsExcluded` (`Listable<string>`) | `sniffer`: all; `timeout`: `"300ms"` | Inspects initial bytes of a stream/datagram, detecting `protocol` and destination `domain`. Allowed `sniffer` names: `"tls"`, `"http"`, `"quic"`, `"dns"`, `"stun"`, `"bittorrent"`, `"bittorrent-extended"`, `"dtls"`, `"ssh"`, `"rdp"`, `"ntp"`. `ips_excluded`/`domains_excluded` exclude specified IPs/domains from inspection or domain override. |
| `resolve` | `server` (`string`), `strategy` (`string`), `timeout` (`Duration`), `disable_cache` (`bool`), `rewrite_ttl` (`uint32`), `client_subnet` (`IP \| CIDR`), `disable_optimistic_cache` (`bool`) | - | Resolves the destination domain via DNS directly during routing so subsequent rules using `ip_cidr` / `ip_is_private` can match on the resulting IP. |

---

## Rule Sets (`routing.rulesets` / `route.rule_set`)

Rule sets extract large lists of domains, IP prefixes, and ports into separate inline, local, or HTTP/HTTPS-fetched sources. The same rule set can be used simultaneously in `routing.rules[]` and `dns.rules[]`.

In `tachyon/v1` YAML, `routing.rulesets` is most conveniently defined as a `<tag>: <spec>` mapping (with `tag` automatically inferred from the map key):
- `trs://<name>` expands to a remote `.trs` binary rule set (`type: remote`, `format: binary`);
- an `http://...` / `https://...` string becomes `type: remote` (`format: source` for `.json` or `binary` otherwise);
- a local path string becomes `type: local`;
- a full mapping (`inline`, `local`, `remote`) allows specifying all advanced options. A classic list of objects is also supported.

### Rule Set Types (`type`)

#### 1. `type: "inline"` (default when `type` is omitted)

| Field | Type | Default | Description |
|---|---|---|---|
| `type` | `string` | `"inline"` | Inline rule set. |
| `tag` | `string` | `rulesets` map key (or required in list) | Single tag (multiple tags are forbidden for `inline`). |
| `format` | `string` | `"source"` | Rule format (optional for `inline`). |
| `rules` | `array<object>` | *(required, non-empty)* | Array of headless rules (`HeadlessRule`, see below). |

#### 2. `type: "local"`

| Field | Type | Default | Description |
|---|---|---|---|
| `type` | `string` | `"local"` | Loads a rule set from a local file. |
| `tag` | `Listable<string>` | `rulesets` map key (or required in list) | Single tag or array of tags. With >= 2 tags, `path` must contain the `{tag}` placeholder (substituted for each tag). |
| `path` | `string` | *(required)* | Path to the local file (checked for existence and valid header/format during `check`). |
| `format` | `string` | inferred from file extension | File format: `"source"` (`.json`), `"binary"` (`.srs`), `"trs"` / `"tsr"` (`.trs` / `.tsr`, TSRS v2 binary format). If the extension is non-standard, `format` is required. |
| `mmap` | `bool` | `false` | Enables zero-copy memory mapping (`mmap`) of a `.trs` binary file. |
| `mode` | `string` | `"auto"` | Memory loading mode: `"auto"`, `"mmap"`, `"memory"`. |

#### 3. `type: "remote"`

| Field | Type | Default | Description |
|---|---|---|---|
| `type` | `string` | `"remote"` | Periodically fetches a rule set over HTTP/HTTPS. |
| `tag` | `Listable<string>` | `rulesets` map key (or required in list) | One or more tags. With >= 2 tags, `url` (and non-empty `initial_path`, if set) must contain the `{tag}` placeholder. |
| `url` | `string` | *(required)* | URL to fetch the rule set from (also supports `trs://<name>` in `tachyon/v1`). |
| `format` | `string` | inferred from URL extension (without query part) | `"source"` (`.json`), `"binary"` (`.srs`), `"trs"` / `"tsr"` (`.trs` / `.tsr`). |
| `initial_path` | `string` | - | Local file for immediate startup before the first network fetch finishes. |
| `update_interval` | `Duration` | `"24h"` | Update check interval (supports `ETag`). |
| `download_detour` | `string` | - | Upstream identifier through which the download is performed. |
| `http_client` | `string \| object` | `routing.default_http_client` | Identifier from `system.http_clients` (`http_clients` in Legacy JSON) or an inline HTTP client object (`url`, `headers`, `proxy`, `dialer`, `tls`, `idle_timeout`, `insecure`, `address_resolver`, `address_strategy`, `network`, `network_type`, `network_is_expensive`, `network_is_constrained` + `dialer` fields). |
| `mmap` | `bool` | `false` | Compiles and attaches the fetched set via a zero-copy `mmap` `.trs` file. |
| `mode` | `string` | `"auto"` | Storage mode: `"auto"`, `"mmap"`, `"memory"`. |
| `delta_update` | `bool` | `false` | Enables incremental binary delta updates. |
| `cache_interval` | `Duration` | - | Overrides the rule set cache refresh interval. |
| `cache_file` | `string` | `/tmp/tachyon-rulesets/<tag>.trs` (Unix) | Custom path to the local `.trs` cache (on Linux/OpenWrt, defaulting to `/tmp` prevents flash wear; when stored in `state` / `cache.db`, blobs larger than 64 KiB are written to `.trs` while only 48-byte metadata is stored in `cache.db`). |

Offline startup behavior: soft start is enabled by default (`TACHYON_RULESET_SOFT_START` != `"0"`/`"false"`/`"no"`): if a remote set is unavailable at startup, the core starts with an empty set and retries downloads on a stepped backoff schedule (1 s, 3 s, 5 s, 10 s, 20 s, 30 s).

### Rule Set File Formats

| Format | Extension | Characteristics |
|---|---|---|
| `source` | `.json` | JSON object `{"version": 1..5, "rules": [ ...HeadlessRule ]}`. |
| `binary` | `.srs` | Standard compressed sing-box binary rule-set container. |
| `trs` / `tsr` | `.trs`, `.tsr` | Native binary TSRS v2 format (magic header `TSRS`, version `2`), suitable for direct zero-copy `mmap` without unpacking into heap RAM. |

### Allowed `HeadlessRule` Fields

Used in `inline` rule sets and `source` (`.json`) files:

`type`, `query_type`, `network`, `domain`, `domain_suffix`, `domain_keyword`, `domain_regex`, `source_ip_cidr`, `ip_cidr`, `source_port`, `source_port_range`, `port`, `port_range`, `process_name`, `process_path`, `process_path_regex`, `package_name`, `package_name_regex`, `network_type`, `network_is_expensive`, `network_is_constrained`, `wifi_ssid`, `wifi_bssid`, `network_interface_address`, `default_interface_address`, `interface_address`, `preferred_by`, `dns_server_address`, `dns_search_domain`, `invert`.

---

## Example `routing` Section Configuration (`tachyon/v1`)

```yaml
routing:
  auto_detect_interface: true
  default_resolver: dns-local
  find_neighbor: true
  dhcp_lease_files:
    - /tmp/dhcp.leases
  fullcone: true
  udp_fullcone_max_bindings: 4096
  smart_queue:
    enabled: true
    bulk_threshold_bytes: 1048576
    interactive_max_packet_size: 1024
    bulk_quantum_kib: 32

  rulesets:
    local-corp:
      type: inline
      rules:
        - domain_suffix: [.corp.internal]
          ip_cidr: [10.20.0.0/16]

    geoip-private:
      type: local
      format: trs
      path: /etc/tachyon-core/rules/private.trs
      mmap: true
      mode: mmap

    tunnel-domains: trs://tunnel

    geosite-categories:
      type: remote
      tag: [geosite-category-a, geosite-category-b]
      format: binary
      url: https://rules.example.com/{tag}.srs
      download_detour: proxy-out
      update_interval: 24h
      mmap: true

  rules:
    - action: sniff
      sniffer: [tls, http, quic, dns]
      timeout: 300ms
      ips_excluded: [192.168.0.0/16]
    - "protocol:dns -> hijack-dns"
    - "ip_private -> direct"
    - when:
        all:
          - ruleset: [geosite-category-a]
          - time_window: "weekdays 09:00-19:00 +03:00"
      to: proxy-out
    - domain_suffix: [video.example.net]
      action: route-options
      tls_record_fragment: true
    - port: [443]
      network: udp
      action: reject
      method: drop

  default: direct
```
