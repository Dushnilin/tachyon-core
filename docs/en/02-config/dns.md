# `dns` Section

> **Language:** [Русский](../../02-config/dns.md) · **English**

The `dns` section configures the built-in DNS resolver of `tachyon-core` (`v0.7.7`): the list of servers, query routing and filtering rules, caching, FakeIP pools, optimistic caching, and fastest-IP selection. If the `dns` section is omitted, the core uses the OS system resolver.

When two or more servers are present in `dns.servers`, you must explicitly specify either `routing.default_resolver` (`route.default_domain_resolver` in Legacy JSON) or `domain_resolver` on every upstream (except `block`), otherwise `tachyon-core check` fails with an error.

---

## Global Fields of the `dns` Section

In native [`tachyon/v1` YAML](tachyon-v1-yaml.md), the `dns` section supports concise aliases and helper blocks (`default` instead of `final`, `cache: false` instead of `disable_cache: true`, `fakeip`, `hosts`, and the compact rule DSL).

| Field | Type | Default | Description |
|---|---|---|---|
| `servers` | `array<object>` | *(required)* | List of DNS servers (in `tachyon/v1` YAML, entries use `id:` and `url:` or an explicit `type` field). |
| `fakeip` | `object` | - | `tachyon/v1` shorthand to declare a FakeIP pool (`enabled`, `id`, `cidr4`, `cidr6`) without a separate `type: fakeip` entry in `servers`. |
| `hosts` | `object` | - | `tachyon/v1` shorthand for a static `{"domain": "IP" \| ["IP1", ...]}` mapping (automatically creates a `type: hosts` server). |
| `rules` | `array<string \| object>` | `[]` | Sequential list of rules for processing DNS requests and responses (compact string DSL, structured `when`/`to` rules, or classic rule objects). |
| `default` (`final`) | `string` | ID of the first server in `servers` | Default DNS server identifier (`id` / `tag`) for queries matching no rule. The default server **cannot** have type `fakeip`. |
| `strategy` | `string` | `""` (`as_is`) | Global address family selection strategy: `""`, `"as_is"`, `"prefer_ipv4"`, `"prefer_ipv6"`, `"ipv4_only"`, `"ipv6_only"`. |
| `timeout` | `Duration` | `"5s"` | Default DNS query timeout for all servers (overridden by a server's own `timeout` field). |
| `cache` / `disable_cache` | `bool` | `cache: true` (`disable_cache: false`) | Controls DNS response caching (`cache: false` in `tachyon/v1` equals `disable_cache: true`). Conflicts with `optimistic`. |
| `disable_expire` | `bool` | `false` | Disables TTL-based expiration of cache entries. Conflicts with `optimistic`. |
| `cache_capacity` | `int` | adaptive by RAM (minimum `1024`) | Maximum number of entries in the segmented LRU DNS cache (smaller values are raised to `1024`). |
| `independent_cache` | `bool` | `false` | Deprecated field; accepted by the schema, logs a warning when `true` and is ignored (the internal cache is isolated by server identifier and query parameters). |
| `reverse_mapping` | `bool` | `false` | Enables `IP -> domain` reverse mapping (1024-entry LRU) from `A`/`AAAA`/`HTTPS`/`SVCB` responses, allowing routing rules to recover the domain name for IP-based connections. |
| `client_subnet` | `IP \| CIDR` | - | Global EDNS0 Client Subnet (ECS) prefix added to outbound queries (for example, `"1.2.3.0/24"` or `"2001:db8::/56"`). |
| `optimistic` | `bool \| object` | `false` | Optimistic cache: immediately returns an expired response within a window and triggers a background refresh. Accepts `bool` (`true` -> `"72h"` / `3d` window) or an object `{ enabled: bool, timeout: Duration }`. Incompatible with `disable_cache: true` (`cache: false`) and `disable_expire: true`. |
| `serve_stale` | `bool \| object` | `false` | Serves stale cache entries when the upstream DNS server is unreachable (RFC 8767). Accepts `bool` (default window `7d`) or an object `{ enabled: bool, timeout: Duration }` (alias `max_stale` is allowed). |
| `fastest_ip` | `bool \| object` | `false` | Actively probes TCP reachability of returned IPs and moves the fastest IP to the front of the DNS response (results cached for 5 minutes). Accepts `bool` or an object `{ enabled: bool, timeout: Duration (default "200ms"), port: uint16 (default 443) }`. |

---

## DNS Server Types (`dns.servers[]`)

The legacy server format using an `address` string (without a `type` or `url` field, such as `"address": "udp://1.1.1.1"` or `"rcode://refused"`) has been removed and is rejected with `legacy DNS server formats are deprecated and removed in tachyon-core, use typed DNS server objects instead`.

In `tachyon/v1` YAML, the concise `url:` field automatically expands into `type`, `server`, `server_port`, and `path`:
- `local`, `dhcp`, `fakeip`, `mdns` set the corresponding `type`;
- `udp://`, `tcp://`, `tls://` (`dot://`), `https://` (`doh://`), `h3://` (`doh3://`), `quic://` (`doq://`), `tdns://` extract the transport type, host, port, and path (for example, `https://1.1.1.1/dns-query`).

### Common Fields of All DNS Servers

Each object in `dns.servers[]` supports:

| Field | Type | Default | Description |
|---|---|---|---|
| `id` (`tag`) | `string` | *(required for `run`)* | Unique DNS server identifier. |
| `url` | `string` | - | `tachyon/v1` shorthand (`local`, `https://1.1.1.1/dns-query`, `tls://dns.quad9.net:853`, etc.), expanded into `type`, `server`, `server_port`, and `path`. |
| `type` | `string` | *(required if `url` is omitted)* | DNS transport type (see list below). |
| `via` (`detour`) | `string` | - | Upstream identifier for tunneling DNS queries. |
| `dial` | `string \| object` | - | Reference to `profiles.dial.<name>` or inline dialer parameters. |
| `tls` | `object` | - | TLS parameters (in `tachyon/v1`, supports `use`, `sni`, `fingerprint`). |
| `timeout` | `Duration` | `dns.timeout` (`"5s"`) | Per-server query timeout. |
| *(dialer fields)* | - | - | All fields of the [dialer](common-objects.md#dialer-object-outbound-connection-parameters) object, including `via` / `detour`, `bind_interface`, `routing_mark`, `domain_resolver`, `domain_strategy`, `connect_timeout`, etc. |

### Summary of Supported `dns.servers[].type` Values

| `type` | Status | Default Port | Additional Fields | Purpose |
|---|---|---|---|---|
| `udp` | Works | `53` | `server`, `server_port` | Classic DNS over UDP. |
| `tcp` | Works | `53` | `server`, `server_port` | DNS over TCP. |
| `tls` | Works | `53` *(explicit `853` recommended)* | `server`, `server_port`, `tls` | DNS over TLS (DoT). TLS is enabled automatically even if the `tls` block is omitted. |
| `https` | Works | `443` | `server`, `server_port`, `tls`, `path`, `method`, `headers` | DNS over HTTPS (DoH, HTTP/2 with connection pool). Default `path` is `"/dns-query"`. |
| `quic` | Works | `853` | `server`, `server_port`, `tls` | DNS over QUIC (DoQ, RFC 9250, ALPN `doq`). |
| `h3` | Works | `443` | `server`, `server_port`, `tls`, `path`, `method`, `headers` | DNS over HTTP/3 (DoH over QUIC, ALPN `h3`). Requires `server` / `tls.server_name` (`sni`) or `tls.insecure: true`. |
| `hosts` | Works | - | `path`, `predefined` | Static resolution from hosts files and the built-in `predefined` table. |
| `fakeip` | Works | - | `inet4_range`, `inet6_range` | Issues virtual IP addresses from dedicated CIDR pools with reverse mapping. |
| `local` | Works | - | `prefer_go`, `neighbor_domain` | OS system resolver + optional answers from local neighbor tables (`routing.find_neighbor`). |
| `dhcp` | Works | - | `prefer_go`, `neighbor_domain`, `interface` | Uses DNS servers obtained via DHCP (optionally specifying an interface). |
| `mdns` | Works | - | `prefer_go`, `neighbor_domain`, `interface` | Multicast DNS (RFC 6762, 1 s timeout) on selected or all network interfaces. |
| `resolved` | Works (Linux only) | `53` | `service`, `accept_default_resolvers` | Local `systemd-resolved` stub resolver (rejected at `check` outside Linux). |
| `tailscale` | Works | - | `endpoint`, `accept_default_resolvers`, `accept_search_domain` | MagicDNS and split DNS of a connected `tailscale` upstream (`endpoints[]` in Legacy JSON). |
| `group` | Works | - | `servers`, `mode`, `error_ttl`, `win_ttl`, `hosts` | Failover and load-balancing group over multiple DNS servers. |
| `openvpn` | `check` only | - | `endpoint`, `accept_default_resolvers`, `accept_search_domain` | Validated by the schema (requires non-empty `endpoint`); during `run` in v0.7.7 returns an unsupported transport error. |
| `openconnect` | `check` only | - | `endpoint`, `accept_default_resolvers`, `accept_search_domain` | Validated by the schema (requires non-empty `endpoint`); during `run` in v0.7.7 returns an unsupported transport error. |

Note: there is no separate `rcode` server type; synthetic responses (`NXDOMAIN`, `REFUSED`, `NOERROR`, `A`/`AAAA` record overrides, etc.) are configured via `dns.rules[]` with `action: predefined` or `action: reject` (or `-> reject` in DSL).

---

### Specialized DNS Server Details

#### `hosts`

| Field | Type | Default | Description |
|---|---|---|---|
| `path` | `Listable<string>` | `/etc/hosts` (Unix) or `C:\Windows\System32\drivers\etc\hosts` (Windows) | Path or list of paths to hosts-format files (re-read on mtime/size changes at most once every 5 s). |
| `predefined` | `object` | `{}` | Map `{"domain": "IP" \| ["IP1", "IP2"]}`. Takes precedence over files in `path`. |

#### `fakeip`

At least one of the ranges (`inet4_range` / `cidr4` or `inet6_range` / `cidr6`) must be specified. Cannot act as the default server (`dns.default` / `dns.final` or the first server when `default` is omitted). When `state.persist: [fakeip]` (`experimental.cache_file.store_fakeip` in Legacy JSON) is enabled, mappings persist across restarts in the `.volatile` sidecar.

| Field | Type | Default | Description |
|---|---|---|---|
| `inet4_range` (`cidr4` in `dns.fakeip`) | `CIDR` | - | IPv4 CIDR pool for FakeIP allocation, prefix length `/0`..`/30` (typically `"198.18.0.0/15"`). |
| `inet6_range` (`cidr6` in `dns.fakeip`) | `CIDR` | - | IPv6 CIDR pool for FakeIP allocation, prefix length `/0`..`/125` (typically `"fc00::/18"`). |

#### `local`, `dhcp`, `mdns`

| Field | Type | Default | Description |
|---|---|---|---|
| `prefer_go` | `bool` | `false` | Schema compatibility field. |
| `neighbor_domain` | `Listable<string>` | `[]` | Domain suffixes for local hosts from the neighbor table (every entry **must** begin with a dot, for example `".lan"`). |
| `interface` | `Listable<string>` | - | Network interface name or list (for `dhcp` and `mdns`). |

#### `tailscale` / `resolved`

| Field | Type | Default | Description |
|---|---|---|---|
| `endpoint` | `string` | *(required for `tailscale`)* | Identifier (`id` / `tag`) of a `upstreams[]` (`endpoints[]` in Legacy JSON) entry of type `tailscale`. |
| `service` | `string` | - | `resolved` service name (only for `type: "resolved"`). |
| `accept_default_resolvers` | `bool` | `false` | Allows falling back to default resolvers provided by tailnet / systemd-resolved. |
| `accept_search_domain` | `bool` | `false` | Accept tailnet search domains (for `tailscale`). |

#### `group`

Combines multiple DNS servers behind a single identifier with error and win tracking.

| Field | Type | Default | Description |
|---|---|---|---|
| `servers` | `Listable<string>` | *(required)* | Non-empty list of unique member server identifiers (a group cannot reference itself). |
| `mode` | `string` | `"stable"` | Operating mode: `"stable"` (selects in given priority order and automatically returns to the first available server after `error_ttl`), `"fastest"` (selects the fastest server for `win_ttl`), `"parallel"` (queries in parallel and returns the first successful response). On a hot reload without `dns` changes, the currently selected server and error statistics are preserved. |
| `error_ttl` | `Duration` | `"2m"` | Lifetime of a member error record (timeout, network error, `SERVFAIL`). |
| `win_ttl` | `Duration` | `"5m"` | Winner hold duration in `"fastest"` mode (ignored with a warning in other modes). |
| `hosts` | `Listable<string> \| object` | - | Local overrides checked before network members: either a map `{"domain": "IP" \| ["IP1", ...]}` or identifier(s) of `hosts`-type DNS servers (cannot reference the group itself). |

---

## DNS Rules (`dns.rules[]`)

Rules are evaluated top-to-bottom until a terminal action (`route`, `reject`, `respond`, `predefined`) matches. The `route-options` and `evaluate` actions modify the context and continue evaluating subsequent rules.

In `tachyon/v1` YAML, rules can be written in any of three formats:
- **Compact DSL** string: `"suffix:.local,.lan -> dns-local"`, `"ruleset:ads -> reject"` (shorthand predicates: `ruleset`, `suffix`, `keyword`, `regex`, `cidr`, `src_cidr`, `listener`, `src_port`, `ip_private`, `src_ip_private`, plus all standard matchers).
- **Structured rule** with `when:` / `match:` and `to:`: `to: dns-fakeip` or `to: reject` (supports extra fields such as `rewrite_ttl: 1`).
- **Classic object** with standard matcher and action keys (`action`, `server`, `type: logical`).

### Matching Conditions (`dns.rules[]` matchers)

Within a single rule, all specified conditions combine with logical **AND**, while elements within a single list combine with logical **OR**.

| Field | Type | Description |
|---|---|---|
| `type` | `string` | `""` / `"default"` (standard rule) or `"logical"` (composite rule with `mode: "and" \| "or"` and a `rules` array). |
| `mode` | `string` | For `type: "logical"`: `"and"` or `"or"`. |
| `rules` | `array<object>` | For `type: "logical"`: nested condition rules. |
| `invert` | `bool` | Inverts the evaluation result of the rule's conditions. |
| `inbound` (`listener` in `tachyon/v1`) | `Listable<string>` | Listener identifier (for example, `"tun-in"`). |
| `network` | `Listable<string>` | Query transport (`"udp"`, `"tcp"`). |
| `query_type` | `Listable<string \| uint16>` | DNS record type: name (`"A"`, `"AAAA"`, `"HTTPS"`, `"SVCB"`, `"TXT"`, `"MX"`, `"PTR"`, `"CNAME"`, `"SRV"`, etc.) or numeric code `0..65535`. |
| `domain` | `Listable<string>` | Exact domain name match (case-insensitive). |
| `domain_suffix` (`suffix` in DSL) | `Listable<string>` | Matches the domain or any of its subdomains. |
| `domain_keyword` (`keyword` in DSL) | `Listable<string>` | Substring match in the domain name. |
| `domain_regex` (`regex` in DSL) | `Listable<string>` | Regular expression (RE2 syntax). Compiled and validated during `check`. |
| `rule_set` (`ruleset` in `tachyon/v1`) | `Listable<string>` | Identifier(s) of rule sets from `routing.rulesets` (`route.rule_set` in Legacy JSON). |
| `ip_cidr` (`cidr` in `tachyon/v1`) | `Listable<CIDR>` | IP address match in the DNS response (applied after `evaluate` or with `match_response: true`). |
| `ip_is_private` (`ip_private` in `tachyon/v1`) | `bool` | Private/reserved IP in the response. |
| `ip_accept_any` | `bool` | Matches when any IP response is present. |
| `match_response` | `bool \| string` | Switches the rule to match against an already-obtained response (from `evaluate`). |
| `source_ip_cidr` (`src_cidr` in `tachyon/v1`) | `Listable<CIDR>` | Client source IP/CIDR. |
| `source_ip_is_private` (`src_ip_private` in `tachyon/v1`) | `bool` | Client source IP belongs to a private network. |
| `source_mac_address` | `Listable<string>` | Client MAC address (requires `routing.find_neighbor`). |
| `source_hostname` | `Listable<string>` | Client DHCP hostname (requires `routing.find_neighbor`). |
| `time_window` | `Listable<string>` | Rule active schedule (format `[days] HH:MM-HH:MM [timezone]`, detailed in [route-and-rulesets.md](route-and-rulesets.md#time_window-format)). |
| `preferred_by` | `Listable<string>` | Identifier(s) of servers/upstreams preferring the domain (for example, `tailscale` with `accept_default_resolvers` or `hosts`). |
| `dns_server_address` | `Listable<CIDR> \| object` | Match by DNS server address (`"1.1.1.1/32"` or `{"tag": ["100.100.100.100"]}`). |
| `dns_search_domain` | `Listable<string> \| object` | Match by DNS search domain (`["corp.local"]` or `{"tag": "ts.net"}`). |
| `clash_mode` | `Listable<string>` | Current Clash mode (`"rule"`, `"global"`, `"direct"`). |
| `auth_user`, `outbound`, `ip_version`, `port`, `port_range`, `source_port`, `source_port_range`, `protocol`, `process_name`, `process_path`, `process_path_regex`, `package_name`, `package_name_regex`, `user`, `user_id`, `interface_address`, `network_interface_address`, `default_interface_address`, `network_type`, `network_is_expensive`, `network_is_constrained`, `wifi_ssid`, `wifi_bssid`, `query_client_subnet`, `query_dnssec`, `rule_set_ip_cidr_accept_empty`, `rule_set_ip_cidr_match_source`, `rule_set_ipcidr_match_source`, `speculative`, `geoip`, `geosite`, `source_geoip` | - | Additional fields accepted by the DNS rule validation schema for profile compatibility. |

### Rule Actions (`dns.rules[].action`)

| `action` | Required and Optional Fields | Description |
|---|---|---|
| `route` *(default if `action` is omitted)* | `server` (`to` in `tachyon/v1`) *(required)*, `strategy`, `disable_cache`, `disable_optimistic_cache`, `rewrite_ttl`, `client_subnet`, `remove_client_subnet` | Routes the query to the specified DNS `server` and returns the result to the client. |
| `route-options` | `strategy`, `disable_cache`, `disable_optimistic_cache`, `rewrite_ttl`, `client_subnet`, `remove_client_subnet` | Applies resolution modifiers (`rewrite_ttl`, `disable_cache`, `strategy`, ECS) and continues evaluating subsequent rules. |
| `evaluate` | `server` *(required)*, `strategy`, `disable_cache`, `rewrite_ttl`, `client_subnet`, `remove_client_subnet` | Executes the query via `server`, stores the response in the context, and continues evaluating rules (for response matching by rules with `ip_cidr` / `match_response`). |
| `respond` | - | Returns to the client the response obtained in a previous `evaluate` step. |
| `reject` | `method` (`"default"` -> `REFUSED`, `"drop"` -> silent drop; `"reply"` is forbidden in DNS rules), `no_drop` | Rejects the DNS query. |
| `predefined` | `rcode` / `response_rcode` (`NOERROR`, `SUCCESS`, `FORMERR`, `SERVFAIL`, `NXDOMAIN`, `NAMEERROR`, `NOTIMP`, `REFUSED`, `YXDOMAIN`, `YXRRSET`, `NXRRSET`, `NOTAUTH`, `NOTZONE`, or `0..255`), `answer` / `response_answer`, `ns` / `response_ns`, `extra` / `response_extra` | Returns a synthetic DNS response without network I/O. Records are specified as zone-format strings (`"*. 60 IN A 0.0.0.0"`), base64 wire format, or objects `{ name: "...", ttl: 60, value: "0.0.0.0" }`. |

Response modification and ECS fields in `route` / `route-options` / `evaluate`:
- `rewrite_ttl` (`uint32`): rewrites the TTL of all response records (in seconds).
- `disable_cache` (`bool`): do not read this response from or write it to the cache.
- `client_subnet` (`IP | CIDR`): overrides the EDNS0 Client Subnet for this query.
- `remove_client_subnet` (`bool`): strips the EDNS0 Client Subnet option from the outbound query.

---

## Example `dns` Section Configuration (`tachyon/v1`)

```yaml
dns:
  servers:
    - id: dns-local
      url: udp://192.168.1.1:53

    - id: dns-cf
      url: https://1.1.1.1/dns-query
      via: proxy-out

    - id: dns-quad9
      type: tls
      server: 9.9.9.9:853
      tls:
        sni: dns.quad9.net
      via: proxy-out

    - id: dns-remote
      type: group
      servers: [dns-cf, dns-quad9]
      mode: fastest
      error_ttl: 2m
      win_ttl: 5m
      hosts:
        router.local: 192.168.1.1

  fakeip:
    enabled: true
    id: dns-fakeip
    cidr4: 198.18.0.0/15
    cidr6: fc00::/18

  rules:
    - "suffix:.local,.lan -> dns-local"
    - query_type: [HTTPS, SVCB]
      domain_suffix: [ads.example.net]
      action: predefined
      rcode: NOERROR
    - domain_suffix: [tracker.example.org]
      time_window: "mon-fri 09:00-18:00 +03:00"
      action: reject
      method: default
    - match: "query_type:A,AAAA & listener:tun-in"
      to: dns-fakeip
      rewrite_ttl: 1

  default: dns-remote
  strategy: prefer_ipv4
  reverse_mapping: true
  optimistic:
    enabled: true
    timeout: 72h
  serve_stale: true
  fastest_ip:
    enabled: true
    timeout: 200ms
    port: 443
```
