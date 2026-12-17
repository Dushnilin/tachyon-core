# Reusable Configuration Objects

> **Language:** [Русский](../../02-config/common-objects.md) · **English**

Various sections of `tachyon-core` (`v0.7.7`) embed shared parameter sets. In native [`tachyon/v1` YAML](tachyon-v1-yaml.md), they are used in `listeners`, `upstreams`, `dns.servers`, and `system` (`ntp`, `http_clients`), and can also be extracted into reusable `profiles` templates (`listener`, `dial`, `tls`, `transport`, `mux`, `desync`). In Legacy JSON, these correspond to `inbounds`, `outbounds`, `endpoints`, `dns.servers`, `ntp`, and `http_clients`. Below is the complete specification of every reusable object.

---

## `listen` Object (Listening Parameters)

Embedded directly (at the top level of the object, without a wrapper) into all network inbound listeners (`listeners[]`, or `inbounds[]` in Legacy JSON): `mixed`, `http`, `socks`, `tproxy`, `ebpf`, `direct`, `vless`, `vmess`, `trojan`, `shadowsocks`, `shadowtls`, `anytls`, `naive`, `hysteria2`, `tuic`, `snell`, `mieru`, `mtproto`, `trusttunnel`, `openconnect`, `masque`, `fptn`, `tewfai`, `wdtt`.

In `tachyon/v1` YAML, a listener can use `id:` (instead of `tag:`), combine address and port in a single field (`listen: "[::]:443"` or `listen: 127.0.0.1:1080`, or specify `listen:` + `port:` / `listen_port:`), and extract shared presets into `profiles.listener.<name>` referenced via `use: <name>`.

| Field | Type | Default | Description |
|---|---|---|---|
| `listen` | `IP` (or `IP:port` in `tachyon/v1`) | - | Local IPv4 or IPv6 listen address (for example, `"127.0.0.1"`, `"0.0.0.0"`, `"::"`, or `"[::1]"`). In `tachyon/v1` YAML, also accepts an inline port such as `"[::]:443"`. |
| `listen_port` (`port` in `tachyon/v1`) | `uint16` | `0` | Listen port (`0..65535`). When `0`, the OS allocates an ephemeral port. |
| `ipv6_only` | `bool` | `false` | Enables `IPV6_V6ONLY` on an IPv6 socket (disallows accepting IPv4-mapped connections on `::`). |
| `bind_interface` | `string` | - | Network interface name to bind the listening socket to. |
| `routing_mark` | `FwMark` | - | Linux routing mark (`SO_MARK`, `uint32` or string with base prefix `0x`/`0o`/`0b`). |
| `reuse_addr` | `bool` | `false` | Sets `SO_REUSEADDR` / `SO_REUSEPORT` when binding the port. |
| `netns` | `string` | - | Tag, name, or path of a Linux network namespace (from `network_namespaces` in Legacy JSON). |
| `disable_tcp_keep_alive` | `bool` | `false` | Disables TCP keep-alive on accepted connections. |
| `tcp_keep_alive` | `Duration` | - | Idle time before the first keep-alive probe. |
| `tcp_keep_alive_interval` | `Duration` | - | Interval between subsequent keep-alive probes. |
| `tcp_fast_open` | `bool` | `false` | Enables TCP Fast Open (`TCP_FASTOPEN`) on the listening socket. |
| `tcp_multi_path` | `bool` | `false` | Enables Multipath TCP (`TCP_MPTCP_ENABLED`, Linux/Android only). |
| `udp_fragment` | `bool` | `false` | Allows fragmentation of outgoing UDP packets (when `false`, fragmentation is disabled). |
| `udp_timeout` | `Duration \| number` | `"2m"` (`120s`) | UDP session inactivity timeout (`Duration` string or number of seconds; on RAM-constrained devices may adapt automatically). |
| `detour` | `string` | - | Forwards inbound traffic directly to the specified identifier (`id` / `tag`) of another listener/upstream handler. |
| `proxy_protocol` | `bool` | `false` | Enables parsing HAProxy PROXY Protocol v1/v2 headers before the application-layer protocol. |
| `proxy_protocol_accept_no_header` | `bool` | `false` | When `proxy_protocol: true`, allows accepting connections without a PROXY header. |
| `fullcone` | `bool` | `false` | Enables FullCone NAT mode (Endpoint-Independent Mapping & Filtering) for UDP on this listener. |
| `udp_nat_mode` | `string` | `"default"` | UDP NAT mode: `"fullcone"`, `"full_cone"`, `"full-cone"`, `"eim_eif"`, `"endpoint_independent"`, `"symmetric"`, `"default"`. |
| `udp_fullcone_max_bindings` | `int` | `4096` | Limit on concurrent FullCone UDP bindings (`64..=65536`). |
| `filter` | `Listable<CIDR> \| object` | - | Client source IP/CIDR filter. Accepts a list of IP/CIDR entries with an optional `!` inversion prefix (for example, `["192.168.0.0/16", "!192.168.1.50/32"]`) or an object `{"allow" / "include": Listable<CIDR>, "deny" / "exclude": Listable<CIDR>}` (`allow`/`include` and `deny`/`exclude` pairs must not conflict). |
| `ips_excluded`, `ipsExcluded` | `Listable<string>` | - | IP/CIDR exclusions from protocol inspection (`sniff`): IP, CIDR, `"private"`, `"geoip:<code>"`, `"ext:<value>"` (`!` prefix supported; both spellings must not conflict). |
| `domains_excluded`, `domainsExcluded` | `Listable<string>` | - | Domains for which protocol inspection does not override the destination address (both spellings must not conflict). |

### Deprecated and Removed `listen` Fields

In `tachyon/v1` YAML, `sniff: true` on a `listeners[]` entry is a supported shorthand that automatically inserts a `sniff` rule at the top of `routing.rules`. All other legacy inbound fields (as well as `sniff` in Legacy JSON / compiled IR) are rejected by the validator with `legacy inbound fields are deprecated and removed in tachyon-core, use route rule actions instead`:

- `sniff` (in Legacy JSON): use a routing rule with `to: sniff` / `action: sniff` (or `sniff: true` in `tachyon/v1` `listeners[]`).
- `sniff_override_destination`: behavior is included in `sniff`.
- `sniff_timeout`: set via the `timeout` field in a `sniff` rule.
- `domain_strategy`: set via the `strategy` field in a `resolve` rule.
- `udp_disable_domain_unmapping`: set in a `route` or `route-options` rule.

---

## `dialer` Object (Outbound Connection Parameters)

Embedded directly into `upstreams[]`, `dns.servers[]`, `system.ntp`, `system.http_clients[]` (in Legacy JSON: `outbounds[]`, `endpoints[]`, `dns.servers[]`, `ntp`, `http_clients[]`, and `cloudflared`).

In `tachyon/v1` YAML, dialer fields can be placed inline on the object (using `via:` instead of `detour:`) or extracted into `profiles.dial.<name>` and attached via `dial: <name>` or `dial: { use: <name>, ... }`.

| Field | Type | Default | Description |
|---|---|---|---|
| `via` (`detour`) | `string` | - | Identifier (`id` / `tag`) of another upstream or endpoint through which the connection is established. Setting `via` / `detour` disables parallel Happy Eyeballs dialing. |
| `bind_interface` | `string` | - | Outbound network interface (`SO_BINDTODEVICE` on Linux/Android, `IP_BOUND_IF` on macOS/iOS, `IP_UNICAST_IF` on Windows). |
| `inet4_bind_address` | `IP` | - | Local source IPv4 address before connecting. |
| `inet6_bind_address` | `IP` | - | Local source IPv6 address (supports `%iface` zone for link-local). |
| `bind_address_no_port` | `bool` | `false` | Sets `IP_BIND_ADDRESS_NO_PORT` (Linux/Android only; causes an initialization error on other OSes). |
| `protect_path` | `string` | - | Unix socket path of an external helper to protect the file descriptor from VPN routing loops (Unix only). |
| `routing_mark` | `FwMark` | - | Outbound packet mark `SO_MARK` (Linux/Android only; a non-zero value on other OSes raises an error). |
| `reuse_addr` | `bool` | `false` | Sets `SO_REUSEADDR` on the outbound socket. |
| `netns` | `string` | - | Linux network namespace (tag from `network_namespaces`, name, or path). Ignored with a warning outside Linux. |
| `connect_timeout` | `Duration` | `"5s"` | TCP connection establishment timeout. |
| `tcp_fast_open` | `bool` | `false` | Enables TCP Fast Open on the outbound connection (disables parallel Happy Eyeballs dialing). |
| `tcp_multi_path` | `bool` | `false` | Enables Multipath TCP (`TCP_MPTCP_ENABLED`, Linux/Android only). |
| `disable_tcp_keep_alive` | `bool` | `false` | Disables TCP keep-alive on the outbound socket. |
| `tcp_keep_alive` | `Duration` | `"30s"` | Idle interval before the first keep-alive probe. |
| `tcp_keep_alive_interval` | `Duration` | `"15s"` | Interval between repeated keep-alive probes. |
| `udp_fragment` | `bool` | `false` | When `false`, sets UDP IP fragmentation prohibition (`IP_PMTUDISC_DONT` / DF); when `true`, allows fragmentation. |
| `domain_resolver` | `string \| object` | - | DNS server for resolving the `server` address of this upstream. Either a DNS server ID (`"dns-direct"`) or an object `{ server: "<id>", strategy: "<strategy>", timeout: "<Duration>" }`. Required on each upstream (except `block`) when `dns.servers` has >= 2 servers and `routing.default_resolver` (`route.default_domain_resolver` in Legacy JSON) is not set. |
| `domain_strategy` | `string` | `""` | Server domain name resolution strategy: `""`, `"as_is"`, `"prefer_ipv4"`, `"prefer_ipv6"`, `"ipv4_only"`, `"ipv6_only"`. |
| `fallback_delay` | `Duration` | `"300ms"` | Delay before launching a second attempt for the other IP family (RFC 6555 Happy Eyeballs). |
| `network_strategy` | `string` | `""` | Interface selection strategy: `""`, `"default"`, `"hybrid"`, `"fallback"`. Conflicts with `bind_interface`, `inet4_bind_address`, `inet6_bind_address`, and `tcp_fast_open`. Validated in the current build, but ignored at runtime with a warning. |
| `network_type` | `Listable<string>` | - | Allowed interface types: `"wifi"`, `"cellular"`, `"ethernet"`, `"other"`. Accepted by the validator, ignored at runtime with a warning. |
| `fallback_network_type` | `Listable<string>` | - | Fallback interface types (`"wifi"`, `"cellular"`, `"ethernet"`, `"other"`). Ignored at runtime with a warning. |
| `tcp_profile` | `string` | `""` (`"none"`) | Aligns L3/L4 TCP parameters (`IP_TTL`, `TCP_MAXSEG`, `SO_RCVBUF`) with the selected OS stack: `"auto"` (chosen from `tls.utls.fingerprint`), `"windows"` (`win`, `win11`: TTL 128, MSS 1460, RCVBUF 65535), `"macos"` (`darwin`, `mac`: TTL 64, MSS 1460, RCVBUF 131072), `"ios"` (`iphone`: TTL 64, MSS 1460, RCVBUF 65535), `"android"` (TTL 64, MSS 1460, RCVBUF 65535), `"linux"` (TTL 64, MSS 1460, RCVBUF 87380), `"none"`. |
| `ip_ttl` | `int` | - | Explicit override for IPv4 `IP_TTL` / IPv6 `IPV6_UNICAST_HOPS` (`1..=255`). Overrides `tcp_profile`. |
| `tcp_mss` | `int` | - | Explicit override for `TCP_MAXSEG` (`536..=65535`). Overrides `tcp_profile`. |
| `tcp_rcvbuf` | `int` | - | Explicit override for initial `SO_RCVBUF` (`4096..=16777216` bytes). Overrides `tcp_profile`. |
| `preconnect` | `any` | - | TCP preconnection parameters (allowed by the `dialer` schema). |
| `warm_pool` | `any` | - | Warm connection pool parameters (allowed by the `dialer` schema). |
| `fragment`, `tcp_fragment` | `bool \| object` | `false` | TCP fragmentation of initial segments (see table below). |
| `finalmask` | `object` | - | Packet post-processing pipeline (`tcp`, `udp`, `quicParams` / `quic_params`, see below). |

### `fragment` / `tcp_fragment` Parameters in `dialer`

Accepts `bool` (`true` enables fragmentation with defaults: lengths `10-50` bytes, delays `1-10` ms) or an object:

| Field | Type | Default | Description |
|---|---|---|---|
| `enabled` | `bool` | `true` (for object) | Enables fragmentation. |
| `packets` | `int \| string` | - | Which packets to fragment: `"tlshello"` / `"tls_hello"` (TLS ClientHello only), integer `>= 1`, or range `"1-3"` / `[1, 3]`. |
| `lengths`, `length` | `int \| string \| [int, int]` | `"10-50"` | Fragment size in bytes (`>= 1`, number or `"min-max"` range). |
| `delays`, `delay`, `interval` | `int \| Duration \| string` | `"1-10"` | Pause between fragments (milliseconds, `Duration`, or range `"5ms-15ms"` / `"5-15"`). |
| `max_split`, `maxSplit` | `int \| string \| [int, int]` | - | Maximum number of splits (`>= 0`). |

### `finalmask` Parameters in `dialer`

| Field | Type | Description |
|---|---|---|
| `tcp` | `object \| array<object>` | List of TCP processing stages. For `type: "fragment"` / `"tcp_fragment"`, parameters `packets`, `lengths`, `delays`, `max_split` can reside in the `settings` object or directly on the item. |
| `udp` | `object \| array<object>` | List of UDP processing stages (for example, `type: "udpHop"` / `"udp_hop"` with `settings.ports` and `settings.interval`, or QUIC-layer obfuscation for Hysteria2). |
| `quicParams`, `quic_params` | `object` | Additional QUIC-layer parameters. |

### `dialer` Example (with `profiles.dial` and `upstreams`)

```yaml
profiles:
  dial:
    wan-eth0:
      bind_interface: eth0
      connect_timeout: 5s
      tcp_fast_open: false
      tcp_profile: auto
      domain_resolver:
        server: dns-direct
        strategy: prefer_ipv4

upstreams:
  - id: proxy-out
    type: vless
    server: edge.example.com:443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    dial: wan-eth0
    fragment:
      packets: tlshello
      lengths: 10-20
      delays: 5-15
      max_split: 4
```

---

## `tls` Object (Client)

Used in upstreams (`upstreams[]`: `vless`, `vmess`, `trojan`, `http`, `anytls`, `shadowtls`, `naive`, `hysteria`, `hysteria2`, `tuic`, `masque`, `fptn`, `tewfai`, `trusttunnel`), DNS servers (`tls`, `https`, `quic`, `h3`), and `system.http_clients`. For `hysteria`, `hysteria2`, `tuic`, `anytls`, `naive`, and `shadowtls`, enabling TLS is mandatory.

In `tachyon/v1` YAML, a `tls:` block enables `enabled: true` automatically when omitted, supports `use: <name>` from `profiles.tls`, and provides shorthand aliases: `sni` (`server_name`), `cert` (`certificate_path`), `fingerprint` (enables `utls.enabled: true`), and `reality` (enables `reality.enabled: true`). Inline PEM uses `certificate:` / `key:`; file paths can use `cert:` / `certificate_path:` and `key:` (a string without `-----BEGIN` automatically maps to `key_path`) or `key_path:`.

| Field | Type | Default | Description |
|---|---|---|---|
| `enabled` | `bool` | `false` (`true` in `tachyon/v1` when `tls:` block is present) | Enables TLS. For DNS server types `tls`, `https`, `quic`, `h3`, automatically set to `true` when omitted. |
| `engine` | `string` | `""` | TLS engine selection: `""` / `"go"` (built-in pure-Rust stack), `"apple"` (macOS/iOS only), `"windows"` (Windows only). |
| `disable_sni` | `bool` | `false` | Do not send the SNI extension in ClientHello. Forbidden in combination with REALITY when `insecure: false`. |
| `server_name` (`sni` in `tachyon/v1`) | `string` | value of `server` | Hostname for SNI and certificate verification. If omitted (and `server` is empty), `insecure: true` is required. |
| `insecure` | `bool` | `false` | Disables server certificate chain and hostname verification. |
| `alpn` | `Listable<string>` | protocol-dependent | List of ALPN protocols (for example, `["h2", "http/1.1"]`). |
| `min_version` | `string` | `"1.2"` | Minimum TLS version. Validator allows `"1.0"`, `"1.1"`, `"1.2"`, `"1.3"`; connection engine supports `"1.2"` and `"1.3"`. |
| `max_version` | `string` | `"1.3"` | Maximum TLS version (`"1.0"`, `"1.1"`, `"1.2"`, `"1.3"`; engine supports `"1.2"` and `"1.3"`). |
| `cipher_suites` | `Listable<string>` | built-in set | List of allowed cipher suites (see list below). |
| `curve_preferences` | `Listable<string>` | - | Preferred key-exchange groups (case-insensitive): `"p256"`, `"p384"`, `"p521"`, `"x25519"`, `"x25519mlkem768"`. |
| `certificate` | `Listable<string>` | - | Inline root PEM certificate (conflicts with `certificate_public_key_sha256`). |
| `certificate_path` (`cert` in `tachyon/v1`) | `string` | - | Path to a root PEM certificate file (conflicts with `certificate_public_key_sha256`). |
| `certificate_public_key_sha256` | `Listable<bytes>` | - | SPKI pinning (SHA-256 of the certificate's public key): base64 string, 64-char hex (`sha256:` / `sha256/` / `pin-sha256:` / `pin-sha256=` prefixes allowed), or byte array. Works even when connecting by IP address without specifying `server_name` (`SNI`). |
| `certificate_sha256` | `Listable<string>` | - | SHA-256 pinning of the leaf DER certificate (hex or base64). Works even when connecting by IP address without `SNI`. |
| `client_certificate` | `Listable<string>` | - | Inline client PEM certificate for mTLS (must be specified together with `client_key` / `client_key_path`). |
| `client_certificate_path` | `string` | - | Path to the client PEM certificate for mTLS. |
| `client_key` | `Listable<string>` | - | Inline client private key for mTLS. |
| `client_key_path` | `string` | - | Path to the client private key file for mTLS. |
| `fragment` | `bool` | `false` | Enables fragmenting TLS ClientHello across multiple TCP segments. |
| `fragment_fallback_delay` | `Duration` | - | Fallback delay for fragmentation. |
| `record_fragment` | `bool` | `false` | Enables splitting TLS ClientHello across multiple TLS records. |
| `spoof` | `string` | - | Substitution domain name (must differ from `server_name`; requires TLS ClientHello with non-IP SNI). |
| `spoof_method` | `string` | `""` | Auxiliary packet transmission method (requires `spoof`): `"wrong-sequence"`, `"wrong-checksum"`, `"wrong-ack"`, `"wrong-md5"`, `"wrong-timestamp"`. |
| `kernel_tx` | `bool` | `false` | Offloads TLS transmission to the Linux kernel (kTLS). Raises a validation error outside Linux. |
| `kernel_rx` | `bool` | `false` | Offloads TLS reception to the Linux kernel (kTLS). Raises a validation error outside Linux. |
| `handshake_timeout` | `Duration` | `"10s"` | Outbound TLS handshake timeout (prevents hanging on unresponsive peers). |
| `verify_peer_cert_by_name` | `Listable<string>` | - | Additional allowed names for certificate verification (supports special value `"fromMitm"`). |
| `verify_peer_cert_in_names` | `Listable<string>` | - | Alternative spelling for the list of verified certificate names. |
| `utls` | `object` | - | TLS ClientHello fingerprint profile (see below). Required when using `reality` (in `tachyon/v1` YAML, can be enabled via `tls.fingerprint`). |
| `reality` | `object` | - | REALITY client parameters (see below). Conflicts with `ech`. |
| `ech` | `object` | - | Encrypted Client Hello parameters (RFC 9849, see below). |

Allowed `cipher_suites` values:
- `TLS_AES_128_GCM_SHA256`, `TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256`
- `TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256`, `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`
- `TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384`, `TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384`
- `TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256`, `TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256`
- `TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA`, `TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA`, `TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA`, `TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA`

### `tls.utls`

| Field | Type | Default | Description |
|---|---|---|---|
| `enabled` | `bool` | `false` | Enables ClientHello fingerprint emulation. On QUIC protocols (`hysteria`, `hysteria2`, `tuic`, `xhttp` with ALPN `h3`), uTLS is not applied and is ignored with a warning. |
| `fingerprint` | `string` | `"chrome"` | ClientHello profile identifier. |

Supported `tls.utls.fingerprint` values:

| Group | Values | Behavior |
|---|---|---|
| Chrome (base and variants) | `chrome`, `chrome_psk`, `chrome_pq`, `chrome_pq_psk` | Current Chrome template (including GREASE and hybrid `X25519MLKEM768` key share). |
| Chrome with extension shuffling | `chrome_psk_shuffle`, `chrome_padding_psk_shuffle` | Chrome template with randomized permutation of inner extensions (preserving boundary GREASE slots). |
| Other browsers and mobile OSes | `firefox`, `safari`, `edge`, `ios`, `android`, `360`, `qq` | Captured ClientHello profiles of the respective clients. |
| Randomized profiles | `random`, `randomized` | `random` picks one profile from the built-in pool for the lifetime of the run; `randomized` generates a random permutation of extensions and ciphers based on TLS 1.3. |

Go/Xray-style versioned names (`hellochrome_120`, `hellofirefox_120`, `hellosafari_16_0`, `helloandroid_11_okhttp`, `randomizedalpn`, `randomizednoalpn`) are also accepted and automatically normalized.

### `tls.reality` (Client)

Requires `utls: { enabled: true }` (or `fingerprint:` shorthand in `tachyon/v1`) and is incompatible with `ech: { enabled: true }`.

| Field | Type | Default | Description |
|---|---|---|---|
| `enabled` | `bool` | `false` (`true` in `tachyon/v1` when `reality:` block is present) | Enables REALITY on the client. |
| `public_key` | `string` | *(required)* | Server's 32-byte X25519 public key in raw URL-safe base64 (without `=`). |
| `short_id` | `string` | `""` | Hexadecimal identifier (even length, 0 to 16 hex characters, i.e., 0..8 bytes). |
| `key_share` | `string` | `""` | Key exchange mode: `""` (default), `"hybrid"`, or `"classical"`. |
| `support_x25519mlkem768`, `support-x25519mlkem768` | `bool` | `true` | Offers post-quantum hybrid key exchange `X25519MLKEM768` in ClientHello even if the base browser profile does not include it. |
| `spider_x`, `spiderX` | `string` | `""` | Client profile compatibility field (accepted by the validator). |

### `tls.ech` (Client)

| Field | Type | Default | Description |
|---|---|---|---|
| `enabled` | `bool` | `false` | Enables Encrypted Client Hello (RFC 9849). |
| `config` | `Listable<string>` | - | Inline ECHConfigList (base64 or PEM `-----BEGIN ECH CONFIGS-----`), or a DNS URI for automatically fetching the HTTPS record (`https://...`, `udp://...`, `tcp://...`, `tls://...`, `quic://...`, `h3://...`, `domain+https://...`, etc.). |
| `config_path` | `string` | - | Path to a local file containing ECHConfigList (PEM, base64, or binary wire format). |
| `query_server_name` | `string \| bool` | - | Domain name for querying the DNS `HTTPS` record (TYPE65) or `domain+<dns-uri>` specification. |
| `outer_sni`, `public_name` | `string` | - | Explicit override for the outer cleartext SNI (Outer ClientHello). |
| `auto_dns` | `bool` | `true` (if `config` is empty or a DNS URI is given) | Allows automatic retrieval of ECHConfigList via DNS. |
| `grease_fallback` | `bool` | `true` | Sends ECH GREASE when no valid ECH configuration is available. |
| `pq_signature_schemes_enabled` | `bool` | `false` | Schema compatibility field (validated as `bool`). |
| `dynamic_record_sizing_disabled` | `bool` | `false` | Schema compatibility field (validated as `bool`). |

---

## `tls` Object (Server)

Used on server `listeners[]` (`inbounds[]` in Legacy JSON): `mixed`, `http`, `vless`, `vmess`, `trojan`, `shadowsocks`, `anytls`, `naive`, `hysteria`, `hysteria2`, `tuic`, `masque`, `fptn`, `tewfai`, `trusttunnel`, `openconnect`. For `hysteria`, `hysteria2`, `tuic`, `naive`, enabling TLS is mandatory.

In `tachyon/v1` YAML, inline PEM uses `certificate` and `key` (string or list of PEM lines). File paths on disk can use `cert` / `certificate_path` and `key` (a string without `-----BEGIN` automatically maps to `key_path`) or `key_path` explicitly.

| Field | Type | Default | Description |
|---|---|---|---|
| `enabled` | `bool` | `false` (`true` in `tachyon/v1` when `tls:` block is present) | Enables server TLS. |
| `server_name` (`sni` in `tachyon/v1`) | `string` | - | Server name (for SNI matching). |
| `insecure` | `bool` | `false` | Allows omitting a certificate during `check` (ephemeral certificate); during `run`, the server requires an explicit certificate/key or `reality`. Conflicts with `acme` and `certificate_provider`. |
| `alpn` | `Listable<string>` | transport-dependent | Supported ALPNs. Automatically populated for `grpc`/`http`/`naive` (`h2`) and `xhttp` (`h2`, `http/1.1`). |
| `min_version` | `string` | `"1.2"` | Minimum TLS version. |
| `max_version` | `string` | `"1.3"` | Maximum TLS version. |
| `cipher_suites` | `Listable<string>` | built-in set | List of allowed cipher suites. |
| `curve_preferences` | `Listable<string>` | - | Preferred elliptic curves and PQ groups. |
| `certificate` | `Listable<string>` | - | Inline PEM certificate chain. |
| `certificate_path` (`cert` in `tachyon/v1`) | `string` | - | Path to a PEM certificate file. |
| `key` | `Listable<string>` | - | Inline PEM private key (or file path in `tachyon/v1` YAML). |
| `key_path` | `string` | - | Path to a PEM private key file. |
| `client_authentication` | `string` | - | Client certificate verification mode (mTLS). |
| `client_certificate` | `Listable<string>` | - | Inline trusted client CA certificates (PEM). |
| `client_certificate_path` | `string` | - | Path to a file of trusted client CA certificates. |
| `client_certificate_public_key_sha256` | `Listable<bytes>` | - | SHA-256 pinning of client certificate public keys. |
| `kernel_tx` | `bool` | `false` | Enables kTLS on transmit (Linux). |
| `kernel_rx` | `bool` | `false` | Enables kTLS on receive (Linux). |
| `handshake_timeout` | `Duration` | `"10s"` | Timeout for completing the client TLS handshake. |
| `reality` | `object` | - | Server REALITY configuration (see below). Mutually exclusive with `acme` and `certificate_provider`. |
| `ech` | `object` | - | Server ECH parameters (schema field). |
| `acme` | `object` | - | Built-in ACME configuration (`domain`, etc.). Accepted by the validation schema, but rejected during `run` (`acme is not supported by this server yet`); use external certificate renewal + `cert` / `certificate_path` and `key_path`. |
| `certificate_provider` | `string \| object` | - | External or built-in certificate provider (`type: "acme"` with `domain`, `data_directory`, `default_server_name`, `email`, `provider`, `account_key`, `disable_http_challenge`, `disable_tls_alpn_challenge`, `alternative_http_port`, `alternative_tls_port`, `external_account`, `dns01_challenge`, `http_challenge`, `challenges`; or `type: "tailscale"` with `endpoint`). Validated against the schema in the current build, but unsupported at server startup. |

### `tls.reality` (Server)

| Field | Type | Default | Description |
|---|---|---|---|
| `enabled` | `bool` | `false` (`true` in `tachyon/v1` when `reality:` block is present) | Enables server REALITY mode (does not require a certificate and key). |
| `handshake` | `object` | *(required)* | Target fallback handshake peer: `{ server: "<domain>", server_port: 443 }` (and optional `dialer` fields). |
| `private_key` | `string` | *(required)* | 32-byte X25519 private key in raw URL-safe base64. |
| `short_id` | `Listable<string>` | `[]` | One or more allowed hex `short_id` values (0..16 characters; an empty string allows clients without a `short_id`). |
| `max_time_difference` | `Duration \| int` | `"600s"` | Maximum allowed system clock skew between client and server. |

### `tls` Example (Client REALITY + uTLS, Server REALITY, and Server Certificate)

```yaml
profiles:
  tls:
    client-reality:
      sni: www.example.com
      fingerprint: chrome
      reality:
        public_key: 9jr066Au19oq2J4Ve6OBxG5GdSoMQ7AZEaiwMbMQMmk
        short_id: 0123456789abcdef
        support_x25519mlkem768: true

    server-cert-inline:
      certificate:
        - "-----BEGIN CERTIFICATE-----"
        - "MIIBajCCARCgAwIBAgIQLozZMJx5n9QfQJ/BWCspFzAKBggqhkjOPQQDAjAdMRsw"
        - "-----END CERTIFICATE-----"
      key:
        - "-----BEGIN PRIVATE KEY-----"
        - "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgXQErg4arp4eF/wNF"
        - "-----END PRIVATE KEY-----"

listeners:
  - id: vless-reality-in
    type: vless
    listen: "[::]:443"
    tls:
      sni: www.example.com
      reality:
        handshake:
          server: www.example.com
          server_port: 443
        private_key: TIzKTnynZatXK58861-8PoNiX-nv_e1eIUx39QTBjWc
        short_id:
          - 0123456789abcdef
        max_time_difference: 1m

upstreams:
  - id: vless-reality-out
    type: vless
    server: edge.example.com:443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    tls:
      use: client-reality
```

---

## `transport` Object (V2Ray Transports)

Used in `vless`, `vmess`, `trojan` (client and server). In `tachyon/v1` YAML, it can be specified inline on `upstreams[]` / `listeners[]` or extracted into `profiles.transport.<name>` and attached via `transport: { use: <name> }`.

Valid `type` values: `"http"`, `"ws"`, `"quic"`, `"grpc"`, `"httpupgrade"`, `"xhttp"`. Server `listeners[]` support `ws`, `httpupgrade`, `grpc`, `xhttp`, and `http` (`h2`); server-side V2Ray `quic` on listeners is unsupported and rejected during validation.

### `type: "http"`

| Field | Type | Default | Description |
|---|---|---|---|
| `type` | `string` | `"http"` | Transport type. |
| `host` | `Listable<string>` | - | `Host` header (single name or list). |
| `path` | `string` | `"/"` | HTTP request path. |
| `method` | `string` | `"PUT"` | HTTP method. |
| `headers` | `object` | `{}` | Additional HTTP headers (`{"Name": "Value" \| ["V1", "V2"]}`). |
| `idle_timeout` | `Duration` | - | HTTP/2 connection idle timeout. |
| `ping_timeout` | `Duration` | - | HTTP/2 PING response timeout. |

### `type: "ws"` (WebSocket)

| Field | Type | Default | Description |
|---|---|---|---|
| `type` | `string` | `"ws"` | Transport type. |
| `path` | `string` | `"/"` | WebSocket connection path. |
| `headers` | `object` | `{}` | Additional handshake HTTP headers (for example, `Host`). |
| `max_early_data` | `uint32` | `0` | Maximum amount of early data (0-RTT) sent in the handshake header. |
| `early_data_header_name` | `string` | `""` | HTTP header name for early data (for example, `"Sec-WebSocket-Protocol"`). |

### `type: "quic"`

| Field | Type | Default | Description |
|---|---|---|---|
| `type` | `string` | `"quic"` | Transport type (no additional fields). Supported only on outbound (`upstreams[]`). |

### `type: "grpc"`

| Field | Type | Default | Description |
|---|---|---|---|
| `type` | `string` | `"grpc"` | Transport type. |
| `service_name` | `string` | `"TunService"` | gRPC service name (path `/<service_name>/Tun`). |
| `idle_timeout` | `Duration` | - | Idle duration before sending an HTTP/2 PING. |
| `ping_timeout` | `Duration` | - | PING response timeout. |
| `permit_without_stream` | `bool` | `false` | Allows sending PING when there are no active streams. |

### `type: "httpupgrade"`

| Field | Type | Default | Description |
|---|---|---|---|
| `type` | `string` | `"httpupgrade"` | Transport type. |
| `host` | `string` | - | `Host` header value. |
| `path` | `string` | `"/"` | `Upgrade` request path. |
| `headers` | `object` | `{}` | Additional HTTP headers. |

### `type: "xhttp"` (SplitHTTP / XHTTP)

Supports both flat parameters (snake_case and aliases `session_id_*`, `h2Params`, `scStreamUpServerSecs`, `uplinkHTTPMethod`) and a nested `extra` block (object or JSON string, compatible with Xray-core profiles).

| Field | Type | Default | Description |
|---|---|---|---|
| `type` | `string` | `"xhttp"` | Transport type. |
| `host` | `string` | - | `Host` header. |
| `path` | `string` | `"/"` | Base request path. |
| `mode` | `string` | `"auto"` | Transfer mode: `""`, `"auto"`, `"packet-up"`, `"stream-up"`, `"stream-one"`. |
| `headers` | `object` | `{}` | Additional HTTP headers. |
| `extra` | `object \| string` | - | Additional XHTTP settings (including Xray-core camelCase fields), expanded into canonical fields before validation. |
| `x_padding_bytes` | `int \| string` | `"100-1000"` | Random padding size in bytes (`"N"` or `"min-max"`, `>= 0`). |
| `x_padding_obfs_mode` | `bool` | `false` | Enables extended padding placement (`x_padding_placement`, `x_padding_key`, `x_padding_header`, `x_padding_method`). |
| `x_padding_placement` | `string` | - | Padding placement: `"cookie"`, `"header"`, `"query"`, `"queryInHeader"`. |
| `x_padding_key` | `string` | - | Parameter/cookie name for padding. |
| `x_padding_header` | `string` | - | HTTP header name for padding. |
| `x_padding_method` | `string` | - | Padding generation method: `"repeat-x"`, `"tokenish"`. |
| `no_grpc_header` | `bool` | `false` | Disables the gRPC-like `Content-Type` on streaming requests. |
| `no_sse_header` | `bool` | `false` | Disables the `text/event-stream` header on the server side. |
| `session_placement` (`session_id_placement`) | `string` | `"path"` | Session ID placement: `"path"`, `"query"`, `"header"`, `"cookie"`. |
| `session_key` (`session_id_key`) | `string` | - | Key name for the session identifier. |
| `session_table` (`session_id_table`) | `string` | `"hex"` (if `session_length` is set) | Alphabet for `session_id` generation: `"ALPHABET"`, `"Alphabet"`, `"BASE36"`, `"Base62"`, `"HEX"`, `"alphabet"`, `"base36"`, `"hex"`, `"number"`, or an arbitrary character string. |
| `session_length` (`session_id_length`) | `int \| string` | - | `session_id` length (`"N"` or `"min-max"`, `> 0`). The identifier space `sum(radix^n)` must be at least `2^24` (16,777,216). |
| `seq_placement` | `string` | `"path"` | Packet sequence number placement: `"path"`, `"query"`, `"header"`, `"cookie"`. |
| `seq_key` | `string` | - | Key name for the sequence number. |
| `uplink_data_placement` | `string` | `"body"` | Outbound payload placement: `"body"`, `"auto"`, `"header"`, `"cookie"`. `"header"` and `"cookie"` are allowed **only** with `mode: "packet-up"`. |
| `uplink_data_key` | `string` | - | Key name for outbound data in header/cookie. |
| `uplink_chunk_size` | `int \| string` | - | Uplink stream chunk size (`"N"` or `"min-max"`, `>= 0`). |
| `uplink_http_method` (`uplinkHTTPMethod`) | `string` | `"POST"` | HTTP method for uplink requests: `"GET"`, `"HEAD"`, `"POST"`, `"PUT"`, `"PATCH"`, `"OPTIONS"`, `"DELETE"`. |
| `sc_max_each_post_bytes` | `int \| string` | - | Maximum size of a single POST request in `packet-up` (`>= 0`). |
| `sc_min_posts_interval_ms` | `int \| string` | - | Minimum interval between POST requests in milliseconds (`>= 0`). |
| `sc_max_concurrent_posts` | `int` | - | Maximum concurrent POST requests. |
| `sc_max_buffered_posts` | `int` | - | Maximum buffered POST requests on the server. |
| `sc_stream_up_server_secs` (`scStreamUpServerSecs`) | `int \| string` | - | Server uplink stream lifetime in seconds (`>= -1`, `-1` disables the limit). |
| `server_max_header_bytes` | `int` | - | Maximum header size on the XHTTP server. |
| `xmux` | `object` | - | XHTTP connection pool settings (see table below). |
| `h2_params` (`h2Params`) | `object` | - | HTTP/2 tuning: integers (`initial_window_size`, `initial_connection_window_size`, `conn_window_size`, `max_frame_size`, `max_concurrent_streams`, `max_send_buffer_size`, `max_header_list_size`, `max_receive_buffer_per_stream`, `max_receive_buffer_per_connection`, `max_upload_buffer_per_stream`, `max_upload_buffer_per_connection`, `max_decoder_header_table_size`, `max_encoder_header_table_size`), durations/ms (`idle_timeout`, `keep_alive_interval`, `keep_alive_timeout`, `ping_timeout`, `send_ping_timeout`, `read_idle_timeout`, `write_byte_timeout`, `new_stream_timeout`), and flags (`allow_http`, `disable_compression`, `strict_max_concurrent_streams`, `permit_prohibited_cipher_suites`; camelCase/PascalCase variants are also accepted). |

#### `transport.xmux` Fields (for `xhttp`)

Range fields accept an integer, a `"min-max"` string, a `[min, max]` array, or an object `{"from": min, "to": max}`. `max_concurrency` and `max_connections` are mutually exclusive.

| Field | Type | Description |
|---|---|---|
| `max_concurrency` | `range` | Maximum concurrent streams per connection (mutually exclusive with `max_connections`). |
| `max_connections` | `range` | Maximum concurrent connections (mutually exclusive with `max_concurrency`). |
| `c_max_reuse_times` | `range` | Maximum reuses of a single connection. |
| `c_max_lifetime_ms` | `range` | Maximum lifetime of a pooled connection in milliseconds (URI alias: `cMaxLifetimeMs`). |
| `h_max_request_times` | `range` | Maximum HTTP requests per connection. |
| `h_max_reusable_secs` | `range` | Maximum reusable lifetime of a connection in seconds. |
| `h_keep_alive_period` | `int` | Keep-alive period in seconds. |

### `transport` (`xhttp`, `ws`, `grpc`) Example

```yaml
profiles:
  transport:
    ws-cdn:
      type: ws
      path: /ws-tunnel
      headers:
        Host: cdn.example.com
      max_early_data: 2048
      early_data_header_name: Sec-WebSocket-Protocol
    grpc-tun:
      type: grpc
      service_name: TunService
      idle_timeout: 15s
      ping_timeout: 15s

upstreams:
  - id: vless-xhttp-out
    type: vless
    server: cdn.example.com:443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    tls:
      sni: cdn.example.com
    transport:
      type: xhttp
      host: cdn.example.com
      path: /assets
      mode: stream-up
      x_padding_bytes: 100-1000
      xmux:
        max_concurrency: 16-32
        h_max_request_times: 600-900
        h_max_reusable_secs: 1800-3000
      h2_params:
        initial_window_size: 65536
        initial_connection_window_size: 1048576
        keep_alive_interval: 15s

  - id: vless-ws-out
    type: vless
    server: ws.example.com:443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    tls:
      sni: ws.example.com
    transport:
      use: ws-cdn
```

---

## `multiplex` / `mux` Object (Multiplexing)

Used in `vless`, `vmess`, `trojan`, `shadowsocks` (outbound `upstreams[]` and inbound `listeners[]` connections). Implements the `sing-mux` protocol (`sp.mux.sing-box.arpa:444`).

In `tachyon/v1` YAML on `upstreams[]`, the `mux:` shorthand automatically enables `enabled: true` when omitted and supports `use: <name>` from `profiles.mux`; the classic `multiplex:` key is also supported directly.

| Field | Type | Default | Description |
|---|---|---|---|
| `enabled` | `bool` | `false` (`true` in `tachyon/v1` when using `mux:`) | Enables multiplexing. |
| `protocol` | `string` | `"h2mux"` | Multiplexing protocol: `"h2mux"`, `"smux"`, `"yamux"`. All three protocols are supported on client (`upstreams[]` / `outbounds[]`) and server (`listeners[]` / `inbounds[]`) connections with optional `padding` and full interoperability with external cores. |
| `max_connections` | `int` | `0` (adaptive: `4` when RAM < 128 MiB, `8` when >= 128 MiB) | Maximum number of underlying transport connections in the pool (outbound only). |
| `min_streams` | `int` | `0` | Minimum number of streams on a connection before opening a new one (outbound only). |
| `max_streams` | `int` | `0` | Maximum number of streams on a single connection (outbound only). |
| `padding` | `bool` | `false` | Enables padding of the first 16 frames of a `sing-mux` (v1) session. |
| `brutal` | `object` | - | Brutal congestion control parameters: `{ enabled: bool, up_mbps: int, down_mbps: int }`. |
| `smart_queue` | `bool` | `false` | Prioritizes interactive streams over bulk downloads inside the multiplexer (outbound only). |
| `bulk_threshold_bytes` | `uint64` | - | Transfer volume threshold in bytes (`>= 1024`) after which a stream is classified as `bulk` when `smart_queue: true` (outbound only). |

### `mux` / `multiplex` Example

```yaml
upstreams:
  - id: vless-mux-out
    type: vless
    server: edge.example.com:443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    tls:
      sni: edge.example.com
    mux:
      protocol: h2mux
      max_connections: 4
      min_streams: 4
      padding: true
      smart_queue: true
      bulk_threshold_bytes: 262144
      brutal:
        enabled: false
        up_mbps: 100
        down_mbps: 100
```

---

## `udp_over_tcp` Object (UoT)

Used in `shadowsocks`, `socks`, `naive` upstreams (and also supported on servers when receiving UoT magic addresses). Transports UDP datagrams encapsulated inside a TCP stream.

Accepts either a `bool` (`true` is equivalent to `{ enabled: true, version: 2 }`) or an object:

| Field | Type | Default | Description |
|---|---|---|---|
| `enabled` | `bool` | `false` | Enables UDP-over-TCP encapsulation. |
| `version` | `uint8` | `2` | UoT protocol version: `1` (legacy UoT v1) or `2` (UoT v2 with connected/unconnected mode support; `0` is treated as `2`). Other values are rejected during initialization. |

### `udp_over_tcp` Example

```yaml
upstreams:
  - id: ss-uot-out
    type: shadowsocks
    server: edge.example.com:8388
    method: 2022-blake3-aes-128-gcm
    password: "d1op/P5nu8O++mj2YqReVA=="
    udp_over_tcp:
      enabled: true
      version: 2
```

---

## `users` Object (Inbound Accounts)

The `users` array defines authorized users on server `listeners[]` (`inbounds[]` in Legacy JSON). The `name` field (when present) is used in logs and for matching in routing rules via `auth_user`. The fields of an entry depend on the protocol type:

| Listener Protocol | `users[]` Entry Fields | Note |
|---|---|---|
| `mixed`, `http`, `socks` | `username` (`string`), `password` (`string`) | Standard HTTP Basic / SOCKS5 authentication. |
| `vless` | `name` (`string`), `uuid` (`string`, required), `flow` (`string`, e.g., `"xtls-rprx-vision"`) | An invalid UUID string is converted via UUIDv5 for compatibility. |
| `vmess` | `name` (`string`), `uuid` (`string`, required), `alterId` (`int`, optional, `0` for AEAD) | At least one user is required. |
| `trojan` | `name` (`string`), `password` (`string`, required) | User passwords must be unique within a single listener. |
| `shadowsocks` | `name` (`string`), `password` (`string`, required) | In multi-user Shadowsocks-2022 mode, used together with the root server PSK `password`. |
| `hysteria2` | `name` (`string`), `password` (`string`, required) | When obfuscation is enabled, at least one user must have a non-empty password. |
| `tuic` | `name` (`string`), `uuid` (`string`, required), `password` (`string`) | `uuid` is strictly validated as a UUID. |
| `anytls` | `name` / `username` (`string`), `password` (`string`, required) | If `users` is empty, the root `password` field can be used. |
| `naive` | `name` (`string`), `username` (`string`), `password` (`string`) | Uses HTTP Basic authentication; if `name` is omitted, `username` is used. |
| `shadowtls` | `name` (`string`), `password` (`string`, required) | For ShadowTLS v3; in v2, the root `password` may be specified. |
| `snell` | `name` (`string`), `userkey` (`string`) | Supported in Snell v6 (root `psk` length is 12..255 bytes). |
| `mieru` | `name` / `username` (`string`, required), `password` (`string`, required) | Both fields are required and non-empty. |
| `fptn` | `username` (`string`), `password` (`string`) | FPTN user accounts. |

### `users` Example (VLESS)

```yaml
listeners:
  - id: vless-in
    type: vless
    listen: "[::]:443"
    users:
      - name: alice
        uuid: b831381d-6324-4d53-ad4f-8cda48b30811
        flow: xtls-rprx-vision
```
