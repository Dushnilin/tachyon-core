# QUIC and Tunnel Inbounds

> **Language:** [Русский](../../../02-config/inbounds/tunnel-and-quic.md) · **English**

This section describes the QUIC inbounds and specialized tunnel handlers of `tachyon-core` `v0.7.7` (the `listeners:` section in `tachyon/v1` YAML or `inbounds` in Legacy JSON; for all TLS/QUIC listeners, hot reloading of the certificate and key without restarting listeners is supported):

- [`hysteria2`](#hysteria2) - QUIC/HTTP/3 proxy with bandwidth control, Salamander, and Gecko
- [`tuic`](#tuic) - TUIC v5 QUIC proxy
- [`masque`](#masque) - RFC 9484 CONNECT-IP over HTTP/3 QUIC
- [`mieru`](#mieru) - multi-port TCP/UDP Mieru v3 server
- [`tewfai`](#tewfai) - multiplexed TCP/QUIC server with handover, shaper, and FEC
- [`fptn`](#fptn) - FPTN server (WebSocket, YaFF/Protobuf, RealityMode2)
- [`mtproto`](#mtproto) - MTProto server
- [`openconnect`](#openconnect) - multi-protocol OpenConnect SSL-VPN server
- [`trusttunnel`](#trusttunnel) - TrustTunnel server (HTTP/2 and HTTP/3 CONNECT)
- [`wdtt`](#wdtt) - native WDTT / qWDTT / CSQTT UDP server
- [Types present only in the validation schema (`hysteria`, `cloudflared`, `sudoku`)](#types-present-only-in-the-validation-schema)

All network types below (except `cloudflared`) inherit common listening fields from [common-objects.md](../common-objects.md).

---

## `hysteria2`

Hysteria2 server inbound over QUIC (ALPN `h3`) with HTTP/3 authentication (status code `233`), bandwidth control, TCP stream forwarding (`FRAME_TCP_REQUEST 0x401`), and UDP datagrams with defragmentation (up to 1024 UDP sessions per connection, 120 s inactivity timeout).

### Runtime Behavior

- **TLS is required**: requires enabled `tls` (`tls:` in `tachyon/v1` or `"tls": {"enabled": true, ...}` in Legacy JSON) with a certificate and private key.
- **UDP obfuscation (`obfs`)**: on the server inbound, two types are supported in the `obfs` object:
  - `"salamander"` - Salamander UDP packet obfuscation using password `obfs.password`;
  - `"gecko"` - extended obfuscation with packet size alignment in the range `[min_packet_size, max_packet_size]` (default `512..=1200`, valid bounds `1..=2048`).
  > The `finalmask` field belongs to the outbound dialer (`upstreams` / `outbounds[]`); on the `hysteria2` inbound, Salamander and Gecko obfuscation is configured via the `obfs` object.
  > When `obfs` is set, the validator also requires a non-empty password in `users[]`.
- **Bandwidth and BBR**: `up_mbps` limits the server's outbound rate (toward the client), `down_mbps` is advertised to the client in the authentication header; `ignore_client_bandwidth: true` disables honoring the client-requested rate and uses standard congestion control with the `bbr_profile` (`standard`, `conservative`, `aggressive`).
- **Hot user reload**: the `users` list is updated during `reload_in_place`.
- **Masquerading (`masquerade`) and `realm`**: the validator checks all formats of `masquerade` and `realm`; in the v0.7.7 runtime, `masquerade`, `realm`, and `brutal_debug` are accepted as compatibility schema fields.

### `hysteria2` Configuration Fields

In addition to common listening fields, `hysteria2` accepts QUIC fields (`idle_timeout`, `keep_alive_period`, `stream_receive_window`, `connection_receive_window`, `max_concurrent_streams`, `initial_packet_size`, `disable_path_mtu_discovery`, `quic_migration`, `quic_rebind_interval`):

| Field | Type | Default | Description |
|---|---|---|---|
| `type` | `string` | required | `"hysteria2"`. |
| `id` (`tag`) | `string` | `""` | Listener identifier (`id` in `tachyon/v1`, `tag` in Legacy JSON). |
| `listen` | `string` | `"127.0.0.1"` | UDP listening IP address (`"[::]:443"` in `tachyon/v1` or `"::"` for dual-stack). |
| `listen_port` | `uint16` | required | QUIC UDP listening port. |
| `users` | `object[]` | required | Array of users `{"name": "...", "password": "..."}`. |
| `up_mbps` | `int` | `0` | Server-to-client transmit rate limit (Mbps; `0` - no explicit limit). |
| `down_mbps` | `int` | `0` | Client-to-server receive rate limit (Mbps; `0` - no explicit limit). |
| `ignore_client_bandwidth` | `bool` | `false` | Ignore the rate requested by the client and operate in BBR mode. |
| `obfs` | `object` | - | Obfuscation object: `{"type": "salamander", "password": "..."}` or `{"type": "gecko", "password": "...", "min_packet_size": 512, "max_packet_size": 1200}`. |
| `bbr_profile` | `string` | `"standard"` | BBR profile: `"standard"`, `"conservative"`, or `"aggressive"`. |
| `brutal_debug` | `bool` | `false` | Brutal controller debug flag (compatibility schema field). |
| `masquerade` | `string \| object` | - | Masquerading scheme: URL (`file://`, `http://`, `https://`, absolute path `/...`) or object `{"type": "file", "directory": "..."}`, `{"type": "proxy", "url": "...", "rewrite_host": true}`, `{"type": "string", "status_code": 200, "headers": {}, "content": "..."}`. |
| `realm` | `object` | - | Compatibility schema field for Realm coordination (`server_url`, `token`, `realm_id`, `stun_servers`, `stun_domain_resolver`, `ip_version` `0\|4\|6`, `port_mapping`: `{enabled, timeout, lifetime}`, `http_client`). |
| `tls` | `object` | required | Server TLS (`enabled: true`, certificate and private key). |

### Example `hysteria2` Configuration (with Salamander)

```yaml
listeners:
  - id: hy2-in
    type: hysteria2
    listen: "[::]:443"
    up_mbps: 200
    down_mbps: 200
    bbr_profile: standard
    obfs:
      type: salamander
      password: salamander-obfs-password
    users:
      - name: alice
        password: hy2-user-password
    masquerade:
      type: string
      status_code: 404
      content: Not Found
    tls:
      cert: /etc/tachyon-core/cert.pem
      key: /etc/tachyon-core/key.pem
```

### Example `hysteria2` Configuration (with Gecko)

```yaml
listeners:
  - id: hy2-gecko-in
    type: hysteria2
    listen: "[::]:8443"
    ignore_client_bandwidth: true
    obfs:
      type: gecko
      password: gecko-obfs-password
      min_packet_size: 512
      max_packet_size: 1200
    users:
      - name: bob
        password: hy2-bob-password
    tls:
      cert: /etc/tachyon-core/cert.pem
      key: /etc/tachyon-core/key.pem
```

---

## `tuic`

Server inbound for the TUIC v5 protocol over QUIC with EKM authentication on a unidirectional stream, TCP forwarding via bidirectional QUIC streams (`CMD_CONNECT`), and support for both UDP transport modes: QUIC datagrams (`native`) and unidirectional streams (`quic`), with packet fragmentation and reassembly.

### Runtime Behavior

- **TLS is required**: requires enabled `tls` (`tls:` in `tachyon/v1` or `"tls": {"enabled": true, ...}` in Legacy JSON) with a certificate and private key.
- **Authentication timeout**: if the client does not send a valid `CMD_AUTHENTICATE` command within 10 seconds, the connection is closed.
- **Heartbeat**: handles unidirectional client -> server `CMD_HEARTBEAT` frames and UDP association teardown `CMD_DISSOCIATE`.
- **Hot user reload**: the `users` list is updated during `reload_in_place`.

### `tuic` Configuration Fields

In addition to common listening fields, `tuic` accepts QUIC fields (`idle_timeout`, `keep_alive_period`, `stream_receive_window`, `connection_receive_window`, `max_concurrent_streams`, `initial_packet_size`, `disable_path_mtu_discovery`, `quic_migration`, `quic_rebind_interval`):

| Field | Type | Default | Description |
|---|---|---|---|
| `type` | `string` | required | `"tuic"`. |
| `id` (`tag`) | `string` | `""` | Listener identifier. |
| `listen` | `string` | `"127.0.0.1"` | UDP listening IP address (`"[::]:8443"` in `tachyon/v1` or `"::"` for dual-stack). |
| `listen_port` | `uint16` | required | QUIC UDP listening port. |
| `users` | `object[]` | required | Non-empty array `{"name": "...", "uuid": "...", "password": "..."}`. The `uuid` field is validated as a valid UUID. |
| `congestion_control` | `string` | `"cubic"` | Congestion control algorithm: `"cubic"`, `"new_reno"`, or `"bbr"`. |
| `auth_timeout` | `duration` | `"10s"` | Client authentication wait timeout (validated as a duration). |
| `zero_rtt_handshake` | `bool` | `false` | Allow QUIC 0-RTT handshake (compatibility schema field). |
| `heartbeat` | `duration` | - | Heartbeat interval (validated as a duration). |
| `tls` | `object` | required | Server TLS (`enabled: true`, certificate and private key). |

### Example `tuic` Configuration

```yaml
listeners:
  - id: tuic-in
    type: tuic
    listen: "[::]:8443"
    users:
      - name: alice
        uuid: 27848739-7e62-4138-9fd3-098a63964b6b
        password: tuic-v5-password
    congestion_control: bbr
    auth_timeout: 10s
    zero_rtt_handshake: false
    heartbeat: 10s
    tls:
      alpn:
        - h3
      cert: /etc/tachyon-core/cert.pem
      key: /etc/tachyon-core/key.pem
```

---

## `masque`

Server inbound for MASQUE (RFC 9484 CONNECT-IP over HTTP/3 QUIC, ALPN `h3`). Negotiates Extended CONNECT and HTTP/3 Datagrams via `SETTINGS` frames, responds `200 OK` with the `capsule-protocol: ?1` header and a `ROUTE_ADVERTISEMENT` capsule (`0.0.0.0/0` and `::/0`), and then terminates incoming IP packets via the built-in `smoltcp` stack (TCP), UDP router, and ICMP handler.

### `masque` Configuration Fields

| Field | Type | Default | Description |
|---|---|---|---|
| `type` | `string` | required | `"masque"`. |
| `id` (`tag`) | `string` | `"masque"` | Listener identifier. |
| `listen` | `string` | `"127.0.0.1"` | UDP listening IP address (`"[::]:443"` in `tachyon/v1` or `"::"` for dual-stack). |
| `listen_port` | `uint16` | required | QUIC/HTTP/3 UDP listening port. |
| `tls` | `object` | required | Server TLS (`enabled: true`, certificate and private key). |
| `mtu` | `uint32` | `1280` | IP tunnel MTU in bytes (values `< 1200` are ignored in favor of `1280`). |
| `users` | `object[]` | `[]` | Compatibility schema field for the user list. |
| `ipv4_pool` | `string` | - | Compatibility schema field for the client IPv4 pool. |
| `ipv6_pool` | `string` | - | Compatibility schema field for the client IPv6 pool. |

### Example `masque` Configuration

```yaml
listeners:
  - id: masque-in
    type: masque
    listen: "[::]:443"
    mtu: 1280
    tls:
      cert: /etc/tachyon-core/cert.pem
      key: /etc/tachyon-core/key.pem
```

---

## `mieru`

Server inbound for the Mieru v3 protocol, operating over TCP or UDP with support for binding up to 256 ports per handler. Identifies the user from the first segment and processes nested SOCKS5 CONNECT (TCP and UDP) and UoT v1/v2 requests.

### Runtime Behavior

- **Transport selection**: `transport` is specified as a plain string `"TCP"` / `"tcp"` (default) or `"UDP"` / `"udp"` (not a V2Ray object).
- **Multiple ports**: in addition to `listen_port`, the inbound can simultaneously listen on extra ports and ranges (`"8000-8010"` or `"8000:8010"`) collected from `listen_ports`, `server_ports`, and `port_bindings` (up to 256 unique ports in total). If `listen_port` is not set, but a range is provided, the first port from the list is used.
- **Default address**: when `listen` is omitted, `"0.0.0.0"` is used.

### `mieru` Configuration Fields

| Field | Type | Default | Description |
|---|---|---|---|
| `type` | `string` | required | `"mieru"`. |
| `id` (`tag`) | `string` | `"mieru"` | Listener identifier. |
| `listen` | `string` | `"0.0.0.0"` | Listening IP address (`"[::]:2010"` in `tachyon/v1` or `"::"` for dual-stack). |
| `listen_port` | `uint16` | from port list | Primary listening port. |
| `transport` | `string` | `"tcp"` | Transport protocol: `"tcp"` or `"udp"` (case-insensitive). |
| `users` | `object[]` | required | Non-empty user array: `{"name": "...", "password": "..."}` (`username` is also accepted instead of `name`). Both fields are required and non-empty. |
| `listen_ports` | `string \| string[] \| uint16` | `[]` | Additional ports or ranges (`"2000-2010"`, `"2000:2010"`, comma/space-separated list, or array). |
| `server_ports` | `string \| string[] \| uint16` | `[]` | Alternative name for the list of additional ports/ranges. |
| `port_bindings` | `object[]` | `[]` | Array of objects `{"port": 2010}` and/or `{"port_range": "2020-2030"}`. |
| `traffic_pattern` | `string` | `""` | Compatibility schema field for the traffic pattern. |
| `multiplexing` | `string` | `""` | Compatibility schema field for the multiplexing level. |
| `user_hint_is_mandatory` | `bool` | `false` | Compatibility schema field. |

### Example `mieru` Configuration

```yaml
listeners:
  - id: mieru-in
    type: mieru
    listen: "[::]:2010"
    transport: tcp
    listen_ports:
      - "2011-2015"
    users:
      - name: alice
        password: mieru-strong-password
```

---

## `tewfai`

Server inbound for the Tewfai protocol: multiplexing TCP streams and UDP datagrams over **three carriers** - raw TCP (with TLS 1.3 / REALITY), HTTP transport (`xhttp`, `ws`, `grpc`, `httpupgrade`), and/or QUIC (ALPN `h3`, with optional `salamander` / `gecko` obfuscation), mutual `HELLO` / `HELLO_OK` handshake with replay protection (4096-entry nonce cache / 120 s TTL), live `fallback` for unauthenticated requests, seamless session transfer (`handover`), traffic shaping (`morph_profile` / `shaper`), and optional forward error correction (`fec`).

### Runtime Behavior

- **Probing protection and live `fallback`**:
  - on the TCP/HTTP carrier, when `fallback` (`"host:port"` or `{"server": "...", "server_port": ...}`) is set, unauthenticated requests are transparently redirected to the target service; when REALITY is enabled, unauthenticated TLS handshakes are proxied to the decoy server;
  - on the QUIC carrier (ALPN `h3`), when `quic.fallback` (`"host:port"`, `"https://..."`, or `{"server": "...", "server_port": ..., "tls": {...}}`) is set, traffic is proxied to the fallback HTTP/HTTPS server; without `fallback`, the server responds with standard HTTP/3 (`SETTINGS`, `:status 404`, `H3_NO_ERROR`). If no certificate is specified for QUIC (`quic.tls` or `tls`), the server automatically generates a self-signed certificate.
- **Coexistence of TCP, HTTP, and QUIC**: when `"transport": ["tcp", "http", "quic"]` (or when `quic: true`), carriers are opened on the same port number (`listen_port`, separate TCP and UDP sockets).
- **QUIC obfuscation (`quic.obfs`)**: `"salamander"` (`password`) and `"gecko"` (`password`, `packetSize` e.g. `"512-1200"`) are supported.
- **Session transfer (`handover`)**: if a carrier drops, the session is retained in an LRU store (up to `sessions.max`, default 1024) for `grace_secs` (default 60 s) with a retransmission buffer of up to 256 KiB; a one-time `RESUME` ticket protects against session hijacking.
- **Simplified `reality` block**: you can specify a `tls` block with a nested `reality` or a shorthand top-level `reality` object directly on the `tewfai` inbound.

### `tewfai` Configuration Fields

| Field | Type | Default | Description |
|---|---|---|---|
| `type` | `string` | required | `"tewfai"`. |
| `id` (`tag`) | `string` | `"tewfai"` | Listener identifier. |
| `listen` | `string` | `"127.0.0.1"` | Listening IP address. |
| `listen_port` | `uint16` | required | Listening port (TCP and/or UDP QUIC). |
| `users` | `object[]` | `[]` | Array of users `{"uuid": "..."}` or `{"password": "..."}`. Requires `users`, `uuid`, or `password`. |
| `uuid` | `string` | `""` | Single secret (UUID), if `users` is not set. |
| `password` | `string` | `""` | Single secret (password), if `users` and `uuid` are not set. |
| `transport` | `string \| string[]` | `"tcp"` | Carriers: `"tcp"`, `"http"`, `"quic"`, or a combination thereof (e.g., `["tcp", "http", "quic"]`). |
| `http_transport` | `object` | - | HTTP carrier parameters (when `"http"` is in `transport`): `type` (`"xhttp"`, `"ws"`, `"grpc"`, `"httpupgrade"`), `path`, `host`, etc. |
| `fallback` | `string \| object` | - | Fallback redirection for unauthenticated TCP/HTTP connections: `"host:port"` or `{"server": "...", "server_port": ...}`. |
| `quic` | `bool \| object` | `false` | Enable the QUIC carrier (`true`) or provide an object `{"enabled": true, "tls": {...}, "obfs": {"type": "salamander" \| "gecko", ...}, "fallback": "..."}`. |
| `tls` | `object` | - | Server TLS / REALITY. |
| `reality` | `object` | - | Shorthand REALITY block at the top level of the inbound (used if `tls` is not set; supports `dest` or `handshake`, `private_key`, `short_id`). |
| `inner_cipher` | `string` | `"null"` with TLS, otherwise `"aes-256-gcm"` | Inner frame encryption: `"aes-256-gcm"` or `"null"` / `"none"` / `"any"` (allows zero inner cipher when outer TLS is present). |
| `morph_profile` | `string` | `"auto"` | Frame size distribution profile: `"auto"` (`"adaptive"` / `"transformer"`), `"browsing"`, `"video"`, `"webrtc"`, `"bulk"`. |
| `shaper` | `object` | `{"mode": "off"}` | Stream shaper: `{"mode": "off" \| "adaptive" \| "fixed", "quantum_ms": 10, "rate_mbps": 50}` (`quantum_ms`: `1..=200`, `rate_mbps`: `1..=10000`). |
| `max_streams` | `uint32` | `256` | Maximum concurrent streams per session (`1..=4096`). |
| `sessions` | `object` | `{"max": 1024, "grace_secs": 60}` | Session store parameters: `max` (`1..=65536`) and `grace_secs`. |
| `handover` | `bool \| object` | `true` | Enable session handover between carriers: `bool` or `{"enabled": true, "grace_secs": 60}`. |
| `alt_endpoints` | `string[]` | `[]` | List of alternative endpoints sent to the client in hints, e.g., `["quic://alt.example.com:443", "tcp://alt.example.com:8443"]`. |
| `fec` | `bool` | `false` | Enable forward error correction (FEC). |
| `pqc` | `bool \| string` | - | Schema field for post-quantum key exchange configuration. |
| `mtu` | `uint16` | `0` (auto) | Client MTU hint (values `>= 256`). |

### Example `tewfai` Configuration

```yaml
listeners:
  - id: tewfai-in
    type: tewfai
    listen: "[::]:443"
    users:
      - uuid: 27848739-7e62-4138-9fd3-098a63964b6b
    transport:
      - tcp
      - quic
    inner_cipher: "null"
    morph_profile: auto
    shaper:
      mode: adaptive
      quantum_ms: 10
    max_streams: 256
    sessions:
      max: 1024
      grace_secs: 60
    handover:
      enabled: true
      grace_secs: 60
    fec: false
    tls:
      cert: /etc/tachyon-core/cert.pem
      key: /etc/tachyon-core/key.pem
```

---

## `fptn`

Server inbound for the FPTN protocol over HTTPS and WebSocket, compatible with official `fptn` clients and the `fptn` outbound in `tachyon-core`.

### Runtime Behavior

- **HTTP and WebSocket endpoints**:
  - `POST /api/v1/login` - verifies credentials from `users`, issues a JWT token;
  - `GET /api/v1/dns` - returns `dns` and `dns_ipv6` addresses to the client;
  - `GET /api/v1/test/file.bin` - serves a 100 KiB test block for bandwidth estimation;
  - `GET /api/v1/fptn` - upgrades the connection to WebSocket for transferring packet batches (`MSG_IP_ASSIGNMENT`, `MSG_BATCH_IP_PACKET`).
- **Serialization (`YaFF` / `Protobuf`)**: selected automatically via the client's `X-Serializer` HTTP header: `"yaff"` enables the YaFF binary format, otherwise Protobuf is used.
- **Logical session pooling (`SessionID`)**: when the `SessionID` header (up to 128 bytes) is present, multiple client WebSocket connections (up to 16 references per session, up to 1024 pooled sessions per inbound) are united around a single virtual L3 stack (`smoltcp` + UDP router + ICMP echo), enabling `RollingTunnel` and `BrowserMimicry` modes without dropping TCP connections. Clients are automatically assigned virtual addresses from `10.88.0.x` and `fc00:88::x`.
- **Auto-detection of TLS, obfuscation, and `RealityMode2`**: when `tls` is enabled, the server inspects the first bytes of the incoming connection and supports three modes simultaneously on a single port:
  1. standard TLS;
  2. obfuscated TLS (records starting with byte `0x17`), where obfuscation is unwrapped during the handshake;
  3. `RealityMode2` - upon detecting a decoy ClientHello with a 32-byte `SessionID`, the server fetches a real TLS response from the SNI domain (if its IP is public; 2 s connect timeout, 2.5 s budget) or synthesizes a valid TLS 1.3 response, injects the client `SessionID`, and proceeds to accept the protected session.
- **Certificate MD5 fingerprint**: official FPTN clients and the `fptn` outbound perform certificate pinning by the 32-character hex MD5 fingerprint of the DER representation of the server certificate from `tls.certificate` / `tls.certificate_path` (passed on the client side in `md5_fingerprint` or in an `fptn:` / `fptnb:` token).

### `fptn` Configuration Fields

| Field | Type | Default | Description |
|---|---|---|---|
| `type` | `string` | required | `"fptn"`. |
| `id` (`tag`) | `string` | `"fptn"` | Listener identifier. |
| `listen` | `string` | `"127.0.0.1"` | Listening IP address. |
| `listen_port` | `uint16` | required | TCP listening port. |
| `users` | `object[]` | `[]` | Array of users: `{"username": "...", "password": "..."}` (`name` is also accepted instead of `username`). |
| `tls` | `object` | - | Server TLS (`enabled: true`, certificate and private key). Recommended for official clients and `RealityMode2`. |
| `dns` | `string` | `"1.1.1.1"` | IPv4 DNS server returned to clients on `GET /api/v1/dns`. |
| `dns_ipv6` | `string` | `"fc00:1::1"` | IPv6 DNS server returned to clients on `GET /api/v1/dns`. |
| `ipv4_pool` | `string` | `"10.88.0.0/24"` (internal) | Compatibility schema field for the IPv4 pool. |
| `ipv6_pool` | `string` | `"fc00:88::/64"` (internal) | Compatibility schema field for the IPv6 pool. |
| `obfuscation` | `string` | auto | Compatibility schema field (the server automatically detects `none`, obfuscated TLS, and `RealityMode2`). |

### Example `fptn` Configuration

```yaml
listeners:
  - id: fptn-in
    type: fptn
    listen: "[::]:443"
    users:
      - username: alice
        password: fptn-strong-password
    dns: 1.1.1.1
    dns_ipv6: 2606:4700:4700::1111
    tls:
      cert: /etc/tachyon-core/fptn-cert.pem
      key: /etc/tachyon-core/fptn-key.pem
```

---

## `mtproto`

Server inbound for the MTProto protocol over TCP (with optional TLS). Accepts a 64-byte initialization obfuscation header, extracts stream keys and framing identifier, reads the target address from the first packet, and proxies the TCP stream through the router.

### Runtime Behavior

- **Secrets**: each secret is exactly 32 hexadecimal characters (16 bytes). If `users` and `secret` are not set, the server accepts connections without a secret (plain obfuscation).
- **Transports (framing)**: 4 variants are supported - `"abridged"` (`0xefefefef`), `"intermediate"` (`0xeeeeeeee`), `"padded_intermediate"` / `"padded-intermediate"` (`0xdddddddd`), and `"full"` (`0x00000000`). If the `transport` field is not specified, the server accepts any of the four variants.
- **Timeouts and filtering**: handshake and reading of the first packet are bounded by a `10s` timeout; the `filter` client filter is supported.

### `mtproto` Configuration Fields

| Field | Type | Default | Description |
|---|---|---|---|
| `type` | `string` | required | `"mtproto"`. |
| `id` (`tag`) | `string` | `"mtproto"` | Listener identifier. |
| `listen` | `string` | `"127.0.0.1"` | Listening IP address. |
| `listen_port` | `uint16` | required | TCP listening port. |
| `secret` | `string` | `""` | Single secret (32 hex characters). Used if `users` is not set. |
| `users` | `object[]` | `[]` | List of objects `{"secret": "<32 hex>"}`. Takes precedence over `secret`. |
| `transport` | `string` | any | Enforced framing mode: `"abridged"`, `"intermediate"`, `"padded_intermediate"` (`"padded-intermediate"`), or `"full"`. |
| `tls` | `object` | - | Optional server TLS. |

### Example `mtproto` Configuration

```yaml
listeners:
  - id: mtproto-in
    type: mtproto
    listen: "[::]:8443"
    users:
      - secret: "0123456789abcdef0123456789abcdef"
    transport: padded_intermediate
```

---

## `openconnect`

Server inbound for OpenConnect SSL-VPN supporting six protocol dialects (`flavor`), two transport modes (stream tunnel and full L3 IP tunnel based on `smoltcp` + UDP router + ICMP echo), as well as ESP IP packet encryption.

### Runtime Behavior

- **Supported dialects (`flavor`)**:
  - `"anyconnect"` (default, Cisco AnyConnect / CSTP)
  - `"gp"` (Palo Alto GlobalProtect / GPST)
  - `"nc"` (Juniper Network Connect)
  - `"pulse"` (Pulse Secure)
  - `"f5"` (F5 BIG-IP)
  - `"fortinet"` (Fortinet SSL-VPN)
- **IP tunnel mode (`ip: true`)**: the server assigns the client an IP address (default `10.10.10.2/24`), up to 3 DNS servers (`dns`), and routes (`route`, default `0.0.0.0/0`), then terminates incoming IPv4/IPv6 packets via the built-in `smoltcp` stack (TCP), UDP router, and ICMP.
- **ESP layer (`esp: true`)**: encrypted IP packet transport; requires `ip: true` to be enabled (otherwise startup fails).
- **Handshake timeout**: 30 seconds.

### `openconnect` Configuration Fields

| Field | Type | Default | Description |
|---|---|---|---|
| `type` | `string` | required | `"openconnect"`. |
| `id` (`tag`) | `string` | `"openconnect"` | Listener identifier. |
| `listen` | `string` | `"127.0.0.1"` | Listening IP address. |
| `listen_port` | `uint16` | required | TCP listening port. |
| `flavor` | `string` | `"anyconnect"` | Protocol dialect: `"anyconnect"`, `"gp"`, `"nc"`, `"pulse"`, `"f5"`, or `"fortinet"`. |
| `cookie` | `string` | `""` | Expected client session cookie value (if empty, not checked). |
| `user_agent` | `string` | `"Mozilla/5.0 (X11; Linux x86_64) openconnect"` | User-Agent string for protocol exchange. |
| `local_hostname` | `string` | `"openconnect"` | Gateway hostname. |
| `urlpath` | `string` | `""` | Compatibility schema field for gateway URL path. |
| `tunnel` | `string` | `""` | Compatibility schema field for tunnel name/profile. |
| `mtu` | `uint16` | `1400` | Tunnel MTU in bytes. |
| `ip` | `bool` | `false` | Enable L3 IP tunnel mode (server-side TCP/UDP/ICMP termination). |
| `esp` | `bool` | `false` | Enable encrypted ESP layer (requires `ip: true`). |
| `esp_gateway` | `string` | `""` | Compatibility schema field for ESP gateway address. |
| `esp_client` | `string` | `""` | Compatibility schema field for ESP client address. |
| `address` | `string \| string[]` | `"10.10.10.2/24"` | IPv4 and/or IPv6 CIDR address assigned to the client inside the tunnel. |
| `dns` | `string \| string[]` | `[]` | List of DNS server IP addresses passed to the client (up to 3 addresses). |
| `route` | `string \| string[]` | `["0.0.0.0/0"]` | List of split-tunneling CIDR routes advertised to the client. |
| `tls` | `object` | - | Server TLS (`enabled: true`, certificate and private key). |

### Example `openconnect` Configuration

```yaml
listeners:
  - id: oc-in
    type: openconnect
    listen: "[::]:443"
    flavor: anyconnect
    cookie: webvpn-session-secret
    mtu: 1400
    ip: true
    address:
      - 10.10.10.2/24
    dns:
      - 1.1.1.1
      - 8.8.8.8
    route:
      - 0.0.0.0/0
    tls:
      cert: /etc/tachyon-core/cert.pem
      key: /etc/tachyon-core/key.pem
```

---

## `trusttunnel`

Server inbound for the TrustTunnel protocol over HTTP/2 (TCP + TLS) or HTTP/3 (UDP + QUIC, ALPN `h3`).

### Runtime Behavior

- **Authentication**: a non-empty `users` list is required; the `Proxy-Authorization: Basic ...` header is verified on every `CONNECT` request in constant time. On failure, `407 Proxy Authentication Required` is returned.
- **Service pseudo-hosts**:
  - `CONNECT <host>:<port>` - TCP connection tunneling (as well as UoT v1/v2);
  - `CONNECT _udp2` - multiplexed UDP datagram channel;
  - `CONNECT _check` - server health check (returns `200 OK`).
- **QUIC mode**: when `quic: true`, a UDP/QUIC listener (HTTP/3, ALPN `h3`) is opened instead of TCP; the `tls` object is mandatory in this mode.

### `trusttunnel` Configuration Fields

| Field | Type | Default | Description |
|---|---|---|---|
| `type` | `string` | required | `"trusttunnel"`. |
| `id` (`tag`) | `string` | `"trusttunnel"` | Listener identifier. |
| `listen` | `string` | `"127.0.0.1"` | Listening IP address (`"[::]:443"` in `tachyon/v1` or `"::"` for dual-stack). |
| `listen_port` | `uint16` | required | Listening port (TCP when `quic: false`, UDP when `quic: true`). |
| `users` | `object[]` | required | Non-empty array of credentials `{"username": "...", "password": "..."}`. |
| `quic` | `bool` | `false` | Use HTTP/3 over QUIC (UDP) instead of HTTP/2 over TCP. |
| `tls` | `object` | required when `quic: true` | Server TLS (`enabled: true`, certificate and private key). |

### Example `trusttunnel` Configuration

```yaml
listeners:
  - id: trusttunnel-in
    type: trusttunnel
    listen: "[::]:443"
    quic: false
    users:
      - username: ttuser
        password: tt-strong-password
    tls:
      alpn:
        - h2
      cert: /etc/tachyon-core/cert.pem
      key: /etc/tachyon-core/key.pem
```

---

## `wdtt`

Native userspace UDP server for the WDTT / qWDTT / CSQTT protocols, combining RTP WRAP obfuscation (`WDTT-WRAP-v1`, `CSQTT-WRAP-v1`), SRTP obfuscation, DTLS 1.2 with RFC 9146 Connection ID (`tls12_cid`), WireGuard `Noise_IKpsk2` handshake (`wg` mode), a fast channel with `RA` frame reordering (`raw` mode), and CSQTT (`csqtt` / `csqtt_v1`), terminating client IPv4 TCP/UDP/ICMP traffic into the `tachyon-core` router via the virtual `smoltcp` stack and UDP router.

### Runtime Behavior

- **Default ports**: if `listen_port` is omitted, `56000` is used (and for `csqtt` and `csqtt_v1` modes, `46000`). Default `listen` address is `"0.0.0.0"`.
- **Additional `raw_port`**: if `raw_port` (different from `listen_port`) is specified, a second UDP socket is opened for `raw` streams. In `mode: "all"`, when `listen_port` is non-zero (`<= 65532`) and `raw_port` is omitted, the server automatically attempts to open port `listen_port + 3`.
- **Resources and sessions**: at most 512 pending DTLS handshakes (15 s TTL), 1024 active DTLS peers, 1024 client tunnels (180 s inactivity timeout), and up to 128 multipath channels (`legs`) per client.
- **WireGuard key (`private_key` / `wg_private_key`)**: 32-byte X25519 key in base64 or 64 hex characters; if omitted, a random ephemeral key is generated at startup.

### `wdtt` Configuration Fields

| Field | Type | Default | Description |
|---|---|---|---|
| `type` | `string` | required | `"wdtt"`. |
| `id` (`tag`) | `string` | `"wdtt-in"` | Listener identifier. |
| `listen` | `string` | `"0.0.0.0"` | UDP listening IP address (`0.0.0.0:56000` in `tachyon/v1`). |
| `listen_port` | `uint16` | `56000` (`46000` for `csqtt*`) | Primary server UDP port. |
| `raw_port` | `uint16` | `listen_port + 3` in `all` mode | Additional UDP port for `raw` mode (`0..=65535`). |
| `password` | `string` | `""` | Shared password (if `users` is not set; creates user `"default"`). Non-empty `password` or `users` is required. |
| `users` | `object[]` | `[]` | Array of users: `{"name": "...", "password": "...", "max_devices": 0, "expires_at": ..., "total_bytes": ...}`. The `password` field is required. |
| `max_devices` | `uint32` | `0` | Global limit of concurrent devices per user (`0` - unlimited). |
| `mode` | `string` | `"all"` | Server mode: `"all"`, `"wg"`, `"raw"`, `"csqtt"`, or `"csqtt_v1"`. |
| `obfs` | `string` | `""` | RTP WRAP media obfuscation profile: `"audio"`, `"video"`, or `"unified"`. |
| `network` / `ipv4_pool` | `string` | `"10.66.0.1/16"` | IPv4 subnet and gateway address assigned to clients. |
| `raw_ipv4_pool` | `string` | `""` | Optional separate IPv4 pool for `raw` clients (validated as a string). |
| `client_dns` | `string` | subnet gateway | DNS server passed to clients (validated as a string). |
| `mtu` | `uint16` | `1280` | Tunnel MTU (`576..=1500`). |
| `private_key` / `wg_private_key` | `string` | auto-generated | WireGuard server X25519 private key (base64 or 64 hex characters). |

### Example `wdtt` Configuration

```yaml
listeners:
  - id: wdtt-in
    type: wdtt
    listen: 0.0.0.0:56000
    raw_port: 56003
    mode: all
    obfs: unified
    network: 10.66.0.1/16
    mtu: 1280
    max_devices: 5
    users:
      - name: alice
        password: wdtt-alice-password
        max_devices: 3
```

---

## Types Present Only in the Validation Schema

Three types from the list supported by the validation schema are recognized by configuration validation, but have no active handler in the `tachyon-core` v0.7.7 runtime.

### `hysteria` (v1)

The Hysteria v1 schema in `tachyon-core` v0.7.7 is rejected already at the `tachyon-core check` stage with the error `hysteria v1 inbound is not supported, use hysteria2`. For server deployments, use [`hysteria2`](#hysteria2).

Allowed `hysteria` schema fields (in addition to common listening fields):

| Field | Type | Description |
|---|---|---|
| `up`, `down` | `string \| int` | Link speed in network units (`Bps`, `Kbps`, `KBps`, `Mbps`, `MBps`, `Gbps`, `GBps`, etc.) or bytes/s. |
| `up_mbps`, `down_mbps` | `int` | Link speed in Mbps. |
| `obfs` | `string` | Hysteria v1 obfuscation key. |
| `users` | `object[]` | Array of users. |
| `recv_window_conn`, `recv_window_client` | `uint64` | QUIC receive window sizes. |
| `max_conn_client` | `int` | Maximum connections per client. |
| `disable_mtu_discovery` | `bool` | Disable Path MTU discovery. |
| `tls` | `object` | Required server TLS block (`enabled: true`). |

### `cloudflared`

The `cloudflared` schema (without common listening fields) is validated by the validator, after which the `check` command returns the error `Cloudflared is not included in this build, rebuild with -tags with_cloudflared`.

Allowed `cloudflared` schema fields:

| Field | Type | Description |
|---|---|---|
| `type`, `id` (`tag`) | `string` | `"cloudflared"` and identifier. |
| `token` | `string` | Cloudflare Tunnel token. |
| `ha_connections` | `int` | Number of redundant connections. |
| `protocol` | `string` | Tunnel transport protocol. |
| `post_quantum` | `bool` | Post-quantum key exchange. |
| `edge_ip_version` | `int` | IP version of edge nodes. |
| `datagram_version` | `string` | Datagram protocol version. |
| `grace_period` | `duration` | Graceful shutdown period. |
| `region` | `string` | Connection region. |
| `control_dialer`, `tunnel_dialer` | `object` | Nested `DialerOptions` objects (see [common-objects.md](../common-objects.md)). |

### `sudoku`

The `"sudoku"` identifier is included in the validator's list of known inbound types, but has no server implementation in the v0.7.7 runtime (running `run` returns the error `inbound type "sudoku" not implemented yet`).
