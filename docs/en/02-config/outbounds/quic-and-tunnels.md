# QUIC and Tunnel Protocols (`upstreams` / `outbounds`)

> **Language:** [Русский](../../../02-config/outbounds/quic-and-tunnels.md) · **English**

This section specifies the QUIC and tunnel upstreams of `tachyon-core` (`v0.7.7`) in native `tachyon/v1` YAML (`upstreams:`): `hysteria2`, `hysteria`, `tuic`, `masque`, `mieru`, `tewfai`, `fptn`, `mtproto`, `openconnect`, `trusttunnel`, `wdtt`, as well as integration with L3 tunnels (`wireguard` / `awg`, `openvpn-client`, `tailscale`).

Common `dial` / `dialer` (including `finalmask`) and `tls` parameters are described in [Common Configuration Objects](../common-objects.md).

## Common QUIC Fields

The `hysteria2`, `hysteria`, `tuic`, and `trusttunnel` upstreams accept the following flat QUIC connection parameters:

| Field | Type | Default | Description |
|---|---|---|---|
| `idle_timeout` | `duration` | `"30s"` | Maximum QUIC connection idle time before closing. |
| `keep_alive_period` | `duration` | `"10s"` (`hysteria2`), `0` (`tuic` / `trusttunnel`) | Interval for sending QUIC `PING` frames to keep NAT bindings alive. |
| `stream_receive_window` | `string` \| `integer` | Adaptive | Per-stream receive window size (number of bytes or unit string, e.g., `"4MB"`). |
| `connection_receive_window` | `string` \| `integer` | Adaptive | Aggregate receive window per QUIC connection. |
| `max_concurrent_streams` | `integer` | Adaptive | Maximum number of concurrent bidirectional streams. |
| `initial_packet_size` | `integer` | QUIC default | Initial QUIC UDP packet size in bytes. |
| `disable_path_mtu_discovery` | `boolean` | `false` | Disables automatic Path MTU Discovery (PMTUD). |
| `quic_migration` | `boolean` | `true` | Allows QUIC connection migration when the local address/route changes. |
| `quic_rebind_interval` | `duration` | - | Interval for forced rebinding of the local UDP socket. |

---

## `hysteria2`

Hysteria 2 client over QUIC and HTTP/3. Supports TCP and UDP (QUIC datagrams with automatic fragmentation), bandwidth control (Brutal and BBR), port hopping (`server_ports`), Salamander and Gecko obfuscation, as well as `finalmask` parameters at the dialer level.

### Supported Fields

| Field | Type | Default | Description |
|---|---|---|---|
| `type` | `string` | - | Required: `hysteria2`. |
| `id` (`tag` in Legacy JSON) | `string` | `""` | Unique upstream identifier. |
| `server` | `string` | - | Required (unless `realm` is set): server address (when using a single fixed port in `tachyon/v1`, `host:port` shorthand is supported). |
| `server_port` (`port`) | `integer` | - | Server port (`1..=65535`). Optional if `server_ports` or `server: host:port` is set. |
| `server_ports` | `string` \| `string[]` | - | Port ranges for port hopping in `"20000:30000"`, `"20000-30000"`, or `"443"` format (string or array of strings). |
| `hop_interval` | `duration` | `"30s"` (when ranges are present) | Base interval for switching the target UDP port when `server_ports` is active. |
| `hop_interval_max` | `duration` | `hop_interval` | Upper bound of the randomized port-hopping interval (if greater than `hop_interval`, a random duration in `[hop_interval, hop_interval_max)` is chosen). |
| `up_mbps` | `integer` | `0` | Uplink rate limit and target in Mbps (SI: 1 Mbps = 125,000 bytes/s). Values `> 0` enable Brutal congestion control; `0` uses BBR. |
| `down_mbps` | `integer` | `0` | Advertised downlink rate in Mbps reported to the server during HTTP/3 authentication. |
| `password` | `string` | - | Required: Hysteria2 authentication password. |
| `obfs` | `object` | - | UDP packet obfuscation settings: `salamander` or `gecko` (see table below). |
| `network` | `string` \| `string[]` | `["tcp", "udp"]` | Allowed transport networks (`"tcp"`, `"udp"`). |
| `bbr_profile` | `string` | `"standard"` | BBR profile (used when Brutal is not configured): `"standard"`, `"conservative"`, or `"aggressive"`. |
| `brutal_debug` | `boolean` | `false` | Enables informational logging of Brutal parameters on initialization. |
| `disable_chrome_parrot` | `boolean` | `false` | Accepted by validator for schema compatibility. |
| `realm` | `object` | - | Discovery/NAT traversal parameters (`server_url`, `token`, `realm_id`, `stun_servers`, `ip_version`, `port_mapping`, `http_client`). Conflicts with `server`/`server_port`/`server_ports`. Supported by the validator in `v0.7.7`, but not implemented at runtime. |
| `tls` | `object` | - | **Required:** enabled `tls` block (`enabled: true` is set automatically in `tachyon/v1`). Unless `tls.insecure` is `true`, a non-empty `server` or `tls.sni` (`tls.server_name`) is required. |
| *Common QUIC fields* | - | - | See the "Common QUIC Fields" table above. |
| *`dial` / `dialer` fields* | - | - | Standard dialer fields, including `finalmask` (see below). |

### `obfs` Object (Salamander and Gecko) and `finalmask`

| `obfs` Field | Type | Default | Description |
|---|---|---|---|
| `type` | `string` | - | `"salamander"` (BLAKE2b masking of each UDP packet) or `"gecko"` (additional packet fragmentation and size alignment on top of Salamander). |
| `password` | `string` | - | Required: non-empty obfuscation key. |
| `min_packet_size` | `integer` | `512` | `gecko` only: minimum UDP packet size in bytes (`1..=max_packet_size`). |
| `max_packet_size` | `integer` | `1200` | `gecko` only: maximum UDP packet size in bytes (`min_packet_size..=2048`). |

At the `dial` / `dialer` level, the upstream also accepts a `finalmask` object (`tcp`, `udp`, `quicParams`/`quic_params`), including `udphop`/`udp_hop` entries for compatibility with configurations and URI subscriptions. In native Hysteria2 configurations, using the built-in `obfs` (`salamander` / `gecko`) and `server_ports` / `hop_interval` / `hop_interval_max` fields is preferred.

### Example

```yaml
upstreams:
  - id: hy2-gecko
    type: hysteria2
    server: hy2.example.com
    server_ports:
      - 20000:30000
    hop_interval: 20s
    hop_interval_max: 45s
    up_mbps: 100
    down_mbps: 300
    password: hy2-auth-password
    bbr_profile: standard
    brutal_debug: false
    obfs:
      type: gecko
      password: obfs-shared-secret
      min_packet_size: 512
      max_packet_size: 1200
    tls:
      sni: hy2.example.com
```

---

## `hysteria`

Client for the legacy first version of the Hysteria protocol (v1).

> **Support status:** starting from `v0.7.1`, the legacy `hysteria` (v1) type is **rejected** already at the `tachyon-core check` stage with the error `hysteria v1 outbound is not supported, use hysteria2`. For production deployments, use [`hysteria2`](#hysteria2).

### Supported Fields (Schema Validation)

| Field | Type | Default | Description |
|---|---|---|---|
| `type` | `string` | - | Required: `hysteria`. |
| `id` (`tag`) | `string` | `""` | Unique upstream identifier. |
| `server` | `string` | - | Server address. |
| `server_port` (`port`) | `integer` | - | Server port. |
| `server_ports` | `string` \| `string[]` | - | Port ranges for rotation. |
| `hop_interval` | `duration` | - | Port-hopping interval. |
| `up` / `up_mbps` | `string` / `integer` | - | At least one of the fields is required: uplink rate. |
| `down` / `down_mbps` | `string` / `integer` | - | At least one of the fields is required: downlink rate. |
| `obfs` | `string` | `""` | Hysteria v1 obfuscation string. |
| `auth` / `auth_str` | `string` | `""` | Authentication data (Base64 or string). |
| `recv_window_conn` | `integer` | - | QUIC connection receive window. |
| `recv_window` | `integer` | - | Stream receive window. |
| `disable_mtu_discovery` | `boolean` | `false` | Disables PMTUD. |
| `network` | `string` \| `string[]` | `["tcp", "udp"]` | Allowed networks (`"tcp"`, `"udp"`). |
| `tls` | `object` | - | **Required:** enabled `tls` block. |
| *Common QUIC and `dial` / `dialer` fields* | - | - | See the common parameter tables. |

---

## `tuic`

TUIC v5 protocol client over QUIC with EKM (TLS Exporter) authentication, 0-RTT support, and three UDP transfer modes.

### Supported Fields

| Field | Type | Default | Description |
|---|---|---|---|
| `type` | `string` | - | Required: `tuic`. |
| `id` (`tag`) | `string` | `""` | Unique upstream identifier. |
| `server` | `string` | - | Required: server address (in `tachyon/v1`, `host:port` shorthand is supported). |
| `server_port` (`port`) | `integer` | - | Required (unless specified in `server: host:port`): server port (`1..=65535`). |
| `uuid` | `string` | - | Required: valid user UUID. |
| `password` | `string` | - | Required: user password. |
| `congestion_control` | `string` | `"cubic"` | Congestion control algorithm: `"cubic"`, `"new_reno"`, or `"bbr"`. |
| `udp_relay_mode` | `string` | `"native"` | UDP relay mode: `"native"` (RFC 9221 QUIC datagrams) or `"quic"` (unidirectional QUIC streams). Conflicts with `udp_over_stream: true`. |
| `udp_over_stream` | `boolean` | `false` | When `true`, sends UDP inside a TCP CONNECT stream with UoT framing. Cannot be set together with a non-empty `udp_relay_mode`. |
| `zero_rtt_handshake` | `boolean` | `false` | Enables QUIC 0-RTT handshake. |
| `heartbeat` | `duration` | `"10s"` | Interval for sending TUIC heartbeat packets. |
| `network` | `string` \| `string[]` | `["tcp", "udp"]` | Allowed transport networks (`"tcp"`, `"udp"`). |
| `tls` | `object` | - | **Required:** enabled `tls` block. Unless `tls.insecure` is `true`, a non-empty `server` or `tls.sni` (`tls.server_name`) is required. |
| *Common QUIC and `dial` / `dialer` fields* | - | - | See the common parameter tables. |

### Example

```yaml
upstreams:
  - id: tuic-v5
    type: tuic
    server: tuic.example.com:443
    uuid: 11111111-2222-3333-4444-555555555555
    password: tuic-password
    congestion_control: bbr
    udp_relay_mode: native
    zero_rtt_handshake: true
    heartbeat: 10s
    tls:
      sni: tuic.example.com
      alpn:
        - h3
```

---

## `masque`

MASQUE (RFC 9484 CONNECT-IP) IP tunneling client supporting the Cloudflare WARP (`cloudflare`) profile and standard RFC 9484 (`standard`). A built-in userspace IP stack operates over the tunnel, providing TCP and UDP transfer without creating a system TUN interface.

### Supported Fields

| Field | Type | Default | Description |
|---|---|---|---|
| `type` | `string` | - | Required: `masque`. |
| `id` (`tag`) | `string` | `""` | Unique upstream identifier. |
| `server` | `string` | - | Required: MASQUE / WARP endpoint address (in `tachyon/v1`, `host:port` shorthand is supported). |
| `server_port` (`port`) | `integer` | - | Required (unless specified in `server: host:port`): server port (`1..=65535`). |
| `profile` | `string` | `"cloudflare"` | Protocol profile: `"cloudflare"` (WARP, `cf-connect-ip` protocol, ECDSA public key pinning) or `"standard"` (standard RFC 9484 `connect-ip`). |
| `vhttp` | `string` | `"auto"` | HTTP carrier version: `"h3"` (HTTP/3 QUIC), `"h2"` (HTTP/2 TCP, `cloudflare` only), or `"auto"` (for `cloudflare`: H3 preferred with fallback to H2; for `standard`: H3 only). |
| `uri` | `string` | `"https://cloudflareaccess.com"` (for `cloudflare`) | CONNECT-IP request URI. **Required** for `profile: standard` (e.g., `"https://host/.well-known/masque/ip/*/*/"`). |
| `private_key` | `string` | `""` | Client ECDSA private key in Base64 (DER). Required for `profile: cloudflare`. |
| `public_key` | `string` | `""` | Server ECDSA public key in Base64 (PKIX DER) for authenticity verification. Required for `profile: cloudflare`. |
| `ip` | `string` | `""` | Local IPv4 address or CIDR inside the tunnel (e.g., `"172.16.0.2/32"`). At least one of `ip` or `ipv6` is required. |
| `ipv6` | `string` | `""` | Local IPv6 address or CIDR inside the tunnel (e.g., `"2606:4700:110::2/128"`). |
| `mtu` | `integer` | `1280` | Inner IP tunnel MTU. For `vhttp: h2` and `auto`, cannot exceed `16000`. |
| `network_list` | `string` \| `string[]` | `["tcp", "udp"]` | Allowed transport networks (`"tcp"`, `"udp"`). |
| `idle_timeout` | `duration` | - | Tunnel idle timeout (a negative value or `null` disables it). |
| `keep_alive_period` | `duration` | Enabled by default | Tunnel keepalive check interval (a negative value disables it). |
| `quic_migration` | `boolean` | `true` | Allows QUIC socket migration. |
| `quic_rebind_interval` | `duration` | - | Rebinding period of the local QUIC UDP socket. |
| `tls` | `object` | - | Client TLS object (e.g., `sni` / `server_name`, `certificate`, `insecure`). |
| `network` | `string` | `""` | Deprecated alias for `vhttp` (an error is returned if it conflicts with `vhttp`). |
| `sni` | `string` | `""` | Deprecated alias for `tls.server_name` (an error is returned on conflict). |
| `skip_cert_verify` | `boolean` | `false` | Deprecated alias for `tls.insecure`. |
| `fragment` / `record_fragment` / `fragment_fallback_delay` | `boolean`\|`object` / `boolean` / `duration` | - | Accepted by validator; not applied in MASQUE runtime (a warning is emitted). |
| *`dial` / `dialer` fields* | - | - | Standard dialer fields. |

### Example (Cloudflare WARP)

```yaml
upstreams:
  - id: warp-masque
    type: masque
    server: 162.159.198.1:443
    profile: cloudflare
    vhttp: auto
    ip: 172.16.0.2/32
    ipv6: 2606:4700:110:8a00::2/128
    private_key: Base64EncodedEcPrivateKeyDer
    public_key: Base64EncodedServerEcdsaPublicKeyDer
    mtu: 1280
    tls:
      sni: consumer-masque.cloudflareclient.com
```

---

## `mieru`

Mieru v3 protocol client with encrypted transport over TCP or UDP, multi-port range support, and traffic patterns (`traffic_pattern`). Carries TCP and UDP.

### Supported Fields

| Field | Type | Default | Description |
|---|---|---|---|
| `type` | `string` | - | Required: `mieru`. |
| `id` (`tag`) | `string` | `""` | Unique upstream identifier. |
| `server` | `string` | - | Required: server address. |
| `server_port` (`port`) | `integer` | - | Server port (`1..=65535`). Required unless `server_ports`, `listen_port`, or `listen_ports` are set. |
| `server_ports` | `string` \| `(string\|integer)[]` | - | One or more ports/ranges (up to 256 entries; formats `"2090"`, `"2090-2099"`, `"2090:2099"`). |
| `listen_port` / `listen_ports` | `integer` / `string`\|`array` | - | Compatibility aliases for `server_port` / `server_ports`. |
| `transport` | `string` | `"TCP"` | Underlying transport to the server: `"TCP"` or `"UDP"` (case-insensitive). |
| `username` | `string` | - | Required (or via `users[0].name`): username. |
| `password` | `string` | - | Required (or via `users[0].password`): user password. |
| `users` | `object[]` | - | Alternative way to provide credentials (the first element with `name`/`username` and `password` fields is taken). |
| `mtu` | `integer` | `1400` | MTU for UDP transport (`576..=9000`). |
| `traffic_pattern` | `string` | `""` | Base64-encoded Mieru traffic shaping pattern. |
| `multiplexing` | `string` | `""` | Accepted by validator for configuration compatibility. |
| `handshake_mode` | `string` | `""` | Accepted by validator for configuration compatibility. |
| `user_hint_is_mandatory` | `boolean` | `false` | Accepted by validator for configuration compatibility. |
| *`dial` / `dialer` fields* | - | - | Standard dialer fields. |

### Example

```yaml
upstreams:
  - id: mieru-out
    type: mieru
    server: mieru.example.com
    server_ports:
      - 2010-2020
    transport: UDP
    username: alice
    password: mieru-secret-password
    mtu: 1400
```

---

## `tewfai`

Multi-transport TewFai tunnel client supporting **three carriers**: TCP (TLS / REALITY), HTTP (`xhttp`, `ws`, `grpc`, `httpupgrade`), and QUIC (HTTP/3 ALPN with optional `salamander`/`gecko` obfuscation and port hopping), staggered parallel carrier racing (`race_delay_ms`), seamless carrier switching (make-before-break `handover` with transfer volume adaptation and stall detection), traffic morphing profiles (`morph_profile`), shaper (`shaper`), FEC, post-quantum key exchange (`pqc`), and alternative entry points (`front://`, `gateway://`, `quic://`, `tcp://`, `http://`). Supports TCP and UDP.

### Supported Fields

| Field | Type | Default | Description |
|---|---|---|---|
| `type` | `string` | - | Required: `tewfai`. |
| `id` (`tag`) | `string` | `""` | Unique upstream identifier. |
| `server` | `string` | - | Required: server address (in `tachyon/v1`, `host:port` shorthand is supported). |
| `server_port` (`port`) | `integer` | - | Required (unless specified in `server: host:port`): server port (`1..=65535`). |
| `uuid` | `string` | - | Authentication secret (`uuid` or `password` is required). |
| `password` | `string` | - | Alternative way to specify the shared secret if `uuid` is omitted. |
| `transport` | `string` \| `string[]` | `["tcp"]` | List of carrier transports in priority order: `"tcp"`, `"http"`, `"quic"`, or a combination thereof (e.g., `["quic", "tcp", "http"]`). Duplicates are not allowed. |
| `http_transport` | `object` | - | HTTP carrier parameters (`type`: `"xhttp"`, `"ws"`, `"grpc"`, `"httpupgrade"`, `path`, `host`, `mode`, etc.). |
| `http_tls` | `object` | - | Separate client TLS object for the `"http"` carrier (if different from the root `tls`). |
| `sni_pool` | `string[]` | - | Pool of fallback SNI domain names for rotation on connection failures. |
| `server_ports` | `string` \| `string[]` | - | Port ranges for rotation (`"20000:25000"`, `"20000-25000"`, `"443"` formats). |
| `race_delay_ms` | `integer` | `0` | Delay (ms) before starting the next carrier in a staggered race (`QUIC`/`TCP`/`HTTP`). |
| `inner_cipher` | `string` | `"aes-256-gcm"` | Inner frame encryption: `"aes-256-gcm"` or `"null"` / `"none"`. |
| `morph_profile` | `string` | `"auto"` | Frame size distribution profile: `"auto"` (aliases `"adaptive"`, `"transformer"`, `""`), `"browsing"`, `"video"`, `"webrtc"`, or `"bulk"`. |
| `max_streams` | `integer` | `256` | Maximum multiplexed streams per session (`1..=4096`). |
| `mtu` | `integer` | `16381` | Maximum frame payload size (`256..=16381`). |
| `fec` | `boolean` | `false` | Enables Forward Error Correction (FEC). |
| `pqc` | `boolean` | `false` | Enables post-quantum key exchange during session handshake. |
| `desync` | `boolean` \| `object` | `false` | Enables or fine-tunes packet desynchronization on the TCP carrier (accepts `bool` or an object with [desync](desync.md) fields). |
| `tls` | `object` | - | Standard client TLS object (for TCP carrier and default for QUIC/HTTP). |
| `fingerprint` | `string` | `""` | Shorthand for `tls.utls.fingerprint` (works when the `tls` object is not explicitly set). |
| `reality` | `object` | - | Shorthand for `tls.reality` (when the `tls` object is not explicitly set). |
| `server_name` / `sni` | `string` | `""` | Shorthand SNI setting when using `fingerprint` / `reality` without an explicit `tls` block. |
| `quic` | `boolean` \| `object` | `false` | When `true`, adds `"quic"` to the carrier list; an object configures QUIC carrier settings: `up_mbps` (0: BBR, > 0: Brutal), `server_ports`, `hop_interval`, `hop_interval_max`, `obfs` (`salamander`/`gecko`), `tls`, and common QUIC fields. |
| `handover` | `boolean` \| `object` | - | Hot carrier switching controls (see table below). |
| `shaper` | `boolean` \| `object` | - | Transmit rate smoothing controls (see table below). |
| *`dial` / `dialer` fields* | - | - | Standard dialer fields. |

### `handover` and `shaper` Objects

| Object / Field | Type | Default | Description |
|---|---|---|---|
| `handover.enabled` | `boolean` | `true` (if object passed) | Enables automatic carrier switching without dropping streams. |
| `handover.grace_secs` | `integer` | `60` | Time (in seconds) the old carrier is retained to drain in-flight frames. |
| `handover.timeout_ms` | `integer` | `10000` | New carrier establishment timeout in milliseconds (`250..=60000`). |
| `handover.rotate_secs` | `integer` | `0` | Periodic scheduled carrier rotation by elapsed time in seconds (`0`: disabled). |
| `handover.rotate_mb` | `integer` | `0` | Scheduled carrier rotation by transferred data volume in MB (`0`: disabled). |
| `handover.stall_timeout_ms` | `integer` | - | Active carrier stall detection timeout in milliseconds for early session handover. |
| `handover.ping_timeout_ms` | `integer` | - | Control ping request timeout when checking leg liveness. |
| `shaper.mode` | `string` | `"off"` | Shaper mode: `"off"`, `"adaptive"`, or `"fixed"`. |
| `shaper.rate_mbps` | `integer` | `50` | Target rate in Mbps for `"fixed"` mode. |
| `shaper.quantum_ms` | `integer` | `10` | Scheduler time quantum in milliseconds. |

### Example

```yaml
upstreams:
  - id: tewfai-out
    type: tewfai
    server: tewfai.example.com:443
    uuid: 11111111-2222-3333-4444-555555555555
    transport:
      - quic
      - tcp
    inner_cipher: aes-256-gcm
    morph_profile: auto
    pqc: true
    handover:
      enabled: true
      grace_secs: 60
      timeout_ms: 10000
    shaper:
      mode: adaptive
      quantum_ms: 10
    tls:
      sni: tewfai.example.com
      fingerprint: chrome
    quic:
      server_ports:
        - 20000:25000
      hop_interval: 30
```

---

## `fptn`

FPTN tunnel client (JWT authentication over HTTPS, IP packet transfer via `/api/v1/fptn` WebSocket in binary frames with batch Protobuf serialization and YaFF format support, built-in userspace IP stack for TCP and UDP with automatic fragmentation of outbound UDP packets to fit the negotiated tunnel MTU).

Two upstream definition forms are supported: **token subscription** (`token`) and **direct server entry** (`server`).

### Form 1: Token Subscription (`fptn:` / `fptnb:`)

When `token` is provided instead of `server`, the engine automatically decodes the token (`fptn:` / `fptn://`: Base64 JSON; `fptnb:` / `fptnb//`: Brotli + Base64 JSON) and expands it on configuration load into:
1. individual `type: fptn` upstreams for each server in the token identified as `<id>/<server.name>` (all `dialer`, `obfuscation`, `sni`, `mtu`, `network_list` fields are copied to each node);
2. an `auto` (`urltest`) group identified as `<id>-urltest` combining all expanded nodes;
3. a `select` (`selector`) group with the original `id` and `default: <id>-urltest` (so the identifier remains switchable in the REST API and web UIs).

| Field | Type | Default | Description |
|---|---|---|---|
| `type` | `string` | - | Required: `fptn`. |
| `id` (`tag`) | `string` | `"fptn"` | Identifier of the resulting `select` (`selector`) group and prefix for expanded servers. |
| `token` | `string` | - | Required: subscription token prefixed with `fptn:`, `fptn://`, `fptnb:`, or `fptnb//`. (The `fptnb:` format requires Brotli support in the build.) |
| `obfuscation` / `bypass_method` | `string` | `"tls"` | Handshake masquerading strategy applied to all servers from the token (see below). |
| `sni` | `string` | - | SNI override for all servers in the token. |
| `mtu` | `integer` | `16384` | Inner IP tunnel MTU. |
| `network_list` | `string` \| `string[]` | `["tcp", "udp"]` | Allowed transport networks (`"tcp"`, `"udp"`). |
| *`dial` / `dialer` fields* | - | - | Copied to each expanded server. |

### Form 2: Direct FPTN Server

| Field | Type | Default | Description |
|---|---|---|---|
| `type` | `string` | - | Required: `fptn`. |
| `id` (`tag`) | `string` | `""` | Unique upstream identifier. |
| `server` | `string` | - | Required: FPTN server host or IP (in `tachyon/v1`, `host:port` shorthand is supported). |
| `server_port` (`port`) | `integer` | - | Required (unless specified in `server: host:port`): server port (`1..=65535`). |
| `username` | `string` | - | Required: username. |
| `password` | `string` | - | Required: user password. |
| `md5_fingerprint` | `string` | `""` | MD5 fingerprint of the server's leaf certificate (32 hex characters). If empty, pinning is disabled. |
| `sni` | `string` | `server` (if it is a domain) | SNI for the TLS handshake. In `reality` mode, `sni` length must be within `4..=64` bytes (for an IP address in `server`, `sni` must be specified explicitly). |
| `obfuscation` / `bypass_method` | `string` | `"tls"` | TLS handshake framing strategy (see table below). |
| `mtu` | `integer` | `16384` | Inner IP tunnel MTU. |
| `network_list` | `string` \| `string[]` | `["tcp", "udp"]` | Allowed transport networks (`"tcp"`, `"udp"`). |
| *`dial` / `dialer` fields* | - | - | Standard dialer fields. |

### `obfuscation` Values (Alias `bypass_method`)

| Value | Behavior |
|---|---|
| `"tls"` *(default, aliases `"tls_obfuscator"`, `"kTlsObfuscator"`, `"1"`, `"obfuscation"`, `"split"`, `""`)* | Outer wrapping of the handshake in TlsObfuscator2 frames. |
| `"none"` *(aliases `"sni"`, `"kSni"`, `"0"`, `"plain"`, `"auto-sni"`)* | Plain TLS handshake with the standard FPTN session-id. |
| `"reality"` | Reality Mode 2 with the Chrome 149 browser template (first sends a decoy ClientHello, then the real handshake in TlsObfuscator2 frames). |
| Browser profiles | Explicit template selection for Reality Mode 2: `reality_chrome145` .. `reality_chrome149`, `reality_firefox149` .. `reality_firefox151`, `reality_yandex24`, `reality_yandex25`, `reality_yandex26_3`, `reality_yandex26_4`, `reality_safari26_4`, `reality_safari26_5` (official names `kSniRealityMode*` and numeric codes `20..24`, `60..62`, `80..83`, `100`, `101` are also accepted). |

The legacy Reality Mode 1 (`"kSniRealityMode"` / `"2"`) is rejected by both the validator and runtime.

### Example

```yaml
upstreams:
  - id: fptn-sub
    type: fptn
    token: fptnb:Base64BrotliTokenPayload
    obfuscation: reality_chrome149
    sni: www.example.com
```

---

## `mtproto`

TCP MTProto upstream supporting classic framed mode, fast `mtproxy` mode, and the native Telegram WebSocket bridge (`telegram-ws` / `kws`). UDP is not supported.

### Supported Fields

| Field | Type | Default | Description |
|---|---|---|---|
| `type` | `string` | - | Required: `mtproto`. |
| `id` (`tag`) | `string` | `""` | Unique upstream identifier. |
| `mode` | `string` | `"mtproto"` | Operating mode: `"mtproto"` (standard packet framing), `"mtproxy"` (fast mode without framing after handshake), or `"telegram-ws"` (alias `"kws"`: WebSocket bridge to Telegram data centers). |
| `server` | `string` | `"web.telegram.org"` (for `telegram-ws`) | Server address. Required for `mtproto`/`mtproxy`; in `telegram-ws` mode, can be omitted or set to a custom domain (`{dc}` substitution is supported). |
| `server_port` (`port`) | `integer` | `443` (for `telegram-ws`) | Server port (`1..=65535`). Required for `mtproto`/`mtproxy`. |
| `secret` | `string` | `""` | 16-byte shared secret as exactly 32 hex characters (optional). |
| `transport` | `string` | `"intermediate"` | MTProto framing (protocol-specific, not V2Ray): `"abridged"`, `"intermediate"`, `"padded_intermediate"` (alias `"padded-intermediate"`), or `"full"`. |
| `tls` | `object` | Enabled automatically for `telegram-ws` | Optional TLS wrapper. |
| *`dial` / `dialer` fields* | - | - | Standard dialer fields. |

### Specifics of `telegram-ws` (`kws`) Mode

- Automatically detects the 64-byte `obfuscated2` header of the Telegram client (with fallback detection by target IP CIDR) to select the data center (`±1..=±5`).
- Connects to `wss://kws{dc}[-1].web.telegram.org/apiws` with the `binary` subprotocol.
- If the WebSocket upgrade fails or the stream is not MTProto `obfuscated2`, transparently falls back to a direct TCP connection replaying the initial header, placing the problematic data center on a 60-second cooldown.

### Example

```yaml
upstreams:
  - id: tg-kws
    type: mtproto
    mode: telegram-ws
```

---

## `openconnect`

Client for enterprise OpenConnect family SSL-VPN protocols over TLS supporting CSTP, userspace IP (`ip`), IPsec ESP (`esp`), and DTLS (`dtls`) modes.

> **Important:** an operational OpenConnect client is configured in `upstreams:` (`type: openconnect` with client fields such as `flavor` / `cookie`, corresponding to `outbounds[]` in Legacy JSON). An `openconnect` entry with system-tunnel parameters (`endpoints` in Legacy JSON) is supported only at the schema validation level (`tachyon-core check`).

### Supported Fields

| Field | Type | Default | Description |
|---|---|---|---|
| `type` | `string` | - | Required: `openconnect`. |
| `id` (`tag`) | `string` | `"openconnect"` | Unique upstream identifier. |
| `server` | `string` | - | Required: VPN gateway address (in `tachyon/v1`, `host:port` shorthand is supported). |
| `server_port` (`port`) | `integer` | - | Required (unless specified in `server: host:port`): gateway port (`1..=65535`). |
| `flavor` | `string` | `"anyconnect"` | Gateway dialect: `"anyconnect"` (Cisco AnyConnect / ocserv), `"gp"` (Palo Alto GlobalProtect), `"nc"` (Juniper Network Connect), `"pulse"` (Pulse Secure / Ivanti), `"f5"` (F5 BIG-IP), or `"fortinet"` (FortiGate). |
| `cookie` | `string` | `""` | Session cookie obtained after authentication (CSTP / GlobalProtect / F5 / Fortinet). |
| `username` | `string` | `""` | Username (required for `flavor: pulse`). |
| `password` | `string` | `""` | User password (required for `flavor: pulse`). |
| `new_password` | `string` | `""` | New password when password change is requested by a Pulse gateway. |
| `realm` | `string` | `""` | Realm name for Pulse gateways. |
| `region` | `string` | `""` | Region name for Pulse gateways. |
| `user_agent` | `string` | `"Mozilla/5.0 (X11; Linux x86_64) openconnect"` | `User-Agent` header. |
| `local_hostname` | `string` | `"openconnect"` | Local hostname reported to the gateway. |
| `urlpath` | `string` | Depends on `flavor` | Tunnel path (default `"/ssl-tunnel-connect.sslvpn"` for `gp`, `"/myvpn"` for `f5`, `"/remote/sslvpn-tunnel"` for `fortinet`). |
| `tunnel` | `string` | `"sess=&hdlc_framing=no&ipv4=yes&ipv6=yes&Z="` | Tunnel parameter string for `f5`. |
| `address` | `string` | Assigned by gateway / `10.10.10.2` | Internal client IPv4 address inside the tunnel. |
| `address_v6` | `string` | - | Internal client IPv6 address inside the tunnel. |
| `mtu` | `string` \| `integer` | `1400` | Tunnel MTU (when checked by the strict schema validator, a string type or omitted field is expected; the runtime reads an integer). |
| `ip` | `boolean` | `false` | Enables the userspace IP stack over the tunnel (provides TCP and UDP inside the IP channel). |
| `esp` | `boolean` | `false` | Enables UDP ESP encapsulation over the tunnel. Requires `ip: true`. |
| `esp_gateway` | `string` | - | Gateway IP address override for ESP probes (must be set only paired with `esp_client` of the same address family). |
| `esp_client` | `string` | - | Client IP address override for ESP probes (only paired with `esp_gateway`). |
| `dtls` | `boolean` | `false` | Enables DTLS transport over UDP. Allowed only for `flavor: anyconnect`. |
| `hip_report` | `boolean` | `true` | Send HIP report when requested by a GlobalProtect (`gp`) gateway. |
| `server_cert_pin` | `string` | `""` | Gateway certificate public key pinning (`pin-sha256:...` format). |
| `tls` | `object` | - | **Required:** enabled `tls` block. |
| *`dial` / `dialer` fields* | - | - | Standard dialer fields. |

### Example

```yaml
upstreams:
  - id: corp-vpn
    type: openconnect
    server: vpn.example.com:443
    flavor: anyconnect
    cookie: webvpn-session-cookie
    ip: true
    dtls: true
    server_cert_pin: "pin-sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
    tls:
      sni: vpn.example.com
```

---

## `trusttunnel`

TrustTunnel protocol client over HTTP/2 (`CONNECT` over TLS) or HTTP/3 (`quic: true`). Supports TCP, UDP (datagram multiplexing via the `_udp2` pseudo-host), and ICMP echo.

### Supported Fields

| Field | Type | Default | Description |
|---|---|---|---|
| `type` | `string` | - | Required: `trusttunnel`. |
| `id` (`tag`) | `string` | `""` | Unique upstream identifier. |
| `server` | `string` | - | Required: server address (in `tachyon/v1`, `host:port` shorthand is supported). |
| `server_port` (`port`) | `integer` | - | Required (unless specified in `server: host:port`): server port (`1..=65535`). |
| `username` | `string` | `""` | HTTP Basic authentication username (must be set strictly as a pair with `password`). |
| `password` | `string` | `""` | HTTP Basic authentication password (must be set strictly as a pair with `username`). |
| `quic` | `boolean` \| `string` | `false` | When `true` (or `"true"` / `"1"`), operates over HTTP/3 QUIC; by default uses HTTP/2 over TCP. |
| `quic_congestion_control` | `string` | `"cubic"` | Congestion control algorithm for `quic: true` mode: `"cubic"`, `"bbr"`, `"bbr2"`, or `"reno"`. |
| `health_check` | `boolean` | `false` | Accepted by validator for schema compatibility. |
| `network` | `string` \| `string[]` | `["tcp", "udp"]` | Allowed transport networks (`"tcp"`, `"udp"`). |
| `tls` | `object` | - | **Required:** enabled `tls` block. |
| *Common QUIC and `dial` / `dialer` fields* | - | - | See the common parameter tables. |

### Example

```yaml
upstreams:
  - id: trusttunnel-h3
    type: trusttunnel
    server: tt.example.com:443
    username: user
    password: secret
    quic: true
    quic_congestion_control: bbr
    tls:
      sni: tt.example.com
```

---

## `wdtt`

Native userspace tunnel client for WDTT / qWDTT / CSQTT over TURN/WebRTC/SRTP with a built-in IP stack (supports TCP and UDP without a system TUN interface).

### Supported Fields

| Field | Type | Default | Description |
|---|---|---|---|
| `type` | `string` | - | Required: `wdtt`. |
| `id` (`tag`) | `string` | `""` | Unique upstream identifier. |
| `server` | `string` | - | Required: remote WDTT server address (in `tachyon/v1`, `host:port` shorthand is supported). |
| `server_port` (`port`) | `integer` | `56000` (`wg`/`raw`), `46000` (`csqtt`/`csqtt_v1`) | Base server port (`1..=65535`). |
| `raw_port` | `integer` | `server_port` | Server port for `mode: raw` (`1..=65535`). |
| `wg_port` | `integer` | - | Optional WireGuard layer port (`1..=65535`). |
| `local_port` | `integer` | - | Optional local port (`1..=65535`). |
| `password` | `string` | - | Required: shared session password. |
| `mode` | `string` | `"wg"` | Protocol mode: `"wg"`, `"raw"`, `"csqtt"`, or `"csqtt_v1"`. |
| `obfs` | `string` | `"audio"` | Media packet framing profile: `"audio"`, `"video"`, or `"unified"`. |
| `srtp_mode` | `string` | `"auto"` | Media stream protection mode: `"auto"`, `"dtls"` (alias `"dtls-srtp"`), or `"wrap"` (alias `"wrap-srtp"`). |
| `hashes` | `string` \| `string[]` | `[]` | Room/link identifiers for fetching dynamic TURN credentials (delimited string or array of strings). |
| `vk_auth_mode` | `string` | `"vkcalls"` | TURN credential provider: `"vkcalls"`, `"legacy"`, `"cookie"`, `"oneme"`, `"max"`, `"yandex"`, or `"telemost"`. |
| `vk_cookie` | `string` | `""` | Cookie for the auth provider (`vk_auth_mode: cookie`). |
| `vk_token` | `string` | `""` | Auth token for fetching TURN credentials. |
| `vk_client_ids` | `string` \| `string[]` | `[]` | List of client identifiers for the auth provider. |
| `turn_server` / `turn_urls` | `string` \| `string[]` | `[]` | Explicit list of TURN server addresses/URLs (static TURN configuration). |
| `turn_username` | `string` | `""` | Static TURN server username. |
| `turn_password` | `string` | `""` | Static TURN server password. |
| `turn_transport` | `string` | `"auto"` | Transport for connecting to the TURN server: `"auto"`, `"tcp"`, `"udp"`, or `"tcp_tls"` (alias `"tls"`). |
| `workers` | `integer` | `1` (direct), `4` (`csqtt`), `18` (TURN) | Number of parallel workers/channels (`1..=126`). |
| `device_id` | `string` | Computed deterministically | Device identifier for the session. |
| `mtu` | `integer` | `1280` | Inner tunnel MTU (`576..=1500`). |
| `chunk1` | `boolean` | `true` | Enables single-fragment payload splitting mode. |
| `wg_private_key` | `string` | `""` | Optional WireGuard private key (for `wg` mode). |
| `wg_peer_public_key` | `string` | `""` | Optional remote peer public key (for `wg` mode). |
| `wg_address` | `string` | `""` | Optional client address inside the WireGuard tunnel. |
| *`dial` / `dialer` fields* | - | - | Standard dialer fields. |

### Example

```yaml
upstreams:
  - id: wdtt-out
    type: wdtt
    server: 203.0.113.30:46000
    password: wdtt-session-password
    mode: csqtt
    obfs: audio
    srtp_mode: auto
    turn_urls:
      - "turn:turn.example.com:3478?transport=tcp"
    turn_username: turn-user
    turn_password: turn-password
    turn_transport: tcp
    workers: 4
    mtu: 1280
```

---

## Tunnel Endpoints in `upstreams` (Legacy `endpoints`)

In native `tachyon/v1` YAML, L3 tunnels (`wireguard` / `awg`, `openvpn-client`, `tailscale`) are declared directly in the unified `upstreams:` list alongside proxy upstreams (the engine automatically compiles them into internal `endpoints`; in Legacy JSON, they live in the root `endpoints` array). After initialization, each such endpoint is registered in the router by its `id` (`tag`) and used in `routing.rules`, `select` (`selector`), `auto` (`urltest`), `chain`, and `via` (`detour`) in the exact same way as any upstream (supporting TCP and UDP). Complete tables of their fields are given in [Endpoints (`endpoints`)](../endpoints.md).

### `wireguard` (`endpoints`)

In `tachyon/v1` YAML, use `type: wireguard` or the short alias `type: awg` inside `upstreams:` (entries with `peers`, `address`, `local_address`, or `private_key` are automatically compiled as L3 endpoints). In Legacy JSON, the old `{"type": "wireguard", ...}` format inside the **`outbounds` array has been removed** and is rejected by the validator with a prompt to move the definition to the `endpoints` section.

Standard WireGuard and AmneziaWG 2.0/3.x extensions (`jc`/`jmin`/`jmax`/`s1`-`s4`/`h1`-`h4`/`i1`-`i5` obfuscation parameters, port hopping, userspace and system modes) are supported. The detailed schema is provided in [Endpoints (`endpoints`)](../endpoints.md).

### `openvpn-client`

The OpenVPN client is configured in `upstreams:` (in Legacy JSON: in the `endpoints` section) with `type: openvpn-client` (not in Legacy `outbounds`).

- When no routes are pushed on the session, `idle_timeout: 90s` is used.
- In the `v0.7.7` runtime, userspace mode with a pre-shared key (`mode: static_key`, `static_key` / `static_key_path`, TCP and UDP, backup `servers` list, `remote_random`, `mtu`, `cipher`, `auth`, `mss_fix`, `replay_window`, `ping_interval`, `ping_restart`) is supported.
- `mode: tls` and system interface `system: true` are checked by the schema validator, but not implemented in the current runtime.

### `tailscale`

In `tachyon/v1` YAML, Tailscale is configured in `upstreams:` with `type: tailscale` (in Legacy JSON: in the `endpoints` section, not in `outbounds`).

- At runtime, userspace mode (Noise_IK, WireGuard mesh, DERP relays), subnet routes, advertising and using remote exit nodes are supported; the created node is routed by its `id` (`tag`) for TCP and UDP.
- System interface (`system_interface: true`), Taildrop, and hosting a custom relay are not supported in the current runtime.
- The full field specification is provided in [Endpoints (`endpoints`)](../endpoints.md).
