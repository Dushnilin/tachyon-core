# Proxy Protocols (`upstreams` / `outbounds`)

> **Language:** [Русский](../../../02-config/outbounds/proxy-protocols.md) · **English**

This section specifies the client proxy upstreams of `tachyon-core` (`v0.7.7`) in native `tachyon/v1` YAML (`upstreams:`): `vless`, `vmess`, `trojan`, `shadowsocks`, `anytls`, `shadowtls`, `naive`, `snell`, as well as types with schema validation support (`ssh`, `tor`, `sudoku`).

The `dial` (`dialer`), `tls` (including `sni`, `fingerprint` / `utls`, `reality`, `ech`), `transport` (`http`, `ws`, `quic`, `grpc`, `httpupgrade`, `xhttp`), `mux` (`multiplex`: `h2mux`, `smux`, `yamux`), and `udp_over_tcp` fields are described in detail in [Common Configuration Objects](../common-objects.md).

---

## `vless`

VLESS protocol client supporting the `xtls-rprx-vision` flow (short alias `vision` in `tachyon/v1`), `mlkem768x25519plus` post-quantum encryption, TLS / REALITY / uTLS, all V2Ray transports (including `xhttp`), multiplexing, and three UDP packet encoding modes.

### Supported Fields

| Field | Type | Default | Description |
|---|---|---|---|
| `type` | `string` | - | Required: `vless`. |
| `id` (`tag` in Legacy JSON) | `string` | `""` | Unique upstream identifier. |
| `server` | `string` | - | Required: server address (in `tachyon/v1`, `host:port` shorthand is supported). |
| `server_port` (`port`) | `integer` | - | Required (unless specified in `server: host:port`): server port (`1..=65535`). |
| `uuid` | `string` | - | Required: user identifier (standard hyphenated UUID, 32 hex characters, or an arbitrary string converted to UUIDv5). |
| `flow` | `string` | `""` | Flow mode: `""`, `"none"`, `"xtls-rprx-vision"` (alias `vision` in `tachyon/v1`), or `"xtls-rprx-vision-udp443"`. Applied to TCP and XUDP, not applied to plain UDP. |
| `encryption` | `string` | `"none"` | Protocol-level VLESS encryption: `""` / `"none"` or an `mlkem768x25519plus` specification string (see format below). |
| `network` | `string` \| `string[]` | `["tcp", "udp"]` | Allowed transport networks (`"tcp"`, `"udp"`). |
| `packet_encoding` | `string` | `"xudp"` | UDP datagram transfer mode: `"xudp"` (default when omitted), `"packetaddr"` (per-packet addressing via `sp.packet-addr.v2fly.arpa`), or `""` (plain length framing `[len:u16][payload]`). |
| `tls` | `object` | - | Client TLS object (supports `sni`, `fingerprint` / uTLS, REALITY X25519 and post-quantum REALITY `X25519MLKEM768`, ECH; in `tachyon/v1`, `enabled: true` is set automatically). |
| `transport` | `object` | - | V2Ray transport (`http`, `ws`, `quic`, `grpc`, `httpupgrade`, `xhttp`). The `quic` transport requires `tls` to be enabled. |
| `mux` (`multiplex`) | `object` | - | Multiplexing settings (`h2mux`, `smux`, `yamux`). |
| *`dial` / `dialer` fields* | - | - | Standard dialer fields. |

### `encryption` String Format (`mlkem768x25519plus`)

The `encryption` field enables authenticated encryption and post-quantum key exchange (X25519 + ML-KEM-768) directly at the VLESS layer: both standalone and combined with TLS/REALITY and `xtls-rprx-vision`.

Client string syntax:

```text
mlkem768x25519plus.<appearance>.<rtt>[.<padding_block>...].<key>[.<key>...]
```

| Segment | Allowed Values | Purpose |
|---|---|---|
| Method | `mlkem768x25519plus` | The only supported method. |
| `<appearance>` | `native`, `xorpub`, `random` | On-wire AEAD header framing: styled as TLS 1.3 records (`native`), XOR-masked with public keys (`xorpub`), or completely pseudorandom (`random`). |
| `<rtt>` | `0rtt`, `1rtt` | Handshake mode: `0rtt` (session ticket reuse) or `1rtt` (full handshake for every connection). |
| `<padding_block>` | `prob-from-to` (optional, one or more dot-separated) | Probabilistic padding and delay blocks (even indices: lengths in bytes, odd: intervals). For the first block, `prob >= 100` and lengths `>= 35` are required; total maximum length of all blocks does not exceed `65553` bytes. |
| `<key>` | Base64 URL-safe without `=` (one or more) | Server public keys: 32 bytes (X25519) and/or 1184 bytes (ML-KEM-768). |

### Examples

VLESS + REALITY + Vision:

```yaml
upstreams:
  - id: vless-reality
    type: vless
    server: 203.0.113.10:443
    uuid: 11111111-2222-3333-4444-555555555555
    flow: vision
    packet_encoding: xudp
    tls:
      sni: www.example.com
      fingerprint: chrome
      reality:
        public_key: 9jr066Au19oq2J4Ve6OBxG5GdSoMQ7AZEaiwMbMQMmk
        short_id: 0123456789abcdef
```

VLESS + XHTTP + post-quantum `encryption`:

```yaml
upstreams:
  - id: vless-xhttp-pq
    type: vless
    server: edge.example.com:443
    uuid: 11111111-2222-3333-4444-555555555555
    encryption: mlkem768x25519plus.native.0rtt.100-111-1111.75-0-111.AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE
    tls:
      sni: edge.example.com
      fingerprint: chrome_pq
    transport:
      type: xhttp
      path: /xhttp
      mode: stream-up
```

---

## `vmess`

VMess protocol client supporting AEAD headers (`alter_id: 0`), backward compatibility with `alter_id > 0`, automatic cipher selection, V2Ray transports, and multiplexing.

### Supported Fields

| Field | Type | Default | Description |
|---|---|---|---|
| `type` | `string` | - | Required: `vmess`. |
| `id` (`tag`) | `string` | `""` | Unique upstream identifier. |
| `server` | `string` | - | Required: server address (in `tachyon/v1`, `host:port` shorthand is supported). |
| `server_port` (`port`) | `integer` | - | Required (unless specified in `server: host:port`): server port (`1..=65535`). |
| `uuid` | `string` | - | Required: user UUID (or a string converted to UUIDv5). |
| `security` | `string` | `"auto"` | Payload cipher: `"auto"`, `"aes-128-gcm"`, `"chacha20-poly1305"`, `"none"`, `"zero"`. In `"auto"` mode, when TLS is enabled without `global_padding`/`authenticated_length` and `alter_id: 0`, it attempts to use zero overhead (`zero`), falling back to the hardware-preferred AEAD (`aes-128-gcm` or `chacha20-poly1305`). |
| `alter_id` | `integer` | `0` | Number of alter IDs. Value `0` enables the modern AEAD VMess header (recommended); values `> 0` enable the legacy header format. |
| `global_padding` | `boolean` | `false` | Enables global random padding of data blocks. |
| `authenticated_length` | `boolean` | `false` | Enables authenticated encryption of the block length field (ignored when `security: none`). |
| `network` | `string` \| `string[]` | `["tcp", "udp"]` | Allowed transport networks (`"tcp"`, `"udp"`). |
| `packet_encoding` | `string` | `""` | UDP encoding: `""` (one VMess block per datagram, default), `"xudp"`, or `"packetaddr"`. |
| `tls` | `object` | - | Optional TLS object. |
| `transport` | `object` | - | V2Ray transport (`http`, `ws`, `quic`, `grpc`, `httpupgrade`, `xhttp`). |
| `mux` (`multiplex`) | `object` | - | Multiplexing settings (`h2mux`, `smux`, `yamux`). |
| *`dial` / `dialer` fields* | - | - | Standard dialer fields. |

### Example

```yaml
upstreams:
  - id: vmess-ws
    type: vmess
    server: vmess.example.com:443
    uuid: 11111111-2222-3333-4444-555555555555
    security: auto
    alter_id: 0
    global_padding: false
    authenticated_length: true
    tls:
      sni: vmess.example.com
    transport:
      type: ws
      path: /vmess
```

---

## `trojan`

Trojan protocol client (SHA-224 password authentication). Supports TCP, UDP, TLS/uTLS/REALITY, V2Ray transports, and multiplexing.

### Supported Fields

| Field | Type | Default | Description |
|---|---|---|---|
| `type` | `string` | - | Required: `trojan`. |
| `id` (`tag`) | `string` | `""` | Unique upstream identifier. |
| `server` | `string` | - | Required: server address (in `tachyon/v1`, `host:port` shorthand is supported). |
| `server_port` (`port`) | `integer` | - | Required (unless specified in `server: host:port`): server port (`1..=65535`). |
| `password` | `string` | - | Required: Trojan password. |
| `network` | `string` \| `string[]` | `["tcp", "udp"]` | Allowed transport networks (`"tcp"`, `"udp"`). |
| `tls` | `object` | - | TLS object (in `tachyon/v1`, `enabled: true` is set automatically; may be omitted when running over an external `via` / `detour`). |
| `transport` | `object` | - | V2Ray transport (`http`, `ws`, `quic`, `grpc`, `httpupgrade`, `xhttp`). |
| `mux` (`multiplex`) | `object` | - | Multiplexing settings (`h2mux`, `smux`, `yamux`). |
| *`dial` / `dialer` fields* | - | - | Standard dialer fields. |

### Example

```yaml
upstreams:
  - id: trojan-out
    type: trojan
    server: trojan.example.com:443
    password: strong-password
    tls:
      sni: trojan.example.com
      alpn:
        - h2
        - http/1.1
```

---

## `shadowsocks`

Shadowsocks client with full support for Shadowsocks-2022 (BLAKE3), AEAD, stream ciphers, `none`, native UDP, UoT, multiplexing, and an optional TLS wrapper.

### Supported Fields

| Field | Type | Default | Description |
|---|---|---|---|
| `type` | `string` | - | Required: `shadowsocks`. |
| `id` (`tag`) | `string` | `""` | Unique upstream identifier. |
| `server` | `string` | - | Required: server address (in `tachyon/v1`, `host:port` shorthand is supported). |
| `server_port` (`port`) | `integer` | - | Required (unless specified in `server: host:port`): server port (`1..=65535`). |
| `method` | `string` | - | Required: encryption method (see table below). |
| `password` | `string` | `""` | Password or Base64 key (required for all methods except `"none"`). For `2022-blake3-aes-*-gcm`, a `:`-separated key chain `server_psk:user_psk` is allowed (for `2022-blake3-chacha20-poly1305`, an extended header with `:` is not supported). |
| `plugin` | `string` | `""` | SIP003 plugin name (accepted by validator for configuration compatibility; external binary plugins are not launched at runtime). |
| `plugin_opts` | `string` | `""` | SIP003 plugin options (accepted by validator for compatibility). |
| `network` | `string` \| `string[]` | `["tcp", "udp"]` | Allowed transport networks (`"tcp"`, `"udp"`). |
| `udp_over_tcp` | `boolean` \| `object` | `false` | UDP transmission over a TCP tunnel (UoT v1/v2) instead of native UDP. |
| `mux` (`multiplex`) | `object` | - | Multiplexing settings (`h2mux`, `smux`, `yamux`). |
| `tls` | `object` | - | Optional TLS wrapper around the entire Shadowsocks session. |
| *`dial` / `dialer` fields* | - | - | Standard dialer fields. |

### Supported Encryption Methods (`method`)

| Family | `method` Values | `password` Requirements |
|---|---|---|
| Shadowsocks-2022 | `2022-blake3-aes-128-gcm` | Base64 of 16 bytes (`psk1:psk2` allowed). |
| Shadowsocks-2022 | `2022-blake3-aes-256-gcm` | Base64 of 32 bytes (`psk1:psk2` allowed). |
| Shadowsocks-2022 | `2022-blake3-chacha20-poly1305` | Base64 of 32 bytes (single key, no `:`). |
| AEAD | `aes-128-gcm`, `aes-192-gcm`, `aes-256-gcm`, `chacha20-ietf-poly1305`, `xchacha20-ietf-poly1305` | Arbitrary non-empty password. |
| Stream (legacy) | `aes-128-ctr`, `aes-192-ctr`, `aes-256-ctr`, `aes-128-cfb`, `aes-192-cfb`, `aes-256-cfb`, `rc4-md5`, `chacha20-ietf`, `xchacha20` | Arbitrary non-empty password. |
| Unencrypted | `none` | Password not required (used inside a secured `via` / `detour` or TLS). |

### Example

```yaml
upstreams:
  - id: ss-2022
    type: shadowsocks
    server: ss.example.com:8388
    method: 2022-blake3-aes-128-gcm
    password: YWJjZGVmZ2hpamtsbW5vcA==
    udp_over_tcp:
      enabled: true
      version: 2
```

---

## `anytls`

AnyTLS protocol client: authenticated multiplexed stream over TLS with an adaptive session pool. Supports TCP and UDP (via built-in UoT encapsulation).

### Supported Fields

| Field | Type | Default | Description |
|---|---|---|---|
| `type` | `string` | - | Required: `anytls`. |
| `id` (`tag`) | `string` | `""` | Unique upstream identifier. |
| `server` | `string` | - | Required: server address (in `tachyon/v1`, `host:port` shorthand is supported). |
| `server_port` (`port`) | `integer` | - | Required (unless specified in `server: host:port`): server port (`1..=65535`). |
| `password` | `string` | `""` | Authentication password (SHA-256 is transmitted on the wire). |
| `tls` | `object` | - | **Required:** enabled `tls` block (`enabled: true` is set automatically in `tachyon/v1`). Supports `fingerprint` / uTLS and standard client TLS options. |
| `client_metadata` | `string` | `"tachyon-core/anytls"` | Client identifier string sent to the server in the settings frame. |
| `idle_session_check_interval` | `duration` | - | Accepted by validator for schema compatibility (at runtime, pool size and lifetime are managed adaptively). |
| `idle_session_timeout` | `duration` | - | Accepted by validator for schema compatibility (managed adaptively). |
| `min_idle_session` | `integer` | - | Accepted by validator for schema compatibility (managed adaptively). |
| *`dial` / `dialer` fields* | - | - | Standard dialer fields, **except `tcp_fast_open: true`** (prohibited by validator and runtime). |

### Example

```yaml
upstreams:
  - id: anytls-out
    type: anytls
    server: anytls.example.com:443
    password: anytls-password
    tls:
      sni: anytls.example.com
      fingerprint: chrome
```

---

## `shadowtls`

ShadowTLS protocol client (versions 2 and 3). Performs a TLS 1.3 ClientHello with a browser profile (via `tls.fingerprint` / `tls.utls`, defaulting to Chrome) to a masquerading SNI and embeds HMAC authentication in the `Session ID`. Typically used paired with an inner proxy upstream (`shadowsocks`, `vmess`, etc.) referencing the `shadowtls` identifier in its `via` (`detour`) field.

### Supported Fields

| Field | Type | Default | Description |
|---|---|---|---|
| `type` | `string` | - | Required: `shadowtls`. |
| `id` (`tag`) | `string` | `"shadowtls"` | Unique upstream identifier. |
| `server` | `string` | - | Required: ShadowTLS server address (in `tachyon/v1`, `host:port` shorthand is supported). |
| `server_port` (`port`) | `integer` | - | Required (unless specified in `server: host:port`): server port (`1..=65535`). |
| `version` | `integer` | `3` | Protocol version: `2` or `3` (recommended `3`). Version `1` is not supported at runtime. |
| `password` | `string` | - | Required: shared password for handshake HMAC authentication. |
| `tls` | `object` | - | **Required:** `tls` block (`enabled: true` is set automatically). `tls.sni` (`tls.server_name`) sets the masquerading domain SNI; `tls.alpn` and `tls.fingerprint` / `tls.utls` are supported. |
| *`dial` / `dialer` fields* | - | - | Standard dialer fields. |

### Example (Paired with Shadowsocks via `via`)

```yaml
upstreams:
  - id: ss-over-stls
    type: shadowsocks
    server: 127.0.0.1:8388
    method: 2022-blake3-aes-128-gcm
    password: YWJjZGVmZ2hpamtsbW5vcA==
    via: stls-transport

  - id: stls-transport
    type: shadowtls
    server: 203.0.113.20:443
    version: 3
    password: shadowtls-shared-secret
    tls:
      sni: www.example.com
      fingerprint: chrome
```

---

## `naive`

NaiveProxy client over HTTP/2 (`CONNECT` over TLS, ALPN `h2`) or HTTP/3 (`quic: true`, over QUIC) with its signature `Padding` header and framing of the initial 8 blocks in each direction.

### Supported Fields

| Field | Type | Default | Description |
|---|---|---|---|
| `type` | `string` | - | Required: `naive`. |
| `id` (`tag`) | `string` | `""` | Unique upstream identifier. |
| `server` | `string` | - | Required: server address (in `tachyon/v1`, `host:port` shorthand is supported). |
| `server_port` (`port`) | `integer` | - | Required (unless specified in `server: host:port`): server port (`1..=65535`). |
| `username` | `string` | `""` | HTTP Basic authentication username (used together with `password`). |
| `password` | `string` | `""` | HTTP Basic authentication password. |
| `extra_headers` | `object` | `{}` | Additional HTTP headers for the `CONNECT` request (`map[string]string` or `map[string]string[]`). |
| `udp_over_tcp` | `boolean` \| `object` | `false` | Enables UDP support via UoT v1/v2. Without `udp_over_tcp` enabled, UDP connections via `naive` are unavailable. If the remote server explicitly rejects UoT, the client caches this state. |
| `quic` | `boolean` | `false` | When `true`, uses HTTP/3 over QUIC transport instead of HTTP/2 over TCP. |
| `quic_congestion_control` | `string` | `"cubic"` | QUIC congestion control algorithm: `"cubic"`, `"bbr"`, `"bbr2"`, `"reno"`. Validated by the validator regardless of the `quic` value. |
| `insecure_concurrency` | `integer` | `0` | Accepted by validator for schema compatibility (ignored at runtime; session pool is managed automatically). |
| `stream_receive_window` | `string` \| `integer` | - | Accepted by validator (byte/memory format); at runtime, windows are tuned adaptively. |
| `quic_session_receive_window` | `string` \| `integer` | - | Accepted by validator; managed adaptively at runtime. |
| `tls` | `object` | - | **Required:** enabled `tls` block. Fields `tls.insecure: true` and `tls.disable_sni: true` are **prohibited** by validator and runtime. |
| *`dial` / `dialer` fields* | - | - | Standard dialer fields. |

### Example

```yaml
upstreams:
  - id: naive-h3
    type: naive
    server: naive.example.com:443
    username: user
    password: secret-password
    quic: true
    quic_congestion_control: bbr
    udp_over_tcp:
      enabled: true
      version: 2
    tls:
      sni: naive.example.com
```

---

## `snell`

Client for the Snell protocol versions 4, 5, and 6. Supports TCP, UDP, and connection reuse (`reuse`). The set of additional fields depends on the selected `version`.

### Supported Fields

| Field | Type | Default | Description |
|---|---|---|---|
| `type` | `string` | - | Required: `snell`. |
| `id` (`tag`) | `string` | `""` | Unique upstream identifier. |
| `server` | `string` | - | Required: server address (in `tachyon/v1`, `host:port` shorthand is supported). |
| `server_port` (`port`) | `integer` | - | Required (unless specified in `server: host:port`): server port (`1..=65535`). |
| `version` | `integer` | - | Required: protocol version (`4`, `5`, or `6`). |
| `psk` | `string` | - | Required: Pre-Shared Key for authentication. |
| `userkey` | `string` | `""` | Optional user key (at most 255 bytes long). |
| `reuse` | `boolean` | `false` | Enables the Snell TCP session reuse pool. |
| `network` | `string` \| `string[]` | `["tcp", "udp"]` | Allowed transport networks (`"tcp"`, `"udp"`). |
| `obfs_mode` | `string` | `""` | **v4 / v5 only:** obfuscation mode (`""`, `"none"`, `"http"`, `"tls"`). |
| `obfs_host` | `string` | `""` | **v4 / v5 only:** `Host` / SNI value for `http` or `tls` obfuscation. |
| `obfs` | `object` | - | **v4 / v5 only:** alternative object format for obfuscation: `{ mode: "http" \| "tls" \| "none", host: "..." }` (`type` key is allowed instead of `mode`). |
| `udp_over_tcp` | `boolean` \| `object` | `false` | **v4 / v5 only:** accepted by validator for schema compatibility. |
| `mode` | `string` | `"default"` | **v6 only:** Snell v6 operating mode: `"default"` (with traffic shaping), `"unshaped"`, or `"unsafe-raw"`. |
| *`dial` / `dialer` fields* | - | - | Standard dialer fields. |

> **Important:** the validator strictly separates version-specific fields. Specifying `obfs`/`obfs_mode`/`obfs_host`/`udp_over_tcp` with `version: 6` or specifying `mode` with `version: 4`/`5` will result in a configuration validation error.

### Examples

Snell v4 with TLS obfuscation:

```yaml
upstreams:
  - id: snell-v4
    type: snell
    server: snell.example.com:6160
    version: 4
    psk: my-pre-shared-key
    reuse: true
    obfs:
      mode: tls
      host: www.example.com
```

Snell v6:

```yaml
upstreams:
  - id: snell-v6
    type: snell
    server: snell6.example.com:6160
    version: 6
    psk: my-v6-pre-shared-key
    reuse: true
    mode: default
```

---

## `ssh`

TCP connection tunneling over SSH.

> **Support status:** the `ssh` type and all listed fields are checked by the validator (`tachyon-core check`), but are not implemented in the `v0.7.7` runtime.

### Supported Fields (Schema Validation)

| Field | Type | Default | Description |
|---|---|---|---|
| `type` | `string` | - | Required: `ssh`. |
| `id` (`tag`) | `string` | `""` | Unique upstream identifier. |
| `server` | `string` | - | SSH server address. |
| `server_port` (`port`) | `integer` | `22` | SSH server port. |
| `user` | `string` | `""` | SSH username. |
| `password` | `string` | `""` | User password. |
| `private_key` | `string` \| `string[]` | - | PEM-formatted private key (string or array of strings). |
| `private_key_path` | `string` | `""` | Path to private key file. |
| `private_key_passphrase` | `string` | `""` | Passphrase to decrypt the private key. |
| `host_key` | `string` \| `string[]` | - | Expected host public keys for server authenticity verification. |
| `host_key_algorithms` | `string` \| `string[]` | - | Allowed host key algorithms. |
| `client_version` | `string` | `""` | Custom SSH client identification string. |
| `cipher` | `string` \| `string[]` | - | List of preferred SSH ciphers. |
| `mac` | `string` \| `string[]` | - | List of MAC algorithms. |
| `kex_algorithm` | `string` \| `string[]` | - | List of key exchange (KEX) algorithms. |
| *`dial` / `dialer` fields* | - | - | Standard dialer fields. |

---

## `tor`

Outbound connection via an external or embedded Tor process.

> **Support status:** the `tor` type and its fields are checked by the validator (`tachyon-core check`), but are not implemented in the `v0.7.7` runtime.

### Supported Fields (Schema Validation)

| Field | Type | Default | Description |
|---|---|---|---|
| `type` | `string` | - | Required: `tor`. |
| `id` (`tag`) | `string` | `""` | Unique upstream identifier. |
| `executable_path` | `string` | `""` | Path to the `tor` executable. |
| `extra_args` | `string[]` | `[]` | Additional command-line arguments. |
| `data_directory` | `string` | `""` | Tor state storage directory. |
| `torrc` | `object` | `{}` | Dictionary of `torrc` directives (`map[string]string`). |
| *`dial` / `dialer` fields* | - | - | Standard dialer fields. |

---

## `sudoku`

> **Support status:** the `sudoku` type is registered in the list of allowed configuration types (`tachyon-core check`) and is supported when parsing URI subscriptions (`table_type`, `custom_table`, `custom_tables`, `enable_pure_downlink`, `disable_http_mask`, `http_mask_mode`, `http_mask_host`, `http_mask_path_root`, `http_mask_multiplex`), but client implementation is absent in the `v0.7.7` runtime: starting a configuration with this upstream returns an initialization error.
