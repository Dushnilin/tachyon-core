# Server Proxy Inbounds

> **Language:** [Русский](../../../02-config/inbounds/proxy-protocols.md) · **English**

This section describes the server proxy handlers of `tachyon-core` (`v0.7.7`, the `listeners:` section in `tachyon/v1` YAML or `inbounds` in Legacy JSON, available in the `full` build; for all TLS inbounds, hot reloading of the certificate and key pair without dropping connections is supported):

- [`vless`](#vless)
- [`vmess`](#vmess)
- [`trojan`](#trojan)
- [`shadowsocks`](#shadowsocks)
- [`anytls`](#anytls)
- [`shadowtls`](#shadowtls)
- [`naive`](#naive)
- [`snell`](#snell)

All listed types inherit common listening fields (`listen`, `listen_port`, `ipv6_only`, `udp_timeout`, `detour`, `filter`, `ips_excluded`, `domains_excluded`, `fullcone`, `udp_nat_mode`, `udp_fullcone_max_bindings`, etc.). The specification of common objects `listen`, server `tls` (including REALITY X25519 and post-quantum `X25519MLKEM768`), `transport`, and `multiplex` is provided in [common-objects.md](../common-objects.md).

---

## `vless`

Server inbound for the VLESS protocol (TCP, UDP, `packetaddr`, XUDP, `h2mux`/`smux`/`yamux`, and UoT v1/v2) supporting `xtls-rprx-vision`, post-quantum payload encryption `decryption`, redirection of unauthenticated requests (`fallback` / `fallback_for_alpn`), and `tarpit` protection.

### Runtime Behavior

- **Flows (`flow`)**: for each user in `users[].flow`, you can specify `""` (normal mode) or `"xtls-rprx-vision"` (`"xtls-rprx-vision-udp443"` is normalized to `"xtls-rprx-vision"`). The `xtls-rprx-vision` mode does not allow raw UDP commands (`0x02`) - for UDP in Vision, clients use XUDP (command `0x03`), which is supported by the server (up to 1024 sessions per connection).
- **Post-quantum encryption (`decryption`)**: supports `"none"` (default) or a specification string:
  ```
  mlkem768x25519plus.<native|xorpub|random>.<0rtt|1rtt|<N>s>[.<padding>...].<private_key_or_seed>...
  ```
  where:
  - traffic appearance: `native` (TLS 1.3-style AEAD headers), `xorpub` (XOR with public key), `random` (random stream);
  - session ticket lifetime: `1rtt` / `0s` (full handshake, `0`), `0rtt` (`600` seconds), or `<N>s` (arbitrary number of seconds);
  - optional padding blocks of the form `<probability>-<min>-<max>` (dot-separated; for the first block, probability `>= 100`, bounds `>= 35`, total maximum length `<= 65553`);
  - one or more private keys in unpadded base64url format (no `=`): 32 bytes (X25519) or 64 bytes (ML-KEM-768 seed).
- **Active probing protection (`fallback`, `fallback_for_alpn`, `tarpit`)**: while reading the VLESS header, up to the first 4096 bytes of the stream are captured. On authentication failure (if the client sent a non-empty prefix):
  - if the negotiated ALPN matches a key in `fallback_for_alpn` or if `fallback` is present, the server connects to the specified backend server (5 s connect timeout, up to 60 s session), replays the captured prefix, and transparently proxies the connection;
  - otherwise, if `tarpit: true`, the connection is held with slow byte-by-byte delivery of a dummy HTTP response (at most 64 concurrent tarpit slots per process).
- **Transports and multiplexing**: supports `ws`, `httpupgrade`, `http`/`h2`, `grpc`, `xhttp` (`transport`), `h2mux`, `smux`, `yamux` (`multiplex`), `XUDP`, and `UoT` v1/v2.
- **Hot user reload**: the `users` list is updated during `reload_in_place` without restarting the socket.

### `vless` Configuration Fields

| Field | Type | Default | Description |
|---|---|---|---|
| `type` | `string` | required | `"vless"`. |
| `id` (`tag`) | `string` | `"vless"` | Listener identifier (`id` in `tachyon/v1`, `tag` in Legacy JSON). |
| `listen` | `string` | `"127.0.0.1"` | Listening IP address (`"[::]:443"` in `tachyon/v1` or `"::"` for dual-stack). |
| `listen_port` | `uint16` | required | TCP listening port. |
| `users` | `object[]` | required | Non-empty user array: `{"name": "...", "uuid": "...", "flow": "..."}`. Non-standard strings in `uuid` are converted to UUIDv5. |
| `decryption` | `string` | `"none"` | `"none"` or `mlkem768x25519plus....` specification for VLESS Encryption decryption. |
| `fallback` | `object` | - | Target redirection server on authentication failure: `{"server": "...", "server_port": 80}`. |
| `fallback_for_alpn` | `object` | `{}` | Map `ALPN -> {"server": "...", "server_port": ...}` taking precedence over `fallback` (e.g., `"h2"`, `"http/1.1"`). |
| `tarpit` | `bool` | `false` | Hold unauthenticated connections in a tarpit (if `fallback` did not match). |
| `tls` | `object` | - | Server TLS / REALITY (see [common-objects.md](../common-objects.md)). |
| `transport` | `object` | - | Server V2Ray transport (`ws`, `httpupgrade`, `http`/`h2`, `grpc`, `xhttp`). |
| `multiplex` | `object` | - | Server multiplexer configuration (`h2mux`, `smux`, `yamux`: `{"enabled": true, "protocol": "h2mux", "padding": true}`). |

### Example `vless` Configuration (REALITY + `xtls-rprx-vision`)

```yaml
listeners:
  - id: vless-reality-in
    type: vless
    listen: "[::]:443"
    users:
      - name: alice
        uuid: 27848739-7e62-4138-9fd3-098a63964b6b
        flow: xtls-rprx-vision
    tls:
      sni: www.example.com
      reality:
        handshake:
          server: www.example.com
          server_port: 443
        private_key: TIzKTnynZatXK58861-8PoNiX-nv_e1eIUx39QTBjWc
        short_id:
          - "0123456789abcdef"
```

### Example `vless` Configuration (TLS + `xhttp` + `fallback`)

```yaml
listeners:
  - id: vless-xhttp-in
    type: vless
    listen: "[::]:8443"
    users:
      - name: bob
        uuid: a1b2c3d4-e5f6-4789-abcd-ef0123456789
    decryption: none
    fallback:
      server: 127.0.0.1
      server_port: 8080
    fallback_for_alpn:
      h2:
        server: 127.0.0.1
        server_port: 8081
    tarpit: true
    transport:
      type: xhttp
      path: /xhttp
      mode: auto
    tls:
      cert: /etc/tachyon-core/cert.pem
      key: /etc/tachyon-core/key.pem
```

---

## `vmess`

Server inbound for the VMess protocol with AEAD header authentication.

### Runtime Behavior

- **Authentication and replay protection**: the server verifies each user's AEAD Auth ID, allowing a system clock skew between client and server within `±120` seconds, and rejects duplicate Auth IDs within the same 120-second window. The legacy `alterId > 0` (MD5) mode is not used.
- **Protocols**: supports TCP, UDP (`COMMAND_UDP = 2`), `h2mux` (`sp.mux.sing-box.arpa:444`), UoT v1/v2, as well as all server transports (`ws`, `httpupgrade`, `http`/`h2`, `grpc`, `xhttp`) and server `tls`.
- **Hot user reload**: the `users` list is updated during `reload_in_place`.

### `vmess` Configuration Fields

| Field | Type | Default | Description |
|---|---|---|---|
| `type` | `string` | required | `"vmess"`. |
| `id` (`tag`) | `string` | `"vmess"` | Listener identifier. |
| `listen` | `string` | `"127.0.0.1"` | Listening IP address. |
| `listen_port` | `uint16` | required | TCP listening port. |
| `users` | `object[]` | required | Non-empty user array: `{"name": "...", "uuid": "..."}`. The `alterId` field (if present) must be `0`. |
| `tls` | `object` | - | Server TLS / REALITY. |
| `transport` | `object` | - | Server V2Ray transport (`ws`, `httpupgrade`, `http`/`h2`, `grpc`, `xhttp`). |
| `multiplex` | `object` | - | Server `h2mux` (`{"enabled": true}`). |

### Example `vmess` Configuration

```yaml
listeners:
  - id: vmess-ws-in
    type: vmess
    listen: "[::]:10086"
    users:
      - name: user1
        uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    transport:
      type: ws
      path: /vmess-ws
    tls:
      cert: /etc/tachyon-core/cert.pem
      key: /etc/tachyon-core/key.pem
```

---

## `trojan`

Server inbound for the Trojan protocol (56-byte SHA-224 hex password hash + CRLF + command + SOCKS address + CRLF).

### Runtime Behavior

- **Password uniqueness**: passwords of all entries in `users` must be unique; duplicates are rejected at startup.
- **UDP compatibility**: the server accepts both variants of the UDP command byte: `0x02` (`sing-box` format) and `0x03` (`Xray` format), as well as `0x7f` and `sp.mux.sing-box.arpa:444` for `h2mux` and UoT v1/v2.
- **Probing protection**: supports `fallback`, `fallback_for_alpn`, and `tarpit` identically to `vless`.
- **Hot user reload**: the `users` list is updated during `reload_in_place`.

### `trojan` Configuration Fields

| Field | Type | Default | Description |
|---|---|---|---|
| `type` | `string` | required | `"trojan"`. |
| `id` (`tag`) | `string` | `"trojan"` | Listener identifier. |
| `listen` | `string` | `"127.0.0.1"` | Listening IP address. |
| `listen_port` | `uint16` | required | TCP listening port. |
| `users` | `object[]` | required | Non-empty user array: `{"name": "...", "password": "..."}`. Passwords must be unique. |
| `fallback` | `object` | - | Redirection server on authentication failure: `{"server": "...", "server_port": 80}`. |
| `fallback_for_alpn` | `object` | `{}` | Map `ALPN -> {"server": "...", "server_port": ...}`. |
| `tarpit` | `bool` | `false` | Hold unauthenticated connections in a tarpit when no matching `fallback` is present. |
| `tls` | `object` | - | Server TLS / REALITY. |
| `transport` | `object` | - | Server V2Ray transport (`ws`, `httpupgrade`, `http`/`h2`, `grpc`, `xhttp`). |
| `multiplex` | `object` | - | Server `h2mux` (`{"enabled": true}`). |

### Example `trojan` Configuration

```yaml
listeners:
  - id: trojan-in
    type: trojan
    listen: "[::]:443"
    users:
      - name: alice
        password: very-strong-trojan-password
    fallback:
      server: 127.0.0.1
      server_port: 8080
    fallback_for_alpn:
      h2:
        server: 127.0.0.1
        server_port: 8081
    tls:
      alpn:
        - h2
        - http/1.1
      cert: /etc/tachyon-core/cert.pem
      key: /etc/tachyon-core/key.pem
```

---

## `shadowsocks`

Server inbound for Shadowsocks supporting single-user, multi-user (`users`), multi-user relay (`destinations`), native UDP, `h2mux`, and UoT v1/v2.

### Supported Encryption Methods (`method`)

- **Shadowsocks-2022 (BLAKE3)**: `2022-blake3-aes-128-gcm`, `2022-blake3-aes-256-gcm`, `2022-blake3-chacha20-poly1305` (timestamp verification window `±30` seconds; keys are specified in base64: 16 bytes for AES-128, 32 bytes for AES-256 and ChaCha20).
- **AEAD (2017)**: `aes-128-gcm`, `aes-192-gcm`, `aes-256-gcm`, `chacha20-ietf-poly1305`, `xchacha20-ietf-poly1305`.
- **Stream (legacy) and unencrypted**: `aes-128-ctr`, `aes-192-ctr`, `aes-256-ctr`, `aes-128-cfb`, `aes-192-cfb`, `aes-256-cfb`, `rc4-md5`, `chacha20-ietf`, `xchacha20`, `none`.

### Operating Modes

1. **Single-user**: `method` and `password` are specified at the top level of the inbound.
2. **Multi-user (`users`)**:
   - for `2022-blake3-*` methods, the server key is specified in the top-level `password`, and each client's individual key is in `users[].password` (the client connects with the composite key `<server_psk>:<user_psk>`, or you can specify the full `:`-separated chain directly in `users[].password`);
   - for AEAD and legacy methods, the server selects the matching key from `users` (and top-level `password`, if specified).
3. **Multi-user relay (`destinations`)**: each element `{ "name", "server", "server_port", "password" }` binds a key/password to a fixed destination address: all traffic for that key is forwarded directly to `server:server_port`.
4. **UDP and UoT**: if `network` does not exclude `udp`, a Shadowsocks UDP socket is opened on the same port. Additionally, UoT v1 (`sp.udp-over-tcp.arpa`), UoT v2 (`sp.v2.udp-over-tcp.arpa`), and `h2mux` (`sp.mux.sing-box.arpa:444`) tunnels are automatically handled over TCP.

### `shadowsocks` Configuration Fields

| Field | Type | Default | Description |
|---|---|---|---|
| `type` | `string` | required | `"shadowsocks"`. |
| `id` (`tag`) | `string` | `"shadowsocks"` | Listener identifier. |
| `listen` | `string` | `"127.0.0.1"` | Listening IP address (`"[::]:8388"` in `tachyon/v1` or `"::"` for dual-stack). |
| `listen_port` | `uint16` | required | TCP listening port (and UDP, if allowed in `network`). |
| `network` | `string \| string[]` | TCP and UDP | `"tcp"`, `"udp"`, or both. |
| `method` | `string` | required | Encryption method (one of the 18 supported values above). |
| `password` | `string` | `""` | Password (for single-user) or server PSK in base64 (for multi-user Shadowsocks-2022). Optional only when `method: "none"`. |
| `users` | `object[]` | `[]` | List of users: `{"name": "...", "password": "..."}`. |
| `destinations` | `object[]` | `[]` | List of relay destinations: `{"name": "...", "server": "...", "server_port": 443, "password": "..."}`. |
| `multiplex` | `object` | - | Server `h2mux` (`{"enabled": true}`). |
| `tls` | `object` | - | Optional server TLS wrapper (over TCP). |
| `managed` | `bool` | `false` | Accepted by the schema validator, but not implemented in runtime (startup fails if the key is present). |

### Example `shadowsocks` Configuration (multi-user 2022-BLAKE3)

```yaml
listeners:
  - id: ss-2022-in
    type: shadowsocks
    listen: "[::]:8388"
    network:
      - tcp
      - udp
    method: 2022-blake3-aes-128-gcm
    password: "AAAAAAAAAAAAAAAAAAAAAA=="
    users:
      - name: alice
        password: "BBBBBBBBBBBBBBBBBBBBBB=="
      - name: bob
        password: "CCCCCCCCCCCCCCCCCCCCCC=="
```

### Example `shadowsocks` Configuration (single-user with `h2mux`)

```yaml
listeners:
  - id: ss-aead-in
    type: shadowsocks
    listen: "[::]:8389"
    method: chacha20-ietf-poly1305
    password: strong-ss-password
    multiplex:
      enabled: true
```

---

## `anytls`

Server inbound for the AnyTLS protocol: authentication via SHA-256 hash of the password over TLS (or plain TCP when `tls` is disabled), settings frame exchange, and built-in stream multiplexing (`CMD_SYN`, `CMD_PSH`, `CMD_FIN`, `CMD_RST`, heartbeat) within a single session.

### Runtime Behavior

- **Multiplexing and limits**: up to 1024 concurrent logical streams in a single TCP/TLS session; frame write timeout is 30 seconds.
- **UDP**: supported via automatic interception of UoT v1/v2 inside AnyTLS streams.
- **Hot user reload**: the `users` list (and `password`) is updated during `reload_in_place`.

### `anytls` Configuration Fields

| Field | Type | Default | Description |
|---|---|---|---|
| `type` | `string` | required | `"anytls"`. |
| `id` (`tag`) | `string` | `"anytls"` | Listener identifier. |
| `listen` | `string` | `"127.0.0.1"` | Listening IP address. |
| `listen_port` | `uint16` | required | TCP listening port. |
| `users` | `object[]` | `[]` | Array of users `{"name": "...", "password": "..."}` (`username` is also accepted). A non-empty `users` or `password` is required. |
| `password` | `string` | `""` | Single password (used if `users` is not set; username is `"default"`). |
| `padding_scheme` | `string \| string[]` | `[]` | String or array of padding scheme strings (accepted by compatibility schema). |
| `tls` | `object` | - | Server TLS / REALITY (recommended for production deployment). |

### Example `anytls` Configuration

```yaml
listeners:
  - id: anytls-in
    type: anytls
    listen: "[::]:8443"
    users:
      - name: alice
        password: anytls-secret-password
    padding_scheme:
      - "stop=8"
      - "0=30-30"
      - "1=100-400"
      - "2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000"
      - "3=9-9,500-1000"
      - "4=500-1000"
      - "5=500-1000"
      - "6=500-1000"
      - "7=500-1000"
    tls:
      cert: /etc/tachyon-core/cert.pem
      key: /etc/tachyon-core/key.pem
```

---

## `shadowtls`

Server inbound for ShadowTLS: intercepts the incoming TLS handshake (extracting ClientHello Random, Session ID, and SNI), verifies the client's HMAC-SHA1 authentication, proxies the handshake to a real external TLS server (`handshake`), and after successful verification forwards the payload stream onward (usually to a local proxy inbound via `detour`). Unauthenticated connections are transparently proxied to the `handshake` server.

### Runtime Behavior

- **Protocol versions**: `version: 2` and `version: 3` (default `3`) are supported with handshake replay protection (anti-replay). Version `1` is not supported at runtime and is rejected at startup.
- **Redirection (`detour`)**: ShadowTLS usually operates paired with a local inbound (e.g., `shadowsocks`), whose identifier is specified in the common `detour` field; direct pass-through of traffic to a registered local inbound by identifier without an extra network hop is supported.
- **SNI handling and `wildcard_sni`**: the server selects the target handshake server first by exact SNI match in `handshake_for_server_name` (or by the `wildcard_sni` rule), and if no match is found, uses `handshake` (mandatory per validation rules).

### `shadowtls` Configuration Fields

| Field | Type | Default | Description |
|---|---|---|---|
| `type` | `string` | required | `"shadowtls"`. |
| `id` (`tag`) | `string` | `"shadowtls"` | Listener identifier. |
| `listen` | `string` | `"127.0.0.1"` | Listening IP address. |
| `listen_port` | `uint16` | required | TCP listening port. |
| `version` | `int` | `3` | ShadowTLS protocol version: `2` or `3`. |
| `password` | `string` | `""` | Server password (for v2 or single user). Requires `password` or non-empty `users`. |
| `users` | `object[]` | `[]` | List of users for v3: `{"name": "...", "password": "..."}`. |
| `handshake` | `object` | required | Default handshake server: `{"server": "...", "server_port": 443}`. Both `server` and `server_port` are required for validation. |
| `handshake_for_server_name` | `object` | `{}` | Map `SNI -> {"server": "...", "server_port": 443}` for selecting the handshake server by SNI domain. |
| `strict_mode` | `bool` | `false` | Strict verification mode for ShadowTLS v3. |
| `wildcard_sni` | `int` | `0` | SNI subdomain matching mode (`0`: off, `1`: allow subdomain matching against `handshake_for_server_name`, `2`: use client SNI directly). |
| `detour` | `string` | `""` | Identifier of the internal listener (from common `listen` fields) to which the authenticated stream is forwarded. |

### Example `shadowtls` v3 Configuration Paired with `shadowsocks`

```yaml
listeners:
  - id: shadowtls-in
    type: shadowtls
    listen: "[::]:443"
    version: 3
    users:
      - name: alice
        password: shadowtls-v3-password
    handshake:
      server: www.example.com
      server_port: 443
    handshake_for_server_name:
      cdn.example.net:
        server: cdn.example.net
        server_port: 443
    strict_mode: true
    detour: ss-behind-stls

  - id: ss-behind-stls
    type: shadowsocks
    listen: 127.0.0.1:8390
    method: 2022-blake3-aes-128-gcm
    password: "AAAAAAAAAAAAAAAAAAAAAA=="
```

---

## `naive`

Server inbound for NaiveProxy: accepts `CONNECT` tunnels over HTTP/2 (TCP + TLS) and HTTP/3 (UDP + QUIC with ALPN `h3`), supports padding headers (`padding` and `padding-version: 1`), HTTP Basic authentication, and automatic UoT v1/v2 termination.

### Runtime Behavior

- **TLS is required**: the validator rejects a `naive` configuration without enabled `tls` (in `tachyon/v1`, providing the `tls:` section with certificate and key is sufficient; in Legacy JSON, `"tls": {"enabled": true, ...}` is required).
- **HTTP/2 and HTTP/3 (QUIC)**: by default, the listener starts a TCP socket (HTTP/2 over TLS) and a QUIC UDP socket (HTTP/3, ALPN `h3`) on the same port. If `network: tcp` is specified, only HTTP/2 over TCP is started.
- **Authentication**: when `users` is non-empty, the `Proxy-Authorization: Basic ...` header is checked; if missing or invalid, `407 Proxy Authentication Required` is returned.
- **Padding**: if the client sends a `padding` or `padding-version: 1` header, the stream is wrapped in a Naive padding decoder/encoder.
- **UDP (UoT)**: `CONNECT` requests to `sp.udp-over-tcp.arpa` / `sp.v2.udp-over-tcp.arpa` are automatically served as UoT v1/v2.

### `naive` Configuration Fields

| Field | Type | Default | Description |
|---|---|---|---|
| `type` | `string` | required | `"naive"`. |
| `id` (`tag`) | `string` | `"naive"` | Listener identifier. |
| `listen` | `string` | `"127.0.0.1"` | Listening IP address. |
| `listen_port` | `uint16` | required | Listening port (TCP for HTTP/2 and UDP for HTTP/3 QUIC). |
| `users` | `object[]` | `[]` | List of accounts `{"username": "...", "password": "...", "name": "..."}`. |
| `network` | `string \| string[]` | TCP and UDP (QUIC) | Specify `"tcp"` to disable QUIC/HTTP/3 and keep only HTTP/2 over TCP. |
| `quic_congestion_control` | `string` | `""` | Compatibility schema field for the QUIC congestion control algorithm. |
| `tls` | `object` | required | Server TLS (`enabled: true`, certificate and private key are required). |

### Example `naive` Configuration

```yaml
listeners:
  - id: naive-in
    type: naive
    listen: "[::]:443"
    users:
      - username: naiveuser
        password: naive-strong-password
    tls:
      alpn:
        - h2
        - http/1.1
      cert: /etc/tachyon-core/cert.pem
      key: /etc/tachyon-core/key.pem
```

---

## `snell`

Server inbound for the Snell protocol (versions v5 and v6) over TCP supporting connection reuse (`CMD_CONNECT_V2`), single connections (`CMD_CONNECT`), channel ping (`CMD_PING`), UDP tunneling (`CMD_UDP`), and UoT v1/v2.

### Runtime and Validation Behavior

- **Version (`version`)**: field is required during `check`; the validator accepts `5` and `6` (v4 on a server inbound is rejected by schema validation).
- **Pre-Shared Key (`psk`)**: required for both versions; for Snell v6, the length of `psk` must be strictly from `12` to `255` bytes.
- **Version-specific option separation**:
  - when `version: 5`, `obfs_mode` (`""`, `"none"`, `"http"`, `"tls"`) is allowed, and `mode` is rejected;
  - when `version: 6`, `mode` (`""`, `"default"`, `"unshaped"`, `"unsafe-raw"`) is allowed, and `obfs_mode` is rejected.
- **`users` field**: the validator checks entries `{"name": "...", "userkey": "..."}` (non-empty unique `userkey` up to 255 bytes long). In the v0.7.7 runtime, the shared `psk` is used for client keys, and when checking `users`, the runtime reads the `password` field; for a standard deployment with a shared `psk`, the `users` array can be omitted.

### `snell` Configuration Fields

| Field | Type | Default | Description |
|---|---|---|---|
| `type` | `string` | required | `"snell"`. |
| `id` (`tag`) | `string` | `"snell"` | Listener identifier. |
| `listen` | `string` | `"127.0.0.1"` | Listening IP address (`"[::]:6160"` in `tachyon/v1` or `"::"` for dual-stack). |
| `listen_port` | `uint16` | required | TCP listening port. |
| `version` | `int` | required | Protocol version: `5` or `6`. |
| `psk` | `string` | required | Pre-shared secret key (for v6, length `12..=255` bytes). |
| `users` | `object[]` | `[]` | Optional list of users `{"name": "...", "userkey": "..."}`. |
| `obfs_mode` | `string` | `"none"` | Only for `version: 5`: `"none"`, `"http"`, or `"tls"`. |
| `mode` | `string` | `"default"` | Only for `version: 6`: `"default"`, `"unshaped"`, or `"unsafe-raw"`. |

### Example `snell` v5 Configuration

```yaml
listeners:
  - id: snell-v5-in
    type: snell
    listen: "[::]:6160"
    version: 5
    psk: snell-v5-preshared-key
    obfs_mode: tls
```

### Example `snell` v6 Configuration

```yaml
listeners:
  - id: snell-v6-in
    type: snell
    listen: "[::]:6161"
    version: 6
    psk: snell-v6-strong-preshared-key
    mode: default
```
