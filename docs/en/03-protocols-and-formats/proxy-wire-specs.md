# Protocol Wire Specifications and Compatibility Matrix

> **Language:** [Русский](../../03-protocols-and-formats/proxy-wire-specs.md) · **English**

This document defines the wire formats, behavioral contracts, ALPN negotiation, and two-way compatibility matrix of all `tachyon-core` (`v0.7.7`) proxy and tunnel protocols with external cores (`sing-box-extended`, `sing-box`, `podkop`, `xray-core`, `mihomo`: `143` two-way scenarios transferring real TCP/UDP traffic, `0` errors) and management panels.

---

## 1. Protocol Support Summary Matrix

| Protocol | Outbound | Inbound | Config Section (`tachyon/v1`) | TCP | UDP | Default ALPN | Transports / MUX / UoT |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **VLESS** | Yes | Yes | `upstreams` / `listeners` | Yes | Yes (native / `xudp` / `packetaddr`) | Per transport / TLS | `ws`, `httpupgrade`, `http`, `grpc`, `xhttp`, `h2mux`/`smux`/`yamux` |
| **VMess** | Yes | Yes | `upstreams` / `listeners` | Yes | Yes (native / `xudp` / `packetaddr`) | Per transport / TLS | `ws`, `httpupgrade`, `http`, `grpc`, `xhttp`, `h2mux`/`smux`/`yamux` |
| **Trojan** | Yes | Yes | `upstreams` / `listeners` | Yes | Yes (native) | Per transport / TLS | `ws`, `httpupgrade`, `http`, `grpc`, `xhttp`, `h2mux`/`smux`/`yamux` |
| **Shadowsocks** | Yes | Yes | `upstreams` / `listeners` | Yes | Yes (native + UoT v1/v2) | - (opt. TLS/plugin) | `h2mux`/`smux`/`yamux`, UoT v1/v2, `obfs-local`/`v2ray-plugin` |
| **Hysteria (v1)** | No (`check` error) | No (`check` error) | `upstreams` / `listeners` | - | - | - | Rejected at the `check` stage; use `hysteria2` |
| **Hysteria2** | Yes | Yes | `upstreams` / `listeners` | Yes | Yes (QUIC DATAGRAM) | `h3` | Salamander, Gecko/`finalmask`, port hopping, Brutal/BBR |
| **TUIC v5** | Yes | Yes | `upstreams` / `listeners` | Yes | Yes (`native` / `quic` / UoT v2) | `h3` (or from `tls.alpn`) | EKM auth, 0-RTT, BBR/Cubic/Brutal |
| **AnyTLS** | Yes | Yes | `upstreams` / `listeners` | Yes | Yes (UoT v2 over session) | Per TLS | Built-in session-mux + `padding_scheme` |
| **ShadowTLS v2/v3** | Yes | Yes | `upstreams` / `listeners` | Yes | Via nested `via` (`detour`) | From target `handshake` host | Masking layer over TLS 1.3, `wildcard_sni`, local `via` (`detour`) |
| **NaiveProxy** | Yes | Yes | `upstreams` / `listeners` | Yes | Yes (UoT v1/v2) | `h2` (TCP) / `h3` (QUIC) | HTTP/2 and HTTP/3 CONNECT + padding |
| **Snell v4 / v5 / v6** | Yes (`v4..v6`) | Yes (`v5..v6`) | `upstreams` / `listeners` | Yes | Yes (native UDP forward) | - | HTTP/TLS `obfs`, `reuse` pooling, v6 shaping |
| **Mieru v3** | Yes | Yes | `upstreams` / `listeners` | Yes | Yes (TCP/UDP transport) | - | XChaCha20-Poly1305, `server_ports` |
| **FPTN** | Yes | Yes | `upstreams` / `listeners` | Yes | Yes (via `smoltcp` IP stack) | `http/1.1` | WebSocket + Protobuf/YaFF + RealityMode2 |
| **TewFai** | Yes | Yes | `upstreams` / `listeners` | Yes | Yes (with XOR-FEC) | `h3` (QUIC) / TLS | QUIC (`Salamander`/`Gecko`), TCP, HTTP (`xhttp`/`ws`/`grpc`), X25519 + ML-KEM-768, shaper/morphing, live `fallback` |
| **WDTT / qWDTT / CSQTT** | Yes | Yes | `upstreams` / `listeners` | Yes | Yes (via `smoltcp`) | - | WebRTC / DTLS / SRTP / TURN |
| **MTProto** | Yes | Yes | `upstreams` / `listeners` | Yes | No | - (`http/1.1` for `kws`) | `mtproto`, `mtproxy`, `telegram-ws`/`kws` |
| **OpenConnect** | Yes (`upstreams`) | Yes | `upstreams` / `listeners` | Yes | Yes (in IP/ESP mode) | `http/1.1` | AnyConnect CSTP, GlobalProtect, Pulse, DTLS/ESP |
| **TrustTunnel** | Yes | Yes | `upstreams` / `listeners` | Yes | Yes (`_udp2` CONNECT) | `h2` (TCP) / `h3` (QUIC) | HTTP/2 and HTTP/3 CONNECT |
| **OpenVPN** | Yes (`openvpn-client`) | No (`openvpn-server`: check) | `upstreams` | Yes | Yes (via `smoltcp`) | - | Static-key V1, UDP/TCP, MSS clamping |
| **WireGuard / AWG 2.0/3.x** | Yes | Via `upstreams` (`peers`) | `upstreams` (`wireguard` / `awg`) | Yes | Yes (L3 IP tunnel) | - | Noise_IKpsk2, AWG 2.0/3.x, port hopping, QUIC/MASQUE |
| **Tailscale** | Yes | Via mesh / exit node | `upstreams` | Yes | Yes (L3 mesh) | - | Control (`ts2021`), STUN, DERP, DISCO, MagicDNS |
| **MASQUE (RFC 9484)** | Yes | Yes | `upstreams` / `listeners` | Yes | Yes (L3 CONNECT-IP) | `h3` / `h2` (`auto`) | Cloudflare WARP / standard, capsules, `smoltcp` |

> In `tachyon/v1` YAML, all outbound proxies and L3 tunnels (including WireGuard / AmneziaWG `type: awg`, OpenVPN, and Tailscale) are declared in `upstreams:`, and inbound listeners in `listeners:` (Legacy JSON uses `outbounds`, `endpoints`, and `inbounds`). All stream `listeners` / `inbounds` support centralized `UoT` interception (`sp.v2.udp-over-tcp.arpa` and `sp.udp-over-tcp.arpa`).

---

## 2. Compatibility Matrix with External Cores and Panels

| Protocol / Mode | `sing-box` | `sing-box-extended` | `xray-core` | `mihomo` | `podkop` | Panels (`3x-ui`, `Marzban`, `Remnawave`, `Pasarguard`, `Hiddify`, `Happ`) |
| --- | --- | --- | --- | --- | --- | --- |
| **VLESS** (plain / TLS / REALITY / Vision) | Two-way | Two-way | Two-way | Two-way | Two-way | Full URI/JSON import + REALITY PQ |
| **VLESS `encryption: mlkem768x25519plus`** | - | Two-way | Two-way | - | Partial | `3x-ui` / `Remnawave` / `Happ` (URI + Xray JSON) |
| **VLESS / Trojan / VMess + XHTTP** | - | Two-way | Two-way | Client | Two-way | `3x-ui` / `Remnawave` / `Marzban` (`extra` + `xmux`) |
| **VMess** (AEAD / legacy, transports, mux) | Two-way | Two-way | Two-way | Two-way | Two-way | Full `vmess://` import (JSON and URI) |
| **Trojan** (TCP/UDP, transports, fallback) | Two-way | Two-way | Two-way | Two-way | Two-way | Full `trojan://` / `trojan-go://` import |
| **Shadowsocks** (AEAD + 2022 BLAKE3 + UoT) | Two-way | Two-way | Two-way | Two-way | Two-way | SIP002, SIP008, Clash YAML |
| **Hysteria2** (plain + Salamander + port hop) | Two-way | Two-way | - | Two-way | Two-way | `hy2://` / `hysteria2://` (`mport`, `obfs`) |
| **Hysteria2 Gecko / `finalmask`** | - | Two-way | Two-way (`finalmask`) | - | Two-way | `3x-ui` / `Remnawave` (`fm` / `finalmask`) |
| **TUIC v5** (`native` / `quic` / UoT / 0-RTT) | Two-way | Two-way | - | Two-way | Two-way | `tuic://` / `tuic5://` |
| **AnyTLS** | Two-way | Two-way | - | Two-way | Two-way | `anytls://` |
| **ShadowTLS v2 / v3** | Two-way | Two-way | - | Two-way | Two-way | `shadowtls://` / Clash YAML |
| **NaiveProxy** (H2 / H3 + UoT) | Two-way | Two-way | - | - | Two-way | `naive+https://` / `naive+quic://` |
| **Snell v4 / v5 / v6** | - | Two-way (`v4-v6` outbound, `v5-v6` inbound) | - | Client (v4) | - | `snell://` / Clash YAML |
| **Mieru v3** | - | Two-way (`mbox`) | - | Client | - | `mieru://` / `mierus://` |
| **WireGuard / AmneziaWG 2.0 / 3.x** | WG | WG + AWG | WG | WG + AWG | WG + AWG | `.conf` INI, `vpn://`, `awg://`, `wg://` |
| **Tailscale / MASQUE / FPTN / OpenConnect / TrustTunnel / TewFai / WDTT / MTProto / OpenVPN** | Tailscale | All | - | - | Partial | Native tokens/URIs (`fptn:`, `masque://`, `tg://proxy`, `tewfai://`, `wdtt://`) |

---

## 3. Stream Proxy Protocols

### 3.1. VLESS (Vision + `mlkem768x25519plus`)

#### Base Wire Format (Version `0x00`)

```text
Client request:
+--------+------------+------------+-----------+---------+------------+-----------+
| Ver=0  | UUID (16B) | AddonsLen  | Addons    | Cmd(1B) | Port (2B)  | Addr      |
|  0x00  |  raw bytes |   (1 B)    | Protobuf  | 1/2/3   | u16 BE     | [ATYP][A] |
+--------+------------+------------+-----------+---------+------------+-----------+

Server response (sent lazily with the first data):
+--------+------------+-----------+
| Ver=0  | AddonsLen  | Addons    |
|  0x00  |   (1 B)    | (usually 0)|
+--------+------------+-----------+
```

- **Commands (`Cmd`)**: `0x01` = TCP, `0x02` = UDP (framing `[len: u16 BE][payload]`), `0x03` = MUX (`XUDP` / `sing-mux`; when `0x03`, the address field in the request header is omitted).
- **VLESS address types**: `0x01` = IPv4 (4 B), `0x02` = domain (`[len: u8][bytes]`), `0x03` = IPv6 (16 B). Note that the port is transmitted **before** the address type.
- **Addons (Protobuf)**: for the `xtls-rprx-vision` flow, length-delimited field 1 is written (`0x0A 0x11 "xtls-rprx-vision"`).

#### `xtls-rprx-vision` Flow

Vision wraps the initial transfer phase over TLS 1.3 (or REALITY) in temporary padding frames without double-encrypting the payload:

```text
+----------+----------------+----------------+-----------+-----------+
| Cmd (1B) | ContentLen(2B) | PaddingLen(2B) | Content   | Padding   |
| 0/1/2    |    u16 BE      |     u16 BE     |  bytes    |  random   |
+----------+----------------+----------------+-----------+-----------+
```

- Commands: `0x00` (`CommandPaddingContinue`), `0x01` (`CommandPaddingEnd` - one-way transition to raw stream), `0x02` (`CommandPaddingDirect` - transition to direct unencrypted/zero-overhead relaying of the inner TLS 1.3 session in both directions).
- For the inner TLS handshake, small records are padded to `900..1400` bytes; for non-TLS traffic, the padding phase finishes after `8` packets (`PACKETS_TO_FILTER`).
- On the server, `fallback`, `fallback_for_alpn`, and `tarpit` are supported for invalid requests.

#### Post-Quantum VLESS Encryption (`encryption` / `decryption`)

Configuration string format:
`mlkem768x25519plus.<native|xorpub|random>.<0rtt|1rtt>[.<padding>...].<key>...`

- Appearance modes (`appearance`): `native` (AEAD headers styled like TLS 1.3), `xorpub` (XOR with public key), `random` (fully random stream).
- Keys: X25519 (32 B) and ML-KEM-768 (1184 B public key on client / 64 B seed on server), Base64-encoded.
- `0rtt` and `1rtt` modes are supported (ticket lifetime is configurable on the server), compatible with `xray-core` and `sing-box-extended`, both without `flow` and combined with `xtls-rprx-vision`.

---

### 3.2. VMess (AEAD and Legacy)

- **Authentication**:
  - **AEAD (`alter_id == 0`, standard)**: 16-byte `AuthID` (AES-128-ECB of `[timestamp: u64 BE][rand: u32][crc32: u32]` with KDF key `"AES Auth ID Encryption"`), followed by an 18-byte encrypted header length (AES-128-GCM, KDF `"VMess Header AEAD Key_Length"` / `"Nonce_Length"`, AAD = `AuthID`), then an 8-byte random connection nonce and encrypted request header (AES-128-GCM, KDF `"VMess Header AEAD Key"` / `"Nonce"`, AAD = `AuthID`).
  - **Legacy (`alter_id > 0`)**: HMAC-MD5 authentication from timestamp and derived UUIDs + AES-128-CFB header encryption (supported on client and server for legacy panels).
- **Payload ciphers (`security`)**: `auto` (client selects `aes-128-gcm` when hardware AES is present or `chacha20-poly1305` otherwise), `aes-128-gcm`, `chacha20-poly1305`, `none`, `zero`.
- **Framing options**: `global_padding` (random chunk length padding), `authenticated_length` (AEAD protection of the 2-byte chunk length), `packet_encoding` (`""`, `"packetaddr"`, `"xudp"`).

---

### 3.3. Trojan

- Requires TLS (or REALITY) at the transport layer.
- **Request header format**:
  ```text
  [hex(SHA-224(password)): 56 ASCII bytes]\r\n[Cmd: 1B (0x01 TCP / 0x03 UDP)][SOCKS5 Addr: 0x01/0x03/0x04][Port: 2B BE]\r\n[Payload...]
  ```
- **UDP frames** (`Cmd = 0x03`): `[SOCKS5 Addr][Port: 2B BE][Length: 2B BE]\r\n[UDP Payload]`.
- On inbound, multi-user authentication, `fallback`, `fallback_for_alpn`, `tarpit`, stream transports, and `h2mux` are supported.

---

### 3.4. Shadowsocks (AEAD + 2022 BLAKE3)

#### Supported Ciphers (`method`)

| Family | Methods | Key / Salt Size |
| --- | --- | --- |
| **Shadowsocks 2022 (BLAKE3)** | `2022-blake3-aes-128-gcm` (16 B), `2022-blake3-aes-256-gcm` (32 B), `2022-blake3-chacha20-poly1305` (32 B) | Base64 PSK; for multi-user format `server_psk:user_psk` (EIH - Extensible Identity Headers, AES-ECB encrypted 16-byte hashes `BLAKE3(user_psk)[..16]`) |
| **AEAD (SIP004/007)** | `aes-128-gcm` (16 B), `aes-256-gcm` (32 B), `chacha20-ietf-poly1305` (32 B), `xchacha20-ietf-poly1305` (32 B) | HKDF-SHA1(`EVP_BytesToKey(password)`, `salt`, `"ss-subkey"`) |
| **Stream / unencrypted** | `chacha20-ietf`, `xchacha20`, `none` | Legacy / tunnel inside outer encryption |

- **Shadowsocks 2022 wire format**:
  - TCP: `[salt][EIH...][fixed_header (type=0/1, timestamp u64, next_len u16) + tag][variable_header (addr, pad_len, padding, initial_payload) + tag][chunks...]`. A `±30 s` time window check protects against replays.
  - UDP: separate session header `[session_id: u64][packet_id: u64]` (encrypted with AES-ECB for `aes-*` or XChaCha20 with a 24-byte nonce for `chacha20`), followed by the AEAD body with `type`, `timestamp`, `padding`, and destination address.
- Supports `udp_over_tcp` (v1/v2), `multiplex` (`h2mux`), and SIP003 plugins (`obfs-local`/`simple-obfs`, `v2ray-plugin`).

---

## 4. Protocols over QUIC and Modern TLS

### 4.1. Hysteria and Hysteria2

> Hysteria v1 status: `type: "hysteria"` configuration is validated for backward schema compatibility, however the runtime stack executes **Hysteria2**.

#### Hysteria2 Wire Contract

- **Transport**: QUIC + TLS 1.3, ALPN strictly `["h3"]`.
- **Authentication (HTTP/3)**:
  - Client sends `POST https://hysteria/auth` with headers:
    - `Hysteria-Auth`: password;
    - `Hysteria-CC-RX`: client receive bandwidth in bytes/s (`down_mbps * 125_000`, or `0`);
    - `Hysteria-Padding`: variable-length random `[a-zA-Z0-9]` string.
  - Successful server response: status **`233`** with headers `Hysteria-UDP: true|false`, `Hysteria-CC-RX: <bytes/s | auto>`, and `Hysteria-Padding`.
- **Congestion control**: when a positive `Hysteria-CC-RX` is negotiated (and `up_mbps` is set), the **Brutal** controller is enabled (pacing to target rate with bounded loss compensation); for `auto` / `0`, BBR is used.
- **TCP request** (bidirectional QUIC stream):
  ```text
  [FrameType = 0x401 (varint)][AddrLen (varint)][Addr "host:port"][PadLen (varint)][Padding]
  Response: [Status (1B: 0=OK)][MsgLen (varint)][Msg][PadLen (varint)][Padding]
  ```
- **UDP datagrams** (QUIC DATAGRAM, `HY2_MAX_UDP = 4096` B, with fragmentation/reassembly):
  ```text
  [SessionID: u32 BE][PacketID: u16 BE][FragID: u8][FragCount: u8][AddrLen: varint][Addr "host:port"][Payload]
  ```
- **`Salamander` and `Gecko` (`finalmask`) obfuscation**:
  - `salamander`: each UDP packet is encoded as `[salt: 8 B] || (payload XOR BLAKE2b-256(password || salt))` (the 32-byte key repeats cyclically).
  - `gecko` (including Xray `finalmask` syntax): adds a layer of controlled packet fragmentation/sizing (`min_packet_size`, `max_packet_size`) on top of Salamander.
- **Port hopping**: `server_ports` (`start:end` ranges) and `hop_interval` periodically switch the destination port of the QUIC connection's UDP socket without dropping the session.

---

### 4.2. TUIC v5

- **Transport**: QUIC + TLS 1.3 (ALPN `h3` or custom). Protocol version `0x05`.
- **Authentication (EKM)**: `CMD_AUTHENTICATE (0x00)` is sent on a unidirectional QUIC stream:
  ```text
  [Ver=0x05][Cmd=0x00][UUID: 16B][Token: 32B = TLS Exported Keying Material(label=UUID, context=password)]
  ```
- **Commands**:
  - `0x01` (`CMD_CONNECT`) - bidirectional TCP stream: `[0x05][0x01][TUIC Addr]`.
  - `0x02` (`CMD_PACKET`) - UDP packet: `[0x05][0x02][AssocID: u16][PktID: u16][FragTotal: u8][FragID: u8][Size: u16][TUIC Addr][Data]`. Sent either via QUIC DATAGRAM (`udp_relay_mode: "native"`) or via unidirectional QUIC streams (`udp_relay_mode: "quic"`).
  - `0x03` (`CMD_DISSOCIATE`) - terminates UDP association `[0x05][0x03][AssocID: u16]`.
  - `0x04` (`CMD_HEARTBEAT`) - 2-byte datagram `[0x05][0x04]` (every 10 s by default).
- **`udp_over_stream: true` mode**: opens `CMD_CONNECT` to the UoT v2 magic address (`sp.v2.udp-over-tcp.arpa:0`).
- **0-RTT (`zero_rtt_handshake: true`)**: allows sending authentication and initial streams in QUIC 0-RTT.

---

### 4.3. AnyTLS

Stream multiplexed protocol over TLS 1.3 with a configurable record length policy (`padding_scheme`).

- **Authentication and framing**: frames with a 7-byte header `[Cmd: u8][StreamID: u32 BE][Length: u16 BE][Payload (<= 65535 B)]` are transmitted over TLS 1.3.
- **Frame commands**:
  - `0` `CMD_WASTE` (padding), `1` `CMD_SYN` (open stream), `2` `CMD_PSH` (data), `3` `CMD_FIN` (close stream), `4` `CMD_SETTINGS` (client settings / version), `5` `CMD_ALERT`, `6` `CMD_UPDATE_PADDING` (padding scheme update from server), `7` `CMD_SYNACK` (stream acknowledgment), `8` `CMD_HEART_REQUEST`, `9` `CMD_HEART_RESPONSE`, `10` `CMD_SERVER_SETTINGS`.
- **UDP**: tunneled automatically via `UoT` v2 (`sp.v2.udp-over-tcp.arpa:0`) inside a logical AnyTLS stream.
- **Session pool**: long-lived TLS sessions with an idle pool (`idle_session_check_interval`, `idle_session_timeout`, `min_idle_session`).

---

### 4.4. ShadowTLS v2 / v3

Transparent masking layer using a real TLS 1.3 handshake of a legitimate third-party server (`handshake.server`) as a facade.

- **Authentication marker in TLS ClientHello `Session ID` (32 bytes)**:
  - **v2**: `HMAC-SHA1(password, challenge_random)[..20] || timestamp_u32_BE || random[8]`.
  - **v3**: `random_prefix[28] || HMAC-SHA1(password, prefix)[..4]`. After completing the real TLS 1.3 handshake, the server switches the connection to proxying the payload stream, masking records as TLS Application Data (`0x17 0x03 0x03`) with HMAC record authentication (v3, compatible with `strict_mode` against active probes).
- **Server parameters**: `users` / `password`, `handshake`, `handshake_for_server_name` (SNI-based masking server selection), `strict_mode`, `wildcard_sni`.
- **Usage**: typically used via `via` (`detour`) for Shadowsocks, VMess, or VLESS.

---

### 4.5. NaiveProxy (H2 / H3 + Padding + UoT)

- **Transport**:
  - **HTTP/2** (`quic: false`, default): TLS with ALPN `["h2"]`, pool of long-lived H2 connections.
  - **HTTP/3** (`quic: true`): QUIC with ALPN `["h3"]`, configurable congestion control (`bbr`, `cubic`, etc.).
- **Tunnel request**: `CONNECT` method with `:authority = <dest_host>:<dest_port>`, `proxy-authorization: Basic <base64(user:pass)>` header, and mandatory `Padding` header (30-62 bytes: 16 characters from `!#$()+<>?@[]^`{}`, padded with `~`).
- **Padding framing**: the first **8** data blocks in each direction are framed with `[len: u16 BE][pad_len: u8][data: len B][zeros: pad_len B]`; starting from the 9th block, the stream runs unwrapped.
- **UDP**: requires `udp_over_tcp` (v1 or v2); opens `CONNECT` to `sp.v2.udp-over-tcp.arpa:0` (or `sp.udp-over-tcp.arpa:0`).

---

## 5. Specialized and Alternative Proxy Protocols

### 5.1. Snell v4 / v5 / v6

- **Versions**: client (outbound) supports versions `4`, `5`, `6`; server (inbound) supports versions `5` and `6`.
- **Cryptography**: AES-128-GCM session key is derived from PSK and a random salt via Argon2.
- **Commands**: `CMD_CONNECT_V2` (TCP, with eager header send, server reply, and zero-chunk EOF for `reuse` connection pooling) and `CMD_UDP` / `UDP_FORWARD` (native UDP datagram forwarding with per-packet address).
- **Obfuscation (`obfs`)**: optional `http` and `tls` wrappers (with `host` parameter).
- **Version v6**: three record modes over the same request protocol - `default` (profiled shaping with salt block, record prefixes, deterministic padding, and payload scrambling), `unshaped` (AEAD with zero padding), and `unsafe-raw` (cleartext headers).

---

### 5.2. Mieru v3

- **Encryption**: `XChaCha20-Poly1305` with a key derived from `username`, `password`, and a 2-minute time salt.
- **Nonce and user identification**: the 24-byte nonce is sent in cleartext at the start of each direction (in TCP it increments by `1` for each subsequent metadata and data seal; in UDP each packet carries its own nonce). The last 4 bytes of the nonce contain the hint `SHA-256(user || nonce[..16])[..4]`, allowing the server to look up the user in O(1).
- **Session payload**: SOCKS5 request / reply pair **without** the authentication method negotiation stage.
- **Transports**: TCP and UDP, supporting `server_ports` ranges and `multiplexing` / `traffic_pattern` compatibility options.

---

### 5.3. FPTN (WebSocket + YaFF/Protobuf + RealityMode2)

Client and server are fully compatible with reference `fptn-project/fptn`:

1. **Authorization**: `POST /api/v1/login` (returns a JWT token; automatically retried if WebSocket is rejected).
2. **TLS identification**: server certificate verification via 32-char hex `md5_fingerprint` (pinning) and timestamp `SHA-1(htonl(now))[..4]` in the TLS Session ID.
3. **`RealityMode2` (`obfuscation`) mode**:
   - On raw TCP, a masking ClientHello built from CamouflageTLS templates (Chrome 145-149, Firefox 149-151, Safari 26.4-26.5, Yandex 24-26.4 profiles) is sent with a fresh random, configured SNI, and decoy Session ID (32 bytes with the `SHA-1(htonl(now))[..4]` tag at offset **14**; the server validates a `±120 s` window).
   - Waits for server response (6 s budget, 300 ms silence), sends ChangeCipherSpec (150 ms pause), attaches `TlsObfuscator2` (150 ms pause), performs the real TLS handshake inside it, and then detaches the obfuscator.
4. **Data tunnel**: WebSocket at `/api/v1/fptn`, carrying IPv4 packets in binary frames using either the **Protobuf** serializer or **YaFF** (`X-Serializer: yaff` - zero-copy flat Little-Endian binary format with a 4-byte root offset and `TypedLimit_`).
5. **Network stack**: the server-assigned client IPv4 is served by the built-in `smoltcp` userspace stack (TCP and UDP).

---

### 5.4. TewFai (FEC + Shaper + QUIC/TCP/HTTP)

A protocol supporting **three transports** (`QUIC`, `transport_id = 0`, `TCP`, `transport_id = 1`, and `HTTP` via `xhttp`/`ws`/`grpc`/`httpupgrade`), staggered parallel carrier racing (`race_delay_ms`), port rotation (`server_ports`), QUIC datagram obfuscation (`Salamander` and `Gecko`), alternative entry points (`front://`, `gateway://`, `quic://`, `tcp://`, `http://`), live `fallback` for unauthenticated requests, and automatic handover (`handover` with stall detection and single-leg transfer volume adaptation):

- **Handshake and cryptography (`HELLO` / `HELLO_OK`)**:
  - Mutual authentication via `HMAC-SHA256` with key `PSK = SHA-256(uuid | password)`:
    - client tag binds `transport_id` (`"tewfai hello" || transport_id || body`);
    - server tag binds `client_nonce` (`"tewfai hello_ok" || client_nonce || body`) for replay protection.
  - Ephemeral X25519 key exchange (with small-order point rejection) + optional post-quantum hybrid **ML-KEM-768** (`FLAG_PQC`).
- **XOR-FEC for UDP (`FLAG_FEC = 0x04`)**:
  - Dependency-free `(k, k+1)` parity code (default `k = 4`: 4 datagrams + 1 parity packet = +25% overhead) recovering any 1 lost datagram in a group without waiting for retransmission.
  - Header inside `UDP_DGRAM`: `[group_id: u16 BE][shard_idx: u8][group_sz: u8]` (4 B). The parity packet (`shard_idx == group_sz`) contains `[xor_len: u16 BE][xor_bytes]` for exact length recovery of variable-sized packets.
- **Shaper and morphing (`FLAG_SHAPER`)**:
  - Morphing profiles (`browsing`, `video`, `webrtc`, `bulk`): pads the first 30 chunks of a session (or 16 chunks after a 200 ms pause) with `PAD` (`0x0A`) frames to match a target length distribution.
  - Token-bucket pacing (`fixed` or `adaptive`) with a 10-20 ms quantum and a `256 KiB` session queue limit.

---

### 5.5. WDTT / qWDTT / CSQTT (WebRTC / DTLS / SRTP / TURN)

- Fully userspace implementation (on top of `smoltcp` and `wireguard::noise`) supporting `wg`, `raw`, and `csqtt` modes on client and server.
- The transport wrapper emulates WebRTC media traffic: **TURN** relay negotiation, **DTLS** session setup, and frame encapsulation in **SRTP** (configurable media profiles and SRTP mode) with multiple parallel workers (`workers`) and a default MTU of `1280`.

---

### 5.6. MTProto (`obfuscated2` + `telegram-ws` / `kws`)

Supports three client operating modes (and a full-featured server inbound):

1. **`mtproto`** (default): sends a 64-byte `obfuscated2` header (AES-256-CTR with a key mixed with the 16-byte `secret`), framed protocol with destination specified in the first packet.
2. **`mtproxy`**: fast unframed mode after the initial destination handshake.
3. **`telegram-ws` (alias `kws`)**: native Telegram WebSocket bridge. Inspects the client's 64-byte `obfuscated2` header (or determines the DC from the target IP CIDR) to extract the target Telegram datacenter (`±1..=±5`), opens `wss://kws{dc}[-1].web.telegram.org/apiws` (ALPN `http/1.1`, subprotocol `binary`), maintains a 60 s per-DC cooldown on failures, and transparently falls back to direct TCP replaying the 64-byte header if the upgrade fails or the traffic is not MTProto `obfuscated2`.

---

### 5.7. OpenConnect

Supports three protocol dialects (`flavor`) on outbound (in `upstreams` / `outbounds[]`) and server inbound (`listeners` / `inbounds[]`):
- **Cisco AnyConnect (CSTP)**: TLS + HTTP `CONNECT`, frames with magic `STF\x01`, length, and packet type; optional UDP DTLS channel.
- **Palo Alto GlobalProtect**: `GET` handshake with `START_TUNNEL` marker and 16-byte per-frame header (magic, EtherType, length); optional UDP ESP.
- **Juniper / Pulse**: binary configuration negotiation and ESP over UDP.
- In `ip` / `esp` mode, the tunnel carries L3 IP packets via the `smoltcp` userspace stack (TCP and UDP support).

---

### 5.8. TrustTunnel

- **Transport**: HTTP/2 over TLS (ALPN `h2`) or HTTP/3 over QUIC (ALPN `h3`, when `quic: true`).
- **Authentication**: HTTP `Authorization: Basic` (or `Proxy-Authorization`) header.
- **TCP**: standard HTTP/2 or HTTP/3 `CONNECT` to target `host:port`.
- **UDP**: `CONNECT` to pseudo-host **`_udp2`**, inside whose stream each datagram is transmitted with its own 4-tuple of addresses/ports.

---

## 6. L3 Tunnel Protocols (`upstreams` / IP Stacks)

### 6.1. OpenVPN (`openvpn-client`)

- Configured in the `upstreams` section (Legacy JSON: `endpoints`) as `type: "openvpn-client"` (`openvpn-server` schema passes config validation, but server runtime is inactive).
- Implements the OpenVPN **Static Key V1** initiator (`-----BEGIN OpenVPN Static key V1-----`, 256 bytes split into two 128-byte slots for encryption and HMAC keys) over UDP or TCP.
- Integrated with the `smoltcp` userspace stack for TCP and direct IPv4 encapsulation for UDP; supports sliding-window replay protection (`ReplayWindow`), TCP MSS clamping, keepalive timers, HMAC (`SHA1`, `SHA224`, `SHA256`, `SHA384`, `SHA512`, optional `RIPEMD160`), and OpenVPN block/AEAD ciphers.

---

### 6.2. WireGuard and AmneziaWG 2.0 / 3.x

Configured in the `upstreams` section (`type: wireguard` or `type: awg`; Legacy JSON: `endpoints`), supporting both a userspace implementation (Noise_IKpsk2 + `smoltcp`) and Linux kernel WireGuard (`system: true` when AWG obfuscation is absent).

#### AmneziaWG Extensions

| Generation | Parameters | Wire Behavior |
| --- | --- | --- |
| **AWG 1.x / 2.0** | `jc`, `jmin`, `jmax` | Sends `jc` random junk packets of length `jmin..=jmax` before the handshake |
| **AWG 2.0** | `s1`, `s2`, `s3`, `s4` | Adds random prefix padding to Init (`s1`), Response (`s2`), Cookie (`s3`), and Data (`s4`) messages |
| **AWG 2.0** | `h1`, `h2`, `h3`, `h4` | Remaps 4-byte WireGuard packet types (`1..4`) to fixed values or `lo-hi` ranges |
| **AWG 2.0** | `i1`-`i5` (aliases `j1`-`j3`) | CPS (Custom Protocol Signature) chains of pre-handshake signature packets (`<b ...>`, `<r ...>`, `<t>`, `<c>`, `<rc ...>`, `<rd ...>`) |
| **AWG 3.x** | `header_protection_key` (`hpk`), `content_padding_addition`, `random_trailers`, `disable_cookies`, `itime`, `rekey_*`, `reject_after_time`, `keepalive_timeout`, `max_handshake_attempts` | Cryptographic header protection, additional payload padding, random trailers, cookie control, and timer randomization |
| **Port Hopping & Transports** | `server_ports`, `hop_interval`, `hop_interval_max`, AWG-over-QUIC / AWG-over-MASQUE | Periodic UDP peer port rotation and WG/AWG tunneling over QUIC/MASQUE |

> Important: declarative `id` / `ip` / `ib` macros (`I1` masquerade generators) are recognized and rejected with an explicit error to prevent silent degradation to incompatible traffic.

---

### 6.3. Tailscale

Configured in the `upstreams` section (`type: tailscale`; Legacy JSON: `endpoints`). Completely standalone pure-Rust implementation without Go `tsnet` bindings:

- **Control Plane**: registration and `netmap` synchronization with `https://controlplane.tailscale.com` (or self-hosted Headscale via `control_url`) over the Noise `ts2021` protocol with support for `auth_key`, `ephemeral`, `hostname`, `state_directory`.
- **STUN (RFC 5389)**: external NAT mapping discovery (magic `0x2112A442`, `Binding Request/Response`).
- **DERP (Designated Encrypted Relay for Packets)**: relaying encrypted WireGuard packets across strict NATs (frames `SERVER_KEY 0x01`, `CLIENT_INFO 0x02`, `SERVER_INFO 0x03`, `SEND_PACKET`, `RECV_PACKET`, `KEEP_ALIVE`).
- **DISCO**: authenticated ping/path exchange over NaCl Box (magic `TS\xf0\x9f\x92\xac` + 32-byte key + 24-byte nonce) to select the shortest direct UDP path.
- **Routing and MagicDNS**: supports `exit_node`, `exit_node_allow_lan_access`, `accept_routes`, `advertise_routes`, `advertise_exit_node`, `advertise_tags`, local Tailnet name resolution (MagicDNS), and the `smoltcp` userspace IP stack (MTU `1280`).

---

### 6.4. MASQUE (RFC 9484 CONNECT-IP / Cloudflare WARP)

- **Profiles (`profile`)**: `cloudflare` (Cloudflare WARP compatibility) and `standard` (pure RFC 9484).
- **Transport branches (`vhttp` / `auto`)**:
  - `h3`: HTTP/3 Extended CONNECT (`:protocol = connect-ip`) + HTTP/3 DATAGRAM (RFC 9297/9298) over QUIC.
  - `h2`: HTTP/2 Extended CONNECT + IP packet encapsulation into stream capsules.
  - `auto`: starts with `h3` with automatic fallback to `h2` when UDP is unavailable and exponential background probes to return to `h3`.
- **RFC 9484 Capsules**: `ADDRESS_ASSIGN (1)`, `ADDRESS_REQUEST (2)`, `ROUTE_ADVERTISEMENT (3)`.
- **IP packet processing**:
  - Full IPv4 checksum recalculation accounting for IHL header length (including IP options), TTL / Hop Limit decrement, and validation of incoming datagrams.
  - ICMP / ICMPv6 Packet Too Big generation when exceeding MTU (minimum MTU = `1280` per RFC 8200).
  - Support for TLS certificate pinning, mTLS (P-256 / ECDSA keys), and built-in `smoltcp` for TCP/UDP.
