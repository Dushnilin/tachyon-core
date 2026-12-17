# Inbound Connections (`listeners` / `inbounds`)

> **Language:** [Русский](../../../02-config/inbounds/README.md) · **English**

In the native [`tachyon/v1` YAML](../tachyon-v1-yaml.md) format (`tachyon-core` `v0.7.7`), incoming handlers (system interfaces, transparent interception, local proxies, and server tunnels) are defined in the top-level `listeners:` list with a unique identifier `id:` (corresponding to the `inbounds` array and `tag:` field in Legacy JSON).

In lightweight build profiles, some listeners may be disabled at compile time: the `light` profile includes `router-inbounds` (`tun`, `tproxy`, `redirect`) and local proxies without `server-inbounds`, while `client` is intended for client applications.

## Common Structure of a `listeners` (`inbound`) Entry

Each element of the `listeners` list (or `inbounds` array in Legacy JSON) defines a handler with the following base fields:

| Field | Type | Default | Description |
|---|---|---|---|
| `type` | `string` | required | Inbound handler type (one of the 28 values in the table below). |
| `id` (`tag`) | `string` | `""` | Unique handler identifier for routing rules (`routing.rules` / `route.rules[].inbound`), logs, and statistics. In `tachyon/v1`, `id` is automatically mapped to `tag`. Duplicate non-empty identifiers are rejected during configuration validation. |

All network listeners (except `tun` and `cloudflared`) inherit common listening fields (`listen`, `listen_port`, `ipv6_only`, `bind_interface`, `routing_mark`, `reuse_addr`, `netns`, `tcp_fast_open`, `tcp_multi_path`, `disable_tcp_keep_alive`, `tcp_keep_alive`, `tcp_keep_alive_interval`, `udp_fragment`, `udp_timeout`, `detour`, `proxy_protocol`, `proxy_protocol_accept_no_header`, `fullcone`, `udp_nat_mode`, `udp_fullcone_max_bindings`, `filter`, `ips_excluded`, `domains_excluded`). In `tachyon/v1` YAML, the following shortcuts are also available:
- `listen: "addr:port"` (for example, `"[::]:443"` or `127.0.0.1:1080`) or a separate `port` field, automatically split into `listen` and `listen_port`;
- `sniff: true`, automatically prepending `{ inbound: "<id>", action: "sniff" }` to `routing.rules`;
- `use: <profile>`, inheriting a template from `profiles.listener`;
- `tls`, setting `enabled: true` by default and supporting `sni` (`server_name`), `cert` (`certificate_path`), `key` (`key_path`), and `use` (`profiles.tls`);
- `transport.use`, inheriting a template from `profiles.transport`.

The full specification of common objects is provided in [common-objects.md](../common-objects.md) and [tachyon-v1-yaml.md](../tachyon-v1-yaml.md).

> **Note on removed deprecated fields.** In Legacy JSON, the `sniff`, `sniff_override_destination`, `sniff_timeout`, `domain_strategy`, and `udp_disable_domain_unmapping` fields at the `inbounds[]` level have been removed and are rejected by the validator on any non-zero value. For protocol detection and domain name resolution, use the `sniff` and `resolve` actions in `routing.rules` (`route.rules`), or the `sniff: true` shortcut on a `listeners[]` entry in `tachyon/v1` YAML.

> **IPv6 dual-stack behavior.** When listening on the unspecified IPv6 address (`::`), TCP and UDP sockets are opened in dual-stack mode by default (`IPV6_V6ONLY = 0`), accepting both IPv4 and IPv6 simultaneously. Setting `ipv6_only: true` restricts listening to IPv6 only.

## Summary Table of All Inbound Types

In `tachyon-core` `v0.7.7`, the configuration validator recognizes 28 inbound types: 25 of them are fully functional at runtime (in the `full` build), 2 (`cloudflared`, `sudoku`) are recognized only by the validation schema, and the legacy `hysteria` (v1) is rejected during validation (`check`).

### System and Client Inbounds

Detailed specification: [system-and-transparent.md](system-and-transparent.md).

| Type | Status | TCP | UDP | TLS / REALITY | Transport | Mux | UoT | Purpose |
|---|---|---|---|---|---|---|---|---|
| `tun` | active | yes | yes | no | no | no | no | Virtual L3 interface (Linux `/dev/net/tun`, Windows Wintun, macOS `utun`, external `fd` for Android/iOS) based on the pure-Rust `smoltcp` stack. |
| `tproxy` | active | yes | yes | no | no | no | no | Linux transparent interception (`IP_TRANSPARENT` / `IP_RECVORIGDSTADDR`) for IPv4 and IPv6. |
| `ebpf` | active | yes | yes | no | no | no | no | Linux TC `bpf_sk_assign` on LAN interfaces with selective HWNAT offload bypass and `fallback_tproxy`. |
| `direct` | active | yes | yes | no | no | no | no | Direct raw TCP/UDP listener with optional destination address and port override. |
| `mixed` | active | yes | yes | TLS | no | no | no | Combined local proxy: SOCKS4/4a/5 (CONNECT + UDP ASSOCIATE) and HTTP/HTTPS on a single port. |
| `socks` | active | yes | yes | no | no | no | no | SOCKS4/4a/5 proxy (TCP CONNECT and SOCKS5 UDP ASSOCIATE). |
| `http` | active | yes | no | TLS | no | no | no | HTTP/HTTPS proxy (`CONNECT` method and plain HTTP proxying). |

### Server Proxy Protocols

Detailed specification: [proxy-protocols.md](proxy-protocols.md).

| Type | Status | TCP | UDP | TLS / REALITY | Transport | Mux | UoT | Purpose |
|---|---|---|---|---|---|---|---|---|
| `vless` | active | yes | yes | TLS / REALITY | `ws`, `httpupgrade`, `http`/`h2`, `grpc`, `xhttp` | `h2mux`, `smux`, `yamux`, `XUDP` | yes (v1/v2) | VLESS server supporting `xtls-rprx-vision`, post-quantum `decryption` (`mlkem768x25519plus`), `fallback`, and `tarpit`. |
| `vmess` | active | yes | yes | TLS / REALITY | `ws`, `httpupgrade`, `http`/`h2`, `grpc`, `xhttp` | `h2mux`, `smux`, `yamux` | yes (v1/v2) | VMess AEAD server with replay protection (`±120s`). |
| `trojan` | active | yes | yes | TLS / REALITY | `ws`, `httpupgrade`, `http`/`h2`, `grpc`, `xhttp` | `h2mux`, `smux`, `yamux` | yes (v1/v2) | Trojan server (SHA-224), `fallback`, `fallback_for_alpn`, and `tarpit`. |
| `shadowsocks` | active | yes | yes | TLS | no | `h2mux`, `smux`, `yamux` | yes (v1/v2) | Shadowsocks server (2022-BLAKE3, AEAD, and legacy ciphers): single-user, multi-user, and relay (`destinations`). |
| `anytls` | active | yes | via UoT | TLS / REALITY | no | built-in | yes (v1/v2) | Multiplexed AnyTLS proxy server over TLS with SHA-256 authentication. |
| `shadowtls` | active | yes | no | external decoy | no | no | no | ShadowTLS v2/v3 server with HMAC-SHA1 verification and forwarding to an internal handler via `detour`. |
| `naive` | active | yes | via UoT | TLS (required) | HTTP/2, HTTP/3 (QUIC) | HTTP/2, HTTP/3 | yes (v1/v2) | NaiveProxy server (HTTP/2 CONNECT and HTTP/3 CONNECT with padding and Basic authentication). |
| `snell` | active | yes | yes | no | `http`/`tls` obfs (v5) | reuse (`CMD_CONNECT_V2`) | yes (v1/v2) | Snell v5/v6 server supporting `CMD_CONNECT_V2` and `CMD_UDP`. |

### QUIC and Tunnel Inbounds

Detailed specification: [tunnel-and-quic.md](tunnel-and-quic.md).

| Type | Status | TCP | UDP | TLS / REALITY | Transport | Mux | UoT | Purpose |
|---|---|---|---|---|---|---|---|---|
| `hysteria2` | active | yes | yes | TLS (required) | QUIC (`h3`) | QUIC | no | Hysteria2 server with bandwidth control, Salamander and Gecko obfuscation. |
| `tuic` | active | yes | yes | TLS (required) | QUIC | QUIC | no | TUIC v5 server with EKM authentication, UDP datagram and uni-stream modes. |
| `masque` | active | yes | yes | TLS (required) | HTTP/3 QUIC (`h3`) | HTTP/3 | no | MASQUE server (RFC 9484 CONNECT-IP) with virtual `smoltcp` stack and UDP routing. |
| `mieru` | active | yes | yes | no | `tcp` or `udp` | built-in | yes (v1/v2) | Mieru v3 server supporting port ranges (up to 256 ports). |
| `tewfai` | active | yes | yes | TLS / REALITY | `tcp`, `http` (`xhttp`/`ws`/`grpc`/`httpupgrade`), `quic` (`h3`) | built-in | yes (v1/v2) | Multiplexed Tewfai server with TCP/HTTP/QUIC carriers, Salamander/Gecko obfuscation, live `fallback`, session `handover`, shaper, and FEC. |
| `fptn` | active | yes | yes | TLS / RealityMode2 | WebSocket | `SessionID` pooling | no | FPTN server (HTTP API + WebSocket with YaFF/Protobuf serialization and L3 termination). |
| `mtproto` | active | yes | no | TLS | `abridged`, `intermediate`, `padded_intermediate`, `full` | no | no | MTProto server with 16-byte secrets and 4 framing variants. |
| `openconnect` | active | yes | yes (`ip` mode) | TLS | CSTP / SSL-VPN / ESP | no | no | OpenConnect server with 6 dialects (`anyconnect`, `gp`, `nc`, `pulse`, `f5`, `fortinet`), stream and IP modes. |
| `trusttunnel` | active | yes | yes (`_udp2`) | TLS (required for QUIC) | HTTP/2, HTTP/3 (QUIC) | HTTP/2, HTTP/3 | yes (v1/v2) | TrustTunnel server (HTTP/2 and HTTP/3 CONNECT, `_udp2` UDP multiplexer, `_check` health check). |
| `wdtt` | active | yes (in L3) | yes (in L3) | DTLS 1.2 + CID | UDP (RTP WRAP / SRTP) | multipath legs | no | Native UDP server WDTT / qWDTT / CSQTT (`wg`, `raw`, `csqtt`, `csqtt_v1`, `all` modes). |
| `hysteria` | removed (`check` error) | - | - | TLS (required) | QUIC | - | - | Legacy Hysteria v1 schema is rejected already at the `tachyon-core check` stage (use `hysteria2`). |
| `cloudflared` | not included in build | - | - | - | - | - | - | Schema is validated, but rejected during `check` (support is not compiled into the build). |
| `sudoku` | schema only | - | - | - | - | - | - | Present in the validator's list of known types, but the server side is not implemented. |

## Server Transports, Multiplexing, and UoT

### Supported Server Transports (`transport`)

For `vless`, `vmess`, and `trojan` inbounds, the following V2Ray transport types are supported (see [common-objects.md](../common-objects.md) for field details):

- `ws` (WebSocket)
- `httpupgrade` (HTTP/1.1 Upgrade `101`)
- `http` / `h2` (HTTP/2)
- `grpc` (gRPC over HTTP/2; when `tls` is enabled, ALPN `h2` is added automatically)
- `xhttp` (`stream-one`, `stream-up`, `packet-up` modes over HTTP/1.1; when `tls` is enabled, ALPN `http/1.1` is negotiated)

The `quic` transport is not supported on V2Ray server inbounds and is rejected during configuration validation.

### Multiplexing (`multiplex`)

- `h2mux` (`sp.mux.sing-box.arpa:444` or command `0x7f`), `smux`, and `yamux` protocols are supported on `vless`, `vmess`, `trojan`, and `shadowsocks` server inbounds (with optional padding).
- On `vless`, server-side termination of Xray Mux.Cool / XUDP (command `0x03`, including combined with `xtls-rprx-vision`) is additionally supported.

### UDP over TCP (`UoT`)

Any stream-based proxy inbound operating through the common framed connection pipeline (`shadowsocks`, `naive`, `vless`, `vmess`, `trojan`, `anytls`, `snell`, `mieru`, `tewfai`, `trusttunnel`) automatically intercepts requests to UoT service addresses without separate configuration:

- **UoT v1**: destination `sp.udp-over-tcp.arpa` (each datagram carries its own destination address).
- **UoT v2**: destination `sp.v2.udp-over-tcp.arpa` (both sub-modes are supported: `is_connect = 1` with a fixed address in the header and `is_connect = 0` with an address in each datagram).

### Hot User Reload (`reload_in_place`)

When reloading configuration without dropping active connections (`reload_in_place`), `users` lists are updated dynamically on the following server inbounds: `vless`, `vmess`, `trojan`, `anytls`, `hysteria2`, and `tuic`. Connections of removed or modified users are terminated when the table is updated, while others continue operating without recreating the socket.

## Section Navigation

- [Common Reusable Objects (`listen`, `tls`, `transport`, `multiplex`, `users`)](../common-objects.md)
- [System and Client Inbounds (`tun`, `tproxy`, `ebpf`, `direct`, `mixed`, `socks`, `http`)](system-and-transparent.md)
- [Server Proxy Inbounds (`vless`, `vmess`, `trojan`, `shadowsocks`, `anytls`, `shadowtls`, `naive`, `snell`)](proxy-protocols.md)
- [QUIC and Tunnel Inbounds (`hysteria2`, `tuic`, `masque`, `mieru`, `tewfai`, `fptn`, `mtproto`, `openconnect`, `trusttunnel`, `wdtt`, `hysteria`, `cloudflared`, `sudoku`)](tunnel-and-quic.md)
