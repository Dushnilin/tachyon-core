# Outbound Connections (`upstreams` / `outbounds`)

> **Language:** [Русский](../../../02-config/outbounds/README.md) · **English**

In the native [`tachyon/v1` YAML](../tachyon-v1-yaml.md) format (`tachyon-core` `v0.7.7`), all outbound transports, proxy clients, balancing groups, chains, the packet desynchronization handler, and tunnel endpoints (`wireguard` / `awg`, `openvpn-client`, `tailscale`) live under the unified top-level `upstreams:` list using `id:` as the unique string identifier (corresponding to `outbounds` / `endpoints` and `tag:` in Legacy JSON).

An upstream's `id` is referenced by routing rules (`routing.rules` / `route.rules`), groups (`select` / `selector`, `auto` / `urltest`, `chain`), the chaining parameter `via` (`detour` in Legacy JSON), and the REST API controller (`api` / `experimental.clash_api`). If a routing rule does not specify a target explicitly, `routing.default` (`route.final`) is used, or the first element of `upstreams` (`outbounds`) if omitted.

Common reusable profiles and blocks embedded across many upstream types (`dial`, `tls`, `transport`, `mux` / `multiplex`, `udp_over_tcp`) are documented separately in [Common Configuration Objects](../common-objects.md) and in [Reusable Profiles (`profiles`)](../tachyon-v1-yaml.md#reusable-profiles-profiles-and-use).

## Reference Sections

- [Core Outbounds and Balancing Groups](core-and-groups.md): `direct`, `block`, `dns` (removed), `socks`, `http`, `select` (`selector`), `auto` (`urltest`, 12 balancing modes), `chain`, `bridge`.
- [Proxy Protocols](proxy-protocols.md): `vless`, `vmess`, `trojan`, `shadowsocks`, `anytls`, `shadowtls`, `naive`, `snell`, `ssh`, `tor`, `sudoku`.
- [QUIC and Tunnel Protocols](quic-and-tunnels.md): `hysteria2`, `hysteria`, `tuic`, `masque`, `mieru`, `tewfai`, `fptn`, `mtproto`, `openconnect`, `trusttunnel`, `wdtt`, as well as L3 tunnels `wireguard` (`awg`), `openvpn-client`, and `tailscale`.
- [Native Desynchronization (`desync`)](desync.md): specification of fields, presets, modes, TCP/UDP segmentation, and the adaptive mechanism.

## Summary Table of All `upstreams` (`outbounds`) Types

Table notation:
- **Yes**: supported and active at runtime;
- **Req.**: required (`tls:` in `tachyon/v1` sets `enabled: true` by default);
- **No**: not supported by this type;
- **Schema**: accepted by `tachyon-core check` for configuration compatibility, but not implemented at runtime;
- **Removed**: type is reserved in the validator and rejected with a recommendation for the current replacement.

| Type (`type`) | Status | TCP | UDP | TLS | Transport | Mux | UoT | Section |
|---|---|---|---|---|---|---|---|---|
| `direct` | Active | Yes | Yes | No | No | No | No | [Core and Groups](core-and-groups.md#direct) |
| `block` | Active | Yes (reject) | Yes (reject) | No | No | No | No | [Core and Groups](core-and-groups.md#block) |
| `dns` | Removed | - | - | - | - | - | - | [Core and Groups](core-and-groups.md#dns) |
| `socks` | Active | Yes | Yes (SOCKS5 / UoT) | No | No | No | Yes | [Core and Groups](core-and-groups.md#socks) |
| `http` | Active | Yes | No | Opt. | No | No | No | [Core and Groups](core-and-groups.md#http) |
| `select` (`selector`) | Active | Per member | Per member | - | - | - | - | [Core and Groups](core-and-groups.md#selector) |
| `auto` (`urltest`) | Active | Per member | Per member | - | - | - | - | [Core and Groups](core-and-groups.md#urltest) |
| `chain` | Active | Per chain | Per chain | - | - | - | - | [Core and Groups](core-and-groups.md#chain) |
| `bridge` | Schema | - | - | No | No | No | No | [Core and Groups](core-and-groups.md#bridge) |
| `vless` | Active | Yes | Yes (`xudp` / `packetaddr` / raw) | Opt. (incl. REALITY/uTLS) | Yes (incl. `xhttp`) | Yes | No | [Proxy Protocols](proxy-protocols.md#vless) |
| `vmess` | Active | Yes | Yes (chunk / `xudp` / `packetaddr`) | Opt. | Yes (incl. `xhttp`) | Yes | No | [Proxy Protocols](proxy-protocols.md#vmess) |
| `trojan` | Active | Yes | Yes | Opt. | Yes (incl. `xhttp`) | Yes | No | [Proxy Protocols](proxy-protocols.md#trojan) |
| `shadowsocks` | Active | Yes | Yes (native / UoT) | Opt. | No | Yes | Yes | [Proxy Protocols](proxy-protocols.md#shadowsocks) |
| `anytls` | Active | Yes | Yes (via built-in UoT) | Req. | No | Built-in pool | Built-in | [Proxy Protocols](proxy-protocols.md#anytls) |
| `shadowtls` | Active (v2/v3) | Yes | Yes (tunnel over TCP) | Req. | No | No | No | [Proxy Protocols](proxy-protocols.md#shadowtls) |
| `naive` | Active (H2/H3) | Yes | Yes (only with UoT) | Req. | No | Built-in (H2/H3) | Yes | [Proxy Protocols](proxy-protocols.md#naive) |
| `snell` | Active (v4/v5/v6) | Yes | Yes | No (own layer) | No | Pool (`reuse`) | Schema (v4/v5) | [Proxy Protocols](proxy-protocols.md#snell) |
| `ssh` | Schema | - | - | No | No | No | No | [Proxy Protocols](proxy-protocols.md#ssh) |
| `tor` | Schema | - | - | No | No | No | No | [Proxy Protocols](proxy-protocols.md#tor) |
| `sudoku` | Schema | - | - | - | - | - | - | [Proxy Protocols](proxy-protocols.md#sudoku) |
| `hysteria2` | Active | Yes | Yes (QUIC datagram) | Req. | No (QUIC/H3) | Built-in (QUIC) | No | [QUIC and Tunnels](quic-and-tunnels.md#hysteria2) |
| `hysteria` | Removed (`check` error) | - | - | Req. | No (QUIC) | - | No | [QUIC and Tunnels](quic-and-tunnels.md#hysteria) |
| `tuic` | Active (v5) | Yes | Yes (`native` / `quic` / `udp_over_stream`) | Req. | No (QUIC) | Built-in (QUIC) | Via `udp_over_stream` | [QUIC and Tunnels](quic-and-tunnels.md#tuic) |
| `masque` | Active | Yes | Yes (IP tunnel) | Opt. / profile | No (H3/H2) | Built-in | No | [QUIC and Tunnels](quic-and-tunnels.md#masque) |
| `mieru` | Active (v3) | Yes | Yes | No (own cipher) | TCP / UDP | Schema | No | [QUIC and Tunnels](quic-and-tunnels.md#mieru) |
| `tewfai` | Active | Yes | Yes | Opt. (incl. REALITY) | TCP / HTTP (`xhttp`/`ws`/`grpc`/`httpupgrade`) / QUIC | Built-in | No | [QUIC and Tunnels](quic-and-tunnels.md#tewfai) |
| `fptn` | Active | Yes | Yes (IP tunnel) | Built-in | WebSocket | Built-in | No | [QUIC and Tunnels](quic-and-tunnels.md#fptn) |
| `mtproto` | Active | Yes | No | Opt. (auto for `telegram-ws`) | Own framing / WS | No | No | [QUIC and Tunnels](quic-and-tunnels.md#mtproto) |
| `openconnect` | Active | Yes | Yes (with `ip: true` / `esp` / `dtls`) | Req. | CSTP / DTLS / ESP | Built-in | No | [QUIC and Tunnels](quic-and-tunnels.md#openconnect) |
| `trusttunnel` | Active | Yes | Yes (plus ICMP) | Req. | No (H2/H3) | Built-in (H2/H3) | No | [QUIC and Tunnels](quic-and-tunnels.md#trusttunnel) |
| `wdtt` | Active | Yes | Yes (IP tunnel) | DTLS/SRTP/TURN | TURN / WebRTC | Built-in | No | [QUIC and Tunnels](quic-and-tunnels.md#wdtt) |
| `wireguard` | Removed (in Legacy `outbounds`; use `upstreams` / `endpoints`) | - | - | - | - | - | - | [QUIC and Tunnels](quic-and-tunnels.md#wireguard-endpoints) |
| `desync` | Active | Yes | Yes | No | No | No | No | [Desynchronization (`desync`)](desync.md) |

## Tunnel Endpoints in `upstreams` (Legacy `endpoints`)

In `tachyon/v1` YAML, the following L3 tunnels are declared directly in the unified `upstreams` list (during config compilation, the engine routes them into internal `endpoints`; in Legacy JSON, they live in the root `endpoints` array). They are registered in the routing table by their `id` (`tag`), support TCP and UDP, and can be used in `routing.rules`, `select` (`selector`), `auto` (`urltest`), `chain`, and `via` (`detour`):

| Type (`upstreams[].type` / `endpoints[].type`) | Runtime Status | TCP | UDP | Details |
|---|---|---|---|---|
| `wireguard` (alias `awg`) | Active (incl. AmneziaWG 2.0/3.x) | Yes | Yes | [Endpoints (`endpoints`)](../endpoints.md), [migration note](quic-and-tunnels.md#wireguard-endpoints) |
| `openvpn-client` | Active (`mode: static_key`) | Yes | Yes | [Endpoints (`endpoints`)](../endpoints.md), [OpenVPN summary](quic-and-tunnels.md#openvpn-client) |
| `tailscale` | Active (userspace mesh + DERP + exit node) | Yes | Yes | [Endpoints (`endpoints`)](../endpoints.md), [Tailscale summary](quic-and-tunnels.md#tailscale) |
| `openconnect` (system tunnel / `endpoints` mode) | Schema (in `endpoints`); for operation use client `upstreams[].type: openconnect` | - | - | [OpenConnect](quic-and-tunnels.md#openconnect) |

## Common Fields and Strict Validation

1. **Strict key validation.** Any unknown field in an upstream object causes a configuration validation error (`tachyon-core check`).
2. **Connection parameters (`dialer` / `dial`).** All network upstreams (except `block`, `select`/`selector`, `auto`/`urltest`, `chain`, `bridge`) accept flat dialer fields: `via` (`detour`), `bind_interface`, `inet4_bind_address`, `inet6_bind_address`, `bind_address_no_port`, `protect_path`, `routing_mark`, `reuse_addr`, `netns`, `connect_timeout`, `tcp_fast_open`, `tcp_multi_path`, `disable_tcp_keep_alive`, `tcp_keep_alive`, `tcp_keep_alive_interval`, `udp_fragment`, `domain_resolver`, `network_strategy`, `network_type`, `fallback_network_type`, `fallback_delay`, `domain_strategy`, `tcp_profile`, `ip_ttl`, `tcp_mss`, `tcp_rcvbuf`, `preconnect`, `warm_pool`, `fragment`, `tcp_fragment`, `finalmask`, as well as a profile reference `dial: <name>`. A complete reference for these fields is provided in [Common Configuration Objects](../common-objects.md).
3. **Common QUIC fields.** The `hysteria2`, `hysteria`, `tuic`, and `trusttunnel` upstreams additionally accept flat QUIC parameters: `idle_timeout`, `keep_alive_period`, `stream_receive_window`, `connection_receive_window`, `max_concurrent_streams`, `initial_packet_size`, `disable_path_mtu_discovery`, `quic_migration`, `quic_rebind_interval`.
4. **Inheritance of `routing.default_mark` and `routing.default_interface`.** If an upstream does not define its own `routing_mark` or `bind_interface`, they are automatically inherited from the global settings in the `routing` section (`route` in Legacy JSON).
