# tachyon-core Documentation

> **Language:** [Русский](../README.md) · **English**

Complete technical documentation for the `tachyon-core` networking core (`v0.7.7`): native `tachyon/v1` YAML configuration schema reference, classic JSON compatibility, direct execution of Clash/Mihomo profiles, architecture, protocol and format specifications, CLI and REST/WebSocket APIs, integration guides across all target platforms, and verified YAML configuration examples.

## Documentation Map

### 1. Architecture

- [Architecture Overview](01-architecture/overview.md) - component layout, connection processing pipeline, instance lifecycle, zero-downtime hot reload, and threading model.
- [Cryptography and TLS](01-architecture/crypto-and-tls.md) - pure-Rust crypto stack without C/CGO, dynamic CPU instruction dispatch (`VAES`/`AVX2`/`AES-NI`/`SSE2`, `ARMv8`/`NEON`, soft-float), `AF_ALG` acceleration, TLS 1.3, uTLS profiles, REALITY (X25519 and post-quantum `X25519MLKEM768`), ECH, and QUIC.
- [Memory and Hardware Adaptation](01-architecture/memory-and-hardware.md) - automatic scaling across RAM profiles (16-32 MiB MIPS/ARMv6, 50 MiB iOS Jetsam, 64-512 MiB routers, servers), memory pressure levels, `cgroup` accounting, and flash wear protection.
- [Routing and DNS](01-architecture/routing-and-dns.md) - rule evaluation order, non-destructive protocol sniffer, FakeIP (IPv4/IPv6), DNS pipeline (LRU cache, RDRC, optimistic, fallback, mDNS), binary rule sets `.trs` (`mmap`) / `.srs`, and `time_window` schedules.
- [Security, Network Transparency, and Self-Audit](01-architecture/security-and-transparency.md) - zero-telemetry and zero Root CA guarantees, full outbound connection inventory, `SHA256SUMS` and SLSA provenance verification (`gh attestation verify`), and isolated auditing (`netns` + `nftables` egress allowlist + `tcpdump` + `strace`).

### 2. Configuration

- [Native YAML Format (`tachyon/v1`) and Clash / Mihomo Profiles](02-config/tachyon-v1-yaml.md) - declarative `schema: tachyon/v1` YAML manifest, Data Plane vs Control Plane, secret references (`env://`, `file://`, `secret://`), `profiles`, compact routing DSL, and direct Clash/Mihomo YAML execution.
- [Configuration Schema Overview](02-config/schema-overview.md) - root structure of `tachyon/v1` YAML and classic JSON, `log`, `system` (`ntp`, `http_clients`), directory merging (`-C`) and overlays (`--overlay`), validation requirements, deprecated and removed fields.
- [Common Objects](02-config/common-objects.md) - `listen` and `dialer` options, client and server `tls` (uTLS, REALITY, ECH, certificate providers), `transport`, `multiplex`, `udp_over_tcp`, `users`.
- [DNS](02-config/dns.md) - typed DNS servers (`udp`, `tcp`, `tls`, `https`, `quic`, `h3`, `local`, `hosts`, `fakeip`, `dhcp`, `mdns`, `resolved`, `tailscale`, `openvpn`, `openconnect`, `group`), DNS rules, and resolution strategies.
- [Routing and Rule Sets](02-config/route-and-rulesets.md) - `route` section fields, matchers and rule actions (`route`, `route-options`, `sniff`, `hijack-dns`, `resolve`, `reject`, `bypass`, `direct`), `time_window`, `rule_set` (`inline`, `local`, `remote`), `fullcone`, and `smart_queue`.
- [Experimental and Service Sections](02-config/experimental.md) - `clash_api`, `cache_file` (`bbolt`), FakeIP and RDRC storage.
- [Tunnel Endpoints](02-config/endpoints.md) - `wireguard` (including AmneziaWG 2.0/3.x parameters and port rotation), `tailscale`, `openvpn-client`, `openvpn-server`, `openconnect`.

#### Inbounds (`inbounds`)

- [Inbounds Summary](02-config/inbounds/README.md) - classification, common listen parameters, and inbound type selection.
- [System and Transparent Inbounds](02-config/inbounds/system-and-transparent.md) - `tun` (`smoltcp`, `auto_route`), `tproxy`, `ebpf`, `direct`, `mixed`, `socks`, `http`.
- [Server Proxy Protocols](02-config/inbounds/proxy-protocols.md) - `vless`, `vmess`, `trojan`, `shadowsocks` (AEAD and 2022), `anytls`, `shadowtls`, `naive`, `snell`.
- [Tunnel and QUIC Inbounds](02-config/inbounds/tunnel-and-quic.md) - `hysteria2`, `tuic`, `masque`, `mieru`, `fptn`, `tewfai`, `mtproto`, `trusttunnel`, `openconnect`, `wdtt`, `cloudflared`.

#### Outbounds (`outbounds`)

- [Outbounds Summary](02-config/outbounds/README.md) - outbound types, selection order, and dialer parameters.
- [Core Outbounds, Groups, and Chains](02-config/outbounds/core-and-groups.md) - `direct`, `block`, `socks`, `http`, `selector`, `urltest` (native load-balancing modes and `balancer`), `chain`, `detour`.
- [Proxy Outbounds](02-config/outbounds/proxy-protocols.md) - `vless`, `vmess`, `trojan`, `shadowsocks`, `anytls`, `shadowtls`, `naive`, `snell`.
- [QUIC, Tunnel, and Specialized Outbounds](02-config/outbounds/quic-and-tunnels.md) - `hysteria2`, `tuic`, `masque`, `mieru`, `fptn`, `tewfai`, `mtproto`, `trusttunnel`, `openconnect`, `wdtt`.
- [Adaptive Packet Segmentation (`desync`)](02-config/outbounds/desync.md) - `preset: "adaptive"` profiles, manual L4/L7 TCP/TLS and UDP/QUIC fragmentation strategies.

### 3. Protocols and Formats

- [Transports and Multiplexing](03-protocols-and-formats/transports-and-mux.md) - TCP, WebSocket, HTTPUpgrade, HTTP/2, gRPC, QUIC, XHTTP (`stream-one`, `stream-up`, `packet-up`, `xmux`), `h2mux`/`smux`/`yamux`, and `UDP-over-TCP` (UoT v1/v2).
- [Protocol Wire Specifications](03-protocols-and-formats/proxy-wire-specs.md) - protocol implementation details, encryption modes (`VLESS` post-quantum encryption, `Shadowsocks 2022`, `Vision`, `Salamander`/`Gecko`), interoperability with third-party clients and servers.
- [Rule Set Formats](03-protocols-and-formats/ruleset-formats.md) - native binary format `.trs` (TSRS v2, zero-copy `mmap`), binary `.srs` (SRS v5), and `source` JSON.
- [Subscriptions and URI Formats](03-protocols-and-formats/subscriptions-and-uris.md) - supported providers, URI schemes, encrypted containers (`Happ`, `Amnezia vpn://`), WireGuard/AmneziaWG INI, Clash YAML, Xray JSON, and SIP008.

### 4. API, CLI, and Operations

- [CLI and Runtime Parameters](04-api-and-cli/cli-and-runtime.md) - all commands, flags, exit codes, environment variables (`TACHYON_*`), and signals.
- [Clash API and State Management](04-api-and-cli/clash-and-tachyon-api.md) - REST and WebSocket endpoints, `secret` authorization, node selection, connection/log/traffic monitoring, and hot reload.
- [Operations and Resource Sizing](04-api-and-cli/operations-and-sizing.md) - memory/CPU profiles by device class, binary size budgets, release artifacts, and common troubleshooting.

### 5. Platform Integration

- [OpenWrt](05-integration/openwrt.md) - `.ipk`/`.apk` installation (including `_light` builds), `config.yaml` auto-detection, `nftables` + `tproxy`/`tun` setup, `procd`, flash wear protection, and LuCI integration.
- [Linux Servers and Docker](05-integration/linux-and-docker.md) - `systemd`, `CAP_NET_ADMIN`/`CAP_NET_BIND_SERVICE`, `sysctl` tuning, network namespaces (`netns`), and containers.
- [Desktop OSes (Windows and macOS)](05-integration/desktop-windows-macos.md) - running with `tun` and `mixed`, administrator privileges, route setup, and system proxy configuration.
- [Mobile Platforms (iOS and Android)](05-integration/mobile-ios-android.md) - `TachyonCore.xcframework` (`NEPacketTunnelProvider`, 50 MiB Jetsam limit) and Android JNI `libtachyon-*.so` (`VpnService`, `protect_path`, 16 KB page alignment).
- [Embedding (Rust and C FFI)](05-integration/embedding-rust-and-c.md) - 10 C ABI functions (`include/tachyon_core.h`, including subscription and YAML/Clash loading/parsing), instance lifecycle, `tun_fd` passing, and Rust API (`BoxInstance`).

### 6. Ready-to-Use Configuration Examples

- [Examples Overview and Validator Verification](06-examples/README.md)
- [`01-openwrt-tproxy-router.yaml`](../06-examples/01-openwrt-tproxy-router.yaml) - OpenWrt router (`tproxy`, DoH/FakeIP, `.trs`, VLESS REALITY PQ, fallback `desync`, `api`, `state`).
- [`02-desktop-tun-client.yaml`](../06-examples/02-desktop-tun-client.yaml) - desktop client (`tun` `smoltcp`, `mixed`, VLESS REALITY + XHTTP `xmux`, `auto` balancer, split routing).
- [`03-adaptive-desync-split.yaml`](../06-examples/03-adaptive-desync-split.yaml) - local network optimization (`mixed` + `tun`, `desync` `adaptive`, `time_window` schedule).
- [`04-server-multiplex.yaml`](../06-examples/04-server-multiplex.yaml) - multi-protocol server (`vless` REALITY, `hysteria2` Salamander, `tuic` v5, `anytls`, `shadowsocks` 2022, `fptn`).
- [`05-wireguard-awg-tailscale.yaml`](../06-examples/05-wireguard-awg-tailscale.yaml) - tunnel endpoints (`awg` with AmneziaWG + port hopping and `tailscale` MagicDNS / Exit Node).
- [`06-chains-and-balancers.yaml`](../06-examples/06-chains-and-balancers.yaml) - cascades (`via` and `chain`) + `select` and `auto` (`sticky`, `priority` `tiers`).
- [`07-mobile-embedded-tun.yaml`](../06-examples/07-mobile-embedded-tun.yaml) - compact profile for iOS / Android (`tun`, `dns`, `state`).
- [`08-tachyon-v1-router.yaml`](../06-examples/08-tachyon-v1-router.yaml) - router in native `tachyon/v1` YAML (`profiles`, `sources`, `listeners`, `upstreams`, compact rule DSL + `trs://`).
- [`09-clash-profile-direct.yaml`](../06-examples/09-clash-profile-direct.yaml) - direct execution of a Clash / Mihomo YAML profile without conversion.

---

## Quick Start

```bash
# Print core version
tachyon-core version

# Pre-flight configuration check (tachyon/v1 YAML, Clash YAML, or classic JSON)
tachyon-core check -c /etc/tachyon-core/config.yaml

# Run the service with a file, overlay, or fragment directory
tachyon-core run -c /etc/tachyon-core/config.yaml --overlay /tmp/local.yaml
tachyon-core run -C /etc/tachyon-core/conf.d

# Diagnostic and subscription tools
tachyon-core probe-tls edge.example.com:443 --sni www.microsoft.com
tachyon-core subscription benchmark "https://example.com/sub.txt"

# Rule-set compilation, decompilation, matching, and AdBlock conversion
tachyon-core rule-set compile rules.json -o rules.srs
tachyon-core rule-set decompile rules.srs -o rules.json
tachyon-core rule-set match rules.srs example.com
tachyon-core rule-set convert-adblock filter.txt -o adblock.trs
```

To generate keys and certificates without external utilities, `tachyon-core generate reality-keypair`, `wg-keypair`, and `tls-keypair` are available. See [CLI and Runtime Parameters](04-api-and-cli/cli-and-runtime.md) for details.

---

## Supported Protocols Matrix

The table below reflects protocols implemented in the active data pipeline (`run`) and supported by the validator (`check`).

| Protocol / Type | Outbound / Endpoint | Inbound | TCP | UDP | Notes |
|:---|:---:|:---:|:---:|:---:|:---|
| `direct` | Outbound | Yes | Yes | Yes | Direct egress and port forwarding |
| `block` | Outbound | No | - | - | Connection reset |
| `desync` | Outbound | No | Yes | Yes | Adaptive L4/L7 TCP/TLS and UDP/QUIC segmentation |
| `selector` / `urltest` | Outbound | No | Yes | Yes | Groups, `auto_failover`, native load balancers |
| `chain` | Outbound | No | Yes | Yes | Declarative multi-hop chains |
| `tproxy` | No | Yes | Yes | Yes | Linux `IP_TRANSPARENT` (IPv4/IPv6) |
| `ebpf` | No | Yes | Yes | Yes | Linux TC `bpf_sk_assign` (`selective` / `full`, auto-route and `fallback_tproxy`) |
| `tun` | No | Yes | Yes | Yes | `smoltcp` stack, `auto_route`, GSO, routing table `2022` |
| `mixed` | No | Yes | Yes | Yes | Single port for SOCKS4/4a/5 (`UDP ASSOCIATE`) and HTTP `CONNECT` |
| `socks` | Outbound | Yes | Yes | Yes | SOCKS4/4a/5, `UoT` support |
| `http` | Outbound | Yes | Yes | No | HTTP/HTTPS `CONNECT`, Basic Auth |
| `vless` | Outbound | Yes | Yes | Yes | `xtls-rprx-vision`, `xudp`, REALITY (X25519 / `X25519MLKEM768`), `mlkem768x25519plus` encryption, XHTTP/WS/gRPC/H2/HTTPUpgrade |
| `vmess` | Outbound | Yes | Yes | Yes | AEAD (and legacy client), `h2mux`, WS/gRPC/H2/HTTPUpgrade |
| `trojan` | Outbound | Yes | Yes | Yes | SHA-224, `fallback`, WS/gRPC/H2 |
| `shadowsocks` | Outbound | Yes | Yes | Yes | AEAD and 2022-BLAKE3 (multi-user), `UoT`, optional TLS |
| `hysteria2` | Outbound | Yes | Yes | Yes | QUIC (BBR/Cubic), `salamander`, `gecko`/`finalmask`, port hopping |
| `tuic` | Outbound | Yes | Yes | Yes | TUIC v5 over QUIC, native and `quic` UDP relay |
| `anytls` | Outbound | Yes | Yes | Yes (UoT) | TLS multiplexing with `padding_scheme`, UDP over UoT |
| `naive` | Outbound | Yes | Yes | Yes (UoT) | HTTP/2 and HTTP/3 QUIC, `padding`, UDP over UoT |
| `shadowtls` | Outbound | Yes | Yes | Yes (outbound) | ShadowTLS v2/v3, passthrough, wildcard SNI (inbound TCP-only) |
| `snell` | Outbound | Yes | Yes | Yes | Snell v4 / v5 / v6 (outbound v4-v6, inbound v5-v6; TCP + UDP) |
| `masque` | Outbound | Yes | Yes | Yes | RFC 9484 `CONNECT-IP` over HTTP/3 (WARP compatibility) |
| `mieru` | Outbound | Yes | Yes | Yes | TCP and UDP transports, multi-port bindings |
| `fptn` | Outbound | Yes | Yes | Yes | WebSocket + TLS 1.3, `fptn:`/`fptnb:` token decoder |
| `tewfai` | Outbound | Yes | Yes | Yes | Multi-transport tunnel (TCP / TLS / HTTP / QUIC `obfs`) |
| `trusttunnel` | Outbound | Yes | Yes | Yes | TCP, UDP, and ICMP echo over TLS/QUIC |
| `wdtt` | Outbound | Yes | Yes | Yes | Obfuscated TCP/UDP tunnel |
| `mtproto` | Outbound | Yes | Yes | No | MTProto proxying (TCP) |
| `openconnect` | Outbound | Yes | Yes | Yes | OpenConnect client outbound and server inbound |
| `wireguard` | Endpoint | Yes (peer) | Yes | Yes | WireGuard + AmneziaWG 2.0/3.x (`jc`/`s1`-`s4`/`h1`-`h4`/`i1`-`i5`), port hopping |
| `tailscale` | Endpoint | Yes (mesh) | Yes | Yes | Built-in Tailscale node, Exit Node, MagicDNS |
| `openvpn-client` | Endpoint | No | Yes | Yes | OpenVPN client endpoint (UDP/TCP, `static_key`, LZO) |

> [!NOTE]
> The schema validator (`tachyon-core check -c`) additionally checks compatibility fields for `tor`, `ssh`, `bridge`, `dns` (deprecated outbound), `cloudflared`, `sudoku`, `openvpn-server`, and `openconnect` (under `endpoints`), which are reserved for schema validation and are not started in the data pipeline of the current version. For `hysteria` (v1), the `check` command returns an explicit rejection recommending `hysteria2`.

---

## Target Platforms Matrix

Official release artifacts are built automatically for all listed platforms without external C/OpenSSL dependencies (`full`, `light` for `_light` packages, and `client` build profiles; see [Operations and Resource Sizing](04-api-and-cli/operations-and-sizing.md) for budgets and packaging details):

| Build Name | Target Triple | Typical Devices and OSes | Release Artifacts | Binary Size Limit |
|:---|:---|:---|:---|:---:|
| `x86_64` | `x86_64-unknown-linux-musl` | x86_64 OpenWrt, mini-PCs, Alpine / static Linux containers | `.tar.gz`, `.ipk`, `.apk` | 14 MiB |
| `i386_pentium4` | `i686-unknown-linux-musl` | 32-bit x86 OpenWrt routers (`x86/generic`) | `.tar.gz`, `.ipk`, `.apk` | 14 MiB |
| `aarch64` | `aarch64-unknown-linux-musl` | Filogic 820/830/880, IPQ807x/60xx/50xx, NanoPi, RPi 4/5 | `.tar.gz`, `.ipk`, `.apk` | 14 MiB |
| `armv7` | `armv7-unknown-linux-musleabihf` | IPQ4019, MT7622/MT7623, Armada 385, ARMv7 routers | `.tar.gz`, `.ipk`, `.apk` | 14 MiB |
| `armv6` | `arm-unknown-linux-musleabi` | BCM2835, Raspberry Pi Zero / 1, embedded ARMv6 | `.tar.gz`, `.ipk`, `.apk` | 14 MiB |
| `riscv64` | `riscv64gc-unknown-linux-musl` | StarFive VisionFive 2, Milk-V, RISC-V boards | `.tar.gz`, `.ipk`, `.apk` | 14 MiB |
| `mipsel` | `mipsel-unknown-linux-musl` (`+soft-float`) | MT7621, MT7628, RT305x/RT5350 (`ramips`, no FPU) | `.tar.gz`, `.ipk`, `.apk` | 16 MiB |
| `mips` | `mips-unknown-linux-musl` (`+soft-float`) | AR71xx, AR934x, QCA95xx (`ath79` Big-Endian, no FPU) | `.tar.gz`, `.ipk`, `.apk` | 16 MiB |
| `linux-amd64` | `x86_64-unknown-linux-gnu` | Servers and VPS on Debian, Ubuntu, Fedora, Arch, Proxmox | `.tar.gz` | 16 MiB |
| `windows-amd64` | `x86_64-pc-windows-msvc` | Windows 10/11 and Windows Server (x64) | `.zip` | 20 MiB |
| `darwin-arm64` | `aarch64-apple-darwin` | macOS on Apple Silicon (M1-M4) | `.tar.gz` | 16 MiB |
| `darwin-amd64` | `x86_64-apple-darwin` | macOS on Intel processors | `.tar.gz` | 16 MiB |
| `ios-arm64` | `aarch64-apple-ios` (+ `aarch64-apple-ios-sim`) | iOS `NEPacketTunnelProvider` (CLI binary + C-FFI `TachyonCore.xcframework`) | `.tar.gz`, `xcframework.tar.gz` | 16 MiB |
| `aarch64-linux-android` | `aarch64-linux-android` (API 24+, 16 KB) | Android `arm64-v8a` (CLI + JNI `libtachyon-arm64-v8a.so`) | `.tar.gz`, `libtachyon-arm64-v8a.so` | 16 MiB |
| `armv7-linux-androideabi` | `armv7-linux-androideabi` (API 24+, 16 KB) | Android `armeabi-v7a` (CLI + JNI `libtachyon-armeabi-v7a.so`) | `.tar.gz`, `libtachyon-armeabi-v7a.so` | 16 MiB |
| `x86_64-linux-android` | `x86_64-linux-android` (API 24+, 16 KB) | Android `x86_64` (x86 emulators and tablets, CLI + JNI `libtachyon-x86_64.so`) | `.tar.gz`, `libtachyon-x86_64.so` | 16 MiB |
