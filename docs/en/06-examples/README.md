# Ready-Made Configuration Examples

> **Language:** [Русский](../../06-examples/README.md) · **English**

This directory contains nine complete YAML configurations (`tachyon/v1` and a direct Clash/Mihomo profile) covering the primary `tachyon-core` (`v0.7.7`) deployment scenarios: from an OpenWrt router and a desktop TUN client to a multi-protocol server, tunnel endpoints, a compact mobile profile, a native `tachyon/v1` YAML manifest, and a direct Clash/Mihomo YAML profile. All files have been verified with `tachyon-core check -c`.

> [!NOTE]
> All UUIDs, REALITY keys, WireGuard/AmneziaWG keys, Shadowsocks 2022 keys, passwords, `auth_key` tokens, and inline TLS certificates in these examples are test placeholders. Before deployment, replace them with your own values generated via `tachyon-core generate` subcommands.

## Examples Overview

| File | Scenario | Key Components |
|:---|:---|:---|
| [`01-openwrt-tproxy-router.yaml`](../../06-examples/01-openwrt-tproxy-router.yaml) | OpenWrt router with transparent interception | `listeners` (`tproxy` IPv4/IPv6), DNS (DoH + `local` + `fakeip`), remote `.trs` ruleset (`mmap`), `vless` REALITY (`chrome_pq` + `X25519MLKEM768`), backup `desync` (`preset: adaptive`), `api`, `state` in `/tmp/tachyon-core/cache.db` |
| [`02-desktop-tun-client.yaml`](../../06-examples/02-desktop-tun-client.yaml) | Desktop client (Linux / Windows / macOS) | `tun` (`stack: smoltcp`, `auto_route`, `gso`), `mixed` SOCKS/HTTP, `dns` with FakeIP, `vless` REALITY + `xhttp` transport with `xmux` pool, `auto` balancer, split routing |
| [`03-adaptive-desync-split.yaml`](../../06-examples/03-adaptive-desync-split.yaml) | Local network optimization without an external tunnel | `mixed` + `tun`, `desync` (`preset: adaptive`, `auto_tune`, `quic_desync`, `udp_out_range`), split routing and `time_window` schedule |
| [`04-server-multiplex.yaml`](../../06-examples/04-server-multiplex.yaml) | Multi-protocol server node | Server listeners `vless` (REALITY + Vision), `hysteria2` (`salamander`), `tuic` v5 (`bbr`), `anytls` (`padding_scheme`), `shadowsocks` (2022 multi-user), `fptn`, inline TLS certificates in `profiles.tls`, private network access protection |
| [`05-wireguard-awg-tailscale.yaml`](../../06-examples/05-wireguard-awg-tailscale.yaml) | AmneziaWG and Tailscale tunnel endpoints | `upstreams`: `awg` with extended AmneziaWG parameters (`jc`/`jmin`/`jmax`, `s1`-`s4`, `h1`-`h4`, `i1`-`i5`) and port hopping (`server_ports`, `hop_interval`), `tailscale` (Exit Node + MagicDNS) |
| [`06-chains-and-balancers.yaml`](../../06-examples/06-chains-and-balancers.yaml) | Multi-hop chains and native balancers | Two-hop chaining via `via`, declarative three-hop `chain`, `auto` balancers in `sticky` (HRW hashing) and `priority` (hierarchical `tiers`) modes, `select` with `auto_failover` |
| [`07-mobile-embedded-tun.yaml`](../../06-examples/07-mobile-embedded-tun.yaml) | Mobile client (iOS 50 MiB Jetsam / Android `VpnService`) | Compact `tun` (`mtu: 1400`, `udp_nat_max: 256`, `smoltcp`), `ipv4_only` DNS with FakeIP, single `vless` REALITY (`ios`), minimal `state` and logging settings |
| [`08-tachyon-v1-router.yaml`](../../06-examples/08-tachyon-v1-router.yaml) | Router in native `tachyon/v1` YAML format | `schema: tachyon/v1`, `profiles` (`tls`, `dial`), `sources`, `listeners` (`sniff: true`), `upstreams` (`auto`, `desync`, `select`), `dns` (`url`, `fakeip`), compact `routing` DSL + `trs://`, and `x-notes` Control Plane section |
| [`09-clash-profile-direct.yaml`](../../06-examples/09-clash-profile-direct.yaml) | Direct Clash / Mihomo YAML profile execution | `mixed-port`, `dns` (`fake-ip`), `proxies` (`vless` Vision, `ss` 2022), `proxy-groups` (`url-test`, `select`), `rules` (`DOMAIN-SUFFIX`, `IP-CIDR`, `MATCH`) |

## Purpose and Details of Each Example

### 1. OpenWrt Router (`01-openwrt-tproxy-router.yaml`)

- The `tproxy-in` listener (`type: tproxy`) listens on `[::]:7893` (dual-stack IPv4/IPv6) with `udp_mapping: endpoint_independent`.
- `routing.default_mark: 255` sets a unified `fwmark` (`0xff`) for all outbound core sockets on Linux/OpenWrt, preventing routing loops in `nftables`/`ip rule` rules. A reusable dial profile `profiles.dial.wan-mark` is also defined (and an individual `routing_mark` can be set directly on an upstream object when needed).
- The remote rule set `tunnel-domains` under `routing.rulesets` uses the binary `trs` format with memory mapping (`mmap: true`), reducing RAM usage on routers with 64-128 MiB RAM.
- The primary upstream `proxy-vless-pq` uses VLESS + `vision` + REALITY with the `chrome_pq` fingerprint and hybrid post-quantum key exchange `support_x25519mlkem768: true`. The `egress-select` group (`type: select`) configures a fallback `fallback-desync` (`type: desync`, `preset: adaptive`) with `auto_failover: true`.
- Logs and `cache.db` (the `state` section) are placed in `/tmp/tachyon-core/` (RAM-backed tmpfs) to protect the router's flash storage from wear. For details, see [OpenWrt Integration](../05-integration/openwrt.md).

### 2. Desktop Client (`02-desktop-tun-client.yaml`)

- Simultaneously brings up a system `tun` interface `tun-in` on the userspace `smoltcp` stack (`auto_route: true`, `strict_route: true`, `gso: true`) and a local `mixed` proxy `mixed-in` on `127.0.0.1:1080` for apps configured manually.
- Reuses `profiles.dial.local-dns` and `profiles.tls.reality-base`, and demonstrates `vless` REALITY (`vless-xhttp-eu`) over the `xhttp` transport (`mode: stream-up`) with an `xmux` multiplexing pool (`max_concurrency`, `c_max_reuse_times`, `h_max_request_times`, `h_max_reusable_secs`).
- The `auto-best` balancer (`type: auto`) periodically probes `vless-xhttp-eu` and `vless-vision-eu`, switching to the lowest-latency node within `probe.tolerance: 50`.

### 3. Local Network Optimization (`03-adaptive-desync-split.yaml`)

- Requires no external proxy server: matched traffic exits through `desync-adaptive` (`type: desync`, `preset: adaptive`, `auto_tune: true`, `quic_desync: true`, `udp_out_range: 1-2`).
- Shows how to apply a `time_window` condition (`"mon-fri 09:00-18:00 UTC+3"`): during business hours the specified domains go via `direct`, and outside those hours via `desync-adaptive`.

### 4. Multi-Protocol Server (`04-server-multiplex.yaml`)

- Combines six server listeners (`listeners`) in a single process:
  - `vless-reality-in` (`vless` + REALITY + `vision`, `[::]:443`);
  - `hy2-in` (`hysteria2` with `salamander` obfuscation, `[::]:8443`);
  - `tuic-v5-in` (`tuic` v5 with `bbr` congestion control, `[::]:9443`);
  - `anytls-in` (`anytls` with a configurable `padding_scheme`, `[::]:10443`);
  - `ss2022-in` (`shadowsocks` using `2022-blake3-aes-128-gcm` and a multi-user `users` list, `[::]:11443`);
  - `fptn-in` (`fptn` allocating subnet `10.10.0.0/16`, `[::]:12443`).
- To pass offline `tachyon-core check -c` validation without files on disk, the TLS certificate and key are embedded in `profiles.tls.server-cert` (`certificate` and `key` PEM arrays). In production, move them to files and reference their file paths in `certificate` and `key` (or `tls.certificate_path` / `tls.key_path` in Legacy JSON).
- The router rejects requests to private networks (`"ip_private -> reject"`), preventing the server from being used to scan internal infrastructure.

### 5. AmneziaWG and Tailscale Tunnel Endpoints (`05-wireguard-awg-tailscale.yaml`)

- In `tachyon/v1`, tunnel endpoints live under `upstreams`: `ep-awg` (`type: awg`) defines the full set of AmneziaWG 2.0/3.x parameters (`jc`, `jmin`, `jmax`, `s1`-`s4`, header ranges `h1`-`h4`, initialization templates `i1`-`i5`), as well as peer port hopping (`server_ports`, `hop_interval: 30s`).
- The `ep-tailscale` (`type: tailscale`) endpoint joins a Tailscale network in Exit Node mode (`exit_node: 100.64.0.1`, `exit_node_allow_lan_access: true`) and integrates with the `dns-magic` (`type: tailscale`) DNS server for resolving `.ts.net` names via MagicDNS.

### 6. Multi-Hop Chains and Balancers (`06-chains-and-balancers.yaml`)

- Demonstrates two ways to build cascaded routes:
  - a two-hop tunnel via `via` (`hop-detour-exit` over `hop-entry`);
  - a declarative three-hop `type: chain` (`hop-entry` -> `hop-mid` -> `hop-final`).
- Demonstrates advanced balancing modes:
  - `lb-sticky` (`type: auto`, `mode: sticky`) with consistent flow hashing by `["source_ip", "domain"]` and pool window `balancer.pool: 2`, `pool_tolerance: 80`;
  - `lb-priority-tiers` (`type: priority`) grouping nodes into `balancer.tiers` (falling back to a backup tier only when the primary tier becomes unavailable).
- The `egress-main` group (`type: select`) combines balancers and chains with `auto_failover: true` enabled.

### 7. Mobile and Embedded TUN Client (`07-mobile-embedded-tun.yaml`)

- Targets tight memory budgets (`50 MiB` Jetsam in iOS `NEPacketTunnelProvider` and background Android `VpnService` processes).
- Caps MTU at `1400`, limits the UDP NAT table to `udp_nat_max: 256` with `udp_timeout: 1m`, disables per-server DNS caching (`independent_cache: false`), persists only `fakeip` in `state.persist` (without RDRC), and lowers log level to `warn`. For details, see [iOS and Android Integration](../05-integration/mobile-ios-android.md).

### 8. Router in Native YAML Format (`08-tachyon-v1-router.yaml`)

- Showcases `schema: tachyon/v1`: separation of Data Plane and Control Plane (`x-notes`), reusable `profiles.tls` and `profiles.dial` templates, `sources` subscriptions, automatic sniffing (`sniff: true` on listeners), compact `dns.servers[].url` shortcuts, and string DSL routing rules (`"ruleset:tunnel-domains -> egress"`).
- The rule set `tunnel-domains: trs://geosite-geolocation-!cn` automatically expands into a remote binary `.trs`. For details, see [Native YAML Format (`tachyon/v1`)](../02-config/tachyon-v1-yaml.md).

### 9. Direct Clash / Mihomo YAML Profile (`09-clash-profile-direct.yaml`)

- Runs directly in the core without manual conversion (`tachyon-core run -c 09-clash-profile-direct.yaml` and `tachyon-core check -c 09-clash-profile-direct.yaml`).
- Automatically creates `mixed-in` on port `7890`, a FakeIP DNS pipeline, `Auto`/`Proxy` proxy groups, and translates `DOMAIN-SUFFIX`, `IP-CIDR`, and `MATCH` rules.

## Validating Configurations

Validate any example with a local `tachyon-core` binary:

```bash
tachyon-core check -c docs/06-examples/01-openwrt-tproxy-router.yaml
```

Batch validation of all examples on Linux / macOS:

```bash
for f in docs/06-examples/*.yaml; do
  tachyon-core check -c "$f" && echo "OK: $f"
done
```

Batch validation of all examples in PowerShell (Windows):

```powershell
Get-ChildItem docs/06-examples/*.yaml | ForEach-Object {
  tachyon-core check -c $_.FullName
  if ($LASTEXITCODE -eq 0) { "OK: $($_.Name)" }
}
```

On successful validation, the command exits with status code `0` and no errors.

## Generating Production Keys Before Startup

```bash
tachyon-core generate reality-keypair                         # X25519 keypair for REALITY
tachyon-core generate wg-keypair                              # WireGuard / AmneziaWG keypair
tachyon-core generate tls-keypair server.example.com -m 12    # Self-signed ECDSA P-256 certificate
uuidgen                                                       # UUID for VLESS / TUIC (system utility)
openssl rand -base64 16                                       # 16-byte key for Shadowsocks 2022 AES-128-GCM
```

## Related Sections

- [Configuration Schema Overview](../02-config/schema-overview.md)
- [Native YAML Format (`tachyon/v1`)](../02-config/tachyon-v1-yaml.md)
- [Inbounds / Listeners](../02-config/inbounds/README.md)
- [Outbounds / Upstreams](../02-config/outbounds/README.md)
- [Tunnel Endpoints](../02-config/endpoints.md)
- [CLI and Runtime Reference](../04-api-and-cli/cli-and-runtime.md)
