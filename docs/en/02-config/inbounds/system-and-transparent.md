# System and Client Inbounds

> **Language:** [Русский](../../../02-config/inbounds/system-and-transparent.md) · **English**

This section describes the local and transparent inbound handlers of `tachyon-core` (`v0.7.7`, the `listeners:` section in `tachyon/v1` YAML or `inbounds` in Legacy JSON):

- [`tun`](#tun) - virtual L3 network interface
- [`tproxy`](#tproxy) - Linux transparent proxy (`TPROXY`)
- [`ebpf`](#ebpf) - Linux TC `bpf_sk_assign` transparent interception (`eBPF`)
- [`direct`](#direct) - direct TCP/UDP listener with destination override
- [`mixed`](#mixed) - combined SOCKS4/4a/5 and HTTP/HTTPS proxy
- [`socks`](#socks) - SOCKS4/4a/5 proxy
- [`http`](#http) - HTTP/HTTPS proxy

All types except `tun` inherit common listening fields (`listen`, `listen_port`, `ipv6_only`, `udp_timeout`, `filter`, `ips_excluded`, `domains_excluded`, `fullcone`, `udp_nat_mode`, `udp_fullcone_max_bindings`, etc.), described in [common-objects.md](../common-objects.md).

---

## `tun`

The `tun` inbound creates or attaches to a virtual L3 network interface and transparently routes TCP, UDP, and ICMP (v4/v6) traffic passing through it via the `tachyon-core` router.

Unlike network inbounds, `tun` does not accept the common `listen` / `listen_port` fields.

### Architecture and Implementation Details

- **TCP/IP stack**: regardless of the selected `stack` value (`system`, `gvisor`, `mixed`), terminated TCP streams are handled by the built-in pure-Rust userspace stack `smoltcp` (with Nagle's algorithm and delayed ACK disabled), UDP streams are handled via an internal UDP hub preserving source addresses, and ICMP/ICMPv6 Echo requests are answered directly.
- **TCP window tuning (`TACHYON_SMOL_TCP_BUF`)**: the initial and maximum buffer sizes of a `smoltcp` TCP socket adapt automatically to the device's RAM capacity (base window 64-256 KiB, dynamic growth under load, and shrinking of inactive buffers after 15 s of idle time or 3 s under memory pressure). The `TACHYON_SMOL_TCP_BUF` environment variable sets the base buffer size in KiB (an integer from `64` to `4096`, rounded up to a power of two).
- **GSO / GRO offload (Linux)**: when `gso: true`, the `/dev/net/tun` device is opened with `IFF_TUN | IFF_NO_PI | IFF_VNET_HDR` flags and the `TUNSETOFFLOAD` call (10-byte `virtio_net_hdr` header, TSO superpacket segmentation). When using an external file descriptor, GSO is not enabled.
- **Non-destructive routing (`auto_route`)**:
  - **Linux**: creates an isolated routing table (`iproute2_table_index`, default `2022`) and ip rules with priority `iproute2_rule_index` (default `9000`). All outbound sockets of `tachyon-core` itself automatically receive `fwmark` `0x2022`, routing around the TUN table and preventing routing loops. Upon shutdown, rules and routes are removed automatically.
  - **Windows**: uses the built-in signed Wintun driver (`wintun.sys`, without an external `wintun.dll` library), assigns addresses and routes to the adapter, and binds the core's outbound sockets to the original physical interface via `IP_UNICAST_IF`. On failure to open the adapter (e.g., without administrator privileges), the inbound switches to passive mode with a log warning.
  - **macOS**: opens the system `utun` interface (name assigned by the kernel), configures addresses/routes, and binds the core's outbound sockets to the physical interface via `IP_BOUND_IF` / `IPV6_BOUND_IF`.
- **External file descriptor (`TACHYON_TUN_FD` / `tun_fd`)**: on Linux, Android, macOS, and iOS, a pre-created TUN interface file descriptor can be passed (via the `TACHYON_TUN_FD` environment variable or the `tun_fd` parameter when launched through the built-in C/JNI FFI, which is injected into the internal `fd` field after config validation; specifying `fd` directly in user config is forbidden: the validator rejects the unknown field). On Android (`VpnService`) and iOS (`NEPacketTunnelProvider`), an external descriptor is mandatory; when it is used, `auto_route` and GSO are not applied, and `mtu` (if not set explicitly) is read from the kernel descriptor parameters.
- **Automatic MTU adjustment for IPv6**: if IPv6 addresses (`address`), IPv6 routes (`route_address`), or an IPv6 FakeIP range are configured and the resulting `mtu < 1280`, the runtime automatically raises `mtu` to `1280` (RFC 8200 requirement).

### Active `tun` Configuration Fields

| Field | Type | Default | Description |
|---|---|---|---|
| `type` | `string` | required | `"tun"`. |
| `id` (`tag`) | `string` | `"tun"` | Listener identifier (`id` in `tachyon/v1`, `tag` in Legacy JSON). |
| `interface_name` | `string` | `"tun0"` | Virtual interface name (on Linux and Windows; on macOS the kernel assigns `utunN`). |
| `address` | `string \| string[]` | `[]` | One or more IPv4/IPv6 CIDR prefixes of the interface, e.g. `["172.19.0.1/30", "fdfe:dcba:9876::1/126"]`. |
| `mtu` | `uint32` | `9000` | Interface MTU in bytes. With active IPv6, the minimum value is enforced to `1280`. |
| `stack` | `string` | `"system"` | Stack mode: `"system"`, `"gvisor"`, or `"mixed"`. All three values are accepted and served by the built-in `smoltcp` userspace stack. |
| `gso` | `bool` | `false` | Enable GRO/GSO offload on Linux (`IFF_VNET_HDR` / `TUNSETOFFLOAD`). Ignored with external `tun_fd`. |
| `auto_route` | `bool` | `false` | Automatically configure system traffic routing through TUN (table `2022` on Linux, Wintun routes on Windows, `utun` on macOS). |
| `strict_route` | `bool` | `false` | Strict policy routing mode on Linux when `auto_route: true`. |
| `iproute2_table_index` | `uint32` | `2022` | `iproute2` routing table number on Linux for `auto_route`. |
| `iproute2_rule_index` | `uint32` | `9000` | Base priority (`pref`) of `ip rule` rules on Linux for `auto_route`. |
| `route_address` | `string \| string[]` | `[]` | Explicit list of IPv4/IPv6 CIDR prefixes routed into TUN when `auto_route: true` (instead of the default route). |
| `route_exclude_address` | `string \| string[]` | `[]` | List of IPv4/IPv6 CIDR prefixes excluded from routing into TUN when `auto_route: true`. |
| `udp_timeout` | `duration` | `"2m"` (`120s`) | UDP session inactivity timeout (a string like `"5m"` or number of seconds). A value of `0` enables an adaptive timeout based on RAM capacity (30-180 s, halved under memory pressure). |
| `fullcone` | `bool` | `false` | Enable Full-Cone UDP NAT (Endpoint-Independent Mapping & Filtering, RFC 3489). |
| `udp_nat_mode` | `string` | `""` | UDP NAT mode: `"fullcone"`, `"full_cone"`, `"full-cone"`, `"eim_eif"`, `"endpoint_independent"` (enable Full-Cone) or `"symmetric"`, `"default"`. |
| `udp_fullcone_max_bindings` | `uint32` | adaptive | Maximum concurrent Full-Cone UDP bindings (`64..=65536`). |
| `filter` | `string \| string[] \| object` | - | Source IP/CIDR address filter (`"10.0.0.0/8"`, `"!10.0.0.2"`, or `{"allow"/"include": ..., "deny"/"exclude": ...}`). |
| `ips_excluded` / `ipsExcluded` | `string \| string[]` | `[]` | List of IPs, CIDRs, `"private"`, or `geoip:<code>` / `ext:<file>:<code>` excluded from sniffing on this inbound. |
| `domains_excluded` / `domainsExcluded` | `string \| string[]` | `[]` | List of domains excluded from sniffing on this inbound. |

### Compatibility Schema Fields (Not Applied by v0.7.7 Runtime)

The following fields are accepted by the strict validator for compatibility with `sing-box` configurations, but perform no action in the `tachyon-core` v0.7.7 runtime and emit an `option ... is not honored by runtime` warning at startup:

| Group | Fields | Schema Type | Note |
|---|---|---|---|
| Network namespace and DNS | `netns`, `dns_mode`, `dns_address`, `exclude_mptcp`, `loopback_address` | `string` / `listable<IP>` / `bool` | For DNS routing, use a rule with `action: "hijack-dns"`. |
| Auto-redirect (nftables/netfilter) | `auto_redirect`, `auto_redirect_input_mark`, `auto_redirect_output_mark`, `auto_redirect_reset_mark`, `auto_redirect_nfqueue`, `auto_redirect_iproute2_fallback_rule_index` | `bool` / `uint32` / `string` | For interception via netfilter/TC on routers, use `tproxy` or `ebpf` inbounds. |
| Route rule sets | `route_address_set`, `route_exclude_address_set` | `string \| string[]` | Use explicit CIDRs in `route_address` / `route_exclude_address` or `routing.rules` (`route.rules`). |
| Interface, UID, package, and MAC filters | `include_interface`, `exclude_interface`, `include_uid`, `include_uid_range`, `exclude_uid`, `exclude_uid_range`, `include_android_user`, `include_package`, `exclude_package`, `include_mac_address`, `exclude_mac_address` | `listable<string>` / `uint32[]` | On Android/iOS, app filtering is configured on the `VpnService` / `NEPacketTunnelProvider` side. |
| Deprecated/alternative NAT fields | `endpoint_independent_nat`, `udp_mapping`, `udp_filtering`, `udp_nat_max` | `bool` / `string` / `uint32` | To enable Full-Cone NAT, use `fullcone: true` or `udp_nat_mode: "fullcone"`. |
| Platform HTTP proxy | `platform` (including `platform.http_proxy`) | `object` | Accepted as an object; if needed, a system proxy is started as a separate `mixed` / `http` listener. |

### Removed Deprecated `tun` Address Fields

The `inet4_address`, `inet6_address`, `inet4_route_address`, `inet6_route_address`, `inet4_route_exclude_address`, and `inet6_route_exclude_address` fields have been removed and are rejected by the validator during configuration validation. Use the unified `address`, `route_address`, and `route_exclude_address` arrays instead.

### Example `tun` Configuration (Linux / Router)

```yaml
listeners:
  - id: tun-in
    type: tun
    interface_name: tun0
    address:
      - 172.19.0.1/30
      - fdfe:dcba:9876::1/126
    mtu: 9000
    auto_route: true
    strict_route: true
    iproute2_table_index: 2022
    iproute2_rule_index: 9000
    route_exclude_address:
      - 192.168.0.0/16
      - 10.0.0.0/8
    stack: system
    gso: true
    udp_timeout: 2m
    udp_nat_mode: fullcone
    udp_fullcone_max_bindings: 1024
```

### Example `tun` Configuration for Mobile Client (External `tun_fd`)

```yaml
listeners:
  - id: tun-in
    type: tun
    address:
      - 172.19.0.1/30
    mtu: 1500
    stack: gvisor
    udp_timeout: 2m
```

---

## `tproxy`

The `tproxy` inbound implements transparent TCP and UDP proxying on Linux (IPv4 and IPv6) without Network Address Translation (NAT), preserving the original destination address and client source address.

### Runtime Behavior

- **Platform and privileges**: works only on Linux and requires the `CAP_NET_ADMIN` capability (on other OSes it fails on `bind`).
- **TCP**: the listening socket is opened with the kernel option `IP_TRANSPARENT` (and `IPV6_TRANSPARENT` for IPv6 / dual-stack). The original destination address is extracted from `local_addr()` of the accepted connection. `TCP_NODELAY` and TCP keepalive (`30s` / interval `15s` / `3` probes) are enabled for each TCP connection.
- **UDP**: the socket is opened with `IP_TRANSPARENT` (`IPV6_TRANSPARENT`) and `IP_RECVORIGDSTADDR` (`IPV6_RECVORIGDSTADDR`), and the original destination address is extracted from `recvmsg` ancillary data (`cmsg`). To send response datagrams back to the client, the kernel opens a transparent connected UDP socket bound to the original destination address (`bind` to the destination server address with `IP_TRANSPARENT`), so the client receives responses from the expected address and port. Concurrent spawning of new UDP flows is capped at 512 tasks.

### `tproxy` Configuration Fields

Inherits all common listening fields from [common-objects.md](../common-objects.md) plus its own fields:

| Field | Type | Default | Description |
|---|---|---|---|
| `type` | `string` | required | `"tproxy"`. |
| `id` (`tag`) | `string` | `"tproxy"` | Listener identifier. |
| `listen` | `string` | `"127.0.0.1"` | Listening IP address (in `tachyon/v1`, can include port, e.g., `"[::]:7893"`). |
| `listen_port` | `uint16` | required | TCP and/or UDP listening port. |
| `ipv6_only` | `bool` | `false` for `::` | Disable dual-stack when binding to `::`. |
| `network` | `string \| string[]` | TCP and UDP | Listening protocols: `"tcp"`, `"udp"`, or both (default). |
| `udp_timeout` | `duration` | `"2m"` (`120s`) | Inactivity timeout for UDP flows and transparent response sockets. |
| `udp_mapping` | `string` | `""` | Compatibility schema field (validated as a string). For Full-Cone NAT, use `fullcone` / `udp_nat_mode`. |
| `udp_filtering` | `string` | `""` | Compatibility schema field (validated as a string). |
| `udp_nat_max` | `uint32` | `0` | Compatibility schema field (validated as `uint32`). |

### Example `tproxy` Configuration

```yaml
listeners:
  - id: tproxy-in
    type: tproxy
    listen: "[::]:7893"
    network:
      - tcp
      - udp
    udp_timeout: 2m
    udp_nat_mode: fullcone
```

---

## `ebpf`

The native `ebpf` listener (Linux) combines transparent `tproxy` sockets with a pure-Rust Linux Traffic Control program (`BPF_PROG_TYPE_SCHED_CLS`) attached to the LAN interface. Direct traffic stays in the Linux kernel (preserving hardware HWNAT / flow offloading), while proxied flows are delivered locally via `bpf_sk_assign` without manual `nftables` / `iptables` rules.

> **Note:** the legacy `redirect` (`SO_ORIGINAL_DST`) inbound type is not used in `tachyon-core` and is rejected by the validator; use `tproxy`, `ebpf`, or `tun` for transparent interception on Linux/OpenWrt.

### `ebpf` Configuration Fields

In addition to common listening fields from [common-objects.md](../common-objects.md), the `ebpf` listener supports:

| Field | Type | Default | Description |
|---|---|---|---|
| `type` | `string` | required | `"ebpf"`. |
| `id` (`tag`) | `string` | `"ebpf"` | Listener identifier. |
| `listen` | `string` | `"[::]:1602"` | Listen IP address and port (`listen` + `port` or `"[::]:1602"`). |
| `interfaces` | `string \| string[]` | - | LAN interfaces to attach TC eBPF (for example, `"br-lan"`). |
| `mode` | `string` | `"selective"` | Interception mode: `"selective"` (keeps HWNAT for direct traffic) or `"full"` / `"global"` / `"all"`. |
| `auto_route` | `bool` | `false` | Automatic routing table and interception setup. |
| `fallback_tproxy` | `bool` | `false` | Fall back to `tproxy` if kernel TC eBPF is unavailable. |
| `bypass_private` | `bool` | `true` | Bypass private local subnets from interception. |
| `tproxy_mark` / `bypass_mark` | `uint32 \| string` | - | `fwmark` (`0x...` or decimal) for intercepted and bypassed packets. |
| `direct_cidrs` / `proxy_cidrs` | `string \| string[]` | - | IP/CIDR prefixes unconditionally routed direct or through proxy at eBPF level. |
| `clients` | `array<object>` | `[]` | Per-client policies: `cidr`, `action` (`force_proxy`, `redirect`, `drop`, `block`, `reject`), `dscp`. |

### Example `ebpf` Configuration

```yaml
listeners:
  - id: ebpf-in
    type: ebpf
    listen: "[::]:1602"
    interfaces:
      - br-lan
    mode: selective
    auto_route: true
    fallback_tproxy: true
    bypass_private: true
```

---

## `direct`

The `direct` inbound accepts raw TCP connections and/or UDP datagrams and sends them into the routing pipeline. Used for local port forwarding, DNS interception (for example, on port `53` with a `hijack-dns` rule), or static forwarding to a fixed node.

### Runtime Behavior

- **Destination address**: by default, the destination address is the local address on which the connection/datagram arrived. Setting `override_address` replaces the destination IP or domain (preserving the port), setting `override_port` replaces the destination port (preserving the address), and setting both fields replaces the entire `address:port` pair.
- **Shared ephemeral port**: when `listen_port: 0` and both TCP and UDP are enabled, the core selects a free port available for both protocols simultaneously.
- **UDP**: supports up to 512 concurrent UDP flow initialization tasks; timeout is configured via `udp_timeout`.

### `direct` Configuration Fields

Inherits common listening fields from [common-objects.md](../common-objects.md):

| Field | Type | Default | Description |
|---|---|---|---|
| `type` | `string` | required | `"direct"`. |
| `id` (`tag`) | `string` | `"direct"` | Listener identifier. |
| `listen` | `string` | `"127.0.0.1"` | Listening address (in `tachyon/v1`, can include port: `127.0.0.1:5353`). |
| `listen_port` | `uint16` | required | Listening port (can be `0` for auto-selection). |
| `network` | `string \| string[]` | TCP and UDP | Allowed transport protocols: `"tcp"`, `"udp"`, or both. |
| `override_address` | `string` | `""` | Override the destination IP address or domain name. |
| `override_port` | `uint16` | `0` | Override the destination port (`1..=65535`). |
| `udp_timeout` | `duration` | `"2m"` (`120s`) | UDP flow inactivity timeout. |

### Example `direct` Configuration (Local DNS Interceptor)

```yaml
listeners:
  - id: dns-in
    type: direct
    listen: 127.0.0.1:5353
    network:
      - tcp
      - udp
    override_address: 1.1.1.1
    override_port: 53
```

---

## `mixed`

The `mixed` inbound serves SOCKS4, SOCKS4a, SOCKS5 (TCP `CONNECT` and UDP `ASSOCIATE`) and HTTP proxy (`CONNECT` tunneling and plain HTTP requests with an absolute URI) protocols on a single TCP port. Protocol selection happens automatically based on the first byte of the incoming connection (`0x05` -> SOCKS5, `0x04` -> SOCKS4/4a, otherwise HTTP).

### Runtime Behavior

- **TLS on `mixed`**: when `tls` is enabled (`tls:` in `tachyon/v1` or `"tls": {"enabled": true, ...}` in Legacy JSON), all connections after the TLS handshake are served as an HTTPS proxy (HTTP over TLS).
- **Authentication (`users`)**:
  - For SOCKS5, method `0x02` (username/password, RFC 1929) is used.
  - For SOCKS4/4a, only `userid` without a password is sent: access is granted if `users` contains an entry with a matching `username` and an empty `password` (`""`).
  - For HTTP, the `Proxy-Authorization: Basic ...` header is checked.
- **UDP ASSOCIATE**: active by default (if `tls` is not enabled). Supports forwarding UDP datagrams with SOCKS5 framing.
- **Source filtering**: supports `filter` to restrict access by IP/CIDR.

### `mixed` Configuration Fields

Inherits common listening fields from [common-objects.md](../common-objects.md):

| Field | Type | Default | Description |
|---|---|---|---|
| `type` | `string` | required | `"mixed"`. |
| `id` (`tag`) | `string` | `"mixed"` | Listener identifier. |
| `listen` | `string` | `"127.0.0.1"` | Listening address (in `tachyon/v1`, can include port: `127.0.0.1:1080`). |
| `listen_port` | `uint16` | required | Listening port. |
| `users` | `object[]` | `[]` | List of credentials `{"username": "...", "password": "..."}`. If empty, authentication is not required. |
| `domain_resolver` | `object` | - | DNS resolver configuration object for this inbound (see [common-objects.md](../common-objects.md)). |
| `set_system_proxy` | `bool` | `false` | Compatibility schema field for configuring the OS system proxy. |
| `tls` | `object` | - | Server TLS object (`InboundTLSOptions`, see [common-objects.md](../common-objects.md)). When enabled, the port operates as an HTTPS proxy. |

### Example `mixed` Configuration

```yaml
listeners:
  - id: mixed-in
    type: mixed
    listen: 127.0.0.1:1080
    users:
      - username: local
        password: change-me
    filter: 127.0.0.0/8
```

---

## `socks`

The `socks` inbound serves only SOCKS4, SOCKS4a, and SOCKS5 protocols (TCP `CONNECT` and SOCKS5 UDP `ASSOCIATE`). HTTP requests on this port are rejected.

### `socks` Configuration Fields

Inherits common listening fields from [common-objects.md](../common-objects.md). The `tls` object is not supported on `socks`.

| Field | Type | Default | Description |
|---|---|---|---|
| `type` | `string` | required | `"socks"`. |
| `id` (`tag`) | `string` | `"socks"` | Listener identifier. |
| `listen` | `string` | `"127.0.0.1"` | Listening address (in `tachyon/v1`, can include port: `127.0.0.1:1081`). |
| `listen_port` | `uint16` | required | Listening port. |
| `users` | `object[]` | `[]` | List of credentials `{"username": "...", "password": "..."}`. |
| `domain_resolver` | `object` | - | DNS resolver configuration object for this inbound. |

### Example `socks` Configuration

```yaml
listeners:
  - id: socks-in
    type: socks
    listen: 127.0.0.1:1081
    users:
      - username: socksuser
        password: strong-password
```

---

## `http`

The `http` inbound serves only HTTP proxy traffic (`CONNECT` tunneling for HTTPS/TCP and plain HTTP requests with an absolute URI). SOCKS4/5 requests are rejected; UDP `ASSOCIATE` is not available.

### `http` Configuration Fields

Inherits common listening fields from [common-objects.md](../common-objects.md):

| Field | Type | Default | Description |
|---|---|---|---|
| `type` | `string` | required | `"http"`. |
| `id` (`tag`) | `string` | `"http"` | Listener identifier. |
| `listen` | `string` | `"127.0.0.1"` | Listening address (in `tachyon/v1`, can include port: `0.0.0.0:8443`). |
| `listen_port` | `uint16` | required | Listening port. |
| `users` | `object[]` | `[]` | List of credentials `{"username": "...", "password": "..."}` for `Proxy-Authorization: Basic`. |
| `domain_resolver` | `object` | - | DNS resolver configuration object for this inbound. |
| `set_system_proxy` | `bool` | `false` | Compatibility schema field for configuring the OS system proxy. |
| `tls` | `object` | - | Server TLS object (`InboundTLSOptions`) to run an HTTPS proxy. |

### Example `http` Configuration (HTTPS Proxy)

```yaml
listeners:
  - id: https-proxy-in
    type: http
    listen: 0.0.0.0:8443
    users:
      - username: proxyuser
        password: strong-password
    tls:
      cert: /etc/tachyon-core/cert.pem
      key: /etc/tachyon-core/key.pem
```
