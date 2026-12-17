# Tunnel Endpoints (`upstreams` / `endpoints`)

> **Language:** [Русский](../../02-config/endpoints.md) · **English**

L3 tunnel endpoints (`v0.7.7`) can simultaneously receive and/or send IP traffic and are referenced by identifier from routing rules (`routing.rules` / `route.rules[].outbound`) and `via` (`detour`) fields just like regular outbound connections:
- In native **`tachyon/v1` YAML** (`schema: tachyon/v1`), tunnel endpoints (`awg` / `wireguard`, `tailscale`, `openvpn-client`, `openconnect` with system-tunnel parameters) are placed in the unified **`upstreams:`** list using **`id:`** (instead of `tag:`) and `via:` (instead of `detour:`). Incoming listeners are placed under **`listeners:`** (`inbounds:` in Legacy JSON).
- In **Legacy JSON**, they are placed in a separate root `endpoints[]` section with `tag`.

Identifiers `upstreams[].id` (and in Legacy JSON `endpoints[].tag` / `outbounds[].tag`) share a **single namespace**: duplicate identifiers are forbidden. Working example: [`05-wireguard-awg-tailscale.yaml`](../../06-examples/05-wireguard-awg-tailscale.yaml).

## Supported Tunnel Endpoint Types

| `type` | `check` Status | `run` Status | Purpose |
|---|---|---|---|
| `awg` / `wireguard` | Supported | Full support | WireGuard + AmneziaWG 2.0 / 3.x + `wg-obfuscator` (Phobos) + port hopping + kernel (`system: true`) and userspace modes. In `tachyon/v1`, `awg` is an alias for `wireguard`. |
| `tailscale` | Supported | Full support | Native pure-Rust Tailscale node (control protocol `148` with compressed `AllowedIPs`, DERP, DISCO, MagicDNS, subnet routing, exit node, Taildrop). |
| `openvpn-client` | Supported | Full support | OpenVPN client (TLS and `static_key`, UDP/TCP). |
| `openvpn-server` | Historical reference | Not started | Legacy schema reference entry for an OpenVPN server; not started at runtime in `v0.7.7`. |
| `openconnect` | Supported | `check` only in `endpoints` | Schema validation for an OpenConnect endpoint. For a working client, use `upstreams[]` (`outbounds[]` in Legacy JSON) with `type: openconnect`. |

Note on Cloudflare WARP: there is **no** separate `"type": "warp"` (the validator returns `unknown endpoint type: warp`). Connections to WARP are configured either via `upstreams[]` (`endpoints[]` in Legacy JSON) with `type: wireguard` (specifying the 3-byte `reserved` field and WARP keys), or via `upstreams[]` (`outbounds[]`) with `type: masque`.

---

## `wireguard` Endpoint (WireGuard / AmneziaWG / `wg-obfuscator`)

Supports both the modern multi-peer format with a `peers[]` array and the flat single-peer format (`server`, `server_port`, `peer_public_key`, `local_address`). Embeds all [dialer](common-objects.md#dialer-object-outbound-connection-parameters) fields (`detour`, `bind_interface`, `routing_mark`, `domain_resolver`, `connect_timeout`, etc.).

### Core `wireguard` Fields

| Field | Type | Default | Description |
|---|---|---|---|
| `type` | `string` | `"wireguard"` | Endpoint type (`"wireguard"` or `"awg"` in `tachyon/v1`). |
| `id` (`tag`) | `string` | element index | Unique identifier (`id` in `tachyon/v1` YAML, `tag` in Legacy JSON). |
| `system` | `bool` | `false` | On Linux when `true`, uses the kernel driver (`wireguard` or `amneziawg.ko` via Netlink). Incompatible with `obfuscator` (`wg-obfuscator`). |
| `name` | `string` | - | System network interface name when `system: true` (for example, `"wg0"`). |
| `mtu` | `uint32` | `1408` (automatically reduced by AWG/obfuscator overhead, minimum `1280`) | Tunnel interface MTU (always at least `1280` when IPv6 is present). |
| `address` | `Listable<CIDR>` | *(required if `local_address` is omitted)* | Local IPv4 and/or IPv6 interface address with prefix (for example, `["10.0.0.2/32", "fd00::2/128"]`). |
| `local_address` | `Listable<CIDR>` | - | Alternative name for `address` (used when `address` is missing/empty). |
| `private_key` | `string` | *(required)* | 32-byte X25519 private key in standard base64. |
| `listen_port` | `uint16` | `0` | Local UDP port (`0` allocates automatically). |
| `peers` | `array<object>` | - | List of remote peers (see `peers[]` table below). |
| `udp_timeout` | `Duration` | `"2m"` | UDP session timeout inside the tunnel. |
| `udp_mapping`, `udp_filtering` | `string` | - | UDP NAT behavior (`"endpoint_independent"`, `"address_dependent"`, `"address_and_port_dependent"`). Accepted by `check`, ignored with a warning at `run`. |
| `udp_nat_max` | `uint32` | - | UDP NAT table limit (accepted by `check`, ignored with a warning at `run`). |
| `workers` | `int` | - | Number of worker threads (accepted by `check`, ignored with a warning at `run`). |
| `server`, `server_port`, `peer_public_key`, `pre_shared_key`, `reserved`, `persistent_keepalive_interval` | - | - | Flat single-peer fields (used when `peers` is omitted). `reserved` accepts an array of up to 3 bytes `[b0, b1, b2]` or a base64 string; `persistent_keepalive_interval` accepts seconds as `uint32` or a `"min-max"` range. |

### `peers[]` Entry Fields

| Field | Type | Default | Description |
|---|---|---|---|
| `address` | `string` | - | IP address or domain name of the remote peer (`host:port` notation allowed). |
| `port` | `uint16` | `51820` | UDP port of the remote peer. |
| `public_key` | `string` | *(required)* | 32-byte peer public key in base64. |
| `pre_shared_key` | `string` | - | Optional 32-byte PSK in base64. |
| `allowed_ips` | `Listable<CIDR>` | *(required, non-empty)* | Allowed subnets routed through this peer (for example, `["0.0.0.0/0", "::/0"]`). |
| `persistent_keepalive_interval` | `uint32 \| string` | `0` | Keepalive interval in seconds or a `"min-max"` range (in AWG 3.x, re-sampled on every timer arming). |
| `reserved` | `[uint8; 3] \| string` | - | 3 reserved bytes in the WireGuard header (array of 0..3 bytes or base64, used among others for Cloudflare WARP). |
| `server_ports` | `Listable<string>` | - | Ports/ranges for peer UDP port hopping (see below). |
| `hop_interval` | `Duration \| int \| string` | - | Port hopping interval (overrides root `hop_interval`). |
| `hop_interval_max` | `Duration \| int` | - | Upper bound of the randomized port hopping interval. |

### Port Hopping

Fields may be set at the endpoint level (acting as defaults) or individually in `peers[]`:

| Field | Type | Description |
|---|---|---|
| `server_ports` | `Listable<string>` | One or more ports/ranges: `"20000:30000"`, `"20000-30000"`, `"51820"`. |
| `hop_interval` | `Duration \| int \| string` | Target port rotation interval: duration (`"30s"`), number of seconds (`30`), or range `"20s-40s"` / `"20-40"`. |
| `hop_interval_max` | `Duration \| int` | Upper bound of the port rotation range when `hop_interval` is given as a single value. |

### AmneziaWG 2.0 and 3.x Parameters (embedded at top level of `wireguard`)

Enabled automatically when any of the fields below is set. **Incompatible with `obfuscator` (`wg-obfuscator` / Phobos).** In `system: true` mode, `jc`, `jmin`, `jmax`, `s1`, `s2`, `h1`-`h4` are passed to the Linux kernel (`amneziawg.ko`).

| Field | Type | Default | Description |
|---|---|---|---|
| `jc` | `uint32` | `0` | Number of junk UDP packets before handshake (`0..=65535`). |
| `jmin` | `uint32` | `0` | Minimum junk packet size (`jmin <= jmax` must hold). |
| `jmax` | `uint32` | `0` | Maximum junk packet size. |
| `s1`, `s2`, `s3`, `s4` | `uint32` | `0` | Random prefix length (in bytes) for Init (`s1`), Response (`s2`), Cookie (`s3`), and Transport (`s4`) packets. When `header_protection_key` is used, all `s1`-`s4` must be `>= 12`. |
| `h1`, `h2`, `h3`, `h4` | `uint32 \| string` | `1`, `2`, `3`, `4` | Custom 4-byte header types for Init/Response/Cookie/Transport: single `uint32` or `"min-max"` range (AWG 2.0). |
| `i1`-`i5` (aliases `j1`-`j3` for `i1`-`i3`) | `string` | `""` | Pre-handshake CPS (Custom Protocol Signature) packet chains. Supported tags: `<b 0x...>`, `<c>` (counter), `<t>` (Unix time), `<r N>` (random bytes), `<rc N>` (random letters), `<rd N>` (random digits), `<d>`, `<ds>`, `<dz N>`. |
| `id`, `ip`, `ib` | `string` | `""` | Declarative generation of shaping packet `i1` (conflicts with explicit `i1`; for `ip="sip"` also conflicts with `i2`): `ip` - protocol (`"quic"`, `"dns"`, `"stun"`, `"sip"`), `id` - shaping domain (required for `ip="quic"`), `ib` - browser profile (`"chrome"`, `"firefox"`, `"curl"`, allowed only when `ip="quic"`). |
| `itime` | `uint32 \| string` | `0` | CPS timing parameter (`uint32` or `"min-max"`). |
| `header_protection_key` | `string` | `""` | *(AWG 3.x)* 32-byte header protection key in standard base64 (cannot be all zeros; requires `s1..s4 >= 12`). |
| `content_padding_addition` | `uint32 \| string` | `0` | *(AWG 3.x)* Additional payload padding (`uint32` or `"min-max"`). |
| `rekey_after_time` | `uint32 \| string` | WG standard | *(AWG 3.x)* Override for key renegotiation timer (seconds or `"min-max"`). |
| `rekey_timeout` | `uint32 \| string` | WG standard | *(AWG 3.x)* Handshake retry timeout (seconds or `"min-max"`). |
| `reject_after_time` | `uint32 \| string` | WG standard | *(AWG 3.x)* Maximum session lifetime without rekeying (seconds or `"min-max"`). |
| `keepalive_timeout` | `uint32 \| string` | WG standard | *(AWG 3.x)* Passive keepalive timeout (seconds or `"min-max"`). |
| `max_handshake_attempts` | `uint32 \| string` | WG standard | *(AWG 3.x)* Limit on handshake attempts (`uint32` or `"min-max"`). |
| `random_trailers` | `bool` | `false` | *(AWG 3.x)* Appends random trailing bytes to packets. |
| `disable_cookies` | `bool` | `false` | *(AWG 3.x)* Disables the WireGuard Cookie Reply mechanism. |

### `wg-obfuscator` (Phobos) Obfuscator

Configured either via a nested `obfuscator` object (alias `wg_obfuscator`) or flat `obfuscator_*` fields at the top level of the endpoint. **Incompatible with AmneziaWG and `system: true` (works only in userspace).**

| Field in `obfuscator` | Flat Alias | Type | Default | Description |
|---|---|---|---|---|
| `key` | `obfuscator_key` | `string` | *(required)* | Shared obfuscator secret key (1 to 255 bytes). |
| `masking` | `obfuscator_masking` | `string` | `"none"` | UDP packet wrapping mode: `"none"` (`"off"`), `"stun"` (STUN Binding / Data-Indication), `"media"` (`"rtp"` - H.264/RTP headers + STUN keepalive), `"auto"`. |
| `max_dummy` (`max-dummy`) | `obfuscator_max_dummy` | `uint16` | `4` | Maximum length of random padding (`0..=1024`). |
| `obfuscate_bytes` (`obfuscate-bytes`) | `obfuscator_bytes` | `uint16` | `0` (`16` with `masking: "media"`) | Number of leading packet bytes XOR-obfuscated (`0` - entire packet). |
| `media_pt` (`media-pt`) | `obfuscator_media_pt` | `uint8` | `0` (from preset) | RTP Payload Type (`0..=127`) for `"media"` mode. |
| `media_ssrc` (`media-ssrc`) | `obfuscator_media_ssrc` | `uint32 \| string` | `0` (random) | RTP SSRC (integer or hex string `"0x1234abcd"`). |
| `media_clock` (`media-clock`) | `obfuscator_media_clock` | `uint32` | `0` (from preset) | RTP timestamp step. |
| `version` | - | `uint8` | `1` | `wg-obfuscator` protocol version: `0` or `1`. |

### `awg` / `wireguard` Example (AmneziaWG + Port Hopping, `tachyon/v1` YAML)

```yaml
schema: tachyon/v1

upstreams:
  - id: awg-ep
    type: awg
    system: false
    mtu: 1380
    address:
      - 10.8.0.2/32
      - fd00:8::2/128
    private_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
    jc: 4
    jmin: 40
    jmax: 70
    s1: 32
    s2: 48
    s3: 16
    s4: 24
    h1: 100000-200000
    h2: 200001-300000
    h3: 300001-400000
    h4: 400001-500000
    peers:
      - address: 198.51.100.10
        port: 51820
        server_ports:
          - 20000-30000
        hop_interval: 30s-60s
        public_key: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="
        allowed_ips:
          - 0.0.0.0/0
          - ::/0
        persistent_keepalive_interval: 20-30
```

---

## `tailscale` Endpoint

Native pure-Rust Tailscale client and subnet router. Embeds all [dialer](common-objects.md#dialer-object-outbound-connection-parameters) fields.

| Field | Type | Default | Description |
|---|---|---|---|
| `type` | `string` | `"tailscale"` | Endpoint type. |
| `id` (`tag`) | `string` | element index | Unique identifier (`id` in `tachyon/v1` YAML, `tag` in Legacy JSON; also referenced by `dns.servers[]` of type `tailscale` in the `endpoint` field). |
| `state_directory` | `string` | `"tailscale"` (when `ephemeral: false`) | Directory for storing node keys and tailnet state. |
| `auth_key` | `string` | - | Pre-generated Tailscale auth key (`tskey-auth-...`). |
| `control_url` | `string` | `"https://controlplane.tailscale.com"` | Coordination server URL (Tailscale or Headscale). |
| `ephemeral` | `bool` | `false` | Registers the node as ephemeral (without a state directory by default). |
| `hostname` | `string` | OS hostname | Display name of the node in the tailnet. |
| `accept_routes` | `bool` | `false` | Accept subnets advertised by other tailnet nodes. |
| `exit_node` | `string` | - | Name or IP of the exit node. Mutually exclusive with `advertise_exit_node: true`. |
| `exit_node_allow_lan_access` | `bool` | `false` | Allows direct LAN access when `exit_node` is active. |
| `advertise_routes` | `array<CIDR>` | `[]` | List of local subnets advertised into the tailnet. Default routes `0.0.0.0/0` and `::/0` are forbidden here - use `advertise_exit_node`. |
| `advertise_exit_node` | `bool` | `false` | Advertise the current node as an exit node (conflicts with non-empty `exit_node`). |
| `advertise_tags` | `Listable<string>` | `[]` | Tailscale ACL tags (for example, `["tag:router"]`). |
| `listen_port` | `uint16` | `41641` | Local WireGuard/DISCO UDP port. |
| `relay_server_port` | `uint16` | - | UDP port of the built-in relay server. |
| `relay_server_static_endpoints` | `array<IP:port>` | `[]` | Static external `IP:port` addresses for the relay server. |
| `system_interface` | `bool` | `false` | Create an OS system network interface instead of a pure userspace stack. |
| `system_interface_name` | `string` | - | System interface name when `system_interface: true`. |
| `system_interface_mtu` | `uint32` | - | System interface MTU. |
| `udp_timeout` | `Duration \| number` | `"2m"` (`120s`) | UDP session timeout through Tailscale. |
| `ssh_server` | `object` | - | Tailscale SSH parameters: `{"enabled": bool, "disable_pty": bool, "disable_sftp": bool, "disable_forwarding": bool}`. |
| `taildrop_directory` | `string` | - | Local directory for receiving files via Taildrop. |

### `tailscale` Example (`tachyon/v1` YAML)

```yaml
schema: tachyon/v1

upstreams:
  - id: ts-ep
    type: tailscale
    state_directory: /var/lib/tachyon-core/tailscale
    auth_key: tskey-auth-example-key
    hostname: openwrt-router
    accept_routes: true
    advertise_routes:
      - 192.168.1.0/24
    advertise_tags:
      - tag:router
    listen_port: 41641
```

---

## Other `endpoints` Types

### `openvpn-client` (works in `check` and `run`)

Embeds [dialer](common-objects.md#dialer-object-outbound-connection-parameters) fields and supports `"tls"` and `"static_key"` modes, `udp`/`udp4`/`udp6`/`tcp`/`tcp4`/`tcp6` protocols, `net30`/`p2p`/`subnet` topologies, multiple remote `servers[]` (`server`, `server_port`, `network`), and `remote_random` rotation.

Key schema fields:
- Interface and NAT: `system`, `name`, `mtu`, `udp_timeout`, `udp_mapping`, `udp_filtering`, `udp_nat_max`.
- Connection and addressing: `server`, `server_port`, `servers`, `remote_random`, `mode` (`"tls"` | `"static_key"`), `network`, `address`, `peer_address`, `peer_address_ipv6`, `topology`.
- Authentication and keys: `username`, `password`, `auth_retry` (`"none"` | `"nointeract"` | `"interact"`), `static_challenge`, `static_challenge_echo`, `static_key`, `static_key_path`, `key_direction` (`"server"` | `"client"`).
- TLS (`tls`): `server_name`, `server_name_type`, `certificate`, `certificate_path`, `client_certificate`, `client_certificate_path`, `client_key`, `client_key_path`, `peer_fingerprint`, `crl_path`, `remote_certificate_ku`, `remote_certificate_eku`, `remote_certificate_tls`, `certificate_profile`, `ns_certificate_type`, `version_min`, `version_max`, `cipher`, `groups`, `control_wrap` (`type`, `key`, `key_path`, `direction`).
- Encryption and transport: `cipher`, `data_ciphers`, `data_ciphers_fallback`, `auth`, `mss_fix`, `mss_fix_disabled`, `mss_fix_mode` (`"mtu"` | `"fixed"`), `fragment`, `replay_window` (`<= 65536`), `replay_window_time` (`0s..=600s`, multiple of seconds), `compression`, `compression_lzo`, `allow_compression`.
- Routing and timers: `route_no_pull`, `pull_filters` (`action`: `"accept"` | `"ignore"` | `"reject"`, `text`), `routes`, `route_gateway`, `route_metric`, `redirect_gateway`, `redirect_gateway_flags`, `redirect_private`, `block_ipv6`, `ping_interval`, `ping_restart`, `ping_restart_disabled`, `renegotiate_interval`, `renegotiate_disabled`, `renegotiate_bytes`, `renegotiate_packets`, `tls_timeout`, `handshake_window`, `explicit_exit_notify`.

### `openvpn-server` (historical schema entry)

Embeds [listen](common-objects.md#listen-object-listening-parameters) fields and OpenVPN server parameters: `system`, `name`, `mtu`, `udp_mapping`, `udp_filtering`, `udp_nat_max`, `mode`, `network` (`"udp"` | `"tcp"`), `remote`, `remote_port`, `max_clients`, `address`, `peer_address`, `peer_address_ipv6`, `topology`, `duplicate_cn`, `users` (`username`, `password`), `static_key`, `static_key_path`, `key_direction`, `tls` (including `key`/`key_path`, `verify_client_certificate`, `client_name`, `client_name_type`, `control_wrap` with `force_cookie`), `cipher`, `data_ciphers`, `data_ciphers_fallback`, `auth`, `mss_fix*`, `replay_window*`, `push` (`routes`, `dns`, `dns_servers`, `search_domains`, `dhcp_options`, `redirect_gateway*`, `block_outside_dns`, `ping_interval`, `ping_restart`), timers `ping_*`, `renegotiate_*`, `handshake_window`. In `v0.7.7`, OpenVPN server mode does not start in `run`.

### `openconnect` (`check` validation in `endpoints`)

Embeds [dialer](common-objects.md#dialer-object-outbound-connection-parameters) fields and OpenConnect client parameters (`server`, `flavor`: `"anyconnect"` | `"gp"` | `"fortinet"` | `"f5"` | `"pulse"` | `"nc"`, `username`, `password`, `auth_group`, `cookie`, `token`, `reported_os`, `user_agent`, `version`, `local_hostname`, `mobile`, `csd`, `hip`, `tncc`, `fortinet_host_check`, `no_udp`, `dtls_local_port`, `compression_disabled`, `compression_mode`, `ipv6_disabled`, `http_keepalive_disabled`, `xml_post_disabled`, `external_auth_disabled`, `password_authentication_disabled`, `tcp_keep_alive_enabled`, `pfs`, `mtu`, `base_mtu`, `dpd_interval`, `reconnect_timeout`, `trojan_interval`, `queue_length`, `allow_insecure_crypto`, `tls`, `form_entries`, `system`, `name`, `udp_timeout`, `udp_mapping`, `udp_filtering`, `udp_nat_max`).

For a working connection to OpenConnect / AnyConnect / GlobalProtect / FortiGate servers, use `upstreams[]` (`outbounds[]` in Legacy JSON) with `type: openconnect` (see [outbounds/quic-and-tunnels.md](outbounds/quic-and-tunnels.md)).
