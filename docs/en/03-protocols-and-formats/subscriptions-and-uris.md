# Subscription Parser, Bundle Formats, and URI Links

> **Language:** [Русский](../../03-protocols-and-formats/subscriptions-and-uris.md) · **English**

This document specifies the subscription parsing and loading subsystem of `tachyon-core` (`v0.7.7`): supported URI schemes, bundle formats, encrypted containers, adaptive HTTP fetcher, metadata/header handling, and URI-to-upstream parameter mapping tables (`tachyon/v1` YAML / JSON; the same engine is used across CLI, `iOS` C ABI, and `Android` JNI).

---

## 1. Auto-Detection Pipeline and Safety Limits

An incoming subscription payload (from a URL, local file, `uri:` / `type: subscription` entry in `upstreams:`, or `sources:` section; in Legacy JSON, `outbounds[]` / `subscriptions[]` / `outbound_providers[]`) passes through multi-level auto-detection with a recursion depth limit of `4` levels:

```mermaid
flowchart TD
    A["Input string / HTTP body"] --> B["Check 32 MiB limit and strip BOM"]
    B --> C["Extract metadata preamble (#... / //...)"]
    C --> D["Unwrap wrapper links (happ://add/, v2raytun://import/, incy://...)"]
    D --> E{"Encrypted container?"}
    E -- "Yes (crypt..crypt5 / v2raytun)" --> F["Decrypt -> re-parse"]
    E -- "No" --> G{"Content type"}
    G --> H["FPTN token (fptn: / fptnb:)"]
    G --> I["WireGuard / AmneziaWG INI"]
    G --> J["JSON (sing-box / Xray / SIP008 / Amnezia / data/result envelopes)"]
    G --> K["Clash / Mihomo YAML (proxies:)"]
    G --> L["Line-by-line share URIs"]
    G --> M["Base64 or zlib/qCompress -> re-parse"]
    H & I & J & K & L --> N["Node normalization + placeholder filtering -> Vec JSON Outbound"]
```

### Safety Limits and Result Sanitization

- **Maximum payload size**: `32 MiB` (checked before decoding and enforced as the decompression cap for zlib).
- **Maximum number of nodes from a single source**: `4096`.
- **Maximum nesting depth** (wrapper -> encryption -> Base64 -> bundle): `4`.
- **Placeholder node filtering**: service banners from panels (`0.0.0.0`, `127.0.0.1:1`, text placeholders such as `unsupported app`) are discarded. If no real nodes remain after filtering, the fetch attempt is treated as unsuccessful (allowing the adaptive fetcher to advance to the next `User-Agent` profile).
- **Error isolation during loading and updates**: malformed or unsupported individual nodes in a subscription are skipped without aborting the import of remaining working servers; unsupported multiplexing variants are automatically disabled to preserve connectivity.
- **Tag deduplication**: when expanding subscriptions into a configuration, conflicting tags are automatically deduplicated. In complex JSON subscriptions with balancers and auto-select groups, individual named servers remain visible alongside hidden auto nodes.

---

## 2. Supported URI Schemes

Scheme names are normalized to lowercase during parsing. Default ports are derived from the scheme: `80` (`http`), `22` (`ssh`), `1080` (`socks*`), `51820` (`wg*`/`awg*`), `8388` (`ss`), `443` (all others).

### 2.1. Protocol URIs

| URI Scheme (and aliases) | Target JSON `type` | Supported Record Formats |
| --- | --- | --- |
| `vless://` | `vless` | `vless://<uuid>@<host>:<port>?<params>#<tag>` (Vision, REALITY, PQ `X25519MLKEM768`, `encryption: mlkem768x25519plus`, XHTTP/WS/gRPC/HTTPUpgrade/HTTP) |
| `vmess://` | `vmess` | V2RayN Base64 JSON (`vmess://<base64_json>[#<tag>]`) and standard URI (`vmess://[security:]<uuid>@<host>:<port>?<params>#<tag>`) |
| `trojan://`, `trojan-go://` | `trojan` | `trojan://<password>@<host>:<port>?<params>#<tag>` (`trojan-go://` enables `ws` when `path`/`host` is present without `type`) |
| `ss://`, `shadowsocks://` | `shadowsocks` | SIP002 (`ss://<base64(method:pass)>@<host>:<port>?plugin=...&uot=1#<tag>`), plain `method:pass@host:port`, legacy `ss://<base64(method:pass@host:port)>#<tag>` |
| `ssd://` | `shadowsocks` (list) | ShadowsocksD subscription format (`ssd://<base64(json)>`) extracting server array and shared options |
| `hy2://`, `hysteria2://` | `hysteria2` | `hy2://<password>@<host>:<port>?<params>#<tag>` (`obfs=salamander\|gecko`, `finalmask`/`fm`, `mport`/`ports`, `hop_interval`, `pinSHA256`, `upmbps`/`downmbps`) |
| `hysteria://`, `hy://` | `hysteria` | `hysteria://<host>:<port>?auth=...&obfs=...&upmbps=...&downmbps=...#<tag>` |
| `tuic://`, `tuic5://` | `tuic` | `tuic://<uuid>:<password>@<host>:<port>?congestion_control=...&udp_relay_mode=...#<tag>` |
| `anytls://` | `anytls` | `anytls://<password>@<host>:<port>?sni=...&fp=...&alpn=...#<tag>` |
| `naive://`, `naive+https://`, `naive+http2://`, `naive+h2://`, `naive+quic://`, `naive+h3://` | `naive` | `naive+https://<user>:<pass>@<host>:<port>?uot=1#<tag>` (`+quic`/`+h3` or `quic=1` enables HTTP/3) |
| `snell://` | `snell` | `snell://<psk>@<host>:<port>?version=4\|5\|6&obfs=...&uot=1&reuse=1#<tag>` |
| `shadowtls://`, `stls://` | `shadowtls` | `shadowtls://<password>@<host>:<port>?version=3&sni=...#<tag>` |
| `mieru://`, `mierus://` | `mieru` | `mieru://<user>:<pass>@<host>:<port>?port=<ranges>&protocol=TCP\|UDP&multiplexing=...#<tag>` |
| `fptn:`, `fptn://`, `fptn//`, `fptnb:`, `fptnb://`, `fptnb//` | `fptn` (expands into node list + `urltest` + `selector`) | `fptn:<base64(json)>` or `fptnb:<base64(brotli(json))>` (case-insensitive, URL-safe Base64, supports single links and lists) |
| `wg://`, `wireguard://`, `awg://`, `amneziawg://` | `wireguard` | Standard URI (`awg://<privkey>@<host>:<port>?publickey=...&jc=...&i1=...&reserved=...#<tag>`) or compressed container without `@` (Amnezia zlib/qCompress INI or JSON) |
| `vpn://` | `wireguard` / `vless` / `shadowsocks` / `openvpn` / etc. | AmneziaVPN compressed container (Qt `qCompress`/zlib + Base64 -> JSON `containers` or INI) |
| `phobos://` | `wireguard` | WireGuard/AWG container with `wg-obfuscator` parameters |
| `openvpn://` | `openvpn-client` | OpenVPN profile and Amnezia obfuscation parameters |
| `masque://` | `masque` | `masque://<host>:<port>?private_key=...&public_key=...&ip=...&ipv6=...&profile=...#<tag>` |
| `tewfai://` | `tewfai` | `tewfai://<password>@<host>:<port>?transport=...&fec=1&shaper=1&pqc=1#<tag>` |
| `wdtt://`, `wdtt:/`, `qwdtt://`, `qwdtt:/`, `csqtt://`, `csqtt:/` | `wdtt` | Compact URIs for the WebRTC/DTLS/TURN tunnel (including single-slash form and `pass=` parameter) |
| `mtproto://`, `tg://proxy?`, `tg://proxy/?`, `https://t.me/proxy?`, `http://t.me/proxy?` | `mtproto` | `tg://proxy?server=<host>&port=<port>&secret=<hex>` and `mtproto://<secret>@<host>:<port>#<tag>` |
| `trusttunnel://` | `trusttunnel` | `trusttunnel://<user>:<pass>@<host>:<port>?quic=1&sni=...#<tag>` |
| `openconnect://`, `anyconnect://` | `openconnect` | `openconnect://<user>:<pass>@<host>:<port>?flavor=anyconnect&cookie=...#<tag>` |
| `socks://`, `socks5://`, `socks5h://` | `socks` | `socks5://[<user>:<pass>@]<host>:<port>?uot=1#<tag>` |
| `http://`, `https://` | `http` | Proxy URI **only when** credentials (`user:pass@`) or an explicit port (`:8080`) are present; ordinary web URLs are rejected as non-proxy |
| `ssh://` | `ssh` | `ssh://<user>[:<pass>]@<host>:<port>?...#<tag>` |
| `sudoku://` | `sudoku` | `sudoku://<key>@<host>:<port>?table_type=...&custom_table=...#<tag>` |

### 2.2. Wrapper Schemes and Encrypted Links

| Prefix | Purpose |
| --- | --- |
| `happ://add/`, `happ://import/`, `happ://sub/`, `sub://http(s)://` | Deep-link wrapper (unwrapped with percent-decoding up to 4 levels) |
| `hiddify://`, `clash://install-config`, `clashmeta://install-config`, `sing-box://import-remote-profile`, `ssconf://` | Client application and remote profile wrapper links |
| `happ://routing/...`, `incy://routing/...` | Routing rule import links |
| `v2raytun://import/`, `v2raytun://add/` | v2rayTun deep-link wrapper |
| `incy://add/`, `incy://import/` | Incy deep-link wrapper |
| `http(s)://...` with embedded `happ://crypt...` / `happ://add/` / `v2raytun://...` | Extracts the embedded link from a redirect URL or subscription HTML page (including percent-encoded parameters) |
| `happ://crypt/`, `happ://crypt2/`, `happ://crypt3/`, `happ://crypt4/`, `happ://crypt5/` (and short `crypt/`..`crypt5/`) | Encrypted Happ subscriptions and links |
| `v2raytun://crypt/`, `incy://crypt1/` | Encrypted v2rayTun and Incy links |

---

## 3. Supported Bundle and Container Formats

1. **Plain URI list**: list of URIs (one per line, with optional `#...` / `//...` comment preamble).
2. **Base64 bundle**: Standard Base64, URL-safe Base64 (with or without padding, ignoring whitespace, newlines, and `UTF-16 LE/BE` BOM), containing a URI list, JSON, Clash YAML, or WireGuard INI.
3. **Clash / Mihomo YAML**: detected by the `proxies:` key; supports YAML anchors and merges (`&anchor`, `*alias`, `<<:`), port ranges (`ports`/`mport` without a single `port` in Hysteria2), and converts nodes, groups (`proxy-groups`), rules (`rules`), and `dns` settings into `tachyon-core` format.
4. **sing-box / tachyon-core JSON**: object with `outbounds` / `endpoints` or a JSON array of outbound objects.
5. **Xray JSON / v2rayN JSON**: object or array of full Xray configs (`protocol`, `settings`, `streamSettings` including `XHTTP`, `REALITY`, `VMess`, `Shadowsocks`, `finalmask`, `sockopt`, `routing`, `balancers`, and `fallbackTag` to preserve primary and backup failover tiers) and Shadowrocket `VMess` format.
6. **SIP008 JSON and `ssd://` (ShadowsocksD)**: Shadowsocks object `{"version": 1, "servers": [...]}` mapping `remarks` -> `tag` and normalizing plugin `simple-obfs` -> `obfs-local` / automatically expanding `ShadowTLS`.
7. **Panel JSON envelopes and HTML pages**: extracts node arrays from `data` / `result` wrappers or extracts embedded links from subscription HTML pages.
8. **WireGuard / AmneziaWG INI (`.conf`) and OpenVPN (`.ovpn`)**: parses `[Interface]` and `[Peer]` sections (including mixed INI + URI files, `Reserved`, `DNS`, `wg-obfuscator`/Phobos options, and all AWG 1.x / 2.0 / 3.x fields), as well as `.ovpn` / `openvpn://` import. On an incomplete response with `[Interface]` without `[Peer]`, the `[Peer]` section is synthesized from HTTP response headers (`X-Peer-Public-Key` / `X-WG-Public-Key`, `X-Peer-Endpoint` / `X-Peer-Host` + `X-Peer-Port`, `X-Preshared-Key`).
9. **AmneziaVPN `vpn://` and `awg://` containers**: unpacks Base64 + Qt `qCompress` (4-byte BE length + zlib) or raw zlib -> extracts configurations from JSON `containers` or INI.
10. **FPTN tokens (`fptn:` / `fptnb:`)**: Base64 (for `fptnb:`, Brotli is decompressed first; unavailable in light builds without the `brotli` feature) -> JSON `{ "version", "service_name", "username", "password", "servers": [{ "name", "host", "port", "md5_fingerprint" }] }`. Specifying `type: fptn` with `token` in `upstreams:` (or in Legacy JSON `outbounds[]`) automatically expands into `<id>/<server.name>` nodes, a `urltest` group (`<id>-urltest`), and a `selector` with the original `<id>`.
11. **Encrypted `Happ` (`crypt`-`crypt5`), `v2rayTun`, `Incy` (`incy://crypt1`) subscriptions and binary containers**:
    - `happ://crypt/`..`crypt4/`, `v2raytun://crypt/`, and `incy://crypt1/`: asymmetric RSA decryption of the link or content; for `crypt`..`crypt4`, on RSA failure it falls back to symmetric **AES-256-CBC** (16-byte IV + 16-byte-aligned blocks) with a key derived from HWID (in priority order: `custom_hwid`, `TACHYON_SUBSCRIPTION_HWID` environment variable, hardware `device_hwid` in multiple letter cases, default value).
    - `happ://crypt5/`: hybrid envelope with byte-pair swapping, an 8-byte key identifier, optional salt, RSA-wrapped 32-byte session key, and AEAD payload encryption using **ChaCha20-Poly1305**.
    - **HTTP response body encryption (`Encrypt-Tag`)**: if the subscription URL contains query parameter `?key=keyNN` and the HTTP response carries the `Encrypt-Tag` header (16-byte Base64 authentication tag), the response body (Base64) is automatically decrypted with **AES-128-GCM** before parsing.
    - Supports `gzip`, `deflate`, and `Brotli` (`br`) HTTP response compression, `UTF-8` and `UTF-16 LE/BE` encodings, and intermediate `1xx` HTTP responses.
    - If container decryption yields a new HTTP(S) link (single-line, distinct from the original), the fetcher automatically performs a secondary HTTP request to it.

---

## 4. Adaptive HTTP Fetcher and Subscription Headers

### 4.1. Cascade of `User-Agent` and `HWID` Profiles

Because panels (`3x-ui`, `Marzban`, `Remnawave`, `Pasarguard`, `Hiddify`, `Happ`) and intermediate WAFs filter requests differently, the fetcher walks a deterministic cascade of `(User-Agent, HWID mode)` pairs and stops on the first HTTP `200..299` response from which at least one real node is successfully extracted:

1. Custom `user_agent` / `ua` (if specified in the subscription config).
2. `tachyon-core/<ver> (compatible; sing-box 1.14.3)`
3. `v2rayNG/2.3.15` (and `v2rayNG/1.8.29`)
4. `Happ/4.6.2` and `Happ`
5. `Clash.Meta/v1.19.10` and `Mihomo/1.19.10`
6. `v2rayN/7.10`
7. `HiddifyNext/2.5.7`
8. `tachyon-core/<ver>`
9. Variants with `HwidOnly` mode (only `X-HWID` + `HWID` without `X-Device-*` for panels filtering non-mobile headers), with `legacy_hwid`, and without HWID headers (`sing-box 1.14.3`, browser `Chrome/131`).

> `User-Agent` auto-detection can be inferred from the wrapper scheme and link parameters even before unwrapping. DNS/TCP/TLS-level network errors are independent of `User-Agent` and terminate the request immediately. Upon HTTP `429` or a device-limit error, probing stops immediately; upon `X-HWID-Not-Supported`, subsequent `HWID` attempts are skipped. Across cross-domain redirects, sensitive headers are protected from leakage. The `Accept-Language` header is sent by default.

### 4.2. Outgoing Device Identification Headers (`HWID`)

When `send_hwid: true` (or in compatibility mode), the following are sent:

| Header | Value |
| --- | --- |
| `X-HWID` | Device identifier (`custom_hwid` or computed hardware HWID; on OpenWrt - `xxxx-xxxx-xxxx-xxxx` format from MAC and router model) |
| `HWID` | Duplicates `X-HWID` for panels reading the header without the `X-` prefix |
| `X-Device-OS` | OS name (omitted in `HwidOnly` mode) |
| `X-Ver-OS` | OS version (omitted in `HwidOnly` mode) |
| `X-Device-Model` | Device / router model (omitted in `HwidOnly` mode) |

### 4.3. Incoming Headers and Subscription Metadata

Metadata is read from both HTTP response headers and the first `64` comment lines (`#key: value` or `//key: value`) in the raw, Base64-decoded, or decrypted subscription body (comments take priority when populating fields, with missing fields filled in from HTTP headers).

| HTTP Header | Body Comment Aliases | Value Format and Purpose |
| --- | --- | --- |
| `Subscription-Userinfo` | `subscription-userinfo`, `userinfo` | `upload=<B>; download=<B>; total=<B>; expire=<unix_ts>` - traffic quota and expiration (exported in Clash API `/providers/proxies`) |
| `Profile-Update-Interval` | `profile-update-interval`, `update-interval` | Integer hours (`> 0`) - recommended update interval |
| `Profile-Title` | `profile-title`, `title`, `remarks` | Profile title; supports `base64:<...>`, RFC 2047 `=?UTF-8?B?...?=`, and `%XX` encoding |
| `Content-Disposition` | - | Extracts `filename*=UTF-8''...` or `filename="..."` (stripping `.yaml`/`.yml`/`.json`/`.txt`/`.conf`) as fallback profile title |
| `Profile-Web-Page-Url` | `profile-web-page-url`, `web-page-url`, `homepage` | Account portal URL |
| `Support-Url` | `support-url` | Support URL |
| `Announce` | `announce`, `announcement`, `description` | Announcement text from provider |
| `Announce-Url` / `X-Announce-Url` | `announce-url`, `announcement-url` | Announcement link |
| `Subscription-Refill-Date` / `Refill-Date` | `subscription-refill-date`, `refill-date` | Unix timestamp of next quota reset |
| `Encrypt-Tag` | - | 16-byte Base64 GCM tag for body decryption when `?key=keyNN` is present |
| `X-Peer-Public-Key`, `X-Peer-Endpoint`, `X-Preshared-Key` | - | Supplements an incomplete WireGuard `[Interface]` with a `[Peer]` section |

---

## 5. URI Parameter -> Configuration Field Mapping Table

### 5.1. Common TLS, REALITY, uTLS, ECH, and Fragmentation Parameters

| URI Query Parameters (case-insensitive) | Path in `upstreams[]` / Outbound Object | Conversion Rules |
| --- | --- | --- |
| `security` (`tls`, `xtls`, `reality`, `none`), `tls=1` | `tls.enabled`, `tls.reality.enabled` | Presence of `pbk`/`publickey` automatically enables `reality`. For VLESS without `encryption`, port `443` / presence of TLS parameters enables implicit TLS (unless `security=none` is set) |
| `sni`, `peer`, `servername` | `tls.server_name` | Defaults to `host` from the URI |
| `allowInsecure`, `allow_insecure`, `insecure`, `skip-cert-verify` | `tls.insecure` | `true` for `1` / `true` |
| `alpn` | `tls.alpn` | Split on commas into string array (`h2,http/1.1` -> `["h2", "http/1.1"]`) |
| `fp`, `fingerprint`, `client-fingerprint` | `tls.utls.enabled = true`, `tls.utls.fingerprint` | Normalized to a supported uTLS profile; for REALITY, defaults to `"chrome"` when `fp` is absent |
| `pbk`, `publickey`, `public_key` | `tls.reality.public_key` | Enables `tls.reality.enabled = true` |
| `sid`, `shortid`, `short_id` | `tls.reality.short_id` | Short ID hex string |
| `support_x25519mlkem768`, `pq`, `post_quantum`, `pqv`, `mldsa65Verify` | `tls.reality.support_x25519mlkem768` (REALITY) or `tls.pq` (plain TLS) | Also extracted from the `extra` JSON parameter |
| `pinSHA256`, `pin_sha256`, `pin-sha256`, `pcs`, `pinnedPeerCertSha256`, `certificate_sha256` | `tls.certificate_sha256` | List of SHA-256 fingerprints (`,` / `;` separators, colons and hyphens stripped) |
| `verifyPeerCertByName`, `verify_peer_cert_by_name`, `verifyPeerCertInNames` | `tls.verify_peer_cert_by_name` | Normalized list of certificate names |
| `ech`, `echConfigList`, `ech_config_list`, `ech_config` | `tls.ech` | ECH configuration object |
| `fragment`, `tls_fragment` (or `fm` with `"fragment"`) | `tls.fragment` / `fragment` | TLS ClientHello fragmentation / TCP segmentation |

### 5.2. Common Stream Transport Parameters (`transport`)

| URI Query Parameters | Field in `transport` | Note |
| --- | --- | --- |
| `type`, `net`, `network` | `transport.type` | `ws`/`websocket` -> `ws`; `grpc`/`gun` -> `grpc`; `httpupgrade`/`http-upgrade` -> `httpupgrade`; `http`/`h2` -> `http`; `xhttp`/`splithttp` -> `xhttp`; `tcp`+`headerType=http` -> `http` |
| `path` (or URI path) | `transport.path` | For `ws`: `?ed=N` inside `path` is automatically extracted into `max_early_data` and `early_data_header_name: "Sec-WebSocket-Protocol"` |
| `host`, `obfsParam`, `authority` | `transport.headers.Host` (`ws`), `transport.host` (`httpupgrade`/`xhttp`/`http`) | For `http`, split on `,` into a string array |
| `ed`, `max_early_data` and `eh`, `early_data_header_name` | `transport.max_early_data`, `transport.early_data_header_name` | `ws` only |
| `serviceName`, `service_name` | `transport.service_name` | For `grpc` (fallback to `path`) |
| `mode` | `transport.mode` | For `xhttp`: `auto`, `packet-up`, `stream-up`, `stream-one` |
| `extra` (JSON string) | Flattened into `transport.*` and `transport.xmux` fields | Supports both Xray camelCase and sing-box snake_case keys |
| `h2_params`, `h2Params`, `h2-params` | `transport.h2_params` | HTTP/2 parameters for `xhttp` |

### 5.3. Protocol-Specific URI Parameters

| Protocol | URI Parameters | `upstreams[]` / Outbound Fields |
| --- | --- | --- |
| **VLESS** | `userinfo` -> `uuid`; `flow`; `encryption` (except `none`); `packetEncoding` / `packet_encoding` | `uuid`, `flow`, `encryption`, `packet_encoding` |
| **VMess (JSON)** | `add`->`server`, `port`->`server_port`, `id`->`uuid`, `aid`->`alter_id`, `scy`->`security`, `ps`->`tag`, `net`->`transport.type`, `type`->`headerType`, `host`, `path`, `tls`, `sni`, `alpn`, `fp` | `server`, `server_port`, `uuid`, `alter_id`, `security`, `tls`, `transport` |
| **Shadowsocks** | `userinfo` -> `method` + `password`; `plugin=<name>;<opts>`; `uot` / `udp-over-tcp` | `method`, `password`, `plugin` (`simple-obfs` -> `obfs-local`), `plugin_opts`, `udp_over_tcp` |
| **Hysteria2** | `userinfo` / `auth` -> `password`; `obfs=salamander\|gecko`; `obfs-password`; `packetSize` / `min_packet_size` / `max_packet_size`; `fm` / `finalmask` (JSON); `upmbps` / `downmbps`; `mport` / `ports`; `hop_interval` / `mportHopInt` | `password`, `obfs` (`type`, `password`, `min_packet_size`, `max_packet_size`), `up_mbps`, `down_mbps`, `server_ports` (`-` -> `:`), `hop_interval` |
| **TUIC v5** | `userinfo` (`uuid:pass`); `congestion_control`; `udp_relay_mode`; `zero_rtt_handshake` / `reduce_rtt` | `uuid`, `password`, `congestion_control`, `udp_relay_mode`, `zero_rtt_handshake` |
| **WireGuard / AWG** | `userinfo` / `privatekey`; `publickey` / `pub`; `address` / `ip`; `psk`; `mtu`; `keepalive`; `reserved`; `jc`, `jmin`, `jmax`, `s1`-`s4`, `h1`-`h4`, `i1`-`i5` (`j1`-`j3`), `id`, `ib`, `itime`, `hpk`/`header_protection_key`, `awg_ip`, `random_trailers`, `disable_cookies`, `server_ports`, `hop_interval`, `hop_interval_max` | `private_key`, `peer_public_key`, `local_address`, `pre_shared_key`, `mtu`, `persistent_keepalive_interval`, `reserved`, all AWG fields + endpoint fields |
| **NaiveProxy** | `userinfo` (`user:pass`); scheme `+quic`/`+h3` or `quic=1`; `uot` | `username`, `password`, `quic`, `udp_over_tcp` |
| **Snell** | `userinfo` (`psk`); `version`/`v`; `obfs`; `obfs-host`; `uot`; `reuse` | `psk`, `version`, `obfs`, `udp_over_tcp`, `reuse` |
| **Mieru** | `userinfo` (`user:pass`); `port`/`ports`/`port-range`; `protocol`/`transport`; `multiplexing`; `traffic-pattern`; `handshake-mode`; `mtu` | `username`, `password`, `server_ports`/`server_port`, `transport`, `multiplexing`, `mtu` |

---

## 6. Subscription Filtering and Transformation Pipeline in Config

The `sources:` section in `tachyon/v1` (in Legacy JSON, `subscriptions[]` / `outbound_providers[]`), as well as `type: subscription`, `type: fptn`, and `uri:` entries in `upstreams:`, support a node processing pipeline:

- `include` (alias `filter`): regular expression (or pattern list in `sources:`) to include nodes by tag;
- `exclude`: regular expression (or pattern list in `sources:`) to exclude nodes by tag;
- `rename`: `"pattern => replacement"` string, array of rules, or `{ pattern: replacement }` mapping;
- `prefix` (`tag_prefix`) and `suffix` (`tag_suffix`): prefix and suffix added to each node's tag;
- `override` (`patch`): configuration mapping deep-merged onto every node (e.g., to bulk-set `detour`, `tcp_fast_open`, `domain_resolver`).

```yaml
sources:
  - id: provider-sub
    url: https://example.com/subscription.txt
    refresh: 12h
    include:
      - EU
      - US
    exclude:
      - Traffic
      - Expire
    rename:
      - "Relay => Edge"
    prefix: "sub-"
    override:
      detour: direct
    group: true

upstreams:
  - id: direct
    type: direct

  - id: edge-uri
    uri: "vless://11111111-2222-3333-4444-555555555555@edge.example.com:443?security=reality&sni=www.example.org&fp=chrome&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=01ab&flow=xtls-rprx-vision#EU-Reality"

  - id: fptn-sub
    type: fptn
    token: "fptn:eyJ2ZXJzaW9uIjoxLCJzZXJ2aWNlX25hbWUiOiJEZW1vIiwidXNlcm5hbWUiOiJ1MSIsInBhc3N3b3JkIjoicDEiLCJzZXJ2ZXJzIjpbeyJuYW1lIjoiTkwtMSIsImhvc3QiOiJubDEuZXhhbXBsZS5jb20iLCJwb3J0Ijo0NDMsIm1kNV9maW5nZXJwcmludCI6IjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmIn1dfQ=="
```

At runtime, local subscription files are watched by `(mtime, blake3)` with automatic hot reload, while remote subscriptions are updated on schedule or via `PUT /providers/proxies/{name}` through the Clash API.

---

## 7. URI -> `tachyon/v1` YAML Conversion Examples

### Example 1: VLESS + REALITY + Vision + PQ

**Input URI**:
```text
vless://11111111-2222-3333-4444-555555555555@edge.example.com:443?security=reality&sni=www.example.org&fp=chrome&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=01ab&flow=xtls-rprx-vision&pq=1#EU-Reality
```

**`tachyon/v1` YAML Result**:
```yaml
upstreams:
  - id: EU-Reality
    type: vless
    server: edge.example.com:443
    uuid: 11111111-2222-3333-4444-555555555555
    flow: xtls-rprx-vision
    tls:
      sni: www.example.org
      fingerprint: chrome
      reality:
        public_key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
        short_id: 01ab
        support_x25519mlkem768: true
```

### Example 2: Hysteria2 with Salamander and Port Hopping

**Input URI**:
```text
hy2://secret-pass@hy.example.com:443?sni=hy.example.com&obfs=salamander&obfs-password=obfs-key&mport=20000-30000&hop_interval=30s&upmbps=100&downmbps=500#HY2-Hop
```

**`tachyon/v1` YAML Result**:
```yaml
upstreams:
  - id: HY2-Hop
    type: hysteria2
    server: hy.example.com:443
    password: secret-pass
    up_mbps: 100
    down_mbps: 500
    server_ports:
      - 20000:30000
    hop_interval: 30s
    obfs:
      type: salamander
      password: obfs-key
    tls:
      sni: hy.example.com
```

### Example 3: VLESS + XHTTP + `extra` (XMUX)

**Input URI**:
```text
vless://11111111-2222-3333-4444-555555555555@cdn.example.com:443?type=xhttp&security=tls&sni=cdn.example.com&path=%2Fstream&mode=packet-up&extra=%7B%22xPaddingBytes%22%3A%22100-500%22%2C%22xmux%22%3A%7B%22maxConnections%22%3A%222-4%22%7D%7D#CDN-XHTTP
```

**`tachyon/v1` YAML Result**:
```yaml
upstreams:
  - id: CDN-XHTTP
    type: vless
    server: cdn.example.com:443
    uuid: 11111111-2222-3333-4444-555555555555
    tls:
      sni: cdn.example.com
    transport:
      type: xhttp
      path: /stream
      mode: packet-up
      x_padding_bytes: 100-500
      xmux:
        max_connections: 2-4
```
