# Native Desynchronization (`desync`)

> **Language:** [Русский](../../../02-config/outbounds/desync.md) · **English**

The `type: desync` upstream under `upstreams:` is a built-in TCP, TLS, HTTP, and UDP packet desynchronization mechanism in `tachyon-core` (`v0.7.7`) for direct outbound connections. Unlike proxy servers and tunnels, `desync` sends traffic directly to the target host, modifying only the initial exchange (TCP/TLS/HTTP handshake and initial UDP/QUIC datagrams) to eliminate interference from intermediate network nodes (middleboxes). Once the initial exchange completes, the stream is forwarded directly with minimal overhead and without an intermediate relay.

Common connection fields (`dial` / `dialer`, such as `bind_interface`, `routing_mark`, `domain_resolver`, `domain_strategy`, `connect_timeout`, `fallback_delay`) are fully supported and documented in [Common Configuration Objects](../common-objects.md).

---

## Complete Field Reference

### Base Fields, Presets, and Adaptive Mode

| Field | Type | Default | Description |
|---|---|---|---|
| `type` | `string` | - | Required: `desync`. |
| `id` (`tag` in Legacy JSON) | `string` | `""` | Unique upstream identifier. |
| `preset` | `string` | `"fake_split"` | Named set of initial parameters (see the "Presets and Modes" section below). |
| `mode` | `string` | From `preset` (`"fake_split"`) | Explicit TCP desynchronization mode. Overrides the mode set by `preset`. Values `"auto"`, `"adaptive"`, `"smart"` enable `auto_tune: true`; `"none"` / `"off"` / `"disabled"` disable desynchronization. |
| `auto_tune` | `boolean` | Depends on target (see below) | Controls adaptive strategy selection and hot retry on failures. An explicit `auto_tune: false` strictly locks manual parameters. |

### TCP Segmentation and Service Packet Parameters

| Field | Type | Default | Description |
|---|---|---|---|
| `fooling` | `string` | `"md5"` | Method for ensuring the service TCP packet is discarded by the target server (see the `fooling` methods table below). |
| `split_pos` | `integer` \| `string` \| `array` | `"midsld"` | Position (or list of positions) to split the first TCP segment: positive byte offset, symbolic marker (see table below), array of positions, or comma-separated string (e.g., `"1,midsld"`). |
| `tlsrec_first` | `boolean` | `false` | Pre-splits the first TLS ClientHello record at the TLS protocol layer (RFC-compliant TLS record fragmentation) before applying TCP segmentation. |
| `seqovl` | `integer` | `0` | TCP sequence number overlap length in bytes (`0..=256`; `0`: disabled). |
| `syndata` | `boolean` | `false` | Enables sending initial service payload during TCP connection establishment (`SYN`). |
| `host_fake` | `boolean` | `false` | Enables in-band insertion of an auxiliary hostname around the SNI/Host segment (automatically enabled when `mode: hostfakesplit`). |
| `wsize` / `wssize` | `integer` \| `string` | `0` | Initial TCP receive window clamp (`0..=65535` bytes, or string `"wsize:wscale"` with `wscale` in `0..=14`; `0`: unchanged) to encourage server-side `ServerHello` segmentation. |
| `wscale` | `integer` | `null` | TCP receive window scale factor (`0..=14`), applied together with `wsize`. |
| `scale` | `integer` | `null` | Alias for `wscale` (`0..=14`). |
| `badseq_increment` / `badseq` / `tcp_seq` | `int32` \| `string` | - | TCP sequence number (`seq`) offset in the service packet (signed 32-bit integer). |
| `badack_increment` / `badack` / `tcp_ack` | `int32` \| `string` | - | TCP acknowledgment number (`ack`) offset in the service packet (signed 32-bit integer). |
| `ts_delta` | `int32` \| `string` | - | TCP Timestamp offset in the service packet. |
| `drop_sack` | `boolean` | `false` | Omits the TCP SACK option in service segments. |
| `rst_shield` | `boolean` | `false` | Protection against spurious `RST` reset packets at connection start. |
| `ipfrag` | `boolean` | `false` | Enables fragmentation at the IP packet level. |
| `ipfrag_pos_tcp` / `ipfrag_pos_udp` | `integer` | - | IP fragmentation offset for TCP or UDP in bytes (`8..=512`, must be a multiple of `8`). |
| `ip_id` | `string` | - | `IP Identification` field generation policy: `"rnd"`, `"zero"`, or `"seq"`. |
| `firstbyte_delay_ms` | `integer` | `0` | Delay before sending the first byte of payload (`0..=500` ms). |
| `tls_minor` | `integer` \| `string` | - | Override for the TLS record header minor version (`0..=4` or `"3.0"`..`"3.4"`). |
| `http_mutations` | `string[]` | `[]` | HTTP header transformations: `"hostcase"`, `"domcase"`, `"methodeol"`, `"hosttab"`, `"hostdot"`, `"unixeol"`, `"hostnospace"`, `"methodspace"`, `"hostpad"`. |
| `fake_ttl` | `integer` | `6` | IP TTL / Hop Limit value for service TCP packets (`1..=128`). |
| `fake_sni` | `string` | `"www.google.com"` | Non-empty SNI domain name substituted when constructing a service TLS ClientHello. |
| `sni_pool` | `string[]` | - | List of SNI domain names. If `fake_sni` is not set explicitly, the first non-empty array element is used as `fake_sni`. |
| `fake_payload` | `string` | - | Custom payload for the service TCP packet: even-length hex string prefixed with `0x` / `0X` or a plain text string. |
| `fake_tls` | `string` | - | Alias for `fake_payload`. |
| `repeats` | `integer` | `1` | Number of repetitions of the service TCP packet (`1..=100`). |
| `split_delay_ms` | `integer` | `1` | Pause in milliseconds between sending segments (`0..=1000`). |
| `route_dna_probe` | `boolean` | `false` | Preliminary profiling of network constraints along the route (detecting IP filtering, DNS tampering, handshake resets, or throttling after 16 KiB). |
| `fallback_outbound` | `string` | - | Identifier of a backup upstream node for automatic redirection when `fallback_on` conditions trigger. |
| `fallback_on` | `string[]` | `[]` | Triggers for redirecting to `fallback_outbound`: `"ip_block"`, `"ip_throttle_16k"`, `"exhausted"`, `"quic_dead"`. |
| `override_address` | `string` | - | Override for the destination IP address or host. |
| `override_port` | `integer` | - | Override for the destination port (`1..=65535`). |
| `address_health` | `boolean` \| `object` | `true` | Destination address health tracking and quarantining of unreachable IPs: `{ enabled: bool, fail_threshold: 1..=10, quarantine_secs: 60..=7200, probe_attribution: bool }`. |

### UDP and QUIC Parameters

| Field | Type | Default | Description |
|---|---|---|---|
| `udp_fake` | `boolean` | `true` *(for several TCP presets `false`)* | Enables sending a series of service UDP packets before the original datagrams. |
| `udp_repeats` | `integer` | `3` | Number of service UDP packets in a burst (`1..=50`). |
| `udp_fake_ttl` | `integer` | `6` | IP TTL / Hop Limit value for service UDP packets (`1..=128`). |
| `udplen` | `integer` | `0` | Additional length padding added to outbound UDP datagrams in bytes (`0..=256`; `0`: disabled). |
| `udp_fake_payload` | `string` | - | Exact payload for the service UDP packet strictly in hexadecimal format (optional `0x`/`0X` prefix, even number of hex characters, decoded size at most `1472` bytes for IPv4 Ethernet MTU 1500). |
| `udp_out_range` | `integer` \| `string` | - | Inclusive range of outbound UDP datagram sequence numbers within a logical flow (1-based), before each of which a service burst is sent. Accepts integer `N` (`1..=256`, meaning `1..=N`) or string `"N"`, `"start-end"`, `"start:end"` (`1 <= start <= end <= 256`). |
| `udp_keep_socket` | `boolean` | `false` | Retain the bound local UDP socket between sending service packets and subsequent flow datagrams. |
| `quic_desync` | `boolean` | `true` | Enables handling of QUIC Initial packets over UDP. |
| `quic_repeats` | `integer` | `0` *(uses `udp_repeats` / adaptive value)* | Explicit repeat count for the QUIC packet burst (`1..=50`). |

### Auxiliary Fields and `dial` / `dialer`

| Field | Type | Default | Description |
|---|---|---|---|
| *`dial` / `dialer` fields* | - | - | All standard dialer fields (`bind_interface`, `routing_mark`, `connect_timeout`, `domain_resolver`, `domain_strategy`, `fallback_delay`, `tcp_keep_alive`, etc.). |

---

## Presets, Modes, Markers, and `fooling` Methods

### Presets (`preset`)

| Preset | Accepted Aliases | Base Values Applied |
|---|---|---|
| `auto` | `adaptive`, `smart`, `general`, `youtube`, `google_youtube`, `discord` | `mode: fake_split`, `auto_tune: true`, `split_pos: midsld`, `fake_ttl: 6`, `udp_fake: true`. |
| `fake_split` | `fakesplit`, `fakedsplit`, `faked_split`, `fakedsplit2`, `hostfakesplit`, `host_fake_split` | `mode: fake_split`, `split_pos: midsld`, `fake_ttl: 6`, `udp_fake: true`. |
| `fake_disorder` | `fakedisorder`, `fakeddisorder`, `faked_disorder`, `fake,disorder`, `fake,disorder2`, `fake+disorder` | `mode: fake_disorder`, `split_pos: midsld`, `fake_ttl: 6`, `udp_fake: true`. |
| `multi_disorder` | `multidisorder`, `multidisorder2`, `fake,multidisorder`, `fake,multidisorder2` | `mode: multi_disorder`, `split_pos: midsld`, `fake_ttl: 6`, `udp_fake: true`. |
| `multi_split` | `multisplit`, `multisplit2`, `fake,multisplit` | `mode: multi_split`, `split_pos: midsld`, `udp_fake: false`. |
| `split` | `split2` | `mode: split`, `split_pos: midsld`, `udp_fake: false`. |
| `disorder` | `disorder2` | `mode: disorder`, `split_pos: 1`, `udp_fake: false`. |
| `tlsrec` | `tls_rec` | `mode: tlsrec`, `split_pos: sni`, `udp_fake: false`. |
| `fake` | `syndata` | `mode: fake`, `fake_ttl: 6`, `udp_fake: true`. |
| `oob` | - | `mode: oob`, `split_pos: 1`, `udp_fake: false`. |
| `disoob` | `dis_oob`, `disorder_oob` | `mode: disoob`, `split_pos: midsld`, `udp_fake: false`. |

Fields explicitly set in the upstream object (`mode`, `split_pos`, `fooling`, `udp_fake`, `auto_tune`, etc.) always take precedence over values from `preset`.

### TCP Modes (`mode`)

| Mode | Description |
|---|---|
| `fake_split` | Sends a service packet (with rejection method `fooling`) together with splitting the original TCP segment at `split_pos`. |
| `fake_disorder` | Service packet + split with segments transmitted in reverse order (disorder). |
| `multi_split` | Splits the first TCP segment into multiple parts (using the `split_pos` list or multi-point profile). |
| `multi_disorder` | Multi-point split with out-of-order segment delivery and a service packet. |
| `split` | Pure split of the first TCP segment without service packets. |
| `disorder` | Split with reversed segment order without service packets. |
| `tlsrec` | Fragmentation of the TLS ClientHello record at the TLS protocol layer (does not require raw socket privileges). |
| `fake` | Sends a service packet without splitting the original segment. |
| `oob` | Inserts an Out-Of-Band (urgent) byte into the TCP segment at `split_pos`. |
| `disoob` | Combines out-of-order segment delivery (disorder) and an Out-Of-Band (OOB) byte. |
| `none` *(aliases `off`, `disabled`)* | Disables desynchronization; traffic proceeds as a regular direct connection. |

Additionally, the `mode` field accepts adaptive aliases `"auto"`, `"adaptive"`, `"smart"` (enables `auto_tune: true` and base mode `fake_split`) and `"hostfakesplit"` / `"host_fake_split"` (enables `fake_split` + `host_fake: true`).

### Split Position Markers (`split_pos`)

| Value | Aliases | Split Point |
|---|---|---|
| Positive integer `N` | `"N"` | Offset of exactly `N` bytes from the start of the payload (e.g., `1`, `2`). |
| `"sni"` | `"sniext"` | Start of the hostname field in the TLS SNI extension (or HTTP `Host` header). |
| `"sniext+1"` | `"sni+1"` | 1 byte after the start of the SNI extension. |
| `"host+1"` | - | 1 byte after the start of the hostname. |
| `"midsld-2"` | `"sld-2"` | 2 bytes before the middle of the second-level domain (SLD). |
| `"midsld"` | `"sld"`, `"host"` | Middle of the second-level domain (SLD) inside SNI / HTTP `Host` (default). |
| `"midsld+2"` | `"sld+2"` | 2 bytes after the middle of the SLD. |
| `"endhost-1"` | `"endsld-1"`, `"endhost"` | 1 byte before the end of the hostname. |
| `"extlen"` | - | Extensions length field of TLS ClientHello. |

### Service Packet Rejection Methods (`fooling`)

| Method | Aliases | Target Server Rejection Mechanism |
|---|---|---|
| `md5` *(default)* | `md5sig`, `tcp_md5`, `tcp_md5sig`, `wrong-md5`, `wrong_md5` | TCP Option 19 (MD5 Signature): deterministically discarded by the target server's network stack regardless of hop count. |
| `timestamp` | `ts`, `tcp_ts`, `wrong-timestamp`, `wrong_timestamp` | Stale TCP Timestamp value (discarded by PAWS mechanism, RFC 7323). |
| `badseq` | `seq`, `wrong-sequence`, `wrong_sequence` | TCP sequence number outside the active window. |
| `badack` | `ack`, `tcp_ack`, `wrong-ack`, `wrong_ack` | ACK acknowledgment number outside the receive window. |
| `badsum` | `sum`, `wrong-checksum`, `wrong_checksum` | Invalid TCP checksum. |
| `autottl` | `auto_ttl`, `ttl`, `low-ttl`, `low_ttl` | Limited IP TTL / Hop Limit (`fake_ttl`) that expires en route to the target server. |
| `hopbyhop` | `ip6_hopbyhop`, `hopbyhop2`, `ip6_hopbyhop2`, `destopt`, `ip6_destopt` | IPv6 extension headers (on IPv4 automatically switches to a compatible combined variant). |
| `badseq_badack_badsum` | `combo`, `badsum_combo`, `badseq,badsum` | Combined rejection via `seq`, `ack`, and checksum. |
| `md5_badack` | `tcp_md5_badack`, `md5+badack`, `md5sig_badack`, `md5sig+badack`, `md5sig,badack` | Combination of TCP MD5 and shifted `ack` with a valid L4 checksum. |
| `datanoack` | `data_no_ack`, `noack` | Cleared `ACK` flag in a data segment combined with TCP MD5 (discarded per RFC 793). |

---

## `auto_tune` Behavior and Adaptive Mode Architecture

### Relationship Between Manual and Adaptive Modes

- **Adaptive mode (`preset: auto` / `mode: adaptive` / `auto_tune: true`, as well as when `auto_tune` is omitted for external non-loopback addresses):** the engine uses an extended orthogonal set of 34+ combined TCP and UDP strategies (including multi-point fragmentation in the data phase, metered `badsum`, `wsize=1` with `wscale=6`, `ipfrag`, etc.), profiles the nature of network constraints on the route beforehand, automatically switches to the matching strategy category with separate `TLS 1.2` and `TLS 1.3` caching, and redirects traffic to a backup node when `fallback_outbound` is set. For route diagnostics, API endpoints `/tachyon/desync/diagnose`, `/tachyon/desync/domains`, `/tachyon/desync/probe`, and `/tachyon/desync/calibrate-ttl` are available.
- **Strict manual mode (`auto_tune: false`):** adaptive selection and automatic strategy rotation are disabled; every connection uses exclusively the configured `mode`, `split_pos`, `fooling`, `tlsrec_first`, `seqovl`, `wsize`/`wscale`, `udp_*`, and `quic_*` values.

### Multi-Level Adaptive Memory

In adaptive mode, the engine maintains a three-level strategy memory hierarchy to reduce the number of probe connections when accessing new resources:

1. **Exact host level**: stores the confirmed working strategy for a specific domain (SNI / Host) or destination address.
2. **Parent domain and subnet level**: generalizes successful experience to sibling subdomains (`eTLD+1`) and hosts in the same subnet, allowing the matching strategy to be applied on the first attempt.
3. **Global provider ranking**: maintains overall effectiveness statistics of strategies on the current network and determines candidate ordering for previously unseen resources.

Similar tracking is maintained for UDP/QUIC flows and IPv4/IPv6 candidate reachability: when the preferred address family is unreachable (e.g., when the IPv6 route is down), the engine temporarily demotes the problematic address and directs subsequent connections over the working address family.

### Post-Handshake Degradation Monitoring

A strategy is considered reliably confirmed not only upon receiving a handshake response, but also through sustained payload transfer:

- Connection setup failures, timeouts, TCP resets (`RST`), early stream drops, and persistent throughput throttling in the initial transfer phase are tracked.
- A single occasional drop on a long idle connection does not immediately evict a working strategy; demotion or eviction requires repeated degradation signals within a bounded time window.
- When `desync` configuration parameters change (on restart or hot reload), the configuration fingerprint changes and stale learned entries are automatically re-verified.

### Persistence in `cache.db` and Flash Wear Reduction

When `state` (`experimental.cache_file` in Legacy JSON; see [Native YAML Format](../tachyon-v1-yaml.md#log-api-and-state) and [Experimental Options](../experimental.md)) is enabled, learned `desync` profiles persist across core restarts:

- Adaptive memory data is stored in a dedicated volatile cache region (without rewriting the main database on every entry update).
- Disk writes are buffered and flushed in deferred batches according to `state.buffer_size` and `state.flush_interval` (as well as on graceful shutdown).
- This approach minimizes erase/write cycles on embedded NAND/NOR flash storage of OpenWrt routers during continuous operation.

---

## Ready-to-Use Configuration Examples

### 1. Recommended Adaptive Profile (Universal)

Suitable for most home routers and workstations: automatic strategy selection for TCP and UDP/QUIC with learned state persisted in `cache.db`.

```yaml
upstreams:
  - id: desync-auto
    type: desync
    preset: auto
    auto_tune: true
    udp_fake: true
    quic_desync: true
    connect_timeout: 5s
```

### 2. Manual Profile Without Adaptive Selection (TCP + TLS Record Split + Window Clamp)

Fixed configuration with `auto_tune` disabled, TLS record pre-fragmentation, two-point splitting, `md5_badack` method, custom SNI pool, and `wsize`/`wscale` receive window clamping.

```yaml
upstreams:
  - id: desync-manual-tcp
    type: desync
    mode: fake_split
    auto_tune: false
    tlsrec_first: true
    split_pos:
      - 1
      - midsld
    fooling: md5_badack
    host_fake: true
    seqovl: 32
    wsize: 4096
    wscale: 4
    sni_pool:
      - www.example.com
      - cdn.example.net
    repeats: 2
    split_delay_ms: 1
    udp_fake: false
    quic_desync: false
```

### 3. Profile for UDP Flows with Explicit Service Payload and Packet Range

Fixed manual profile for specialized UDP applications (e.g., voice or gaming streams) with an explicit hex `udp_fake_payload`, `udp_out_range`, and local socket retention.

```yaml
upstreams:
  - id: desync-udp-custom
    type: desync
    mode: fake
    auto_tune: false
    udp_fake: true
    udp_repeats: 6
    udp_fake_ttl: 6
    udplen: 20
    udp_fake_payload: "0x000100002112a442b7e7a701bc34d686fa87dfae"
    udp_out_range: "1-2"
    udp_keep_socket: true
    quic_desync: true
    quic_repeats: 4
```

### 4. Unprivileged Profile (TLS Record Fragmentation Only)

Does not use raw sockets and runs without `CAP_NET_RAW` / root privileges: performs only RFC-compliant splitting of the TLS ClientHello record around the SNI region.

```yaml
upstreams:
  - id: desync-tlsrec
    type: desync
    preset: tlsrec
    auto_tune: false
    split_pos: sni
    split_delay_ms: 1
    udp_fake: false
    quic_desync: false
```
