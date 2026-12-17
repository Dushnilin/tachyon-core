# Routing, Sniffing, FakeIP, DNS, and Rule Sets

> **Language:** [Русский](../../01-architecture/routing-and-dns.md) · **English**

The routing (`route/*`) and name resolution (`dns/*`) subsystems in `tachyon-core` (`v0.7.7`) form a unified decision loop for every connection. They share the rule-set registry (`RuleSetRegistry`), the `IP -> domain` mapping cache (`FakeIpStore`, `reverse_mapping`), and the feedback mechanism triggered by background remote-list updates and hot reloads (`/tachyon/route-recheck`).

---

## 1. Router Architecture and Rule Evaluation Order

When a new TCP connection or UDP flow arrives, a `ConnContext` is constructed and `RouterInner::route_walk` runs.

```mermaid
flowchart TD
    in["Incoming ConnContext (inbound, src, dst, network)"] --> fip{"dst in FakeIP range and missing from cache?"}
    fip -->|yes| autosniff["Auto-sniff first packet -> restore_fakeip(ip, domain)"]
    fip -->|no| prep
    autosniff --> prep["prepare(): unmap FakeIP/reverse_mapping, find_process, find_neighbor"]
    prep --> loop["Walk route.rules top to bottom (index 0..N-1)"]
    loop --> match{"Rule condition matched? (incl. invert / logical / time_window / rule_set)"}
    match -->|no| loop
    match -->|yes| act{"Action type"}
    act -->|"route-options"| opts["Apply RouteOptions -> continue walk"] --> loop
    act -->|"sniff"| snf["PeekStream / PeekPacket -> update protocol and domain -> continue"] --> loop
    act -->|"resolve"| res["DnsService::resolve (without FakeIP) -> populate destination_addresses -> continue"] --> loop
    act -->|"route / bypass(outbound)"| out["Return Decision::Outbound(index)"]
    act -->|"hijack-dns"| hdns["Return Decision::HijackDns"]
    act -->|"reject"| rej["Return rejection error (default / drop / reply)"]
    loop -->|"end of rule list"| tun{"Address inside active tunnel prefixes (WG / TS / OC)?"}
    tun -->|yes| out_t["Return Decision::Outbound(tunnel_index)"]
    tun -->|no| fin["Return Decision::Outbound(route.final)"]
```

### Routing Priorities and Invariants

1. **Explicit user rules always take precedence over tunnel routes**: prefixes received from `OpenConnect`, `WireGuard`, and `Tailscale` (`tunnel_routes`) are checked only after no `route.rules` entry has produced a terminal decision (taking tunnel `exclude` prefixes into account).
2. **Non-terminal actions accumulate**: a `sniff` rule can extract a domain from TLS SNI, the next `resolve` rule can resolve that domain to IPs for GeoIP `rule_set` matching, a `route-options` rule can set `override_address`/`override_port` or `udp_disable_domain_unmapping`, and only a subsequent `route` rule selects the final outbound.
3. **Separation of logical and flat rules**: `type: "logical"` (`and`/`or` with nesting) and `invert: true` rules are evaluated as a predicate tree, whereas flat lists of domains/IPs/ports in a `rule_set` are compiled into specialized indexes without JSON traversal.
4. **In-memory indexing (`RuleSetIndex`)**:
   - `domain` - `HashSet<Box<str>>` (a single hash lookup, ~160 ns even with 200,000 entries).
   - `domain_suffix` - `HashSet<Box<str>>` walked label-by-label from right to left (3-4 hash lookups instead of a pointer-heavy trie).
   - `domain_keyword` - `Aho-Corasick` automaton for single-pass matching across all substrings.
   - `ip_cidr` / `source_ip_cidr` - `PrefixSet` grouping networks by prefix length with binary search only across actually present mask lengths.

---

## 2. Protocol Sniffing (`sniff.rs`, `sniff_quic.rs`)

Sniffing extracts the application protocol (`ctx.protocol`) and destination domain (`ctx.domain`) without losing client data.

### TCP Stream Sniffing (`PeekStream`)

A buffer accumulates the initial bytes of the client stream until a match or timeout (`DEFAULT_SNIFF_TIMEOUT` or per-rule `timeout`). After matching (or timing out), the buffered prefix `ctx.sniff_prefix` is replayed unmodified to the outbound socket.

| Protocol (`protocol`) | What Is Analyzed | Extracted Fields |
|---|---|---|
| `tls` | TLS record header (`0x16`), `ClientHello` parsed via `core-tls::hello::parse_record`. | `protocol = "tls"`, domain from the SNI extension (IP literals are discarded). When `GREASE ECH` (`0xfe0d`) is seen on shared IPs with `reverse_mapping` enabled without FakeIP, preserves the real domain from the DNS cache instead of the outer `public_name`. |
| `http` | `GET`, `POST`, `HEAD`, `PUT`, `DELETE`, `OPTIONS`, `CONNECT`, `PATCH`, `TRACE` methods and HTTP/1.x headers. | `protocol = "http"`, domain from `Host` (port stripped). Also detects HTTP BitTorrent tracker requests (`info_hash` + `peer_id` + `port`) and webseed (`piece`/`ranges`) -> tags `protocol = "bittorrent"`. |
| `dns` | DNS query over TCP with 2-byte length prefix. | `protocol = "dns"`. |
| `bittorrent` | BitTorrent handshake (`\x13BitTorrent protocol`) and MSE/PE. | `protocol = "bittorrent"`. |
| `ssh` | `SSH-2.0-...` protocol banner. | `protocol = "ssh"`. |
| `rdp` | TPKT / X.224 Connection Request header (`Cookie: mstshash=...`). | `protocol = "rdp"`. |

### UDP Packet Sniffing (`PeekPacket`)

Datagrams are inspected without consuming or modifying them:

| Protocol (`protocol`) | What Is Analyzed | Notes |
|---|---|---|
| `quic` | QUIC v1/v2 long header, header protection removal (RFC 9001), Initial key derivation from DCID, AEAD tag verification, and CRYPTO frame reassembly by offset (up to 64 KiB). | A packet is recognized as QUIC only after successful AEAD tag verification. Supports fragmented post-quantum `ClientHello` (~1.8 KB split across multiple `>= 1200 B` datagrams: the sniffer returns `NeedMore` until the full `ClientHello` is reassembled and SNI is extracted). |
| `dns` | Valid UDP DNS query. | `protocol = "dns"`. |
| `stun` | STUN header with magic cookie `0x2112A442`. | `protocol = "stun"`. |
| `bittorrent` | uTP (`sniff_utp`), UDP trackers (`sniff_udp_tracker`), DHT bencode (`sniff_dht`). | `protocol = "bittorrent"`. |
| `dtls` | DTLS ClientHello header. | `protocol = "dtls"`. |
| `ntp` | Valid NTP client packet. | `protocol = "ntp"`. |

### Sniffing Exclusions (`SniffExclusions`)

Exclusion lists are supported at the inbound level, globally, and inside the `sniff` action:
- `ips_excluded`: IP/CIDR, the `private` / `geoip:private` keyword, as well as negations such as `!10.0.0.0/8` (higher priority than positive matches).
- `domains_excluded`: `full:`, `domain:` (suffix, default), `*.` (strict subdomain), `keyword:` / `substr:`, and `regexp:` rules.

---

## 3. `time_window` Schedules

The `time_window` condition is available in both `route.rules` and `dns.rules`. It accepts a string or an array of strings (logical OR across windows) in the format:

```text
[days] HH:MM-HH:MM [timezone]
```

- **Days of week (`days`)**: optional (defaults to all days, mask `0x7f`). Supports comma-separated lists and `-` ranges, English and Russian abbreviations (`mon`-`sun`, `monday`-`sunday`, `пн`-`вс`, `1`-`7`, `0` = Sunday), as well as aliases `*` / `all` / `daily` / `everyday`, `weekdays` / `workdays`, `weekends` / `weekend`.
- **Time interval (`HH:MM-HH:MM`)**: half-open interval `[start, end)` (`00:00-24:00` covers the full 24 hours). When `start > end` (e.g., `mon-fri 22:00-06:00`), midnight wrap-around activates: the evening portion `[22:00, 24:00)` checks the current day of week, while the morning tail `[00:00, 06:00)` checks the previous calendar day (so Saturday morning `02:30` matches Friday's night window tail).
- **Time zone (`timezone`)**: optional (`UTC`, `+03:00`, `-05:00`, etc.). When omitted, the system's local time is used.

---

## 4. FakeIP (IPv4/IPv6) and Persistence

The FakeIP mechanism (`FakeIpStore`) issues synthetic IP addresses to local clients from configured CIDR ranges (for example, `198.18.0.0/15` for IPv4 and `fc00::/18` for IPv6; masks `<= /30` for IPv4 and `<= /125` for IPv6 are allowed) in response to `A`/`AAAA` DNS queries, so the router and proxy outbounds receive the original domain name without premature external DNS resolution.

### Allocation Algorithm and Desynchronization Protection

- **Sequential allocation**: the cursor starts at `network + 2` and wraps around to the start of the subnet upon reaching the end of the range.
- **RAM-bounded capacity**: bidirectional maps (`domain_to_v4`, `domain_to_v6` as `LruCache` and `addr_to_domain` as `HashMap`) are capped by device memory class: `4096` (`<= 128 MiB`), `8192` (`<= 256 MiB`), `16384` (`<= 512 MiB`), `32768` (`> 512 MiB`). When an old entry is evicted, the paired forward/reverse mapping is removed atomically, preventing table desynchronization.
- **Isolation of internal queries**: internal `DnsService::resolve` calls (for instance, to resolve the address of a proxy server itself or a DoH upstream) run with `without_fakeip = true` by default, preventing the dialer from looping back into the virtual range.
- **Self-recovery after cache flush**: if a client connects to an address in the FakeIP range whose entry is missing from `FakeIpStore`, `route_walk` automatically triggers first-packet sniffing, extracts SNI/Host, and restores the binding via `dns.restore_fakeip(ip, domain)`.
- **Persistence (`store_fakeip: true`)**: data is stored in the `<cache.db>.volatile` sidecar file inside the `fakeip_domain4`, `fakeip_domain6`, and `fakeip_address` buckets (plus `fakeip_metadata` holding cursor positions, updated once every 128 new allocations). At startup, forward and reverse buckets are reconciled; on hot reload, state transfers in memory without disk I/O.

---

## 5. DNS Pipeline (`dns/*`)

When a `dns` section is present, `DnsService` is started (when absent, the core operates in system mode via the OS resolver).

```mermaid
flowchart LR
    q["DNS query (UDP/TCP/hijack-dns/resolve)"] --> rules["Walk dns.rules (pre-match, evaluate, reject, predefined)"]
    rules --> fake{"Server kind fakeip?"}
    fake -->|yes| fip["FakeIpStore (A/AAAA from pool)"]
    fake -->|no| lru{"16-shard LRU cache (Fresh / Stale?)"}
    lru -->|Fresh| fin["finalize_answer (reverse_mapping, ECH, rewrite_ttl)"]
    lru -->|"Stale (optimistic)"| bg["Background spawn_refresh + instant reply"] --> fin
    lru -->|Miss| coal["Coalescing (inflight lock) + Semaphore(128)"]
    coal --> up["Upstream exchange (UDP/TCP/DoT/DoH/DoQ/H3/Local/Hosts/mDNS/DHCP/Group/TS)"]
    up -->|"error / SERVFAIL and serve_stale"| stale["RFC 8767 cache fallback (TTL = 30s)"] --> fin
    up -->|answer| fip_r{"fastest_ip enabled?"}
    fip_r -->|yes| probe["Parallel TCP probe (<= 4 IPs, 200ms) -> sort"] --> store
    fip_r -->|no| store["Write to 16-shard LRU + reverse_mapping"] --> fin
```

### Supported DNS Transports (`Kind`)

| Kind | Protocol and Notes |
|---|---|
| `udp`, `tcp` | Classic DNS over UDP/TCP (supports `detour`, `bind_interface`, `routing_mark`, `domain_resolver` with a 300 s address cache). |
| `tls` | DNS-over-TLS (DoT; `server_port` defaults to `53`, so standard port `853` must be specified explicitly). |
| `https` | DNS-over-HTTPS (DoH over HTTP/1.1 and HTTP/2 pool, configurable `path` and `headers`). |
| `quic` | DNS-over-QUIC (DoQ, RFC 9250, ALPN `doq`). |
| `h3` | DNS-over-HTTPS over HTTP/3 (ALPN `h3`). |
| `fakeip` | Address allocation from virtual IPv4/IPv6 subnets. |
| `local` | OS system resolver; optionally resolves LAN names via `neighbor_domain` and the neighbor table. |
| `hosts` | Static entries (`predefined` entries take precedence over files; files are cached for 5 s with mtime and size checks). |
| `mdns` | Multicast DNS (RFC 6762, port `5353`, `224.0.0.251` and `ff02::fb`, link-local IPv6). Queries each selected (or all non-loopback) interfaces and merges responses. Automatically detects `.local.`, `254.169.in-addr.arpa.`, and `8..b.e.f.ip6.arpa.` local zones. 1 s timeout. |
| `dhcp` | Resolution through DNS servers obtained via DHCP. |
| `resolved` | Integration with the local `systemd-resolved` stub resolver. |
| `tailscale` | MagicDNS and split-DNS of an active `tailscale` endpoint. |
| `group` | Group of multiple DNS servers under one tag with optional local `hosts` and three selection modes: `stable` (priority-ordered selection with automatic failback to the first available server after `error_ttl`), `fastest` (selection by response latency, `win_ttl = 5m`), and `parallel` (parallel query). Errors are recorded for `error_ttl = 2m`; if all members fail, survival mode engages; on hot reload without changes to `dns`, the active selected server and statistics are preserved. |

### Caching, Fault Tolerance, and Response Optimization

- **16-shard LRU cache (`ShardedCache`)**: partitions the `(server_tag, name, qtype)` key space across 16 independent shards with `O(1)` LRU eviction, eliminating lock contention under concurrent queries. `HardwareProfile::dns_cache_capacity` scales with RAM in the range `512..8192` entries, while `DnsService` enforces a `ShardedCache` floor of `1024` entries (effective default range `1024..8192`). Both `NOERROR` and `NXDOMAIN` responses are cached.
- **Coalescing and storm protection**: concurrent queries for the same `(tag, name, qtype)` are coalesced through a per-key `Weak<Mutex>` (`inflight`) so only one network packet goes upstream. Total concurrent upstream exchanges are bounded by semaphore `MAX_UPSTREAM_EXCHANGES = 128`, and background fetches for secondary address families by `MAX_DETACHED_FAMILY_TASKS = 64`.
- **Optimistic DNS (`optimistic`)**: when hitting an expired entry within the window (default 3 days), the cache immediately returns the stale response and schedules a background refresh task (`spawn_refresh`). Conflicts with `disable_cache` and `disable_expire` (checked at startup).
- **Serve-stale fallback (RFC 8767, `serve_stale`)**: if the upstream returns `SERVFAIL` or fails with a network error/timeout, the core returns the expired cache entry within `serve_stale_duration` with `TTL` rewritten to `30 s`.
- **Two-phase `evaluate` / `respond` rules and RDRC**: an `action: "evaluate"` rule queries the specified server and continues walking `dns.rules`, allowing subsequent rules to match the returned IPs (`ip_cidr`, `rule_set` with `match_response`) and either return the answer (`action: "respond"`) or re-route the query to another (fallback) DNS server. For compatibility with the rejected-response cache schema, `store_rdrc` and `rdrc_timeout` are supported (`rdrc2` bucket is isolated in `.ephemeral`).
- **Fastest IP selection (`fastest_ip`)**: when multiple public `A`/`AAAA` addresses are returned (private, loopback, link-local, FakeIP `198.18.0.0/15`, NAT64, Teredo, and documentation ranges are filtered out), parallel TCP connects are launched to the first 4 candidates (default port `443`, `200 ms` timeout). The winner is promoted to the first position in the response and remembered in a per-family IPv4/IPv6 LRU cache `(domain, is_v6)`.
- **Reverse mapping (`reverse_mapping`)**: records `IP -> domain` pairs from `A`, `AAAA`, `HTTPS` (`TYPE65`), and `SVCB` (`TYPE64`) answers (1024-entry LRU; persisted into the `dns_cache` bucket in `.ephemeral` when `store_dns: true`), and also extracts ECH `public_name` to prevent the sniffer from replacing the real domain with the outer SNI.
- **EDNS0 Client Subnet (`client_subnet`) and strategies**: supports `as_is`, `prefer_ipv4`, `prefer_ipv6`, `ipv4_only`, and `ipv6_only` (at `dns`, server, and individual rule levels). With `prefer_*`, the core does not wait for the non-preferred family once the preferred one has answered.

---

## 6. Zero-Copy `mmap` Rule Sets (`.trs` / TSRS v2) and `.srs`

For routing over large lists (hundreds of thousands of domains and tens of thousands of CIDR blocks) on low-RAM routers, the main bottleneck is the heap cost of loading rules. `tachyon-core` supports three formats: `source` JSON, binary `.srs` (`sing-box` v1-v5 compatible), and the native zero-copy **`.trs` (TSRS v2)** format.

### Format Comparison

| Characteristic | `source` (JSON) | `.srs` (v1-v5) | `.trs` (TSRS v2) |
|---|---|---|---|
| Container | Plaintext JSON | `SRS` header + version (1-5) + `zlib` stream | 96-byte `TSRS` v2 header + 1-byte-aligned tables |
| Runtime read method | Parsed into `RuleSetIndex` (heap) | `zlib` decompression -> compiled into `RuleSetIndex` (heap) or auto-compiled to `.trs` | Direct `mmap(2)` (`PROT_READ | MAP_PRIVATE`) on Unix / `MapViewOfFile` on Windows with no heap copy |
| Heap memory usage | High | Medium (~63 B/domain in `RuleSetIndex`) | Near zero (pages are faulted in by the OS kernel on demand and can be reclaimed under memory pressure) |
| Incremental updates | Full download | Full download | Supports binary `TDLT` v1 delta patches (50-300 KiB instead of 40-80 MiB) |

### Internal Structure of `.trs` (TSRS v2)

All multi-byte integers are stored in explicit Little-Endian format (`align_of == 1`), avoiding unaligned access faults on any CPU (`x86_64`, `aarch64`, `mips`, `mipsel`, `armv6`, `riscv64`):

- **Header (96 bytes)**: `TSRS` magic, version `2`, flags (`HAS_EXTRA`, `DOM_DICT`, `V6_64BIT`), logical rule count, a 64-bit trigram Bloom filter for keywords, and offsets/sizes of all sections.
- **Domains (`dom_blocks` + `dom_data`)**: keys are stored reversed (`example.com` -> `moc\x01elpmaxe`) with `EXACT` / `SUFFIX` flags, grouped into 128-entry blocks with front-coding shared-prefix compression. Lookups binary-search 8-byte `DomainBlockIndex` records (`first_prefix_be`, `block_offset`). A 7-bit dictionary of 87 frequent substrings (`2..15 B`) is also applied, and for compact sets (`<= 3` blocks / `<= 384` domains) a 256-byte register-width Bloom filter is built, rejecting `> 92%` of misses in 1 cache line.
- **IPv4 and IPv6 intervals**: all CIDR networks are merged at compile time into disjoint sorted `[start, end]` intervals: `8 B` for IPv4, `16 B` for `/64`-aligned IPv6 (`HEADER_FLAG_V6_64BIT`), or `32 B` for arbitrary IPv6. The table is preceded by a 257-entry first-byte directory narrowing binary search to a single `/8` slice.
- **Keywords, ports, and `extra`**: sorted port ranges (`4 B`), keyword table (pre-filtered by the 64-bit trigram Bloom filter in the header), and an `extra` section for complex rules (`regex`, `logical`, `invert`, process/user) compiled lazily via `OnceLock`.

### Loading Modes, `TDLT` Deltas, and Remote Rule Sets

- **`mode` options**: `auto` (open `mmap` directly or compile to `.trs`), `mmap` (strict `mmap`), `memory` (load image into anonymous read-only memory).
- **`TDLT` v1 incremental patches (`delta_update`)**: verify SHA-256 of the source `.trs` and resulting image, apply domain, suffix, keyword, CIDR, and port additions/removals, then perform an atomic file replacement (`atomic_write_trs`: write to `.tmp.<pid>.<seq>` + `rename`), keeping the old `inode` valid for already open `mmap` mappings.
- **Flash protection and soft start (`TACHYON_RULESET_SOFT_START`)**: by default, compiled remote `.trs` files are stored in `/tmp/tachyon-rulesets/<tag>.trs` (in RAM/tmpfs on Linux/OpenWrt), and unused files are pruned automatically on startup/reload (`prune_stale_trs_files`). When the core starts before WAN is up, soft start is enabled (can be disabled via `TACHYON_RULESET_SOFT_START=0`): an empty rule set does not abort startup and instead fetches in the background along a retry ladder `1s -> 3s -> 5s -> 10s -> 20s -> 30s`, followed by a DNS cache flush and automatic `recheck_routes`.

---

## Navigation

- [Documentation Index](../README.md)
- [Core Architecture](./overview.md)
- [Hardware Adaptation, Memory Management, and Flash Protection](./memory-and-hardware.md)
- [DNS Configuration Reference](../02-config/dns.md)
- [Routing and Rule Sets Reference](../02-config/route-and-rulesets.md)
- [Rule Set Format Specification (`.trs`, `.srs`, `source`)](../03-protocols-and-formats/ruleset-formats.md)
