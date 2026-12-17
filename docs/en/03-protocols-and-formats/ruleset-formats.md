# Rule-Set Formats (`.trs`, `.srs`, JSON `source`) and Incremental Deltas

> **Language:** [Русский](../../03-protocols-and-formats/ruleset-formats.md) · **English**

This document specifies the binary format of the native **Tachyon Rule-Set (`.trs`, TSRS v2)**, the incremental delta patch format (**TDLT v1**), the compatible **sing-box (`.srs` v1..v5)** binary container, the **`source` JSON** text format, as well as the `tachyon-core rule-set` CLI interface and integration with remote list repositories (`tachyon-lists`) for `tachyon-core` (`v0.7.7`). The [`tachyon/v1` YAML](../02-config/tachyon-v1-yaml.md) format supports the shorthand notation `trs://<name>`.

---

## 1. Rule-Set Format Comparison

| Characteristic | `.trs` (TSRS v2, native) | `.srs` (sing-box v1-v5) | `source` (JSON) |
| --- | --- | --- | --- |
| Magic bytes | `TSRS` (`54 53 52 53`) | `SRS` (`53 52 53`) | UTF-8 JSON (`{ ... }`) |
| Container version | `2` (`u32` LE) | `1..=5` (`u8`) | `1..=5` (core `1`-`3`, extensions `4`-`5`) |
| File compression | Front-coding + 87-token dictionary (no full decompression) | `zlib` stream (full file decompressed into RAM) | None |
| Memory loading | Zero-copy `mmap(2)` (`PROT_READ`, `MAP_PRIVATE`) | Decompression + building structures on the heap | Full JSON parsing onto the heap |
| RSS overhead | Minimal (pages faulted in on demand by the OS kernel) | Proportional to total database size | Highest |
| Field alignment | `align_of == 1` (explicit Little-Endian bytes, safe on MIPS/ARM/x86) | Streaming `uvarint` / BE parsing | Textual |
| Incremental updates | Yes (`TDLT` v1 over `<url>.delta`) | No (full re-download via `ETag`) | No (full re-download via `ETag`) |
| Auto-conversion on load | Not required | Compiled to `/tmp/tachyon-rulesets/<tag>.trs` for `mmap` | Compiled to `/tmp/tachyon-rulesets/<tag>.trs` for `mmap` |

---

## 2. Binary `.trs` Format (TSRS v2)

The **TSRS v2** format (file extension `.trs`, alias `.tsr` supported) is designed for direct file mapping into virtual address space via `mmap(2)` (Unix/OpenWrt) or `CreateFileMappingW`/`MapViewOfFile` (Windows) without heap deserialization. All multi-byte integers are stored in Little-Endian, while IPv6 bounds in 32-byte entries use network byte order (Big-Endian). Each file section is aligned to an **8-byte** boundary.

### 2.1. Overall File Layout

```text
Offset 0x0000  +-----------------------------------------------------------+
               | Header (fixed size: 96 bytes)                             |
               +-----------------------------------------------------------+ (align 8)
               | DomainBlockIndex[dom_blocks_count]  (8 bytes / entry)     |
               +-----------------------------------------------------------+ (align 8)
               | dom_data (token dictionary + front-coded blocks)          |
               +-----------------------------------------------------------+ (align 8)
               | KeywordEntry[keywords_count]        (8 bytes / entry)     |
               +-----------------------------------------------------------+ (align 8)
               | v4_dir[257]                         (257 * 4 = 1028 bytes)|
               +-----------------------------------------------------------+ (align 8)
               | Ipv4Interval[v4_count]              (8 bytes / entry)     |
               +-----------------------------------------------------------+ (align 8)
               | v6_dir[257]                         (257 * 4 = 1028 bytes)|
               +-----------------------------------------------------------+ (align 8)
               | Ipv6Interval[v6_count] (32 B) OR Ipv6Interval64 (16 B)    |
               +-----------------------------------------------------------+ (align 8)
               | PortRangeEntry[dest_ports_count]    (4 bytes / entry)     |
               +-----------------------------------------------------------+ (align 8)
               | string_table (contiguous UTF-8 buffer for keywords)       |
               +-----------------------------------------------------------+ (align 8)
               | extra (JSON array of complex/regex/logical rules)         |
               +-----------------------------------------------------------+
```

### 2.2. File Header (`Header`, 96 bytes)

| Offset | Size | Type | Field | Purpose |
| --- | --- | --- | --- | --- |
| `0..4` | 4 | `[u8; 4]` | `magic` | Constant `"TSRS"` (`0x54 0x53 0x52 0x53`) |
| `4..8` | 4 | `u32` LE | `version` | Format version (`2`) |
| `8..12` | 4 | `u32` LE | `flags` | Header flags bitmask (see below) |
| `12..16` | 4 | `u32` LE | `total_rules` | Original number of logical rules |
| `16..24` | 8 | `u64` LE | `kw_bloom` | 64-bit trigram Bloom filter for `domain_keyword` |
| `24..28` | 4 | `u32` LE | `dom_blocks_offset` | Offset of the domain block index table |
| `28..32` | 4 | `u32` LE | `dom_blocks_count` | Number of `DomainBlockIndex` entries |
| `32..36` | 4 | `u32` LE | `dom_data_offset` | Offset of the `dom_data` stream |
| `36..40` | 4 | `u32` LE | `dom_data_len` | Length of `dom_data` in bytes |
| `40..44` | 4 | `u32` LE | `keywords_offset` | Offset of the `KeywordEntry` table |
| `44..48` | 4 | `u32` LE | `keywords_count` | Number of keywords |
| `48..52` | 4 | `u32` LE | `v4_dir_offset` | Offset of the IPv4 L1 directory (`[u32 LE; 257]`, `0` if empty) |
| `52..56` | 4 | `u32` LE | `v4_intervals_offset` | Offset of sorted IPv4 intervals |
| `56..60` | 4 | `u32` LE | `v4_count` | Number of merged IPv4 intervals |
| `60..64` | 4 | `u32` LE | `v6_dir_offset` | Offset of the IPv6 L1 directory (`[u32 LE; 257]`, `0` if empty) |
| `64..68` | 4 | `u32` LE | `v6_intervals_offset` | Offset of sorted IPv6 intervals |
| `68..72` | 4 | `u32` LE | `v6_count` | Number of merged IPv6 intervals |
| `72..76` | 4 | `u32` LE | `dest_ports_offset` | Offset of the destination port range table |
| `76..80` | 4 | `u32` LE | `dest_ports_count` | Number of `PortRangeEntry` entries |
| `80..84` | 4 | `u32` LE | `string_table_offset` | Offset of the keyword string table |
| `84..88` | 4 | `u32` LE | `string_table_len` | Length of the string table in bytes |
| `88..92` | 4 | `u32` LE | `extra_offset` | Offset of the fallback/complex rules section |
| `92..96` | 4 | `u32` LE | `extra_len` | Length of the `extra` section in bytes |

#### Header Flags (`flags`)

| Bit | Value | Description |
| --- | --- | --- |
| `0` | `0x01` (`HAS_EXTRA`) | The `extra` section is non-empty and contains a JSON array of complex rules |
| `1` | `0x02` (`DOM_DICT`) | An 87-token substring dictionary is present at the start of `dom_data` |
| `2` | `0x04` (`V6_64BIT`) | All IPv6 intervals are `/64`-aligned; the table stores 16-byte `Ipv6Interval64` entries instead of 32-byte `Ipv6Interval` |

### 2.3. Domains and Suffixes Section (`dom_blocks` + `dom_data`)

Exact domains (`domain`) and suffixes (`domain_suffix`) are merged into a single sorted index:

1. **Reversed key encoding**: the domain is lowercased (ASCII), leading/trailing dots are stripped, bytes are reversed, and `.` (`0x2E`) is replaced with `0x01`.
   - Example: `api.example.com` -> `moc\x01elpmaxe\x01ipa`.
   - Since `0x01` is smaller than all valid domain name characters (`-`, `0-9`, `_`, `a-z`), all subdomains of any suffix sit contiguously in the sorted table immediately after the suffix key.
   - During compilation, redundant child entries fully covered by an ancestor with `DOM_FLAG_SUFFIX` are automatically pruned.
2. **Block splitting and front-coding**:
   - Sorted keys are partitioned into blocks of `128` entries.
   - An 8-byte `DomainBlockIndex` record is created per block:
     - `first_prefix_be` (`u32` LE holding the Big-Endian value of the first 4 bytes of the block's first key, right-padded with zeros - integer comparison matches lexicographical order);
     - `block_offset` (`u32` LE) - byte offset of the block within `dom_data`.
3. **87-token substring dictionary (`HEADER_FLAG_DOM_DICT`)**:
   - Written at the beginning of `dom_data`: `[num_tokens: u8]`, followed by `num_tokens` entries `[code: u8][len: u8 (1..=15)][bytes: len]`.
   - Codes are drawn from 87 unused 7-bit ASCII codes (`2..128` excluding valid reversed-key characters `{1, '-', '.', '0'-'9', '_', 'a'-'z'}`).
   - The high bit (`0x80`) of a byte in the stream acts as the end-of-record marker.
4. **In-block entry format**:
   - Control byte `hdr`: upper 2 bits - flags (`0x01` = `DOM_FLAG_EXACT`, `0x02` = `DOM_FLAG_SUFFIX`, `0x03` = both); lower 6 bits - shared prefix length `shared` with the previous entry in the block (`0..62`; value `63` indicates that the next byte contains `shared - 63`).
   - Followed by the tokenized key suffix up to the byte with bit `0x80` set.
5. **Lookup acceleration on open**: when mapping the file, a compact in-memory 256-byte Bloom filter (`[u64; 32]`) over key prefixes and bounds `min_prefix_be..=max_prefix_be` are built, rejecting misses without touching `dom_data` pages.

### 2.4. Keywords Section (`keywords` + `string_table` + `kw_bloom`)

- `KeywordEntry` records (8 bytes: `offset: u32 LE`, `len: u16 LE`, `_pad: u16`) reference the contiguous `string_table` buffer containing lowercased keywords sorted lexicographically.
- The 64-bit `kw_bloom` header field accumulates hash bits of the first trigrams (3 bytes: `((b0 * 31 + b1) * 31 + b2) & 63`) of all keywords of length `>= 3`. If any keyword is shorter than 3 bytes, `kw_bloom` is set to `0xFFFF_FFFF_FFFF_FFFF`. When checking an incoming domain, its trigram mask is computed first; if it does not intersect `kw_bloom`, scanning the `keywords` table is skipped completely.

### 2.5. IPv4, IPv6, and Ports Sections

- **Interval merging**: all CIDRs are converted to closed intervals `[start, end]`, sorted, and merged (overlapping and adjacent intervals are combined).
- **L1 directory (`v4_dir` and `v6_dir`)**: array of `257` `u32` LE elements indexed by the first byte of the IP address (`0..=255`). Elements `dir[b]..dir[b+1]` narrow binary search to intervals starting with that octet.
- **Entry formats**:
  - `Ipv4Interval` (8 bytes): `start: u32 LE`, `end: u32 LE`.
  - `Ipv6Interval` (32 bytes): `start: [u8; 16] BE`, `end: [u8; 16] BE`.
  - `Ipv6Interval64` (16 bytes, when `HEADER_FLAG_V6_64BIT` is set): `start_hi: u64 LE`, `end_hi: u64 LE` (lower 64 bits are always `0..=u64::MAX`), halving the IPv6 table size for typical GeoIP sets with `<= /64` prefixes.
  - `PortRangeEntry` (4 bytes): `start: u16 LE`, `end: u16 LE` (a single port is encoded as `start == end`).

### 2.6. `extra` Section (Regex and Complex Rules)

Flat `mmap` tables (domains, keywords, IPs, ports) are evaluated with logical `OR` semantics. The `extra` section (a UTF-8 JSON array of rules, lazily initialized on first access) automatically receives:
- regular expressions `domain_regex` (while other simple fields of the same positive rule remain in the `mmap` tables);
- rules with `invert: true`;
- logical rules (`type: "logical"`, `mode: "and" | "or"`);
- rules simultaneously specifying conditions across different groups with `AND` semantics (e.g., `domain_suffix` + `port` or `ip_cidr` + `port`);
- rules with out-of-pool fields (`source_ip_cidr`, `source_port`, `network`, `query_type`, `process_name`, `package_name`, `wifi_ssid`, etc.).

### 2.7. Incremental Delta Patches (TDLT v1)

The **TDLT** format allows updating large rule-sets (tens of megabytes) by downloading only a change patch (tens to hundreds of kilobytes).

#### Binary Format of a `.delta` File (`TDLT` v1)

```text
Offset 0..4    : Magic "TDLT" (0x54 0x44 0x4C 0x54)
Offset 4..8    : Version = 1 (u32 LE)
Offset 8..40   : base_sha256 (32 bytes; all zeros = skip base hash check)
Offset 40..72  : target_sha256 (32 bytes; all zeros = skip target hash check)
Offset 72..EOF : Operation stream [opcode: u8][payload...]
```

#### Operation Codes (`opcode`)

| Opcode | Operation | Argument Format |
| --- | --- | --- |
| `0x01` | `OP_ADD_DOMAIN` | `[len: u16 LE][UTF-8 bytes]` |
| `0x02` | `OP_DEL_DOMAIN` | `[len: u16 LE][UTF-8 bytes]` |
| `0x03` | `OP_ADD_SUFFIX` | `[len: u16 LE][UTF-8 bytes]` |
| `0x04` | `OP_DEL_SUFFIX` | `[len: u16 LE][UTF-8 bytes]` |
| `0x05` | `OP_ADD_KEYWORD` | `[len: u16 LE][UTF-8 bytes]` |
| `0x06` | `OP_DEL_KEYWORD` | `[len: u16 LE][UTF-8 bytes]` |
| `0x07` | `OP_ADD_CIDR` | `[len: u16 LE][UTF-8 CIDR string]` |
| `0x08` | `OP_DEL_CIDR` | `[len: u16 LE][UTF-8 CIDR string]` |
| `0x09` | `OP_ADD_PORT` | `[start: u16 LE][end: u16 LE]` |
| `0x0A` | `OP_DEL_PORT` | `[start: u16 LE][end: u16 LE]` |

#### Remote Delta Update Protocol

```mermaid
sequenceDiagram
    participant T as tachyon-core
    participant S as HTTP Server / tachyon-lists
    Note over T: delta_update: true and local .trs exists
    T->>S: GET url.delta (X-Base-SHA256, If-None-Match)
    alt 200 OK and body starts with TDLT
        S-->>T: TDLT v1 patch
        Note over T: Verify base_sha256, apply operations, build TSRS v2
        Note over T: Verify target_sha256, atomic write .tmp + rename, swap mmap
    else 404 / error / hash mismatch
        T->>S: GET url (If-None-Match)
        S-->>T: 304 Not Modified or 200 OK (full file)
    end
```

### 2.8. Low RSS, `cache.db`, and Flash Memory Protection

- **Mapping modes (`mode`)** for `local` and `remote` rule-sets:
  - `"auto"` (default) - automatically enables `mmap` (recompiling `.srs`/`.json` to `.trs`) if `mmap: true`, the file is already `.trs`/`.tsr`, the source size is `> 64 KiB`, or the estimated entry count is `>= 1024`;
  - `"mmap"` - forces `mmap` usage via `.trs`;
  - `"memory"` (alias `"ram"`) - loads rules into RAM without `mmap`.
- **`.trs` cache location**: defaults to `/tmp/tachyon-rulesets/<tag>.trs` on Unix/OpenWrt (in-RAM tmpfs, avoiding wear on router SPI NAND/NOR flash; on Windows - `%TEMP%\tachyon-rulesets\<tag>.trs`). Overridden by `cache_file`. Stale `.trs`/`.tsr`/`.tmp` files for non-existent tags are removed on startup.
- **Atomic replacement**: writes go to a temporary file `.<name>.<pid>.<seq>.tmp` in the same directory followed by `rename(2)`, so active `mmap` mappings of the old inode continue serving queries safely until the pointer is swapped.
- **`cache.db` write cap**: the full rule-set body is persisted in the `rule_set` bucket of `cache.db` only when its size is `<= 64 KiB`; for larger sets served via `.trs` in `/tmp`, `cache.db` stores only a compact metadata header (`last_updated`, `etag`, `url_hash`).
- **Soft-start for remote lists**: by default, if the network is unavailable at startup (e.g., before WAN comes up on a router), the core does not fail; it starts with an empty set and fetches it on a retry ladder `1s -> 3s -> 5s -> 10s -> 20s -> 30s` (disabled via `TACHYON_RULESET_SOFT_START=0`).

---

## 3. Binary `.srs` Format (sing-box v1-v5)

`tachyon-core` is fully compatible in reading and compiling the sing-box `.srs` binary format versions `1`-`5`.

### 3.1. Container Structure

```text
Offset 0..3 : Magic "SRS" (0x53 0x52 0x53)
Offset 3..4 : Version (u8: 1..=5, current = 5)
Offset 4..N : Zlib-compressed stream (RFC 1950, Compression::best when writing)
```

Decompressed stream:
```text
[rule_count: uvarint]
[Rule 0] [Rule 1] ... [Rule N-1]
```

Each rule starts with a `rule_type` byte:
- `0` (`default`): sequence of `[item_type: u8][item_payload]` pairs, terminated by tag `0xFF` (`ITEM_FINAL`) and 1 `invert` byte (`0`/`1`).
- `1` (`logical`): `[mode: u8 (0 = and, 1 = or)][subrule_count: uvarint][SubRule...][invert: u8]`. Maximum nesting depth is `100`.

### 3.2. Binary Item Types and Format Versions Table

| Item ID | JSON Field | Payload Format | Min `.srs` Version |
| --- | --- | --- | --- |
| `0` | `query_type` | `[count: uvarint][u16 BE...]` (`1=A`, `2=AAAA`, `28/65=HTTPS`) | 1 |
| `1` | `network` | `[count: uvarint][varint_str...]` | 1 |
| `2` | `domain` + `domain_suffix` | Succinct trie: `[ver=0: u8][leaves: u64_slice][label_bitmap: u64_slice][labels: bytes]` | 1 (v1: legacy suffix; v2+: `ROOT_LABEL \n`) |
| `3` | `domain_keyword` | `[count: uvarint][varint_str...]` | 1 |
| `4` | `domain_regex` | `[count: uvarint][varint_str...]` | 1 |
| `5` | `source_ip_cidr` | IPSet: `[ver=1: u8][count: u64 BE][from_addr, to_addr...]` | 1 |
| `6` | `ip_cidr` | IPSet: `[ver=1: u8][count: u64 BE][from_addr, to_addr...]` | 1 |
| `7` | `source_port` | `[count: uvarint][u16 BE...]` | 1 |
| `8` | `source_port_range` | `[count: uvarint][varint_str...]` | 1 |
| `9` | `port` | `[count: uvarint][u16 BE...]` | 1 |
| `10` | `port_range` | `[count: uvarint][varint_str...]` | 1 |
| `11` | `process_name` | `[count: uvarint][varint_str...]` | 1 |
| `12` | `process_path` | `[count: uvarint][varint_str...]` | 1 |
| `13` | `package_name` | `[count: uvarint][varint_str...]` | 1 |
| `14` | `wifi_ssid` | `[count: uvarint][varint_str...]` | 1 |
| `15` | `wifi_bssid` | `[count: uvarint][varint_str...]` | 1 |
| `16` | `adguard_domain` | String list (decompiled into `domain_keyword`) | 1 |
| `17` | `process_path_regex` | `[count: uvarint][varint_str...]` | 2 |
| `18` | `network_type` | `[count: uvarint][u8...]` (`0=wifi`, `1=cellular`, `2=ethernet`, `3=other`) | 3 |
| `19` | `network_is_expensive` | No payload (tag presence = `true`) | 3 |
| `20` | `network_is_constrained` | No payload (tag presence = `true`) | 3 |
| `21` | `network_interface_address` | `[map_len: uvarint][net_type: u8, prefix_vec...]` | 4 |
| `22` | `default_interface_address` | `[count: uvarint][addr_bytes + prefix_bits: u8...]` | 4 |
| `23` | `package_name_regex` | `[count: uvarint][varint_str...]` | 5 |
| `0xFF` | `final` + `invert` | `[invert: u8]` - end of `default` rule | 1 |

#### `.srs` Version Evolution and Auto-Downgrade on Compilation

- **v1**: initial format; for `domain_suffix` without a leading dot, two entries were written into the succinct trie - the exact domain and `PREFIX_LABEL` (`\r`) + `.suffix`.
- **v2**: introduced compact `ROOT_LABEL` (`\n`) for `domain_suffix` without a leading dot (one trie entry instead of two) and `process_path_regex`.
- **v3**: added `network_type`, `network_is_expensive`, `network_is_constrained`.
- **v4**: added `network_interface_address` and `default_interface_address`.
- **v5**: added `package_name_regex`.
- When running `rule-set compile` to `.srs`, the compiler automatically downgrades the container version (`5 -> 4 -> 3 -> 2`) to the minimum version covering the fields actually used in the rules (compatible with `downgradeRuleSetVersion` in sing-box).

---

## 4. `source` JSON Format

The source text rule-set format is a JSON object with two top-level fields:

```json
{
  "version": 3,
  "rules": [
    {
      "domain": ["example.com"],
      "domain_suffix": [".example.org", "cdn.net"],
      "domain_keyword": ["metrics"],
      "domain_regex": ["^ads[0-9]+\\."],
      "ip_cidr": ["198.51.100.0/24", "2001:db8::/32"],
      "port": [443],
      "port_range": ["8000:8080"]
    },
    {
      "type": "logical",
      "mode": "and",
      "rules": [
        { "network": "udp" },
        { "port": 443 }
      ],
      "invert": false
    }
  ]
}
```

### `source` Schema Versions

- The `core-config` validator and compiler accept versions **`1..=5`** (if `version` is missing, `0`, or `> 5`, an error is returned).
- **Versions `1`, `2`, `3`** cover the core standard set of sing-box headless rules (version `1` - basic domain/IP/port/process and Wi-Fi matchers; version `2` - suffix optimization and `process_path_regex`; version `3` - `network_type`, `network_is_expensive`, `network_is_constrained`).
- **Versions `4` and `5`** extend the schema with `network_interface_address`, `default_interface_address` (v4), and `package_name_regex` (v5).
- All list fields (`Listable[T]`) accept both an array (`["a", "b"]`) and a single scalar value (`"a"`). During `rule-set decompile`, single-element arrays collapse into a scalar (sing-box behavior).
- Allowed headless rule fields: `type`, `query_type`, `network`, `domain`, `domain_suffix`, `domain_keyword`, `domain_regex`, `source_ip_cidr`, `ip_cidr`, `source_port`, `source_port_range`, `port`, `port_range`, `process_name`, `process_path`, `process_path_regex`, `package_name`, `package_name_regex`, `network_type`, `network_is_expensive`, `network_is_constrained`, `wifi_ssid`, `wifi_bssid`, `network_interface_address`, `default_interface_address`, `interface_address`, `preferred_by`, `dns_server_address`, `dns_search_domain`, `invert`.

---

## 5. `tachyon-core rule-set` CLI Commands

All subcommands accept a file path or `stdin` / `-` to read from standard input.

| Subcommand | Syntax | Purpose and Behavior |
| --- | --- | --- |
| `compile` | `tachyon-core rule-set compile [-o <out>] [-f srs\|trs\|adblock] <source>` | Compiles JSON `source` (or recompiles `.srs`) into `.srs` (default) or `.trs` (if `-f trs`/`tsr` is given or the output file ends with `.trs`/`.tsr`; with `-f adblock` or auto-detected Adblock/hosts input, builds `.trs`). Performs version auto-downgrade for `.srs`. |
| `decompile` | `tachyon-core rule-set decompile [-o <out>] <binary>` | Decompiles `.srs` (v1..v5) or `.trs` (TSRS v2, exported with `version: 3`) into formatted JSON `source`. By default replaces `.srs`/`.trs`/`.tsr` with `.json`. |
| `match` | `tachyon-core rule-set match [-d <domain>] [-i <ip>] <path> [target]` | Checks whether a domain or IP address matches `.trs` (directly via `mmap`), `.srs`, or `.json`. Accepts a positional second argument (auto-detects IP vs domain). Outputs `[<idx>] match` or `no match`. |
| `convert-adblock` (alias `convert`) | `tachyon-core rule-set convert-adblock <input...> [-o <output.trs> \| --split-tiers <dir>]` | Converts Adblock/hosts filter lists into binary `.trs` (or 4 tier files `adguard-*.trs` when `--split-tiers` is specified). |

### Command Examples

```bash
# Compile JSON -> binary .trs (TSRS v2)
tachyon-core rule-set compile -f trs rules.json -o rules.trs

# Recompile existing .srs -> native .trs (TSRS v2)
tachyon-core rule-set compile geoip-ru.srs -o geoip-ru.trs

# Compile JSON -> compatible .srs (with version auto-downgrade)
tachyon-core rule-set compile rules.json -o rules.srs

# Convert Adblock/hosts filter list -> .trs (TSRS v2)
tachyon-core rule-set convert-adblock filters.txt -o adblock.trs

# Check domain and IP matching via mmap .trs
tachyon-core rule-set match rules.trs --domain api.example.com
tachyon-core rule-set match rules.trs --ip 198.51.100.42

# Decompile .trs back to JSON
tachyon-core rule-set decompile rules.trs -o rules.decoded.json
```

---

## 6. Configuring Rule-Sets and `tachyon-lists` Integration

The prebuilt **`tachyon-lists`** repository (as well as any compatible HTTP/CDN mirrors) publishes precompiled `.trs` (TSRS v2) and `.srs` (SRS v5) binary sets along with incremental patches `<name>.trs.delta` (`TDLT` v1).

### `routing.rulesets` Configuration Fields

In `tachyon/v1` YAML, `routing.rulesets` is configured as a `tag: <spec>` mapping (the map key automatically becomes `tag`, and string shorthand `trs://<name>`, URL, or local path is also supported; Legacy JSON uses the `route.rule_set[]` array).

| Type | Fields |
| --- | --- |
| `inline` | `type`, `tag` (optional when keyed in `rulesets`), `format`, `rules` |
| `local` | `type`, `tag` (optional when keyed in `rulesets`), `format` (`"source"` \| `"binary"` \| `"trs"` \| `"tsr"`), `path`, `mmap` (`bool`), `mode` (`"auto"` \| `"mmap"` \| `"memory"`) |
| `remote` | `type`, `tag` (optional when keyed in `rulesets`), `format`, `url`, `initial_path`, `http_client`, `update_interval` (default `24h`), `download_detour`, `mmap` (`bool`), `delta_update` (`bool`), `cache_interval`, `cache_file`, `mode` |

### Configuration Example with `tachyon-lists`, zero-copy `mmap`, and `delta_update`

```yaml
routing:
  rulesets:
    tunnel-domains: trs://geosite-geolocation-!cn

    geosite-services:
      type: remote
      format: trs
      url: https://raw.githubusercontent.com/Dushnilin/tachyon-lists/main/ruleset/geosite-services.trs
      download_detour: direct
      update_interval: 12h
      mmap: true
      mode: mmap
      delta_update: true
      cache_file: /tmp/tachyon-rulesets/geosite-services.trs

    local-custom:
      type: local
      format: trs
      path: /etc/tachyon-core/custom.trs
      mode: mmap

    inline-corp:
      type: inline
      format: source
      rules:
        - domain_suffix:
            - corp.internal

  rules:
    - "ruleset:tunnel-domains,geosite-services -> egress"
    - "ruleset:local-custom,inline-corp -> direct"
```

On each update:
1. If `delta_update: true` and a local base `.trs` exists, the core requests `<url>.delta` with `X-Base-SHA256` and `If-None-Match` headers.
2. When a valid `TDLT` patch is received, the updated `.trs` is rebuilt, verified against `target_sha256`, atomically written to disk/tmpfs, and attached to the router without restarting connections.
3. If the server does not serve `.delta` (404) or the base hash diverges, it transparently falls back to a standard conditional `GET <url>` with `If-None-Match` (`304 Not Modified` keeps the current set without rewriting).
