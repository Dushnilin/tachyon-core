# `tachyon-core` CLI and Runtime Parameters Reference

> **Language:** [Русский](../../04-api-and-cli/cli-and-runtime.md) · **English**

This document describes the `tachyon-core` (v0.7.7) command-line interface, global and local flags, configuration format auto-detection, exit codes, environment variables, OS signal handling, and logging subsystem.

## General Syntax

```text
tachyon-core [global-flags] <command> [command-flags]
```

Global flags may appear either before or after the command name (for example, `tachyon-core -c config.yaml check` and `tachyon-core check -c config.yaml` are equivalent). Running without a command prints usage help (`help`).

### Global Flags

| Flag | Alternate Form | Description |
|---|---|---|
| `-c <path>` | `--config <path>`, `-c=<path>`, `--config=<path>` | Path to a configuration file (`tachyon/v1` YAML, Clash/Mihomo YAML, or Legacy JSON). Value `-` reads configuration from `stdin`. May be passed multiple times; if a directory is given, all `*.yaml`, `*.yml`, and `*.json` files are loaded in lexicographical order. |
| `-C <dir>` | `--config-directory <dir>`, `-C=<dir>`, `--config-directory=<dir>` | Path to a directory with configuration fragments (`*.yaml`, `*.yml`, `*.json`). Files are sorted lexicographically and merged. May be repeated. |
| `--overlay <path>` | `--overlay=<path>` | Path to a YAML/JSON overlay applied on top of the main configuration (supported in `check`, `run`, `reload-preview`, `desync`). |
| `-D <dir>` | `--directory <dir>`, `--directory=<dir>` | Change the process working directory before executing the command. Affects all relative paths (`cache.db`, local rule-sets, certificates). |
| `--disable-color` | - | Disables ANSI colored output (accepted for compatibility with init scripts). |
| `-v` | `--version` | Prints the engine version (when specified before the command name). |
| `-h` | `--help` | Prints brief help (when specified before the command name). |

### Format Auto-Detection and Merging Multiple Files

When loading configuration (`check`, `run`, `reload-preview`, `reload-plan`, `desync check`), the input format is detected automatically:
1. **`tachyon/v1` YAML** (YAML documents, or JSON containing `schema: "tachyon/v1"` / v1 markers without legacy keys);
2. **Clash/Mihomo YAML** (when Clash-style profile keys such as `mixed-port`/`proxies` are detected, automatically converted via the built-in importer);
3. **Legacy JSON** (`inbounds`, `outbounds`, `route`, `experimental`, etc.).

When more than one file is passed via `-c` and/or `-C`, documents are merged in order:
- objects (mappings) are recursively merged by key;
- arrays (lists) are concatenated (elements from subsequent files are appended);
- on scalar value conflicts, the value from the later file overwrites the earlier one.

When `--overlay` is used, `listeners`, `upstreams`, `sources`, and `servers` arrays match and merge items by `id` (or `tag`), updating matching entries in place and appending new ones.

---

## CLI Commands

| Command | Aliases | Purpose |
|---|---|---|
| `check` | - | Check configuration syntax and schema (`tachyon/v1` YAML, Clash YAML, Legacy JSON) without starting listeners. |
| `run` | - | Validate configuration and start the proxy core with hot-reload support. |
| `reload-plan` | - | Plan a config reload as structured JSON (`-c <old> -n <new>`). |
| `reload-preview` | - | Check whether a new configuration can be applied without dropping connections (`in_place`). |
| `generate` | - | Generate keypairs and self-signed TLS certificates (`reality-keypair`, `tls-keypair`, `wg-keypair`). |
| `rule-set` | - | Compile, decompile, match, and convert AdBlock/hosts lists into rule-sets (`.srs` / `.trs`). |
| `subscription` | `sub` | Fetch, parse, decrypt, and benchmark subscription nodes, and print device HWID. |
| `probe-tls` | - | Test TCP + TLS handshake and HTTP request with selectable uTLS fingerprint and interface/mark binding. |
| `desync` | - | Probe, diagnose network path, calibrate TTL, list recipes, and validate packet desynchronization config. |
| `inspect` | - | Network path analyzer, protocol suitability probes, live capture watcher, diff, and RAM check (`audit`, `protocols`, `watch`, `diff`, `ram-check`). |
| `fptn` | - | Decode `fptn:` / `fptnb:` tokens into JSON. |
| `version` | `-v`, `--version` | Print version (`tachyon-core 0.7.7`) or build capabilities JSON (`--json`). |
| `help` | `-h`, `--help` | Print command help. |

---

### `run`

Starts the engine with the specified configuration. Full configuration validation runs before opening ports and interfaces; warnings about deprecated fields are written to `stderr` prefixed with `[WARN]`.

```bash
tachyon-core run -c /etc/tachyon-core/config.yaml -D /usr/share/tachyon-core
tachyon-core run -c /etc/tachyon-core/config.yaml --overlay /tmp/tachyon-runtime.yaml
tachyon-core -D /etc/tachyon-core -C /etc/tachyon-core/conf.d run
```

Startup behavior:
- On Linux and Android, the process automatically raises the soft open file descriptor limit (`RLIMIT_NOFILE`) at startup to `min(rlim_max, 65535)`.
- Tokio runtime parameters (number of worker threads and blocking thread pool) are automatically calculated from the hardware profile (available CPUs, cgroup quotas, available RAM). With a single worker (`workers == 1`), the single-threaded `current_thread` scheduler is used; with `workers > 1`, `multi_thread` is used.
- On Unix systems, handlers for `SIGHUP` (configuration reload), `SIGTERM`, and `SIGINT` (graceful shutdown) are active.

---

### `check`

Validates one or more configuration files (or `stdin` via `-c -`) for YAML/JSON syntax, `tachyon/v1` or Legacy JSON schema, identifier/tag references, `env://`/`file://`/`secret://` secret resolution, and expansion of `subscription` and `fptn` blocks.

```bash
tachyon-core check -c /etc/tachyon-core/config.yaml
tachyon-core check -c /etc/tachyon-core/config.yaml --overlay /tmp/override.yaml
tachyon-core check -C /etc/tachyon-core/conf.d
cat config.yaml | tachyon-core check -c -
```

Exits with code `0` and no `stdout` output on success. On error, prints a diagnostic message to `stderr` (with line and column info for `tachyon/v1` YAML) and exits with code `1`.

---

### `version`

Prints the engine identification string and current version (or JSON with build profile and enabled modules when `--json` is passed):

```bash
tachyon-core version
# tachyon-core 0.7.7

tachyon-core version --json
# {"version":"0.7.7","edition":"full","server_inbounds":true,"router_inbounds":true,"clash_api":true,"inspect":true}
```

---

### `reload-plan`

Compares the current and candidate configurations without starting a runtime and outputs a structured JSON reload plan. Control Plane sections (`meta`, `router`, `devices`, `policies`, `panel`, `telegram`, `desktop`, `x-*`) are stripped before computing digests, so Control Plane-only edits produce `mode: "noop"`.

```bash
tachyon-core reload-plan -c /etc/tachyon-core/config.yaml -n /tmp/config.new.yaml
```

| Flag | Description |
|---|---|
| `-c <old>`, `--config <old>` | Currently active configuration file (required). |
| `-n <new>`, `--new <new>` | Candidate configuration file (required). |
| `-h`, `--help` | Show command help. |

Output format (`stdout`):

```json
{
  "mode": "in_place",
  "in_place": true,
  "reasons": [],
  "changed_sections": ["outbounds", "route"],
  "direct_proxy_changed": false,
  "current_digest": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  "candidate_digest": "8f434346648f6b96df89dda901c5176b10a6d83961dd3c1ac88b59b2dc327aa4",
  "changed": true
}
```

`mode` is one of `noop`, `in_place`, or `restart_required`. `reasons` lists the Data Plane sections requiring a cold reload (`inbounds`, `clash_api`, `cache_file`, `ntp`).

---

### `reload-preview`

Compares the current and candidate configurations and reports in JSON whether hot reload is possible without stopping inbound listeners (`in_place: true`) or whether listeners must be recreated (`in_place: false`). Unlike `reload-plan`, the candidate accepts `-c`, `-C`, and `--overlay`.

```bash
tachyon-core reload-preview --current /etc/tachyon-core/config.yaml /tmp/config.new.yaml
tachyon-core reload-preview --current=/etc/tachyon-core/config.yaml -c /tmp/config.new.yaml --overlay /tmp/override.yaml
```

| Flag / Argument | Description |
|---|---|
| `--current <file>`, `--current=<file>` | Required path to the currently active configuration. |
| `<file>` or `-c`/`-C`/`--overlay` | Candidate configuration (supports a single bare path or standard loader flags). |

Output format (`stdout`):

```json
{
  "mode": "in_place",
  "changed": true,
  "in_place": true,
  "current_digest": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  "candidate_digest": "8f434346648f6b96df89dda901c5176b10a6d83961dd3c1ac88b59b2dc327aa4"
}
```

`current_digest` and `candidate_digest` are SHA-256 digests of the compiled Data Plane representation (64 hex characters).

Conditions for `in_place: true`:
- `api` (`experimental.clash_api`), `state` (`experimental.cache_file`), and `system.ntp` (`ntp`) did not change.
- `listeners` (`inbounds`) membership and parameters did not change, with three exceptions supported on the fly:
  1. adding, modifying, or removing the dynamic listener with id/tag `direct-proxy-in` (`mixed`, `socks`, `http` types);
  2. changing the non-empty `users` list on `vless`, `trojan`, `vmess`, `hysteria2`, `tuic`, `anytls` listeners;
  3. updating standard TLS certificate/key fields (`certificate`, `certificate_path`, `key`, `key_path`) on non-REALITY TLS listeners.

Changes to `upstreams` (`outbounds` and `endpoints`), `routing` (`route`), `dns`, `sources`, `log.level`, and `log.disabled` are applied in `in_place` mode.

---

### `generate`

Generates keypairs and self-signed certificates using the OS cryptographic RNG (`OsRng`).

```bash
tachyon-core generate <subcommand> [options]
```

| Subcommand | Arguments / Flags | Output Format |
|---|---|---|
| `reality-keypair` | - | X25519 keypair in unpadded URL-safe Base64 (`PrivateKey:` and `PublicKey:`). |
| `tls-keypair` | `[server_name]` (default `localhost`), `-m`/`--months <N>` (default `12`) | Private key and self-signed X.509 certificate in PEM format. |
| `wg-keypair` | - | Clamped Curve25519 keypair for WireGuard/AmneziaWG in standard Base64 (`PrivateKey:` and `PublicKey:`). |

Examples:

```bash
tachyon-core generate reality-keypair
tachyon-core generate tls-keypair example.com --months 24
tachyon-core generate wg-keypair
```

---

### `rule-set`

Tools for working with rule-sets in text (`.json`), binary sing-box (`.srs`), AdBlock/hosts, and `tachyon-core` zero-copy mmap (`.trs` / TSRS) formats. For format details, see [Rule-Set Formats](../03-protocols-and-formats/ruleset-formats.md).

In all subcommands, `-` or `stdin` can be passed instead of a file path to read from standard input.

| Subcommand | Syntax | Description |
|---|---|---|
| `compile` | `rule-set compile [flags] <source-path>` | Compiles JSON (or re-encodes `.srs`, or AdBlock/hosts lists when `-f trs`/`-f adblock` or `-o *.trs` is used) into `.srs` or `.trs`. |
| `decompile` | `rule-set decompile [flags] <binary-path>` | Decompiles `.srs` or `.trs` into formatted JSON (single-element arrays collapse into scalars). |
| `match` | `rule-set match [flags] <rule-set-path> [target]` | Checks whether a domain or IP address matches rules in JSON, `.srs`, or `.trs`. |
| `convert-adblock` (`convert`) | `rule-set convert-adblock <input...> [flags]` | Converts one or more AdGuard/AdBlock/hosts lists into `.trs` (or 4 tiered `.trs` files via `--split-tiers`). |

`rule-set` subcommand flags:

| Flag | Subcommands | Description |
|---|---|---|
| `-o <path>`, `--output <path>` | `compile`, `decompile`, `convert-adblock` | Output file path. Defaults to replacing `.json`/`.srs` with `.srs` (or `.trs`) for `compile`, `.srs`/`.trs`/`.tsr` with `.json` for `decompile`, and `.txt`/`.hosts`/`.adblock`/`.json` with `.trs` for `convert-adblock`. |
| `-f <fmt>`, `--format <fmt>` | `compile` | Target compilation format: `trs` / `tsr` (zero-copy `mmap`), `adblock` / `hosts` (force AdBlock/hosts compilation to `.trs`), or `srs` (default). `.trs` is also selected automatically if `-o` ends with `.trs` or `.tsr`. |
| `--split-tiers <dir>` | `convert-adblock` | Writes up to 4 separate rule-sets into the directory: `adguard-allow-important.trs`, `adguard-block-important.trs`, `adguard-allow.trs`, `adguard-block.trs`. |
| `-d <domain>`, `--domain <domain>` | `match` | Domain name to test (case-insensitive matching). |
| `-i <ip>`, `--ip <ip>` | `match` | IPv4 or IPv6 address to test. |

Examples:

```bash
# Compile to zero-copy .trs from .json or existing .srs
tachyon-core rule-set compile -f trs -o /tmp/geo.trs rules.json
tachyon-core rule-set compile -o /tmp/geo.trs geosite.srs

# Compile to standard .srs
tachyon-core rule-set compile -o rules.srs rules.json

# Convert AdBlock/hosts to .trs (single file or 4 priority tiers)
tachyon-core rule-set convert-adblock filters.txt -o /tmp/adguard.trs
tachyon-core rule-set convert-adblock filters.txt --split-tiers /tmp/adguard-tiers

# Decompile .trs or .srs back to JSON
tachyon-core rule-set decompile -o rules.json /tmp/geo.trs

# Test domain or IP (argument can be positional or via -d / -i)
tachyon-core rule-set match /tmp/geo.trs example.com
tachyon-core rule-set match --ip 192.168.1.10 rules.srs
```

For `.trs` files, `rule-set match` opens the file via zero-copy `mmap` and outputs `[0] match` or `no match`. For JSON and `.srs`, the indices of all matching rules are printed (`[0] match`, `[3] match`, ...).

---

### `subscription` (alias `sub`)

Fetches subscriptions with adaptive `User-Agent` probing, parses supported formats (URI lists, Base64, Xray JSON, sing-box JSON, Clash YAML, SIP008, FPTN), decrypts protected links, benchmarks nodes, and inspects device HWID.

#### `subscription fetch`

```bash
tachyon-core subscription fetch <url> [flags]
```

| Flag | Description |
|---|---|
| `--ua <ua>`, `--user-agent <ua>` | Force a `User-Agent` header (disables automatic profile probing). |
| `--hwid [id]`, `--hwid=<id\|true\|false>` | Enable sending HWID headers (enabled by default) or specify an explicit identifier. |
| `--no-hwid` | Disable sending HWID headers. |
| `-k`, `--insecure` | Skip TLS certificate verification for the subscription server. |
| `-x <url>`, `--proxy <url>` | Perform the HTTP request through the specified proxy (e.g., `socks5://127.0.0.1:2080`). |
| `-H "Key: Value"`, `--header "Key: Value"` | Add an arbitrary HTTP header (repeatable). |
| `-f <fmt>`, `--format <fmt>` | Output format: `outbounds` (default: JSON array of outbounds), `links` (line-by-line URIs), `raw` (raw response body), `full` / `json` (full object with `user_agent`, `user_info`, `metadata`, `primary_tags`, `raw_body`, `outbounds`). |
| `-o <file>`, `--output <file>` | Write output to a file instead of `stdout`. |

#### `subscription parse`

Parses a subscription from a file, `stdin` (`-`), or a directly passed URI.

```bash
tachyon-core subscription parse [<file>|-|<uri>] [flags]
```

| Flag | Description |
|---|---|
| `-c <file>`, `--config <file>` | Alternate way to specify the input file. |
| `--headers <file>` | File with saved HTTP response headers (one `Key: Value` pair per line; also used to synthesize WireGuard profiles from headers). |
| `-H "Key: Value"`, `--header "Key: Value"` | Pass an individual HTTP response header. |
| `--hwid <id>` | Explicit HWID for content decryption. |
| `-f <fmt>`, `--format <fmt>` | Output format: `outbounds` (default), `links`, `full` / `json`, `raw` / `url` (prints only the decrypted/unwrapped content). |
| `-o <file>`, `--output <file>` | Write output to a file instead of `stdout`. |

#### `subscription decrypt`

Decrypts an encrypted link or subscription response body and prints the result to `stdout`.

```bash
tachyon-core subscription decrypt [<link>|<file>|-] [--hwid <id>] [--url <source-url>] [--tag <encrypt-tag>]
```

| Flag | Description |
|---|---|
| `--hwid <id>` | Candidate HWID key for decryption. |
| `--url <url>` | Source subscription URL (used for response body decryption). |
| `--tag <tag>`, `--encrypt-tag <tag>` | Encryption tag from the subscription server response headers. |

#### `subscription benchmark` (aliases `profile`, `bench`)

Tests subscription nodes over real traffic measuring latency and download speed, and outputs a table or JSON report:

```bash
tachyon-core subscription benchmark [<url>|<file>|-] [flags]
```

Also accepts remote fetch flags (`--ua`, `--hwid`, `--no-hwid`, `-k`/`--insecure`, `-x`/`--proxy`, `-H`/`--header`, `-c`/`--config`).

| Flag | Default | Description |
|---|---|---|
| `--url <probe>` | `https://www.gstatic.com/generate_204` | Probe URL for latency measurement. |
| `--rounds <n>` | Internal profile | Number of latency measurement rounds per node. |
| `--timeout <ms>` | Internal profile | Timeout per probe in milliseconds. |
| `--concurrency <n>` | Internal profile | Maximum number of concurrently tested nodes. |
| `--download-url <url>` | - | Test file URL for download speed measurement. |
| `--download-bytes <n>` | - | Byte limit to download during speed testing. |
| `--top <n>` | - | Limit output to the top `N` nodes. |
| `--filter <s>` | - | Filter nodes by name. |
| `-f`, `--format <table\|json>` | `table` | Report format (`table` or `json`). |
| `-o <file>`, `--output <file>` | `stdout` | Save report to a file. |

#### `subscription hwid`

Prints a JSON object with automatically detected device identification headers:

```bash
tachyon-core subscription hwid
```

```json
{
  "X-HWID": "a1b2-c3d4-e5f6-7890",
  "X-Device-OS": "OpenWrt",
  "X-Ver-OS": "24.10.0",
  "X-Device-Model": "Xiaomi Mi Router AX3000T"
}
```

---

### `probe-tls`

Diagnostic check of a TCP + TLS handshake (with a given uTLS profile) and optional HTTP GET request; on a router, can go directly out over WAN via `--routing-mark` / `--bind-interface` without looping through TUN/TProxy:

```bash
tachyon-core probe-tls <host[:port]> [options]
```

| Flag | Default | Description |
|---|---|---|
| `--ip <addr>` | DNS resolution | Explicit target IP address. |
| `--sni <sni>` | `<host>` | SNI value in ClientHello. |
| `-p`, `--port <port>` | `443` (or from `host:port`) | Target TCP port. |
| `--fingerprint <fp>`, `--fp <fp>` | `chrome` | uTLS profile (`chrome`, `firefox`, `safari`, `none`, etc.). |
| `--alpn <list>` | - | Comma-separated ALPN list (e.g., `h2,http/1.1`). |
| `--min-version <1.2\|1.3>` | - | Minimum TLS version. |
| `--max-version <1.2\|1.3>` | - | Maximum TLS version. |
| `--timeout-ms <ms>` | `5000` | Operation timeout in milliseconds. |
| `--http-get <path>` | - | Execute HTTP GET on the given path after the TLS handshake. |
| `--routing-mark <mark>` | - | Linux routing mark (`SO_MARK`, dec or `0x...`). |
| `--bind-interface <iface>` | - | Bind socket to an outgoing interface (`SO_BINDTODEVICE`). |
| `-f`, `--format <text\|json>` | `text` | Result output format. |

---

### `desync`

CLI for network path diagnostics and testing adaptive packet desynchronization parameters.

```bash
tachyon-core desync <subcommand> [options]
```

| Subcommand | Purpose |
|---|---|
| `probe <host[:port]>` | Verify adaptive TCP/TLS/QUIC desync against a target (`--ip`, `-p`/`--port`, `--sweep`, `--max-recipes`, `--recipe <id>`, `--192k`, `--verify-bytes <n>`, `--pq-hello`, `--tls12`, `--quic`, `--path`, `--method`, `--timeout-ms`). |
| `diagnose <host[:port]>` | Diagnose path filtering, TLS/QUIC reachability, and TTL boundary. |
| `ttl <host[:port]>` | Calibrate working TTL hop range (`--binary` for binary search). |
| `recipes` | List built-in adaptive desync recipes. |
| `check -c <config>` | Validate config and summarize configured `desync` upstreams/outbounds. |

Common `desync` options: `-c`/`--config <path>`, `-C`/`--config-directory <dir>`, `--overlay <path>`, `--outbound <tag>`, `--routing-mark <mark>`, `--bind-interface <iface>`, `-f`/`--format <text|json>`.

---

### `inspect`

Built-in network path analyzer, adaptive segmentation solver, and protocol suitability tool (included when compiled with the `inspect` Cargo feature, enabled in standard releases).

```bash
tachyon-core inspect <subcommand> [options]
```

| Subcommand | Purpose |
|---|---|
| `audit [TARGETS...] [OPTIONS]` | Test a list of domains/rule-sets (`--trs`, `--srs`, `--list`, `--port`, `--limit`, `--all`, `--concurrency`, `--routing-mark`, `--iface`, `--ipv4-only`/`--ipv6-only`, `--no-quic`, `--brute`, `--max-attempts`, `--confirm-runs`, `--pace-ms`, `--verify-kb`, `--probe-protocols`/`--no-proto-probe`, `--show-ok`, `--format yaml\|json`, `--out FILE`, `--min-ram-mb MB`). |
| `protocols [OPTIONS]` | Active protocol suitability matrix and delivery probability ranking (`--routing-mark`, `--iface`, `--ipv4-only`/`--ipv6-only`, `--format yaml\|json`, `--out FILE`, `--min-ram-mb MB`). |
| `watch [OPTIONS]` | Observe traffic anomalies on an interface (`--iface DEV`, `--trs FILE`, `--srs FILE`, `--list FILE`, `--duration SECS`, `--max-events N`, `--pcap FILE`, `--format yaml\|json`, `--out FILE`). |
| `diff <BEFORE.yaml> <AFTER.yaml>` | Compare two `inspect` reports. |
| `ram-check [--min-ram-mb 20]` | Check available free Linux RAM (`MemAvailable`). |

---

### `fptn`

Decodes an `fptn:` (Base64) or `fptnb:` (Brotli + Base64) access token into structured JSON.

```bash
tachyon-core fptn decode "fptn:..."
```

---

## Exit Codes

| Code | Meaning |
|---|---|
| `0` | Command succeeded, or `run` terminated cleanly on `SIGTERM` / `SIGINT`. |
| `1` | CLI argument error, failure to change directory (`-D`), configuration validation error (`check`/`run`), listener startup failure, or failed rollback after a critical reload error. |
| `2` | `inspect` argument parsing error (or invoking `inspect` when built without the `inspect` feature). |
| `3` | `--min-ram-mb` memory guard triggered in `inspect`. |

---

## Environment Variables

The engine automatically adapts buffer, window, and pool sizes to the system hardware profile (see [Memory and Hardware Adaptation](../01-architecture/memory-and-hardware.md)). Where needed, parameters can be overridden with the following environment variables:

### Runtime, Memory, and Scheduler

| Variable | Allowed Values | Default | Purpose |
|---|---|---|---|
| `TACHYON_WORKERS` | Integer `>= 1` | Auto (`min(allowed_cpus, cgroup_quota, total_ram_mb / 48)`) | Number of Tokio worker threads. Value `1` enables the single-threaded `current_thread` runtime. In the embedded iOS C ABI without this variable, workers are capped at `2`. |
| `TACHYON_RAM_MB` | Integer `16..=1048576` | Auto (`/proc/meminfo`, cgroup, `sysctl`, `GlobalMemoryStatusEx`) | Forces the device RAM size in MiB used for calculating buffer profiles and limits. |
| `TACHYON_MEMLIMIT_MB` | Number (MiB) or suffixed string (`64MB`, `70MiB`, `1GiB`, bytes, `off`) | Unset | Process RSS limit for the memory pressure subsystem (takes precedence over `GOMEMLIMIT`). |
| `GOMEMLIMIT` | Same as `TACHYON_MEMLIMIT_MB` (bare numbers are bytes) | Unset | Supported for compatibility with OpenWrt init scripts and containers. |
| `TACHYON_LINK_MBPS` | Integer `1..=100000` | Auto (`/sys/class/net/*/speed`, `ethtool`, else `1000`) | Network link speed in Mbit/s for BDP and H2/QUIC window sizing. |
| `TACHYON_RTT_MS` | Integer `1..=1000` | `20` (link `< 1 Gbit/s`) or `2` (`>= 1 Gbit/s`) | Estimated RTT in milliseconds for the BDP formula. |

### Buffers, Transport, and Cryptography

| Variable | Allowed Values | Default | Purpose |
|---|---|---|---|
| `TACHYON_RELAY_BUF` | Integer `4096..=1048576` (bytes) | `65536` when RAM `< 96 MiB`, else `122880` (120 KiB) | Copy buffer size for stream relaying. |
| `TACHYON_RELAY_QUANTUM_KIB` | Integer `>= 0` (KiB) | `4 * relay_buf` (buffered) / `4096` (Linux `splice`) | Data volume per direction before yielding to the opposite direction. `0` disables forced yielding. |
| `TACHYON_SMOL_TCP_BUF` | Integer `64..=4096` (KiB, rounded to power of two) | Auto `64..=256 KiB` by RAM size | TCP buffer size (advertised window) of the `smoltcp` userspace stack for TUN/WireGuard. |
| `TACHYON_VMESS_BATCH` | Integer `>= 4096` (bytes) | `min(relay_buf_size, 262144)` | VMess frame write batch size (also sets message size when carried over gRPC). |
| `TACHYON_AF_ALG` | `0`/`off`, `1`/`on`/`force` | Auto-calibrated | Controls the Linux kernel `AF_ALG` crypto interface for AES-GCM and ChaCha20-Poly1305. When hardware SIMD (`AES-NI`/`ARMv8` for AES-GCM, `AVX2`/`NEON` for ChaCha) is present, auto-calibration picks the userspace path; `1`/`on`/`force` forces `AF_ALG`. |
| `TACHYON_CRYPTO_CACHE` | `on`, `mock`/`readonly`/`ro`, `off`/`0`/`false`/`no` | `on` | Controls the crypto benchmark cache (`/tmp/tachyon-core/crypto_profile.json`): `mock`/`ro` reads an existing entry without persisting new measurements, `off` bypasses the cache completely. |
| `TACHYON_TCP_CONGESTION` | Linux algorithm name (`bbr`, `cubic`, ...) | System default | Sets the `TCP_CONGESTION` socket option on outgoing TCP connections (Linux only). |
| `TACHYON_WG_USERSPACE` | Any value (presence of variable) | Unset | Forces the userspace WireGuard stack instead of the kernel path. |

### Rule-Sets, TUN, Subscriptions, and Diagnostics

| Variable | Allowed Values | Default | Purpose |
|---|---|---|---|
| `TACHYON_RULESET_SOFT_START` | `0` / `false` / `no` (off), anything else (on) | Enabled (`1`) | Soft-start for remote rule-sets: when the network is unavailable at startup, the engine does not error out, instead starting with an empty set and loading it in the background. |
| `TACHYON_TUN_FD` | Integer `>= 0` | Unset | Fallback way to pass an open TUN file descriptor (Linux, Android, macOS, iOS) when `fd` is not set in the `tun` listener config. |
| `TACHYON_HWID` | Any non-empty string | Auto (from MAC and device model) | Overrides the `X-HWID` header value when fetching subscriptions. |
| `TACHYON_DEVICE_MODEL` | Any non-empty string | Auto (`/tmp/sysinfo/model`, device-tree, DMI) | Overrides the `X-Device-Model` header value. |
| `TACHYON_SUBSCRIPTION_HWID` | Any non-empty string | Unset | Additional candidate HWID key when decrypting encrypted subscriptions. |
| `TACHYON_ALLOCSTAT` | Any value (presence of variable) | Unset | Enables per-second heap stats dump to `/tmp/tachyon-allocstat.txt`. Works only in diagnostic builds with Cargo feature `allocstat` (not compiled into release binaries). |

---

## OS Signal Handling

On Unix platforms (Linux, OpenWrt, macOS), the `run` command installs signal handlers:

| Signal | Behavior |
|---|---|
| `SIGHUP` | Hot configuration reload without stopping the process. |
| `SIGTERM` | Graceful shutdown. |
| `SIGINT` | Graceful shutdown (same as `SIGTERM` and `Ctrl+C` on Windows). |

### `SIGHUP` Reload Algorithm

1. The engine re-reads the configuration from the same `-c`/`-C`/`--overlay` paths it was launched with.
2. Full schema validation and compilation to runtime IR run. On read, parse, or validation error, the currently running configuration is untouched and the error is logged.
3. In-place reload eligibility (`can_reload_in_place`) is checked:
   - **Zero-downtime update (`in_place`)**: the new router, DNS service, endpoints, and remote rule-sets are built and validated ahead of time; on success, state is swapped atomically, active TCP/UDP connections are preserved, and DNS and FakeIP caches migrate to the new instance.
   - **Listener restart (cold reload)**: if `listeners` (`inbounds`), `api` (`experimental.clash_api`), `state` (`experimental.cache_file`), or `system.ntp` (`ntp`) changed, the engine waits for all TCP/UDP/QUIC sockets to close (`shutdown_wait`), then starts the new configuration. If the new configuration fails to start, the engine automatically rolls back to the previous working configuration. If neither the new nor the previous configuration can start, the process exits with code `1` so the service manager (`procd`/`systemd`) restarts the service.

### Graceful Shutdown Algorithm (`SIGTERM` / `SIGINT`)

1. Background tasks for listeners, probes, and endpoints are cancelled; QUIC endpoints receive a close frame.
2. Accumulated device counters and dirty `cache.db` buckets are flushed to disk, and the cache lock file is released.
3. The engine waits for all UDP and QUIC sockets to actually close (with periodic watchdog warnings every 20 s if any socket remains held).
4. The Tokio runtime shuts down with a 250 ms timeout for blocking threads so the process does not delay service restarts.

---

## Logging

> **Important:** the `RUST_LOG` environment variable is **not used** in `tachyon-core` and has no effect on output. The engine does not use `env_logger` or `tracing_subscriber` log filtering.

All logging parameters are configured exclusively in the `log` section of the configuration (see [Configuration Schema Overview](../02-config/schema-overview.md)):

```yaml
schema: tachyon/v1
log:
  disabled: false
  level: info
  output: /tmp/tachyon-core/tachyon-core.log
  timestamp: true
```

| `log` Field | Values | Default | Description |
|---|---|---|---|
| `disabled` | `true` / `false` | `false` | Completely disables log writing (the level can be re-enabled via `PATCH /configs` or reload). |
| `level` | `trace`, `debug`, `info`, `warn` (or `warning`), `error` (or `fatal`) | `info` | Minimum severity level of logged messages. |
| `output` | `""`, `stderr`, `stdout`, or file path | `stderr` | Output destination. Specifying a file path disables console output. On OpenWrt routers, the standard path is `/tmp/tachyon-core/tachyon-core.log` (on `tmpfs`). |
| `timestamp` | `true` / `false` | `false` | Prepends local timestamp `YYYY-MM-DD HH:MM:SS` before the log level. |

Logging subsystem features:
- **Disk/tmpfs overflow protection**: file size is tracked during writes; once it exceeds `2 MiB`, the file is automatically truncated to `0` bytes and writing resumes from the beginning.
- **In-memory ring buffer**: recent entries (`256` on `<= 64 MiB` RAM, `512` on `65-256 MiB`, `1024` on `> 256 MiB`) are retained in memory and exposed via the streaming `GET /logs` endpoint (HTTP chunked / WebSocket) and via `GET /tachyon/logs/recent`.
- **Runtime level changes without restart**: `log.level` can be changed on the fly via `PATCH /configs` (including a temporary elevation with automatic revert via `ttl_sec` from 5 to 300 seconds) or via `SIGHUP` / `PUT /configs`. Changing `log.output` requires a process restart.
