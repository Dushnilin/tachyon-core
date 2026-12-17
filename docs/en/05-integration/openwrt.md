# Integrating `tachyon-core` on OpenWrt

> **Language:** [Русский](../../05-integration/openwrt.md) · **English**

This guide covers installation, `procd` service configuration, `nftables` and eBPF integration (`tproxy`, `ebpf`, and `tun` modes), NAND/NOR flash memory protection, and operating `tachyon-core` (v0.7.7) on OpenWrt 23.05, 24.10, 25.x, and SNAPSHOT. Both native `tachyon/v1` YAML, Clash/Mihomo YAML, and Legacy JSON are supported.

## Selecting a Package for the Router Architecture

Determine the device architecture with:

```sh
uname -m
cat /etc/openwrt_release
```

| OpenWrt Architecture | Release Artifact | Rust Target Triple | Notes |
|---|---|---|---|
| `aarch64_cortex-a53`, `aarch64_generic` | `tachyon-core-aarch64-v0.7.7.{ipk,apk}` | `aarch64-unknown-linux-musl` | ARMv8 AES/PMULL/NEON (runtime dispatch) |
| `arm_cortex-a7*`, `arm_cortex-a9*` | `tachyon-core-armv7-v0.7.7.{ipk,apk}` | `armv7-unknown-linux-musleabihf` | ARMv7 hard-float (`vfpv3-d16`) |
| `arm_arm1176jzf-s_vfp`, ARMv6 | `tachyon-core-armv6-v0.7.7.{ipk,apk}` | `arm-unknown-linux-musleabi` | ARMv6 soft-float |
| `mipsel_24kc`, `mipsel_74kc` | `tachyon-core-mipsel-v0.7.7.{ipk,apk}` | `mipsel-unknown-linux-musl` | MIPS32r2 little-endian, soft-float (no hardware FPU) |
| `mips_24kc` | `tachyon-core-mips-v0.7.7.{ipk,apk}` | `mips-unknown-linux-musl` | MIPS32r2 big-endian, soft-float (no hardware FPU) |
| `x86_64` | `tachyon-core-x86_64-v0.7.7.{ipk,apk}` | `x86_64-unknown-linux-musl` | Baseline `x86-64` (J1900/J4125/N100/VM) + CPUID dispatch |
| `i386_pentium4` | `tachyon-core-i386_pentium4-v0.7.7.{ipk,apk}` | `i686-unknown-linux-musl` | 32-bit x86 with SSE2 |
| `riscv64_riscv64` | `tachyon-core-riscv64-v0.7.7.{ipk,apk}` | `riscv64gc-unknown-linux-musl` | RISC-V 64-bit GC |

The `mips` and `mipsel` builds are compiled strictly with software floating-point arithmetic (`+soft-float`, `mips32r2`), preventing `SIGILL` crashes (exit code 132) on `ath79` and `ramips` routers (`24Kc` / `24KEc` / `1004Kc`) without a hardware FPU.

---

## Package Installation (`.ipk` and `.apk`)

Prebuilt `.ipk` and `.apk` packages contain a statically linked musl binary with embedded WebPKI root certificates and declare no strict `Depends` entries, so they can even be installed offline. Kernel modules for transparent interception (`tproxy`/`tun`) are installed separately from the OpenWrt repository.

### OpenWrt 23.05 / 24.10 (`opkg`)

```sh
opkg update
opkg install kmod-nft-tproxy kmod-tun ip-full
opkg install /tmp/tachyon-core-aarch64-v0.7.7.ipk
```

### OpenWrt 25.x / SNAPSHOT (`apk`)

```sh
apk update
apk add kmod-nft-tproxy kmod-tun ip-full
apk add --allow-untrusted /tmp/tachyon-core-aarch64-v0.7.7.apk
```

### Installed Files

| Path | Purpose |
|---|---|
| `/usr/bin/tachyon-core` | Static core executable |
| `/etc/init.d/tachyon-core` | `procd` service script |
| `/etc/config/tachyon-core` | UCI configuration |
| `/etc/tachyon-core/config.yaml` | Primary `tachyon/v1` YAML configuration (`config.yml` and Legacy `config.json` are also supported) |

> **Lightweight `_light` packages:** for routers with limited flash storage (for example, 16-32 MiB SPI-NOR), `tachyon-core-<arch>-v0.7.7_light.{ipk,apk}` packages are published using the `light` build profile (essential client and server protocols without rarely used components). See [Operations and Resource Sizing](../04-api-and-cli/operations-and-sizing.md).

After installation, the `postinst` script disables standalone autostart of `/etc/init.d/tachyon-core` so it does not conflict with external orchestrators (when they manage the core lifecycle). For standalone operation, enable the service explicitly via UCI (see below).

---

## `procd` and UCI Configuration

File `/etc/config/tachyon-core`:

```text
config tachyon-core 'main'
	option enabled '1'
	option user 'root'
	option conffile '/etc/tachyon-core/config.yaml'
	option workdir '/usr/share/tachyon-core'
	option log_stderr '1'
```

| UCI Option | Default | Description |
|---|---|---|
| `enabled` | `0` | `1`: allow the service to start. |
| `conffile` (or `config_file`) | `/etc/tachyon-core/config.json` | Path to configuration (`config.yaml`, `config.yml`, `config.json`, or a directory of fragments). If the default JSON path is missing, the init script automatically searches for `/etc/tachyon-core/config.yaml`, `/etc/tachyon-core/config.yml`, `/tmp/tachyon-core/config.json`, and `.bak` backups. |
| `workdir` | `/usr/share/tachyon-core` | Working directory (`-D`). |
| `log_stderr` | `1` | Redirect process `stderr` to the OpenWrt system log (`logread`). |

What `/etc/init.d/tachyon-core` does at startup:
1. Creates `/dev/net/tun` if missing and loads the `tun` and `inet_diag` kernel modules.
2. Runs a pre-flight validation `tachyon-core check -c "$config_file" -D "$working_directory"`. On failure, automatically falls back to `/etc/tachyon-core/config.json.bak` if it passes `check`.
3. Starts the instance under `procd` with the following parameters:
   - `limits core="0"`, `limits nofile="65535 65535"`;
   - `env TACHYON_RULESET_SOFT_START="1" TACHYON_WORKERS="<CPU count>"`;
   - `oom_score_adj -500`, `term_timeout 15`, `respawn 3600 5 5`.

Enabling and starting the standalone service:

```sh
uci set tachyon-core.main.enabled='1'
uci commit tachyon-core
/etc/init.d/tachyon-core enable
/etc/init.d/tachyon-core start
```

---

## `nftables`, eBPF, and Kernel Routing Setup

### Option 1: Transparent Proxying with `tproxy` (IPv4 + IPv6, TCP + UDP)

Recommended mode for OpenWrt routers: handles both TCP and UDP without creating a virtual L3 interface or copying packets through TUN (see the full example in [01-openwrt-tproxy-router.yaml](../../06-examples/01-openwrt-tproxy-router.yaml)). Requires the `kmod-nft-tproxy` and `ip-full` packages.

#### 1. `tachyon-core` Configuration (Snippet)

All outbound sockets must be marked via `routing.default_mark` (for example, `255` = `0xff`, or per upstream via `routing_mark: 255` on Linux) so the core's own traffic does not loop back into the `tproxy` rule:

```yaml
schema: tachyon/v1

listeners:
  - id: tproxy-in
    type: tproxy
    listen: "[::]:7895"
    network: tcp,udp
    udp_timeout: 5m

upstreams:
  - id: direct
    type: direct
  - id: proxy
    type: vless
    server: edge.example.com:443
    uuid: 00000000-0000-4000-8000-000000000000

routing:
  default_mark: 255
  default: proxy
```

#### 2. Policy Routing (`ip rule` / `ip route`)

Route packets marked by `nftables` (`fwmark 0x1`) to local routing table `100` on interface `lo`:

```sh
# IPv4
ip rule add fwmark 0x1 lookup 100 pref 100
ip route add local 0.0.0.0/0 dev lo table 100

# IPv6 (when IPv6 is enabled on LAN)
ip -6 rule add fwmark 0x1 lookup 100 pref 100
ip -6 route add local ::/0 dev lo table 100
```

#### 3. `nftables` Table (`/etc/nftables.d/90-tachyon-tproxy.nft`)

```nft
table inet tachyon_tproxy {
    set bypass_v4 {
        type ipv4_addr
        flags interval
        elements = {
            0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8,
            169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16,
            224.0.0.0/4, 240.0.0.0/4
        }
    }

    set bypass_v6 {
        type ipv6_addr
        flags interval
        elements = {
            ::/128, ::1/128, fe80::/10, fc00::/7, ff00::/8
        }
    }

    chain prerouting {
        type filter hook prerouting priority mangle; policy accept;

        # Pass through already established transparent sockets
        meta l4proto { tcp, udp } socket transparent 1 meta mark set 0x1 accept

        # Do not intercept local/private addresses or core's own traffic
        meta mark 0xff return
        iifname "lo" return
        ip daddr @bypass_v4 return
        ip6 daddr @bypass_v6 return

        # Intercept LAN traffic (TCP + UDP) to port 7895
        iifname "br-lan" meta l4proto { tcp, udp } tproxy to :7895 meta mark set 0x1 accept
    }

    chain output {
        type route hook output priority mangle; policy accept;

        # Exclude outbound sockets created by tachyon-core itself
        meta mark 0xff return
        ip daddr @bypass_v4 return
        ip6 daddr @bypass_v6 return

        # Intercept traffic originating from the router itself (optional)
        meta l4proto { tcp, udp } meta mark set 0x1
    }
}
```

Applying the rules on OpenWrt with `fw4`:

```sh
nft -c -f /etc/nftables.d/90-tachyon-tproxy.nft
/etc/init.d/firewall reload
```

> If `flow_offloading` (`software` or `hardware`) is enabled in `firewall` settings, traffic redirected through `tproxy` must be excluded from offload; otherwise the kernel skips the `mangle` chain.
>
> On start, reload, and stop, the OpenWrt init script synchronizes and cleans up managed `fw4` / `nftables` rules, and interception rules work cleanly alongside outbound IP fragmentation (`ipfrag` for UDP/QUIC) and segmented TCP output `desync`.

---

### Option 2: `ebpf` (TC `bpf_sk_assign` Interception Without `nftables` Chains)

The native `ebpf` listener pairs transparent `tproxy` sockets with a pure-Rust Linux TC program (`BPF_PROG_TYPE_SCHED_CLS`) attached to the LAN interface (`br-lan`). Direct traffic leaves TC unmarked (preserving hardware HWNAT / flow offloading), while proxied flows are delivered locally via `bpf_sk_assign` without manual `nftables` interception rules (with `fallback_tproxy: true` available if needed):

```yaml
schema: tachyon/v1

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

### Option 3: `tun` (Virtual Interface)

The `tun` inbound creates an interface via `/dev/net/tun` (requires `kmod-tun` and `ip-full`):

```yaml
schema: tachyon/v1

listeners:
  - id: tun-in
    type: tun
    interface_name: tun0
    address:
      - 172.19.0.1/30
      - fdfe:dcba:9876::1/126
    mtu: 1500
    auto_route: true
    strict_route: true
    stack: smoltcp
```

On OpenWrt, allow forwarding from `lan` to the `tun0` interface zone in `/etc/config/firewall`:

```text
config zone
	option name 'tachyon'
	option input 'ACCEPT'
	option output 'ACCEPT'
	option forward 'REJECT'
	option masq '1'
	option mtu_fix '1'
	list device 'tun0'

config forwarding
	option src 'lan'
	option dest 'tachyon'
```

---

## NAND/NOR Flash Memory Protection

On embedded routers, the root filesystem resides on SPI-NOR or NAND flash with limited erase/write endurance.

1. **Logs: only in `/tmp` (`tmpfs`)**:
   ```yaml
   log:
     level: warn
     output: /tmp/tachyon-core/tachyon-core.log
     timestamp: true
   ```
   When writing to a file, `tachyon-core` automatically truncates the log at `2 MiB`, preventing `/tmp` RAM exhaustion.
2. **`cache.db` and three-tier flash memory protection**:
   - The gentlest option is to keep the entire cache in RAM:
     ```yaml
     state:
       enabled: true
       path: /tmp/tachyon-core/cache.db
       persist: [fakeip, rdrc]
     ```
   - If `state.path` (`experimental.cache_file.path` in Legacy JSON) nevertheless points to persistent storage under `/etc/` or `/usr/` (to preserve selected nodes and FakeIP across reboots), the engine on Linux automatically splits data into 3 tiers:
     - primary `cache.db`: infrequently changing settings (selected node, mode);
     - `<path>.volatile`: FakeIP and packet desynchronization profiles;
     - high-frequency buckets (DNS cache, RDRC, LAN device counters, latencies) and the lock file are automatically redirected to `/tmp/tachyon-core/<name>.ephemeral` and never written to flash.
3. **Remote `.trs` rule-set cache**: stored by default in `/tmp/tachyon-rulesets/<tag>.trs` (`tmpfs`). Do not point frequently updated `routing.rulesets` entries inside `/etc/` or `/usr/`.

---

## Verification and Hot Reload

```sh
# 1. Validate configuration before applying (supports tachyon/v1 YAML, Clash YAML, and JSON)
/etc/init.d/tachyon-core check
tachyon-core check -c /etc/tachyon-core/config.yaml

# 2. Check whether an update will apply without dropping active connections
tachyon-core reload-preview --current /etc/tachyon-core/config.yaml /tmp/config.new.yaml
tachyon-core reload-plan -c /etc/tachyon-core/config.yaml -n /tmp/config.new.yaml

# 3. Hot reload (sends SIGHUP to the tachyon-core process)
/etc/init.d/tachyon-core reload

# 4. Check version and service status
/etc/init.d/tachyon-core version
/etc/init.d/tachyon-core status

# 5. Diagnostics via Clash/Tachyon HTTP API (add -H "Authorization: Bearer <secret>" if api.secret is set)
curl -fsS http://127.0.0.1:9090/tachyon/health
curl -fsS http://127.0.0.1:9090/tachyon/memory
curl -fsS -X POST http://127.0.0.1:9090/tachyon/dns-check -H 'Content-Type: application/json' -d '{"domain":"example.com"}'

# 6. View logs
logread -e tachyon-core
tail -n 50 /tmp/tachyon-core/tachyon-core.log
```
