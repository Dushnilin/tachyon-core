# Security, Network Transparency, and Self-Audit

Starting with `v0.1.3`, `tachyon-core` is distributed in Builds-Only format from a private source repository. For network routing software, asking users for blind trust in a closed binary is not good enough. Instead, the project provides explicit behavioral guarantees and reproducible verification tools at the build provenance, OS isolation, and network inspection layers.

---

## 1. Architectural Guarantees and Trust Boundaries

### What the Core Never Does
- **Zero telemetry or analytics:** the binary contains no usage analytics, crash-reporting endpoints, license callbacks, or hidden developer domains.
- **Zero background auto-updates:** `tachyon-core` never downloads or replaces its own executable binaries over the network.
- **No system Root CA injection:** the core never installs or requires a custom Root CA in the operating system trust store. End-to-end TLS/HTTPS traffic between client applications and destination servers remains encrypted; the routing core cannot decrypt third-party HTTPS payloads.

### What the Process Sees and Stores Locally
- **Routing metadata:** like any proxy or routing engine, processing inbound traffic requires inspecting destination addresses, ports, domain names (from DNS, HTTP `Host`, and TLS SNI when `sniff` is enabled), plus stream byte counts and timings.
- **Local filesystem access:** the process reads/writes only user-supplied configuration files (`-c`, `-C`, `--overlay`), the local state file `cache.db` (when `state` / `experimental.cache_file` is enabled), and the log file specified in `log.output` (for example `/tmp/tachyon-core/tachyon-core.log`).
- **Local API and metrics:** Clash/Tachyon API endpoints and Prometheus (`/metrics`) are active only when `api.listen` (`experimental.clash_api.external_controller` in Legacy JSON) is explicitly configured. Bind the controller to `127.0.0.1` and always configure a strong `secret`.

---

## 2. Complete Disclosure of Possible Outbound Connections

Every packet leaving the local host from `tachyon-core` is triggered strictly by explicit user configuration or an explicit management API request:

| Subsystem / Source | When Active | Destination | How to Disable or Override |
|---|---|---|---|
| **Proxy upstreams & tunnels (`upstreams`, Legacy `outbounds`/`endpoints`)** | Always while forwarding client traffic | Only servers declared in your config or `direct` targets selected by `routing` (`route`) rules | Controlled via `routing` (`route`) rules and `upstreams` (`outbounds`) |
| **DNS client (`dns.servers`)** | When resolving names through configured resolvers | Only DNS servers listed in `dns.servers` (`udp`, `tcp`, `tls`, `https`, `quic`, `h3`) | Use `local` or point to your own internal resolver |
| **Delay probes (`auto`/`urltest`, `/proxies/*/delay`, `/tachyon/delay-batch`)** | Only if an `auto`/`urltest` group is configured or a user/UI triggers an API delay check | Configured `probe.url` (`url`); defaults to `https://www.gstatic.com/generate_204` if omitted | Set a custom (or local) `url`, or omit `auto`/`urltest` groups |
| **Remote rule-sets (`routing.rulesets` / `route.rule_set` `remote`)** | When remote rule-sets (`trs://` / `srs://`) are configured and refresh interval elapses | Only the `url` configured on each rule-set | Switch to `type: local` (`.trs` / `.srs`) or `inline` |
| **External dashboard download (`api.ui` / `experimental.clash_api.external_ui`)** | Once at startup if UI directory (`ui` / `external_ui`) is set and empty | `ui_url` (`external_ui_download_url`); defaults to `https://github.com/MetaCubeX/Yacd-meta/archive/gh-pages.zip` if omitted | Omit `api.ui` or pre-populate the directory locally |
| **NTP client (`system.ntp` / `ntp`)** | Disabled by default; active only when `ntp.enabled: true` | Required `ntp.server` field (there is no hardcoded fallback NTP host) | Keep `ntp` disabled or use a local NTP server |
| **Tailscale upstream (`upstreams` / `endpoints` with `type: tailscale`)** | Only when a `tailscale` tunnel is explicitly configured | `control_url` (defaults to `https://controlplane.tailscale.com`) and DERP relays | Do not configure `tailscale`, or set a self-hosted `control_url` (Headscale) |
| **Manual diagnostic APIs (`/tachyon/*`)** | Only when `api` (`clash_api`) is enabled and explicitly invoked by a user/controller | `POST /tachyon/warp/register` contacts `api.devices.cloudflare.com` / `api.cloudflareclient.com`; `POST /tachyon/dns-check` queries `udp_server` (defaults to `1.1.1.1:53`); `POST /tachyon/connection-test` probes the requested URL | Disable `api`, bind to `127.0.0.1` with `secret`, or do not invoke those endpoints |

---

## 3. Verifying Release Artifacts and Build Provenance

### 3.1. `SHA256SUMS` Checksums

Every release includes `SHA256SUMS` covering all archives, OpenWrt packages (`.ipk`/`.apk`), shared libraries, and unpacked executables:

```bash
sha256sum -c SHA256SUMS --ignore-missing
```

### 3.2. Cryptographic Build Provenance (SLSA Attestations)

Release assets and unpacked binaries are signed with GitHub Artifact Attestations directly inside the public GitHub Actions workflow [`Dushnilin/tachyon-core`](https://github.com/Dushnilin/tachyon-core/actions/workflows/release.yml) (available for new releases built after the workflow update; for `v0.7.7-beta.7` and earlier builds, verify via `SHA256SUMS` and `netns` black-box auditing). Using the GitHub CLI (`gh`), anyone can verify that a binary was built on GitHub Actions runners rather than swapped locally:

```bash
# Verify a downloaded archive or OpenWrt package
gh attestation verify tachyon-core-x86_64-vX.Y.Z.tar.gz --repo Dushnilin/tachyon-core

# Verify an unpacked binary on your host or router
gh attestation verify /usr/bin/tachyon-core --repo Dushnilin/tachyon-core
```

### 3.3. Static Linking and Zero External Dependencies

Static `musl` builds link zero external `.so` libraries and zero C/OpenSSL/ring dependencies:

```bash
file /usr/bin/tachyon-core
# Expected: statically linked, stripped

readelf -d /usr/bin/tachyon-core 2>&1 || true
# No dynamic section is present in static musl binaries
```

---

## 4. Black-Box Self-Audit Cookbook (Linux / OpenWrt / Docker)

Even without source code access, any administrator can prove at the Linux kernel and packet level within minutes that `tachyon-core` initiates no unexpected connections and sends zero traffic anywhere outside user-configured peers.

### 4.1. Isolated `netns` Test with a Strict `nftables` Egress Allowlist

Goal: place `tachyon-core` in an isolated network namespace `tachyon_audit`, route it through a dedicated `veth` pair, and enforce an `nftables` rule that **allows outbound packets only to your proxy server IP/port**, while dropping and logging every other destination.

```bash
#!/usr/bin/env bash
set -euo pipefail

# Replace with your test proxy server IP/port (for the cleanest test, specify
# the server IP directly in audit-config.yaml or add a rule for your DNS IP)
# and your host WAN interface
ALLOWED_PROXY_IP="203.0.113.10"
ALLOWED_PROXY_PORT="443"
HOST_IF="eth0"

NS="tachyon_audit"
VETH_HOST="veth-audit0"
VETH_NS="veth-audit1"

cleanup() {
  ip netns del "$NS" 2>/dev/null || true
  ip link del "$VETH_HOST" 2>/dev/null || true
  nft delete table inet tachyon_audit_guard 2>/dev/null || true
}
trap cleanup EXIT

# 1. Create isolated netns and veth pair
ip netns add "$NS"
ip link add "$VETH_HOST" type veth peer name "$VETH_NS"
ip link set "$VETH_NS" netns "$NS"

ip addr add 10.200.99.1/24 dev "$VETH_HOST"
ip link set "$VETH_HOST" up

ip netns exec "$NS" ip link set lo up
ip netns exec "$NS" ip addr add 10.200.99.2/24 dev "$VETH_NS"
ip netns exec "$NS" ip link set "$VETH_NS" up
ip netns exec "$NS" ip route add default via 10.200.99.1

# 2. Host NAT + strict egress allowlist for the test veth
sysctl -q -w net.ipv4.ip_forward=1
nft add table inet tachyon_audit_guard
nft add chain inet tachyon_audit_guard forward '{ type filter hook forward priority 0; policy accept; }'
nft add chain inet tachyon_audit_guard postrouting '{ type nat hook postrouting priority 100; policy accept; }'

# Permit only established replies and outbound traffic to ALLOWED_PROXY_IP:ALLOWED_PROXY_PORT
nft add rule inet tachyon_audit_guard forward iifname "$VETH_HOST" ct state established,related accept
nft add rule inet tachyon_audit_guard forward iifname "$VETH_HOST" ip daddr "$ALLOWED_PROXY_IP" tcp dport "$ALLOWED_PROXY_PORT" counter accept
nft add rule inet tachyon_audit_guard forward iifname "$VETH_HOST" ip daddr "$ALLOWED_PROXY_IP" udp dport "$ALLOWED_PROXY_PORT" counter accept

# Drop and log any attempt to reach any other external address
nft add rule inet tachyon_audit_guard forward iifname "$VETH_HOST" counter log prefix '"TACHYON_AUDIT_BLOCKED: "' drop
nft add rule inet tachyon_audit_guard postrouting oifname "$HOST_IF" ip saddr 10.200.99.0/24 masquerade

echo "[1/3] Start packet capture in another terminal:"
echo "      sudo tcpdump -ni ${VETH_HOST} -nn"
echo "[2/3] Start tachyon-core inside the isolated namespace:"
echo "      sudo ip netns exec ${NS} /usr/bin/tachyon-core run -c /tmp/audit-config.yaml"
echo "[3/3] Send test traffic through SOCKS5:"
echo "      sudo ip netns exec ${NS} curl -fsS --socks5-hostname 127.0.0.1:2080 https://example.com -o /dev/null && echo OK"
echo "      Inspect counters afterwards: sudo nft list table inet tachyon_audit_guard"
read -r -p "Press Enter after verification to tear down the test environment..."
```

If `curl` succeeds while the `TACHYON_AUDIT_BLOCKED` counter remains `0` and `dmesg | grep TACHYON_AUDIT_BLOCKED` is empty, the binary physically attempted zero connections outside your allowlist.

### 4.2. System-Call Auditing (`strace`)

On Linux, you can inspect every socket connection, subprocess execution, and file open performed by the binary:

```bash
strace -f -e trace=connect,sendto,sendmsg,execve,openat \
  /usr/bin/tachyon-core run -c /tmp/audit-config.yaml 2>&1 | tee /tmp/tachyon-strace.log
```

Verify in `/tmp/tachyon-strace.log`:
- `connect(` / `sendto(` target only `127.0.0.1`, configured local paths (`log.output`, `cache.db`), and endpoints explicitly listed in your config;
- `execve(` occurs once for `tachyon-core` itself (no child shells or external binaries are spawned);
- `openat(` does not touch user home directories, SSH keys, or unrelated system credentials.

### 4.3. Live Socket Verification on OpenWrt Routers

On a running OpenWrt router, inspect active sockets and WAN traffic directly:

```sh
# Active sockets owned by tachyon-core
ss -tupna | grep tachyon-core

# Capture any outbound WAN packets not targeting your configured proxy server
tcpdump -ni "$(uci -q get network.wan.device || echo eth1)" -nn \
  "not host <YOUR_PROXY_IP> and not arp"
```

---

## 5. Least-Privilege Hardening

Run `tachyon-core` with the narrowest privileges needed for your topology:
- For server inbounds or `mixed` on ports `< 1024`, only `CAP_NET_BIND_SERVICE` is required (or zero capabilities as an unprivileged user on ports `>= 1024`).
- For `tun` and `tproxy`, grant only `CAP_NET_ADMIN` and `CAP_NET_RAW`, while keeping `NoNewPrivileges=true`, `ProtectHome=true`, and read-only configuration mounts.
- Ready-to-use hardened `systemd` and Docker profiles are available in [Integrating on Linux Servers and Docker](../../05-integration/linux-and-docker.md).

---

## 6. Explicit Right to Non-Commercial Security Auditing

Under **Section 3.1** of [TACHYON CORE BINARY LICENSE v1.1](../../../LICENSE), users and independent security researchers are expressly granted permission to perform non-commercial static and dynamic analysis of official unmodified binaries (including `netns`, `nftables`, `tcpdump`, `strace`, symbol inspection, and disassembly) solely for verifying network transparency, checking for undocumented connections, and reporting security issues. See [SECURITY.md](../../../SECURITY.md) for responsible disclosure contacts.
