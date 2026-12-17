# Integrating `tachyon-core` on Linux Servers and Docker

> **Language:** [Русский](../../05-integration/linux-and-docker.md) · **English**

This guide covers deploying `tachyon-core` (v0.7.7) on Linux servers and gateways under `systemd`, running in Docker / `docker-compose` containers, building static artifacts locally with `core.Dockerfile`, and tuning the kernel network stack (`sysctl`).

## Selecting a Binary

| Release Artifact | Linking Type | Recommended Use Case |
|---|---|---|
| `tachyon-core-x86_64-v0.7.7.tar.gz` | Static `musl` (`+crt-static`) | Any Linux distribution (including older glibc), minimal containers (`scratch`, `alpine`, `distroless`). |
| `tachyon-core-aarch64-v0.7.7.tar.gz` | Static `musl` (`+crt-static`) | ARM64 servers (AWS Graviton, Oracle Ampere, Raspberry Pi 4/5, NanoPi). |
| `tachyon-core-linux-amd64-v0.7.7.tar.gz` | Dynamic `glibc` | Modern x86_64 Linux distributions (Debian 12+, Ubuntu 22.04+, RHEL 9+). |

Installing the binary and configuration directories:

```bash
tar -xzf tachyon-core-x86_64-v0.7.7.tar.gz
sudo install -m 0755 tachyon-core-x86_64-v0.7.7 /usr/local/bin/tachyon-core
sudo useradd --system --no-create-home --shell /usr/sbin/nologin tachyon
sudo mkdir -p /etc/tachyon-core /var/lib/tachyon-core /var/log/tachyon-core
sudo chown -R tachyon:tachyon /var/lib/tachyon-core /var/log/tachyon-core
```

---

## Deployment via `systemd`

Create the unit file `/etc/systemd/system/tachyon-core.service`:

```ini
[Unit]
Description=tachyon-core routing and proxy engine
Documentation=https://github.com/Dushnilin/tachyon-core
After=network-online.target nss-lookup.target
Wants=network-online.target

[Service]
Type=simple
User=tachyon
Group=tachyon
WorkingDirectory=/var/lib/tachyon-core

# Validate configuration before startup
ExecStartPre=/usr/local/bin/tachyon-core check -c /etc/tachyon-core/config.yaml -D /var/lib/tachyon-core
ExecStart=/usr/local/bin/tachyon-core run -c /etc/tachyon-core/config.yaml -D /var/lib/tachyon-core
ExecReload=/bin/kill -HUP $MAINPID

# Minimal privileges required for ports <1024, TUN, TProxy, and SO_MARK
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/var/lib/tachyon-core /var/log/tachyon-core /tmp

# Limits and reliability
LimitNOFILE=65535
OOMScoreAdjust=-500
Restart=on-failure
RestartSec=5s
TimeoutStopSec=25s

# Optional runtime parameters
Environment=TACHYON_TCP_CONGESTION=bbr
Environment=TACHYON_RULESET_SOFT_START=1

[Install]
WantedBy=multi-user.target
```

> **Note on `TimeoutStopSec=25s`:** on shutdown, `tachyon-core` gracefully drains QUIC and UDP sockets with a `20 s` watchdog interval. Setting `25s` gives the engine guaranteed time to flush `cache.db` and close sockets before `SIGKILL` is sent.

If `tun` and `tproxy` modes are not used (for example, the server only listens for VLESS/Hysteria2/TUIC on port `443` and above), keeping only `CAP_NET_BIND_SERVICE` is sufficient.

Enabling and managing the service:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now tachyon-core

# Safe configuration update with zero downtime:
sudo tachyon-core check -c /etc/tachyon-core/config.yaml
sudo tachyon-core reload-preview --current /etc/tachyon-core/config.yaml /etc/tachyon-core/config.new.yaml
sudo mv /etc/tachyon-core/config.new.yaml /etc/tachyon-core/config.yaml
sudo systemctl reload tachyon-core

# View logs (when log.output is not overridden to a file)
journalctl -u tachyon-core -f
```

---

## Running in Docker and `docker-compose`

### Minimal Runtime Image

The static `musl` binary requires neither host `libc` nor host root certificates, so the image can be built on `alpine` (if a debug shell and `iproute2` are needed) or `scratch`.

```dockerfile
FROM alpine:3.21

RUN apk add --no-cache iproute2 tzdata \
    && mkdir -p /etc/tachyon-core /var/lib/tachyon-core

COPY tachyon-core /usr/local/bin/tachyon-core
RUN chmod 0755 /usr/local/bin/tachyon-core

WORKDIR /var/lib/tachyon-core
ENTRYPOINT ["/usr/local/bin/tachyon-core"]
CMD ["run", "-c", "/etc/tachyon-core/config.yaml", "-D", "/var/lib/tachyon-core"]
```

### Option 1: Server Node (Proxy Inbounds, Without TUN)

```yaml
services:
  tachyon-core:
    image: tachyon-core:0.7.7
    container_name: tachyon-core
    restart: unless-stopped
    ports:
      - "443:443/tcp"
      - "443:443/udp"
      - "127.0.0.1:9090:9090/tcp"
    volumes:
      - ./config.yaml:/etc/tachyon-core/config.yaml:ro
      - ./certs:/etc/tachyon-core/certs:ro
      - tachyon_state:/var/lib/tachyon-core
    cap_drop:
      - ALL
    cap_add:
      - NET_BIND_SERVICE
    ulimits:
      nofile:
        soft: 65535
        hard: 65535
    environment:
      - TACHYON_TCP_CONGESTION=bbr
    deploy:
      resources:
        limits:
          memory: 512M
          cpus: "2.0"

volumes:
  tachyon_state:
```

> `tachyon-core` automatically reads `cgroup` v1/v2 limits (`memory.max`, `cpu.max`) inside the container and adjusts Tokio worker thread count, buffer sizes, and memory pressure thresholds to the container quota rather than the host.

### Option 2: Gateway with TUN or TProxy (`network_mode: host`)

Using `/dev/net/tun`, `auto_route`, or `tproxy` requires the host network namespace, `/dev/net/tun` passthrough, and `NET_ADMIN`/`NET_RAW` capabilities:

```yaml
services:
  tachyon-gateway:
    image: tachyon-core:0.7.7
    container_name: tachyon-gateway
    restart: unless-stopped
    network_mode: host
    devices:
      - /dev/net/tun:/dev/net/tun
    cap_add:
      - NET_ADMIN
      - NET_RAW
      - NET_BIND_SERVICE
    volumes:
      - ./config.yaml:/etc/tachyon-core/config.yaml:ro
      - tachyon_state:/var/lib/tachyon-core
    ulimits:
      nofile:
        soft: 65535
        hard: 65535
    environment:
      - TACHYON_RULESET_SOFT_START=1

volumes:
  tachyon_state:
```

Hot reloading inside a container without restarting:

```bash
docker exec tachyon-core tachyon-core check -c /etc/tachyon-core/config.yaml
docker kill --signal=HUP tachyon-core
```

> Alongside `config.yaml` (`tachyon/v1` YAML), the engine directly accepts Clash/Mihomo YAML profiles and Legacy JSON (`config.json`), and supports layering extra fragments via `--overlay <path>` (for instance, to separate secrets or local ports from the main manifest).

### Local Static Binary Build via `core.Dockerfile`

The repository root contains `core.Dockerfile` (`FROM rust:1.92-bookworm` with `musl-tools` and `zstd`) for reproducible local builds of static release binaries:

```bash
docker build -t tachyon-core-build -f core.Dockerfile .
docker run --rm -v "$PWD:/src" -w /src tachyon-core-build \
  cargo build -p core-cli --release --target x86_64-unknown-linux-musl
```

> Do not set a global `RUSTFLAGS` environment variable when running `cargo build`: Cargo overrides the per-target `rustflags` arrays in `.cargo/config.toml` (including ARMv8 AES/PMULL/NEON hardware flags and linker options).

---

## Kernel Network Parameters (`sysctl`)

Create `/etc/sysctl.d/99-tachyon-core.conf` for server or gateway deployments:

```ini
# Forwarding (required for gateways with TUN / TProxy / WireGuard)
net.ipv4.ip_forward = 1
net.ipv6.conf.all.forwarding = 1

# TCP congestion control (BBR + FQ pacing)
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr

# Socket buffers (especially critical for QUIC: Hysteria2, TUIC, MASQUE, Naive H3)
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
net.core.rmem_default = 1048576
net.core.wmem_default = 1048576
net.ipv4.tcp_rmem = 4096 131072 16777216
net.ipv4.tcp_wmem = 4096 131072 16777216
net.ipv4.udp_rmem_min = 16384
net.ipv4.udp_wmem_min = 16384

# Queues and high-load performance
net.core.netdev_max_backlog = 16384
net.core.somaxconn = 4096
net.ipv4.tcp_fastopen = 3
net.ipv4.tcp_mtu_probing = 1
net.ipv4.tcp_slow_start_after_idle = 0
```

Apply settings:

```bash
sudo sysctl --system
```

---

## Client and Server Deployment Checklist

### Server Node (Multi-Protocol Entry)

- Choose the inbounds for your deployment (see [Multi-Protocol Server Example](../../06-examples/04-server-multiplex.yaml)).
- Bind `api.listen` (`experimental.clash_api.external_controller` in Legacy JSON) strictly to `127.0.0.1:9090` (or an internal WireGuard/Tailscale IP) and always configure a long `secret`.
- For monitoring, configure Prometheus scraping on `GET /metrics` and health checks on `GET /tachyon/health`.
- For per-client traffic accounting and user disconnection, use `GET /tachyon/stats?reset=1` and `POST /tachyon/kick`.
- When updating the `users` list on `vless`, `trojan`, `vmess`, `hysteria2`, `tuic`, and `anytls` inbounds, reloading via `SIGHUP` or `PUT /configs` runs `in_place` without dropping existing client sessions.

### Client Gateway (Linux Machine or LAN Router)

- For a local unprivileged client without `root`, use the `mixed` inbound (`127.0.0.1:2080`).
- To intercept all host traffic, use `tun` with `auto_route: true` and `strict_route: true` (requires `CAP_NET_ADMIN` and `/dev/net/tun`).
- Verify routing correctness and absence of leaks via `POST /tachyon/route-check`, `POST /tachyon/connection-test`, and `GET /tachyon/leak`.
- For independent verification of the binary's network activity in isolation (`netns` + strict `nftables` egress whitelist + `tcpdump` + `strace`), follow [Security, Network Transparency, and Self-Audit](../01-architecture/security-and-transparency.md).
