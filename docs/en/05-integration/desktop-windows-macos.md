# Integrating `tachyon-core` on Windows and macOS

> **Language:** [Русский](../../05-integration/desktop-windows-macos.md) · **English**

This guide describes installing and operating `tachyon-core` (v0.7.7) on desktop Windows and macOS: working with TUN interfaces (built-in Wintun and native `utun`), configuring the system proxy, autostarting as a service, and embedding the engine into desktop applications. For a complete desktop client configuration, see [02-desktop-tun-client.yaml](../../06-examples/02-desktop-tun-client.yaml).

## Downloading and Preparing Binaries

| Platform | Release Artifact | Executable | Target Triple |
|---|---|---|---|
| Windows x86_64 | `tachyon-core-windows-amd64-v0.7.7.zip` | `tachyon-core.exe` | `x86_64-pc-windows-msvc` |
| macOS Apple Silicon | `tachyon-core-darwin-arm64-v0.7.7.tar.gz` | `tachyon-core` | `aarch64-apple-darwin` (ARMv8 AES/PMULL/NEON) |
| macOS Intel | `tachyon-core-darwin-amd64-v0.7.7.tar.gz` | `tachyon-core` | `x86_64-apple-darwin` |

### macOS: Removing the Gatekeeper Quarantine Attribute

After extracting an archive downloaded in a browser, clear the quarantine attribute:

```bash
tar -xzf tachyon-core-darwin-arm64-v0.7.7.tar.gz
sudo install -m 0755 tachyon-core-darwin-arm64-v0.7.7 /usr/local/bin/tachyon-core
sudo xattr -dr com.apple.quarantine /usr/local/bin/tachyon-core
tachyon-core version
```

---

## TUN Mode

### Windows: Built-in Wintun Driver

`tachyon-core.exe` embeds the signed Wintun kernel driver (`wintun.sys`, `wintun.cat`, `wintun.inf`) directly inside the executable and communicates with `wintun.sys` via ring buffers (`TUN_IOCTL_REGISTER_RINGS`). **A separate `wintun.dll` file is not required.**

Operational details:
- To install the driver into the Windows Driver Store, create the virtual network adapter, and configure routes (`auto_route: true`), the process must run **as Administrator** (or as a Windows Service under the `LocalSystem` account).
- When started without Administrator privileges, the engine logs a warning and puts the `tun` inbound into passive mode without crashing the other inbounds.
- On shutdown, the process removes the created software adapter and routes.

Example `listeners` section for Windows:

```yaml
schema: tachyon/v1

listeners:
  - id: tun-in
    type: tun
    interface_name: TachyonTun
    address:
      - 172.19.0.1/30
      - fdfe:dcba:9876::1/126
    mtu: 1500
    auto_route: true
    strict_route: true
    stack: gvisor
```

### macOS: Native `utun` Interface

On macOS, `tachyon-core` opens a system `utun` interface through an `AF_SYSTEM` socket (`com.apple.net.utun_control`):
- Requires `root` privileges (for example, via `sudo` or a `LaunchDaemon`), or integration inside a `NetworkExtension` (`NEPacketTunnelProvider`) passing an existing descriptor via `tachyon_core_start(config_json, tun_fd)` or `TACHYON_TUN_FD`.
- When `interface_name` has the form `utunN`, the engine requests that specific unit; for an arbitrary name, the macOS kernel allocates a free `utunX`.
- With `auto_route: true`, the engine automatically:
  1. brings up the interface and assigns MTU/addresses via `/sbin/ifconfig`;
  2. binds the core's own outbound sockets to the default physical interface (`IP_BOUND_IF` / `IPV6_BOUND_IF`), preventing routing loops;
  3. adds IPv4/IPv6 routes via `/sbin/route`;
  4. reconfigures DNS on active network services via `/usr/sbin/networksetup -setdnsservers` and flushes the `mDNSResponder` cache;
  5. on graceful shutdown (`SIGTERM` / `SIGINT`), restores the original DNS servers and deletes the added routes.

Example `listeners` section for macOS:

```yaml
schema: tachyon/v1

listeners:
  - id: tun-in
    type: tun
    interface_name: utun9
    address:
      - 172.19.0.1/30
    mtu: 1500
    auto_route: true
    stack: gvisor
```

---

## System Proxy Mode (`mixed` / `http`)

If Administrator / `root` privileges are unavailable or only applications supporting HTTP/SOCKS proxies should be proxied, use a `mixed` or `http` inbound:

```yaml
schema: tachyon/v1

listeners:
  - id: mixed-in
    type: mixed
    listen: 127.0.0.1:2080
    set_system_proxy: false
```

> **Note on `set_system_proxy`:** the `set_system_proxy` field is accepted by the `tachyon-core` configuration validator for sing-box schema compatibility, but `tachyon-core` itself does not modify the Windows Registry or macOS proxy settings. Enabling/disabling the OS system proxy is handled by the GUI shell or launch script.

### Configuring the System Proxy on Windows (PowerShell)

```powershell
# Enable HTTP/HTTPS system proxy at 127.0.0.1:2080
$reg = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
Set-ItemProperty -Path $reg -Name ProxyEnable -Value 1
Set-ItemProperty -Path $reg -Name ProxyServer -Value "127.0.0.1:2080"
Set-ItemProperty -Path $reg -Name ProxyOverride -Value "localhost;127.*;10.*;172.16.*;192.168.*;<local>"

# Disable system proxy
Set-ItemProperty -Path $reg -Name ProxyEnable -Value 0
```

### Configuring the System Proxy on macOS (`networksetup`)

```bash
SERVICE="Wi-Fi"

# Enable HTTP, HTTPS, and SOCKS5 proxies
networksetup -setwebproxy "$SERVICE" 127.0.0.1 2080
networksetup -setsecurewebproxy "$SERVICE" 127.0.0.1 2080
networksetup -setsocksfirewallproxy "$SERVICE" 127.0.0.1 2080

# Disable system proxy
networksetup -setwebproxystate "$SERVICE" off
networksetup -setsecurewebproxystate "$SERVICE" off
networksetup -setsocksfirewallproxystate "$SERVICE" off
```

---

## Service Autostart

### Windows: System Service or Task Scheduler

Because `tachyon-core.exe` is a console process (it does not implement the Windows Service Control Manager API directly), use a WinSW / NSSM wrapper or Windows Task Scheduler to run it as a Windows Service.

#### Example with NSSM (as Administrator)

```powershell
mkdir C:\ProgramData\tachyon-core
Copy-Item .\tachyon-core.exe C:\ProgramData\tachyon-core\
Copy-Item .\config.yaml C:\ProgramData\tachyon-core\

nssm install tachyon-core C:\ProgramData\tachyon-core\tachyon-core.exe
nssm set tachyon-core AppParameters "run -c C:\ProgramData\tachyon-core\config.yaml -D C:\ProgramData\tachyon-core"
nssm set tachyon-core AppDirectory C:\ProgramData\tachyon-core
nssm set tachyon-core AppStdout C:\ProgramData\tachyon-core\stdout.log
nssm set tachyon-core AppStderr C:\ProgramData\tachyon-core\stderr.log
nssm set tachyon-core Start SERVICE_AUTO_START
nssm start tachyon-core
```

#### Example via Task Scheduler (Without Third-Party Tools)

```powershell
$action = New-ScheduledTaskAction `
    -Execute "C:\ProgramData\tachyon-core\tachyon-core.exe" `
    -Argument "run -c C:\ProgramData\tachyon-core\config.yaml -D C:\ProgramData\tachyon-core" `
    -WorkingDirectory "C:\ProgramData\tachyon-core"
$trigger = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
Register-ScheduledTask -TaskName "TachyonCore" -Action $action -Trigger $trigger -Principal $principal
```

Windows has no `SIGHUP` signal, so trigger hot reloads of a running process via `PUT /configs` on the Clash/Tachyon API controller.

### macOS: `LaunchDaemon` (for TUN / System Service)

Create `/Library/LaunchDaemons/org.tachyon.core.plist`:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
  "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>org.tachyon.core</string>
    <key>ProgramArguments</key>
    <array>
        <string>/usr/local/bin/tachyon-core</string>
        <string>run</string>
        <string>-c</string>
        <string>/etc/tachyon-core/config.yaml</string>
        <string>-D</string>
        <string>/var/lib/tachyon-core</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardOutPath</key>
    <string>/var/log/tachyon-core.log</string>
    <key>StandardErrorPath</key>
    <string>/var/log/tachyon-core.err.log</string>
</dict>
</plist>
```

Setting permissions and starting:

```bash
sudo mkdir -p /etc/tachyon-core /var/lib/tachyon-core
sudo chown root:wheel /Library/LaunchDaemons/org.tachyon.core.plist
sudo chmod 644 /Library/LaunchDaemons/org.tachyon.core.plist
sudo launchctl bootstrap system /Library/LaunchDaemons/org.tachyon.core.plist

# Hot reload configuration on macOS:
sudo launchctl kill SIGHUP system/org.tachyon.core
```

To run without `root` privileges (`mixed`/`socks`/`http` only), place an equivalent plist in `~/Library/LaunchAgents/` and load it with `launchctl bootstrap gui/$(id -u) ...`.

---

## Desktop Application Integration

There are two architectural approaches for embedding `tachyon-core` into a desktop client (Electron, Tauri, Qt, SwiftUI, WPF/WinUI):

### 1. External Process (Sidecar) + Clash/Tachyon API

Recommended for Electron, Qt, C#, and cross-platform GUI apps, especially when TUN requires a separate privileged helper service:

1. The app launches `tachyon-core run -c <path> -D <workdir>` (`config.yaml` in native `tachyon/v1` YAML, Clash/Mihomo YAML, and Legacy `config.json` are supported, optionally with `--overlay <override>`) with a local controller on `127.0.0.1:<port>` and a per-session `secret` token.
2. Before applying a new configuration, the UI validates it with `tachyon-core check -c <candidate>` (or `tachyon-core reload-preview --current ...` / `tachyon-core reload-plan ...`) and sends `PUT /configs` (`{"path": "..."}` or `{"payload": "..."}`).
3. Node switching (`PUT /proxies/{group}`), batch latency checks (`POST /tachyon/delay-batch`), live traffic (`ws://.../traffic`), active connections (`ws://.../connections`), diagnostics (`POST /tachyon/connection-test`), and health summaries (`GET /tachyon/health`, with native RSS monitoring on Windows and macOS) run over HTTP/WebSocket.
4. On macOS, `tun` mode with `auto_route` binds routes properly to the created `utun` interface, avoiding accidental capture of the physical interface (`en0`). For subscription import and link decoding without implementing parsers in the UI, use the `tachyon-core subscription fetch/parse/benchmark/hwid` CLI commands.

### 2. Direct In-Process Embedding

- **Rust applications (Tauri, egui, Slint, Iced)**: depend on the `core-config` and `core-runtime` crates directly, manage the `BoxInstance` lifecycle, and call `reload_in_place` without an HTTP layer.
- **Swift (macOS App / NetworkExtension), C/C++, C# (P/Invoke), Go (cgo) applications**: link the static or dynamic library exposing the C ABI from `include/tachyon_core.h` (`tachyon_core_check`, `tachyon_core_start`, `tachyon_core_reload`, `tachyon_core_stop`, `tachyon_core_is_running`).

Detailed signatures, memory ownership rules, and code examples are provided in [Embedding as a Library (Rust and C ABI)](embedding-rust-and-c.md).
