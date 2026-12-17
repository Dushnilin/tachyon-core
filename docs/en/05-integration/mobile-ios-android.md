# Integrating `tachyon-core` on Mobile Platforms (iOS and Android)

> **Language:** [Русский](../../05-integration/mobile-ios-android.md) · **English**

This guide covers embedding `tachyon-core` (v0.7.7) into mobile VPN clients on iOS (`NEPacketTunnelProvider` via `TachyonCore.xcframework`) and Android (`VpnService` via the `libtachyon.so` JNI library or standalone PIE binary).

> **`client` build profile and config format:** when compiling mobile libraries, the profile without server inbounds (`--no-default-features --features "client,clash-api"`) is recommended to reduce binary size while retaining full client protocol, routing, DNS, and subscription support. The C ABI functions (`tachyon_core_check`, `tachyon_core_start`, `tachyon_core_reload`) and the Android JNI `start(...)` method expect compiled/legacy JSON (`serde_json::from_str`), while JNI `check(...)` accepts `tachyon/v1` YAML, Clash/Mihomo YAML, and JSON. If the host app stores `tachyon/v1` YAML or Clash YAML profiles, compile them to IR JSON in Rust (`core_config::parse_and_check_warnings`) or extract nodes/profiles via `tachyon_core_parse_subscription` / `parseSubscription`.

---

## iOS (`NEPacketTunnelProvider` + `TachyonCore.xcframework`)

### Release Artifact and XCFramework Structure

Each release publishes `tachyon-core-ios-xcframework-v0.7.7.tar.gz`, containing `TachyonCore.xcframework` with static libraries for two slices:
- The `include/tachyon_core.h` header also exports `tachyon_core_fetch_subscription`, `tachyon_core_parse_subscription`, `tachyon_core_set_network_state`, and the other C ABI helpers (parity with Android JNI for fetching, decrypting `happ://crypt*`/`incy://crypt1`/`v2raytun://crypt`, and parsing subscriptions without Swift-side parsers).

| XCFramework Slice | Rust Target Triple | Purpose |
|---|---|---|
| `ios-arm64` | `aarch64-apple-ios` | Physical iPhone / iPad devices (ARMv8 AES/PMULL/NEON) |
| `ios-arm64-simulator` | `aarch64-apple-ios-sim` | iOS Simulator on Apple Silicon |

Inside each slice under `Headers/` you will find:
- `tachyon_core.h`: C ABI header file (see [Embedding via Rust and C ABI](embedding-rust-and-c.md));
- `module.modulemap`:
  ```text
  module TachyonCore {
      header "tachyon_core.h"
      export *
  }
  ```

### Adding to Xcode

1. Extract `TachyonCore.xcframework` and add it to your Xcode project.
2. In the Network Extension (**PacketTunnel**) target settings under **Frameworks and Libraries**, set `TachyonCore.xcframework` to **Do Not Embed** (the static library is linked into the extension binary).
3. Link the system frameworks `NetworkExtension`, `Security`, `SystemConfiguration`, and `libresolv.tbd`.
4. Import the module in Swift: `import TachyonCore`.

### iOS Jetsam Memory Limit (50 MiB) and Automatic Adaptation

An `NEPacketTunnelProvider` extension on iOS is constrained by a strict Jetsam memory limit (~50 MiB) regardless of the device's physical RAM. When compiled with `target_os = "ios"`, the core adapts automatically:
- `HardwareProfile::detect()` caps the effective RAM profile at `50 MiB`, regardless of `sysctl hw.memsize`;
- the embedded C ABI Tokio runtime caps worker threads at `min(hw.workers, 2)` (unless overridden via `TACHYON_WORKERS`);
- stream buffers (`32..=56 KiB`), relay pools, DNS cache capacity, FakeIP, and UDP NAT tables scale to the 50 MiB profile;
- a background memory-pressure monitor task and the `POST /tachyon/memory/trim` endpoint purge buffer pools and caches as RSS grows.

Additional configuration recommendations for iOS (see also [Compact Mobile Config Example](../../06-examples/07-mobile-embedded-tun.yaml)):
- use compact `.trs` rule sets (zero-copy `mmap`, avoiding loading rule trees onto the process heap);
- set `auto_route: false` on the `tun` inbound (`NEPacketTunnelNetworkSettings` manages routes and DNS);
- store `cache.db` inside the shared App Group container (`FileManager.default.containerURL(forSecurityApplicationGroupIdentifier:)`).

### Lifecycle and Passing `tun_fd`

On iOS, the extension process cannot open `utun` directly: the file descriptor is provided by the system after calling `setTunnelNetworkSettings(...)`.
- Pass the obtained `tun_fd >= 0` as the second argument to `tachyon_core_start(config_json, tun_fd)`.
- The engine validates the compiled/legacy JSON config, then automatically injects `"fd": tun_fd` into every `"type": "tun"` inbound and switches the descriptor to non-blocking mode (`O_NONBLOCK`).
- On subsequent calls to `tachyon_core_reload(new_config_json)`, the saved `tun_fd` is reused automatically; if inbounds are unchanged, `reload_in_place` runs without dropping active connections.
- For non-TUN mode (local proxy only), pass `tun_fd = -1`.

### Swift Wrapper and `NEPacketTunnelProvider` Example

```swift
import Foundation
import NetworkExtension
import TachyonCore

enum TachyonCoreError: LocalizedError {
    case engine(String)

    var errorDescription: String? {
        switch self {
        case .engine(let message): return message
        }
    }
}

final class TachyonBridge {
    static let shared = TachyonBridge()
    private let queue = DispatchQueue(label: "org.tachyon.core.control")

    var version: String {
        String(cString: tachyon_core_version())
    }

    var isRunning: Bool {
        tachyon_core_is_running() == 1
    }

    private func takeLastError() -> String {
        guard let ptr = tachyon_core_last_error() else {
            return "unknown error"
        }
        defer { tachyon_core_string_free(ptr) }
        return String(cString: ptr)
    }

    func check(configJson: String) throws {
        try queue.sync {
            let rc = configJson.withCString { tachyon_core_check($0) }
            if rc != 0 {
                throw TachyonCoreError.engine(takeLastError())
            }
        }
    }

    func start(configJson: String, tunFd: Int32) throws {
        try queue.sync {
            let rc = configJson.withCString { tachyon_core_start($0, tunFd) }
            if rc != 0 {
                throw TachyonCoreError.engine(takeLastError())
            }
        }
    }

    func reload(configJson: String) throws {
        try queue.sync {
            let rc = configJson.withCString { tachyon_core_reload($0) }
            if rc != 0 {
                throw TachyonCoreError.engine(takeLastError())
            }
        }
    }

    func stop() {
        queue.sync {
            _ = tachyon_core_stop()
        }
    }
}

final class PacketTunnelProvider: NEPacketTunnelProvider {
    override func startTunnel(
        options: [String: NSObject]?,
        completionHandler: @escaping (Error?) -> Void
    ) {
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        settings.mtu = 1400
        let ipv4 = NEIPv4Settings(addresses: ["172.19.0.1"], subnetMasks: ["255.255.255.252"])
        ipv4.includedRoutes = [NEIPv4Route.default()]
        settings.ipv4Settings = ipv4
        settings.dnsSettings = NEDNSSettings(servers: ["172.19.0.2"])

        setTunnelNetworkSettings(settings) { [weak self] error in
            if let error {
                completionHandler(error)
                return
            }
            guard let self else { return }
            guard let tunFd = self.resolveTunnelFileDescriptor() else {
                completionHandler(TachyonCoreError.engine("utun file descriptor not found"))
                return
            }
            do {
                let configJson = try self.loadConfigJson()
                try TachyonBridge.shared.start(configJson: configJson, tunFd: tunFd)
                completionHandler(nil)
            } catch {
                completionHandler(error)
            }
        }
    }

    override func stopTunnel(
        with reason: NEProviderStopReason,
        completionHandler: @escaping () -> Void
    ) {
        TachyonBridge.shared.stop()
        completionHandler()
    }

    private func resolveTunnelFileDescriptor() -> Int32? {
        // KVC on NEPacketTunnelFlow (standard approach in NetworkExtension)
        if let fd = packetFlow.value(forKeyPath: "socket.fileDescriptor") as? Int32, fd >= 0 {
            return fd
        }
        return nil
    }

    private func loadConfigJson() throws -> String {
        // Read compiled JSON configuration from the App Group container
        fatalError("provide compiled config JSON from App Group container")
    }
}
```

> Execute all blocking calls (`tachyon_core_start`, `tachyon_core_reload`, `tachyon_core_stop`) on a dedicated serial `DispatchQueue`, never on the main thread.

---

## Android (`VpnService` + JNI `libtachyon.so`)

### Release Artifacts and Compatibility

For Android (API 24+ / Android 7.0+), releases provide two artifact types for `arm64-v8a`, `armeabi-v7a`, and `x86_64`:

| Android ABI | JNI Library (In-Process Embedding) | Standalone PIE Binary |
|---|---|---|
| `arm64-v8a` | `libtachyon-arm64-v8a.so` | `tachyon-core-aarch64-linux-android-v0.7.7.tar.gz` |
| `armeabi-v7a` | `libtachyon-armeabi-v7a.so` | `tachyon-core-armv7-linux-androideabi-v0.7.7.tar.gz` |
| `x86_64` | `libtachyon-x86_64.so` | `tachyon-core-x86_64-linux-android-v0.7.7.tar.gz` |

Build details:
- Dynamically linked against Bionic (NDK API 24+).
- ELF segments aligned to **16 KB** (`-Wl,-z,max-page-size=16384`) for full compliance with Android 15/16 (16 KB page size) while remaining compatible with 4 KB page devices.
- Runtime dispatch for ARMv8 AES/PMULL/NEON hardware instructions is enabled on `arm64-v8a`.

Library placement in an Android project (rename files to `libtachyon.so`):

```text
app/src/main/jniLibs/
├── arm64-v8a/libtachyon.so
├── armeabi-v7a/libtachyon.so
└── x86_64/libtachyon.so
```

Load the library with `System.loadLibrary("tachyon")`.

### JNI Interface (`org.tachyon.vpn.TachyonCore`)

All native methods are bound to the **`org.tachyon.vpn.TachyonCore`** class:

| Kotlin / Java Method | Return Value | Purpose |
|---|---|---|
| `start(config: String, tunFd: Int, protectPath: String, logPath: String): Int` | `0` (success) or `-1` | Validates JSON config, injects platform parameters, and starts the core. Blocking call (run off the main thread and never concurrently with `stop()`). |
| `stop(): Int` | `0` (success) or `-1` | Stops listeners, waits for tasks to finish (`shutdown_wait`), and shuts down the Tokio runtime. Blocking call. |
| `lastError(): String?` | Error string | Last error message recorded when `-1` was returned. |
| `version(): String?` | `"0.7.7"` | Embedded core version. |
| `nativeStats(): String?` | JSON | Counters and active balancer telemetry: `{"running":true,"up":N,"down":N,"connections":M,"balancer":{"tag":...,"now":...,"mode":...,"telemetry":...}}`. |
| `check(config: String): String?` | JSON | Configuration validation (`tachyon/v1` YAML, Clash YAML, or JSON) without starting: `{"ok":true,"warnings":[...]}` or `{"ok":false,"error":"..."}`. |
| `fetchSubscription(url: String, customUa: String, sendHwid: Boolean, customHwid: String, insecure: Boolean): String?` | JSON | Adaptive subscription fetch and parse (if the core is running, tries `socks5://127.0.0.1:2080` first, then direct). Returns `{"ok":true,"body":...,"nodes":[...],"primary_tags":[...],"user_agent":...,"user_info":{...}}` or `{"ok":false,"error":...}`. |
| `parseSubscription(payload: String): String?` | JSON | Offline subscription parsing across all formats: `{"ok":true,"nodes":[...],"primary_tags":[...]}` or `{"ok":false,"error":...}`. |
| `protectOpen(path: String): Int` | `0` or `-1` | Binds a Unix domain socket at `path` (removing any stale socket file first). Call before `start(...)`. |
| `protectLoop(service: Any): Int` | `0` or `-1` | Blocking loop receiving file descriptors over the socket; calls `service.protect(int): boolean` (JNI signature `(I)Z`) for each fd. Run on a dedicated background thread. |
| `protectClose(): Int` | `0` | Stops `protectLoop` and closes the listening Unix socket. |

### Automatic Configuration Modification Inside `start(...)`

In an Android app, the supplied JSON document passes `check_str_warnings` validation as-is (without non-standard fields), after which the JNI layer performs the following steps:
1. Expands subscription sections (if present).
2. If `tunFd >= 0`, injects `"fd": tunFd` into every `"type": "tun"` inbound (if `tunFd < 0`, the field is omitted for non-TUN mode).
3. If `protectPath` is non-empty, injects `"protect_path": protectPath` into all `outbounds` and `endpoints` entries that do not already specify it.
4. Removes the `ntp` section (on Android, the built-in NTP opens an unprotected UDP socket that would loop back into TUN while the VPN is active).
5. If `logPath` is non-empty, sets `"log.output": logPath` (when a `log` section is present) and executes `chdir` to the parent directory of `logPath` so `cache.db` and rule-set caches are created in a writable app directory rather than the read-only process root.

### Protecting Outbound Sockets from Routing Loops (`protect_path`)

When Android `VpnService` routes all device traffic into TUN, `tachyon-core`'s own outbound sockets must be excluded from the VPN via `VpnService.protect(fd)`.

Protocol over the `protect_path` Unix socket:
1. When creating each outbound socket, `tachyon-core` connects to the `protect_path` Unix domain socket.
2. Sends a 1-byte payload accompanied by an `SCM_RIGHTS` control message carrying the socket descriptor (`RawFd`).
3. The server side (`protectLoop` inside `libtachyon.so`, or an external helper when using the PIE binary) receives the duplicated descriptor, calls `VpnService.protect(dupFd)`, closes the duplicate, and sends 1 confirmation byte (`0x01`) back to the client.
4. If `protect()` returns `false`, the socket is closed without sending confirmation, and the core treats the connection as unprotected (`failed to protect fd` error).

Startup and shutdown order:
- **Start**: `protectOpen(protectSock)` -> start `protectLoop(vpnService)` thread -> `VpnService.Builder().establish()` -> `start(config, tunFd, protectSock, logPath)`.
- **Stop**: `stop()` -> `protectClose()` -> `tunInterface.close()`.

### Kotlin Wrapper and `VpnService` Example

```kotlin
package org.tachyon.vpn

import android.content.Intent
import android.net.VpnService
import android.os.ParcelFileDescriptor
import java.io.File
import java.util.concurrent.Executors

object TachyonCore {
    init {
        System.loadLibrary("tachyon")
    }

    external fun start(config: String, tunFd: Int, protectPath: String, logPath: String): Int
    external fun stop(): Int
    external fun lastError(): String?
    external fun version(): String?
    external fun nativeStats(): String?
    external fun check(config: String): String?
    external fun fetchSubscription(
        url: String,
        customUa: String,
        sendHwid: Boolean,
        customHwid: String,
        insecure: Boolean
    ): String?
    external fun parseSubscription(payload: String): String?
    external fun protectOpen(path: String): Int
    external fun protectLoop(service: VpnService): Int
    external fun protectClose(): Int
}

class TachyonVpnService : VpnService() {
    private val controlExecutor = Executors.newSingleThreadExecutor()
    @Volatile private var tunPfd: ParcelFileDescriptor? = null
    @Volatile private var protectThread: Thread? = null

    fun startCore(configJson: String) {
        controlExecutor.execute {
            val workDir = File(filesDir, "tachyon").apply { mkdirs() }
            val protectSock = File(workDir, "protect.sock").absolutePath
            val logPath = File(workDir, "tachyon-core.log").absolutePath

            check(TachyonCore.protectOpen(protectSock) == 0) {
                "protectOpen failed: ${TachyonCore.lastError()}"
            }

            val loopThread = Thread({
                TachyonCore.protectLoop(this@TachyonVpnService)
            }, "tachyon-protect").apply {
                isDaemon = true
                start()
            }
            protectThread = loopThread

            val pfd = Builder()
                .setSession("Tachyon")
                .setMtu(1400)
                .addAddress("172.19.0.1", 30)
                .addRoute("0.0.0.0", 0)
                .addDnsServer("172.19.0.2")
                .addDisallowedApplication(packageName)
                .establish()
                ?: throw IllegalStateException("VpnService.Builder.establish() returned null")
            tunPfd = pfd

            val rc = TachyonCore.start(configJson, pfd.fd, protectSock, logPath)
            if (rc != 0) {
                val err = TachyonCore.lastError()
                TachyonCore.protectClose()
                pfd.close()
                tunPfd = null
                throw IllegalStateException("TachyonCore.start failed: $err")
            }
        }
    }

    fun stopCore() {
        controlExecutor.execute {
            TachyonCore.stop()
            TachyonCore.protectClose()
            protectThread?.join(500)
            protectThread = null
            tunPfd?.close()
            tunPfd = null
        }
    }

    override fun onDestroy() {
        stopCore()
        controlExecutor.shutdown()
        super.onDestroy()
    }

    override fun onRevoke() {
        stopCore()
        stopSelf()
        super.onRevoke()
    }
}
```

### Using the Standalone PIE Binary on Android

If the application architecture spawns `tachyon-core` as a child process instead of using JNI (`libtachyon.so`):
- Place the `tachyon-core` binary at `jniLibs/<abi>/libtachyon_exec.so` (so Android extracts it with execute permissions into `applicationInfo.nativeLibraryDir`, provided `android:extractNativeLibs="true"`).
- Run a Unix socket server in the app (`LocalServerSocket` / `UnixServerSocket`) that receives `SCM_RIGHTS` + 1 byte and replies with 1 byte after calling `VpnService.protect(fd)`.
- Pass `tun_fd` via an inherited file descriptor and the `TACHYON_TUN_FD` environment variable (or the `fd` field), and pass the socket path via `protect_path` on each outbound/endpoint. When launched as a standalone child process, the binary natively accepts `tachyon/v1` YAML (`config.yaml`), Clash YAML, and JSON.
