# Cryptography, TLS, uTLS, REALITY, ECH, and QUIC

> **Language:** [Русский](../../01-architecture/crypto-and-tls.md) · **English**

The cryptographic and TLS subsystem of `tachyon-core` (`v0.7.7`) is concentrated in two crates: `core-crypto` and `core-tls`. The entire implementation is written in pure Rust without C/C++, CGO, `ring`, `aws-lc-rs`, `openssl`, or a C cross-compiler. This enables a unified build across all target architectures, including tier-3 `mips`/`mipsel` and `armv6` soft-float.

---

## 1. Pure-Rust Cryptography and Compilation Profile

The `core-crypto` crate implements `rustls::crypto::CryptoProvider` and the QUIC cryptographic layer (`quinn_proto::crypto`) on top of RustCrypto primitives (`aes`, `aes-gcm`, `chacha20poly1305`, `sha2`, `sha3`, `hmac`, `hkdf`, `x25519-dalek`, `p256`, `p384`, `ml-kem`, `blake2`, `argon2`, `subtle`) and custom SIMD AEAD implementations.

### Build Optimization Strategy

`Cargo.toml` splits optimization profiles:
- **Control plane (`[profile.release]`)**: `opt-level = "z"`, `lto = true`, `codegen-units = 1`, `panic = "abort"`, `strip = "symbols"`, `overflow-checks = false` - minimum binary size for routers with constrained flash memory.
- **Cryptography and data hot path (`[profile.release.package.*]`)**: `opt-level = 3` for `core-crypto`, `core-tls`, `aes`, `aes-gcm`, `ghash`, `polyval`, `chacha20`, `chacha20poly1305`, `poly1305`, `ctr`, `cipher`, `universal-hash`, `sha2`, `hmac`, `memchr`, `curve25519-dalek`, `x25519-dalek`, `ml-kem`, `blake2`, `rustls`, `tokio-rustls`, `quinn*`, `h2`, `h3*`, `smoltcp`, `tokio`, `bytes`.

### Supported `CryptoProvider` Algorithms

| Category | Algorithms |
|---|---|
| TLS 1.3 cipher suites | `TLS_AES_128_GCM_SHA256` (`0x1301`), `TLS_AES_256_GCM_SHA384` (`0x1302`), `TLS_CHACHA20_POLY1305_SHA256` (`0x1303`) - all with QUIC support (`KeyBuilder`). |
| TLS 1.2 cipher suites | `TLS_ECDHE_{ECDSA,RSA}_WITH_{AES_128_GCM_SHA256, AES_256_GCM_SHA384, CHACHA20_POLY1305_SHA256}`. |
| Key exchange (KX) | `X25519MLKEM768` (`0x11ec`, hybrid post-quantum for TLS 1.3), `X25519`, `secp256r1` (P-256), `secp384r1` (P-384). |
| Signing and verification | ECDSA (P-256/SHA-256, P-384/SHA-384, P-521/SHA-512), Ed25519, RSA PKCS#1 / PSS (SHA-256/384/512), pure-Rust verification of FIPS 204 post-quantum signatures (`ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`). |
| Entropy source | System `OsRng` (`getrandom`). |

### Automatic ISA-Based Cipher Suite Prioritization

During provider initialization, `CpuCaps::detect().prefers_chacha()` checks for hardware `AES + PMULL` (`AES-NI + PCLMULQDQ` on `x86_64` or `AES + PMULL` on `aarch64`):
- On CPUs with hardware AES-GCM, `TLS_AES_128_GCM_SHA256` and `TLS_AES_256_GCM_SHA384` are placed first, followed by `TLS_CHACHA20_POLY1305_SHA256`.
- On CPUs without hardware AES (`MIPS 24Kc`/`1004Kc`, `ARMv6`/`ARMv7`, `Cortex-A53` without Crypto Extensions, `RISC-V`), priority automatically goes to `TLS_CHACHA20_POLY1305_SHA256`, while keeping `TLS_AES_128_GCM_SHA256` in the list (required by RFC 9001 for QUIC Initial packets).

---

## 2. Runtime ISA Dispatch (`cpu.rs`, `fastgcm.rs`, `fastchacha.rs`)

Baseline targets are compiled without globally enabling instruction sets that could trigger `SIGILL` on older CPUs:
- `x86_64-unknown-linux-musl` is compiled with `-C target-cpu=x86-64` (v1 baseline), suitable for Celeron/Atom J1900/J4125/N5105 and `kvm64` virtual machines.
- `aarch64-unknown-linux-musl` and Android/Apple `aarch64` are compiled with `--cfg aes_armv8 --cfg polyval_armv8 --cfg chacha20_force_neon` (without global `-C target-feature=+aes,+pmull`): instructions are emitted only inside `#[target_feature]` functions invoked strictly after a runtime check.
- `armv7` is compiled for baseline `v7a + vfp3-d16` (without forced `+neon` to avoid `SIGILL` on SoCs without NEON).
- `armv6` and `mips`/`mipsel` are compiled in soft-float mode (`+soft-float`, without hardware FPU or SIMD).

### CPU Capability Detection (`CpuCaps`)

| Architecture | Runtime Detection Method | Tracked Extensions |
|---|---|---|
| `x86_64` | `std::is_x86_feature_detected!` (CPUID) | `aes`, `pclmulqdq`, `sha`, `sse4.2` (`crc32`), `avx2`, `ssse3`, `sse4.1`, `bmi2`, `vaes`, `vpclmulqdq`. |
| `aarch64` (Linux/Android) | `libc::getauxval(AT_HWCAP)` (with fallback to `is_aarch64_feature_detected!`) | `ASIMD` (`neon`), `AES`, `PMULL`, `SHA2`, `CRC32`. |
| `aarch64` (macOS/iOS) | `std::arch::is_aarch64_feature_detected!` | `aes`, `pmull`, `sha2`, `crc`, `neon`. |
| `arm` (Linux/Android) | `getauxval(AT_HWCAP)` + `getauxval(AT_HWCAP2)` | `NEON`, `AES`, `PMULL`, `SHA2`, `CRC32`. |
| `mips`, `mipsel`, `riscv64`, `no_std` | Compile-time `probe_const()` | Baseline software path (`soft`). |

### AEAD Dispatch Hierarchy

```mermaid
flowchart TD
    gcm["AES-GCM (128 / 256)"] --> afalg_g{"Linux AF_ALG calibrated and len >= threshold?"}
    afalg_g -->|yes| k_gcm["Linux kernel AF_ALG (DMA crypto engine)"]
    afalg_g -->|no| vaes{"x86_64: VAES + VPCLMULQDQ + AVX2?"}
    vaes -->|yes| g_vaes["256-bit VAES + VPCLMULQDQ"]
    vaes -->|no| aesni{"x86_64: AES-NI + PCLMULQDQ + SSE4.1?"}
    aesni -->|yes| g_ni["8-block AES-NI + aggregated GHASH (H^8..H^1)"]
    aesni -->|no| armv8{"aarch64: AES + PMULL + NEON?"}
    armv8 -->|yes| g_v8["8-block AESE + PMULL + aggregated GHASH"]
    armv8 -->|no| g_soft["RustCrypto aes-gcm (soft)"]

    chacha["ChaCha20-Poly1305"] --> afalg_c{"Linux AF_ALG calibrated and len >= chacha_threshold?"}
    afalg_c -->|yes| k_cc["Linux kernel AF_ALG rfc7539"]
    afalg_c -->|no| avx2{"x86_64: AVX2 + BMI2 and len >= 256 B?"}
    avx2 -->|yes| c_avx2["8-block AVX2 ChaCha20 + 4-lane Poly1305"]
    avx2 -->|no| sse2{"x86_64 (baseline SSE2)?"}
    sse2 -->|yes| c_sse2["4-block SSE2 (incl. short 2B Shadowsocks blocks)"]
    sse2 -->|no| neon{"aarch64 little-endian: NEON?"}
    neon -->|yes| c_neon["4-block NEON (all sizes >= 0 B)"]
    neon -->|no| c_soft["RustCrypto ChaCha20 + Poly1305 (soft)"]
```

On authentication tag verification failure (`open() == false`), all branches forcibly zero out the output buffer so no decrypted fragments remain in memory.

---

## 3. Linux `AF_ALG` Kernel Acceleration

`core-crypto/src/afalg.rs` offloads `AES-GCM` and `ChaCha20-Poly1305` (`rfc7539(chacha20,poly1305)`) operations to Linux kernel hardware DMA accelerators (e.g., NXP CAAM, MediaTek EIP93) over `AF_ALG` sockets (`38`, `SOL_ALG = 279`, type `aead`).

### Interaction Contract and Self-Calibration

1. **Zero extra copies**: `sendmsg` passes `aad || plaintext` (or `aad || ciphertext || tag`) as scatter-iovec with control messages `ALG_SET_OP`, `ALG_SET_IV` (12 bytes), and `ALG_SET_AEAD_ASSOCLEN`; `recvmsg` uses the exact total buffer length (avoiding `af_alg_wait_for_data` blocking).
2. **Auto-activation conditions**:
   - For AES-GCM, `AF_ALG` does not start if the CPU already has hardware SIMD (`has_aes_gcm_simd()`).
   - For ChaCha20-Poly1305, `AF_ALG` does not start if `AVX2 + BMI2` or `NEON` is available.
3. **Self-test (`self_test`)**: runs once per process against the RustCrypto reference (16- and 32-byte keys, AAD below and above the 128-byte stack threshold, corrupted-tag test verifying buffer zeroing, corrupted-nonce test). On any mismatch, `AF_ALG` is disabled completely.
4. **Threshold calibration (`threshold`)**: the kernel races against the software branch across increasing record sizes `256`, `1024`, `1440`, `4096`, `16384` bytes. The first size at which `AF_ALG` is at least as fast as the software path becomes the cutoff threshold; shorter packets stay in userspace (due to `sendmsg`/`recvmsg` syscall pair overhead). If the kernel loses at all sizes or `AF_ALG` is blocked by seccomp (as in Docker by default), the threshold is `0` (disabled).
5. **Manual control**:
   - `TACHYON_AF_ALG=off` or `0` - force-disable `AF_ALG`.
   - `TACHYON_AF_ALG=on`, `1`, or `force` - forced mode (`1`-byte threshold, used in tests and for forced DMA offload).

---

## 4. TLS 1.3 Stack and Certificate Verification

`tachyon-core` uses two complementary TLS paths:
- **Standard `rustls` / `tokio-rustls`** (with the `core-crypto` provider): used for standard TLS (including TLS 1.2/1.3) and QUIC.
- **Custom async TLS 1.3 stack (`core-tls::{client, server, record, tls13, messages}`)** over any `AsyncRead + AsyncWrite`: provides full control over the byte layout of `ClientHello` (uTLS), REALITY authentication embedding, ECH, direct stream passthrough without re-encryption (`Vision` direct read/write), and certificate compression.

### Capabilities of the Custom `core-tls` Stack

| Component | Implemented Behavior |
|---|---|
| Record layer (`record.rs`, `tls_utls.rs`) | Batched TLS 1.3 record reads (`2` records at `< 56 MiB`, `3` at `< 96 MiB`, `7` records `~114.8 KiB` at `>= 96 MiB` - strictly below musl's 128 KiB `mmap` threshold), gradual outbound fragment ramp-up to `MAX_FRAGMENT` (16 KiB), single-record mode (`vision_framing`), and direct read/write switching (`enable_direct_read` / `enable_direct_write`) for XTLS Vision. |
| Session resumption (PSK) | Client-side `NewSessionTicket` cache (`MAX_PSK_CACHE_KEYS = 256`, up to 4 tickets per key, max lifetime 7 days). |
| Certificate compression (RFC 8879) | `CompressedCertificate` decoding for `zlib` (`1`), `brotli` (`2`), and `zstd` (`3`, pure-Rust `ruzstd`) with a strict `1 MiB` decompression limit and verification that the algorithm was actually advertised in `ClientHello`. |
| Server replay protection (`ReplayBloomFilter`) | Two-generation lock-free atomic Bloom filter (`2 × 8 KiB = 16 KiB`, `AtomicU32` for 32-bit `mips`/`mipsel`, rotating every 120 s or 8192 entries) to filter out replayed ClientHello / REALITY packets. |
| Clock skew handling (`NtpTimeProvider`) | Global atomic offset `NTP_OFFSET_MS` is applied when validating certificate validity windows and REALITY timestamps, even when the router's system clock is unsynchronized. |
| Certificate verification (`verify.rs`) | `WebpkiVerifier` backed by embedded Mozilla root store (`webpki-roots`, shared `Arc<RootCertStore>` without copying ~140 roots per connection), SHA-256 pinning (hex and base64, including connections by IP address without SNI), `RealityVerifier`, explicit `AcceptsAnything` for `insecure: true`. |
| Timeouts and `HelloRetryRequest` | Configurable outbound handshake timeout `tls.handshake_timeout` (default `10s`); proper TLS 1.3 `HelloRetryRequest` key exchange retry (including `secp256r1` negotiation for `chrome` and `safari` profiles). |
| Hot server certificate reload | Reloads `certificate_path`/`key_path` pairs and inline `certificate`/`key` on `SIGHUP` and `PUT /configs` across all server TLS/QUIC inbounds; before activation, the new pair is checked for public-key and signature consistency, keeping the previous certificate on error. |

---

## 5. uTLS ClientHello Profiles

`core-tls/src/fingerprints.rs` and the `core-config` validator support **13 named profiles** and **2 dynamic modes** (15 canonical identifiers total), as well as alias normalization for `hello*` / `okhttp*` / `randomizedalpn` / `randomizednoalpn`.

Each fingerprint is stored as a compact data table: cipher suite list, ordered extension list, and static extension bodies. `random`, `session_id`, `SNI`, `ALPN`, `GREASE` (fresh unique RFC 8701 values per connection with no slot collisions), and ephemeral `key_share` keys are generated freshly on every handshake in `hello::build`.

| Profile | Type | Description and Features |
|---|---|---|
| `chrome` | Static | Modern Google Chrome 155: GREASE, `X25519MLKEM768` + `X25519` in `key_share`, ALPS, `compress_certificate`, `ECH` GREASE. On CPUs without hardware AES, a ChaCha20-first cipher suite order variant is used (matching BoringSSL). |
| `chrome_psk` | Static | Chrome profile with PSK session resumption support. |
| `chrome_psk_shuffle` | Shuffled | Chrome profile with PSK and permutation of inner extensions (between outer GREASE slots) per handshake. |
| `chrome_padding_psk_shuffle` | Shuffled | Chrome profile with PSK, padding, and extension permutation per handshake. |
| `chrome_pq` | Static | Chrome profile with explicit `X25519MLKEM768` post-quantum key exchange. |
| `chrome_pq_psk` | Static | Chrome profile with `X25519MLKEM768` post-quantum key exchange and PSK. |
| `firefox` | Static | Modern Firefox 148: `X25519MLKEM768` (reusing the X25519 half of the hybrid in a separate share, matching browser behavior), `zlib`/`brotli`/`zstd` certificate compression. |
| `safari` | Static | Modern Safari: characteristic cipher suite and extension order, independent X25519 keys. |
| `edge` | Static | Microsoft Edge profile. |
| `ios` | Static | iOS Safari/TLS profile. |
| `android` | Static | Android OkHttp/TLS profile (accepts `okhttp*`, `helloandroid_*` aliases). |
| `360` | Static | 360 Browser profile. |
| `qq` | Static | QQ Browser profile. |
| `random` | Dynamic (per process) | Picks a random profile once on first use from `{chrome, firefox, safari, qq}` and pins it for the process lifetime (`OnceLock`). |
| `randomized` | Dynamic (per connection) | Builds a shuffled set of extensions and optional cipher suites based on Chrome for every handshake while preserving mandatory TLS 1.3 fields (`SNI`, `ALPN`, `supported_groups`, `key_share`). |

---

## 6. REALITY Protocol (X25519 and Post-Quantum `X25519MLKEM768`)

REALITY is implemented on both sides (client and server) in `core-tls/src/{reality.rs, keyshare.rs, verify.rs, server.rs}`.

### Client Authentication Inside `ClientHello`

```mermaid
sequenceDiagram
    participant C as tachyon-core Client
    participant S as REALITY Server
    participant D as Camouflage Domain (dest)

    Note over C: 1. Generate key_share (X25519 or X25519MLKEM768)
    Note over C: 2. ECDH(client_x25519_priv, server_reality_pub) -> shared_secret
    Note over C: 3. auth_key = HKDF-SHA256(salt=random[0..20], ikm=shared_secret, info='REALITY')
    Note over C: 4. session_id[0..16] = version(3B) | 0x00 | unix_time(4B) | short_id(up to 8B)
    Note over C: 5. AES-256-GCM(key=auth_key, nonce=random[20..32], aad=ClientHello_zeroed_sid)
    C->>S: ClientHello (uTLS + sealed 32B SessionId)
    alt Valid auth_key, short_id, time window, and not replay
        S->>C: ServerHello + ephemeral Ed25519 certificate (sig = HMAC-SHA512)
        Note over C: RealityVerifier validates HMAC-SHA512 and CertificateVerify
    else Unknown client / active probing / replay
        S->>D: Transparent TCP proxying to camouflage target
        D-->>C: Authentic TLS response and camouflage domain certificate
    end
```

### Post-Quantum Hybrid `X25519MLKEM768` (`0x11ec`)

- The `key_share` layout follows `draft-ietf-tls-ecdhe-mlkem-05`:
  - client share: `ML-KEM-768 encapsulation key (1184 B) || X25519 pub (32 B) = 1216 B`;
  - server share: `ML-KEM-768 ciphertext (1088 B) || X25519 pub (32 B) = 1120 B`;
  - TLS shared secret: `ML-KEM shared secret (32 B) || X25519 shared secret (32 B) = 64 B`.
- To derive REALITY's `auth_key` when a hybrid share is present in `key_share`, the X25519 half of that share (`offered[1184..1216]`) is used so client and server deterministically derive the same 32-byte secret without an extra round-trip.
- The `tls.reality.support_x25519mlkem768` flag forcibly injects the hybrid share into `ClientHello` even for browser profiles that by default send only the group name without the share itself.

### Certificate Verification and Silent Substitution Protection

- **REALITY server authenticity check (`RealityVerifier`)**: the server issues an ephemeral Ed25519 certificate (both X.509 v3 and X.509 v1 without version tag `[0]` are supported, as well as both ASN.1 SPKI encodings - with and without `NULL`), with `HMAC-SHA512(auth_key, ed25519_pub)` as the outer signature. The client checks HMAC equality and then verifies the `CertificateVerify` signature with that Ed25519 key. Clients and REALITY configurations without `SNI` (connecting directly to the server's IP address) are supported.
- **Camouflage domain fallback detection**: if the server does not recognize the client (wrong key, `short_id`, clock skew), it transparently forwards the connection to the camouflage site, which returns a genuine certificate with a valid trust chain. `RealityVerifier` records a verdict (`verdict()`): if the certificate lacks an Ed25519 key or the signature does not match `HMAC-SHA512(auth_key, pub)`, verification falls back to standard `WebpkiVerifier` and reports this to the caller, preventing a tunnel from silently establishing with an unrelated host.
- **Server-side anti-replay**: `ReplayBloomFilter` filters out replayed `ClientHello`s, forwarding them to the camouflage domain.

---

## 7. Encrypted Client Hello (ECH)

`core-tls/src/ech.rs` implements ECH according to **RFC 9849** (`draft-ietf-tls-esni-18`, extension `0xfe0d`) over a custom pure-Rust implementation of **HPKE (RFC 9180)**:
- **KEM**: `DHKEM(X25519, HKDF-SHA256)` (`0x0020`).
- **KDF**: `HKDF-SHA256` (`0x0001`).
- **AEAD**: `AES-128-GCM` (`0x0001`), `AES-256-GCM` (`0x0002`), `ChaCha20-Poly1305` (`0x0003`).

Supported modes for obtaining and applying `ECHConfigList`:
1. Static configuration from `tls.ech.config` / `config_path` (PEM or Base64/URL-safe Base64).
2. Automatic lookup of `HTTPS` (`TYPE65`) / `SVCB` (`TYPE64`) records via the DNS service (`query_server_name`, `dns_server`, `auto_dns`) with `public_name` caching.
3. Construction of outer `ClientHelloOuter` (with plaintext `public_name` in SNI) and encrypted `ClientHelloInner` (with the real target SNI and shared compressed extensions), plus `grease_fallback` when no valid ECH configuration is present.

---

## 8. QUIC Stack (`quinn` + Pure-Rust Backend)

In `Cargo.toml`, the `quinn` dependency is enabled with `default-features = false, features = ["runtime-tokio"]`, completely excluding `ring` and `aws-lc-rs`. The cryptographic backend for `quinn-proto` is implemented in `core-tls/src/quic/`:

- **`rustls_backend.rs`**: `QuinnHeaderKey`, `QuinnPacketKey`, `TlsSession`, `QuicClientConfig`, and `QuicServerConfig` adapters wired to `core_crypto::provider()`. Retry packet integrity (RFC 9001 §5.8) is computed with pure `aes-gcm` (AES-128-GCM).
- **`rustcrypto.rs`**: `quinn_proto::crypto::{HmacKey, AeadKey, HandshakeTokenKey}` implementations on `hmac`/`hkdf`/`aes-gcm` for stateless reset and address validation tokens.
- **`core-crypto/src/quic.rs`**: QUIC header protection (RFC 9001 §5.4) - 5-byte masking via `AES-128-ECB`, `AES-256-ECB` (with single-shot key schedule expansion), and `ChaCha20`, plus packet AEAD over `fastgcm` / `fastchacha` with SIMD and `AF_ALG` support.

This same QUIC stack powers all QUIC protocols in the core: `hysteria2`, `tuic`, `masque`, `naive` (H3), `tewfai`, `dns` (`quic` / `h3`), and `transport: quic`.

---

## Navigation

- [Documentation Index](../README.md)
- [Core Architecture](./overview.md)
- [Hardware Adaptation, Memory Management, and Flash Protection](./memory-and-hardware.md)
- [Common Configuration Objects (TLS, uTLS, REALITY, ECH)](../02-config/common-objects.md)
- [Protocol Specifications and Compatibility](../03-protocols-and-formats/proxy-wire-specs.md)
- [Operations, Sizing, and Target Platforms](../04-api-and-cli/operations-and-sizing.md)
