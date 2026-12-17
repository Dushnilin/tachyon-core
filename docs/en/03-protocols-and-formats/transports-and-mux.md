# Transport Layer, Multiplexing, and UDP-over-TCP

> **Language:** [Русский](../../03-protocols-and-formats/transports-and-mux.md) · **English**

This document describes the wire contracts, configuration parameters (`tachyon/v1` YAML / JSON), and interaction rules for stream transports (`transport`), the multiplexing layer (`mux` / `multiplex`), and UDP-over-TCP datagram tunneling (`udp_over_tcp`) in `tachyon-core` (`v0.7.7`).

---

## 1. General Stream Transport Stack Architecture

Stream transports sit between the TCP/TLS layer and the proxy protocol (VLESS, VMess, Trojan). To the upper protocol, a transport appears as a full-duplex byte stream.

```mermaid
flowchart LR
    A["TCP / Dialer"] --> B["TLS / REALITY (optional)"]
    B --> C["Transport (ws / httpupgrade / http / grpc / xhttp)"]
    C --> D["Proxy Protocol (VLESS / VMess / Trojan / Shadowsocks)"]
    D --> E["Multiplex (h2mux / smux / yamux) or UoT (v1 / v2)"]
    E --> F["Target TCP or UDP stream"]
```

### Transport and Layer Support Matrix by Protocol

| Protocol | `transport` (Outbound) | `transport` (Inbound) | `multiplex` (Outbound) | `multiplex` (Inbound) | `udp_over_tcp` (Outbound) | `udp_over_tcp` (Inbound) |
| --- | --- | --- | --- | --- | --- | --- |
| VLESS | `ws`, `httpupgrade`, `http`, `grpc`, `xhttp` | `ws`, `httpupgrade`, `http`/`h2`, `grpc`, `xhttp` | Yes (`h2mux`, `smux`, `yamux`) | Yes (`h2mux`, `smux`, `yamux`) | No (native UDP / `xudp`) | Yes (magic address interception) |
| VMess | `ws`, `httpupgrade`, `http`, `grpc`, `xhttp` | `ws`, `httpupgrade`, `http`/`h2`, `grpc`, `xhttp` | Yes (`h2mux`, `smux`, `yamux`) | Yes (`h2mux`, `smux`, `yamux`) | No (native UDP / `xudp`) | Yes (magic address interception) |
| Trojan | `ws`, `httpupgrade`, `http`, `grpc`, `xhttp` | `ws`, `httpupgrade`, `http`/`h2`, `grpc`, `xhttp` | Yes (`h2mux`, `smux`, `yamux`) | Yes (`h2mux`, `smux`, `yamux`) | No (native UDP) | Yes (magic address interception) |
| Shadowsocks | No (uses `plugin` instead) | No | Yes (`h2mux`, `smux`, `yamux`) | Yes (`h2mux`, `smux`, `yamux`) | Yes (v1 / v2) | Yes (magic address interception) |
| SOCKS5 | No | No | No | No | Yes (v1 / v2) | Yes (magic address interception) |
| NaiveProxy | Built-in H2/H3 CONNECT | Built-in H2/H3 CONNECT | No (H2/H3 pooling) | No | Yes (v1 / v2) | Yes (magic address interception) |
| AnyTLS | No (over TLS) | No (over TLS) | Built-in session-mux | Built-in session-mux | Yes (v2, forced for UDP) | Yes (magic address interception) |
| TUIC v5 | No (over QUIC) | No (over QUIC) | QUIC streams | QUIC streams | Yes (`udp_over_stream`, v2) | Yes (magic address interception) |

> Note: the `quic` transport is validated in the configuration schema for backward compatibility with sing-box, but is not implemented on either the server or client side and is rejected with an explicit error upon startup.

### Default ALPN Negotiation

If `tls.alpn` is not explicitly specified in the outbound configuration, the transport layer sets the ALPN list automatically:

| Transport | TLS Mode | Default ALPN | Behavior with Explicit `tls.alpn` |
| --- | --- | --- | --- |
| `ws` | TLS | `["http/1.1"]` | `h3` is removed; without REALITY, narrowed to `["http/1.1"]` |
| `httpupgrade` | TLS | `["http/1.1"]` | `h3` is removed; without REALITY, narrowed to `["http/1.1"]` |
| `http` | TLS | `["h2", "http/1.1"]` | User configuration is used |
| `http` | Plain TCP | none | Forced HTTP/1.1 |
| `grpc` | TLS | `["h2", "http/1.1"]` | User configuration is used |
| `xhttp` | TLS / REALITY | `["h2", "http/1.1"]` | `h3` is removed; with `alpn: ["http/1.1"]` or without TLS, the HTTP/1.1 branch is used |

### Pre-Warmed Connection Pool (`preconnect` / `warm_pool`)

For transports without internal multiplexing (`none`, `httpupgrade`, as well as `ws` without early data), an optional pool of pre-established TCP+TLS+transport connections is supported.

- Configuration at the outbound level or inside `transport`:
  - `preconnect: true` - pool size `2`, `idle_timeout: "45s"`;
  - `preconnect: <N>` - pool size from `1` to `16`, `idle_timeout: "45s"`;
  - `preconnect: { "enabled": true, "size": 4, "idle_timeout": "45s" }`.
- Before checkout, the connection is checked for liveness via a non-blocking read and idle age; after checkout, the pool is asynchronously refilled up to the target size.

---

## 2. Stream Transports (`transport`)

### 2.1. HTTP/1.1 and HTTP/2 (`type: "http"`)

The `http` transport selects the protocol version based on the presence of TLS:

- **Without TLS (HTTP/1.1)**: sends a single streaming HTTP/1.1 request without `Content-Length` and without `Transfer-Encoding: chunked`. The request body and response body are transferred as a continuous byte stream until the connection is closed.
  - Request headers and the first chunk of upper-protocol data are coalesced into a single write.
  - Default method is `PUT`, default path is `/`.
  - If `host` is an array, a random element is chosen for each connection; if the array is empty, `<server>:<port>` is substituted.
  - The client verifies status code `200`; the server responds with `HTTP/1.1 200 OK` with `Content-Type: application/octet-stream` and `Connection: close`.
- **Over TLS (HTTP/2)**: establishes a pooled, reusable HTTP/2 session (`H2`), where each proxy stream is opened as a separate HTTP/2 request (`END_STREAM=false`).
  - When `host` is empty, authority `www.example.com` is used for v2fly/sing-box compatibility.
  - Hop-by-hop headers (`host`, `connection`, `keep-alive`, `proxy-connection`, `transfer-encoding`, `upgrade`, `te`, `trailer`) are filtered out.
  - The server side accepts TLS with ALPN `h2`, HTTP/2 prior-knowledge (`PRI * HTTP/2.0\r\n`), or HTTP/1.1, matching `:path` against the configured `path` (returning `404` on mismatch).

#### `http` Configuration Fields

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `host` | `string \| string[]` | `""` | `Host` header (HTTP/1.1) or `:authority` (HTTP/2); a random element is picked from an array |
| `path` | `string` | `"/"` | Request path (automatically prefixed with `/` on the client) |
| `method` | `string` | `"PUT"` | HTTP request method |
| `headers` | `object \| array` | `{}` | Additional HTTP headers (`{"Name": "Val"}` or `[{"name": "...", "value": "..."}]`) |
| `idle_timeout` | `duration` | `"300s"` | HTTP/2 connection idle interval before sending keep-alive PING / closing |
| `ping_timeout` | `duration` | `"15s"` (when `idle_timeout` is set) | Wait timeout for HTTP/2 PING ACK |

---

### 2.2. HTTP/2 Flow Control Optimization (`WINDOW_UPDATE`)

All transports over HTTP/2 (`http`, `grpc`, `xhttp`, `h2mux`, `naive` H2) share a common HTTP/2 stack configuration with two key engineering parameters:

1. **`WINDOW_UPDATE` generation threshold = `1/32` of the window** (instead of the standard `1/2` in the upstream HTTP/2 implementation).
   - The standard `50%` threshold on high-BDP links (high RTT with high throughput) causes periodic sawtooth sender stalls: until the receiver reads half the window and sends `WINDOW_UPDATE`, the sender hits the window ceiling.
   - With a `1/32` threshold, window updates are sent incrementally in small slices, keeping the pipeline continuously full without excessive memory allocation for oversized windows on RAM-constrained routers.
2. **Hardware scaling of windows and frame size**:
   - For `http`, `grpc`, and `h2mux`, the maximum DATA frame size is capped at `120 KiB` (below the `128 KiB` `mmap` allocation threshold in musl `mallocng`, allowing buffer reuse without `mmap`/`munmap` syscalls).
   - Initial stream windows (`initial_window_size`), connection windows (`initial_connection_window_size`), and `max_send_buffer_size` scale automatically according to the device's available RAM profile.
   - For `xhttp` over HTTP/2, a separate profile is used: `max_frame_size = 1 MiB`, `initial_connection_window_size = 1 GiB + 65535`, `initial_window_size` in the range `1-2 MiB` (<= 512 MiB RAM) or `1-4 MiB` (> 512 MiB RAM), `idle_timeout = 300s`. All parameters can be overridden via `h2_params`.

---

### 2.3. WebSocket (`type: "ws"`)

RFC 6455 implementation carrying the upper-protocol data stream in binary frames (`opcode = 0x2`).

#### Handshake

```text
GET <path> HTTP/1.1\r\n
Host: <host>\r\n
Upgrade: websocket\r\n
Connection: Upgrade\r\n
Sec-WebSocket-Key: <base64(16 random bytes)>\r\n
Sec-WebSocket-Version: 13\r\n
[<early_data_header_name>: <encoded early payload>\r\n]
[<custom headers>]\r\n
\r\n
```

- The client verifies status `101` and the validity of `Sec-WebSocket-Accept = Base64(SHA-1(Sec-WebSocket-Key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))`.
- Precedence for determining the `Host` header: `transport.host` -> `headers["Host"]` -> server address (IPv6 is enclosed in square brackets without zone ID). Any duplicate `Host` header in `headers` is dropped.
- The server side validates the path (including the query string if specified in `path`) and mandatory WebSocket headers; on mismatch, it returns a sing-box-compatible HTTP rejection response.

#### Early Data (`0-RTT` over WebSocket Upgrade)

When `max_early_data > 0` is configured, up to the first `max_early_data` bytes of upper-protocol payload are sent directly in the HTTP Upgrade header:

| `early_data_header_name` Config | Header Name | Client Encoding | Server Reception |
| --- | --- | --- | --- |
| Unset / empty | `Sec-WebSocket-Protocol` | Standard Base64 (with padding) | Decodes URL-safe (padded/unpadded) and Standard Base64 (padded/unpadded); trailing URL path early data (`<path><base64>`) is also supported |
| Set (e.g., `Sec-WebSocket-Protocol` or custom header) | Specified name | URL-safe Base64 without padding (`base64url` no-pad) | Decodes from the specified header in any Base64 variant |

If `headers` specifies the same header name used for early data and early data is non-empty, the user-supplied value is skipped to avoid duplication.

#### Framing (RFC 6455)

- The client masks outgoing frames with a 4-byte key (RFC 6455 §5.3); the server sends unmasked frames.
- Reading supports frames with arbitrary 2/4/10-byte headers (masked and unmasked), automatic `PONG` (`0xA`) replies to incoming `PING` (`0x9`), and clean termination on `CLOSE` (`0x8`).

#### `ws` Configuration Fields

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `path` | `string` | `"/"` | Request URI path (may contain query parameters) |
| `headers` | `object \| array` | `{}` | Additional HTTP headers |
| `max_early_data` | `uint32` | `0` | Maximum early data size in bytes (`0` - disabled) |
| `early_data_header_name` | `string` | `""` | Header name for early data (defaults to `Sec-WebSocket-Protocol`) |

---

### 2.4. HTTPUpgrade (`type: "httpupgrade"`)

A lightweight variant of WebSocket Upgrade without subsequent RFC 6455 framing or masking: immediately after receiving `HTTP/1.1 101 Switching Protocols`, the connection transitions into a raw bidirectional byte stream.

- **Client request**:
  ```text
  GET <path> HTTP/1.1\r\n
  Host: <host>\r\n
  Upgrade: websocket\r\n
  Connection: Upgrade\r\n
  [<custom headers>]\r\n
  \r\n
  ```
- **Xray HTTPUpgrade compatibility**:
  - If custom `headers` include `Sec-WebSocket-Key: ""` or `Sec-WebSocket-Key: "auto"`, the client automatically generates a random 16-byte Base64 key and adds `Sec-WebSocket-Version: 13` (if no version is explicitly provided).
  - Server side: if the client sent a non-empty `Sec-WebSocket-Key`, the server responds with `101 Switching Protocols` and a valid `Sec-WebSocket-Accept`; otherwise, it responds with minimal `101` headers containing `Connection: Upgrade` and `Upgrade: websocket`.
- **Configuration fields**: `host` (`string`), `path` (`string`, default `"/"`), `headers` (`object | array`).

---

### 2.5. gRPC (`type: "grpc"`)

Implementation of the V2Ray/Xray/sing-box-compatible `gun` / `gun-lite` transport over HTTP/2 (TLS with ALPN `h2` or HTTP/2 prior-knowledge without TLS).

#### Wire Request and Message Format

- **HTTP/2 request**:
  - `:method = POST`
  - `:scheme = https` (with TLS) or `http` (without TLS)
  - `:authority = <SNI or server>:<port>`
  - `:path` is built according to `service_name` rules (see table below)
  - `content-type: application/grpc`
  - `te: trailers`
  - `user-agent: grpc-go/1.48.0`
- **Server HTTP/2 response**: `:status = 200`, `content-type: application/grpc`, `te: trailers` (returns `404` on invalid path, method, or `content-type`).
- **Message encoding (`Hunk`)** in both directions:

```text
+------------------+-----------------------+----------+--------------------+----------------+
| Compressed (1 B) | Message Length (4 B)  | Tag (1B) | Data Len (varint)  | Payload Data   |
|      0x00        |  uint32 big-endian    |   0x0A   |  Protobuf varint   |  <Data Len B>  |
+------------------+-----------------------+----------+--------------------+----------------+
```

- The compression byte is always `0x00` (compressed gRPC frames are not supported and are rejected).
- `0x0A` is the Protobuf field #1 tag of type `bytes` (length-delimited).
- Unknown trailing Protobuf fields within the message are skipped in a streaming manner.

#### `:path` Construction from `service_name` and multi-mode

`tachyon-core` supports standard service names and the extended Xray custom path syntax (including the `|multi` / `|TunMulti` suffix):

| Input `service_name` | Decoded `:path` | Wire-Encoded `:path` | Note |
| --- | --- | --- | --- |
| `"TunService"` | `/TunService/Tun` | `/TunService/Tun` | Standard form `/{escaped}/Tun` |
| `"a/b"` (without leading `/`) | `/a/b/Tun` | `/a%2Fb/Tun` | Internal `/` characters are encoded as `%2F` (Go `url.PathEscape` compatibility) |
| `"/custom/path/Stream"` | `/custom/path/Stream` | `/custom/path/Stream` | Leading `/` enables Xray custom path mode; `/` characters are preserved |
| `"/a/b/Tun\|TunMulti"` or `"/a/b/Tun\|multi"` | `/a/b/Tun` | `/a/b/Tun` | Suffix after `\|` (Xray `multi-mode` indicator) is stripped from the stream name |
| `""` (empty) | `//Tun` | `//Tun` | Default value compatibility |

- Multi-mode behavior: all gRPC streams are multiplexed across a pool of long-lived HTTP/2 connections (up to `100` concurrent streams per session; the maximum number of sessions in the pool adapts to the hardware profile; in single-threaded mode, 1 session). Each proxy stream corresponds to an individual HTTP/2 stream on the shared connection, so the server does not close the TCP/TLS connection when the first stream finishes.

#### `grpc` Configuration Fields

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `service_name` | `string` | `""` | gRPC service name or custom path with leading `/` |
| `idle_timeout` | `duration` | `"300s"` | Session idle timeout in the pool |
| `ping_timeout` | `duration` | `"15s"` (if `idle_timeout` is set) | Keep-alive PING timeout |
| `permit_without_stream` | `bool` | `false` | Allow sending HTTP/2 PING when there are no active streams |

---

### 2.6. XHTTP / SplitHTTP (`type: "xhttp"`)

The XHTTP transport (compatible with Xray SplitHTTP and sing-box-extended) operates over HTTP/2 (with TLS/REALITY and ALPN `h2`) and over HTTP/1.1 (with plain TCP, explicit `alpn: ["http/1.1"]`, or server fallback to `http/1.1`).

#### Operating Modes (`mode`)

| Mode | Selection in `auto` | Stream Scheme and Download / Upload Separation |
| --- | --- | --- |
| `stream-one` | Selected automatically when using **REALITY** | Single bidirectional `POST` to the base `<path>` without a session ID. Request body is uplink, response body is downlink. |
| `stream-up` | Only when explicitly specified | **Download**: `GET` with `session_id` (without `seq`). **Upload**: separate streaming `POST` (chunked in HTTP/1.1 or DATA stream in HTTP/2) with the same `session_id`. |
| `packet-up` | Selected automatically in all cases **except REALITY** | **Download**: `GET` with `session_id` (without `seq`). **Upload**: series of numbered requests (`seq = 0, 1, 2, ...`), each carrying a payload chunk. |
| `auto` | Default | REALITY -> `stream-one`; regular TLS / plain HTTP -> `packet-up`. |

```mermaid
sequenceDiagram
    participant C as Client (XHTTP)
    participant S as Server (XHTTP Session Table)
    Note over C,S: packet-up mode (separated download and upload)
    C->>S: GET /path/{sid} (+ X-Padding)
    S-->>C: HTTP 200 OK (downlink stream)
    C->>S: POST /path/{sid}/0 (chunk 0, + X-Padding)
    S-->>C: HTTP 200 OK
    C->>S: POST /path/{sid}/1 (chunk 1, + X-Padding)
    S-->>C: HTTP 200 OK
    Note over C,S: In HTTP/1.1, GET uses Connection: close; POST requests reuse the XMUX keep-alive pool
    Note over C,S: In HTTP/2, requests are multiplexed in the shared XMUX H2 pool
```

> Note on download/upload separation: in `tachyon-core`, separation is performed at the level of HTTP requests and connections to the same server (in `packet-up` and `stream-up`, download uses a separate `GET`, and upload uses a separate `POST` or XMUX keep-alive/H2 connection pool). Xray's separate `downloadSettings` block (redirecting the download half to a different server/TLS) is not used in the `tachyon-core` configuration schema and is rejected during unknown-field validation.

#### Metadata and Payload Placement (Placement Engine)

The session ID (`session`), packet sequence number (`seq`), uplink payload (`uplink_data`), and padding (`x_padding`) can be placed in the path, query string, HTTP headers, or `Cookie`:

| Parameter | Allowed Values | Default | Default Key Name |
| --- | --- | --- | --- |
| `session_placement` (alias `session_id_placement`) | `path`, `query`, `header`, `cookie` | `path` | `X-Session` (for `header`), `x_session` (for `query`/`cookie`) |
| `seq_placement` | `path`, `query`, `header`, `cookie` | `path` | `X-Seq` (for `header`), `x_seq` (for `query`/`cookie`) |
| `uplink_data_placement` | `auto`, `body`, `header`, `cookie` | `body` | `X-Data` (for `header`), `x_data` (for `cookie`). Values `header`/`cookie` are allowed **only** in `packet-up` mode |
| `uplink_http_method` | `POST`, `GET`, `HEAD`, `OPTIONS`, `PUT`, `PATCH`, `DELETE` | `POST` | `GET` outside `packet-up` logs a warning and falls back to `POST` |
| `x_padding_placement` | `queryInHeader`, `header`, `query`, `cookie` | `queryInHeader` | `x_padding_header` = `X-Padding`, `x_padding_key` = `x_padding` |
| `x_padding_method` | `repeat-x`, `tokenish` | `repeat-x` | When `x_padding_obfs_mode: false` (Xray compatibility mode), padding is sent in `Referer: <scheme>://<authority><path>?x_padding=000...` |

- **`session_id` length and generation**: by default, a random hyphenated UUID (36 characters). If `session_length` (alias `session_id_length`) and `session_table` (alias `session_id_table`, defaulting to `"hex"` when length is set) are specified, the ID is generated from the given alphabet.
- **Padding (`x_padding_bytes`)**: default range `"100-1000"`. When `x_padding_obfs_mode: true`, the selected placement (`header`/`query`/`cookie`/`queryInHeader`) and method (`repeat-x` - repeating `X`, `tokenish` - pseudo-random token strings) are used. With `x_padding_obfs_mode: true`, the server also adds a response padding header and (in `stream-up`) supports periodic data transmission via `sc_stream_up_server_secs` (default `"20-80"`).
- **Limits and intervals in `packet-up`**:
  - `sc_max_each_post_bytes`: default `1000000` (for `body`) or `4096` (for `header`/`cookie`).
  - `uplink_chunk_size`: minimum `64`; default `2048-3072` (`cookie`), `3000-4000` (`header`), or equal to `sc_max_each_post_bytes` (`body`).
  - `sc_min_posts_interval_ms`: minimum delay between POST packets, default `30` ms.
  - `sc_max_concurrent_posts`, `sc_max_buffered_posts`, `server_max_header_bytes`.
- **Default headers**: to emulate browser `fetch`, the client adds `user-agent`, `sec-fetch-site`, `sec-fetch-mode`, `sec-fetch-dest`, `sec-ch-ua`, `sec-ch-ua-mobile`, `sec-ch-ua-platform`, `priority`, `accept`, `cache-control` unless overridden in `headers`. In `stream-one` and `stream-up` modes, `content-type: application/grpc` is added unless `no_grpc_header: true` is specified.

#### `extra` Block Normalization

`tachyon-core` automatically flattens an `extra` object or JSON string (including nested `extra.extra` and camelCase keys from Xray subscriptions / panels like 3x-ui / Remnawave) into flat snake_case `transport` fields:
- `xPaddingBytes` -> `x_padding_bytes`, `xPaddingObfsMode` -> `x_padding_obfs_mode`, `xPaddingPlacement` -> `x_padding_placement`, `xPaddingMethod` -> `x_padding_method`, `xPaddingKey` -> `x_padding_key`, `xPaddingHeader` -> `x_padding_header`;
- `noGRPCHeader` -> `no_grpc_header`, `noSSEHeader` -> `no_sse_header`;
- `scMaxEachPostBytes` -> `sc_max_each_post_bytes`, `scMinPostsIntervalMs` -> `sc_min_posts_interval_ms`, `scMaxBufferedPosts` -> `sc_max_buffered_posts`, `scMaxConcurrentPosts` -> `sc_max_concurrent_posts`, `scStreamUpServerSecs` -> `sc_stream_up_server_secs`;
- `sessionPlacement` / `sessionIDPlacement` -> `session_placement`, `sessionKey` / `sessionIDKey` -> `session_key`, `sessionTable` / `sessionIDTable` -> `session_table`, `sessionLength` / `sessionIDLength` -> `session_length`;
- `seqPlacement` -> `seq_placement`, `seqKey` -> `seq_key`, `uplinkDataPlacement` -> `uplink_data_placement`, `uplinkDataKey` -> `uplink_data_key`, `uplinkChunkSize` -> `uplink_chunk_size`, `uplinkHTTPMethod` -> `uplink_http_method`;
- `xmux` and `h2Params` -> `xmux` and `h2_params`.
- Ranges can be written as a number (`4`), string (`"1-3"`), array (`[600, 900]`), or object (`{"from": 600, "to": 900}`).

#### `xmux` Connection Pool

`xmux` is a purely client-side TCP/TLS connection reuse policy (HTTP/1.1 keep-alive and HTTP/2 pool) that does not alter the XHTTP wire format.

| `xmux` Field (snake_case / camelCase) | Default (if block is absent or empty) | Description |
| --- | --- | --- |
| `max_connections` / `maxConnections` | `3` | Maximum number of connections in the pool (`0` - no explicit limit) |
| `max_concurrency` / `maxConcurrency` | `0` (unlimited) | Maximum concurrent streams per connection. **Mutually exclusive** with `max_connections` (specifying both is a validation error) |
| `c_max_reuse_times` / `cMaxReuseTimes` | `0` (unlimited) | Maximum number of checkouts (reuses) of a single connection |
| `c_max_lifetime_ms` / `cMaxLifetimeMs` | `0` (unlimited) | Maximum lifetime of a single pooled connection in milliseconds |
| `h_max_request_times` / `hMaxRequestTimes` | `"600-900"` | Maximum number of HTTP requests over a single connection (each POST in `packet-up` decrements the counter) |
| `h_max_reusable_secs` / `hMaxReusableSecs` | `"1800-3000"` | Connection reusable lifetime in the pool in seconds |
| `h_keep_alive_period` / `hKeepAlivePeriod` | `0` (45 s on the wire) | HTTP/2 keep-alive PING period in seconds (`0` = 45 s, negative value disables PING) |

All-or-nothing rule (Xray-compatible):
- If the `xmux` object is absent, empty (`{}`), or all of its fields are `0`, the defaults from the table above apply.
- If at least one non-zero field is specified, all other unspecified ranges remain `0` (unbounded).
- A value from each range is sampled randomly **once** when creating the pool (`max_connections`, `max_concurrency`) or an individual connection (`c_max_reuse_times`, `c_max_lifetime_ms`, `h_max_request_times`, `h_max_reusable_secs`).
- Background cleanup periodically closes and removes expired connections from the pool once limits are reached.
- Eviction of an expired connection is deferred: active streams finish normally, while new requests are no longer routed to it.

#### `h2_params` Settings for XHTTP

The optional `h2_params` block (alias `h2Params`, allowed at the top level of `transport` or inside `extra`) allows overriding HTTP/2 parameters on both client and server:
- `initial_window_size` (`1..=2147483647`),
- `initial_connection_window_size` (aliases `conn_window_size`, `connection_window_size`, `65535..=2147483647`),
- `max_frame_size` (`16384..=16777215`),
- `max_concurrent_streams` (`>= 1`),
- `max_send_buffer_size` (`>= 1024`),
- `max_header_list_size` (`>= 256`, also populated from `server_max_header_bytes`),
- `idle_timeout`, `keep_alive_interval` (alias `h_keep_alive_period`), `keep_alive_timeout`.

---

## 3. Multiplexing (`multiplex`)

`tachyon-core` implements the `sing-mux` multiplexing protocol over stream proxy protocols (VLESS, VMess, Trojan, Shadowsocks).

### Multiplexing Protocol Status

| Protocol (`multiplex.protocol`) | Wire ID | Config Validation | Outbound | Inbound |
| --- | --- | --- | --- | --- |
| `h2mux` (or `""` by default) | `0x02` | Supported | Full support | Full support |
| `smux` | `0x00` | Supported | Full support (with `padding`) | Full support (with `padding`) |
| `yamux` | `0x01` | Supported | Full support (with `padding`) | Full support (with `padding`) |

> All three multiplexing protocols (`h2mux`, `smux`, `yamux`) under `sing-mux` are supported on both the client and server sides (since `v0.7.0`), including optional padding of the first 16 frames (`padding`) and compatibility with external cores.

### `h2mux` Wire Protocol (`sp.mux.sing-box.arpa:444`)

#### 1. Establishing the Carrier Session

The client opens a standard proxy protocol tunnel to a special destination:
- **Domain**: `sp.mux.sing-box.arpa`
- **Port**: `444`
- (For VLESS/VMess, the server also recognizes the dedicated `COMMAND_MUX` command byte.)

#### 2. Session Handshake

Immediately after opening the tunnel and before the HTTP/2 preface (`PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n`), the client sends the session header:

```text
Without padding (version = 0):
+--------------+---------------+-----------------------------+
| Version (1B) | Protocol (1B) | HTTP/2 Client Preface ...   |
|     0x00     |     0x02      | "PRI * HTTP/2.0\r\n..."     |
+--------------+---------------+-----------------------------+

With padding (version = 1):
+--------------+---------------+--------------+---------------+-------------------+----------------------+
| Version (1B) | Protocol (1B) | Padding (1B) | PadLen (2B BE)| Pad Bytes (0x00)  | PadStream(HTTP/2...) |
|     0x01     |     0x02      |     0x01     |  256..=767    |   <PadLen bytes>  |  16 padded frames... |
+--------------+---------------+--------------+---------------+-------------------+----------------------+
```

- The server accepts both versions (`0x00` and `0x01`) under a handshake timeout:
  - If the byte after `[version, protocol]` is `0x01`, a 2-byte length (`u16` BE) and that many padding bytes are read, after which the stream is wrapped in the padding decoder layer.
  - If the byte is `0x00` (version `1` without padding), it is discarded.
  - Otherwise (version `0` without padding), this byte is the first byte of the HTTP/2 preface (`'P'` = `0x50`) and is pushed back to the head of the read stream.

#### 3. Padding of the First 16 Frames (`padding: true`)

When `padding: true` is enabled, the first `16` writes in each direction are encoded in frames of the following format, after which the connection transitions to zero-overhead transparent mode:

```text
+-------------------+-------------------+-------------------+-------------------+
| DataLen (2 B BE)  |  PadLen (2 B BE)  |  Data (<DataLen>) |  Pad (<PadLen>)   |
|  <= 15360 bytes   |    256..=767 B    |   payload bytes   |   zero padding    |
+-------------------+-------------------+-------------------+-------------------+
```

#### 4. Opening a Logical Stream Inside HTTP/2

Each multiplexed stream is opened using the `CONNECT` method inside the HTTP/2 session:
- Client request: HTTP/2 `CONNECT` to `https://<dest>` with header `version: 0` (`END_STREAM=false`).
- Server response: HTTP/2 `:status = 200` (`END_STREAM=false`).
- **Stream header** (sent by the client in the request body, coalesced with the first data write):

```text
+------------------+------------------------------------------+
|  Flags (2 B BE)  |  Destination (sing-box SOCKS format)     |
|  bit 0: UDP      |  0x01 + IPv4(4) + Port(2)                |
|  bit 1: AddrPkt  |  0x04 + IPv6(16) + Port(2)               |
|  (TCP: 0x0000)   |  0x03 + Len(1) + Domain(Len) + Port(2)   |
+------------------+------------------------------------------+
```

- **Stream header response**: the server sends `1` status byte (`0x00` = `STATUS_SUCCESS`; any non-zero byte indicates an error).
- **UDP format inside `h2mux` (supported on inbound)**:
  - `flags & 2 != 0` (`AddrPacket`, i.e. `flags = 0x0003`): each datagram has the form `[sing_addr_port][len: u16 BE][payload]` with a per-packet destination address.
  - Target domain `sp.packet-addr.v2fly.arpa` (`SeqPacket`): `[len: u16 BE][vless_addr_port + payload]`.
  - `flags & 1 != 0` without bit `2`: fixed address from the stream header, datagrams `[len: u16 BE][payload]`.

### Session Scheduling, `smart_queue`, and `brutal`

#### `multiplex` Configuration Parameters

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `enabled` | `bool` | `false` | Enable multiplexing |
| `protocol` | `string` | `"h2mux"` | `h2mux`, `smux`, `yamux` (only `h2mux` is executed) |
| `max_connections` | `uint` | `4` (RAM < 128 MiB) / `8` (>= 128 MiB) | Maximum underlying TCP/TLS sessions |
| `min_streams` | `uint` | `0` (internal packing threshold is `2` streams before opening a new session) | Minimum streams per session before opening the next one |
| `max_streams` | `uint` | `0` (no hard limit) | Hard stream limit per session once `max_connections` is reached |
| `padding` | `bool` | `false` | Enable `version=1` and padding of the first 16 frames |
| `smart_queue` | `bool \| object` | inherited from global setting | Isolate heavy (bulk) streams from interactive ones: once a stream transfers >= `bulk_threshold_bytes`, the session is marked as carrying bulk load, and new streams prefer sessions without bulk streams or open a new session within `max_connections` |
| `bulk_threshold_bytes` | `uint64` | global threshold (minimum `1024`) | Byte threshold to classify a stream as bulk (also `smart_queue.bulk_threshold_kib`) |
| `brutal` | `object` | unset | `{ "enabled": bool, "up_mbps": int, "down_mbps": int }` |

#### `brutal` Limitation in `multiplex`

The `multiplex.brutal` object (`enabled`, `up_mbps`, `down_mbps`) is validated by the configuration schema for compatibility with sing-box configs (TCP Brutal kernel module). Since `tachyon-core` does not require or load the third-party Linux kernel module `tcp_brutal.ko`, the **Brutal** congestion control algorithm is implemented in userspace over QUIC (in Hysteria2 / TUIC), while in the `h2mux` TCP multiplexer the `multiplex.brutal` block is accepted by configuration without applying a kernel TCP module.

---

## 4. UDP-over-TCP (`UoT` v1 and v2)

`UoT` (sing-box UDP-over-TCP) encapsulates UDP datagrams inside a reliable stream proxy connection. It is used for protocols lacking a native UDP transport (NaiveProxy, AnyTLS, TCP-only Shadowsocks/SOCKS5) or in networks where direct UDP is constrained.

### `udp_over_tcp` Configuration

Both boolean and object forms are accepted (in `tachyon/v1` YAML inside an `upstreams:` entry):

```yaml
upstreams:
  - id: ss-uot
    type: shadowsocks
    server: edge.example.com:8388
    method: aes-256-gcm
    password: secret
    udp_over_tcp: true
```
```yaml
upstreams:
  - id: ss-uot-v2
    type: shadowsocks
    server: edge.example.com:8388
    method: aes-256-gcm
    password: secret
    udp_over_tcp:
      enabled: true
      version: 2
```

- `true` or `{"enabled": true}` (or `version: 0`) selects **version 2** (default).
- Valid versions: `1`, `2` (and `0` as a synonym for `2`); any other version is rejected.

### Protocol Versions and Magic Addresses

| Parameter | UoT v1 (legacy) | UoT v2 (default) |
| --- | --- | --- |
| Magic destination domain | `sp.udp-over-tcp.arpa` | `sp.v2.udp-over-tcp.arpa` |
| Destination port | `0` | `0` |
| Tunnel request header | None | `[is_connect: 1 B][SOCKS Addr]` |
| Datagram framing modes | `PerDatagram` only | `Connect` (`is_connect = 1`) and `PerDatagram` (`is_connect = 0`) |

### Wire Address and Frame Formats

Important compatibility detail: in UoT v2, the tunnel open header and individual datagram headers use **different** address type bytes (`ATYP`):

| Address Type | UoT v2 Request Header (SOCKS format) | Datagram Header (`PerDatagram`, v1 and v2) | Structure After Type Byte |
| --- | --- | --- | --- |
| IPv4 | `0x01` | `0x00` | `4 B IPv4` + `2 B Port (BE)` |
| IPv6 | `0x04` | `0x01` | `16 B IPv6` + `2 B Port (BE)` |
| Domain (FQDN) | `0x03` | `0x02` | `1 B Len` + `<Len> B ASCII` + `2 B Port (BE)` |

#### Frame Layout

1. **Request header (UoT v2 only)**:
   ```text
   +-----------------+-------------------------------------------+
   | is_connect (1B) | Target Address (SOCKS: 0x01/0x04/0x03)    |
   | 0x01 or 0x00    | [ATYP][Addr][Port: u16 BE]                |
   +-----------------+-------------------------------------------+
   ```
2. **Datagram frame in `Connect` mode (v2, `is_connect = 1`)** - address is fixed in the request header:
   ```text
   +-------------------+---------------------------------+
   | Length (2 B BE)   | UDP Payload (0..=65535 bytes)   |
   +-------------------+---------------------------------+
   ```
3. **Datagram frame in `PerDatagram` mode (v1 and v2 with `is_connect = 0`)** - each packet carries its own destination / source address:
   ```text
   +------------------------------------------+-------------------+---------------------------+
   | Addr (UoT: 0x00 IPv4/0x01 IPv6/0x02 FQDN)| Length (2 B BE)   | UDP Payload (<= 65535 B)  |
   +------------------------------------------+-------------------+---------------------------+
   ```

### Server-Side Processing (Inbound)

UoT interception is implemented centrally at the stream inbound dispatcher level: if any stream inbound (VLESS, VMess, Trojan, Shadowsocks, NaiveProxy, AnyTLS, SOCKS, HTTP, etc.) decodes a TCP connection request to the domain `sp.v2.udp-over-tcp.arpa` or `sp.udp-over-tcp.arpa` (regardless of port), the connection is not proxied as TCP and is instead handed to the UoT handler:
- for v2, the `[is_connect][SOCKS Addr]` header is read and the corresponding response framing mode is selected;
- for v1, the `PerDatagram` frame reading loop starts immediately;
- each extracted datagram is routed through the shared `Router` as a full UDP connection, and response datagrams are packed in the same format and returned over the client stream.

### Configuration Examples (`tachyon/v1` YAML)

#### XHTTP with `extra`, `xmux`, and `h2_params`

```yaml
upstreams:
  - id: vless-xhttp
    type: vless
    server: edge.example.com:443
    uuid: 00000000-0000-4000-8000-000000000001
    tls:
      sni: edge.example.com
      alpn:
        - h2
        - http/1.1
    transport:
      type: xhttp
      host: edge.example.com
      path: /api/v1/stream
      mode: packet-up
      x_padding_bytes: 100-1000
      x_padding_obfs_mode: true
      x_padding_placement: header
      x_padding_header: X-Request-Nonce
      x_padding_method: tokenish
      xmux:
        max_connections: 2-4
        h_max_request_times: 600-900
        h_max_reusable_secs: 1800-3000
        h_keep_alive_period: 45
      h2_params:
        max_frame_size: 1048576
        initial_window_size: 2097152
        idle_timeout: 300s
```

#### VLESS / VMess with `profiles.mux`, `h2mux`, `padding`, and `smart_queue`

```yaml
profiles:
  mux:
    h2mux-smart:
      protocol: h2mux
      max_connections: 4
      min_streams: 4
      padding: true
      smart_queue: true
      bulk_threshold_bytes: 131072

upstreams:
  - id: vless-mux
    type: vless
    server: edge.example.com:443
    uuid: 00000000-0000-4000-8000-000000000001
    tls:
      sni: edge.example.com
    mux:
      use: h2mux-smart
```
