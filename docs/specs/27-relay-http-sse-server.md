# Spec 27 — Relay HTTP/1.1 + SSE Server Adapter (`v2.1` Phase 2/4)

## 1. Metadata & Ownership Mode

- **Slice:** `slice-27-relay-http-sse-server` (`v2.1` Phase 2/4)
- **Status:** `LOCKED` *(approved under user full-auto directive)*
- **Owner Mode:** `agent-delegated`
- **Linked Brief & ADR:** `docs/briefs/26-v2-1-zero-knowledge-relay-sync.md`, `docs/adr/0009-v2-1-zero-knowledge-relay-architecture.md`
- **Target Paths:**
  - `src/core/domain/bounds.rs` *(constants & timeout validator only; zero net/OS imports)*
  - `src/adapters/inbound/mod.rs`
  - `src/adapters/inbound/relay/{mod.rs,http.rs,hub.rs,server.rs}`
  - `src/adapters/inbound/cli/{args.rs,relay.rs}`
  - `tests/v2_1_relay_server.rs`

## 2. Scope & Explicit Non-Goals

- **In Scope:**
  1. Zero-new-crate HTTP/1.1 + SSE inbound server adapter in `src/adapters/inbound/relay/` backed by `std::net::{TcpListener, TcpStream}` and `RelayService<S, V, C>`.
  2. Strict bounded HTTP/1.1 request parser (`Connection: close` for RPC, `<= 8 KiB` headers, `<= 32` headers, duplicate critical-header & `Transfer-Encoding`/`Expect` rejection, route-aware `Content-Length` pre-validation with progressive bounded body read and overall request deadline).
  3. Flat `X-Arlog-*` authentication header extraction mapped to `RelayAuthEnvelope` plus minimal unauthenticated `GET /v1/health`.
  4. `RelayEventHub` using `parking_lot::{Mutex, Condvar}` with bounded per-workspace ring buffer (`64` events) and monotonic per-workspace revocation set (`<= 32` machines) for lock-free SSE delivery, `event: resync` lag recovery, `: keepalive` heartbeats, and instant shutdown/revocation eviction.
  5. RAII atomic connection permits enforcing `MAX_RELAY_CONNS = 32` total and `MAX_RELAY_SSE_CONNS = 24` SSE sub-cap (reserving `8` permits for short-lived RPC/admin requests).
  6. CLI subcommand `arlog serve run --data-dir <DIR> [--bind <ADDR>] [--quota-bytes <N>] [--timeout <SECS>]`.
- **Explicit Non-Goals (Deferred to Slices 28–29):**
  - Outbound HTTP relay `SyncTransport` client & remote root admin CLI (`arlog machine enroll/revoke --relay`, `arlog sync push/pull/status --relay` — Slice 28).
  - Live foreground watcher (`arlog sync watch` — Slice 29).
  - HTTP/1.1 keep-alive pipelining, chunked transfer encoding, built-in TLS/ACME, or Remote MCP.

## 3. Public Contracts & Constants

### 3.1 Pure Bounds (`src/core/domain/bounds.rs`)
- `DEFAULT_RELAY_BIND_ADDR: &str = "127.0.0.1:8787"`
- `DEFAULT_RELAY_TIMEOUT_SECS: u64 = 60`
- `MAX_RELAY_TIMEOUT_SECS: u64 = 60`
- `MAX_RELAY_SSE_CONNS: usize = 24` *(reserves `8` of `MAX_RELAY_CONNS = 32` for RPC/admin)*
- `MAX_RELAY_HTTP_HEADER_BYTES: usize = 8_192`
- `MAX_RELAY_HTTP_HEADERS: usize = 32`
- `MAX_RELAY_SSE_RING_EVENTS: usize = 64`
- `DEFAULT_RELAY_SSE_HEARTBEAT_SECS: u64 = 15`
- `RELAY_ACCEPT_POLL_MS: u64 = 25`
- `validate_relay_timeout_secs(secs: u64) -> Result<(), ArlogError>` *(accepts `1..=60`)*

### 3.2 Inbound Relay Adapter Types (`src/adapters/inbound/relay/`)
- `RelayServerConfig`: `{ bind_addr: SocketAddr, request_timeout: Duration, sse_heartbeat: Duration, max_conns: usize, max_sse_conns: usize }` with `validate()` enforcing `1 <= max_conns <= MAX_RELAY_CONNS`, `max_sse_conns <= max_conns.min(MAX_RELAY_SSE_CONNS)`, `1s <= request_timeout <= 60s`, `100ms <= sse_heartbeat <= 60s`.
- `RelayServer<S, V, C>` (`S: RelayStore + Send + Sync + 'static`, `V: RelayAuthVerifier + Send + Sync + 'static`, `C: Clock + Send + Sync + 'static`):
  - `bind(service: RelayService<S, V, C>, config: RelayServerConfig) -> Result<Self, ArlogError>`
  - `local_addr(&self) -> SocketAddr`
  - `hub(&self) -> Arc<RelayEventHub>`
  - `run(self, stop: Arc<AtomicBool>) -> Result<(), ArlogError>`
- `RelayEventHub`:
  - `current_cursor(&self, workspace_id: &str) -> u64`
  - `publish_snapshot(&self, notification: RelayNotification)`
  - `publish_revocation(&self, workspace_id: &str, machine_id: &str)`
  - `shutdown(&self)`
  - `wait_next(&self, workspace_id: &str, self_machine_id: Option<&str>, cursor: &mut u64, timeout: Duration, stop: &AtomicBool) -> HubWaitOutcome`
- `HubWaitOutcome`: `Events(Vec<(u64, RelayNotification)>) | Lagged | Revoked | Heartbeat | Shutdown`.

### 3.3 CLI Addition (`src/adapters/inbound/cli/args.rs`)
- `ServeCommand::Run(ServeRunArgs)`:
  - `--data-dir <PATH>` (required)
  - `--bind <ADDR>` (default `"127.0.0.1:8787"`)
  - `--quota-bytes <u64>` (default `DEFAULT_RELAY_QUOTA_BYTES`)
  - `--timeout <u64>` (default `DEFAULT_RELAY_TIMEOUT_SECS`, `1..=60`)

## 4. Data Layout / Execution Mechanics

### 4.1 HTTP/1.1 Wire Framing & `X-Arlog-*` Auth Headers
- Request line: exact `<METHOD> <PATH> HTTP/1.1\r\n`; rejects non-`HTTP/1.1`, query/fragment (`?`/`#`), control bytes, bare `\n`, obs-fold, or `path.len() > 256`.
- Header block: bounded read up to `8,192` B and `32` header lines; case-insensitive names; duplicate `host`, `content-length`, `transfer-encoding`, `expect`, or any `x-arlog-*` header rejected with `400`. `Transfer-Encoding` rejected with `501`; `Expect` rejected with `417`; missing `Host` rejected with `400`.
- Auth headers parsed into `RelayAuthEnvelope`: `X-Arlog-Protocol` (`1`), `X-Arlog-Actor` (`machine` | `root`), `X-Arlog-Workspace` (must equal route `<ws>`), `X-Arlog-Machine` (required iff `machine`), `X-Arlog-Key-Id`, `X-Arlog-Timestamp`, `X-Arlog-Seq` (required on `POST .../admin` and `PUT .../snapshots/<mid>`, forbidden on `GET`), `X-Arlog-Body-Sha`, `X-Arlog-Signature`.
- Body read: validate `Content-Length` against route cap (`GET`: `0`; `POST admin`: `1..=256 KiB`; `PUT snapshot`: `1..=64 MiB`) **before** allocating. Read incrementally (`Vec::with_capacity(len.min(64 KiB))`) with per-chunk remaining deadline from `Instant::now() + request_timeout` so forged large `Content-Length` cannot pre-allocate RAM and slow-drip clients cannot exceed `request_timeout`.

### 4.2 Route Dispatch & Responses
All RPC responses emit `Connection: close`, `Content-Length: <N>`, `X-Arlog-Protocol: 1`, `Cache-Control: no-store`.

| Route | Auth | Body Cap | Success Response |
| :--- | :--- | :--- | :--- |
| `GET /v1/health` | None | `0` B | `200`, `application/json`: `{"status":"ok","protocol_version":1}` |
| `POST /v1/workspaces/<ws>/admin` | Root + `admin_seq` | `256 KiB` | `200`, `application/json`: `{"workspace_id","admin_seq","enrolled_machines","revoked_machines"}` (+ `hub.publish_revocation` on `RevokeMachine`) |
| `PUT /v1/workspaces/<ws>/snapshots/<mid>` | Machine + `snapshot_seq` | `64 MiB` | `200`, `application/json`: `RelayNotification` (+ `hub.publish_snapshot`) |
| `GET /v1/workspaces/<ws>/slots` | Machine or Root | `0` B | `200`, `application/json`: `{"workspace_id","slots":[...]}` |
| `GET /v1/workspaces/<ws>/snapshots/<mid>` | Machine or Root | `0` B | `200`, `application/octet-stream` raw `ARLOGBN2` + `X-Arlog-Snapshot-Seq`, `X-Arlog-Bundle-Id`, `X-Arlog-Body-Sha` |
| `GET /v1/workspaces/<ws>/events` | Machine or Root | `0` B | `200`, `text/event-stream`, `Cache-Control: no-cache`, `Connection: close` |

### 4.3 Error-to-HTTP Status Mapping
Errors serialize as `{"code":"<CODE>","message":"<sanitized>"}` (zero filesystem paths or internal panics leaked):
- `400`: malformed HTTP, invalid input, invalid JSON/bundle, unsupported schema
- `401`: missing/malformed auth headers, `RelayUnauthorized`, `SignatureVerificationFailed`, `RelayReplayRejected` (`code: "REPLAY_REJECTED"`)
- `403`: `RelayForbidden`
- `404`: unknown route, `RelayNotFound`, `MachineNotFound`
- `405`: unsupported method on known route
- `408`: request header/body overall deadline exceeded
- `409`: `RelayConflict`, `MachineAlreadyRevoked`
- `411`: missing `Content-Length` on `POST`/`PUT`
- `413`: `PayloadLimitExceeded` or `Content-Length > route_cap`
- `417`: `Expect` header present
- `422`: `MachineLimitExceeded`, `RelayWorkspaceLimitExceeded`
- `431`: header bytes `> 8 KiB` or count `> 32`
- `501`: `Transfer-Encoding` header present
- `503`: `max_conns` or `max_sse_conns` saturated
- `507`: `RelayQuotaExceeded`
- `500`: `CorruptLedger`, `Io`, unexpected internal error

### 4.4 Concurrency, SSE Lifecycle & Cooperative Shutdown
- `TcpListener::set_nonblocking(true)` accept loop polls `stop.load(Ordering::Acquire)` every `25ms` on `WouldBlock`. On `stop == true`, calls `hub.shutdown()` (waking all SSE threads via `condvar.notify_all()`) and returns cleanly.
- Connection permits use CAS (`fetch_update`) + RAII `Drop` guards (`ConnGuard`, `SseGuard`). When `active_total >= max_conns`, the accept loop attempts one non-blocking write of a static `503` response and drops the socket immediately without spawning a thread.
- SSE handshake order (race-free revocation): (1) acquire `SseGuard`, (2) capture `cursor = hub.current_cursor(&ws)`, (3) call `service.authorize_event_stream(&auth)`, (4) write `200 text/event-stream` headers + `: connected\n\n`, (5) loop `hub.wait_next(...)` writing `id: <seq>\nevent: snapshot\ndata: <json>\n\n`, `event: resync\ndata: {"workspace_id":"..."}\n\n`, or `: keepalive\n\n` outside the lock with bounded write timeout (`request_timeout.min(15s)`). On `Revoked`, `Shutdown`, or socket write error, exit loop and drop guards.

## 5. Failure & Safety Matrix

| Adversarial Input / Fault | Detection Mechanism | Required Behavior | Max Resource Impact |
| :--- | :--- | :--- | :--- |
| Header flood (`> 8 KiB` or `> 32` headers) | Pre-body streaming byte & line counters | Respond `431`, close socket immediately | `<= 8 KiB` RAM |
| Request smuggling (`Transfer-Encoding`, duplicate `Content-Length` / `X-Arlog-*`, bare `\n`) | Strict RFC-subset parser rejecting duplicates & TE | Respond `501` (TE) or `400` (duplicates/framing), close | `<= 8 KiB` RAM |
| Forged `Content-Length: 64 MiB` with 0 or slow-drip bytes | Pre-cap check + `64 KiB` initial alloc + overall `Instant` deadline | Timeout -> `408` (or `400` on EOF); zero 64 MiB upfront alloc | `<= 64 KiB` RAM for 0-byte stall |
| Oversized upload (`> 64 MiB` snapshot or `> 256 KiB` admin) | Route-aware `Content-Length` check before body read | Respond `413` immediately without reading body | `<= 8 KiB` RAM, 0 disk |
| SSE connection flood (`> 24` SSE) or total conn flood (`> 32`) | Atomic CAS `SseGuard` / `ConnGuard` | Return `503`; `8` slots stay available for RPC & root revoke | `<= 32` threads |
| Revoked machine holding an open SSE stream | `apply_admin_mutation(RevokeMachine)` calls `hub.publish_revocation`; hub stores monotonic revoked set + notifies condvar | SSE loop exits on wakeup and closes TCP stream immediately | `O(1)` per workspace (`<= 32` IDs) |
| Slow/stalled SSE TCP consumer | Writes happen outside hub lock with `<= 15s` write timeout; ring buffer caps at `64` | Publisher never blocks; lagged reader gets `event: resync`; dead socket dropped on write timeout/error | `<= 64` events/workspace |
| Unauthorized, replayed (`|skew| > 300s`), or wrong-slot request | `RelayService` signature, clock-skew, and slot checks | Return `401`/`403`/`409`; zero state mutation | `O(1)` CPU, 0 disk |
| Internal `Io`/`CorruptLedger` error | Sanitized HTTP error mapper | Return generic `500` JSON; never expose host paths | `O(1)` |

## 6. Falsifiable Acceptance Oracles

1. **O1 (Health & Framing Hardening):** `GET /v1/health` returns `200` `{"status":"ok","protocol_version":1}` with zero workspace metadata; `> 8 KiB` headers -> `431`; `Transfer-Encoding: chunked` -> `501`; duplicate `Content-Length` or `X-Arlog-Signature` -> `400`; `Content-Length: 67108865` on `PUT` -> `413` without reading body; slow/stalled body past short test timeout -> `408`.
2. **O2 (End-to-End Signed HTTP RPC):** Over loopback TCP (`127.0.0.1:0`), root-signed `POST /v1/workspaces/<ws>/admin` enrolls Machine A (`200`, `admin_seq = 1`); Machine A `PUT /v1/workspaces/<ws>/snapshots/<A>` with valid `ARLOGBN2` (`snapshot_seq = 1`) returns `200` `RelayNotification`; `GET /v1/workspaces/<ws>/slots` returns slot A (`200`); `GET /v1/workspaces/<ws>/snapshots/<A>` returns byte-identical `ARLOGBN2` + matching `X-Arlog-Snapshot-Seq`/`X-Arlog-Body-Sha` headers (`200`).
3. **O3 (Auth, Replay, Slot Isolation & Quota over HTTP):** Missing/bad signature -> `401`; `|skew| == 301s` -> `401` (`REPLAY_REJECTED`); non-monotonic `snapshot_seq` or `admin_seq` -> `409`; Machine A pushing to Machine B's slot or calling `POST .../admin` -> `403`; upload exceeding configured `quota_bytes` -> `507` with prior slot intact.
4. **O4 (SSE Live Push, Heartbeat, Lag Resync & Instant Revocation Eviction):** Machine B subscribes to `GET .../events` (`200 text/event-stream`); Machine A pushes snapshot -> Machine B receives `event: snapshot` JSON frame within `< 1s`; idle stream receives `: keepalive` heartbeat; pushing `> 64` snapshots while reader pauses produces `event: resync`; root `POST .../admin` (`RevokeMachine` for Machine B) closes Machine B's live SSE stream promptly, and subsequent `GET .../events` by Machine B returns `403`.
5. **O5 (Concurrency Permits & RPC Reservation):** With `max_conns = 4, max_sse_conns = 2`, opening 2 SSE streams succeeds and a 3rd SSE stream returns `503`, while concurrent `GET /v1/health` and root `POST .../admin` requests still succeed (`200`) using the reserved RPC permits; closing an SSE stream releases its guard so a new SSE stream succeeds.
6. **O6 (Graceful Shutdown & CLI Smoke):** Flipping `stop` `AtomicBool` wakes open SSE streams and exits `RelayServer::run` cleanly within `< 1s` releasing `relay.lock`; `arlog serve run --help` exposes `--data-dir`, `--bind`, `--quota-bytes`, `--timeout`, and invalid `--bind` / `--timeout 0` fail cleanly before binding.
