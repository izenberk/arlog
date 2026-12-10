# Spec 28 — Outbound HTTP Relay `SyncTransport` Client & Remote Root Admin CLI (`v2.1` Phase 3/4)

## 1. Metadata & Ownership Mode

- **Slice:** `slice-28-relay-http-client-cli` (`v2.1` Phase 3/4)
- **Status:** `LOCKED` *(approved by user)*
- **Owner Mode:** `agent-delegated`
- **Linked Brief & ADR:** `docs/briefs/26-v2-1-zero-knowledge-relay-sync.md`, `docs/adr/0009-v2-1-zero-knowledge-relay-architecture.md`
- **Target Paths:**
  - `src/core/domain/{bounds.rs,relay.rs}` *(pure constants, wire header names, shared response DTOs; zero net/OS imports)*
  - `src/adapters/outbound/mod.rs`
  - `src/adapters/outbound/relay/{mod.rs,url.rs,state.rs,http_client.rs,sse.rs,transport.rs}`
  - `src/adapters/inbound/relay/{http.rs,server.rs}` *(reuse shared header names & DTOs from `core::domain::relay`)*
  - `src/adapters/inbound/cli/{args.rs,sync_remote.rs,machine.rs}`
  - `tests/v2_1_relay_client.rs`

## 2. Scope & Explicit Non-Goals

- **In Scope:**
  1. Zero-new-crate HTTP/1.1 outbound relay client (`std::net::TcpStream`) in `src/adapters/outbound/relay/` with strict `http://host[:port]` URL parsing, connect/read/write deadlines, bounded response allocation, redirect rejection (`3xx`), and credential/signature redaction.
  2. Persistent machine-local relay client state at `<keystore>/relay_state.json` (`0600`, `<= 256 KiB`, `fs4` `relay_state.lock`, atomic temp+rename) tracking per-`(relay_url, workspace_id)` `admin_seq`, per-machine `pushed_seq`, and fetched peer tracking digests.
  3. `RelaySyncTransport<C>` implementing `core::ports::SyncTransport` over `PUT/GET /snapshots/<mid>` and `GET /slots`, plus cold-start `snapshot_seq` seeding from `GET /slots` (fail-closed on `409 Conflict`, zero auto-retry).
  4. Synchronous pull-based `RelaySseStream` (`next_event(&mut self, poll_timeout, stop: &AtomicBool)`) with bounded `16 KiB` event buffer and `200ms` cooperative `stop` polling for Slice 29 reuse.
  5. Generic static-dispatch refactor of `sync_remote.rs` over `SyncTransport` + Tier-2 CLI wiring: `--relay <URL>` on `arlog sync push|pull|status`, new `arlog machine enroll --relay <URL>`, and extended `arlog machine revoke [--relay <URL> [--relay-only]]`.
- **Explicit Non-Goals (Deferred to Slice 29 / Future Releases):**
  - Live foreground watcher (`arlog sync watch`), local filesystem fingerprinting, debounce, and peer quarantine loop (Slice 29).
  - HTTPS/TLS termination, HTTP/2, chunked response/request transfer encoding, or automatic redirect following.
  - Any network I/O or relay state access inside `arlog mcp` (remains 100% offline).

## 3. Public Contracts & Constants

### 3.1 Pure Bounds & Shared Wire DTOs (`src/core/domain/{bounds.rs,relay.rs}`)
- `MAX_RELAY_URL_BYTES: usize = 256`
- `MAX_RELAY_CLIENT_STATE_BYTES: u64 = 262_144` (`256 KiB`)
- `MAX_RELAY_CLIENT_ENTRIES: usize = 256`
- `MAX_RELAY_RPC_JSON_RESPONSE_BYTES: usize = 262_144` (`256 KiB`)
- `MAX_RELAY_SSE_EVENT_BYTES: usize = 16_384` (`16 KiB`)
- `DEFAULT_RELAY_CONNECT_TIMEOUT_SECS: u64 = 10`
- `RELAY_CLIENT_IO_POLL_MS: u64 = 200`
- `MAX_RELAY_CONNECT_ADDRS: usize = 8`
- Shared header constants in `core::domain::relay`: `RELAY_HEADER_PROTOCOL`, `RELAY_HEADER_ACTOR`, `RELAY_HEADER_WORKSPACE`, `RELAY_HEADER_MACHINE`, `RELAY_HEADER_KEY_ID`, `RELAY_HEADER_TIMESTAMP`, `RELAY_HEADER_SEQ`, `RELAY_HEADER_BODY_SHA`, `RELAY_HEADER_SIGNATURE`, `RELAY_HEADER_SNAPSHOT_SEQ`, `RELAY_HEADER_BUNDLE_ID`.
- Shared wire DTOs (`Serialize`, `Deserialize`, `PartialEq`, `Eq`):
  - `RelayHealthResponse { status: String, protocol_version: u16 }`
  - `RelayAdminResponse { workspace_id: String, admin_seq: u64, enrolled_machines: usize, revoked_machines: usize }`
  - `RelaySlotsResponse { workspace_id: String, slots: Vec<RelaySnapshotSlot> }`
  - `RelayResyncEvent { workspace_id: String }`

### 3.2 Outbound Relay Adapter (`src/adapters/outbound/relay/`)
- `RelayEndpoint`: `{ host: String, port: u16, normalized_url: String, host_header: String }` parsed via `parse_relay_url(raw: &str) -> Result<RelayEndpoint, ArlogError>` + `redact_relay_url(raw: &str) -> String`.
- `RelayClientStateStore`:
  - `open(keystore_root: &Path, workspace_root: &Path) -> Result<Self, ArlogError>` *(re-verifies keystore outside workspace & no symlinks; uses `relay_state.lock` + atomic `0600` writes)*
  - `admin_seq(&self, relay_url: &str, workspace_id: &str) -> Result<u64, ArlogError>`
  - `record_admin_seq(&self, relay_url: &str, workspace_id: &str, seq: u64) -> Result<(), ArlogError>`
  - `pushed_snapshot_seq(&self, relay_url: &str, workspace_id: &str, machine_id: &str) -> Result<u64, ArlogError>`
  - `record_pushed_snapshot(&self, relay_url: &str, workspace_id: &str, machine_id: &str, seq: u64, blake3_hex: &str) -> Result<(), ArlogError>`
  - `tracked_peers(&self, relay_url: &str, workspace_id: &str) -> Result<BTreeMap<String, String>, ArlogError>`
  - `record_tracked_peer(&self, relay_url: &str, workspace_id: &str, machine_id: &str, blake3_hex: &str) -> Result<(), ArlogError>`
- `RelayHttpClient<C: Clock>`:
  - `new(endpoint: RelayEndpoint, timeout_secs: u64, clock: C) -> Result<Self, ArlogError>`
  - `health(&self) -> Result<RelayHealthResponse, ArlogError>`
  - `submit_admin_mutation(&self, root_signer: &Ed25519RootSigner, state_store: &RelayClientStateStore, mutation: &RelayAdminMutation, explicit_admin_seq: Option<u64>) -> Result<RelayAdminResponse, ArlogError>`
  - `list_slots_as_machine(&self, signer: &Ed25519EventSigner, workspace_id: &str) -> Result<Vec<RelaySnapshotSlot>, ArlogError>`
  - `push_snapshot_as_machine(&self, signer: &Ed25519EventSigner, workspace_id: &str, machine_id: &str, snapshot_seq: u64, wire: &[u8]) -> Result<RelayNotification, ArlogError>`
  - `pull_snapshot_as_machine(&self, signer: &Ed25519EventSigner, workspace_id: &str, target_machine_id: &str) -> Result<(RelaySnapshotHeaderMeta, Vec<u8>), ArlogError>`
  - `open_event_stream_as_machine(&self, signer: &Ed25519EventSigner, workspace_id: &str, stop: &AtomicBool) -> Result<RelaySseStream, ArlogError>`
- `RelaySseStream`:
  - `next_event(&mut self, poll_timeout: Duration, stop: &AtomicBool) -> Result<RelaySseEvent, ArlogError>`
  - `RelaySseEvent`: `Snapshot { id: Option<u64>, notification: RelayNotification } | Resync { workspace_id: String } | Keepalive | Timeout | Closed`.
- `RelaySyncTransport<C: Clock>`:
  - `new(endpoint: RelayEndpoint, timeout_secs: u64, signer: Ed25519EventSigner, state_store: RelayClientStateStore, clock: C) -> Result<Self, ArlogError>`
  - Implements `SyncTransport` (`remote_name`, `remote_url_redacted`, `list_remote_refs`, `list_local_tracking_refs`, `push_bundle`, `fetch_bundle`, `record_fetched_tracking_ref`) + `open_event_stream(&self, workspace_id: &str, stop: &AtomicBool) -> Result<RelaySseStream, ArlogError>`.

### 3.3 CLI Additions (`src/adapters/inbound/cli/args.rs`)
- `SyncPushArgs`, `SyncPullArgs`, `SyncStatusArgs`:
  - `--remote <NAME>` becomes `Option<String>` (defaults to `"origin"`, `conflicts_with = "relay"`).
  - `--relay <URL>` (`Option<String>`, `conflicts_with = "remote"`).
- `MachineCommand::Enroll(MachineEnrollArgs)`:
  - `--relay <URL>` (required), `--id <MACHINE_ID>` (required), `--pubkey <B64URL>` (optional; falls back to local `.arlog/machines.json`), `--name <LABEL>` (optional), `--workspace-id <ULID>` (optional), `--passphrase <PASS>` (optional), `--admin-seq <u64>` (optional), `--timeout <u64>` (`1..=60`, default `60`), `--json`.
- `MachineRevokeArgs`:
  - Existing `--id`, `--reason` plus optional `--relay <URL>`, `--relay-only` (`requires = "relay"`), `--workspace-id <ULID>` (`requires = "relay"`), `--passphrase <PASS>` (`requires = "relay"`), `--admin-seq <u64>` (`requires = "relay"`), `--timeout <u64>` (`1..=60`, default `60`), `--json`.

## 4. Data Layout / Execution Mechanics

### 4.1 URL Parsing & HTTP/1.1 Client Framing
- `parse_relay_url` accepts strictly `http://<host>[:<port>][/]` (`<= 256` B): rejects `https://` (with private-tunnel guidance), userinfo (`@`), `?`, `#`, non-root paths, control/BiDi/whitespace chars, port `0`. Normalizes IPv4/hostname/bracketed-IPv6 to `http://<host>:<port>`.
- Every request runs under a single overall `Instant` deadline (`timeout_secs`, `1..=60`). TCP connect tries up to `8` resolved addresses with per-attempt cap `min(remaining, 10s)`.
- Response parser enforces: `HTTP/1.1 <3-digit-status> <reason>\r\n`, headers `<= 8,192` B and `<= 32` lines, rejects `3xx` redirects, rejects `Transfer-Encoding` on RPC responses, rejects duplicate critical headers (`content-length`, `content-type`, `transfer-encoding`, `x-arlog-*`), validates `Content-Length <= route_cap` (`256 KiB` JSON / `64 MiB` snapshot) **before** allocating, and reads progressively (`Vec::with_capacity(len.min(64 KiB))`) within the remaining deadline.
- HTTP status mapping (sanitizing & redacting any server message):
  - `401` (`code == "REPLAY_REJECTED"`) -> `RelayReplayRejected`; `401` (other) -> `RelayUnauthorized`
  - `403` -> `RelayForbidden`; `404` -> `RelayNotFound`; `409` -> `RelayConflict`
  - `408` or socket timeout -> `SyncTimeout`; `413` -> `PayloadLimitExceeded`
  - `3xx`, `4xx`, `5xx` (including `503`, `507`) -> `SyncTransportFailed` (carrying status + code + sanitized message).

### 4.2 Persistent State Layout & Monotonic Sequencing
- `<keystore>/relay_state.json` (`0600`, `<= 256 KiB`, guarded by `<keystore>/relay_state.lock` with `5s` timeout, never held across network I/O):
  `{ "schema_version": 1, "entries": { "<normalized_url>|<workspace_id>": { "relay_url", "workspace_id", "admin_seq", "pushed_seq": {mid: u64}, "tracked_peers": {mid: blake3_hex} } } }` (max `256` entries).
- **Push (`SyncTransport::push_bundle`):** Read `local_seq` under brief lock; if `local_seq == 0`, call `GET /slots` once to seed `base_seq = server_slot.snapshot_seq.unwrap_or(0)`, else `base_seq = local_seq`; compute `next_seq = base_seq.checked_add(1)`; execute `PUT /snapshots/<mid>` with `X-Arlog-Seq: next_seq`; verify response `notification.snapshot_seq == next_seq` and `notification.blake3_hex == blake3(wire)`; persist `pushed_seq[mid] = max(stored, next_seq)` and `tracked_peers[mid] = blake3_hex`. Never auto-retry `409`.
- **Pull (`SyncTransport::fetch_bundle`):** Execute `GET /snapshots/<mid>`; verify `X-Arlog-Snapshot-Seq >= 1`, valid `X-Arlog-Bundle-Id`, and `blake3(body) == X-Arlog-Body-Sha`. `list_remote_refs(None)` fails closed with `InvalidInput` (relay has no cross-workspace discovery).
- **Admin (`submit_admin_mutation`):** Target `seq = explicit_admin_seq.unwrap_or(stored_admin_seq + 1)`; sign `POST /admin` with `Ed25519RootSigner`; verify `resp.workspace_id == ws && resp.admin_seq == seq`; persist `admin_seq = max(stored, seq)`. Never auto-retry `409`.
- **Revoke ordering (`arlog machine revoke --relay`):** Submit relay `RevokeMachine` **first** (immediate network cut-off & SSE eviction); then update local `.arlog/machines.json` unless `--relay-only` (treating an already-revoked local entry as idempotent success).

### 4.3 Synchronous SSE Pull-Reader (`RelaySseStream`)
- Handshake sends signed `GET /v1/workspaces/<ws>/events`, validates `200 OK`, `Content-Type: text/event-stream` (case-insensitive media type prefix), `X-Arlog-Protocol: 1`, and rejects `3xx`/non-`200`.
- `next_event` polls socket in `200ms` read slices checking `stop.load(Ordering::Acquire)` until an event completes, `poll_timeout` expires (`Timeout`), EOF (`Closed`), or `stop` flips (`Closed`). Buffers at most `MAX_RELAY_SSE_EVENT_BYTES` (`16 KiB`) per event frame; emits `Keepalive` on comment frames (`: ...`), `Snapshot` on `event: snapshot` (parsing `RelayNotification`), and `Resync` on `event: resync` (parsing `RelayResyncEvent`).

## 5. Failure & Safety Matrix

| Adversarial Input / Fault | Detection Mechanism | Required Behavior | Max Resource Impact |
| :--- | :--- | :--- | :--- |
| `https://`, `user:pass@`, `?query`, `/prefix`, or `> 256` B relay URL | `parse_relay_url` pre-connect validation | Return `InvalidInput`; redact credentials in any error text; zero sockets opened | `O(1)`, 0 net |
| Malicious relay returns `301`/`302`/`307` redirect | Status range `300..=399` check | Fail closed with `SyncTransportFailed`; never follow or re-sign request | `<= 8 KiB` RAM |
| Relay claims `Content-Length: 100 MiB` or `> 256 KiB` on JSON RPC | Pre-allocation cap check against route limit | Abort socket, return `PayloadLimitExceeded` without allocating body | `<= 8 KiB` RAM |
| Relay sends `Transfer-Encoding: chunked` or duplicate `Content-Length` | Strict response header parser | Fail closed with `SyncTransportFailed` | `<= 8 KiB` RAM |
| Relay corrupts/swaps bytes on `GET /snapshots/<mid>` | `blake3(body) != X-Arlog-Body-Sha` (+ caller Ed25519 + AEAD checks) | Fail closed with `SyncBundleInvalid` / `SyncTransportFailed`; zero local mutation | `<= 64 MiB` RAM |
| Stale/replayed `snapshot_seq` or `admin_seq` (`409 Conflict`) | HTTP `409` status mapping | Fail closed with `RelayConflict`; never auto-bump or re-sign | `O(1)`, 0 state write |
| Slow/stalled relay server during connect, headers, or body | Single overall `Instant` deadline across entire RPC | Abort and return `SyncTimeout` within `timeout_secs` | Bounded by `timeout_secs` |
| Misbehaving SSE server streams `> 16 KiB` without `\n\n` | Per-frame byte counter before buffering | Abort stream and return `PayloadLimitExceeded` | `<= 16 KiB` RAM |
| Symlinked or oversized (`> 256 KiB`) `relay_state.json` | `FileKeystore` dir checks + `symlink_metadata` + bounded read | Fail closed with `KeystoreSecurityViolation` / `PayloadLimitExceeded` | `<= 256 KiB` RAM |
| `arlog sync pull --relay` without enrolled workspace or `--workspace-id` | `list_remote_refs(None)` guard | Fail closed with `InvalidInput` before opening any socket | `O(1)`, 0 net |
| Error logs / `Debug` output containing signing keys or `X-Arlog-Signature` | Custom `Debug` redaction + sanitized error mapper | Zero secrets or signatures emitted to stdout/stderr/errors | `O(1)` |

## 6. Falsifiable Acceptance Oracles

1. **O1 (URL Validation & Redaction):** `parse_relay_url` accepts `http://127.0.0.1:8787`, `http://[::1]:8787/`, `http://relay.local`; rejects `https://...`, `http://u:p@127.0.0.1:8787`, `http://127.0.0.1:8787/v1`, `http://127.0.0.1:8787?a=1`, `http://127.0.0.1:0`, and `> 256` B URLs with `InvalidInput`; `redact_relay_url` strips embedded credentials.
2. **O2 (End-to-End Relay Sync via `RelaySyncTransport` & CLI):** Against a live loopback `RelayServer` (Slice 27): root bootstraps workspace -> `arlog machine enroll --relay` enrolls Machine A & Machine B (`admin_seq = 1, 2`) -> Machine A runs `arlog sync push --relay` (`snapshot_seq = 1`, persisted in `relay_state.json`) -> Machine B runs `arlog sync status --relay --json` (shows A as `not_fetched`), then `arlog sync pull --relay` (imports A's events & verifies BLAKE3 + Ed25519 + updates `relay_state.json`), then `arlog sync status --relay --json` (shows A as `synced`, including `--offline`).
3. **O3 (Cold-Start `snapshot_seq` Seeding & `409` Fail-Closed):** Deleting `relay_state.json` on Machine A after `snapshot_seq = 1` and pushing again seeds `snapshot_seq = 2` via `GET /slots` and succeeds; forcing a stale `snapshot_seq` or stale `--admin-seq 1` fails closed with `RelayConflict` without auto-retrying or mutating `relay_state.json`; passing explicit `--admin-seq 3` succeeds and persists `3`.
4. **O4 (Remote Root Revocation & Live SSE Client):** Machine B opens `RelaySseStream` -> receives `RelaySseEvent::Snapshot` when Machine A pushes, `RelaySseEvent::Keepalive` on heartbeat, and `RelaySseEvent::Resync` on ring lag; operator runs `arlog machine revoke --id B --reason compromised --relay` -> relay evicts B's SSE stream (`Closed`), local `.arlog/machines.json` marks B revoked, and subsequent B `push`/`pull`/`events` fail with `RelayForbidden`. Cooperative `stop` flag exits `next_event` within `< 500ms`.
5. **O5 (Adversarial Mock Server Hardening):** Mock TCP servers returning `302 Found`, `Transfer-Encoding: chunked`, duplicate `Content-Length`, `Content-Length: 99999999` on JSON, corrupted `GET /snapshots/<mid>` body (mismatched `X-Arlog-Body-Sha`), stalled response past `1s` timeout, or `> 16 KiB` unterminated SSE frame all fail closed with the exact expected `ArlogError` variants without OOM or hang.
6. **O6 (Backward Compatibility & CLI Conflicts):** `arlog sync push --remote origin --relay http://127.0.0.1:8787` fails CLI parsing; existing `v2.0` Git orphan-ref sync tests (`tests/v2_0_*.rs`) and `arlog mcp` offline isolation remain 100% green; `Cargo.toml` adds zero new crates.
