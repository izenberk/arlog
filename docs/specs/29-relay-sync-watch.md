# Spec 29 — Foreground Live Sync Watcher (`arlog sync watch`), Peer Quarantine & `v2.1` Release Polish (`v2.1` Phase 4/4)

## 1. Metadata & Ownership Mode

- **Slice:** `slice-29-relay-sync-watch` (`v2.1` Phase 4/4)
- **Status:** `LOCKED` *(approved under user full-auto directive)*
- **Owner Mode:** `agent-delegated`
- **Linked Brief & ADR:** `docs/briefs/26-v2-1-zero-knowledge-relay-sync.md`, `docs/adr/0009-v2-1-zero-knowledge-relay-architecture.md`
- **Target Paths:**
  - `src/core/domain/{bounds.rs,relay.rs}` *(watch timing/queue bounds, quarantine & watch event DTOs; zero OS/net imports)*
  - `src/core/services/{mod.rs,watch.rs}` *(pure debounce, reconnect backoff, quarantine & echo-suppression state machine; zero OS/net imports)*
  - `src/adapters/outbound/filestore/sync.rs` *(optional post-commit hook or logical digest helper for race-free echo suppression)*
  - `src/adapters/outbound/relay/{mod.rs,watch.rs}` & `src/adapters/outbound/mod.rs` *(stat-only `.arlog/` fingerprinter, two-thread `SyncWatcher`, SSE reader + coordinator loop)*
  - `src/adapters/inbound/cli/{args.rs,sync.rs,sync_watch.rs,mod.rs}` *(Tier-2 CLI `arlog sync watch`)*
  - `skills/arlog-ops/{SKILL.md,references/cli.md}`, `README.md`, `Cargo.toml`, `Cargo.lock` *(v2.1.0 version bump & doc polish; zero new crates)*
  - `tests/v2_1_relay_watch.rs`

## 2. Scope & Explicit Non-Goals

- **In Scope:**
  1. Pure watch coordinator state machine in `src/core/services/watch.rs`: `2s` quiet / `10s` max coalescing debounce, `1s -> 30s` capped exponential SSE reconnect backoff, in-memory per-peer quarantine (`<= 32` peers) keyed by `(machine_id, blake3_hex)` with auto-clear on new digest or local `machines.json` change, and race-free post-pull echo suppression.
  2. Stat-only BLAKE3 metadata fingerprinter over synced `.arlog/` paths (`HEAD`, `machines.json`, `sessions/*/branches/*/{meta.json,state.json,events*.jsonl}`) explicitly excluding `config.json`, `lock`, `quarantine/`, `session.md`, and `.sync-stage-*`, rejecting symlinks, and respecting `MAX_SYNC_SESSIONS` / `MAX_SYNC_BRANCHES_PER_SESSION`.
  3. Two-thread `SyncWatcher` in `src/adapters/outbound/relay/watch.rs`: dedicated SSE reader thread (`RelaySseStream::next_event` + bounded `<= 64`-item wakeup queue behind `parking_lot::{Mutex, Condvar}`) and single coordinator thread running `250ms` local scans, debounced brief-lock snapshot capture + lock-free push, targeted & `30s` fallback per-peer pulls, once-at-startup passphrase unlock (`Zeroizing<WorkspaceMasterKey>`), and `Arc<AtomicBool>` cooperative shutdown.
  4. Tier-2 CLI command `arlog sync watch --relay <URL> [--passphrase <PASS>] [--timeout <1..=60>] [--fallback-secs <5..=300>] [--json]` (NDJSON event stream with `--json`, human log lines otherwise, clean exit on `BrokenPipe`).
  5. `v2.1.0` release polish: `Cargo.toml`/`Cargo.lock` version `2.1.0` (zero new crates), updated `skills/arlog-ops/SKILL.md` (`<= 8 KiB`), `skills/arlog-ops/references/cli.md` (`<= 16 KiB`), and `README.md`.
- **Explicit Non-Goals:**
  - OS `SIGINT`/`SIGTERM` signal crate (`ctrlc`/`signal-hook`) — stays zero-new-crate per ADR-0009 (Option 4A).
  - Persistent on-disk quarantine or `arlog sync unquarantine` CLI subcommand (Option 2A).
  - Remote MCP endpoints, public TLS/ACME, workspace E2EE key rotation, or OS keychain integration.

## 3. Public Contracts & Constants

### 3.1 Pure Bounds & DTOs (`src/core/domain/{bounds.rs,relay.rs}`)
- `DEFAULT_WATCH_SCAN_MS: u64 = 250` (`MIN = 25`, `MAX = 5_000`)
- `DEFAULT_WATCH_DEBOUNCE_QUIET_MS: u64 = 2_000` (`MIN = 50`, `MAX = 30_000`)
- `DEFAULT_WATCH_DEBOUNCE_MAX_MS: u64 = 10_000` (`MAX = 60_000`)
- `DEFAULT_WATCH_FALLBACK_POLL_SECS: u64 = 30` (`MIN = 5`, `MAX = 300`; library config allows `100ms..=300s` for deterministic tests)
- `DEFAULT_WATCH_RECONNECT_MIN_MS: u64 = 1_000` (`MIN = 50`, `MAX = 30_000`)
- `DEFAULT_WATCH_RECONNECT_MAX_MS: u64 = 30_000` (`MAX = 300_000`)
- `MAX_WATCH_QUEUE_EVENTS: usize = 64`
- `MAX_WATCH_QUARANTINED_PEERS: usize = MAX_RELAY_MACHINES_PER_WORKSPACE` (`32`)
- `validate_watch_fallback_secs(secs: u64) -> Result<(), ArlogError>` *(accepts `5..=300`)*
- Pure DTOs (`Serialize`, `Deserialize`, `Debug`, `Clone`, `PartialEq`, `Eq`):
  - `QuarantineReason`: `PeerRevoked | PeerUntrusted | BundleInvalid | SignatureInvalid | DecryptFailed | ChainInvalid | SyncConflict`
  - `QuarantinedPeer { machine_id: String, blake3_hex: String, snapshot_seq: Option<u64>, reason: QuarantineReason, detail: String }`
  - `WatchEventRecord` *(tagged `event`, emitted as human lines or NDJSON under `--json`; never contains keys, passphrases, or signatures)*: `Started | SseConnected | SseDisconnected | Pushed | Pulled | PeerQuarantined | PeerCleared | TransientError | FatalRevoked | Stopped`.

### 3.2 Pure Coordinator State Machine (`src/core/services/watch.rs`)
- `DebouncePolicy { quiet: Duration, max_coalesce: Duration }` & `BackoffPolicy { min: Duration, max: Duration }`
- `WatchState`:
  - `new(debounce: DebouncePolicy, backoff: BackoffPolicy) -> Self`
  - `note_local_change(&mut self, now: Instant)`
  - `poll_push_due(&mut self, now: Instant) -> bool` *(returns `true` and resets to `Idle` once `quiet` or `max_coalesce` elapsed)*
  - `is_push_pending(&self) -> bool`
  - `clear_pending_push(&mut self)`
  - `quarantine_peer(&mut self, entry: QuarantinedPeer) -> bool` *(returns `true` if newly quarantined or digest changed; bounded to `32` peers)*
  - `is_peer_quarantined(&self, machine_id: &str, blake3_hex: &str) -> bool`
  - `clear_peer_quarantine(&mut self, machine_id: &str) -> bool`
  - `clear_untrusted_quarantines(&mut self) -> Vec<String>` *(called when local `machines.json` fingerprint changes)*
  - `quarantined_peers(&self) -> &BTreeMap<String, QuarantinedPeer>`
  - `next_reconnect_delay(&mut self) -> Duration` *(doubles from `min` up to `max`)*
  - `reset_reconnect_backoff(&mut self)`

### 3.3 Outbound Watcher & CLI (`src/adapters/outbound/relay/watch.rs`, `src/adapters/inbound/cli/`)
- `SyncWatchConfig`: `{ endpoint: RelayEndpoint, request_timeout: Duration, scan_interval: Duration, debounce_quiet: Duration, debounce_max: Duration, fallback_poll: Duration, reconnect_min: Duration, reconnect_max: Duration }` with `validate() -> Result<(), ArlogError>`.
- `WorkspaceFingerprint { full_blake3: [u8; 32], machines_blake3: [u8; 32] }` computed via `compute_workspace_fingerprint(arlog_dir: &Path) -> Result<WorkspaceFingerprint, ArlogError>`.
- `WatchStats { pushes: u64, pulls_applied: u64, peers_quarantined: u64, sse_reconnects: u64 }`
- `SyncWatcher`:
  - `open(workspace_root: &Path, keystore_dir: PathBuf, config: SyncWatchConfig, passphrase: Option<&Zeroizing<String>>) -> Result<Self, ArlogError>` *(validates enrolled workspace, active local machine, unlocks `Zeroizing<WorkspaceMasterKey>` once and drops passphrase; does **not** fail on transient relay outage)*
  - `run<WOut: Write, WErr: Write>(self, stop: Arc<AtomicBool>, json_mode: bool, stdout: &mut WOut, stderr: &mut WErr) -> Result<WatchStats, ArlogError>`
- CLI (`SyncCommand::Watch(SyncWatchArgs)`): `--relay <URL>` (required), `--passphrase <PASS>` (optional), `--timeout <1..=60>` (default `60`), `--fallback-secs <5..=300>` (default `30`), `--json`.

## 4. Data Layout / Execution Mechanics

### 4.1 Two-Thread Model & Bounded Wakeup Queue
- **SSE Reader Thread:** Loops while `!stop.load(Ordering::Acquire)`: opens `transport.open_event_stream(&ws, &stop)`. On connect: resets backoff, pushes `Wakeup::SseConnected` (which triggers an immediate catch-up pull), then loops `stream.next_event(Duration::from_secs(1), &stop)`. Maps `Snapshot { notification }` -> `Wakeup::SnapshotHint(notification)` (ignoring `notification.machine_id == local_mid`), `Resync` -> `Wakeup::FullPull`, `Keepalive`/`Timeout` -> continue, `Closed` / transient error -> pushes `Wakeup::SseDisconnected { reason }` and sleeps `next_reconnect_delay()` in `<= 200ms` `stop`-polling slices. On `RelayForbidden` (`403`) -> pushes `Wakeup::FatalRevoked { reason }` and exits thread immediately.
- **Bounded Queue (`MAX_WATCH_QUEUE_EVENTS = 64`):** Protected by `parking_lot::{Mutex, Condvar}`. If full on a new `SnapshotHint`, collapses queued hints into a single `Wakeup::FullPull` (never drops `FatalRevoked` or grows unbounded).
- **Coordinator Thread:** Runs initial startup catch-up (pull peers; push local if relay slot absent or local has unpushed state), then loops while `!stop.load(Ordering::Acquire)`:
  1. Wait on `condvar.wait_for(&mut q, config.scan_interval)` (`250ms`) until queue non-empty, timeout, or `stop`.
  2. Drain wakeups; exit immediately with `Err(ArlogError::RelayForbidden)` on `FatalRevoked`.
  3. Compute stat-only `WorkspaceFingerprint`. If `machines_blake3` changed -> call `clear_untrusted_quarantines()` and schedule `FullPull`. If `full_blake3` changed -> `state.note_local_change(now)` and update `last_fp`.
  4. Execute targeted peer pull(s) from `SnapshotHint` or full-slot pull on `FullPull` / `SseConnected` / `fallback_poll` (`30s`) timer.
  5. If `state.poll_push_due(now)`: acquire brief shared `.arlog/lock` via `store.export_sync_payload_verified(&Ed25519SignatureVerifier)`, drop lock, seal bundle with cached `WorkspaceMasterKey`, and call `transport.push_bundle` lock-free.
  6. On `stop` or `BrokenPipe`: set `stop = true`, notify condvar, join SSE thread (guaranteed `<= 500ms` via `200ms` socket poll), drop `SyncWatcher` (running `Zeroizing::drop` on `WorkspaceMasterKey` and `Ed25519EventSigner`), emit `Stopped` if pipe open, and return `Ok(stats)`.

### 4.2 Per-Peer Pull & Quarantine State Transitions
- Given candidate peer slots (excluding `local_mid`, sorted trusted-in-local-registry first, then `machine_id ASC`):
  - Skip if `tracked_peers.get(mid) == Some(&slot.blake3_hex)` or `state.is_peer_quarantined(mid, &slot.blake3_hex)`.
  - Pre-fetch trust check against current local `.arlog/machines.json`: if `Revoked` -> quarantine `PeerRevoked` (0 bytes fetched); if unknown after trusted peers finish -> quarantine `PeerUntrusted` (0 bytes fetched).
  - Fetch via `transport.fetch_bundle(&remote_ref)`: `RelayForbidden` -> fatal exit; `RelayConflict` / `SyncTimeout` / `SyncTransportFailed` -> emit `TransientError` (do **not** quarantine; retry on next poll/event).
  - Verify & import **single peer** via `store.execute_sync_import(false, ...)`: verify envelope, `workspace_id`, `sender_machine_id`, Ed25519 bundle sig, AEAD decrypt, BLAKE3 chain + event attestations, and `plan_sync_import`. Any crypto/schema/integrity error leaves `.arlog/` untouched, quarantines `(mid, blake3_hex, reason)`, emits prominent `SECURITY` alert to `stderr` (and `PeerQuarantined` JSON record if `--json`), and continues to the next peer.
  - On success: call `transport.record_fetched_tracking_ref(&remote_ref)`, `clear_peer_quarantine(mid)`, and emit `Pulled`.

### 4.3 Race-Free Post-Pull Echo Suppression
- Track `last_logical_digest: [u8; 32]` (BLAKE3 over sorted `(head, machines_json_canonical, (session_id, branch, tip_seq, tip_hash))`) initialized at startup and updated after every successful push.
- Inside each single-peer `execute_sync_import` (under exclusive `.arlog/lock`), compute `pre_logical` from `local` and `post_logical` after applying `plan`, plus capture `post_disk_fp` right before releasing the exclusive lock.
- If `plan.has_changes()`:
  - When `pre_logical == last_logical_digest` AND `!state.is_push_pending()` AND no outcome is `BranchSyncOutcome::AutoForked { .. }`: set `last_logical_digest = post_logical` and `last_fp = post_disk_fp` (suppressing echo push with zero race window).
  - Otherwise (concurrent local agent write arrived before pull lock, or `AutoForked` materialized a relocated branch): set `last_fp = post_disk_fp`, keep/arm `state.note_local_change(now)` so local changes push after debounce.

## 5. Failure & Safety Matrix

| Adversarial Input / Fault | Detection Mechanism | Required Behavior | Max Resource Impact |
| :--- | :--- | :--- | :--- |
| Relay unreachable at startup or mid-watch | TCP connect/read error in SSE or HTTP client | Stay alive; log `TransientError`/`SseDisconnected`; exponential backoff (`1s..=30s`); converge on reconnect | `O(1)` RAM, 0 `.arlog/` mutation |
| Compromised/tampered, revoked, or untrusted peer snapshot | Pre-fetch registry check + envelope/Ed25519/AEAD/chain verification inside single-peer `execute_sync_import` | Fail closed for that peer (zero `.arlog/` write); quarantine `(mid, blake3_hex)`; emit loud `SECURITY` error; keep syncing healthy peers | `<= 64 MiB` transient RAM (0 B for revoked/untrusted); `<= 32` quarantine entries |
| Bad peer floods repeated SSE/fallback triggers with same bad digest | `is_peer_quarantined(mid, blake3_hex)` check before fetch | Skip silently without re-fetching or spamming alerts until digest changes or local `machines.json` updates | `O(1)` CPU, 0 net |
| Local machine revoked remotely on relay (`403`) | `ArlogError::RelayForbidden` on SSE or RPC | Emit `FatalRevoked` security error, join SSE thread, zeroize keys, exit `EXIT_INTEGRITY (3)` | Immediate shutdown (`<= 500ms`) |
| SSE event storm (`> 64` frames while coordinator busy) | Bounded `VecDeque` (`MAX_WATCH_QUEUE_EVENTS = 64`) | Coalesce queued hints into single `Wakeup::FullPull`; never drop `FatalRevoked` | `<= 64` queue items |
| Rapid local writes (e.g., 50 MCP events over 12s) | `DebouncePolicy` (`2s` quiet / `10s` max) | Coalesce bursts into 1 push after `2s` quiet, or force 1 push at `10s` max delay under sustained writes | 1 snapshot push per window |
| Local-only churn (`config.json`, `session.md`, `lock`, `quarantine/`) | Explicit path allowlist in `compute_workspace_fingerprint` | Ignored completely; zero spurious pushes | `O(synced files)` stat calls |
| Symlink planted inside `.arlog/` | `symlink_metadata` check in fingerprinter & `FileStore` | Fail closed with `CorruptLedger`; never follow symlink | `O(1)` |
| Peer pull modifies `.arlog/` files | Pre-lock `logical_digest` + in-lock `post_disk_fp` echo guard | Zero echo push on pure fast-forward/create; concurrent agent edits & `AutoForked` still push | 0 redundant uploads |
| `409 RelayConflict` on local push | HTTP `409` from `RelaySyncTransport::push_bundle` | Log error (never auto-bump `snapshot_seq` or tight-loop retry); wait for next local change | `O(1)` |
| Passphrase-locked keystore during watch | Single `load_workspace_key` at `SyncWatcher::open` | Drop passphrase immediately; keep `Zeroizing<WorkspaceMasterKey>` in RAM only; zeroize on stop/unwind | `32` B secret in `Zeroizing` |
| `BrokenPipe` on stdout or cooperative `stop` | `io::ErrorKind::BrokenPipe` / `AtomicBool` | Flip `stop`, join SSE thread (`<= 500ms`), zeroize keys, exit `0` | Clean teardown |

## 6. Falsifiable Acceptance Oracles

1. **O1 (Pure State Machine Unit Oracles):** Deterministic unit tests in `src/core/services/watch.rs` prove: (a) single write pushes at `>= 2s` quiet; (b) continuous writes every `500ms` force push at `10s` max coalescing cap; (c) backoff doubles `1s -> 2s -> 4s -> ... -> 30s` and resets on connect; (d) quarantine caps at `32` peers, suppresses duplicate `(mid, blake3_hex)`, auto-clears on new digest, and clears `PeerUntrusted` on `clear_untrusted_quarantines()`.
2. **O2 (Stat Fingerprinter Scope & Symlink Rejection):** Modifying `.arlog/config.json` or `session.md` leaves `WorkspaceFingerprint` identical; appending an event or updating `HEAD`/`machines.json` changes `full_blake3` (and `machines_blake3` only on `machines.json`); planting a symlink inside `.arlog/sessions/` fails closed with `CorruptLedger`.
3. **O3 (End-to-End Two-Workstation Live Convergence & Zero Echo Storm):** Against a live loopback `RelayServer` (Slice 27) with fast test timings, Machine A and Machine B both run `SyncWatcher` (with passphrase-locked keystores unlocked once at startup). Machine A appends local events -> pushes once after debounce -> Machine B receives SSE `Snapshot` and converges within `< 2s` -> Machine B triggers **zero** echo pushes (`B.stats.pushes` stays unchanged after pure fast-forward).
4. **O4 (Offline Relay Partition, Reconnect Backoff & `30s` Fallback Poll):** Stopping the relay while `SyncWatcher` is running does not crash the watcher; local CLI/MCP writes continue offline; restarting the relay on the same address causes `SyncWatcher` to reconnect, push buffered local edits, and pull missed peer snapshots cleanly.
5. **O5 (Per-Peer Quarantine Isolation & Healing):** Machine A (healthy), Machine B (watcher), and Machine C (malicious/tampered or untrusted peer on relay): Machine B quarantines Machine C with prominent security error, leaves local `.arlog/` untampered, skips re-fetching C's same bad digest on subsequent polls, and simultaneously pulls & applies Machine A's new snapshots. When C is trusted locally (or pushes a valid new snapshot), B clears C's quarantine and converges.
6. **O6 (Remote Revocation Eviction & Cooperative Shutdown):** Root revokes Machine B on the relay while B's `SyncWatcher` is live -> B exits with `RelayForbidden` within `< 1s`. Flipping `stop` on a healthy `SyncWatcher` joins the SSE thread and returns `Ok(WatchStats)` within `< 500ms`.
7. **O7 (`v2.1.0` Polish, Offline MCP & Size Caps):** `arlog --version` reports `2.1.0`; `Cargo.toml` adds zero new crates; `skills/arlog-ops/SKILL.md <= 8,192` B and `skills/arlog-ops/references/cli.md <= 16,384` B; `arlog mcp` stays 100% offline with 11 tools (6 read-only); full `cargo fmt`, `cargo clippy --all-targets --all-features -- -D warnings`, and `cargo test --all-targets --locked` pass.
