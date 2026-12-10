# Spec 26 — Relay Core, Root Authority & Atomic Relay Store (v2.1 Phase 1/4)

## 1. Metadata & Ownership Mode

- **Slice:** `slice-26-relay-core-root-authority-store` (`v2.1` Phase 1/4)
- **Status:** `LOCKED` *(pre-authorized under user full-auto v2.1 execution directive)*
- **Owner Mode:** `agent-delegated`
- **Linked Brief & ADR:** `docs/briefs/26-v2-1-zero-knowledge-relay-sync.md`, `docs/adr/0009-v2-1-zero-knowledge-relay-architecture.md`
- **Target Paths:**
  - `src/error.rs`
  - `src/core/domain/{bounds.rs,relay.rs,mod.rs}`
  - `src/core/ports/{outbound.rs,mod.rs}`
  - `src/core/services/{relay.rs,mod.rs}`
  - `src/adapters/outbound/crypto/{attestation.rs,keystore.rs,relay_auth.rs,mod.rs}`
  - `src/adapters/outbound/filestore/{relay_store.rs,mod.rs}`
  - `src/adapters/inbound/cli/{args.rs,handlers.rs,machine.rs,relay.rs,mod.rs}`
  - `tests/v2_1_relay_core.rs`

## 2. Scope & Explicit Non-Goals

- **In Scope:**
  1. Pure relay domain contracts, compile-time bounds, canonical request-signing descriptors, workspace/machine relay authorization records, and typed `ArlogError` variants.
  2. Dedicated workspace Root Ed25519 keypair in external `FileKeystore` (`roots/<workspace_id>.json`, optional Argon2id+XChaCha20Poly1305 lock) plus root recovery tokens (`arlog-root-v2:` / `arlog-root-v2p:`) and CLI `arlog key init-root` / `export-root` / `import-root`.
  3. Pure `RelayService<S, V, C>` enforcing: Ed25519 request verification, `±300s` replay clock-skew window, root-only `enroll`/`revoke` with strictly increasing `admin_seq`, per-machine slot isolation with strictly increasing `snapshot_seq`, zero-knowledge `ARLOGBN2` envelope & outer signature verification, and `64` workspaces / `32` machines / `64 MiB` snapshot / configurable disk quota (default `2 GiB`).
  4. Crash-safe `FileRelayStore` with `fs4` exclusive `relay.lock`, versioned `<machine_id>.<snapshot_seq>.arlog` atomic writes (`temp -> sync_all -> rename -> sync_dir`), atomic `meta.json` commit, and startup orphan-file pruning.
  5. Local relay bootstrap & inspection CLI: `arlog serve bootstrap --data-dir <DIR> --workspace-id <ID> --root-pubkey <B64URL>` and `arlog serve status --data-dir <DIR> [--json]`.
- **Explicit Non-Goals (Deferred to Slices 27–29):**
  - Network socket listener / HTTP+SSE server (`arlog serve run` — Slice 27).
  - Outbound HTTP relay `SyncTransport` client & remote root admin CLI (Slice 28).
  - Live foreground watcher (`arlog sync watch` — Slice 29).

## 3. Public Contracts & Constants

### 3.1 Bounds (`src/core/domain/bounds.rs`)
- `RELAY_PROTOCOL_VERSION_V1: u16 = 1`
- `MAX_RELAY_WORKSPACES: usize = 64`
- `MAX_RELAY_MACHINES_PER_WORKSPACE: usize = MAX_ENROLLED_MACHINES` (`32`)
- `MAX_RELAY_CONNS: usize = 32`
- `MAX_RELAY_SNAPSHOT_BYTES: usize = MAX_SYNC_BUNDLE_BYTES` (`67_108_864`)
- `DEFAULT_RELAY_QUOTA_BYTES: u64 = 2 * 1024 * 1024 * 1024` (`2 GiB`)
- `MIN_RELAY_QUOTA_BYTES: u64 = 1024 * 1024` (`1 MiB`)
- `MAX_RELAY_CLOCK_SKEW_SECS: u64 = 300`
- `MAX_RELAY_META_JSON_BYTES: u64 = 262_144` (`256 KiB`)
- `MAX_RELAY_METHOD_BYTES: usize = 16`
- `MAX_RELAY_PATH_BYTES: usize = 256`
- `MAX_RELAY_TOKEN_BYTES: usize = 512`
- `RELAY_REQ_SIG_DOMAIN: &[u8] = b"arlog-relay-req-v2.1\0"`
- `ROOT_TOKEN_PREFIX_RAW: &str = "arlog-root-v2:"`
- `ROOT_TOKEN_PREFIX_PASSPHRASE: &str = "arlog-root-v2p:"`

### 3.2 Domain Types (`src/core/domain/relay.rs`)
- `RelayActorKind { Machine, Root }` (`serde(rename_all = "snake_case")`)
- `RelayAuthEnvelope`: `{ protocol_version: u16, method: String, path: String, actor_kind: RelayActorKind, workspace_id: String, machine_id: Option<String>, key_id: String, timestamp_unix: u64, seq: Option<u64>, body_blake3_hex: String, signature_b64: String }` with `validate()` and `canonical_signing_message() -> Vec<u8>`.
- `RelayMachineEntry`: `{ machine_id: String, key_id: String, public_key: String, label: Option<String>, enrolled_at: String, revoked_at: Option<String>, revoke_reason: Option<String> }` (`is_revoked()`, `validate()`).
- `RelaySnapshotSlot`: `{ machine_id: String, snapshot_seq: u64, bundle_id: String, created_at: String, size_bytes: u64, blake3_hex: String, updated_at: String }`.
- `RelayWorkspaceMeta`: `{ schema_version: u16, workspace_id: String, root_key_id: String, root_public_key: String, admin_seq: u64, created_at: String, machines: BTreeMap<String, RelayMachineEntry>, slots: BTreeMap<String, RelaySnapshotSlot> }`.
- `RelayAdminMutation`:
  - `EnrollMachine { machine_id: String, key_id: String, public_key: String, label: Option<String> }`
  - `RevokeMachine { machine_id: String, reason: String }`
- `RelayNotification`: `{ workspace_id: String, machine_id: String, snapshot_seq: u64, bundle_id: String, size_bytes: u64, blake3_hex: String, updated_at: String }`.
- `RelayStatusSnapshot`: `{ workspaces: usize, total_slots: usize, total_bytes: u64, quota_bytes: u64, workspace_ids: Vec<String> }`.

### 3.3 Typed Errors (`src/error.rs`)
- `RelayUnauthorized { reason: String }`
- `RelayForbidden { reason: String }`
- `RelayConflict { reason: String }`
- `RelayReplayRejected { reason: String }`
- `RelayQuotaExceeded { used_bytes: u64, incoming_bytes: u64, quota_bytes: u64 }`
- `RelayWorkspaceLimitExceeded { max: usize }`
- `RelayNotFound { resource: String }`

### 3.4 Outbound Ports (`src/core/ports/outbound.rs`)
- `RelayAuthVerifier`:
  - `verify_ed25519_request(&self, public_key_b64: &str, message: &[u8], signature_b64: &str) -> Result<(), ArlogError>`
  - `verify_pubkey_and_key_id(&self, public_key_b64: &str, expected_key_id: &str) -> Result<(), ArlogError>`
  - `compute_blake3_hex(&self, data: &[u8]) -> String`
  - `verify_bundle_envelope_for_slot(&self, wire: &[u8], expected_workspace_id: &str, expected_machine_id: &str, expected_key_id: &str, expected_public_key_b64: &str) -> Result<(String, String), ArlogError>` *(returns `(bundle_id, created_at)` without decrypting ciphertext)*
- `RelayStore`:
  - `quota_bytes(&self) -> u64`
  - `total_stored_bytes(&self) -> Result<u64, ArlogError>`
  - `list_workspaces(&self) -> Result<Vec<String>, ArlogError>`
  - `load_workspace(&self, workspace_id: &str) -> Result<Option<RelayWorkspaceMeta>, ArlogError>`
  - `create_workspace(&self, meta: &RelayWorkspaceMeta) -> Result<(), ArlogError>`
  - `save_workspace_meta(&self, meta: &RelayWorkspaceMeta) -> Result<(), ArlogError>`
  - `commit_snapshot(&self, workspace_id: &str, machine_id: &str, snapshot_seq: u64, previous_seq: Option<u64>, wire: &[u8], updated_meta: &RelayWorkspaceMeta) -> Result<(), ArlogError>`
  - `read_snapshot(&self, workspace_id: &str, machine_id: &str, snapshot_seq: u64, expected_blake3: &str) -> Result<Vec<u8>, ArlogError>`

### 3.5 Pure Core Service (`src/core/services/relay.rs`)
`RelayService<S: RelayStore, V: RelayAuthVerifier, C: Clock>` methods:
- `bootstrap_workspace(&self, workspace_id: &str, root_public_key: &str) -> Result<RelayWorkspaceMeta, ArlogError>`
- `apply_admin_mutation(&self, auth: &RelayAuthEnvelope, body_bytes: &[u8], mutation: RelayAdminMutation) -> Result<RelayWorkspaceMeta, ArlogError>`
- `push_snapshot(&self, auth: &RelayAuthEnvelope, target_machine_id: &str, wire: &[u8]) -> Result<RelayNotification, ArlogError>`
- `authorize_event_stream(&self, auth: &RelayAuthEnvelope) -> Result<(), ArlogError>`
- `list_slots(&self, auth: &RelayAuthEnvelope) -> Result<Vec<RelaySnapshotSlot>, ArlogError>`
- `pull_snapshot(&self, auth: &RelayAuthEnvelope, target_machine_id: &str) -> Result<(RelaySnapshotSlot, Vec<u8>), ArlogError>`
- `status(&self) -> Result<RelayStatusSnapshot, ArlogError>` *(uses `FileRelayStore::open_read_only` in `arlog serve status` so read-only host telemetry never creates directories, sweeps disk, or blocks on `relay.lock`)*

## 4. Data Layout / Execution Mechanics

### 4.1 Canonical Request Signing Message
`RELAY_REQ_SIG_DOMAIN` (`b"arlog-relay-req-v2.1\0"`) followed by 9 little-endian `u64` length-prefixed UTF-8 fields:
1. `method` (uppercase ASCII, e.g. `PUT`, `GET`, `POST`)
2. `path` (exact canonical path, e.g. `/v1/workspaces/<ws>/snapshots/<mid>`)
3. `actor_kind` (`"machine"` or `"root"`)
4. `workspace_id`
5. `machine_id` (`""` when `None`)
6. `key_id`
7. `timestamp_unix` (decimal ASCII)
8. `seq` (decimal ASCII when `Some`, `""` when `None`)
9. `body_blake3_hex` (64 lowercase hex chars)

### 4.2 Root Recovery Token Format
Identical checksummed framing to `v2.0` workspace recovery tokens using distinct prefixes & domains:
- Raw (`arlog-root-v2:`): `base64url_nopad(workspace_id[26] || root_ed25519_seed[32] || blake3_domain_checksum[4])` (`62` bytes; checksum domain `b"arlog-root-chk-v2\0"`).
- Wrapped (`arlog-root-v2p:`): `base64url_nopad(workspace_id[26] || salt[16] || nonce[24] || aead_ct_and_tag[48] || checksum[4])` (`118` bytes; Argon2id + XChaCha20-Poly1305 with AAD `b"arlog-root-v2p\0" || workspace_id`).
- Stored in external keystore at `<keystore>/roots/<workspace_id>.json` with `0600` permissions, symlink rejection, and zeroize-on-drop.

### 4.3 Relay Disk Layout & Crash-Safe Commit
```text
<relay_dir>/
  relay.lock                                   # fs4 exclusive single-process lock
  workspaces/
    <workspace_id>/
      meta.json                                # atomic temp -> sync_all -> rename -> sync_dir
      snapshots/
        <machine_id>.<snapshot_seq>.arlog      # atomic temp -> sync_all -> rename -> sync_dir
```
- `commit_snapshot`:
  1. Write `snapshots/<machine_id>.<new_seq>.arlog` via `atomic_write_bytes`.
  2. Write `meta.json` via `atomic_write_json`.
  3. Remove `snapshots/<machine_id>.<previous_seq>.arlog` (if `Some(prev)` and `prev != new_seq`) and `sync_dir`.
- `FileRelayStore::open`: acquires exclusive non-blocking `relay.lock` (fail closed if another process holds it), validates directory safety, scans `workspaces/`, verifies `meta.json` integrity, and removes orphan `.arlog` files not matching `meta.slots[mid].snapshot_seq`.
- `read_snapshot`: validates `file_len <= MAX_RELAY_SNAPSHOT_BYTES` before allocating, reads bounded, verifies `blake3(bytes) == expected_blake3` before returning.

## 5. Failure & Safety Matrix

| Adversarial Input / Fault | Detection Mechanism | Required Behavior | Max Resource Impact |
| :--- | :--- | :--- | :--- |
| Ordinary enrolled machine attempts `EnrollMachine` or `RevokeMachine` | `actor_kind != Root` or signature fails against `meta.root_public_key` | Return `RelayForbidden` / `RelayUnauthorized`; zero state mutation | O(1) CPU, 0 disk |
| Revoked machine attempts push, pull, or list | `entry.is_revoked()` check on authenticated `machine_id` | Return `RelayForbidden`; zero state mutation | O(1) CPU, 0 disk |
| Enrolled machine A attempts push to machine B's slot | Path/slot `machine_id != auth.machine_id` or `bundle.header.sender_machine_id != auth.machine_id` | Return `RelayForbidden`; zero state mutation | O(1) CPU, 0 disk |
| Replayed or out-of-order push (`snapshot_seq <= stored`) | Compare `auth.seq` vs `meta.slots[mid].snapshot_seq` (and reject `0`) | Return `RelayConflict`; prior snapshot untouched | O(1) CPU, 0 disk |
| Replayed or out-of-order admin mutation (`admin_seq <= stored`) | Compare `auth.seq` vs `meta.admin_seq` (and reject `0`) | Return `RelayConflict`; `meta.json` untouched | O(1) CPU, 0 disk |
| Stale or future-skewed request timestamp (`|now - ts| > 300s`) | `now.abs_diff(auth.timestamp_unix) > MAX_RELAY_CLOCK_SKEW_SECS` | Return `RelayReplayRejected`; zero state mutation | O(1) CPU, 0 disk |
| Tampered body or mismatched `X-Arlog-Body-Sha` | Recompute `BLAKE3(body)` and compare before accepting | Return `RelayUnauthorized`; zero state mutation | Bounded to `<= 64 MiB` |
| Malformed `ARLOGBN2` or forged outer bundle signature | `verify_bundle_envelope_for_slot` (parse + Ed25519 verify, zero decrypt) | Return `SyncBundleInvalid` / `SignatureVerificationFailed`; zero disk write | Bounded to `<= 64 MiB` |
| Oversized upload (`> 64 MiB`) or disk quota exceeded | Pre-write check `wire.len() <= MAX_RELAY_SNAPSHOT_BYTES` and `used - old + new <= quota` | Return `PayloadLimitExceeded` / `RelayQuotaExceeded`; old slot intact | 0 disk written |
| Workspace count > `64` or machine count > `32` | Cardinality checks before commit | Return `RelayWorkspaceLimitExceeded` / `MachineLimitExceeded` | 0 disk written |
| Crash between writing `<mid>.<new_seq>.arlog` and `meta.json` | Startup orphan sweep + `meta.json` remains on `<old_seq>` | Prior committed snapshot intact; orphan `<new_seq>` pruned on reopen | Bounded to 1 staged file |
| Root key re-enrolling a revoked `machine_id` or substituting pubkey | Monotonic `RelayMachineEntry` check (mirrors `MachineRegistry`) | Return `MachineAlreadyRevoked` / `InvalidInput` | 0 disk written |

## 6. Falsifiable Acceptance Oracles

1. **O1 (Root Key Isolation & Token Round-Trip):** `FileKeystore::init_or_load_root_key` writes `roots/<ws>.json` (`0600`, outside workspace), never alters `workspaces/<ws>.json`; `export_root_token` / `import_root_token` round-trips both raw (`arlog-root-v2:`) and passphrase-wrapped (`arlog-root-v2p:`) tokens, rejecting tampered checksums or wrong passphrases.
2. **O2 (Bootstrap & Workspace Limit):** `bootstrap_workspace` creates `meta.json` with verified `root_public_key` and `admin_seq == 0`; duplicate bootstrap fails with `RelayConflict`; the 65th workspace fails with `RelayWorkspaceLimitExceeded`.
3. **O3 (Root-Gated Enroll/Revoke & Privilege Isolation):** Root-signed `EnrollMachine` (`admin_seq = 1`) enrolls Machine A; ordinary enrolled Machine A attempting `RevokeMachine` or `EnrollMachine` fails with `RelayForbidden`/`RelayUnauthorized`; root-signed `RevokeMachine` (`admin_seq = 2`) revokes Machine A; replaying `admin_seq = 2` fails with `RelayConflict`; re-enrolling revoked Machine A fails with `MachineAlreadyRevoked`.
4. **O4 (Monotonic `snapshot_seq`, Slot Isolation & Zero-Knowledge Bundle Verification):** Machine A pushes valid `ARLOGBN2` at `snapshot_seq = 1` -> succeeds and readable via `pull_snapshot`; pushing `snapshot_seq = 1` again or `0` fails with `RelayConflict`; Machine A pushing with Machine B's slot or forged/tampered `ARLOGBN2` fails closed; revoked Machine A fails with `RelayForbidden` on push, pull, and list.
5. **O5 (Replay Window & Body Digest Tampering):** Requests with `|now - ts| == 301` fail with `RelayReplayRejected`; `|now - ts| == 300` succeeds; altering 1 byte of request body after signing fails with `RelayUnauthorized`.
6. **O6 (Quota Enforcement & Atomic Crash Recovery):** Pushing a snapshot that would exceed `quota_bytes` fails with `RelayQuotaExceeded` leaving prior slot intact; replacing an existing slot accounts for `used - old + new <= quota`; planting an orphan `<mid>.99.arlog` file while `meta.json` references `<mid>.1.arlog` and reopening `FileRelayStore` prunes the orphan and preserves `<mid>.1.arlog` intact; corrupting stored snapshot bytes triggers `CorruptLedger` on `read_snapshot`.
7. **O7 (CLI Smoke):** `arlog key init-root`, `export-root`, `import-root`, `arlog serve bootstrap`, and `arlog serve status --json` succeed end-to-end and reject invalid arguments / workspace paths cleanly.
