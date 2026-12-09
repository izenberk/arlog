# Technical Specification — Slice 24: E2EE Sync Bundle Export/Import & Auto-Fork SyncPlanner

## 1. Metadata & Ownership Mode

- **Slice:** `24-e2ee-bundle-sync-planner` (`v2.0` Phase 3/4)
- **Status:** `LOCKED` (approved under user full-auto authorization)
- **Owner Mode:** `agent-delegated`
- **Linked Brief / ADR:** `docs/briefs/22-v2-0-cross-machine-sync.md`, `docs/adr/0008-v2-cross-machine-architecture.md`
- **Target Paths:**
  - Create:
    - `src/core/domain/sync.rs`
    - `src/core/services/sync_planner.rs`
    - `src/adapters/outbound/crypto/bundle.rs`
    - `src/adapters/outbound/filestore/sync.rs`
    - `src/adapters/inbound/cli/sync.rs`
    - `tests/v2_e2ee_bundle_sync.rs`
  - Modify:
    - `src/error.rs`
    - `src/core/domain/{mod,bounds,state}.rs`
    - `src/core/ports/outbound.rs`
    - `src/core/services/{mod,command,replay}.rs`
    - `src/adapters/outbound/crypto/{mod,attestation}.rs`
    - `src/adapters/outbound/filestore/{mod,recovery}.rs`
    - `src/adapters/inbound/cli/{mod,args,machine}.rs`
    - `src/adapters/inbound/mcp/protocol.rs`
  - Read-Only (DO NOT TOUCH): `docs/BLUEPRINT.md`, `AGENTS.md`, `Cargo.toml`

## 2. Scope & Explicit Non-Goals

- **In Scope:**
  1. Additive `BranchMeta` relocation fields (`relocated_from_branch`, `relocated_through_seq`) + `BranchMeta::validate()` and `expected_event_branch(seq)` wired into `filestore/recovery.rs` so relocated divergent local tails preserve immutable BLAKE3 hashes and Ed25519 signatures bit-for-bit.
  2. Binary framed E2EE sync bundle (`ARLOGBN2`) with per-bundle `blake3::derive_key("arlog-bundle-key-v2", master_key || salt)` + `XChaCha20-Poly1305` (AAD binding full prefix + canonical header JSON) + Ed25519 sender signature over `b"arlog-bundle-v2\0" || BLAKE3(aad) || BLAKE3(ciphertext)`, enforcing a hard `<= 64 MiB` pre-allocation cap and strictly excluding `.arlog/config.json`.
  3. Cryptographic verification of imported `MachineRegistry` keys + monotonic registry merge (`MachineRegistry::merge_monotonic`: revocations never silently reverted, key substitution rejected, `<= 32` machines enforced).
  4. Pure, synchronous `SyncPlanner` (`src/core/services/sync_planner.rs`) supporting new-session import, new-branch import, linear fast-forward, local-ahead no-op, idempotent re-import, deterministic collision-free `<= 64 B` auto-fork on offline divergence (including `seq = 1` root divergence and child-branch reparenting when a fork anchors after `lcp`), and deterministic `SessionState` rebuild from verified events.
  5. Staged atomic import under exclusive `.arlog/lock` (`src/adapters/outbound/filestore/sync.rs`) with pre-swap staged verification, RAII temp cleanup, crash-safe commit ordering, and zero mutation to `.arlog/config.json`.
  6. Tier-2 `HumanCli` subcommands: `arlog sync export --out <PATH> [--passphrase <P>] [--json]` and `arlog sync import --in <PATH> [--passphrase <P>] [--dry-run] [--json]`.
- **Non-Goals:** Git orphan ref transport (`refs/arlog/*`), `arlog sync push/pull/remote`, bundled skill updates and `v2.0.0` release (`Slice 25`), new Cargo dependencies, new MCP tools, live server (`v2.1`).

## 3. Public Contracts & Constants

### 3.1 Bounds (`src/core/domain/bounds.rs`)
- Existing: `MAX_SYNC_BUNDLE_BYTES: usize = 64 * 1024 * 1024`, `MAX_BRANCH_NAME_BYTES: usize = 64`, `MAX_ENROLLED_MACHINES: usize = 32`
- New:
  - `SYNC_BUNDLE_FORMAT_V1: u16 = 1`
  - `MAX_SYNC_HEADER_BYTES: usize = 4_096`
  - `MAX_SYNC_SESSIONS: usize = 1_024`
  - `MAX_SYNC_BRANCHES_PER_SESSION: usize = 256`
  - `MAX_SYNC_EVENTS_PER_BRANCH: usize = 100_000`
  - `SYNC_BUNDLE_KDF_SALT_BYTES: usize = 16`
  - `SYNC_BUNDLE_NONCE_BYTES: usize = 24`

### 3.2 Domain Types (`src/core/domain/{state,sync}.rs`)
- Additive on `BranchMeta` (`state.rs`):
  - `#[serde(default, skip_serializing_if = "Option::is_none")] pub relocated_from_branch: Option<String>`
  - `#[serde(default, skip_serializing_if = "Option::is_none")] pub relocated_through_seq: Option<u64>`
  - `BranchMeta::validate(&self) -> Result<(), ArlogError>`
  - `BranchMeta::expected_event_branch(&self, seq: u64) -> &str`
- `src/core/domain/sync.rs`:
  - `SyncHeadPointer { pub session_id: String, pub default_branch: String }`
  - `SyncBundleHeader { pub workspace_id: String, pub sender_machine_id: String, pub sender_key_id: String, pub bundle_id: String, pub created_at: String }`
  - `SyncBranchSnapshot { pub meta: BranchMeta, pub events: Vec<Event> }` (branch-local events only; never carries `state.json` or `config.json`)
  - `SyncSessionSnapshot { pub session_id: String, pub branches: BTreeMap<String, SyncBranchSnapshot> }`
  - `SyncBundlePayload { pub schema_version: u16, pub workspace_id: String, pub head: SyncHeadPointer, pub machines: MachineRegistry, pub sessions: BTreeMap<String, SyncSessionSnapshot> }`
  - `LocalBranchState { pub meta: BranchMeta, pub events: Vec<Event>, pub halted: bool, pub halt_reason: Option<String> }`
  - `LocalWorkspaceSnapshot { pub head: SyncHeadPointer, pub machines: Option<MachineRegistry>, pub sessions: BTreeMap<String, BTreeMap<String, LocalBranchState>> }`
  - `PlannedBranchWrite { pub session_id: String, pub branch: String, pub meta: BranchMeta, pub local_events: Vec<Event>, pub rebuilt_state: SessionState }`
  - `BranchSyncOutcome`: `UpToDate`, `LocalAhead { local_seq, remote_seq }`, `FastForward { from_seq, to_seq }`, `CreatedRemote`, `AutoForked { fork_branch, divergence_seq, local_tip_seq, remote_tip_seq }`
  - `SyncPlan`: `merged_registry`, `new_head: Option<SyncHeadPointer>`, `new_branches: Vec<PlannedBranchWrite>`, `fast_forwards: Vec<FastForwardWrite>`, `replaced_branches: Vec<PlannedBranchWrite>`, `reparented_metas: Vec<BranchMeta>`, `outcomes: Vec<BranchSyncSummary>`, `machines_changed: usize`, `has_changes() -> bool`.

### 3.3 Outbound Port & Errors
- Additive default method on `SignatureVerifier` (`src/core/ports/outbound.rs`):
  - `fn verify_registry_keys(&self, registry: &MachineRegistry) -> Result<(), ArlogError>` (implemented in `Ed25519SignatureVerifier` checking every `MachineRecord`'s `public_key` via `decode_ed25519_pubkey` and `compute_key_id == record.key_id`).
- New typed variants on `ArlogError` (`src/error.rs`):
  - `SyncBundleInvalid { reason: String }`
  - `SyncCryptoError { context: &'static str, reason: String }` (`EXIT_INTEGRITY`)
  - `SyncConflict { branch: String, reason: String }`

## 4. Data Layout / Execution Mechanics

1. **Binary Wire Format (`ARLOGBN2`, `src/adapters/outbound/crypto/bundle.rs`):**
   - `[0..8]`: Magic `b"ARLOGBN2"`
   - `[8..10]`: `format_version: u16` LE (`1`)
   - `[10..26]`: `kdf_salt: [u8; 16]` (CSPRNG)
   - `[26..50]`: `nonce: [u8; 24]` (CSPRNG `XNonce`)
   - `[50..54]`: `header_len: u32` LE (`1..=MAX_SYNC_HEADER_BYTES`)
   - `[54..54+header_len]`: Canonical UTF-8 JSON `SyncBundleHeader`
   - `aad = &wire[0..54+header_len]`
   - `[54+header_len .. 54+header_len+64]`: Raw 64-byte Ed25519 `sender_signature` over `b"arlog-bundle-v2\0" || BLAKE3(aad) || BLAKE3(ciphertext)`
   - `[54+header_len+64 .. 54+header_len+68]`: `ciphertext_len: u32` LE (`>= 16`; exact wire length match, zero trailing bytes)
   - `[54+header_len+68 ..]`: `XChaCha20-Poly1305` ciphertext of `SyncBundlePayload` JSON (plaintext capped `<= MAX_SYNC_BUNDLE_BYTES - overhead`, zeroized on drop).
   - Subkey derivation: `blake3::derive_key("arlog-bundle-key-v2", &(master_key || kdf_salt))` wrapped in `Zeroizing<[u8; 32]>`.
   - **Pre-allocation invariant:** Reject wire files `> MAX_SYNC_BUNDLE_BYTES` via `symlink_metadata`, opened `File::metadata`, and bounded `Read::take(MAX_SYNC_BUNDLE_BYTES + 1)` before allocating or decrypting.
2. **Trust & Decryption Order:**
   - **Enrolled local workspace (`local_registry == Some(reg)`):** Verify `header.workspace_id == reg.workspace_id`, `header.sender_machine_id` exists in `reg`, is NOT revoked, `header.sender_key_id == rec.key_id`, and strict Ed25519 bundle signature verifies BEFORE AEAD decryption. After decryption, validate `payload.workspace_id == header.workspace_id`, `payload.machines.workspace_id == header.workspace_id`, cryptographically verify all `payload.machines` keys, merge monotonically, re-check sender is not revoked in merged registry, and verify every event's hash chain + Ed25519 attestation against `merged_registry`.
   - **Unenrolled bootstrap (`local_registry == None`):** Require local keystore to contain the 256-bit `master_key` for `header.workspace_id` (imported via `arlog key import-recovery`). Decrypt AEAD first (proving sender holds `master_key`), validate `payload.machines` cryptographically, verify active `header.sender_machine_id` + `header.sender_key_id` in `payload.machines`, verify strict Ed25519 bundle signature, and verify every event's hash chain + Ed25519 attestation against `payload.machines`.
3. **Pure `SyncPlanner` & Deterministic Auto-Fork (`src/core/services/sync_planner.rs`):**
   - Validate and topologically order all branches per session (max depth `MAX_FORK_DEPTH = 64`, acyclic, full BLAKE3 chain + Ed25519 attestation verification).
   - Fail closed with `BranchHalted` if any local branch requiring mutation is halted.
   - Compare local vs. remote full chains (`L`, `R`) to compute longest common prefix `lcp`:
     - `lcp == L.len() == R.len()` -> `UpToDate`
     - `lcp == R.len() < L.len()` -> `LocalAhead`
     - `lcp == L.len() < R.len()` -> `FastForward` (append delta when `meta` matches, else staged replace)
     - `lcp < L.len() && lcp < R.len()` -> `AutoFork`: derive deterministic `<= 64 B` valid branch name `<branch>--div-<machine_short>-<lcp+1>` (appending `-2`, `-3`, ... on collision against existing + incoming + planned branch names), relocate `L[lcp..]` onto `fork_name` with `relocated_from_branch` / `relocated_through_seq` (handling both `lcp > 0` fork and `lcp == 0` genesis divergence), reparent any local child branch anchored at `fork_seq > lcp` onto `fork_name`, and install remote `B`.
   - `HEAD` advances only when local active session has 0 events across all branches OR `incoming.head.session_id` is a `parent_session` descendant of `local.head.session_id`.
4. **Staged Atomic Import (`src/adapters/outbound/filestore/sync.rs`):**
   - Acquire exclusive `.arlog/lock`. Stage all new/replaced branches under `.arlog/.sync-stage-<ulid>/` with RAII cleanup, `fsync`, and pre-swap `scan_local_branch_events` verification.
   - Commit order: (1) move new sessions/branches & auto-fork branches into place, (2) atomically write merged `.arlog/machines.json`, (3) write reparented child `meta.json` + apply fast-forwards / atomic swap of diverged branches (rollback backup on swap error), (4) atomically swap `.arlog/HEAD` if `new_head.is_some()`. Never read-modify-write or touch `.arlog/config.json`.

## 5. Failure & Safety Matrix

| Adversarial Input / Fault | Detection Mechanism | Required Behavior | Max Resource Impact |
| :--- | :--- | :--- | :--- |
| Oversized bundle file (`> 64 MiB`) or FIFO/symlink `--in` | `symlink_metadata` + `File::metadata` + Unix `dev/ino` + bounded `take` | Fail closed with `PayloadLimitExceeded` / `InvalidInput`; zero `.arlog/` writes | O(1) metadata check |
| Tampered magic, header, salt, nonce, or ciphertext byte | Header parse + Ed25519 sig + `XChaCha20-Poly1305` AAD/tag | Fail closed with `SyncBundleInvalid` / `SignatureVerificationFailed` / `SyncCryptoError` | <= 64 MiB |
| Wrong workspace master key or wrong passphrase | AEAD tag verification / keystore unlock | Fail closed with `SyncCryptoError` / `KeystoreCryptoError`; zeroize keys | O(Argon2id / bundle) |
| Unknown, untrusted, or revoked sender machine (or revoked event signer) | Pre-decrypt registry check + post-merge `verify_event_attestations` | Fail closed with `SignatureVerificationFailed`; zero `.arlog/` writes | O(machines <= 32) |
| Older bundle trying to un-revoke a locally revoked machine | `MachineRegistry::merge_monotonic` | Local revocation preserved; revoked machine cannot sign new bundles/events | O(32) |
| Malicious bundle attempting to inject allowlist / `.arlog/config.json` | Config absent from schema; sync never opens `config.json` for write | Local `.arlog/config.json` bytes remain 100% untouched | O(1) |
| Repeated offline divergence or 64-byte base branch name | `derive_autofork_branch_name` clamp + collision suffix `-2`, `-3`, ... | Deterministic valid `<= 64 B` unique fork names; zero overwrites | O(branches <= 256) |
| Diverged branch with local child fork anchored on divergent tail | Child reparenting (`fork_seq > lcp`) | Child `meta.parent_branch` updated to `fork_name`; `arlog verify` passes on all branches | O(branches <= 256) |
| Halted local branch targeted by incoming sync | Pre-plan halt check | Fail closed with `BranchHalted`; zero mutations | O(branches) |
| Mid-import error or simulated failure during staging | RAII staging dir cleanup + pre-swap verify + backup rollback | Previous `.arlog/` remains 100% intact and passes `arlog verify` | <= staged size |

## 6. Falsifiable Acceptance Oracles

1. **O1 — E2EE Bundle Round-Trip, Opacity & Config Isolation:** Machine A exports an encrypted bundle; raw bundle bytes do not contain plaintext event text or `.arlog/config.json` contents; Machine B imports via `arlog sync import` and verifies all events & signatures with `arlog verify` while Machine B's local `.arlog/config.json` (allowlist/suites) remains byte-for-byte unchanged.
2. **O2 — Tamper, Wrong-Key, Oversize & Symlink Fail-Closed:** Flipping 1 bit in header, AAD, signature, or ciphertext; trailing garbage; wrong workspace key; file `> 64 MiB`; or symlink `--in` all fail closed with typed errors and zero `.arlog/` mutations.
3. **O3 — Untrusted/Revoked Sender & Monotonic Revocation:** Importing a bundle signed by an untrusted machine or revoked machine fails with `SignatureVerificationFailed`; importing an older bundle that lists a locally revoked machine as active preserves the local revocation monotonically.
4. **O4 — Linear Fast-Forward, Local-Ahead & Idempotency:** Linear remote updates fast-forward cleanly; older remote bundles report `LocalAhead` without mutation; importing the exact same bundle twice is a zero-mutation idempotent no-op on the second run.
5. **O5 — Offline Divergence Auto-Fork (Mid-Chain, Root `seq = 1`, Repeated Collision & Child Reparenting):**
   - Concurrent offline writes after `seq = k` isolate local tail onto deterministic `<= 64 B` `<branch>--div-<machine>-<k+1>` with `relocated_from_branch`/`relocated_through_seq`, preserve original BLAKE3 hashes and Ed25519 signatures bit-for-bit, and both `main` and the auto-fork pass `arlog verify` and accept subsequent appends.
   - Root divergence (`lcp = 0`, different `seq = 1`) auto-forks cleanly and passes `arlog verify`.
   - Repeated divergence and a 64-byte base branch name produce distinct valid `<= 64 B` collision-free fork names (`-2`, etc.).
   - A local child branch forked from the divergent tail (`fork_seq > lcp`) is reparented onto the auto-fork branch and passes `arlog verify`.
6. **O6 — Dry-Run & Halted Branch Safety:** `arlog sync import --dry-run` reports planned outcomes accurately with zero disk writes; importing over a halted local branch fails closed with `BranchHalted`.
7. **O7 — Legacy `v1.0–v1.4` Compatibility & Session Rollover `HEAD` Advance:** Existing `meta.json` without relocation fields deserializes/verifies identically; importing a descendant session created by `arlog session new` advances `.arlog/HEAD` cleanly.
8. **O8 — Quality Gate & Hexagonal Purity:** `cargo fmt --all -- --check && cargo clippy --all-targets --all-features -- -D warnings && cargo test --all-targets` exits `0`, `#![forbid(unsafe_code)]`, zero `std::fs`/crypto crate imports in `src/core/`, and zero changes to `Cargo.toml`.
