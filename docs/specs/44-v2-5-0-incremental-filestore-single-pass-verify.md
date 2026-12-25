# Technical Spec 44 — Incremental Filestore & Single-Pass Verification (`v2.5.0`)

## 1. Metadata & Ownership Mode

- **Status:** `LOCKED` (Human-approved full-auto lock aligned with the 6 Engineering Pillars)
- **Owner Mode:** `agent-delegated`
- **Linked Brief:** [`docs/briefs/44-v2-5-0-incremental-filestore-single-pass-verify.md`](../briefs/44-v2-5-0-incremental-filestore-single-pass-verify.md)
- **Target Paths:**
  - `src/core/domain/state.rs`, `src/core/domain/mod.rs`
  - `src/core/ports/outbound.rs`
  - `src/core/services/replay.rs`, `src/core/services/query.rs`, `src/core/services/mod.rs`
  - `src/adapters/outbound/filestore/io.rs`, `src/adapters/outbound/filestore/segments.rs`, `src/adapters/outbound/filestore/recovery.rs`, `src/adapters/outbound/filestore/backward.rs` (new), `src/adapters/outbound/filestore/mod.rs`, `src/adapters/outbound/filestore/sync.rs`
  - `src/adapters/inbound/cli/handlers.rs`, `src/adapters/inbound/mcp/tools.rs`
  - `tests/v2_5_0_incremental_filestore.rs` (new)
  - `docs/ROADMAP.md`, `docs/HANDOFF.md`

## 2. Scope & Explicit Non-Goals

**In Scope:**
1. Additive `TipCheckpoint` persisted in `SessionState` (`state.json`) enabling `O(delta)` `recover_and_reconcile_write` and `read_branch_overlay` with automatic full-scan fallback.
2. Zero `Event::clone()` full-chain assembly in `read_full_chain_with_mode` (`recovery.rs`).
3. Single-lock, single-read, single-hash-pass `verify_branch_full` (CLI `arlog verify` + MCP `arlog_verify_chain`) and single-hash-pass `verify_chain`.
4. Dedicated backward-segment scanning module (`filestore/backward.rs`) powering `FileStore::read_recent`, `FileStore::read_recent_with_tip`, `FileStore::read_event`, `FileWriteTx::read_event`, `FileWriteTx::create_fork`, `QueryService::get_event`, `QueryService::get_proof_detail`, and empty-filter `QueryService::get_filtered_events_with_tip`.
5. Single-lock `LedgerStore::read_branch_snapshot` for `render_markdown_report`, skipping `read_full_chain` in `rollover_session_with_signer` when `!carry_open`, and eliminating unused/duplicate `Config` parsing in `FileStore`.

**Explicit Non-Goals:**
- Zero new crates in `Cargo.toml`; zero new MCP tools; zero CLI flag/JSON breaking changes.
- Slice 45 portability/modularity refactors (`rustix` consolidation, Windows Job Objects, module splits) and `v2.5.0` version/CHANGELOG bump.
- Modifying human-owned `docs/BLUEPRINT.md` or `AGENTS.md`.

## 3. Public Contracts & Constants

### 3.1 Domain Types (`src/core/domain/state.rs`)
```rust
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TipCheckpoint {
    pub segment_index: u64,
    pub byte_offset: u64,
    pub tip_seq: u64,
    pub tip_hash: String,
}
```
- Added to `SessionState` with `#[serde(default, skip_serializing_if = "Option::is_none")] pub tip_checkpoint: Option<TipCheckpoint>`.
- `SessionState::new_session_root` and `SessionState::from_fork` initialize `tip_checkpoint: None` (populated on disk by `FileStore`).
- Re-exported from `src/core/domain/mod.rs`.

### 3.2 Outbound Port Extensions (`src/core/ports/outbound.rs`)
All new `LedgerStore` methods provide backward-compatible default implementations (and blanket `impl` forwarding for `&'static T` and `Arc<T>`):
```rust
fn read_event(&self, branch: &str, seq: u64) -> Result<Option<Event>, ArlogError> {
    Ok(self.read_all(branch)?.into_iter().find(|ev| ev.seq == seq))
}

fn read_recent_with_tip(
    &self,
    branch: &str,
    limit: usize,
    since_seq: Option<u64>,
) -> Result<(Vec<Event>, u64), ArlogError> {
    let events = self.read_all(branch)?;
    let tip = events.last().map_or(0, |ev| ev.seq);
    let filtered: Vec<Event> = events
        .into_iter()
        .filter(|ev| since_seq.is_none_or(|min_seq| ev.seq > min_seq))
        .collect();
    let skip = filtered.len().saturating_sub(limit);
    Ok((filtered.into_iter().skip(skip).collect(), tip))
}

/// Atomically reads `(state, events)` under a single shared lock for point-in-time reporting.
/// When `state.halted` is true, returns `(state, Vec::new())`.
fn read_branch_snapshot(&self, branch: &str) -> Result<(SessionState, Vec<Event>), ArlogError> {
    let state = self.load_state(branch)?;
    let events = if state.halted {
        Vec::new()
    } else {
        self.read_all(branch)?
    };
    Ok((state, events))
}

/// Atomically reads strict full-chain events and `.arlog/machines.json` under a single shared lock.
/// The boolean indicates whether the store already verified every event's BLAKE3 hash and fork anchors.
fn read_strict_chain_for_verification(
    &self,
    branch: &str,
) -> Result<(Vec<Event>, Option<MachineRegistry>, bool), ArlogError> {
    Ok((self.read_all_strict(branch)?, None, false))
}
```

### 3.3 Core Verification Contracts (`src/core/services/replay.rs` & `query.rs`)
```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ChainVerificationReport {
    pub verified_events: u64,
    pub attestations: AttestationVerificationSummary,
}
```
- `replay::verify_event_chain_with_hash_mode<H: Hasher>(branch: &str, events: &[Event], hasher: &H, verify_hashes: bool) -> Result<u64, ArlogError>` (with `verify_event_chain` calling `verify_hashes = true`).
- `QueryService::verify_branch_full<V: SignatureVerifier>(&self, branch: &str, sig_verifier: &V) -> Result<ChainVerificationReport, ArlogError>`:
  1. Validates `branch`.
  2. Calls `self.store.read_strict_chain_for_verification(branch)?`.
  3. Calls `verify_event_chain_with_hash_mode(branch, &events, &self.hasher, !hashes_verified)?`.
  4. Calls `verify_event_attestations(branch, &events, registry.as_ref(), sig_verifier)?`.
  5. Returns `ChainVerificationReport { verified_events, attestations }`.
- `QueryPort::verify_chain` uses `read_strict_chain_for_verification` + `verify_event_chain_with_hash_mode(..., !hashes_verified)` to avoid double BLAKE3 hashing while staying 100% compatible with mock stores (`hashes_verified == false`).

### 3.4 Internal Filestore Contracts
- `segments::AppendLocation { pub segment_index: u64, pub end_byte_offset: u64, pub path: PathBuf }`: returned by `append_line_with_rotation`.
- `segments::scan_segment_from_offset(path: &Path, start_offset: u64, is_last_segment: bool) -> Result<SegmentScan, ArlogError>` returning `SegmentScan { events, anomaly, valid_end_offset: u64 }`.
- `io::read_regular_file_bytes_bounded(path: &Path, max_bytes: u64, context: &'static str) -> Result<Vec<u8>, ArlogError>` (reused by `read_json_file_bounded` and `lock_and_load_workspace`).
- Constants preserved unchanged: `MAX_EVENT_BYTES = 65_536`, `MAX_LINE_READ_BYTES = 65_538`, `MAX_FORK_DEPTH = 64`, `MAX_METADATA_JSON_BYTES = 65_536`, `MAX_STATE_JSON_BYTES = 16_777_216`, `MAX_QUARANTINE_BYTES = 1_048_576`, `LOCK_TIMEOUT_SECS = 5`, `MAX_RECENT_EVENTS_LIMIT = 1_000`.

## 4. Data Layout / Execution Mechanics

### 4.1 Tip Checkpoint Fast Path & Fallback (`recovery.rs`)
Given `(branch_dir, meta, state)` and contiguous verified `segments = list_segments(branch_dir)?` (`1..=N`, zero symlinks):
1. Validate checkpoint preconditions for `cp = state.tip_checkpoint`:
   - `cp.segment_index >= 1`
   - `cp.tip_seq == state.last_seq && cp.tip_hash == state.last_hash`
   - `cp.tip_seq >= meta.fork_seq.unwrap_or(0)`
   - If `cp.tip_seq == meta.fork_seq.unwrap_or(0)`: require `cp.segment_index == 1 && cp.byte_offset == 0 && cp.tip_hash == meta.anchor_hash`.
   - Else: require `cp.byte_offset > 0` (or `cp.segment_index > 1` with prior segments present; if `cp.segment_index == 1`, `cp.byte_offset` MUST be `> 0`).
   - If `segments.is_empty()`: valid only if `cp.segment_index == 1 && cp.byte_offset == 0 && cp.tip_seq == meta.fork_seq.unwrap_or(0) && cp.tip_hash == meta.anchor_hash`.
   - Else: `(cp.segment_index as usize) <= segments.len()`.
2. Open segment `cp.segment_index` via `open_regular_file_nofollow`:
   - Require `file_len >= cp.byte_offset`.
   - If `cp.byte_offset > 0`: seek to `cp.byte_offset - 1`, read 1 byte, require byte `== b'\n'`.
3. Scan segments `cp.segment_index..=N` (starting at `cp.byte_offset` on `cp.segment_index`, `0` on subsequent segments), verifying every delta event's envelope, `branch`/`session`, contiguous `seq` starting at `cp.tip_seq + 1`, `prev_hash` starting at `cp.tip_hash`, and `hasher.verify_event_hash`.
4. Check `meta.relocated_through_seq` against the resulting `tip_seq` when `torn_tail.is_none()`.
5. **Fallback rule:** If ANY check in steps 1–4 fails (missing checkpoint, length shrinkage, non-newline boundary, delta hash/seq mismatch, mid-log corruption, or relocated tip shortfall), immediately execute a full `scan_local_branch_events_with_tip(branch_dir, meta, hasher, true)` and `verify_state_not_ahead_of_log`.
6. **Checkpoint persistence:**
   - `recover_and_reconcile_write` returns `(SessionState, TipCheckpoint)`. If `state.tip_checkpoint` was missing or changed (including after delta reconciliation or `TornTailRecovered`), persist the updated `state.json`.
   - `FileWriteTx` updates `self.tip_checkpoint` after every `append_event` from `AppendLocation`, and stamps `state.tip_checkpoint = Some(self.tip_checkpoint.clone())` in `save_state` iff `state.last_seq == tip_checkpoint.tip_seq && state.last_hash == tip_checkpoint.tip_hash` (otherwise `None`).
   - `init_with_config_and_post_hook`, `create_fork`, `rollover_session_with_signer`, `with_unhalt_tx`, and `sync.rs` (staged new/replaced/fast-forward branches) all stamp accurate `TipCheckpoint`s on persisted `state.json`.
   - `read_branch_overlay` NEVER writes to disk.

### 4.2 Zero-Clone Full-Chain Assembly (`recovery.rs`)
- Fast path when `stack.len() == 1` (root/non-forked branch): return `(seg.events, first_torn_tail)` directly with zero vector re-copying and zero `Event::clone()`.
- Forked path (`stack.len() > 1`): maintain `prev_anchors: Vec<(u64, String)>` storing only `(seq, hash)` for non-terminal ancestor segments; validate `seg.meta.anchor_hash` against `prev_anchors` at `fork_seq`, retain `seq <= fork_seq`, and move `ev` into `full_events` without cloning `Event`.

### 4.3 Backward-Segment Scanning (`filestore/backward.rs`)
- **Ancestry resolution:** Walk `meta.json` from `target_branch` to root (enforcing `MAX_FORK_DEPTH = 64`, cycle detection, `verify_dir_not_symlink`, `meta.validate()`, monotonic minimum `ceiling_seq`).
- **Segment scanning (newest to oldest):** For a branch with contiguous non-symlink segments `1..=K`, scan `idx = K` down to `1` via `scan_segment(path, idx == K)`:
  - Verify every event in the visited segment: `validate_envelope()`, `branch`/`session` match, intra-segment `seq == prev + 1`, `prev_hash == prev.hash`, and `hasher.verify_event_hash`.
  - Cross-segment seam: if segment `idx + 1` was non-empty with first event `(next_seq, next_prev_hash)`, assert this segment's last event satisfies `last.seq + 1 == next_seq && last.hash == next_prev_hash`.
  - Branch base (`idx == 1`): if non-empty, assert first event satisfies `first.seq == meta.fork_seq.unwrap_or(0) + 1 && first.prev_hash == meta.anchor_hash`.
  - Fork seam: when stepping from child (with `fork_seq = F`, `anchor_hash = H`) into parent, assert the parent contains event `F` with `hash == H` (when parent is visited up to `F`).
  - Anomaly policy: `MidLogCorruption` fails closed (`CorruptLedger`); `TornTail` on `idx == K` is tolerated (matching `read_full_chain`).
- **`read_recent_backward_with_tip(branches_root, branch, limit, since_seq, hasher)`:**
  - Captures `tip_seq` from the target branch's newest valid event (or `target_meta.fork_seq.unwrap_or(0)` when local segments are empty, verifying fork anchor if forked and local is empty or if `limit > 0` crosses into parent).
  - Stops as soon as `collected >= limit`, or visited segment's `first.seq <= since_seq`, or genesis is reached.
- **`read_event_backward(branches_root, branch, seq, hasher)`:**
  - Selects the single ancestry branch owning `seq` (`fork_seq.unwrap_or(0) < seq <= ceiling_seq`), scans its segments newest-to-oldest, verifies visited segments (and fork seam if `ceiling_seq` is visited), and stops immediately upon finding `seq` or seeing `segment_last.seq < seq`.

### 4.4 Config Deduplication & Hot-Path Cleanups (`filestore/mod.rs`, `sync.rs`, `handlers.rs`)
- Callers that never use `Config` (`save_config`, `save_machine_registry`, `update_machine_registry`, `write_session_markdown`, `export_sync_payload_inner`, `export_sync_payload_verified_with_post_lock`) call `lock_and_load_head` instead of `lock_and_load_workspace`.
- `lock_and_load_workspace(exclusive)` reads pre-lock hint `(Option<(Vec<u8>, Config)>, timeout_secs)` once, acquires the lock and validates `HEAD`, reads locked raw bytes of `.arlog/config.json` via `read_regular_file_bytes_bounded`, and reuses the already-validated `Config` iff `hint_bytes == locked_bytes`; otherwise deserializes and validates `locked_bytes` fresh under the lock.
- `render_markdown_report` calls `rt.store.read_branch_snapshot(branch)?` under one shared lock.
- `rollover_session_with_signer` skips `read_full_chain` when `!carry_open` (passing empty `source_events`), while still running `read_branch_overlay` and `halted` checks.

## 5. Failure & Safety Matrix

| Adversarial Input / Fault | Detection Mechanism | Required Behavior | Max Resource Impact |
| :--- | :--- | :--- | :--- |
| `v1.0–v2.4` `state.json` lacking `tip_checkpoint` | `state.tip_checkpoint.is_none()` | Fallback to full local scan; persist checkpoint on write tx; read-only loads stay mutation-free | 1 full local scan (upgraded to `O(delta)` after next write) |
| Corrupted / hand-edited `tip_checkpoint` (wrong offset, non-`\n` boundary, wrong `tip_seq`/`tip_hash`) | Precondition & 1-byte `\n` boundary check | Fallback to full local scan; succeed if `.jsonl` is valid, halt if `.jsonl` is corrupt | 1 byte + fallback full local scan |
| Segment truncated below `cp.byte_offset` or deleted segment | `file_len < cp.byte_offset` or segment index gap | Fallback to full scan -> `CorruptLedger` (and persist `halted = true` on write tx) | 1 full local scan |
| Crash mid-append leaving trailing torn tail after valid checkpoint | Incremental `scan_segment_from_offset` sees `TornTail` on last segment | Write tx quarantines (`<= 1 MiB`), truncates, appends `TornTailRecovered`, updates checkpoint; reads tolerate tail | `<= 1 MiB` quarantine copy + `O(delta)` scan |
| Mid-log corruption appended after checkpoint | Incremental scan sees `MidLogCorruption` or `HashChainMismatch` | Fallback to full scan confirms corruption -> `CorruptLedger`/`HashChainMismatch` + halt on write tx | 1 full local scan |
| Symlink substituted for any segment or `config.json` | `list_segments` / `open_regular_file_nofollow` | Fail closed with `CorruptLedger` | `O(1)` syscalls |
| Forged/broken fork `anchor_hash` during backward scan | Fork seam check (`ev.seq == fork_seq && ev.hash == anchor_hash`) | Fail closed with `HashChainMismatch` or `CorruptLedger` | Bounded by `MAX_FORK_DEPTH = 64` |
| Concurrent `config.json` mutation while waiting for `.arlog/lock` | `hint_bytes != locked_bytes` under lock | Re-parse & re-validate `locked_bytes` fresh under lock | `<= 64 KiB` read + 1 JSON parse |
| Concurrent append during `arlog verify` or `arlog report` | Single shared workspace lock across events+registry (`verify`) and state+events (`report`) | Point-in-time consistent snapshot with zero cross-lock race | 1 shared lock hold |
| `arlog verify` on branch with unrecovered torn tail or untrusted machine | Single-pass `read_strict_chain_for_verification` + `verify_branch_full` | Fail closed (`CorruptLedger` before `SignatureVerificationFailed`) | 1 full read + 1 BLAKE3 pass |

## 6. Falsifiable Acceptance Oracles

1. **Oracle 44.1 (`O(delta)` Incremental Write & Read Scaling):** With `log_rotation_bytes = 2_048`, append 30+ events spanning `>= 5` rotated segments using a counting `Hasher` wrapper. Assert that each steady-state `with_write_tx` append performs `<= 3` event hash calls (compute + write-tx check, zero historical re-hashing) and each `load_state` performs `0` hash calls when caught up, and `K` hash calls when `K` uncheckpointed delta events exist.
2. **Oracle 44.2 (Checkpoint Fallback, Truncation & Torn-Tail Recovery):**
   - `v2.4` upgrade: strip `tip_checkpoint` from `state.json`; `load_state` succeeds without mutating disk, next `with_write_tx` succeeds and writes `tip_checkpoint`.
   - Misaligned offset (`byte_offset - 1 != '\n'`): `load_state` and `with_write_tx` fall back to full scan and recover cleanly without false halt.
   - Truncated segment (`len < byte_offset`): `with_write_tx` falls back, fails with `CorruptLedger`, and persists `halted = true`.
   - Trailing torn tail after valid checkpoint: `with_write_tx` quarantines fragment, truncates segment, appends `TornTailRecovered`, updates `tip_checkpoint`, and subsequent append is `O(1)` again.
3. **Oracle 44.3 (Backward-Segment `read_recent`, `read_event`, and Fork Seam Parity):**
   - Multi-segment branch (`>= 5` segments): `read_recent(limit=3)` and `read_event(tip_seq)` invoke `Hasher::verify_event_hash` ONLY on events in the newest segment (strictly `< total_events`), matching `read_all` results identically.
   - Multi-segment `since_seq` stop: `read_recent(limit=50, since_seq=Some(tip - 2))` stops on the newest segment without scanning older segments.
   - Forked branch (`parent` across multiple segments -> `child` across segments): `read_recent` crossing the fork boundary and `read_event(parent_seq)` return exact matches, and corrupting `child.meta.anchor_hash` fails closed with `HashChainMismatch`.
   - `get_filtered_events_with_tip` with empty filter uses backward scan and returns accurate `scanned_tip_seq`; `show` and `proof-detail` locate events via `read_event`.
4. **Oracle 44.4 (Single-Pass `verify` & `arlog_verify_chain`):** Using a counting `Hasher`, verify that `QueryService::verify_branch_full` and `QueryPort::verify_chain` execute **exactly `N` BLAKE3 hash verifications** for an `N`-event branch (down from `2N` / `3N`), preserve exact CLI output + MCP JSON fields (including `signed_events` / `legacy_events`), fail closed on torn tail and revoked/invalid signatures, and preserve chain-error-before-signature-error precedence.
5. **Oracle 44.5 (Zero-Clone Full-Chain, Single-Lock Report, `!carry_open` Rollover, Config Dedup):**
   - `read_full_chain` on root and 3-level nested fork (including `grandchild.fork_seq < parent.fork_seq`) produces identical event lists and catches tampered parent anchor hashes.
   - `read_branch_snapshot` returns consistent `(state, events)` under one lock (and empty events when `halted`).
   - `rollover_session(..., carry_open = false)` on a forked branch with a multi-segment parent invokes `0` hash verifications on parent segments while still rejecting a `halted` source branch.
   - `lock_and_load_workspace` picks up a mutated `config.json` written concurrently and preserves `lock_timeout_secs` behavior without double-parsing unchanged configs.
6. **Oracle 44.6 (Full Quality Gate & Backward-Compatibility Regression):** Existing `cargo fmt --all -- --check && cargo clippy --all-targets --all-features -- -D warnings && cargo test --all-targets --locked` passes with zero regressions across all `v1.0–v2.4` test suites.
