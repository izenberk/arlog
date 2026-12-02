# Spec 03: FileStore, RAII WAL Locking, Rotation & Split Crash Recovery

## 1. Metadata & Ownership Mode

- **Status:** `LOCKED`
- **Owner Mode:** `agent-delegated`
- **Linked Brief:** `docs/briefs/03-filestore-wal-recovery.md`
- **Target Paths:** `Cargo.toml`, `src/core/domain/{mod.rs, bounds.rs, reducer.rs}`, `src/adapters/outbound/mod.rs`, `src/adapters/outbound/filestore/{mod.rs, io.rs, lock.rs, segments.rs, recovery.rs}`, `tests/filestore_wal_recovery.rs`
- **Approved Crates (ADR-001):** `fs4`, `tempfile`

## 2. Scope & Explicit Non-Goals

- **In Scope:** Pure `SessionState::apply_event` reducer, `.arlog/` workspace init & `HEAD`/`config.json` management, single workspace-wide RAII POSIX `FileLockGuard` (`LOCK_EX`/`LOCK_SH`, 5s fail-fast timeout), pre-append 5 MB numeric segment rotation with unlimited retention, atomic JSON snapshot writes + directory `fsync`, Split Crash Recovery (torn-tail quarantine + immediate chained `TornTailRecovered` audit; strict halt on mid-log corruption/hash mismatch), dual-write drift reconciliation (write-path persist, read-path in-memory overlay), and copy-on-write fork ancestry resolution.
- **Explicit Non-Goals:** Proof-gating & A2H business rules (`05`), OS proof runner (`04`), Markdown/dashboard projection (`06`), CLI/MCP adapters (`07`–`08`).

## 3. Public Contracts & Constants

### 3.1 Core Reducer (`src/core/domain/reducer.rs`)

```rust
impl SessionState {
    pub fn apply_event(&mut self, event: &Event);
}
```

### 3.2 FileStore & Constants (`src/adapters/outbound/filestore/`)

```rust
pub const ARLOG_DIR_NAME: &str = ".arlog";
pub const MAX_QUARANTINE_BYTES: usize = 1_048_576; // 1 MB cap per torn tail copy
pub const MAX_FORK_DEPTH: usize = 64;              // cyclic fork ancestry guard
pub const MAX_LINE_READ_BYTES: usize = MAX_EVENT_BYTES + 2; // 64 KB + CRLF

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct HeadPointer {
    pub schema_version: u16,
    pub session_id: String,
    pub default_branch: String,
}

pub struct FileStore<H, C> { /* arlog_dir: PathBuf, hasher: H, clock: C */ }
impl<H: Hasher, C: Clock> FileStore<H, C> {
    pub fn new(workspace_root: impl AsRef<Path>, hasher: H, clock: C) -> Self;
    pub fn arlog_dir(&self) -> &Path;
    pub fn load_config(&self) -> Result<Config, ArlogError>;
    pub fn save_config(&self, config: &Config) -> Result<(), ArlogError>;
}
// impl<H: Hasher, C: Clock> LedgerStore for FileStore<H, C>
```

## 4. Data Layout & Execution Mechanics

### 4.1 Workspace & Branch Layout
```text
.arlog/
├── lock
├── HEAD                                 # HeadPointer JSON (atomic write)
├── config.json                          # Config JSON (atomic write)
├── quarantine/<session>-<branch>-<ulid>.frag
└── sessions/<session_id>/branches/<branch>/
    ├── meta.json                        # BranchMeta JSON
    ├── state.json                       # SessionState JSON (atomic write)
    ├── events.jsonl                     # Segment 1 (SSOT)
    └── events.part2.jsonl               # Segment N >= 2 (rotated at config.log_rotation_bytes)
```
- `init()`: Fails with `AlreadyInitialized` if `.arlog/HEAD` exists. Derives initial `session_id` as `<YYYY-MM-DD>-001` from `clock.utc_rfc3339()`, creates `main` branch (`meta.json`, `SessionState::new_root`, empty `events.jsonl`), writes `config.json` and `HEAD` atomically, syncing files and parent directories.

### 4.2 RAII Workspace Locking (`lock.rs`)
- `FileLockGuard::acquire_exclusive(path, timeout)` / `acquire_shared(path, timeout)` uses `fs4::fs_std::FileExt::try_lock_exclusive` / `try_lock_shared` in a bounded backoff loop (`2 ms` doubling to `50 ms`) until deadline, returning `ArlogError::LockTimeout { timeout_secs }` on expiry.
- `Drop` executes `let _ = self.file.unlock();` guaranteeing release on return, `?`, or `panic = "unwind"`.

### 4.3 Segment Rotation, Bounded Reading & Atomic Persistence (`segments.rs`)
- Segment discovery parses exact `events.jsonl` (`1`) and `events.part{N}.jsonl` (`N >= 2`), sorted numerically by `u64`.
- Line reader reads at most `MAX_LINE_READ_BYTES` per line via bounded `take()` before allocating/decoding; no single corrupt newline-less line can ever allocate more than `64 KB + 2 B`.
- Pre-append rotation: validate `line_bytes.len() <= MAX_EVENT_BYTES` and no embedded `\n`/`\r`; if active segment `size > 0 && size + line_bytes.len() + 1 > config.log_rotation_bytes`, create `events.part{N+1}.jsonl` and `sync_dir(branch_dir)`; append `line_bytes + b"\n"` and call `file.sync_data()`.
- `atomic_write_json(path, val)`: write to `tempfile::NamedTempFile::new_in(parent)`, `sync_all()`, `persist(path)`, and `sync_dir(parent)`.

### 4.4 Split Crash Recovery, Drift & Fork Ancestry (`recovery.rs`)
- **Write Transaction (`with_write_tx` under `LOCK_EX`):**
  1. Validate `branch` via `validate_branch_name`; load `BranchMeta` and `SessionState`. If `state.halted`, return `Err(BranchHalted)`.
  2. Scan local branch segments in numeric order verifying `seq` (`anchor_seq + 1..`), `prev_hash` linkage from `meta.anchor_hash`, and `hasher.verify_event_hash(&ev)`.
  3. **Mid-log corruption / seq gap / hash mismatch:** Set `state.halted = true`, `state.halt_reason = Some(...)`, atomically save `state.json`, and return `Err(CorruptLedger | HashChainMismatch)`.
  4. **Torn tail on final segment only** (incomplete line, >64 KB line, or invalid JSON at EOF): Copy up to `MAX_QUARANTINE_BYTES` (1 MB) from `valid_prefix_bytes` into `.arlog/quarantine/<session>-<branch>-<ulid>.frag` (`sync_all` + `sync_dir`), truncate segment to `valid_prefix_bytes` (`sync_all`), reconcile any clean drifted events into `state`, then immediately construct, BLAKE3-hash, append, and apply `EventDetail::SecurityAudit { violation_type: TornTailRecovered, .. }` (saving `state.json` atomically) before executing closure `f(&mut tx)`.
  5. **Dual-write drift:** Fold every valid local event with `ev.seq > state.last_seq` via `state.apply_event(&ev)` and atomically persist `state.json`.
- **Shared Reads (`load_state`, `read_recent`, `read_all` under `LOCK_SH`):** Strictly non-mutating. Never quarantine, truncate, or write disk. Overlay any valid local events ahead of `state.json` in memory and ignore an incomplete tail on the final segment; still return `CorruptLedger`/`HashChainMismatch` on mid-log corruption.
- **Fork Ancestry (`read_all`, `read_recent`, `read_event`):** Walk `parent_branch` up to `MAX_FORK_DEPTH` (rejecting cycles via `HashSet` or mismatched `anchor_hash`), returning parent events `1..=fork_seq` followed by local delta events `fork_seq + 1..`. `create_fork` creates the new branch dir, writes `meta.json`, `state.json`, and empty `events.jsonl` atomically (rejecting `BranchAlreadyExists`).

### 4.5 Pure Event Reducer (`src/core/domain/reducer.rs`)
- `SessionState::apply_event(&mut self, event: &Event)` sets `last_seq = event.seq`, `last_hash = event.hash.clone()`, and folds `Intent` (`current_goal`), `Proof` (`tasks` proof fields + `attempts`), `StateUpdate` (`tasks` status/evidence/error), `HumanRequest` (`pending_gates` + `Blocked` status if blocking), and `HumanDecision` (`decisions`, `superseded_by`, clearing `pending_gates` only if non-blocking or `AuthorityTier::HumanCli`).

## 5. Failure & Safety Matrix

| Adversarial Input / Fault | Detection Mechanism | Required Behavior | Max Resource Impact |
| :--- | :--- | :--- | :--- |
| Concurrent writes from 10+ OS processes / threads | Workspace `LOCK_EX` (`FileLockGuard`) | Zero torn lines, zero seq collisions, contiguous hash chain | Serialized `O(1)` lock wait |
| Lock held past `lock_timeout_secs` | Backoff deadline check in `lock.rs` | Fail fast with `ArlogError::LockTimeout` | 0 partial writes, 0 leaked locks |
| Panic while holding `LOCK_EX` | Rust `Drop` under `panic = "unwind"` | Lock immediately released; next process acquires cleanly | 0 stale lockfiles |
| Truncated / partial JSON tail at EOF | `scan_segment` EOF check | Quarantine `<= 1 MB`, truncate, emit `TornTailRecovered` audit | `<= 1 MB` quarantine copy |
| 5 MB newline-less garbage tail at EOF | Bounded `take(MAX_LINE_READ_BYTES)` | Treated as torn tail; quarantined capped at `1 MB`, zero OOM | `<= 64 KB` line read + `1 MB` copy |
| Mid-log byte corruption or hash mismatch | `scan_segment` + `Blake3Hasher::verify_event_hash` | Mark branch `halted = true`, persist `state.json`, reject future writes | Strict halt on branch |
| Crash after `.jsonl` append before `state.json` rename | `ev.seq > state.last_seq` drift check | Write path replays & persists; read path overlays in memory (no disk write) | `O(drift_events)` |
| Cyclic `meta.json` parent ancestry (`A -> B -> A`) | `HashSet` + `MAX_FORK_DEPTH = 64` | Fail closed with `ArlogError::CorruptLedger` | `<= 64` branch lookups |
| Path-traversal branch name (`../escape`) | `validate_branch_name` before path join | Return `ArlogError::InvalidInput`, 0 filesystem ops | 0 I/O |

## 6. Falsifiable Acceptance Oracles

1. **O1 (Init, Idempotency & Config Round-Trip):** `FileStore::init` creates `.arlog/` with `HEAD`, `config.json`, `main` branch (`last_seq = 0`, `last_hash = "GENESIS"`); second `init()` fails with `AlreadyInitialized`; operations before `init()` fail with `NotInitialized`.
2. **O2 (Atomic Transactional Write & Rotation):** Appending events with a small configured `log_rotation_bytes` (e.g. 512 B) rotates cleanly to `events.jsonl`, `events.part2.jsonl`, ..., `events.part10.jsonl` in exact numeric order (`read_all` returns all events `1..=N` in sequence with valid BLAKE3 chain and zero split lines).
3. **O3 (RAII Lock Timeout & Panic Unwind Release):** Holding `LOCK_EX` causes a competing writer (with `lock_timeout_secs = 1`) to fail fast with `ArlogError::LockTimeout { timeout_secs: 1 }`; panicking inside `with_write_tx` (`catch_unwind`) releases `LOCK_EX` so the very next writer succeeds immediately.
4. **O4 (Split Crash Recovery — Torn Tail & 1 MB Cap):** Appending a partial JSON fragment (and in a separate test a 1.5 MB newline-less garbage tail) to the active segment causes the next `with_write_tx` to quarantine `<= 1 MB` into `.arlog/quarantine/`, truncate to the last valid newline, chain a `SecurityAudit(TornTailRecovered)` event, and succeed cleanly.
5. **O5 (Split Crash Recovery — Strict Halt on Mid-Log Corruption & Hash Tamper):** Corrupting a mid-log line or modifying 1 byte of an earlier event's payload causes `with_write_tx` to fail with `CorruptLedger` / `HashChainMismatch`, persist `state.halted = true`, and reject all subsequent writes with `BranchHalted`.
6. **O6 (Dual-Write Drift & Non-Mutating Shared Reads):** Leaving `state.json` behind `.jsonl` by 2 valid events plus a torn tail: `load_state` (`LOCK_SH`) overlays the 2 clean events in memory without touching `state.json`, the segment file, or `.arlog/quarantine/`; the next `with_write_tx` persists the reconciled state and quarantines the torn tail.
7. **O7 (Copy-on-Write Fork Ancestry & Cycle Guard):** Forking `fix-retry` at `seq = 3` from `main` (which later advances to `seq = 6`) isolates both branches (`read_all("fix-retry")` returns parent `1..=3` + fork delta `4..`, `read_all("main")` returns `1..=6`); injecting a cyclic `parent_branch` returns `CorruptLedger`.
8. **O8 (Multi-Thread / Multi-Process Contention Torture Test):** 8 concurrent threads (and a multi-process test spawning concurrent OS worker processes) appending events simultaneously to the same branch produce 100% contiguous `seq = 1..=TOTAL` with zero gaps, zero duplicates, valid BLAKE3 chain, and exact final `state.last_seq == TOTAL`.
