# JIT Spec 40 — `v2.4.0` Historical Session & Branch Lifecycle

## 1. Metadata & Ownership Mode

- **Slice ID:** 40 (`v2.4.0` Phase 2, Slice 1 of 4; `Cargo.toml` stays `2.3.3` until Slice 43)
- **Status:** `LOCKED` (human-approved for `spec-implement` -> `redteam-review` -> `arlog` proof verification)
- **Owner Mode:** `agent-delegated` (`src/`, `tests/`, `skills/arlog-ops/references/cli.md`)
- **Linked Brief:** [`docs/briefs/40-v2-4-0-session-branch-lifecycle.md`](../briefs/40-v2-4-0-session-branch-lifecycle.md)
- **Target Files:**
  - `src/error.rs` (4 new typed `ArlogError` variants)
  - `src/core/domain/bounds.rs` (lifecycle scan/selection bounds + `YYYY-MM-DD` date validator)
  - `src/core/domain/state.rs` (or `src/core/domain/session.rs` re-exported from `domain/mod.rs` — `SessionLocation`, `SessionHealth`, `SessionSummary`, `BranchSummary`, `SessionSelector`, `SessionLifecycleOp`, `SessionLifecyclePlan`)
  - `src/core/services/session.rs` (pure `plan_session_lifecycle` & `parse_session_date_prefix`)
  - `src/adapters/outbound/filestore/mod.rs` (`pinned_session` read-only support, `allocate_next_session_id` scanning both `sessions/` and `archive/`)
  - `src/adapters/outbound/filestore/sessions.rs` (new focused module: bounded symlink-free session/branch listing, atomic `archive_sessions`, safe `prune_sessions`)
  - `src/adapters/inbound/cli/args.rs` (global `--session`, `Command::Branch(BranchArgs)`, expanded `SessionCommand::{New, List, Archive, Prune}`)
  - `src/adapters/inbound/cli/mod.rs` (dispatch, strict `--session` read-only allowlist gate)
  - `src/adapters/inbound/cli/workspace.rs` (`WorkspaceRuntime::open_with_options` accepting `session_override`)
  - `src/adapters/inbound/cli/sessions.rs` (new focused module: `handle_session_list`, `handle_session_archive`, `handle_session_prune`, `handle_branch_list`)
  - `src/adapters/inbound/cli/handlers.rs` (delegate `SessionCommand::{List, Archive, Prune}` to `sessions.rs`)
  - `skills/arlog-ops/references/cli.md` (document new commands, stay `<= 16,384 B`)
  - `tests/v2_4_0_session_branch_lifecycle.rs` (new integration test suite)

## 2. Scope & Explicit Non-Goals

- **In Scope:**
  1. `arlog session list [--archived | --all] [--json]` with live sync-ceiling indicator (`N / 1,024`).
  2. `arlog branch list [--json]` (honors `--session <ID>`).
  3. Global `--session <ID>` strict read-only inspection for `status` (without `--write-session-md`), `report` (without `--write`), `tail` (without `--follow`), `stats`, `verify`, `replay`, and `branch list`, transparently resolving `.arlog/sessions/<ID>` then `.arlog/archive/<ID>`.
  4. `arlog session archive` (atomic move `.arlog/sessions/<ID>` -> `.arlog/archive/<ID>`) and `arlog session prune` (safe removal from `.arlog/sessions/` or `.arlog/archive/` with `--archived`), supporting `<ID>...`, `--keep-last <N>`, `--before <YYYY-MM-DD>`, `--dry-run`, `--force`, and `--json`.
  5. `session new` scanning both `.arlog/sessions/` and `.arlog/archive/` to avoid ID collisions.
  6. Update `skills/arlog-ops/references/cli.md` within `16,384 B`.
- **Explicit Non-Goals:** Sync tombstones / `ARLOGBN2` wire changes, `arlog session restore`, external `--out <dir>` archive export, MCP tool/schema changes, `Cargo.toml` version bump to `2.4.0`, new crates, CLI `audit`/`proof-detail` (Slice 41).

## 3. Public Contracts & Constants

Zero new crates. Compile-time bounds in `src/core/domain/bounds.rs`:
```rust
pub const MAX_SCAN_SESSIONS: usize = 4_096;
pub const MAX_SCAN_BRANCHES_PER_SESSION: usize = MAX_SYNC_BRANCHES_PER_SESSION; // 256
pub const MAX_SESSION_EXPLICIT_IDS: usize = 1_024;
pub const MAX_SESSION_KEEP_LAST: usize = MAX_SCAN_SESSIONS; // 4_096
pub const MAX_PRUNE_WALK_DEPTH: usize = 16;
pub const MAX_PRUNE_WALK_ENTRIES: usize = 65_536;
```
Typed error variants added to `src/error.rs` (`ArlogError`):
```rust
SessionNotFound { session_id: String },             // EXIT_ERROR (1)
SessionAlreadyArchived { session_id: String },      // EXIT_ERROR (1)
SessionLifecycleBlocked { reason: String },         // EXIT_ERROR (1)
SessionLimitExceeded { count: usize, max: usize },  // EXIT_ERROR (1)
```
Existing mappings unchanged: `InvalidInput` -> `EXIT_USAGE (2)`, `CorruptLedger` / `HashChainMismatch` / `BranchHalted` -> `EXIT_INTEGRITY (3)`, `ReadOnlyMode` -> `EXIT_ERROR (1)`.

Core domain types (`src/core/domain/session.rs`, all `Serialize`):
```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionLocation { Live, Archived }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionHealth { Ok, Halted, Corrupt }

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BranchSummary {
    pub branch: String,
    pub is_default: bool,
    pub parent_branch: Option<String>,
    pub fork_seq: Option<u64>,
    pub last_seq: u64,
    pub halted: bool,
    pub halt_reason: Option<String>,
    pub open_tasks: usize,
    pub pending_gates: usize,
    pub corrupt_reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SessionSummary {
    pub session_id: String,
    pub location: SessionLocation,
    pub is_active: bool,
    pub parent_session: Option<String>,
    pub default_branch: Option<String>,
    pub branch_count: usize,
    pub total_events: u64,
    pub open_tasks: usize,
    pub pending_gates: usize,
    pub health: SessionHealth,
    pub corrupt_reason: Option<String>,
    pub disk_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionSelector {
    Ids(Vec<String>),
    KeepLast(usize),
    BeforeDate(String), // validated "YYYY-MM-DD"
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionLifecycleOp { Archive, PruneLive, PruneArchived }

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionLifecyclePlan {
    pub op: SessionLifecycleOp,
    pub targets: Vec<SessionSummary>, // sorted ascending by session_id
    pub skipped_active: bool,
}
```
Core pure planner (`src/core/services/session.rs`):
```rust
pub fn validate_iso_date(date: &str) -> Result<(), ArlogError>;
pub fn parse_session_date_prefix(session_id: &str) -> Option<&str>;
pub fn plan_session_lifecycle(
    sessions: &[SessionSummary],
    op: SessionLifecycleOp,
    selector: &SessionSelector,
    force: bool,
) -> Result<SessionLifecyclePlan, ArlogError>;
```
Storage API (`src/adapters/outbound/filestore/{mod,sessions}.rs`):
```rust
impl<H: Hasher, C: Clock> FileStore<H, C> {
    pub fn with_pinned_session(
        workspace_root: impl AsRef<Path>,
        hasher: H,
        clock: C,
        session_id: String,
    ) -> Result<Self, ArlogError>;
    pub fn pinned_session_location(&self) -> Result<Option<SessionLocation>, ArlogError>;
    pub fn list_sessions(&self, include_live: bool, include_archived: bool)
        -> Result<(String, usize, Vec<SessionSummary>), ArlogError>; // (head_session, live_count, rows)
    pub fn list_session_branches(&self)
        -> Result<(String, SessionLocation, String, Vec<BranchSummary>), ArlogError>;
    pub fn execute_session_lifecycle(
        &self,
        op: SessionLifecycleOp,
        selector: &SessionSelector,
        force: bool,
        dry_run: bool,
    ) -> Result<SessionLifecyclePlan, ArlogError>;
}
```

## 4. Data Layout / Execution Mechanics

### 4.1 Directory Layout & Symlink Safety
- Live sessions: `.arlog/sessions/<session_id>/branches/<branch>/` (existing).
- Archived sessions: `.arlog/archive/<session_id>/branches/<branch>/` (excluded from `FileStore::snapshot_local_unlocked` and all `sync` operations).
- `allocate_next_session_id` scans BOTH `.arlog/sessions/` and `.arlog/archive/` (rejecting symlinks in either dir) so `session new` never reuses an archived `YYYY-MM-DD-NNN` ID.
- Scanning enforces `total_scanned <= MAX_SCAN_SESSIONS (4,096)` BEFORE reading branch metadata and `branches <= MAX_SCAN_BRANCHES_PER_SESSION (256)` per session; exceeding either returns `SessionLimitExceeded`.
- Every directory entry in `.arlog/sessions/`, `.arlog/archive/`, and `<session>/branches/` is checked via `entry.file_type()` (and root dirs via `fs::symlink_metadata`): any symlink immediately fails closed with `ArlogError::CorruptLedger`.
- Non-symlink historical sessions with invalid/unreadable `meta.json` or `state.json` (or missing `branches/`) are summarized with `health: SessionHealth::Corrupt` and a truncated `corrupt_reason` (<= 256 B) instead of aborting `session list`.

### 4.2 Pinned Read-Only `--session <ID>` Mechanics
- Global CLI flag: `Cli.session: Option<String>`.
- CLI dispatch gate (evaluated BEFORE opening workspace):
  - If `session` is `Some(_)`, ONLY allow: `Status` (with `!args.write_session_md`), `Report` (with `!args.write`), `Tail` (with `!args.follow`), `Stats`, `Verify`, `Replay`, and `Branch(BranchCommand::List(_))`.
  - Any other command or forbidden write/follow flag returns `ArlogError::InvalidInput { field: "session", .. }` (`EXIT_USAGE = 2`).
- `FileStore::with_pinned_session` validates `validate_session_id(&session_id)?` and stores `pinned_session = Some(session_id)`.
- Every write method on `FileStore` (`init_with_config*`, `with_write_tx`, `with_unhalt_tx`, `save_config`, `update_config*`, `rollover_session*`, `write_session_markdown`, `execute_sync_import*`, `execute_session_lifecycle`) checks `if self.pinned_session.is_some()` and returns `ArlogError::ReadOnlyMode` immediately (defense-in-depth).
- Every read method (`read_recent`, `read_all`, `read_all_strict`, `load_state`, `read_branch_for_audit*`, `list_branches`, `active_session_and_branch*`, `session_markdown_last_seq`) resolves `branches_root` under the shared `.arlog/lock`:
  1. Check `.arlog/sessions/<ID>`: reject if symlink (`CorruptLedger`); if directory -> `(Live, sessions/<ID>/branches)`.
  2. Else check `.arlog/archive/<ID>`: reject if symlink (`CorruptLedger`); if directory -> `(Archived, archive/<ID>/branches)`.
  3. Else return `ArlogError::SessionNotFound { session_id }`.
  4. Default branch for pinned session: `head.default_branch` if present in pinned session, else `"main"` if present, else first sorted branch (or `CorruptLedger` if zero branches).

### 4.3 Pure Lifecycle Planner (`plan_session_lifecycle`) & Execution
- Selector rules (enforced via `clap` `ArgGroup` + core validation):
  - Exactly ONE selector required: explicit `ids` (`1..=1_024`, validated & deduplicated), `--keep-last <N>` (`1..=4_096` for `Archive`/`PruneLive`; `0..=4_096` for `PruneArchived`), or `--before <YYYY-MM-DD>` (strict calendar validation including leap years).
  - Scope set: `Archive` & `PruneLive` operate over `location == Live`; `PruneArchived` operates over `location == Archived`.
  - `Ids`: every requested ID MUST exist in the target scope set (else `SessionNotFound`); if an explicit ID is active `HEAD`, fail closed with `SessionLifecycleBlocked` even with `--force`.
  - `KeepLast(n)`: sort target scope descending lexicographically by `session_id`. For `Archive`/`PruneLive`, `HEAD` is always retained and occupies 1 of the `n` kept slots (so `--keep-last 1` retains only `HEAD` and selects all other live sessions). For `PruneArchived`, retain top `n` archived sessions and select the rest.
  - `BeforeDate(cutoff)`: select non-active sessions in target scope where `parse_session_date_prefix(&s.session_id)` is `Some(d)` with `d < cutoff` (active `HEAD` sets `skipped_active = true` and is never selected; non-dated IDs are never matched).
- Pre-flight safety checks (run across ALL selected targets before any mutation):
  1. Never allow `target.is_active` (`SessionLifecycleBlocked`, unaffected by `--force`).
  2. For `Archive`: if `sessions` already contains an `Archived` entry with the same `session_id` (or `.arlog/archive/<ID>` exists on disk via `symlink_metadata`), fail closed with `SessionAlreadyArchived` even with `--force`.
  3. Unless `force == true`, reject if ANY target has `health == Halted`, `health == Corrupt`, `open_tasks > 0`, or `pending_gates > 0` with `SessionLifecycleBlocked` listing offending IDs and reasons.
- Execution (`execute_session_lifecycle`):
  - `dry_run == true`: acquire shared `.arlog/lock`, scan, run `plan_session_lifecycle`, return plan without touching disk.
  - `dry_run == false`: acquire exclusive `.arlog/lock`, scan, run `plan_session_lifecycle`:
    - `Archive`: verify `.arlog/archive` is not a symlink (create if missing), pre-verify every target tree has no symlinks and no destination collision, `fs::rename(sessions/<ID>, archive/<ID>)` for each target (on mid-batch I/O error, best-effort reverse-rename already-moved dirs back to `sessions/` before releasing lock), then `sync_dir` on both `archive/` and `sessions/`.
    - `PruneLive` / `PruneArchived`: pre-verify every target tree recursively via symlink-free walk (`<= MAX_PRUNE_WALK_DEPTH`, `<= MAX_PRUNE_WALK_ENTRIES`; any symlink -> `CorruptLedger` even with `--force`), then remove each target directory and `sync_dir` parent.

### 4.4 CLI Surface (`args.rs`, `sessions.rs`)
- `arlog session list [--archived | --all] [--json]` (rejects `--branch`, `--session`).
- `arlog session archive [<ID>... | --keep-last <N> | --before <YYYY-MM-DD>] [--dry-run] [--force] [--json]` (rejects `--branch`, `--session`).
- `arlog session prune [--archived] [<ID>... | --keep-last <N> | --before <YYYY-MM-DD>] [--dry-run] [--force] [--json]` (rejects `--branch`, `--session`).
- `arlog branch list [--json]` (honors `--session <ID>`, rejects `--branch`).
- Text outputs show `[HEAD]` / `[archived]` markers, live count (`Live sessions: N / 1024`), and human-readable byte sizes; `--json` emits deterministic structured JSON.

## 5. Failure & Safety Matrix

| Adversarial Input / Fault | Detection Mechanism | Required Behavior | Max Resource Impact |
| :--- | :--- | :--- | :--- |
| `--session <ID>` with mutating cmd, `report --write`, `status --write-session-md`, `tail --follow` | CLI dispatch gate + `FileStore` pinned write guard | Fail closed `EXIT_USAGE (2)` (CLI) / `ReadOnlyMode` (store); zero disk writes | Zero writes, O(1) |
| Path traversal or invalid `--session ../foo` / archive ID | `validate_session_id` before any path join | `InvalidInput` -> `EXIT_USAGE (2)` | O(len), zero I/O |
| Symlink inside `.arlog/sessions/`, `.arlog/archive/`, or inside pruned session tree | `symlink_metadata` / `file_type().is_symlink()` + bounded pre-prune tree walk | Fail closed `CorruptLedger` -> `EXIT_INTEGRITY (3)` even with `--force`; never follow or delete target | `<= 65,536` stat calls, depth `<= 16` |
| Explicit `archive`/`prune` of active `HEAD` session (even with `--force`) | `plan_session_lifecycle` active check | Fail closed `SessionLifecycleBlocked` -> `EXIT_ERROR (1)`; zero mutations | Single lock scan |
| `archive`/`prune` matching halted, open-task, pending-gate, or corrupt session without `--force` | `plan_session_lifecycle` pre-flight check | Fail closed `SessionLifecycleBlocked` listing offending IDs; entire batch aborted before any mutation | Single lock scan |
| `archive` when `.arlog/archive/<ID>` already exists (e.g., after peer sync resurrection) | Planner + `symlink_metadata` collision check | Fail closed `SessionAlreadyArchived` -> `EXIT_ERROR (1)` even with `--force` | Zero overwrites |
| Workspace with `> 4,096` sessions or `> 256` branches in one session | Counter checks during directory iteration before reading states | Fail closed `SessionLimitExceeded` -> `EXIT_ERROR (1)` | `<= 4,096` dirs / `<= 256` branches |
| Invalid `--before` date (`2026-02-30`, `2026-13-01`, `abc`) or `--keep-last 0` on live | `validate_iso_date` + range check | Fail closed `InvalidInput` -> `EXIT_USAGE (2)` | O(1), zero I/O |
| Corrupt `state.json`/`meta.json` in one historical session during `session list` | Per-session bounded read catching parse/corrupt errors | Report row with `health: corrupt` & reason; keep listing healthy sessions; exit `0` | Bounded by `MAX_STATE_JSON_BYTES` |
| Missing selector flags or conflicting selectors (`--before` + `--keep-last`) | `clap` `ArgGroup` + core check | Fail closed `EXIT_USAGE (2)` | O(1), zero I/O |

## 6. Falsifiable Acceptance Oracles

1. **`session_list_live_archived_all_and_json`:** Workspace with `HEAD` + 2 historical live sessions + 1 archived session -> `session list` shows 3 live with `HEAD` marker & `3 / 1024`; `--archived` shows only archived; `--all --json` parses to 4 sorted entries with exact `location`, `is_active`, `parent_session`, `branch_count`, `total_events`, `health`.
2. **`branch_list_cli_parity_and_historical_session`:** Session with `main` + forked branch `exp` (forked at seq #2, 1 open task, 1 halted branch) -> `arlog branch list` and `--json` report exact `is_default`, `parent_branch`, `fork_seq`, `last_seq`, `halted`, `open_tasks`, `pending_gates`; works for both active `HEAD` and `--session <old_id>` (live and archived); rejects `--branch`.
3. **`historical_session_readonly_commands_and_archive_fallback`:** Run `status`, `status --handoff`, `status --json`, `report` (stdout), `tail`, `stats --json`, `verify`, `replay --at 1`, `branch list` with `--session <old_id>` both while live AND after `session archive <old_id>` -> all exit `0` with identical historical data, `.arlog/HEAD` unchanged, zero files created/modified.
4. **`historical_session_rejects_mutations_and_write_flags`:** `--session <old_id>` with `goal`, `prove`, `fork`, `decide`, `approve`, `revoke`, `unhalt`, `claim`, `session new|list|archive|prune`, `report --write`, `status --write-session-md`, and `tail --follow` -> every one exits `2` (`EXIT_USAGE`) with zero disk mutations; direct `FileStore::with_pinned_session` write calls return `ArlogError::ReadOnlyMode`.
5. **`session_archive_excludes_from_sync_and_prevents_id_collision`:** Archive an older session -> moved atomically to `.arlog/archive/<ID>/`, absent from `.arlog/sessions/` and `export_sync_payload()`, `session new` on same UTC day allocates `NNN+1` strictly greater than any archived session of that day, re-archiving same ID after duplicate live copy fails with `SessionAlreadyArchived` (`EXIT_ERROR`).
6. **`session_prune_selectors_dry_run_and_archived`:** Test `<ID>`, `--keep-last 1` (retains `HEAD` only), `--before YYYY-MM-DD` (ignores non-dated custom IDs, skips `HEAD`), `--archived` with `--keep-last 0`, and `--dry-run` (verifies zero filesystem mutations while still enforcing all safety checks).
7. **`lifecycle_safety_blocks_head_halted_open_corrupt_atomically`:** Batch containing 1 clean session + 1 halted (or open-task, pending-gate, or corrupt) session fails pre-flight with `SessionLifecycleBlocked` without moving/deleting the clean session; adding `--force` succeeds for halted/open/corrupt historical sessions; `--force` STILL fails on active `HEAD`.
8. **`symlink_and_path_traversal_fail_closed`:** Unix symlink inside `.arlog/sessions/`, `.arlog/archive/`, or nested inside a historical session being pruned -> fails closed with `EXIT_INTEGRITY (3)` even with `--force`, leaving symlink target untouched; `--session ../escape` fails with `EXIT_USAGE (2)`.
9. **`corrupt_session_list_and_bounds_enforcement`:** Corrupt `state.json` in one historical session renders `health: corrupt` in `session list --json` without hiding healthy sessions; invalid dates (`2026-02-29`, `2026-13-01`) fail `EXIT_USAGE (2)`; `MAX_SCAN_SESSIONS` / `MAX_SCAN_BRANCHES_PER_SESSION` / `MAX_SESSION_EXPLICIT_IDS` bounds enforced deterministically in unit tests.
10. **`embedded_cli_ref_cap_and_quality_gates`:** `skills/arlog-ops/references/cli.md <= 16,384 B`, `SKILL.md <= 8,192 B`, zero new crates in `Cargo.toml`, `cargo fmt --all -- --check && cargo clippy --all-targets --all-features -- -D warnings && cargo test --all-targets --locked` all pass green.
