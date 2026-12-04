# Technical Spec: 12 — Handoff & Dashboard Signal Upgrade

## 1. Metadata & Ownership Mode

- **Slice:** `12-handoff-dashboard-signal`
- **Status:** `LOCKED` *(user-approved via interactive sign-off)*
- **Owner Mode:** `agent-delegated`
- **Linked Brief:** `docs/briefs/12-handoff-dashboard-signal.md`
- **Target Paths:**
  - `src/core/domain/bounds.rs` (`MAX_DECISION_SUMMARY_BYTES`, pure `truncate_utf8_summary`)
  - `src/core/domain/state.rs` (additive `TaskRecord::{failed_proofs, last_updated_seq}`, `RecordedDecision::summary`)
  - `src/core/domain/reducer.rs` (populate `failed_proofs`, `last_updated_seq`, `summary`)
  - `src/core/domain/mod.rs` (re-export `MAX_DECISION_SUMMARY_BYTES`)
  - `src/adapters/outbound/projector/mod.rs` (windowing constants, `windowed_tasks`, `to_dashboard_with_options`, recency sorting)
  - `src/adapters/outbound/projector/handoff.rs` (windowed tasks + `completed_tasks_archived`, `proofs`/`failed_proofs`, decision `summary`, `512` B delta prose cap)
  - `src/adapters/outbound/projector/dashboard.rs` (`show_all_completed`, `Proofs : N (M failed)`, decision `Summary`, archived rollup footer)
  - `src/adapters/outbound/filestore/mod.rs` (bounded regular-file `session_markdown_last_seq`)
  - `src/adapters/inbound/cli/args.rs` & `handlers.rs` (`StatusArgs::all`, stale `session.md` notice in dashboard view)
  - `tests/core_domain_ports.rs`, `tests/projector_views.rs`, `tests/cli_adapter.rs`
- **Shared Contract Paths Touched:** Additive `#[serde(default)]` fields on `TaskRecord` and `RecordedDecision` in `src/core/domain/state.rs`; pure helper & constant in `src/core/domain/bounds.rs`. Zero breaking changes to `Projector`, `CommandPort`, `QueryPort`, `LedgerStore`, or MCP schemas.

---

## 2. Scope & Explicit Non-Goals

- **In Scope:** Completed-task windowing (`K = 5`) across `handoff` and default `dashboard`, `arlog status --all`, `failed_proofs` + `last_updated_seq` tracking, `RecordedDecision.summary` persistence and rendering, `512` B delta prose cap in `handoff`, bounded stale `session.md` notice in CLI dashboard, deterministic regression tests (including legacy v1 state compatibility).
- **Non-Goals:** Multi-proof suites, `TaskStatus::Cancelled`, `arlog report` folding, auto-writing `session.md`, or Cargo dependency changes.

---

## 3. Public Contracts & Constants

### 3.1 Core Domain (`bounds.rs` & `state.rs`)

```rust
pub const MAX_DECISION_SUMMARY_BYTES: usize = 256;
pub fn truncate_utf8_summary(input: &str, max_bytes: usize) -> Option<String>;
```

- `TaskRecord` additive fields:
  ```rust
  #[serde(default)]
  pub failed_proofs: u32,
  #[serde(default)]
  pub last_updated_seq: u64,
  ```
- `RecordedDecision` additive field:
  ```rust
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub summary: Option<String>,
  ```

### 3.2 Projector (`projector/mod.rs`)

```rust
pub const MAX_HANDOFF_COMPLETED_TASKS: usize = 5;
pub const MAX_DASHBOARD_COMPLETED_TASKS: usize = 5;
pub const MAX_HANDOFF_DELTA_FIELD_BYTES: usize = 512;

impl TextProjector {
    pub fn to_dashboard_with_options(
        &self,
        state: &SessionState,
        show_all_completed: bool,
    ) -> String;
}
```
`Projector::to_dashboard(&self, state)` delegates to `self.to_dashboard_with_options(state, false)`.

### 3.3 FileStore & CLI (`filestore/mod.rs`, `cli/args.rs`, `cli/handlers.rs`)

```rust
// FileStore read-only bounded helper (reads <= 1,024 B, ignores non-regular files/symlinks)
pub fn session_markdown_last_seq(&self, branch: &str) -> Result<Option<u64>, ArlogError>;
```

- `StatusArgs` additive flag:
  ```rust
  /// Show all historical completed tasks in the dashboard (disables recent-5 window)
  #[arg(long, conflicts_with_all = ["handoff", "markdown", "json"])]
  pub all: bool,
  ```

---

## 4. Data Layout & Execution Mechanics

### 4.1 Pure Reducer Updates (`src/core/domain/reducer.rs`)
- `EventDetail::Proof`: `attempts = attempts.saturating_add(1)`; if `*stage == ProofStage::Red || *exit_code != 0`, `failed_proofs = failed_proofs.saturating_add(1)`; `last_updated_seq = event.seq`.
- `EventDetail::StateUpdate`: `last_updated_seq = event.seq`.
- `EventDetail::HumanRequest` (when `*blocking` creates/updates task): `last_updated_seq = event.seq`.
- `EventDetail::HumanDecision`: set `summary: truncate_utf8_summary(decision, MAX_DECISION_SUMMARY_BYTES)`; if clearing a blocking gate unblocks a task, set `record.last_updated_seq = event.seq`.
- `truncate_utf8_summary`: trims leading/trailing whitespace; returns `None` if empty; if UTF-8 length `<= max_bytes`, returns `Some(trimmed)`; otherwise slices at the largest valid UTF-8 char boundary `<= max_bytes.saturating_sub(3)` and appends `"..."`.

### 4.2 Task Ordering & Windowing (`projector/mod.rs`)
- Active tasks (`Blocked` < `Failed` < `InProgress` < `Pending`) sort by `(rank, name ASC)`.
- `Completed` tasks sort by `(recency_seq DESC, name ASC)` where `recency_seq = rec.last_updated_seq.max(rec.latest_proof_seq.unwrap_or(0))`.
- `windowed_tasks(state, max_completed: Option<usize>)` preserves all active tasks, truncates completed tasks to `max_completed` when `Some(k)`, and returns `archived_completed_count = total_completed.saturating_sub(k)`.

### 4.3 Handoff YAML (`projector/handoff.rs`)
- `RESERVE_TASKS` increased to `88` B to guarantee space for `tasks_omitted: <u64>\n` and `completed_tasks_archived: <u64>\n`.
- Task entry emits `proofs: <attempts>` and `failed_proofs: <failed_proofs>`.
- Emits `completed_tasks_archived: <N>\n` immediately after `tasks` / `tasks_omitted` when `N > 0` and budget permits.
- `format_decision_entry` emits `    summary: "<escaped>"` when `decision.summary` is non-empty after sanitization (`MAX_SINGLE_LINE_BYTES`).
- `format_delta_event` uses `MAX_HANDOFF_DELTA_FIELD_BYTES` (`512`) for prose fields (`goal`, `decision`, `reason`, `summary`, `err`, `note`, `question`, `rationale`).
- Strict `out.len() <= MAX_HANDOFF_BYTES` (`16_384`) invariant preserved unconditionally.

### 4.4 Dashboard & Stale `session.md` Notice (`projector/dashboard.rs`, `cli/handlers.rs`)
- Task proof line renders `    Proofs   : <attempts> (<failed_proofs> failed)`.
- Archived footer under `[Tasks]` when `archived > 0`:
  `  ... (<archived> older completed tasks archived; run 'arlog status --all' to view all)`
- Decision line appends `    Summary  : <sanitized_summary>` when `decision.summary` is present and non-empty.
- `FileStore::session_markdown_last_seq(branch)` uses `symlink_metadata` (returns `Ok(None)` if absent or not regular file), reads at most `1,024` bytes, parses `- **Last Seq:** \`<u64>\``; if header missing, returns `Ok(Some(0))`.
- In `handle_status` dashboard path only: if `session_markdown_last_seq` yields `Ok(Some(md_seq))` with `md_seq < state.last_seq`, appends:
  ```text

  [Report Notice]
    session.md is stale (at seq #<md_seq>, ledger at #<last_seq>); run 'arlog report --write' to refresh
  ```

---

## 5. Failure & Safety Matrix

| Adversarial Input / Fault | Detection Mechanism | Required Behavior | Max Resource Impact |
| :--- | :--- | :--- | :--- |
| Legacy v1 `state.json` without `failed_proofs`/`last_updated_seq`/`summary` | `#[serde(default)]` | Deserializes cleanly; completed sort falls back to `latest_proof_seq` | `O(1)` |
| Multi-byte UTF-8 decision > 256 B with ANSI/BiDi/newlines | `truncate_utf8_summary` + `sanitize_single_line` | Valid UTF-8 `<= 256` B, zero panics, zero escape/spoof injection | `<= 256` B |
| 5,000 completed tasks + 500 gates + 500 decisions | Windowing `K=5` + lazy budget packing | `handoff.len() <= 16_384` B; `kept + omitted + archived == total` | `<= 16 KiB` |
| Oversized (100 MB) or symlinked `session.md` | `symlink_metadata().is_file()` + `Read::take(1024)` | Symlink ignored (`Ok(None)`); regular file capped at `1 KiB` read | `<= 1 KiB` |
| `arlog status --all --handoff` / `--all --json` | `clap` `conflicts_with_all` | Rejects with usage error (`exit 2`) before I/O | Zero I/O |
| `failed_proofs` overflow under adversarial replay | `saturating_add(1)` | Saturates at `u32::MAX`; zero panic | `O(1)` |

---

## 6. Falsifiable Acceptance Oracles

1. **`o1_reducer_tracks_failed_proofs_recency_and_decision_summary` (`tests/core_domain_ports.rs`):** Replaying `Proof(RED)` + `Proof(GREEN)` increments `attempts=2`, `failed_proofs=1`, updates `last_updated_seq`, truncates a >256 B multi-byte UTF-8 decision cleanly onto `RecordedDecision.summary`, and deserializes legacy v1 `state.json` lacking the 3 new fields cleanly.
2. **`o2_windowing_orders_completed_newest_first_and_preserves_active` (`tests/projector_views.rs`):** With 1 `PENDING`, 1 `IN_PROGRESS`, and 8 `COMPLETED` tasks (distinct `last_updated_seq`), both `to_compact_handoff` and default `to_dashboard` display both active tasks + only the 5 newest completed tasks + archived count `3`, while `to_dashboard_with_options(&state, true)` displays all 8 completed tasks with zero archived footer.
3. **`o3_decision_summary_and_512b_delta_prose_in_handoff` (`tests/projector_views.rs`):** Active `RecordedDecision.summary` renders in both `handoff` and `dashboard` (sanitized against ANSI/newlines); a 400-byte `rationale.reason` and 400-byte `state_update.note` survive untruncated in `handoff`, while a 700-byte `reason` truncates cleanly at `<= 512` B with `... [truncated]`.
4. **`o4_cli_status_all_flag_and_stale_session_md_notice` (`tests/cli_adapter.rs`):**
   - `arlog status` shows archived footer when >5 completed tasks exist; `arlog status --all` shows all completed tasks; `arlog status --all --handoff` exits `2`.
   - When `session.md` is written via `arlog report --write` and a subsequent event advances `last_seq`, `arlog status` prints `[Report Notice]` citing old vs current seq, `arlog status --json` and `--handoff` do NOT include the notice, and refreshing via `arlog report --write` clears the notice.
5. **Full Quality Gate:** `cargo fmt --all -- --check`, `cargo clippy --all-targets --all-features -- -D warnings`, `cargo test --all-targets`, `cargo check --locked`, and `src/core/` hexagonal purity check all pass.
