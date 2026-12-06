# Technical Spec: 14 — Task Lifecycle & Schema Wiring

## 1. Metadata & Ownership Mode

- **Slice:** `14-task-lifecycle-wiring`
- **Status:** `LOCKED` *(user-approved via full-automate sign-off)*
- **Owner Mode:** `agent-delegated`
- **Linked Brief:** `docs/briefs/14-task-lifecycle-wiring.md`
- **Target Paths:**
  - `src/core/domain/bounds.rs` (`MAX_ARTIFACT_PATH_BYTES`, `MAX_STATE_UPDATE_ARTIFACTS`, `MAX_TASK_MODIFIED_FILES`)
  - `src/core/domain/event.rs` (`TaskStatus::Cancelled`, `EventDetail::Intent::cleared`, `EventDetail::Rationale::task`, `EventDetail::FileDiff::task`, `EventDetail::StateUpdate::artifacts`, validation, zeroization)
  - `src/core/domain/reducer.rs` (clear goal on cleared `Intent`, clear `completion_evidence` on `Cancelled`, terminal `Cancelled` guard on blocking `HumanRequest`, wire `Rationale.task` -> `latest_rationale_seq`, wire `FileDiff.task` and `StateUpdate.artifacts` -> bounded deduplicated `modified_files`)
  - `src/core/services/command.rs` (`CommandService::clear_goal`, blocking-gate check for `TaskStatus::Cancelled`, raw-byte accounting and validation for new fields)
  - `src/adapters/outbound/redactor.rs` (redact `StateUpdate.artifacts` entries while preserving `FileDiff.path` and `task` identifiers)
  - `src/adapters/outbound/projector/{mod.rs, handoff.rs, dashboard.rs, markdown.rs}` (`TaskStatus::Cancelled` priority/windowing/archiving, `latest_rationale_seq` display, `Rationale`/`FileDiff` task display, `StateUpdate.artifacts` display, cleared `Intent` rendering)
  - `src/adapters/inbound/cli/{args.rs, handlers.rs}` (`GoalArgs::{text: Option<String>, clear: bool}`, `handle_goal` dispatch)
  - `src/adapters/inbound/mcp/tools.rs` (`RationalePayload::task`, `FileDiffPayload::task`, `StateUpdatePayload::artifacts`, zeroize on drop, updated tool description)
  - `tests/{core_domain_ports.rs, core_cqrs_gates.rs, crypto_clock_redactor.rs, filestore_wal_recovery.rs, projector_views.rs, cli_adapter.rs, mcp_server.rs}`
- **Shared Contract Paths Touched:** Additive serde-defaulted fields in `src/core/domain/event.rs` and new `TaskStatus::Cancelled` enum variant; inherent method `CommandService::clear_goal` (zero breaking changes to `CommandPort`, `QueryPort`, `LedgerStore`, `Projector`, `ProofRunner`, `Redactor`, `Hasher`, `Clock`). Zero new crates in `Cargo.toml`.

---

## 2. Scope & Explicit Non-Goals

- **In Scope:** `TaskStatus::Cancelled` validation/gate/reducer/windowing, `Rationale.task` -> `latest_rationale_seq`, `FileDiff.task` + `StateUpdate.artifacts` -> bounded deduplicated `modified_files`, `EventDetail::Intent::cleared` + `CommandService::clear_goal` + CLI `arlog goal --clear`, MCP schema updates, v1 BLAKE3 hash & replay compatibility.
- **Non-Goals:** `git_head` or `GitStateBinding` (Slice 15), `allowlist` CLI / `init --preset` / `session new` / `ARLOG_ACTOR` (Slice 16), `tail` filters / `stats` / `mcp --read-only` / `get_audit_digest` (Slice 17).

---

## 3. Public Contracts & Constants

### 3.1 Bounds (`src/core/domain/bounds.rs`)

```rust
pub const MAX_ARTIFACT_PATH_BYTES: usize = 512;
pub const MAX_STATE_UPDATE_ARTIFACTS: usize = 32;
pub const MAX_TASK_MODIFIED_FILES: usize = 64;
```

### 3.2 Domain Events (`src/core/domain/event.rs`)

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TaskStatus {
    Pending,
    InProgress,
    Completed,
    Blocked,
    Failed,
    Cancelled,
}
```

Additive fields on `EventDetail` variants (all omitted from JSON when unset/empty/false for 100% v1 BLAKE3 hash parity):

```rust
fn is_false(v: &bool) -> bool {
    !*v
}

// Inside EventDetail:
Intent {
    goal: String,
    #[serde(default, skip_serializing_if = "is_false")]
    cleared: bool,
},
Rationale {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    task: Option<String>,
    decision: String,
    reason: String,
},
FileDiff {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    task: Option<String>,
    path: String,
    added: u32,
    removed: u32,
    summary: String,
},
StateUpdate {
    task: String,
    status: TaskStatus,
    evidence: Option<CompletionEvidence>,
    note: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    artifacts: Vec<String>,
},
```

### 3.3 Command Service & CLI (`command.rs`, `cli/args.rs`)

```rust
// Inherent method on CommandService<S, C, R, H, V>:
pub fn clear_goal(&self, branch: &str) -> Result<Event, ArlogError>;

// CLI args:
#[derive(Debug, Args)]
pub struct GoalArgs {
    /// Goal description for the active branch
    #[arg(required_unless_present = "clear", conflicts_with = "clear")]
    pub text: Option<String>,

    /// Clear the active branch goal (sets current_goal to null)
    #[arg(long, conflicts_with = "text")]
    pub clear: bool,
}
```

---

## 4. Data Layout & Execution Mechanics

### 4.1 Validation Rules (`EventDetail::validate` & `CommandService`)

1. **`Intent { goal, cleared }`:**
   - `validate()`: if `*cleared && !goal.is_empty()` -> `Err(InvalidInput { field: "goal", reason: "cleared intent must have an empty goal string" })`.
   - `validate_appendable_payload()`: if `!*cleared && goal.trim().is_empty()` -> `Err(InvalidInput { field: "goal", reason: "must not be empty" })`.
   - `clear_goal(branch)`: validates `branch`, loads unhalted state inside `with_write_tx`, persists `EventDetail::Intent { goal: String::new(), cleared: true }` with `DEFAULT_GOAL_ACTOR` (`"human-cli"`).
2. **`Rationale { task, decision, reason }`:**
   - `validate()`: if `let Some(t) = task`, `validate_identifier("task", t)?`.
   - `raw_detail_bytes()`: adds `task.as_ref().map_or(0, String::len)`.
   - `zeroize_sensitive()`: zeroizes `task` (if `Some`), `decision`, `reason`.
3. **`FileDiff { task, path, .. }`:**
   - `validate()`: if `let Some(t) = task`, `validate_identifier("task", t)?`; `path` must be `1..=512` bytes (`MAX_ARTIFACT_PATH_BYTES`) without control characters (bounds `state.json` snapshot growth to `<= 64 * 512` bytes per task).
   - `raw_detail_bytes()`: adds `task.as_ref().map_or(0, String::len)`.
   - `zeroize_sensitive()`: zeroizes `task` (if `Some`), `path`, `summary`.
4. **`StateUpdate { task, status, evidence, note, artifacts }`:**
   - `validate()`:
     - `validate_identifier("task", task)?`.
     - Existing `Completed` <-> `evidence` biconditional unchanged (`Cancelled` + `Some(evidence)` -> `InvalidCompletionEvidence`).
     - If `*status == TaskStatus::Cancelled && note.as_deref().is_none_or(|n| n.trim().is_empty())` -> `Err(InvalidInput { field: "note", reason: "CANCELLED state_update requires a non-empty note explaining why" })`.
     - If `artifacts.len() > MAX_STATE_UPDATE_ARTIFACTS` (`32`) -> `Err(InvalidInput { field: "artifacts", reason: "exceeds maximum of 32 artifacts" })`.
     - For each `a` in `artifacts`: if `a.is_empty() || a.len() > MAX_ARTIFACT_PATH_BYTES || a.chars().any(char::is_control)` -> `Err(InvalidInput { field: "artifacts", reason: "each artifact must be 1..=512 bytes without control characters" })`.
   - `append_event()` blocking-gate check: extends `matches!(status, TaskStatus::Completed | TaskStatus::InProgress | TaskStatus::Pending | TaskStatus::Cancelled)` -> `ensure_no_blocking_gate(&state, task)?`.
   - `raw_detail_bytes()`: adds `artifacts.iter().fold(0usize, |acc, a| acc.saturating_add(a.len()))`.
   - `zeroize_sensitive()`: zeroizes each item in `artifacts`.
   - `RegexRedactor::sanitize_payload()`: redacts each item in `artifacts` in place.

### 4.2 State Transition Table (`reducer.rs`)

| Event | State Transition |
| :--- | :--- |
| `Intent { goal, cleared: true }` (or empty/whitespace `goal`) | `state.current_goal = None` |
| `Intent { goal, cleared: false }` (non-empty) | `state.current_goal = Some(goal.clone())` |
| `Rationale { task: Some(t), .. }` | Upsert `tasks[t]` (default `InProgress` if absent; never overwrites existing `status`); set `latest_rationale_seq = Some(seq)`, `last_updated_seq = seq` |
| `Rationale { task: None, .. }` | No task mutation (legacy behavior) |
| `FileDiff { task: Some(t), path, .. }` | Upsert `tasks[t]` (never overwrites existing `status`); append unique `path` to `modified_files` if `len < MAX_TASK_MODIFIED_FILES` (`64`); set `last_updated_seq = seq` |
| `FileDiff { task: None, .. }` | No task mutation (legacy behavior) |
| `StateUpdate { task, status: Cancelled, note, artifacts, .. }` | Set `status = Cancelled`, `completion_evidence = None`, `last_updated_seq = seq`; merge unique `artifacts` into `modified_files` up to `64` |
| `StateUpdate { task, status, artifacts, .. }` (other statuses) | Existing transition + merge unique `artifacts` into `modified_files` up to `64` |
| `HumanRequest { blocking: true, task, .. }` | Only flip `status` to `Blocked` when `!matches!(record.status, TaskStatus::Completed \| TaskStatus::Cancelled)` |

### 4.3 Projector & Windowing Mechanics (`projector/`)

- `task_priority_rank`: `Blocked(0) < Failed(1) < InProgress(2) < Pending(3) < Completed(4) < Cancelled(5)`. Both `Completed` and `Cancelled` tie-break by `task_recency_seq` descending, then task name ascending.
- `windowed_tasks(state, max_completed: Option<usize>) -> WindowedTasks<'_>`:
  - `visible: Vec<(&str, &TaskRecord)>`, `archived_completed: usize`, `archived_cancelled: usize`.
  - When `max_completed` is `None` (`arlog status --all`): returns all tasks (`archived_completed = 0`, `archived_cancelled = 0`).
  - When `max_completed` is `Some(limit)` (default dashboard & handoff): keeps all active tasks, newest `limit` (`5`) `Completed` tasks (`archived_completed` counts overflow), and archives all `Cancelled` tasks (`archived_cancelled` counts all `Cancelled` tasks).
- **Handoff (`handoff.rs`):**
  - Bump `RESERVE_TASKS` to `144` bytes to cover `tasks: []`, `tasks_omitted`, `completed_tasks_archived`, and `cancelled_tasks_archived`.
  - Reserve `archived_line.len() + cancelled_line.len()` inside `reserve_after_tasks` so output strictly stays `<= MAX_HANDOFF_BYTES` (`16,384`).
  - Emit `latest_rationale_seq: <seq>` in `format_task_entry` when `Some`.
  - Emit `task: "<task>"` in `delta_events` for `Rationale` and `FileDiff` when `Some`; emit `artifacts: [...]` (capped at `MAX_HANDOFF_MODIFIED_FILES`) for `StateUpdate` when non-empty; emit `cleared: true` for cleared `Intent`.
- **Dashboard (`dashboard.rs`):**
  - Emit `    Rationale: #{seq}` under task entry when `latest_rationale_seq` is `Some`.
  - Append footer line when `archived_cancelled > 0` (`... (N cancelled tasks archived; run 'arlog status --all' to view all)`).
- **Markdown (`markdown.rs`) & Tail (`format_event_line`):**
  - Render `latest rationale: #{seq}` in Markdown `### Tasks`, `Task` bullet on `Rationale` / `FileDiff` events, `Artifacts` bullet on `StateUpdate`, `_(cleared)_` on cleared `Intent`, and `task=...` / `cleared=true` in `format_event_line`.

---

## 5. Failure & Safety Matrix

| Adversarial Input / Fault | Detection Mechanism | Required Behavior | Max Resource Impact |
| :--- | :--- | :--- | :--- |
| `CANCELLED` without `note` or whitespace-only `note` | `EventDetail::validate` | Reject with `ArlogError::InvalidInput { field: "note", .. }` before write | O(n) scan of `note`, 0 disk writes |
| `CANCELLED` with `evidence: Some(...)` | `EventDetail::validate` | Reject with `ArlogError::InvalidCompletionEvidence` | O(1), 0 disk writes |
| Tier-1 agent cancels task with open blocking gate | `CommandService::append_event` -> `ensure_no_blocking_gate` | Reject with `ArlogError::TaskBlockedByHumanGate` | O(gates), 0 disk writes |
| `Intent { goal: "x", cleared: true }` | `EventDetail::validate` | Reject with `ArlogError::InvalidInput { field: "goal", .. }` | O(1), 0 disk writes |
| `artifacts` with >32 entries or >512 B entry or control char | `EventDetail::validate` (before persistence) | Reject with `ArlogError::InvalidInput { field: "artifacts", .. }` | Bounded by `MAX_RAW_INPUT_BYTES` |
| Secret token embedded in `StateUpdate.artifacts` | `RegexRedactor::sanitize_payload` | Redacted pre-storage + zeroized on drop | Single regex pass per artifact |
| 1,000 `FileDiff` events targeting one task | `reducer.rs` cap `MAX_TASK_MODIFIED_FILES = 64` | Materialized `modified_files` capped at 64 unique entries | <= 64 strings per task in `state.json` |
| 10,000 `CANCELLED` tasks in compact handoff | `windowed_tasks` + `RESERVE_TASKS` accounting | Archived to 1-line `cancelled_tasks_archived: 10000`, total `<= 16,384 B` | Strictly `<= 16,384 B` output |
| `arlog goal` with both text & `--clear` or neither | Clap `conflicts_with` / `required_unless_present` | Exit code `2` (usage error) | 0 disk writes |
| `arlog goal --clear` on halted branch | `load_unhalted_state` | Reject with `ArlogError::BranchHalted` (`exit 3`) | 0 disk writes |
| Legacy v1 `events.jsonl` lacking `cleared`, `task`, `artifacts` | `#[serde(default, skip_serializing_if = ...)]` | Deserializes cleanly & verifies exact v1 BLAKE3 hash | Zero migration cost |

---

## 6. Falsifiable Acceptance Oracles

1. **O1 (Cancelled Validation):** `StateUpdate(Cancelled)` with `note: None` or `note: Some("   ")` fails with `InvalidInput { field: "note", .. }`; with `evidence: Some(...)` fails with `InvalidCompletionEvidence`; with valid `note` and `evidence: None` succeeds.
2. **O2 (Cancelled Blocking-Gate Guard):** Opening a blocking `AUTHORIZE` gate on task `t` and submitting `StateUpdate(Cancelled)` for `t` fails with `TaskBlockedByHumanGate`; after Tier-2 approval, `StateUpdate(Cancelled)` succeeds and clears any prior `completion_evidence`.
3. **O3 (Cancelled Windowing & Handoff Ceiling):** With 1 active task, 7 `COMPLETED` tasks, and 10 `CANCELLED` tasks, default dashboard and handoff omit all 10 `CANCELLED` tasks, emit `cancelled_tasks_archived: 10` (handoff) and archived footer (dashboard), keep handoff `<= 16,384 B`, while `arlog status --all` and `arlog report` list all 10 `CANCELLED` tasks sorted after `COMPLETED`.
4. **O4 (`Rationale.task` & `FileDiff.task` Wiring):** Appending `Rationale { task: Some("t1"), .. }` sets `tasks["t1"].latest_rationale_seq = Some(seq)` without mutating an existing task's status (e.g., `Pending` stays `Pending`, `Completed` stays `Completed`); appending `FileDiff { task: Some("t1"), path: "src/a.rs", .. }` twice deduplicates `modified_files` to `["src/a.rs"]`; appending 80 distinct paths caps `modified_files.len()` at `64`.
5. **O5 (`StateUpdate.artifacts` Bounds, Wiring & Redaction):** Valid `artifacts` merge uniquely into `modified_files` (up to `64`) and redact embedded secret tokens (`sk-ant-...`) pre-storage; >32 entries, empty entry, control char, or >512 B entry fail with `InvalidInput { field: "artifacts", .. }`.
6. **O6 (`arlog goal --clear` Lifecycle & CLI):** Setting a goal sets `current_goal = Some(...)`; running `arlog goal --clear` appends `Intent { goal: "", cleared: true }`, sets `current_goal = None`, renders `goal: null` (handoff) / `Goal    : (none)` (dashboard) / `_(cleared)_` (Markdown), and replays identically; running `arlog goal --clear` when already cleared succeeds idempotently; passing both text & `--clear` or neither exits with code `2`; running on a halted branch exits with code `3`.
7. **O7 (MCP Wire Contract):** `arlog_append_event` accepts `rationale` with optional `task`, `file_diff` with optional `task`, and `state_update` with `status: "CANCELLED"` and optional `artifacts`, while still rejecting unknown fields (`-32602`).
8. **O8 (v1 BLAKE3 Hash-Chain Backward Compatibility):** Serialized legacy v1 JSON events (`Intent`, `Rationale`, `FileDiff`, `StateUpdate` without new keys) deserialize cleanly, re-serialize byte-identically without emitting `cleared`, `task`, or `artifacts`, and verify with identical BLAKE3 hashes.
