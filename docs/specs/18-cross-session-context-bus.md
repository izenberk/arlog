# Technical Specification — Slice 18: Cross-Session Context Bus

## 1. Metadata & Ownership Mode

- **Slice:** `18-cross-session-context-bus` (`v1.3` Phase 1 of 2)
- **Status:** `LOCKED` (approved under user full-auto authorization)
- **Owner Mode:** `agent-delegated`
- **Linked Brief / ADR:** `docs/briefs/18-cross-session-context-bus.md`, `docs/adr/0006-v1-3-orchestration-roadmap.md`
- **Target Paths:** `src/error.rs`, `src/core/domain/{bounds,event,state,reducer}.rs`, `src/core/ports/outbound.rs`, `src/core/services/{command,query,diagnostics/audit}.rs`, `src/adapters/outbound/{redactor,projector/{mod,handoff,dashboard,task_handoff}}.rs`, `src/adapters/inbound/{cli/{args,handlers,skill,mod},mcp/{protocol,tools}}.rs`, `skills/arlog-ops/{SKILL.md,references/cli.md}`, `tests/cross_session_context_bus.rs`

## 2. Scope & Explicit Non-Goals

- **In Scope:**
  1. Task-scoped compact handoff packet (`arlog_get_state(task, max_bytes)` & `arlog status --task <TASK> [--max-bytes <N>]`) with deterministic UTF-8-safe priority packing (`512..=8,192` B, default `2,048` B) and structured JSON `TaskContextPacket`.
  2. Structured task context pointers (`spec_path`, `context_files`, `depends_on`) + bounded `latest_rationale_summary` (`<= 256` B) materialized in `TaskRecord` for O(1) read-path handoffs.
  3. Single-writer task claim & audited reclaim (`TaskClaimAction::{Claim, Release, Reclaim { reason }}`), default anti-swarm cap of `1` active mutating claim per branch, auto-release on `COMPLETED`/`CANCELLED`, fail-closed `SecurityAudit` (`TaskClaimViolation`) on conflicts/unauthorized mutations, and visible `TaskReclaimRecord` + audit digest flag (`FORCED_CLAIM_RECLAIM`) on forced takeovers.
  4. Tier-2 CLI `arlog claim <TASK> [--release | --reclaim --reason <TEXT>] [--actor <NAME>]`.
  5. Slim bundled `arlog-ops` MCP skill (`skills/arlog-ops/SKILL.md <= 8,192` B) + split companion CLI reference (`skills/arlog-ops/references/cli.md <= 16,384` B) via `arlog skill print [--cli-ref]` and atomic symlink-safe `arlog skill install`.
- **Non-Goals:** Orchestration modes (`human_manual`/`master_supervised`/`master_autonomous`), Step Contract (`SPEC_LOCKED -> IMPLEMENTED -> AUDITED -> COMPLETED`), MCP `--role` flags, `max_audit_rounds = 3` (all Slice 19); cross-branch aggregation (reuses existing `arlog_get_branch_state`); cross-machine sync (`v2.0`); zero new crates in `Cargo.toml`.

## 3. Public Contracts & Constants

### 3.1 Compile-Time Bounds (`src/core/domain/bounds.rs`)
```rust
pub const DEFAULT_TASK_HANDOFF_BYTES: usize = 2_048;
pub const MIN_TASK_HANDOFF_BYTES: usize = 512;
pub const MAX_TASK_HANDOFF_BYTES: usize = 8_192;
pub const MAX_TASK_CONTEXT_FILES: usize = 16;
pub const MAX_TASK_DEPENDS_ON: usize = 8;
pub const MAX_RECLAIM_REASON_BYTES: usize = 1_024;
pub const MAX_ACTIVE_CLAIMS_PER_BRANCH: usize = 1;
pub const MAX_EMBEDDED_CORE_SKILL_BYTES: usize = 8_192;
pub const MAX_EMBEDDED_CLI_REF_BYTES: usize = 16_384;
```

### 3.2 Domain Types (`src/core/domain/{event,state}.rs`)
- Extend `SecurityViolation` with `TaskClaimViolation` (serialized `TASK_CLAIM_VIOLATION`).
- New additive claim action on `EventDetail::StateUpdate`:
  ```rust
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  #[serde(tag = "action", rename_all = "snake_case")]
  pub enum TaskClaimAction {
      Claim,
      Release,
      Reclaim { reason: String },
  }
  ```
- Extend `EventDetail::StateUpdate` with strictly additive `#[serde(default, skip_serializing_if = "...")]` fields:
  - `spec_path: Option<String>`
  - `context_files: Vec<String>`
  - `depends_on: Vec<String>`
  - `claim: Option<TaskClaimAction>`
- Extend `TaskRecord` with strictly additive `#[serde(default, skip_serializing_if = "...")]` fields:
  - `latest_rationale_summary: Option<String>` (UTF-8 truncated to `<= 256` B via `truncate_utf8_summary`)
  - `spec_path: Option<String>`
  - `context_files: Vec<String>` (deduplicated, cap `16`)
  - `depends_on: Vec<String>` (deduplicated, cap `8`)
  - `claim: Option<TaskClaim>` (`{ actor: String, session_id: String, claimed_seq: u64 }`)
  - `last_reclaim: Option<TaskReclaimRecord>` (`{ seq: u64, from_actor: String, to_actor: String, reason: String }`)
- New read-only JSON view `TaskContextPacket` (in `src/core/domain/state.rs`) carrying: `schema_version`, `session_id`, `parent_session`, `branch`, `last_seq`, `last_hash`, `halted`, `halt_reason`, `current_goal`, `task`, `record: TaskRecord`, `dependencies: Vec<TaskDependencyStatus>` (`{ task, status: Option<TaskStatus> }`), `pending_gates: Vec<PendingHumanGate>` (filtered to target task), `security_alerts: BTreeMap<SecurityViolation, SaeRateWindow>`, `decisions: Vec<RecordedDecision>` (active non-superseded Tier-2 or task-relevant decisions).

### 3.3 Typed Errors (`src/error.rs` & `McpToolErrorCode`)
- `ArlogError::TaskNotFound { task: String }` → `TASK_NOT_FOUND` (exit `1`)
- `ArlogError::TaskClaimConflict { task: String, holder: String, attempted_actor: String }` → `TASK_CLAIM_CONFLICT` (exit `1`)
- `ArlogError::ActiveClaimLimitExceeded { active_task: String, active_holder: String, attempted_task: String }` → `ACTIVE_CLAIM_LIMIT_EXCEEDED` (exit `1`)
- `ArlogError::UnauthorizedTaskMutation { task: String, holder: String, attempted_actor: String }` → `UNAUTHORIZED_TASK_MUTATION` (exit `1`)
- Every new error maps to a structured MCP `{ code, message, remediation }` (`remediation <= 256` B).

### 3.4 Trait & Service Signatures
- `Projector` (`src/core/ports/outbound.rs`):
  `fn to_task_handoff(&self, state: &SessionState, task: &str, max_bytes: usize) -> Result<String, ArlogError>;` (implemented for `&T`, `Arc<T>`, and `StandardProjector`).
- `QueryService`:
  - `pub fn get_task_handoff(&self, branch: &str, task: &str, max_bytes: usize) -> Result<String, ArlogError>`
  - `pub fn get_task_context(&self, branch: &str, task: &str) -> Result<TaskContextPacket, ArlogError>`
- `CommandService`:
  - Enforce claim exclusivity inside `append_event_with_model` before persisting `StateUpdate`, `FileDiff { task: Some(_) }`, and `Rationale { task: Some(_) }`.
  - Add `pub fn manage_task_claim(&self, branch: &str, actor: &str, caller_tier: AuthorityTier, task: &str, action: TaskClaimAction) -> Result<Event, ArlogError>` (used by CLI `arlog claim`).
- `AuditDigest` (`src/core/services/diagnostics/audit.rs`):
  - Emit `HIGH` risk flag `TASK_CLAIM_VIOLATION` when `SecurityViolation::TaskClaimViolation` is present.
  - Emit `MEDIUM` risk flag `FORCED_CLAIM_RECLAIM` when any task carries `last_reclaim.is_some()`.

## 4. Data Layout & Execution Mechanics

### 4.1 Validation & Redaction
- Validate before allocation/persistence in `EventDetail::validate()`:
  - `spec_path`: non-empty, `<= 512` B, no control chars.
  - `context_files`: len `<= 16`, each non-empty, `<= 512` B, no control chars.
  - `depends_on`: len `<= 8`, each passes `validate_identifier("depends_on", dep)`, and `dep != task`.
  - `TaskClaimAction::Reclaim { reason }`: trimmed non-empty, `<= 1,024` B, no control chars.
- `Redactor::sanitize_payload` MUST sanitize `spec_path`, every entry of `context_files`, and `TaskClaimAction::Reclaim { reason }` in place using `Zeroizing<String>`.

### 4.2 Claim State Machine (`Current State + Action -> Outcome`)
| Current Claim State | Caller + Action | Outcome |
| :--- | :--- | :--- |
| Unclaimed, 0 active branch claims | Any non-terminal `Claim` | Persist; `claim = Some(caller)` |
| Claimed by `A` on `T` | `A` + `Claim` on `T` (non-terminal) | Idempotent refresh `claimed_seq` |
| Claimed by `A` on `T` | `B != A` + `Claim` on `T` | Reject `TaskClaimConflict` + SAE `TaskClaimViolation` |
| Claimed by `A` on `T1` | Any actor + `Claim` on `T2 != T1` | Reject `ActiveClaimLimitExceeded` + SAE `TaskClaimViolation` |
| Claimed by `A` on `T` | Tier-1 `B != A` + `StateUpdate`/`FileDiff`/`Rationale` on `T` (no `Reclaim`) | Reject `UnauthorizedTaskMutation` + SAE `TaskClaimViolation` |
| Claimed by `A` on `T` | `A` or Tier-2 `HumanCli` + `Release` on `T` | Persist; `claim = None` |
| Claimed by `A` on `T` | Tier-1 `B != A` + `Release` on `T` | Reject `UnauthorizedTaskMutation` + SAE `TaskClaimViolation` |
| Claimed by `A` on `T` (or another `T1`) | Any caller + `Reclaim { reason }` on non-terminal `T` | If another task `T1 != T` holds a claim, reject `ActiveClaimLimitExceeded` + SAE `TaskClaimViolation`; if `T` is claimed by `A`, transfer `claim = Some(caller)` & record `last_reclaim = Some({ seq, from: A, to: caller, reason })`; if `T` is unclaimed, acquire `claim = Some(caller)` & record `last_reclaim` with `from: "(unclaimed)"`. |
| Claimed on `T` | Authorized `StateUpdate(Completed \| Cancelled)` on `T` | Persist; auto-release `claim = None` |
| Terminal `T` (`Completed`/`Cancelled`) | `Claim` or `Reclaim` on `T` | Reject `InvalidInput` (cannot claim terminal task) |

### 4.3 Task-Scoped Handoff Priority Packing (`task_handoff.rs`)
- Input `max_bytes` validated in `512..=8,192` before rendering (default `2,048`).
- Missing `task` returns `Err(ArlogError::TaskNotFound { task })` (zero fallback to full branch).
- Packing order (strict byte check `out.len() + chunk.len() <= max_bytes`, UTF-8-safe):
  1. **Tier 0 (Mandatory minimal header, always fits `<= 512` B):** `schema_version`, `session`, `branch`, `task`, `status`, `halted` (+ truncated `halt_reason` if halted), `claim` (`actor`/`session`/`seq` or `null`), `last_reclaim` (if present).
  2. **Tier 1 (Safety-critical):** task-filtered `pending_gates` (blocking first) + active `security_alerts` (including `TASK_CLAIM_VIOLATION`).
  3. **Tier 2 (Task action context):** `goal`, `spec_path`, `context_files` (with `_omitted`), `depends_on` (each paired with resolved `COMPLETED`/`IN_PROGRESS`/`UNRESOLVED` status), `latest_proof` summary, `latest_rationale` (`seq` + truncated summary).
  4. **Tier 3 (Supporting context, dropped first under tight budget):** active relevant `decisions` (Tier-2 or task-linked), `modified_files` (with `_omitted`), `last_error`.
- Both branch-wide `handoff.rs` and `dashboard.rs` also render `claim` holder and `last_reclaim` audit line for claimed/reclaimed tasks so Master and Human always see ownership and forced takeovers.

### 4.4 Slim Skill & CLI/MCP Surface
- `skills/arlog-ops/SKILL.md` (`<= 8,192` B): core MCP rules, verification/stale-proof gate, task-scoped handoff & claim/reclaim rules, compact Tier-2 CLI escalation summary (`arlog allowlist`, `arlog session new`, `arlog unhalt`, `arlog claim`, `arlog skill print --cli-ref`).
- `skills/arlog-ops/references/cli.md` (`<= 16,384` B): complete CLI command, flag, and exit code reference.
- `arlog skill print [--cli-ref]`; `arlog skill install` writes both `SKILL.md` and `references/cli.md` atomically with strict symlink/non-dir/non-file checks on all 4 paths.
- MCP `arlog_get_state` accepts optional `task` and `max_bytes` (`max_bytes` without `task` or with `format: "json"` rejected with `InvalidInput`); works in `--read-only` mode. Total MCP tools remain `11` (`6` read-only).

## 5. Failure & Safety Matrix

| Adversarial Input / Fault | Detection Mechanism | Required Behavior | Max Resource Impact |
| :--- | :--- | :--- | :--- |
| Unknown `task` on `arlog_get_state(task)` / `status --task` | `state.tasks.get(task)` is `None` | Return `TaskNotFound` (`TASK_NOT_FOUND`); never dump full branch | O(1) lookup, 0 disk writes |
| `max_bytes < 512` or `> 8,192`, or `max_bytes` without `task` | Pre-render bounds validation | Reject `InvalidInput` before allocating buffer | 0 bytes allocated |
| `context_files.len() > 16`, `depends_on.len() > 8`, path `> 512` B, control chars, or `dep == task` | `EventDetail::validate()` | Fail-closed `InvalidInput` before lock/persist | Bounded by `MAX_EVENT_BYTES` |
| Second concurrent claim on same branch (anti-swarm) | Active claim scan under `LOCK_EX` | Reject `ActiveClaimLimitExceeded` + append SAE `TaskClaimViolation` | 1 bounded audit event (SAE-capped) |
| Worker `B` mutates/releases `A`'s claimed task | Holder check under `LOCK_EX` | Reject `UnauthorizedTaskMutation` + append SAE `TaskClaimViolation` | 1 bounded audit event (SAE-capped) |
| Forced reclaim with empty/whitespace or `> 1,024` B reason | `EventDetail::validate()` | Reject `InvalidInput` | 0 disk writes |
| Secret pasted in `spec_path`, `context_files`, or `reclaim.reason` | `Redactor::sanitize_payload` | Redacted + zeroized in RAM before hash/persist | Zero unredacted bytes on disk |
| `arlog skill install` with symlink at `references/` or `references/cli.md` | `fs::symlink_metadata` pre/post checks | Fail-closed `InvalidInput` even with `--force` | Zero target file mutation |
| Tight `512` B budget with huge goal/files/gates | Priority-tiered byte-checked packer | Always `<= 512` B, valid UTF-8, preserves header/gates/alerts | `<= max_bytes` string |
| Legacy `v1.0–v1.2` JSONL/snapshot missing new fields | `#[serde(default)]` + `skip_serializing_if` | Deserializes cleanly; BLAKE3 chain hashes identical | Zero migration cost |

## 6. Falsifiable Acceptance Oracles

1. **O1 (Task-Scoped Budget & Priority):** With 10 completed tasks + large goal + blocking gate + security alert + 16 context files + 8 deps, `arlog_get_state(task, max_bytes: 2048)` and `max_bytes: 512` return valid UTF-8 YAML strictly `<= max_bytes`, containing `task`, `status`, `claim`, blocking gate, and security alert while excluding all unrelated tasks.
2. **O2 (Task-Scoped JSON & Fail-Closed Unknown Task):** `arlog_get_state(task: "missing")` returns `TASK_NOT_FOUND` (no branch dump); `arlog_get_state(task, format: "json")` returns structured `TaskContextPacket` with resolved dependency statuses (`COMPLETED` / `IN_PROGRESS` / `UNRESOLVED`); `max_bytes` outside `512..=8192` or without `task` fails with `INVALID_INPUT`; works identically under `arlog mcp --read-only`.
3. **O3 (Structured Context Pointers & Bounds):** `StateUpdate` persists `spec_path`, deduplicated `context_files` (cap `16`), and `depends_on` (cap `8`), materializing them into `TaskRecord` and `latest_rationale_summary` (`<= 256` B). Self-dependency (`dep == task`), `17` context files, `9` deps, `513`-byte path, or control characters fail closed with `InvalidInput`.
4. **O4 (Single-Writer Claim & Anti-Swarm Enforcement):** Actor `worker-a` claims `task-1`; re-claiming `task-1` by `worker-a` succeeds idempotently. Actor `worker-b` claiming `task-1` fails with `TaskClaimConflict` + persisted `SecurityViolation::TaskClaimViolation`. Any actor claiming `task-2` while `task-1` is claimed fails with `ActiveClaimLimitExceeded` + `TaskClaimViolation`.
5. **O5 (Unauthorized Mutation Guard & Auto-Release):** While `worker-a` holds `task-1`, `worker-b` attempting `StateUpdate`, `FileDiff`, `Rationale`, or `Release` on `task-1` fails with `UnauthorizedTaskMutation` + `TaskClaimViolation` surfaced in both Master handoff, Human dashboard, and `arlog_get_audit_digest` (`TASK_CLAIM_VIOLATION`). Completing or cancelling `task-1` by `worker-a` automatically releases the claim so `task-2` can be claimed.
6. **O6 (Audited Forced Reclaim & Secret Redaction):** `Reclaim` with empty reason fails closed; `Reclaim { reason: "worker-a crashed with token ghp_..." }` transfers ownership atomically, redacts the secret before storage, records `last_reclaim`, surfaces it in task handoff, branch handoff, Human dashboard, and `arlog_get_audit_digest` (`FORCED_CLAIM_RECLAIM`), and works via both MCP and CLI `arlog claim`.
7. **O7 (Slim Skill & Symlink-Safe Install):** `EMBEDDED_ARLOG_OPS_SKILL.len() <= 8_192`, `EMBEDDED_ARLOG_CLI_REF.len() <= 16_384`; `arlog skill print` vs `arlog skill print --cli-ref` emit respective docs; `arlog skill install --dir <tmp>` installs both `SKILL.md` and `references/cli.md` and rejects symlinks at `references/` or `references/cli.md` even with `--force`.
8. **O8 (v1.0–v1.2 Compatibility & Quality Gate):** Legacy v1.2 JSONL + `state.json` (without new fields) verify with zero hash mismatch; `cargo fmt --all -- --check && cargo clippy --all-targets --all-features -- -D warnings && cargo test --all-targets` passes 100% with `#![forbid(unsafe_code)]`, zero forbidden imports in `src/core/`, and unchanged `Cargo.toml`.
