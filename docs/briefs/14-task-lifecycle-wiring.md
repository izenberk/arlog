# Requirements Brief: 14 — Task Lifecycle & Schema Wiring

**Status:** LOCKED  
**Slice:** `14-task-lifecycle-wiring`  
**Architecture Reference:** `docs/BLUEPRINT.md`, `docs/DOGFOOD_GUIDELINE.md`

---

## 1. Problem & Success Criteria

Dogfooding `arlog` across two real repositories (111 events) exposed three P1 lifecycle and schema-wiring gaps: (1) tasks created early in a session that are later abandoned or superseded by a roadmap pivot have no terminal non-completed status, leaving stale `PENDING` entries permanently at the top of `status` and `status --handoff`; (2) `TaskRecord`'s `latest_rationale_seq` and `modified_files` fields are 100% dead across all 22 observed tasks because `rationale` and `file_diff` events carry no optional `task` association and the state reducer ignores them, forcing agents to stuff spec/file paths into free-text `state_update.note`; (3) once set via `arlog goal`, `current_goal` can never be cleared when work finishes or shifts, leaving stale goals displayed across later sessions and releases.

Success is observable when agents and operators can transition abandoned or superseded tasks to a terminal `CANCELLED` status with a mandatory explanatory note (and zero completion evidence, strictly blocked if an open blocking human gate exists), `CANCELLED` tasks leave the default active queue in both the Human Control Dashboard and compact YAML handoff (replaced by a concise archived count while remaining visible in `arlog status --all` and `arlog report`), optional `task` fields on `rationale` and `file_diff` events plus optional `artifacts` paths on `state_update` wire cleanly into `TaskRecord.latest_rationale_seq` and bounded deduplicated `TaskRecord.modified_files`, `arlog goal --clear` appends an explicit cleared-intent event that resets `current_goal` to empty/null, and all legacy v1 ledgers verify and replay with 100% BLAKE3 hash-chain backward compatibility.

## 2. Explicit Non-Goals

- Git repository provenance (`git_head` or `GitStateBinding` working-tree digest and stale-proof invalidation) — deliberately deferred to Slice 15 so full deterministic `GitStateBinding` lands cleanly without throwaway `git_head` fields.
- Ergonomic allowlist CLI helpers, `arlog init --preset`, `arlog session new` rollover, or `ARLOG_ACTOR` — deferred to Slice 16.
- Filtered `arlog tail`, `arlog stats`, `arlog mcp --read-only`, or cross-model audit digest tools — deferred to Slice 17.
- Rewriting or breaking existing v1 `events.jsonl` BLAKE3 event hashes, legacy `state.json` snapshots, or existing `arlog_*` MCP tool names and schemas.

## 3. Actors & Trust Model

- **Tier-2 Human Operator (CLI):** Runs `arlog goal "<TEXT>"` or `arlog goal --clear` to manage branch goal state, inspects `arlog status` / `arlog status --all` / `arlog report`, and resolves blocking human gates.
- **Tier-1 AI Agent (MCP):** Appends `rationale`, `file_diff`, and `state_update` events (including `CANCELLED` status and optional `task` / `artifacts` fields); cannot bypass open blocking human gates by cancelling a gated task, cannot attach completion evidence to `CANCELLED`, and cannot clear or set Tier-2 goals via MCP.
- **Untrusted Inputs:** All task identifiers, file/artifact paths, cancellation notes, and rationale text are untrusted; identifiers and paths are bounded and stripped of control characters, free-text fields and artifact strings undergo pre-storage secret redaction, and all projected views apply ANSI/YAML/Markdown anti-spoofing sanitization.

## 4. Core Invariants & Hard Bounds

1. **Terminal Non-Completed Cancellation Invariant:** Transitioning a task to `CANCELLED` requires a non-empty, non-whitespace `note` explaining why, strictly forbids `completion_evidence`, and is rejected if any unresolved blocking human gate targets that task. Applying `CANCELLED` clears any prior `completion_evidence` on the task record and leaves `CANCELLED` terminal against subsequent blocking-gate auto-status flips.
2. **Active Queue & Windowing Invariant:** In default dashboard and compact YAML handoff projections, `CANCELLED` tasks are excluded from the active task list (sorted lowest priority, newest-first in full views) and summarized via a single archived counter (`cancelled_tasks_archived` in handoff; footer note in dashboard) while remaining strictly under the `16,384`-byte handoff ceiling. `arlog status --all` and `arlog report` render all tasks including `CANCELLED`.
3. **Bounded Schema Wiring Invariants:**
   - Optional `task` on `rationale` and `file_diff` must satisfy identifier bounds (`1..=128` bytes, no control characters) when present. Applying a task-linked `rationale` updates `latest_rationale_seq` and `last_updated_seq` without altering an existing task's status; applying a task-linked `file_diff` appends its `path` to `modified_files` with deduplication.
   - Optional `artifacts` list on `state_update` accepts at most `32` entries per event, each `1..=512` bytes with no control characters, redacted pre-storage and merged into `modified_files` with deduplication.
   - `TaskRecord.modified_files` is hard-capped at `64` unique entries per task across all replayed events to prevent unbounded snapshot growth.
4. **Explicit Goal Clearing Invariant:** Clearing a goal records a dedicated cleared-intent ledger event (`goal` empty, `cleared` true) that resets `current_goal` to absent (`None`) in state and renders as `(none)` in dashboard/Markdown and `null` in handoff. A cleared-intent event carrying non-empty `goal` text is rejected as invalid; a non-cleared intent event still requires non-empty goal text on append.
5. **100% v1 Hash-Chain Backward Compatibility:** Every new field (`cleared` on intent, `task` on rationale and file_diff, `artifacts` on state_update) defaults cleanly on deserialization and is omitted from JSON serialization when unset/empty/false so all legacy v1 events retain byte-identical canonical JSON and identical BLAKE3 hashes.

## 5. Failure & Edge-Case Policy

- **`CANCELLED` with missing/whitespace note:** Reject before persistence with `InvalidInput` on field `note`.
- **`CANCELLED` with completion evidence:** Reject before persistence with `InvalidCompletionEvidence`.
- **`CANCELLED` on a task with an open blocking human gate:** Reject before persistence with `TaskBlockedByHumanGate`.
- **Oversized or malformed `task` / `artifacts`:** Control characters, empty strings, paths exceeding `512` bytes, or more than `32` artifacts in one `state_update` reject before persistence with `InvalidInput`; aggregate raw payload exceeding pre-redaction ceiling triggers `PayloadLimitExceeded` with a rate-limited security audit event.
- **More than `64` unique files across a task's history:** Additional unique paths beyond `64` are ignored in the materialized `TaskRecord.modified_files` projection (the underlying events remain durably recorded in `events.jsonl`).
- **Invalid `arlog goal` CLI flags:** Passing both goal text and `--clear`, or neither, exits immediately with usage error (`exit 2`). Running `arlog goal --clear` when `current_goal` is already absent succeeds idempotently and records the audit event; running on a halted branch fails closed with `BranchHalted`.

## 6. Open Risks / Deferred Decisions

- Full `GitStateBinding` (`head_sha` + deterministic `working_tree_digest` + stale-proof rejection) — `DEFERRED` to Slice 15 so git provenance is built once at full v1.2 fidelity rather than adding a temporary `git_head` field.
- Re-opening a `CANCELLED` task via a subsequent `IN_PROGRESS` or `PENDING` `state_update` remains permitted (same append-only flexibility as other statuses) — `ACCEPTED`.

## 7. Settled Trade-Off Decisions

| Decision | Chosen Option | Rejected Alternative(s) | Cost Accepted |
| :--- | :--- | :--- | :--- |
| **Default visibility of `CANCELLED` tasks** | Archive all `CANCELLED` tasks out of default `status` and `status --handoff` (with a 1-line count), showing them in `status --all`, `report`, and recent `delta_events` | Keep newest 5 `CANCELLED` tasks inline in handoff like `COMPLETED` | Operators must pass `arlog status --all` (or check `delta_events` / `report`) to list historical cancelled task names, in exchange for immediately decluttering active queues and conserving handoff byte budget |
| **Blocking gate guard on `CANCELLED`** | Forbid transitioning a task to `CANCELLED` while a blocking human gate is unresolved on that task | Allow Tier-1 agents to cancel gated tasks freely | Requires human gate resolution before cancelling a gated task, preventing Tier-1 agents from evading blocking authorization/escalation gates via unilateral cancellation |
| **Goal clear representation** | Additive `cleared: bool` flag (omitted when `false`) on `Intent` paired with empty `goal` string | Overloading `Intent { goal: "" }` with no explicit flag, or adding a brand-new `EventDetail` variant | Adds one serde-defaulted boolean field to `Intent`, in exchange for unmistakable on-disk audit clarity (`"cleared": true`), zero new event types, and 100% v1 hash parity for normal goals |
| **Materialized `modified_files` cap** | Hard-cap `TaskRecord.modified_files` at `64` unique paths in insertion order | Unbounded `Vec<String>` growing with every `file_diff` / `state_update` | Tasks touching >64 files truncate further paths from the snapshot summary (full history remains in `events.jsonl`), guaranteeing bounded `state.json` size and fast snapshot writes |
| **Artifact path redaction** | Redact `state_update.artifacts` entries pre-storage while preserving `file_diff.path` (existing v1 contract) | Skip redaction on `artifacts`, or break existing `file_diff.path` preservation test | A custom redaction pattern matching a filename could mask an `artifacts` entry, in exchange for defense-in-depth against accidental URL credentials/tokens in agent-supplied artifact lists |
