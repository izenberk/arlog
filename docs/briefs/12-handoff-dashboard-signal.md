# Requirements Brief: 12 — Handoff & Dashboard Signal Upgrade

**Status:** LOCKED  
**Slice:** `12-handoff-dashboard-signal`  
**Architecture Reference:** `docs/BLUEPRINT.md`, `docs/DOGFOOD_GUIDELINE.md`

---

## 1. Problem & Success Criteria

Dogfooding `arlog v1.1.2` on `../web-rust` (84 events, 19 tasks across 45 hours) exposed four immediate signal-density defects: (1) all historical `COMPLETED` tasks are emitted unconditionally in `status --handoff` (already 46.6% of handoff bytes at 19 tasks) and `arlog status`; (2) every `Proof` increments `attempts`, displaying `attempts: 6` on zero-failure multi-gate tasks; (3) `decisions:` omits decision text in both `handoff` and `dashboard`; (4) 100% of `rationale.reason` and 44% of `state_update.note` entries truncate at 256 B in `handoff`, while stale `session.md` files go unnoticed in `arlog status`.

Success is observable when `status --handoff` and `arlog status` window completed tasks to the 5 most recently updated completed tasks (with a rollup count and `arlog status --all` escape hatch), display separate proof and failure counts, surface bounded decision summaries directly in `decisions:`, allow up to 512 B for `handoff` delta prose fields under the strict 16 KiB ceiling, warn when `session.md` lags the branch tip in CLI dashboard output, and remain 100% backward-compatible with existing v1 `state.json` and `events.jsonl` ledgers.

## 2. Explicit Non-Goals

- Multi-command proof suites or multi-proof completion evidence (`proof_suites`, `CompletionEvidence::ProofSet`) — deferred to Slice 13.
- `TaskStatus::Cancelled`, linking `rationale` to `task`, or `session new` rollover — deferred to Slices 14–15.
- Mutating or auto-regenerating `session.md` during `arlog status` — `status` remains strictly read-only.
- Breaking changes to `Projector` trait signatures, `events.jsonl` wire format, BLAKE3 hashes, or MCP JSON-RPC schemas.

## 3. Actors & Trust Model

- **Human Operator & AI Agents:** Consume `arlog status`, `arlog status --all`, `arlog status --handoff`, and MCP `arlog_get_state`.
- **Untrusted Inputs:** Decision text, task names, notes, rationales, and existing on-disk `session.md` files are treated as untrusted; all rendered text passes through ANSI/C1/BiDi sanitization and bounded reads/caps.

## 4. Core Invariants & Hard Bounds

1. **Completed-Task Window:** Both compact handoff and default CLI dashboard retain **all** active tasks (`BLOCKED`, `FAILED`, `IN_PROGRESS`, `PENDING`) plus at most `5` most recent `COMPLETED` tasks (ordered newest-first by last update sequence, falling back to `latest_proof_seq` for legacy v1 state snapshots, then lexicographic name).
2. **Archived Rollup & Escape Hatch:** Whenever completed tasks are windowed out, emit exact archived counts (`completed_tasks_archived: <N>` in handoff; plain-ASCII rollup hint in dashboard). `arlog status --all` disables completed-task windowing for dashboard rendering.
3. **Proof vs. Failure Semantics:** Retain existing persisted `attempts` count for v1 compatibility, add `failed_proofs` (incremented only on `RED` or non-zero exit proofs) and `last_updated_seq`, and render total proofs alongside failed proofs unambiguously (`proofs` + `failed_proofs` in handoff; `Proofs : N (M failed)` in dashboard).
4. **Decision Summary Bound:** Persist at most `256` UTF-8 bytes of sanitized decision summary on each recorded decision; render it in `decisions:` across handoff and dashboard.
5. **Handoff Delta Prose Cap & Hard Ceiling:** Raise `handoff` `delta_events` prose single-line cap from `256` B to `512` B while strictly preserving the `16,384` B total handoff hard ceiling.
6. **Bounded Stale `session.md` Check:** CLI `arlog status` (dashboard mode only) inspects at most the first `1,024` bytes of regular-file `session.md` (ignoring symlinks) and prints a stale notice only when `session.md` exists and lags `state.last_seq`.
7. **v1 Backward Compatibility & Hexagonal Purity:** Existing v1 `state.json` files deserialize cleanly via defaults; `src/core/` retains zero OS/adapter imports and zero `unsafe`.

## 5. Failure & Edge-Case Policy

- **Legacy v1 `state.json` missing new fields:** Deserialize with `failed_proofs = 0`, `last_updated_seq = 0`, `summary = None`; completed-task recency falls back to `latest_proof_seq`, and missing summaries omit cleanly.
- **Symlink, unreadable, or corrupt `session.md`:** Never fail `arlog status` or follow symlinks outside the branch; unreadable/symlink files produce no panic and fail safe.
- **Flag conflicts:** `arlog status --all` combined with `--handoff`, `--markdown`, or `--json` is rejected with `exit 2`.
- **Extreme task/gate/decision counts:** Total handoff output never exceeds `16,384` bytes; accounting across kept + budget-omitted + archived completed tasks remains exact.

## 6. Open Risks / Deferred Decisions

- Legacy `state.json` files on disk will not populate `summary` on historical decisions until `replay` or new decisions occur — `ACCEPTED` (no forced migration on read).
- `arlog report` proof-snippet folding — `DEFERRED` to Slice 13.

## 7. Settled Trade-Off Decisions

| Decision | Chosen Option | Rejected Alternative(s) | Cost Accepted |
| :--- | :--- | :--- | :--- |
| **Completed-task window** | `K=5` in both `handoff` and CLI `status` dashboard (`--all` override) | Window `handoff` only; unwindowed everywhere | Operators needing full historical completed task list pass `--all` to `arlog status` |
| **Proof failure counter** | Keep `attempts` + add `failed_proofs` and `last_updated_seq` | Redefine `attempts` to RED-only | Slight field redundancy in raw `state.json` in exchange for zero v1 semantic breakage |
| **Decision & delta detail** | Persist `<=256` B `summary`, raise delta prose cap to `512` B, warn on stale `session.md` | Keep 256 B cap and opaque decisions | Slightly larger per-decision/delta lines, offset by completed-task windowing under 16 KiB cap |
