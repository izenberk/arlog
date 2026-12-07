# Requirements Brief — Slice 19: Orchestration Governance

- **Status:** FROZEN
- **Date:** 2026-12-07
- **Roadmap Ref:** `docs/BLUEPRINT.md` (§2, §6, §14), `docs/adr/0006-v1-3-orchestration-roadmap.md`, `docs/briefs/18-cross-session-context-bus.md`

## 1. Problem & Success Criteria

With Slice 18's Cross-Session Context Bus in place (task-scoped handoffs, context pointers, single-writer claims, and slim skill onboarding), `arlog` still lacks domain-enforced workflow governance when a Master Orchestrator coordinates Architect, Implementer, and Auditor sub-agents across sessions—and when a Human Operator steps up from manual session-switching to the monitoring and gatekeeper layer.

**Success Criteria:**
1. Operators configure one of three explicit orchestration modes via Tier-2 CLI or workspace config: `human_manual` (default, 100% backward compatible), `master_supervised` (mode-driven Step Contract with Tier-2 human gate at spec lock for features), or `master_autonomous` (Tier-2 human pre-approved task run budget with mandatory fail-closed circuit-breaker escalation).
2. Tasks support explicit `feature` vs. `chore` classification and an opt-in proof-gated **Step Contract** (`SPEC_LOCKED` → `IMPLEMENTED` → `AUDITED` → `COMPLETED`) enforced in the domain layer, with backward remediation rollbacks capped at `max_audit_rounds` (default `3`) before auto-blocking the task and opening a blocking `ESCALATE` Human Gate.
3. Role enforcement is layered: core domain invariants always enforce phase order, distinct-actor separation of duties between Implementer and Auditor, Tier-2 human gates, and autonomous run caps, while optional MCP `--role` startup flags (`orchestrator`, `architect`, `implementer`, `auditor`) enforce process-level least privilege on top—including verdict-only write capability for `--role auditor`.
4. Existing human and agent views (`status`, task-scoped handoff, `report`, and `AuditDigest`) surface orchestration lineage (`parent_session`, active mode, task class, phase progress, audit round count, phase actor/model trail, and advisory flags for same-model audits or unroled orchestrated mutations).

## 2. Explicit Non-Goals

- **Cross-Machine MCP Server/Client, Network Auth, E2EE & Multi-Machine Sync:** Deferred to `v2.0`.
- **Parallel Multi-Slice Swarms on One Branch:** Explicitly rejected; Slice 18's default single-writer claim cap of `1` active mutating claim per branch remains unchanged.
- **Dedicated Separate Lineage Subsystem / Query Command:** Lineage is surfaced by extending existing views (`status`, task-scoped handoff, `report`, `AuditDigest`) rather than introducing a redundant standalone command or tool.
- **Automated Sub-Agent Process Spawning / Daemon Loop:** `arlog` remains 100% local-first, synchronous, and daemonless; external harnesses/orchestrators invoke `arlog` CLI or MCP.
- **New Unapproved Dependencies:** Zero new crates added to the manifest.

## 3. Actors & Trust Model

- **Human Operator (Tier-2 CLI / Config):** Trusted governance authority. Solely authorized to switch orchestration modes, configure governance bounds, issue/revoke `master_autonomous` run grants, approve `SPEC_LOCKED` gates in `master_supervised`, and resolve circuit-breaker `ESCALATE` gates to grant another remediation window or cancel/fork.
- **Master Orchestrator (Tier-1 MCP, optional `--role orchestrator`):** Coordinates task creation, classification (`feature` / `chore`), context pointers, claim assignment/reclaim, and final `COMPLETED` closure once all phase gates and fresh OS-verified proofs are satisfied. Untrusted to self-certify audits, bypass Tier-2 human gates, or exceed an autonomous run budget.
- **Architect Worker (Tier-1 MCP, optional `--role architect`):** Authors specs/rationales and proposes/transitions tasks toward `SPEC_LOCKED` (subject to mode human-gate rules). Blocked by `--role architect` from recording audit verdicts or marking tasks `COMPLETED`.
- **Implementer Worker (Tier-1 MCP, optional `--role implementer`):** Claims a task, logs diffs/rationales, executes OS-verified proofs, and advances the task to `IMPLEMENTED`. Blocked by `--role implementer` from locking specs, recording audit verdicts, or marking tasks `COMPLETED`; blocked by core from ever self-auditing its own task.
- **Independent Auditor (Tier-1 MCP, `--role auditor`):** Read-only for code/diffs/proofs/claims/completion, with a single scoped write capability to record an audit verdict (`PASS` or `NEEDS_REMEDIATION`) under its distinct `actor` identity. Core rejects any verdict whose actor matches any implementer actor on that task.
- **Passive Monitor (`--read-only` MCP or CLI):** Strictly zero-write concurrent read access to state, task handoffs, reports, proof details, and audit digests.

## 4. Core Invariants & Hard Bounds

1. **Backward Compatibility:** All new config, event, and state fields are strictly additive; existing `v1.0–v1.2` and Slice 18 JSONL chains, BLAKE3 hashes, snapshots, and default `human_manual` workflows remain 100% valid and unchanged.
2. **Tier-2 Mode & Grant Authority:** Orchestration mode (`human_manual` | `master_supervised` | `master_autonomous`) and autonomous run grants can only be set or modified via Tier-2 Human CLI / workspace config—never via MCP.
3. **Mode-Driven Governance Defaults:**
   - `human_manual`: Step Contract disabled by default (opt-in per task); existing behavior preserved.
   - `master_supervised`: `feature` tasks require the full Step Contract (`SPEC_LOCKED` → `IMPLEMENTED` → `AUDITED` → `COMPLETED`) plus a Tier-2 Human approval gate at `SPEC_LOCKED`; `chore` tasks default to lightweight proof-gated flow (`IMPLEMENTED` → `COMPLETED`, skipping `SPEC_LOCKED` and `AUDITED`).
   - `master_autonomous`: `feature` tasks require the full Step Contract (including distinct-actor `AUDITED`), while an active Tier-2 Human autonomous run grant pre-authorizes `SPEC_LOCKED` for up to `N` tasks (`default = 5`, configurable `1..=20`) without per-task pause; circuit-breaker escalations and Tier-2 protected actions still always halt for human intervention.
4. **Proof-Gated Step Contract & Anti-Replay Ordering:**
   - `SPEC_LOCKED` requires a valid `spec_path` pointer on the task (plus Tier-2 approval in `master_supervised` or an active autonomous run grant slot in `master_autonomous`).
   - `IMPLEMENTED` requires at least one OS-verified `Proof(GREEN)` recorded for the task after the most recent remediation rollback (if any).
   - `AUDITED (PASS)` is accepted only when the task is in `IMPLEMENTED`, the verdict actor is distinct from all implementer actors recorded on the task, and the task has a fresh post-rollback `Proof(GREEN)`.
   - `COMPLETED` on a Step-Contract-governed `feature` task requires `AUDITED (PASS)` plus valid non-stale OS-verified proof evidence (or Tier-2 `HumanCli` waiver).
5. **Phase-Handoff Claim Auto-Release:** Advancing a task to `SPEC_LOCKED` or `IMPLEMENTED` automatically releases the task's active mutating claim so the next worker can claim cleanly without triggering a forced reclaim alert.
6. **Remediation Circuit Breaker Bounds:** `max_audit_rounds` defaults to `3` (configurable `1..=10`). Each `NEEDS_REMEDIATION` verdict increments the task's round counter and rolls the phase back to implementation. Reaching `max_audit_rounds` automatically transitions the task to `BLOCKED` and appends a blocking `ESCALATE` Human Gate. Resolving that gate via Tier-2 Human CLI grants one fresh window of up to `max_audit_rounds` additional rounds while preserving cumulative total rounds in lineage.
7. **Payload, Lineage & Skill Bounds:** Audit verdict summary/notes capped at `2,048` bytes (redacted and zeroized before hashing/storage); materialized per-task lineage history capped at `32` entries (full history retained in append-only `.jsonl`); task-scoped handoff remains `512..=8,192` bytes (default `2,048` bytes); bundled core `SKILL.md <= 8,192` bytes and companion `references/cli.md <= 16,384` bytes; MCP `initialize.instructions <= 2,048` bytes.
8. **Core Architectural Boundaries:** Hexagonal purity in core domain/services, `#![forbid(unsafe_code)]`, synchronous execution only, and unwind panic strategy preserved.

## 5. Failure & Edge-Case Policy

- **Mid-Session Mode Switch:** Takes effect immediately for newly created tasks and subsequent governance transitions on open tasks; already `COMPLETED` or `CANCELLED` tasks are never invalidated. Switching into `master_autonomous` without an active Tier-2 run grant fails closed on autonomous spec locks until a grant is issued.
- **Autonomous Run Budget Exhaustion:** Attempting to lock/start task `N + 1` once the pre-approved task cap `N` is exhausted fails closed with actionable remediation and opens/requires a fresh Tier-2 Human authorization; never silently continues.
- **Self-Audit Attempt:** If the verdict actor matches any actor that recorded diffs, proofs/claims, or `IMPLEMENTED` transitions for the task, reject fail-closed, append a `SecurityAudit` violation event (SAE rate-guarded), and surface a `HIGH` alert in `AuditDigest`.
- **Same-Model Independent Audit:** Allowed when `actor` is distinct, but emits a `LOW`/`MEDIUM` advisory flag in `AuditDigest` whenever auditor `model_id` matches the implementer's `model_id` so humans can detect mono-model blind spots.
- **Role Violation (`--role`):** Any MCP call disallowed by the process's `--role` (e.g., `auditor` attempting `file_diff`/`run_proof`/`claim`/`COMPLETED`, or `implementer` attempting `SPEC_LOCKED`/audit verdict) fails closed, appends a `SecurityAudit` violation event, and returns structured `{ code, message, remediation }`.
- **Omitted `--role` in Orchestrated Modes:** Permitted for backward compatibility while still strictly bound by all core governance invariants, and flagged as a `LOW` advisory in `AuditDigest` so operators spot unroled workers.
- **Phase Skip / Out-of-Order Verdict / Stale Proof:** Reject fail-closed with a `SecurityAudit` violation event if a caller attempts to skip required phases, audit a task not in `IMPLEMENTED`, or supply a pre-rollback proof or stale git state.
- **Secret in Verdict Notes or Escalations:** Sanitized through the redactor and zeroized in RAM before canonical hashing or disk persistence.

## 6. Open Risks / Deferred Decisions

- **Cryptographic Role / Identity Attestation Across Hosts:** Locally, `--role` and `actor` rely on process launch flags and environment configuration controlled by the orchestrator/operator; cryptographic client identity and signed proof envelopes are deferred to `v2.0`.
- **Cross-Branch Autonomous Budget Sharing:** Autonomous run grants are scoped per branch in `v1.3`; multi-branch coordinated budgets are deferred to `v2.0`.

## 7. Settled Trade-Off Decisions

| Decision | Chosen Option | Rejected Alternative(s) | Cost Accepted |
| :--- | :--- | :--- | :--- |
| **Auditor Write Capability** | `--role auditor` permits verdict-only writes + core distinct-actor invariant | Pure `--read-only` auditor with Master-proxied verdicts | Auditor gains one narrow ledger write path instead of zero writes, in exchange for cryptographically verifiable separation of duties |
| **Omitted `--role` Policy** | Optional layered `--role` (core invariants always enforced + `AuditDigest` advisory) | Hard-reject MCP mutations outside `human_manual` without `--role` | Misconfigured sub-agents without `--role` fall back to core distinct-actor/step checks instead of process-level blocking, preserving `.mcp.json` backward compatibility |
| **Circuit-Breaker Outcome** | Auto-block task + open blocking `ESCALATE` Human Gate (Tier-2 decision grants fresh window) | Hard-fail task permanently at round 3 | Adds gate resolution state transitions and round-window bookkeeping instead of forcing a branch fork on every stubborn bug |
| **Phase-Handoff Claims** | Auto-release active mutating claim on `SPEC_LOCKED` and `IMPLEMENTED` transitions | Keep claim held until manual release or forced reclaim | Workers must re-claim if they intend to keep editing after marking a phase done, eliminating spurious forced-reclaim alerts during normal handoffs |
| **Autonomous Run Cap** | Tier-2 pre-approved run grant capped at default `5` tasks (`1..=20` configurable), fail-closed at `N + 1` | Unbounded autonomous runs or per-task manual clicks | Human must periodically refresh run grants on large backlogs, bounding overnight blast radius |
| **Lineage Surface** | Extend existing `status`, task handoff, `report`, and `AuditDigest` views | Add a separate lineage query tool/subcommand | Tighter byte-budget discipline in existing views (especially `512` B task handoffs), avoiding tool/CLI bloat |
