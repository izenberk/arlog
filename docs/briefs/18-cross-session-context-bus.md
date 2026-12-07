# Requirements Brief — Slice 18: Cross-Session Context Bus

- **Status:** FROZEN
- **Date:** 2026-12-07
- **Roadmap Ref:** `docs/BLUEPRINT.md` (§2, §6, §14), `docs/adr/0006-v1-3-orchestration-roadmap.md`

## 1. Problem & Success Criteria

When transitioning from one session or sub-agent to the next (Architect → Implementer → Read-Only Auditor), `arlog` currently hands over a branch-wide snapshot (often `10–16 KiB` of past completed tasks and historical proof noise) alongside a `~16 KiB` operational skill, and lacks structured entry-point pointers or single-writer task claim protection.

**Success Criteria:**
1. An orchestrator (human or Master Agent) or spawned sub-agent can fetch a deterministic, UTF-8-safe **task-scoped handoff packet** bounded to `2,048` bytes by default (`512..=8,192` bytes configurable) containing only active goal, relevant Tier-2 decisions, open gates/security alerts, and the target task's state, latest rationale, structured pointers, claim status, and latest proof summary.
2. Tasks can persist structured context pointers (spec path, context file paths, and dependency task links) so newly spawned workers jump straight to exact files without repo-wide searching.
3. Active mutating work on a branch is guarded by explicit **single-writer task claim & audited reclaim** semantics (default cap `1` active mutating claim per branch), while read-only readers and auditors remain unblocked; unauthorized mutations or claim conflicts fail closed, emit a security audit alert, and surface clearly to both Master and Human monitoring.
4. Core bundled `arlog-ops` MCP onboarding guidance fits within `8,192` bytes (splitting the full CLI reference out) without losing any operational safety rules.

## 2. Explicit Non-Goals

- **Orchestration Modes, Step Contracts & MCP `--role` Flags:** Deferred to **Slice 19** (`human_manual` / `master_supervised` / `master_autonomous`, `SPEC_LOCKED → IMPLEMENTED → AUDITED → COMPLETED`, `max_audit_rounds = 3`, lineage views).
- **New Cross-Branch Aggregation Views:** Not needed under sequential single-branch orchestration; existing branch listing and switching already cover fork-recovery inspection.
- **Parallel Multi-Slice Swarms:** Explicitly rejected; simultaneous mutating slices on one branch undermine orchestrator flow control and token efficiency.
- **Cross-Machine MCP Server/Client, Async Transport & Remote Sync:** Deferred to `v2.0`.
- **New Unapproved Dependencies:** Zero new crates added to the manifest.

## 3. Actors & Trust Model

- **Human Operator (Tier-2 CLI / Monitoring):** Trusted authority; inspects dashboards, resolves blocking gates, and can always inspect or override/reclaim stalled task claims via CLI or recorded decisions.
- **Master Orchestrator (Tier-1 MCP):** Creates/updates tasks with structured context pointers, assigns or reclaims task claims (with mandatory rationale on forced reclaim), reads task-scoped packets, and monitors security/failure alerts.
- **Sub-Agent Worker — Architect / Implementer (Tier-1 MCP):** Untrusted regarding scope boundaries; must operate only on its claimed task and must be blocked from silently mutating another holder's claimed task or opening a second concurrent mutating claim on the branch.
- **Read-Only Auditor / Monitor (Tier-1 `--read-only` MCP or CLI):** Untrusted for mutations; always allowed unlimited concurrent read access to task-scoped packets, audit digests, and proof details without holding a claim.

## 4. Core Invariants & Hard Bounds

1. **Backward Compatibility:** All new event/state/tool fields are strictly additive; existing `v1.0–v1.2` JSONL chains, BLAKE3 hashes, and snapshots remain 100% valid and verifiable.
2. **Task-Scoped Packet Budget:** Default `2,048` bytes, configurable `512..=8,192` bytes. Deterministic priority truncation MUST preserve valid UTF-8 and NEVER drop active blocking gates, security alert counts, claim holder, or task status before trimming low-priority text.
3. **Structured Context Pointer Caps:** Per task: optional `spec_path` (`<= 512` bytes), `context_files` (`<= 16` unique normalized non-empty paths, each `<= 512` bytes, no control characters), and `depends_on` (`<= 8` unique valid task identifiers, each `<= 128` bytes; self-dependency forbidden).
4. **Anti-Swarm Claim Bound:** Maximum `1` active mutating task claim per branch by default. A task's claim records holder identity (`actor`, `session_id`, `claim_seq`). Reaching terminal status (`COMPLETED` or `CANCELLED`) automatically releases the task's active claim.
5. **Audited Reclaim Bound:** Forcibly reclaiming or releasing another holder's active claim requires a mandatory non-empty rationale (`<= 1,024` bytes) persisted to the ledger and surfaced in both Master handoff and Human monitoring views.
6. **Slim Onboarding Bound:** Bundled core `arlog-ops` MCP skill MUST be `<= 8,192` bytes (`8 KiB`); full CLI reference is split into a separate printable/installable companion reference (bounded `<= 16,384` bytes).
7. **Core Architectural Boundaries:** Strict hexagonal purity in core domain/services, zero unsafe code, synchronous execution only, and unwind panic strategy preserved.

## 5. Failure & Edge-Case Policy

- **Unknown Task on Task-Scoped Handoff:** Fail closed with an actionable `TASK_NOT_FOUND` error and remediation hint; never silently fall back to dumping the entire branch.
- **Out-of-Range Budget or Oversized Pointers:** Reject before allocation with structured validation error and exact allowed bounds.
- **Self-Dependency or Duplicate Pointers:** Reject self-dependency (`task == dep`) fail-closed; deduplicate valid repeated paths/deps deterministically while enforcing caps on unique entries (and rejecting raw inputs exceeding hard input limits before processing).
- **Claim Conflict (Second Active Claim on Branch):** Reject fail-closed with actionable remediation naming the currently claimed task and holder, append a `SecurityAudit` violation event (subject to SAE rate guard), and surface the alert in both Master handoff and Human dashboard.
- **Unauthorized Mutation of Another Actor's Claimed Task:** Reject fail-closed, append a `SecurityAudit` violation event naming the attempted task and current holder, and surface to both Master and Human monitoring.
- **Crashed / Stalled Worker Holding Claim:** Master or Human invokes explicit forced reclaim with a non-empty rationale; ledger records the reclaim reason, transfers/clears ownership atomically under branch lock, and surfaces the reclaim event in both Master and Human views (and raises an orchestrator audit alert when forced takeover occurs).
- **Read-Only Mode Access:** Task-scoped handoff read is permitted in `--read-only` MCP mode; claim/reclaim/pointer mutations are rejected as read-only violations.

## 6. Open Risks / Deferred Decisions

- **Process-Level Role Enforcement (`--role`) & Step Contract Enforcement:** Deferred to Slice 19; in Slice 18 claim holder checks rely on effective `actor` identity (per-call or MCP `--default-actor` / `ARLOG_ACTOR`).
- **`master_autonomous` Max Pre-Approved Tasks Per Run:** `DEFERRED` to Slice 19 brief.
- **Unresolved `depends_on` Target:** Allowed when referencing a not-yet-created or open task (so Master can register planned dependencies up front), with unresolved/non-completed dependency status surfaced explicitly in the task-scoped packet rather than blocking creation.

## 7. Settled Trade-Off Decisions

| Decision | Chosen Option | Rejected Alternative(s) | Cost Accepted |
| :--- | :--- | :--- | :--- |
| **v1.3 Slicing** | Split into Slice 18 (Context Bus) + Slice 19 (Orchestration Governance) | Single monolithic v1.3 slice | Two spec/implement/review cycles instead of one, keeping each cycle focused and lower-risk |
| **Branch Concurrency Cap** | Default `1` active mutating task claim per branch (anti-swarm) | Unlimited parallel mutating claims on one branch | Trades away intra-branch parallel writing to guarantee clean git proofs and orchestrator flow control |
| **Cross-Branch Aggregation** | Deferred / omitted in Slice 18 (reuse existing branch listing/switching) | New cross-branch summary tool in Slice 18 | Slightly more manual inspection if multiple recovery forks exist, avoiding speculative bloat |
| **Unauthorized Claim / Mutation Response** | Fail-closed reject + persisted `SecurityAudit` alert visible to Master & Human | Soft warning or plain error without audit trail | Minor extra ledger entries on misbehaving sub-agents in exchange for strict orchestrator visibility |
| **Stalled Worker Recovery** | Explicit forced reclaim with mandatory rationale (no silent wall-clock expiry) | Automatic TTL timeout releasing claims silently | Requires Master/Human intervention to reclaim after a crash, eliminating race conditions from premature TTL expiry |
| **Skill Size Reduction** | Split bundled `arlog-ops` into `<= 8 KiB` core MCP skill + companion CLI reference | Keep monolithic `16 KiB` single skill file | CLI-fallback users inspect or install the companion reference; every MCP sub-agent spawn saves ~2k tokens |
