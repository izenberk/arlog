# Requirements Brief: 01 — Core Domain & Port Contracts

**Status:** LOCKED  
**Slice:** `01-core-domain-ports` (Foundation for all `arlog 1.0` slices)  
**Architecture Reference:** `docs/BLUEPRINT.md`

---

## 1. Problem & Success Criteria

Define the pure, platform-independent domain model, port contracts, and error taxonomy that govern `arlog 1.0` so all downstream adapters and services share a single, illegal-state-free contract without coupling core logic to OS I/O. Success is observable when every ledger event kind, materialized per-branch state snapshot, transactional storage boundary, security gate input/output, and failure category can be represented without OS imports, unsafe code, or opaque string errors.

## 2. Explicit Non-Goals

- Concrete adapter implementations (hashing, clock, redactor, filesystem storage, OS proof verifier, projector, CLI, MCP) — deferred to Slices `02`–`08`.
- CQRS service logic, replay engine, and branch-fork execution — deferred to Slice `05`.
- Networking, remote sync, relays, cross-machine encryption, and async execution — excluded from v1.0.
- CLI interactive confirmation policy and default proof allowlist contents — deferred to Slices `04` and `07`.

## 3. Actors & Trust Model

- **Human Operator (Tier 2 — CLI):** Trusted local authority capable of setting goals, running proofs, approving or declining blocking human gates, revoking prior decisions, and issuing explicit proof waivers for non-runnable tasks.
- **AI Agent (Tier 1 — MCP):** Untrusted external caller operating within a bound session identity; may read state/events, append non-privileged events, trigger allowlisted proofs, raise human requests, and record soft decisions, but must never forge OS-verified proofs, claim Tier 2 authority, waive proofs, or revoke human decisions.
- **Local Verifier Actor:** Internal system actor representing direct OS-level command verification; external callers must never impersonate it.
- **Concurrency Profile:** Multiple local processes (concurrent MCP agents and CLI invocations) operating simultaneously against the same branch or across isolated forked branches.

## 4. Core Invariants & Hard Bounds

1. **Schema Continuity:** All v1.0 ledger records carry schema version `1` and participate in a cryptographic hash chain anchored to a genesis marker on session start.
2. **Session & Branch Isolation:** A new session resets sequence numbering to `1` with the genesis anchor. Forking a branch at sequence `N` creates an isolated branch log and independent materialized state snapshot anchored to the parent event's hash at sequence `N`, enabling concurrent agents on different branches without state clobbering.
3. **Proof-Gated Completion:** Marking a task completed requires either (a) an OS-verified passing proof (exit code `0`, green stage, matching task and branch) or (b) an explicit Tier 2 human waiver for non-runnable tasks. Agent self-reported tool calls can never satisfy completion.
4. **Blocking Human Gate Invariant:** Any task with an unresolved blocking authorization or escalation request cannot transition to completed until unlocked by a Tier 2 human decision.
5. **Persistent Cross-Process Rate Guard:** Security audit rate-limit state (violation counts, window timestamps, and suppressed counts) persists inside locked storage state so enforcement holds across short-lived CLI invocations and MCP restarts.
6. **Transactional Write Isolation:** Every state-mutating sequence (reconciliation, tip read, validation, redaction, hashing, append, and snapshot update) executes inside a single exclusive write transaction boundary.
7. **Secret Scrubbing on Scope Exit:** Raw unredacted user/agent inputs entering write contracts must be scrubbed from memory upon scope exit, including error and stack-unwind paths.
8. **Hard Bounds:**
   - Maximum single serialized event size: `64 KB` (`65,536` bytes).
   - Maximum captured proof output snippet: `16 KB` (`16,384` bytes).
   - Default proof execution timeout: `60 seconds` (overridable per allowlist rule).
   - Exclusive lock wait timeout: `5 seconds` (fail-fast).
   - Log segment rotation size: `5 MB` (`5,242,880` bytes) with unlimited segment retention.
   - Security audit rate limit: `10` persisted audit events per `60 seconds` per violation category.
   - Per-field string/collection caps (e.g., branch name, task name, request options): `DEFERRED` to `jit-spec` mechanism design (always subordinate to the `64 KB` event cap).

## 5. Failure & Edge-Case Policy

- **Oversized Payload:** Reject before persistence with a distinct payload-limit error; never truncate silently on event append.
- **Missing or Invalid Proof / Active Blocking Gate:** Reject task completion atomically without mutating ledger or snapshot; return a distinct domain error.
- **Unauthorized Privilege Escalation (Tier 1 -> Tier 2 or Verifier Impersonation):** Reject write and record a rate-guarded security audit event.
- **Lock Contention Timeout (`> 5s`):** Fail fast with a lock-timeout error; never leave partial writes or held locks.
- **Corrupted Ledger:** Torn tail on last record is quarantined and recovered with an audit event; mid-log corruption or hash mismatch triggers a strict halt rejecting further writes on that branch until human remediation.
- **Dual-Write Drift:** When the append-only log is ahead of the snapshot, reconcile by replaying unapplied log entries inside the write lock before accepting new writes.
- **Unsupported Schema Version or Unknown Record Shape:** Fail closed with a typed parse/version error; never panic.

## 6. Open Risks / Deferred Decisions

- Exact canonical byte encoding for cryptographic hash chaining — `DEFERRED` to Slice `02`.
- On-disk directory layout for per-branch logs/snapshots and lock granularity (workspace-wide vs. per-branch lock file) — `DEFERRED` to Slice `03`.
- CLI interactive terminal confirmation requirement for Tier 2 mutations — `DEFERRED` to Slice `07`.
- Initial default allowlist contents on workspace initialization — `DEFERRED` to Slices `04` and `07`.

## 7. Settled Trade-Off Decisions

| Decision | Chosen Option | Rejected Alternative(s) | Cost Accepted |
| :--- | :--- | :--- | :--- |
| **Branch & Session Isolation** | Isolated log and state snapshot per branch; new sessions reset to seq 1 / genesis; forks anchor to parent hash at seq N | Single global active branch interleaved in one log | Higher storage layout and branch-management complexity in exchange for concurrent multi-agent branch safety |
| **Completion Proof Contract** | Strictly require OS-verified passing proof (same task & branch) or explicit Tier 2 human waiver; reject self-reported tool calls | Allow agent-reported tool calls as proof; or forbid all waivers | Non-runnable tasks require explicit human CLI intervention to close |
| **SAE Rate-Guard Persistence** | Persist 10-per-60s counters and suppressed counts in locked branch/session state | In-memory per-process rate window | Additional state fields and disk snapshot updates on rate-guarded violations |
| **Crash Recovery Policy** | Split recovery: quarantine torn tail + strict halt on mid-log corruption/hash mismatch | Strict halt on every corruption; or auto-truncate mid-log damage | Requires quarantine storage and explicit recovery path handling |
| **Panic & Memory Hygiene** | Stack unwinding enabled with automatic drop-time lock release and secret memory scrubbing | Abort-on-panic for smaller binary | Slightly larger release binary size |
| **Log Segment Retention** | 5 MB segment rotation with unlimited historical retention | Rolling deletion cap on old segments | Unbounded disk growth over long project lifetimes |
