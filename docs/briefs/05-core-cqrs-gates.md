# Requirements Brief: 05 — Core CQRS Services, Proof Gatekeeper, A2H Authority & SAE Rate Guard

**Status:** LOCKED  
**Slice:** `05-core-cqrs-gates`  
**Architecture Reference:** `docs/BLUEPRINT.md`

---

## 1. Problem & Success Criteria

Implement the pure hexagonal core write, read, and replay services that enforce `arlog`'s transactional invariants: proof-gated task completion, two-tier Agent-to-Human (A2H) authority, persistent cross-process Security Audit Event (SAE) rate limiting, cryptographic hash chaining, pre-persistence redaction with memory zeroization, deterministic state replay, and copy-on-write branch forking. Success is observable when every command enforces its security and state invariants atomically inside a write transaction, spoofed or unverified task completions and unauthorized hard-gate decisions are rejected and audited under the SAE cap, proof commands run lock-free with Red/Green stage recording, and chain verification plus point-in-time replay work deterministically across forked branch ancestry with zero OS/IO dependencies inside the core layer.

## 2. Explicit Non-Goals

- Filesystem storage, locking, rotation, and crash recovery — already implemented in Slice `03`.
- OS process execution and sandboxing — already implemented in Slice `04`.
- Markdown session, compact handoff, and dashboard formatting implementations — deferred to Slice `06` (core calls the projector port abstraction only).
- CLI command parsing, human branch un-halt remediation, and MCP JSON-RPC transport — deferred to Slices `07`–`08`.
- Networking, remote sync, or async runtime — excluded from v1.0.

## 3. Actors & Trust Model

- **Driving Adapters (CLI = Tier 2 `HumanCli`, MCP / AI Agents = Tier 1 `AgentRecorded` — Untrusted Payloads):** Command arguments, free-text fields, and event payloads may contain raw secrets, oversized blobs, forged proof claims, or privilege-escalation attempts.
- **Verifier Port (Trusted Local Subsystem):** Only the core's dedicated proof-execution path may emit `Proof` events marked as OS-verified under the reserved `arlog-verifier` actor.
- **On-Disk Ledger & Snapshot (Tamper-Suspect on Reads):** Chain verification and replay re-validate schema versions, sequence continuity, parent-hash links, and cryptographic digests from genesis rather than trusting derived snapshots blindly.
- **Concurrency:** Write commands serialize via the store's transactional write lock; proof execution runs strictly outside the write lock with a fast pre-flight state check before spawning and full transactional re-validation on persistence.

## 4. Core Invariants & Hard Bounds

1. **Single-Entry Privilege & Anti-Spoofing Gate:**
   - Generic event append accepts only non-privileged event kinds (intent, rationale, tool call, file diff, state update) and rejects privileged event kinds (proof, security audit, human request, human decision) as well as any external caller using the reserved `arlog-verifier` actor.
   - Goal updates default to actor `"dev"` and reject empty/whitespace-only text.
2. **Proof-Gated State Machine:**
   - Transitioning a task to `COMPLETED` requires valid completion evidence and zero pending blocking human gates for that task.
   - `Proof` evidence must point to an existing event in the branch's timeline (local events or inherited ancestor events at sequence `<= fork_seq`, never sibling branches or parent events `> fork_seq`) that is an OS-verified `Proof` with `exit_code == 0`, stage `GREEN`, matching `task`, and not invalidated by a newer failing (`RED`) proof for that same task. Self-reported tool calls are never valid completion evidence.
   - `HumanWaiver` evidence must point to an existing Tier 2 (`HumanCli`) proof-waiver decision in the branch's timeline matching `task` that has not been superseded (`superseded_by` is absent).
3. **Two-Tier A2H Authority & Referential Integrity:**
   - Human requests reject duplicate `request_id` values already active in pending gates (preventing gate-downgrade spoofing). Blocking intents (`AUTHORIZE`, `ESCALATE`) must set `blocking = true`.
   - Decisions referencing a `request_id` must match an active pending gate; resolving any blocking gate requires Tier 2 (`HumanCli`), while non-blocking gates (`INFORM`, `COLLECT`) may be resolved by Tier 1 or Tier 2.
   - Issuing a proof waiver or superseding any prior decision (`supersedes_seq`) requires Tier 2 (`HumanCli`) exclusively, and `supersedes_seq` must reference an existing, non-superseded human decision.
4. **Lock-Free Proof Execution & Red/Green Lifecycle:**
   - Perform a read-only pre-flight check on the target branch (rejecting uninitialized workspace, missing branch, or halted branch) before invoking the proof runner outside the write lock.
   - Zero exit code (not timed out) persists an OS-verified `Proof(GREEN)` event (`actor = "arlog-verifier"`); non-zero exit code (not timed out) persists an OS-verified `Proof(RED)` event and returns success (supporting repro-first bug-fix workflows).
   - Timeout, allowlist denial, or execution/flood failure records a corresponding security audit event under the SAE rate guard and returns the corresponding domain error (or rate-limit error if suppressed).
5. **Pre-Persistence Redaction, Zeroization & Hash Chaining:**
   - Every sensitive input buffer is redacted through the redactor port and zeroized in RAM before serialization, BLAKE3 hashing, size validation (`<= 64 KB`), and atomic ledger + state persistence.
6. **Persistent SAE Rate Guard:**
   - Every security violation checks the branch's persistent SAE window (`10` persisted audit events per `60-second` window per violation type, using epoch seconds from the clock port).
   - When allowed, persist the security audit event (flushing any accumulated `suppressed_count`), update state, and return the original domain error.
   - When suppressed, increment `suppressed_count` in branch state (writing no log line) and return the rate-limit-exceeded error.
7. **Deterministic Replay, Verification & Forking:**
   - Chain verification walks full ancestry from genesis, checking schema version, sequence continuity (`1..=N`), `prev_hash` links, and cryptographic digests, returning `0` on an empty branch or `N` on a valid branch.
   - Point-in-time replay reconstructs branch state deterministically from genesis through `target_seq` (`>= 1`) using the pure event reducer without mutating disk or invoking external side effects.
   - Branch forking rejects halted source branches, replays `1..=at_seq` atomically inside the source write transaction, and anchors the new branch to `source@at_seq`.
8. **Hard Bounds:**
   - Maximum serialized single event size: `64 KB` (`65,536` bytes).
   - SAE quota: `10` persisted audit events per `60 seconds` per violation type per branch.
   - Security audit field caps: `attempted_action <= 256 bytes`, `reason <= 2,048 bytes`.
   - `get_recent_events` `limit`: `1..=1,000`.
   - `get_handoff` `tail_limit`: `0..=100` (`0` = snapshot only).
   - `replay_at` and `fork_branch` target sequence: `>= 1` and `<= branch last_seq`.
   - Non-empty trimmed text required for `goal`, `question`, `decision`, `rationale`, and `summary`.

## 5. Failure & Edge-Case Policy

- **Unauthorized Hard-Gate Resolution, Proof Waiver, or Actor/Event Spoofing:** Audit `UnauthorizedHardGate` under SAE and return `UnauthorizedAuthority`, `VerifierImpersonation`, or `InvalidInput` (or `RateLimitExceeded` if suppressed).
- **Tier 1 Decision Override Attempt (`supersedes_seq`):** Audit `HumanDecisionOverrideAttempt` under SAE and return `UnauthorizedAuthority` (or `RateLimitExceeded` if suppressed).
- **Oversized Serialized Event (`> 64 KB`):** Audit `PayloadLimitExceeded` under SAE and return `PayloadLimitExceeded` (or `RateLimitExceeded` if suppressed).
- **Proof Timeout / Allowlist Denied / Execution Failure:** Audit `ProofTimeout` / `AllowlistDenied` / `ProofFailed` under SAE and return `ProofTimeout` / `AllowlistDenied` / `ProofExecutionFailed` (or `RateLimitExceeded` if suppressed).
- **Missing, Stale, Superseded, or Cross-Branch Completion Evidence:** Reject with `MissingVerificationProof` or `InvalidCompletionEvidence`; do not advance branch sequence.
- **Completion Attempt While Blocking Gate Pending:** Reject with `TaskBlockedByHumanGate`.
- **Duplicate Active `request_id`, Unknown `request_id`, or Invalid `supersedes_seq`:** Reject with `InvalidInput` or `EventNotFound`.
- **Halted Branch:** Reject all write commands and forks with `BranchHalted`; allow read-only queries (`get_state`, `get_recent_events`, `get_handoff`, `replay_at`, `verify_chain`) so operators can inspect and diagnose corruption.
- **Tampered Hash or Broken Chain on Verify/Replay:** Fail closed with `HashChainMismatch` or `CorruptLedger`.

## 6. Open Risks / Deferred Decisions

- Concrete Markdown / compact handoff / dashboard formatting — `DEFERRED` to Slice `06` (tested in Slice `05` via mock projector).
- CLI command to clear/remediate a halted branch — `DEFERRED` to Slice `07`.
- Stale-proof invalidation across unrelated tasks or file-diff invalidation (e.g., invalidating a `GREEN` proof automatically if a later `FileDiff` touches code) — `DEFERRED` to post-v1.0; v1.0 invalidates only when a newer failing (`RED`) proof exists for the same task.

## 7. Settled Trade-Off Decisions

| Decision | Chosen Option | Rejected Alternative(s) | Cost Accepted |
| :--- | :--- | :--- | :--- |
| **SAE Suppressed Return Error** | Return `RateLimitExceeded` when suppressed, original domain error when allowed | Always return original domain error even when suppressed | Callers must handle `RateLimitExceeded` distinctly when triggering rapid security loops |
| **`append_event` Scope** | Restrict strictly to non-privileged variants (`Intent`, `Rationale`, `ToolCall`, `FileDiff`, `StateUpdate`) | Allow `HumanRequest`/`HumanDecision` through generic `append_event` | Callers must use dedicated A2H and proof methods, eliminating duplicate gate logic |
| **Proof Non-Zero Exit vs. Timeout** | Non-zero exit records `Proof(Red)` and returns `Ok`; timeout/allowlist/spawn failure audits `SecurityAudit` and returns `Err` | Treat all non-zero exits as errors; double-write `Proof(Red)` on timeout | Repro-first workflows succeed cleanly on Red proofs while sandbox failures surface as errors |
| **Proof Staleness & Fork Inheritance** | Reject `GREEN` proof if a newer `RED` proof exists for the same task; accept inherited ancestor proofs at `seq <= fork_seq` | Accept any historical `GREEN` proof regardless of newer failures; require re-proving all ancestor tasks after fork | Re-running a failing check invalidates prior green proofs for that task until a new green proof passes |
| **A2H Superseding & Non-Blocking Gates** | All `supersedes_seq` require Tier 2 (`HumanCli`); Tier 1 may resolve non-blocking gates only; duplicate active `request_id` rejected | Allow Tier 1 self-revocation; block Tier 1 from non-blocking requests; overwrite duplicate `request_id` | Agents cannot retract their own recorded decisions without human CLI intervention |
