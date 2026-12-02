# Spec 05: Core CQRS Services, Proof Gatekeeper, A2H Authority & SAE Rate Guard

## 1. Metadata & Ownership Mode

- **Status:** `LOCKED`
- **Owner Mode:** `agent-delegated`
- **Linked Brief:** `docs/briefs/05-core-cqrs-gates.md`
- **Target Paths:** `src/core/mod.rs`, `src/core/ports/outbound.rs` (additive `&T`/`Arc<T>` blanket impls only), `src/core/services/{mod.rs, command.rs, query.rs, replay.rs}`, `tests/core_cqrs_gates.rs`
- **Approved Crates (ADR-001):** None added (uses existing `serde_json`, `zeroize`)

## 2. Scope & Explicit Non-Goals

- **In Scope:** Pure hexagonal `CommandService<S, C, R, H, V>` (`CommandPort`), `QueryService<S, H, P>` (`QueryPort`), and stateless `replay` module; additive `&T` and `Arc<T>` blanket impls on outbound port traits; proof-gated `StateUpdate(Completed)` validation; two-tier A2H authority & duplicate-gate anti-spoofing; atomic in-transaction persistent SAE rate-guard auditing; lock-free proof execution with Red/Green recording; `O(N)` TOCTOU-safe copy-on-write forking; full-ancestry BLAKE3 chain verification and point-in-time replay.
- **Explicit Non-Goals:** Filesystem/OS adapters (`03`–`04`), concrete `Projector` formatting (`06`), CLI/MCP adapters & un-halt remediation (`07`–`08`). Zero imports of `crate::adapters`, `std::fs`, `std::process`, or `std::net` in `src/core/`.

## 3. Public Contracts & Constants

### 3.1 Additive Blanket Port Impls (`src/core/ports/outbound.rs`)
```rust
// Non-breaking additive impls for `&T` and `std::sync::Arc<T>` on:
// LedgerStore, Clock, Redactor, Hasher, Projector, ProofRunner
```

### 3.2 Core Services & Constants (`src/core/services/`)
```rust
// src/core/services/mod.rs
pub const DEFAULT_GOAL_ACTOR: &str = "dev";
pub const MAX_RECENT_EVENTS_LIMIT: usize = 1_000;
pub const MAX_HANDOFF_TAIL_LIMIT: usize = 100;
pub const MAX_AUDIT_ACTION_BYTES: usize = 256;
pub const MAX_AUDIT_REASON_BYTES: usize = 2_048;
pub const MAX_PROOF_CMD_DISPLAY_BYTES: usize = 512;

pub struct CommandService<S, C, R, H, V> { /* store, clock, redactor, hasher, verifier */ }
impl<S: LedgerStore, C: Clock, R: Redactor, H: Hasher, V: ProofRunner>
    CommandService<S, C, R, H, V>
{
    pub fn new(store: S, clock: C, redactor: R, hasher: H, verifier: V) -> Self;
}
// impl<S, C, R, H, V> CommandPort for CommandService<S, C, R, H, V>

pub struct QueryService<S, H, P> { /* store, hasher, projector */ }
impl<S: LedgerStore, H: Hasher, P: Projector> QueryService<S, H, P> {
    pub fn new(store: S, hasher: H, projector: P) -> Self;
}
// impl<S, H, P> QueryPort for QueryService<S, H, P>

// src/core/services/replay.rs
pub fn verify_event_chain<H: Hasher>(
    branch: &str,
    events: &[Event],
    hasher: &H,
) -> Result<u64, ArlogError>;

pub fn replay_state_until<H: Hasher>(
    branch: &str,
    events: &[Event],
    target_seq: u64,
    hasher: &H,
) -> Result<SessionState, ArlogError>;
```

## 4. Execution Mechanics

### 4.1 Event Signing, Redaction & Atomic SAE Guard (`command.rs`)
- **RAII Detail Zeroization:** Raw caller `EventDetail` values are wrapped in an internal `ZeroizeOnDrop` guard until sanitized so early error returns or panic unwinds always call `detail.zeroize_sensitive()`.
- **Canonical Write Sequence (inside `store.with_write_tx(branch, |tx| ...)`):**
  1. `let mut state = tx.load_state()?;` If `state.halted`, return `Err(ArlogError::BranchHalted { .. })`.
  2. Construct `Event` with `schema_version = SCHEMA_VERSION_V1`, `id = clock.new_ulid()`, `seq = state.last_seq.checked_add(1)`, `ts = clock.utc_rfc3339()`, `session = tx.session_id()`, `branch = tx.branch()`, `prev_hash = state.last_hash`, `hash = ""` -> compute `hash = hasher.compute_event_hash(&ev)?`.
  3. Serialize `let line = serde_json::to_vec(&ev)?`. If `line.len() > MAX_EVENT_BYTES` (`65_536`), call `record_sae_violation` with `PayloadLimitExceeded` and return `PayloadLimitExceeded` (or `RateLimitExceeded`).
  4. `tx.append_event(&ev, &line)?`; `state.apply_event(&ev)`; `tx.save_state(&state)?`; return `Ok(ev)`.
- **Atomic SAE Helper (`record_sae_violation` inside `with_write_tx`):**
  1. `match state.sae_windows.entry(violation).or_default().record_violation(clock.unix_secs())`:
     - `SaeDecision::Allow { flushed_suppressed }`: redact & UTF-8-bound `attempted_action` (`<= 256 B`) and `reason` (`<= 2_048 B`), sign & append `EventDetail::SecurityAudit { violation_type: violation, attempted_action, reason, suppressed_count: (flushed_suppressed > 0).then_some(flushed_suppressed) }` with `actor = VERIFIER_ACTOR`, apply to `state`, persist `tx.save_state(&state)?`, and return `Err(domain_err)`.
     - `SaeDecision::Suppress { suppressed_count }`: persist `tx.save_state(&state)?` (no log append) and return `Err(ArlogError::RateLimitExceeded { violation, suppressed_count })`.

### 4.2 Command Gate Rules (`command.rs`)
- **`init_workspace`:** Delegates directly to `self.store.init()`.
- **`set_goal(branch, goal)`:** Validate `branch`, reject `goal.trim().is_empty()` (`InvalidInput`), redact `goal` via `redactor.sanitize_text(goal)`, persist `EventDetail::Intent { goal }` with `actor = DEFAULT_GOAL_ACTOR`.
- **`append_event(branch, actor, _caller_tier, payload)`:**
  - Validate `branch` and `actor` before lock. Inside `with_write_tx`:
  - Reject `actor == VERIFIER_ACTOR` -> SAE `UnauthorizedHardGate` + `VerifierImpersonation`.
  - Reject `Proof | SecurityAudit | HumanRequest | HumanDecision` -> SAE `UnauthorizedHardGate` + `InvalidInput`.
  - Reject empty trimmed text on `Intent.goal`, `Rationale.{decision,reason}`, `ToolCall.summary`, `FileDiff.summary` (`InvalidInput`).
  - On `StateUpdate { task, status: TaskStatus::Completed, evidence, .. }`:
    1. Validate `detail.validate()?` (`MissingVerificationProof` / `InvalidCompletionEvidence`).
    2. If any `gate` in `state.pending_gates.values()` has `gate.blocking && gate.task == *task` -> `Err(TaskBlockedByHumanGate { task, request_id })`.
    3. `CompletionEvidence::Proof { seq }`: verify `tx.read_event(seq)?` exists and is `EventDetail::Proof { task: pt, exit_code: 0, stage: ProofStage::Green, verified_by_os: true, .. }` with `pt == task`, **and** `state.tasks.get(task).and_then(|t| t.latest_proof_seq) == Some(seq)`; else `Err(InvalidCompletionEvidence)`.
    4. `CompletionEvidence::HumanWaiver { decision_seq }`: verify `state.decisions.get(&decision_seq)` exists with `authority_tier == HumanCli`, `is_proof_waiver == true`, `task.as_deref() == Some(task.as_str())`, `superseded_by.is_none()`, and cross-check `tx.read_event(decision_seq)?` is a matching `HumanDecision`; else `Err(InvalidCompletionEvidence)`.
  - Redact via `redactor.sanitize_payload(&mut payload)`, sign, size-check, persist.
- **`run_proof(branch, task, program, args)`:**
  - Validate `branch`, `task`; pre-flight `let pre = store.load_state(branch)?; if pre.halted { return Err(BranchHalted); }` outside write lock.
  - Execute `verifier.execute_proof(program, args, DEFAULT_PROOF_TIMEOUT_SECS, MAX_PROOF_OUTPUT_BYTES)` outside write lock.
  - Build redacted bounded `cmd_display` (`<= 512 B`). Enter `with_write_tx(branch)`:
    - `Ok(res) if !res.timed_out`: persist `EventDetail::Proof { stage: if res.exit_code == 0 { Green } else { Red }, verified_by_os: true, .. }` with `actor = VERIFIER_ACTOR`; return `Ok(ev)`.
    - `Ok(res)` (`timed_out == true`): SAE `ProofTimeout` (reason includes bounded redacted partial snippet) + `Err(ProofTimeout { cmd, timeout_secs: DEFAULT_PROOF_TIMEOUT_SECS })`.
    - `Err(AllowlistDenied { cmd })`: SAE `AllowlistDenied` + `Err(AllowlistDenied { cmd })`.
    - `Err(ProofExecutionFailed { cmd, reason })`: SAE `ProofFailed` + `Err(ProofExecutionFailed { cmd, reason })`.
    - `Err(other)`: return `Err(other)` directly.
- **`request_human(branch, actor, req)`:** Validate `branch`, `actor`, `req.request_id`, `req.task`, `options.len() <= 16`, non-empty trimmed `question`, blocking rule for `Authorize | Escalate`; redact `question` & `options`; inside `with_write_tx`: reject `actor == VERIFIER_ACTOR` (SAE `UnauthorizedHardGate` + `VerifierImpersonation`), reject duplicate active `state.pending_gates.contains_key(&req.request_id)` (`InvalidInput`), persist `HumanRequest`.
- **`record_human_decision(branch, actor, dec)`:** Validate `branch`, `actor`, non-empty trimmed `decision`/`rationale`, optional `request_id`/`task`, `is_proof_waiver => task.is_some()`; redact `decision` & `rationale`; inside `with_write_tx`:
  - Reject `actor == VERIFIER_ACTOR` (SAE `UnauthorizedHardGate` + `VerifierImpersonation`).
  - If `dec.is_proof_waiver && dec.authority_tier != HumanCli` -> SAE `UnauthorizedHardGate` + `UnauthorizedAuthority`.
  - If `let Some(sup) = dec.supersedes_seq`: if `dec.authority_tier != HumanCli` -> SAE `HumanDecisionOverrideAttempt` + `UnauthorizedAuthority`; else verify `state.decisions.get(&sup)` exists (`EventNotFound`) and `superseded_by.is_none()` (`InvalidInput`).
  - If `let Some(req_id) = &dec.request_id`: verify `state.pending_gates.get(req_id)` exists (`InvalidInput`); if `gate.blocking && dec.authority_tier != HumanCli` -> SAE `UnauthorizedHardGate` + `UnauthorizedAuthority`.
  - Persist `HumanDecision` with `session_id = tx.session_id().to_owned()`.
- **`fork_branch(source_branch, at_seq, new_branch)`:** Validate `source_branch`, `new_branch`, `source_branch != new_branch`, `at_seq >= 1`. Pre-check `!store.load_state(source_branch)?.halted`, `read_all(source_branch)` + `replay_state_until(..., at_seq)` (`O(N)` under `LOCK_SH`) to obtain `(anchor_hash, base_state)`. Inside `with_write_tx(source_branch)`: re-check `!state.halted`, verify `tx.read_event(at_seq)?.hash == anchor_hash`, construct `BranchMeta` + `SessionState::from_fork(&meta, &base_state)?`, call `tx.create_fork(&meta, &initial_state)?`.

### 4.3 Query & Replay Services (`query.rs`, `replay.rs`)
- `get_state(branch)`: validate `branch`, return `store.load_state(branch)`.
- `get_recent_events(branch, limit, since_seq)`: validate `branch`, reject `limit == 0 || limit > MAX_RECENT_EVENTS_LIMIT` (`InvalidInput`), return `store.read_recent(branch, limit, since_seq)`.
- `get_handoff(branch, tail_limit)`: validate `branch`, reject `tail_limit > MAX_HANDOFF_TAIL_LIMIT` (`InvalidInput`); load `state`; if `tail_limit == 0` pass `&[]`, else `store.read_recent(branch, tail_limit, None)`; return `projector.to_compact_handoff(&state, &delta)`.
- `verify_chain(branch)`: validate `branch`, load `events = store.read_all(branch)?`, return `replay::verify_event_chain(branch, &events, &self.hasher)` (`Ok(0)` if empty; else checks `schema_version == 1`, `seq == 1..=N`, single `session`, `prev_hash` from `GENESIS`, and `hasher.verify_event_hash`).
- `replay_at(branch, target_seq)`: validate `branch`, reject `target_seq == 0` (`InvalidInput`), load `events = store.read_all(branch)?`, return `replay::replay_state_until(branch, &events, target_seq, &self.hasher)`.
- `list_branches()`: delegate to `store.list_branches()`.

## 5. Failure & Safety Matrix

| Adversarial Input / Fault | Detection Mechanism | Required Behavior | Max Resource Impact |
| :--- | :--- | :--- | :--- |
| Agent marks task `COMPLETED` citing `ToolCall` or no proof | `append_event` completion gate | Return `MissingVerificationProof` / `InvalidCompletionEvidence`, 0 seq advance | 1 event lookup |
| Agent cites stale `GREEN` proof after newer `RED` proof | `latest_proof_seq == Some(seq)` check | Return `InvalidCompletionEvidence` | `O(1)` map lookup |
| Agent cites revoked `HumanWaiver` (`superseded_by.is_some()`) | `state.decisions` + `tx.read_event` check | Return `InvalidCompletionEvidence` | `O(1)` + 1 lookup |
| Agent completes task while blocking `AUTHORIZE`/`ESCALATE` pending | `state.pending_gates` scan | Return `TaskBlockedByHumanGate` | `O(pending_gates)` |
| Agent spoofs `actor = "arlog-verifier"` or `EventDetail::Proof` | `append_event` privilege gate | SAE `UnauthorizedHardGate` + `VerifierImpersonation`/`InvalidInput` | `<= 10` writes / 60s |
| Tier 1 agent resolves blocking gate, issues waiver, or sets `supersedes_seq` | `record_human_decision` authority gate | SAE `UnauthorizedHardGate`/`HumanDecisionOverrideAttempt` + `UnauthorizedAuthority` | `<= 10` writes / 60s |
| Agent sends duplicate `request_id` to downgrade blocking gate to `INFORM` | `state.pending_gates.contains_key` | Return `InvalidInput`, gate untouched | `O(1)` lookup |
| Overnight loop fires 25 allowlist/override violations in 60s | Persistent `sae_windows` in `state.json` | Persist 10 `SecurityAudit` events; suppress 11..25 returning `RateLimitExceeded`; flush `suppressed_count: Some(15)` on next window | `<= 10` log lines / 60s |
| Oversized payload (`> 64 KB`) submitted to any command | `serialized.len() > MAX_EVENT_BYTES` | SAE `PayloadLimitExceeded` + `PayloadLimitExceeded` (or `RateLimitExceeded`) | `<= 1` bounded audit |
| Concurrent fork while source branch halted or mutated | Pre-check + `LOCK_EX` `halted` & `anchor_hash` check | Reject `BranchHalted` or `HashChainMismatch` | `O(N)` read, 0 orphan dirs |
| Tampered event in chain during `verify_chain` / `replay_at` | `verify_event_chain` BLAKE3 + `prev_hash` check | Fail closed with `HashChainMismatch` / `CorruptLedger` | `O(N)` single pass |

## 6. Falsifiable Acceptance Oracles

1. **O1 (Proof-Gated Completion — Happy, ToolCall, Stale Proof & Blocking Gate):** `StateUpdate(Completed)` succeeds with latest OS-verified `Proof(Green)` and fails with `MissingVerificationProof` (no evidence), `InvalidCompletionEvidence` (citing a `ToolCall`, a `Proof(Red)`, another task's proof, or a `GREEN` proof superseded by a newer `RED` proof), and `TaskBlockedByHumanGate` while an `AUTHORIZE`/`ESCALATE` request for that task is pending.
2. **O2 (Human Waiver & Revocation Lifecycle):** Tier 2 `HumanCli` waiver permits `StateUpdate(Completed, HumanWaiver { decision_seq })`; Tier 1 `AgentRecorded` waiver attempt audits `UnauthorizedHardGate` and returns `UnauthorizedAuthority`; Tier 2 revoking (`supersedes_seq`) the waiver invalidates subsequent completion attempts citing that waiver (`InvalidCompletionEvidence`).
3. **O3 (Two-Tier A2H Authority & Gate-Downgrade Prevention):** Duplicate active `request_id` in `request_human` fails with `InvalidInput`; Tier 1 resolving a non-blocking `Inform`/`Collect` gate succeeds; Tier 1 resolving a blocking `Authorize`/`Escalate` gate audits `UnauthorizedHardGate` + `UnauthorizedAuthority`; Tier 1 setting `supersedes_seq` audits `HumanDecisionOverrideAttempt` + `UnauthorizedAuthority`; Tier 2 resolving blocking gate clears `pending_gates` and unblocks task completion.
4. **O4 (Anti-Spoofing & `append_event` Boundary):** Submitting `actor = "arlog-verifier"` or `EventDetail::{Proof, SecurityAudit, HumanRequest, HumanDecision}` to `append_event` audits `UnauthorizedHardGate` and returns `VerifierImpersonation` / `InvalidInput`; raw secrets in submitted payloads/goals/decisions are redacted and zeroized prior to storage.
5. **O5 (Lock-Free `run_proof` Red/Green & Sandbox Failure Auditing):** Passing command records `Proof(Green)` (`actor = "arlog-verifier"`, `verified_by_os = true`); non-zero exit records `Proof(Red)` returning `Ok`; timeout records `SecurityAudit(ProofTimeout)` and returns `Err(ProofTimeout)`; `AllowlistDenied` / `ProofExecutionFailed` record `SecurityAudit(AllowlistDenied / ProofFailed)` and return the error; halted/missing branch fails fast in pre-flight without invoking `ProofRunner`.
6. **O6 (Persistent SAE Rate Guard & Cross-Window Flush):** Triggering 15 violations of the same type within `60s` persists exactly 10 `SecurityAudit` events (`Err(domain_err)`), suppresses violations 11–15 (`Err(RateLimitExceeded { suppressed_count: 1..=5 })`, zero extra log lines, `sae_windows` persisted in `state.json`), and advancing the clock `>= 60s` persists the 16th violation with `suppressed_count: Some(5)`. Oversized `> 64 KB` payload also triggers SAE `PayloadLimitExceeded`.
7. **O7 (Deterministic Replay, Chain Verification & Forked Ancestry Completion):** Empty branch `verify_chain` returns `Ok(0)`; populated branch verifies `1..=N` returning `Ok(N)`; tampering 1 field fails with `HashChainMismatch`; `replay_at(branch, 0)` returns `InvalidInput`; `replay_at(branch, k)` reproduces exact historical state at `seq = k`; `fork_branch` rejects halted sources, creates an isolated fork at `at_seq`, accepts inherited ancestor `GREEN` proof (`seq <= fork_seq`) for completion on the fork, and rejects sibling-branch or post-fork parent proofs.
8. **O8 (End-to-End Integration with Real `FileStore` + `Blake3Hasher` + `SystemClock` + `RegexRedactor` + `OsProofVerifier`):** Wires `CommandService` and `QueryService` over shared `Arc` real outbound adapters (exercising `&T`/`Arc<T>` blanket impls), runs `init` -> `set_goal` -> real `run_proof` (`Red` then `Green`) -> `StateUpdate(Completed)` -> `fork_branch` -> `verify_chain` -> `replay_at` -> `get_handoff` on disk with zero deadlocks and verified hash integrity.
