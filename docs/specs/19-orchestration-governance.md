# Technical Specification — Slice 19: Orchestration Governance

## 1. Metadata & Ownership Mode

- **Slice:** `19-orchestration-governance` (`v1.3` Phase 2 of 2)
- **Status:** `LOCKED` (approved under user full-auto authorization)
- **Owner Mode:** `agent-delegated`
- **Linked Brief / ADR:** `docs/briefs/19-orchestration-governance.md`, `docs/adr/0006-v1-3-orchestration-roadmap.md`
- **Target Paths:** `src/error.rs`, `src/core/domain/{bounds,event,state,reducer}.rs`, `src/core/ports/outbound.rs`, `src/core/services/{governance,command,query,session,diagnostics/{mod,audit}}.rs`, `src/adapters/outbound/{hasher,redactor,projector/{mod,handoff,dashboard,markdown,task_handoff}}.rs`, `src/adapters/inbound/{cli/{args,mode,handlers,workspace,mod},mcp/{mod,protocol,server,tools}}.rs`, `skills/arlog-ops/{SKILL.md,references/cli.md}`, `tests/orchestration_governance.rs`

## 2. Scope & Explicit Non-Goals

- **In Scope:**
  1. Tier-2 Workspace Orchestration Modes (`human_manual` default, `master_supervised`, `master_autonomous`), configurable bounds (`max_audit_rounds` `1..=10` default `3`; `autonomous_max_tasks` `1..=20` default `5`), and hash-chained Tier-2 `master_autonomous` run grants (`arlog mode show|set|grant|revoke-grant`).
  2. Task classification (`feature` | `chore`) and proof-gated Step Contract (`SPEC_LOCKED` → `IMPLEMENTED` → `AUDITED` → `COMPLETED`) with anti-replay post-rollback proof checks, phase-handoff claim auto-release (`SPEC_LOCKED`, `IMPLEMENTED`), distinct-actor auditor enforcement, and automatic remediation circuit-breaker escalation (`ESCALATE` gate at `max_audit_rounds`, fresh window on Tier-2 human approval).
  3. Layered Role Enforcement: core governance & distinct-actor invariants always active + optional MCP startup `--role <orchestrator|architect|implementer|auditor>` (`ARLOG_ROLE` env fallback; conflicts with `--read-only`), including verdict-only write scope for `--role auditor` and persisted `SecurityAudit(RoleViolation)` on violations.
  4. Orchestration lineage (`parent_session`, active mode, task class, phase, audit rounds, phase actor/model/role trail capped at `32` entries) surfaced across existing views (`status`, task-scoped handoff, `report`, `AuditDigest`) plus new `AuditDigest` flags (`STEP_CONTRACT_VIOLATION`, `ROLE_VIOLATION`, `AUDIT_CIRCUIT_BREAKER_TRIPPED`, `SAME_MODEL_AUDIT`, `UNROLED_ORCHESTRATED_MUTATION`).
  5. Updated slim bundled `skills/arlog-ops/SKILL.md` (`<= 8,192` B) and `skills/arlog-ops/references/cli.md` (`<= 16,384` B).
- **Non-Goals:** Cross-machine MCP transport/sync (`v2.0`), parallel intra-branch multi-slice swarms, standalone lineage query subcommand/tool, automated sub-agent spawning daemon, new crates in `Cargo.toml`.

## 3. Public Contracts & Constants

### 3.1 Compile-Time Bounds (`src/core/domain/bounds.rs`)
```rust
pub const DEFAULT_MAX_AUDIT_ROUNDS: u32 = 3;
pub const MIN_MAX_AUDIT_ROUNDS: u32 = 1;
pub const MAX_MAX_AUDIT_ROUNDS: u32 = 10;
pub const DEFAULT_AUTONOMOUS_MAX_TASKS: u32 = 5;
pub const MIN_AUTONOMOUS_MAX_TASKS: u32 = 1;
pub const MAX_AUTONOMOUS_MAX_TASKS: u32 = 20;
pub const MAX_AUDIT_VERDICT_SUMMARY_BYTES: usize = 2_048;
pub const MAX_TASK_LINEAGE_ENTRIES: usize = 32;
pub const MAX_TASK_IMPLEMENTER_ACTORS: usize = 32;
pub const MAX_TASK_IMPLEMENTER_MODELS: usize = 16;
```

### 3.2 Domain Types (`src/core/domain/{event,state}.rs`)
- Extend `SecurityViolation` with `StepContractViolation` (`STEP_CONTRACT_VIOLATION`) and `RoleViolation` (`ROLE_VIOLATION`).
- New enums/structs (all `Serialize, Deserialize`, `#[serde(default, skip_serializing_if = "...")]` on existing containers):
  ```rust
  #[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
  #[serde(rename_all = "snake_case")]
  pub enum OrchestrationMode { #[default] HumanManual, MasterSupervised, MasterAutonomous }

  #[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
  #[serde(rename_all = "snake_case")]
  pub enum TaskClass { #[default] Feature, Chore }

  #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
  #[serde(rename_all = "SCREAMING_SNAKE_CASE")]
  pub enum TaskPhase { SpecLocked, Implemented, Audited }

  #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
  #[serde(rename_all = "SCREAMING_SNAKE_CASE")]
  pub enum AuditVerdictOutcome { Pass, NeedsRemediation }

  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct AuditVerdict { pub outcome: AuditVerdictOutcome, pub summary: String }

  #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
  #[serde(rename_all = "snake_case")]
  pub enum AgentRole { Orchestrator, Architect, Implementer, Auditor }

  #[derive(Debug, Clone, Copy, PartialEq, Eq)]
  pub struct GovernancePolicy {
      pub mode: OrchestrationMode,
      pub max_audit_rounds: u32,
      pub autonomous_max_tasks: u32,
  }
  ```
- Additive field on `Event`: `#[serde(default, skip_serializing_if = "Option::is_none")] pub role: Option<AgentRole>`.
  - `Blake3Hasher::compute_digest`: when `event.role` is `Some(role)`, hash `b"role\0"` + length-prefixed `role.as_str().as_bytes()`. When `None`, feed zero bytes (100% v1.0–v1.2 + Slice 18 hash compatibility).
- Additive fields on `EventDetail::StateUpdate`:
  - `task_class: Option<TaskClass>`, `step_contract: Option<bool>`, `phase: Option<TaskPhase>`, `audit_verdict: Option<AuditVerdict>`, `spec_approval_seq: Option<u64>`.
- Additive field on `EventDetail::HumanDecision`:
  - `autonomous_grant_tasks: Option<u32>` (Tier-2 `HumanCli` only, `1..=20`, never carried over by `session new --carry-open`).
- Additive fields on `Config`:
  - `orchestration_mode: OrchestrationMode` (default `HumanManual`), `max_audit_rounds: Option<u32>` (`1..=10`), `autonomous_max_tasks: Option<u32>` (`1..=20`).
- Additive fields on `SessionState`:
  - `autonomous_grant: Option<AutonomousRunGrant>` (`{ decision_seq, actor, max_tasks, consumed_tasks: Vec<String> }`).
- Additive fields on `TaskRecord`:
  - `task_class: TaskClass`, `step_contract_enabled: bool`, `phase: Option<TaskPhase>`, `implemented_seq: Option<u64>`, `implemented_proof_seq: Option<u64>`, `last_remediation_seq: Option<u64>`, `implementer_actors: Vec<String>` (cap `32`), `implementer_models: Vec<String>` (cap `16`), `audit_round_in_window: u32`, `total_audit_rounds: u32`, `latest_audit_verdict: Option<RecordedAuditVerdict>`, `circuit_breaker_gate_id: Option<String>`, `lineage: Vec<PhaseLineageEntry>` (cap `32`, newest kept), `lineage_omitted: u32`.
- Extend `TaskContextPacket` with `orchestration_mode: OrchestrationMode`, `max_audit_rounds: u32`, `autonomous_grant: Option<AutonomousRunGrant>`.

### 3.3 Typed Errors (`src/error.rs` & `McpToolErrorCode`)
- `ArlogError::StepContractViolation { task: String, reason: String }` → `STEP_CONTRACT_VIOLATION` (exit `1`)
- `ArlogError::SelfAuditForbidden { task: String, actor: String }` → `SELF_AUDIT_FORBIDDEN` (exit `1`)
- `ArlogError::RoleUnauthorized { role: AgentRole, action: String }` → `ROLE_UNAUTHORIZED` (exit `1`)
- `ArlogError::AutonomousBudgetExhausted { max_tasks: u32, consumed: usize }` → `AUTONOMOUS_BUDGET_EXHAUSTED` (exit `1`)
- `ArlogError::AutonomousGrantRequired { task: String }` → `AUTONOMOUS_GRANT_REQUIRED` (exit `1`)
- All map to structured MCP `{ code, message, remediation }` (`remediation <= 256` B).

### 3.4 Service Signatures
- `CommandService`:
  - `pub fn with_governance(mut self, policy: GovernancePolicy) -> Self`
  - `pub fn governance_policy(&self) -> GovernancePolicy`
  - `pub fn append_event_with_context(&self, branch: &str, actor: &str, model_id: Option<&str>, role: Option<AgentRole>, caller_tier: AuthorityTier, payload: EventDetail) -> Result<Event, ArlogError>` (existing `append_event_with_model` delegates with `role: None`)
  - `pub fn request_human_with_context(...)`, `pub fn record_human_decision_with_context(...)` (propagate `role` onto `Event`)
  - `pub fn record_role_violation(&self, branch: &str, role: AgentRole, action: &str, reason: &str) -> Result<(), ArlogError>` (appends SAE-guarded `SecurityViolation::RoleViolation` and returns `Err(ArlogError::RoleUnauthorized { .. })`)
  - `pub fn grant_autonomous_run(&self, branch: &str, actor: &str, max_tasks: u32, rationale: Zeroizing<String>) -> Result<Event, ArlogError>` (Tier-2 CLI only)
  - `pub fn revoke_autonomous_run(&self, branch: &str, actor: &str, reason: Zeroizing<String>) -> Result<Event, ArlogError>` (Tier-2 CLI only; supersedes active grant decision)
- `QueryService`: `with_governance(policy: GovernancePolicy) -> Self`; passes `GovernancePolicy` into `TaskContextPacket`, `Projector` (`to_task_handoff_with_policy` / `to_compact_handoff_with_policy` / `to_dashboard_with_policy` / `to_markdown_session_with_policy` with default trait methods preserving backward compatibility), and `build_audit_digest_with_policy`.

## 4. Data Layout & Execution Mechanics

### 4.1 Step Contract State Machine (`src/core/services/governance.rs`)
- **Governance Activation:** `full_contract = match mode { HumanManual => opt_in, MasterSupervised | MasterAutonomous => effective_class == Feature || opt_in }`.
- **Anti-Downgrade Invariant:** In `MasterSupervised` or `MasterAutonomous`, Tier-1 callers CANNOT change an existing `Feature` task to `Chore` or pass `step_contract: Some(false)` on a governed task (`StepContractViolation` + SAE).
- **Phase Transitions (under `LOCK_EX`, before persisting `StateUpdate`):**
  1. `phase: Some(SpecLocked)`: Requires non-terminal status, `audit_verdict.is_none()`, `claim` is `None | Some(Release)`, and valid `spec_path` (in payload or already on task). In `MasterSupervised` (Tier-1): requires an active non-superseded Tier-2 `HumanDecision` targeting `task` (`!is_proof_waiver`; matched via `spec_approval_seq` if supplied, else latest active Tier-2 decision for `task`). In `MasterAutonomous` (Tier-1): requires active `state.autonomous_grant`; if `task` not yet in `consumed_tasks` and `consumed_tasks.len() >= grant.max_tasks.min(policy.autonomous_max_tasks) as usize`, fail closed `AutonomousBudgetExhausted` + SAE. Reducer auto-releases `record.claim = None` and records `task` in `grant.consumed_tasks`.
  2. `phase: Some(Implemented)`: Requires status `InProgress`, `audit_verdict.is_none()`, `claim` is `None | Some(Release)`. If `full_contract`, current phase MUST be `Some(SpecLocked)` or `Some(Implemented)` (not `None`). Requires `record.latest_proof_verified && record.latest_proof_stage == Some(ProofStage::Green)` with `proof_seq > record.last_remediation_seq.unwrap_or(0)` and fresh non-mutated/non-truncated git state (verified against `workspace_state` when git-bound). Reducer records `event.actor` in `implementer_actors`, `event.model_id` in `implementer_models`, sets `implemented_seq` & `implemented_proof_seq`, and auto-releases `record.claim = None`.
  3. `audit_verdict: Some(verdict)`: Requires `status == InProgress`, `evidence.is_none()`, `claim.is_none()`, `artifacts.is_empty()`, `spec_path.is_none()`, `context_files.is_empty()`, `depends_on.is_empty()`. `summary` trimmed non-empty, `<= 2,048` B, no control/BiDi chars, redacted & zeroized before hashing. Current `record.phase` MUST be `Some(Implemented)` with valid post-rollback `Proof(GREEN)` (`implemented_proof_seq > last_remediation_seq.unwrap_or(0)`). **Distinct-Actor Check:** If `record.implementer_actors.contains(&actor)`, reject fail-closed `SelfAuditForbidden` + SAE `StepContractViolation`.
     - `Outcome::Pass`: requires `phase == Some(Audited)`. Sets `record.phase = Some(Audited)`.
     - `Outcome::NeedsRemediation`: requires `phase.is_none()`. Increments `audit_round_in_window` & `total_audit_rounds`, sets `last_remediation_seq = Some(event.seq)`, rolls `record.phase` back to `Some(SpecLocked)`. If `audit_round_in_window >= policy.max_audit_rounds`, atomically appends a second event inside the same `LOCK_EX` transaction: `EventDetail::HumanRequest` (`actor: arlog-verifier`, `intent: Escalate`, `blocking: true`, bounded deterministic `request_id`), setting `record.status = Blocked` and `record.circuit_breaker_gate_id = Some(request_id)`.
  4. **Circuit-Breaker Reset:** When a Tier-2 `HumanDecision` clears `record.circuit_breaker_gate_id`, reducer clears `circuit_breaker_gate_id = None`, resets `audit_round_in_window = 0` (preserving `total_audit_rounds`), transitions `status = InProgress` at `phase = Some(SpecLocked)`, and appends `CircuitBreakerReset` to lineage.
  5. `status: Completed`: If `full_contract` and evidence is NOT `HumanWaiver`: requires `record.phase == Some(Audited)`, `latest_audit_verdict.outcome == Pass`, `verdict.seq >= implemented_seq`, and all referenced proof seqs strictly `> last_remediation_seq.unwrap_or(0)`.
- **Implementer Tracking:** `FileDiff { task: Some(t) }`, `StateUpdate` with `phase == Some(Implemented)`, non-empty `artifacts`, or `Claim`/`Reclaim` when `phase == Some(SpecLocked)` (or non-governed) records `event.actor` in `implementer_actors` (cap `32`) and `event.model_id` in `implementer_models` (cap `16`).
- **Claim Bypass Safety for Auditor:** `audit_verdict: Some(_)` does not acquire a claim; if a task is still claimed by another actor (e.g. legacy/manual flow), an auditor submitting a pure `audit_verdict` is still rejected only if the task is not in `IMPLEMENTED` (which auto-releases claims).

### 4.2 MCP `--role` Authorization Matrix
- CLI: `arlog mcp [--read-only | --role <orchestrator|architect|implementer|auditor>] [--default-actor <NAME>] [--model-id <NAME>]`. Env fallback: `ARLOG_ROLE` (overridden by `--role`; ignored/rejected with `--read-only`).
- `tools/list`: `--read-only` exposes `6` read tools; `--role auditor` exposes the `6` read tools + `arlog_append_event` (verdict-only description); other roles expose all `11` tools (or scoped subset) with role enforcement at dispatch.
- Dispatch enforcement (fails closed with `RoleUnauthorized` + persisted SAE `SecurityViolation::RoleViolation` on violation):
  - `orchestrator`: allows `rationale`, `tool_call`, `request_human`, `record_decision`, `state_update` (forbids `file_diff`, `run_proof`, `run_proof_suite`, `phase: Implemented`, `audit_verdict`).
  - `architect`: allows `rationale`, `tool_call`, `request_human`, `record_decision`, `state_update` (forbids `file_diff`, `run_proof`, `run_proof_suite`, `phase: Implemented | Audited`, `audit_verdict`, `status: Completed | Cancelled`).
  - `implementer`: allows `rationale`, `tool_call`, `file_diff`, `run_proof`, `run_proof_suite`, `request_human`, `record_decision`, `state_update` (forbids `phase: SpecLocked | Audited`, `audit_verdict`, `status: Completed | Cancelled`, `claim: Reclaim`).
  - `auditor`: allows **ONLY** `state_update` carrying `audit_verdict: Some(_)` (with `status: InProgress` and no pointer/claim/artifact/evidence fields); forbids every other mutating tool or `state_update` form.
  - Omitted `--role`: backward-compatible Tier-1 (core invariants still strictly enforced; `AuditDigest` emits `LOW` `UNROLED_ORCHESTRATED_MUTATION` when `mode != HumanManual`).

### 4.3 CLI `arlog mode` & Existing View Extensions
- Tier-2 CLI `arlog mode`:
  - `arlog mode show [--json]`
  - `arlog mode set <human_manual|master_supervised|master_autonomous> [--max-audit-rounds <1..=10>] [--autonomous-max-tasks <1..=20>]`
  - `arlog mode grant --tasks <1..=20> [--rationale <TEXT>] [--actor <NAME>]`
  - `arlog mode revoke-grant [--reason <TEXT>] [--actor <NAME>]`
- `task_handoff.rs`: adds compact `mode`, `class`, `phase`, `audit_round`, `latest_audit`, and Tier-3 `lineage` strictly within `max_bytes` (`512..=8,192` B), never starving Tier-0 core or Tier-1 gates/alerts.
- `handoff.rs`, `dashboard.rs`, `markdown.rs`: render `parent_session`, active `mode`, active `autonomous_grant`, task `[FEATURE]`/`[CHORE]`, `phase`, `audit_round`, latest verdict (`actor`/`model_id`), and compact lineage.
- `AuditDigest`: adds `orchestration_mode`, `autonomous_grant`, task governance fields, and 5 risk flags (`STEP_CONTRACT_VIOLATION` High, `ROLE_VIOLATION` High, `AUDIT_CIRCUIT_BREAKER_TRIPPED` High, `SAME_MODEL_AUDIT` Medium, `UNROLED_ORCHESTRATED_MUTATION` Low).

## 5. Failure & Safety Matrix

| Adversarial Input / Fault | Detection Mechanism | Required Behavior | Max Resource Impact |
| :--- | :--- | :--- | :--- |
| Tier-1 MCP attempts to switch mode or issue autonomous grant | No MCP tool + `authority_tier != HumanCli` check | Reject `UnauthorizedAuthority` + SAE `UnauthorizedHardGate` | 1 bounded audit event |
| Tier-1 downgrades existing `Feature` task to `Chore` or `step_contract: false` in orchestrated mode | Anti-downgrade check under `LOCK_EX` | Reject `StepContractViolation` + SAE `StepContractViolation` | 1 bounded audit event |
| Implementer submits `audit_verdict` for own task | `record.implementer_actors.contains(actor)` under `LOCK_EX` | Reject `SelfAuditForbidden` + SAE `StepContractViolation` | 1 bounded audit event |
| Auditor (`--role auditor`) invokes `file_diff`, `run_proof`, `claim`, or `COMPLETED` | Role guard in MCP dispatcher + `record_role_violation` | Reject `RoleUnauthorized` + SAE `RoleViolation` | 1 bounded audit event |
| Phase skip (`COMPLETED` without `AUDITED`, `AUDITED` without `IMPLEMENTED`, `IMPLEMENTED` without `SPEC_LOCKED`) | Step Contract validator under `LOCK_EX` | Reject `StepContractViolation` + SAE `StepContractViolation` | 1 bounded audit event |
| Replay of pre-rollback `Proof(GREEN)` after `NEEDS_REMEDIATION` | `proof_seq <= last_remediation_seq` check | Reject `StepContractViolation` + SAE `StepContractViolation` | 1 bounded audit event |
| Remediation loop reaches `max_audit_rounds` (`3`) | `audit_round_in_window >= max_audit_rounds` in `LOCK_EX` | Persist verdict + atomically append blocking `ESCALATE` gate (`BLOCKED`); further work fails `TaskBlockedByHumanGate` | 2 bounded events |
| `master_autonomous` lacks grant or reaches task `N + 1` | Grant lookup & `consumed_tasks.len() >= cap` under `LOCK_EX` | Fail closed `AutonomousGrantRequired` / `AutonomousBudgetExhausted` + SAE | 1 bounded audit event |
| Secret pasted in `audit_verdict.summary` or over-cap `> 2,048` B | `EventDetail::validate()` + `Redactor::sanitize_payload` | Reject `> 2,048` B `InvalidInput`; redact & zeroize secrets before hash | `<= 2,048` B |
| `--read-only` combined with `--role` or invalid `ARLOG_ROLE` | CLI / MCP startup validation | Fail closed `EXIT_USAGE` before opening server loop | 0 ledger writes |
| Legacy `v1.0–v1.2` + Slice 18 ledger missing Slice 19 fields | `#[serde(default)]` + conditional `role` hashing | Verifies with 100% identical BLAKE3 hashes; `human_manual` unchanged | Zero migration cost |

## 6. Falsifiable Acceptance Oracles

1. **O1 (Tier-2 Mode Config & Backward Compatibility):** Default config is `human_manual` (`max_audit_rounds = 3`, `autonomous_max_tasks = 5`); `arlog mode set master_supervised --max-audit-rounds 4` persists validated config and fails closed on out-of-range bounds (`0`, `11`, `21`); legacy v1.2/Slice 18 events verify with identical BLAKE3 hashes and default `human_manual` completion remains unchanged.
2. **O2 (`master_supervised` Feature vs. Chore Flow & Claim Auto-Release):** In `master_supervised`, a `feature` task requires `spec_path` + Tier-2 human decision before `SPEC_LOCKED` (auto-releasing claim), fresh `Proof(GREEN)` before `IMPLEMENTED` (auto-releasing claim), distinct-actor `AUDITED(PASS)`, and fresh proof before `COMPLETED`. A `chore` task completes with fresh `Proof(GREEN)` without `SPEC_LOCKED`/`AUDITED`; Tier-1 cannot downgrade an existing `feature` task to `chore`.
3. **O3 (`master_autonomous` Grant, Cap Exhaustion & Revocation):** In `master_autonomous`, locking a feature without a grant fails with `AUTONOMOUS_GRANT_REQUIRED`. `arlog mode grant --tasks 2` allows `SPEC_LOCKED` on tasks 1 and 2; task 3 fails closed with `AUTONOMOUS_BUDGET_EXHAUSTED` + SAE. `arlog mode revoke-grant` immediately invalidates remaining budget; `session new --carry-open` does NOT carry over autonomous grants.
4. **O4 (Distinct-Actor Separation of Duties & Same-Model Advisory):** An actor who submitted `FileDiff` or `IMPLEMENTED` on task `T` submitting `audit_verdict` fails with `SELF_AUDIT_FORBIDDEN` + SAE `STEP_CONTRACT_VIOLATION`. A distinct auditor actor with the same `model_id` succeeds while `AuditDigest` emits `MEDIUM` `SAME_MODEL_AUDIT`; a distinct `model_id` emits no `SAME_MODEL_AUDIT`.
5. **O5 (Anti-Replay Rollback, Circuit Breaker & Tier-2 Reset):** On `NEEDS_REMEDIATION`, phase rolls back to `SpecLocked`; attempting `IMPLEMENTED` with the old pre-rollback `Proof(GREEN)` fails closed. After `3` `NEEDS_REMEDIATION` rounds, the task automatically becomes `BLOCKED` with a blocking `ESCALATE` gate (`AUDIT_CIRCUIT_BREAKER_TRIPPED` in `AuditDigest`) and blocks further transitions. Tier-2 `arlog approve --task T` unblocks the task, resets `audit_round_in_window` to `0` while keeping `total_audit_rounds == 3`, and allows a fresh remediation window.
6. **O6 (Layered `--role` Enforcement & Unroled Advisory):** MCP with `--role auditor` exposes read tools + verdict-only `arlog_append_event`, allows `audit_verdict`, and rejects `file_diff`/`run_proof`/`COMPLETED` with `ROLE_UNAUTHORIZED` + persisted `SecurityViolation::RoleViolation` (`ROLE_VIOLATION` in `AuditDigest`). `--role implementer` rejects `SPEC_LOCKED`/`COMPLETED`/`Reclaim`; `--role architect` rejects `file_diff`/`IMPLEMENTED`/`COMPLETED`; `--role orchestrator` rejects `file_diff`/`run_proof`/`IMPLEMENTED`/`audit_verdict`. `--read-only --role auditor` fails with `EXIT_USAGE`. Omitting `--role` in `master_supervised` still enforces core Step Contract and emits `LOW` `UNROLED_ORCHESTRATED_MUTATION` in `AuditDigest`.
7. **O7 (Lineage Views, Budget Safety & Redaction):** Secrets in `audit_verdict.summary` are redacted before persistence; `summary > 2,048` B is rejected. Materialized `lineage` stays capped at `<= 32` entries with `lineage_omitted` tracked. `arlog_get_state(task, max_bytes: 512)` remains `<= 512` B valid UTF-8 YAML preserving core header/gates/alerts alongside governance metadata; `status`, `report`, `TaskContextPacket`, and `AuditDigest` display mode, class, phase, rounds, and lineage.
8. **O8 (Skill Bounds & Quality Gate):** `EMBEDDED_ARLOG_OPS_SKILL.len() <= 8_192`, `EMBEDDED_ARLOG_CLI_REF.len() <= 16_384`, `MCP_INITIALIZE_INSTRUCTIONS.len() <= 2_048`; `cargo fmt --all -- --check && cargo clippy --all-targets --all-features -- -D warnings && cargo test --all-targets` passes 100% with `#![forbid(unsafe_code)]`, zero forbidden imports in `src/core/`, and unchanged `Cargo.toml`.
