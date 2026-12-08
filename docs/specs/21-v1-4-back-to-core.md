# Technical Specification — Slice 21: `v1.4.0` Back to Core

## 1. Metadata & Ownership Mode

- **Slice:** `21-v1-4-back-to-core` (`v1.4.0`)
- **Status:** `LOCKED` (approved under user full-auto authorization)
- **Owner Mode:** `agent-delegated`
- **Linked Brief / ADR:** `docs/briefs/21-v1-4-back-to-core.md`, `docs/adr/0007-v1-4-back-to-core.md` (supersedes `ADR-0006`; `v1.3.x` archived under git tag `archive/v1.3-orchestration`)
- **Target Paths:**
  - Delete: `src/core/services/governance.rs`, `src/adapters/inbound/cli/mode.rs`, `tests/orchestration_governance.rs`, `docs/briefs/{18,19,20}-*.md`, `docs/specs/{18,19,20}-*.md`
  - Modify: `src/error.rs`, `src/core/domain/{bounds,event,state,reducer}.rs`, `src/core/ports/outbound.rs`, `src/core/services/{mod,command,query,session,diagnostics/{mod,audit}}.rs`, `src/adapters/outbound/{hasher,redactor,filestore/recovery,projector/{mod,dashboard,handoff,markdown,task_handoff}}.rs`, `src/adapters/inbound/{cli/{args,handlers,workspace,mod},mcp/{mod,protocol,server,tools}}.rs`, `skills/arlog-ops/{SKILL.md,references/cli.md}`, `tests/{cli_adapter,core_cqrs_gates,core_domain_ports,cross_session_context_bus,crypto_clock_redactor,diagnostics_readonly_audit,git_state_binding,mcp_server,projector_views,v1_3_1_dogfood_patch}.rs`, `Cargo.toml`, `Cargo.lock`, `README.md`, `docs/HANDOFF.md`
  - Read-Only (DO NOT TOUCH): `docs/BLUEPRINT.md`, `AGENTS.md`

## 2. Scope & Explicit Non-Goals

- **In Scope:**
  1. Remove all 3-seat orchestration governance types, validators, bounds, error variants, services, CLI subcommands/flags, MCP roles/verdict tool, reducer branches, projector fields, and audit flags introduced in Slice 19 and Slice 20.
  2. Retain 100% of `v1.2.0` + Slice 18 Cross-Session Context Bus (`status --task`, `arlog_get_state(task, max_bytes)`, `spec_path`, `context_files`, `depends_on`, `latest_rationale_summary`, single-writer `TaskClaimAction` + `arlog claim`, slim split skill) + Slice 20 core improvements (multi-path `file_diff.paths`, `SUPERSEDED_PROOF_RISK`, `MISSING_TASK_RATIONALE` seq fix, `yaml_quote_bounded` fix, `claim` rendering across views).
  3. Refresh `skills/arlog-ops/SKILL.md` (target `<= 5,500` B, hard cap `<= 8,192` B), `skills/arlog-ops/references/cli.md` (`<= 16,384` B), MCP `initialize.instructions` (`<= 2,048` B), and `README.md` for `v1.4.0`.
  4. Rename/replace `tests/v1_3_1_dogfood_patch.rs` with `tests/v1_4_back_to_core.rs` covering every retained Slice 20 core fix plus every `v1.4.0` pruning/fail-closed oracle; update existing integration tests to remove orchestration references.
  5. Bump crate version in `Cargo.toml` / `Cargo.lock` to `1.4.0`.
- **Non-Goals:** Read-only deserialization/hash shims for removed `v1.3` event fields; deprecation hints for removed CLI/MCP surfaces; editing `docs/BLUEPRINT.md` or `AGENTS.md`; new dependencies in `Cargo.toml`; `v2.0` cross-machine transport/sync.

## 3. Public Contracts & Constants

### 3.1 Removed Constants & Helpers (`src/core/domain/bounds.rs`)
- Remove: `DEFAULT_MAX_AUDIT_ROUNDS`, `MIN_MAX_AUDIT_ROUNDS`, `MAX_MAX_AUDIT_ROUNDS`, `DEFAULT_AUTONOMOUS_MAX_TASKS`, `MIN_AUTONOMOUS_MAX_TASKS`, `MAX_AUTONOMOUS_MAX_TASKS`, `MAX_AUDIT_VERDICT_SUMMARY_BYTES`, `MAX_TASK_LINEAGE_ENTRIES`, `MAX_TASK_IMPLEMENTER_ACTORS`, `MAX_TASK_IMPLEMENTER_MODELS`, `validate_max_audit_rounds`, `validate_autonomous_max_tasks`, `validate_audit_verdict_summary`.
- Retain unchanged: `DEFAULT_TASK_HANDOFF_BYTES = 2_048`, `MIN_TASK_HANDOFF_BYTES = 512`, `MAX_TASK_HANDOFF_BYTES = 8_192`, `MAX_TASK_CONTEXT_FILES = 16`, `MAX_TASK_DEPENDS_ON = 8`, `MAX_RECLAIM_REASON_BYTES = 1_024`, `MAX_ACTIVE_CLAIMS_PER_BRANCH = 1`, `MAX_FILE_DIFF_PATHS = 32`, `MAX_ARTIFACT_PATH_BYTES = 512`, `MAX_EMBEDDED_CORE_SKILL_BYTES = 8_192`, `MAX_EMBEDDED_CLI_REF_BYTES = 16_384`, `MAX_MCP_INSTRUCTIONS_BYTES = 2_048`, `validate_actor_input`, `validate_context_path`, `validate_model_id`, `contains_bidi_char`.

### 3.2 Domain Types (`src/core/domain/{event,state}.rs`)
- **Removed types:** `OrchestrationMode`, `TaskClass`, `TaskPhase`, `AuditVerdictOutcome`, `AuditVerdict`, `AgentRole`, `GovernancePolicy`, `AutonomousRunGrant`, `RecordedAuditVerdict`, `LineageEventKind`, `PhaseLineageEntry`.
- **Removed enum variants:** `SecurityViolation::{StepContractViolation, RoleViolation}` (retain `TaskClaimViolation`).
- **Removed fields:**
  - `Event.role`
  - `EventDetail::StateUpdate::{task_class, step_contract, phase, audit_verdict, spec_approval_seq}` (retain `spec_path`, `context_files`, `depends_on`, `claim`)
  - `EventDetail::HumanDecision::{autonomous_grant_tasks, orchestration_mode}`
  - `SessionState.autonomous_grant`
  - `TaskContextPacket::{orchestration_mode, max_audit_rounds, autonomous_grant}`
  - `TaskRecord::{task_class, step_contract_enabled, phase, implemented_seq, implemented_proof_seq, implemented_actor, implemented_model, last_remediation_seq, implementer_actors, implementer_actors_overflow, implementer_models, implementer_models_overflow, audit_round_in_window, total_audit_rounds, latest_audit_verdict, circuit_breaker_gate_id, lineage, lineage_omitted}`
  - `RecordedDecision::{autonomous_grant_tasks, orchestration_mode}`
  - `Config::{orchestration_mode, max_audit_rounds, autonomous_max_tasks}` (and methods `effective_max_audit_rounds`, `effective_autonomous_max_tasks`, `governance_policy`)
  - `HumanDecisionInput::{autonomous_grant_tasks, orchestration_mode}`
- **Retained untouched:** `EventDetail::FileDiff.paths: Vec<String>`, `TaskClaimAction`, `TaskClaim`, `TaskReclaimRecord`, `TaskDependencyStatus`, `TaskContextPacket` (Context Bus fields), `TaskRecord::{latest_rationale_summary, spec_path, context_files, depends_on, claim, last_reclaim}`.

### 3.3 Errors (`src/error.rs` & `McpToolErrorCode`)
- Remove: `ArlogError::{StepContractViolation, SelfAuditForbidden, RoleUnauthorized, AutonomousBudgetExhausted, AutonomousGrantRequired}` and matching MCP error codes.
- Retain: `TaskNotFound`, `TaskClaimConflict`, `ActiveClaimLimitExceeded`, `UnauthorizedTaskMutation`, and all `v1.0–v1.2` errors.

### 3.4 Services, Ports, CLI & MCP Surface
- **Delete module:** `src/core/services/governance.rs` (remove `pub mod governance;` from `src/core/services/mod.rs`).
- **`CommandService`:** Remove `record_mode_change`, `record_security_audit` role hooks, and all governance/step-contract/grant checks; retain `append_event_with_model` (drop `role: Option<AgentRole>` parameter from `append_event_with_context` / consolidate back to `append_event_with_model`), `manage_task_claim`, `record_decision`, `run_proof`, `run_proof_suite`, `request_human`.
- **`QueryService` & `Projector`:** Remove `GovernancePolicy` parameters from `to_handoff`, `to_dashboard`, `to_task_handoff`, `to_markdown_report`, `get_handoff`, `get_task_handoff`, `get_task_context`, `get_dashboard`, `get_markdown_report`.
- **`AuditDigest` (`src/core/services/diagnostics/audit.rs`):**
  - Remove `RiskFlagCode::{StepContractViolation, RoleViolation, AuditCircuitBreakerTripped, SameModelAudit, UnroledOrchestratedMutation}` and `AuditDigest::{orchestration_mode, max_audit_rounds, autonomous_grant}` and `AuditTaskSummary` orchestration fields (`task_class`, `phase`, `audit_round_in_window`, `total_audit_rounds`, `latest_audit_verdict`, `lineage`).
  - Retain `TaskClaimViolation`, `ForcedClaimReclaim`, `SupersededProofRisk` (`LOW`, never downgrades `ProofMutatedWorkspace`/`UnverifiedProof`), and `MissingTaskRationale` non-zero `seq` fix.
- **CLI (`src/adapters/inbound/cli/`):**
  - Remove `Commands::Mode` and delete `mode.rs`.
  - Remove `--role` flag and `ARLOG_ROLE` env fallback from `Commands::Mcp` (retain `--read-only`, `--default-actor`, `--model-id`).
  - Retain `arlog claim`, `arlog status --task`, `arlog skill print [--cli-ref]`, `arlog skill install`.
- **MCP (`src/adapters/inbound/mcp/`):**
  - Remove `arlog_submit_audit_verdict` tool and all `AgentRole` routing/filtering (`server.rs`, `tools.rs`, `protocol.rs`).
  - Exposed tools: **11 tools** (read-write default) and **6 tools** (`--read-only`).
  - `StateUpdateArgs` retains `#[serde(deny_unknown_fields)]` with only `task`, `status`, `evidence`, `note`, `artifacts`, `spec_path`, `context_files`, `depends_on`, `claim`.

## 4. Data Layout / Execution Mechanics

1. **BLAKE3 Hasher (`src/adapters/outbound/hasher.rs`):** Remove the `if let Some(role) = event.role` block. Canonical hash input is identical to `v1.0–v1.2` + Slice 18 + multi-path `file_diff` (`HASH_DOMAIN_V1 || schema_version || seq || id || ts || session || branch || actor || prev_hash || serde_json(detail) || optional model_id`).
2. **Claim Lifecycle (`src/core/domain/reducer.rs`, `src/core/services/command.rs`):**
   - `TaskClaimAction::Claim` requires no active claim on another task in the branch (max `1`) and no conflicting holder on the target task.
   - `TaskClaimAction::Release` releases the caller's own claim (Tier-2 CLI may release any claim).
   - `TaskClaimAction::Reclaim { reason }` takes over an existing claim with redacted `reason` (`<= 1,024` B) and records `TaskReclaimRecord`.
   - Terminal `StateUpdate` (`COMPLETED` or `CANCELLED`) auto-releases any active claim on that task. (No phase-handoff auto-release since phases no longer exist.)
3. **Config Upgrade Tolerance (`src/core/domain/state.rs`):** `Config` omits `#[serde(deny_unknown_fields)]`, so `.arlog/config.json` files from `v1.3.x` containing `orchestration_mode`, `max_audit_rounds`, or `autonomous_max_tasks` deserialize cleanly without error and drop those keys on next atomic write.
4. **Redaction (`src/adapters/outbound/redactor.rs`):** Remove `AuditVerdict` redaction branch; retain unconditional redaction + post-redaction clamping on `FileDiff.{path, paths, summary}`, `StateUpdate.{spec_path, context_files, claim.reclaim.reason}`, `Rationale`, `ToolCall`, `HumanRequest`, `HumanDecision`.

## 5. Failure & Safety Matrix

| Adversarial Input / Fault | Detection Mechanism | Required Behavior | Max Resource Impact |
| :--- | :--- | :--- | :--- |
| CLI invocation `arlog mode ...` or `arlog mcp --role auditor` | `clap` parser | Reject immediately with non-zero exit code; zero ledger mutation | O(argv) |
| `ARLOG_ROLE=auditor arlog mcp` | Env ignored by CLI/MCP | No role restriction or role tagging applied; normal 11-tool MCP (or 6-tool with `--read-only`) | O(1) |
| MCP call to `arlog_submit_audit_verdict` | MCP tool dispatcher | Reject as unknown tool (`-32601` / tool error); zero ledger mutation | O(1) |
| MCP `state_update` with removed fields (`phase`, `audit_verdict`, `task_class`, `step_contract`, `spec_approval_seq`) | `#[serde(deny_unknown_fields)]` | Fail closed with invalid-params error; zero ledger mutation | O(payload <= 64 KiB) |
| Legacy `v1.3.x` `.arlog/config.json` with `orchestration_mode` / `max_audit_rounds` / `autonomous_max_tasks` | `serde_json` tolerant deserialize | Load cleanly with zero error; omit removed keys on subsequent config persist | O(config <= 64 KiB) |
| Legacy `v1.3.x` `.jsonl` containing event with `role` or `phase` or `orchestration_mode` | `Blake3Hasher::verify_event_hash` | Fail closed with `HashChainMismatch` on verify/open | O(log scan) |
| Legacy `v1.3.x` `.jsonl` containing `STEP_CONTRACT_VIOLATION` or `ROLE_VIOLATION` | `serde_json` enum decode | Fail closed with `CorruptLedger` | O(line <= 64 KiB) |
| Dirty/truncated proof superseded by newer clean OS-verified `GREEN` proof vs. `ProofMutatedWorkspace` | `AuditDigest` risk evaluator | Downgrade non-cited dirty/truncated proof to `LOW: SUPERSEDED_PROOF_RISK`; never downgrade `ProofMutatedWorkspace` or `UnverifiedProof` | O(events) |
| Secret inside `file_diff.path`, `file_diff.paths`, `spec_path`, `context_files`, or `claim.reclaim.reason` | `Redactor::sanitize_payload` | Redact before persistence, clamp `<= 512` B (or `<= 1,024` B for reclaim), zeroize buffers on drop | O(payload <= 64 KiB) |

## 6. Falsifiable Acceptance Oracles

1. **O1 — Removed CLI Surfaces Fail Closed:** Running `arlog mode show` and `arlog mcp --role auditor` both exit non-zero via `clap` with zero disk writes.
2. **O2 — `ARLOG_ROLE` Env Ignored:** Starting `arlog mcp` with `ARLOG_ROLE=auditor` advertises all 11 standard tools (not 7) and persists events without any `role` JSON field.
3. **O3 — Removed MCP Tool & Fields Fail Closed:** Calling `arlog_submit_audit_verdict` returns an unknown-tool error; calling `arlog_append_event` `state_update` with `phase`, `audit_verdict`, `task_class`, `step_contract`, or `spec_approval_seq` fails closed via `deny_unknown_fields` with zero ledger writes.
4. **O4 — MCP Tool Counts:** `tools/list` returns exactly **11** tools in default mode and exactly **6** tools in `--read-only` mode.
5. **O5 — Legacy `v1.3` `config.json` Upgrade Tolerance:** A workspace whose `.arlog/config.json` contains `"orchestration_mode": "master_autonomous"`, `"max_audit_rounds": 4`, and `"autonomous_max_tasks": 7` loads cleanly via `status`/`verify`/`allowlist add`, and after `allowlist add` the rewritten `config.json` omits all three legacy keys.
6. **O6 — Legacy `v1.3` Orchestration Events Fail Verification:** A `.jsonl` event hashed under `v1.3` with `role: "auditor"` or `phase: "SPEC_LOCKED"` fails `verify_chain` with `HashChainMismatch`; a `STEP_CONTRACT_VIOLATION` / `ROLE_VIOLATION` event fails with `CorruptLedger`.
7. **O7 — `v1.0–v1.2` + Context Bus + Multi-Path Diff Chain Continuity:** Existing `v1.0–v1.2` vectors, Slice 18 Context Bus + Claim events, and Slice 20 multi-path `file_diff` events serialize, reduce, project, and verify identically under `v1.4.0`.
8. **O8 — Retained Slice 20 Core Fixes:** Multi-path `file_diff` (redaction + post-redaction clamp + conflict rejection + legacy comma-split dedup), `SUPERSEDED_PROOF_RISK` downgrade (with `ProofMutatedWorkspace`/`UnverifiedProof` immune and post-completion dirty proofs NOT falsely downgraded), `MISSING_TASK_RATIONALE` non-zero `seq`, `yaml_quote_bounded` clean `... [truncated]`, and `claim` rendering in `report`/`handoff`/`audit_digest`/`tail`/`tail --csv` all pass deterministic tests.
9. **O9 — Embedded Skill & Instructions Caps:** `skills/arlog-ops/SKILL.md` is `<= 8,192` B (target `<= 5,500` B) with zero references to `arlog mode`, `--role`, `master_autonomous`, `step_contract`, or `arlog_submit_audit_verdict`; `references/cli.md <= 16,384` B; MCP `initialize.instructions <= 2,048` B.
10. **O10 — Quality Gate & Purity:** `cargo fmt --all -- --check && cargo clippy --all-targets --all-features -- -D warnings && cargo test --all-targets` exits `0` with zero warnings, zero `unsafe`, and hexagonal purity intact in `src/core/`.
