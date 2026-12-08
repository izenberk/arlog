# Technical Specification — Slice 20: Orchestration Dogfood Patch (`v1.3.1`)

## 1. Metadata & Ownership Mode

- **Slice:** `20-v1-3-1-orchestration-dogfood-patch` (`v1.3.1` patch release)
- **Status:** `LOCKED` (approved by human for full-auto execution)
- **Owner Mode:** `agent-delegated`
- **Linked Brief / ADR:** `docs/briefs/20-v1-3-1-orchestration-dogfood-patch.md`, `docs/specs/19-orchestration-governance.md`, `docs/adr/0006-v1-3-orchestration-roadmap.md`
- **Target Paths:** `src/core/domain/{bounds,event,state,reducer}.rs`, `src/core/services/{governance,command,session,diagnostics/{mod,audit}}.rs`, `src/adapters/outbound/{redactor,projector/{mod,handoff,dashboard,markdown,task_handoff}}.rs`, `src/adapters/inbound/{cli/{args,mode},mcp/{protocol,tools}}.rs`, `skills/arlog-ops/{SKILL.md,references/cli.md}`, `tests/v1_3_1_dogfood_patch.rs`, `Cargo.toml`, `Cargo.lock`, `README.md`, `docs/HANDOFF.md`

## 2. Scope & Explicit Non-Goals

- **In Scope:**
  1. **Dedicated Auditor Verdict MCP Tool (`arlog_submit_audit_verdict`):** Verdict-only MCP tool (sole mutating tool listed on `--role auditor`; also exposed on unroled MCP; rejected with `ROLE_UNAUTHORIZED` + `RoleViolation` SAE on `--role orchestrator|architect|implementer`; hidden/rejected on `--read-only`). On `--role auditor`, direct legacy `arlog_append_event` verdict-only calls remain accepted for v1.3.0 wire compatibility (Decision 1B).
  2. **Multi-Role `.mcp.json` Generator (`arlog mode mcp-config`):** Read-only CLI subcommand printing deterministic JSON for `arlog-orchestrator`, `arlog-architect`, `arlog-implementer`, and `arlog-auditor` servers (using `--role`, `--default-actor`, and optional `--model-id`) to `stdout` only.
  3. **`chore` Autonomous Grant Accounting:** In `master_autonomous`, the first Tier-1 non-`CANCELLED` `StateUpdate` on a new `chore` task not yet in `grant.consumed_tasks` enforces and consumes 1 slot from `state.autonomous_grant` (Decision 2A), failing closed with `AUTONOMOUS_GRANT_REQUIRED` / `AUTONOMOUS_BUDGET_EXHAUSTED` + SAE while preserving proof-only chore completion (no `SPEC_LOCKED`/`AUDITED`).
  4. **Typed Mode-Change Anchor & Accurate `UNROLED_ORCHESTRATED_MUTATION` Cutoff:** `arlog mode set` appends a Tier-2 `HumanDecision` carrying additive `orchestration_mode: Option<OrchestrationMode>` on the active branch **first** (failing closed if halted) before atomically updating `.arlog/config.json` (Decision 3A). `AuditDigest` counts unroled Tier-1 mutations only strictly after the latest non-`human_manual` mode-change anchor (falling back to the earliest orchestrated signal—`autonomous_grant`, `SPEC_LOCKED`/`IMPLEMENTED`/`AUDITED` phase, or `role`-tagged event—for pre-`v1.3.1` sessions).
  5. **Superseded Proof Risk Downgrade (`SUPERSEDED_PROOF_RISK`):** `AuditDigest` downgrades non-cited `PROOF_DIGEST_TRUNCATED` and `PROOF_DIRTY_TREE` flags to `LOW: SUPERSEDED_PROOF_RISK` when superseded by a newer clean OS-verified `GREEN` proof on the same task (or clean OS-verified `completion_evidence`). `ProofMutatedWorkspace` and `UnverifiedProof` always remain `HIGH`.
  6. **Multi-Path `file_diff` Hygiene:** Additive `paths: Vec<String>` on `EventDetail::FileDiff` (`#[serde(default, skip_serializing_if = "Vec::is_empty")]`), optional `paths` array in MCP `file_diff`, and comma-split/trim/dedupe normalization in `reducer.rs`.
  7. **Projection & Audit Bugfixes:**
     - Fix `yaml_quote_bounded()` off-by-2 suffix chop (`... [truncate` -> clean `... [truncated]`) in `status --task`.
     - Render `phase`, `audit_verdict`, `task_class`, and `claim` consistently in `report`, `handoff` `delta_events`, `audit_digest` `recent_events`, `tail`, and `tail --csv`.
     - Rename `audit_rounds` display to `remediations X/Y (total Z)` and omit audit rounds on `chore` tasks in `report`.
     - Fix `MISSING_TASK_RATIONALE` emitting `seq: 0` (use computed `last_act`; omit if `0`).
  8. **Bundled Skill Refresh:** Update `skills/arlog-ops/SKILL.md` (`<= 8,192` B) and `skills/arlog-ops/references/cli.md` (`<= 16,384` B) with `arlog_submit_audit_verdict`, `arlog mode mcp-config`, `chore` grant budgeting, and implementer/auditor claim handoff rules.
- **Non-Goals:** Cross-machine MCP transport/sync (`v2.0`), CLI `arlog audit verdict` subcommand, on-disk `.mcp.json` editing by `mode mcp-config`, new `Cargo.toml` dependencies, changing `MAX_GIT_HASH_FILE_BYTES`.

## 3. Public Contracts & Constants

### 3.1 Compile-Time Bounds (`src/core/domain/bounds.rs`)
```rust
pub const MAX_FILE_DIFF_PATHS: usize = 32; // matches MAX_STATE_UPDATE_ARTIFACTS
```
Existing bounds reused unchanged: `MAX_ARTIFACT_PATH_BYTES = 512`, `MAX_TASK_MODIFIED_FILES = 64`, `MAX_AUDIT_VERDICT_SUMMARY_BYTES = 2_048`, `MAX_TASK_HANDOFF_BYTES = 8_192`, `MIN_TASK_HANDOFF_BYTES = 512`, `MAX_EMBEDDED_CORE_SKILL_BYTES = 8_192`, `MAX_EMBEDDED_CLI_REF_BYTES = 16_384`, `MAX_MCP_INSTRUCTIONS_BYTES = 2_048`.

### 3.2 Domain Types (`src/core/domain/{event,state}.rs`, `src/core/services/diagnostics/audit.rs`)
- `EventDetail::FileDiff` (additive, 100% BLAKE3-compatible when `paths` is empty):
  ```rust
  FileDiff {
      #[serde(default, skip_serializing_if = "Option::is_none")]
      task: Option<String>,
      path: String,
      #[serde(default, skip_serializing_if = "Vec::is_empty")]
      paths: Vec<String>,
      added: u64,
      removed: u64,
      summary: String,
  }
  ```
- `EventDetail::HumanDecision` & `RecordedDecision` (additive, 100% BLAKE3-compatible when `None`):
  ```rust
  #[serde(default, skip_serializing_if = "Option::is_none")]
  orchestration_mode: Option<OrchestrationMode>,
  ```
- `RiskFlagCode`: add `SupersededProofRisk` (`"SUPERSEDED_PROOF_RISK"`, `RiskSeverity::Low`, ranked after `MissingTaskRationale` / before or alongside `LOW` advisories).
- `CommandService::record_mode_change`:
  ```rust
  pub fn record_mode_change(
      &self,
      branch: &str,
      actor: &str,
      mode: OrchestrationMode,
      max_audit_rounds: u32,
      autonomous_max_tasks: u32,
      rationale: Zeroizing<String>,
  ) -> Result<Event, ArlogError>
  ```
  Appends a Tier-2 `HumanCli` `HumanDecision` (`decision: "SET_ORCHESTRATION_MODE (<mode>)"`, `orchestration_mode: Some(mode)`, `is_proof_waiver: false`, `autonomous_grant_tasks: None`, `task: None`) under `LOCK_EX`, failing closed if the branch is halted.

### 3.3 MCP Tool Contract (`src/adapters/inbound/mcp/{protocol,tools}.rs`)
- New tool `arlog_submit_audit_verdict` (`additionalProperties: false`):
  - Required: `task` (`string`), `outcome` (`"PASS" | "NEEDS_REMEDIATION"`), `summary` (`string`, `1..=2048` B).
  - Optional: `branch` (`string`), `actor` (`string`), `model_id` (`string`).
  - Translates directly to `EventDetail::StateUpdate` with `status: TaskStatus::InProgress`, `phase: (outcome == Pass).then_some(TaskPhase::Audited)`, `audit_verdict: Some(AuditVerdict { outcome, summary })`, all other optional fields `None`/empty.
  - **Tool exposure matrix:**
    - `--read-only`: 6 read/audit tools (unchanged).
    - `--role auditor`: 7 tools = 6 read/audit tools + `arlog_submit_audit_verdict` (`arlog_append_event` omitted from `tools/list`, still accepted if invoked directly with a valid verdict-only `state_update` payload; non-verdict calls fail with `ROLE_UNAUTHORIZED` + SAE).
    - `--role orchestrator | architect | implementer`: `arlog_submit_audit_verdict` omitted from `tools/list`; direct invocation fails with `ROLE_UNAUTHORIZED` + `RoleViolation` SAE.
    - Unroled MCP: 12 tools = existing 11 tools + `arlog_submit_audit_verdict`.

### 3.4 CLI Contract (`src/adapters/inbound/cli/{args,mode}.rs`)
- `arlog mode set <mode> [--max-audit-rounds N] [--autonomous-max-tasks N] [--actor <NAME>] [--rationale <TEXT>]` (default `actor = "dev"`, default rationale auto-generated).
- `arlog mode mcp-config [--binary <PATH>] [--auditor-model <ID>] [--implementer-model <ID>] [--orchestrator-model <ID>] [--architect-model <ID>]` — prints deterministic `.mcp.json` (`mcpServers` containing `arlog-orchestrator`, `arlog-architect`, `arlog-implementer`, `arlog-auditor`) to `stdout` without touching disk; rejects `--branch`.

## 4. Execution Mechanics & State Transitions

1. **Dedicated Verdict Dispatch:**
   - Parse `SubmitAuditVerdictArgs` with `ZeroizingValue` + `deny_unknown_fields`, reject `--read-only` (`ReadOnlyMode`) and non-auditor explicit roles (`RoleUnauthorized` + `RoleViolation` SAE before parsing payload so malformed hostile calls still log SAE), pin `actor`/`model_id` via existing startup identity rules on roled servers, and invoke `rt.command.append_event_with_context(..., AuthorityTier::AgentRecorded, detail)`.
   - All existing `governance.rs` guards (`IMPLEMENTED` phase, fresh post-rollback `Proof(GREEN)`, `SELF_AUDIT_FORBIDDEN`, `max_audit_rounds` atomic `ESCALATE` circuit breaker) run identically under `LOCK_EX`.

2. **`chore` Grant Enforcement & Consumption (`governance.rs`, `reducer.rs`):**
   - In `enforce_step_contract()`: when `policy.mode == MasterAutonomous`, `caller_tier != HumanCli`, `effective_class == TaskClass::Chore`, `!full_contract`, and `*status != TaskStatus::Cancelled`, call `verify_autonomous_grant(state, policy, task)?` (which allows already-consumed tasks in `grant.consumed_tasks` and rejects new chores when no grant exists or `consumed_tasks.len() >= effective_cap`).
   - In `reducer.rs`: when `record.task_class == TaskClass::Chore`, `*status != TaskStatus::Cancelled`, and `self.autonomous_grant` is `Some(grant)`, push `task` into `grant.consumed_tasks` if not already present (respecting `MAX_AUTONOMOUS_MAX_TASKS`). Note: this mirrors `SpecLocked` consumption while ensuring pre-existing `human_manual` chores never consume because `autonomous_grant` is only set in `master_autonomous`. To prevent a grant issued in `human_manual` from spuriously counting unrelated `human_manual` chores, also gate consumption on `state.autonomous_grant.is_some()` AND `existing` not already terminal.
   - `is_valid_spec_approval_decision()` in `governance.rs`: reject decisions where `d.orchestration_mode.is_some()` so a Tier-2 `mode set` event can never satisfy a `master_supervised` spec approval gate.
   - `session.rs`: `session new --carry-open` does NOT carry over `orchestration_mode` mode-change decisions (matching `autonomous_grant_tasks`).

3. **`arlog mode set` Atomic Ordering (`cli/mode.rs`):**
   - Validate bounds -> compute effective next `GovernancePolicy` from loaded config (without writing yet) -> call `rt.command.record_mode_change(&branch, ...)` (fails closed on halted branch before touching config) -> call `rt.store.update_config(...)`.
   - Note: `handle_mode` allows `--branch` on `mode set` to default to active HEAD branch (or rejects `--branch` as today; keep rejecting `--branch` on `mode set` and always record on `rt.resolve_branch(None)?` since config is workspace-wide).

4. **`UNROLED_ORCHESTRATED_MUTATION` Cutoff (`diagnostics/audit.rs`):**
   - When `policy.mode != OrchestrationMode::HumanManual`, compute `cutoff_seq: Option<u64>`:
     1. Latest `HumanDecision` in `scoped` with `authority_tier == HumanCli` and `orchestration_mode.is_some()` where `mode != HumanManual` -> count only events with `ev.seq > anchor_seq`. (If the latest `orchestration_mode` decision is `HumanManual`, fall through to heuristic only if current config was edited manually.)
     2. Fallback (pre-`v1.3.1` sessions with no typed mode-change decision): earliest `ev.seq` in `scoped` matching any orchestrated signal (`HumanDecision { autonomous_grant_tasks: Some(_), .. }`, `StateUpdate { phase: Some(_), .. }`, `StateUpdate { step_contract: Some(true), .. }`, or `ev.role.is_some()`) -> count unroled Tier-1 mutations with `ev.seq >= first_orchestrated_seq`.
     3. If neither anchor exists in `scoped`, count `0` (zero false positives on untouched legacy sessions).

5. **Superseded Dirty/Truncated Proof Detection (`diagnostics/audit.rs`):**
   - Per task, collect: (a) `cited_seqs`: set of proof seqs in `rec.completion_evidence` (if `Proof` or `ProofSet`), and (b) `latest_clean_green_seq`: max `ev.seq` of any OS-verified `Proof(GREEN)` on that task whose `git_state` is clean (`!is_dirty && !digest_truncated && !mutated_during_proof`, or `NotAGitRepo`).
   - Also check `evidence_all_clean`: task is `Completed` with `Proof`/`ProofSet` and every cited seq is clean OS-verified `GREEN`.
   - For each `Proof` event with `is_dirty || digest_truncated`:
     - If `!cited_seqs.contains(&ev.seq)` AND (`evidence_all_clean` || `latest_clean_green_seq.is_some_and(|s| s > ev.seq)`), record under `(RiskSeverity::Low, RiskFlagCode::SupersededProofRisk, task)` instead of `High: ProofDigestTruncated` / `Medium: ProofDirtyTree`.
     - Otherwise keep `High: ProofDigestTruncated` and `Medium: ProofDirtyTree` unchanged.
   - `ProofMutatedWorkspace` and `UnverifiedProof` are never downgraded.

6. **Multi-Path `file_diff` Normalization & Redaction (`command.rs`, `reducer.rs`, `redactor.rs`, `mcp/tools.rs`):**
   - MCP `FileDiffPayload`: `path: Option<String>`, `paths: Vec<String>` (`#[serde(default)]`). Validation: if `paths.is_empty()`, `path` must be non-empty (`<= MAX_ARTIFACT_PATH_BYTES`); if `!paths.is_empty()`, `paths.len() <= MAX_FILE_DIFF_PATHS`, each trimmed entry non-empty and `<= MAX_ARTIFACT_PATH_BYTES`; if `path` omitted when `paths` is non-empty, set `path` to `paths[0]` (or `"<first> (+N more)"` capped to `MAX_ARTIFACT_PATH_BYTES` — use `paths[0]` when `len == 1`, else `paths.join(", ")` truncated to `MAX_ARTIFACT_PATH_BYTES`? Better: set `path = paths[0].clone()` so `path` is always a single valid clean path, never comma-packed!).
   - `redactor.rs`: redact every entry in `paths` in addition to `path` and `summary`.
   - `reducer.rs`: on `EventDetail::FileDiff { task: Some(task), path, paths, .. }`:
     - If `!paths.is_empty()`, push each trimmed non-empty entry from `paths` via `push_unique_bounded_file`.
     - Else split `path` on `','`, trim each segment, skip empty segments, and push each via `push_unique_bounded_file` (cleans up legacy comma-joined events like `Cargo.toml,Cargo.lock` on replay without mutating `events.jsonl`).
   - `markdown.rs`, `handoff.rs`, `projector/mod.rs`, `diagnostics/mod.rs`: when `!paths.is_empty()`, display `paths.join(", ")` (bounded) instead of only `path`.

7. **Projection & Bugfix Mechanics:**
   - `task_handoff.rs` (`yaml_quote_bounded`): sanitize to `inner_cap = cap.saturating_sub(2)` first. If `yaml_quote(&clean)` still exceeds `cap` (due to `\"` / `\\` escapes), shrink the **unsuffixed** raw prefix leaving room for `TRUNCATION_SUFFIX` (when `inner_cap >= TRUNCATION_SUFFIX.len()`) so the emitted scalar NEVER chops `... [truncated]`.
   - `markdown.rs` (timeline `StateUpdate`): emit `Class` (when `task_class` present), `Phase` (when `phase` present), `Audit Verdict` (`outcome` + sanitized `summary` when `audit_verdict` present), and `Depends On` (when non-empty). In task summary: print `remediations=X/Y (total Z)` ONLY when `record.task_class == TaskClass::Feature || record.total_audit_rounds > 0 || record.latest_audit_verdict.is_some()` (never on pure `chore` tasks).
   - `dashboard.rs`: display `Audit    : remediations X/Y (total Z)` instead of `rounds X/Y (total Z)`.
   - `handoff.rs` (`delta_events` `StateUpdate`): emit `task_class`, `phase`, and `audit_verdict` (`"<OUTCOME>: <truncated summary>"`) when present.
   - `projector/mod.rs` (`format_event_line` for `tail`): append ` class=<c>` (when present) and ` claim=<claim|release|reclaim>` (when present) alongside existing `phase=` and `verdict=`.
   - `diagnostics/mod.rs` (`summarize_event_detail` for `audit_digest.recent_events` and `tail --csv`): include `[<phase>]`, `[verdict=<OUTCOME>]`, `[claim=<action>]`, and verdict summary (when `note` is `None`) so `#119`/`#128` summarize as `IN_PROGRESS [AUDITED] [PASS]: <summary>` instead of bare `IN_PROGRESS`.
   - `diagnostics/audit.rs` (`MISSING_TASK_RATIONALE`): use `(last_act > 0).then_some(last_act)` instead of `Some(rec.last_updated_seq)`.

## 5. Failure & Safety Matrix

| Adversarial Input / Fault | Detection Mechanism | Required Behavior | Max Resource Impact |
| :--- | :--- | :--- | :--- |
| `--role orchestrator\|architect\|implementer` calls `arlog_submit_audit_verdict` (even with malformed args) | Role pre-check before payload parse in `mcp/tools.rs` | Reject `ROLE_UNAUTHORIZED` + persist rate-guarded `RoleViolation` SAE on active branch | 1 bounded SAE event |
| `--read-only` MCP receives `arlog_submit_audit_verdict` | Read-only guard in `mcp/tools.rs` | Reject `READ_ONLY_MODE`; zero lock/write | Zero I/O |
| Auditor self-audits via `arlog_submit_audit_verdict` | Core `enforce_step_contract` under `LOCK_EX` | Reject `SELF_AUDIT_FORBIDDEN` + `StepContractViolation` SAE | 1 bounded SAE event |
| New Tier-1 `chore` task in `master_autonomous` after `N/N` grant exhausted | `enforce_step_contract` checks `verify_autonomous_grant` on non-`Cancelled` chore `StateUpdate` | Reject `AUTONOMOUS_BUDGET_EXHAUSTED` + `StepContractViolation` SAE; zero task creation | 1 bounded SAE event |
| `arlog mode set` run against a halted branch | `record_mode_change` checks `state.halted` before `update_config` | Fail closed `BRANCH_HALTED`; `.arlog/config.json` untouched | Zero partial writes |
| Mode-change `HumanDecision` cited as `spec_approval_seq` in `master_supervised` | `is_valid_spec_approval_decision` rejects `orchestration_mode.is_some()` | Reject `STEP_CONTRACT_VIOLATION` + SAE | 1 bounded SAE event |
| `file_diff` with `paths.len() > 32`, empty entry, path `> 512` B, or secret in `paths` | `validate_appendable_payload` + `RegexRedactor` before hashing | Reject `INVALID_INPUT` (or redact secrets in-place before BLAKE3) | Zero unredacted write |
| `status --task` audit summary containing quotes/backslashes/multibyte UTF-8 exceeding `cap` | `yaml_quote_bounded` reserves quote + suffix space on char boundaries | Valid YAML scalar `<= cap` bytes ending cleanly with `... [truncated]` | `<= max_bytes` total |
| Legacy `v1.0–v1.3.0` ledger verified/replayed under `v1.3.1` | `Blake3Hasher` + `skip_serializing_if` on additive fields | 100% identical BLAKE3 hashes; comma-joined legacy `file_diff.path` deduped in memory | Zero chain rewrite |

## 6. Falsifiable Acceptance Oracles

1. **O1 (Dedicated `arlog_submit_audit_verdict` & Role Isolation):**
   - `tools/list` returns 7 tools on `--role auditor` (including `arlog_submit_audit_verdict`, excluding `arlog_append_event`), 12 tools on unroled MCP, 6 tools on `--read-only`, and excludes `arlog_submit_audit_verdict` on `--role orchestrator|architect|implementer`.
   - `arlog_submit_audit_verdict` succeeds for `PASS` and `NEEDS_REMEDIATION` (including circuit breaker at `max_audit_rounds`), blocks self-audit (`SELF_AUDIT_FORBIDDEN`), rejects `--role implementer` with `ROLE_UNAUTHORIZED` + `RoleViolation` SAE, and legacy verdict-only `arlog_append_event` still works on `--role auditor`.
2. **O2 (`arlog mode mcp-config`):**
   - Prints valid JSON with `mcpServers.{arlog-orchestrator,arlog-architect,arlog-implementer,arlog-auditor}`, correct `--role` / `--default-actor` / optional `--model-id` args, touches zero files on disk, and rejects `--branch`.
3. **O3 (`chore` Autonomous Grant Accounting):**
   - In `master_autonomous` with `grant --tasks 2`, completing 2 features (or 1 feature + 1 chore) exhausts `2/2`; starting a 3rd task as `task_class: "chore"` fails closed with `AUTONOMOUS_BUDGET_EXHAUSTED` + SAE. Follow-up updates/completion on an already-admitted chore do not double-consume; `CANCELLED` never consumes.
4. **O4 (Mode-Change Anchor & `UNROLED_ORCHESTRATED_MUTATION` Cutoff):**
   - `arlog mode set master_autonomous` records a Tier-2 `HumanDecision` (`orchestration_mode: Some(MasterAutonomous)`) before updating config, fails closed on a halted branch without mutating config, cannot be reused as `spec_approval_seq`, and `AuditDigest` counts ONLY post-transition unroled Tier-1 mutations (0 pre-transition events). Fallback heuristic also excludes pre-orchestration events on legacy pre-`v1.3.1` sessions.
5. **O5 (`SUPERSEDED_PROOF_RISK` Downgrade):**
   - A task with a pre-commit dirty/truncated proof followed by clean OS-verified `GREEN` completion evidence emits `LOW: SUPERSEDED_PROOF_RISK` and **zero** `HIGH: PROOF_DIGEST_TRUNCATED` / `MEDIUM: PROOF_DIRTY_TREE` flags. If the dirty/truncated proof is still latest or cited in `completion_evidence`, `HIGH`/`MEDIUM` remain active. `ProofMutatedWorkspace` and `UnverifiedProof` never downgrade.
6. **O6 (Multi-Path `file_diff` & Legacy Normalization):**
   - MCP `file_diff` accepts `paths: ["a.rs", "b.rs"]` (rejecting `> 32` or `> 512` B or empty), redacts secrets inside `paths`, verifies cleanly via BLAKE3, and legacy comma-joined `path: "Cargo.toml,Cargo.lock"` normalizes to `["Cargo.toml", "Cargo.lock"]` without duplicates when `artifacts` repeats them.
7. **O7 (Projection, Truncation & `seq: 0` Bugfixes):**
   - `status --task` with long ASCII, backslash/quote-heavy, and multibyte UTF-8 audit summaries fits `<= max_bytes` and never emits `... [truncate` (always clean `... [truncated]`).
   - `report`, `handoff` `delta_events`, `audit_digest` `recent_events`, `tail`, and `tail --csv` all surface `phase`, `audit_verdict` (`PASS`/`NEEDS_REMEDIATION`), `task_class`, and `claim`.
   - `dashboard` and `report` display `remediations X/Y`, `report` omits audit rounds on `chore` tasks, and `MISSING_TASK_RATIONALE` never emits `seq: 0`.
8. **O8 (Backward Compatibility, Skill Caps & Full Quality Gate):**
   - Deserializing and BLAKE3-verifying frozen `v1.0–v1.3.0` JSONL fixtures passes 100%; `SKILL.md <= 8,192` B, `references/cli.md <= 16,384` B, MCP instructions `<= 2,048` B; `cargo fmt --all -- --check && cargo clippy --all-targets --all-features -- -D warnings && cargo test --all-targets` exits `0`.
