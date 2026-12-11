# Spec 31 — Required Suite Completion Gate, Canonical Command Identity & v2.2.0 Release Polish (`v2.2.0`, Slice 31)

## 1. Metadata & Ownership Mode

| Field | Value |
| :--- | :--- |
| **Status** | `LOCKED` (approved under user full-auto directive) |
| **Owner Mode** | `agent-delegated` |
| **Linked Brief** | `docs/briefs/30-v2-2-proof-env-and-suite-gate.md` |
| **Depends On** | `docs/specs/30-proof-env-policy.md` (`slice-30-proof-env-policy`, COMPLETED) |
| **Target Paths** | `src/error.rs`, `src/core/domain/{bounds.rs,policy.rs,event.rs,state.rs,presets.rs}`, `src/core/ports/outbound.rs`, `src/core/services/{command.rs,query.rs,diagnostics/mod.rs,diagnostics/audit.rs}`, `src/adapters/outbound/{hasher.rs,verifier/allowlist.rs,projector/mod.rs,projector/handoff.rs,projector/task_handoff.rs}`, `src/adapters/inbound/{cli/workspace.rs,mcp/protocol.rs,mcp/tools.rs}`, `skills/arlog-ops/{SKILL.md,references/cli.md}`, `Cargo.toml`, `Cargo.lock`, `README.md`, `docs/HANDOFF.md`, `tests/v2_2_required_suite_gate.rs` |
| **New Crates** | None (`Cargo.toml` dependencies unchanged; version bumped `2.1.0 -> 2.2.0`) |

## 2. Scope & Explicit Non-Goals

- **In Scope:** Machine-local `Config.required_completion_suite` + fail-fast config validation (existence, non-empty, every step permitted by `allowlist`), canonical length-prefixed command identity `EventDetail::Proof.cmd_blake3`, pure order-independent suite coverage evaluator, `ArlogError::RequiredSuiteIncomplete` + MCP `REQUIRED_SUITE_INCOMPLETE` structured payload (`required_suite`, `missing_steps`, `remediation`), `RiskFlagCode::MissingRequiredSuiteProof` (`MEDIUM`) in `arlog_get_audit_digest`, query-time `completion_gate.required_suite` projection in branch/task handoffs and `TaskContextPacket`, `init --preset` setting `required_completion_suite = Some("default")`, embedded `arlog-ops` skill updates (`<= 8 KiB` / `<= 16 KiB`), and `v2.2.0` release polish.
- **Explicit Non-Goals:** Syncing `required_completion_suite` across machines; enforcing `required_completion_suite` during `arlog verify` or `arlog replay`; per-task suite overrides; per-step `cwd`; new CLI subcommands; relay/sync config ergonomics (`default_relay`, `disable_git_sync`).

## 3. Public Contracts & Constants

### 3.1 Constants (`src/core/domain/bounds.rs`)

```rust
pub const PROOF_CMD_HASH_DOMAIN: &[u8] = b"arlog-proof-cmd-v2.2\0";
pub const MAX_REQUIRED_SUITE_MISSING_REPORTED: usize = 16;
pub const MAX_MISSING_STEP_DISPLAY_BYTES: usize = 256;
```

### 3.2 Pure Policy & Coverage Contracts (`src/core/domain/policy.rs`, zero OS/crypto imports)

```rust
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequiredCompletionSuite {
    pub name: String,
    pub steps: Vec<ProofSuiteStep>,
}

/// Shared pure allowlist matcher used by both `Config::validate()` and `OsProofVerifier`.
pub fn allowlist_permits_command(allowlist: &[AllowlistRule], program: &str, args: &[&str]) -> bool;

/// Domain-separated canonical byte encoding for exact `(program, args)` identity:
/// `PROOF_CMD_HASH_DOMAIN || u64_le(program.len()) || program || u64_le(args.len()) || (u64_le(arg.len()) || arg)*`
pub fn canonical_proof_cmd_bytes(program: &str, args: &[&str]) -> Vec<u8>;

/// Single-line sanitized bounded display string (`<= 256` B) for missing-step diagnostics.
pub fn format_suite_step_display(step: &ProofSuiteStep) -> String;

/// Pure order-independent suite coverage evaluator.
/// Returns bounded missing-step labels (`<= MAX_REQUIRED_SUITE_MISSING_REPORTED`) in suite order.
/// Proofs with `cmd_blake3 == None` (legacy v1.0-v2.1) never match any step (fail closed).
pub fn evaluate_required_suite_coverage<H: Hasher>(
    suite: &RequiredCompletionSuite,
    proof_cmd_hashes: &[Option<&str>],
    hasher: &H,
) -> Vec<String>;
```

### 3.3 Additive Domain, Port, Error & Diagnostic Contracts

- **`Hasher` (`src/core/ports/outbound.rs`):** Add default method `fn compute_bytes_hash(&self, _data: &[u8]) -> Option<String> { None }`, forwarded in `&T` and `Arc<T>` blanket impls; implemented on `Blake3Hasher` (`src/adapters/outbound/hasher.rs`) returning `Some(blake3::hash(data).to_hex().as_str().to_owned())`.
- **`EventDetail::Proof` (`src/core/domain/event.rs`):** Add `#[serde(default, skip_serializing_if = "Option::is_none")] pub cmd_blake3: Option<String>`. `EventDetail::validate()` checks `cmd_blake3` is 64-char lowercase hex when `Some`. Zeroized on drop. `CommandService::run_proof` stamps `cmd_blake3 = self.hasher.compute_bytes_hash(&canonical_proof_cmd_bytes(program, args))`.
- **`Config` (`src/core/domain/state.rs`):** Add `#[serde(default, skip_serializing_if = "Option::is_none")] pub required_completion_suite: Option<String>`. `Config::validate()` verifies when `Some(name)`: valid identifier, `proof_suites.get(name)` exists and is non-empty, and every step satisfies `allowlist_permits_command(&self.allowlist, &step.program, &step_args)`. `Config::resolved_required_completion_suite(&self) -> Option<RequiredCompletionSuite>` returns the resolved struct.
- **Presets (`src/core/domain/presets.rs`):** All 4 presets (`Rust`, `Node`, `Go`, `Python`) set `cfg.required_completion_suite = Some("default".to_owned())`.
- **`ArlogError` (`src/error.rs`):** Add `RequiredSuiteIncomplete { task: String, required_suite: String, missing_steps: Vec<String> }`. Maps to CLI exit code `1` (`EXIT_ERROR`) and MCP `McpToolErrorCode::RequiredSuiteIncomplete` (`"REQUIRED_SUITE_INCOMPLETE"`), with MCP tool error JSON including `"required_suite"`, `"missing_steps"`, and remediation pointing to `arlog_run_proof_suite` or Tier-2 waiver (`arlog decide --task <T> --waive-proof ...`).
- **`TaskContextPacket` (`src/core/domain/state.rs`):** Add `CompletionGateSummary { pub required_suite: String }` and `#[serde(default, skip_serializing_if = "Option::is_none")] pub completion_gate: Option<CompletionGateSummary>`.
- **`RiskFlagCode` (`src/core/services/diagnostics/audit.rs`):** Add `MissingRequiredSuiteProof` (`"MISSING_REQUIRED_SUITE_PROOF"`, `RiskSeverity::Medium`).

## 4. Execution & Projection Mechanics

1. **Write-Time Completion Gate (`CommandService`):**
   - `CommandService` holds `required_completion_suite: Option<RequiredCompletionSuite>` (default `None`; `.with_required_completion_suite(...)` wired from `Config` in `WorkspaceRuntime` on open and `reload_config_if_changed`).
   - Precedence in `validate_completion_evidence`:
     1. `CompletionEvidence::HumanWaiver { decision_seq }`: verified as before; **always supersedes** `required_completion_suite`.
     2. `CompletionEvidence::Proof { seq }`: validated as before (latest, non-stale, OS-verified `GREEN`, matching current workspace `GitStateBinding` clean or dirty, valid hash/attestation/local-env); if `required_completion_suite` is `Some(suite)`, evaluates coverage over `&[cmd_blake3.as_deref()]`. Passes iff `missing_steps.is_empty()` (e.g., 1-step required suite); otherwise returns `ArlogError::RequiredSuiteIncomplete`.
     3. `CompletionEvidence::ProofSet { seqs }`: every `seq` validated as before (all post-`last_failed_proof_seq`, all matching current `GitStateBinding`, includes latest proof); if `required_completion_suite` is `Some(suite)`, evaluates coverage over all cited proofs' `cmd_blake3` values. Rejects with `ArlogError::RequiredSuiteIncomplete` if any distinct required step is uncovered.
2. **Replay Purity & Cross-Machine Audit Visibility:**
   - `arlog verify` and `arlog replay` never read `required_completion_suite`.
   - `build_audit_digest_with_full_context` / `QueryService::get_audit_digest_with_full_context` accepts `required_suite: Option<&RequiredCompletionSuite>` (wired in `handle_get_audit_digest` from `WorkspaceRuntime`).
   - For each in-scope `COMPLETED` task whose `completion_evidence` is `Proof` or `ProofSet` (not `HumanWaiver`): collects valid `GREEN` OS-verified proof events for that task cited by `completion_evidence`, evaluates `evaluate_required_suite_coverage(suite, &hashes, hasher)`, and emits `RiskFlagCode::MissingRequiredSuiteProof` (`MEDIUM`) if any step is missing (including legacy `v1.0–v2.1` proofs with `cmd_blake3: None`).
3. **Query-Time Agent Visibility (`completion_gate.required_suite`):**
   - `TextProjector::with_required_completion_suite(Option<String>)` and `QueryService::with_required_completion_suite(Option<String>)` are populated from local `Config` on open and `reload_config_if_changed` (never stored in `SessionState`).
   - Branch YAML handoff (`handoff.rs`) emits `completion_gate:\n  required_suite: "<name>"\n` in header when configured (bounded within `MAX_HANDOFF_BYTES`).
   - Task YAML handoff (`task_handoff.rs`) emits the same block in Tier 2 via `try_push(..., max_bytes)` (never violating `512..=8,192` B cap).
   - `TaskContextPacket` JSON populates `completion_gate: Some(CompletionGateSummary { required_suite })`.
4. **Release `v2.2.0` Polish:**
   - Bump `Cargo.toml` and `Cargo.lock` root package version `2.1.0 -> 2.2.0`.
   - Update `skills/arlog-ops/SKILL.md` (`<= 8 KiB`) and `skills/arlog-ops/references/cli.md` (`<= 16 KiB`) with `completion_gate.required_suite`, `REQUIRED_SUITE_INCOMPLETE`, and `proof_env` guidance.
   - Update `README.md` and `docs/HANDOFF.md` with `v2.2.0` documentation and migration note.

## 5. Failure & Safety Matrix

| Adversarial Input / Fault | Detection Mechanism | Required Behavior | Max Resource Impact |
| :--- | :--- | :--- | :--- |
| Cherry-picking `cargo check` when `required_completion_suite = "default"` (`fmt`, `clippy`, `test`) | `evaluate_required_suite_coverage` mismatch on `cmd_blake3` | Reject `COMPLETED` with `REQUIRED_SUITE_INCOMPLETE` listing missing steps | `O(steps)` |
| Fail-fast partial suite (`[seq_fmt]` only after `clippy` failed) | Coverage check + `last_failed_proof_seq` check | Reject `COMPLETED` with `REQUIRED_SUITE_INCOMPLETE` (or stale) | `O(steps)` |
| Arg-splitting spoofing (`["-k", "a b"]` vs `["-k", "a", "b"]`) | Length-prefixed `canonical_proof_cmd_bytes` BLAKE3 digest | Distinct `cmd_blake3`; cannot collide | `O(argv_bytes)` |
| Legacy `v1.0–v2.1` proof (`cmd_blake3: None`) cited under `required_completion_suite` | `cmd_blake3` is `None` | Write time: fail closed `REQUIRED_SUITE_INCOMPLETE`; Replay/verify: pass; Audit: `MISSING_REQUIRED_SUITE_PROOF` | Zero replay impact |
| `required_completion_suite` references unknown/empty suite or allowlist-denied step | `Config::validate()` on load/reload | Fail fast with `ArlogError::InvalidInput` (CLI exit `2`) | Pre-spawn |
| Forged `cmd_blake3` with non-hex / wrong length in ledger JSONL | `EventDetail::validate()` 64-char lowercase hex check | Reject event with `ArlogError::InvalidInput` | `64` B |
| Oversized suite (>16 missing steps) or hostile control chars in step args | `MAX_REQUIRED_SUITE_MISSING_REPORTED = 16` + `sanitize_single_line` | Bounded `<= 16` missing entries, each `<= 256` B | `<= 4 KiB` error |
| Tight 512 B task handoff with long `required_completion_suite` name | `try_push(..., max_bytes)` + `yaml_quote_bounded` | Output strictly `<= max_bytes`; safety tiers 0–1 never starved | `<= 512` B |

## 6. Falsifiable Acceptance Oracles

1. **Config Fail-Fast Validation:** Unknown `required_completion_suite`, empty suite, or a suite containing a step denied by `allowlist` fails `Config::validate()` and exits `2` on CLI startup; presets (`rust`/`go`/`node`/`python`) set `required_completion_suite = Some("default")` and pass validation.
2. **Cherry-Pick & Partial-Suite Rejection:** With 3-step `required_completion_suite`, submitting single `cargo check` proof or partial `[step1]` proof rejects with `ArlogError::RequiredSuiteIncomplete` / MCP `REQUIRED_SUITE_INCOMPLETE` containing exact `required_suite`, `missing_steps`, and remediation.
3. **Full Suite Coverage (Suite Run & Individual Runs, Order-Independent):** Submitting all required steps via `arlog_run_proof_suite` OR individual `arlog_run_proof` runs (in reverse order) on the same workspace state (clean or dirty) passes `COMPLETED`; 1-step required suite accepts single `CompletionEvidence::Proof`.
4. **Arg-Boundary Soundness & Legacy Fail-Closed:** `canonical_proof_cmd_bytes("p", &["a b"]) != canonical_proof_cmd_bytes("p", &["a", "b"])`; legacy proof with `cmd_blake3: None` fails write-time completion under `required_completion_suite` while verifying identically under `Blake3Hasher`.
5. **Tier-2 Human Waiver Precedence:** Valid task-scoped `HumanWaiver` closes a task `COMPLETED` even when `required_completion_suite` is configured and zero proofs exist, and produces zero `MISSING_REQUIRED_SUITE_PROOF` audit flags.
6. **Replay Purity & Cross-Machine Audit Flag:** Replaying/verifying a `v2.1` or peer-synced branch whose `COMPLETED` task lacks local `required_completion_suite` coverage succeeds 100% under `arlog verify` and `arlog replay`, while `arlog_get_audit_digest` emits `MISSING_REQUIRED_SUITE_PROOF` (`MEDIUM`).
7. **Agent Visibility & Budget Compliance:** `arlog_get_state` (branch YAML, task YAML at `512` B & `2048` B, and JSON `TaskContextPacket`) surfaces `completion_gate.required_suite` when configured, omits it when `None`, and strictly obeys byte budgets; hot-reloading `.arlog/config.json` reflects changes immediately.
8. **`v2.2.0` Release Polish & Budgets:** Binary reports `arlog 2.2.0`, `SKILL.md <= 8 KiB`, `references/cli.md <= 16 KiB`, MCP `initialize.instructions <= 2 KiB`, zero new crates in `Cargo.toml`, and full quality gate (`fmt`, `clippy -D warnings`, `cargo test --all-targets --locked`) passes 100%.
