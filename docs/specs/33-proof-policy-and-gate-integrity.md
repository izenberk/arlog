# Slice 33 — Proof Policy Hardening, Branch Blocking Gates & Fresh Environment Fingerprints

## 1. Metadata & Ownership Mode
- **Status:** `LOCKED` *(user-authorized full-auto execution from frozen brief)*
- **Owner Mode:** `agent-delegated`
- **Linked Brief:** `docs/briefs/32-v2-3-verification-and-trust-hardening.md` (Findings #2, #5a, #5b)
- **Target Paths:**
  - `src/core/domain/bounds.rs`, `src/core/domain/policy.rs`, `src/core/domain/presets.rs`, `src/core/domain/state.rs`
  - `src/core/ports/outbound.rs`
  - `src/core/services/command.rs`, `src/core/services/diagnostics/audit.rs`
  - `src/adapters/outbound/env.rs`, `src/adapters/outbound/verifier/allowlist.rs`, `src/adapters/outbound/verifier/mod.rs`
  - `src/adapters/inbound/cli/workspace.rs`, `src/adapters/inbound/mcp/tools.rs`
  - `tests/v2_3_proof_policy_and_gates.rs`

## 2. Scope & Explicit Non-Goals
- **In Scope:**
  1. Opt-in `Config.suite_only: bool` MCP mode blocking ad-hoc `arlog_run_proof` calls with `AllowlistDenied` while keeping `arlog_run_proof_suite` operational.
  2. `Config.denied_arg_patterns: Vec<String>` (`<= 64` patterns, `<= 128 B` each) blocking zero-test/vacuous flags at write time across presets (`Rust`, `Go`, `Python`, `Node`) and custom configs.
  3. Heuristic read-only audit flags in `arlog_get_audit_digest`: `ZERO_TESTS_DETECTED` (`MEDIUM`), `TEST_SUITE_MODIFIED` (`MEDIUM`), and `ABANDONED_FAILED_TASK` (`MEDIUM`).
  4. Branch-wide `COMPLETED` freeze when any `blocking: true` human gate is unresolved on the branch (plus preserving Tier-1 inability to cancel a gated task).
  5. Fresh `EnvFingerprint` probing on every proof execution and `require_local_env_proof` completion check while keeping read-only queries (`arlog_get_state`) served from cache.
- **Explicit Non-Goals:** Write-time rejection based on heuristic stdout parsing or test-file diffs; altering replay/verify determinism.

## 3. Public Contracts & Constants
- **Compile-Time Bounds (`src/core/domain/bounds.rs`):**
  - `MAX_DENIED_ARG_PATTERNS: usize = 64`
  - `MAX_DENIED_ARG_PATTERN_BYTES: usize = 128`
- **Domain Policy (`src/core/domain/policy.rs` & `state.rs`):**
  - `Config.suite_only: bool` (`#[serde(default, skip_serializing_if = "is_false")]`)
  - `Config.denied_arg_patterns: Vec<String>` (`#[serde(default, skip_serializing_if = "Vec::is_empty")]`)
  - `validate_denied_arg_patterns(patterns: &[String]) -> Result<(), ArlogError>`
  - `command_matches_denied_arg_pattern<'a>(args: &[&str], patterns: &'a [String]) -> Option<&'a str>`
- **Ports (`src/core/ports/outbound.rs`):**
  - `EnvironmentProvider::capture_environment_fresh(&self) -> Option<EnvFingerprint>` (default delegates to `self.capture_environment()`).
- **Audit Flags (`src/core/services/diagnostics/audit.rs`):**
  - `RiskFlagCode::ZeroTestsDetected` (`RiskSeverity::Medium`)
  - `RiskFlagCode::TestSuiteModified` (`RiskSeverity::Medium`)
  - `RiskFlagCode::AbandonedFailedTask` (`RiskSeverity::Medium`)
- **Mechanism Trade-Offs Settled:**
  - *Multi-token denied flag matching:* Patterns without spaces match any exact single element of `args`; patterns with ASCII spaces split into a contiguous sequence matched against `args.windows(tokens.len())`. This blocks `go test -run ^$` and `-run=^$` without breaking `go test -run TestFoo`.
  - *Cache refresh model in `OsEnvironmentProvider`:* Replace `OnceLock<EnvFingerprint>` with `Mutex<Option<EnvFingerprint>>`; `capture_environment()` returns cached value (initializing once), while `capture_environment_fresh()` always probes fresh and updates the cache.

## 4. Data Layout / Execution Mechanics
- **Preset Denied Argument Patterns (`src/core/domain/presets.rs`):**
  - `Rust`: `["--no-run", "--list"]`
  - `Go`: `["-run=^$", "-run ^$", "-list=.*", "-list .*"]`
  - `Python`: `["--collect-only", "--co"]`
  - `Node`: `["--listTests", "--passWithNoTests"]`
- **Config Validation (`Config::validate`):**
  - Validate `denied_arg_patterns` count (`<= 64`), byte length (`1..=128`), no control/bidi chars, no empty tokens on space split.
  - Validate that no step in `required_completion_suite` matches `denied_arg_patterns`.
  - If `suite_only == true`, allow any valid config (if `proof_suites` is empty, all MCP proofs fail closed until a suite is declared).
- **Branch Blocking Gate Rule (`CommandService::append_event_with_model`):**
  - On `TaskStatus::Completed`: check `ensure_no_branch_blocking_gate(&state)` — if ANY `pending_gate` on the branch has `blocking == true`, reject with `ArlogError::TaskBlockedByHumanGate { task: gate.task, request_id: gate.request_id }`.
  - On `TaskStatus::Cancelled | InProgress | Pending | Failed`: existing `ensure_no_blocking_gate(&state, task)` continues to forbid Tier-1 cancellation/mutation of a task with an open blocking gate.
- **Audit Heuristics (`src/core/services/diagnostics/audit.rs`):**
  - `ZeroTestsDetected`: checks scoped `GREEN` `Proof` events whose `output_snippet` reports 0 executed tests (`"running 0 tests"` with no positive `"running N test"` count, `"collected 0 items"`, `"no tests ran"`, `"[no test files]"`, `"no tests to run"`, `"no tests found"`, `"0 passed, 0 total"`). Empty output (e.g., `cargo fmt --check`) never triggers.
  - `TestSuiteModified`: flags at most once per task when scoped `FileDiff` events touch runner manifests (`package.json`, `Cargo.toml`, `pyproject.toml`, `Makefile`, `justfile`, `pytest.ini`, `vitest.config.*`, `jest.config.*`) or delete lines (`removed > 0`) in test files (`tests/`, `*_test.go`, `*.test.*`, `*.spec.*`, `test_*.py`).
  - `AbandonedFailedTask`: flags any `Cancelled` task with `failed_proofs > 0` and no verified `GREEN` proof after `last_failed_proof_seq`.

## 5. Failure & Safety Matrix

| Adversarial Input / Fault | Detection Mechanism | Required Behavior | Max Resource Impact |
| :--- | :--- | :--- | :--- |
| Ad-hoc `arlog_run_proof` when `suite_only: true` | MCP `handle_run_proof` checks `rt.suite_only()` | Return `ALLOWLIST_DENIED`; require `arlog_run_proof_suite` | 0 child procs |
| `cargo test --no-run`, `cargo test -- --list`, `pytest --collect-only`, `go test -run ^$` | `command_matches_denied_arg_pattern` before spawn | Return `AllowlistDenied` before spawning process | 0 child procs |
| `> 64` or `> 128 B` `denied_arg_patterns` or required suite step matching denied pattern | `Config::validate()` | Fail fast with `InvalidInput` | O(patterns * steps) |
| Agent opens Task B and tries `COMPLETED` while Task A has open `blocking: true` gate | `ensure_no_branch_blocking_gate` inside write tx | Return `TaskBlockedByHumanGate` citing Task A's gate | 0 events appended |
| Agent cancels failed task with unresolved `RED` proof | Audit scan of `Cancelled` tasks | Emit `ABANDONED_FAILED_TASK` (`MEDIUM`) | O(tasks) |
| Toolchain changes mid-MCP-session under `require_local_env_proof` | `capture_environment_fresh()` on proof & completion | Fresh toolchain probe detects change; stale proof rejected | 1 bounded `<= 2s` probe |

## 6. Falsifiable Acceptance Oracles
1. **O1 (`suite_only` mode):** With `suite_only: true`, MCP `arlog_run_proof` fails with `ALLOWLIST_DENIED` while `arlog_run_proof_suite` succeeds for a declared suite.
2. **O2 (Denied arg patterns & presets):** All 4 presets pass `Config::validate()` and block their vacuous flags (`--no-run`, `-- --list`, `-run ^$`, `-run=^$`, `--collect-only`, `--passWithNoTests`) while permitting valid commands (`go test -run TestFoo`, `cargo test --all-targets`).
3. **O3 (`ZERO_TESTS_DETECTED` & `TEST_SUITE_MODIFIED`):** `GREEN` proof with `"running 0 tests"` / `"collected 0 items"` emits `ZERO_TESTS_DETECTED` while empty-output `GREEN` proof (`cargo fmt --check`) does not; `FileDiff` modifying `package.json` or removing lines in `tests/foo.rs` emits `TEST_SUITE_MODIFIED`.
4. **O4 (Branch-wide blocking gate freeze & `ABANDONED_FAILED_TASK`):** With a `blocking: true` gate on `task-a`, attempting `COMPLETED` on `task-b` (even with `GREEN` proof) fails with `TaskBlockedByHumanGate`, and Tier-1 `CANCELLED` on `task-a` fails; cancelling a non-gated `task-c` with an unresolved `RED` proof succeeds and emits `ABANDONED_FAILED_TASK`.
5. **O5 (Fresh `env_fingerprint` refresh):** Mutating the workspace toolchain probe output between proof runs causes `capture_environment_fresh()` to observe the new toolchain instead of returning a stale process-lifetime cached value.
