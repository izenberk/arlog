# Technical Spec: 13 — Multi-Proof Evidence & Proof Suites

## 1. Metadata & Ownership Mode

- **Slice:** `13-multi-proof-suites`
- **Status:** `LOCKED` *(user-approved via full-automate sign-off)*
- **Owner Mode:** `agent-delegated`
- **Linked Brief:** `docs/briefs/13-multi-proof-suites.md`
- **Target Paths:**
  - `src/core/domain/bounds.rs` (suite/proof-set/green-cap constants)
  - `src/core/domain/event.rs` (`CompletionEvidence::ProofSet`, additive optional `Proof::{duration_ms, output_bytes, output_blake3}`, validation)
  - `src/core/domain/state.rs` (`ProofSuiteStep`, `ProofSuiteRunResult`, `Config::{proof_suites, green_output_max_bytes}`, `TaskRecord::last_failed_proof_seq`, `ProofExecutionResult::{duration_ms, output_bytes, output_blake3}`)
  - `src/core/domain/reducer.rs` (record `last_failed_proof_seq`, clone `CompletionEvidence`)
  - `src/core/ports/outbound.rs` (defaulted `ProofRunner::execute_proof_with_timeout_override` + `&T`/`Arc<T>` impls)
  - `src/core/services/command.rs` (`ProofSet` validation with anti-stale check, `run_proof_with_timeout`, `run_proof_suite`, propagate `duration_ms`/`output_bytes`/`output_blake3`)
  - `src/adapters/outbound/verifier/{mod.rs, capture.rs, process.rs}` (monotonic `duration_ms`, streaming BLAKE3 digest + `output_bytes`, asymmetric `green_output_max_bytes` finalization, timeout override support)
  - `src/adapters/outbound/projector/{mod.rs, markdown.rs, handoff.rs, dashboard.rs}` (`MarkdownProofMode`, `<details>` `GREEN` folding, `--summary`/`--expand-proofs`, `ProofSet` & `duration_ms`/provenance rendering)
  - `src/adapters/inbound/cli/{args.rs, handlers.rs, workspace.rs}` (`ProveArgs::suite`, `ReportArgs::{summary, expand_proofs}`, hot-reloaded `proof_suites` & `green_output_max_bytes`)
  - `src/adapters/inbound/mcp/tools.rs` (`arlog_run_proof_suite` tool, updated `arlog_append_event` description)
  - `tests/{core_domain_ports.rs, core_cqrs_gates.rs, verifier_sandbox.rs, projector_views.rs, cli_adapter.rs, mcp_server.rs}`
- **Shared Contract Paths Touched:** Additive serde-defaulted fields in `src/core/domain/{event.rs, state.rs}`; `CompletionEvidence` drops `Copy` (retains `Clone`) to carry `ProofSet { seqs: Vec<u64> }`; `ProofRunner` adds a defaulted method (zero breaking trait changes to `CommandPort`, `QueryPort`, `LedgerStore`, `Projector`). Zero new crates in `Cargo.toml`.

---

## 2. Scope & Explicit Non-Goals

- **In Scope:** `proof_suites` config + fail-fast sequential execution (`arlog prove --suite` & MCP `arlog_run_proof_suite`), `CompletionEvidence::ProofSet { seqs }`, `Proof::{duration_ms, output_bytes, output_blake3}`, `green_output_max_bytes` compaction, `arlog report` `<details>` `GREEN` folding + `--summary` (`--no-proof-output`) + `--expand-proofs`, v1 BLAKE3 hash & state compatibility tests.
- **Non-Goals:** Shell wrappers in suites, parallel suite steps, `TaskStatus::Cancelled`, `rationale.task`, `git_head`, `allowlist` CLI helpers, `session new`, or `tail` filters.

---

## 3. Public Contracts & Constants

### 3.1 Bounds (`src/core/domain/bounds.rs`)

```rust
pub const MAX_PROOF_SET_SEQS: usize = 32;
pub const MAX_PROOF_SUITES: usize = 32;
pub const MAX_PROOF_SUITE_STEPS: usize = 32;
pub const MAX_PROOF_SUITE_STEP_ARGS: usize = 128;
pub const MAX_PROOF_SUITE_ARG_BYTES: usize = 4_096;
pub const MAX_PROOF_SUITE_TOTAL_ARGV_BYTES: usize = 32_768;
pub const MIN_GREEN_OUTPUT_MAX_BYTES: usize = 256;
```

### 3.2 Domain Events & State (`event.rs`, `state.rs`)

```rust
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CompletionEvidence {
    Proof { seq: u64 },
    ProofSet { seqs: Vec<u64> },
    HumanWaiver { decision_seq: u64 },
}
```

- `EventDetail::Proof` additive fields (all omitted on `None` for v1 BLAKE3 hash parity):
  ```rust
  #[serde(default, skip_serializing_if = "Option::is_none")]
  duration_ms: Option<u64>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  output_bytes: Option<u64>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  output_blake3: Option<String>,
  ```
- `TaskRecord` additive field:
  ```rust
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub last_failed_proof_seq: Option<u64>,
  ```
- `ProofSuiteStep` & `ProofSuiteRunResult` & `Config` additive fields:
  ```rust
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct ProofSuiteStep {
      pub program: String,
      #[serde(default)]
      pub args: Vec<String>,
      #[serde(default, skip_serializing_if = "Option::is_none")]
      pub timeout_secs: Option<u64>,
  }

  #[derive(Debug, Clone, PartialEq, Eq)]
  pub struct ProofSuiteRunResult {
      pub passed: bool,
      pub total_steps: usize,
      pub failed_step: Option<usize>, // 1-indexed failing step when passed == false
      pub events: Vec<Event>,
  }

  // Config additive fields:
  #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
  pub proof_suites: BTreeMap<String, Vec<ProofSuiteStep>>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub green_output_max_bytes: Option<usize>,
  ```
- `ProofExecutionResult` additive fields:
  ```rust
  pub duration_ms: u64,
  pub output_bytes: u64,
  pub output_blake3: Option<String>,
  ```

### 3.3 Ports, Services, Verifier, Projector, CLI, MCP

- `ProofRunner` defaulted method:
  ```rust
  fn execute_proof_with_timeout_override(
      &self,
      program: &str,
      args: &[&str],
      timeout_override: Option<u64>,
      default_timeout_secs: u64,
      max_output_bytes: usize,
  ) -> Result<ProofExecutionResult, ArlogError>
  ```
- `OsProofVerifier<R>` builder:
  ```rust
  pub fn with_green_output_max_bytes(self, max_bytes: Option<usize>) -> Result<Self, ArlogError>;
  ```
- `CommandService`:
  ```rust
  pub fn run_proof_with_timeout(
      &self, branch: &str, task: &str, program: &str, args: &[&str], timeout_override: Option<u64>,
  ) -> Result<Event, ArlogError>;

  pub fn run_proof_suite(
      &self, branch: &str, task: &str, steps: &[ProofSuiteStep],
  ) -> Result<ProofSuiteRunResult, ArlogError>;
  ```
- `TextProjector`:
  ```rust
  #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
  pub enum MarkdownProofMode { #[default] FoldGreen, Inline, Omit }

  impl TextProjector {
      pub fn to_markdown_with_mode(
          &self, state: &SessionState, events: &[Event], mode: MarkdownProofMode,
      ) -> String;
  }
  ```
- CLI:
  - `ProveArgs`: `--suite <SUITE>` (`conflicts_with = "cmd"`), `cmd` becomes `required_unless_present = "suite"`.
  - `ReportArgs`: `--summary` (`visible_alias = "no-proof-output"`, `conflicts_with = "expand_proofs"`), `--expand-proofs` (`conflicts_with = "summary"`).
- MCP: new tool `arlog_run_proof_suite` (`branch?`, `task`, `suite`; `additionalProperties: false`).

---

## 4. Data Layout & Execution Mechanics

### 4.1 Validation & Anti-Stale `ProofSet` Mechanics
- `Config::validate`:
  - `proof_suites.len() <= 32`; each suite name passes `validate_identifier` and contains no whitespace; `1 <= steps.len() <= 32`; each step's `program` passes `validate_program_name` (forbids all 17 `FORBIDDEN_SHELL_WRAPPERS`, `..`, trailing separators, whitespace/control chars); step `args` obey `<= 128` items, `<= 4,096` B each, no NUL, `<= 32,768` B total; `timeout_secs` if `Some` in `1..=3,600`.
  - `green_output_max_bytes`: valid iff `None`, `Some(0)`, or `Some(256..=16_384)`.
- `EventDetail::Proof::validate`: when `output_blake3` is `Some(hex)`, requires `hex.len() == 64` and lowercase ASCII hex (`0-9a-f`).
- `EventDetail::StateUpdate` & `Event::validate_envelope`:
  - `ProofSet { seqs }`: `1 <= seqs.len() <= 32`, all `seq >= 1`, all `seq < event.seq`, strictly unique (no duplicates).
- `CommandService::validate_completion_evidence`:
  - For each `seq` in `ProofSet { seqs }`: read event from branch timeline; verify `EventDetail::Proof { verified_by_os: true, exit_code: 0, stage: ProofStage::Green, task: proof_task }` with `proof_task == task`.
  - Let `max_seq = seqs.iter().copied().max()`; require `state.tasks.get(task).and_then(|r| r.latest_proof_seq) == Some(max_seq)`.
  - If `state.tasks.get(task).and_then(|r| r.last_failed_proof_seq)` is `Some(fail_seq)`, require every `seq` in `seqs` satisfies `seq > fail_seq`.
- `SessionState::apply_event`: on `EventDetail::Proof` with `*stage == ProofStage::Red || *exit_code != 0`, set `record.last_failed_proof_seq = Some(event.seq)`.

### 4.2 Verifier Capture, Duration & Asymmetric `GREEN` Compaction
- `BoundedCapture` maintains a streaming `blake3::Hasher` updated on every drained chunk (`O(1)` memory) alongside `total_bytes: u64`.
- `process::run_sandboxed` captures `started = Instant::now()` before spawn and computes `duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)` on exit or timeout.
- On process exit, `exit_code` is determined *before* `capture.finalize(redactor, effective_cap)`:
  - `exit_code != 0` (`RED`) or timeout: `effective_cap = max_output_bytes` (`16_384` B).
  - `exit_code == 0` (`GREEN`): `effective_cap = green_output_max_bytes.unwrap_or(max_output_bytes)`.
  - When `effective_cap == 0`: if `total_bytes > 0`, returns `snippet = ""`, `truncated = true`, `output_bytes = total_bytes`, `output_blake3 = Some(hex)`; else `truncated = false`, `output_blake3 = None`.
  - When `effective_cap > 0`: if `total_bytes <= head_raw_cap` and redacted length `<= effective_cap`, returns `(redacted, false, total_bytes, None)`; otherwise truncates via `assemble_truncated` to `<= effective_cap` and returns `(assembled, true, total_bytes, Some(hex))`.
- Effective timeout resolution in `OsProofVerifier`: `timeout_override.or(rule.timeout_secs).unwrap_or(default_timeout_secs)`.

### 4.3 Sequential Fail-Fast Proof Suite Runner
- `CommandService::run_proof_suite` validates `branch`, `task`, and `1 <= steps.len() <= 32`, performs read-only pre-flight halt check (never spawns if halted), then executes each step via `self.run_proof_with_timeout(...)` strictly outside `.arlog/lock`.
- On `Ok(ev)` with `ProofStage::Red`: pushes `ev`, sets `passed = false`, `failed_step = Some(idx + 1)`, and stops immediately.
- On `Err(e)` (allowlist denial, timeout, spawn failure): returns `Err(e)` immediately (earlier passing `Proof` events and this step's `SecurityAudit` remain persisted).

### 4.4 Projector Rendering
- `markdown.rs`:
  - Proof header appends ` | **Duration:** \`<ms>ms\`` when `duration_ms.is_some()`.
  - When `output_bytes` / `output_blake3` present, appends `- **Output Provenance:** \`<bytes> B\` (blake3: \`<hex>\`)`.
  - `MarkdownProofMode::FoldGreen`: `ProofStage::Green` with non-empty sanitized snippet emits `<details>\n<summary>Output (<lines> lines, <bytes> B)</summary>\n\n{fence}text\n{body}\n{fence}\n\n</details>`; `ProofStage::Red` stays inline.
  - `MarkdownProofMode::Inline`: all non-empty snippets inline.
  - `MarkdownProofMode::Omit`: omits snippet block; metadata, duration, and provenance retained.
- `handoff.rs`: `ProofSet` renders `evidence: "proof_set:#10,#11,#12"`; `Proof` delta adds `duration_ms: <ms>` and `output_bytes: <n>` when `Some`.
- `dashboard.rs`: `ProofSet` renders `OS-VERIFIED GREEN (proof_set: #10, #11, #12)`.
- `format_event_line` (`tail`): appends ` duration=<ms>ms` when `duration_ms.is_some()`.

---

## 5. Failure & Safety Matrix

| Adversarial Input / Fault | Detection Mechanism | Required Behavior | Max Resource Impact |
| :--- | :--- | :--- | :--- |
| Shell wrapper (`sh`, `bash`, `env`, `xargs`, etc.) inside `proof_suites` | `Config::validate` (`validate_program_name`) | Fail-closed config error (`InvalidInput`); zero processes spawned | `O(steps)` |
| Suite step not matching `allowlist` | `OsProofVerifier::execute_proof_with_timeout_override` | Fail-fast `AllowlistDenied` + `SecurityAudit(AllowlistDenied)`; remaining steps skipped | Zero child spawn |
| Duplicate, empty, >32, forward, cross-task, RED, or pre-failure seq in `ProofSet` | `EventDetail::validate`, `Event::validate_envelope`, `validate_completion_evidence` | Reject with `InvalidCompletionEvidence`; no event written | `<= 32` ledger reads |
| `green_output_max_bytes` in `1..255` or `> 16_384` | `Config::validate` & `with_green_output_max_bytes` | Reject with `InvalidInput` | `O(1)` |
| 10 MiB stdout on `GREEN` vs `RED` proof with `green_output_max_bytes: 512` | `BoundedCapture` (`64 MiB` drain cap + asymmetric finalize) | `GREEN` compacted `<= 512` B with exact `output_bytes` + `output_blake3`; `RED` keeps up to `16,384` B | `<= 64 KiB` RAM |
| Legacy v1 `EventDetail::Proof` JSON without `duration_ms`/`output_bytes`/`output_blake3` | `#[serde(default, skip_serializing_if = "Option::is_none")]` | Deserializes cleanly; `Blake3Hasher::verify_event_hash` matches original v1 hash byte-for-byte | `O(1)` |
| `arlog prove --suite s -- echo hi` or `arlog report --summary --expand-proofs` | `clap` `conflicts_with` | Rejects with usage error (`exit 2`) before I/O | Zero I/O |
| Unknown suite name via CLI or MCP | `WorkspaceRuntime::proof_suite` lookup | Rejects with `InvalidInput` (`exit 2` CLI / `ToolError` MCP) | Zero child spawn |

---

## 6. Falsifiable Acceptance Oracles

1. **`o1_v1_proof_hash_compat_and_proof_set_validation` (`tests/core_domain_ports.rs`):** Legacy v1 `Proof` JSON (lacking `duration_ms`, `output_bytes`, `output_blake3`) deserializes and passes `Blake3Hasher::verify_event_hash`; `Config::validate` rejects shell wrappers in `proof_suites`, empty/oversized suites, and `green_output_max_bytes` in `1..255` or `> 16_384`; `EventDetail::validate` rejects empty, duplicate, zero, and >32 `ProofSet` seqs as well as malformed `output_blake3`.
2. **`o2_proof_set_cqrs_anti_stale_and_suite_fail_fast` (`tests/core_cqrs_gates.rs`):**
   - Multi-proof `ProofSet { seqs: [s1, s2, s3] }` completes a task cleanly; rejects cross-task, RED, missing-latest, and pre-failure stale proof sets (`#1 GREEN, #2 RED, #3 GREEN` -> citing `[1, 3]` rejected).
   - `run_proof_suite` runs 3 passing steps sequentially (3 OS-verified `Proof` events with `duration_ms`); on step 2 `RED`, stops before step 3 (`passed == false`, `failed_step == Some(2)`, 2 events persisted); on halted branch, spawns 0 steps.
3. **`o3_verifier_duration_and_asymmetric_green_compaction` (`tests/verifier_sandbox.rs`):** With `green_output_max_bytes = Some(512)`, a `GREEN` command emitting 4 KiB compacts to `<= 512` B with `truncated == true`, exact `output_bytes`, and valid 64-hex `output_blake3` matching `blake3::hash(raw)`; a `RED` command emitting 4 KiB retains the full untruncated 4 KiB; `green_output_max_bytes = Some(0)` stores empty snippet with exact `output_bytes` + `output_blake3`; `duration_ms` is recorded monotonically.
4. **`o4_projector_report_modes_and_proof_set_views` (`tests/projector_views.rs`):** `MarkdownProofMode::FoldGreen` wraps `GREEN` proof snippet in `<details><summary>Output (...</summary>` while keeping `RED` inline; `MarkdownProofMode::Omit` removes snippets while preserving duration & `output_blake3` provenance; `MarkdownProofMode::Inline` renders both inline; `ProofSet` and `duration_ms` render cleanly across `handoff`, `dashboard`, `markdown`, and `format_event_line`.
5. **`o5_cli_prove_suite_and_report_flags` (`tests/cli_adapter.rs`):** `arlog prove --task t --suite gates` executes multi-step suite (exit 0 on all GREEN, exit 3 on mid-suite RED without `--allow-red`, exit 0 with `--allow-red`, exit 2 on unknown suite or `--suite`+`-- cmd` conflict); `arlog report` folds `GREEN`, `arlog report --summary` / `--no-proof-output` omits snippets, `arlog report --expand-proofs` expands inline, and `--summary --expand-proofs` exits `2`.
6. **`o6_mcp_run_proof_suite_and_proof_set_completion` (`tests/mcp_server.rs`):** `tools/list` exposes `arlog_run_proof_suite`; hot-reloaded `proof_suites` executes via `arlog_run_proof_suite`, returns `proof_seqs`, and feeds directly into `arlog_append_event` (`state_update`, `COMPLETED`, `evidence: { "kind": "proof_set", "seqs": [...] }`); mid-suite allowlist denial fails fast and logs `ALLOWLIST_DENIED`.
7. **Full Quality Gate (via `arlog prove`):** `cargo fmt --all -- --check`, `cargo clippy --all-targets --all-features -- -D warnings`, `cargo test --all-targets`, and `src/core/` hexagonal purity check all pass.
