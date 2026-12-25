# JIT Spec 42 — `v2.4.0` Policy/Suite CLI, Presets, Signals & Dogfood Follow-Ups

## 1. Metadata & Ownership Mode

- **Slice ID:** 42 (`v2.4.0` Phase 2, Slice 3 of 4; `Cargo.toml` version remains `2.3.3` until Slice 43)
- **Status:** `LOCKED` (human-approved for `spec-implement` -> `redteam-review` -> `arlog` proof verification)
- **Owner Mode:** `agent-delegated` (`Cargo.toml`, `src/`, `tests/`, `skills/arlog-ops/references/cli.md`)
- **Linked Brief:** [`docs/briefs/42-v2-4-0-policy-suite-presets-signals-dogfood.md`](../briefs/42-v2-4-0-policy-suite-presets-signals-dogfood.md)
- **Spec-Gated Dependency Approval (`AGENTS.md` / `ADR-0010`):** Approves 1 vetted zero-async dependency: `ctrlc = { version = "3", features = ["termination"] }` (cross-platform `SIGINT`/`SIGTERM` on Unix and `Ctrl-C`/`Ctrl-Break` on Windows under `#![forbid(unsafe_code)]`).
- **Target Files:**
  - `Cargo.toml`, `Cargo.lock` (add `ctrlc = { version = "3", features = ["termination"] }`)
  - `src/core/domain/bounds.rs` (truncation diagnostic caps + tail follow wakeup slice constant)
  - `src/core/domain/event.rs` (`DigestTruncationReason`, additive `truncation_reasons`/`truncated_paths` on `GitStateBinding::Git`, `WaiverKind`, additive `waiver_kind` on `EventDetail::HumanDecision`)
  - `src/core/domain/state.rs` (additive `allow_cross_task_proof_reuse: bool` on `Config`, `waiver_kind: Option<WaiverKind>` on `RecordedDecision`)
  - `src/core/domain/policy.rs` (`is_non_code_path`, `sanitize_truncated_path`, `format_truncation_diagnostics`)
  - `src/core/domain/presets.rs` (8 `InitPreset` variants: `Rust`, `Node`, `Pnpm`, `Yarn`, `Bun`, `Go`, `Python`, `PythonUv`; `mypy` in Python allowlists)
  - `src/core/domain/reducer.rs` (propagate `waiver_kind` into `RecordedDecision`)
  - `src/core/services/command.rs` (`HumanDecisionInput.waiver_kind`, opt-in clean-tree cross-task proof reuse in `validate_completion_evidence`, truncation diagnostics in `StaleProof` reason)
  - `src/core/services/diagnostics/audit.rs` (3 new `RiskFlagCode` rules: `NonCodeWaiverCompletion`, `NonCodeWaiverCodeDiff`, `CrossTaskProofReuse`; enriched `ProofDigestTruncated` detail)
  - `src/adapters/outbound/git/digest.rs`, `src/adapters/outbound/git/mod.rs` (capture bounded truncation reasons + up to 16 sanitized relative paths)
  - `src/adapters/inbound/cli/signals.rs` (new: `install_cooperative_shutdown`)
  - `src/adapters/inbound/cli/suite.rs` (new: `handle_suite` CRUD under exclusive lock + seal check + auto-seal)
  - `src/adapters/inbound/cli/policy.rs` (extend with `show`, `set`, `env`, `denied-args`, `watched-paths` sharing lock+seal mutation helper)
  - `src/adapters/inbound/cli/args.rs`, `mod.rs`, `handlers.rs`, `relay.rs`, `sync_watch.rs`, `audit.rs` (CLI wiring, `PresetArg`, `DecideArgs.waiver_kind`, `tail --follow` interruptible sleep, `show`/`proof-detail` truncation display, `init` lockfile preset hints)
  - `src/adapters/inbound/mcp/tools.rs` (wire `allow_cross_task_proof_reuse` into `CompletionCheckContext`)
  - `skills/arlog-ops/references/cli.md` (compact documentation of `suite`, `policy`, presets, `--waiver-kind` within `16,384 B`)
  - `tests/v2_4_0_policy_suite_presets_signals_dogfood.rs` (comprehensive integration test suite)

## 2. Scope & Explicit Non-Goals

- **In Scope:** Tier-2 `arlog suite` CRUD & `arlog policy` config CLI (lock + pre-seal check + rollback + auto-seal); 8 `init --preset` options; cooperative `SIGINT`/`SIGTERM` shutdown in `serve run`, `sync watch`, and `tail --follow`; bounded `digest_truncated` path/reason diagnostics; opt-in clean-tree cross-task proof reuse; verifiable Tier-2 `non-code` proof waivers; `references/cli.md` update.
- **Explicit Non-Goals:** CLI editors for `proof_sandbox`, `custom_redact_patterns`, or `log_rotation_bytes`; Tier-1 self-waivers or new MCP tools; cross-task reuse on dirty/truncated/non-Git/cross-session trees; auto-migrating existing `.arlog/config.json`; `Cargo.toml` version bump to `2.4.0` or `CHANGELOG.md` release notes (Slice 43); Windows packaging/Job Objects (Slices 43/45).

## 3. Public Contracts & Constants

New constants (`src/core/domain/bounds.rs`); all existing `Config::validate()` bounds are preserved without weakening (`MAX_PROOF_SUITES = 32`, `MAX_PROOF_SUITE_STEPS = 32`, `MAX_PROOF_SUITE_STEP_ARGS = 128`, `MAX_PROOF_SUITE_ARG_BYTES = 4_096`, `MAX_PROOF_SUITE_TOTAL_ARGV_BYTES = 32_768`, `MAX_PROOF_TIMEOUT_SECS = 3_600`, `MIN_GREEN_OUTPUT_MAX_BYTES = 256`, `MAX_PROOF_OUTPUT_BYTES = 16_384`, `LOCK_TIMEOUT_SECS` `1..=60`, `MAX_PROOF_ENV_PASSTHROUGH = 64`, `MAX_PROOF_ENV_EXTRA_DENY = 64`, `MAX_DENIED_ARG_PATTERNS = 64`, `MAX_EXTRA_WATCHED_PATHS = 64`):
```rust
pub const MAX_DIGEST_TRUNCATED_PATHS: usize = 16;
pub const MAX_DIGEST_TRUNCATED_PATH_BYTES: usize = 256;
pub const MAX_DIGEST_TRUNCATION_REASONS: usize = 6;
pub const TAIL_FOLLOW_STOP_SLICE_MS: u64 = 100; // <= 250 ms wakeup bound
```

Domain & schema additions (all strictly additive with `skip_serializing_if` when default/empty):
```rust
// src/core/domain/event.rs
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DigestTruncationReason {
    FileCount, FileSize, TotalBytes, Submodules, Symlinks, ExtraWatchedPaths,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WaiverKind {
    NonCode,
}

// Additive fields on GitStateBinding::Git:
// #[serde(default, skip_serializing_if = "Vec::is_empty")] pub truncation_reasons: Vec<DigestTruncationReason>,
// #[serde(default, skip_serializing_if = "Vec::is_empty")] pub truncated_paths: Vec<String>,

// Additive field on EventDetail::HumanDecision, RecordedDecision, HumanDecisionInput:
// #[serde(default, skip_serializing_if = "Option::is_none")] pub waiver_kind: Option<WaiverKind>,

// Additive field on Config (src/core/domain/state.rs):
// #[serde(default, skip_serializing_if = "is_false")] pub allow_cross_task_proof_reuse: bool,

// src/core/domain/policy.rs
pub fn is_non_code_path(path: &str) -> bool;
pub fn sanitize_truncated_path(raw: &str) -> String; // <= 256 B UTF-8, control/BiDi stripped
pub fn format_truncation_diagnostics(reasons: &[DigestTruncationReason], paths: &[String]) -> String;

// src/core/domain/presets.rs
pub enum InitPreset { Rust, Node, Pnpm, Yarn, Bun, Go, Python, PythonUv }

// src/core/services/diagnostics/audit.rs (RiskFlagCode additions: 30 -> 33 rules)
// NonCodeWaiverCompletion (Low), NonCodeWaiverCodeDiff (High), CrossTaskProofReuse (Low)
```

CLI contracts (`src/adapters/inbound/cli/args.rs`):
- `Command::Suite(SuiteArgs)`:
  - `arlog suite list [--json]`
  - `arlog suite show <NAME> [--json]`
  - `arlog suite add <NAME> [--timeout <1..=3600>] [--replace] -- <PROGRAM> [ARGS...]`
  - `arlog suite remove <NAME> [--clear-required]`
- `Command::Policy(PolicyArgs)` (extends existing `Seal` & `Status`):
  - `arlog policy show [--json]`
  - `arlog policy set` (at least one option required; `bool` options accept `true|false`): `--required-suite <NAME> | --clear-required-suite`, `--suite-only <BOOL>`, `--require-git-binding <BOOL>`, `--require-local-env-proof <BOOL>`, `--allow-cross-task-proof-reuse <BOOL>`, `--git-untracked-policy <include-content|names-only|ignore> | --clear-git-untracked-policy`, `--proof-env-mode <scrub|inherit>`, `--display-tz <OFFSET> | --clear-display-tz`, `--green-output-max-bytes <0|256..=16384> | --clear-green-output-max-bytes`, `--lock-timeout-secs <1..=60>`
  - `arlog policy env <add-passthrough|remove-passthrough|add-deny|remove-deny> <VALUE>`
  - `arlog policy denied-args <add|remove> <PATTERN>`
  - `arlog policy watched-paths <add|remove> <PATH>`
- `PresetArg` (`ValueEnum`): `rust`, `node`, `pnpm`, `yarn`, `bun`, `go`, `python`, `python-uv`.
- `DecideArgs`: add `#[arg(long, value_enum, requires = "waive_proof")] pub waiver_kind: Option<WaiverKindArg>` (`Standard` | `NonCode`).
- `signals.rs`: `pub(crate) fn install_cooperative_shutdown() -> Result<Arc<AtomicBool>, ArlogError>`.

## 4. Data Layout / Execution Mechanics

1. **Atomic Config Mutation & Auto-Seal (`suite` & `policy`):**
   - Reject `--branch`, `--tz`, `--session` (`InvalidInput`, exit `2`).
   - Read-only subcommands (`suite list|show`, `policy show|status`) acquire the shared lock only.
   - Mutating subcommands (`suite add|remove`, `policy set|env|denied-args|watched-paths`) call `rt.store.update_config_with_post_hook` under the **exclusive** workspace lock:
     1. Verify `ensure_locked_policy_seal_valid(&rt.root, prior_raw)` (fails closed with `ConfigSealMismatch` / exit `3` if seal is `Mismatch` or `InvalidSeal`).
     2. Apply typed mutation; for `suite add`, additionally enforce `allowlist_permits_command` and `!command_matches_denied_arg_pattern` for the new step (even if suite is not yet `required_completion_suite`); for `suite remove`, reject if `required_completion_suite == Some(name)` unless `--clear-required` is set (which sets `required_completion_suite = None`).
     3. Validate full mutated `Config::validate()` *before* atomic write.
     4. Run `try_auto_seal_workspace_policy` inside the post-hook (rolling back `.arlog/config.json` to `prior_raw` on mandatory seal failure).
2. **8 `InitPreset` Definitions (`src/core/domain/presets.rs`):**
   - `Rust`, `Node`, `Go` unchanged. `Python` keeps `pytest`/`ruff` + `default: pytest -q` and adds `mypy` (`src`, `tests`, `.`, `timeout_secs: Some(180)`).
   - `Pnpm`: allowlist `pnpm` (`test`, `run`, `exec`), passthrough `NODE_ENV`/`PNPM_HOME`/`NVM_DIR`, Node denied args, `default: pnpm test`.
   - `Yarn`: allowlist `yarn` (`test`, `run`), passthrough `NODE_ENV`/`YARN_CACHE_FOLDER`/`NVM_DIR`, Node denied args, `default: yarn test`.
   - `Bun`: allowlist `bun` (`test`, `run`), passthrough `NODE_ENV`/`BUN_INSTALL`, Node denied args, `default: bun test`.
   - `PythonUv`: allowlist `uv` (`run pytest`, `run ruff`, `run mypy`), `pytest` (`-q`, `-k`, `tests`), `ruff` (`check`, `format`), `mypy` (`src`, `tests`, `.`); passthrough `PIP_CACHE_DIR`/`PYTHONPATH`/`UV_CACHE_DIR`; Python denied args; `default: uv run pytest -q`.
   - Update `arlog init` manifest hints (`pnpm-lock.yaml`, `yarn.lock`, `bun.lock`/`bun.lockb`, `uv.lock`) when `--preset` is omitted.
3. **Cooperative Shutdown (`signals.rs`, `relay.rs`, `sync_watch.rs`, `handlers.rs`):**
   - `install_cooperative_shutdown()` registers one `ctrlc::set_handler` closure backed by `Arc<AtomicBool>` (`stop`) + `AtomicUsize` (`hits`):
     - `hits == 0` (1st signal): `stop.store(true, Ordering::Release)`; write concise notice to stderr (`arlog: termination signal received; shutting down gracefully...`).
     - `hits >= 1` (2nd signal): `std::process::exit(130)`.
   - `arlog serve run` and `arlog sync watch` pass the returned `stop` into `RelayServer::run(stop)` (polls every `25 ms`, drains connections `<= 2 s`) and `SyncWatcher::run(stop, ...)` (finishes at most 1 in-flight cycle, wakes `<= 250 ms`), returning `EXIT_OK` (`0`) so all `Drop`/`Zeroizing` guards run.
   - `arlog tail --follow` installs the handler before the follow loop and replaces raw `thread::sleep(sleep_dur)` with a chunked loop sleeping `<= TAIL_FOLLOW_STOP_SLICE_MS` (`100 ms`), breaking cleanly to `Ok(EXIT_OK)` when `stop.load(Ordering::Acquire)`.
4. **Truncation Diagnostics (`git/digest.rs`, `git/mod.rs`, `event.rs`):**
   - Track `BTreeSet<DigestTruncationReason>` and `BTreeSet<String>` (capped at `MAX_DIGEST_TRUNCATED_PATHS = 16`, sanitized to `<= 256 B`) across all 6 truncation triggers: `FileCount` (`files_hashed >= max_files`), `FileSize` (single-file byte cap reached while `rem_total > max_file_bytes`), `TotalBytes` (aggregate byte cap exhausted), `Submodules` (`submodules_truncated`), `Symlinks` (`tracked_symlinks_truncated`), `ExtraWatchedPaths` (cap hit inside `extra_watched_paths` pass).
   - Emit `truncation_reasons` and `truncated_paths` on `GitStateBinding::Git` only when `digest_truncated == true`. Surface them in `show`/`proof-detail` text, `audit` `ProofDigestTruncated` flag detail (bounded to `MAX_FLAG_DETAIL_BYTES`), and `StaleProof` / cross-task rejection messages.
5. **Opt-In Clean-Tree Cross-Task Proof Reuse (`command.rs`, `audit.rs`):**
   - `CompletionCheckContext` gains `pub allow_cross_task_proof_reuse: bool` (threaded from `Config`).
   - Pure cross-task eligibility check for a proof `P` cited by task `T` where `P.task != T`:
     - Requires `ctx.allow_cross_task_proof_reuse == true`.
     - Requires `P` is `verified_by_os == true`, `exit_code == 0`, `stage == ProofStage::Green`.
     - Requires `P.git_state == Some(Git { head_sha: Some(h), is_dirty: false, digest_truncated: false, mutated_during_proof: false, working_tree_digest: d, .. })` AND `ctx.current_workspace_state == Some(Git { head_sha: Some(h2), is_dirty: false, digest_truncated: false, working_tree_digest: d2, .. })` with `h == h2 && d == d2`.
     - Enforces `seq > T.last_failed_proof_seq` (if `T` has a prior failed proof), `require_local_env_proof`, and `required_completion_suite`.
     - When `allow_cross_task_proof_reuse == false` OR all cited proofs have `P.task == T`, existing `latest_proof_seq` and task-match rules apply unchanged.
   - In `audit.rs`: for each `COMPLETED` task citing `Proof` or `ProofSet`, if any cited proof event has `proof.task != task_name`, emit `RiskSeverity::Low` / `RiskFlagCode::CrossTaskProofReuse`.
6. **Verifiable Non-Code Proof Waivers (`event.rs`, `policy.rs`, `command.rs`, `audit.rs`):**
   - `is_non_code_path(path)`: normalizes `\` -> `/`, trims leading `./`, rejects empty or `..` segments; returns `true` iff path starts with `docs/` or `.arlog/`, OR lowercase basename starts with `license` or `changelog`, OR lowercase extension is in `["md", "txt", "rst", "adoc", "svg", "png"]`.
   - When `COMPLETED` cites `HumanWaiver { decision_seq }` and `RecordedDecision.waiver_kind == Some(WaiverKind::NonCode)`:
     - Inspect all `EventDetail::FileDiff` events linked to `task` (both `path` and `paths` entries, plus `TaskRecord.modified_files`).
     - If every recorded diff path satisfies `is_non_code_path` (including 0 diffs): emit `RiskSeverity::Low` / `RiskFlagCode::NonCodeWaiverCompletion`.
     - If any recorded diff path fails `is_non_code_path`: emit `RiskSeverity::High` / `RiskFlagCode::NonCodeWaiverCodeDiff` naming the offending path (sanitized, bounded).
     - Standard waivers (`waiver_kind: None`) continue emitting `RiskSeverity::Critical` / `RiskFlagCode::WaiverCompletion`.

## 5. Failure & Safety Matrix

| Adversarial Input / Fault | Detection Mechanism | Required Behavior | Max Resource Impact |
| :--- | :--- | :--- | :--- |
| Tampered/invalid policy seal before `suite`/`policy` mutation | `ensure_locked_policy_seal_valid` under exclusive lock | Fail closed with `ConfigSealMismatch` (exit `3`); zero file writes | `<= 1 MiB` config read |
| Mandatory auto-seal failure after writing `config.json` | `update_config_with_post_hook` rollback | Restore `prior_raw` bytes atomically under held lock; return error | `<= 1 MiB` write |
| `suite add` with non-allowlisted cmd, forbidden shell wrapper, or `denied_arg_patterns` match | `allowlist_permits_command` + `command_matches_denied_arg_pattern` + `Config::validate` | Fail closed with `InvalidInput` (exit `2`); config untouched | `O(steps)` |
| `suite remove <name>` where `required_completion_suite == Some(name)` without `--clear-required` | Explicit check before removal | Fail closed with `InvalidInput` (exit `2`); config untouched | `O(1)` |
| `policy set` with no flags, invalid bool/tz/range, or hard-denied env key in `env add-passthrough` | Clap + `Config::validate` / `ProofEnvPolicy::validate` | Fail closed with `InvalidInput` (exit `2`); config untouched | `O(1)` |
| Ledger `GitStateBinding::Git` with `truncated_paths.len() > 16`, path `> 256 B`, control/BiDi chars, or non-empty diagnostics while `digest_truncated == false` | `GitStateBinding::validate()` checked before deserializing/accepting events | Fail closed with `InvalidInput` (and reject on verify/replay) | `<= 4.5 KiB` max |
| Cross-task proof citation when policy `false`, dirty tree, truncated digest, non-Git repo, different `HEAD`/digest, or `seq <= last_failed_proof_seq` | `validate_completion_evidence` clean-tree & freshness checks | Reject completion (`InvalidCompletionEvidence` / `StaleProof` with truncation paths if applicable) | Single branch read |
| Agent attempts to record `waiver_kind: Some(NonCode)` or CLI passes `--waiver-kind` without `--waive-proof` | `AuthorityTier::HumanCli` check + Clap `requires = "waive_proof"` + `HumanDecision` validation | Fail closed (`UnauthorizedAuthority` / `InvalidInput`, exit `2`) | `O(1)` |
| Human marks code-modifying task with `--waiver-kind non-code` | `audit.rs` scans all task `FileDiff` paths against `is_non_code_path` | Completion honored, but `arlog audit` escalates to `HIGH` (`NonCodeWaiverCodeDiff`), failing `--fail-on high` | `O(diffs)` |
| `SIGINT`/`SIGTERM` (or `Ctrl-C`) arrives during `serve run`, `sync watch`, or `tail --follow` | `ctrlc` atomic `stop` flag; chunked `<= 100 ms` sleep in `tail` | Drain within bounds (`<= 2 s` relay), execute `Zeroizing`/drop guards, exit `0`; 2nd signal exits `130` | 1 signal thread + 1 atomic |
| Signal handler registration fails at startup | `install_cooperative_shutdown()` returns `Err(ArlogError::Io)` | Fail closed before entering long-running loop | `O(1)` |

## 6. Falsifiable Acceptance Oracles

1. **Oracle 1 (`arlog suite` CRUD + lock/seal/guardrails):** `suite list` on empty workspace exits `0`; `suite add default -- cargo test` fails with exit `2` before `allowlist add cargo --prefix test`; after allowlisting, `suite add default -- cargo test` writes & auto-seals (`policy status` -> `SEALED`); `suite add` with a `denied_arg_patterns` arg fails exit `2`; `suite show default --json` matches config; `suite remove default` fails exit `2` while `required_completion_suite == "default"` and succeeds with `--clear-required`; tampered `.arlog/config.json` fails `suite add`/`remove` with exit `3`.
2. **Oracle 2 (`arlog policy` show/set/list editors + rollback):** `policy show --json` prints active config read-only; `policy set --suite-only true --require-git-binding true --allow-cross-task-proof-reuse true --proof-env-mode inherit --display-tz +07:00 --green-output-max-bytes 4096 --lock-timeout-secs 10` updates and auto-seals; `policy env add-passthrough CUSTOM_VAR` / `remove-passthrough`, `add-deny AWS_*`, `denied-args add --no-run`, `watched-paths add config/prod.toml` all validate & auto-seal; `policy env add-passthrough LD_PRELOAD` fails exit `2`; tampered seal fails every mutating `policy` subcommand with exit `3`.
3. **Oracle 3 (8 `init --preset` configs & manifest hints):** Unit & CLI tests verify all 8 presets (`rust`, `node`, `pnpm`, `yarn`, `bun`, `go`, `python`, `python-uv`) pass `Config::validate()`, auto-seal, set `required_completion_suite = Some("default")`, include `mypy` in `python`/`python-uv`, and reject cross-ecosystem binaries (e.g., `pnpm` preset denies `bun`). `arlog init` without `--preset` in a dir with `pnpm-lock.yaml` or `uv.lock` prints the matching `--preset pnpm` / `--preset python-uv` hint.
4. **Oracle 4 (Cooperative `SIGINT`/`SIGTERM` shutdown):** Spawn real `arlog serve run` and `arlog tail --follow --poll-ms 5000` child processes (Unix `SIGTERM`/`SIGINT` integration test), wait for readiness banner/output, send `SIGTERM` (and `SIGINT`), assert process terminates cleanly with exit `0` within `<= 2.5 s` (proving `tail --follow` did not block for `5 s`) and emits shutdown notice on stderr. Also unit-test `SyncWatcher::run` + `RelayServer::run` clean exit on `stop.store(true)`.
5. **Oracle 5 (`digest_truncated` path & reason diagnostics):** In a temp Git repo exceeding a low test cap (e.g., oversized untracked file `> 1 MiB` or `> max_files`), `GitWorkspaceStateProvider` sets `digest_truncated = true`, populates `truncation_reasons` (`FileSize` / `FileCount`) and `<= 16` sanitized `truncated_paths`; on a clean repo, both fields are omitted from serialized JSON (`v1.0–v2.x` byte-identical). `arlog show`, `arlog proof-detail`, and `arlog audit` surface the truncation reason & paths.
6. **Oracle 6 (Opt-in clean-tree cross-task proof reuse):** On a clean Git workspace with `allow_cross_task_proof_reuse: false`, closing `task-b` citing `task-a`'s clean GREEN proof fails with `InvalidCompletionEvidence`. After `arlog policy set --allow-cross-task-proof-reuse true`: (a) closing `task-b` citing `task-a`'s clean GREEN proof (single `Proof` and `ProofSet` covering `required_completion_suite`) succeeds and `arlog audit` emits `LOW` `CROSS_TASK_PROOF_REUSE`; (b) dirtying a file, truncating the digest, or recording a newer `RED` proof on `task-b` fails closed.
7. **Oracle 7 (Verifiable Tier-2 non-code proof waivers):** `arlog decide --task docs-task --waive-proof --waiver-kind non-code --decision "Docs only" --rationale "No code"` records `waiver_kind: Some(NonCode)`. Completing `docs-task` with only `docs/guide.md` `file_diff` (or zero diffs) yields `LOW` `NON_CODE_WAIVER_COMPLETION` in `arlog audit` (`--fail-on critical` and `--fail-on high` exit `0`). Recording a `src/lib.rs` `file_diff` on the same task escalates `arlog audit` to `HIGH` `NON_CODE_WAIVER_CODE_DIFF` (`--fail-on high` exits `1`). Passing `--waiver-kind non-code` without `--waive-proof` fails exit `2`.
8. **Oracle 8 (Backward compatibility, Docs Caps & Quality Gates):** Existing `v1.0–v2.x` golden/replay tests pass unmodified; `skills/arlog-ops/references/cli.md <= 16,384 B`, `skills/arlog-ops/SKILL.md <= 5,500 B`; and `cargo fmt --all -- --check && cargo clippy --all-targets --all-features -- -D warnings && cargo test --all-targets --locked` passes 100%.
