# Spec 37 — `v2.3.2` Windows & Node Dogfood Hardening Patch

## 1. Metadata & Ownership Mode

- **Target Paths:**
  - `src/core/domain/bounds.rs`, `src/core/domain/policy.rs`, `src/core/domain/reducer.rs`, `src/core/domain/mod.rs`
  - `src/core/services/diagnostics/audit.rs`
  - `src/adapters/outbound/verifier/{mod.rs,process.rs,capture.rs}`
  - `src/adapters/outbound/policy_seal.rs`, `src/adapters/outbound/crypto/keystore.rs`
  - `Cargo.toml` (`version = "2.3.2"`), `tests/`
- **Status:** `LOCKED`
- **Owner Mode:** `agent-delegated`
- **Linked Requirements Brief:** `docs/briefs/37-v2-3-2-windows-node-hardening.md` (FROZEN)

## 2. Scope & Explicit Non-Goals

- **In Scope:**
  1. Portable Windows `.exe` → `.cmd` → `.bat` `PATH` resolution for bare allowlisted proof programs (skipping CWD/workspace paths), fail-closed `cmd.exe` metacharacter rejection on `.cmd`/`.bat` invocations, and expanded `WINDOWS_SAFE_ENV_BASELINE`.
  2. Windows out-of-workspace user-state precedence (`ARLOG_*_DIR` → `XDG_CONFIG_HOME` → `APPDATA` → `HOME`) in `policy_seal.rs` and `keystore.rs` (inherited by `sync_remote.rs`), with fail-closed legacy `%HOME%\.config\arlog` detection and remediation.
  3. Linear `O(n)` ANSI CSI/OSC/ESC stripping on persisted proof `output_snippet` (before redaction and cap checks; raw bytes hashed into `output_blake3`), `NO_COLOR=1` injection in scrubbed proof env, and ANSI-stripped `output_indicates_zero_tests` with Vitest `"no test files found"`.
  4. Diff-level `TEST_SUITE_MODIFIED` audit heuristic (`removed > added`, test-only deletions, or runner manifest edits).
  5. Excluding non-blocking `A2HIntent::Inform` (`!blocking`) from `SessionState::pending_gates`.
- **Explicit Non-Goals:** No new CLI subcommands, no new MCP tools, no new crates, no Windows CI release workflow / `arlog update` changes, no preset `green_output_max_bytes` reduction, no wire/event schema breaking changes.

## 3. Public Contracts & Constants

### 3.1 Bounds & ANSI Stripping (`src/core/domain/bounds.rs`)
- `pub const MAX_WINDOWS_PATH_ENTRIES: usize = 256;`
- `pub fn strip_ansi_escapes(input: &str) -> String`
  - Pure, single-pass `O(n)` stripper removing 7-bit ESC sequences (`CSI`, `OSC`, `DCS/SOS/PM/APC`, `nF`, standard 2-byte ESC) and 8-bit C1 sequences (`U+009B`, `U+009D`, `U+0090`, `U+0098`, `U+009E`, `U+009F`). Preserves all printable UTF-8, `\n`, `\r`, and `\t`. Never panics or splits UTF-8 boundaries.

### 3.2 Policy, Windows Batch Safety & Env (`src/core/domain/policy.rs`)
- `pub const WINDOWS_SAFE_ENV_BASELINE: &[&str] = &["USERPROFILE", "SYSTEMROOT", "PATHEXT", "APPDATA", "LOCALAPPDATA", "SystemDrive"];`
- `pub const WINDOWS_BATCH_EXTENSIONS: &[&str] = &[".cmd", ".bat"];`
- `pub fn is_windows_batch_program(program: &str) -> bool` — ASCII case-insensitive `.cmd`/`.bat` suffix check.
- `pub fn contains_cmd_metachar(value: &str) -> bool` — returns `true` for any of `& | ^ % ! < > " \r \n \0 ` ; ( )`.
- `pub fn validate_windows_batch_invocation(resolved_program: &str, args: &[&str], cmd_display: &str) -> Result<(), ArlogError>`:
  - If `is_windows_batch_program(resolved_program)` is `false`, returns `Ok(())`.
  - Rejects any forbidden shell wrapper basename (re-checking `validate_program_name`).
  - Rejects `resolved_program` or any `arg` where `contains_cmd_metachar` is `true`, returning `Err(ArlogError::ProofExecutionFailed { cmd: cmd_display.to_owned(), reason: "Windows .cmd/.bat proof invocation rejected: forbidden cmd.exe metacharacter in program path or arguments".to_owned() })`.
- `ProofEnvPolicy::resolve_allowed_env_for_proof<V, I>` (or extending `resolve_allowed_env` via `From<&str>` / adapter helper in `verifier/process.rs`):
  - In `ProofEnvMode::Scrub`: if `NO_COLOR` is allowed (`self.is_key_allowed("NO_COLOR", case_insensitive)`) and absent from host `selected`, inject `("NO_COLOR", "1")` and include `"NO_COLOR"` in `passed_keys` (respecting `MAX_PROOF_ENV_PASSED_KEYS` / `MAX_PROOF_ENV_PASSED_KEYS_BYTES`). In `ProofEnvMode::Inherit`, do not inject.
- `pub fn output_indicates_zero_tests(output: &str) -> bool`:
  - Calls `strip_ansi_escapes(output)` before lowercasing/matching; adds `"no test files found"` (Vitest) alongside existing indicators.
- `pub fn find_suspicious_test_modification<'a>(primary_path: &'a str, paths: &'a [String], added: u32, removed: u32) -> Option<&'a str>`:
  - Collects non-empty candidate paths (`primary_path` + `paths`).
  - Rule 1: If any candidate is a test-runner manifest (`package.json`, `cargo.toml`, `pyproject.toml`, `makefile`, `justfile`, `pytest.ini`, `tox.ini`, `setup.cfg`, `vitest.config.*`, `jest.config.*`), return that path immediately regardless of `added`/`removed`.
  - Rule 2: If `removed == 0`, return `None`.
  - Rule 3: Let `test_hit` be the first candidate matching a test-file pattern (`tests/`, `/tests/`, `test/`, `/test/`, `*_test.go`, `*_test.rs`, `test_*.py`, `*_test.py`, `*.test.*`, `*.spec.*`). Return `test_hit` iff `removed > added` OR all non-empty candidates are test files.

### 3.3 Windows `PATH` Resolver (`src/adapters/outbound/verifier/process.rs`)
- `pub(crate) fn resolve_windows_program_in_paths(program: &str, path_dirs: &[PathBuf], workspace_root: &Path) -> Result<PathBuf, ArlogError>` (platform-agnostic pure-FS helper compiled & tested on all OSes; invoked under `#[cfg(windows)]` when `proof_sandbox.is_none()`):
  - If `program` contains `/` or `\` or `:` (explicit path): return `PathBuf::from(program)` directly (still validated by `validate_windows_batch_invocation` if `.cmd`/`.bat`).
  - Canonicalize `workspace_root` (fallback to `workspace_root.to_path_buf()`).
  - Scan at most `MAX_WINDOWS_PATH_ENTRIES` (`256`) entries from `path_dirs`.
  - Skip any entry that is empty, relative (`!dir.is_absolute()`), or equal to / inside `canonical_workspace` (checked via `fs::canonicalize(dir).starts_with(&canonical_ws)`).
  - Candidate probe order per directory: if `program` already has an extension (`Path::new(program).extension().is_some()`), probe `[program]`; otherwise probe `[program + ".exe", program + ".cmd", program + ".bat"]`.
  - Accept the first candidate whose `symlink_metadata` / `metadata` resolves to a regular file whose canonical path is outside `canonical_workspace` and whose basename passes `validate_program_name`.
  - If none found, return `Err(ArlogError::ProofExecutionFailed { cmd, reason: "program not found on PATH (searched .exe, .cmd, .bat outside workspace)".to_owned() })`.

### 3.4 Windows Out-of-Workspace Dir Resolution (`policy_seal.rs` & `keystore.rs`)
- Pure env-injected helper `resolve_config_dir_with_legacy(env_override_var, subdir, get_env, is_windows) -> Result<(PathBuf, Option<PathBuf>), ArlogError>`:
  1. Explicit `ARLOG_POLICY_DIR` / `ARLOG_KEYSTORE_DIR` (non-empty) → `(PathBuf::from(v), None)`.
  2. `XDG_CONFIG_HOME` (non-empty) → `(PathBuf::from(xdg).join("arlog").join(subdir), None)`.
  3. If `is_windows`:
     - `APPDATA` (non-empty) → `primary = PathBuf::from(appdata).join("arlog").join(subdir)`; if `HOME` (non-empty) produces `legacy = PathBuf::from(home).join(".config").join("arlog").join(subdir)` with `legacy != primary`, return `(primary, Some(legacy))`, else `(primary, None)`.
     - Else `HOME` (non-empty) → `(PathBuf::from(home).join(".config").join("arlog").join(subdir), None)`.
  4. If `!is_windows`: `HOME` (non-empty) → `(PathBuf::from(home).join(".config").join("arlog").join(subdir), None)`.
- On `NotFound` at `primary`:
  - `verify_workspace_policy_seal`: if `legacy` exists and `legacy/<key>.json` exists via `symlink_metadata`, return `PolicySealStatus::InvalidSeal { reason }` naming both paths and advising `arlog policy seal` or moving the seal file (fail-closed, never silently downgrades to `Unsealed`). `workspace_has_existing_seal_file` also returns `true` if the legacy seal file exists.
  - `FileKeystore::load_device_signer`: if `device.json` is `NotFound` at primary `root` and legacy `%HOME%\.config\arlog\keystore\device.json` exists via `symlink_metadata`, return `Err(ArlogError::KeystoreSecurityViolation { reason })` naming both paths (fail-closed with migration hint).

### 3.5 Reducer (`src/core/domain/reducer.rs`)
- In `SessionState::apply_event` for `EventDetail::HumanRequest`:
  - If `matches!(intent, A2HIntent::Inform) && !blocking`: do **not** insert into `self.pending_gates` (event still updates `last_seq`/`last_hash` and persists in `events.jsonl`).
  - All other requests (`Collect`, `Authorize`, `Escalate`, or `Inform` with `blocking: true`) preserve exact existing `pending_gates` + `Blocked` task transitions.

## 4. Data Layout / Execution Mechanics

1. **Proof Execution Pipeline (`verifier/process.rs`):**
   - Resolve scrubbed env (`resolve_allowed_env`), inject `NO_COLOR=1` in `Scrub` mode when allowed and absent.
   - If `proof_sandbox.is_none()`:
     - On `#[cfg(windows)]`: resolve `spec.program` via `resolve_windows_program_in_paths` using `std::env::split_paths` over the resolved `PATH` (falling back to host `PATH` if scrubbed); validate with `validate_windows_batch_invocation(resolved_str, spec.args, spec.cmd_display)?`.
     - Even if `spec.program` was explicitly `.cmd`/`.bat`, `validate_windows_batch_invocation` always runs before `Command::new`.
   - Spawn without shell (`Stdio::null()` stdin, bounded pipe capture).
2. **Capture Finalization (`verifier/capture.rs`):**
   - `push_chunk` updates `self.hasher` (`output_blake3`) with exact raw bytes and enforces `MAX_PROOF_DRAIN_BYTES = 64 MiB`.
   - `finalize`: converts raw bytes via `String::from_utf8_lossy` → `strip_ansi_escapes` → `redactor.sanitize_text` → compares against `cap` (`effective_max_output_bytes.min(MAX_PROOF_OUTPUT_BYTES)`) → `assemble_truncated` if needed. Both full-fit and overflow (`head` + `tail`) paths apply `strip_ansi_escapes` before redaction.
3. **Audit Digest (`src/core/services/diagnostics/audit.rs`):**
   - `collect_test_tampering_flags` calls `find_suspicious_test_modification(path, paths, *added, *removed)`.

## 5. Failure & Safety Matrix

| Adversarial Input / Fault | Detection Mechanism | Required Behavior | Max Resource Impact |
| :--- | :--- | :--- | :--- |
| Untrusted `npm.cmd` / `npm.exe` planted in workspace root or symlinked from `PATH` into workspace | `resolve_windows_program_in_paths` skips empty/relative/workspace-interior `PATH` entries and rejects canonical targets inside `workspace_root` | Skipped; falls through to external `PATH` or fails `ProofExecutionFailed` | `<= 256` `PATH` dirs × `3` stats (`768` syscalls) |
| Agent passes `& calc.exe`, `%OS%`, `"foo"`, `^`, `\r\n` to `.cmd`/`.bat` proof | `validate_windows_batch_invocation` + `contains_cmd_metachar` before `Command::new` | Fail closed with `ProofExecutionFailed`; zero subprocess spawned | `O(argv_bytes)` (`<= 32 KiB`) |
| `PATH` entry has `cmd.exe` or `powershell.exe` or >256 entries | `validate_program_name` re-check + `MAX_WINDOWS_PATH_ENTRIES = 256` cap | Rejected / scan truncated at 256 entries | Bounded `256` dirs |
| Windows user upgraded from Git Bash seal (`%HOME%\.config\arlog\policies\<k>.json`) with empty `%APPDATA%` | `verify_workspace_policy_seal` probes legacy path on `NotFound` | Returns `InvalidSeal` (fail-closed `CONFIG_SEAL_MISMATCH`) naming both paths; never silently downgrades to `Unsealed` | `1` `symlink_metadata` syscall on `NotFound` |
| ANSI-split secret (`ghp_\x1b[31m...`) or unterminated `ESC ]` / `ESC [` flood | `strip_ansi_escapes` single-pass `O(n)` before `redactor.sanitize_text` | Escapes stripped without panic/UTF-8 split; secret redacted; raw bytes hashed in `output_blake3` | `O(n)` time, `<= 16 KiB` persisted (`<= 64 MiB` drain) |
| Colored Vitest zero-test output (`\x1b[33mNo test files found\x1b[39m`) | `output_indicates_zero_tests` strips ANSI + matches `"no test files found"` | Emits `MEDIUM ZERO_TESTS_DETECTED` audit flag | `O(snippet_len)` (`<= 16 KiB`) |
| Mixed feature diff `+110 / -25` touching `rules.test.ts` vs. test deletion `+5 / -20` or `vitest.config.ts` edit | `find_suspicious_test_modification` | `+110 / -25` mixed diff: no flag; `+5 / -20` or test-only `-5` or manifest edit: emits `TEST_SUITE_MODIFIED` | `O(paths.len())` (`<= 33` paths) |
| Non-blocking `INFORM` vs. blocking `AUTHORIZE` human request | `apply_event` checks `matches!(intent, Inform) && !blocking` | Non-blocking `INFORM` omitted from `pending_gates`; blocking/other intents remain gated | `O(1)` |

## 6. Falsifiable Acceptance Oracles

1. **O1 (Windows PATH resolution order & CWD anti-planting):** Given a temp `workspace_root` containing `npm.cmd`, an external `dir_a` containing `npm.cmd`, and `dir_b` containing `npm.exe`:
   - `resolve_windows_program_in_paths("npm", &[PathBuf::from("."), workspace_root, dir_a], workspace_root)` resolves to `dir_a/npm.cmd` (skipping `.` and `workspace_root`).
   - With `dir_b` ahead of `dir_a`, resolves to `dir_b/npm.exe` (`.exe` beats `.cmd`).
   - With `workspace_root` only, returns `Err(ProofExecutionFailed)`.
2. **O2 (`.cmd`/`.bat` metacharacter fail-closed):** `validate_windows_batch_invocation("C:\\nodejs\\npm.cmd", &["test", "--", "a&b"], ...)` (and every char in `& | ^ % ! < > " \r \n \0 ` ; ( )`) returns `Err(ProofExecutionFailed)`; clean args `&["test", "--", "packages/core"]` return `Ok(())`; native `.exe` (`cargo.exe`) with `"a&b"` returns `Ok(())`.
3. **O3 (Windows safe env baseline & `NO_COLOR=1`):** `ProofEnvPolicy::default()` with `case_insensitive = true` passes `USERPROFILE`, `SYSTEMROOT`, `PATHEXT`, `APPDATA`, `LOCALAPPDATA`, `SystemDrive`, injects `NO_COLOR=1` when absent in `Scrub` mode, omits `NO_COLOR` when `extra_deny` contains `"NO_COLOR"`, preserves host `NO_COLOR="0"` if set, and does not inject in `Inherit` mode.
4. **O4 (Windows `APPDATA` vs. `HOME` precedence & legacy fail-closed):**
   - `resolve_config_dir_with_legacy` with `is_windows = true` and both `APPDATA` and `HOME` set resolves primary to `<APPDATA>/arlog/<subdir>` and legacy to `Some(<HOME>/.config/arlog/<subdir>)`.
   - `is_windows = false` resolves primary to `<HOME>/.config/arlog/<subdir>` and legacy to `None`.
   - When a policy seal file exists only at the legacy path (and not at primary), `verify_workspace_policy_seal_with_dirs` returns `PolicySealStatus::InvalidSeal` containing both paths; when neither exists, returns `Unsealed`.
   - When `device.json` exists only at the legacy keystore path, `load_device_signer` returns `Err(KeystoreSecurityViolation)` containing both paths.
5. **O5 (ANSI stripping & raw `output_blake3`):** Feeding `"\x1b[32mPASS\x1b[0m \x1b]8;;https://x\x07link\x1b]8;;\x07 ghp_\x1b[31mABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789\x1b[0m"` into `BoundedCapture::finalize` produces an `output_snippet` containing zero `\x1b` bytes, redacted token (`[REDACTED:...`), and exact raw `output_blake3` when truncated. Unterminated `ESC [` / `ESC ]` and multi-byte UTF-8 Thai text never panic.
6. **O6 (Vitest zero-test detection):** `output_indicates_zero_tests("\x1b[33mNo test files found\x1b[39m")` returns `true`; colored passing Vitest output (`\x1b[32m672 passed\x1b[39m`) returns `false`.
7. **O7 (`TEST_SUITE_MODIFIED` precision):**
   - Mixed diff `paths = ["src/a.ts", "src/a.test.ts"]`, `added = 110, removed = 25` → `None`.
   - Mixed diff `paths = ["src/a.ts", "src/a.test.ts"]`, `added = 5, removed = 20` → `Some("src/a.test.ts")`.
   - Test-only diff `paths = ["src/a.test.ts"]`, `added = 10, removed = 2` → `Some("src/a.test.ts")`.
   - Runner manifest `paths = ["src/a.ts", "vitest.config.ts"]`, `added = 50, removed = 0` → `Some("vitest.config.ts")`.
8. **O8 (Non-blocking `INFORM` excluded from `pending_gates`):** Applying `HumanRequest { intent: Inform, blocking: false, .. }` persists the event, leaves `state.pending_gates` empty, and existing `Authorize`/`Escalate`/`Collect`/blocking-`Inform` requests still enter `state.pending_gates`.
9. **O9 (Quality Gate & Version):** `Cargo.toml` bumped to `2.3.2`, full gate `cargo fmt --all -- --check && cargo clippy --all-targets --all-features -- -D warnings && cargo test --all-targets` passes GREEN with `#![forbid(unsafe_code)]` and hexagonal purity intact.
