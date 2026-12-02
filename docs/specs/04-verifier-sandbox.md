# Spec 04: Verifier & Process Sandbox Adapter

## 1. Metadata & Ownership Mode

- **Status:** `LOCKED`
- **Owner Mode:** `agent-delegated`
- **Linked Brief:** `docs/briefs/04-verifier-sandbox.md`
- **Target Paths:** `Cargo.toml`, `src/adapters/outbound/mod.rs`, `src/adapters/outbound/verifier/{mod.rs, allowlist.rs, capture.rs, process.rs}`, `tests/verifier_sandbox.rs`
- **Approved Crates (ADR-001):** `rustix` (`features = ["process"]`, Unix target dependency; already cached at `1.1.6` in `Cargo.lock`)

## 2. Scope & Explicit Non-Goals

- **In Scope:** `OsProofVerifier<R: Redactor>` implementing `ProofRunner`; fail-closed allowlist validation and literal-program + whole-token prefix matching; scrubbed built-in safe environment; workspace-pinned `cwd` and closed `stdin`; isolated Unix process-group creation (`CommandExt::process_group(0)`) with RAII `ProcessGroupGuard` (`SIGTERM` -> `2s` -> `SIGKILL` on timeout, `200ms` drain -> `SIGKILL` on exit, `SIGKILL` + reap on `Drop`/unwind); single `std::io::pipe()` arrival-ordered merged `stdout`+`stderr` capture with bounded O(1) `Zeroizing` head + rolling tail ring (`512 B` overlap), `64 MB` flood drain ceiling, secret redaction, and safe UTF-8 / redaction-marker-preserving truncation `<= max_output_bytes`.
- **Explicit Non-Goals:** Ledger event recording, `Proof`/`SecurityAudit` emission, and SAE rate-guard persistence (`05`); kernel sandboxes (namespaces/seccomp/Landlock); configurable env passthrough (v1.1); `"*"` arg wildcards; async runtime.

## 3. Public Contracts & Constants

```rust
// src/adapters/outbound/verifier/mod.rs
pub const MIN_PROOF_OUTPUT_BYTES: usize = 256;
pub const MAX_PROOF_ARGS: usize = 128;
pub const MAX_PROOF_ARG_BYTES: usize = 4_096;
pub const MAX_PROOF_TOTAL_ARGV_BYTES: usize = 32_768;
pub const MAX_PROOF_DRAIN_BYTES: u64 = 67_108_864; // 64 MiB
pub const TIMEOUT_GRACE_MS: u64 = 2_000;
pub const POST_EXIT_DRAIN_MS: u64 = 200;
pub const POLL_INTERVAL_MS: u64 = 10;
pub const CAPTURE_READ_CHUNK_BYTES: usize = 4_096;
pub const CAPTURE_OVERLAP_BYTES: usize = 512;

pub const SAFE_ENV_ALLOWLIST: &[&str] = &[
    "PATH", "HOME", "USER", "LOGNAME", "TMPDIR", "TEMP", "TMP", "TERM",
    "LANG", "LC_ALL", "TZ", "NO_COLOR", "CI", "CARGO_HOME", "RUSTUP_HOME",
    "GOPATH", "GOMODCACHE", "VIRTUAL_ENV", "NODE_PATH",
    "XDG_CACHE_HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME",
];

pub struct OsProofVerifier<R> {
    workspace_root: PathBuf,
    allowlist: Vec<AllowlistRule>,
    redactor: R,
}

impl<R: Redactor> OsProofVerifier<R> {
    pub fn new(
        workspace_root: impl Into<PathBuf>,
        allowlist: Vec<AllowlistRule>,
        redactor: R,
    ) -> Result<Self, ArlogError>;

    pub fn workspace_root(&self) -> &Path;
    pub fn allowlist(&self) -> &[AllowlistRule];
}

// impl<R: Redactor> ProofRunner for OsProofVerifier<R>
// fn execute_proof(&self, program: &str, args: &[&str], timeout_secs: u64, max_output_bytes: usize)
//     -> Result<ProofExecutionResult, ArlogError>
```

## 4. Execution Mechanics

### 4.1 Construction & Pre-Spawn Validation (`allowlist.rs`)
1. `OsProofVerifier::new`:
   - Verify `workspace_root.is_dir()`; else `ArlogError::InvalidInput { field: "workspace_root", reason: "must be an existing directory" }`.
   - Validate all rules via `Config { allowlist, ..Config::default() }.validate()?` (enforces `<= 128` rules, forbidden shell wrappers, no `..`/whitespace/control chars/trailing separator, `<= 32` prefixes, `timeout_secs` in `1..=3600`).
   - Additionally reject any prefix whose `split_whitespace()` is empty or contains a literal `"*"` wildcard token (`InvalidInput { field: "allowlist", .. }`).
2. `execute_proof` pre-spawn input checks (all before any allocation or spawn):
   - `timeout_secs` in `1..=MAX_PROOF_TIMEOUT_SECS` (`1..=3600`); else `InvalidInput`.
   - `max_output_bytes` in `MIN_PROOF_OUTPUT_BYTES..=MAX_PROOF_OUTPUT_BYTES` (`256..=16_384`); else `InvalidInput`.
   - `program` non-empty, `<= MAX_ID_BYTES` (`128`), no `..`, no whitespace/control/`\0`, no trailing `/` or `\`; else `InvalidInput`.
   - `args.len() <= MAX_PROOF_ARGS` (`128`), each `arg.len() <= MAX_PROOF_ARG_BYTES` (`4_096`), no `'\0'` in any arg, checked sum of `arg.len() <= MAX_PROOF_TOTAL_ARGV_BYTES` (`32_768`); else `InvalidInput`.
3. Allowlist matching:
   - Scan `self.allowlist` in order for rules with `rule.program == program` (exact literal match; never normalize basenames or paths).
   - A rule permits `args` iff:
     - `rule.allowed_arg_prefixes.is_empty() && args.is_empty()`; OR
     - some `prefix` in `rule.allowed_arg_prefixes` splits on ASCII whitespace into non-empty `tokens` with `args.len() >= tokens.len()` and `args[..tokens.len()] == tokens[..]`.
   - No matching rule -> `Err(ArlogError::AllowlistDenied { cmd })` (`cmd` truncated to `<= 256` bytes on UTF-8 boundary).
   - Effective timeout = `matched_rule.timeout_secs.unwrap_or(timeout_secs)` (guaranteed `1..=3600`).

### 4.2 Process Group Lifecycle & Environment (`process.rs`)
- **Command setup:** `Command::new(program).args(args).current_dir(&self.workspace_root).env_clear()`, copying only present keys from `SAFE_ENV_ALLOWLIST` via `std::env::var_os`. Attach `.stdin(Stdio::null())`.
- **Single merged pipe:** Create `(pipe_reader, pipe_writer) = std::io::pipe()`. Clone `pipe_writer` for `.stderr(...)` and move original to `.stdout(...)` so parent retains zero write handles after `spawn()`.
- **Process group isolation (`#[cfg(unix)]`):** Call `CommandExt::process_group(0)` (100% safe Rust) so `pgid == child.id()`. Spawn errors map to `ArlogError::ProofExecutionFailed { cmd, reason }`.
- **RAII `ProcessGroupGuard`:** Owns `Child` and `reaped: bool`. `Drop` unconditionally issues `SIGKILL` to `-pgid` (`rustix::process::kill_process_group(pid, Signal::Kill)`) and calls `let _ = child.wait();` if `!reaped`, guaranteeing zero zombie/orphan leaks even on panic unwind.
- **State machine (parent loop with `POLL_INTERVAL_MS = 10ms`):**
  - `Running + flood_exceeded == true` -> `kill_pg_hard()`, reap child, join reader thread, drop/zeroize capture, return `Err(ArlogError::ProofExecutionFailed { cmd, reason: "proof output exceeded 64 MiB drain ceiling" })`.
  - `Running + now >= deadline` -> send `SIGTERM` to process group, poll `try_wait()` every `10ms` up to `TIMEOUT_GRACE_MS` (`2s`), then unconditionally send `SIGKILL` to process group and reap child (`wait()`), join reader thread -> assemble redacted result with `timed_out = true` and `exit_code = if raw_code == 0 { 124 } else { raw_code }`.
  - `Running + try_wait() == Some(status)` -> mark reaped, wait on reader completion `(Mutex<bool>, Condvar)` up to `POST_EXIT_DRAIN_MS` (`200ms`), then unconditionally send `SIGKILL` to process group (reaping any lingering grandchildren/closing leaked FDs) and join reader thread -> assemble redacted result with `timed_out = false`.
- **Exit code mapping:** `status.code()` if present; else on Unix `128_i32.saturating_add(status.signal())` (guaranteed non-zero); else `1`.

### 4.3 Bounded Streaming Capture, Redaction & Trimming (`capture.rs`)
- **Worker thread (`arlog-proof-reader`):** Loops reading into `Zeroizing<[u8; 4096]>` from `pipe_reader`. Tracks `total_bytes: u64`; if `total_bytes.saturating_add(n) > MAX_PROOF_DRAIN_BYTES`, sets `flood_exceeded = true`, wakes completion condvar, and returns immediately (dropping & zeroizing all raw buffers).
- **O(1) RAM windows:**
  - `head: Zeroizing<Vec<u8>>` stores up to `head_raw_cap = max_output_bytes.max((max_output_bytes / 4) + CAPTURE_OVERLAP_BYTES)` bytes (`<= 16_384 B` at default cap).
  - `tail: Zeroizing<Vec<u8>>` fixed rolling ring of capacity `tail_raw_cap = (max_output_bytes - max_output_bytes / 4) + CAPTURE_OVERLAP_BYTES` (`<= 12_800 B` at default cap) updated for every chunk.
  - Peak raw memory across read buffer + head + tail is `<= 34 KB` regardless of total output size.
- **Assembly, redaction & zeroization:**
  1. If `total_bytes <= max_output_bytes as u64`: convert `head` lossily to `Zeroizing<String>`, call `redactor.sanitize_text(raw)`. If `redacted.len() <= max_output_bytes`, return `(redacted, truncated: false)`.
  2. Otherwise (`truncated = true`):
     - If `total_bytes <= max_output_bytes as u64` (redaction-expansion overflow), reuse `redacted` as both head source and tail source; else convert `head` and linearized `tail` ring lossily to `Zeroizing<String>` and pass each through `redactor.sanitize_text(...)` (catching secrets up to `512 B` across the cut boundary; truncated PEM headers are caught by `RegexRedactor`'s Slice 02 rule).
     - Build marker `\n... [TRUNCATED {omitted} bytes] ...\n` (`omitted = total_bytes.saturating_sub((max_output_bytes - marker.len()) as u64)`, or `1` minimum when truncation is expansion-only).
     - `content_budget = max_output_bytes.saturating_sub(marker.len())`, `head_budget = content_budget / 4`, `tail_budget = content_budget - head_budget`.
     - `trim_head_safe(&redacted_head, head_budget)` backs up to a valid UTF-8 boundary and never cuts inside `[REDACTED:...]`.
     - `trim_tail_safe(&redacted_tail, tail_budget)` advances to a valid UTF-8 boundary and never cuts inside `[REDACTED:...]`.
     - Concatenate `head_part + marker + tail_part`; guaranteed `len() <= max_output_bytes` and valid UTF-8.

## 5. Failure & Safety Matrix

| Adversarial Input / Fault | Detection Mechanism | Required Behavior | Max Resource Impact |
| :--- | :--- | :--- | :--- |
| Shell wrapper (`sh`, `bash`, `env`, `xargs`) in config or call | `Config::validate` + `match_allowlist` | Fail closed (`InvalidInput` at ctor / `AllowlistDenied` at exec) | 0 processes spawned |
| Prefix smuggling (`"test"` vs `["test-evil"]`) or path spoof (`./cargo` vs `cargo`) | Literal `program` + whole-token prefix check | Return `ArlogError::AllowlistDenied` | 0 processes spawned |
| Args passed to empty-prefix allowlist rule | `allowed_arg_prefixes.is_empty() && !args.is_empty()` | Return `ArlogError::AllowlistDenied` | 0 processes spawned |
| NUL byte in args, `> 128` args, `> 4 KB` arg, `> 32 KB` argv, bad timeout/cap | Pre-spawn bounds validation | Return `ArlogError::InvalidInput` | 0 allocations / 0 processes |
| Host ambient secrets (`AWS_SECRET_ACCESS_KEY`, `GITHUB_TOKEN`, etc.) | `Command::env_clear()` + `SAFE_ENV_ALLOWLIST` | Stripped from child environment completely | 0 secret exposure |
| Missing binary or non-executable target | `Command::spawn()` error | Return `ArlogError::ProofExecutionFailed` | 0 leaked pipes/threads |
| Hanging child + forked grandchild holding stdout open | Deadline -> `SIGTERM` (2s) -> `SIGKILL` to `-pgid` | Terminate entire process group; return `timed_out: true`, non-zero exit, redacted partial output | `<= timeout + 2s` wall time |
| Child exits `0` while background grandchild keeps stdout open | `POST_EXIT_DRAIN_MS` (200ms) -> `SIGKILL` to `-pgid` | Reap grandchild promptly; return child's exit `0` + captured output | `<= 200ms` post-exit |
| Child floods > `64 MB` to stdout/stderr | Reader `total_bytes > MAX_PROOF_DRAIN_BYTES` flag | `SIGKILL` process group, zeroize buffers, return `ProofExecutionFailed` | `<= 34 KB` raw RAM |
| Secret straddling `4 KB` head cut or expanding output past `16 KB` | `512 B` overlap redaction + safe UTF-8/token trim | Secret redacted intact; final snippet `<= max_output_bytes`, zero broken markers | `<= 34 KB` raw RAM |
| Non-UTF-8 binary noise in output | `String::from_utf8_lossy` inside `Zeroizing` | Lossy UTF-8 replacement; valid UTF-8 snippet returned | `<= 34 KB` raw RAM |
| Panic during execution | `ProcessGroupGuard::drop` + `Zeroizing::drop` (`panic = "unwind"`) | Process group killed & reaped; raw buffers zeroized | 0 orphan processes |

## 6. Falsifiable Acceptance Oracles

1. **O1 (Fail-Closed Construction & Allowlist Matching):** `OsProofVerifier::new` rejects non-existent/file `workspace_root`, shell wrappers, and `"*"` wildcards with `InvalidInput`; `execute_proof` rejects unknown programs, literal path spoofs (`/usr/bin/echo` vs `echo`), prefix smuggling (`["test-evil"]` vs `"test"`), and args supplied to an empty-prefix rule with `AllowlistDenied` without spawning a process; accepts exact zero-arg rules and multi-token prefixes (`"a b"` matching `["a", "b", "c"]`).
2. **O2 (Input & Parameter Bounds):** Rejects `timeout_secs` `0` or `3601`, `max_output_bytes` `255` or `16_385`, `129` args, a `4_097`-byte arg, total argv `> 32_768` bytes, and any arg containing `'\0'` with `InvalidInput`; rejects missing allowlisted binary with `ProofExecutionFailed`.
3. **O3 (Scrubbed Environment, Pinned CWD & Null Stdin):** A test helper invoked via allowlist confirms `cwd == workspace_root`, ambient secret env vars set in the parent (e.g., `ARLOG_TEST_SECRET_KEY=topsecret`) are absent in the child, safe vars (`PATH`) are present, and reading `stdin` immediately hits EOF without blocking.
4. **O4 (Non-Zero Exit, Signal Mapping & Rule Timeout Override):** A child exiting with code `42` returns `Ok(ProofExecutionResult { exit_code: 42, timed_out: false, .. })`; a child terminated by `SIGKILL` (self-kill or external signal) returns `Ok` with `exit_code == 137` (`128 + 9`) and `timed_out == false`; a rule with `timeout_secs: Some(2)` overrides a caller `timeout_secs: 1` (succeeds for a `1.3s` sleep) and overrides a caller `timeout_secs: 60` downward (times out at ~2s).
5. **O5 (Timeout Process-Group Kill & Partial Redacted Output):** Spawning a helper that forks a long-sleeping grandchild (both holding stdout open), prints a secret token (`ghp_...`) + diagnostic line, and ignores `SIGTERM` triggers `SIGTERM` -> `2s` -> `SIGKILL` on the whole process group, returns `Ok` with `timed_out == true`, non-zero `exit_code`, redacted partial output (no raw token), and verifies the grandchild PID is dead afterward.
6. **O6 (Post-Exit Lingering Grandchild Cleanup):** Spawning a helper whose main process prints `"ok"`, forks a long-sleeping grandchild holding stdout open, and exits `0` immediately finishes in `< 1s` (well below a `10s` timeout), returns `Ok` with `exit_code == 0`, `timed_out == false`, output containing `"ok"`, and verifies the grandchild PID is dead.
7. **O7 (Merged Output, 1:3 Head/Tail Split, Cut-Boundary Secret Redaction & Cap Invariant):** A helper emitting `64 KB` of mixed stdout/stderr with a secret straddling byte `4_096` and distinct head/tail markers produces `truncated == true`, `output_snippet.len() <= max_output_bytes`, preserves head (~25%) + marker + tail (~75%), contains zero raw secret substrings, and never slices inside `[REDACTED:...]`. Also verifies redaction-expansion overflow (raw output `<= 256 B` expanding past `256 B` after redaction) stays `<= 256 B` with `truncated == true`.
8. **O8 (64 MiB Output Flood Termination & Binary Safety):** A helper flooding `> 64 MiB` of output is terminated promptly with `Err(ArlogError::ProofExecutionFailed { .. })` (zero orphan process, bounded RAM); a helper emitting invalid UTF-8 bytes produces valid UTF-8 `Ok` output without error.
