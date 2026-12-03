# Technical Spec: 09 — Top-Level CLI `report` Command (`md` Alias)

## 1. Metadata & Ownership Mode

- **Slice:** `09-cli-report-command`
- **Status:** `LOCKED`
- **Owner Mode:** `agent-delegated`
- **Linked Brief:** `docs/briefs/09-cli-report-command.md`
- **Target Paths:**
  - `src/adapters/inbound/cli/args.rs`
  - `src/adapters/inbound/cli/mod.rs`
  - `src/adapters/inbound/cli/handlers.rs`
  - `tests/cli_adapter.rs`
  - `README.md` (CLI reference update)
  - `/home/izenberk/.gemini/config/skills/arlog-ops/SKILL.md` (CLI reference update)
- **Shared Contract Paths Touched:** None (`src/core/`, `src/error.rs`, `Cargo.toml` remain untouched).

---

## 2. Scope & Explicit Non-Goals

- **In Scope:**
  - Add top-level CLI subcommand `arlog report` with visible alias `md` (`#[command(visible_alias = "md")]`).
  - Support `--write` (`-w`) to atomically materialize `session.md` inside the active branch directory and `--stdout` to stream rendered Markdown to `stdout`.
  - Extract a single shared Markdown rendering helper inside `src/adapters/inbound/cli/handlers.rs` used by both `handle_report` and legacy hidden `status` Markdown flags.
  - Mark `StatusArgs::markdown` and `StatusArgs::write_session_md` with `hide = true` (silent v1.1 backward compatibility, omitted from `arlog status --help`).
  - Update `README.md`, `arlog-ops/SKILL.md`, and add falsifiable acceptance tests in `tests/cli_adapter.rs`.
- **Non-Goals:**
  - Arbitrary output paths (`--out`), non-Markdown formats, event filtering flags, MCP tool exposure, or modifications to `TextProjector::to_markdown_session` / `FileStore::write_session_markdown`.
  - Removing `status --markdown` / `status --write-session-md` (deferred to v2.0).

---

## 3. Public Contracts & Constants

### 3.1 CLI AST Extensions (`src/adapters/inbound/cli/args.rs`)

```rust
pub enum Command {
    // ... existing variants unchanged ...
    /// Display the Human Control Dashboard, compact A2A handoff, or JSON state
    Status(StatusArgs),
    /// Render full-fidelity human-readable Markdown report or write branch session.md
    #[command(visible_alias = "md")]
    Report(ReportArgs),
    // ... remaining variants unchanged ...
}

#[derive(Debug, Args)]
pub struct ReportArgs {
    /// Atomically materialize session.md inside the active branch directory
    #[arg(short = 'w', long)]
    pub write: bool,

    /// Stream rendered Markdown to stdout (default when --write is omitted; combines with --write)
    #[arg(long)]
    pub stdout: bool,
}
```

### 3.2 Hidden Legacy Compatibility (`StatusArgs` in `src/adapters/inbound/cli/args.rs`)

- Keep `pub markdown: bool` (`#[arg(long, hide = true, conflicts_with_all = ["handoff", "json"])]`) and `pub write_session_md: bool` (`#[arg(long, hide = true)]`).
- Both remain functional with identical v1.0 behavior and emit **zero** deprecation warnings to `stderr`.

### 3.3 Internal Handler Contract (`src/adapters/inbound/cli/handlers.rs`)

```rust
fn render_markdown_report(rt: &WorkspaceRuntime, branch: &str) -> Result<String, ArlogError>;

pub(crate) fn handle_report<WOut: Write>(
    args: ReportArgs,
    rt: &WorkspaceRuntime,
    branch_override: Option<&str>,
    stdout: &mut WOut,
) -> Result<u8, ArlogError>;
```

### 3.4 Inherited Bounds & Constants

- `MAX_WORKSPACE_WALK_DEPTH: usize = 64` (upward `.arlog/` discovery).
- `MAX_BRANCH_NAME_BYTES: usize = 64` (validated via `validate_branch_name(&branch)?` before any store I/O).
- `MAX_MARKDOWN_PROOF_SNIPPET_BYTES: usize = 16_384` (enforced by `TextProjector`).
- Exit codes: `EXIT_OK = 0`, `EXIT_ERROR = 1`, `EXIT_USAGE = 2`, `EXIT_INTEGRITY = 3`.
- Zero new crates (`Cargo.toml` unchanged), zero `unsafe`, zero async, zero panics.

---

## 4. Execution Mechanics

### 4.1 Shared Markdown Rendering (`render_markdown_report`)

1. Validate `branch` via `validate_branch_name(branch)?` before reading.
2. Fetch materialized state via `rt.query.get_state(branch)?`.
3. If `state.halted`, use `events = Vec::new()` (fail-closed diagnostics without crashing on corrupt tail); otherwise read all verified events via `rt.store.read_all(branch)?`.
4. Return `Ok(rt.projector.to_markdown_session(&state, &events))`.

### 4.2 `handle_report` Behavior Table

Resolve `branch = rt.resolve_branch(branch_override)?`, render `markdown = render_markdown_report(rt, &branch)?`, then dispatch strictly by `(args.write, args.stdout)`:

| `write` (`-w`) | `stdout` | Disk Side Effect | `stdout` Output | Exit Code |
| :---: | :---: | :--- | :--- | :---: |
| `false` | `false` | None (pure read-only) | Full sanitized Markdown | `0` |
| `false` | `true` | None (idempotent explicit flag) | Full sanitized Markdown | `0` |
| `true` | `false` | Atomic write to `<branch>/session.md` | `Wrote <path>\n` | `0` |
| `true` | `true` | Atomic write to `<branch>/session.md` **first**, then stream | Full sanitized Markdown | `0` |

### 4.3 Write-Before-Stream Ordering & Legacy Parity

- When `write == true && stdout == true`, `rt.store.write_session_markdown(&branch, &markdown)?` MUST complete atomically before writing to `stdout`, ensuring a `BrokenPipe` on `stdout` never leaves a partial or missing `session.md`.
- `handle_status` reuses `render_markdown_report(rt, &branch)?` for its hidden `--write-session-md` and `--markdown` branches so halted handling, sanitization, and output bytes are byte-for-byte identical.

---

## 5. Failure & Safety Matrix

| Adversarial Input / Fault | Detection Mechanism | Required Behavior | Max Resource Impact |
| :--- | :--- | :--- | :--- |
| Uninitialized workspace (no `.arlog/` within 64 parents) | `discover_workspace_root` | `stderr` diagnostic; return `EXIT_ERROR` (`1`); zero files created | `<= 64` `stat` calls |
| Invalid / path-traversal `--branch ../etc` | `validate_branch_name` | Reject before store I/O; `stderr` diagnostic; `EXIT_USAGE` (`2`) | `O(branch.len())`, zero disk I/O |
| Unknown flag on `arlog report` (e.g., `--out /tmp/x`) | `clap` parser | Reject at parse time; `stderr` usage error; `EXIT_USAGE` (`2`) | Zero disk I/O |
| Halted branch (`state.halted == true`) | `state.halted` check in `render_markdown_report` | Render Markdown header + `[HALTED]` banner with empty event list; `EXIT_OK` (`0`) | `O(state)` RAM |
| Corrupt non-halted ledger event | `rt.store.read_all` / `get_state` | Return `ArlogError::CorruptLedger` / `HashChainMismatch`; `EXIT_INTEGRITY` (`3`) | Fails on first corrupt line |
| `BrokenPipe` on `stdout` (`arlog md \| head -n 5` or `--write --stdout`) | `io::ErrorKind::BrokenPipe` in `write_out` | If `--write`, `session.md` already persisted atomically; return `EXIT_OK` (`0`) with zero panic | Bounded single report buffer |
| Adversarial ANSI / BiDi / backtick payloads in events | `TextProjector::to_markdown_session` | Sanitized single-pass output + dynamic backtick fences | `O(n)` single pass |
| Legacy `arlog status --markdown` / `--write-session-md` | Hidden `StatusArgs` flags | Exact v1.0 output, empty `stderr`, omitted from `status --help` | Identical to `arlog report` |

---

## 6. Falsifiable Acceptance Oracles

Add deterministic integration tests to `tests/cli_adapter.rs`:

1. **`o8_report_and_md_alias_stdout_and_read_only`:** On a workspace with goal + events, `arlog report`, `arlog md`, and `arlog report --stdout` all exit `0` with empty `stderr`, produce byte-for-byte identical Markdown containing the sanitized goal/events, and do **not** create `session.md` or advance `last_seq`.
2. **`o8_report_write_and_write_stdout_ordering`:**
   - `arlog report -w` (and `arlog md --write`) exits `0`, writes `session.md` inside `.arlog/sessions/<id>/branches/main/session.md` matching `arlog report` stdout byte-for-byte, and prints `Wrote <path>` (not Markdown) to `stdout`.
   - `arlog report --write --stdout` exits `0`, atomically updates `session.md`, and prints the full Markdown report to `stdout`.
   - With a failing `BrokenPipe` writer on `arlog report --write --stdout`, `session.md` is still atomically written and exit code is `0` (zero panic).
3. **`o8_report_branch_override_and_invalid_branch`:** `--branch <fork>` renders/writes only that branch's `session.md`; `--branch ../escape` exits `2` (`EXIT_USAGE`) with zero file creation; `--out /tmp/x` exits `2`.
4. **`o8_report_halted_branch_diagnostics`:** On a halted branch, both `arlog report` and `arlog report --write` exit `0`, include `[HALTED]` in the Markdown output/file, and do not fail on corrupt tail bytes.
5. **`o8_status_help_hides_legacy_markdown_flags_while_preserving_behavior`:**
   - `arlog --help` lists `report` (with alias `md`).
   - `arlog status --help` does **not** display `--markdown` or `--write-session-md`.
   - `arlog status --markdown` and `arlog status --write-session-md` still exit `0` with empty `stderr` and match `arlog report` byte-for-byte.
6. **Full Regression Gate:** `cargo fmt --all -- --check && cargo clippy --all-targets --all-features -- -D warnings && cargo test --all-targets` passes with zero warnings or regressions across all existing Slice `01`–`08` tests.
