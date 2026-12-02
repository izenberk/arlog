# Spec 07: CLI Inbound Adapter, Static DI Wiring & Human Remediation

## 1. Metadata & Ownership Mode

- **Status:** `LOCKED` (user-authorized via explicit `lock and implement` sign-off on locked brief `docs/briefs/07-cli-adapter.md` and Phase 1 mechanism audit)
- **Owner Mode:** `agent-delegated`
- **Linked Brief:** `docs/briefs/07-cli-adapter.md`
- **Target Paths:**
  - `Cargo.toml` (add ADR-001 approved `clap = { version = "4", features = ["derive"] }`)
  - Shared port/core extensions (additive): `src/core/ports/{inbound.rs, outbound.rs}`, `src/core/services/command.rs`, `src/adapters/outbound/filestore/{mod.rs, recovery.rs}` (plus mock stubs in `tests/core_domain_ports.rs`, `tests/core_cqrs_gates.rs`)
  - CLI adapter & DI wiring: `src/adapters/mod.rs`, `src/adapters/inbound/{mod.rs, cli/{mod.rs, args.rs, workspace.rs, handlers.rs}}`, `src/main.rs`
  - Acceptance tests: `tests/cli_adapter.rs`

## 2. Scope & Explicit Non-Goals

- **In Scope:** `clap` derive CLI for `init`, `goal`, `prove`, `status` (dashboard / `--handoff` / `--markdown` / `--write-session-md`), `tail` (`-n` / `-f` / `--json`), `verify`, `replay`, `fork`, `decide`, `approve`, `revoke`, `unhalt`, and reserved `mcp` placeholder; upward `.arlog/` discovery (`<= 64` levels); atomic `.mcp.json` merge (`<= 1 MB`); single-lock atomic `unhalt_branch`; static-dispatch DI in `src/main.rs`; deterministic exit codes (`0`/`1`/`2`/`3`); broken-pipe exit-0 hygiene.
- **Explicit Non-Goals:** MCP JSON-RPC 2.0 stdio transport & 8 MCP tools (`08`), OS file-watcher crates, shell completions, automatic per-write `session.md` generation, default-branch `HEAD` checkout/switch, or async runtimes.

## 3. Public Contracts & Constants

### 3.1 Exit Codes & Bounds (`src/adapters/inbound/cli/mod.rs`)

```rust
pub const EXIT_OK: u8 = 0;
pub const EXIT_ERROR: u8 = 1;
pub const EXIT_USAGE: u8 = 2;
pub const EXIT_INTEGRITY: u8 = 3;

pub const MAX_WORKSPACE_WALK_DEPTH: usize = 64;
pub const MAX_MCP_JSON_BYTES: usize = 1_048_576; // 1 MB
pub const DEFAULT_TAIL_LIMIT: usize = 20;
pub const DEFAULT_TAIL_POLL_MS: u64 = 250;
pub const MIN_TAIL_POLL_MS: u64 = 50;
pub const MAX_TAIL_POLL_MS: u64 = 5_000;
pub const DEFAULT_HANDOFF_TAIL_LIMIT: usize = 10;
pub const DEFAULT_CLI_ACTOR: &str = "dev";

pub fn run_cli<I, T, WOut, WErr>(args: I, cwd: &Path, stdout: &mut WOut, stderr: &mut WErr) -> u8
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
    WOut: Write,
    WErr: Write;
```

### 3.2 Additive Core & Store Port Extensions (Un-Halt Remediation)

- `src/core/ports/outbound.rs` (`LedgerStore` + `&'static T`/`Arc<T>` blanket impls):
  ```rust
  fn with_unhalt_tx<F, R>(&self, branch: &str, f: F) -> Result<R, ArlogError>
  where
      F: FnOnce(&mut Self::WriteTx<'_>, SessionState) -> Result<R, ArlogError>;
  ```
- `src/core/ports/inbound.rs` (`CommandPort`):
  ```rust
  fn unhalt_branch(
      &self,
      branch: &str,
      actor: &str,
      reason: Zeroizing<String>,
  ) -> Result<Event, ArlogError>;
  ```

### 3.3 CLI Subcommands (`src/adapters/inbound/cli/args.rs`)

Global flags: `--workspace <PATH>` (optional override), `--branch <NAME>` (optional override; defaults to workspace `HEAD` default branch).

1. `init [--no-mcp-json] [--mcp-bin <PATH>]`
2. `goal <TEXT>`
3. `prove --task <TASK> [--allow-red] -- <PROGRAM> [ARGS...]`
4. `status [--handoff] [--tail <N>] [--markdown] [--write-session-md] [--json]`
5. `tail [-n <LIMIT>] [--since-seq <SEQ>] [-f|--follow] [--poll-ms <MS>] [--json]`
6. `verify`
7. `replay --at <SEQ> [--json]`
8. `fork --at <SEQ> --name <NEW_BRANCH>`
9. `decide [--req <REQ_ID>] [--task <TASK>] --decision <TEXT> --rationale <TEXT> [--waive-proof] [--actor <ACTOR>]`
10. `approve [--req <REQ_ID>] [--task <TASK>] [--rationale <TEXT>] [--actor <ACTOR>]`
11. `revoke --seq <SEQ> --reason <TEXT> [--actor <ACTOR>]`
12. `unhalt --reason <TEXT> [--actor <ACTOR>]`
13. `mcp` (reserved placeholder; writes diagnostic to `stderr` only and returns `EXIT_ERROR`)

## 4. Execution Mechanics

### 4.1 Atomic Fail-Closed Un-Halt (`FileStore::with_unhalt_tx` & `CommandService::unhalt_branch`)
1. `CommandService::unhalt_branch` validates `branch`, `actor` (`!= VERIFIER_ACTOR`), and raw `reason` (`<= MAX_RAW_INPUT_BYTES`, non-empty trimmed after `Redactor::sanitize_text`).
2. `FileStore::with_unhalt_tx(branch, f)` acquires `LOCK_EX` via `lock_and_load_workspace(true)`:
   - Verifies `branch_dir.is_dir()` (else `BranchNotFound`).
   - Loads `state.json`; rejects non-halted branches with `ArlogError::InvalidInput { field: "branch", reason: "branch is not halted" }`.
   - Loads `meta.json`; runs `scan_local_branch_events` and rejects `torn_tail.is_some()` with `CorruptLedger` (fail closed).
   - Runs `read_full_chain` across full ancestry from genesis (verifying every envelope, seq, `prev_hash`, anchor hash, and BLAKE3 digest). If any corruption remains, `state.json` remains `halted = true` on disk and the `CorruptLedger` / `HashChainMismatch` error is returned.
   - Rebuilds clean `SessionState` from `meta` + replaying all verified events, preserving `existing_state.sae_windows` (so un-halting never resets SAE rate limits), with `halted = false`, `halt_reason = None`.
   - Invokes `f(&mut tx, rebuilt_state)` under the same `LOCK_EX`.
3. Inside `f`, `CommandService` persists a Tier-2 `EventDetail::HumanDecision { request_id: None, task: None, decision: "UNHALT_BRANCH", rationale: clean_reason, authority_tier: AuthorityTier::HumanCli, session_id, supersedes_seq: None, is_proof_waiver: false }` via `sign_and_persist` (which appends the event and atomically writes `state.json` with `halted = false`).
4. In `recovery.rs` (`read_branch_overlay`), if persisted `state.halted == true`, return `Ok((state, Vec::new()))` so read-only `arlog status` renders the `[HALTED]` banner and `halt_reason` even while `.jsonl` is still corrupt (while `verify`/`replay`/`tail`/`unhalt` still scan `.jsonl` strictly).

### 4.2 Workspace Discovery & `.mcp.json` Atomic Merge (`workspace.rs`)
- **Discovery:** If `--workspace` is provided, use that directory directly. Otherwise walk `cwd` upward checking `<dir>/.arlog/HEAD` (up to `MAX_WORKSPACE_WALK_DEPTH = 64` steps). If not found, return `ArlogError::NotInitialized`.
- **`.mcp.json` bootstrap (`init`):**
  - Default entry: `{"command": "<mcp_bin_or_arlog>", "args": ["mcp"]}` under top-level `"mcpServers"."arlog"`.
  - If `.mcp.json` does not exist: atomically write new JSON document via temp file in workspace root + `sync_all` + rename.
  - If `.mcp.json` exists: validate file length `<= MAX_MCP_JSON_BYTES` (`1 MB`) BEFORE reading; parse as `serde_json::Value::Object`; validate `"mcpServers"` (if present) is a JSON object; insert/update ONLY `"arlog"` without modifying sibling keys; atomically replace `.mcp.json`. If malformed JSON or wrong root type, return `ArlogError::InvalidInput` / `Serialization` without modifying `.mcp.json`.

### 4.3 Service Wiring, `approve`, `tail -f`, & Exit-Code Mapping (`handlers.rs`, `mod.rs`, `main.rs`)
- **DI Wiring:** Instantiate `Arc<SystemClock>`, `Arc<Blake3Hasher>`, `Arc<FileStore>` -> load validated `Config` via `FileStore::load_config()` -> construct `Arc<RegexRedactor::new(&cfg.custom_redact_patterns)?>` and `Arc<OsProofVerifier::new(&workspace_root, cfg.allowlist, Arc::clone(&redactor))?>` -> wire static-dispatch `CommandService` and `QueryService<_, _, TextProjector>`.
- **`approve`:** If `--req` is given, resolve that request with `decision = "APPROVED"`, `authority_tier = HumanCli`. If only `--task` is given, inspect `query.get_state(&branch)?.pending_gates` for blocking gates matching `task`:
  - `0` matches -> `EXIT_USAGE` diagnostic.
  - `1` match -> resolve that gate's `request_id` with Tier-2 `HumanCli` decision `"APPROVED"`.
  - `> 1` matches -> fail closed with `EXIT_USAGE` listing the conflicting `request_id`s.
  - Neither `--req` nor `--task` -> `EXIT_USAGE`.
- **`prove`:** Requires non-empty `<PROGRAM>` after `--`; runs `cmd.run_proof(&branch, &task, program, &args)`. On `EventDetail::Proof { stage: ProofStage::Green, .. }` -> `EXIT_OK`; on `ProofStage::Red` -> print summary and return `EXIT_OK` if `--allow-red` else `EXIT_INTEGRITY` (`3`).
- **`status --write-session-md`:** Loads state + full branch events (`store.read_all(&branch)`), renders `TextProjector::to_markdown_session`, and writes `.arlog/sessions/<session>/branches/<branch>/session.md` atomically via temp file + `sync_all` + rename.
- **`tail` / `tail -f`:** Validates `limit in 1..=1_000` and `poll_ms in 50..=5_000`. Reads initial batch via `query.get_recent_events(&branch, limit, since_seq)`, emits lines (plain-text summary or `--json` JSONL), tracks `last_seen_seq`. When `-f` is enabled, loops: `std::thread::sleep(Duration::from_millis(poll_ms))` (zero locks held), polls `get_recent_events(&branch, 1_000, Some(last_seen_seq))`, emits any new events, and stops cleanly with `EXIT_OK` on `ErrorKind::BrokenPipe`.
- **Exit-Code Mapping (`map_error_to_exit_code`):**
  - `InvalidInput { .. }` -> `EXIT_USAGE` (`2`)
  - `HashChainMismatch { .. }` | `CorruptLedger { .. }` | `BranchHalted { .. }` -> `EXIT_INTEGRITY` (`3`)
  - All other `ArlogError` variants -> `EXIT_ERROR` (`1`)
  - `clap` parse/usage error -> `EXIT_USAGE` (`2`); `--help`/`--version` -> `EXIT_OK` (`0`)
  - `io::ErrorKind::BrokenPipe` while writing `stdout` -> `EXIT_OK` (`0`)

## 5. Failure & Safety Matrix

| Adversarial Input / Fault | Detection Mechanism | Required Behavior | Max Resource Impact |
| :--- | :--- | :--- | :--- |
| Malformed or oversized (`> 1 MB`) `.mcp.json` during `init` | Bounded metadata/size check before reading + JSON object validation | Fail closed without overwriting/truncating `.mcp.json` | `<= 1 MB` |
| `unhalt` attempted on still-corrupt / tampered branch | Full `read_full_chain` + `scan_local_branch_events` under `LOCK_EX` | Keep `halted = true`, return `EXIT_INTEGRITY` (`3`) | `O(branch_events)` |
| `unhalt` attempted on non-halted branch | `state.halted` check under `LOCK_EX` | Reject with `InvalidInput` (`EXIT_USAGE` `2`) | `O(1)` |
| `approve --task` with 0 or multiple blocking gates | Pending-gate count check before write | Fail closed (`EXIT_USAGE` `2`) listing conflicting request IDs | `O(pending_gates)` |
| `prove` returns non-zero (`Proof(RED)`) | Match `ProofStage::Red` on returned event | Persist Red proof, print summary, return `3` (`0` iff `--allow-red`) | Bounded by Verifier |
| `tail -f` piped into `head -n 1` (SIGPIPE / `BrokenPipe`) | Check `io::ErrorKind::BrokenPipe` on every `stdout` write | Exit cleanly with `EXIT_OK` (`0`), zero panic | `O(1)` |
| Secret passed on CLI (`goal`, `decide`, `revoke`, `unhalt`) | Wrap CLI `String` in `Zeroizing<String>` immediately before core call | Redacted before persistence & zeroized on drop | `O(input_len)` |
| `arlog mcp` invoked in Slice 07 | Dedicated match arm in CLI dispatcher | Write diagnostic to `stderr` ONLY (`stdout` empty), exit `1` | `O(1)` |
| Deeply nested CWD without `.arlog/` | `MAX_WORKSPACE_WALK_DEPTH = 64` loop cap | Stop walking and return `NotInitialized` (`EXIT_ERROR` `1`) | `<= 64` `stat` calls |

## 6. Falsifiable Acceptance Oracles

1. **O1 (`init` & Safe `.mcp.json` Merge):** `arlog init` initializes `.arlog/` and writes `.mcp.json` with `"arlog": {"command": "arlog", "args": ["mcp"]}`; re-running on an existing `.mcp.json` containing sibling `"other-mcp"` preserves `"other-mcp"` verbatim; malformed `.mcp.json` fails cleanly without modifying the file; `--no-mcp-json` skips `.mcp.json`.
2. **O2 (Upward Workspace Discovery & `goal` / `status` Views):** Running `arlog goal "Ship CLI"` and `arlog status` (plus `--handoff`, `--markdown`, `--write-session-md`, `--json`) from a nested subdirectory discovers `.arlog/`, redacts secrets in goals, renders all three projector views, and atomically writes `session.md` inside the active branch directory.
3. **O3 (`prove` Allowlist, `GREEN` -> `0`, `RED` -> `3`, `--allow-red` -> `0`):** Configuring an allowlist rule in `.arlog/config.json` and running `arlog prove --task t1 -- <ok_cmd>` records OS-verified `Proof(GREEN)` and exits `0`; running a failing command records `Proof(RED)` and exits `3` (or `0` with `--allow-red`); denied command exits `1` and writes error to `stderr`.
4. **O4 (Tier-2 Governance: `decide`, `approve`, `revoke`):** Creating blocking human requests, testing `approve --task` ambiguity rejection (`exit 2` when 2 blocking gates match), resolving via `approve --req` (`exit 0`), issuing `--waive-proof` via `decide`, and revoking via `revoke --seq` (`exit 0`).
5. **O5 (`verify`, `replay`, `fork`, & `tail` / Broken Pipe):** `arlog verify` exits `0` on valid ledger and `3` on tampered ledger; `arlog replay --at N` prints reconstructed state at `N`; `arlog fork --at N --name retry` creates isolated branch; `arlog tail -n 5 --json` streams valid JSONL; `BrokenPipe` on `stdout` returns `EXIT_OK` (`0`).
6. **O6 (Fail-Closed `unhalt` Remediation):** Corrupting a ledger line mid-log halts the branch; `arlog status` still succeeds and displays `[HALTED]`; `arlog unhalt --reason "attempt"` while still corrupt fails closed with `exit 3` and leaves `halted = true`; after repairing the ledger back to a valid chain, `arlog unhalt --reason "restored valid backup"` succeeds (`exit 0`), clears `halted`, preserves prior `sae_windows`, and appends an auditable Tier-2 `HumanDecision` (`UNHALT_BRANCH`).
7. **O7 (Real Binary Subprocess & `mcp` Stdout Purity):** Invoking the compiled `arlog` binary via `std::process::Command` validates `--help` (`exit 0`), invalid flags (`exit 2`), `arlog init` + `arlog goal` + `arlog status` (`exit 0`), and `arlog mcp` (`stdout` strictly empty, diagnostic on `stderr`, `exit 1`).
