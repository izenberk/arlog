# Requirements Brief: 07 — CLI Inbound Adapter, Static DI Wiring & Human Remediation

**Status:** LOCKED  
**Slice:** `07-cli-adapter`  
**Architecture Reference:** `docs/BLUEPRINT.md`

---

## 1. Problem & Success Criteria

Implement the synchronous Command-Line Interface (CLI) inbound adapter and binary dependency-injection entry point that expose `arlog`'s full Tier 2 (`HumanCli`) workflow to developers, shell hooks, and CI pipelines: `init`, `goal`, `prove`, `status` (dashboard, compact handoff, Markdown export, and optional `session.md` materialization), `tail` (`-n` / `-f`), `verify`, `replay`, `fork`, `decide`, `approve`, `revoke`, `unhalt`, and a reserved `mcp` placeholder. Success is observable when every command wires the core and outbound adapters via static dispatch with zero async runtime, discovers the nearest workspace root upward from subdirectories, bootstraps `.mcp.json` safely without clobbering existing MCP servers, enforces fail-closed chain re-verification before clearing a halted branch, and returns a deterministic process exit-code contract (`0`/`1`/`2`/`3`) with clean `stdout`/`stderr` separation.

## 2. Explicit Non-Goals

- Full JSON-RPC 2.0 MCP stdio transport and the 8 MCP agent tools — deferred to Slice `08` (`arlog mcp` returns an explicit unimplemented diagnostic in Slice `07`).
- External OS kernel file-watcher libraries or interactive TUI pagers — excluded from v1.0 in favor of portable bounded polling and pipe-friendly plain text.
- Network/remote sync, multi-machine relays, or async execution runtimes — excluded from v1.0.
- Automatic background materialization of `session.md` on every write command — `session.md` is written only on explicit CLI request (`status --write-session-md`).
- Modifying redaction rules, proof allowlist security boundaries, or hash chain format — already locked in Slices `01`–`05`.

## 3. Actors & Trust Model

- **Human Developer / Local CI Hook (Tier 2 `HumanCli` Authority):** Invokes CLI commands directly from a local shell or automation script. Has full Tier 2 privileges (goal setting, proof execution, hard-gate approval, proof waivers, decision revocation, branch forking, and branch un-halt remediation).
- **CLI Arguments & Existing Workspace Files (Untrusted / Secret-Bearing Inputs):** Command-line text arguments (`goal`, `decision`, `rationale`, `reason`, `note`, `question`) may contain accidental secrets and must be wrapped for immediate memory zeroization before passing into core redaction. Existing `.mcp.json` and `.arlog/config.json` files on disk are treated as untrusted external JSON and bounded before parsing.
- **Process Concurrency:** Multiple CLI invocations and concurrent MCP processes may target the same workspace simultaneously. CLI commands never bypass workspace file locks, and live `tail -f` never holds a shared lock across idle poll sleeps.

## 4. Core Invariants & Hard Bounds

1. **Workspace Discovery & Branch Resolution:**
   - All commands except `init` walk upward from the current working directory (up to filesystem root) to find the nearest `.arlog/` directory, unless overridden by an explicit `--workspace <dir>` flag.
   - When `--branch` is omitted, resolve the workspace's active default branch from workspace metadata (falling back to `main` only where appropriate); reject path-traversal or invalid branch names before I/O.
2. **Safe `.mcp.json` Bootstrap (`init`):**
   - Initialize the `.arlog/` workspace first; if `.mcp.json` is absent (and `--no-mcp-json` is not set), atomically create it with the `arlog` stdio server entry.
   - If `.mcp.json` already exists (bounded to `<= 1 MB`), parse as JSON object and merge only the `arlog` entry under `mcpServers` without modifying or removing sibling server entries, persisting atomically. If `.mcp.json` is malformed or not a JSON object, fail cleanly without overwriting or corrupting the file.
3. **Fail-Closed Human Branch Un-Halt Remediation (`unhalt`):**
   - Clearing a halted branch acquires the exclusive workspace write lock, re-verifies the branch's full cryptographic hash chain from genesis through its tip, and reconstructs materialized state from the verified ledger.
   - If any corruption, missing segment, or hash mismatch remains, refuse to clear `halted` and return an integrity failure (`exit 3`), directing the operator to repair the ledger or `fork` from a clean prior sequence.
   - Only when chain verification succeeds does `unhalt` clear `halted` and `halt_reason`, atomically persist rebuilt state, and record an auditable Tier 2 decision/reason for the remediation.
4. **Tier 2 A2H Governance Commands (`decide`, `approve`, `revoke`):**
   - `decide` resolves a pending gate (`--req`) or records a Tier 2 decision (with optional `--waive-proof --task <task>` for explicit proof waivers).
   - `approve` resolves a pending blocking human gate via `--req <id>` or `--task <task>`; if `--task` matches zero blocking gates or more than one blocking gate, fail closed without mutating state and instruct the operator to disambiguate with `--req`.
   - `revoke --seq <N> --reason <text>` records a Tier 2 decision superseding prior decision `#N`.
5. **Deterministic Exit-Code & Stream Purity Contract:**
   - `stdout` carries primary command output (dashboard, handoff, Markdown, tail lines, JSON output); `stderr` carries all error diagnostics and warnings.
   - Exit codes: `0` = success (including `Proof(GREEN)` and `prove --allow-red` on `Proof(RED)`), `1` = runtime/I/O/domain error, `2` = CLI argument/usage/validation error, `3` = verification/integrity failure (`verify` chain mismatch, corrupt ledger, halted branch, or `Proof(RED)` without `--allow-red`).
6. **Hard Bounds:**
   - `tail` initial event count `-n`: default `20`, bounded `1..=1,000` (matching core query ceiling).
   - `tail -f` poll interval: default `250 ms`, bounded `50 ms..=5,000 ms`; lock held only during each poll read, never during sleep.
   - `status --handoff` tail limit: default `10`, bounded `0..=100` (matching core handoff ceiling).
   - `.mcp.json` read ceiling for safe merge: `1,048,576` bytes (`1 MB`).
   - Workspace upward directory walk depth cap: `64` parent directories maximum.
   - `session.md` on-demand write (`status --write-session-md`): atomic write via temp file + sync + rename inside the target branch directory, strictly honoring sanitized Markdown projection.

## 5. Failure & Edge-Case Policy

- **Broken `stdout` Pipe (e.g., `arlog tail -f | head -n 5` or `arlog status | head`):** Exit cleanly with code `0` without printing a panic trace.
- **Uninitialized Workspace:** Return a clear diagnostic on `stderr` advising `arlog init` with exit code `1`.
- **Malformed Existing `.mcp.json` During `init`:** Never overwrite or truncate `.mcp.json`; report the parse failure on `stderr` (workspace `.arlog/` remains valid, or user may re-run with `--no-mcp-json`).
- **Halted Branch on Read vs. Write Commands:** Read-only commands (`status`, `tail`, `verify`, `replay`) continue to succeed and display the halt banner/diagnostics; write commands (`goal`, `prove`, `fork`, `decide`, `approve`, `revoke`) fail closed with exit code `3`.
- **Ambiguous `approve --task` (0 or >1 Blocking Gates):** Fail closed with exit code `2` listing the conflicting pending request IDs; never guess which gate to approve.
- **`prove` Command Fails (`Proof(RED)`):** Still persists the OS-verified `Proof(RED)` event and prints its summary, then exits `3` (or `0` when `--allow-red` is explicitly passed).
- **Allowlist Denial, Timeout, or Missing Config During `prove`:** Surface the redacted domain error on `stderr` and exit `1` (or `3` on integrity/rate-limit? Exit `1` for sandbox/runtime errors; `3` reserved for integrity/verification failures).
- **Reserved `arlog mcp` Subcommand:** Print a concise diagnostic on `stderr` noting MCP stdio transport ships in Slice `08` and exit `1` without writing anything to `stdout`.

## 6. Open Risks / Deferred Decisions

- Full MCP stdio JSON-RPC 2.0 server implementation (`arlog mcp`) — `DEFERRED` to Slice `08`.
- Shell tab-completion generation (`bash`/`zsh`/`fish`) and interactive confirmation prompts — `DEFERRED` to post-v1.0.
- Automatic `session.md` regeneration hooks on every append — `DEFERRED` to post-v1.0 (on-demand via `status --write-session-md` in v1.0).
- Switching the default branch pointer in `HEAD` (`arlog checkout` / `arlog switch`) — `DEFERRED` unless requested in a follow-up slice (all commands accept `--branch <name>`).

## 7. Settled Trade-Off Decisions

| Decision | Chosen Option | Rejected Alternative(s) | Cost Accepted |
| :--- | :--- | :--- | :--- |
| **Un-Halt Remediation Safety** | Re-verify full hash chain and rebuild state under exclusive lock before clearing `halted` | Force-clear `halted = false` without checking ledger integrity | Corrupt ledgers cannot be blindly un-halted; operators must fix the log or fork from a clean sequence first |
| **Workspace Discovery & `.mcp.json`** | Walk upward up to `64` levels for `.arlog/`; merge only `arlog` into existing `.mcp.json` atomically | Require CWD == root; overwrite `.mcp.json` unconditionally | Slightly more bootstrap logic and fail-closed error when existing `.mcp.json` is malformed JSON |
| **`prove` Exit Code & Status Views** | Exit `3` on `Proof(RED)` unless `--allow-red`; expose dashboard, compact handoff, and Markdown export via `status` | Always exit `0` on `Proof(RED)`; omit handoff/Markdown CLI flags | Repro-first bug scripts expecting failure must pass `--allow-red` if they want a `0` exit code |
| **Live `tail -f` Mechanism** | Bounded shared-lock polling (`250 ms` default, `50..=5,000 ms`) with zero new crates | External OS kernel file-watcher crate outside ADR-001 | Up to `250 ms` display latency in exchange for zero extra dependencies and reliable WSL/DrvFs behavior |
| **Shared Port Extension for Un-Halt** | Add a narrow, explicit `unhalt` operation to core/store contracts preserving hexagonal purity | Bypass core services by mutating `state.json` directly from CLI | Requires a small additive extension to shared command/store ports verified by existing Slice `01`–`05` tests |
