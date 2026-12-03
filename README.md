# arlog

**Local-First Execution Ledger & Proof-Gated Human-Control Gatekeeper** (*"Git for Execution Log"*).

`arlog` records AI agent rationale, file diffs, human approvals, and OS-verified runtime proofs in a tamper-evident local `.arlog/` ledger—bridging **Developer Blindness** (seeing what agents actually proved vs. merely claimed) and **Agent Blindness** (compact `<= 16 KiB` YAML handoffs across tools and sessions).

## Highlights (v1.1.2)

- **Proof-Gated Completion:** Agents cannot mark a task `COMPLETED` from self-reported `tool_call` output. Completion requires either an **OS-verified `GREEN` proof** executed directly by `arlog` (`verified_by_os: true`, no shell wrappers) or an explicit **Tier-2 `HumanCli` proof waiver**.
- **Two-Tier Human Authority (A2H):** MCP agents operate strictly at Tier 1 (`AgentRecorded`)—they can submit blocking `AUTHORIZE` / `ESCALATE` gates and record soft decisions, but only a human at the CLI (Tier 2 `HumanCli`) can set top-level goals, approve blocking gates, issue waivers, revoke decisions, fork branches, or un-halt corrupt ledgers.
- **Tamper-Evident BLAKE3 Hash Chain & Time-Travel:** Append-only `.jsonl` segments (5 MB rotation, unlimited retention) chained with BLAKE3 digests from `GENESIS`, supporting deterministic `replay --at <seq>` and isolated copy-on-write `fork` branches.
- **Multi-Process Safe & Daemonless:** Single synchronous Rust binary (~3.6 MB stripped, zero async runtime, `#![forbid(unsafe_code)]`) coordinating concurrent CLI and MCP sessions via RAII POSIX `flock` with 5s fail-fast lock timeouts and split crash recovery (quarantining torn tails while strict-halting on mid-log corruption).
- **Pre-Storage Redaction & RAM Zeroization:** Linear-time DFA regex filtering strips API keys, tokens, PEM private keys, and credentials before persistence, with `zeroize` + `panic = "unwind"` wiping raw secret buffers on drop or unwind.
- **Lightweight Stdio MCP Server:** NDJSON JSON-RPC 2.0 over `stdin`/`stdout` (strict `stdout` purity, `256 KiB` hard inbound frame cap, live `.arlog/config.json` hot-reload via BLAKE3 digest).

## Installation

### Pre-Built Binary (Linux & macOS, no Rust required)

```bash
curl -fsSL https://raw.githubusercontent.com/izenberk/arlog/main/install.sh | sh
```

- Verifies the release archive against `SHA256SUMS.txt` before installing to `~/.local/bin/arlog`.
- Optional overrides: `ARLOG_VERSION=v1.1.2` (pin a release tag) and `ARLOG_INSTALL_DIR=/usr/local/bin`.

### Via Cargo (Rust 1.85+, Edition 2024)

```bash
# Install directly from GitHub
cargo install --git https://github.com/izenberk/arlog --tag v1.1.2

# Or build from a local clone
cargo build --release
./target/release/arlog --version
```

## Quickstart

### 1. Initialize a Workspace & Set the Goal

```bash
cd /path/to/your/project
arlog init
arlog goal "Implement retry backoff and prove with unit tests"
```

`arlog init` creates `.arlog/` and safely merges an `"arlog"` entry into `.mcp.json` (preserving any existing sibling MCP servers). Pass `--mcp-bin /abs/path/to/arlog` if `arlog` is not on your global `PATH`, or `--no-mcp-json` to skip `.mcp.json`.

> **Tip:** Add `.arlog/` to your project's `.gitignore` if you want the ledger to stay strictly local.

### 2. Configure the Proof Allowlist (`.arlog/config.json`)

Proof execution is **deny-by-default** and forbids shell wrappers (`sh`, `bash`, `cmd`, `env`, `xargs`, etc.). Add the direct executables and allowed argument prefixes for your project:

```json
{
  "schema_version": 1,
  "allowlist": [
    { "program": "cargo", "allowed_arg_prefixes": ["test", "clippy", "check"], "timeout_secs": 120 },
    { "program": "pytest", "allowed_arg_prefixes": [], "timeout_secs": 60 },
    { "program": "npm", "allowed_arg_prefixes": ["test", "run"], "timeout_secs": 120 }
  ],
  "custom_redact_patterns": [],
  "lock_timeout_secs": 5,
  "log_rotation_bytes": 5242880,
  "display_tz": "+07:00"
}
```

Running `arlog mcp` sessions detect `.arlog/config.json` changes automatically before each tool call—revoking a command takes effect immediately without restarting your IDE.

### 3. Connect AI Agents via MCP

MCP clients (Claude Code, Cursor, Codex, etc.) read `.mcp.json` and launch `arlog mcp`:

```json
{
  "mcpServers": {
    "arlog": {
      "command": "arlog",
      "args": ["mcp"]
    }
  }
}
```

Add a short instruction to your project's `AGENTS.md` / `CLAUDE.md`:
1. Start every session by calling `arlog_get_state` (compact `<= 16 KiB` YAML) and `arlog_verify_chain`.
2. Record architectural choices and edits with `arlog_append_event` (`rationale`, `tool_call`, `file_diff`, `state_update`).
3. Run verification commands through `arlog_run_proof` (`RED` repro -> `GREEN` fix) before marking tasks `COMPLETED`.
4. Escalate high-risk actions via `arlog_request_human` (`AUTHORIZE` / `ESCALATE`) and wait for human CLI approval.

## MCP Tools (Tier 1 `AgentRecorded`)

| Tool | Purpose |
| :--- | :--- |
| `arlog_get_state` | Fetch compact YAML handoff (`<= 16 KiB`, default) or JSON `SessionState` |
| `arlog_get_recent_events` | Fetch recent events bounded by `limit` (`1..=1000`) and optional `since_seq` |
| `arlog_append_event` | Append `rationale`, `tool_call`, `file_diff`, or `state_update` (proof-gated on `COMPLETED`) |
| `arlog_run_proof` | Execute an allowlisted OS command directly (timeout + `16 KiB` redacted output cap) |
| `arlog_request_human` | Submit `INFORM`, `COLLECT`, `AUTHORIZE`, or `ESCALATE` human requests |
| `arlog_record_decision` | Record a session-bound Tier-1 soft decision (cannot unlock hard gates or waive proofs) |
| `arlog_verify_chain` | Verify the full BLAKE3 hash chain from `GENESIS` through branch tip |
| `arlog_get_branch_state` | Inspect branch state, list branches, or switch the MCP process's in-memory active branch |

## CLI Reference (Tier 2 `HumanCli`)

All commands accept global `--workspace <PATH>`, `--branch <NAME>`, and `--tz <OFFSET>` overrides (e.g. `--tz +07:00`, or `ARLOG_TZ=+07:00`, or `"display_tz"` in `.arlog/config.json`; storage always remains canonical UTC `Z`). Otherwise `.arlog/` is discovered upward up to 64 directories.

| Command | Example | Description |
| :--- | :--- | :--- |
| `init` | `arlog init` | Initialize `.arlog/` and safely merge `.mcp.json` |
| `goal` | `arlog goal "Ship v1.0"` | Record an `intent` event setting the active branch goal |
| `prove` | `arlog prove --task t1 -- cargo test` | Run allowlisted OS command and record `Proof` (`--allow-red` exits `0` on `RED`) |
| `status` | `arlog status` | Show Human Control Dashboard (`--handoff`, `--json`) |
| `report` | `arlog report` (alias: `md`) | Render full Markdown session log (`-w`/`--write` for `session.md`, `--stdout`) |
| `tail` | `arlog tail -n 20 -f` | Stream recent or live-followed events (`--since-seq`, `--poll-ms`, `--json`) |
| `verify` | `arlog verify` | Verify full BLAKE3 cryptographic hash chain integrity |
| `replay` | `arlog replay --at 15` | Deterministically reconstruct `SessionState` at sequence `N` (`--json`) |
| `fork` | `arlog fork --at 15 --name retry` | Fork an isolated branch anchored to parent `seq` hash |
| `decide` | `arlog decide --task t1 --waive-proof --decision WAIVED --rationale "Docs only"` | Record Tier-2 decision, resolve gate (`--req`), or issue proof waiver |
| `approve` | `arlog approve --task deploy-prod` | Approve a pending blocking human gate (`--req` or unambiguous `--task`) |
| `revoke` | `arlog revoke --seq 12 --reason "Superseded"` | Supersede/revoke a prior decision (Tier 2 only) |
| `unhalt` | `arlog unhalt --reason "Restored clean log"` | Re-verify full chain under exclusive lock and clear halted state |
| `mcp` | `arlog mcp` | Run the daemonless stdio JSON-RPC 2.0 MCP server |
| `update` | `arlog update` | Check (`--check`) or install (`--version <TAG>`, `--force`, `--install-dir <DIR>`) a SHA-256 verified release |

### Exit Codes

- `0`: Success (including `Proof(GREEN)`, `prove --allow-red` on `Proof(RED)`, and clean `BrokenPipe` / `stdin` EOF)
- `1`: Runtime, I/O, lock timeout, allowlist denial, or domain error
- `2`: CLI argument, usage, or validation error (including ambiguous `approve --task`)
- `3`: Integrity or verification failure (`verify` mismatch, corrupt ledger, halted branch, or `Proof(RED)` without `--allow-red`)

## Storage Layout (`.arlog/`)

```text
.arlog/
├── lock                              # POSIX flock coordination file
├── HEAD                              # Active session ID and default branch pointer
├── config.json                       # Allowlist rules, redaction patterns, and bounds
├── quarantine/                       # Quarantined torn-tail fragments from crash recovery
└── sessions/<session-id>/branches/
    └── <branch>/
        ├── meta.json                 # Branch ancestry (parent_branch, fork_seq, anchor_hash)
        ├── state.json                # Derived materialized snapshot + persistent SAE windows
        ├── events.jsonl              # Append-only SSOT event log (rotates to .partN.jsonl at 5 MB)
        └── session.md                # Optional on-demand Markdown export (`report --write`)
```

## Architecture & Verification

`arlog` follows **Hexagonal Architecture** (`src/core/` has zero OS/filesystem/process/network dependencies, statically wired to `src/adapters/` in `src/main.rs`). See [`docs/BLUEPRINT.md`](docs/BLUEPRINT.md) for the complete architecture and ADRs.

Run the full quality gate (formatting, strict Clippy, unit/integration/concurrency tests):

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-targets
```
