# arlog

**Local-First Execution Ledger & Proof-Gated Human-Control Gatekeeper** (*"Git for Execution Log"*).

`arlog` records AI agent rationale, file diffs, human approvals, and OS-verified runtime proofs in a tamper-evident local `.arlog/` ledger—bridging **Developer Blindness** (seeing what agents actually proved vs. merely claimed) and **Agent Blindness** (compact `<= 16 KiB` YAML handoffs across tools, models, and sessions).

## Highlights (v1.3.1)

- **Cross-Session Context Bus & Single-Writer Task Claims:** Fetch deterministic, UTF-8-safe task-scoped handoff packets (`arlog_get_state(task, max_bytes)` / `arlog status --task <TASK>`, default `2,048` B, configurable `512..=8,192` B) or structured JSON `TaskContextPacket` containing only active goal, mode, phase, claim holder, `spec_path`, `context_files` (`<= 16`), resolved `depends_on` (`<= 8`), gates/alerts, and latest proof/rationale. Branches enforce at most **1 active mutating claim** at a time (anti-swarm invariant) with audited forced reclaim (`arlog claim`).
- **Orchestration Modes, Proof-Gated Step Contract & Circuit Breaker:** Configure workspace governance via Tier-2 `arlog mode` (`human_manual` default, `master_supervised`, `master_autonomous` with hash-chained mode-change anchors and pre-approved task run grants capped at `1..=20`, default `5`, governing both `feature` and `chore` tasks). Classify tasks as `feature` vs. `chore`; governed tasks enforce `SPEC_LOCKED` → `IMPLEMENTED` → `AUDITED (PASS)` → `COMPLETED` with distinct-actor separation of duties, post-audit bait-and-switch protection, post-rollback proof anti-replay, automatic claim release on phase handoffs, and an automatic `max_audit_rounds` (`1..=10`, default `3`) circuit-breaker `ESCALATE` gate.
- **Layered MCP `--role`, Dedicated `arlog_submit_audit_verdict` & Slim Bundled `arlog-ops` Skill:** Start scoped workers via `arlog mcp --role <orchestrator|architect|implementer|auditor>` (`ARLOG_ROLE` fallback, startup actor/model pinning; print a ready-to-paste multi-role `.mcp.json` via `arlog mode mcp-config`). `--role auditor` advertises 6 read/audit tools + dedicated verdict-only `arlog_submit_audit_verdict` so AI hosts can safely pre-approve auditor verdicts without opening generic `arlog_append_event` writes. Bundled `arlog-ops/SKILL.md` stays `<= 8 KiB` with full CLI docs split into `references/cli.md` (`arlog skill print [--cli-ref]` / `arlog skill install`).
- **Proof-Gated Completion, Multi-Proof Suites & Stale-Proof Guard:** Completion requires OS-verified `GREEN` proof(s) (`proof` or sequential `proof_set`, `verified_by_os: true`, zero shell wrappers) bound to pre-/post-execution Git workspace state (`HEAD` + `.gitignore`-aware BLAKE3 digest) or an explicit **Tier-2 `HumanCli` proof waiver**.
- **Audit Digest, Diagnostics & Session Rollover:** Inspect inline BLAKE3 verification + severity-ranked governance/security risk flags via `arlog_get_audit_digest` and byte-ranged proof output via `arlog_get_proof_detail`; filter `arlog tail` (`--type`, `--task`, `--actor`, `--stage`, `-f`, formula-safe `--csv`); check telemetry via `arlog stats`; manage allowlists (`arlog allowlist`), presets (`arlog init --preset rust|node|go|python`), and genesis-anchored session rollovers (`arlog session new [--carry-open]`).
- **Local-First Sync Rust Binary & Privacy:** Zero async runtime, `#![forbid(unsafe_code)]`, RAII POSIX `flock`, split crash recovery, pre-storage DFA regex secret redaction, and `zeroize` + `panic = "unwind"` RAM wiping.

## Installation

### Pre-Built Binary (Linux & macOS, no Rust required)

```bash
curl -fsSL https://raw.githubusercontent.com/izenberk/arlog/main/install.sh | sh
```

- Verifies the release archive against `SHA256SUMS.txt` before installing to `~/.local/bin/arlog`.
- Optional overrides: `ARLOG_VERSION=v1.3.1` (pin a release tag) and `ARLOG_INSTALL_DIR=/usr/local/bin`.

### Via Cargo (Rust 1.85+, Edition 2024)

```bash
# Install directly from GitHub
cargo install --git https://github.com/izenberk/arlog --tag v1.3.1

# Or build from a local clone
cargo build --release --locked
./target/release/arlog --version
```

### Install the Bundled `arlog-ops` Agent Skill

Every `arlog` binary bundles the version-matched `arlog-ops` skill—no separate download required:

```bash
arlog skill install --project   # <repo>/.agents/skills/arlog-ops/SKILL.md
arlog skill install --claude    # ~/.claude/skills/arlog-ops/SKILL.md
arlog skill install --codex     # ~/.codex/skills/arlog-ops/SKILL.md
arlog skill install --gemini    # ~/.gemini/config/skills/arlog-ops/SKILL.md
arlog skill print               # Print embedded slim SKILL.md (<= 8 KiB) to stdout
arlog skill print --cli-ref     # Print companion CLI reference (references/cli.md)
```

Pass `--force` to update existing regular `SKILL.md` and `references/cli.md` files (symlinks are always rejected).

## Quickstart

### 1. Initialize a Workspace & Set the Goal

```bash
cd /path/to/your/project
arlog init --preset rust        # Opt-in preset (rust | node | go | python); plain `arlog init` stays empty allowlist
arlog goal "Implement retry backoff and prove with unit tests"
```

`arlog init` creates `.arlog/` and safely merges an `"arlog"` entry into `.mcp.json` (preserving any existing sibling MCP servers). Pass `--mcp-bin /abs/path/to/arlog` if `arlog` is not on your global `PATH`, or `--no-mcp-json` to skip `.mcp.json`.

> **Tip:** Add `.arlog/` to your project's `.gitignore` if you want the ledger to stay strictly local.

### 2. Manage Proof Allowlist & Proof Suites (`.arlog/config.json`)

Proof execution is **deny-by-default** and forbids shell wrappers (`sh`, `bash`, `cmd`, `env`, `xargs`, etc.). Manage rules safely via the CLI or edit `.arlog/config.json`:

```bash
arlog allowlist list
arlog allowlist add cargo --prefix fmt --prefix clippy --prefix test --timeout 300
arlog allowlist remove cargo
```

Running `arlog mcp` sessions detect `.arlog/config.json` changes automatically before each tool call—revoking a command takes effect immediately without restarting your IDE.

### 3. Connect AI Agents via MCP

MCP clients (Claude Code, Cursor, Codex, Antigravity, etc.) read `.mcp.json` and launch `arlog mcp`:

```json
{
  "mcpServers": {
    "arlog": {
      "command": "arlog",
      "args": ["mcp", "--default-actor", "claude-code", "--model-id", "claude-sonnet-4"]
    }
  }
}
```

For cross-model auditing (`redteam-review`), run a strictly read-only MCP server (`--read-only`, 6 read/audit tools) or a role-scoped independent auditor (`--role auditor`, 6 read/audit tools + dedicated `arlog_submit_audit_verdict`), or print a complete multi-role `.mcp.json` via `arlog mode mcp-config`:

```bash
arlog mcp --read-only
arlog mcp --role auditor --default-actor auditor-1 --model-id claude-opus
arlog mode mcp-config --auditor-model claude-opus
```

## MCP Tools

| Tool | Read-Only Mode | Purpose |
| :--- | :---: | :--- |
| `arlog_get_state` | Yes | Fetch compact branch handoff (`<= 16 KiB`), task-scoped packet (`task`, `512..=8192` B), or JSON state/packet |
| `arlog_get_recent_events` | Yes | Fetch recent events bounded by `limit` (`1..=1000`) and optional `since_seq` |
| `arlog_verify_chain` | Yes | Verify the full BLAKE3 hash chain from `GENESIS` through branch tip |
| `arlog_get_branch_state` | Yes | Inspect branch state, list branches, or switch the MCP process's in-memory active branch |
| `arlog_get_audit_digest` | Yes | Inline BLAKE3 check + deterministic severity-ranked risk flags under `max_chars` (`512..=16384`) |
| `arlog_get_proof_detail` | Yes | UTF-8-safe byte-ranged slice over persisted `Proof.output_snippet` + capture provenance |
| `arlog_submit_audit_verdict` | `--role auditor` / unroled only | Dedicated verdict-only audit submission (`PASS` / `NEEDS_REMEDIATION`, distinct-actor & circuit-breaker enforced) |
| `arlog_append_event` | No | Append `rationale`, `tool_call`, `file_diff` (`path` or `paths`), or `state_update` (pointers, `claim`, `task_class`, `phase`, `audit_verdict`, `COMPLETED` gated) |
| `arlog_run_proof` | No | Execute an allowlisted OS command directly with timeout, output cap, and pre/post `GitStateBinding` |
| `arlog_run_proof_suite` | No | Execute a named zero-shell proof suite sequentially (fail-fast) and return `proof_seqs` |
| `arlog_request_human` | No | Submit `INFORM`, `COLLECT`, `AUTHORIZE`, or `ESCALATE` human requests |
| `arlog_record_decision` | No | Record a session-bound Tier-1 soft decision (cannot unlock hard gates or waive proofs) |

## CLI Reference (Tier 2 `HumanCli` & Diagnostics)

All ledger commands accept global `--workspace <PATH>`, `--branch <NAME>`, and `--tz <OFFSET>` overrides (e.g. `--tz +07:00`, or `ARLOG_TZ=+07:00`, or `"display_tz"` in `.arlog/config.json`; storage always remains canonical UTC `Z`).

| Command | Example | Description |
| :--- | :--- | :--- |
| `init` | `arlog init --preset rust` | Initialize `.arlog/`, safely merge `.mcp.json`, optionally apply language preset |
| `allowlist` | `arlog allowlist add cargo --prefix test` | Atomically `list`, `add` (`--replace`, `--timeout`), or `remove` allowlist rules |
| `session` | `arlog session new --carry-open` | Start a fresh genesis-anchored `YYYY-MM-DD-NNN` session with `parent_session` lineage |
| `skill` | `arlog skill install --gemini` | `print` or `install` the bundled `arlog-ops` skill (`--project`, `--claude`, `--codex`, `--gemini`, `--dir`, `--force`) |
| `mode` | `arlog mode set master_supervised` / `arlog mode grant --tasks 5` / `arlog mode mcp-config` | Show/set orchestration mode (hash-chained Tier-2 anchor), bounds, autonomous run grants, and print multi-role `.mcp.json` |
| `claim` | `arlog claim t1 --reclaim --reason "worker crashed"` | Claim, `--release`, or audited `--reclaim` a task on the active branch (Tier 2) |
| `goal` | `arlog goal "Ship v1.3"` / `arlog goal --clear` | Set or clear the active branch goal |
| `prove` | `arlog prove --task t1 --suite default` | Run allowlisted OS command or named suite (`--allow-red` exits `0` on `RED`) |
| `status` | `arlog status [--task t1] [--handoff] [--all] [--json]` | Show Human Control Dashboard, task-scoped context packet, compact handoff, or JSON state |
| `report` | `arlog report [--write] [--summary \| --expand-proofs]` | Render Markdown session log (alias: `md`; folds `GREEN` outputs in `<details>` by default) |
| `tail` | `arlog tail --type rationale,proof --task t1 --csv` | Stream/filter events (`--type`, `--task`, `--actor`, `--stage`, `-f`, `--json`, formula-safe `--csv`) |
| `stats` | `arlog stats [--json]` | Read-only ledger telemetry (byte shares, task/proof rates, stale open tasks, handoff meter, `session.md` freshness) |
| `verify` | `arlog verify` | Verify full BLAKE3 cryptographic hash chain integrity |
| `replay` | `arlog replay --at 15 [--json]` | Deterministically reconstruct `SessionState` at sequence `N` |
| `fork` | `arlog fork --at 15 --name retry` | Fork an isolated branch anchored to parent `seq` hash |
| `decide` | `arlog decide --task t1 --waive-proof --decision WAIVED --rationale "Docs"` | Record Tier-2 decision, resolve gate (`--req`), or issue proof waiver |
| `approve` | `arlog approve --task deploy-prod` | Approve a pending blocking human gate (`--req` or unambiguous `--task`) |
| `revoke` | `arlog revoke --seq 12 --reason "Superseded"` | Supersede/revoke a prior decision (Tier 2 only) |
| `unhalt` | `arlog unhalt --reason "Restored clean log"` | Re-verify full chain under exclusive lock and clear halted state |
| `mcp` | `arlog mcp [--read-only \| --role <role>] [--default-actor NAME] [--model-id ID]` | Run daemonless stdio JSON-RPC 2.0 MCP server (`orchestrator`/`architect`/`implementer`/`auditor`) |
| `update` | `arlog update [--check] [--version TAG]` | Check or install a SHA-256 verified GitHub release |

### Exit Codes

- `0`: Success (including `Proof(GREEN)`, `prove --allow-red` on `Proof(RED)`, and clean `BrokenPipe` / `stdin` EOF)
- `1`: Runtime, I/O, lock timeout, allowlist denial, stale proof, git unavailable, read-only mode denial, or domain error
- `2`: CLI argument, usage, or validation error (including ambiguous `approve --task`)
- `3`: Integrity or verification failure (`verify` mismatch, corrupt ledger, halted branch, or `Proof(RED)` without `--allow-red`)

## Storage Layout (`.arlog/`)

```text
.arlog/
├── lock                              # POSIX flock coordination file
├── HEAD                              # Active session ID and default branch pointer
├── config.json                       # Allowlist rules, proof_suites, redaction patterns, and bounds
├── quarantine/                       # Quarantined torn-tail fragments from crash recovery
└── sessions/<session-id>/branches/
    └── <branch>/
        ├── meta.json                 # Branch & session lineage (parent_session, parent_branch, fork_seq, anchor_hash)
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
