# arlog

**Local-First, End-to-End Encrypted Cross-Machine Execution Ledger & Proof-Gated Human-Control Gatekeeper** (*"Git for Execution Log"*).

`arlog` records AI agent rationale, file diffs, human approvals, and OS-verified runtime proofs in a tamper-evident `.arlog/` ledger—bridging **Developer Blindness** (seeing what agents actually proved vs. merely claimed) and **Agent Blindness** (compact `<= 16 KiB` YAML handoffs and `<= 2 KiB` task-scoped context packets across tools, models, sessions, and workstations).

## Highlights (`v2.1.0` — Zero-Knowledge Live Sync Relay, Foreground Watcher & Cross-Machine E2EE)

- **Zero-Knowledge Live Sync Relay (`arlog serve`) & Foreground Watcher (`arlog sync watch`):** Stream near-real-time E2EE ledger updates across workstations over a trusted private network (loopback, LAN, Tailscale/WireGuard, SSH tunnel) with zero new dependencies. The relay stores only the latest opaque `ARLOGBN2` snapshot per `(workspace, machine)` with atomic versioned replacement, root-signed Ed25519 enroll/revoke (`arlog key init-root`, `arlog machine enroll/revoke --relay`), strict monotonic `snapshot_seq`/`admin_seq`, and `±300s` replay protection—never seeing plaintext events or E2EE keys. `arlog sync watch` adds `250ms` stat-only change detection (`2s` quiet / `10s` max debounce), live SSE pull + `30s` fallback polling, per-peer quarantine on untrusted/revoked/tampered snapshots, and once-at-startup passphrase unlock (`Zeroizing` cleanup), while keeping `arlog mcp` 100% local and offline.
- **Daemonless E2EE Cross-Machine Sync (`refs/arlog/*` + Portable Bundles):** Also supports zero-server sync over Git orphan refs (`refs/arlog/<workspace_id>/machines/<machine_id>`, zero working-tree/branch pollution) or portable encrypted files (`arlog sync export/import`), `<= 64 MiB`, `<= 60s` bounded timeout.
- **Per-Machine Ed25519 Identity & External Keystore:** Each workstation signs events and OS-verified proofs using an Ed25519 key stored strictly outside `.arlog/` and the repository (`~/.arlog/keystore`, `0600` owner-only permissions, optional Argon2id passphrase locking). `.arlog/config.json` (allowlists and proof suites) stays strictly machine-local and is never exported or overwritten by sync.
- **Immutable Auto-Fork Divergence Reconciliation:** Linear remote updates fast-forward cleanly; concurrent offline divergence on the same branch deterministically isolates the local divergent tail onto a `<= 64 B` machine-scoped auto-fork (`<branch>--div-<machine>-<seq>`) preserving every original BLAKE3 hash and Ed25519 signature bit-for-bit, with staged atomic commit and automatic rollback.
- **Cross-Machine Proof Attestation & Environment Fingerprints:** OS-verified proofs record a bounded `EnvFingerprint` (OS, architecture, toolchain summary `<= 512 B`). Remote attested `GREEN` proofs are accepted on matching clean Git commits while surfacing `CROSS_ENV_PROOF_MISMATCH` warnings in dashboards and audit digests (with opt-in `require_local_env_proof` in local config).
- **Lean 2-Seat Core (Human Gatekeeper + Offline Agent Driver):** Cross-session Context Bus (`arlog_get_state(task, max_bytes)` / `arlog status --task`), single-writer claims with `actor@machine` provenance, proof-gated completion + Stale-Proof Guard, read-only audit digests (`arlog mcp --read-only`), multi-path `file_diff`, formula-safe `tail --csv`, telemetry (`arlog stats`), and slim bundled `arlog-ops` skill (`<= 8 KiB`).
- **Pure-Rust Synchronous Single Binary:** Zero async runtime (`tokio`), zero OpenSSL, `#![forbid(unsafe_code)]`, `panic = "unwind"` + `zeroize` RAM wiping, RAII POSIX `flock`, and 100% backward compatibility with `v1.0–v1.4` unsigned ledgers.

## Installation

### Pre-Built Binary (Linux & macOS, no Rust required)

```bash
curl -fsSL https://raw.githubusercontent.com/izenberk/arlog/main/install.sh | sh
```

- Verifies the release archive against `SHA256SUMS.txt` before installing to `~/.local/bin/arlog`.
- Optional overrides: `ARLOG_VERSION=v2.1.0` (pin a release tag) and `ARLOG_INSTALL_DIR=/usr/local/bin`.

### Via Cargo (Rust 1.85+, Edition 2024)

```bash
# Install directly from GitHub
cargo install --git https://github.com/izenberk/arlog --tag v2.1.0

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
arlog skill print               # Print embedded slim SKILL.md to stdout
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

> **Tip:** Add `.arlog/` to your project's `.gitignore`—cross-machine sync publishes encrypted snapshots under `refs/arlog/*`, never tracked plaintext files.

### 2. Enable Cross-Machine Identity & E2EE Sync

On **Machine A** (e.g., Desktop):

```bash
arlog machine init --id desktop --name "Main Desktop"
arlog key export-recovery --wrap-passphrase "<strong-passphrase>"
arlog sync push
```

On **Machine B** (e.g., Laptop, after `git clone`):

```bash
arlog init --preset rust
arlog key import-recovery --token "arlog-rec-v2p:..." --passphrase "<strong-passphrase>"
arlog sync pull                 # Auto-discovers workspace, decrypts, verifies & imports
arlog machine init --id laptop --name "Travel Laptop"
arlog sync push
```

Then trust `laptop`'s public key on Machine A (`arlog machine list` on B → `arlog machine trust --id laptop --pubkey <PUBKEY>` on A) and sync anytime with `arlog sync push` / `arlog sync pull` / `arlog sync status` (or offline files via `arlog sync export` / `arlog sync import`).

#### Optional: Live Zero-Knowledge Relay (`arlog serve` + `arlog sync watch`)

On a private-network host (LAN / Tailscale / WireGuard / SSH tunnel):

```bash
arlog key init-root --json                                          # On operator host: create workspace root Ed25519 authority
arlog serve bootstrap --data-dir /var/lib/arlog-relay \
  --workspace-id <ULID> --root-pubkey <ROOT_PUBKEY>                 # One-time bootstrap on relay host
arlog serve run --data-dir /var/lib/arlog-relay --bind 127.0.0.1:8787
```

Enroll workstations under root authority and start the live foreground watcher on each active host:

```bash
arlog machine enroll --relay http://127.0.0.1:8787 --id desktop
arlog machine enroll --relay http://127.0.0.1:8787 --id laptop --pubkey <LAPTOP_PUBKEY>
arlog sync watch --relay http://127.0.0.1:8787                      # Live SSE pull + 2s/10s debounced push + 30s fallback
```

### 3. Manage Proof Allowlist & Connect AI Agents via MCP

Proof execution is **deny-by-default** and forbids shell wrappers (`sh`, `bash`, `cmd`, `env`, `xargs`, etc.). Manage rules via CLI or `.arlog/config.json`:

```bash
arlog allowlist list
arlog allowlist add cargo --prefix fmt --prefix clippy --prefix test --timeout 300
arlog allowlist remove cargo
```

MCP clients (Claude Code, Cursor, Codex, Antigravity, etc.) read `.mcp.json` and launch `arlog mcp` (100% local/offline; zero access to keys or network sync):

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

For independent cross-model auditing (`redteam-review`), run a strictly read-only MCP server (6 read/audit tools, zero write surface):

```bash
arlog mcp --read-only
```

## MCP Tools (11 Total; 6 Read-Only; 100% Offline)

| Tool | Read-Only Mode | Purpose |
| :--- | :---: | :--- |
| `arlog_get_state` | Yes | Fetch compact branch handoff (`<= 16 KiB`), task-scoped packet (`task`, `512..=8192` B), or JSON state/packet |
| `arlog_get_recent_events` | Yes | Fetch recent events bounded by `limit` (`1..=1000`) and optional `since_seq` |
| `arlog_verify_chain` | Yes | Verify the full BLAKE3 hash chain + Ed25519 attestations from `GENESIS` through branch tip |
| `arlog_get_branch_state` | Yes | Inspect branch state, list branches, or switch the MCP process's in-memory active branch |
| `arlog_get_audit_digest` | Yes | Inline BLAKE3 + attestation check + severity-ranked risk flags (`UNTRUSTED_MACHINE_SIGNATURE`, `CROSS_ENV_PROOF_MISMATCH`, etc.) |
| `arlog_get_proof_detail` | Yes | UTF-8-safe byte-ranged slice over persisted `Proof.output_snippet` + capture provenance |
| `arlog_append_event` | No | Append `rationale`, `tool_call`, `file_diff` (`path` or `paths`), or `state_update` (pointers, `claim`, `artifacts`, `COMPLETED` gated) |
| `arlog_run_proof` | No | Execute an allowlisted OS command directly with timeout, output cap, `GitStateBinding`, and `EnvFingerprint` |
| `arlog_run_proof_suite` | No | Execute a named zero-shell proof suite sequentially (fail-fast) and return `proof_seqs` |
| `arlog_request_human` | No | Submit `INFORM`, `COLLECT`, `AUTHORIZE`, or `ESCALATE` human requests |
| `arlog_record_decision` | No | Record a session-bound Tier-1 soft decision (cannot unlock hard gates or waive proofs) |

## CLI Reference (Tier 2 `HumanCli` & Diagnostics)

All ledger commands accept global `--workspace <PATH>`, `--branch <NAME>`, and `--tz <OFFSET>` overrides (e.g. `--tz +07:00`, `ARLOG_TZ=+07:00`, or `"display_tz"` in `.arlog/config.json`; storage always remains canonical UTC `Z`).

| Command | Example | Description |
| :--- | :--- | :--- |
| `init` | `arlog init --preset rust` | Initialize `.arlog/`, safely merge `.mcp.json`, optionally apply language preset |
| `machine` | `arlog machine enroll --relay <URL> --id laptop` | Manage per-machine Ed25519 identity, `.arlog/machines.json` & relay enrollment (`init`, `list`, `trust`, `enroll`, `revoke`) |
| `key` | `arlog key init-root` / `export-recovery` | Manage workspace E2EE recovery & relay root authority tokens (`export-recovery`, `import-recovery`, `init-root`, `export-root`, `import-root`) |
| `sync` | `arlog sync watch --relay <URL>` | Sync E2EE snapshots via Git refs, zero-knowledge relay (`push`, `pull`, `status`, `watch`), or portable bundles (`export`, `import`) |
| `serve` | `arlog serve run --data-dir <DIR>` | Bootstrap, inspect, and run the zero-knowledge HTTP/1.1 + SSE live sync relay (`bootstrap`, `run`, `status`) |
| `allowlist` | `arlog allowlist add cargo --prefix test` | Atomically `list`, `add` (`--replace`, `--timeout`), or `remove` local allowlist rules |
| `session` | `arlog session new --carry-open` | Start a fresh genesis-anchored `YYYY-MM-DD-NNN` session with `parent_session` lineage |
| `skill` | `arlog skill install --gemini --force` | `print` or `install` the bundled `arlog-ops` skill (`--project`, `--claude`, `--codex`, `--gemini`, `--dir`, `--force`) |
| `claim` | `arlog claim t1 --reclaim --reason "switched host"` | Claim, `--release`, or audited `--reclaim` a task on the active branch (Tier 2) |
| `goal` | `arlog goal "Ship v2.0"` / `arlog goal --clear` | Set or clear the active branch goal |
| `prove` | `arlog prove --task t1 --suite default` | Run allowlisted OS command or named suite (`--allow-red` exits `0` on `RED`) |
| `status` | `arlog status [--task t1] [--handoff] [--all] [--json]` | Show Human Control Dashboard, task-scoped context packet, compact handoff, or JSON state |
| `report` | `arlog report [--write] [--summary \| --expand-proofs]` | Render Markdown session log (alias: `md`; folds `GREEN` outputs in `<details>` by default) |
| `tail` | `arlog tail --type rationale,proof --task t1 --csv` | Stream/filter events (`--type`, `--task`, `--actor`, `--stage`, `-f`, `--json`, formula-safe `--csv`) |
| `stats` | `arlog stats [--json]` | Read-only ledger telemetry (byte shares, task/proof rates, stale open tasks, handoff meter, `session.md` freshness) |
| `verify` | `arlog verify` | Verify full BLAKE3 hash chain and Ed25519 event attestation integrity |
| `replay` | `arlog replay --at 15 [--json]` | Deterministically reconstruct `SessionState` at sequence `N` |
| `fork` | `arlog fork --at 15 --name retry` | Fork an isolated branch anchored to parent `seq` hash |
| `decide` | `arlog decide --task t1 --waive-proof --decision WAIVED --rationale "Docs"` | Record Tier-2 decision, resolve gate (`--req`), or issue proof waiver |
| `approve` | `arlog approve --task deploy-prod` | Approve a pending blocking human gate (`--req` or unambiguous `--task`) |
| `revoke` | `arlog revoke --seq 12 --reason "Superseded"` | Supersede/revoke a prior decision (Tier 2 only) |
| `unhalt` | `arlog unhalt --reason "Restored clean log"` | Re-verify full chain under exclusive lock and clear halted state |
| `mcp` | `arlog mcp [--read-only] [--default-actor NAME] [--model-id ID]` | Run offline daemonless stdio JSON-RPC 2.0 MCP server |
| `update` | `arlog update [--check] [--version TAG]` | Check or install a SHA-256 verified GitHub release |

### Exit Codes

- `0`: Success (`Proof(GREEN)`, `prove --allow-red` on `Proof(RED)`, clean `BrokenPipe` / `stdin` EOF)
- `1`: Runtime, I/O, lock timeout, allowlist denial, stale proof, claim violation, git unavailable, sync transport/timeout, read-only mode denial, or domain error
- `2`: CLI argument, usage, or validation error (including ambiguous `approve --task`)
- `3`: Integrity or verification failure (`verify` mismatch, corrupt ledger, halted branch, Ed25519 signature failure, E2EE decrypt/tamper failure, or `Proof(RED)` without `--allow-red`)

## Storage Layout (`.arlog/` & External Keystore)

```text
~/.arlog/keystore/                    # External user-local keystore (0600, NEVER inside repo or .arlog/)
├── device.json                       # Per-machine Ed25519 signing keypair
├── relay_state.json                  # Local monotonic relay counters & tracked peer digests
├── workspaces/<workspace-id>.json    # 256-bit workspace E2EE master key (optional Argon2id lock)
└── roots/<workspace-id>.json         # Optional workspace root Ed25519 authority (operator host only)

.arlog/
├── lock                              # POSIX flock coordination file
├── HEAD                              # Active session ID and default branch pointer
├── config.json                       # Local-only allowlist, proof_suites, redaction, bounds (NEVER synced)
├── machines.json                     # Enrolled & revoked machine Ed25519 public key registry (synced)
├── quarantine/                       # Quarantined torn-tail fragments from crash recovery
└── sessions/<session-id>/branches/
    └── <branch>/
        ├── meta.json                 # Branch/session lineage + auto-fork relocation metadata
        ├── state.json                # Derived materialized snapshot + persistent SAE windows
        ├── events.jsonl              # Append-only SSOT event log (rotates to .partN.jsonl at 5 MB)
        └── session.md                # Optional on-demand Markdown export (`report --write`)
```

## Architecture & Verification

`arlog` follows **Hexagonal Architecture** (`src/core/` has zero OS/filesystem/process/network dependencies, statically wired to `src/adapters/` in `src/main.rs`). See [`docs/BLUEPRINT.md`](docs/BLUEPRINT.md) and [`docs/adr/`](docs/adr/) (including [`ADR-0008`](docs/adr/0008-v2-cross-machine-architecture.md) and [`ADR-0009`](docs/adr/0009-v2-1-zero-knowledge-relay-architecture.md)) for the architecture and ADRs.

Run the full quality gate (formatting, strict Clippy, unit/integration/concurrency tests):

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-targets --locked
```
