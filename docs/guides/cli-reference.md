# CLI Reference & Storage Layout

> [← Back to README](../../README.md) · [MCP & Security Policy](mcp-and-security.md) · [Cross-Machine Sync](cross-machine-sync.md)

All workspace commands accept global `--workspace <PATH>`, `--branch <NAME>`, `--session <ID>` (read-only historical/archived inspection), and `--tz <OFFSET>` overrides (e.g., `--tz +07:00`, `ARLOG_TZ=+07:00`, or `"display_tz"` in `.arlog/config.json`; ledger storage always remains canonical UTC `Z`).

---

## Tier-2 `HumanCli` & Diagnostics Commands

| Command | Example | Description |
| :--- | :--- | :--- |
| `init` | `arlog init --preset rust` | Initialize `.arlog/`, auto-seal policy, safely merge `.mcp.json`, and optionally apply a stack preset (`rust`, `node`, `pnpm`, `yarn`, `bun`, `go`, `python`, `python-uv`) |
| `policy` | `arlog policy show` / `arlog policy set --suite-only true` / `arlog policy seal` | Inspect/edit workspace policy (`show`, `set`, `env`, `denied-args`, `watched-paths`) and manage out-of-workspace Tier-2 `.arlog/config.json` BLAKE3 seals (`seal`, `status`) |
| `suite` | `arlog suite add default -- cargo test` | Atomically `list`, `show`, `add`, or `remove` named proof suites under exclusive lock + auto-seal |
| `machine` | `arlog machine enroll --id laptop` | Manage per-machine Ed25519 identity, `.arlog/machines.json` & relay enrollment (`init`, `list`, `trust`, `enroll`, `revoke`; `enroll` inherits default relay, `revoke` keeps `--relay` explicit) |
| `key` | `arlog key init-root` / `export-recovery` | Manage workspace E2EE recovery & relay root authority tokens (`export-recovery`, `import-recovery`, `init-root`, `export-root`, `import-root`) |
| `sync` | `arlog sync remote set --global --relay <URL>` / `arlog sync watch` | Remembered default targets (`remote set|show|clear`, `-u`/`--set-default`, `ARLOG_RELAY`, `--disable-git-fallback`) and E2EE sync via relay, Git refs (`push`, `pull`, `status`, `watch`), or portable bundles (`export`, `import`) |
| `serve` | `arlog serve run --data-dir ~/.arlog/relay` | Bootstrap, inspect, and run the zero-knowledge HTTP/1.1 + SSE live sync relay (`bootstrap`, `run`, `status`) |
| `allowlist` | `arlog allowlist add cargo --prefix test` | Atomically `list`, `add` (`--replace`, `--timeout`), or `remove` local allowlist rules |
| `session` | `arlog session new --carry-open` / `arlog session list` | Start a fresh genesis-anchored `YYYY-MM-DD-NNN` session (`new`), `list` sessions, or manage lifecycle with `archive` / `prune` |
| `branch` | `arlog branch list [--json]` | Inspect ledger branches for the active or `--session <ID>` target |
| `skill` | `arlog skill install --gemini --force` | `print` or `install` the bundled `arlog-ops` skill (`--project`, `--claude`, `--codex`, `--gemini`, `--dir`, `--force`) |
| `claim` | `arlog claim t1 --reclaim --reason "switched host"` | Claim, `--release`, or audited `--reclaim` a task on the active branch (Tier 2) |
| `goal` | `arlog goal "Ship v2.5"` / `arlog goal --clear` | Set or clear the active branch goal |
| `prove` | `arlog prove --task t1 --suite default` | Run allowlisted OS command or named suite (`--allow-red` exits `0` on `RED`) |
| `status` | `arlog status [--task t1] [--handoff] [--all] [--json]` | Show Human Control Dashboard, task-scoped context packet, compact handoff, or JSON state |
| `report` | `arlog report [--write] [--summary \| --expand-proofs]` | Render Markdown session log (alias: `md`; folds `GREEN` outputs in `<details>` by default) |
| `tail` | `arlog tail --type rationale,proof --task t1 --csv` | Stream/filter events (`--type`, `--task`, `--actor`, `--stage`, `-f`, `--json`, formula-safe `--csv`) |
| `stats` | `arlog stats [--json]` | Read-only ledger telemetry (byte shares, task/proof rates, stale open tasks, handoff meter, `session.md` freshness) |
| `audit` | `arlog audit --fail-on high [--format json]` | Run inline BLAKE3/Ed25519 verification and the 33-rule audit engine with CI exit-code gating |
| `show` | `arlog show 14 [--max-bytes 4096]` | Inspect a single ledger event by sequence number (with bounded proof slicing on Proof events) |
| `proof-detail` | `arlog proof-detail 14 [--offset 0 --raw]` | Inspect a Proof event's bounded UTF-8 output slice, capture provenance, truncation diagnostics, and `env_passed_keys` |
| `verify` | `arlog verify` | Verify full BLAKE3 hash chain and Ed25519 event attestation integrity |
| `replay` | `arlog replay --at 15 [--json]` | Deterministically reconstruct `SessionState` at sequence `N` |
| `fork` | `arlog fork --at 15 --name retry` | Fork an isolated branch anchored to parent `seq` hash |
| `decide` | `arlog decide --task t1 --waive-proof --waiver-kind non-code --decision WAIVED --rationale "Docs"` | Record Tier-2 decision, resolve gate (`--req`), or issue proof waiver (`standard` or `non-code`) |
| `approve` | `arlog approve --task deploy-prod` | Approve a pending blocking human gate (`--req` or unambiguous `--task`) |
| `revoke` | `arlog revoke --seq 12 --reason "Superseded"` | Supersede/revoke a prior decision (Tier 2 only) |
| `unhalt` | `arlog unhalt --reason "Restored clean log"` | Re-verify full chain under exclusive lock and clear halted state |
| `mcp` | `arlog mcp [--read-only] [--default-actor NAME] [--model-id ID]` | Run offline daemonless stdio JSON-RPC 2.0 MCP server |
| `update` | `arlog update [--check] [--version TAG] [--install-dir DIR]` | Check or install a SHA-256 verified GitHub release on Linux, macOS, or Windows (`arlog.exe` safe rename-aside swap) |

---

## Exit Codes

- `0`: Success (`Proof(GREEN)`, `prove --allow-red` on `Proof(RED)`, clean `BrokenPipe` / `stdin` EOF)
- `1`: Runtime, I/O, lock timeout, allowlist denial, stale proof, required suite incomplete (`REQUIRED_SUITE_INCOMPLETE`), claim violation, git unavailable, sync remote/transport/timeout error, read-only mode denial, or domain error
- `2`: CLI argument, usage, or validation error (including ambiguous `approve --task`)
- `3`: Integrity or verification failure (`verify` mismatch, corrupt ledger, halted branch, Ed25519 signature failure, policy seal mismatch `CONFIG_SEAL_MISMATCH`, E2EE decrypt/tamper failure, or `Proof(RED)` without `--allow-red`)

---

## Storage Layout

```text
~/.config/arlog/                      # External workstation Tier-2 state (0700/0600, NEVER inside repo or .arlog/; %APPDATA%\arlog\ on Windows)
├── keystore/                         # Override with $ARLOG_KEYSTORE_DIR (or $XDG_CONFIG_HOME/arlog/keystore)
│   ├── device.json                   # Per-machine Ed25519 signing keypair (shared across projects on this PC)
│   ├── relay_state.json              # Local monotonic relay counters & tracked peer digests
│   ├── sync_remotes.json             # Remembered global & per-workspace default sync targets (+ sync_remotes.lock)
│   ├── workspaces/<workspace-id>.json # 256-bit per-project E2EE master key (optional Argon2id lock)
│   └── roots/<workspace-id>.json     # Optional per-project root Ed25519 authority (operator host only)
└── policies/                         # Override with $ARLOG_POLICY_DIR (or $XDG_CONFIG_HOME/arlog/policies)
    └── <workspace-hash>.json         # Out-of-workspace Tier-2 BLAKE3 policy seal for .arlog/config.json

~/.arlog/relay/                       # Zero-knowledge relay host storage (NO plaintext, NO secret keys)
├── relay.lock                        # Single-process exclusive POSIX flock
└── workspaces/<workspace-id>/
    ├── meta.json                     # Root pubkey, enrolled/revoked machines, admin_seq, slot metadata
    └── snapshots/<machine>.<seq>.arlog  # Latest opaque E2EE ARLOGBN2 snapshot per machine

.arlog/                               # Per-project local execution ledger (add to .gitignore)
├── lock                              # POSIX/Windows flock coordination file
├── HEAD                              # Active session ID and default branch pointer
├── config.json                       # Local-only allowlist, proof_suites, redaction, bounds (NEVER synced)
├── machines.json                     # Enrolled & revoked machine Ed25519 public key registry (synced)
├── quarantine/                       # Quarantined torn-tail fragments from crash recovery
├── archive/<session-id>/             # Archived historical sessions (`arlog session archive`, read-only via `--session`)
└── sessions/<session-id>/branches/
    └── <branch>/
        ├── meta.json                 # Branch/session lineage + auto-fork relocation metadata
        ├── state.json                # Derived materialized snapshot, verified tip_checkpoint & SAE windows
        ├── events.jsonl              # Append-only SSOT event log (rotates to .partN.jsonl at 5 MB)
        └── session.md                # Optional on-demand Markdown export (`report --write`)
```
