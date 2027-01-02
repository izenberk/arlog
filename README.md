# arlog

**Local-First, End-to-End Encrypted Cross-Machine Execution Ledger & Proof-Gated Human-Control Gatekeeper** (*"Git for Execution Log"*).

`arlog` records AI agent rationale, file diffs, human approvals, and OS-verified runtime proofs in a tamper-evident `.arlog/` ledger—bridging **Developer Blindness** (seeing what agents actually proved vs. merely claimed) and **Agent Blindness** (compact `<= 16 KiB` YAML handoffs and `<= 2 KiB` default (`512..=8192 B`) task-scoped context packets across tools, models, sessions, and workstations).

---

## Core Capabilities

- **Tamper-Evident Local Execution Ledger:** Append-only BLAKE3 hash chain + per-machine Ed25519 event signing, single-writer task claims (`actor@machine`), historical session archive/prune (`--session <ID>`), incremental verified tip checkpointing, and full backward compatibility across `v1.0–v2.5` ledgers.
- **OS-Verified Zero-Shell Proofs & Hardened Policies:** Deny-by-default allowlist (zero shell wrappers), scrubbed proof environments (`proof_env`), required completion suites (`required_completion_suite`), stale-proof/drift guards, out-of-workspace Tier-2 Policy Seals (`arlog policy seal`), and prompt-injection defense.
- **Offline MCP & Independent Auditing:** Daemonless stdio JSON-RPC 2.0 MCP server (`arlog mcp`, 100% local/offline) plus strictly read-only audit mode (`arlog mcp --read-only`) with severity-ranked `arlog_get_audit_digest`.
- **Cross-Machine E2EE Sync:** Zero-knowledge live relay (`arlog serve` + `arlog sync watch`), daemonless Git orphan refs (`refs/arlog/*`), or air-gapped encrypted bundles (`ARLOGBN2`) with immutable auto-fork reconciliation and remembered default remotes.
- **Pure-Rust Single Binary:** Zero async runtime (`tokio`), zero OpenSSL, `#![forbid(unsafe_code)]`, `panic = "unwind"` + `zeroize`, and a bundled `arlog-ops` agent skill.

> See [`CHANGELOG.md`](CHANGELOG.md) for release-by-release updates (latest: **`v2.5.0`**).

---

## Installation

### Pre-Built Binary (Linux & macOS, no Rust required)

```bash
curl -fsSL https://raw.githubusercontent.com/izenberk/arlog/main/install.sh | sh
```

- Verifies the archive against `SHA256SUMS.txt` and installs to `~/.local/bin/arlog`.
- If `arlog` is not found in a fresh shell, add `~/.local/bin` to your `PATH`:
  ```bash
  export PATH="$HOME/.local/bin:$PATH"
  echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.bashrc   # or ~/.zshrc
  ```
- Optional overrides: `ARLOG_VERSION=v2.5.0` and `ARLOG_INSTALL_DIR=/usr/local/bin`.
- Upgrade anytime on Linux, macOS, or Windows with `arlog update` (`arlog update --check` to preview).

### Pre-Built Binary (Windows `x86_64`, no Rust required)

```powershell
irm https://raw.githubusercontent.com/izenberk/arlog/main/install.ps1 | iex
```

- Verifies `arlog-x86_64-pc-windows-msvc.zip` against `SHA256SUMS.txt` over TLS 1.2+ HTTPS, validates `arlog.exe --version`, and installs to `%LOCALAPPDATA%\arlog\bin\arlog.exe`.
- User `PATH` is **not** modified by default—follow the printed command or run with `-AddToPath` (`& ([scriptblock]::Create((irm https://raw.githubusercontent.com/izenberk/arlog/main/install.ps1))) -AddToPath`).
- Optional overrides: `-Version v2.5.0` (`ARLOG_VERSION`) and `-InstallDir C:\path\to\bin` (`ARLOG_INSTALL_DIR`).

### Via Cargo (Rust 1.88+, Edition 2024)

```bash
# Install directly from GitHub
cargo install --git https://github.com/izenberk/arlog --tag v2.5.0

# Or build from a local clone
cargo build --release --locked
./target/release/arlog --version
```

### Install the Bundled `arlog-ops` Agent Skill

Every binary bundles the version-matched `arlog-ops` skill—no separate download required:

```bash
arlog skill install --project   # <repo>/.agents/skills/arlog-ops/SKILL.md
arlog skill install --claude    # ~/.claude/skills/arlog-ops/SKILL.md
arlog skill install --codex     # ~/.codex/skills/arlog-ops/SKILL.md
arlog skill install --gemini    # ~/.gemini/config/skills/arlog-ops/SKILL.md
arlog skill print               # Print embedded slim SKILL.md to stdout
arlog skill print --cli-ref     # Print companion CLI reference (references/cli.md)
```

Pass `--force` to refresh existing regular files (symlinks are always rejected).

---

## 2-Minute Local Quickstart

```bash
cd /path/to/your/project
arlog init --preset rust        # Opt-in preset (rust | node | pnpm | yarn | bun | go | python | python-uv); auto-seals .arlog/config.json
arlog goal "Implement retry backoff and prove with unit tests"
arlog status                    # Inspect the Human Control Dashboard
```

- `arlog init` creates `.arlog/`, auto-seals `.arlog/config.json` outside the workspace, and safely merges an `"arlog"` MCP entry into `.mcp.json` (pass `--mcp-bin /abs/path/to/arlog` or `--no-mcp-json` if needed).
- Add `.arlog/` to `.gitignore`—cross-machine sync transfers encrypted snapshots via the relay or `refs/arlog/*`, never tracked plaintext files.
- Open your project in Claude Code, Cursor, Codex, or Antigravity: the client launches `arlog mcp` automatically from `.mcp.json`.

---

## Documentation

### User Guides

| Guide | What's Inside |
| :--- | :--- |
| [**MCP Integration & Security Policy**](docs/guides/mcp-and-security.md) | `.mcp.json` setup, all 11 MCP tools, `--read-only` audit mode, `.arlog/config.json` (`allowlist`, `proof_env`, `required_completion_suite`), and out-of-workspace Tier-2 Policy Seal |
| [**Cross-Machine E2EE Sync**](docs/guides/cross-machine-sync.md) | 3-party zero-knowledge model, live relay (`arlog serve` + `systemd` + UFW + `sync watch`), Git orphan refs (`refs/arlog/*`), offline bundles, remote precedence, and Git → Relay migration |
| [**CLI Reference & Storage Layout**](docs/guides/cli-reference.md) | Global flags (`--workspace`, `--branch`, `--session`, `--tz`), full Tier-2 CLI command reference, exit codes (`0/1/2/3`), and workstation/relay/workspace directory layout |
| [**Cross-Platform CI & OS Notes**](docs/guides/cross-platform-ci.md) | OS-specific invariants across Linux (`ubuntu-24.04`), Windows (`windows-latest`), and macOS (`macos-15`) |
| [**Changelog**](CHANGELOG.md) | Release history (`v1.0.0` – `v2.5.0`) |

### Architecture & Design Docs

- [`docs/ROADMAP.md`](docs/ROADMAP.md) — Completed `v2.3.3`–`v2.5.0` release roadmap (backed by [`ADR-0010`](docs/adr/0010-v2-3-3-to-v2-5-roadmap.md))
- [`docs/BLUEPRINT.md`](docs/BLUEPRINT.md) — Hexagonal architecture specification (`src/core/` has zero OS/filesystem/process/network dependencies, statically wired to `src/adapters/` in `src/main.rs`)
- [`docs/adr/`](docs/adr/) — Architecture Decision Records (including [`ADR-0008`](docs/adr/0008-v2-cross-machine-architecture.md), [`ADR-0009`](docs/adr/0009-v2-1-zero-knowledge-relay-architecture.md), and [`ADR-0010`](docs/adr/0010-v2-3-3-to-v2-5-roadmap.md))

---

## Verification & Quality Gate

Run the full repository quality gate (formatting, strict Clippy, unit/integration/concurrency tests):

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-targets --locked
```
