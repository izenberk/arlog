# arlog

**Local-First, End-to-End Encrypted Cross-Machine Execution Ledger & Proof-Gated Human-Control Gatekeeper** (*"Git for Execution Log"*).

`arlog` records AI agent rationale, file diffs, human approvals, and OS-verified runtime proofs in a tamper-evident `.arlog/` ledger—bridging **Developer Blindness** (seeing what agents actually proved vs. merely claimed) and **Agent Blindness** (compact `<= 16 KiB` YAML handoffs and `<= 2 KiB` task-scoped context packets across tools, models, sessions, and workstations).

## Highlights (`v2.3.1`)

- **Remembered Default Sync Remote (`v2.3.1`):** Save your relay or Git remote once at the machine-global or per-workspace scope (`arlog sync remote set --global --relay <URL> --disable-git-fallback`, `show`, `clear`), persist inline after a successful sync (`arlog sync push|pull --relay <URL> -u`), or override via `ARLOG_RELAY`. Bare `sync push`, `pull`, `status`, `watch`, and `machine enroll` inherit the saved target deterministically (`CLI > ARLOG_RELAY > workspace > global > legacy origin`), while `machine revoke` keeps `--relay` strictly explicit. Stored out-of-workspace in owner-only `sync_remotes.json` (`0600`, symlink-rejected, fail-closed on corruption).
- **Verification & Trust Hardening (`v2.3.0`):**
  - **Out-of-Workspace Tier-2 Policy Seal (`arlog policy seal|status`):** Seals `.arlog/config.json` via its BLAKE3 digest outside the repo (`~/.config/arlog/policies/` or `$ARLOG_POLICY_DIR`, auto-sealed on `init` & `allowlist add|remove`). Mid-session or pre-start tampering fails closed on all Tier-1 writes/proofs (`CONFIG_SEAL_MISMATCH`, exit `3`) while keeping read-only audit tools online.
  - **Proof Policy, Subprocess & Stale-Proof Hardening:** Opt-in `suite_only`, `denied_arg_patterns` (presets block vacuous `--no-run`/`--collect-only`/`-run ^$` flags), hardened read-only git probes (`core.fsmonitor=false`, `core.hooksPath=/dev/null`, `protocol.ext.allow=never`), optional fail-closed external `proof_sandbox` wrapper, lock-held freshness capture, submodule + bounded in-workspace symlink + `extra_watched_paths` digesting, opt-in `require_git_binding`, branch-wide blocking gate freeze, fresh `EnvFingerprint` refresh on proof/completion, and advisory audit flags (`ZERO_TESTS_DETECTED`, `TEST_SUITE_MODIFIED`, `ABANDONED_FAILED_TASK`, `EXTERNAL_SYMLINK_IN_TREE`, `POST_COMPLETION_DRIFT`).
  - **Prompt-Injection Defense:** Invisible Unicode spoof stripping (Tag chars `U+E0000..=U+E007F`, ZWSP, BiDi, ANSI) plus explicit `UNTRUSTED_DATA_NOT_INSTRUCTIONS` structural framing across YAML handoffs, Markdown reports, `AuditDigest`, `ProofDetail`, MCP `arlog_get_recent_events`, and embedded skill/MCP instructions.
- **Configurable Proof Environment Scrubbing (`proof_env`, `v2.2.0`):** Child proof processes and toolchain probes run under a machine-local `.arlog/config.json` `proof_env` policy (`mode: "scrub"` default or `"inherit"` escape hatch, `passthrough`, `extra_deny` with exact/prefix/suffix `*` wildcards) with a non-bypassable Hard Deny floor (`LD_PRELOAD`, `DYLD_INSERT_LIBRARIES`, `BASH_ENV`, `ARLOG_PASSPHRASE`, etc.). Proof events record `env_scrubbed` and sorted `env_passed_keys` (key names only—never values), `RED` scrubbed proofs surface actionable passthrough hints, and `inherit` proofs raise `PROOF_ENV_UNSCRUBBED` in `arlog_get_audit_digest`.
- **Required Suite Completion Gate (`required_completion_suite`, `v2.2.0`):** Machine-local `.arlog/config.json` gate preventing cherry-picked or partial fail-fast proof submissions at `COMPLETED` time by verifying canonical `(program, args)` BLAKE3 coverage (`cmd_blake3`) across every required suite step on the current workspace state. Exposes `completion_gate.required_suite` in `arlog_get_state`, rejects incomplete completions with `REQUIRED_SUITE_INCOMPLETE` (superseded by Tier-2 human waivers), keeps `arlog verify`/`replay` 100% deterministic, and flags missing coverage on legacy/cross-machine tasks as `MISSING_REQUIRED_SUITE_PROOF` in `arlog_get_audit_digest`.
- **Zero-Knowledge Live Sync Relay (`arlog serve`) & Watcher (`arlog sync watch`):** Stream near-real-time E2EE ledger updates across workstations over a private network (Tailscale, WireGuard, LAN, or SSH tunnel). A single relay serves multiple projects isolated by `workspace_id`, stores only opaque `ARLOGBN2` snapshots with atomic versioned replacement, enforces root-signed Ed25519 enroll/revoke (`arlog key init-root`, `arlog machine enroll|revoke --relay`), and never sees plaintext events or E2EE keys.
- **Foreground Watcher, Offline MCP:** `arlog sync watch` runs in a terminal/tmux pane (`250ms` stat-only polling safe on WSL2/NTFS, `2s` quiet / `10s` max debounce, live SSE pull + `30s` fallback poll, per-peer quarantine, once-at-startup passphrase unlock with `Zeroizing` cleanup), while `arlog mcp` stays **100% local and offline**.
- **Daemonless Sync Alternatives:** Sync without any server via Git orphan refs (`refs/arlog/<workspace_id>/machines/<machine_id>`, zero branch/working-tree pollution) or portable encrypted bundle files (`arlog sync export` / `import`).
- **Per-Machine Ed25519 Identity & External Keystore:** Each workstation signs events and proofs with its own Ed25519 key in `~/.config/arlog/keystore/` (`0600` permissions, strictly outside `.arlog/` and Git). `.arlog/config.json` (allowlists & proof suites) stays strictly machine-local and is never synced.
- **Immutable Auto-Fork Reconciliation:** Linear remote updates fast-forward cleanly; concurrent offline divergence on the same branch isolates the local divergent tail onto a deterministic `<= 64 B` auto-fork (`<branch>--div-<machine>-<seq>`), preserving every BLAKE3 hash and Ed25519 signature bit-for-bit.
- **Cross-Machine Proof Attestation:** OS-verified proofs record a bounded `EnvFingerprint` (OS, arch, toolchain `<= 512 B`). Remote attested `GREEN` proofs are accepted on matching clean commits while surfacing `CROSS_ENV_PROOF_MISMATCH` warnings (with opt-in `require_local_env_proof` in local config).
- **Lean 2-Seat Core & Pure-Rust Single Binary:** Cross-session Context Bus (`arlog_get_state(task)`), single-writer claims (`actor@machine`), proof-gated completion + Stale-Proof Guard, read-only audit MCP mode (`arlog mcp --read-only`), zero async runtime (`tokio`), zero OpenSSL, `#![forbid(unsafe_code)]`, `panic = "unwind"` + `zeroize`, and full backward compatibility with `v1.0–v2.3` ledgers.

## Installation

### Pre-Built Binary (Linux & macOS, no Rust required)

```bash
curl -fsSL https://raw.githubusercontent.com/izenberk/arlog/main/install.sh | sh
```

- Verifies the archive against `SHA256SUMS.txt` and installs to `~/.local/bin/arlog`.
- If `arlog` is not found in a fresh shell (e.g., on a new VPS), add `~/.local/bin` to your `PATH`:
  ```bash
  export PATH="$HOME/.local/bin:$PATH"
  echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.bashrc   # or ~/.zshrc
  ```
- Optional overrides: `ARLOG_VERSION=v2.3.1` and `ARLOG_INSTALL_DIR=/usr/local/bin`.
- Upgrade an existing installation anytime with `arlog update` (`arlog update --check` to preview).

### Via Cargo (Rust 1.85+, Edition 2024)

```bash
# Install directly from GitHub
cargo install --git https://github.com/izenberk/arlog --tag v2.3.1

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

Pass `--force` to refresh existing regular files (symlinks are always rejected).

## Quickstart

### 1. Initialize a Project & Set the Goal

```bash
cd /path/to/your/project
arlog init --preset rust        # Opt-in preset (rust | node | go | python); plain `arlog init` keeps an empty allowlist
arlog goal "Implement retry backoff and prove with unit tests"
```

`arlog init` creates `.arlog/` and safely merges an `"arlog"` entry into `.mcp.json` (preserving sibling MCP servers). Pass `--mcp-bin /abs/path/to/arlog` if `arlog` is not on your global `PATH`, or `--no-mcp-json` to skip `.mcp.json`.

> **Tip:** Add `.arlog/` to `.gitignore`—cross-machine sync transfers encrypted snapshots via the relay or `refs/arlog/*`, never tracked plaintext files.

### 2. Connect AI Agents via MCP

Proof execution is **deny-by-default** and forbids shell wrappers (`sh`, `bash`, `cmd`, `env`, `xargs`, etc.). Manage rules via CLI or `.arlog/config.json`:

```bash
arlog allowlist list
arlog allowlist add cargo --prefix fmt --prefix clippy --prefix test --timeout 300
arlog allowlist remove cargo
arlog policy status             # Inspect out-of-workspace Tier-2 policy seal
arlog policy seal               # Re-seal after manual edits to .arlog/config.json
```

Machine-local proof security settings in `.arlog/config.json` (never synced; initialized and auto-sealed by `arlog init --preset <rust|node|go|python>`):

```json
{
  "required_completion_suite": "default",
  "suite_only": false,
  "require_git_binding": false,
  "denied_arg_patterns": ["--no-run", "--list"],
  "extra_watched_paths": [],
  "proof_env": {
    "mode": "scrub",
    "passthrough": ["CARGO_TARGET_DIR", "RUSTUP_TOOLCHAIN", "SCCACHE_DIR"],
    "extra_deny": ["AWS_*", "*_SECRET"]
  }
}
```

> **Tier-2 Policy Seal (`v2.3.0+`):** `arlog init` and `arlog allowlist add|remove` automatically seal `.arlog/config.json` outside the workspace (`~/.config/arlog/policies/` or `$ARLOG_POLICY_DIR`). After any manual edit to `.arlog/config.json` (e.g., enabling `suite_only`, `require_git_binding`, `extra_watched_paths`, `proof_sandbox`, or editing `proof_env`), run `arlog policy seal` so MCP writes and proofs do not fail closed with `CONFIG_SEAL_MISMATCH`.
>
> **Migration note (`v2.2.0+`):** `proof_env.mode` defaults to `"scrub"` (preserving the built-in 25-var Safe Baseline + stack preset extras while enforcing the non-bypassable Hard Deny floor). If a legacy repo relies on unlisted shell variables during tests, add their variable names to `proof_env.passthrough` (or set `"mode": "inherit"` as a temporary escape hatch). Existing `v1.0–v2.1` configs without `required_completion_suite` keep it unset (`null`).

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

## Cross-Machine E2EE Sync (`v2.0`–`v2.3.1`)

### How the 3-Party Zero-Knowledge Model Works

```text
[Machine A] ◀═══ E2EE (ARLOGBN2) ═══▶ [Relay / Git Remote] ◀═══ E2EE (ARLOGBN2) ═══▶ [Machine B]
```

- **Privacy (1 shared E2EE key per project):** Machine A and Machine B share a 256-bit workspace key (transferred via `arlog key export-recovery` / `import-recovery`) to encrypt and decrypt that project's ledger.
- **Authenticity (per-machine Ed25519 keys):** Each workstation keeps its own private signing key in `~/.config/arlog/keystore/device.json` (reused across all projects on that machine) and trusts peer public keys (`arlog machine trust`).
- **Zero-Knowledge Relay:** Holds **zero secret keys**—only public keys (workspace Root pubkey + enrolled machine pubkeys) and encrypted blobs. You cannot read plaintext logs on the relay host; read them locally on any enrolled workstation (`arlog status`, `arlog tail`, `arlog report`).
- **Multi-Project Isolation:** Each project gets its own `workspace_id` (ULID), E2EE key, and root key. A single `arlog serve` relay hosts multiple projects cleanly under `<data-dir>/workspaces/<workspace_id>/`.
- **Tokens vs. Passphrases:** Keys are 256-bit random—a passphrase alone cannot recreate a key. `--wrap-passphrase` encrypts the exported token string itself (`arlog-rec-v2p:...` / `arlog-root-v2p:...`). You can re-export fresh tokens from your operator host anytime.

### Option A: Live Zero-Knowledge Relay (`arlog serve` + `arlog sync watch`) — *Recommended*

> **Transport security:** The zero-dependency relay client strictly requires `http://` (it rejects `https://`). **Never** expose `arlog serve` on a public IP (`0.0.0.0:8787`). Run it over **Tailscale / WireGuard** or an **SSH tunnel** (`ssh -N -L 8787:127.0.0.1:8787 user@vps`).

#### 1. On Machine A (Operator Host) — Initialize Identity & Root Authority

```bash
cd /path/to/your/project
arlog machine init --id desktop --name "Workstation"
arlog key init-root --json   # Note workspace_id and root_public_key
```

#### 2. On the Relay Host (VPS / Private Server) — Bootstrap & Run

Use a user-owned directory (e.g. `~/.arlog/relay`; avoid `/mnt/c/...` on WSL). Never run `arlog serve` as `root`.

```bash
arlog serve bootstrap \
  --data-dir ~/.arlog/relay \
  --workspace-id "<WORKSPACE_ID>" \
  --root-pubkey "<ROOT_PUBLIC_KEY>"

# Bind strictly to your private Tailscale/WireGuard IP (or 127.0.0.1 for SSH tunnel)
arlog serve run --data-dir ~/.arlog/relay --bind <TAILSCALE_IP>:8787
```

If your VPS uses UFW, allow port `8787` **only on the Tailscale interface** (stays closed to the public internet):

```bash
sudo ufw allow in on tailscale0 to any port 8787 proto tcp
```

<details>
<summary>Optional: Run <code>arlog serve</code> persistently via <code>systemd</code></summary>

Create `/etc/systemd/system/arlog-relay.service` (replace `<USER>` and `<TAILSCALE_IP>`):

```ini
[Unit]
Description=arlog Zero-Knowledge Live Sync Relay
After=network-online.target tailscaled.service
Wants=network-online.target tailscaled.service

[Service]
Type=simple
User=<USER>
ExecStart=/home/<USER>/.local/bin/arlog serve run --data-dir /home/<USER>/.arlog/relay --bind <TAILSCALE_IP>:8787
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now arlog-relay
sudo systemctl status arlog-relay
```

To add a second project later: `sudo systemctl stop arlog-relay` → `arlog serve bootstrap --data-dir ~/.arlog/relay --workspace-id <WS2> --root-pubkey <PK2>` → `sudo systemctl start arlog-relay`. Inspect all hosted `workspace_ids` anytime with `arlog serve status --data-dir ~/.arlog/relay --json`.

</details>

#### 3. On Machine A — Save Default Relay, Enroll & Push Initial Snapshot

Save your relay once per workstation (recommended—also prevents accidental Git `origin` fallback):

```bash
arlog sync remote set --global --relay http://<RELAY_HOST>:8787 --disable-git-fallback
arlog sync remote show
```

*(Alternatively, pass `--relay http://<RELAY_HOST>:8787 -u` on a single `sync push`/`pull` to save a per-workspace default after success, or override temporarily with `ARLOG_RELAY=http://<RELAY_HOST>:8787`.)*

Then enroll Machine A and push the initial snapshot (all commands inherit your saved relay automatically):

```bash
arlog machine enroll --id desktop
arlog sync push
arlog sync status
```

Export the recovery token for Machine B (also export the root token if you want Machine B to self-enroll while Machine A is offline):

```bash
arlog key export-recovery --wrap-passphrase "<strong-passphrase>"
# Optional (only if Machine A will be offline when setting up Machine B):
arlog key export-root --wrap-passphrase "<strong-passphrase>"
```

#### 4. On Machine B (e.g., Home Laptop) — Join & Sync

If Machine B does not have `~/.config/arlog/keystore/device.json` yet, create its device identity once in a temp directory so it does not mint a separate workspace ID inside your repo:

```bash
mkdir -p /tmp/arlog-dev-init && cd /tmp/arlog-dev-init
arlog init --no-mcp-json
arlog machine init --id laptop --name "Home Laptop"
arlog machine list            # Copy the 43-char pubkey=<LAPTOP_PUBKEY>
cd ~ && rm -rf /tmp/arlog-dev-init
```

Save the global relay default on Machine B once:

```bash
arlog sync remote set --global --relay http://<RELAY_HOST>:8787 --disable-git-fallback
```

Enroll Machine B on the relay (either from **Machine A** with `arlog machine trust --id laptop --pubkey <LAPTOP_PUBKEY>` + `arlog machine enroll --id laptop`, **or** from Machine B after `arlog key import-root` with `--workspace-id <WORKSPACE_ID> --admin-seq 2`).

Then on **Machine B** inside your cloned project:

```bash
cd /path/to/your/project
arlog init --preset rust
arlog key import-recovery --token "arlog-rec-v2p:..." --passphrase "<strong-passphrase>"
arlog sync pull --workspace-id "<WORKSPACE_ID>"
arlog machine init --id laptop --name "Home Laptop"
arlog sync push
```

*(If Machine B self-enrolled while Machine A was offline, run `arlog machine trust --id laptop --pubkey <LAPTOP_PUBKEY>` once on Machine A before Machine A's next pull.)*

#### 5. Daily Live Sync

Keep the foreground watcher running in a terminal tab / `tmux` pane on each active machine (uses your saved default relay or `ARLOG_RELAY`, or pass `--relay http://<RELAY_HOST>:8787` explicitly):

```bash
arlog sync watch
```

> **Precedence & safety (`v2.3.1`):** `sync push`, `pull`, `status`, `watch`, and `machine enroll` resolve their target in order: CLI `--relay`/`--remote` > `ARLOG_RELAY` > workspace default > global default > legacy Git `origin` (blocked when `--disable-git-fallback` is set). `arlog machine revoke` intentionally never inherits a default relay—pass `--relay <URL>` explicitly to revoke on a relay.

### Option B: Daemonless Git Orphan Refs (`refs/arlog/*`) or Offline Bundles

No server required—sync directly over your existing Git remote:

```bash
# Machine A
arlog machine init --id desktop --name "Main Desktop"
arlog key export-recovery --wrap-passphrase "<strong-passphrase>"
arlog sync push

# Machine B (after git clone)
arlog init --preset rust
arlog key import-recovery --token "arlog-rec-v2p:..." --passphrase "<strong-passphrase>"
arlog sync pull                 # Auto-discovers workspace, decrypts, verifies & imports
arlog machine init --id laptop --name "Travel Laptop"
arlog sync push
```

Trust `laptop`'s public key on Machine A (`arlog machine trust --id laptop --pubkey <PUBKEY>`) and sync anytime with `arlog sync push` / `pull` / `status` (or air-gapped files via `arlog sync export --out <FILE>` / `arlog sync import --in <FILE>`).

> **Migrating from Option B (Git) to Option A (Relay) later:** Keep your existing `workspace_id`, E2EE key, and trusted machines—just run `arlog key init-root --json` on Machine A, `arlog serve bootstrap` on your relay host, and `arlog machine enroll --relay <URL> --id <ID>` for each already-trusted machine (pubkeys are read automatically from `.arlog/machines.json`). Your VPS relay carries the full continuous history going forward, while old `refs/arlog/*` on GitHub stop receiving updates (delete them anytime via `git push origin --delete refs/arlog/<WORKSPACE_ID>/machines/<MACHINE_ID>`).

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

All workspace commands accept global `--workspace <PATH>`, `--branch <NAME>`, and `--tz <OFFSET>` overrides (e.g. `--tz +07:00`, `ARLOG_TZ=+07:00`, or `"display_tz"` in `.arlog/config.json`; storage always remains canonical UTC `Z`).

| Command | Example | Description |
| :--- | :--- | :--- |
| `init` | `arlog init --preset rust` | Initialize `.arlog/`, safely merge `.mcp.json`, optionally apply preset & seal policy |
| `policy` | `arlog policy seal` / `arlog policy status --json` | Manage and inspect the out-of-workspace Tier-2 `.arlog/config.json` BLAKE3 policy seal |
| `machine` | `arlog machine enroll --id laptop` | Manage per-machine Ed25519 identity, `.arlog/machines.json` & relay enrollment (`init`, `list`, `trust`, `enroll`, `revoke`; `enroll` inherits default relay, `revoke` keeps `--relay` explicit) |
| `key` | `arlog key init-root` / `export-recovery` | Manage workspace E2EE recovery & relay root authority tokens (`export-recovery`, `import-recovery`, `init-root`, `export-root`, `import-root`) |
| `sync` | `arlog sync remote set --global --relay <URL>` / `arlog sync watch` | Remembered default targets (`remote set|show|clear`, `-u`/`--set-default`, `ARLOG_RELAY`, `--disable-git-fallback`) and E2EE sync via relay, Git refs (`push`, `pull`, `status`, `watch`), or portable bundles (`export`, `import`) |
| `serve` | `arlog serve run --data-dir ~/.arlog/relay` | Bootstrap, inspect, and run the zero-knowledge HTTP/1.1 + SSE live sync relay (`bootstrap`, `run`, `status`) |
| `allowlist` | `arlog allowlist add cargo --prefix test` | Atomically `list`, `add` (`--replace`, `--timeout`), or `remove` local allowlist rules |
| `session` | `arlog session new --carry-open` | Start a fresh genesis-anchored `YYYY-MM-DD-NNN` session with `parent_session` lineage |
| `skill` | `arlog skill install --gemini --force` | `print` or `install` the bundled `arlog-ops` skill (`--project`, `--claude`, `--codex`, `--gemini`, `--dir`, `--force`) |
| `claim` | `arlog claim t1 --reclaim --reason "switched host"` | Claim, `--release`, or audited `--reclaim` a task on the active branch (Tier 2) |
| `goal` | `arlog goal "Ship v2.1"` / `arlog goal --clear` | Set or clear the active branch goal |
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
- `1`: Runtime, I/O, lock timeout, allowlist denial, stale proof, required suite incomplete (`REQUIRED_SUITE_INCOMPLETE`), claim violation, git unavailable, sync remote/transport/timeout error, read-only mode denial, or domain error
- `2`: CLI argument, usage, or validation error (including ambiguous `approve --task`)
- `3`: Integrity or verification failure (`verify` mismatch, corrupt ledger, halted branch, Ed25519 signature failure, policy seal mismatch `CONFIG_SEAL_MISMATCH`, E2EE decrypt/tamper failure, or `Proof(RED)` without `--allow-red`)

## Storage Layout

```text
~/.config/arlog/                      # External workstation Tier-2 state (0700/0600, NEVER inside repo or .arlog/)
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

`arlog` follows **Hexagonal Architecture** (`src/core/` has zero OS/filesystem/process/network dependencies, statically wired to `src/adapters/` in `src/main.rs`). See [`docs/BLUEPRINT.md`](docs/BLUEPRINT.md) and [`docs/adr/`](docs/adr/) (including [`ADR-0008`](docs/adr/0008-v2-cross-machine-architecture.md) and [`ADR-0009`](docs/adr/0009-v2-1-zero-knowledge-relay-architecture.md)) for architecture and ADRs.

Run the full quality gate (formatting, strict Clippy, unit/integration/concurrency tests):

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-targets --locked
```
