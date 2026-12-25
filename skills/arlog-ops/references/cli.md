# arlog CLI Reference (Fallback & Tier-2 Human Operations — v2.4)

Companion reference to `skills/arlog-ops/SKILL.md`. Print directly via
`arlog skill print --cli-ref`.

## Global Flags

Supported on workspace commands:
- `--workspace <PATH>`: Override workspace root (otherwise searches upward up to 64 levels for `.arlog/`).
- `--branch <NAME>`: Target branch (`<= 64` B, `[A-Za-z0-9._-]`, no leading `.`/`-`, no trailing `.`, no `..`).
- `--session <ID>`: Strictly read-only target historical/archived session (resolves `.arlog/sessions/<ID>` then `.arlog/archive/<ID>`). Allowed only on `status` (without `--write-session-md`), `report` (without `--write`), `tail` (without `--follow`), `stats`, `audit` (ledger-only; skips live Git/env/seal probes), `show`, `proof-detail`, `verify`, `replay`, and `branch list`.
- `--tz <OFFSET>`: Display timezone (`UTC`, `Z`, or `±HH:MM` in `-12:00..=+14:00`; overrides `ARLOG_TZ` and `.arlog/config.json` `display_tz`).

Restrictions: `--branch` and `--tz` are rejected on `init`, `suite`, `policy`, `update`, `skill`, `machine`, `key`, `sync`, and `serve`; `--workspace` is rejected on `update`, `serve`, `skill print`, and `skill install` unless `--project` is passed; `--branch` is rejected on `allowlist`, `branch list`, and `session list|archive|prune`.

## Read, Audit & Proof Commands (Safe for CLI Fallback)

Note: There are **no** CLI subcommands for Tier-1 event appends (`rationale`,
`tool_call`, `file_diff`, `state_update`) or `HumanRequest` submissions—use MCP
tools for those.

- `arlog status [--task <TASK> [--max-bytes <512..=8192>]] [--handoff [--tail <0..=100>]] [--all] [--json]`
  - `--task <TASK>`: Compact task-scoped YAML handoff (default `2048` B) or JSON `TaskContextPacket` with `--json` (active goal, claim holder with machine provenance, pointers, gates/alerts, latest proof/rationale, active decisions).
  - `--all`: Show archived completed and cancelled tasks in dashboard mode.
- `arlog report [--write|-w] [--stdout] [--summary|--no-proof-output|--expand-proofs]`
  - Visible alias: `arlog md`. Folds `GREEN` proof output in `<details>` by default.
- `arlog tail [-n|--limit <1..=1000>] [--since-seq <SEQ>] [--type <KIND>...] [--task <TASK>] [--actor <ACTOR>] [--stage <RED|GREEN>] [-f|--follow] [--poll-ms <50..=5000>] [--json | --csv]`
  - `--csv` enforces RFC-4180 escaping and OWASP formula-injection neutralization.
- `arlog stats [--json]`
  - Read-only event/byte breakdown, task & proof health, stale open tasks, handoff budget meter, and `session.md` freshness.
- `arlog audit [--task <TASK>] [--since-seq <SEQ>] [--max-chars <512..=16384>] [--format <text|json> | --json] [--fail-on <critical|high|medium|low>]`
  - Runs inline BLAKE3/attestation verification + 33-rule audit engine; always prints digest before exiting (`3` on `!integrity_ok`, `1` on `--fail-on` threshold breach, `0` otherwise). With `--session <ID>`, runs deterministic ledger-only audit (skipping live working-tree probes).
- `arlog show <SEQ> [--offset <N>] [--max-bytes <1..=16384>] [--json | --raw]`
  - Inspects any single event (metadata, payload, display TZ). For `Proof` events, renders full provenance, `env_passed_keys`, `hint`, and bounded UTF-8 slicing (`--offset`/`--max-bytes`/`--raw` rejected on non-proof events).
- `arlog proof-detail <SEQ> [--offset <N>] [--max-bytes <1..=16384>] [--json | --raw]`
  - Proof-only CLI parity with MCP `arlog_get_proof_detail` (rejects non-proof events with exit `2`; `--raw` emits exact captured UTF-8 slice verbatim).
- `arlog verify`
  - Verifies BLAKE3 hash chain from `GENESIS` to tip plus Ed25519 event attestations when `.arlog/machines.json` is present.
- `arlog replay --at <SEQ> [--json]`
  - Deterministically reconstructs branch state at `SEQ`.
- `arlog branch list [--json]`
  - Lists branches in the active session (or `--session <ID>`) with default marker, fork origin, tip seq, open tasks/gates, and halted/corrupt status.
- `arlog prove --task <TASK> [--allow-red] (--suite <NAME> | -- <PROGRAM> [ARGS...])`
  - Executes allowlisted binary/suite directly (zero shell) with `GitStateBinding` and `EnvFingerprint`.
- `arlog skill print [--cli-ref]`
  - Prints bundled slim `SKILL.md` (or this CLI reference with `--cli-ref`).

## Tier-2 `HumanCli` & Admin Commands (Human-Initiated)

- `arlog init [--no-mcp-json] [--mcp-bin <BIN>] [--preset <rust|node|pnpm|yarn|bun|go|python|python-uv>]`
  - Presets populate narrow `allowlist`, `proof_suites.default`, `required_completion_suite: "default"`, and stack `proof_env.passthrough` extras in machine-local `.arlog/config.json`.
- `arlog allowlist list [--json]`
- `arlog allowlist add <PROGRAM> (--prefix <P>... | --allow-any-args) [--timeout <SECS>] [--replace]`
- `arlog allowlist remove <PROGRAM>`
- `arlog suite list [--json]` / `arlog suite show <NAME> [--json]`
- `arlog suite add <NAME> [--timeout <1..=3600>] [--replace] -- <PROGRAM> [ARGS...]`
  - Appends (or replaces) an allowlisted, non-denied step under exclusive lock + auto-seal.
- `arlog suite remove <NAME> [--clear-required]`
  - Fails closed if `<NAME>` is the active `required_completion_suite` unless `--clear-required` is set.
- `arlog policy show [--json]`
  - Read-only view of active workspace policy fields and seal status.
- `arlog policy set [--required-suite <N>|--clear-required-suite] [--suite-only <BOOL>] [--require-git-binding <BOOL>] [--require-local-env-proof <BOOL>] [--allow-cross-task-proof-reuse <BOOL>] [--git-untracked-policy <include-content|names-only|ignore>|--clear-git-untracked-policy] [--proof-env-mode <scrub|inherit>] [--display-tz <TZ>|--clear-display-tz] [--green-output-max-bytes <0|256..=16384>|--clear-green-output-max-bytes] [--lock-timeout-secs <1..=60>]`
- `arlog policy env <add-passthrough|remove-passthrough|add-deny|remove-deny> <VALUE>`
- `arlog policy denied-args <add|remove> <PATTERN>` / `arlog policy watched-paths <add|remove> <PATH>`
- `arlog policy seal [--json]`
  - Validates `.arlog/config.json` and writes its BLAKE3 digest to the out-of-workspace Tier-2 policy store (`$ARLOG_POLICY_DIR`, `$XDG_CONFIG_HOME/arlog/policies`, `%APPDATA%\arlog\policies` on Windows, or `~/.config/arlog/policies/` on Unix). Auto-updated by `init`, `allowlist`, `suite`, and `policy` mutations.
- `arlog policy status [--json]`
  - Inspects policy seal status (`sealed`, `unsealed`, `mismatch`, `invalid_seal`); exits `3` on tamper/invalid seal.
- `arlog session new [--carry-open] [--actor <ACTOR>]`
  - Carries over active goal, non-waiver Tier-2 decisions, and open tasks (preserving context pointers without stale claims).
- `arlog session list [--archived | --all] [--json]`
  - Lists live (`.arlog/sessions/`) and/or archived (`.arlog/archive/`) sessions with `HEAD` marker, parent lineage, branch/event/task/gate summary, health (`ok`, `halted`, `corrupt`), size, and `N / 1,024` live sync capacity.
- `arlog session archive (<ID>... | --keep-last <1..=4096> | --before <YYYY-MM-DD>) [--dry-run] [--force] [--json]`
  - Atomically moves closed historical sessions from `.arlog/sessions/` to `.arlog/archive/` (excluded from sync and the `1,024` sync cap; readable via `--session <ID>`). Never archives active `HEAD` or overwrites existing archives; halted/open/corrupt require `--force`.
- `arlog session prune [--archived] (<ID>... | --keep-last <N> | --before <YYYY-MM-DD>) [--dry-run] [--force] [--json]`
  - Permanently deletes selected non-active historical sessions from `.arlog/sessions/` (`--keep-last 1..=4096`) or `.arlog/archive/` (`--archived`, `--keep-last 0..=4096`). Never prunes `HEAD`; halted/open/corrupt require `--force`.
- `arlog claim <TASK> [--release | --reclaim --reason "<TEXT>"] [--actor <ACTOR>]`
- `arlog goal ("<TEXT>" | --clear)`
- `arlog decide [--req <ID>] [--task <TASK>] --decision "<TEXT>" --rationale "<TEXT>" [--waive-proof [--waiver-kind <standard|non-code>]] [--actor <ACTOR>]`
- `arlog approve (--req <ID> | --task <TASK>) [--rationale "<TEXT>"] [--actor <ACTOR>]`
  - Resolves pending blocking human gates.
- `arlog revoke --seq <SEQ> --reason "<TEXT>" [--actor <ACTOR>]`
- `arlog fork --at <SEQ> --name <BRANCH>`
- `arlog unhalt --reason "<TEXT>" [--actor <ACTOR>]`
- `arlog mcp [--read-only] [--default-actor <NAME>] [--model-id <NAME>]`
  - Offline stdio JSON-RPC 2.0 server (`stdout` strictly frames; diagnostics to `stderr` only).
  - `--read-only` exposes only the 6 read/audit tools and rejects all mutations (conflicts with `--default-actor`, `--model-id`).
  - Default actor precedence: per-call `actor` > `--default-actor` > `ARLOG_ACTOR` > `initialize.clientInfo.name` > `"agent-mcp"`.
  - Default model ID precedence: per-call `model_id` > `--model-id` > `ARLOG_MODEL_ID` > omitted.
- `arlog skill install (--dir <PATH> | --project | --claude | --codex | --gemini) [--force]`
  - Atomically installs both `arlog-ops/SKILL.md` and `arlog-ops/references/cli.md` with symlink rejection.
- `arlog update [--version <TAG>] [--check] [--force] [--install-dir <DIR>]`
  - Cross-platform (Linux/macOS/Windows) SHA-256 verified CLI self-update (rejects `--workspace`/`--branch`/`--session`/`--tz`).

## Cross-Machine Identity, Keys & E2EE Sync (Tier-2 `HumanCli` Only)

Keys live strictly outside `.arlog/` and the repository (`$ARLOG_KEYSTORE_DIR`, `$XDG_CONFIG_HOME/arlog/keystore`, `%APPDATA%\arlog\keystore` on Windows, or `~/.config/arlog/keystore` on Unix; `0600` permissions). `.arlog/config.json` is strictly machine-local and is never exported or overwritten by sync.

Passphrase inputs (all mutually exclusive per role; at most one `--*-stdin` per command; files/stdin `<= 4 KiB`, owner-only `0600`/`0400` non-symlink on Unix; env vars fall back when CLI flags are omitted):
- Primary unlock/key passphrase: `--passphrase <P>` | `--passphrase-file <PATH>` | `--passphrase-stdin` | `ARLOG_PASSPHRASE`
- Recovery/root export wrap passphrase: `--wrap-passphrase <WP>` | `--wrap-passphrase-file <PATH>` | `--wrap-passphrase-stdin` | `ARLOG_WRAP_PASSPHRASE`
- Recovery/root import local-lock passphrase: `--lock-passphrase <LP>` | `--lock-passphrase-file <PATH>` | `--lock-passphrase-stdin` | `ARLOG_LOCK_PASSPHRASE`

- `arlog machine init [--id <ID>] [--name <LABEL>] [--passphrase <P>|--passphrase-file <F>|--passphrase-stdin]`
  - Creates/reuses external Ed25519 device key + workspace E2EE key and enrolls this workstation in `.arlog/machines.json` (max `32` machines).
- `arlog machine list [--json]`
- `arlog machine trust --id <ID> --pubkey <43-CHAR-B64URL> [--name <LABEL>]`
- `arlog machine enroll [--relay <URL>] --id <ID> [--pubkey <B64URL>] [--name <LABEL>] [--workspace-id <ULID>] [--passphrase* ] [--admin-seq <N>] [--timeout <1..=60>] [--json]`
  - Enrolls a machine public key on a zero-knowledge relay under workspace root Ed25519 authority (inherits `ARLOG_RELAY` or saved default relay when `--relay` is omitted).
- `arlog machine revoke --id <ID> --reason "<TEXT>" [--relay <URL> [--relay-only] [--workspace-id <ULID>] [--passphrase* ] [--admin-seq <N>] [--timeout <1..=60>]] [--json]`
  - Monotonic revocation: when `--relay` is passed, revokes on the relay first (evicting live SSE) before updating `.arlog/machines.json` unless `--relay-only`.
- `arlog key export-recovery [--passphrase* ] [--wrap-passphrase* ]`
  - Emits checksummed `arlog-rec-v2:...` (or Argon2id-wrapped `arlog-rec-v2p:...`) recovery token.
- `arlog key import-recovery (--token <TOK> | --token-file <PATH>) [--passphrase* ] [--lock-passphrase* ]`
- `arlog key init-root [--passphrase* ] [--json]`
  - Creates/inspects the dedicated workspace root Ed25519 authority keypair (`<keystore>/roots/<ws>.json`) used strictly for relay admin mutations.
- `arlog key export-root [--passphrase* ] [--wrap-passphrase* ]`
  - Emits checksummed `arlog-root-v2:...` (or Argon2id-wrapped `arlog-root-v2p:...`) root authority token.
- `arlog key import-root (--token <TOK> | --token-file <PATH>) [--passphrase* ] [--lock-passphrase* ]`
- `arlog sync remote set (--relay <URL> | --remote <NAME>) [--global] [--disable-git-fallback | --allow-git-fallback] [--json]`
  - Saves a remembered default sync target (or Git fallback guard) in out-of-workspace `<keystore>/sync_remotes.json` (`0600`, `<= 256` workspaces, `<= 128 KiB`). Precedence: CLI `--relay`/`--remote` > `ARLOG_RELAY` > workspace default > global default > legacy Git `origin` (unless `disable_git_fallback` is set). Corrupt config or invalid `ARLOG_RELAY` always fails closed.
- `arlog sync remote show [--json]`
  - Inspects the effective resolved target, source (`env_var`, `workspace_default`, `global_default`, `legacy_git_origin`, `not_configured`), and saved workspace/global settings (works outside a workspace).
- `arlog sync remote clear [--global | --all-workspaces] [--json]`
  - Clears the current workspace override, the machine-global default (`--global`), or all saved workspace entries (`--all-workspaces`).
- `arlog sync push [--remote <NAME> | --relay <URL>] [-u|--set-default] [--passphrase* ] [--timeout <1..=60>] [--json]`
  - Seals signed E2EE `ARLOGBN2` snapshot (`<= 64 MiB`) and pushes to the resolved relay or Git orphan ref `refs/arlog/<ws>/machines/<machine_id>`. `-u`/`--set-default` saves the explicit target as the workspace default only after push succeeds.
- `arlog sync pull [--remote <NAME> | --relay <URL>] [-u|--set-default] [--machine <ID>] [--workspace-id <ULID>] [--passphrase* ] [--timeout <1..=60>] [--dry-run] [--json]`
  - Fetches, cryptographically verifies, decrypts, and atomically applies peer snapshots (fast-forward linear chains; deterministic `<= 64 B` auto-fork on offline divergence). `-u`/`--set-default` conflicts with `--dry-run` and saves only after pull succeeds.
- `arlog sync status [--remote <NAME> | --relay <URL>] [--workspace-id <ULID>] [--timeout <1..=60>] [--offline] [--json]`
  - Read-only inspection of local tracking refs vs. resolved remote `refs/arlog/*` or relay slots (redacts URL credentials).
- `arlog sync watch [--relay <URL>] [--passphrase* ] [--timeout <1..=60>] [--fallback-secs <5..=300>] [--json]`
  - Foreground live watcher (inherits `ARLOG_RELAY` or saved default relay when `--relay` is omitted): `250ms` stat-only `.arlog/` poller (`2s` quiet / `10s` max debounce), live SSE pull + `30s` fallback poll + exponential reconnect backoff, per-peer quarantine on untrusted/revoked/tampered snapshots, and once-at-startup passphrase unlock (`Zeroizing` cleanup).
- `arlog sync export --out <PATH> [--passphrase* ] [--json]`
  - Exports portable E2EE `ARLOGBN2` bundle file for air-gapped / non-Git transfer.
- `arlog sync import --in <PATH> [--passphrase* ] [--dry-run] [--json]`
  - Verifies, decrypts, plans, and atomically imports a portable E2EE bundle file.

## Zero-Knowledge Live Sync Relay (`arlog serve` — Private Network Only)

- `arlog serve bootstrap --data-dir <DIR> --workspace-id <ULID> --root-pubkey <43-CHAR-B64URL> [--quota-bytes <N>] [--json]`
  - One-time local bootstrap of a workspace and its pinned root Ed25519 public key on the relay host.
- `arlog serve run --data-dir <DIR> [--bind <IP:PORT>] [--quota-bytes <N>] [--timeout <1..=60>]`
  - Runs the zero-knowledge HTTP/1.1 + SSE relay (default `127.0.0.1:8787`, `2 GiB` quota, `<= 32` conns / `<= 24` SSE, `<= 64 MiB` snapshots). Front with LAN/Tailscale/WireGuard/SSH tunnel.
- `arlog serve status --data-dir <DIR> [--quota-bytes <N>] [--json]`
  - Read-only relay storage and workspace telemetry.

## Exit Codes

- `0`: Success (`Proof(GREEN)`, `prove --allow-red` on `RED`, clean pipe/EOF).
- `1`: Runtime, I/O, lock timeout, allowlist denial, stale proof, required suite incomplete (`REQUIRED_SUITE_INCOMPLETE`), claim violation, workspace git unavailable, sync transport/timeout, or domain error.
- `2`: CLI usage, validation error, or ambiguous `approve --task`.
- `3`: Integrity failure (`verify` mismatch, corrupt ledger, halted branch, signature verification failure, policy seal mismatch `CONFIG_SEAL_MISMATCH`, sync crypto/tamper failure) or `Proof(RED)` without `--allow-red`.
