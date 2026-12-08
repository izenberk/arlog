# arlog CLI Reference (Fallback & Tier-2 Human Operations)

Companion reference to `skills/arlog-ops/SKILL.md`. Print directly via
`arlog skill print --cli-ref`.

## Global Flags

Supported on workspace commands:
- `--workspace <PATH>`: Override workspace root (otherwise searches upward up to 64 levels for `.arlog/`).
- `--branch <NAME>`: Target branch (`<= 64` B, `[A-Za-z0-9._-]`, no leading `.`/`-`, no trailing `.`, no `..`).
- `--tz <OFFSET>`: Display timezone (`UTC`, `Z`, or `±HH:MM` in `-12:00..=+14:00`; overrides `ARLOG_TZ` and `.arlog/config.json` `display_tz`).

Restrictions: `--branch` and `--tz` are rejected on `init`, `update`, and `skill`; `--branch` is rejected on `allowlist`.

## Read, Audit & Proof Commands (Safe for CLI Fallback)

Note: There are **no** CLI subcommands for Tier-1 event appends (`rationale`,
`tool_call`, `file_diff`, `state_update`) or `HumanRequest` submissions—use MCP
tools for those.

- `arlog status [--task <TASK> [--max-bytes <512..=8192>]] [--handoff [--tail <0..=100>]] [--all] [--json]`
  - `--task <TASK>`: Compact task-scoped YAML handoff (default `2048` B) or JSON `TaskContextPacket` with `--json` (active goal, claim holder, pointers, gates/alerts, latest proof/rationale, active decisions).
  - `--all`: Show archived completed and cancelled tasks in dashboard mode.
- `arlog report [--write|-w] [--stdout] [--summary|--no-proof-output|--expand-proofs]`
  - Visible alias: `arlog md`. Folds `GREEN` proof output in `<details>` by default.
- `arlog tail [-n|--limit <1..=1000>] [--since-seq <SEQ>] [--type <KIND>...] [--task <TASK>] [--actor <ACTOR>] [--stage <RED|GREEN>] [-f|--follow] [--poll-ms <50..=5000>] [--json | --csv]`
  - `--csv` enforces RFC-4180 escaping and OWASP formula-injection neutralization.
- `arlog stats [--json]`
  - Read-only event/byte breakdown, task & proof health, stale open tasks, handoff budget meter, and `session.md` freshness.
- `arlog verify`
  - Verifies BLAKE3 cryptographic hash chain from `GENESIS` to tip.
- `arlog replay --at <SEQ> [--json]`
  - Deterministically reconstructs branch state at `SEQ`.
- `arlog prove --task <TASK> [--allow-red] (--suite <NAME> | -- <PROGRAM> [ARGS...])`
  - Executes allowlisted binary/suite directly (zero shell) with `GitStateBinding`.
- `arlog skill print [--cli-ref]`
  - Prints bundled slim `SKILL.md` (or this CLI reference with `--cli-ref`).

## Tier-2 `HumanCli` & Admin Commands (Human-Initiated)

- `arlog init [--no-mcp-json] [--mcp-bin <BIN>] [--preset <rust|node|go|python>]`
- `arlog allowlist list [--json]`
- `arlog allowlist add <PROGRAM> (--prefix <P>... | --allow-any-args) [--timeout <SECS>] [--replace]`
- `arlog allowlist remove <PROGRAM>`
- `arlog session new [--carry-open] [--actor <ACTOR>]`
  - Carries over active goal, non-waiver Tier-2 decisions, and open tasks (preserving context pointers without stale claims).
- `arlog claim <TASK> [--release | --reclaim --reason "<TEXT>"] [--actor <ACTOR>]`
- `arlog goal ("<TEXT>" | --clear)`
- `arlog decide [--req <ID>] [--task <TASK>] --decision "<TEXT>" --rationale "<TEXT>" [--waive-proof] [--actor <ACTOR>]`
- `arlog approve (--req <ID> | --task <TASK>) [--rationale "<TEXT>"] [--actor <ACTOR>]`
  - Resolves pending blocking human gates.
- `arlog revoke --seq <SEQ> --reason "<TEXT>" [--actor <ACTOR>]`
- `arlog fork --at <SEQ> --name <BRANCH>`
- `arlog unhalt --reason "<TEXT>" [--actor <ACTOR>]`
- `arlog mcp [--read-only] [--default-actor <NAME>] [--model-id <NAME>]`
  - Stdio JSON-RPC 2.0 server (`stdout` strictly frames; diagnostics to `stderr` only).
  - `--read-only` exposes only the 6 read/audit tools and rejects all mutations (conflicts with `--default-actor`, `--model-id`).
  - Default actor precedence: per-call `actor` > `--default-actor` > `ARLOG_ACTOR` > `initialize.clientInfo.name` > `"agent-mcp"`.
  - Default model ID precedence: per-call `model_id` > `--model-id` > `ARLOG_MODEL_ID` > omitted.
- `arlog skill install (--dir <PATH> | --project | --claude | --codex | --gemini) [--force]`
  - Atomically installs both `arlog-ops/SKILL.md` and `arlog-ops/references/cli.md` with symlink rejection.
- `arlog update [--version <TAG>] [--check] [--force] [--install-dir <DIR>]`
  - Checksum-verified CLI self-update (rejects `--workspace`/`--branch`/`--tz`).

## Exit Codes

- `0`: Success (`Proof(GREEN)`, `prove --allow-red` on `RED`, clean pipe/EOF).
- `1`: Runtime, I/O, lock timeout, allowlist denial, stale proof, claim violation, workspace git unavailable, or domain error.
- `2`: CLI usage, validation error, or ambiguous `approve --task`.
- `3`: Integrity failure (`verify` mismatch, corrupt ledger, halted branch) or `Proof(RED)` without `--allow-red`.
