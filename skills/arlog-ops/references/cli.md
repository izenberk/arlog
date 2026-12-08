# arlog CLI Reference (Fallback & Tier-2 Human Operations)

Companion reference to `skills/arlog-ops/SKILL.md`. Print directly via
`arlog skill print --cli-ref`.

## Global Flags

Supported on workspace commands:
- `--workspace <PATH>`: Override workspace root (otherwise searches upward up to 64 levels for `.arlog/`).
- `--branch <NAME>`: Target branch (`<= 64` B, `[A-Za-z0-9._-]`, no leading `.`/`-`, no trailing `.`, no `..`).
- `--tz <OFFSET>`: Display timezone (`UTC`, `Z`, or `±HH:MM` in `-12:00..=+14:00`; overrides `ARLOG_TZ` and `.arlog/config.json` `display_tz`).

Restrictions: `--branch` and `--tz` are rejected on `init`, `update`, and `skill`; `--branch` is rejected on `allowlist`, `mode set`, and `mode mcp-config`.

## Read, Audit & Proof Commands (Safe for CLI Fallback)

Note: There are **no** CLI subcommands for Tier-1 event appends (`rationale`,
`tool_call`, `file_diff`, `state_update`) or `HumanRequest` submissions—use MCP
tools for those.

- `arlog status [--task <TASK> [--max-bytes <512..=8192>]] [--handoff [--tail <0..=100>]] [--all] [--json]`
  - `--task <TASK>`: Compact task-scoped YAML handoff (default `2048` B) or JSON `TaskContextPacket` with `--json` (includes mode, phase, audit rounds, latest audit verdict, and lineage).
  - `--all`: Show archived completed and cancelled tasks in dashboard mode.
- `arlog report [--write|-w] [--stdout] [--summary|--no-proof-output|--expand-proofs]`
  - Visible alias: `arlog md`. Folds `GREEN` proof output in `<details>` by default; displays mode, autonomous grant, governance phases, and lineage.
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
- `arlog mode show [--json]`
  - Shows workspace orchestration mode, `max_audit_rounds`, `autonomous_max_tasks`, and active branch autonomous run grant.
- `arlog mode set <human_manual|master_supervised|master_autonomous> [--max-audit-rounds <1..=10>] [--autonomous-max-tasks <1..=20>] [--actor <ACTOR>] [--rationale "<TEXT>"]`
  - Records a hash-chained Tier-2 `HumanDecision` mode-change anchor on the active branch (fails closed if halted) and atomically updates `.arlog/config.json` (workspace-wide; rejects `--branch`).
- `arlog mode grant --tasks <1..=20> [--rationale "<TEXT>"] [--actor <ACTOR>]`
  - Records a hash-chained Tier-2 `HumanDecision` pre-approving up to `<N>` tasks (`feature` + `chore`) in `master_autonomous` mode on the active branch.
- `arlog mode revoke-grant [--reason "<TEXT>"] [--actor <ACTOR>]`
  - Supersedes/revokes the active autonomous run grant on the target branch.
- `arlog mode mcp-config [--binary <PATH>] [--orchestrator-model <ID>] [--architect-model <ID>] [--implementer-model <ID>] [--auditor-model <ID>]`
  - Prints a ready-to-paste multi-role `.mcp.json` snippet (`arlog-orchestrator`, `arlog-architect`, `arlog-implementer`, `arlog-auditor`) to `stdout` without modifying files on disk.
- `arlog allowlist list [--json]`
- `arlog allowlist add <PROGRAM> (--prefix <P>... | --allow-any-args) [--timeout <SECS>] [--replace]`
- `arlog allowlist remove <PROGRAM>`
- `arlog session new [--carry-open] [--actor <ACTOR>]`
  - Carries over active goal, non-waiver/non-grant Tier-2 decisions, and open tasks (preserving `task_class`, `step_contract`, and context pointers without stale claims or old grants).
- `arlog claim <TASK> [--release | --reclaim --reason "<TEXT>"] [--actor <ACTOR>]`
- `arlog goal ("<TEXT>" | --clear)`
- `arlog decide [--req <ID>] [--task <TASK>] --decision "<TEXT>" --rationale "<TEXT>" [--waive-proof] [--actor <ACTOR>]`
- `arlog approve (--req <ID> | --task <TASK>) [--rationale "<TEXT>"] [--actor <ACTOR>]`
  - Resolves pending blocking human gates (including `master_supervised` spec-lock gates and audit circuit-breaker `ESCALATE` gates, resetting the remediation window on circuit-breaker approval).
- `arlog revoke --seq <SEQ> --reason "<TEXT>" [--actor <ACTOR>]`
- `arlog fork --at <SEQ> --name <BRANCH>`
- `arlog unhalt --reason "<TEXT>" [--actor <ACTOR>]`
- `arlog mcp [--read-only | --role <orchestrator|architect|implementer|auditor>] [--default-actor <NAME>] [--model-id <NAME>]`
  - Stdio JSON-RPC 2.0 server (`stdout` strictly frames; diagnostics to `stderr` only).
  - `--read-only` exposes only the 6 read/audit tools and rejects all mutations (conflicts with `--role`, `--default-actor`, `--model-id`).
  - `--role` (overrides `ARLOG_ROLE`) enforces process-level least privilege; `--role auditor` advertises the 6 read tools + dedicated `arlog_submit_audit_verdict` (7 tools total; legacy verdict-only `arlog_append_event` remains accepted).
  - Default actor precedence: per-call `actor` > `--default-actor` > `ARLOG_ACTOR` > `initialize.clientInfo.name` > `"agent-mcp"`.
  - Default model ID precedence: per-call `model_id` > `--model-id` > `ARLOG_MODEL_ID` > omitted.
- `arlog skill install (--dir <PATH> | --project | --claude | --codex | --gemini) [--force]`
  - Atomically installs both `arlog-ops/SKILL.md` and `arlog-ops/references/cli.md` with symlink rejection.
- `arlog update [--version <TAG>] [--check] [--force] [--install-dir <DIR>]`
  - Checksum-verified CLI self-update (rejects `--workspace`/`--branch`/`--tz`).

## Exit Codes

- `0`: Success (`Proof(GREEN)`, `prove --allow-red` on `RED`, clean pipe/EOF).
- `1`: Runtime, I/O, lock timeout, allowlist denial, stale proof, claim/step-contract/role/budget violation, workspace git unavailable, or domain error.
- `2`: CLI usage, validation error, or ambiguous `approve --task`.
- `3`: Integrity failure (`verify` mismatch, corrupt ledger, halted branch) or `Proof(RED)` without `--allow-red`.
