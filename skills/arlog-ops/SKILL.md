---
name: arlog-ops
description: >
  Single source of truth for interacting with an active `arlog` local-first
  execution ledger via MCP (default) or CLI fallback. Use to read handoff/branch
  state at session start, record major workflow transitions, milestone dev
  changes (`file_diff` / `artifacts`), and decisions, run OS-verified proofs or
  proof suites before task completion, handle git-bound stale-proof checks,
  escalate blocking human gates, and verify hash-chain integrity. Performs a
  silent pre-flight no-op in workspaces without an initialized `arlog` ledger.
---

# arlog Operations Adapter (v1.2)

Operate on an `arlog` execution ledger safely, concisely, and strictly within
Tier-1 (`AgentRecorded`) vs. Tier-2 (`HumanCli`) authority boundaries.

## Pre-Flight & Graceful No-Op (Mandatory First Step)

Before invoking any `arlog` MCP tool or CLI command:

1. Check whether `arlog_*` MCP tools are exposed in this session **or** whether
   `.arlog/HEAD` exists in the workspace root (or an ancestor directory within
   64 levels, matching `arlog` upward discovery).
2. If neither is present, **no-op silently**—emit zero errors, zero warnings,
   and zero unsolicited `arlog` prompts.
3. **Never** run `arlog init` without explicit user approval.
4. **Respect authority tiers:** Agents operate at Tier 1 (`AgentRecorded`). Do
   not run Tier-2 `HumanCli` mutating commands (`goal`, `decide`, `approve`,
   `revoke`, `fork`, `unhalt`, `allowlist`, `session new`) on behalf of a human
   unless explicitly directed; instead submit a human request or print the exact
   command for the user.
5. **Halt safety:** If `halted: true` (or exit code `3` on chain/integrity
   failure), stop all ledger mutations immediately and notify the user to
   inspect and remediate via `arlog unhalt --reason "<reason>"`.

## Transport Priority

1. **MCP-first (default):** Always use `arlog_*` MCP tools when available. MCP
   provides structured JSON I/O, avoids shell-escaping bugs, enforces strict
   schema validation, hot-reloads `.arlog/config.json` before every call, and
   returns structured `code` + `remediation` hints on errors.
2. **CLI fallback:** Use the `arlog` CLI only when MCP tools are unavailable in
   the active session or the user explicitly asks for terminal execution.
   - Note: There are **no** CLI subcommands for Tier-1 event appends
     (`rationale`, `tool_call`, `file_diff`, `state_update`) or `HumanRequest`
     submissions—do not invent flags or subcommands. In CLI-only mode, use
     `status`, `tail`, `verify`, `replay`, `report`, and `prove`.

## Signal-to-Noise Discipline & Development Process Logging

Record **meaningful state transitions and milestone-level development changes**
—never noisy micro-actions (individual file reads, greps, typo tweaks, or
unverified self-reported test chatter).

- **Spec-driven slices:** Log `IN_PROGRESS`, task-linked `rationale` for
  Brief/Spec/Red-Team milestones, **milestone `file_diff` entries** (one concise
  entry per logical module/component checkpoint showing what changed during
  development), OS-verified proofs/suite, and `COMPLETED` with `artifacts` list
  + `proof_set` (or `proof`) evidence.
- **Micro-iterations / polish fixes:** May go directly from `Proof(GREEN)` ->
  `COMPLETED` with concise `note` and `artifacts`.
- **Abandoned / pivoted tasks:** Transition stale `PENDING`/`IN_PROGRESS` tasks
  to `CANCELLED` with a mandatory explanatory `note` (and no `evidence`) rather
  than leaving them orphaned or faking `COMPLETED`.

| Lifecycle Point | MCP Action (Preferred) | CLI Fallback |
| :--- | :--- | :--- |
| **Session Start** | `arlog_get_state` (`format: "handoff"`) + `arlog_verify_chain` | `arlog status --handoff` + `arlog verify` |
| **Brief Frozen** (`req-analyzer`) | `arlog_append_event` (`type: "rationale"`, `task`) with brief path + settled trade-offs | — (note in summary) |
| **Spec Locked** (`jit-spec`) | `arlog_append_event` (`type: "rationale"`, `task`) with spec path + invariants; `state_update` (`IN_PROGRESS`) | — |
| **Milestone Dev Changes** (`spec-implement`) | `arlog_append_event` (`type: "file_diff"`, `task`, `path`, `added`, `removed`, `summary`) per logical module/sub-step checkpoint | — |
| **Key Trade-Off / Debug Pivot** | `arlog_append_event` (`type: "rationale"`, `task`) or `arlog_record_decision` (soft Tier-1 decision) | — |
| **Verification Evidence** | `arlog_run_proof_suite` (preferred when suite declared) or `arlog_run_proof` (`RED` repro for bug fixes -> `GREEN` fix) | `arlog prove --task <TASK> (--suite <NAME> \| -- <PROGRAM> [ARGS...]) [--allow-red]` |
| **Review Sign-Off** (`redteam-review`) | `arlog_append_event` (`type: "rationale"`, `task`) with verdict/remediations; re-run proofs after any fix | `arlog prove ...` if verifying |
| **Task Completion** | `arlog_append_event` (`type: "state_update"`, `status: "COMPLETED"`, `evidence` [`proof_set` or `proof`], `artifacts`, `note`) | — |
| **Task Cancellation** | `arlog_append_event` (`type: "state_update"`, `status: "CANCELLED"`, mandatory `note`, no `evidence`) | — |
| **Blocking Human Gate** | `arlog_request_human` (`AUTHORIZE` / `ESCALATE`), then pause for human CLI approval | Ask human to decide/approve |
| **Session End Handoff** | Final `state_update` + `arlog_verify_chain` + `arlog_get_state` (`format: "handoff"`) | `arlog verify` + `arlog status --handoff` (optional `arlog report --write`) |

## Verification Gate & Git-Bound Freshness (Non-Negotiable)

- Never claim an implementation or fix is complete until verification executes
  through the `arlog` verifier sandbox (`arlog_run_proof_suite`,
  `arlog_run_proof`, or `arlog prove`) and returns `stage: "GREEN"` with
  `verified_by_os: true`.
- Mark a task `COMPLETED` **only** by referencing the exact prior OS-verified
  proof sequence number(s):
  - Multi-command gate: `evidence: { "kind": "proof_set", "seqs": [<u64>, ...] }`
    (preferred whenever multiple proofs ran for the task).
  - Single-command gate: `evidence: { "kind": "proof", "seq": <u64> }`.
  - Tier-2 human override: `evidence: { "kind": "human_waiver", "decision_seq": <u64> }`.
- **Stale-Proof Guard (v1.2):** Every proof captures git workspace state (`HEAD`
  + `.gitignore`-aware BLAKE3 working-tree digest) both **before** and
  **after** execution. `COMPLETED` fails closed with `STALE_PROOF` if:
  1. Any tracked/untracked file (per `git_untracked_policy`) or `HEAD` changed
     after any referenced proof ran,
  2. The proof command itself mutated the workspace mid-run
     (`mutated_during_proof: true`), or
  3. The working-tree digest hit resource caps (`digest_truncated: true`).
  Finish **all** file edits (including red-team fixes and doc tweaks inside the
  repo) **before** running your final proof suite, or ask a human operator for a
  Tier-2 waiver (`arlog decide --task <TASK> --waive-proof ...`).
- Proof execution is **deny-by-default** via `.arlog/config.json` `allowlist` /
  `proof_suites` and forbids shell wrappers (`sh`, `bash`, `zsh`, `dash`, `ash`,
  `ksh`, `fish`, `csh`, `tcsh`, `cmd`, `cmd.exe`, `powershell`,
  `powershell.exe`, `pwsh`, `pwsh.exe`, `env`, `xargs`). Always invoke the
  target binary directly (e.g., `program: "cargo"`,
  `args: ["test", "--all-targets"]`). If blocked by allowlist, follow the MCP
  `remediation` hint and ask the user to update `.arlog/config.json` (e.g. via
  `arlog allowlist add <PROGRAM> --prefix <PREFIX>`).

## MCP Tool Reference (v1.2 — Tier 1 `AgentRecorded` & Read-Only Audit)

All tools reject unknown keys (`additionalProperties: false` /
`deny_unknown_fields`). Identifiers (`task`, `request_id`, `tool`, `actor`,
`model_id`, `suite`) must be non-empty, `<= 128` bytes, with no control
characters. Branch names must be `<= 64` bytes (`[A-Za-z0-9._-]`, no leading
`.`/`-`, no trailing `.`, no `..`). Max serialized event size: `65,536` bytes;
max proof output snippet: `16,384` bytes. Actionable errors return
`{ code, message, remediation }` (`remediation <= 256` bytes).

Default MCP actor precedence: explicit per-call `actor` > `arlog mcp --default-actor`
> `ARLOG_ACTOR` > MCP `initialize.clientInfo.name` > `"agent-mcp"`.
Default MCP `model_id` precedence: explicit per-call `model_id` > `arlog mcp --model-id`
> `ARLOG_MODEL_ID` > omitted.

1. **`arlog_get_state`**
   - Params: `branch?` (string), `format?` (`"handoff"` | `"json"`, default
     `"handoff"`), `tail_limit?` (int `0..=100`, default `10`).
   - Returns compact `<= 16 KiB` YAML handoff (default) or JSON `SessionState`.
2. **`arlog_get_recent_events`**
   - Params: `branch?` (string), `limit?` (int `1..=1000`, default `20`),
     `since_seq?` (int `>= 0`).
   - Returns `{ branch, count, events }`.
3. **`arlog_append_event`**
   - Params: `branch?` (string), `actor?` (string), `model_id?` (string),
     `type` (required: `"rationale"` | `"tool_call"` | `"file_diff"` |
     `"state_update"`), `payload` (required object matching `type`, strict
     `deny_unknown_fields`):
     - `rationale`: `{ task?: string, decision: string, reason: string }`
       - Linking `task` updates `TaskRecord.latest_rationale_seq`.
     - `tool_call`: `{ tool: string, summary: string, target?: string, cmd?: string, exit_code?: i32, err?: string }`
     - `file_diff`: `{ task?: string, path: string (1..=512 B), added: u32, removed: u32, summary: string }`
       - Linking `task` merges `path` into bounded deduplicated
         `TaskRecord.modified_files` (cap `64`).
     - `state_update`: `{ task: string, status: "PENDING" | "IN_PROGRESS" | "COMPLETED" | "BLOCKED" | "FAILED" | "CANCELLED", evidence?: { kind: "proof", seq: u64 } | { kind: "proof_set", seqs: u64[] (1..=32 unique) } | { kind: "human_waiver", decision_seq: u64 }, note?: string, artifacts?: string[] (<= 32 items, each 1..=512 B) }`
       - `evidence` is **required** when `status == "COMPLETED"` and **forbidden**
         for all other statuses (including `CANCELLED`); `seq` / `decision_seq`
         must be `>= 1` and reference prior events.
       - `CANCELLED` requires a non-empty `note` explaining why and is blocked
         if an unresolved blocking human gate targets the task.
       - `artifacts` merges into `TaskRecord.modified_files` (deduplicated, cap `64`).
4. **`arlog_run_proof`**
   - Params: `branch?` (string), `task` (required string), `program` (required
     string), `args?` (string array, max `64` items).
   - Executes allowlisted binary directly, captures pre-/post-execution
     `GitStateBinding`, and appends a `Proof` event (`RED` or `GREEN`,
     `verified_by_os: true`).
5. **`arlog_run_proof_suite`**
   - Params: `branch?` (string), `task` (required string), `suite` (required
     string matching a named entry in `.arlog/config.json` `proof_suites`).
   - Executes every declared step sequentially (zero shell, fail-fast on first
     `RED`), appending one `Proof` event per executed step with `GitStateBinding`.
6. **`arlog_request_human`**
   - Params: `branch?` (string), `actor?` (string), `model_id?` (string),
     `request_id` (required string), `task` (required string), `intent`
     (required: `"INFORM"` | `"COLLECT"` | `"AUTHORIZE"` | `"ESCALATE"`),
     `question` (required string), `options?` (string array, max `16` items),
     `blocking?` (bool; defaults `true` for `AUTHORIZE`/`ESCALATE` and must be
     `true` for both).
7. **`arlog_record_decision`**
   - Params: `branch?` (string), `actor?` (string), `model_id?` (string),
     `request_id?` (string), `task?` (string), `decision` (required string),
     `rationale` (required string).
   - Records a session-bound Tier-1 `AgentRecorded` soft decision; cannot
     resolve blocking gates, issue proof waivers, or supersede prior decisions.
8. **`arlog_verify_chain`**
   - Params: `branch?` (string).
   - Verifies BLAKE3 hash chain from `GENESIS` to tip; returns
     `{ branch, verified, verified_events }`.
9. **`arlog_get_branch_state`**
   - Params: `branch?` (string), `switch?` (bool, default `false`).
   - Returns `{ active_branch, switched, branches, state }`. Setting
     `switch: true` updates only the MCP process's in-memory active branch
     without mutating `.arlog/HEAD` (allowed in `--read-only` mode).
10. **`arlog_get_audit_digest`** *(available in `--read-only` mode)*
    - Params: `branch?` (string), `task?` (string), `since_seq?` (int `>= 0`),
      `max_chars?` (int `512..=16384`, default `8192`).
    - Runs inline BLAKE3 chain verification and returns deterministic,
      char-budgeted JSON with severity-ranked risk flags (`CRITICAL`..`LOW`),
      task summaries, and recent event references for cross-model review.
11. **`arlog_get_proof_detail`** *(available in `--read-only` mode)*
    - Params: `branch?` (string), `seq` (required int `>= 1`), `offset?`
      (int `>= 0`, default `0`), `max_bytes?` (int `1..=16384`, default `4096`).
    - Returns a UTF-8-safe byte-ranged slice of a persisted `Proof` event's
      `output_snippet` with capture provenance (`captured_bytes`,
      `original_output_bytes`, `output_blake3`, `truncated_at_capture`,
      `has_more`, `next_offset`).

## CLI Reference (v1.2 — Fallback & Tier-2 Human Operations)

Global flags on all commands: `--workspace <PATH>`, `--branch <NAME>`, and
`--tz <OFFSET>` (`UTC`, `Z`, or `±HH:MM` in `-12:00..=+14:00`; overrides
`ARLOG_TZ` and `.arlog/config.json` `display_tz`; `--branch`/`--tz` rejected on
`init`/`update`/`skill`, `--branch` rejected on `allowlist`).

**Read / Verify / Proof (safe for CLI fallback):**
- `arlog status [--handoff [--tail <0..=100>]] [--all] [--json]` (`--all` shows archived completed & cancelled tasks; `--handoff`, `--json` mutually exclusive)
- `arlog report [--write|-w] [--stdout] [--summary|--no-proof-output|--expand-proofs]` (visible alias: `arlog md`; folds `GREEN` outputs in `<details>` by default)
- `arlog tail [-n|--limit <1..=1000>] [--since-seq <SEQ>] [--type <KIND>...] [--task <TASK>] [--actor <ACTOR>] [--stage <RED|GREEN>] [-f|--follow] [--poll-ms <50..=5000>] [--json | --csv]` (`--csv` enforces RFC-4180 + OWASP formula-injection neutralization)
- `arlog stats [--json]` (read-only event/byte breakdown, task & proof health, stale open tasks, handoff budget meter, and `session.md` freshness)
- `arlog verify`
- `arlog replay --at <SEQ> [--json]`
- `arlog prove --task <TASK> [--allow-red] (--suite <NAME> | -- <PROGRAM> [ARGS...])`
- `arlog skill print` (prints embedded `arlog-ops` skill to stdout)

**Tier-2 `HumanCli` & Admin Commands (human-initiated):**
- `arlog init [--no-mcp-json] [--mcp-bin <BIN>] [--preset <rust|node|go|python>]`
- `arlog allowlist list [--json]`
- `arlog allowlist add <PROGRAM> (--prefix <P>... | --allow-any-args) [--timeout <SECS>] [--replace]`
- `arlog allowlist remove <PROGRAM>`
- `arlog session new [--carry-open] [--actor <ACTOR>]`
- `arlog goal ("<TEXT>" | --clear)`
- `arlog decide [--req <ID>] [--task <TASK>] --decision "<TEXT>" --rationale "<TEXT>" [--waive-proof] [--actor <ACTOR>]`
- `arlog approve (--req <ID> | --task <TASK>) [--rationale "<TEXT>"] [--actor <ACTOR>]`
- `arlog revoke --seq <SEQ> --reason "<TEXT>" [--actor <ACTOR>]`
- `arlog fork --at <SEQ> --name <BRANCH>`
- `arlog unhalt --reason "<TEXT>" [--actor <ACTOR>]`
- `arlog mcp [--read-only] [--default-actor <NAME>] [--model-id <NAME>]` (stdio JSON-RPC 2.0 server; `stdout` strictly frames; `--read-only` exposes only the 6 read/audit tools and rejects all mutations)
- `arlog skill install (--dir <PATH> | --project | --claude | --codex | --gemini) [--force]`
- `arlog update [--version <TAG>] [--check] [--force] [--install-dir <DIR>]` (checksum-verified CLI self-update; rejects `--workspace`/`--branch`)

**Exit Codes:**
- `0`: Success (`Proof(GREEN)`, `prove --allow-red` on `RED`, clean pipe/EOF)
- `1`: Runtime, I/O, lock timeout, allowlist denial, stale proof, workspace git unavailable, or domain error
- `2`: CLI usage, validation error, or ambiguous `approve --task`
- `3`: Integrity failure (`verify` mismatch, corrupt ledger, halted branch) or
  `Proof(RED)` without `--allow-red`
