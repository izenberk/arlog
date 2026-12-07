---
name: arlog-ops
description: >
  Compact MCP-first operational guide for an active `arlog` execution ledger.
  Use at session start for task-scoped or branch handoffs, milestone recording,
  single-writer task claims, OS-verified proofs, stale-proof checks, blocking
  human gates, and read-only cross-model audit reviews. Performs a silent
  pre-flight no-op when no `arlog` ledger is active.
---

# arlog Operations Adapter (v1.3 — Slim MCP Core)

Operate on an `arlog` execution ledger safely, concisely, and strictly within
Tier-1 (`AgentRecorded`) vs. Tier-2 (`HumanCli`) boundaries. For complete CLI
flags and Tier-2 admin commands, read `references/cli.md` (or run
`arlog skill print --cli-ref`).

## 1. Pre-Flight & Authority Rules

1. **Silent No-Op:** Proceed only if `arlog_*` MCP tools are available **or**
   `.arlog/HEAD` exists in the workspace (or an ancestor within 64 levels).
   Otherwise no-op silently—emit zero warnings or unsolicited prompts.
2. **Never auto-init:** Never run `arlog init` without explicit human approval.
3. **Tier-1 Only:** Do not run Tier-2 `HumanCli` mutating commands (`goal`,
   `decide`, `approve`, `revoke`, `fork`, `unhalt`, `allowlist`, `session new`,
   `claim`) on behalf of a human unless explicitly directed; escalate via
   `arlog_request_human` or print the exact CLI command.
4. **Halt Safety:** If `halted: true` or `arlog_verify_chain` fails, stop all
   mutations immediately and ask the human to run
   `arlog unhalt --reason "<reason>"`.

## 2. Session Start & Context Bus Discipline

- **Sub-agent / focused slice:** Call `arlog_get_state` with `task: "<id>"`
  (default `<= 2,048` B, configurable `512..=8,192` B) to fetch only active
  goal, relevant Tier-2 decisions, gates/alerts, claim holder, `spec_path`,
  `context_files`, resolved `depends_on`, and latest proof/rationale—avoiding
  branch-wide history bloat.
- **Branch overview:** Call `arlog_get_state(format: "handoff", tail_limit: 5)`
  and `arlog_verify_chain`.
- **Single-writer task claims:** Branches allow at most **1 active mutating
  claim** at a time (anti-swarm invariant). Claim via `state_update` with
  `claim: { action: "claim" }` (and attach `spec_path`, `context_files`
  `<= 16`, `depends_on` `<= 8`). Mutating another actor's claimed task or
  opening a second branch claim fails closed and logs a `TASK_CLAIM_VIOLATION`
  security alert. Terminal `COMPLETED`/`CANCELLED` auto-releases the claim.
  Forcibly taking over a crashed worker requires
  `claim: { action: "reclaim", reason: "<non-empty>" }` (`<= 1,024` B), which
  is audited for both Master and Human.

## 3. Signal-to-Noise Lifecycle Logging

Record **meaningful milestones only** (never micro-reads or noisy retries):

| Milestone | MCP Action |
| :--- | :--- |
| **Session Start** | `arlog_get_state` (`task` or `tail_limit: 5`) + `arlog_verify_chain` |
| **Brief / Spec Locked** | `arlog_append_event` (`rationale`, `task`) + `state_update` (`IN_PROGRESS`, `spec_path`, `context_files`, `depends_on`, optional `claim`) |
| **Milestone Dev Checkpoint** | `arlog_append_event` (`file_diff`, `task`, `path`, `added`, `removed`, `summary`) — 1–3 logical checkpoints per slice |
| **Key Trade-Off** | `arlog_append_event` (`rationale`, `task`) or `arlog_record_decision` (Tier-1 soft) |
| **Final Verification Gate** | Iterate locally first; run `arlog_run_proof_suite` or `arlog_run_proof` once green |
| **Audit Review (`--read-only`)** | `arlog_get_audit_digest` + `arlog_get_proof_detail`; log review verdict via `rationale` |
| **Completion / Cancel** | `state_update` (`COMPLETED` + `evidence` [`proof_set`/`proof`/`human_waiver`] + `artifacts`) or (`CANCELLED` + mandatory `note`, no `evidence`) |
| **Blocking Human Gate** | `arlog_request_human` (`AUTHORIZE`/`ESCALATE`, `blocking: true`) and pause |

## 4. Verification Gate & Stale-Proof Guard (Non-Negotiable)

- Never mark a task `COMPLETED` without prior OS-verified `GREEN` proof(s)
  (`verified_by_os: true`) referenced by exact seq (`proof` or `proof_set`) or
  a Tier-2 `human_waiver`.
- **Stale-Proof Guard:** Finish **all** repository edits (including red-team
  fixes and `HANDOFF.md`) **before** running final proofs. Any file/HEAD edit
  after a proof, mid-run mutation (`mutated_during_proof: true`), or digest cap
  (`digest_truncated: true`) fails `COMPLETED` with `STALE_PROOF` unless waived
  by a human (`arlog decide --task <TASK> --waive-proof ...`).
- Proof execution is **deny-by-default** and forbids shell wrappers (`sh`,
  `bash`, `cmd`, `pwsh`, `env`, `xargs`, etc.). Invoke target binaries directly
  (e.g., `program: "cargo"`, `args: ["test", "--all-targets"]`). If blocked by
  allowlist, ask a human to run `arlog allowlist add <PROGRAM> --prefix <P>`.

## 5. MCP Tools Summary (11 Total; 6 Available in `--read-only`)

All tools reject unknown fields (`deny_unknown_fields`). Errors return
`{ code, message, remediation }`.

**Read & Audit (`--read-only` safe):**
1. `arlog_get_state`: Branch handoff/JSON, or task-scoped packet (`task`, `max_bytes: 512..=8192`, default `2048`).
2. `arlog_get_recent_events`: Bounded events (`limit: 1..=1000`, `since_seq`).
3. `arlog_verify_chain`: Full BLAKE3 chain verification from `GENESIS`.
4. `arlog_get_branch_state`: List branches & inspect/switch in-memory active branch (`switch: true`).
5. `arlog_get_audit_digest`: Inline chain verification + severity-ranked risk flags (`max_chars: 512..=16384`).
6. `arlog_get_proof_detail`: UTF-8-safe byte-ranged slice of persisted proof output (`seq`, `offset`, `max_bytes`).

**Write & Proof (Tier-1):**
7. `arlog_append_event`: `rationale` | `tool_call` | `file_diff` | `state_update` (supports `artifacts`, `spec_path`, `context_files`, `depends_on`, `claim`).
8. `arlog_run_proof`: Execute one allowlisted binary directly (`task`, `program`, `args?`).
9. `arlog_run_proof_suite`: Execute a named `.arlog/config.json` suite sequentially (fail-fast).
10. `arlog_request_human`: Submit `INFORM` | `COLLECT` | `AUTHORIZE` | `ESCALATE`.
11. `arlog_record_decision`: Session-bound Tier-1 soft decision (cannot resolve blocking gates or waive proofs).

## 6. Common Human Escalation Commands (See `references/cli.md` for Full CLI)

- Allowlist: `arlog allowlist add <PROG> --prefix <PREFIX>`
- Session rollover: `arlog session new [--carry-open]`
- Claim recovery: `arlog claim <TASK> (--release | --reclaim --reason "<REASON>")`
- Human gates / recovery: `arlog approve --req <ID>`, `arlog decide ...`, `arlog unhalt --reason "<REASON>"`
- Diagnostics & CLI fallback: `arlog stats`, `arlog tail --csv`, `arlog status --task <TASK>`, `arlog skill print --cli-ref`
