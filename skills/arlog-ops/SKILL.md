---
name: arlog-ops
description: >
  Compact MCP-first operational guide for an active `arlog` execution ledger.
  Use at session start for task-scoped or branch handoffs, milestone recording,
  single-writer task claims, OS-verified proofs, stale-proof checks, blocking
  human gates, and read-only audit reviews. Performs a silent pre-flight no-op
  when no `arlog` ledger is active.
---

# arlog Operations Adapter (v1.4 — Slim MCP Core)

Operate on an `arlog` execution ledger safely within Tier-1 (`AgentRecorded`)
vs. Tier-2 (`HumanCli`) boundaries. For full CLI flags and Tier-2 commands,
read `references/cli.md` (or run `arlog skill print --cli-ref`).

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

## 2. Session Start & Single-Writer Claims

- **Task-scoped handoff:** Call `arlog_get_state(task: "<id>")` (default
  `<= 2,048` B, configurable `512..=8,192` B) for active goal, claim holder,
  `spec_path`, `context_files`, `depends_on`, pending gates/alerts, and latest
  proof/rationale. Use `tail_limit: 5` (without `task`) + `arlog_verify_chain`
  for branch overviews.
- **Single-writer claims:** Max **1 active mutating claim** per branch. Claim
  via `state_update` (`claim: { action: "claim" }`). Unauthorized mutations or
  second claims fail closed with `TASK_CLAIM_VIOLATION`. Terminal
  `COMPLETED`/`CANCELLED` auto-releases claims. Forced takeover requires
  `claim: { action: "reclaim", reason: "<non-empty>" }` (`<= 1,024` B).

## 3. Signal-to-Noise Lifecycle Logging

| Milestone | MCP Action |
| :--- | :--- |
| **Session Start** | `arlog_get_state` (`task` or `tail_limit: 5`) + `arlog_verify_chain` |
| **Brief / Spec Lock** | `rationale` (`task`) + `state_update` (`IN_PROGRESS`, `spec_path`, `context_files`, `depends_on`, opt. `claim`) |
| **Milestone Dev Diff** | `file_diff` (`task`, `path`/`paths`, `added`, `removed`, `summary`) — 1–3 checkpoints |
| **Verification** | Iterate locally; run `arlog_run_proof_suite` / `arlog_run_proof` once green |
| **Read-Only Audit** | `arlog mcp --read-only`: `arlog_get_audit_digest` + `arlog_get_proof_detail`; driver logs verdict/findings via `rationale` before fixes |
| **Completion / Cancel** | `state_update` (`COMPLETED` + `evidence` [`proof_set`/`proof`/`human_waiver`] + `artifacts`) or `CANCELLED` (`note`, no `evidence`) |
| **Blocking Human Gate** | `arlog_request_human` (`AUTHORIZE`/`ESCALATE`, `blocking: true`) and pause |

## 4. Verification Gate & Stale-Proof Guard (Non-Negotiable)

- Never mark `COMPLETED` without prior OS-verified `GREEN` proof(s)
  (`verified_by_os: true`) referenced by exact seq (`proof`/`proof_set`) or a
  Tier-2 `human_waiver`.
- **Stale-Proof Guard:** Finish **all** edits before final proofs. Post-proof
  file/HEAD changes, mid-run mutation, or digest truncation fail closed with
  `STALE_PROOF` unless waived (`arlog decide --task <T> --waive-proof ...`).
- Proof execution is **deny-by-default** and forbids shell wrappers (`sh`,
  `bash`, `cmd`, `pwsh`, `env`, `xargs`). Invoke binaries directly; escalate
  allowlist denials to `arlog allowlist add <PROGRAM> --prefix <P>`.

## 5. MCP Tools Summary (11 Total; 6 Read-Only)

All tools reject unknown fields (`deny_unknown_fields`); errors return
`{ code, message, remediation }`.

**Read & Audit (`--read-only` safe):**
1. `arlog_get_state`: Branch handoff/JSON or task packet (`task`, `512..=8192` B).
2. `arlog_get_recent_events`: Bounded events (`limit: 1..=1000`, `since_seq`).
3. `arlog_verify_chain`: Full BLAKE3 verification from `GENESIS`.
4. `arlog_get_branch_state`: List branches / switch in-memory branch.
5. `arlog_get_audit_digest`: Inline verification + risk flags (`512..=16384` chars).
6. `arlog_get_proof_detail`: Byte-ranged proof output slice (`seq`, `offset`, `max_bytes`).

**Write & Proof (Tier-1):**
7. `arlog_append_event`: `rationale` | `tool_call` | `file_diff` (`path`/`paths`) | `state_update` (pointers, `claim`, `artifacts`, `COMPLETED` gated).
8. `arlog_run_proof`: Run allowlisted binary directly (`task`, `program`, `args?`).
9. `arlog_run_proof_suite`: Run declared `.arlog/config.json` suite sequentially.
10. `arlog_request_human`: Submit `INFORM` | `COLLECT` | `AUTHORIZE` | `ESCALATE`.
11. `arlog_record_decision`: Session-bound Tier-1 soft decision (no gates/waivers).

## 6. Common Human Escalation Commands (`references/cli.md`)

- Allowlist / rollover / claim: `arlog allowlist add <PROG> --prefix <P>`, `arlog session new [--carry-open]`, `arlog claim <T> (--release|--reclaim --reason "<R>")`
- Gates / recovery: `arlog approve --task <T>`, `arlog decide ...`, `arlog unhalt --reason "<R>"`
- Diagnostics & CLI fallback: `arlog stats`, `arlog tail --csv`, `arlog status --task <T>`, `arlog skill print --cli-ref`
