---
name: arlog-ops
description: >
  Compact MCP-first operational guide for an active `arlog` execution ledger.
  Use at session start for task-scoped or branch handoffs, milestone recording,
  single-writer task claims, Step Contract governance, OS-verified proofs,
  stale-proof checks, blocking human gates, and independent audit reviews.
  Performs a silent pre-flight no-op when no `arlog` ledger is active.
---

# arlog Operations Adapter (v1.3.1 — Slim MCP Core)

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
   `claim`, `mode`) on behalf of a human unless explicitly directed; escalate
   via `arlog_request_human` or print the exact CLI command.
4. **Halt Safety:** If `halted: true` or `arlog_verify_chain` fails, stop all
   mutations immediately and ask the human to run
   `arlog unhalt --reason "<reason>"`.

## 2. Session Start, Claims & Orchestration Governance

- **Task-scoped handoff:** Call `arlog_get_state(task: "<id>")` (default
  `<= 2,048` B, configurable `512..=8,192` B) for active goal, mode, phase,
  audit rounds, claim holder, `spec_path`, `context_files`, `depends_on`,
  gates/alerts, and latest proof/verdict. Use `tail_limit: 5` (without `task`)
  + `arlog_verify_chain` for branch overviews.
- **Single-writer claims:** Max **1 active mutating claim** per branch. Claim
  via `state_update` (`claim: { action: "claim" }`). When delegating to a
  separate implementer subagent, let the **implementer** claim after
  `SPEC_LOCKED` (do not pre-claim under the orchestrator actor). Unauthorized
  mutations or second claims fail closed with `TASK_CLAIM_VIOLATION`. Terminal
  `COMPLETED`/`CANCELLED` and phase handoffs (`SPEC_LOCKED`/`IMPLEMENTED`)
  auto-release claims. Forced takeover requires
  `claim: { action: "reclaim", reason: "<non-empty>" }` (`<= 1,024` B).
- **Orchestration Modes (Tier-2 `arlog mode`):**
  - `human_manual` (default): Step Contract opt-in per task (`step_contract: true`).
  - `master_supervised`: `feature` tasks enforce `SPEC_LOCKED` (requires
    `spec_path` + Tier-2 human approval) → `IMPLEMENTED` (fresh `Proof(GREEN)`)
    → `AUDITED` (distinct-actor `PASS`) → `COMPLETED`; `chore` tasks use
    proof-only `IMPLEMENTED → COMPLETED`. Tier-1 cannot downgrade `feature`.
  - `master_autonomous`: An active Tier-2 run grant (`arlog mode grant --tasks
    <1..=20>`, default `5`) is human pre-authorization for up to `N` total
    tasks (`feature` Step Contract + `chore` tasks both consume 1 slot) without
    per-task spec-lock pauses; fails closed at `N + 1`
    (`AUTONOMOUS_BUDGET_EXHAUSTED`).
- **Distinct-Actor Audit & Circuit Breaker:** Use dedicated
  `arlog_submit_audit_verdict` (`task`, `outcome: "PASS" | "NEEDS_REMEDIATION"`,
  `summary <= 2,048` B)—the sole write tool advertised on `--role auditor`
  (safe to pre-approve in host CLIs). Core blocks self-audits
  (`SELF_AUDIT_FORBIDDEN`). Each `NEEDS_REMEDIATION` rolls back to
  `SPEC_LOCKED` (requiring a fresh post-rollback `Proof(GREEN)`); reaching
  `max_audit_rounds` (default `3`, `1..=10`) auto-blocks the task with a
  blocking `ESCALATE` gate (Tier-2 `arlog approve --task <T>` grants a fresh
  window). Optional MCP `--role` (`orchestrator`/`architect`/`implementer`/
  `auditor`; print template via `arlog mode mcp-config`) enforces process-level
  least privilege (`ROLE_VIOLATION`).

## 3. Signal-to-Noise Lifecycle Logging

| Milestone | MCP Action |
| :--- | :--- |
| **Session Start** | `arlog_get_state` (`task` or `tail_limit: 5`) + `arlog_verify_chain` |
| **Brief / Spec Lock** | `rationale` (`task`) + `state_update` (`IN_PROGRESS`, `task_class`, `spec_path`, `context_files`, `depends_on`, optional `phase: "SPEC_LOCKED"`) |
| **Milestone Dev Diff** | `file_diff` (`task`, `paths: [...]` or `path`, `added`, `removed`, `summary`) — 1–3 logical checkpoints |
| **Verification & Handoff** | Iterate locally; run `arlog_run_proof_suite` / `arlog_run_proof` once green, then `state_update(phase: "IMPLEMENTED")` |
| **Independent Audit** | `--role auditor`: `arlog_get_audit_digest` + `arlog_get_proof_detail` → `arlog_submit_audit_verdict` (`PASS` or `NEEDS_REMEDIATION`) |
| **Completion / Cancel** | `state_update` (`COMPLETED` + `evidence` [`proof_set`/`proof`/`human_waiver`] + `artifacts`) or (`CANCELLED` + mandatory `note`, no `evidence`) |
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

## 5. MCP Tools Summary (12 Total; 6 Read-Only; 7 for `--role auditor`)

All tools reject unknown fields (`deny_unknown_fields`); errors return
`{ code, message, remediation }`.

**Read & Audit (`--read-only` & `--role auditor` safe):**
1. `arlog_get_state`: Branch handoff/JSON or task packet (`task`, `max_bytes: 512..=8192`).
2. `arlog_get_recent_events`: Bounded events (`limit: 1..=1000`, `since_seq`).
3. `arlog_verify_chain`: Full BLAKE3 verification from `GENESIS`.
4. `arlog_get_branch_state`: List branches / switch in-memory active branch.
5. `arlog_get_audit_digest`: Inline chain verification + risk flags (`max_chars: 512..=16384`).
6. `arlog_get_proof_detail`: Byte-ranged proof output drill-down (`seq`, `offset`, `max_bytes`).

**Write & Proof (Tier-1, role-scoped when `--role` is set):**
7. `arlog_submit_audit_verdict`: Dedicated verdict-only audit submission (`task`, `outcome`, `summary`); sole write tool listed on `--role auditor`.
8. `arlog_append_event`: `rationale` | `tool_call` | `file_diff` (`path`/`paths`) | `state_update` (pointers, `claim`, `task_class`, `step_contract`, `phase`, `audit_verdict`, `spec_approval_seq`).
9. `arlog_run_proof`: Execute one allowlisted binary directly (`task`, `program`, `args?`).
10. `arlog_run_proof_suite`: Execute a declared `.arlog/config.json` suite sequentially.
11. `arlog_request_human`: Submit `INFORM` | `COLLECT` | `AUTHORIZE` | `ESCALATE`.
12. `arlog_record_decision`: Session-bound Tier-1 soft decision (no blocking gates/waivers).

## 6. Common Human Escalation Commands (Full CLI: `references/cli.md`)

- Governance & grants: `arlog mode show`, `arlog mode set <mode>`, `arlog mode grant --tasks <N>`, `arlog mode revoke-grant`, `arlog mode mcp-config`
- Allowlist / rollover / claim: `arlog allowlist add <PROG> --prefix <P>`, `arlog session new [--carry-open]`, `arlog claim <T> (--release|--reclaim --reason "<R>")`
- Gates / recovery: `arlog approve --task <T>`, `arlog decide ...`, `arlog unhalt --reason "<R>"`
- Diagnostics & CLI fallback: `arlog stats`, `arlog tail --csv`, `arlog status --task <T>`, `arlog skill print --cli-ref`
