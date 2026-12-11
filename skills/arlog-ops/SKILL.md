---
name: arlog-ops
description: >
  Compact MCP-first operational guide for an active `arlog` execution ledger.
  Use at session start for task-scoped or branch handoffs, milestone logging,
  single-writer claims, OS-verified proofs, stale-proof checks, human gates,
  cross-machine attestation, and read-only audits. Silent no-op when inactive.
---

# arlog Operations Adapter (v2.2 — MCP Core, Proof Policy & Relay Sync)

Operate within Tier-1 (`AgentRecorded`) vs. Tier-2 (`HumanCli`) boundaries.
Full CLI reference: `references/cli.md` (`arlog skill print --cli-ref`).

## 1. Pre-Flight & Authority Rules

1. **Silent No-Op:** Proceed only if `arlog_*` MCP tools or `.arlog/HEAD` exist (<=64 ancestors); else emit nothing.
2. **Never auto-init:** Never run `arlog init` without human approval.
3. **Tier-1 Offline Only:** MCP is local/offline. Never run Tier-2 CLI (`goal`, `decide`, `approve`, `revoke`, `fork`, `unhalt`, `allowlist`, `session new`, `claim`, `machine`, `key`, `sync`, `serve`) unless directed; escalate via `arlog_request_human`.
4. **Halt & Integrity:** If `halted: true`, `arlog_verify_chain` fails, or `UNTRUSTED_MACHINE_SIGNATURE` appears, stop mutations and ask a human to run `arlog verify` / `arlog unhalt --reason "<R>"`.

## 2. Session Start & Single-Writer Claims

- **Task-scoped handoff:** Call `arlog_get_state(task: "<id>")` (`512..=8,192` B, default `2,048` B) for goal, `completion_gate.required_suite`, claim, pointers, gates/alerts, and latest proof/rationale. Use `tail_limit: 5` + `arlog_verify_chain` for branch overviews.
- **Single-writer claims:** Max **1 active claim** per branch via `state_update` (`claim: { action: "claim" }`). Conflicts fail closed (`TASK_CLAIM_VIOLATION`); `COMPLETED`/`CANCELLED` auto-releases; takeover needs `reclaim` + `reason`.

## 3. Signal-to-Noise Lifecycle Logging

| Milestone | MCP Action |
| :--- | :--- |
| **Session Start** | `arlog_get_state` (`task` or `tail_limit: 5`) + `arlog_verify_chain` |
| **Brief / Spec Lock** | `rationale` (`task`) + `state_update` (`IN_PROGRESS`, `spec_path`, `context_files`, `depends_on`, opt. `claim`) |
| **Milestone Dev Diff** | `file_diff` (`task`, `path`/`paths`, `added`, `removed`, `summary`) — 1–3 checkpoints |
| **Verification** | Iterate locally; run `arlog_run_proof_suite` / `arlog_run_proof` once green |
| **Read-Only Audit** | `arlog mcp --read-only`: `arlog_get_audit_digest` + `arlog_get_proof_detail`; log verdict via `rationale` before fixes |
| **Completion / Cancel** | `state_update` (`COMPLETED` + `evidence` [`proof_set`/`proof`/`human_waiver`] + `artifacts`) or `CANCELLED` (`note`) |
| **Blocking Human Gate** | `arlog_request_human` (`AUTHORIZE`/`ESCALATE`, `blocking: true`) and pause |

## 4. Verification Gate, Env Scrubbing & Cross-Machine Proofs

- Never mark `COMPLETED` without OS-verified `GREEN` proof(s) (`verified_by_os: true`) cited by seq (`proof`/`proof_set`) or Tier-2 `human_waiver`.
- **Required Suite Gate:** Check `completion_gate.required_suite` in `arlog_get_state`; missing any required step fails closed (`REQUIRED_SUITE_INCOMPLETE`) — run `arlog_run_proof_suite` or request a Tier-2 waiver.
- **Stale-Proof & Env Scrubbing:** Finish **all** edits before final proofs (`STALE_PROOF`). Proofs scrub host env by default (`proof_env`); check `env_passed_keys` / `hint` via `arlog_get_proof_detail` on `RED`.
- **Cross-Machine Proofs:** Attested remote `GREEN` proofs on matching clean `HEAD` pass by default (unless `require_local_env_proof`), flagging `CROSS_ENV_PROOF_MISMATCH`.
- Execution is **deny-by-default** and forbids shell wrappers (`sh`, `bash`, `cmd`, `pwsh`, `env`, `xargs`); escalate via `arlog allowlist add <P> --prefix <A>`.

## 5. MCP Tools Summary (11 Total; 6 Read-Only; Offline)

All tools use `deny_unknown_fields`; errors return `{ code, message, remediation }`.

**Read & Audit (`--read-only` safe):**
1. `arlog_get_state`: Branch handoff/JSON or task packet (`task`, `512..=8192` B).
2. `arlog_get_recent_events`: Bounded events (`limit: 1..=1000`, `since_seq`).
3. `arlog_verify_chain`: Full BLAKE3 + Ed25519 attestation check from `GENESIS`.
4. `arlog_get_branch_state`: List branches / switch in-memory branch.
5. `arlog_get_audit_digest`: Inline verification + risk flags (`512..=16384` chars).
6. `arlog_get_proof_detail`: Byte-ranged proof output slice + `env_passed_keys`.

**Write & Proof (Tier-1):**
7. `arlog_append_event`: `rationale` | `tool_call` | `file_diff` | `state_update` (`COMPLETED` gated).
8. `arlog_run_proof`: Run allowlisted binary directly (`task`, `program`, `args?`).
9. `arlog_run_proof_suite`: Run declared `.arlog/config.json` suite sequentially.
10. `arlog_request_human`: Submit `INFORM` | `COLLECT` | `AUTHORIZE` | `ESCALATE`.
11. `arlog_record_decision`: Session-bound Tier-1 soft decision (no gates/waivers).

## 6. Common Human Escalation Commands (`references/cli.md`)

- Admin: `arlog allowlist add <P> --prefix <A>`, `arlog session new [--carry-open]`, `arlog claim <T> (--release|--reclaim --reason "<R>")`
- Sync & relay: `arlog machine init`, `arlog machine enroll --relay <U> --id <M>`, `arlog key init-root`, `arlog sync push`, `arlog sync pull`, `arlog sync watch --relay <U>`, `arlog serve run`
- Gates / diagnostics: `arlog approve --task <T>`, `arlog decide ...`, `arlog unhalt --reason "<R>"`, `arlog stats`, `arlog tail --csv`, `arlog skill print --cli-ref`
