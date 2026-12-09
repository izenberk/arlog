---
name: arlog-ops
description: >
  Compact MCP-first operational guide for an active `arlog` execution ledger.
  Use at session start for task-scoped or branch handoffs, milestone logging,
  single-writer claims, OS-verified proofs, stale-proof checks, human gates,
  cross-machine attestation, and read-only audits. Silent no-op when inactive.
---

# arlog Operations Adapter (v2.0 — Slim MCP Core + Sync)

Operate on an `arlog` ledger within Tier-1 (`AgentRecorded`) vs. Tier-2
(`HumanCli`) boundaries. Full CLI reference: `references/cli.md`
(`arlog skill print --cli-ref`).

## 1. Pre-Flight & Authority Rules

1. **Silent No-Op:** Proceed only if `arlog_*` MCP tools or `.arlog/HEAD`
   exist (up to 64 ancestors); otherwise emit nothing.
2. **Never auto-init:** Never run `arlog init` without human approval.
3. **Tier-1 Offline Only:** MCP is 100% local/offline. Never run Tier-2 CLI
   commands (`goal`, `decide`, `approve`, `revoke`, `fork`, `unhalt`,
   `allowlist`, `session new`, `claim`, `machine`, `key`, `sync`) unless
   directed; escalate via `arlog_request_human` or print the command.
4. **Halt & Integrity:** If `halted: true`, `arlog_verify_chain` fails, or
   `UNTRUSTED_MACHINE_SIGNATURE` appears, stop mutations and ask a human to run
   `arlog verify` / `arlog unhalt --reason "<reason>"`.

## 2. Session Start & Single-Writer Claims

- **Task-scoped handoff:** Call `arlog_get_state(task: "<id>")` (`512..=8,192`
  B, default `2,048` B) for goal, claim (`actor@machine_id`), `spec_path`,
  `context_files`, `depends_on`, gates/alerts, and latest proof/rationale. Use
  `tail_limit: 5` (no `task`) + `arlog_verify_chain` for branch overviews.
- **Single-writer claims:** Max **1 active mutating claim** per branch via
  `state_update` (`claim: { action: "claim" }`). Claims carry machine
  provenance across synced hosts; conflicts fail closed with
  `TASK_CLAIM_VIOLATION`. `COMPLETED`/`CANCELLED` auto-releases claims; forced
  takeover requires `claim: { action: "reclaim", reason: "<text>" }`.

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

## 4. Verification Gate, Stale-Proof Guard & Cross-Machine Proofs

- Never mark `COMPLETED` without OS-verified `GREEN` proof(s)
  (`verified_by_os: true`) cited by seq (`proof`/`proof_set`) or Tier-2
  `human_waiver`.
- **Stale-Proof Guard:** Finish **all** edits before final proofs. Post-proof
  file/HEAD changes, mid-run mutation, or digest truncation fail closed with
  `STALE_PROOF` unless waived (`arlog decide --task <T> --waive-proof ...`).
- **Cross-Machine Proofs:** Attested remote `GREEN` proofs on matching clean
  `HEAD` are accepted by default (unless `require_local_env_proof` is set),
  flagging `CROSS_ENV_PROOF_MISMATCH` on OS/arch/toolchain drift.
- Proof execution is **deny-by-default** and forbids shell wrappers (`sh`,
  `bash`, `cmd`, `pwsh`, `env`, `xargs`). Escalate denials to
  `arlog allowlist add <PROGRAM> --prefix <P>`.

## 5. MCP Tools Summary (11 Total; 6 Read-Only; Offline)

All tools use `deny_unknown_fields`; errors return `{ code, message, remediation }`.

**Read & Audit (`--read-only` safe):**
1. `arlog_get_state`: Branch handoff/JSON or task packet (`task`, `512..=8192` B).
2. `arlog_get_recent_events`: Bounded events (`limit: 1..=1000`, `since_seq`).
3. `arlog_verify_chain`: Full BLAKE3 + Ed25519 attestation check from `GENESIS`.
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

- Admin: `arlog allowlist add <P> --prefix <A>`, `arlog session new [--carry-open]`, `arlog claim <T> (--release|--reclaim --reason "<R>")`
- Sync & keys: `arlog machine init`, `arlog key export-recovery`, `arlog sync push`, `arlog sync pull`, `arlog sync status`
- Gates / diagnostics: `arlog approve --task <T>`, `arlog decide ...`, `arlog unhalt --reason "<R>"`, `arlog stats`, `arlog tail --csv`, `arlog skill print --cli-ref`
