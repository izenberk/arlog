# Requirements Brief — Slice 20: Orchestration Dogfood Patch (`v1.3.1`)

- **Status:** FROZEN
- **Date:** 2026-12-08
- **Roadmap Ref:** `docs/briefs/19-orchestration-governance.md`, `docs/specs/19-orchestration-governance.md`, `docs/adr/0006-v1-3-orchestration-roadmap.md`

## 1. Problem & Success Criteria

Real-world `master_autonomous` dogfooding of `arlog v1.3.0` surfaced five projection/audit defects and four orchestration ergonomics and governance gaps—most notably that AI CLI hosts (such as `agy` CLI and Claude Code) prompt humans to approve background auditor subagents because verdicts share the generic `arlog_append_event` write tool on a single unroled `.mcp.json` server, and that `chore` tasks bypass exhausted autonomous run grants.

**Success Criteria:**
1. Independent auditor subagents can submit verdicts through a dedicated, verdict-only MCP tool (`arlog_submit_audit_verdict`) that hosts can safely pre-approve without opening arbitrary `arlog_append_event` writes, paired with a read-only `arlog mode mcp-config` generator for multi-role `.mcp.json` setups.
2. In `master_autonomous` mode, new Tier-1 `chore` tasks require an active Tier-2 run grant and consume one slot from the branch grant budget (failing closed when exhausted) while remaining lightweight proof-only tasks (no `SPEC_LOCKED`/`AUDITED`).
3. `AuditDigest` accurately separates active proof risks from superseded pre-commit proofs (downgrading dirty/truncated proofs superseded by clean completion evidence to `LOW`), stops retro-counting pre-orchestration `human_manual` mutations under `UNROLED_ORCHESTRATED_MUTATION`, and never emits `seq: 0` for `MISSING_TASK_RATIONALE`.
4. All human and agent projections (`status --task`, `status --handoff`, `report`, `tail`, `tail --csv`, and `AuditDigest`) render governance fields (`phase`, `audit_verdict`, `task_class`, `claim`) cleanly without mid-suffix truncation, clarify remediation round labeling, omit audit rounds on `chore` tasks, and normalize multi-file `file_diff` paths without duplicating `modified_files`.
5. Bundled `arlog-ops` skill and CLI reference document `master_autonomous` grant semantics, `arlog_submit_audit_verdict`, `arlog mode mcp-config`, and clean implementer/auditor subagent handoffs within existing byte caps.

## 2. Explicit Non-Goals

- **Cross-Machine MCP Server/Client & Multi-Machine Sync (`v2.0`):** Deferred to `v2.0`.
- **Tier-1 CLI Verdict Subcommand (`arlog audit verdict`):** Excluded; verdict submission remains MCP-only in `v1.3.1`.
- **Automated Editing of `.mcp.json` on Disk:** `arlog mode mcp-config` prints deterministic JSON to `stdout` only; never mutates project files.
- **Relaxation of Core Governance Invariants:** `SELF_AUDIT_FORBIDDEN`, `TASK_CLAIM_VIOLATION`, `STALE_PROOF`, `ProofMutatedWorkspace`, and `UnverifiedProof` remain strictly fail-closed and `HIGH` severity.
- **New Unapproved Dependencies:** Zero new crates added to the manifest.

## 3. Actors & Trust Model

- **Human Operator (Tier-2 CLI):** Solely authorized to run `arlog mode set`, `arlog mode grant`, `arlog mode revoke-grant`, and configure host-side MCP allowlists using `arlog mode mcp-config`.
- **Independent Auditor (Tier-1 MCP, `--role auditor` or unroled):** Untrusted to modify code, diffs, claims, proofs, or task completion. On `--role auditor`, `arlog_submit_audit_verdict` is the sole mutating tool advertised (alongside the 6 read-only tools); core still enforces distinct-actor separation and circuit-breaker escalation.
- **Orchestrator / Architect / Implementer (Tier-1 MCP):** Explicitly blocked from invoking `arlog_submit_audit_verdict` when running with `--role orchestrator`, `--role architect`, or `--role implementer`. Unroled MCP servers expose `arlog_submit_audit_verdict` and keep verdict payloads on `arlog_append_event` backward-compatible.
- **Passive Monitor (`--read-only` MCP / CLI):** Zero-write access; `arlog_submit_audit_verdict` is never advertised or accepted.

## 4. Core Invariants & Hard Bounds

1. **100% Hash-Chain Backward Compatibility:** Every `v1.0–v1.3.0` ledger verifies with identical BLAKE3 digests. Additive event fields (such as optional multi-path entries on `file_diff`) contribute zero bytes when omitted/empty.
2. **Mode Transition Audit Anchor:** `arlog mode set` records a Tier-2 `HumanDecision` on the active branch so `UNROLED_ORCHESTRATED_MUTATION` counts only Tier-1 mutations occurring strictly after orchestration was enabled, falling back to the earliest orchestrated signal (active grant, governed phase, or role-tagged event) for existing pre-`v1.3.1` sessions.
3. **Autonomous Grant Accounting for Chores:** In `master_autonomous`, any Tier-1 `StateUpdate` on a `chore` task not yet listed in the active grant's consumed tasks requires an active grant with remaining capacity and consumes one slot; terminal or follow-up updates on an already-admitted task never double-consume.
4. **Superseded Proof Downgrade Rule:** A proof's dirty-tree or truncated-digest flag is downgraded to `LOW` (`SUPERSEDED_PROOF_RISK`) if and only if the proof is not cited in the task's completion evidence and a strictly newer clean, OS-verified `GREEN` proof exists for that task (or the task completed with all-clean OS-verified proof evidence). `ProofMutatedWorkspace` and `UnverifiedProof` are never downgraded.
5. **Hard Bounds:**
   - Dedicated audit verdict summary cap: `2,048` bytes (redacted and zeroized before persistence).
   - `file_diff` multi-path list cap: max `32` paths per event, each `<= 512` bytes; per-task `modified_files` cap remains `64` unique normalized entries.
   - `status --task` quoted scalar truncation must never slice inside the truncation marker (`... [truncated]`), preserving the strict `512..=8,192` byte total handoff budget.
   - Bundled skill caps remain unchanged: `SKILL.md <= 8,192` bytes, `references/cli.md <= 16,384` bytes, MCP `initialize.instructions <= 2,048` bytes.
   - Core architectural boundaries unchanged: hexagonal purity in core, zero unsafe code, synchronous execution only, unwind panic strategy.

## 5. Failure & Edge-Case Policy

- **Unauthorized Role on `arlog_submit_audit_verdict`:** Running under `--role orchestrator|architect|implementer` fails closed with `ROLE_UNAUTHORIZED`, records a rate-guarded `RoleViolation` security audit event on the active branch, and mutates zero task state. Running under `--read-only` rejects with `READ_ONLY_MODE`.
- **Self-Audit / Phase Violation / Circuit Breaker via `arlog_submit_audit_verdict`:** Enforces the exact same Step Contract, `SELF_AUDIT_FORBIDDEN`, anti-replay proof freshness, and `max_audit_rounds` atomic `ESCALATE` circuit breaker as `arlog_append_event`.
- **Exhausted Grant on `chore` Task:** Attempting a new Tier-1 `chore` task in `master_autonomous` with no grant or at `N + 1` fails closed with `AUTONOMOUS_GRANT_REQUIRED` / `AUTONOMOUS_BUDGET_EXHAUSTED` and records a `StepContractViolation` security audit event.
- **Halted Branch on `arlog mode set`:** Fails closed with `BRANCH_HALTED` before modifying config or appending the mode-change decision, preventing silent drift between workspace config and halted ledger state.
- **Malformed `file_diff` Paths:** Rejects with `INVALID_INPUT` if neither a non-empty single path nor a non-empty path list is provided, if path count exceeds `32`, or if any path is empty or exceeds `512` bytes.
- **Pre-`v1.2` Task Missing Activity Seq:** `MISSING_TASK_RATIONALE` resolves the task's last recorded event seq from the ledger instead of emitting `seq: 0` (omitting `seq` if no event exists).

## 6. Open Risks / Deferred Decisions

- **Shell-Only Auditor Subagents (`DEFERRED`):** Subagents without MCP tool access cannot submit verdicts via CLI in `v1.3.1`; defer CLI verdict submission unless a concrete non-MCP harness demands it.
- **Per-File Working-Tree Digest Cap (`DEFERRED`):** Keeping the `1 MiB` per-file git digest cap preserves bounded proof overhead; large binary builds should continue running clean post-commit proofs (now cleanly downgraded in `AuditDigest`).

## 7. Settled Trade-Off Decisions

| Decision | Chosen Option | Rejected Alternative(s) | Cost Accepted |
| :--- | :--- | :--- | :--- |
| **Auditor Verdict Surface** | Dedicated `arlog_submit_audit_verdict` MCP tool (sole write tool on `--role auditor`) + stdout `arlog mode mcp-config` | (a) Also add CLI `arlog audit verdict`; (b) Only add `mcp-config` | Unroled MCP grows from 11 to 12 tools; shell-only subagents without MCP still cannot record verdicts directly |
| **`chore` Tasks Under Autonomous Grants** | Count new Tier-1 `chore` tasks against the branch `master_autonomous` grant budget | (a) Exempt chores with an audit flag; (b) Keep chores silently exempt | Operators must size `--tasks` to include release/housekeeping chores (e.g., `--tasks 3` for 2 features + 1 release bump) |
| **Superseded Dirty/Truncated Proofs** | Downgrade non-cited superseded dirty/truncated proofs to `LOW` (`SUPERSEDED_PROOF_RISK`) | (a) Omit completely; (b) Keep all historical runs `HIGH`/`MEDIUM` | Adds one `LOW` advisory code; historical messy runs remain visible as `LOW` rather than completely silent |
| **Multi-Path `file_diff` Handling** | Normalize/dedupe comma-separated `file_diff.path` in reducer + accept optional `paths` array in MCP `file_diff` | (a) Doc-only guidance; (b) Defer cleanup | Minor added input validation and comma-splitting logic (paths containing literal commas would split if passed in legacy single `path` string) |
| **Mode Transition Audit Cutoff** | Record Tier-2 `HumanDecision` on `arlog mode set` + fallback to earliest orchestrated event in existing sessions | (a) Leave `mode set` config-only; (b) Require session rollover on every mode switch | `arlog mode set` now requires an unhalted active branch to append one Tier-2 decision event |
