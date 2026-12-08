# ADR-0007: v1.4 Back to Core — Archive 3-Seat Orchestration, Retain Context Bus & Single-Writer Claims

- **Status:** ACCEPTED (Supersedes ADR-0006)
- **Date:** 2026-12-08
- **Related Docs:** `docs/BLUEPRINT.md` (§1, §2, §14), `docs/adr/0006-v1-3-orchestration-roadmap.md`, `docs/briefs/21-v1-4-back-to-core.md`
- **Archive Tag:** `archive/v1.3-orchestration` (preserves `v1.3.0` and `v1.3.1` verbatim)

## Context

Dogfooding `v1.3.0` and `v1.3.1` exposed a structural mismatch between **3-seat orchestration** and `arlog`'s core identity:

1. **2-Seat Core vs. 3-Seat Orchestration:** `arlog`'s core identity (Blueprint §1–§2) is a **2-seat model** — the Human sits in the passenger seat as the direct Human-Control Gatekeeper, and the AI Agent drives. Moving the human to the backseat (Human → Master Agent → Sub-Agent) caused frequent tactical blockers inside scoped sub-agents and forced `arlog` to absorb ~4,300 lines of orchestration policing (4-role MCP configs, autonomous grant budgets, step-contract state machines, audit-round circuit breakers, lineage tracking, and unroled mutation windows).
2. **Tension with the 6 Engineering Pillars:**
   - *Pillar 2 (Efficiency / 90% Token Saving):* Sub-agent blockers, remediation bounces, and an ~8 KiB skill file eroded token efficiency.
   - *Pillar 4 (Observability):* Backseat delegation re-introduced Developer Blindness inside opaque Master↔Sub-Agent loops and cluttered dashboards with governance machinery.
   - *Pillar 5 (Portability & DX):* Multi-role `.mcp.json` generation and host-specific auto-approval quirks fought drop-in, zero-friction portability.
   - *Pillar 6 (Safety / Human-Control Gatekeeper):* Policing an autonomous Master via budgets and RBAC replaced direct human gatekeeping with complex simulation.
3. **High-Value Core Gems from `v1.3.x`:** Meanwhile, the Cross-Session Context Bus (task-scoped compact handoffs, structured task pointers, slim split skill), single-writer task claims (Pillar 3: Distributed multi-process coordination), multi-path `file_diff`, and `AuditDigest` risk-signal fixes directly strengthened the 2-seat core and the 6 Engineering Pillars.

## Decision

1. **Archive `v1.3.x` Experiment Permanently:** Preserve `v1.3.0`/`v1.3.1` under git tag `archive/v1.3-orchestration`. Do not re-introduce 3-seat orchestration, multi-role MCP RBAC, autonomous grant budgets, or enforced Step Contracts into `arlog`.
2. **Release `v1.4.0` ("Back to Core"):** Surgically prune all 3-seat orchestration governance (`OrchestrationMode`, `AutonomousRunGrant`, `arlog mode`, `--role` / `AgentRole`, `arlog_submit_audit_verdict`, Step Contract phases/task classes/audit rounds/circuit breakers/lineage) while retaining every `v1.3.x` improvement aligned with the 6 Engineering Pillars:
   - Cross-Session Context Bus (`status --task`, `arlog_get_state(task, max_bytes)`, `spec_path`, `context_files`, `depends_on`, `latest_rationale_summary`)
   - Single-Writer Task Claims (`Claim` / `Release` / `Reclaim`, max `1` active claim per branch, Tier-2 `arlog claim`, `TASK_CLAIM_VIOLATION`, `FORCED_CLAIM_RECLAIM`)
   - Multi-path `file_diff` (`paths: Vec<String>`), `SUPERSEDED_PROOF_RISK`, `MISSING_TASK_RATIONALE` seq fix, `status --task` truncation fix, and slim split `arlog-ops` skill + `references/cli.md`
3. **Schema & Upgrade Hygiene:** Preserve 100% BLAKE3 hash-chain compatibility for `v1.0–v1.2` + retained Context Bus / Claim / multi-path `file_diff` ledgers. Drop all removed `v1.3` orchestration event/state/hash fields cleanly (no dead read-only shim). Ignore unknown legacy orchestration keys when reading `.arlog/config.json` and omit them on next write.
4. **Supersede Roadmap §14:** `v1.4.0` establishes the clean local 2-seat core + Context Bus + Single-Writer Claims foundation directly preceding `v2.0` (Cross-Machine MCP Server/Client & Multi-Machine Sync).

## Consequences

- **Leaner Codebase & Skill:** Removes ~4,000+ lines of governance code and shrinks bundled `SKILL.md` back from ~7.9 KiB toward ~3–5 KiB, improving cold-start token efficiency on every session.
- **Cleaner `v2.0` Foundation:** Single-writer `claim` naturally maps to cross-machine writer leases, and `v2.0` auth stays simple (Tier-2 Human, Tier-1 Agent, Read-Only) without 4-role RBAC or autonomous grant sync.
- **Cost Accepted:** Ledgers written under `v1.3.0`/`v1.3.1` that contain removed orchestration fields (`role`, `phase`, `audit_verdict`, `task_class`, `step_contract`, `spec_approval_seq`, `autonomous_grant_tasks`, `orchestration_mode`) will fail deserialization/verification under `v1.4.0` and must start a fresh `v1.4` session or be inspected via `archive/v1.3-orchestration`.
