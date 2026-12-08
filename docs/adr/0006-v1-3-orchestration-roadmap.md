# ADR-0006: v1.3 Local AI Orchestration & Cross-Session Context Bus Roadmap

- **Status:** SUPERSEDED BY ADR-0007 (`docs/adr/0007-v1-4-back-to-core.md`)
- **Date:** 2026-12-07
- **Related Docs:** `docs/BLUEPRINT.md` (§2, §6, §14), `docs/adr/0005-dogfood-anchored-v1-2-roadmap.md`

## Context

Self-dogfooding across Slices 13–17 (`v1.2.0`) showed that while single-session per-slice development delivers strong verified output, two structural inefficiencies limit scaling to Master Agent → Sub-Agent orchestration:

1. **Branch-Wide Handoff Bloat:** `arlog_get_state(format: "handoff")` currently returns up to `16 KiB` of branch-wide state (historical completed tasks + raw proof retries) instead of a compact task-scoped context packet, and bundled `arlog-ops/SKILL.md` is `~16 KiB` on every sub-agent spawn.
2. **Missing Orchestration Governance:** Moving the human from manual session-switching up to the monitoring and gatekeeper layer requires deterministic phase control, separation of duties between Implementer and Auditor, anti-swarm concurrency discipline (no multi-slice simultaneous agent swarms), and bounded remediation retries—all before freezing a cross-machine network protocol in `v2.0`.

## Decision

1. **Orchestration First (`v1.3`), Cross-Machine Second (`v2.0`):** Lock cross-session context packets, task ownership, orchestration modes, and proof-gated step contracts locally (100% sync, daemonless, zero new unapproved crates per ADR-001/ADR-002) before introducing cross-machine MCP server/client transport, proof/git locality attestation, and multi-machine sync in `v2.0`.
2. **Hub-and-Spoke Anti-Swarm Model:** Support sequential single-writer execution (`1` active mutating task claim per branch by default) paired with unlimited concurrent read-only readers/auditors (`arlog mcp --read-only`), while relying on existing `arlog fork` / `arlog_get_branch_state` for rare recovery branches. Reject uncontrolled multi-slice concurrent swarms.
3. **Two-Slice `v1.3` Delivery Sequence:**
   - **Slice 18 — Cross-Session Context Bus:** Task-scoped compact handoff packet (default `2,048` B, configurable `512..=8,192` B), structured task context pointers (`spec_path`, up to `16` `context_files`, up to `8` `depends_on` links), single-writer task claim & audited reclaim with fail-closed `SecurityAudit` reporting to both Master and Human, and slim `<= 8 KiB` core `arlog-ops` MCP skill onboarding.
   - **Slice 19 — Orchestration Governance:** Three explicit orchestration modes (`human_manual` default, `master_supervised`, `master_autonomous`), mode-driven defaults with per-task `feature` vs. `chore` classification, opt-in proof-gated Step Contract (`SPEC_LOCKED` → `IMPLEMENTED` → `AUDITED` → `COMPLETED`) with backward remediation rollback capped at `3` audit rounds before auto-escalating to a blocking Human Audit Gate, layered role enforcement (Core distinct-actor/provenance invariant + optional MCP `--role` flags), and orchestration lineage views (`parent_session` / `actor` / `model_id` / phase progress).

## Consequences

- **100% Backward Compatibility:** All `v1.3` additions are strictly additive on existing `v1.0–v1.2` BLAKE3 hash chains, `state.json` snapshots, and `human_manual` workflows.
- **Token & Audit Efficiency:** Sub-agent spawns cut cold-start handoff and skill overhead sharply without sacrificing verification rigor, and `v1.3` can immediately be dogfooded to accelerate `v2.0`.
- **Cost Accepted:** Multi-slice parallel writing on a single branch is intentionally disallowed by default (favoring token efficiency and flow control over raw wall-clock parallelism), and cross-machine remote sync remains deferred to `v2.0`.
