# ADR-0005: Dogfood-Anchored v1.2 Upgrade Reconciliation & Unified Roadmap

- **Status:** ACCEPTED (Slices 14–17 shipped in `v1.2.0`)
- **Date:** 2026-12-06
- **Related Docs:** `docs/DOGFOOD_GUIDELINE.md` (archived in git history at `v1.2.0`), [arlog Upgrade Research: pstack Findings & Architectural Proposal](https://docs.google.com/document/d/17QxMz3mpynxzhUJUadMGVL3EcLfpKCn3FpFPmpt9izE/edit)

## Context

Two planning inputs inform `arlog`'s evolution beyond v1.1.2:

1. **`docs/DOGFOOD_GUIDELINE.md`** — empirically derived from 111 real ledger events across two active repositories (`../web-rust` and `arlog` self-dogfooding). P0 slices (Slice 12 handoff/dashboard signal upgrade; Slice 13 multi-proof suites, `CompletionEvidence::ProofSet`, proof duration/provenance, and report folding) are already shipped.
2. **Upgrade Research Doc (pstack Findings & Architectural Proposal)** — authored independently without knowledge of the dogfooding findings or Slices 12–13. It proposes high-value Hard Verification Core primitives (deterministic Git working-tree binding + stale-proof invalidation, read-only MCP + cross-model audit digest, bounded proof drill-down, structured remediation errors, handoff metadata, and export formula-injection hygiene), while sketching a greenfield `LedgerEntryV2` (2 payload variants) and 4 renamed MCP tools.

## Decision

1. **Source-of-Truth Precedence:** Where any conflict exists between the Upgrade Research Doc and `docs/DOGFOOD_GUIDELINE.md` / existing `arlog` v1 architecture, **`docs/DOGFOOD_GUIDELINE.md` and actual dogfooded usage win**.
2. **Additive Evolution Over Parallel Rewrite:** Preserve the existing `Event` / `EventDetail` (9 variants), Tier-1 vs. Tier-2 authority gates (`HumanRequest` / `HumanDecision` / proof waivers), `CompletionEvidence::ProofSet`, `proof_suites`, and `arlog_*` MCP tool naming. Do **not** introduce a parallel 2-variant `LedgerEntryV2` or rename existing MCP tools.
3. **Reconciled Capabilities & Unified Slice Sequence:**
   - **Slice 14 (Shipped in `v1.2.0` — `fb5dfbb`):** Dogfood P1 Task Lifecycle & Schema Wiring (`TaskStatus::Cancelled`, `Rationale.task` -> `latest_rationale_seq`, `FileDiff.task` + `StateUpdate.artifacts` -> bounded `modified_files`, `arlog goal --clear`). Deliberately omitted naive `git_head` to avoid colliding with Slice 15.
   - **Slice 15 (Shipped in `v1.2.0` — `ca482a0`):** Upgrade Dogfood G9 (`git_head`) directly into a `WorkspaceStateProvider` outbound port + `git --porcelain=v1 -z` adapter (with explicit non-git fallback), attach `GitStateBinding` (`head_sha`, deterministic BLAKE3 `working_tree_digest`, `is_dirty`, `UntrackedPolicy`, `digest_truncated`) to `Proof` events, and detect/reject stale proofs on `StateUpdate(COMPLETED)` with structured MCP error `code` + `remediation`.
   - **Slice 16 (Shipped in `v1.2.0` — `5371ad7`):** Dogfood P1 (`arlog allowlist add/list/remove`, `arlog init --preset`, `arlog session new [--carry-open]`, `ARLOG_ACTOR` / `arlog mcp --default-actor`), built-in `arlog skill` onboarding + MCP `initialize` instructions, and additive optional `parent_session` / `model_id` metadata for v2.0 readiness without introducing a competing `run_id` concept.
   - **Slice 17 (Shipped in `v1.2.0` — `231e276`):** Unify Dogfood P2 (`arlog tail` filters, `arlog stats`) and Upgrade Doc cross-model review (`arlog mcp --read-only`, `arlog_get_audit_digest` with deterministic risk flags & char budget, `arlog_get_proof_detail` byte-ranged drill-down, and export formula-injection hygiene via `arlog tail --csv`) on one shared read-only core analyzer.
   - **Deferred (v1.3 / v2.0):** Opt-in Proof-Gated Step Contract (`v1.3`); Zero-Knowledge Multi-Machine Sync (`v2.0`).

## Consequences

- Zero rework across Slices 14–17 and 100% backward compatibility with existing v1 ledgers and BLAKE3 hash chains.
- `arlog` remains a pure Verification & Audit Infrastructure Layer (no embedded playbook/prompt router) while gaining deterministic stale-proof protection and token-efficient cross-model audit digests for `redteam-review`.
