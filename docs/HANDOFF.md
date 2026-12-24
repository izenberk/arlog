# Session Handoff — arlog

### 1. State Snapshot
- **Release / Goal:** **Slice 38 (`v2.3.3` Core & MCP Integrity Bugfixes) Implemented, Red-Team Hardened & Verified** — established post-`v2.3.2` roadmap (`ADR-0010` + `docs/ROADMAP.md`), froze Brief 38, locked Spec 38, implemented all 5 P0 integrity fixes, ran independent adversarial `redteam-review` (0 Critical, 1 High, 3 Medium, 2 Low — all 6 remediated with regression tests), and verified via `arlog` OS proofs.
- **Git State:** `main` clean with post-`v2.3.2` roadmap (`ADR-0010`, `docs/ROADMAP.md`, `README.md`) and Slice 38 (`docs/briefs/38-v2-3-3-core-mcp-integrity.md`, `docs/specs/38-v2-3-3-core-mcp-integrity.md`, `src/`, `tests/v2_3_3_core_mcp_integrity.rs`) committed.
- **Ledger Session:** `2026-12-24-001` (parent: `2026-12-15-001`, branch: `main`, goal: `"Review arlog core logic and feature to figure out improvement of this project"`).

### 2. Completed & Verified (`v2.3.3` — Slice 38)
- **MCP Post-Seal Config Reload (`src/adapters/inbound/cli/workspace.rs`):** Replaced `config_digest` with `applied_config_digest: Option<[u8; 32]>` (`None` on locked-down `Config::default()` fallback) and deferred `self.policy_seal_status` mutation until full config/machines validation succeeds so `arlog policy seal` reloads `.arlog/config.json` in a live MCP process without restart.
- **Torn-Tail Detection (`recovery.rs`, `filestore/mod.rs`, `outbound.rs`, `query.rs`, `audit.rs`):** Added `LedgerStore::read_all_strict` and `read_branch_for_audit_with_anomalies` (forwarded through `Arc<T>`/`&'static T`); `verify_chain` & `verify_attestations` fail closed with `CorruptLedger` on target or ancestor torn tails; `arlog_get_audit_digest` stays operational while reporting `chain_verified = false`, `integrity_ok = false`, and `CRITICAL` `CHAIN_INTEGRITY_FAILED` without leaking host paths.
- **Atomic Filtered `tail --follow` (`query.rs`, `cli/handlers.rs`):** Added `QueryService::get_filtered_events_with_tip` returning `(Vec<Event>, u64)` under a single lock so concurrent appends are never skipped.
- **Rollover Pre-Task Non-Blocking Gates (`core/services/session.rs`):** Preserved all unresolved non-terminal pending gates (including pre-task `Clarify`/`Choice` requests without a `TaskRecord`) during `session new --carry-open`, dropping only `COMPLETED`/`CANCELLED`-task gates.
- **MCP Session-Rollover Resilience (`error.rs`, `mcp/{protocol,server,tools}.rs`):** Added `McpBranchState { session_id, active_branch }`, single-lock `LedgerStore::active_session_and_branches`, and `ArlogError::SessionBranchStale` (`SESSION_BRANCH_STALE`, compact `Box<str>` fields); read-only omitted-branch tools commit resync ONLY on `Ok(_)`, while blind omitted-branch mutations fail closed with explicit resync remediation.

### 3. Settled Invariants & Rejected Approaches (Do Not Retry)
- **Invariants:** Zero new crates by default (`ADR-0001`/`ADR-0009`), hexagonal purity in `src/core/`, `#![forbid(unsafe_code)]`, `panic = "unwind"`, 100% offline `arlog mcp`, `SKILL.md <= 8 KiB`, `references/cli.md <= 16 KiB`, MCP `instructions <= 2 KiB`, `v1.0–v2.x` BLAKE3 & `ARLOGBN2` backward compatibility.
- **Settled Slice 38 Trade-Offs:** Routine `status`/`tail`/`get_state` remain tolerant of unrecovered torn tails while `verify` fails closed and `audit` reports inline `CRITICAL` flags; MCP rollover auto-resyncs read-only calls only on `Ok(_)` and fails closed (`SESSION_BRANCH_STALE`) on blind writes.

### 4. Next Exact Step
Run `req-analyzer` -> `jit-spec` for **Slice 39** (`v2.3.3` `policy_seal.rs`/lock hardening, non-argv passphrase inputs, docs/packaging sync, and multi-OS PR/push CI).
