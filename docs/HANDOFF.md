# Session Handoff — arlog

### 1. State Snapshot
- **Slice / Goal:** **`v1.4.0` Back to Core Ready** — Slice 21 (`21-v1-4-back-to-core`) implemented, independently red-team audited & hardened, and OS-verified after archiving the `v1.3.x` 3-seat orchestration experiment under git tag `archive/v1.3-orchestration`.
- **Git State:** Local archive tag `archive/v1.3-orchestration` created at `v1.3.1` + `AGENTS.md` baseline; `Cargo.toml`/`Cargo.lock` bumped to `1.4.0`; `ADR-0007` accepted (superseding `ADR-0006`); Slice 21 brief/spec/implementation/tests (`tests/v1_4_back_to_core.rs`); pruned Slice 18–20 archived docs & Slice 19/20 orchestration modules (`-9,400+` LOC); refreshed slim `skills/arlog-ops/{SKILL.md,references/cli.md}` and `README.md`. Ready to commit, tag `v1.4.0`, push (including `archive/v1.3-orchestration`), and reinstall locally.
- **Stage in Loop:** Slice 21 verified — ready to commit/tag `v1.4.0` and kick off **`v2.0` (Cross-Machine MCP Server/Client & Multi-Machine Sync)** via `req-analyzer`.

### 2. Completed & Verified
- **Archive (`archive/v1.3-orchestration`):** Preserved `v1.3.0`/`v1.3.1` 3-seat orchestration experiment permanently under git tag `archive/v1.3-orchestration`.
- **Slice 21 (`v1.4.0` Back to Core — `ADR-0007`):**
  - Removed all 3-seat orchestration governance (`src/core/services/governance.rs`, `src/adapters/inbound/cli/mode.rs`, `OrchestrationMode`, `AutonomousRunGrant`, `--role` / `ARLOG_ROLE` / `AgentRole`, `arlog_submit_audit_verdict`, Step Contract `TaskPhase`/`TaskClass`/`AuditVerdict`/`max_audit_rounds`/circuit breaker/lineage).
  - Retained 100% of `v1.2.0` core + Slice 18 Cross-Session Context Bus (`status --task`, `arlog_get_state(task, max_bytes)`, `spec_path`, `context_files`, `depends_on`, `latest_rationale_summary`, single-writer `TaskClaimAction` + Tier-2 `arlog claim`) + Slice 20 core improvements (multi-path `file_diff.paths` with redaction/clamping/legacy comma-split dedup, `SUPERSEDED_PROOF_RISK` downgrade, `MISSING_TASK_RATIONALE` non-zero `seq`, `yaml_quote_bounded` suffix fix, `claim` visibility across views).
  - Hardened `scan_segment` (`src/adapters/outbound/filestore/segments.rs`) so complete valid JSON failing schema/enum decoding on the final line fails closed as `CorruptLedger` instead of being misclassified as `TornTail`.
  - Preserved tolerant `.arlog/config.json` read (silently ignores legacy `v1.3` orchestration keys and drops them on write) and 100% BLAKE3 compatibility for `v1.0–v1.2` + retained Context Bus / Claim / multi-path `file_diff` ledgers.
  - Slimmed bundled `skills/arlog-ops/SKILL.md` down to `5,466` B (`<= 8,192` B cap) and `skills/arlog-ops/references/cli.md` to `4,693` B (`<= 16,384` B cap); MCP returns cleanly to **11 tools** (default) and **6 tools** (`--read-only`).
  - Independent fresh-context read-only red-team review (`NEEDS HARDENING` -> 1 High + 2 Medium findings + all 5 test blind spots remediated and verified).

### 3. Settled Invariants & Rejected Approaches (Do Not Retry)
- **2-Seat Core Identity (`ADR-0007`):** `arlog` is strictly a 2-seat local execution ledger & Human-Control Gatekeeper (Human in passenger seat as Tier-2 Gatekeeper, Agent as Driver). Do **not** re-introduce 3-seat orchestration modes, 4-role MCP RBAC, autonomous run grants, or enforced Step Contracts.
- **Invariants:** Hexagonal purity in `src/core/`, `#![forbid(unsafe_code)]`, `panic = "unwind"`, zero unapproved crates in `Cargo.toml`, 100% `v1.0–v1.2` + Context Bus + Claim + multi-path `file_diff` BLAKE3 compatibility, default `1` active mutating claim per branch, `SKILL.md <= 8 KiB` (`5,466` B), `references/cli.md <= 16 KiB` (`4,693` B), MCP instructions `<= 2 KiB`.
- **Upgrading `v1.3.x` Ledgers:** Legacy `.arlog/config.json` upgrades transparently; old `v1.3.x` sessions containing removed orchestration events (`role`, `phase`, `orchestration_mode`, `autonomous_grant_tasks`, `STEP_CONTRACT_VIOLATION`, `ROLE_VIOLATION`) fail verification cleanly (`HashChainMismatch` / `CorruptLedger`) and should roll over via `arlog session new` or be inspected with `archive/v1.3-orchestration`.

### 4. Open Blockers & Unverified Gaps
- None (commit & tag `v1.4.0`, push `main` + tags `v1.4.0` and `archive/v1.3-orchestration`, reinstall local binary `cargo install --path . --force`, and refresh installed `arlog-ops` skill via `arlog skill install --gemini --force`).

### 5. Next Exact Step
Commit Slice 21 (`v1.4.0`), tag `v1.4.0`, push `main` + tags (`archive/v1.3-orchestration`, `v1.4.0`), reinstall local `arlog` (`v1.4.0`) + slim `arlog-ops` skill, and optionally roll over session (`arlog session new`) before kicking off **`v2.0` (Cross-Machine MCP Server/Client & Multi-Machine Sync)** via `req-analyzer`.
