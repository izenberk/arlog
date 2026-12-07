# Session Handoff — arlog

### 1. State Snapshot
- **Slice / Goal:** Slice 16 (`16-ergonomic-admin-session-rollover`) completed, red-team hardened, OS-verified (`#49`–`#51` -> `#53`), and committed (`5371ad7`); ready to start **Slice 17 (`17-diagnostics-readonly-mcp-audit-digest`)**.
- **Git State:** `main` at `5371ad7` (`feat(core,cli,mcp,skill): implement slice 16 ergonomic admin, session rollover, and built-in onboarding`), plus this handoff committed locally (ready to `git push origin main`).
- **Stage in Loop:** Between slices — ready to start `req-analyzer` on Slice 17.

### 2. Completed & Verified
- **Slice 13 (`a2357e6`):** Multi-proof evidence (`CompletionEvidence::ProofSet`), zero-shell `proof_suites`, `Proof::{duration_ms, output_bytes, output_blake3}`, `green_output_max_bytes`, and `<details>` `GREEN` folding in `arlog report`.
- **Slice 14 (`fb5dfbb`):** `TaskStatus::Cancelled`, `Rationale.task` -> `latest_rationale_seq`, `FileDiff.task` + `StateUpdate.artifacts` -> bounded `modified_files` (cap `64`), and Tier-2 `arlog goal --clear`.
- **Slice 15 (`ca482a0`):** Outbound `WorkspaceStateProvider` + `GitWorkspaceStateProvider`, `GitStateBinding` on `Proof` events with pre-/post-execution capture, strict fail-closed stale-proof guard on `COMPLETED`, and bounded structured MCP error `remediation`.
- **Slice 16 (`5371ad7` — verified `#49–#51`, completed `#53`):**
  - **Allowlist Admin & Opt-In Presets:** `arlog allowlist list [--json] | add <PROGRAM> (--prefix <P>... | --allow-any-args) [--timeout <SECS>] [--replace] | remove <PROGRAM>` backed by exclusive-lock `FileStore::update_config`; pure domain `InitPreset::{Rust, Node, Go, Python}` (`src/core/domain/presets.rs`) for `arlog init --preset` (narrow allowlist + starter `default` proof suite); plain `arlog init` remains empty allowlist with 1-line read-only manifest hint.
  - **Event-Seeded Session Rollover & `parent_session` Lineage:** Pure core `plan_session_rollover` (`src/core/services/session.rs`) + atomic exclusive-lock `FileStore::rollover_session` (`arlog session new [--carry-open] [--actor <ACTOR>]`) creating `YYYY-MM-DD-NNN` (`001..=999`/UTC day), failing closed on halted/corrupt branches and daily exhaustion, carrying open tasks (`PENDING`/`IN_PROGRESS`/`BLOCKED`/`FAILED` without prior proofs/git bindings), unresolved gates targeting carried tasks, active non-waiver Tier-2 decisions, and active goal as genesis-anchored events; `parent_session` preserved across forks/unhalt/replay and rendered in handoff, dashboard, and report.
  - **Canonical MCP Actor & `model_id` Provenance:** Additive `Event.model_id` cryptographically bound into `Blake3Hasher` via domain-separated `b"model_id\0"` suffix ONLY when `Some` (100% legacy v1 hash compatibility), rendered in handoff, `tail`, and report; MCP actor precedence `per-call > --default-actor > ARLOG_ACTOR > clientInfo.name > agent-mcp` and `model_id` precedence `per-call > --model-id > ARLOG_MODEL_ID > None` (strict fail-fast startup validation with pure 0-byte stdout; `ARLOG_ACTOR` never leaks to Tier-2 CLI commands).
  - **Built-In Onboarding (`arlog skill` + MCP `initialize`):** Tracked canonical `skills/arlog-ops/SKILL.md` (`<= 32 KiB`) embedded via `include_str!`; `arlog skill print` and symlink-/overwrite-safe `arlog skill install (--dir | --project | --claude | --codex | --gemini) [--force]`; concise `<= 2,048 B` `instructions` returned in MCP `initialize`.
- **Red-Team Hardening (Slice 16 — `#52`):**
  - Added `allow_hyphen_values = true` to `allowlist add --prefix` so hyphenated prefixes (`-q`, `-k`) parse cleanly.
  - Hardened `plan_session_rollover` rationale budgeting against JSON-escaped decision+rationale lengths near `65,536 B`.
  - Replaced `.ok()` on `ARLOG_ACTOR`/`ARLOG_MODEL_ID` with explicit `VarError::NotUnicode` fail-closed `EXIT_USAGE` (0 stdout bytes) plus trimmed normalization.
  - Rejected whitespace-only and padded `arlog-verifier` actors in `plan_session_rollover`.
- **Verified Gates (OS-verified via `arlog_run_proof` for `slice-16-ergonomic-admin-session-rollover`):**
  - `#49` `cargo fmt --all -- --check` — `GREEN`
  - `#50` `cargo clippy --all-targets --all-features -- -D warnings` — `GREEN`
  - `#51` `cargo test --all-targets` — `GREEN` (`173 passed; 0 failed`, including `12` new tests in `tests/ergonomic_admin_rollover.rs`)
  - `src/core/` hexagonal purity clean, `#![forbid(unsafe_code)]`, `Cargo.toml` unchanged, `arlog_verify_chain` verified (`53` events).

### 3. Settled Invariants & Rejected Approaches (Do Not Retry)
- **Invariants (`docs/briefs/16-ergonomic-admin-session-rollover.md` & `docs/specs/16-ergonomic-admin-session-rollover.md`):**
  - `Event.model_id` feeds `b"model_id\0"` into BLAKE3 **only** when `Some`, preserving 100% byte-identical v1 hashes.
  - Session rollover is strictly event-seeded from `GENESIS` (never snapshot-only), refuses halted/corrupt branches, carries blocking gates so blocked tasks never silently unblock, and never carries Tier-1 decisions, proof waivers, or prior proofs.
  - `ARLOG_ACTOR` is strictly MCP-only (never applied to Tier-2 CLI commands).
  - `arlog skill install` fails closed on existing files without `--force` and rejects symlinks on `arlog-ops` / `SKILL.md` even with `--force`.
- **Rejected:**
  - *Silent prefix merge on duplicate `allowlist add`* — rejected in favor of explicit `--replace`.
  - *Dumping full `SKILL.md` into MCP `initialize`* — rejected in favor of `<= 2 KiB` operational instructions + `arlog skill print/install`.

### 4. Open Blockers & Unverified Gaps
- Local commits (`ca482a0`..`5371ad7` + handoff) are not yet pushed to `origin/main` (push when ready), and `~/.gemini/config/skills/arlog-ops/SKILL.md` can be synced via `arlog skill install --gemini --force` after rebuilding the installed binary.

### 5. Next Exact Step
Start **Slice 17 (`17-diagnostics-readonly-mcp-audit-digest`)** per `docs/adr/0005-dogfood-anchored-v1-2-roadmap.md`:
> "Read `docs/HANDOFF.md` and `docs/adr/0005-dogfood-anchored-v1-2-roadmap.md`, then start Slice 17 (`17-diagnostics-readonly-mcp-audit-digest`): `arlog tail` filters (`--type`, `--task`, `--actor`, `--stage`), `arlog stats`, `arlog mcp --read-only`, `arlog_get_audit_digest` (deterministic risk flags + char budget), `arlog_get_proof_detail` (byte-ranged drill-down), and export formula-injection hygiene on one shared read-only core analyzer."
