# Session Handoff — arlog

### 1. State Snapshot
- **Slice / Goal:** Slice 14 (`14-task-lifecycle-wiring`) completed; ready to start **Slice 15 (`15-git-state-binding`)**.
- **Git State:** `main` at `fb5dfbb` (`feat(core,projector,cli,mcp): implement slice 14 task lifecycle and schema wiring`), plus ADR-0005 and this handoff committed & pushed to `origin/main`.
- **Stage in Loop:** Between slices — ready for `req-analyzer` on Slice 15.

### 2. Completed & Verified
- **Slice 13 (`a2357e6`):** Multi-proof evidence (`CompletionEvidence::ProofSet`), zero-shell `proof_suites`, `Proof::{duration_ms, output_bytes, output_blake3}`, `green_output_max_bytes`, and `<details>` `GREEN` folding in `arlog report`.
- **Slice 14 (`fb5dfbb`):** `TaskStatus::Cancelled` (mandatory `note`, forbids `evidence`, blocked by open blocking human gates, archived out of default dashboard/handoff via `cancelled_tasks_archived`), `Rationale.task` -> `latest_rationale_seq`, `FileDiff.task` + `StateUpdate.artifacts` -> deduplicated `modified_files` (capped at `64`), and Tier-2 `arlog goal --clear` (`Intent.cleared`).
- **Red-Team Hardening (Slice 14):** Bounded `FileDiff.path` to `1..=512` B (prevents `state.json` amplification), enforced Tier-2 `HumanCli` authority on `CommandPort::append_event(Intent)`, aligned `goal.trim().is_empty()` across reducer/projectors, and tested fail-closed post-redaction artifact expansion.
- **Verified Gates (OS-verified via `arlog prove --task slice-14-task-lifecycle-wiring --suite quality-gates`):**
  - `#28` `cargo fmt --all -- --check` — `GREEN` (`303ms`)
  - `#29` `cargo clippy --all-targets --all-features -- -D warnings` — `GREEN` (`335ms`)
  - `#30` `cargo test --all-targets` — `GREEN` (`6469ms`)
  - `arlog verify` — `VERIFIED branch main (events: 30)`; `src/core/` hexagonal purity & zero-`unsafe` verified.

### 3. Settled Invariants & Rejected Approaches (Do Not Retry)
- **Invariants (`docs/adr/0005-dogfood-anchored-v1-2-roadmap.md`):**
  - `docs/DOGFOOD_GUIDELINE.md` and actual dogfooded `arlog` v1 usage are the **source of truth** over the external Google Doc research draft whenever they conflict.
  - Extend `Event` / `EventDetail` (9 variants) and `arlog_*` MCP tools **additively** with `#[serde(default, skip_serializing_if = ...)]` so legacy v1 ledgers keep 100% BLAKE3 hash compatibility.
  - Keep `src/core/` free of `std::fs`/`std::process`/`std::net` — git state inspection in Slice 15 MUST sit behind an outbound port trait (`WorkspaceStateProvider`) with a `git` CLI adapter (`--porcelain=v1 -z`) in `src/adapters/outbound/`.
- **Rejected:**
  - *Greenfield `LedgerEntryV2` (2 variants) + 4 renamed MCP tools (`run_verified_command`, etc.)* — conflicts with existing dogfooded Tier-1/Tier-2 gates, `ProofSet`, `proof_suites`, and `arlog_*` MCP contract.
  - *Adding naive `git_head: Option<String>` in Slice 14* — deliberately cut so Slice 15 introduces full `GitStateBinding` (`head_sha` + deterministic BLAKE3 `working_tree_digest` + non-git fallback + stale-proof guard) once without schema churn.
  - *Allowing Tier-1 cancellation of tasks with open blocking human gates* — rejected; `CANCELLED` must pass `ensure_no_blocking_gate`.

### 4. Open Blockers & Unverified Gaps
- Local `.arlog/` is gitignored; on a fresh machine, run `arlog status --handoff` only if `.arlog/` exists there (do not auto-run `arlog init` without user approval).
- On this machine's `.arlog`, tasks `slice-13-multi-proof-suites` and `slice-14-task-lifecycle-wiring` remain `IN_PROGRESS` (`verification: PROVEN`) because this session ran in CLI-only mode (no `arlog_*` MCP tool to append Tier-1 `state_update` `COMPLETED`).

### 5. Next Exact Step
Run `req-analyzer` -> `jit-spec` -> `spec-implement` -> `redteam-review` for **Slice 15 (`GitStateBinding` & Stale-Proof Guard)** per `docs/adr/0005-dogfood-anchored-v1-2-roadmap.md`:
> "Read `docs/HANDOFF.md` and `docs/adr/0005-dogfood-anchored-v1-2-roadmap.md`, then start Slice 15 (`15-git-state-binding`): `WorkspaceStateProvider` port + `git --porcelain=v1 -z` adapter + `GitStateBinding` on `Proof` + stale-proof guard on `StateUpdate(COMPLETED)`."
