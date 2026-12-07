# Session Handoff — arlog

### 1. State Snapshot
- **Slice / Goal:** Slice 15 (`15-git-state-binding`) completed & red-team hardened; ready to start **Slice 16 (`16-ergonomic-admin-session-rollover`)**.
- **Git State:** `main` at `ca482a0` (`feat(core,git,projector,mcp): implement slice 15 git state binding and stale-proof guard`), plus this handoff committed locally (ready to `git push origin main`).
- **Stage in Loop:** Between slices — ready to start `req-analyzer` on Slice 16.

### 2. Completed & Verified
- **Slice 13 (`a2357e6`):** Multi-proof evidence (`CompletionEvidence::ProofSet`), zero-shell `proof_suites`, `Proof::{duration_ms, output_bytes, output_blake3}`, `green_output_max_bytes`, and `<details>` `GREEN` folding in `arlog report`.
- **Slice 14 (`fb5dfbb`):** `TaskStatus::Cancelled`, `Rationale.task` -> `latest_rationale_seq`, `FileDiff.task` + `StateUpdate.artifacts` -> bounded `modified_files` (cap `64`), and Tier-2 `arlog goal --clear`.
- **Slice 15 (`ca482a0`):**
  - Outbound `WorkspaceStateProvider` port + `NoopWorkspaceStateProvider` default (`src/core/ports/outbound.rs`) and direct zero-shell `GitWorkspaceStateProvider` adapter (`src/adapters/outbound/git/{mod,process,porcelain,digest}.rs`) using `git status --porcelain=v1 -z`, unborn `HEAD` handling, read-only staged index diff (`git diff --cached --raw -z` / `git ls-files --stage -z`), `.gitignore`-aware streaming BLAKE3 digest, and explicit `NotAGitRepo` fallback.
  - `GitStateBinding::{Git, NotAGitRepo}` & `UntrackedPolicy::{IncludeContent, NamesOnly, Ignore}` attached additively to `EventDetail::Proof.git_state` and `TaskRecord.latest_proof_git`, plus `Config.git_untracked_policy` (hot-reloaded in `WorkspaceRuntime`).
  - Pre- and post-proof execution workspace capture (strictly outside `.arlog/lock`) recording `mutated_during_proof: true` on mid-proof mutation; strict fail-closed stale-proof guard (`ArlogError::StaleProof` / `WorkspaceStateUnavailable`) on `StateUpdate(COMPLETED)` across single `Proof` and every `ProofSet` member (waiver-only escape via Tier-2 `HumanWaiver`; legacy `git_state: None` and clean `NotAGitRepo -> NotAGitRepo` bypass).
  - Bounded structured `remediation` (`<= 256 B`) across all actionable MCP tool errors (`src/adapters/inbound/mcp/protocol.rs`) + compact inline git provenance tokens in handoff, dashboard, Markdown report, and `tail`.
- **Red-Team Hardening (Slice 15):**
  - Blocked corrupt-`.git` downgrade attack: when `git rev-parse` prints `"not a git repository"` while `.git` exists upward, fail closed with `WorkspaceStateUnavailable`.
  - Preserved raw toplevel path bytes without `.trim()` so repo directories with trailing spaces resolve cleanly.
  - Hashed Unix executable bit (`0o111`) into `FILE\0` digest block so `chmod +x` on an already-dirty tracked file invalidates stale proofs.
  - Added real hanging-subprocess timeout test (`1s` guard), non-blocking FIFO (`SPECIAL\0`) test, `chmod +x` test, and trailing-space toplevel test.
- **Verified Gates (OS-verified via `arlog_run_proof` for `slice-15-git-state-binding`):**
  - `#38` `cargo fmt --all -- --check` — `GREEN`
  - `#39` `cargo clippy --all-targets --all-features -- -D warnings` — `GREEN`
  - `#40` `cargo test --all-targets` — `GREEN` (`159 passed; 0 failed`, including `16` new tests in `tests/git_state_binding.rs`)
  - `src/core/` hexagonal purity clean, zero `unsafe`, `Cargo.toml` unchanged.

### 3. Settled Invariants & Rejected Approaches (Do Not Retry)
- **Invariants (`docs/adr/0005-dogfood-anchored-v1-2-roadmap.md` & `docs/briefs/15-git-state-binding.md`):**
  - Stale-proof guard is strictly fail-closed on `COMPLETED` (no config downgrade/disable switch; Tier-2 `HumanWaiver` is the sole escape hatch).
  - External git probes run strictly outside `.arlog/lock` with hard bounds (`5s` timeout, `4 MiB` stdout, `64 KiB` stderr, `1,000` files, `1 MiB`/file, `16 MiB` total).
  - All `Event` / `EventDetail` additions remain optional with `#[serde(default, skip_serializing_if = ...)]` for 100% legacy v1 BLAKE3 hash-chain compatibility.
- **Rejected:**
  - *Config switch (`warn`/`off`) for stale-proof checks* — rejected to prevent silent downgrade paths.
  - *Aborting/hiding `Proof` events on mid-proof mutation* — rejected; mutated proofs are durably recorded with `mutated_during_proof: true` and blocked at `COMPLETED`.
  - *Using `git write-tree` for index hashing* — rejected because it writes objects into `.git/objects`; read-only `git diff --cached --raw -z` / `git ls-files --stage -z` is used instead.

### 4. Open Blockers & Unverified Gaps
- Local commits (`ca482a0` + handoff) are not yet pushed to `origin/main` (push when ready).
- `arlog-ops/SKILL.md` is not yet tracked/bundled inside the `arlog` repo or release binary (added to Slice 16 onboarding scope below).

### 5. Next Exact Step
Start **Slice 16 (`16-ergonomic-admin-session-rollover`)** per `docs/adr/0005-dogfood-anchored-v1-2-roadmap.md`:
> "Read `docs/HANDOFF.md` and `docs/adr/0005-dogfood-anchored-v1-2-roadmap.md`, then start Slice 16 (`16-ergonomic-admin-session-rollover`): `arlog allowlist add/list/remove`, `arlog init --preset`, `arlog session new [--carry-open]`, `ARLOG_ACTOR` / `arlog mcp --default-actor`, optional `parent_session` / `model_id` metadata, **plus built-in skill & MCP onboarding** (track canonical `skills/arlog-ops/SKILL.md` in repo embedded via `include_str!` with `arlog skill print/install`, and return concise operational `instructions` in MCP `initialize`)."
