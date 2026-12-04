# arlog Dogfooding Analysis & Improvement Guideline

**Date:** 2026-12-04  
**Baseline Version:** `arlog v1.1.2` (`b3ba752`)  
**Primary Corpus:** `../web-rust/.arlog/sessions/2026-12-02-001/branches/main/` (84 events, 45.0 hours across 3 calendar days, 19 tasks, 8 git commits)  
**Secondary Validation Corpus:** `.arlog/sessions/2026-12-03-001/branches/main/` (`arlog` self-dogfooding: 27 events, 2.2 hours, 3 tasks)

---

## 1. Executive Telemetry Summary

| Metric | `../web-rust` (Primary) | `arlog` (Secondary) | Signal |
| :--- | ---: | ---: | :--- |
| **Total events / ledger size** | 84 events / 210,963 B (206.0 KiB) | 27 events / 59,177 B (57.8 KiB) | Hash chains `VERIFIED`, 0 halts, 0 torn tails |
| **Time span / idle gaps ≥30m** | 45.0 h / 7 gaps (up to 20.0 h) | 2.2 h / 1 gap (41 m) | Multi-day work stuffed into 1 session |
| **`proof` events (count / bytes)** | 41 (48.8%) / 177,081 B (**83.9%**) | 9 (33.3%) / 45,054 B (**76.1%**) | Passing `cargo test` snippets dominate disk & reports |
| **`state_update` events** | 25 (29.8%) / 18,434 B (8.7%) | 6 (22.2%) / 3,566 B (6.0%) | High-value summaries; 44% exceed 256 B |
| **`rationale` events** | 12 (14.3%) / 11,915 B (5.6%) | 10 (37.0%) / 9,043 B (15.3%) | **100%** (12/12) of `reason` fields exceed 256 B |
| **`intent` / `human_decision` / `human_request`** | 4 / 2 / 0 | 0 / 1 / 1 | Allowlist friction caused the only blocking gate |
| **`tool_call` / `file_diff` / `security_audit`** | 0 / 0 / 0 | 0 / 0 / 0 | 0% adoption across 111 real events |
| **Proof stages (`GREEN` / `RED`)** | 41 / 0 | 9 / 0 | Used as final compliance stamp, not TDD repro |
| **Tasks (`COMPLETED` / `PENDING`)** | 15 / 4 (all 4 stale from Day 1) | 3 / 0 | No way to close/cancel pivoted roadmap tasks |
| **Multi-proof completed tasks (>1 proof)** | 10 / 15 (66.7%, up to 6 proofs) | 3 / 3 (100%, 3 proofs each) | Real gates are multi-command suites |
| **`status --handoff` size** | 6,961 B / 217 lines (42.5% of 16 KiB) | ~2.8 KiB | `tasks:` already uses **46.6%** (3,243 B) of handoff |
| **`report --stdout` size** | 196,782 B / **4,039 lines** | ~52 KiB | Unreadable wall of repeated passing `cargo test` logs |
| **`session.md` freshness** | Frozen at `seq #8` (Dec 2 17:34) | N/A | 76 events stale behind live ledger (`seq #84`) |

### What Worked Well (Preserve These Invariants)
- **Zero-corruption local-first durability:** 111 events across two repos, multiple chat sessions, and overnight gaps verified cleanly (`BLAKE3` chain intact, 0 lock failures, 0 halts).
- **OS-verified completion discipline:** Every completed task (18/18 across both repos) had real OS-executed `GREEN` proof backing—zero self-reported fake completions.
- **High signal-to-noise event log:** Agents respected `arlog-ops` discipline and avoided micro-event spam (`0` `tool_call` noise).
- **Compact handoff & timezone support (`v1.1.2`):** `status --handoff` + `ARLOG_TZ=+07:00` gave fast, readable session resumes without blowing context windows.

---

## 2. Evidence-Backed Findings & Improvement Guidelines

Improvements are prioritized by empirical impact (`P0` = structural scaling/correctness friction already biting at Day 2; `P1` = schema/lifecycle debt; `P2` = observability & ergonomics). All proposals preserve `AGENTS.md` hard boundaries (hexagonal purity in `src/core/`, local-first sync, zero `unsafe`, deny-by-default verifier with no shell wrappers).

---

### P0 — Critical Friction Observed Immediately in Dogfooding

#### G1. Multi-Command Proof Suites & Multi-Proof Completion Evidence
- **Observed Data:**
  - `web-rust` defines `./scripts/quality-gates.sh` (running `package-arlog-bundle.sh --verify`, `npm run typecheck/test/build`, `cargo fmt`, `cargo clippy`, `cargo test`, and `test-deploy-pull.sh`).
  - Because `arlog` forbids shell wrappers, agents ran **5–6 separate `arlog_run_proof` calls per task** (`#10–#14`, `#21–#25`, `#29–#33`, `#37–#41`, `#48–#53`), while the two bash verification scripts in `quality-gates.sh` could not be verified inside `arlog` at all.
  - Across both repos, **13 of 18 completed tasks (72%)** ran multiple proofs, yet `CompletionEvidence::Proof { seq }` only links **one** sequence number. Agents worked around this by pasting `"verified across OS proofs #10-#14"` into free-text `note` (which then got truncated in handoff).
- **Root Cause:** Single-proof evidence schema (`src/core/domain/event.rs`) and single-command `arlog_run_proof` without declarative multi-step proof profiles.
- **Improvement Guideline:**
  1. **Add declarative `proof_suites` in `.arlog/config.json`** (Tier-2 human-owned config): named ordered lists of direct `(program, args, timeout_secs)` steps executed sequentially by `arlog` itself—**still zero shell invocation**, every step validated against `allowlist` (or the suite itself acts as an explicit human-approved allowlist of direct argv vectors), failing fast on the first non-zero exit.
  2. **Support multi-proof completion evidence:** Extend `CompletionEvidence` (backward-compatible) to allow `proof_seqs: Vec<u64>` (or `kind: "proof_set", seqs: [10, 11, 12, 13, 14]`), validating that every referenced `seq` is a prior `OS-VERIFIED GREEN` proof for the task.

#### G2. Fix Misleading `TaskRecord.attempts` Semantics
- **Observed Data:**
  - `platform-redesign-v1` passed all 6 quality-gate commands on the first try with **0 failures** (`#48–#53` all `GREEN`), yet `state.json`, `status`, and `status --handoff` report **`attempts: 6`**.
  - Similarly, `arlog-tooling-and-docs`, `responsive-web-ui`, `arlog-v1-1-1-bundle-and-docs`, and `arlog-v1-1-2-tz-and-release` all report **`attempts: 5`** despite 0 failed runs.
- **Root Cause:** `src/core/domain/reducer.rs` line 42 unconditionally executes `record.attempts = record.attempts.saturating_add(1)` on every `Proof` event regardless of stage (`RED` vs `GREEN`) or distinct command.
- **Improvement Guideline:**
  - Track distinct counters in `TaskRecord` (with backward-compatible serde defaults): `proof_count` (total proofs), `failed_proofs` (`RED` count), and `passed_proofs` (`GREEN` count)—or clarify dashboard/handoff display as `proofs: 5 (0 failed)` instead of `Attempts: 5`.

#### G3. Tame `Proof(GREEN)` Output Bloat in Ledger & Markdown Reports
- **Observed Data:**
  - `proof` events are **83.9% of `events.jsonl` bytes** in `web-rust` (177.1 KiB / 206.0 KiB) and **76.1%** in `arlog`.
  - Every `cargo test --workspace` `GREEN` run stores **~10.3–11.6 KiB** (~235 lines of `Compiling ...`, `test ... ok`, `Doc-tests ... 0 passed`). Repeating this 13 times bloated `arlog report --stdout` to **4,039 lines (196.8 KiB)** for 84 events.
- **Root Cause:** `OsProofVerifier` captures up to `16,384 B` identically for `GREEN` and `RED` runs, and `markdown.rs` dumps the full `output_snippet` inline for every proof.
- **Improvement Guideline:**
  1. **Asymmetric capture budget in config (optional override, sensible defaults):** Keep full `16 KiB` tail capture for `RED` (failing) proofs where stack traces matter, while supporting a compact cap or tail-summary (e.g., last `2 KiB` or configurable `green_output_max_bytes`) for `GREEN` proofs—while always recording an `output_sha256` / `output_bytes` digest if truncated so cryptographic provenance remains intact.
  2. **Readable `arlog report` modes:** Add `--summary` / `--no-proof-output` (and/or collapse `GREEN` proof snippets inside `<details><summary>Output (235 lines, 10.9 KiB)</summary>...</details>` by default or via `--fold-proofs`), keeping `RED` failures expanded inline.

#### G4. Fix `status --handoff` Scaling & Information Density
- **Observed Data:**
  - At just 19 tasks (2.5 days), `handoff` is **6,961 B (42.5% of the 16 KiB cap)**. `tasks:` alone consumes **3,243 B (46.6%)** because all 15 historical `COMPLETED` tasks are emitted verbatim on every session start (~171 B/task). At ~65–80 tasks, `tasks:` will starve `decisions` and `delta_events`.
  - **`decisions:` is opaque:** `RecordedDecision` (`src/core/domain/state.rs:144-152`) omits decision text, so `handoff` renders only `- seq: 4 / tier: "AGENT_RECORDED"` (87 B of useless pointer metadata that forces extra tool calls).
  - **100% of `rationale.reason` (12/12, avg 535 B) and 44% of `state_update.note` (11/25, avg 298 B)** get truncated at `MAX_SINGLE_LINE_BYTES = 256` in `delta_events`—even when 9.4 KiB of the 16 KiB handoff budget sits unused!
- **Root Cause:** Static 256 B line truncation (`src/adapters/outbound/projector/mod.rs:20`), unbounded `COMPLETED` task emission (`handoff.rs:68-77`), and missing `summary` field on `RecordedDecision`.
- **Improvement Guideline:**
  1. **Window completed tasks in `handoff` and `dashboard`:** Always render all active tasks (`BLOCKED`, `FAILED`, `IN_PROGRESS`, `PENDING`), render only the **most recent $K$ completed tasks** (e.g., `K = 5`, sorted by completion seq descending rather than alphabetically), and emit a 1-line rollup `completed_tasks_archived: 10` (with `arlog status --all` to list everything).
  2. **Store bounded `summary` (e.g., `<= 256 B` of `decision`) on `RecordedDecision`:** Populate it in `reducer.rs` so `decisions:` in both `status` and `status --handoff` immediately displays *what* was decided (`decision: "Phase 1 architecture & safety guardrails locked"`).
  3. **Raise/adapt `delta_events` field limit in `handoff`:** Increase `rationale.reason` and `state_update.note` display cap from `256 B` to e.g. `512–640 B` (still strictly bounded under the `16 KiB` handoff ceiling via existing budget accounting).

---

### P1 — Schema–Reducer Drift & Lifecycle Gaps

#### G5. Close Dead Schema Fields & Link Rationales to Tasks
- **Observed Data:**
  - 100% of tasks (22/22 across both repos) have `"latest_rationale_seq": null` and `"modified_files": []` in `state.json`.
  - `rationale` is the #1 carrier of Brief/Spec/Red-Team milestones (22 events across both repos), yet rationales have no `task` link.
- **Root Cause:** `src/core/domain/reducer.rs:141-144` explicitly ignores `Rationale`, `ToolCall`, `FileDiff`, and `SecurityAudit` (`=> {}`), leaving `TaskRecord.latest_rationale_seq` and `TaskRecord.modified_files` permanently dead!
- **Improvement Guideline:**
  1. Add optional `task?: string` to `rationale` payload (backward-compatible) and wire `reducer.rs` to set `record.latest_rationale_seq = Some(event.seq)`.
  2. Wire `file_diff` (with optional `task?: string`) or replace manual per-file `file_diff` burden with optional `artifacts?: Vec<String>` / `git_commit?: string` on `state_update` (since agents already manually wrote spec paths and commit SHAs like `0b4ebba` into `note` text).

#### G6. Task Closure (`CANCELLED`/`DEFERRED`), Goal Completion, and Session Rollover
- **Observed Data:**
  - 4 tasks created on Day 1 (`phase-1-baseline-verification`, `phase-2-lab-storage`, `phase-2-lab-sympathy`, `phase-3-lab-consensus`) remained `PENDING` permanently at the top of `status` and `handoff` even after the project pivoted and shipped `v0.2.0` / `v0.2.1`.
  - `current_goal` (`"check UX and UI of each section to improve it"`, `#71`) went stale across `#75–#84` (`release-v0-2-0`, `brand-identity-logo-and-theme`, `release-v0-2-1`), and earlier goals (`#1`, `#9`, `#17`) vanished from `state.json`.
  - One session (`2026-12-02-001`) stretched across 3 days, 4 goals, and 4 releases with no clean rollover.
- **Root Cause:** `TaskStatus` lacks a terminal non-completed state (`CANCELLED` / `DEFERRED`), `goal` has no clear/complete verb, and there is no `arlog session new` command.
- **Improvement Guideline:**
  1. **Add `CANCELLED` (or `SUPERSEDED`/`DEFERRED`) to `TaskStatus`** (requires a non-empty `note` explaining why; forbidden from setting `evidence`) so pivoted roadmap tasks leave the active queue cleanly without faking `COMPLETED`.
  2. **Add Tier-2 `arlog session new [--carry-open]`:** Starts a fresh session (`YYYY-MM-DD-NNN`), updates `.arlog/HEAD`, and optionally seeds open (`PENDING`/`IN_PROGRESS`/`BLOCKED`) tasks + active Tier-2 decisions from the previous session.
  3. **Allow clearing/closing a goal** (`arlog goal --clear` or `arlog goal --done`) so stale goals don't mislead the next session.

#### G7. Eliminate Day-1 Allowlist Onboarding Friction (Without Weakening Deny-by-Default)
- **Observed Data:**
  - In **both** `web-rust` (`#5`) and `arlog` (`#5` blocking `human_request`), `arlog init` wrote `"allowlist": []`, causing the very first verification attempt to block until a human manually edited `.arlog/config.json`.
- **Improvement Guideline:**
  - Add a **Tier-2 CLI helper** `arlog allowlist add <PROGRAM> --prefixes <A,B,C> [--timeout <SECS>]` (plus `arlog allowlist list` / `remove`) that validates rules via `Config::validate()` and atomically updates `.arlog/config.json`.
  - Optionally add `arlog init --preset rust|node|go|python` (explicit human opt-in flag—never silent auto-allow!) or print copy-pasteable `arlog allowlist add ...` suggestions when `Cargo.toml` / `package.json` is detected during `arlog init`.

#### G8. Prevent Stale `session.md` Drift
- **Observed Data:**
  - `web-rust/.arlog/.../session.md` stayed frozen at `seq #8` (Dec 2) while `events.jsonl` advanced to `seq #84` (Dec 4).
- **Improvement Guideline:**
  - Surface a subtle warning line in `arlog status` when branch `session.md` exists and is older than `state.json` (or `session.md` records `Last Seq < state.last_seq`), e.g. `Note: session.md is stale (run 'arlog report --write' to refresh)`.
  - Optionally support a `config.json` flag `"auto_refresh_report": false` (opt-in) or keep `arlog report --write` explicit while warning on staleness.

---

### P2 — Observability, Traceability & Developer Ergonomics

#### G9. Capture Proof `duration_ms` and Optional Git Provenance
- **Observed Data:**
  - `Proof` records `exit_code`, `stage`, and `output_snippet`, but **no execution duration** (`duration_ms`).
  - Correlating the 8 git commits in `web-rust` against the 84 ledger events required manual timestamp matching and grepping free-text `note` fields.
- **Improvement Guideline:**
  - Add `duration_ms: u64` (measured monotonically in `OsProofVerifier`) to `EventDetail::Proof` (optional/default `0` for v1 backward compatibility).
  - Add optional `git_head: Option<String>` (short SHA + `-dirty` suffix if applicable, read-only) on `Proof` and/or `StateUpdate` so audits directly tie verified builds to git commits.

#### G10. Filtered Event Inspection & Built-In Ledger Telemetry (`arlog tail --filter` & `arlog stats`)
- **Observed Data:**
  - With 49% of events being `proof`s, skimming architectural history in `arlog tail` is noisy, and inspecting ledger health required a custom Python script.
- **Improvement Guideline:**
  - Add filter flags to `arlog tail`: `--type <rationale,state_update,...>`, `--task <NAME>`, `--actor <ACTOR>`, `--stage <RED|GREEN>`.
  - Add `arlog stats` (read-only CLI): prints event counts & byte share by type, task completion & failure rates, stale `PENDING` tasks, handoff byte budget utilization (`6,961 / 16,384 B (42.5%)`), and `session.md` freshness.

#### G11. Canonical Actor Identity & `arlog-ops` Skill Refinements
- **Observed Data:**
  - Actor strings drifted mid-project in `web-rust`: `antigravity` (29 events) vs `antigravity-client` (10 events).
  - 9/15 completed tasks (60%) skipped `IN_PROGRESS` during rapid polish loops, and 0/50 proofs across both repos were `RED`.
- **Improvement Guideline (Product + `arlog-ops` Skill):**
  - Support `ARLOG_ACTOR` env var (or `.mcp.json` `env` / `arlog mcp --default-actor <NAME>`) so MCP calls default to a consistent agent name instead of ad-hoc per-turn strings.
  - Update `arlog-ops` skill guidance:
    1. Clarify two task tiers: **Spec-driven slices** must log `IN_PROGRESS` + `rationale` (Brief/Spec/Red-Team) + proofs + `COMPLETED`; **micro-iterations / polish fixes** may go directly `Proof(GREEN)` → `COMPLETED` with concise `note` (matching observed natural workflow).
    2. Encourage `RED` repro proofs specifically for **bug fixes and regression hunts** (high value) rather than forcing artificial `RED` runs on greenfield features.
    3. Instruct agents to close/cancel abandoned `PENDING` tasks once `CANCELLED` status lands, and to run `arlog report --write` only at release/handoff boundaries (or remove stale `session.md`).

---

## 3. Recommended Implementation Roadmap (Next Slices)

| Priority | Proposed Slice | Scope & Key Deliverables | Schema Compatibility |
| :---: | :--- | :--- | :--- |
| **P0** | **Slice 12: Handoff & Dashboard Signal Upgrade** | `RecordedDecision.summary`, completed-task windowing (`K=5` + rollup + `status --all`), `proof_count` vs `failed_proofs` display, raised `delta_events` single-line cap (`512 B`), stale `session.md` notice | Additive fields with `#[serde(default)]` (100% v1 backward-compatible) |
| **P0** | **Slice 13: Multi-Proof Evidence & Proof Suites** | `proof_suites` in `.arlog/config.json` (zero-shell sequential execution), `CompletionEvidence::ProofSet { seqs }`, `duration_ms` on `Proof`, `arlog report --summary` / `<details>` proof folding + optional `green_output_max_bytes` | Additive enum variant & config fields (v1 compatible) |
| **P1** | **Slice 14: Task Lifecycle & Schema Wiring** | `TaskStatus::Cancelled` (requires `note`), optional `task` on `rationale` wired into `TaskRecord.latest_rationale_seq`, wire `file_diff` or `artifacts`/`git_head`, `arlog goal --clear` | Additive enum variant & optional fields |
| **P1** | **Slice 15: Ergonomic Admin & Session Rollover** | `arlog allowlist add/list/remove`, `arlog init --preset`, `arlog session new [--carry-open]`, `ARLOG_ACTOR` / `arlog mcp --default-actor` | CLI-only + `.arlog/HEAD` rollover |
| **P2** | **Slice 16: Query & Ledger Diagnostics** | `arlog tail --type/--task/--actor`, `arlog stats` (byte breakdown, handoff budget meter, stale task/report check) | Read-only CLI / QueryPort |

---

## 4. Verification Protocol for Every Proposed Slice
Before implementing any slice above, follow the repository contract in `AGENTS.md`:
1. Run `req-analyzer` to freeze a Requirements Brief in `docs/briefs/12-*.md`.
2. Run `jit-spec` to draft and lock a Technical Spec in `docs/specs/12-*.md` (human sign-off required to move `DRAFT` -> `LOCKED`).
3. Implement strictly from the `LOCKED` spec (`spec-implement`), preserving hexagonal purity in `src/core/`, `#![forbid(unsafe_code)]`, and v1 ledger replay compatibility against the real `../web-rust/.arlog` corpus as a regression fixture.
4. Verify via `arlog_run_proof` (`cargo fmt`, `cargo clippy -D warnings`, `cargo test --all-targets`) and run `redteam-review`.
