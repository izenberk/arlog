# Session Handoff — arlog

### 1. State Snapshot
- **Slice / Goal:** Slice 17 (`17-diagnostics-readonly-mcp-audit-digest`) completed, red-team hardened, and OS-verified (`#65`–`#67` -> `#69`); completes all **v1.2 unified roadmap** slices (Slices 14–17) in `docs/adr/0005-dogfood-anchored-v1-2-roadmap.md`.
- **Git State:** `main` with Slice 17 implementation, docs (`docs/briefs/17-*.md`, `docs/specs/17-*.md`), updated `skills/arlog-ops/SKILL.md`, and integration suite (`tests/diagnostics_readonly_audit.rs`) ready to commit and release (`v1.2.0`).
- **Stage in Loop:** Slice 17 `COMPLETED` and verified; ready for git commit, release prep (`v1.2.0`), or next roadmap slice (`v1.3` proof-gated step contract).

### 2. Completed & Verified
- **Slices 13–16 (Shipped locally on `main`):** Multi-proof suites & `ProofSet` (`a2357e6`), task lifecycle `CANCELLED` / `latest_rationale_seq` / `modified_files` / `goal --clear` (`fb5dfbb`), `GitStateBinding` & fail-closed stale-proof guard (`ca482a0`), ergonomic allowlist admin, `init --preset`, event-seeded `session new [--carry-open]`, `model_id` provenance, and bundled `arlog skill` (`5371ad7`).
- **Slice 17 (Completed `#69` — OS proofs `#65`–`#67`):**
  - **Shared Pure Read-Only Core Analyzer (`src/core/services/diagnostics/{mod,stats,audit}.rs`):** Single zero-I/O hexagon engine powering event filtering, RFC-4180 CSV + OWASP formula-injection neutralization, `O(N)` zero-alloc byte-counted ledger statistics, inline BLAKE3-verified 15-flag cross-model audit digest with strict `max_chars` (`512..=16,384`) budget eviction, and UTF-8-safe byte-ranged proof snippet slicing.
  - **CLI Diagnostics & Export Hygiene (`src/adapters/inbound/cli/{args,handlers,stats}.rs`):** `arlog tail` filters (`--type`, `--task`, `--actor`, `--stage`) applied post-filter across branch history & lock-free `--follow`, zero-dependency `--csv` export (mutually exclusive with `--json`) with ANSI/BiDi stripping & formula neutralization, and read-only `arlog stats [--json]`.
  - **Read-Only MCP & Audit Tools (`src/adapters/inbound/mcp/{mod,protocol,server,tools}.rs`):** `arlog mcp --read-only` (hides all 5 mutating tools from `tools/list`, rejects direct calls with `READ_ONLY_MODE` + remediation, allows in-memory `arlog_get_branch_state(switch: true)`, fails fast on `--default-actor`/`--model-id`), plus `arlog_get_audit_digest` and `arlog_get_proof_detail` in both modes, and updated canonical `skills/arlog-ops/SKILL.md`.
- **Red-Team Hardening (Slice 17 — `#68`):**
  - Stripped full ANSI CSI/OSC sequences before CSV formula-trigger checks so `\x1b[31m=CMD()` cannot smuggle past neutralization.
  - Added fail-closed `verify_event_chain` inside `QueryService::get_ledger_stats` on unhalted branches so `arlog stats` never reports `HEALTHY` on a hash-tampered log.
  - Surfaced ancestor/historical `SecurityAudit` events in `audit_digest` even when `state.sae_windows` was reset on forked branches.
  - Truncated `> 32 B` `flag.task` names under tight `512`-char compaction so `CRITICAL` flags never breach `max_chars`.
- **Verified Gates (OS-verified via `arlog_run_proof` for `slice-17-diagnostics-readonly-mcp-audit-digest`):**
  - `#65` `cargo fmt --all -- --check` — `GREEN`
  - `#66` `cargo clippy --all-targets --all-features -- -D warnings` — `GREEN`
  - `#67` `cargo test --all-targets` — `GREEN` (`182 passed; 0 failed`, including `8` new tests in `tests/diagnostics_readonly_audit.rs` + `1` core unit test)
  - `src/core/` hexagonal purity clean, `#![forbid(unsafe_code)]`, `Cargo.toml` unchanged, `arlog_verify_chain` verified (`69` events).

### 3. Settled Invariants & Rejected Approaches (Do Not Retry)
- **Invariants (`docs/briefs/17-diagnostics-readonly-mcp-audit-digest.md` & `docs/specs/17-diagnostics-readonly-mcp-audit-digest.md`):**
  - All read diagnostics remain 100% ledger-only (zero write locks, zero disk mutations, zero live `git` subprocess calls).
  - `arlog_get_audit_digest` fails closed on corrupt JSONL (`CORRUPT_LEDGER`), but on valid JSONL with `halted: true` or BLAKE3 mismatch returns `integrity_ok: false` + `CRITICAL` flags so read-only auditors stay informed; `arlog stats` (unhalted), `tail`, and `proof_detail` fail closed on hash mismatch (`exit 3`).
  - `arlog_get_proof_detail` slices strictly over persisted `Proof.output_snippet` on valid UTF-8 boundaries (no external blob store).
  - Formula-injection neutralization applies to tabular `--csv` output only; JSON, compact YAML handoff, and Markdown bullet reports stay byte-compatible.
- **Rejected:**
  - *Live `git` probing inside `arlog_get_audit_digest`* — rejected to guarantee deterministic, zero-subprocess read-only audits.
  - *Blanket formula quoting in JSON/YAML/Markdown* — rejected to avoid corrupting timestamps, negative exit codes, and scoped identifiers.

### 4. Open Blockers & Unverified Gaps
- Slice 17 changes are currently uncommitted in the local working tree (`git status`), and `Cargo.toml` version is still `1.1.2` (bump to `1.2.0` + rebuild/reinstall local binary + sync `~/.gemini/config/skills/arlog-ops/SKILL.md` via `arlog skill install --gemini --force` when cutting `v1.2.0`).

### 5. Next Exact Step
Review and commit Slice 17, then cut and tag `v1.2.0` (or test the new binary directly on this repo with `cargo run -- stats` and `cargo run -- tail --type rationale --csv`).
