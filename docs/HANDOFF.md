# Session Handoff — arlog

### 1. State Snapshot
- **Release / Goal:** **`v2.2.0` Ready** — Configurable Proof Environment Scrubbing (`proof_env`) & Required Suite Completion Gate (`required_completion_suite`) implemented across Slices 30–31 with zero new crates.
- **Git State:** `main` with Slice 30 (`slice-30-proof-env-policy`) and Slice 31 (`slice-31-required-suite-gate`) implemented and OS-verified on top of `9e9369a` (`origin/main`).
- **Stage in Loop:** Implementation, independent read-only red-team audits, and OS-verified quality gates complete for Slices 30–31; ready for human git commit / push / `v2.2.0` tag & skill refresh (`arlog skill install --gemini --force`).

### 2. Completed & Verified
- **Slice 30 (`slice-30-proof-env-policy`, `docs/specs/30-proof-env-policy.md`):**
  - Pure `ProofEnvPolicy` / `ProofEnvMode` (`scrub` default, `inherit` escape hatch), backward-compatible 25-var `SAFE_ENV_BASELINE` (+ Windows roots), non-bypassable case-insensitive 8-var `HARD_DENY_ENV_KEYS` floor, exact + single prefix/suffix `*` `extra_deny` patterns, and `resolve_allowed_env<V>`.
  - Unified policy wiring in `OsProofVerifier`, `OsEnvironmentProvider`, and `WorkspaceRuntime` (open + hot-reload); stack `passthrough` extras on all 4 `init --preset` ecosystems.
  - Strictly additive `EventDetail::Proof` provenance (`env_scrubbed`, `env_passed_keys`), `ProofDetail` surfacing, ephemeral `RED`-proof hints on MCP/CLI/`ProofDetail`, and `RiskFlagCode::ProofEnvUnscrubbed` (`MEDIUM`) in `arlog_get_audit_digest`.
- **Slice 31 (`slice-31-required-suite-gate`, `docs/specs/31-required-suite-gate.md`):**
  - Machine-local `Config.required_completion_suite` with allowlist-aware fail-fast validation (`Config::validate`) and `init --preset` defaulting to `"default"`.
  - Canonical domain-separated length-prefixed command identity (`cmd_blake3`) via `Hasher::compute_bytes_hash` (100% `v1.0–v2.1` BLAKE3 compatible), pure order-independent suite coverage evaluator (`evaluate_required_suite_coverage`), and `ArlogError::RequiredSuiteIncomplete` / MCP `REQUIRED_SUITE_INCOMPLETE` with structured `required_suite`, `missing_steps`, and remediation.
  - Tier-2 human waiver precedence, replay purity (`arlog verify`/`replay` unaffected), `RiskFlagCode::MissingRequiredSuiteProof` (`MEDIUM`) in `arlog_get_audit_digest`, query-time `completion_gate.required_suite` projection in branch/task handoffs & `TaskContextPacket`, embedded `arlog-ops` skill updates (`SKILL.md <= 8 KiB`, `cli.md <= 16 KiB`), `Cargo.toml` `2.2.0`, and `README.md` migration notes.

### 3. Settled Invariants & Rejected Approaches (Do Not Retry)
- **Invariants:** Zero new crates (`ADR-0001`/`ADR-0009`), hexagonal purity in `src/core/`, `#![forbid(unsafe_code)]`, `panic = "unwind"`, 100% offline `arlog mcp` (11 tools / 6 read-only), `SKILL.md <= 8 KiB`, `references/cli.md <= 16 KiB`, MCP instructions `<= 2 KiB`, `v1.0–v2.1` BLAKE3 & Git/relay sync backward compatibility.
- **Rejected:** Shrinking Safe Baseline to POSIX-only (would break existing upgraded repos); forcing `tree_dirty == false` for required-suite completion (reuses existing `GitStateBinding` matching); fuzzy matching legacy truncated display strings for `required_completion_suite` (fails closed on missing `cmd_blake3` at write time); persisting `completion_gate` in `SessionState`.

### 4. Candidate Follow-Ups (Unscheduled)
- Read-only session inspection (`arlog session list` + `--session <ID>` on read commands).
- Optional local `.arlog/config.json` relay ergonomics (`default_relay` URL and/or `disable_git_sync` fail-closed toggle).
- Human-owned doc refresh (only on explicit human approval): update `AGENTS.md` `v1.x` header/boundary #2 note to reference `ADR-0008`/`ADR-0009`.

### 5. Next Exact Step
Commit, push, and tag `v2.2.0` on `main`, build/install locally (`cargo install --path . --locked`), and refresh the installed agent skill (`arlog skill install --gemini --force`).
