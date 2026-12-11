# Session Handoff — arlog

### 1. State Snapshot
- **Release / Goal:** **`v2.2.0` Shipped & Installed** — Configurable Proof Environment Scrubbing (`proof_env`) and Required Suite Completion Gate (`required_completion_suite`) released at tag `v2.2.0` (`e246ede`), installed locally (`arlog 2.2.0`), with architecture merged into `docs/BLUEPRINT.md` (§15) and completed `v2.2` briefs/specs pruned.
- **Git State:** `main` at `e246ede` (`tag: v2.2.0`, `origin/main`) + post-release documentation merge & cleanup (`docs/BLUEPRINT.md` §15, `docs/HANDOFF.md`, removed `docs/BLUEPRINTv2.2.md`, pruned completed `v2.2` brief/specs).
- **Stage in Loop:** Post-release maintenance & doc cleanup complete; ready for next roadmap slice or QoL release (`v2.2.1` / `v2.3`).

### 2. Completed & Verified
- **`v2.2.0` (`e246ede`, Slices 30–31):**
  - **Slice 30 (`slice-30-proof-env-policy`):** Pure `ProofEnvPolicy` / `ProofEnvMode` (`scrub` default, `inherit` escape hatch), backward-compatible 25-var `SAFE_ENV_BASELINE` (+ Windows roots), non-bypassable case-insensitive 8-var `HARD_DENY_ENV_KEYS` floor, exact + single prefix/suffix `*` `extra_deny` patterns, unified wiring across `OsProofVerifier` & `OsEnvironmentProvider`, additive `env_scrubbed`/`env_passed_keys` provenance, ephemeral `RED` scrub hints, and `PROOF_ENV_UNSCRUBBED` (`MEDIUM`) audit flag.
  - **Slice 31 (`slice-31-required-suite-gate`):** Machine-local `Config.required_completion_suite` with allowlist-aware fail-fast validation, canonical length-prefixed `cmd_blake3` via `Hasher::compute_bytes_hash`, order-independent coverage enforcement with Tier-2 waiver precedence, `REQUIRED_SUITE_INCOMPLETE` domain/MCP error, replay purity, `MISSING_REQUIRED_SUITE_PROOF` (`MEDIUM`) audit flag (hardened for attestation, `git_state`, revoked waivers, and `since_seq`), query-time `completion_gate.required_suite` projection, slim embedded `arlog-ops` skill updates (`5,408 B <= 5,500 B`), and `README.md` migration notes.
- **Post-Release Merge & Cleanup (`docs-v2-2-cleanup`):**
  - Merged `v2.2.0` shipped architecture into `docs/BLUEPRINT.md` (§15) and annotated §14.3 with `v2.0`/`v2.1` shipped ADRs (`ADR-0008`, `ADR-0009`).
  - Removed temporary `docs/BLUEPRINTv2.2.md` and pruned completed `v2.2` brief (`docs/briefs/30-v2-2-proof-env-and-suite-gate.md`) and specs (`docs/specs/30-proof-env-policy.md`, `docs/specs/31-required-suite-gate.md`); permanent ADRs remain in `docs/adr/`.

### 3. Settled Invariants & Rejected Approaches (Do Not Retry)
- **Invariants:** Zero new crates (`ADR-0001`/`ADR-0009`), hexagonal purity in `src/core/`, `#![forbid(unsafe_code)]`, `panic = "unwind"`, 100% offline `arlog mcp` (11 tools / 6 read-only), `SKILL.md <= 5.5 KiB` (hard cap `8 KiB`), `references/cli.md <= 16 KiB`, MCP instructions `<= 2 KiB`, `v1.0–v2.1` BLAKE3 & Git/relay sync backward compatibility.
- **Rejected:** Shrinking Safe Baseline to POSIX-only; forcing `tree_dirty == false` for required-suite completion; fuzzy display-string matching for legacy proofs lacking `cmd_blake3`; persisting `completion_gate` in `SessionState`.

### 4. Candidate Follow-Ups (Unscheduled)
- Read-only session inspection (`arlog session list` + `--session <ID>` on read commands: `status`, `tail`, `report`, `stats`, `verify`, `replay`).
- Optional local `.arlog/config.json` relay ergonomics (`default_relay` URL and/or `disable_git_sync` fail-closed toggle).
- Human-owned doc refresh (only on explicit human approval): update `AGENTS.md` `v1.x` header/boundary #2 note to reference `ADR-0008`/`ADR-0009`.

### 5. Next Exact Step
Ready for next feature roadmap (`v2.3` / QoL slice) or dogfooding `v2.2.0` (`proof_env` + `required_completion_suite`) across workspaces.
