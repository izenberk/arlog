# Session Handoff — arlog

### 1. State Snapshot
- **Release / Goal:** **`v2.2.0` Shipped & Installed** — Configurable Proof Environment Scrubbing (`proof_env`) and Required Suite Completion Gate (`required_completion_suite`) released at tag `v2.2.0` (`e246ede`), installed locally (`arlog 2.2.0`), with architecture merged into `docs/BLUEPRINT.md` (§15) and completed `v2.2` briefs/specs pruned.
- **Git State:** `main` at `46625c0` (`docs(v2.2)` on top of tag `v2.2.0` `e246ede`, `origin/main`) + `docs/HANDOFF.md` updated with verification/proof-gating audit findings.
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

### 4. Candidate Follow-Ups & Verification Hardening Findings (Unscheduled)
- **Verification / Proof-Gating Audit Findings (read-only code review; unscheduled `v2.3` hardening candidates):**
  1. **`.arlog/config.json` hot-reload tampering (`server.rs`, `workspace.rs::reload_config_if_changed`):** Agent with workspace write access can weaken `allowlist`/`proof_suites`/`proof_env` or drop `required_completion_suite`, and `arlog mcp` hot-reloads it without Tier-2 verification. *Fix candidate:* Tier-2/root-signed config or out-of-workspace policy (`~/.arlog/policies/<workspace_id>.json`).
  2. **Exit-code-0 blindness / vacuous GREEN & test tampering (`command.rs`, `policy.rs::allowlist_prefix_matches`, `presets.rs`):** Without `required_completion_suite`, prefix-only allowlists allow 0-test flags (`--no-run`, `--list`, `--collect-only`, `-run ^$`) or trivial commands to pass; even with `required_completion_suite`, agent edits gutting/ignoring tests or modifying `package.json` scripts still produce `GREEN`. *Fix candidate:* opt-in `suite_only` MCP mode, preset flag denylists, and test-tampering/zero-test audit flags.
  3. **Stale-Proof Guard digest blind spots (`git/digest.rs`, `git/mod.rs`, `command.rs::validate_proof_git_freshness`):** `.gitignore`d files are invisible to `git status --porcelain`; nested dirs/submodules hash only `b"DIR\0"`; symlinks hash `read_link()` instead of target content; `NotAGitRepo` bypasses freshness checks. *Fix candidate:* submodule status/SHA hashing + optional `extra_watched_paths`.
  4. **Post-completion drift & lock-entry TOCTOU (`command.rs::append_event_with_model`):** Freshness is checked only when writing `COMPLETED` (and `capture_workspace_state()` runs before acquiring `.arlog/lock`), leaving post-`COMPLETED` edits undetected in task state. *Fix candidate:* `POST_COMPLETION_DRIFT` audit flag against live working tree.
  5. **Gate avoidance & cached `env_fingerprint` (`command.rs`, `event.rs`, `env.rs`):** Per-task blocking gates / `last_failed_proof_seq` can be sidestepped via a new task ID or `CANCELLED` (note-only); `OsEnvironmentProvider` caches `OnceLock<EnvFingerprint>` across the MCP process lifetime even when `require_local_env_proof` is enabled.
  6. **Subprocess & Git-probe isolation (`verifier/process.rs::run_sandboxed`, `git/process.rs`, `keystore.rs`):** Proof child processes run with full host user privileges (no Landlock/namespace; `setsid()` escapes PGID kill; readable `~/.arlog/keystore/device.json`), and read-only `git` probes omit `-c core.fsmonitor=false -c core.hooksPath=/dev/null -c protocol.ext.allow=never`.
- **Other Roadmap Follow-Ups:**
  - Read-only session inspection (`arlog session list` + `--session <ID>` on read commands: `status`, `tail`, `report`, `stats`, `verify`, `replay`).
  - Optional local `.arlog/config.json` relay ergonomics (`default_relay` URL and/or `disable_git_sync` fail-closed toggle).
  - Human-owned doc refresh (only on explicit human approval): update `AGENTS.md` `v1.x` header/boundary #2 note to reference `ADR-0008`/`ADR-0009`.

### 5. Next Exact Step
Select the next `v2.3` slice (e.g., verification-gate hardening from §4 via `req-analyzer`, or relay ergonomics / read-only session inspection) and start a requirements brief in `docs/briefs/`.
