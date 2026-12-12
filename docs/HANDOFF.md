# Session Handoff — arlog

### 1. State Snapshot
- **Release / Goal:** **`v2.3.0` Shipped, Tagged & Synced** — Security & Verification Hardening covering all 7 audit findings (Slices 32–35) committed at `3c85f2e`, tagged `v2.3.0` on `origin/main`, backfilled & OS-verified in `.arlog` (`#40–#53`, `53/53` signed by `linux-lt`), and pushed to relay (`01M9N0BCP2KS56NKZAMRY2AKCM`).
- **Git State:** `main` at `3c85f2e` (`tag: v2.3.0`, `origin/main`) + `docs/HANDOFF.md` updated with post-release state and next QoL `req-analyzer` resume notes.
- **Stage in Loop:** Post-`v2.3.0` release complete; ready for local reinstall (`cargo install --path . --force && arlog skill install --gemini --force && arlog policy seal`), post-release doc merge into `docs/BLUEPRINT.md` (§16), and next `req-analyzer` slice (Remembered Default Relay Sync).

### 2. Completed & Verified
- **`v2.3.0` (`3c85f2e`, `tag: v2.3.0`, Slices 32–35):**
  - **Slice 32:** Out-of-workspace Tier-2 policy seal (`$ARLOG_POLICY_DIR` / `~/.config/arlog/policies/<ws_hash>.json`, `0600`), `arlog policy seal|status [--json]`, auto-seal on `init`/`allowlist` (blocking tamper laundering), fail-closed `CONFIG_SEAL_MISMATCH` on Tier-1 writes/proofs while keeping read-only audit alive (`FileStore::lock_and_load_head`), `UNSEALED_CONFIG` advisory flag, hardened `git` probes (`core.fsmonitor=false`, `core.hooksPath=/dev/null`, `protocol.ext.allow=never`), optional fail-closed `proof_sandbox` wrapper, and direct-child + PGID `SIGKILL` cleanup.
  - **Slice 33:** Opt-in `suite_only` MCP mode, `denied_arg_patterns` (`<= 64`, Rust/Go/Python/Node presets incl. Go `--` & Node `=true` synonyms), `ZERO_TESTS_DETECTED` / `TEST_SUITE_MODIFIED` / `ABANDONED_FAILED_TASK` audit flags, branch-wide `COMPLETED` freeze on open `blocking: true` gates (preserving Tier-2 `HumanWaiver` precedence on unrelated tasks), and fresh `OsEnvironmentProvider::capture_environment_fresh()`.
  - **Slice 34:** Submodule commit + dirty working-tree hashing (`<= 64`, fail-closed probe), bounded in-workspace symlink dereference (depth `<= 4`) + escaping ancestor check + tracked `120000` symlink coverage + `EXTERNAL_SYMLINK_IN_TREE`, `extra_watched_paths` (`<= 64`, `<= 1 MiB`/file, `<= 16 MiB` total, absent marker), `require_git_binding`, lock-held git capture inside `.arlog/lock`, and `POST_COMPLETION_DRIFT` (anchored to cited evidence) + `LIVE_WORKSPACE_PROBE_FAILED`.
  - **Slice 35:** Untrusted-data rule in `skills/arlog-ops/SKILL.md` (`5,438 B <= 5,500 B`) and MCP initialize/read-only instructions (`<= 2 KiB`), Unicode Tag (`U+E0000..=U+E007F`) / ZWSP / BiDi stripping across projections & audit (`halt_reason` included), and structural `data_trust: "UNTRUSTED_DATA_NOT_INSTRUCTIONS"` framing.
- **Verified Quality Gate & Ledger:** `arlog verify` (`53/53` signed), OS-verified `default` proof suite `#50–#52` `GREEN` (`cargo fmt --all -- --check && cargo clippy --all-targets --all-features -- -D warnings && cargo test --all-targets`), task `v2-3-verification-and-trust-hardening` `COMPLETED` (`#53`).

### 3. Settled Invariants & Rejected Approaches (Do Not Retry)
- **Invariants:** Zero new crates (`ADR-0001`/`ADR-0009`), hexagonal purity in `src/core/`, `#![forbid(unsafe_code)]`, `panic = "unwind"`, 100% offline `arlog mcp`, `SKILL.md <= 5.5 KiB` (`5,438 B`), `references/cli.md <= 16 KiB` (`9,957 B`), MCP instructions `<= 2 KiB`, `v1.0–v2.2` BLAKE3 & sync backward compatibility.
- **Rejected:** Built-in Linux Landlock/namespace crates; write-time hard rejects on heuristic test-tampering checks; reading external symlink targets outside workspace; parsing `config.json` during read-only `FileStore` ledger reads.

### 4. Next Planned Slice & Unscheduled Follow-Ups
- **In-Progress `req-analyzer` (`v2.3.1` / `v2.4` QoL) — Remembered Default Relay Sync (`git remote` / `git push -u` ergonomics):**
  - Goal: Set relay URL once per workspace (or globally) so bare `arlog sync push` / `pull` / `status` / `watch` target the saved relay without re-typing `--relay http://...` every time.
  - Open Phase-1 questions awaiting sign-off next session:
    1. Storage scope: per-workspace `.arlog/config.json` only (auto-sealed) vs. per-workspace + optional `--global` fallback (`~/.config/arlog/relay.json`).
    2. Save semantics & Git fallback safety: explicit `arlog sync remote set/show/clear` + `sync push --relay <U> -u/--set-default` vs. auto-remember on first `--relay`, plus optional `disable_git_sync` fail-closed toggle.
    3. Command inheritance: `sync push/pull/status/watch` only vs. also inheriting in `machine enroll` (keeping `machine revoke` explicit).
- **Post-`v2.3.0` Maintenance & Other Follow-Ups:**
  - Local install & setup: `cargo install --path . --force && arlog skill install --gemini --force && arlog policy seal` + `agy mcp add arlog /home/izenberk/.local/bin/arlog mcp`.
  - Post-release doc cleanup: merge `v2.3.0` architecture into `docs/BLUEPRINT.md` (§16) and prune completed `docs/briefs/32-*` & `docs/specs/32–35`.
  - Optional: delete accidental GitHub orphan sync ref `refs/arlog/01M9FDMXYKJVCESAGWX4AWFK8S/machines/linux-lt` if not wanted on GitHub.
  - Read-only session inspection (`arlog session list` + `--session <ID>`).
  - Human-approved refresh of `AGENTS.md` (`v1.x` header/boundary #2 note).

### 5. Next Exact Step
Resume `req-analyzer` for Remembered Default Relay Sync by answering the 3 open questions in §4 (and optionally install `v2.3.0` locally + attach `agy mcp add arlog /home/izenberk/.local/bin/arlog mcp`).
