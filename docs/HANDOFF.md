# Session Handoff — arlog

### 1. State Snapshot
- **Release / Goal:** **`v2.3.1` Shipped & Documented (`docs-v2-3-cleanup`)** — `v2.3.0` Verification & Trust Hardening (Slices 32–35) and `v2.3.1` Remembered Default Sync Remote (Slice 36) merged into `docs/BLUEPRINT.md` (§16) and `README.md`, with completed briefs/specs pruned.
- **Git State:** `main` at `6c200ff` (`feat(v2.3.1): remembered default sync remote, -u/--set-default & ARLOG_RELAY (Slice 36)`) + uncommitted `docs-v2-3-cleanup` changes (`README.md`, `docs/BLUEPRINT.md`, `docs/HANDOFF.md`, pruned `docs/briefs/{32,36}` & `docs/specs/{32..36}`). `Cargo.toml` = `2.3.1`.
- **Cross-Machine Sync State:** Both `arlog-wp` (Workplace) and `linux-lt` (Linux Laptop) are trusted in `.arlog/machines.json` and enrolled on the relay (`workspace_id: 01M9FDMXYKJVCESAGWX4AWFK8S`, `admin_seq: 2`).

### 2. Completed & Verified
- **`v2.3.0` Security & Verification Hardening (Slices 32–35, commit `3c85f2e` / tag `v2.3.0`):**
  - Out-of-workspace Tier-2 policy seal (`arlog policy seal|status`, `CONFIG_SEAL_MISMATCH` / `UNSEALED_CONFIG`), hardened git probes (`core.fsmonitor=false`, `core.hooksPath=/dev/null`, `protocol.ext.allow=never`), optional fail-closed `proof_sandbox`, tightened process-group cleanup.
  - Opt-in `suite_only`, `denied_arg_patterns` across all 4 presets, branch-wide blocking gate freeze, fresh `EnvFingerprint` refresh on proof/completion, and audit flags (`ZERO_TESTS_DETECTED`, `TEST_SUITE_MODIFIED`, `ABANDONED_FAILED_TASK`).
  - Stale-proof digest hardening (submodules `<= 64`, bounded in-workspace symlink deref depth `<= 4` + `EXTERNAL_SYMLINK_IN_TREE`, `extra_watched_paths`, `require_git_binding`), lock-held freshness capture, and `POST_COMPLETION_DRIFT`.
  - Prompt-injection defense (Unicode Tag/ZWSP/BiDi/ANSI stripping + `UNTRUSTED_DATA_NOT_INSTRUCTIONS` framing across YAML/Markdown/JSON/MCP/skill).
- **`v2.3.1` Remembered Default Sync Remote (Slice 36, commit `6c200ff`):**
  - Out-of-workspace `sync_remotes.json` store in `$ARLOG_KEYSTORE_DIR`, deterministic precedence (`CLI > ARLOG_RELAY > workspace > global > legacy origin` with `--disable-git-fallback`), `arlog sync remote set|show|clear`, `-u`/`--set-default` on `sync push|pull`, relay inheritance in `sync watch` & `machine enroll`, explicit `--relay` preserved on `machine revoke`.
- **Post-Release Docs Cleanup (`docs-v2-3-cleanup`):**
  - Updated `README.md` (`v2.3.1` highlights, install tags, `arlog policy seal|status`, `arlog sync remote` workflow, CLI table, exit codes, and `~/.config/arlog/{keystore,policies}` storage layout).
  - Merged Slices 32–36 architecture into `docs/BLUEPRINT.md` (§16) and pruned completed `v2.3.0`–`v2.3.1` briefs and specs.

### 3. Settled Invariants & Rejected Approaches (Do Not Retry)
- **Invariants:** Zero new crates (`ADR-0001`/`ADR-0009`), hexagonal purity in `src/core/`, `#![forbid(unsafe_code)]`, `panic = "unwind"`, 100% offline `arlog mcp`, `SKILL.md <= 5.5 KiB` (`5,474 B`), `references/cli.md <= 16 KiB` (`11,254 B`), MCP instructions `<= 2 KiB`, `v1.0–v2.3` BLAKE3 & sync backward compatibility, zero private relay URLs inside `.arlog/` or tracked repo files.
- **Rejected:** Storing relay URLs inside `.arlog/config.json`; auto-saving one-off `--relay` flags; auto-inheriting default relay in `arlog machine revoke`; silently downgrading corrupt `sync_remotes.json` or bad `ARLOG_RELAY` to Git `origin`; built-in OS kernel sandboxing crates (`unsafe` / non-portable).

### 4. Remaining Unscheduled Follow-Ups
- **Release & Machine 1 setup:** Commit `docs-v2-3-cleanup`, tag & push `v2.3.1` (if not already tagged remotely), reinstall local binary + skill (`cargo install --path . --force && arlog skill install --gemini --force`), run `arlog policy seal`, and save global relay default (`arlog sync remote set --global --relay <YOUR_RELAY_URL> --disable-git-fallback`).
- **Next Feature Slice (`Slice 37`):** Read-only session inspection (`arlog session list` + `--session <ID>`).
- **Housekeeping (optional):** Start a fresh ledger session (`arlog session new`) / update `arlog goal`, human-approved refresh of `AGENTS.md` (`v1.x` header/boundary #2 note), and delete legacy GitHub orphan sync ref `refs/arlog/01M9FDMXYKJVCESAGWX4AWFK8S/machines/linux-lt`.

### 5. Next Exact Step
Commit `docs-v2-3-cleanup`, tag/push `v2.3.1` (if not already tagged), reinstall `arlog 2.3.1` + skill on Machine 1 (`arlog policy seal` + `arlog sync remote set --global --relay <URL> --disable-git-fallback`), then start `req-analyzer` for **Slice 37 (`arlog session list` + `--session <ID>`)**.
