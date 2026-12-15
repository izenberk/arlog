# Session Handoff — arlog

### 1. State Snapshot
- **Release / Goal:** **`v2.3.2` Windows & Node Dogfood Hardening Patch Implemented & Red-Team Hardened (`slice-37-v2-3-2-windows-node-hardening`)** — all 5 dogfood fixes from `westride-learn` (Windows 11 + Node 24 + Vitest 5 + Claude Code) implemented, red-team audited (1 Critical, 3 High, 3 Medium, 1 Low — all 8 remediated with regression tests), and verified GREEN.
- **Git State:** `main` at tag `v2.3.2` (`99f22de`), with follow-up documentation restructure splitting monolithic `README.md` into a concise overview/quickstart + `docs/guides/{mcp-and-security,cross-machine-sync,cli-reference}.md` + `CHANGELOG.md` (synced to `v2.3.2`, Rust `1.88+` MSRV, and exact CLI/MCP behavior).
- **Ledger Session:** `2026-12-15-001` (parent: `2026-12-11-001`, branch: `main`, goal: `"Ship v2.3.2: Windows/Node Dogfood Hardening Patch"`).

### 2. Completed & Verified (`v2.3.2` — Slice 37)
- **Windows `.cmd`/`.bat` Proof Execution & Env Baseline:**
  - Portable `.arlog/config.json` (`npm`, `npx`) with `resolve_windows_program_in_paths` (`.exe` → `.cmd` → `.bat`, `<= 256` `PATH` entries, skipping empty/relative/workspace-interior entries and symlinks pointing into the workspace, stripping `\\?\X:\` verbatim prefixes for `cmd.exe`, rejecting UNC paths).
  - Fail-closed `validate_windows_batch_invocation` + `contains_cmd_metachar` across direct and `proof_sandbox` `.cmd`/`.bat` invocations; `has_unsafe_windows_path_syntax` + hardened `is_forbidden_shell_wrapper` blocking trailing dots, NTFS ADS colons, drive-relative paths, and `.com`/`.pif` wrappers.
  - Expanded `WINDOWS_SAFE_ENV_BASELINE` (`USERPROFILE`, `SYSTEMROOT`, `PATHEXT`, `APPDATA`, `LOCALAPPDATA`, `SystemDrive`) + `NO_COLOR=1` injection in scrubbed proofs (`resolve_allowed_env_for_proof`, respecting `extra_deny`).
- **Windows `APPDATA` vs. `HOME` Precedence & Fail-Closed Legacy Detection:**
  - `resolve_user_config_dir_with_legacy` prefers `APPDATA` ahead of `HOME` on Windows (with `USERPROFILE` fallback when `HOME` is unset in PowerShell/CMD) across `policy_seal.rs`, `keystore.rs`, and `sync_remote.rs`.
  - Fail-closed legacy probes on `NotFound` (`InvalidSeal`, `KeystoreSecurityViolation`, `SyncRemoteConfigInvalid`) across `verify_workspace_policy_seal`, `workspace_has_existing_seal_file`, `load_or_create_device`, `load_device_signer`, `load_workspace_key`, `init_or_load_root_key`, `load_root_seed`, and `SyncRemoteStore::load`.
- **ANSI Stripping & Vitest Zero-Test Detection:**
  - Pure `O(n)` `strip_ansi_escapes` in `core::domain::bounds` applied before `Redactor` and cap checks in `BoundedCapture::finalize` (exact raw bytes still hashed in `output_blake3`), with `CAPTURE_OVERLAP_BYTES` cut-zone leak protection and `ORPHANED_PEM_HEADER` redaction.
  - `output_indicates_zero_tests` strips ANSI before matching and detects Vitest's `"no test files found"`.
- **Audit Signal & `pending_gates` Cleanup:**
  - Diff-level `find_suspicious_test_modification` (always flags runner manifests; flags test files on `removed > added` or test-only deletions; trims whitespace and splits comma-separated legacy `FileDiff.path`).
  - Non-blocking `A2HIntent::Inform` (`!blocking`) persisted to `events.jsonl` without polluting `SessionState::pending_gates`.

### 3. Settled Invariants & Rejected Approaches (Do Not Retry)
- **Invariants:** Zero new crates (`ADR-0001`/`ADR-0009`), hexagonal purity in `src/core/`, `#![forbid(unsafe_code)]`, `panic = "unwind"`, 100% offline `arlog mcp`, `SKILL.md <= 8 KiB`, `references/cli.md <= 16 KiB`, `v1.0–v2.3` BLAKE3 & sync backward compatibility.
- **Rejected:** Hardcoding `npm.cmd` in `--preset node`; silent fallback to legacy `%HOME%\.config\arlog` on Windows; lowering preset `green_output_max_bytes` from `16 KiB` in `v2.3.2`.

### 4. Remaining Follow-Ups
- **Post-Release Verification:** Run native Windows 11 smoke test (`cargo test --test v2_3_2_windows_node_hardening` + real `npm test` proof in `westride-learn`) and reinstall local binaries (`cargo install --path . --force`).
- **Next Minor Feature Slices (`v2.4.0` candidates):**
  - Read-only session inspection (`arlog session list` + `--session <ID>`).
  - Windows CI release target (`x86_64-pc-windows-msvc`) + cross-platform `arlog update`.
  - Tier-2 `arlog suite` CLI and `arlog audit` CLI.

### 5. Next Exact Step
Commit the documentation restructure (`README.md`, `CHANGELOG.md`, `docs/guides/`, `docs/HANDOFF.md`), verify native Windows `npm test` proof execution on `westride-learn`, then begin `req-analyzer` for `v2.4.0` (`arlog session list` + `--session <ID>` and/or Windows release packaging).
