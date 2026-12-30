# Changelog

All notable releases of `arlog` are summarized below. Full architecture decisions live in [`docs/BLUEPRINT.md`](docs/BLUEPRINT.md) and [`docs/adr/`](docs/adr/).

## `v2.5.0` — 2026-12-30

**Incremental Ledger Scaling, Cross-Platform Portability & Modularity Refactor**

- **Incremental Filestore & Single-Pass Verification (Slice 44):** Added plain-text verified tip checkpointing (`TipCheckpoint` in `state.json`) for `O(delta)` routine appends and state loads with `O(1)` newline boundary checks and automatic full-scan fallback; removed `2x` `Event` heap cloning in `read_full_chain`; unified `arlog verify` and `arlog_verify_chain` into a single-lock, single-read, single-hash pass (`QueryPort::verify_branch_full`); added backward-segment scanning (`filestore/backward.rs`) for `read_recent`, `read_event`, `show`, `proof-detail`, and empty-filter `tail --follow`; captured markdown reports under one shared lock, skipped ancestor full-chain loading on `session new` without `--carry-open`, and deduplicated pre/post-lock config parsing via raw-byte equality.
- **Portable Unix Secure-File & Unified Process/Job Guard (Slice 45):** Consolidated all 10 hardcoded architecture-specific `O_NONBLOCK`/`O_NOFOLLOW`/`ELOOP` sites (including adding `O_NONBLOCK` FIFO protection to `relay/state.rs`) onto a shared `rustix::fs`-backed `secure_fs.rs` adapter; unified all 3 duplicated subprocess lifecycle guards (`verifier/process.rs`, `git/process.rs`, `env.rs`) onto `ManagedProcessGuard` (`process_guard.rs`) with kernel-enforced Windows Job Object (`win32job` `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) child-tree cleanup and automatic fallback on restricted nested-job hosts.
- **Reconciled Ports, Canonical Service APIs & Module Splits (Slice 45):** Reconciled `CommandPort` and `QueryPort` with all driving-adapter operations; collapsed 5 telescoping `build_audit_digest*`/`get_audit_digest*` overloads onto `AuditContext` and telescoping `CommandService` constructors/methods onto `CommandPorts`, `CommandServiceConfig`, and `ActorContext`; decomposed `command.rs`, `audit.rs`, `watch.rs`, and `keystore.rs` into focused responsibility-scoped sub-modules with zero CLI/MCP/wire breaking changes.

## `v2.4.0` — 2026-12-25

**Operator Ergonomics, Historical Inspection, Policy/Suite CLI & Windows Distribution**

- **Historical Session & Branch Lifecycle (Slice 40):** Added `arlog session list`, read-only `--session <ID>` inspection across live and archived sessions, `arlog branch list` CLI parity with MCP `arlog_get_branch_state`, and atomic `arlog session archive` / `prune` lifecycle management ahead of the `MAX_SYNC_SESSIONS` (1,024) sync cap.
- **CLI Audit & Proof Drill-Down Parity (Slice 41):** Added `arlog audit` (33-rule audit engine with `--format text|json`, `--fail-on <critical|high|medium|low>`, CI exit codes `0/1/2/3`, and `--session <ID>` ledger-only mode), `arlog show <seq>`, `arlog proof-detail <seq>`, and MCP `arlog_get_recent_events` `EventFilter` (`types`, `task`, `actor`, `stage`) + single-snapshot `scanned_tip_seq` parity.
- **Policy/Suite CLI, Presets, Signals & Dogfood Follow-Ups (Slice 42):** Added Tier-2 `arlog suite` (`list`, `show`, `add`, `remove`) and expanded `arlog policy` (`show`, `set`, `env`, `denied-args`, `watched-paths`) under exclusive lock + pre-parse seal check + rollback + auto-seal; expanded `arlog init --preset` to 8 presets (`rust`, `node`, `pnpm`, `yarn`, `bun`, `go`, `python`, `python-uv`) with lockfile hints; wired cooperative `SIGINT`/`SIGTERM` & `Ctrl-C`/`Ctrl-Break` shutdown (`ctrlc`) into `serve run`, `sync watch`, and `tail --follow`; added bounded `digest_truncated` reason/path diagnostics, opt-in clean-tree `allow_cross_task_proof_reuse`, and verifiable Tier-2 `--waive-proof --waiver-kind non-code` waivers.
- **Windows Release Packaging, `install.ps1` & Cross-Platform `arlog update` (Slice 43):** Added `x86_64-pc-windows-msvc` `.zip` builds (`arlog.exe`, `README.md`, `LICENSE`) and consistent `LICENSE` bundling to GitHub Releases; added non-admin `install.ps1` installer (`%LOCALAPPDATA%\arlog\bin`, TLS 1.2+, `Get-FileHash`, bounded `ZipFile` extraction, opt-in `-AddToPath`); amended `ADR-0004` to perform streaming in-process SHA-256 (`sha2`, zero new transitive crates) across all OSes, System32-preferred `curl.exe`/`tar.exe` on Windows, and synchronous rename-aside `arlog.exe` -> `arlog.exe.old` swap with automatic rollback and next-run cleanup.

## `v2.3.3` — 2026-12-24

**Core/MCP Integrity Bugfixes, Seal/Lock Hardening & Multi-OS CI**

- Fixed long-lived MCP config reload after external `arlog policy seal` by tracking `applied_config_digest: Option<[u8; 32]>` (`None` on locked-down fallback) and committing `policy_seal_status` only after full config/machines validation succeeds.
- Surfaced unrecovered torn-tail segment bytes as fail-closed `CorruptLedger` on `arlog verify`, `arlog_verify_chain`, and attestation verification, and as inline `CRITICAL` `CHAIN_INTEGRITY_FAILED` (`chain_verified = false`, `integrity_ok = false`) in `arlog_get_audit_digest`.
- Eliminated the filtered `arlog tail --follow` TOCTOU window via single-lock `get_filtered_events_with_tip`, preserved pre-task non-blocking `Clarify`/`Choice` pending gates during `arlog session new --carry-open`, and added session-scoped `McpBranchState` rollover handling (auto-resync on read-only omitted-branch calls; fail-closed `SESSION_BRANCH_STALE` on blind writes).
- Hardened `policy_seal.rs` with `O_NONBLOCK | O_NOFOLLOW`, `dev`/`ino` continuity, Unix `0600` seal-file and non-`0o022` non-symlink parent-directory checks, and held `.arlog/lock` across `allowlist` auto-seal (rolling back `.arlog/config.json` on mandatory seal failure), `init` auto-seal, `policy seal` (exclusive), and `policy status` (shared).
- Added secret-free environment variable (`ARLOG_WRAP_PASSPHRASE`, `ARLOG_LOCK_PASSPHRASE`), `--*-file` (`<= 4 KiB`, `0600`/`0400` non-symlink on Unix), and `--*-stdin` passphrase inputs across all passphrase roles while preserving silent argv compatibility.
- Added multi-OS PR/`main`-push CI (`ubuntu-24.04`, `windows-latest`, `macos-15`, plus Rust `1.88.0` MSRV check), enforced `--locked` tests in `release.yml`, added root MIT `LICENSE` and `Cargo.toml` metadata (`rust-version = "1.88"`), and synchronized `references/cli.md`, `docs/BLUEPRINT.md`, and `AGENTS.md`.

## `v2.3.2` — 2026-12-15

**Windows & Node Dogfood Hardening Patch**

- Safe Windows `.exe` → `.cmd` → `.bat` `PATH` resolution for bare allowlisted proof programs (skipping CWD/workspace-interior entries and symlinks pointing into the workspace) with fail-closed `cmd.exe` metacharacter validation and forbidden wrapper hardening.
- Expanded Windows safe environment baseline (`USERPROFILE`, `SYSTEMROOT`, `PATHEXT`, `APPDATA`, `LOCALAPPDATA`, `SystemDrive`) plus automatic `NO_COLOR=1` injection in scrubbed proofs.
- Windows out-of-workspace user-state precedence (`ARLOG_*_DIR` → `XDG_CONFIG_HOME` → `APPDATA` → `HOME`) across policy seal, keystore, and sync remotes with fail-closed legacy `%HOME%\.config\arlog` (falling back to `%USERPROFILE%\.config\arlog` for legacy-only detection when `%APPDATA%` is active).
- Pure linear `O(n)` ANSI escape stripping before redaction and output caps (raw bytes remain hashed in `output_blake3`), plus Vitest `"no test files found"` zero-test detection.
- Narrowed diff-level `TEST_SUITE_MODIFIED` audit heuristic (`removed > added`, test-only deletions, or runner manifest edits).
- Excluded non-blocking `A2HIntent::Inform` human requests from `SessionState::pending_gates` (events remain persisted in `events.jsonl`).

## `v2.3.1` — 2026-12-14

**Remembered Default Sync Remote**

- Added `arlog sync remote set|show|clear` (`--global`, `--disable-git-fallback`), inline `-u`/`--set-default` on `sync push|pull`, and `ARLOG_RELAY` environment override.
- Stored defaults out-of-workspace in owner-only `sync_remotes.json` (`0600`, symlink-rejected, fail-closed on corruption).
- Separated precedence for Git-capable sync commands (`push`, `pull`, `status`) vs. relay-only commands (`watch`, `machine enroll`), while keeping `machine revoke --relay` strictly explicit.

## `v2.3.0` — 2026-12-12

**Security & Verification Hardening, Policy Seal, Drift Guard & Prompt-Injection Defense**

- Out-of-workspace Tier-2 Policy Seal (`arlog policy seal|status`, auto-sealed on `init` & `allowlist add|remove`) failing closed on `CONFIG_SEAL_MISMATCH`.
- Opt-in `suite_only`, `denied_arg_patterns`, hardened read-only git probes, external `proof_sandbox` wrapper, lock-held freshness capture, submodule + bounded in-workspace symlink + `extra_watched_paths` digesting, opt-in `require_git_binding`, branch-wide blocking gate freeze, and advisory audit flags (`ZERO_TESTS_DETECTED`, `TEST_SUITE_MODIFIED`, `ABANDONED_FAILED_TASK`, `EXTERNAL_SYMLINK_IN_TREE`, `POST_COMPLETION_DRIFT`).
- Invisible Unicode spoof stripping and `UNTRUSTED_DATA_NOT_INSTRUCTIONS` structural framing across handoffs, reports, audit digests, proof details, and MCP/skill surfaces.

## `v2.2.0` — 2026-12-11

**Configurable Proof Env Scrubbing & Required Suite Completion Gate**

- Machine-local `proof_env` scrubbing policy (`mode: "scrub"` default or `"inherit"`, `passthrough`, `extra_deny` wildcards, non-bypassable Hard Deny floor) with `env_scrubbed` and `env_passed_keys` provenance.
- Machine-local `required_completion_suite` gate verifying canonical `(program, args)` `cmd_blake3` coverage across every required step at `COMPLETED` time (`REQUIRED_SUITE_INCOMPLETE`).

## `v2.1.0` — 2026-12-10

**Zero-Knowledge Live Sync Relay & Foreground Watcher**

- Added `arlog serve` (`bootstrap`, `run`, `status`) HTTP/1.1 + SSE live relay with root-signed Ed25519 machine enrollment/revocation (`arlog key init-root`, `arlog machine enroll|revoke --relay`).
- Added foreground `arlog sync watch` with `250ms` stat-only polling, debouncing, SSE live pull + fallback polling, and per-peer quarantine.

## `v2.0.0` — 2026-12-09

**Cross-Machine E2EE Sync, Ed25519 Attestation & Proof Environment Fingerprints**

- Per-machine Ed25519 identities in external keystore (`0600`) and E2EE `ARLOGBN2` snapshots over daemonless Git orphan refs (`refs/arlog/*`) and portable bundles (`sync export|import`).
- Immutable auto-fork reconciliation (`<branch>--div-<machine>-<seq>`) and cross-machine `EnvFingerprint` proof attestation.

## `v1.0.0` – `v1.4.1` — 2026-12-02 to 2026-12-08

**Local-First Execution Ledger Core**

- BLAKE3 tamper-evident append-only `.arlog/` ledger, OS-verified zero-shell proof execution, Tier-1 MCP / Tier-2 CLI authority separation, read-only `--read-only` audit MCP mode, task-scoped Context Bus (`arlog_get_state(task)`), single-writer claims, `report`/`tail`/`stats`/`replay`/`fork`, bundled `arlog-ops` skill, display timezone support (`--tz`/`ARLOG_TZ`), and SHA-256 verified `arlog update`.
