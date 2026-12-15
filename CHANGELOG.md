# Changelog

All notable releases of `arlog` are summarized below. Full architecture decisions live in [`docs/BLUEPRINT.md`](docs/BLUEPRINT.md) and [`docs/adr/`](docs/adr/).

## `v2.3.2` — 2026-12-15

**Windows & Node Dogfood Hardening Patch**

- Safe Windows `.exe` → `.cmd` → `.bat` `PATH` resolution for bare allowlisted proof programs (skipping CWD/workspace-interior entries and symlinks pointing into the workspace) with fail-closed `cmd.exe` metacharacter validation and forbidden wrapper hardening.
- Expanded Windows safe environment baseline (`USERPROFILE`, `SYSTEMROOT`, `PATHEXT`, `APPDATA`, `LOCALAPPDATA`, `SystemDrive`) plus automatic `NO_COLOR=1` injection in scrubbed proofs.
- Windows out-of-workspace user-state precedence (`ARLOG_*_DIR` → `XDG_CONFIG_HOME` → `APPDATA` → `HOME`/`USERPROFILE`) across policy seal, keystore, and sync remotes with fail-closed legacy `%HOME%\.config\arlog` detection.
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
