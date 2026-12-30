# arlog Roadmap (`v2.3.3` – `v2.5.0`)

Living implementation roadmap derived from the post-`v2.3.2` codebase, security, documentation, and CI audit.
Architectural rationale and invariants live in [`docs/adr/0010-v2-3-3-to-v2-5-roadmap.md`](adr/0010-v2-3-3-to-v2-5-roadmap.md).

> **Process Rule:** Every slice follows `req-analyzer` → `jit-spec` (human `LOCKED` sign-off) → `spec-implement` → `redteam-review` with full quality gates (`fmt` + `clippy -D warnings` + `cargo test --all-targets --locked`) and OS-verified `arlog` proofs.

---

## Release Overview

| Release | Theme | Slices | Status |
| :--- | :--- | :--- | :--- |
| **`v2.3.3`** | Integrity Bugfixes, Seal/Lock Hardening, Docs Sync & Multi-OS CI | Slices 38–39 | **Done** |
| **`v2.4.0`** | Operator Ergonomics, Historical Inspection & Windows Distribution | Slices 40–43 | **Done (Pending Native Win11 Tag Smoke)** |
| **`v2.5.0`** | Incremental Ledger Scaling & Architecture Consolidation | Slices 44–45 | **Done (Red-Team Hardened)** |

---

## Phase 1 — `v2.3.3`: Stability, Integrity & CI Hardening Patch

### Slice 38 — Core & MCP Integrity Bugfixes (`P0`) — **Done (Red-Team Hardened)**
- [x] **MCP post-seal config reload (`workspace.rs`):** Track `applied_config_digest: Option<[u8; 32]>` (`None` on `Config::default()` fallback) and commit `policy_seal_status` only after validation succeeds so `arlog policy seal` applies the newly trusted `.arlog/config.json` without restarting MCP.
- [x] **Torn-tail detection on read/verify (`recovery.rs`, `query.rs`, `audit.rs`):** Fail `arlog verify`, `arlog_verify_chain`, and `verify_attestations` and flag `arlog_get_audit_digest` whenever `LocalBranchScan.torn_tail.is_some()` (matching `unhalt`).
- [x] **Filtered `tail --follow` TOCTOU fix (`handlers.rs`, `query.rs`):** Return `(events, scanned_tip_seq)` from a single snapshot in `get_filtered_events_with_tip` so concurrent appends are never skipped.
- [x] **Rollover non-blocking gate preservation (`session.rs`):** Carry unresolved non-blocking `Clarify`/`Choice` gates in `session new --carry-open` even when no `TaskRecord` exists yet.
- [x] **MCP `active_branch` rollover resilience (`mcp/server.rs`, `mcp/tools.rs`):** Single-lock `McpBranchState` tracking with commit-on-`Ok` read-only resync and fail-closed `SESSION_BRANCH_STALE` on blind mutations after external session rollover.

### Slice 39 — Security Hardening, Docs Sync & Multi-OS CI (`P0/P1`) — **Done**
- [x] **`policy_seal.rs` & lock hardening:** Add `O_NONBLOCK | O_NOFOLLOW`/inode continuity + Unix `0600` seal file and non-`0o022` parent-dir checks to `policy_seal.rs`; hold `.arlog/lock` across `allowlist` auto-seal (with config rollback on mandatory seal failure), `init` auto-seal, and `policy seal|status`.
- [x] **Secret-free passphrase input (`cli/machine.rs`):** Add env-var / `--*-file` / `--*-stdin` alternatives across `--passphrase`, `--wrap-passphrase`, and `--lock-passphrase` to avoid argv exposure.
- [x] **Multi-OS PR/push CI (`.github/workflows/ci.yml` + `release.yml`):** Run `fmt` + MSRV `1.88.0` check on `ubuntu-24.04` and `clippy` + `cargo test --all-targets --locked` on `ubuntu-24.04`, `windows-latest`, and `macos-15` for PRs and `main` pushes; add `--locked` to `release.yml` tests.
- [x] **Docs & packaging hygiene:**
  - Fix stale default keystore path, `skill` `--workspace` rules, and passphrase flags in `skills/arlog-ops/references/cli.md`.
  - Clarify `USERPROFILE` legacy-only fallback note and add `v2.3.3` release entry in `CHANGELOG.md`.
  - Add `version = "2.3.3"`, `rust-version = "1.88"`, and package metadata to `Cargo.toml` and add a root MIT `LICENSE` file.
  - Fold Slices 37–38 into `docs/BLUEPRINT.md`, prune `docs/{briefs,specs}/37-v2-3-2-windows-node-hardening.md`, and update `AGENTS.md` `v1.x` wording to `v2.x`.

---

## Phase 2 — `v2.4.0`: Operator Ergonomics, Inspection & Windows Distribution

### Slice 40 — Historical Session & Branch Lifecycle (`P1`) — **Done (Red-Team Hardened)**
- [x] `arlog session list` and read-only `--session <ID>` inspection across historical sessions (with transparent `.arlog/archive/` fallback).
- [x] `arlog branch list` CLI parity with MCP `arlog_get_branch_state`.
- [x] `arlog session archive` / `prune` management before hitting the `MAX_SYNC_SESSIONS` (1,024) sync ceiling.

### Slice 41 — CLI Audit & Proof Inspection Parity (`P1`) — **Done (Red-Team Hardened)**
- [x] `arlog audit` CLI exposing the 30-rule audit engine (`--format json|text`, `--json`, `--fail-on <critical|high|medium|low>`, CI exit codes `0/1/2/3`, pre-truncation severity tracking, and ledger-only `--session <ID>` mode).
- [x] `arlog show <seq>` and `arlog proof-detail <seq>` for bounded UTF-8 proof output slicing, `--raw` piping, capture provenance, and `env_passed_keys` inspection (with `--session <ID>` parity and terminal text sanitization).
- [x] Add `EventFilter` (`types`, `task`, `actor`, `stage`) and single-snapshot `scanned_tip_seq` parity to MCP `arlog_get_recent_events`.

### Slice 42 — Policy/Suite CLI, Presets, Signals & Dogfood Follow-Ups (`P1/P2`) — **Done (Red-Team Hardened)**
- [x] Tier-2 `arlog suite` (`list`, `show`, `add`, `remove`) & `arlog policy` (`show`, `set`, `env`, `denied-args`, `watched-paths`) commands with atomic lock + pre-parse seal check + rollback + auto-seal.
- [x] Expand `init --preset` to 8 presets (`rust`, `node`, `pnpm`, `yarn`, `bun`, `go`, `python` + `mypy`, `python-uv` + `mypy`) with lockfile manifest hints.
- [x] Wire cooperative `SIGINT`/`SIGTERM` (Unix) & `Ctrl-C`/`Ctrl-Break` (Windows) shutdown via `ctrlc` into `arlog serve run`, `arlog sync watch`, and `arlog tail --follow` (preserving connection drain and `Zeroizing` drop guards).
- [x] Dogfood follow-ups: bounded additive `digest_truncated` reason/path diagnostics, opt-in clean-tree cross-task proof reuse (`allow_cross_task_proof_reuse`), and verifiable Tier-2 non-code proof waivers (`--waive-proof --waiver-kind non-code`).

### Slice 43 — Windows Release Packaging & Cross-Platform `arlog update` (`P1`) — **Done (Red-Team Hardened)**
- [x] Add `x86_64-pc-windows-msvc` `.zip` build (`arlog.exe`, `README.md`, `LICENSE`) & normalized LF checksum artifacts to `.github/workflows/release.yml` (plus `LICENSE` in all Unix `.tar.gz` archives).
- [x] Add standalone PowerShell installer (`install.ps1` — `%LOCALAPPDATA%\arlog\bin`, TLS 1.2+, `Get-FileHash`, bounded `ZipFile` extraction, opt-in `-AddToPath`).
- [x] Amend `ADR-0004` and extend `arlog update` for Windows (streaming in-process `sha2` SHA-256 across all OSes, System32-preferred `curl.exe`/`tar.exe`, `NUL` sink, `.exe` staging, synchronous rename-aside `arlog.exe.old` swap + rollback) and bump `v2.4.0` release docs.
- [ ] Operator pre-tag gate: run native Windows 11 smoke test (`westride-learn` live `npm test` proof + `cargo test --test v2_3_2_windows_node_hardening`).

---

## Phase 3 — `v2.5.0`: Core Scaling & Architecture Consolidation

### Slice 44 — Incremental Filestore & Single-Pass Verification (`P1/P2`) — **Done (Red-Team Hardened)**
- [x] Verified tip checkpointing (`TipCheckpoint` in `SessionState` / `state.json`) so normal appends (`with_write_tx`) and `load_state` verify only delta tail bytes with O(1) newline boundary check & automatic full-scan fallback (eliminating `O(N^2)` append scaling), reserving full-chain verification for `verify`, `unhalt`, `audit`, `sync`, and anomaly recovery.
- [x] Remove `2x` `Event` heap cloning in `read_full_chain` (`recovery.rs`) with zero-copy single-branch fast path and lightweight `(seq, hash)` fork anchor index.
- [x] Combine `verify_chain` + `verify_attestations` into a single locked, single-read, single-hash pass (`QueryService::verify_branch_full` + `FileStore::read_strict_chain_for_verification`) across CLI `arlog verify` and MCP `arlog_verify_chain`.
- [x] Backward-segment scanning (`filestore/backward.rs`) for `read_recent`, `read_recent_with_tip`, `read_event(seq)`, `FileWriteTx::read_event`/`create_fork`, `get_event`, `get_proof_detail`, and empty-filter `get_filtered_events_with_tip`.
- [x] Single-lock snapshot (`read_branch_snapshot`) for `render_markdown_report`, skip `read_full_chain` on `session new` when `!carry_open`, and eliminate unused/duplicate config parsing in `FileStore` (`lock_and_load_workspace` raw-byte check + `lock_and_load_head` on non-config callers).

### Slice 45 — Cross-Platform Portability & Modularity Refactor (`P2`) — **Done**
- [x] Consolidate all 10 hardcoded `O_NONBLOCK`/`O_NOFOLLOW`/`ELOOP` helpers onto a shared `rustix`-based Unix secure-file module (`secure_fs.rs`, fixing BSD & non-`x86_64`/`aarch64` Linux and closing the missing `O_NONBLOCK` FIFO gap in `relay/state.rs`).
- [x] Consolidate 3× duplicated process-group RAII guards (`verifier/process.rs`, `git/process.rs`, `env.rs`) onto `ManagedProcessGuard` (`process_guard.rs`) and add Windows Job Object (`win32job`) child-tree cleanup on timeout/flood/drop with safe nested-job fallback.
- [x] Reconcile `CommandPort` / `QueryPort` with actual services, replace telescoping `CommandService`/`audit` signatures with `CommandPorts`/`CommandServiceConfig`/`ActorContext`/`AuditContext`, split oversized modules (`command/`, `watch/`, `keystore/`, `audit/`), and bump `v2.5.0` release metadata.

---

## Explicitly Out of Scope / Deferred
- Remote async MCP server (`ADR-0008 §14.3` — `arlog mcp` stays 100% offline/stdio).
- Built-in TLS termination / HTTP2 in `arlog serve` (`ADR-0009` — private LAN/VPN/reverse-proxy only).
- 3-seat orchestration (`ADR-0007` — permanently archived at `archive/v1.3-orchestration`).
