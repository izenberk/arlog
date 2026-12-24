# ADR-0010: Post-v2.3.2 Roadmap — Integrity Hardening (`v2.3.3`), Operator Ergonomics & Windows Distribution (`v2.4.0`), and Core Scaling (`v2.5.0`)

- **Status:** PROPOSED (Pending per-slice `req-analyzer` -> `jit-spec` sign-off)
- **Date:** 2026-12-24
- **Related Docs:** `docs/ROADMAP.md`, `docs/BLUEPRINT.md`, `docs/HANDOFF.md`, `docs/adr/0004-cli-self-update.md`, `docs/adr/0008-v2-cross-machine-architecture.md`, `docs/adr/0009-v2-1-zero-knowledge-relay-architecture.md`

## Context

`arlog v2.3.2` (`HEAD` `b5f7ef9`) completed the Windows & Node dogfood hardening patch (Slice 37) and split user documentation into `docs/guides/`. A full repository audit across `src/core/`, `src/adapters/`, `docs/`, `skills/arlog-ops/`, and `.github/workflows/` confirmed strong architectural baseline health (hexagonal purity in `src/core/`, `#![forbid(unsafe_code)]`, zero production `unwrap()`/`expect()`/`TODO`s) while surfacing four concrete improvement tracks:

1. **Correctness & Integrity Bugs:** Five high-severity defects in long-lived MCP config reloading after `policy seal`, torn-tail verification in `verify`/`audit`, filtered `tail --follow` event skipping, non-blocking gate loss during `session new --carry-open`, and MCP `active_branch` desync across session rollovers.
2. **Operator Ergonomics & Packaging Gaps:** Existing core capabilities (30-rule audit engine, proof-detail drill-down, 16 config policy fields, multi-session history) lack Tier-2 CLI surfaces; synced workspaces have a hard `MAX_SYNC_SESSIONS = 1_024` ceiling without archive/prune tooling; CI runs only on release tags and Ubuntu only; Windows lacks prebuilt release binaries, `install.ps1`, and cross-platform `arlog update`.
3. **Scaling & Portability Debt:** Filestore write/read paths re-parse and re-hash full local segments (`O(N^2)` appends, `2x` `Event` cloning in `read_full_chain`, double-reads on `verify`); `O_NOFOLLOW`/`ELOOP` flags are hardcoded 4x instead of using existing `rustix`; process-group RAII guards are triplicated without Windows Job Object cleanup; inbound ports lag behind actual service APIs.
4. **Documentation & Release Hygiene:** Slice 37 is not yet merged into `docs/BLUEPRINT.md` (and its brief/spec remain unpruned); `skills/arlog-ops/references/cli.md` lists a stale default keystore path (`~/.arlog/keystore`) and omits `skill` `--workspace` rules; `Cargo.toml` omits `rust-version = "1.88"`; no root `LICENSE` file exists.

## Decision

Adopt a three-release roadmap sequencing **integrity & CI first**, **operator ergonomics & Windows packaging second**, and **storage scaling & internal consolidation third**:

### Phase 1 — `v2.3.3`: Integrity, Security & CI Hardening Patch (Slices 38–39)
- **Slice 38 — Core & MCP Integrity Fixes:**
  - Track `applied_config_digest: Option<[u8; 32]>` in `WorkspaceRuntime` (`None` on `Config::default()` fallback) so running `arlog policy seal` reloads the newly trusted `config.json` without restarting MCP.
  - Surface unrecovered `LocalBranchScan.torn_tail` as an integrity failure in `arlog verify` and `arlog_get_audit_digest` (matching `unhalt` strictness).
  - Return `(Vec<Event>, u64 /* scanned_tip_seq */)` atomically from `get_filtered_events` to eliminate the `tail --follow` TOCTOU event drop.
  - Preserve unresolved non-blocking `HumanRequest` gates in `plan_session_rollover_with_signer` even when no `TaskRecord` exists yet.
  - Auto-reset or gracefully handle MCP `active_branch` when an external `arlog session new` rolls over the active session.
- **Slice 39 — Lock/Seal Hardening, Docs Sync & Multi-OS CI:**
  - Harden `policy_seal.rs` file reads with `O_NOFOLLOW`/inode continuity and `0600` mode verification; keep `.arlog/lock` held across `allowlist` auto-seal and `policy seal|status`.
  - Add non-argv passphrase inputs (env var / stdin / file) for `--wrap-passphrase` and `--lock-passphrase`.
  - Fix stale paths/flags in `skills/arlog-ops/references/cli.md` and `CHANGELOG.md`; add `rust-version = "1.88"` to `Cargo.toml` and add a root `LICENSE` file.
  - Add a PR & `main`-push GitHub Actions CI workflow running `fmt`, `clippy`, and `cargo test --all-targets --locked` on Ubuntu, Windows, and macOS (plus `--locked` parity in `release.yml`).
  - *(Human-approved doc hygiene)* Merge Slice 37 into `docs/BLUEPRINT.md`, prune `docs/{briefs,specs}/37-v2-3-2-windows-node-hardening.md`, and refresh `AGENTS.md` `v1.x` wording to `v2.x`.

### Phase 2 — `v2.4.0`: Operator Ergonomics, Inspection & Windows Distribution (Slices 40–43)
- **Slice 40 — Historical Session & Branch Lifecycle:**
  - `arlog session list` and read-only `--session <ID>` inspection across historical sessions.
  - `arlog branch list` CLI parity with MCP `arlog_get_branch_state`.
  - Safe `arlog session archive` / `prune` tooling so long-lived synced workspaces never hit the `MAX_SYNC_SESSIONS` (1,024) ceiling unexpectedly.
- **Slice 41 — CLI Audit & Proof Drill-Down Parity:**
  - `arlog audit` CLI exposing the 30-rule audit engine (`json`, compact text/YAML, exit-code gating for CI).
  - `arlog proof-detail` / `arlog show <seq>` for bounded proof output inspection and `env_passed_keys` visibility.
  - Add `EventFilter` (`type`, `task`, `actor`, `stage`) parity to MCP `arlog_get_recent_events`.
- **Slice 42 — Policy/Suite CLI, Presets, Signals & Dogfood Follow-Ups:**
  - Tier-2 `arlog suite` / policy configuration commands (auto-sealing `.arlog/config.json` under lock).
  - Expand `init --preset` for `pnpm`/`yarn`/`bun` (Node) and `uv`/`mypy` (Python).
  - Wire cooperative `SIGINT`/`SIGTERM` handlers into `arlog serve`, `arlog sync watch`, and `arlog tail --follow` so drain and `Zeroizing` drop guards execute cleanly.
  - Evaluate and include deferred dogfood items: `digest_truncated` path diagnostics, cross-task clean-tree proof reuse, and non-code task proof waivers.
- **Slice 43 — Windows Packaging & Cross-Platform `arlog update`:**
  - Add `x86_64-pc-windows-msvc` `.zip` release builds to `.github/workflows/release.yml` and provide `install.ps1`.
  - Amend `ADR-0004` to support Windows-native `arlog update` (safe `.exe` staging/rename, SHA-256 verification, `.zip` extraction) without bloating dependencies.
  - Complete native Windows 11 end-to-end smoke verification (`westride-learn` + `cargo test --test v2_3_2_windows_node_hardening`).

### Phase 3 — `v2.5.0`: Ledger Scaling & Architecture Consolidation (Slices 44–45)
- **Slice 44 — Incremental Filestore & Single-Pass Verification:**
  - Add verified tip checkpoint metadata (`segment_index`, `byte_offset`, `tip_seq`, `tip_hash`) so routine appends and `load_state` verify only newly appended tail bytes while keeping full-chain verification on `verify`, `unhalt`, and anomaly fallback.
  - Eliminate `2x` `Event` cloning in `read_full_chain`, combine `verify_chain` + `verify_attestations` into a single ledger pass, add backward-segment scanning for `read_recent`/`read_event(seq)`, acquire a single lock for `render_markdown_report`, and skip `read_full_chain` on `session new` when `!carry_open`.
- **Slice 45 — Cross-Platform Portability & Modularity Refactor:**
  - Replace 4x duplicated hardcoded `O_NONBLOCK`/`O_NOFOLLOW`/`ELOOP` helpers with a shared `rustix`-backed Unix secure-file utility.
  - Unify the 3x duplicated process-group RAII guards (`verifier/process.rs`, `git/process.rs`, `env.rs`) and add Windows Job Object cleanup for child process trees.
  - Reconcile `CommandPort` / `QueryPort` with actual service methods, replace telescoping `CommandService`/`audit` signatures with option/context structs, and decompose 1,500–2,500 LOC modules (`command.rs`, `watch.rs`, `keystore.rs`, `audit.rs`).

## Invariants & Non-Goals

- **Non-Negotiable Invariants:** Hexagonal purity in `src/core/`, `#![forbid(unsafe_code)]`, `panic = "unwind"`, zero async runtime (`tokio`), 100% offline `arlog mcp`, strict `v1.0–v2.x` BLAKE3 chain & `ARLOGBN2` backward compatibility, and embedded size caps (`SKILL.md <= 8 KiB`, `references/cli.md <= 16 KiB`, MCP `initialize.instructions <= 2 KiB`).
- **Crate Discipline:** Zero new crates by default; any crate addition (e.g., for Windows Job Objects or signal handling) requires explicit approval in a `LOCKED` slice spec or ADR amendment.
- **Explicitly Deferred:** Remote async MCP server (`ADR-0008 §14.3`) and built-in TLS/HTTP2 in `arlog serve` (`ADR-0009`) remain out of scope.

## Consequences

- Critical integrity and silent-failure bugs are closed first in a low-risk `v2.3.3` patch backed by multi-OS CI before adding new user-facing CLI surfaces.
- Every slice remains small, falsifiable, and gated by `req-analyzer` -> `jit-spec` (human `LOCKED` sign-off) -> `spec-implement` -> `redteam-review`.
