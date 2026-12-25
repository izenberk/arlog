# Session Handoff — arlog

### 1. State Snapshot
- **Slice / Goal:** **Phase 2 (`v2.4.0`) — Slice 42 Complete & Red-Team Hardened** — Tier-2 `arlog suite` / `arlog policy` CLI, 8 expanded `init --preset` configs, cooperative `SIGINT`/`SIGTERM` shutdown (`ctrlc`), bounded `digest_truncated` path/reason diagnostics, opt-in clean-tree cross-task proof reuse, and verifiable Tier-2 non-code proof waivers implemented, red-team hardened (all 9 findings remediated), and OS-verified in `arlog`.
- **Git State:** `main` with Slice 42 changes ready for commit; `Cargo.toml` stays at `2.3.3` until Slice 43 completes `v2.4.0` (1 spec-gated dependency added: `ctrlc = { version = "3", features = ["termination"] }`).
- **Ledger Session:** `2026-12-25-002` (branch `main`, `slice-42-policy-suite-presets-signals-dogfood` verified via OS proof suite `default`).

### 2. Completed & Verified
- **Slice 41 (`eadb3dc`):** `arlog audit` CLI, `arlog show <seq>`, `arlog proof-detail <seq>`, historical `--session <ID>` support, and MCP `arlog_get_recent_events` `EventFilter` + `scanned_tip_seq` parity.
- **Slice 42 (Current):**
  - Frozen Brief 42 ([`docs/briefs/42-v2-4-0-policy-suite-presets-signals-dogfood.md`](briefs/42-v2-4-0-policy-suite-presets-signals-dogfood.md)) and locked Spec 42 ([`docs/specs/42-v2-4-0-policy-suite-presets-signals-dogfood.md`](specs/42-v2-4-0-policy-suite-presets-signals-dogfood.md)).
  - Implemented `arlog suite` (`list`, `show`, `add`, `remove`) and expanded `arlog policy` (`show`, `set`, `env`, `denied-args`, `watched-paths`) under exclusive lock + pre-parse seal verification + rollback + auto-seal.
  - Expanded `arlog init --preset` to 8 presets (`rust`, `node`, `pnpm`, `yarn`, `bun`, `go`, `python` + `mypy`, `python-uv` + `mypy`) and lockfile manifest hints (`pnpm-lock.yaml`, `yarn.lock`, `bun.lock`/`bun.lockb`, `uv.lock`).
  - Wired deadlock-free cooperative `SIGINT`/`SIGTERM` (Unix) & `Ctrl-C`/`Ctrl-Break` (Windows) shutdown via `ctrlc` into `arlog serve run`, `arlog sync watch`, and `arlog tail --follow` (`<= 100 ms` wakeup slice).
  - Implemented bounded additive `digest_truncated` reason tags + `<= 16` sanitized `truncated_paths`, opt-in clean-tree `allow_cross_task_proof_reuse`, and verifiable Tier-2 `--waive-proof --waiver-kind non-code` waivers (33 audit rules total).
  - Remediated all 9 red-team findings (0 Critical, 3 High, 6 Medium): source-task post-failure invalidation on cross-task reuse, mixed `ProofSet` `latest_proof_seq` enforcement, `FileDiff.path` + comma-smuggling + `StateUpdate.artifacts` + code-extension checks for non-code waivers, terminal sanitization in `suite`/`policy` text views, pre-parse seal check on corrupt tampered `config.json`, cross-task `is_cited` tracking in `audit.rs`, `LICENSE_*`/`CHANGELOG_*` matching, early signal installation in `sync_watch`, and submodule truncation path propagation.
  - Updated `skills/arlog-ops/references/cli.md` (`15,979 B <= 16,384 B`) and `docs/ROADMAP.md`.

### 3. Settled Invariants & Rejected Approaches (Do Not Retry)
- **Invariants:** Hexagonal purity in `src/core/`, `#![forbid(unsafe_code)]`, `panic = "unwind"`, zero async runtime, 100% offline `arlog mcp`, `SKILL.md <= 5.5 KiB` slim target (`5,413 B`), `references/cli.md <= 16 KiB` (`15,979 B`), MCP `instructions <= 2 KiB`, `v1.0–v2.x` BLAKE3 & `ARLOGBN2` compatibility, and `ctrlc` (`termination`) approved in Spec 42 / ADR-0010.
- **Gotcha (Do Not Repeat):** `src/main.rs` locks `io::stderr().lock()` for the entire CLI run; NEVER write to `io::stderr()` inside a `ctrlc` callback (causes AB-BA deadlock). Always flip the `AtomicBool` in the callback and emit shutdown notices via `&mut WErr` on the main thread.

### 4. Open Blockers & Unverified Gaps
- **Native Windows 11 smoke test & `v2.4.0` Windows distribution:** Scheduled next in Slice 43 (`docs/ROADMAP.md`).

### 5. Next Exact Step
Start `req-analyzer` -> `jit-spec` for **Phase 2 / Slice 43**: Windows `x86_64-pc-windows-msvc` `.zip` release packaging in `.github/workflows/release.yml`, `install.ps1`, `ADR-0004` amendment + Windows `arlog update`, `v2.4.0` version bump & `CHANGELOG.md`, and native Windows 11 smoke verification.
