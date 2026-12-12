# Session Handoff — arlog

### 1. State Snapshot
- **Release / Goal:** **`v2.3.1` Slice 36 Implemented, Red-Team Hardened & OS-Verified (Uncommitted Working Tree)** — Remembered Default Sync Remote (`arlog sync remote set|show|clear`, `-u` / `--set-default`, `ARLOG_RELAY`, `--disable-git-fallback`, and relay inheritance across `sync push/pull/status/watch` and `machine enroll`).
- **Git State:** `main` at `b3a1bee` (`tag: v2.3.0`) + uncommitted Slice 36 implementation, frozen brief (`docs/briefs/36-remembered-default-sync-remote.md`), locked spec (`docs/specs/36-remembered-default-sync-remote.md`), integration & red-team test suite (`tests/v2_3_1_sync_remote.rs`), updated `skills/arlog-ops/`, and `Cargo.toml` bumped to `2.3.1`.
- **Stage in Loop:** Slice 36 (`slice-36-remembered-default-sync-remote`) complete and verified via `arlog` MCP; ready to start a fresh chat session for commit, `v2.3.1` release tag + push, local reinstall (`cargo install --path . --force && arlog skill install --gemini --force`), and setting your `--global` relay default.

### 2. Completed & Verified
- **Slice 36 (`v2.3.1`, Remembered Default Sync Remote):**
  - **Frozen Brief & Locked Spec:** `docs/briefs/36-remembered-default-sync-remote.md`, `docs/specs/36-remembered-default-sync-remote.md`.
  - **Pure Core (`src/core/domain/sync_remote.rs`):** Zero OS/net imports; `SyncTarget`, `SyncRemoteSource`, `SyncRemotesFile`, `ResolvedSyncTarget`, `validate_sync_remotes_file`, `resolve_sync_target` (`CliFlag > ARLOG_RELAY > WorkspaceDefault > GlobalDefault > LegacyGitOrigin` with `disable_git_fallback`), and `resolve_relay_only_target`.
  - **Hardened Outbound Store (`src/adapters/outbound/sync_remote.rs` + `keystore.rs`):** Co-located inside `ARLOG_KEYSTORE_DIR` (`~/.config/arlog/keystore/sync_remotes.json` + `sync_remotes.lock`), `0700`/`0600` owner-only, leaf symlink rejection before canonicalization, `O_NOFOLLOW | O_NONBLOCK` + `ELOOP` mapping, fail-closed permissive lock/file checks, `fs4` 5s lock, atomic writes, `<= 256` workspaces, `<= 128 KiB` cap.
  - **CLI & Docs (`src/adapters/inbound/cli/sync_remote_config.rs`, `args.rs`, `sync.rs`, `sync_remote.rs`, `sync_watch.rs`, `machine.rs`, `skills/arlog-ops/`):** `arlog sync remote set|show|clear`, `-u`/`--set-default` on `sync push`/`pull` (preflight-validated, save-after-success, `clap` conflict with `--dry-run`), `ARLOG_RELAY` override, relay inheritance in `sync watch` & `machine enroll`, explicit `--relay` preserved on `machine revoke`, `SKILL.md` (`5,474 B <= 5,500 B`) & `references/cli.md` (`11,254 B <= 16 KiB`), `Cargo.toml` = `2.3.1`.
  - **Red-Team Audit & Hardening:** Resolved all 3 High (`HIGH-1` leaf symlink deref, `HIGH-2` permissive lock chmod & `O_NOFOLLOW|O_NONBLOCK`, `HIGH-3` `--global` in-workspace containment) + 3 Medium (`MEDIUM-1` `-u` preflight & deferred stdout, `MEDIUM-2` domain relay validation & BiDi strip, `MEDIUM-3` full positive `watch` / `pull -u` / security regression suite).

### 3. Settled Invariants & Rejected Approaches (Do Not Retry)
- **Invariants:** Zero new crates (`ADR-0001`/`ADR-0009`), hexagonal purity in `src/core/`, `#![forbid(unsafe_code)]`, `panic = "unwind"`, 100% offline `arlog mcp`, `SKILL.md <= 5.5 KiB` (`5,474 B`), `references/cli.md <= 16 KiB` (`11,254 B`), MCP instructions `<= 2 KiB`, `v1.0–v2.3` BLAKE3 & sync backward compatibility, zero private relay URLs inside `.arlog/` or tracked repo files.
- **Rejected:** Storing relay URLs inside `.arlog/config.json`; auto-saving one-off `--relay` flags; auto-inheriting default relay in `arlog machine revoke`; silently downgrading corrupt `sync_remotes.json` or bad `ARLOG_RELAY` to Git `origin`.

### 4. Remaining Unscheduled Follow-Ups
- Commit Slice 36, tag `v2.3.1`, push `main` + tag `v2.3.1`, sync `.arlog` to your relay, and reinstall locally (`cargo install --path . --force && arlog skill install --gemini --force`).
- Set your global relay once on each workstation: `arlog sync remote set --global --relay <YOUR_RELAY_URL> --disable-git-fallback`.
- Post-release doc cleanup: merge `v2.3.0`–`v2.3.1` architecture into `docs/BLUEPRINT.md` (§16) and prune completed briefs/specs.
- Read-only session inspection (`arlog session list` + `--session <ID>`).
- Optional: delete old GitHub orphan sync ref `refs/arlog/01M9FDMXYKJVCESAGWX4AWFK8S/machines/linux-lt`.
- Human-approved refresh of `AGENTS.md` (`v1.x` header/boundary #2 note).

### 5. Next Exact Step
In a fresh session, inspect `git status` / `arlog_get_state`, commit & tag `v2.3.1` (and push `.arlog` to your relay), reinstall the binary + skill locally, and run `arlog sync remote set --global --relay <YOUR_RELAY_URL>`.
