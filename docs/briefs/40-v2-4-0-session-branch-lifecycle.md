# Requirements Brief 40 — `v2.4.0` Historical Session & Branch Lifecycle

- **Status:** FROZEN
- **Release Target:** `v2.4.0` (Phase 2 Slice 40; crate version remains `2.3.3` until Phase 2 completes in Slice 43; zero new crates, zero new MCP tools)
- **Origin:** `ADR-0010` Phase 2 (Slice 40) & `docs/ROADMAP.md`

## 1. Problem & Success Criteria

Operators running long-lived `arlog` workspaces currently have no CLI way to list historical sessions, list branches in a session, inspect past sessions read-only without mutating `.arlog/HEAD`, or archive/prune aged sessions before hitting the `1,024`-session cross-machine sync ceiling.

**Success Criteria:**
1. `arlog session list` lists live sessions in `.arlog/sessions/` (plus `.arlog/archive/` with `--archived` or both with `--all`), supports `--json`, marks the active `HEAD` session, reports parent lineage, branch count, event/task/gate summary, health (`ok`, `halted`, `corrupt`), and shows live sync-ceiling headroom (`N / 1,024`).
2. `arlog branch list` provides CLI parity with MCP `arlog_get_branch_state`, listing branches for the target session (active `HEAD` by default, or historical via `--session <ID>`) in human-readable table or `--json` format with active/default marker, parent branch/fork sequence, tip sequence, halted state, and open task/gate counts.
3. Global `--session <ID>` enables strictly read-only inspection across `status`, `report` (stdout-only), `tail` (without `--follow`), `stats`, `verify`, `replay`, and `branch list`, transparently resolving `.arlog/sessions/<ID>` first and falling back to `.arlog/archive/<ID>`, while failing closed on mutating commands, `report --write`, and `tail --follow`.
4. `arlog session archive` moves selected non-active historical sessions atomically out of `.arlog/sessions/` into `.arlog/archive/<ID>/` (excluding them from sync bundles and the `1,024` active-session sync ceiling); `arlog session prune` permanently deletes selected non-active historical sessions from `.arlog/sessions/` (or `.arlog/archive/` with `--archived`); both require an explicit selector (`<ID>` list, `--keep-last <N>`, or `--before <YYYY-MM-DD>`), support `--dry-run`, and block halted, open-task/pending-gate, or corrupt sessions unless `--force` is passed.
5. `skills/arlog-ops/references/cli.md` documents the new commands within its `16,384 B` cap.

## 2. Explicit Non-Goals

- Adding pruned-session tombstones or changing the `ARLOGBN2` / sync bundle wire format (sync remains strictly additive and `v2.0–v2.3` wire-compatible).
- Adding `arlog session restore` (archived sessions remain read-only inspectable via `--session <ID>`).
- Adding external export targets (`--out <dir>`) for `session archive`.
- Modifying MCP tools or MCP schemas (`arlog mcp` stays untouched in Slice 40).
- Bumping `Cargo.toml` to `2.4.0` or adding `v2.4.0` release entries in `CHANGELOG.md` (deferred to Slice 43).
- Adding third-party crates, CLI `audit` / `proof-detail` (Slice 41), `suite` commands (Slice 42), or Windows packaging (Slice 43).

## 3. Actors & Trust Model

- **Tier-2 Human Operator (trusted CLI authority):** Lists and inspects historical sessions/branches, archives old sessions locally to stay below the `1,024`-session sync cap, and prunes obsolete live or archived sessions.
- **Tier-1 Agent (offline MCP, untrusted inputs):** Never gains access to `session archive|prune` or historical-session mutation; reads active workspace state concurrently under shared lock without seeing partial session moves/deletes.
- **Hostile Local Filesystem / Malformed Ledger Artifacts:** Symlinks or path-traversal names inside `.arlog/sessions/` or `.arlog/archive/` are treated as hostile and rejected fail-closed; corrupt or unreadable historical session directories are treated as untrusted data and quarantined from unforced lifecycle mutations.

## 4. Core Invariants & Hard Bounds

1. **Active Session Immutability Under Lifecycle Ops:** The active `HEAD` session MUST NEVER be archived or pruned, even when `--force` is supplied or when matched by `--before` / `--keep-last`.
2. **Strict Read-Only Historical Inspection:** Passing `--session <ID>` MUST NEVER acquire an exclusive lock, create/modify files, swap `.arlog/HEAD`, write `session.md`, or run `tail --follow`. Mutating commands and `report --write` / `tail --follow` MUST fail closed before opening or modifying workspace state.
3. **Lock-Held Lifecycle Atomicity & Pre-Flight Validation:** `session archive` and `session prune` MUST hold an exclusive `.arlog/lock` (existing `5 s` lock timeout) and validate every selected session's eligibility (not `HEAD`, no archive collision, no symlinks, no halted/open/corrupt block unless `--force`) BEFORE performing any filesystem move or deletion. `session list` and `branch list` MUST hold a shared `.arlog/lock`.
4. **Session ID Non-Collision & Archive Integrity:** `session new` MUST scan both `.arlog/sessions/` and `.arlog/archive/` when allocating the next `YYYY-MM-DD-NNN` ID (existing `999`/UTC-day cap). `session archive` MUST fail closed if `.arlog/archive/<ID>` already exists (never overwrite an existing archive).
5. **Lineage & Sync Compatibility:** Archiving or pruning an older session referenced as `parent_session` by a newer session is permitted because every session is `GENESIS`-anchored and `parent_session` is informational metadata. `.arlog/archive/` is strictly excluded from `arlog sync` export/import and the `1,024` active-session sync cap.
6. **Hard Numeric Bounds:**
   - Maximum scanned sessions per operation (`sessions/` + `archive/` combined): `4,096` (deliberately above `1,024` so over-limit workspaces can list, archive, and prune back below the sync ceiling).
   - Maximum branches per session scanned/listed: `256` (matching `MAX_SYNC_BRANCHES_PER_SESSION`).
   - Maximum explicit session IDs passed in a single `archive`/`prune` invocation: `1,024`.
   - `--keep-last <N>` bound: `1..=4,096` (when targeting live sessions, `HEAD` is always retained and counted among kept live sessions; when targeting `--archived`, `0..=4,096` is permitted).
   - Existing caps unchanged: `SKILL.md <= 8,192 B`, `references/cli.md <= 16,384 B`, MCP `initialize.instructions <= 2,048 B`, `HEAD`/`meta.json` `<= 64 KiB`, `state.json` `<= 16 MiB`, `events.jsonl` line `<= 64 KiB`.
7. **Architectural Guardrails:** Hexagonal purity in `src/core/`, `#![forbid(unsafe_code)]`, `panic = "unwind"`, zero async runtime, zero new crates, and full `v1.0–v2.x` BLAKE3 / `ARLOGBN2` compatibility.

## 5. Failure & Edge-Case Policy

- **Symlink or path-traversal entry in `.arlog/sessions/` or `.arlog/archive/`:** Fail closed immediately with a corrupt-ledger/invalid-input error during `session list`, `branch list`, `--session <ID>`, `archive`, and `prune` (never follow symlinks, never delete symlink targets).
- **Unknown `--session <ID>` or invalid session ID syntax:** Reject invalid IDs with exit `2`; return not-found error if absent from both `.arlog/sessions/` and `.arlog/archive/`.
- **`--session <ID>` passed to unsupported/mutating command (`goal`, `prove`, `fork`, `decide`, `approve`, `revoke`, `unhalt`, `claim`, `session new|archive|prune`, `report --write`, `tail --follow`, etc.):** Fail closed at CLI dispatch with exit `2` and actionable error message.
- **Duplicate ID in both `.arlog/sessions/<ID>` and `.arlog/archive/<ID>` (e.g., after peer sync resurrection):** `session list --all` displays both entries with distinct `live` / `archived` locations; `--session <ID>` resolves the live copy first; `session archive <ID>` fails closed citing the existing archive collision.
- **Corrupt/unreadable historical session:** `session list` marks it `corrupt` with a concise error indicator rather than hiding healthy sessions; `archive` and `prune` refuse it unless `--force` is passed.
- **Halted branch, open task, or unresolved gate in a historical session:** `archive` and `prune` refuse the entire batch during pre-flight unless `--force` is passed (listing offending session IDs and reasons).
- **Empty selector match (e.g., `--before` matches zero eligible sessions):** Succeed cleanly as a no-op reporting `0` sessions affected; missing selector flags fail closed with exit `2`.
- **`--dry-run` on `archive` / `prune`:** Runs full pre-flight eligibility and safety validation under shared lock and prints the exact sessions that would be moved/deleted without mutating disk.
- **Exceeding `4,096` total sessions or `256` branches in a session:** Fail closed with an explicit bound-exceeded error rather than silently truncating.

## 6. Open Risks / Deferred Decisions

- **Sync resurrection across unpruned peers (DEFERRED):** Pulling from a peer that has not archived/pruned old sessions will re-import them into `.arlog/sessions/` (and will fail sync if the combined union exceeds `1,024`). Cross-machine sync tombstones remain deferred to a future wire-protocol evaluation.
- **`arlog session restore` (DEFERRED):** Moving an archived session back into `.arlog/sessions/` is deferred; operators can inspect archived sessions directly via `--session <ID>`.
- **External cold-storage archive export (`--out <dir>`) (DEFERRED):** Operators needing off-workspace backups can copy `.arlog/archive/<ID>/` manually.

## 7. Settled Trade-Off Decisions

| Decision | Chosen Option | Rejected Alternative(s) | Cost Accepted |
| :--- | :--- | :--- | :--- |
| Sync interaction for archive/prune | Local-only archive/prune with zero sync wire-format changes | Add pruned-session tombstones to sync bundles | Unpruned peers can re-import previously archived/pruned sessions on `sync pull` until peers also archive/prune |
| Archive storage location | Local `.arlog/archive/<ID>/` directory excluded from sync & `1,024` cap | External `--out <dir>` export only; default local + `--out` dual mode | Archived sessions still consume local disk space inside `.arlog/` until explicitly pruned with `session prune --archived` |
| Archive readability & restore | Transparent read-only fallback via `--session <ID>` and `session list --archived/--all`; defer `session restore` | Add `session restore` in Slice 40; make archive opaque/uninspectable | Operators cannot move an archived session back into active sync via CLI without a future `restore` command |
| `--session <ID>` scope & MCP parity | Strict read-only CLI inspection only; reject `report --write` and `tail --follow`; leave MCP unchanged | Allow `report --write` on historical sessions; add MCP historical session tools in Slice 40 | Operators cannot materialize `session.md` inside historical sessions via CLI and MCP agents remain scoped to the active session |
| Prune confirmation model | Execute on explicit selector unless `--dry-run` is passed; block `HEAD` unconditionally and halted/open/corrupt without `--force` | Require `--yes` to avoid dry-run default; require archiving before pruning | Operators who forget `--dry-run` on `session prune` with a valid selector permanently delete eligible closed historical sessions immediately |
| Corrupt historical session handling | Surface as `corrupt` in `session list`; require `--force` to `archive`/`prune`; cap scans at `4,096` sessions / `256` branches | Fail closed on `session list` whenever any historical session is corrupt; cap at `1,024` | `session list` must tolerate partial per-session read errors while keeping strict symlink rejection |
| Version bump timing | Keep `Cargo.toml` at `2.3.3` until Slice 43 finishes Phase 2 `v2.4.0` | Bump `Cargo.toml` and `CHANGELOG.md` to `2.4.0` in Slice 40 | Interim `main` commits between Slices 40–42 report version `2.3.3` until the Phase 2 release slice |
