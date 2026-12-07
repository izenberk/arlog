# Technical Spec: 15 — Git State Binding & Stale-Proof Guard

## 1. Metadata & Ownership Mode

- **Slice:** `15-git-state-binding`
- **Status:** `LOCKED` (approved by human operator)
- **Owner Mode:** `agent-delegated`
- **Linked Brief:** `docs/briefs/15-git-state-binding.md`
- **Architecture Reference:** `docs/BLUEPRINT.md`, `docs/adr/0005-dogfood-anchored-v1-2-roadmap.md`
- **Target Paths (Module / File Map):**
  - `src/error.rs` — `StaleProof` and `WorkspaceStateUnavailable` variants
  - `src/core/domain/bounds.rs` — git probe & remediation constants + hex digest validators
  - `src/core/domain/event.rs` — `UntrackedPolicy`, `GitStateBinding`, `EventDetail::Proof.git_state`
  - `src/core/domain/state.rs` — `TaskRecord.latest_proof_git`, `Config.git_untracked_policy`
  - `src/core/domain/reducer.rs` — propagate `Proof.git_state` into `TaskRecord.latest_proof_git`
  - `src/core/ports/outbound.rs` — `WorkspaceStateProvider` trait + `NoopWorkspaceStateProvider` + `&T`/`Arc<T>` impls
  - `src/core/services/command.rs` — 6th generic `W: WorkspaceStateProvider = NoopWorkspaceStateProvider`, pre/post capture in `run_proof_with_timeout`, fail-closed stale-proof validation in `append_event(StateUpdate::Completed)`
  - `src/adapters/outbound/git/{mod.rs,process.rs,porcelain.rs,digest.rs}` — direct zero-shell `git` adapter implementing `WorkspaceStateProvider`
  - `src/adapters/outbound/mod.rs` — export `GitWorkspaceStateProvider`
  - `src/adapters/outbound/projector/{mod.rs,handoff.rs,dashboard.rs,markdown.rs}` — compact inline git provenance token
  - `src/adapters/inbound/cli/workspace.rs` — wire `GitWorkspaceStateProvider` in `WorkspaceRuntime` (with hot-reload of `git_untracked_policy`)
  - `src/adapters/inbound/mcp/protocol.rs` — `McpToolErrorCode` variants + bounded `remediation` across all actionable MCP errors
  - `tests/git_state_binding.rs` — end-to-end integration & adversarial acceptance suite
- **New Crates:** None (`Cargo.toml` unchanged; uses existing `blake3`, `serde`, `serde_json`, `rustix`, `thiserror`, `zeroize`).

---

## 2. Scope & Explicit Non-Goals

- **In Scope:**
  1. Pure outbound `WorkspaceStateProvider` port + direct zero-shell `GitWorkspaceStateProvider` adapter (`git status --porcelain=v1 -z`, unborn `HEAD`, read-only staged index diff, `.gitignore`-aware deterministic BLAKE3 working-tree digest, clean non-git fallback, fail-closed git error/timeout handling).
  2. Pre- and post-execution workspace capture on every proof run (single proof & proof suite steps); durable append with `mutated_during_proof: true` when `before != after`.
  3. Strict fail-closed stale-proof guard on `StateUpdate(COMPLETED)` for `Proof` and `ProofSet` (checking every member); legacy v1 proofs (`git_state: None`), clean `NotAGitRepo -> NotAGitRepo`, and Tier-2 `HumanWaiver` bypass staleness comparison.
  4. Optional Tier-2 `Config.git_untracked_policy` (`include_content` default | `names_only` | `ignore`).
  5. Bounded structured `remediation` (`<= 256 B`) on all actionable MCP tool errors + compact git provenance tokens in handoff `proof` delta events, dashboard proof summary, Markdown report proof header, and `tail` proof lines.
- **Explicit Non-Goals:**
  - Config switch to disable/downgrade stale-proof checks (waiver-only escape).
  - Submodule nested worktree recursion beyond top-level git porcelain status.
  - CLI allowlist helpers, `arlog session new`, `ARLOG_ACTOR` (Slice 16), or `arlog mcp --read-only` / audit digest (Slice 17).

---

## 3. Public Contracts & Constants

### 3.1 Compile-Time Upper Bounds (`src/core/domain/bounds.rs`)

```rust
pub const GIT_PROBE_TIMEOUT_SECS: u64 = 5;
pub const MAX_GIT_STDOUT_BYTES: usize = 4 * 1024 * 1024; // 4 MiB
pub const MAX_GIT_STDERR_BYTES: usize = 65_536;          // 64 KiB
pub const MAX_GIT_HASH_FILES: usize = 1_000;
pub const MAX_GIT_HASH_FILE_BYTES: usize = 1024 * 1024;  // 1 MiB
pub const MAX_GIT_HASH_TOTAL_BYTES: usize = 16 * 1024 * 1024; // 16 MiB
pub const MAX_MCP_REMEDIATION_BYTES: usize = 256;
```

### 3.2 Domain Types (`src/core/domain/event.rs` & `state.rs`)

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UntrackedPolicy {
    #[default]
    IncludeContent,
    NamesOnly,
    Ignore,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum GitStateBinding {
    Git {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        head_sha: Option<String>,
        is_dirty: bool,
        working_tree_digest: String,
        untracked_policy: UntrackedPolicy,
        #[serde(default, skip_serializing_if = "is_false")]
        digest_truncated: bool,
        #[serde(default, skip_serializing_if = "is_false")]
        mutated_during_proof: bool,
    },
    NotAGitRepo,
}
```

- `EventDetail::Proof`: adds `#[serde(default, skip_serializing_if = "Option::is_none")] pub git_state: Option<GitStateBinding>`.
- `EventDetail::validate()` for `Proof.git_state`:
  - `head_sha`, when `Some(sha)`, must have length `40` or `64` and contain only lowercase ASCII hex (`0-9a-f`).
  - `working_tree_digest` must have length `64` and contain only lowercase ASCII hex (`0-9a-f`).
- `TaskRecord`: adds `#[serde(default, skip_serializing_if = "Option::is_none")] pub latest_proof_git: Option<GitStateBinding>`.
- `Config`: adds `#[serde(default, skip_serializing_if = "Option::is_none")] pub git_untracked_policy: Option<UntrackedPolicy>` and helper `pub fn effective_git_untracked_policy(&self) -> UntrackedPolicy`.

### 3.3 Outbound Port (`src/core/ports/outbound.rs`)

```rust
pub trait WorkspaceStateProvider {
    fn capture_workspace_state(&self) -> Result<GitStateBinding, ArlogError>;
}

#[derive(Debug, Default, Clone, Copy)]
pub struct NoopWorkspaceStateProvider;
// Returns Ok(GitStateBinding::NotAGitRepo).
// Blanket impls for `&T` and `Arc<T>` where `T: WorkspaceStateProvider + ?Sized`.
```

### 3.4 Typed Errors & MCP Envelope (`src/error.rs`, `src/adapters/inbound/mcp/protocol.rs`)

- New `ArlogError` variants:
  - `StaleProof { task: String, proof_seq: u64, reason: String }`
  - `WorkspaceStateUnavailable { reason: String }`
- `McpToolErrorCode`: adds `StaleProof` (`"STALE_PROOF"`) and `WorkspaceStateUnavailable` (`"WORKSPACE_STATE_UNAVAILABLE"`).
- `tool_err_response`: JSON envelope inside `content[0].text` becomes `{"code": <CODE>, "message": <MSG>, "remediation": <HINT>}` where `"remediation"` is present for all actionable `ArlogError` variants and sanitized single-line `<= MAX_MCP_REMEDIATION_BYTES` (`256 B`).

### 3.5 Service Wiring (`src/core/services/command.rs`)

```rust
pub struct CommandService<S, C, R, H, V, W = NoopWorkspaceStateProvider> { ... }
```
- `CommandService::new(store, clock, redactor, hasher, verifier)` constructs with `NoopWorkspaceStateProvider` (100% source-compatible with existing tests).
- `CommandService::with_workspace_state(store, clock, redactor, hasher, verifier, workspace_state)` injects any `W: WorkspaceStateProvider`.
- `WorkspaceRuntime` (`src/adapters/inbound/cli/workspace.rs`) always constructs `GitWorkspaceStateProvider::new(root, config.effective_git_untracked_policy())` and rebuilds it on `reload_config_if_changed()`.

---

## 4. Data Layout / Execution Mechanics

### 4.1 Git Adapter Probing Protocol (`src/adapters/outbound/git/`)
All subprocess invocations run directly via `Command::new("git")` (zero shell wrappers), `stdin(Stdio::null())`, `current_dir(workspace_root)`, clean environment allowlist (`PATH`, `HOME`, `USERPROFILE`, `SYSTEMROOT`, `TMP`, `TMPDIR`, `TEMP`, `LC_ALL=C`, `LANG=C`, `GIT_TERMINAL_PROMPT=0`), explicitly stripping `GIT_DIR`, `GIT_WORK_TREE`, `GIT_INDEX_FILE`, `GIT_OBJECT_DIRECTORY`, `GIT_ALTERNATE_OBJECT_DIRECTORIES`, `GIT_COMMON_DIR`, enforced with `ProcessGroupGuard` (`5s` timeout), `4 MiB` stdout cap, and `64 KiB` stderr cap.

1. **Repo detection:** Run `git rev-parse --is-inside-work-tree --show-toplevel`:
   - If spawning returns `ErrorKind::NotFound`: walk upward from `workspace_root` (`<= 64` levels) checking `.git` existence (`symlink_metadata`). Absent -> `Ok(NotAGitRepo)`; present -> `Err(WorkspaceStateUnavailable)`.
   - If exit non-zero and stderr contains `"not a git repository"` (ASCII case-insensitive) -> `Ok(NotAGitRepo)`.
   - If exit != 0 otherwise, or first line != `"true"`, or second line empty -> `Err(WorkspaceStateUnavailable)`.
   - Second line is `git_toplevel` (paths from porcelain are resolved relative to `git_toplevel`).
2. **HEAD resolution:** Run `git rev-parse --verify -q HEAD`:
   - Exit 0 -> trimmed stdout validated as 40/64 lowercase hex -> `head_sha = Some(sha)`.
   - Exit != 0 -> run `git symbolic-ref --quiet HEAD`; exit 0 -> `head_sha = None` (unborn HEAD); else `Err(WorkspaceStateUnavailable)`.
3. **Porcelain status:** Run `git status --porcelain=v1 -z --untracked-files=<all|no>` (`no` only for `UntrackedPolicy::Ignore`).
   - Parse NUL-delimited records: each starts with `X`, `Y`, `b' '`, then `path` until `\0`. When `X` or `Y` is `b'R'` or `b'C'`, consume the immediately following NUL-terminated `orig_path` too. Reject malformed records (fail closed).
   - Sort entries lexicographically by `(path, orig_path, x, y)`. `is_dirty = !entries.is_empty()`.
4. **Read-only staged diff (only when any entry has `x != b' ' && x != b'?' && x != b'!'`):**
   - If `head_sha.is_some()`: run `git diff --cached --raw -z`.
   - If `head_sha.is_none()` (unborn HEAD): run `git ls-files --stage -z`.
5. **Canonical BLAKE3 Working-Tree Digest (`digest.rs`):**
   - Domain prefix: `b"arlog-git-tree-v1\0"`
   - HEAD block: `b"HEAD\0"` + `u64_le(sha.len())` + `sha` (or `b"UNBORN\0"`)
   - Policy block: `b"POLICY\0"` + `"include_content" | "names_only" | "ignore"` + `b"\0"`
   - Staged block: `b"STAGED\0"` + `u64_le(staged_bytes.len())` + `staged_bytes`
   - For each sorted porcelain entry `(x, y, path, orig_path)`:
     - `b"ENTRY\0"` + `[x, y]` + `u64_le(path.len())` + `path` + `u64_le(orig_path.len())` + `orig_path`
     - Skip content hashing for `NamesOnly` on `??`, or deleted worktree entries (`y == b'D'` or `(x == b'D' && y == b' ')` -> hash `b"DELETED\0"`).
     - Validate relative path has no `..` / `RootDir` / `Prefix` component (fail closed `WorkspaceStateUnavailable` if violated).
     - Inspect via `std::fs::symlink_metadata(git_toplevel.join(path))` (never follows symlinks):
       - `NotFound` -> hash `b"VANISHED\0"`.
       - If `files_hashed >= MAX_GIT_HASH_FILES` -> set `digest_truncated = true`, hash `b"TRUNC_COUNT\0"`, skip body.
       - Increment `files_hashed`.
       - Symlink -> `read_link`, hash `b"SYMLINK\0"` + bounded target bytes (sets `digest_truncated = true` if target > `1 MiB` or total > `16 MiB`).
       - Directory (e.g. gitlink/submodule) -> hash `b"DIR\0"`.
       - Regular file -> open & stream in `8 KiB` stack buffer up to `min(1 MiB, remaining_total)` + 1-byte overflow probe. If overflow detected, set `digest_truncated = true`. Hash `b"FILE\0"` + `u64_le(bytes_read)` + streamed bytes (stream directly into BLAKE3 hasher; never allocate full file in RAM).
       - Other special file (FIFO/socket/device) -> hash `b"SPECIAL\0"` without opening (prevents blocking on FIFOs!).

### 4.2 Execution & Freshness State Transitions (`command.rs`)
- **`run_proof_with_timeout` (all probes strictly outside `.arlog/lock`):**
  1. Pre-flight check branch not halted.
  2. `pre = self.workspace_state.capture_workspace_state()?` (fails closed before spawning proof if git repo is broken/timed out).
  3. Run external proof command via `self.verifier`.
  4. If proof succeeded without timeout/error, `post = self.workspace_state.capture_workspace_state()?`.
  5. Combine `(pre, post)`:
     - If `pre == post` -> store `post` (with `mutated_during_proof: false`).
     - If `pre != post` -> store `post` if `Git`, else `pre`, with `mutated_during_proof = true`.
  6. Acquire write tx and persist `EventDetail::Proof { ..., git_state: Some(binding) }`.
- **`append_event(StateUpdate { status: Completed, evidence: Some(ev), .. })`:**
  1. If `ev` is `Proof` or `ProofSet`, capture `current_state = self.workspace_state.capture_workspace_state()?` **outside `.arlog/lock`** (before `with_write_tx`). (`HumanWaiver` does NOT probe workspace state.)
  2. Inside `with_write_tx`, after existing OS-verified GREEN + latest-proof + no-post-failure checks, validate each referenced proof's `git_state`:
     - `None` (legacy pre-Slice-15 proof) -> **PASS** (backward-compatible).
     - `Some(NotAGitRepo)` vs `current == NotAGitRepo` -> **PASS**.
     - `Some(NotAGitRepo)` vs `current == Git { .. }` (or vice versa) -> **ERR `StaleProof`** (workspace git state changed).
     - `Some(Git { mutated_during_proof: true, .. })` -> **ERR `StaleProof`** (workspace mutated during proof execution).
     - `Some(Git { digest_truncated: true, .. })` or `current == Git { digest_truncated: true, .. }` -> **ERR `StaleProof`** (digest truncated; cannot guarantee freshness).
     - `Some(Git { .. })` vs `current == Git { .. }` where any of `(head_sha, is_dirty, working_tree_digest, untracked_policy)` differs -> **ERR `StaleProof`**.
     - Exact match on all 4 fields with both `digest_truncated == false` and `mutated_during_proof == false` -> **PASS**.

### 4.3 Compact Projection Token (`src/adapters/outbound/projector/`)
Helper `format_git_binding_token(&GitStateBinding) -> String`:
- `NotAGitRepo` -> `"non-git"`
- `Git { head_sha, is_dirty, digest_truncated, mutated_during_proof, .. }`:
  - Base: first 7 hex chars of `head_sha` or `"unborn"`
  - Append `"+dirty"` if `is_dirty`, `"!mutated"` if `mutated_during_proof`, `"!truncated"` if `digest_truncated`.
- Rendered in:
  - `handoff.rs`: `    git: "<token>"\n` on `EventDetail::Proof` delta entries only when `git_state.is_some()` (strictly within `16,384 B`).
  - `dashboard.rs`: appends ` [<token>]` to `Proof    :` line when `record.latest_proof_git` is `Some`.
  - `markdown.rs`: appends ` | **Git:** `<token>`` on Proof metadata line when `git_state.is_some()`.
  - `projector/mod.rs` (`format_event_line` for `tail`): appends ` git=<token>` when `git_state.is_some()`.

---

## 5. Failure & Safety Matrix

| Adversarial Input / Fault | Detection Mechanism | Required Behavior | Max Resource Impact |
| :--- | :--- | :--- | :--- |
| Post-proof tracked or untracked edit before `COMPLETED` | Pre-lock `capture_workspace_state()` digest mismatch against proof `git_state` | Reject with `ArlogError::StaleProof` before ledger mutation; MCP returns `STALE_PROOF` + remediation | 1 git probe (`<= 5s`, `<= 16 MiB` streamed) |
| Edit made between step 1 and step 2 of a `ProofSet` | Every `seq` in `ProofSet` compared against `current_state` | Reject entire `COMPLETED` with `StaleProof` naming the stale `proof_seq` | 1 git probe for whole `ProofSet` |
| Mid-proof workspace mutation (`before != after`) | Pre-proof and post-proof `GitStateBinding` equality check | Append `Proof` with `mutated_during_proof: true`; reject `COMPLETED` with `StaleProof` | 2 git probes (`<= 10s` worst case) |
| Large untracked/dirty files (`>1 MiB` file, `>16 MiB` total, or `>1,000` files) | Streaming chunk counter & file counter before/during reads | Stop hashing overflow, set `digest_truncated: true`, fail closed on `COMPLETED` with `StaleProof` | `<= 16 MiB` disk read, `8 KiB` stack buffer |
| Malicious FIFO/named pipe or symlink pointing outside repo | `symlink_metadata()` check prior to `File::open` | Symlinks hash link target only; FIFOs/devices hash `SPECIAL\0` without opening | Zero hang; zero escape outside repo |
| Control chars, spaces, newlines, or non-UTF-8 bytes in paths | `git status --porcelain=v1 -z` raw byte parsing (no UTF-8 lossy coercion) | Hash raw path bytes deterministically; strip control chars in projections | `<= 4 MiB` porcelain buffer |
| Spoofed `GIT_DIR` / `GIT_WORK_TREE` env vars pointing to clean repo | Explicit clean env allowlist stripping all `GIT_*` overrides | Probe runs strictly against `workspace_root` | Zero bypass |
| Missing `git` binary or corrupt repo when `.git` exists | `NotFound` + upward `.git` scan / non-zero exit without `"not a git repository"` | Fail closed with `WorkspaceStateUnavailable` (never silently degrade to `NotAGitRepo`) | `<= 64` stat calls or `<= 5s` timeout |
| Hung `git` subprocess or `>4 MiB` porcelain flood | `ProcessGroupGuard` (`5s` deadline) + bounded reader cap (`4 MiB`) | Kill process group, reap child, fail closed with `WorkspaceStateUnavailable` | `<= 5s`, `<= 4 MiB` stdout RAM |
| Deleting `.git` after bound proof (or `git init` after non-git proof) | `Git` vs `NotAGitRepo` mismatch check | Reject `COMPLETED` with `StaleProof` | Zero bypass |
| Legacy v1 ledger verification & completion | `#[serde(default, skip_serializing_if = "Option::is_none")]` | Identical canonical JSON & BLAKE3 hashes; legacy `Proof` (`git_state: None`) completes cleanly | Zero migration cost |

---

## 6. Falsifiable Acceptance Oracles

1. **O1 (Clean Git Proof + Completion):** In a clean git repo with a commit, running a `GREEN` proof records `GitStateBinding::Git { head_sha: Some(40-hex), is_dirty: false, digest_truncated: false, mutated_during_proof: false, .. }` and `StateUpdate(COMPLETED)` succeeds.
2. **O2 (Dirty Tracked Edit Invalidates Proof):** After a `GREEN` proof, modifying a tracked file causes `COMPLETED` to fail with `ArlogError::StaleProof` (MCP code `STALE_PROOF` + non-empty `remediation <= 256 B`). Re-running proof and completing succeeds.
3. **O3 (Untracked Policy Enforcement):** Under default `IncludeContent`, creating or editing a non-ignored untracked file invalidates a prior proof; gitignored files (`.gitignore`) do NOT invalidate proofs. Under `NamesOnly`, editing an existing untracked file's content does NOT invalidate while adding a new untracked file DOES. Under `Ignore`, adding untracked files does NOT invalidate.
4. **O4 (Staged `MM` Index Change Caught):** Modifying a file so it is staged (`MM`), running proof, then staging different content while keeping worktree identical changes `working_tree_digest` and rejects `COMPLETED` with `StaleProof`.
5. **O5 (Mid-Proof Mutation Recorded & Blocked):** A proof command that writes a new non-ignored file during execution still appends a `Proof` event with `mutated_during_proof: true`, and `COMPLETED` referencing it fails with `StaleProof`.
6. **O6 (`ProofSet` Partial Staleness):** Running proof #1, editing a file, running proof #2, and completing with `ProofSet { seqs: [1, 2] }` fails with `StaleProof { proof_seq: 1, .. }`.
7. **O7 (Tier-2 Waiver Escape Hatch):** When a proof is stale or truncated, completing with a valid Tier-2 `HumanWaiver` succeeds without failing on workspace drift.
8. **O8 (Unborn HEAD & Renames & Special Filenames):** Fresh `git init` (zero commits) records `head_sha: None` with deterministic `working_tree_digest`; staged rename (`R  new\0old\0`) and filenames with spaces/newlines parse cleanly without error.
9. **O9 (Digest Truncation Fail-Closed):** A dirty/untracked file exceeding `1 MiB` (or >`1,000` files) sets `digest_truncated: true` without reading unbounded memory, and `COMPLETED` fails closed with `StaleProof`.
10. **O10 (Symlink Safety & Non-Git Fallback & Git Transition):** Symlinks hash target without dereferencing external files; clean non-git temp dir records `NotAGitRepo` and completes cleanly; deleting `.git` after a bound proof rejects `COMPLETED` with `StaleProof`.
11. **O11 (Git Failure Inside Git Repo Fails Closed):** Corrupting `.git/HEAD` or triggering probe error inside a git repo returns `WorkspaceStateUnavailable` (never `NotAGitRepo`).
12. **O12 (Legacy v1 Compatibility):** Deserializing & re-serializing a v1 `Proof` JSON lacking `git_state` produces byte-identical JSON and matching BLAKE3 hash; completing against a legacy `Proof` (`git_state: None`) succeeds.
13. **O13 (MCP Structured Remediation & Projections):** Actionable MCP errors (`STALE_PROOF`, `ALLOWLIST_DENIED`, `MISSING_VERIFICATION_PROOF`, `TASK_BLOCKED_BY_HUMAN_GATE`, `BRANCH_HALTED`, etc.) include `"remediation"` (`1..=256 B`, single-line); dashboard, Markdown report, `tail`, and compact handoff render compact git tokens while keeping handoff strictly `<= 16,384 B`.
