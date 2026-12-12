# Slice 34 — Stale-Proof Digest Hardening, Lock-Held Capture & Post-Completion Drift

## 1. Metadata & Ownership Mode
- **Status:** `LOCKED` *(user-authorized full-auto execution from frozen brief)*
- **Owner Mode:** `agent-delegated`
- **Linked Brief:** `docs/briefs/32-v2-3-verification-and-trust-hardening.md` (Findings #3, #4)
- **Target Paths:**
  - `src/core/domain/bounds.rs`, `src/core/domain/policy.rs`, `src/core/domain/state.rs`
  - `src/core/services/command.rs`, `src/core/services/diagnostics/audit.rs`
  - `src/adapters/outbound/git/digest.rs`, `src/adapters/outbound/git/mod.rs`
  - `src/adapters/inbound/cli/workspace.rs`, `src/adapters/inbound/mcp/tools.rs`
  - `tests/v2_3_stale_proof_and_drift.rs`

## 2. Scope & Explicit Non-Goals
- **In Scope:**
  1. Submodule status/HEAD SHA hashing (`<= 64` submodules; sets `digest_truncated = true` if exceeded) in `GitWorkspaceStateProvider`.
  2. Bounded in-workspace symlink dereference (depth `<= 4` within canonical `git_toplevel`) hashing both link path and target contents; external, dangling, or cyclic symlinks hash only the raw link target string without reading outside the workspace and surface `EXTERNAL_SYMLINK_IN_TREE` (`MEDIUM`) in read-only audits.
  3. Opt-in `Config.extra_watched_paths: Vec<String>` (`<= 64` relative paths, `<= 256 B` each, no `..`/absolute, `<= 1 MiB`/file, `<= 16 MiB` total, deterministic absent marker) included in `working_tree_digest`.
  4. Optional `Config.require_git_binding: bool` failing closed on `COMPLETED` when workspace/proof is `NotAGitRepo` (default remains advisory via existing `ProofNonGit` audit flag).
  5. Lock-held workspace git capture inside `.arlog/lock` for both `run_proof_with_timeout` (post-proof snapshot) and `append_event_with_model` (completion freshness check), eliminating pre-lock TOCTOU.
  6. `POST_COMPLETION_DRIFT` (`MEDIUM`) read-only audit flag detecting unexplained live working-tree divergence after the latest `COMPLETED` task when no `IN_PROGRESS` task accounts for live edits.
- **Explicit Non-Goals:** Hashing arbitrary host files pointed to by external symlinks; changing `arlog verify`/`arlog replay` determinism.

## 3. Public Contracts & Constants
- **Compile-Time Bounds (`src/core/domain/bounds.rs`):**
  - `MAX_EXTRA_WATCHED_PATHS: usize = 64`
  - `MAX_EXTRA_WATCHED_PATH_BYTES: usize = 256`
  - `MAX_EXTRA_WATCHED_FILE_BYTES: usize = 1024 * 1024`
  - `MAX_EXTRA_WATCHED_TOTAL_BYTES: usize = 16 * 1024 * 1024`
  - `MAX_SYMLINK_RESOLVE_DEPTH: usize = 4`
  - `MAX_GIT_SUBMODULES: usize = 64`
- **Config Additions (`src/core/domain/state.rs`):**
  - `Config.extra_watched_paths: Vec<String>` (`#[serde(default, skip_serializing_if = "Vec::is_empty")]`)
  - `Config.require_git_binding: bool` (`#[serde(default, skip_serializing_if = "is_false")]`)
  - Pure validator `validate_extra_watched_paths(paths: &[String]) -> Result<(), ArlogError>` in `src/core/domain/policy.rs`.
- **Audit Additions (`src/core/services/diagnostics/audit.rs`):**
  - `RiskFlagCode::ExternalSymlinkInTree` (`RiskSeverity::Medium`)
  - `RiskFlagCode::PostCompletionDrift` (`RiskSeverity::Medium`)
  - Extend `AuditExtraContext` with `live_git_state: Option<GitStateBinding>` and `external_symlinks: Vec<String>`.
- **Git Adapter Diagnostics (`src/adapters/outbound/git/mod.rs`):**
  - `LiveWorkspaceAudit { pub git_state: GitStateBinding, pub external_symlinks: Vec<String> }`
  - `GitWorkspaceStateProvider::with_extra_watched_paths(Vec<String>) -> Self`
  - `GitWorkspaceStateProvider::capture_live_workspace_audit(&self) -> Result<LiveWorkspaceAudit, ArlogError>`

## 4. Data Layout / Execution Mechanics
- **Symlink Resolution Mechanics (`git/digest.rs`):**
  - Canonicalize `git_toplevel` once per digest call.
  - For any symlink entry (porcelain entry or `extra_watched_paths` entry): hash `b"SYMLINK\0"` + bounded raw `read_link()` bytes, then follow up to `MAX_SYMLINK_RESOLVE_DEPTH` (`4`) hops resolving relative links against the link's parent directory.
  - If the resolved path canonicalizes strictly inside `canonical_toplevel` and is a regular file: hash `b"SYMLINK_TARGET\0"` + `hash_regular_file(...)`.
  - If external (outside `canonical_toplevel`), cyclic (`> 4` hops), dangling, or non-regular: hash `b"SYMLINK_EXTERNAL\0"` without reading outside `canonical_toplevel` and append the relative path to `external_symlinks` (capped at `16`).
- **Submodule Hashing (`git/mod.rs` & `git/digest.rs`):**
  - Probe `git submodule status --recursive` only when `.gitmodules` exists or a porcelain entry is a directory.
  - Sort lines deterministically; if count `> 64`, set `digest_truncated = true` and hash the first `64` lines under tag `b"SUBMODULES\0"`.
- **Extra Watched Paths (`git/digest.rs`):**
  - Sort and dedup configured relative paths. Track `extra_total_bytes` against `16 MiB` and per-file against `1 MiB`.
  - Under tag `b"EXTRA_WATCHED\0"`: missing path hashes `b"EXTRA_ABSENT\0"` + path; regular file hashes `b"EXTRA_FILE\0"` + path + contents (setting `digest_truncated = true` if cap exceeded); symlink uses bounded in-workspace symlink hashing.
- **Lock-Held Capture (`core/services/command.rs`):**
  - `CommandService::with_require_git_binding(bool)` option.
  - In `append_event_with_model`: move `self.workspace_state.capture_workspace_state()` inside `self.store.with_write_tx(branch, |tx| ...)` right before `validate_completion_evidence`.
  - In `run_proof_with_timeout`: keep `pre_git_state` and proof command execution strictly outside `.arlog/lock`; capture `post_git_state` inside `self.store.with_write_tx(branch, |tx| ...)` before signing/persisting the proof event.
- **Post-Completion Drift (`audit.rs`):**
  - Suppressed if any task on the branch is `TaskStatus::InProgress`.
  - Otherwise find the latest `COMPLETED` task (highest `last_updated_seq`). If its `latest_proof_git` is `Git { head_sha: p_head, working_tree_digest: p_digest, .. }` and `live_git_state` is `Git { head_sha: l_head, is_dirty: l_dirty, working_tree_digest: l_digest, .. }`:
    - Emit `POST_COMPLETION_DRIFT` (`MEDIUM`) if `(l_head == p_head && l_digest != p_digest)` OR `(l_head != p_head && l_dirty)`. Clean subsequent commits (`l_head != p_head && !l_dirty`) do not false-positive.

## 5. Failure & Safety Matrix

| Adversarial Input / Fault | Detection Mechanism | Required Behavior | Max Resource Impact |
| :--- | :--- | :--- | :--- |
| Symlink pointing to `/etc/passwd` or `../../secret` | Canonical containment check against `canonical_toplevel` | Never read external target; hash link string only; emit `EXTERNAL_SYMLINK_IN_TREE` | 0 external bytes read |
| Cyclic symlink chain (`a -> b -> a`) or depth > 4 | Fixed hop counter `<= 4` | Stop at depth 4; classify as external/cyclic without hanging | `<= 4` `read_link` syscalls |
| `.gitignore`d config file listed in `extra_watched_paths` mutated after proof | Deterministic `EXTRA_WATCHED` digest changes | Completion fails closed with `StaleProof` | `<= 1 MiB`/file, `<= 16 MiB` total |
| `extra_watched_paths` contains `../outside` or `/abs/path` or `> 64` items | `Config::validate()` fail-fast | Return `InvalidInput` | O(paths) |
| Non-git workspace with `require_git_binding: true` | `validate_completion_evidence` checks `NotAGitRepo` | Reject `COMPLETED` with `StaleProof` | 0 events appended |
| Agent edits file after marking task `COMPLETED` (no new `IN_PROGRESS` task) | Live git state vs. latest completed task proof digest | `arlog_get_audit_digest` emits `POST_COMPLETION_DRIFT` (`MEDIUM`) | 1 bounded git probe |

## 6. Falsifiable Acceptance Oracles
1. **O1 (In-workspace & external symlink handling):** Modifying the target of an in-workspace symlink changes `working_tree_digest` (invalidating stale proofs); a symlink pointing outside the workspace never reads the external file's contents and surfaces `EXTERNAL_SYMLINK_IN_TREE` in audit; cyclic symlinks terminate cleanly.
2. **O2 (`extra_watched_paths` & validation):** Creating, modifying, or deleting a `.gitignore`d file listed in `extra_watched_paths` changes `working_tree_digest` and rejects stale proof completion; oversized (`> 1 MiB`) watched file sets `digest_truncated = true`; `..` traversal or `> 64` paths fail `Config::validate()`.
3. **O3 (Submodule digest coverage):** Changing a git submodule's checked-out commit/dirty state changes `working_tree_digest` instead of hashing a constant `DIR\0`.
4. **O4 (`require_git_binding` toggle):** With `require_git_binding: true`, completing a task in a non-git workspace fails closed with `StaleProof`, while default (`false`) allows completion and emits `ProofNonGit`.
5. **O5 (Post-completion drift & lock-held capture):** Editing a file after `COMPLETED` with no `IN_PROGRESS` task emits `POST_COMPLETION_DRIFT` in `arlog_get_audit_digest`; starting a new `IN_PROGRESS` task or making a clean `git commit` does not false-positive.
