# Slice 36 Technical Spec — Remembered Default Sync Remote (v2.3.1)

## 1. Metadata & Ownership Mode

- **Status:** `LOCKED`
- **Owner Mode:** `agent-delegated`
- **Linked Brief:** `docs/briefs/36-remembered-default-sync-remote.md` (`FROZEN`)
- **Target Paths:**
  - `src/error.rs`, `src/core/domain/bounds.rs`, `src/core/domain/sync_remote.rs`, `src/core/domain/mod.rs`
  - `src/adapters/outbound/sync_remote.rs`, `src/adapters/outbound/mod.rs`
  - `src/adapters/inbound/cli/args.rs`, `src/adapters/inbound/cli/mod.rs`, `src/adapters/inbound/cli/sync.rs`, `src/adapters/inbound/cli/sync_remote.rs`, `src/adapters/inbound/cli/sync_watch.rs`, `src/adapters/inbound/cli/machine.rs`
  - `skills/arlog-ops/SKILL.md`, `skills/arlog-ops/references/cli.md`, `Cargo.toml` (`2.3.1`)
  - `tests/v2_3_1_sync_remote.rs`

## 2. Scope & Explicit Non-Goals

- **In Scope:** Out-of-workspace `sync_remotes.json` store inside the resolved external keystore directory (`ARLOG_KEYSTORE_DIR` / `~/.config/arlog/keystore/`), pure domain precedence resolver, `arlog sync remote <set|show|clear>`, inline `-u` / `--set-default` on `sync push` and `sync pull`, `ARLOG_RELAY` env override, opt-in `disable_git_fallback`, and target inheritance across `sync push`, `sync pull`, `sync status`, `sync watch`, and `machine enroll`.
- **Non-Goals:** Named remote aliases (`add/remove <alias>`), combined `pull+push` command, silent auto-save of `--relay`/`--remote`, auto-inheritance in `machine revoke` (stays explicit `--relay`), cross-machine config sync, any MCP access (`arlog mcp` remains 100% offline), new crates in `Cargo.toml`.

## 3. Public Contracts & Constants

### Constants (`src/core/domain/bounds.rs`)
- `SYNC_REMOTES_SCHEMA_VERSION_V1: u16 = 1`
- `MAX_SYNC_REMOTE_WORKSPACES: usize = 256`
- `MAX_SYNC_REMOTES_FILE_BYTES: u64 = 131_072` (128 KiB)
- `MAX_SYNC_REMOTE_PATH_BYTES: usize = 4_096`
- `SYNC_REMOTE_WORKSPACE_HASH_DOMAIN: &[u8] = b"arlog-sync-remote-workspace-v1\0"`
- `SYNC_RELAY_ENV_VAR: &str = "ARLOG_RELAY"`

### Error Variants (`src/error.rs`)
- `ArlogError::SyncRemoteConfigInvalid { reason: String }` — corrupt JSON, schema mismatch, symlink/permission violation, cap violation, invalid `ARLOG_RELAY`, or invalid stored URL/remote. Maps to `EXIT_ERROR (1)`.
- `ArlogError::SyncRemoteNotConfigured { reason: String }` — no relay configured for relay-only command (`sync watch` / `machine enroll`), or `disable_git_fallback` blocks bare Git `origin` fallback. Maps to `EXIT_ERROR (1)`.

### Pure Domain Types & Functions (`src/core/domain/sync_remote.rs`, zero OS/net imports)
- `#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)] #[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)] pub enum SyncTarget { Relay { url: String }, Git { remote: String } }`
- `#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)] #[serde(rename_all = "snake_case")] pub enum SyncRemoteSource { CliFlag, EnvVar, WorkspaceDefault, GlobalDefault, LegacyGitOrigin }`
- `#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)] #[serde(deny_unknown_fields)] pub struct WorkspaceSyncRemoteEntry { pub workspace_root: String, #[serde(default, skip_serializing_if = "Option::is_none")] pub target: Option<SyncTarget>, #[serde(default, skip_serializing_if = "Option::is_none")] pub disable_git_fallback: Option<bool> }`
- `#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)] #[serde(deny_unknown_fields)] pub struct SyncRemotesFile { pub schema_version: u16, #[serde(default, skip_serializing_if = "Option::is_none")] pub global_default: Option<SyncTarget>, #[serde(default)] pub global_disable_git_fallback: bool, #[serde(default, skip_serializing_if = "BTreeMap::is_empty")] pub workspaces: BTreeMap<String, WorkspaceSyncRemoteEntry> }`
- `#[derive(Debug, Clone, PartialEq, Eq, Serialize)] pub struct ResolvedSyncTarget { pub target: SyncTarget, pub source: SyncRemoteSource }`
- `pub fn validate_sync_remotes_file<F>(&file, validate_relay_url: F) -> Result<(), ArlogError>` where `F: Fn(&str) -> Result<String, ArlogError>` (checks `schema_version == 1`, `workspaces.len() <= 256`, 64-char lowercase hex keys, `workspace_root.len() <= 4096` without control chars, every `Git { remote }` via `validate_git_remote_name`, every `Relay { url }` via `validate_relay_url` AND canonical equality).
- `pub fn resolve_sync_target(cli_relay: Option<&str>, cli_remote: Option<&str>, env_relay: Option<&str>, config: &SyncRemotesFile, workspace_key: Option<&str>) -> Result<ResolvedSyncTarget, ArlogError>`
- `pub fn resolve_relay_only_target(cli_relay: Option<&str>, env_relay: Option<&str>, config: &SyncRemotesFile, workspace_key: Option<&str>, command_name: &'static str) -> Result<(String, SyncRemoteSource), ArlogError>`

### Outbound Adapter (`src/adapters/outbound/sync_remote.rs`)
- `pub struct SyncRemoteStore { keystore_root: PathBuf, workspace_root_canonical: Option<PathBuf> }`
- Files inside `keystore_root`: `sync_remotes.json` (`0600`) and `sync_remotes.lock` (`0600`, `fs4` shared/exclusive lock, `LOCK_TIMEOUT_SECS = 5`).
- `pub fn compute_workspace_remote_key(workspace_root: &Path) -> Result<(PathBuf, String), ArlogError>` (canonicalize + BLAKE3 with `SYNC_REMOTE_WORKSPACE_HASH_DOMAIN`).
- `pub fn read_env_relay_normalized() -> Result<Option<String>, ArlogError>` (`std::env::var_os("ARLOG_RELAY")`: absent -> `Ok(None)`; non-UTF-8, empty/whitespace, or failing `parse_relay_url` -> `Err(SyncRemoteConfigInvalid)`).
- `SyncRemoteStore::{open, load, set_global, set_workspace, clear_global, clear_workspace, clear_all_workspaces}` — reuses `validate_keystore_outside_workspace` (when workspace present), `validate_existing_dir_safe` / `ensure_owner_only_dir_safe`, `read_owner_only_bounded(..., MAX_SYNC_REMOTES_FILE_BYTES)`, and `atomic_write_owner_only` (rejecting symlinks and group/world permissions).

### CLI Surface (`src/adapters/inbound/cli/args.rs`)
- `SyncCommand::Remote(SyncRemoteArgs)` -> `SyncRemoteCommand::{Set, Show, Clear}`:
  - `set`: `--relay <URL>` (conflicts with `--remote`), `--remote <NAME>` (conflicts with `--relay`), `--global`, `--disable-git-fallback` (conflicts with `--allow-git-fallback`), `--allow-git-fallback`, `--json`. Requires at least one of `--relay`, `--remote`, `--disable-git-fallback`, or `--allow-git-fallback`.
  - `show`: `--json` (works inside or outside an initialized workspace; prints redacted relay URLs, active target + source, workspace entry, global entry, and effective `disable_git_fallback`).
  - `clear`: `--global` (conflicts with `--all-workspaces`), `--all-workspaces`, `--json`.
- `SyncPushArgs`: add `#[arg(short = 'u', long = "set-default")] pub set_default: bool` (requires explicit `--relay` or `--remote`).
- `SyncPullArgs`: add `#[arg(short = 'u', long = "set-default", conflicts_with = "dry_run")] pub set_default: bool` (requires explicit `--relay` or `--remote`).
- `SyncWatchArgs`: change `pub relay: String` -> `pub relay: Option<String>`.
- `MachineEnrollArgs`: change `pub relay: String` -> `pub relay: Option<String>`.
- `MachineRevokeArgs`: unchanged (`pub relay: Option<String>` stays strictly explicit; never inherits default).

## 4. Data Layout / Execution Mechanics

### Resolution Precedence State Table
| Priority | Input Present | `resolve_sync_target` Output | `resolve_relay_only_target` Output |
| :--- | :--- | :--- | :--- |
| 1 | `cli_relay` (normalized) | `Relay { url }`, `CliFlag` | `(url, CliFlag)` |
| 1 | `cli_remote` (validated) | `Git { remote }`, `CliFlag` | N/A (not accepted on relay-only commands) |
| 2 | `env_relay` (`ARLOG_RELAY`, validated) | `Relay { url }`, `EnvVar` | `(url, EnvVar)` |
| 3 | Workspace entry has `target: Some(t)` | `t`, `WorkspaceDefault` | If `Relay { url }` -> `(url, WorkspaceDefault)`; if `Git` -> `Err(SyncRemoteNotConfigured)` |
| 4 | `global_default: Some(t)` | `t`, `GlobalDefault` | If `Relay { url }` -> `(url, GlobalDefault)`; if `Git` -> `Err(SyncRemoteNotConfigured)` |
| 5 | Unset + effective `disable_git_fallback == true` | `Err(SyncRemoteNotConfigured)` | `Err(SyncRemoteNotConfigured)` |
| 5 | Unset + effective `disable_git_fallback == false` | `Git { remote: "origin" }`, `LegacyGitOrigin` | `Err(SyncRemoteNotConfigured)` |

- Effective `disable_git_fallback` = `workspace_entry.disable_git_fallback.unwrap_or(config.global_disable_git_fallback)`.
- **Save-After-Success (`-u`):** `handle_sync_push` / `handle_sync_pull` execute the full transport + local commit first; only on `Ok(_)` do they call `SyncRemoteStore::set_workspace(...)`. Any network, auth, verification, or dry-run failure leaves `sync_remotes.json` untouched.
- **Workspace Discovery for `sync remote`:** `set --global`, `clear --global`, `clear --all-workspaces`, and `show` MUST NOT fail with `NotInitialized` when invoked outside a `.arlog` workspace. Workspace-scoped `set` / `clear` require `discover_workspace_root`.
- **Entry Pruning:** Updating a workspace entry such that `target.is_none() && disable_git_fallback.is_none()` removes the empty map entry automatically.

## 5. Failure & Safety Matrix

| Adversarial Input / Fault | Detection Mechanism | Required Behavior | Max Resource Impact |
| :--- | :--- | :--- | :--- |
| Corrupt JSON / unknown field / bad schema in `sync_remotes.json` | `read_owner_only_bounded` + `#[serde(deny_unknown_fields)]` + `validate_sync_remotes_file` | Return `SyncRemoteConfigInvalid`; **never** fall back to Git `origin` | `<= 128 KiB` read |
| Symlinked or group/world-readable `sync_remotes.json` or lock | `O_NOFOLLOW`, `dev`/`ino` match, Unix mode `& 0o077 != 0` | Return `KeystoreSecurityViolation` / `SyncRemoteConfigInvalid`; fail closed | `0` bytes written |
| File exceeds `128 KiB` or `> 256` workspace entries | Pre-read `metadata.len()` + bounded `.take(MAX+1)` + map length check before insert | Reject with `SyncRemoteConfigInvalid` / `PayloadLimitExceeded`; existing workspace updates & global writes still allowed when at 256 | `<= 128 KiB` RAM |
| Empty, non-UTF-8, or malformed `ARLOG_RELAY` (e.g., `https://`, credentials `@`, BiDi) | `read_env_relay_normalized` -> `parse_relay_url` | Fail closed with `SyncRemoteConfigInvalid`; never ignore and fall back to Git `origin` | `<= 256 B` check |
| `sync push/pull -u` without `--relay`/`--remote`, or `pull --dry-run -u` | `clap` parse-time validation (`conflicts_with` / arg validation) | Exit `EXIT_USAGE (2)` before any I/O | `0` disk/net I/O |
| Network / auth / verify failure during `sync push/pull --relay <U> -u` | Error returned before `set_workspace` call | Return transport/crypto error; `sync_remotes.json` unchanged | `0` config writes |
| `sync watch` or `machine enroll` when default is Git remote or unset | `resolve_relay_only_target` | Return `SyncRemoteNotConfigured` with remediation hint | `0` network calls |
| Concurrent `sync remote set` / `sync watch` readers | `fs4` shared/exclusive lock on `sync_remotes.lock` + atomic temp-fsync-rename | Serialize writers cleanly or fail with `LockTimeout { 5 }` | `<= 5s` wait |

## 6. Falsifiable Acceptance Oracles

1. **Pure Precedence Matrix (Unit):** Verify all 7 precedence cases (`CliFlag` relay & git > `EnvVar` > `WorkspaceDefault` > `GlobalDefault` > `LegacyGitOrigin`, plus `disable_git_fallback` workspace/global override and `resolve_relay_only_target` rejection of Git defaults).
2. **Global + Workspace Two-Layer Inheritance (Integration):** Run `arlog sync remote set --global --relay <URL>` *outside* any workspace; inside two separate workspaces, bare `arlog sync push`, `arlog sync pull`, `arlog sync status`, `arlog sync watch`, and `arlog machine enroll` all target `<URL>` without `--relay`; setting a per-workspace override (`--remote origin` or a second relay) overrides only that workspace while the other keeps using the global relay.
3. **Inline `-u` Save-After-Success & Failure Rollback (Integration):** `arlog sync push --relay <dead-url> -u` fails and leaves `sync_remotes.json` unmodified; `arlog sync push --relay <live-url> -u` succeeds and persists workspace default so subsequent bare `arlog sync push` hits `<live-url>`; `arlog sync pull --dry-run --relay <live-url> -u` exits `2` (`EXIT_USAGE`) with zero mutation.
4. **Fail-Closed Corruption & `ARLOG_RELAY` Guards (Integration):** Corrupt `sync_remotes.json`, symlinked `sync_remotes.json`, `0644` permissions, or `ARLOG_RELAY=" "` / `ARLOG_RELAY="https://bad"` all cause bare `arlog sync push` to fail closed (non-zero exit) and verify Git `origin` receives **zero** `refs/arlog/*` refs.
5. **`disable_git_fallback` & `machine revoke` Safety (Integration):** With `--disable-git-fallback` enabled and no remote configured, bare `sync push/pull/status` fail with `SyncRemoteNotConfigured`, while explicit `--remote origin` still succeeds; with a global relay configured, `arlog machine revoke --id <M> --reason "test"` performs a local-only revoke and does **not** contact the relay unless `--relay <URL>` is explicitly supplied.
6. **Cap & Boundary Enforcement (Unit + Integration):** Inserting workspace #257 fails closed while updating workspace #1 and updating global default still succeed; serialized file > `128 KiB` fails closed; `.arlog/` contains zero references to the relay URL; `SKILL.md <= 5,500 B` and `references/cli.md <= 16 KiB` remain within caps; `cargo fmt --all -- --check && cargo clippy --all-targets --all-features -- -D warnings && cargo test --all-targets` passes 100%.
