# JIT Spec 39 — `v2.3.3` Security Hardening, Docs Sync & Multi-OS CI

## 1. Metadata & Ownership Mode

- **Slice ID:** 39 (`v2.3.3`)
- **Status:** `LOCKED` (user authorized full-auto execution from frozen Requirements Brief 39)
- **Owner Mode:** `agent-delegated` (`src/`, `tests/`, `skills/arlog-ops/`, `.github/workflows/`, `Cargo.toml`, `LICENSE`, `CHANGELOG.md`, `docs/ROADMAP.md`) + explicitly human-authorized edits to `docs/BLUEPRINT.md`, `AGENTS.md`, and pruning of `docs/{briefs,specs}/37-v2-3-2-windows-node-hardening.md`
- **Linked Brief:** [`docs/briefs/39-v2-3-3-security-docs-ci.md`](../briefs/39-v2-3-3-security-docs-ci.md)
- **Target Files:**
  - `src/core/domain/policy.rs` (`HARD_DENY_ENV_KEYS` coverage for `ARLOG_WRAP_PASSPHRASE`/`ARLOG_LOCK_PASSPHRASE`)
  - `src/adapters/outbound/policy_seal.rs`
  - `src/adapters/outbound/filestore/mod.rs`
  - `src/adapters/outbound/crypto/keystore.rs`, `src/adapters/outbound/relay/state.rs`, `src/adapters/outbound/sync_remote.rs` (Linux `aarch64` `O_NOFOLLOW` `0x8000` fix)
  - `src/adapters/inbound/cli/allowlist.rs`
  - `src/adapters/inbound/cli/policy.rs`
  - `src/adapters/inbound/cli/handlers.rs`
  - `src/adapters/inbound/cli/args.rs`
  - `src/adapters/inbound/cli/machine.rs`
  - `src/adapters/inbound/cli/mod.rs`
  - `src/adapters/inbound/cli/sync.rs`
  - `src/adapters/inbound/cli/sync_remote.rs`
  - `src/adapters/inbound/cli/sync_watch.rs`
  - `src/adapters/inbound/cli/workspace.rs` (shared `.arlog/lock` & `O_NOFOLLOW` on runtime open/reload)
  - `src/adapters/inbound/relay/server.rs` (MSRV `1.88.0` `compare_exchange_weak` compatibility)
  - `.github/workflows/ci.yml` (new)
  - `.github/workflows/release.yml`
  - `Cargo.toml`
  - `LICENSE` (new)
  - `CHANGELOG.md`
  - `skills/arlog-ops/references/cli.md`
  - `docs/BLUEPRINT.md`
  - `AGENTS.md`
  - `docs/ROADMAP.md`
  - Remove `docs/briefs/37-v2-3-2-windows-node-hardening.md` and `docs/specs/37-v2-3-2-windows-node-hardening.md`
  - `tests/v2_3_3_security_passphrase_lock.rs` (new integration test suite)

## 2. Scope & Explicit Non-Goals

- **In Scope:**
  1. Harden `policy_seal.rs` reads with `O_NONBLOCK | O_NOFOLLOW`, `dev`/`ino` continuity, regular-file verification on the opened handle, Unix `mode & 0o077 == 0` seal file check, and non-symlink + `mode & 0o022 == 0` parent `policies` directory check.
  2. Hold `.arlog/lock` across `allowlist add|remove` config update + auto-seal (atomic rollback of `.arlog/config.json` on mandatory seal failure), `init` auto-seal, `policy seal` (exclusive), and `policy status` (shared).
  3. Support env vars (`ARLOG_PASSPHRASE`, `ARLOG_WRAP_PASSPHRASE`, `ARLOG_LOCK_PASSPHRASE`), `--*-file`, and `--*-stdin` across all three passphrase roles while preserving silent backward compatibility for argv flags.
  4. Add multi-OS PR/`main`-push CI (`.github/workflows/ci.yml`) + `--locked` in `.github/workflows/release.yml`.
  5. Synchronize `skills/arlog-ops/references/cli.md`, `CHANGELOG.md`, `Cargo.toml` (`2.3.3`, `rust-version = "1.88"`, `license = "MIT"`, metadata), root `LICENSE` (MIT), `docs/BLUEPRINT.md` (Slices 37–38), `AGENTS.md` (`v2.x`), `docs/ROADMAP.md`, and prune Slice 37 brief/spec.
- **Explicit Non-Goals:** New crates, new MCP tools, new top-level CLI subcommands, BLAKE3/`ARLOGBN2` wire changes, Windows `.zip`/`install.ps1`/`arlog update` (Slice 43), shared `rustix` Unix open refactor (Slice 45), interactive TTY echo-off prompts.

## 3. Public Contracts & Constants

Zero new crates; existing bounds (`MAX_POLICY_SEAL_FILE_BYTES = 16_384`, `MAX_CONFIG_JSON_BYTES = 65_536`, `LOCK_TIMEOUT_SECS = 5`, `SKILL.md <= 8_192`, `references/cli.md <= 16_384`, MCP `instructions <= 2_048`) unchanged.

1. **`src/adapters/outbound/filestore/mod.rs` (`FileStore`):**
   ```rust
   pub fn acquire_workspace_lock(&self, exclusive: bool) -> Result<FileLockGuard, ArlogError>

   pub fn update_config_with_post_hook<F, P, R, POut>(
       &self,
       mutate: F,
       post_write: P,
   ) -> Result<(R, POut), ArlogError>
   where
       F: FnOnce(&mut Config) -> Result<R, ArlogError>,
       P: FnOnce(&[u8]) -> Result<POut, ArlogError>,
   ```
   - `acquire_workspace_lock` verifies `.arlog/HEAD` exists before and after acquiring `.arlog/lock` with `lock_timeout_hint()`.
   - `update_config_with_post_hook` holds exclusive `.arlog/lock` across reading prior raw `config.json` bytes (`<= MAX_CONFIG_JSON_BYTES`, regular non-symlink file), mutating + validating `Config`, atomically writing serialized bytes, and running `post_write(&new_bytes)`. If `post_write` returns `Err(err)`, it atomically restores prior raw `config.json` bytes before dropping the lock.
2. **`src/adapters/inbound/cli/machine.rs` (Passphrase Constants & Resolver):**
   ```rust
   pub const PASSPHRASE_ENV_VAR: &str = "ARLOG_PASSPHRASE";
   pub const WRAP_PASSPHRASE_ENV_VAR: &str = "ARLOG_WRAP_PASSPHRASE";
   pub const LOCK_PASSPHRASE_ENV_VAR: &str = "ARLOG_LOCK_PASSPHRASE";
   pub const MAX_PASSPHRASE_BYTES: usize = 4_096;

   pub(crate) struct PassphraseInput {
       pub value: Option<String>,
       pub file: Option<PathBuf>,
       pub stdin: bool,
   }

   pub(crate) fn resolve_optional_passphrase_with_stdin<R: BufRead>(
       input: PassphraseInput,
       env_var: &'static str,
       field: &'static str,
       stdin: &mut R,
   ) -> Result<Option<Zeroizing<String>>, ArlogError>
   ```
3. **`src/adapters/inbound/cli/args.rs` (Additive CLI Flags):**
   - Primary role (`MachineInitArgs`, `MachineEnrollArgs`, `MachineRevokeArgs` [with `requires = "relay"`], `KeyInitRootArgs`, `KeyExportRecoveryArgs`, `KeyImportRecoveryArgs`, `SyncPushArgs`, `SyncPullArgs`, `SyncWatchArgs`, `SyncExportArgs`, `SyncImportArgs`):
     - `--passphrase <P>` (existing) + `--passphrase-file <PATH>` + `--passphrase-stdin` (mutually exclusive via `clap` `conflicts_with_all`).
   - Wrap role (`KeyExportRecoveryArgs`):
     - `--wrap-passphrase <WP>` (existing) + `--wrap-passphrase-file <PATH>` + `--wrap-passphrase-stdin` (mutually exclusive; `--wrap-passphrase-stdin` also conflicts with `--passphrase-stdin`).
   - Lock role (`KeyImportRecoveryArgs`):
     - `--lock-passphrase <LP>` (existing) + `--lock-passphrase-file <PATH>` + `--lock-passphrase-stdin` (mutually exclusive; `--lock-passphrase-stdin` also conflicts with `--passphrase-stdin`).
4. **CLI `stdin` Threading (`cli/mod.rs`, `cli/machine.rs`, `cli/sync.rs`, `cli/sync_remote.rs`, `cli/sync_watch.rs`):**
   - Thread `stdin: &mut RIn` (`RIn: BufRead`) from `run_cli_with_stdin` into `handle_machine`, `handle_key`, and `handle_sync` (so `--*-stdin` is deterministically testable without global `io::stdin()`).

## 4. Data Layout / Execution Mechanics

### 4.1 Policy Seal Hardened Open & Directory Verification (`policy_seal.rs`)
- Before opening `seal_path` in `verify_workspace_policy_seal_with_dirs`:
  1. Stat parent directory (`normalized_policy_dir`) with `fs::symlink_metadata`: if symlink or non-directory, or on Unix `(meta.permissions().mode() & 0o022) != 0`, return `PolicySealStatus::InvalidSeal`.
  2. Stat `seal_path` with `fs::symlink_metadata`: `NotFound` -> legacy check / `Unsealed`; symlink or non-regular file -> `InvalidSeal`; `lmeta.len() > MAX_POLICY_SEAL_FILE_BYTES` -> `InvalidSeal`.
  3. Open `seal_path` via `OpenOptions::new().read(true)` with `O_NONBLOCK | O_NOFOLLOW` custom flags (`linux/x86_64`: `0x0800 | 0x20000`, `linux/aarch64`: `0x0800 | 0x10000`, `macos`: `0x0004 | 0x0100`); map `ELOOP` (`errno 40` Linux / `62` macOS) to `InvalidSeal`.
  4. Stat opened `File` (`fmeta`): verify `fmeta.is_file()`, verify `fmeta.len() <= MAX_POLICY_SEAL_FILE_BYTES`, and on Unix verify `lmeta.dev() == fmeta.dev() && lmeta.ino() == fmeta.ino()` AND `(fmeta.permissions().mode() & 0o077) == 0`.
  5. Read bounded `file.take(MAX_POLICY_SEAL_FILE_BYTES.saturating_add(1))`; reject if `bytes.len() as u64 > MAX_POLICY_SEAL_FILE_BYTES`.
- In `write_workspace_policy_seal`: validate existing parent dir is non-symlink, directory, and on Unix `(mode & 0o022) == 0` before writing temp file (`0600`) and persisting atomically.

### 4.2 Lock-Held Policy & Allowlist Transactions
- `handle_allowlist` (`add` / `remove`): call `rt.store.update_config_with_post_hook(|cfg| { ... }, |new_raw_bytes| try_auto_seal_workspace_policy(&rt.root, new_raw_bytes))`.
  - If `try_auto_seal_workspace_policy` returns `Err(seal_err)` (mandatory seal failure), `update_config_with_post_hook` atomically restores `prior_raw_bytes` to `.arlog/config.json` while still holding exclusive `.arlog/lock`. If rollback fails with `rb_err`, return `ArlogError::ConfigSealMismatch { reason: format!("{seal_err}; additionally failed to restore previous .arlog/config.json: {rb_err}") }`.
  - If `try_auto_seal_workspace_policy` returns `Ok((None, Some(warn)))` (optional unsealed read-only home), no rollback occurs and `warn` prints to `stderr`.
- `handle_policy`: construct `FileStore::new(&root, Blake3Hasher, SystemClock::new())`, call `store.acquire_workspace_lock(true)` for `PolicyCommand::Seal` and `store.acquire_workspace_lock(false)` for `PolicyCommand::Status`, keeping `_guard` alive across `read_validated_config_bytes(&config_path)` and seal write/verify.
- `handle_init`: after `store.init_with_config(&initial_config)?`, hold `let _guard = store.acquire_workspace_lock(true)?;` across `read_validated_config_bytes` and `try_auto_seal_workspace_policy`.
- `read_validated_config_bytes` (`cli/policy.rs`): use `O_NONBLOCK | O_NOFOLLOW` + `fmeta.is_file()` + Unix `dev`/`ino` continuity check before bounded read (`<= MAX_CONFIG_JSON_BYTES`).

### 4.3 Secret-Free Passphrase Resolution (`cli/machine.rs`)
- Resolution order for each role:
  1. Verify at most one of `(value.is_some(), file.is_some(), stdin)` is true (defense-in-depth `ArlogError::InvalidInput` if violated).
  2. `value: Some(v)` -> reject empty or `v.len() > MAX_PASSPHRASE_BYTES`, return `Ok(Some(Zeroizing::new(v)))`.
  3. `file: Some(path)` -> `symlink_metadata` (must be regular non-symlink, `len <= MAX_PASSPHRASE_BYTES`), open with `O_NONBLOCK | O_NOFOLLOW` (`ELOOP` -> `InvalidInput`), `fmeta` check (`is_file()`, `len <= MAX_PASSPHRASE_BYTES`, Unix `dev`/`ino` match, Unix `(mode & 0o077) == 0`), read bounded `<= MAX_PASSPHRASE_BYTES + 1` into `Zeroizing<Vec<u8>>`, decode UTF-8, strip at most one trailing `\r\n` or `\n`, reject empty or newline-only (`stripped.is_empty() || stripped.chars().all(|c| c == '\r' || c == '\n')`).
  4. `stdin: true` -> read bounded `stdin.take(MAX_PASSPHRASE_BYTES as u64 + 1)` into `Zeroizing<Vec<u8>>`, reject `> MAX_PASSPHRASE_BYTES`, decode UTF-8, strip at most one trailing `\r\n` or `\n`, reject empty or newline-only.
  5. None of the CLI flags set -> read `std::env::var(env_var)`: if `Ok(v)` and `!v.is_empty()`, reject `v.len() > MAX_PASSPHRASE_BYTES`, else `Ok(Some(Zeroizing::new(v)))`; empty/unset -> `Ok(None)`.
- `handle_key_export_recovery` / `handle_key_export_root` and `handle_key_import_recovery` / `handle_key_import_root` also assert `!(args.passphrase_stdin && args.wrap/lock_passphrase_stdin)` before reading stdin.

### 4.4 Multi-OS CI, Release Lock, Docs & Packaging
- `.github/workflows/ci.yml`: triggers on `pull_request` and `push` (`branches: [main]`), `permissions: { contents: read }`:
  - `fmt`: `ubuntu-24.04`, `dtolnay/rust-toolchain@stable` (`rustfmt`), `cargo fmt --all -- --check`.
  - `msrv`: `ubuntu-24.04`, `dtolnay/rust-toolchain@1.88.0`, `Swatinem/rust-cache@v2`, `cargo check --all-targets --locked`.
  - `check`: `fail-fast: false`, matrix `[ubuntu-24.04, windows-latest, macos-15]`, `dtolnay/rust-toolchain@stable` (`clippy`), `Swatinem/rust-cache@v2`, `cargo clippy --all-targets --all-features -- -D warnings` + `cargo test --all-targets --locked`.
- `.github/workflows/release.yml`: change `cargo test --all-targets` to `cargo test --all-targets --locked`.
- Packaging & docs:
  - `Cargo.toml`: `version = "2.3.3"`, `rust-version = "1.88"`, `license = "MIT"`, `description`, `repository = "https://github.com/izenberk/arlog"`, `readme = "README.md"`.
  - `LICENSE`: standard MIT license, `Copyright (c) 2026 izenberk`.
  - `skills/arlog-ops/references/cli.md` (`<= 16_384 B`): fix keystore default path (`~/.config/arlog/keystore` on Unix / `%APPDATA%\arlog\keystore` on Windows), document `--workspace` rules for `skill print` / `skill install`, and document new passphrase env/file/stdin flags.
  - `CHANGELOG.md`: clarify `USERPROFILE` is legacy-only fallback under `v2.3.2`, and add `v2.3.3` section summarizing Slices 38–39.
  - `docs/BLUEPRINT.md`: add concise §16.6 (`v2.3.2` Slice 37) and §16.7 (`v2.3.3` Slices 38–39) summaries.
  - `AGENTS.md`: update `v1.x` header/body wording to `v2.x` while keeping all hard boundaries intact.
  - `docs/ROADMAP.md`: mark `v2.3.3` / Slice 39 done.
  - Delete `docs/briefs/37-v2-3-2-windows-node-hardening.md` and `docs/specs/37-v2-3-2-windows-node-hardening.md`.

## 5. Failure & Safety Matrix

| Adversarial Input / Fault | Detection Mechanism | Required Behavior | Max Resource Impact |
| :--- | :--- | :--- | :--- |
| Policy seal path swapped to symlink or FIFO before/during open | `symlink_metadata` + `O_NONBLOCK \| O_NOFOLLOW` (`ELOOP`) + `fmeta.is_file()` + `dev`/`ino` | Return `PolicySealStatus::InvalidSeal` (exit `3` / locked-down MCP) | 0 bytes read |
| Policy seal file has Unix mode `0644`/`0640`/`0604` or parent dir has `0777`/`0775` | Unix `(fmeta.mode() & 0o077) != 0` / `(dir_meta.mode() & 0o022) != 0` | Return `PolicySealStatus::InvalidSeal` (fail closed) | 0 bytes read |
| Concurrent `policy status` or MCP during `allowlist add\|remove` / `policy seal` | Exclusive vs. shared `.arlog/lock` (`LOCK_TIMEOUT_SECS = 5`) | Readers block until atomic write + seal completes (or `LockTimeout`) | 1 lock FD, `<= 5 s` wait |
| Mandatory auto-seal fails during `allowlist add\|remove` (e.g. unwritable `ARLOG_POLICY_DIR`) | `try_auto_seal_workspace_policy` returns `Err` inside `update_config_with_post_hook` | Atomically restore previous `.arlog/config.json` bytes before unlock; return error | 1 bounded `<= 64 KiB` rewrite |
| Passphrase file is symlink, non-regular, `> 4,096 B`, non-UTF-8, or Unix `mode & 0o077 != 0` | `symlink_metadata` + `O_NONBLOCK \| O_NOFOLLOW` + `fmeta` mode/dev/ino + bounded read | Fail closed with `ArlogError::InvalidInput` (CLI exit `2`), zeroized buffers | `<= 4,097 B` read max |
| Passphrase stdin is empty, `\n`/`\r\n`-only, `> 4,096 B`, or two flags claim stdin | `clap` conflicts + `MAX_PASSPHRASE_BYTES` bounded read + strip check | Fail closed with CLI exit `2` without touching keystore | `<= 4,097 B` read max |
| `references/cli.md` grows beyond `16,384 B` cap | Existing embedded size cap unit tests | Fail `cargo test` immediately | Hard `16 KiB` cap |

## 6. Falsifiable Acceptance Oracles

1. **O1 (Policy Seal Symlink & Permission Rejection on Unix):**
   - Seal file replaced with symlink -> `verify_workspace_policy_seal_with_dirs` returns `PolicySealStatus::InvalidSeal`.
   - Seal file `chmod 0644` -> returns `PolicySealStatus::InvalidSeal`; `chmod 0600` -> returns `PolicySealStatus::Sealed`.
   - Parent `policies` directory `chmod 0777` (or `0775`) -> returns `PolicySealStatus::InvalidSeal`; `chmod 0755` -> returns `PolicySealStatus::Sealed` (with `0600` seal file).
2. **O2 (Lock-Held `allowlist` Mandatory Auto-Seal Rollback & Optional Warning):**
   - On a sealed workspace, point `ARLOG_POLICY_DIR` to an invalid/unwritable path (e.g., regular file) and run `allowlist add` -> command fails AND `.arlog/config.json` bytes are byte-for-byte identical to before the command (policy seal still `SEALED`).
   - Holding an exclusive `.arlog/lock` in-process causes `policy seal` and `policy status` to wait/fail with `LockTimeout` instead of bypassing the lock.
3. **O3 (Secret-Free Passphrase Inputs Across Wrap, Lock, and Primary Roles):**
   - `key export-recovery` with `ARLOG_WRAP_PASSPHRASE`, `--wrap-passphrase-file` (`0600` and `0400`, with trailing `\n` and `\r\n`), and `--wrap-passphrase-stdin` produces Argon2id-wrapped `arlog-rec-v2p:...` tokens importable via `key import-recovery` using `ARLOG_LOCK_PASSPHRASE`, `--lock-passphrase-file`, and `--lock-passphrase-stdin`.
   - Same parity verified for `key export-root` / `key import-root` and `--passphrase-file` / `--passphrase-stdin` on `machine init` and `sync export`.
4. **O4 (Passphrase Rejection & Conflict Oracles):**
   - Unix `--*-file` with `0644` mode or symlink -> exit `2`.
   - File or stdin `> 4,096 B`, empty, or `\r\n`-only -> exit `2`.
   - Conflicting flags (`--wrap-passphrase` + `--wrap-passphrase-file`, or `--passphrase-stdin` + `--wrap-passphrase-stdin`, or `--passphrase-stdin` + `--lock-passphrase-stdin`) -> exit `2`.
   - Empty `ARLOG_WRAP_PASSPHRASE=""` / `ARLOG_LOCK_PASSPHRASE=""` is treated as unset (unwrapped/unlocked behavior preserved).
5. **O5 (CI, Packaging & Embedded Cap Verification):**
   - `.github/workflows/ci.yml` defines `fmt`, `msrv` (`1.88.0`), and 3-OS `check` (`ubuntu-24.04`, `windows-latest`, `macos-15`, `fail-fast: false`); `.github/workflows/release.yml` runs `cargo test --all-targets --locked`.
   - `Cargo.toml` parses with `version = "2.3.3"`, `rust-version = "1.88"`, `license = "MIT"`; root `LICENSE` exists; `docs/{briefs,specs}/37-v2-3-2-windows-node-hardening.md` are removed.
   - `skills/arlog-ops/SKILL.md <= 8,192 B` and `skills/arlog-ops/references/cli.md <= 16,384 B`, referencing `~/.config/arlog/keystore` / `%APPDATA%\arlog\keystore` and `skill` `--workspace` rules.
   - Full quality gate (`cargo fmt --all -- --check && cargo clippy --all-targets --all-features -- -D warnings && cargo test --all-targets --locked`) passes cleanly.
