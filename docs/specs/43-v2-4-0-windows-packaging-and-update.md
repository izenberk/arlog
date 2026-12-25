# JIT Spec 43 — `v2.4.0` Windows Release Packaging, `install.ps1` & Cross-Platform `arlog update`

## 1. Metadata & Ownership Mode

- **Slice ID:** 43 (`v2.4.0` Phase 2, Slice 4 of 4 — bumps `Cargo.toml` version `2.3.3` -> `2.4.0`)
- **Status:** `LOCKED` (human-approved for `spec-implement` -> `redteam-review` -> `arlog` proof verification)
- **Owner Mode:** `agent-delegated` (`Cargo.toml`, `Cargo.lock`, `src/`, `tests/`, `install.ps1`, `.github/workflows/release.yml`, `docs/adr/0004-cli-self-update.md`, `CHANGELOG.md`, `README.md`, `docs/guides/cli-reference.md`, `docs/ROADMAP.md`, `skills/arlog-ops/references/cli.md`)
- **Linked Brief:** [`docs/briefs/43-v2-4-0-windows-packaging-and-update.md`](../briefs/43-v2-4-0-windows-packaging-and-update.md)
- **Spec-Gated Dependency Approval (`AGENTS.md` / `ADR-0004` amendment):** Promotes existing transitive crate `sha2 = "0.10"` (already locked at `0.10.9` in `Cargo.lock`; **0 new transitive crates**) to a direct dependency for streaming in-process SHA-256 verification across all OSes.
- **Target Files:**
  - `Cargo.toml`, `Cargo.lock` (`version = "2.4.0"`, direct `sha2 = "0.10"`)
  - `docs/adr/0004-cli-self-update.md` (amendment for cross-platform Windows `arlog update`, in-process SHA-256, System32-preferred `curl.exe`/`tar.exe`, rename-aside swap)
  - `src/adapters/inbound/cli/update.rs` (cross-platform `ReleaseTarget`, streaming `compute_file_sha256`, Windows `x86_64-pc-windows-msvc` `.zip` + `NUL` + System32 tool resolution + `.exe`-suffixed staging + `replace_target_binary` rename-aside swap & rollback)
  - `install.ps1` (new standalone PowerShell installer for Windows `x86_64`)
  - `.github/workflows/release.yml` (add `x86_64-pc-windows-msvc` `.zip` build & LF `.sha256`; bundle `LICENSE` in all `.tar.gz`/`.zip` archives; publish both formats)
  - `tests/cli_update.rs` (updated `MockTransport` + Windows `.zip`/`.exe`/SHA-256/rename-aside/rollback/System32-resolver tests)
  - `tests/v2_3_3_security_passphrase_lock.rs` (update `Cargo.toml` version assertion to `env!("CARGO_PKG_VERSION")`)
  - `CHANGELOG.md`, `README.md`, `docs/guides/cli-reference.md`, `docs/ROADMAP.md`, `skills/arlog-ops/references/cli.md` (keep `<= 16,384 B`)

## 2. Scope & Explicit Non-Goals

- **In Scope:** `x86_64-pc-windows-msvc` `.zip` GitHub Release packaging (`arlog.exe`, `README.md`, `LICENSE`) + `LICENSE` parity in Unix `.tar.gz`; `install.ps1` installer; `ADR-0004` amendment; cross-platform `arlog update` with in-process SHA-256 and Windows rename-aside `.exe` swap/rollback; `v2.4.0` release wrap-up docs/version bump.
- **Explicit Non-Goals:** `aarch64-pc-windows-msvc`; Authenticode/WinGet/Scoop/MSI; detached cleanup helpers or `unsafe` `MoveFileExW`; `src/core/` or `arlog mcp` exposure; modifying human-owned `docs/BLUEPRINT.md`; Slice 44–45 scaling/portability refactors.

## 3. Public Contracts & Constants

Constants (`src/adapters/inbound/cli/update.rs`; all existing bounds preserved):
```rust
pub const RELEASE_REPO_BASE: &str = "https://github.com/izenberk/arlog/releases";
pub const BIN_NAME: &str = "arlog";
pub const WINDOWS_BIN_NAME: &str = "arlog.exe";
pub const MAX_TAG_BYTES: usize = 32;
pub const MAX_CHECKSUMS_BYTES: u64 = 65_536;
pub const MAX_ARCHIVE_BYTES: u64 = 33_554_432;
pub const SHA256_STREAM_BUF_BYTES: usize = 65_536;
pub const CONNECT_TIMEOUT_SECS: u64 = 10;
pub const TOTAL_TIMEOUT_SECS: u64 = 60;
```

Types, trait & public helpers (`src/adapters/inbound/cli/update.rs`, zero `unsafe`, zero panics):
```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchiveFormat { TarGz, Zip }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReleaseTarget {
    pub triple: &'static str,
    pub archive_format: ArchiveFormat,
    pub binary_name: &'static str,      // "arlog" | "arlog.exe"
    pub uses_rename_aside: bool,        // true on Windows targets
}

impl ReleaseTarget {
    pub fn from_triple(triple: &str) -> Result<Self, UpdateError>;
    #[must_use] pub fn archive_name(&self) -> String;
    #[must_use] pub fn backup_path_for(target_path: &Path) -> PathBuf; // appends ".old"
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwapOutcome {
    pub leftover_backup: Option<PathBuf>,
}

pub trait UpdateTransport {
    fn resolve_latest_tag(&self) -> Result<String, UpdateError>;
    fn download_file(&self, url: &str, dest: &Path, max_bytes: u64) -> Result<(), UpdateError>;
    fn compute_sha256(&self, file: &Path) -> Result<String, UpdateError>;
    fn extract_binary(
        &self,
        archive: &Path,
        staging_dir: &Path,
        target: &ReleaseTarget,
    ) -> Result<(), UpdateError>;
    fn probe_binary_version(&self, binary: &Path) -> Result<String, UpdateError>;
}

pub fn detect_release_target() -> Result<&'static str, UpdateError>; // adds x86_64-pc-windows-msvc
pub fn compute_file_sha256(file: &Path, max_bytes: u64) -> Result<String, UpdateError>;
pub fn replace_target_binary(
    staged_path: tempfile::TempPath,
    target_path: &Path,
    use_rename_aside: bool,
) -> Result<SwapOutcome, UpdateError>;
pub fn resolve_windows_tool_in(
    tool_exe: &str,
    system_root: Option<&Path>,
    path_env: Option<&std::ffi::OsStr>,
    cwd: Option<&Path>,
) -> Result<PathBuf, UpdateError>;
```

## 4. Data Layout / Execution Mechanics

1. **In-Process Streaming SHA-256 (`compute_file_sha256`):**
   - Rejects non-regular files via `symlink_metadata` (`EXIT_INTEGRITY`). Opens file and reads in `64 KiB` stack/boxed chunks with `total_read` checked against `max_bytes`; if `total_read == 0` or a read pushes past `max_bytes`, fails closed (`UpdateError::Integrity`).
   - Encodes the 32-byte `sha2::Sha256` digest as 64-char lowercase hex. Used by `SystemCurlTransport::compute_sha256` on **all** OSes (removing `sha256sum`/`shasum`/`certutil` runtime dependencies).
2. **Windows Tool Resolution (`resolve_windows_tool_in`):**
   - Checks `<SystemRoot>\System32\<tool_exe>` first (`symlink_metadata` -> regular file; never follows directory junctions/symlinks blindly).
   - Fallback (only when not found in `System32`): scans `PATH` entries, strictly skipping empty entries, relative entries (`.`), and any entry matching canonical `cwd`, returning the first regular file `<dir>\<tool_exe>`. Fails closed (`UpdateError::Runtime`) with actionable error if absent.
3. **Cross-Platform `SystemCurlTransport`:**
   - `resolve_latest_tag`: invokes `curl` (Unix) or resolved `curl.exe` (Windows) with `-o /dev/null` (Unix) or `-o NUL` (Windows), `--proto =https --proto-redir =https --connect-timeout 10 --max-time 60`.
   - `extract_binary`: invokes `tar` (Unix) or resolved `tar.exe` (Windows):
     - `ArchiveFormat::TarGz`: `["-xzf", archive, "-C", staging_dir, target.binary_name]`
     - `ArchiveFormat::Zip`: `["-xf", archive, "-C", staging_dir, target.binary_name]`
   - Post-extraction validation checks `symlink_metadata(extract_dir.join(target.binary_name))`: must be regular file (`!is_symlink()`, `is_file()`), size `1..=MAX_ARCHIVE_BYTES`, copied via bounded `.take(MAX_ARCHIVE_BYTES + 1)` into same-directory `tempfile::Builder::new().prefix(".arlog-stage-").suffix(if zip { ".exe" } else { "" }).tempfile_in(target_dir)`, synced, descriptor closed (`into_temp_path()`), and `--version` probed (`matches_expected_version_output` matches `arlog <semver>` regardless of `.exe` filename).
4. **Synchronous Binary Swap & Rollback (`replace_target_binary`):**
   - **Unix (`!use_rename_aside`):** `staged_path.persist(target_path)` atomic rename -> `SwapOutcome { leftover_backup: None }`.
   - **Windows (`use_rename_aside`):**
     1. Compute `backup_path = ReleaseTarget::backup_path_for(target_path)` (e.g., `arlog.exe.old`).
     2. If `backup_path` exists (checked via `symlink_metadata`): reject if directory/symlink (`UpdateError::Runtime`); else `fs::remove_file(&backup_path)` — if removal fails (e.g., locked by another running process), fail closed **before** mutating `target_path`.
     3. Check if `target_path` exists via `symlink_metadata`:
        - If absent (e.g., fresh `--install-dir`): `staged_path.persist(target_path)` -> `leftover_backup: None`.
        - If present: `fs::rename(target_path, &backup_path)` (fails closed if locked/unwritable); then `staged_path.persist(target_path)`.
        - **Rollback on step 3b failure:** immediately attempt `fs::rename(&backup_path, target_path)`. Report both persist error and rollback status in `UpdateError::Runtime`.
        - **Post-swap cleanup:** attempt best-effort `fs::remove_file(&backup_path)`. If removed (unlocked, e.g., `--install-dir`), return `leftover_backup: None`; if still locked (`PermissionDenied` / OS sharing violation during self-update), return `leftover_backup: Some(backup_path)` and print a concise stdout note that it will be cleaned up on the next `arlog update`.
5. **`install.ps1` Mechanics (Windows PowerShell 5.1+ / PowerShell 7+):**
   - `param([string]$Version = $env:ARLOG_VERSION, [string]$InstallDir = $env:ARLOG_INSTALL_DIR, [switch]$AddToPath)` with `$ErrorActionPreference = 'Stop'` and `[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12`.
   - Default `$InstallDir = Join-Path $env:LOCALAPPDATA "arlog\bin"`. Rejects non-x64 architecture clearly (`DEFERRED` ARM64 guidance).
   - Validates `$Version` against `^v[0-9]{1,8}\.[0-9]{1,8}\.[0-9]{1,8}$` (`<= 32` chars). Downloads `SHA256SUMS.txt` (`<= 65,536 B`) and `arlog-x86_64-pc-windows-msvc.zip` (`1..=33,554,432 B`) over pinned `https://github.com/izenberk/arlog/releases/...` with `60s` timeout.
   - Parses unique 64-hex checksum (rejects missing/conflicting entries), verifies via `(Get-FileHash -Algorithm SHA256).Hash.ToLowerInvariant()`.
   - Opens `.zip` via `[System.IO.Compression.ZipFile]::OpenRead()`, locates exact root entry `arlog.exe` (`FullName -eq 'arlog.exe'`), rejects missing/duplicate/oversized (`Length -le 0 -or Length -gt 33554432`), streams via `64 KiB` bounded copy (`<= 33,554,432 B`) to a `.exe` temp file in `$InstallDir`, smoke-tests `--version`, swaps via rename-aside (`arlog.exe.old`) with rollback, and cleans temp dir in `finally`.
   - Never mutates `PATH` unless `-AddToPath` is passed; with `-AddToPath`, appends `$InstallDir` to User `PATH` only (preserving `REG_EXPAND_SZ` / existing entries, deduplicating case-insensitively with trailing-slash normalization); otherwise prints copy-paste PowerShell instruction if not already on `PATH`.
6. **`.github/workflows/release.yml`:**
   - Adds matrix entry `{ target: x86_64-pc-windows-msvc, os: windows-latest, musl: false, ext: zip }`.
   - Unix packaging adds `cp LICENSE dist/pkg/LICENSE` and packs `arlog README.md LICENSE`.
   - Windows packaging (`shell: pwsh`) copies `target/x86_64-pc-windows-msvc/release/arlog.exe`, `README.md`, `LICENSE` into `dist/pkg`, creates `dist/arlog-x86_64-pc-windows-msvc.zip` via `Compress-Archive`, writes UTF-8-no-BOM LF lowercase `"$hash  $archive`n"` to `dist/arlog-x86_64-pc-windows-msvc.zip.sha256`, and uploads both.
   - `release` job publishes `release-assets/arlog-*.tar.gz`, `release-assets/arlog-*.zip`, and `release-assets/SHA256SUMS.txt`.

## 5. Failure & Safety Matrix

| Adversarial Input / Fault | Detection Mechanism | Required Behavior | Max Resource Impact |
| :--- | :--- | :--- | :--- |
| Tampered `.zip` or `.tar.gz` bytes | `compute_file_sha256` before extraction | Abort with `EXIT_INTEGRITY (3)`; `tar` never runs; target untouched | `64 KiB` RAM + `<= 32 MiB` temp file |
| Archive or extracted binary `0 B` or `> 32 MiB` | `symlink_metadata` + bounded streaming read (`+1` byte check) | Abort with `EXIT_INTEGRITY (3)`; clean staging | `<= 32 MiB` disk, `64 KiB` RAM |
| Symlink / reparse point inside extracted archive | `symlink_metadata().file_type().is_file()` | Abort with `EXIT_INTEGRITY (3)` before staging copy | `0 B` target mutation |
| Attacker-planted `curl.exe` / `tar.exe` in CWD | `resolve_windows_tool_in` checks `%SystemRoot%\System32` first and skips CWD/relative `PATH` | Uses trusted inbox binary or fails closed (`EXIT_ERROR (1)`) | `0` untrusted execs |
| Locked `arlog.exe.old` from prior running instance | Pre-swap `fs::remove_file(&backup_path)` fails | Abort (`EXIT_ERROR (1)`) **before** renaming live `arlog.exe` | `0 B` target mutation |
| Swap failure after renaming live -> `.old` | `staged_path.persist(target_path)` returns `Err` | Immediate rollback `fs::rename(&backup_path, target_path)` + `EXIT_ERROR (1)` | Restores original binary |
| Zip-slip or zip-bomb in `install.ps1` | `[ZipFile]::OpenRead()` checks `FullName -eq 'arlog.exe'` + `Length <= 32 MiB` + bounded stream copy | Throw error, delete temp dir in `finally`, exit non-zero | `<= 32 MiB` + `64 KiB` RAM |
| Unsupported target triple or malformed tag | `ReleaseTarget::from_triple` / `validate_release_tag` | Fail closed (`EXIT_ERROR (1)` / `EXIT_USAGE (2)`) before network I/O | `0` network/disk I/O |

## 6. Falsifiable Acceptance Oracles

1. **O1 — In-Process Streaming SHA-256:** `compute_file_sha256` matches known NIST SHA-256 vectors (`""` rejected as zero-byte `EXIT_INTEGRITY`, `"abc"` = `ba7816bf...`), rejects files exceeding `max_bytes` with `EXIT_INTEGRITY`, and rejects Unix symlinks with `EXIT_INTEGRITY`.
2. **O2 — Windows `.zip` Target Workflow (Cross-OS Tested):** `run_update_with` with `target_triple = "x86_64-pc-windows-msvc"` fetches `arlog-x86_64-pc-windows-msvc.zip`, extracts `arlog.exe`, validates `--version` (`arlog <semver>`), replaces `arlog.exe` via rename-aside (verifying stale unlocked `arlog.exe.old` is cleaned up), and leaves zero staging temp files.
3. **O3 — Windows Rename-Aside Rollback & Locked-Backup Guard:** When `backup_path` is a directory (simulating unremovable locked `.old`), `replace_target_binary` fails with `EXIT_ERROR` leaving original `target_path` byte-for-byte intact; when swap persist fails (e.g., target parent becomes read-only or simulated collision), rollback restores original `target_path` byte-for-byte.
4. **O4 — Windows System32 Tool Resolver:** `resolve_windows_tool_in("curl.exe", Some(fake_sysroot), Some(path_with_cwd_evil), Some(cwd))` selects `<fake_sysroot>\System32\curl.exe` over an evil `curl.exe` in `cwd` or `PATH`; when `System32` lacks it, skips `cwd`/relative entries and falls back to explicit absolute `PATH` dir or returns `EXIT_ERROR`.
5. **O5 — Release Workflow, `install.ps1`, ADR-0004 & Release Hygiene Assertions:** Integration test asserts `.github/workflows/release.yml` builds `x86_64-pc-windows-msvc`, packages `.zip` + `LICENSE` (Unix & Windows), emits LF lowercase `.sha256`, and publishes `*.zip`; `install.ps1` pins TLS 1.2+, `github.com/izenberk/arlog/releases`, `%LOCALAPPDATA%\arlog\bin`, `Get-FileHash`, `ZipFile`, `-AddToPath` opt-in, and `33554432` cap; `Cargo.toml` is `2.4.0` with `sha2`; `CHANGELOG.md` has `v2.4.0`; `SKILL.md <= 8,192 B` (`<= 5,500 B`), `references/cli.md <= 16,384 B`.
6. **O6 — Quality Gates & OS-Verified Proof:** `cargo fmt --all -- --check && cargo clippy --all-targets --all-features -- -D warnings && cargo test --all-targets --locked` passes cleanly and is recorded via `arlog_run_proof_suite`. *(Operator gate before tagging `v2.4.0`: run native Windows 11 `cargo test --test v2_3_2_windows_node_hardening` + `westride-learn` live `npm test` proof in PowerShell.)*
