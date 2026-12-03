# Technical Spec: 10 — Tier-2 CLI Self-Update Command (`arlog update`)

## 1. Metadata & Ownership Mode

- **Slice:** `10-cli-update-command`
- **Status:** `LOCKED`
- **Owner Mode:** `agent-delegated`
- **Linked Brief:** `docs/briefs/10-cli-update-command.md`
- **Linked ADR:** `docs/adr/0004-cli-self-update.md`
- **Target Paths:**
  - `src/adapters/inbound/cli/args.rs`
  - `src/adapters/inbound/cli/mod.rs`
  - `src/adapters/inbound/cli/update.rs` *(new module)*
  - `tests/cli_update.rs` *(new offline integration test suite)*
  - `README.md` (document `arlog update` & bump version references to `v1.1.1`)
  - `/home/izenberk/.gemini/config/skills/arlog-ops/SKILL.md` (list `arlog update` under Tier-2 human commands)
- **Shared Contract Paths Touched:** None (`src/core/`, `src/error.rs` untouched; zero new crates in `Cargo.toml`, only version bump to `1.1.1` on release).

---

## 2. Scope & Explicit Non-Goals

- **In Scope:**
  - Add top-level Tier-2 CLI subcommand `arlog update` (`--version <TAG>`, `--check`, `--force`, `--install-dir <DIR>`).
  - Run independently of any `.arlog/` workspace; reject `--workspace` and `--branch` with `EXIT_USAGE` (`2`).
  - Resolve latest tag via HTTPS redirect (`https://github.com/izenberk/arlog/releases/latest`), download `SHA256SUMS.txt` + platform `.tar.gz`, verify exact SHA-256 digest, extract only `arlog` into an isolated temp dir, verify regular file + size cap + `--version` smoke-test, and atomically swap into place via same-directory `NamedTempFile::persist`.
  - Full offline unit + integration test coverage via injectable `UpdateTransport` trait (zero network calls in `cargo test`).
- **Non-Goals:**
  - MCP exposure, core-layer networking, background update checks, Windows self-replacement, custom mirror URLs, or signature verification beyond SHA-256 over HTTPS.

---

## 3. Public Contracts & Constants

### 3.1 CLI AST (`src/adapters/inbound/cli/args.rs`)

```rust
pub enum Command {
    // ... existing variants unchanged ...
    /// Check for or install a checksum-verified release of arlog (Tier 2 HumanCli)
    Update(UpdateArgs),
}

#[derive(Debug, Args)]
pub struct UpdateArgs {
    /// Pin a specific release tag (e.g. v1.1.1); defaults to latest GitHub Release
    #[arg(long)]
    pub version: Option<String>,

    /// Check current vs. target version without downloading or modifying files
    #[arg(long, conflicts_with_all = ["force", "install_dir"])]
    pub check: bool,

    /// Reinstall even if already running the target version
    #[arg(long)]
    pub force: bool,

    /// Override destination directory instead of replacing the running binary path
    #[arg(long)]
    pub install_dir: Option<PathBuf>,
}
```

### 3.2 Module Constants & Contracts (`src/adapters/inbound/cli/update.rs`)

```rust
pub const RELEASE_REPO_BASE: &str = "https://github.com/izenberk/arlog/releases";
pub const BIN_NAME: &str = "arlog";
pub const MAX_TAG_BYTES: usize = 32;
pub const MAX_CHECKSUMS_BYTES: u64 = 65_536;          // 64 KiB
pub const MAX_ARCHIVE_BYTES: u64 = 33_554_432;        // 32 MiB
pub const CONNECT_TIMEOUT_SECS: u64 = 10;
pub const TOTAL_TIMEOUT_SECS: u64 = 60;

#[derive(Debug, thiserror::Error)]
pub enum UpdateError {
    #[error("{0}")]
    Usage(String),
    #[error("{0}")]
    Integrity(String),
    #[error("{0}")]
    Runtime(String),
}

pub trait UpdateTransport {
    fn resolve_latest_tag(&self) -> Result<String, UpdateError>;
    fn download_file(&self, url: &str, dest: &Path, max_bytes: u64) -> Result<(), UpdateError>;
    fn compute_sha256(&self, file: &Path) -> Result<String, UpdateError>;
    fn extract_binary(&self, archive: &Path, staging_dir: &Path) -> Result<(), UpdateError>;
    fn probe_binary_version(&self, binary: &Path) -> Result<String, UpdateError>;
}
```

- `UpdateError` exit-code mapping: `Usage` -> `EXIT_USAGE` (`2`), `Integrity` -> `EXIT_INTEGRITY` (`3`), `Runtime` -> `EXIT_ERROR` (`1`).
- Public testable entry point:
  ```rust
  pub fn run_update_with<T: UpdateTransport, WOut: Write>(
      args: UpdateArgs,
      current_version: &str,
      current_exe: &Path,
      target_triple: &str,
      transport: &T,
      stdout: &mut WOut,
  ) -> Result<u8, UpdateError>;
  ```
- Production entry point (`handle_update`) rejects `workspace_override.is_some()` or `branch_override.is_some()` with `UpdateError::Usage`, resolves `detect_release_target()?` (compile-time `cfg`: `x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl`, `aarch64-apple-darwin`, `x86_64-apple-darwin`), resolves `std::env::current_exe()`, and invokes `run_update_with` with `SystemCurlTransport`.

---

## 4. Execution Mechanics

### 4.1 Pure Validators & Parsers

1. **`validate_release_tag(tag: &str) -> Result<&str, UpdateError>`:**
   - Rejects empty, `> MAX_TAG_BYTES` (`32`), missing leading `'v'`, or any structure other than `v<d>.<d>.<d>` where each `<d>` is `1..=8` ASCII digits. Returns `UpdateError::Usage` on user-supplied `--version`, or `UpdateError::Integrity` on remote redirect tag.
2. **`parse_checksum_for_archive(checksums_text: &str, archive_name: &str) -> Result<String, UpdateError>`:**
   - Parses non-empty lines as `<hash><whitespace>[*]<filename>`.
   - Matches exact `filename == archive_name`, validates `<hash>` is exactly 64 ASCII hex characters (normalized lowercase), and rejects missing or conflicting duplicate entries with `UpdateError::Integrity`.
3. **`resolve_target_binary_path(current_exe: &Path, install_dir: Option<&Path>) -> Result<PathBuf, UpdateError>`:**
   - When `install_dir` is `Some(dir)`: requires `dir.is_dir()` (otherwise `UpdateError::Runtime`), returns `dir.join(BIN_NAME)`.
   - When `None`: calls `fs::canonicalize(current_exe)` and requires `symlink_metadata(&canon)?.file_type().is_file()`.

### 4.2 Production `SystemCurlTransport` Commands (Zero Shell Wrappers)

- `resolve_latest_tag`: `curl -fsSLI --proto =https --proto-redir =https --connect-timeout 10 --max-time 60 -o /dev/null -w %{url_effective} https://github.com/izenberk/arlog/releases/latest` -> strips `https://github.com/izenberk/arlog/releases/tag/` prefix -> `validate_release_tag`.
- `download_file`: validates `url.starts_with("https://github.com/izenberk/arlog/releases/")`, runs `curl -fsSL --proto =https --proto-redir =https --connect-timeout 10 --max-time 60 --max-filesize <max_bytes> -o <dest> <url>`, then verifies `fs::metadata(dest)?.len() <= max_bytes` (guards chunked responses without `Content-Length`).
- `compute_sha256`: executes `sha256sum <file>` (or falls back to `shasum -a 256 <file>` if `NotFound`), extracts the first whitespace token, validates 64 ASCII hex chars.
- `extract_binary`: executes `tar -xzf <archive> -C <staging_dir> arlog` (hardcoded member `"arlog"`).
- `probe_binary_version`: executes `<binary> --version`, requires exit `0` and UTF-8 stdout.

### 4.3 End-to-End Flow (`run_update_with`)

1. Determine `target_tag`: if `args.version` is `Some(v)`, validate with `validate_release_tag` (`Usage` on error); else call `transport.resolve_latest_tag()?`.
2. Normalize `target_semver = target_tag.trim_start_matches('v')`.
3. If `args.check`: print current vs. target status (`up to date` or `update available`) and return `EXIT_OK` (`0`) without disk/download I/O.
4. If `current_version == target_semver && !args.force`: print `arlog is already up to date (v{current_version})` and return `EXIT_OK` (`0`).
5. Resolve `target_path = resolve_target_binary_path(current_exe, args.install_dir.as_deref())?` and its parent `target_dir`.
6. Create isolated `TempDir` for staging.
7. Download `SHA256SUMS.txt` (`<= 64 KiB`), check file size before reading, parse expected SHA-256 for `arlog-{target_triple}.tar.gz`.
8. Download `arlog-{target_triple}.tar.gz` (`<= 32 MiB`), check file size, compute actual SHA-256, fail closed with `UpdateError::Integrity` on mismatch.
9. Extract `arlog` into `TempDir`, inspect `symlink_metadata` (must be regular file, `<= 32 MiB`, non-empty).
10. Create `NamedTempFile::new_in(target_dir)`, copy verified binary bytes, set `0o755` (`#[cfg(unix)]`), flush/sync, close handle into `TempPath`.
11. Run `transport.probe_binary_version(&temp_path)?`; verify stdout trimmed starts with `format!("arlog {target_semver}")` (else `UpdateError::Integrity`, dropping `TempPath` automatically).
12. Atomically replace via `temp_path.persist(&target_path)` and print updated path + version.

---

## 5. Failure & Safety Matrix

| Adversarial Input / Fault | Detection Mechanism | Required Behavior | Max Resource Impact |
| :--- | :--- | :--- | :--- |
| `--workspace` or `--branch` passed with `update` | Checked before transport | `stderr` diagnostic; `EXIT_USAGE` (`2`); zero network/disk I/O | Zero I/O |
| `--check` combined with `--force` or `--install-dir` | `clap` `conflicts_with_all` | `stderr` usage error; `EXIT_USAGE` (`2`) | Zero I/O |
| Malicious `--version ../../evil` or `v1.0.0?x=1` | `validate_release_tag` | Reject before network I/O; `EXIT_USAGE` (`2`) | `O(tag.len())` |
| Remote redirect returns non-HTTPS or malformed tag | Prefix check + `validate_release_tag` | Reject with `EXIT_INTEGRITY` (`3`); zero downloads | 1 HEAD request |
| `SHA256SUMS.txt` > `64 KiB` or missing/bad hex entry | Size check before read + parser | Reject before archive download; `EXIT_INTEGRITY` (`3`) | `<= 64 KiB` |
| Archive tampered / SHA-256 mismatch | `actual_hash != expected_hash` | Refuse extraction, cleanup temp dir; `EXIT_INTEGRITY` (`3`) | `<= 32 MiB` temp |
| Oversized archive (> `32 MiB`) or extracted binary (> `32 MiB`) | `--max-filesize` + post-download `metadata().len()` | Abort, cleanup temp dir, existing binary untouched; `EXIT_ERROR` (`1`) / `EXIT_INTEGRITY` (`3`) | `<= 32 MiB` temp |
| Tar archive contains symlink named `arlog` | `symlink_metadata().file_type().is_file()` | Abort before copy/swap, cleanup temp dir; `EXIT_INTEGRITY` (`3`) | Isolated `TempDir` |
| Staged binary crashes or prints wrong `--version` | `probe_binary_version` prefix check | Abort before `persist`, `TempPath` auto-deleted, existing binary untouched; `EXIT_INTEGRITY` (`3`) | 1 temp file in target dir |
| Unwritable destination dir / missing `--install-dir` | `is_dir()` / `NamedTempFile::new_in` | Fail cleanly leaving existing binary untouched; `EXIT_ERROR` (`1`) | Zero overwrite |

---

## 6. Falsifiable Acceptance Oracles

Add offline deterministic integration tests in `tests/cli_update.rs`:

1. **`o1_cli_flag_validation_and_workspace_rejection`:** `--workspace`, `--branch`, `--check --force`, `--check --install-dir`, and malformed `--version` tags (`1.1.1`, `v1.2`, `v1.0.0/../x`, oversized tag) all exit `2` (`EXIT_USAGE`) with zero transport calls.
2. **`o2_check_mode_and_up_to_date_short_circuit`:**
   - `--check` prints current vs. latest without downloading `SHA256SUMS.txt` or archive and exits `0`.
   - When `current == latest` without `--force`, `update` exits `0` without downloading archive; with `--force`, proceeds to full download/verify/swap.
3. **`o3_happy_path_verified_atomic_swap_and_install_dir`:** With a mock transport producing a valid real archive, matching `SHA256SUMS.txt`, and staged binary passing `--version`, `run_update_with` atomically replaces the target binary (both default canonical `current_exe` and `--install-dir`), sets executable mode `0o755`, leaves zero temp files behind, and exits `0`.
4. **`o4_sha256_tamper_missing_entry_and_oversized_checksums_fail_closed`:** Tampered archive digest, missing target entry, conflicting duplicate checksums, and `> 64 KiB` `SHA256SUMS.txt` all fail with `EXIT_INTEGRITY` (`3`) and leave the existing binary byte-for-byte unchanged.
5. **`o5_symlink_binary_and_bad_version_smoke_test_abort_before_swap`:** Extracted symlink named `arlog`, oversized extracted binary, or staged binary returning wrong `--version` (`arlog 0.0.1` when `v1.1.1` requested) all abort with `EXIT_INTEGRITY` (`3`) leaving the existing binary untouched and zero leftover temp files in `target_dir`.
6. **`o6_works_outside_arlog_workspace_and_full_regression_gate`:** `arlog update --help` succeeds outside `.arlog/`; `src/core/` hexagonal purity stays clean; `cargo fmt --all -- --check && cargo clippy --all-targets --all-features -- -D warnings && cargo test --all-targets && cargo check --locked` passes with zero warnings.
