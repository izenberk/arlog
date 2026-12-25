use std::ffi::OsStr;
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use sha2::{Digest, Sha256};
use tempfile::{Builder, TempDir, TempPath};

use super::args::UpdateArgs;
use super::{EXIT_ERROR, EXIT_INTEGRITY, EXIT_OK, EXIT_USAGE};

pub const RELEASE_REPO_BASE: &str = "https://github.com/izenberk/arlog/releases";
pub const BIN_NAME: &str = "arlog";
pub const WINDOWS_BIN_NAME: &str = "arlog.exe";
pub const MAX_TAG_BYTES: usize = 32;
pub const MAX_CHECKSUMS_BYTES: u64 = 65_536;
pub const MAX_ARCHIVE_BYTES: u64 = 33_554_432;
pub const SHA256_STREAM_BUF_BYTES: usize = 65_536;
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

impl UpdateError {
    #[must_use]
    pub const fn exit_code(&self) -> u8 {
        match self {
            Self::Usage(_) => EXIT_USAGE,
            Self::Integrity(_) => EXIT_INTEGRITY,
            Self::Runtime(_) => EXIT_ERROR,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchiveFormat {
    TarGz,
    Zip,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReleaseTarget {
    pub triple: &'static str,
    pub archive_format: ArchiveFormat,
    pub binary_name: &'static str,
    pub uses_rename_aside: bool,
}

impl ReleaseTarget {
    pub fn from_triple(triple: &str) -> Result<Self, UpdateError> {
        match triple {
            "x86_64-unknown-linux-musl" => Ok(Self {
                triple: "x86_64-unknown-linux-musl",
                archive_format: ArchiveFormat::TarGz,
                binary_name: BIN_NAME,
                uses_rename_aside: false,
            }),
            "aarch64-unknown-linux-musl" => Ok(Self {
                triple: "aarch64-unknown-linux-musl",
                archive_format: ArchiveFormat::TarGz,
                binary_name: BIN_NAME,
                uses_rename_aside: false,
            }),
            "aarch64-apple-darwin" => Ok(Self {
                triple: "aarch64-apple-darwin",
                archive_format: ArchiveFormat::TarGz,
                binary_name: BIN_NAME,
                uses_rename_aside: false,
            }),
            "x86_64-apple-darwin" => Ok(Self {
                triple: "x86_64-apple-darwin",
                archive_format: ArchiveFormat::TarGz,
                binary_name: BIN_NAME,
                uses_rename_aside: false,
            }),
            "x86_64-pc-windows-msvc" => Ok(Self {
                triple: "x86_64-pc-windows-msvc",
                archive_format: ArchiveFormat::Zip,
                binary_name: WINDOWS_BIN_NAME,
                uses_rename_aside: true,
            }),
            other => Err(UpdateError::Runtime(format!(
                "unsupported release target `{other}`; build from source with `cargo install --git https://github.com/izenberk/arlog`"
            ))),
        }
    }

    #[must_use]
    pub fn archive_name(&self) -> String {
        let ext = match self.archive_format {
            ArchiveFormat::TarGz => "tar.gz",
            ArchiveFormat::Zip => "zip",
        };
        format!("{BIN_NAME}-{}.{ext}", self.triple)
    }

    #[must_use]
    pub fn backup_path_for(target_path: &Path) -> PathBuf {
        let mut os = target_path.as_os_str().to_os_string();
        os.push(".old");
        PathBuf::from(os)
    }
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

/// Computes a bounded streaming SHA-256 digest in-process (`64 KiB` buffer, zero external tools).
///
/// Rejects non-regular files (including symlinks), zero-byte files, and files exceeding `max_bytes`
/// with [`UpdateError::Integrity`].
pub fn compute_file_sha256(file: &Path, max_bytes: u64) -> Result<String, UpdateError> {
    let meta = fs::symlink_metadata(file).map_err(|err| {
        UpdateError::Runtime(format!("failed to inspect `{}`: {err}", file.display()))
    })?;
    if !meta.file_type().is_file() {
        return Err(UpdateError::Integrity(format!(
            "`{}` is not a regular file (symlinks are forbidden)",
            file.display()
        )));
    }
    if meta.len() == 0 || meta.len() > max_bytes {
        return Err(UpdateError::Integrity(format!(
            "`{}` failed size validation (expected 1..={max_bytes} bytes, got {})",
            file.display(),
            meta.len()
        )));
    }

    let mut reader = File::open(file).map_err(|err| {
        UpdateError::Runtime(format!(
            "failed to open `{}` for hashing: {err}",
            file.display()
        ))
    })?;
    let opened_meta = reader.metadata().map_err(|err| {
        UpdateError::Runtime(format!(
            "failed to inspect open descriptor for `{}`: {err}",
            file.display()
        ))
    })?;
    if !opened_meta.file_type().is_file() {
        return Err(UpdateError::Integrity(format!(
            "`{}` changed to a non-regular file while opening",
            file.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if opened_meta.dev() != meta.dev() || opened_meta.ino() != meta.ino() {
            return Err(UpdateError::Integrity(format!(
                "`{}` changed on disk while opening for SHA-256 verification",
                file.display()
            )));
        }
    }

    let mut hasher = Sha256::new();
    let mut buf = vec![0_u8; SHA256_STREAM_BUF_BYTES];
    let mut total_read: u64 = 0;

    loop {
        let n = match reader.read(&mut buf) {
            Ok(n) => n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => {
                return Err(UpdateError::Runtime(format!(
                    "failed while hashing `{}`: {err}",
                    file.display()
                )));
            }
        };
        if n == 0 {
            break;
        }
        let n_u64 = u64::try_from(n)
            .map_err(|_| UpdateError::Integrity("read size exceeded u64 bounds".to_owned()))?;
        total_read = total_read.saturating_add(n_u64);
        if total_read > max_bytes {
            return Err(UpdateError::Integrity(format!(
                "`{}` exceeded maximum allowed size of {max_bytes} bytes while hashing",
                file.display()
            )));
        }
        if let Some(chunk) = buf.get(..n) {
            hasher.update(chunk);
        }
    }

    if total_read == 0 {
        return Err(UpdateError::Integrity(format!(
            "`{}` is empty (expected 1..={max_bytes} bytes)",
            file.display()
        )));
    }

    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for byte in digest {
        let _ = write!(&mut hex, "{byte:02x}");
    }
    Ok(hex)
}

/// Resolves a Windows inbox tool (`curl.exe` or `tar.exe`) preferentially from `%SystemRoot%\System32`.
///
/// Falls back to scanning explicit absolute `PATH` directories while strictly skipping empty entries,
/// relative paths, and the current working directory to prevent CWD/workspace binary shadowing.
pub fn resolve_windows_tool_in(
    tool_exe: &str,
    system_root: Option<&Path>,
    path_env: Option<&OsStr>,
    cwd: Option<&Path>,
) -> Result<PathBuf, UpdateError> {
    if tool_exe.is_empty()
        || tool_exe.contains('/')
        || tool_exe.contains('\\')
        || tool_exe.contains(':')
        || tool_exe.contains('\0')
        || tool_exe.contains("..")
    {
        return Err(UpdateError::Usage(format!(
            "invalid Windows system tool name `{tool_exe}`"
        )));
    }

    if let Some(root) = system_root
        && !root.as_os_str().is_empty()
        && root.is_absolute()
        && let Ok(root_meta) = fs::symlink_metadata(root)
        && root_meta.file_type().is_dir()
    {
        let sys32 = root.join("System32");
        if let Ok(sys32_meta) = fs::symlink_metadata(&sys32)
            && sys32_meta.file_type().is_dir()
        {
            let candidate = sys32.join(tool_exe);
            if let Ok(meta) = fs::symlink_metadata(&candidate)
                && meta.file_type().is_file()
            {
                return Ok(candidate);
            }
        }
    }

    let canon_cwd = cwd.and_then(|dir| fs::canonicalize(dir).ok());
    if let Some(paths) = path_env {
        for dir in std::env::split_paths(paths) {
            if dir.as_os_str().is_empty() || !dir.is_absolute() {
                continue;
            }
            if let Some(raw_cwd) = cwd
                && dir == raw_cwd
            {
                continue;
            }
            let Ok(canon_dir) = fs::canonicalize(&dir) else {
                continue;
            };
            if let Some(ref c_cwd) = canon_cwd
                && canon_dir == *c_cwd
            {
                continue;
            }
            let candidate = canon_dir.join(tool_exe);
            if let Ok(meta) = fs::symlink_metadata(&candidate)
                && meta.file_type().is_file()
            {
                return Ok(candidate);
            }
        }
    }

    Err(UpdateError::Runtime(format!(
        "required Windows inbox tool `{tool_exe}` not found in System32 or safe PATH; Windows 10 (1803+) / 11 with built-in `{tool_exe}` is required for `arlog update`"
    )))
}

fn resolve_curl_program() -> Result<PathBuf, UpdateError> {
    #[cfg(windows)]
    {
        let sys_root = std::env::var_os("SystemRoot")
            .filter(|v| !v.is_empty())
            .or_else(|| std::env::var_os("SYSTEMROOT").filter(|v| !v.is_empty()))
            .map(PathBuf::from);
        let path_env = std::env::var_os("PATH");
        let cwd = std::env::current_dir().ok();
        resolve_windows_tool_in(
            "curl.exe",
            sys_root.as_deref(),
            path_env.as_deref(),
            cwd.as_deref(),
        )
    }
    #[cfg(not(windows))]
    {
        Ok(PathBuf::from("curl"))
    }
}

fn resolve_tar_program() -> Result<PathBuf, UpdateError> {
    #[cfg(windows)]
    {
        let sys_root = std::env::var_os("SystemRoot")
            .filter(|v| !v.is_empty())
            .or_else(|| std::env::var_os("SYSTEMROOT").filter(|v| !v.is_empty()))
            .map(PathBuf::from);
        let path_env = std::env::var_os("PATH");
        let cwd = std::env::current_dir().ok();
        resolve_windows_tool_in(
            "tar.exe",
            sys_root.as_deref(),
            path_env.as_deref(),
            cwd.as_deref(),
        )
    }
    #[cfg(not(windows))]
    {
        Ok(PathBuf::from("tar"))
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct SystemCurlTransport;

impl UpdateTransport for SystemCurlTransport {
    fn resolve_latest_tag(&self) -> Result<String, UpdateError> {
        let latest_url = format!("{RELEASE_REPO_BASE}/latest");
        let curl = resolve_curl_program()?;
        let null_sink = if cfg!(windows) { "NUL" } else { "/dev/null" };

        let output = Command::new(&curl)
            .stdin(Stdio::null())
            .args([
                "-fsSLI",
                "--proto",
                "=https",
                "--proto-redir",
                "=https",
                "--connect-timeout",
                &CONNECT_TIMEOUT_SECS.to_string(),
                "--max-time",
                &TOTAL_TIMEOUT_SECS.to_string(),
                "-o",
                null_sink,
                "-w",
                "%{url_effective}",
                "--",
                &latest_url,
            ])
            .output()
            .map_err(|err| map_spawn_error(&curl.display().to_string(), &err))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(UpdateError::Runtime(format!(
                "failed to resolve latest release from {latest_url}: {}",
                stderr.trim()
            )));
        }

        let effective = String::from_utf8(output.stdout).map_err(|_| {
            UpdateError::Integrity("latest release redirect URL was not valid UTF-8".to_owned())
        })?;
        let trimmed = effective.trim();
        let expected_prefix = format!("{RELEASE_REPO_BASE}/tag/");
        let tag = trimmed.strip_prefix(&expected_prefix).ok_or_else(|| {
            UpdateError::Integrity(format!(
                "unexpected latest release redirect URL `{trimmed}`"
            ))
        })?;

        validate_release_tag(tag)
            .map(str::to_owned)
            .map_err(|err| UpdateError::Integrity(format!("invalid remote release tag: {err}")))
    }

    fn download_file(&self, url: &str, dest: &Path, max_bytes: u64) -> Result<(), UpdateError> {
        let required_prefix = format!("{RELEASE_REPO_BASE}/");
        if !url.starts_with(&required_prefix) {
            return Err(UpdateError::Integrity(format!(
                "refusing download from untrusted URL `{url}`"
            )));
        }

        let curl = resolve_curl_program()?;
        let output = Command::new(&curl)
            .stdin(Stdio::null())
            .args([
                "-fsSL",
                "--proto",
                "=https",
                "--proto-redir",
                "=https",
                "--connect-timeout",
                &CONNECT_TIMEOUT_SECS.to_string(),
                "--max-time",
                &TOTAL_TIMEOUT_SECS.to_string(),
                "--max-filesize",
                &max_bytes.to_string(),
                "-o",
            ])
            .arg(dest)
            .args(["--", url])
            .output()
            .map_err(|err| map_spawn_error(&curl.display().to_string(), &err))?;

        if !output.status.success() {
            if output.status.code() == Some(63) {
                return Err(UpdateError::Integrity(format!(
                    "downloaded file from `{url}` exceeds maximum allowed size of {max_bytes} bytes"
                )));
            }
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(UpdateError::Runtime(format!(
                "failed to download `{url}`: {}",
                stderr.trim()
            )));
        }

        let meta = fs::symlink_metadata(dest).map_err(|err| {
            UpdateError::Runtime(format!("failed to stat downloaded file: {err}"))
        })?;
        if !meta.file_type().is_file() {
            return Err(UpdateError::Integrity(
                "downloaded artifact is not a regular file".to_owned(),
            ));
        }
        if meta.len() > max_bytes {
            return Err(UpdateError::Integrity(format!(
                "downloaded file exceeds maximum allowed size of {max_bytes} bytes"
            )));
        }
        Ok(())
    }

    fn compute_sha256(&self, file: &Path) -> Result<String, UpdateError> {
        compute_file_sha256(file, MAX_ARCHIVE_BYTES)
    }

    fn extract_binary(
        &self,
        archive: &Path,
        staging_dir: &Path,
        target: &ReleaseTarget,
    ) -> Result<(), UpdateError> {
        let tar = resolve_tar_program()?;
        let extract_flag = match target.archive_format {
            ArchiveFormat::TarGz => "-xzf",
            ArchiveFormat::Zip => "-xf",
        };
        let output = Command::new(&tar)
            .stdin(Stdio::null())
            .arg(extract_flag)
            .arg(archive)
            .arg("-C")
            .arg(staging_dir)
            .arg(target.binary_name)
            .output()
            .map_err(|err| map_spawn_error(&tar.display().to_string(), &err))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(UpdateError::Integrity(format!(
                "failed to extract `{}` from archive: {}",
                target.binary_name,
                stderr.trim()
            )));
        }
        Ok(())
    }

    fn probe_binary_version(&self, binary: &Path) -> Result<String, UpdateError> {
        let output = Command::new(binary)
            .stdin(Stdio::null())
            .arg("--version")
            .output()
            .map_err(|err| {
                UpdateError::Integrity(format!(
                    "staged binary failed to execute `--version`: {err}"
                ))
            })?;

        if !output.status.success() {
            return Err(UpdateError::Integrity(format!(
                "staged binary `--version` exited with status {}",
                output.status
            )));
        }

        String::from_utf8(output.stdout)
            .map(|s| s.trim().to_owned())
            .map_err(|_| {
                UpdateError::Integrity("staged binary `--version` emitted non-UTF-8".to_owned())
            })
    }
}

fn map_spawn_error(program: &str, err: &io::Error) -> UpdateError {
    if err.kind() == io::ErrorKind::NotFound {
        UpdateError::Runtime(format!(
            "required tool `{program}` not found on PATH; install `{program}` to use `arlog update`"
        ))
    } else {
        UpdateError::Runtime(format!("failed to execute `{program}`: {err}"))
    }
}

/// Validates a strict SemVer release tag (`v<major>.<minor>.<patch>`, <= 32 ASCII bytes).
pub fn validate_release_tag(tag: &str) -> Result<&str, UpdateError> {
    if tag.is_empty() || tag.len() > MAX_TAG_BYTES {
        return Err(UpdateError::Usage(format!(
            "release tag must be non-empty and <= {MAX_TAG_BYTES} bytes"
        )));
    }
    let Some(rest) = tag.strip_prefix('v') else {
        return Err(UpdateError::Usage(format!(
            "release tag `{tag}` must start with `v` (expected `vX.Y.Z`)"
        )));
    };
    let mut parts = rest.split('.');
    let Some(major) = parts.next() else {
        return Err(UpdateError::Usage(format!(
            "invalid release tag `{tag}` (expected `vX.Y.Z`)"
        )));
    };
    let Some(minor) = parts.next() else {
        return Err(UpdateError::Usage(format!(
            "invalid release tag `{tag}` (expected `vX.Y.Z`)"
        )));
    };
    let Some(patch) = parts.next() else {
        return Err(UpdateError::Usage(format!(
            "invalid release tag `{tag}` (expected `vX.Y.Z`)"
        )));
    };
    if parts.next().is_some() {
        return Err(UpdateError::Usage(format!(
            "invalid release tag `{tag}` (expected `vX.Y.Z`)"
        )));
    }
    for component in [major, minor, patch] {
        if component.is_empty()
            || component.len() > 8
            || !component.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(UpdateError::Usage(format!(
                "invalid release tag `{tag}` (expected numeric `vX.Y.Z`)"
            )));
        }
    }
    Ok(tag)
}

fn normalize_sha256_hex(raw: &str) -> Result<String, UpdateError> {
    if raw.len() != 64 || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(UpdateError::Integrity(format!(
            "invalid SHA-256 digest `{raw}` (expected 64 hex characters)"
        )));
    }
    Ok(raw.to_ascii_lowercase())
}

/// Parses `SHA256SUMS.txt` and extracts the unique 64-hex SHA-256 digest for `archive_name`.
pub fn parse_checksum_for_archive(
    checksums_text: &str,
    archive_name: &str,
) -> Result<String, UpdateError> {
    let mut matched: Option<String> = None;
    for line in checksums_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(hash_raw) = parts.next() else {
            continue;
        };
        let Some(file_raw) = parts.next() else {
            continue;
        };
        if parts.next().is_some() {
            continue;
        }
        let file = file_raw.strip_prefix('*').unwrap_or(file_raw);
        if file == archive_name {
            let normalized = normalize_sha256_hex(hash_raw)?;
            if let Some(prev) = &matched {
                if prev != &normalized {
                    return Err(UpdateError::Integrity(format!(
                        "conflicting checksum entries found for `{archive_name}` in SHA256SUMS.txt"
                    )));
                }
            } else {
                matched = Some(normalized);
            }
        }
    }

    matched.ok_or_else(|| {
        UpdateError::Integrity(format!(
            "no checksum entry found for `{archive_name}` in SHA256SUMS.txt"
        ))
    })
}

#[must_use]
pub fn matches_expected_version_output(probed: &str, expected_semver: &str) -> bool {
    let prefix = format!("{BIN_NAME} {expected_semver}");
    let Some(rest) = probed.trim().strip_prefix(&prefix) else {
        return false;
    };
    rest.is_empty() || rest.starts_with(char::is_whitespace)
}

/// Resolves the prebuilt GitHub Release target triple for the host binary.
pub fn detect_release_target() -> Result<&'static str, UpdateError> {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        Ok("x86_64-unknown-linux-musl")
    }
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    {
        Ok("aarch64-unknown-linux-musl")
    }
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        Ok("aarch64-apple-darwin")
    }
    #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
    {
        Ok("x86_64-apple-darwin")
    }
    #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
    {
        Ok("x86_64-pc-windows-msvc")
    }
    #[cfg(not(any(
        all(target_os = "linux", target_arch = "x86_64"),
        all(target_os = "linux", target_arch = "aarch64"),
        all(target_os = "macos", target_arch = "aarch64"),
        all(target_os = "macos", target_arch = "x86_64"),
        all(target_os = "windows", target_arch = "x86_64"),
    )))]
    {
        Err(UpdateError::Runtime(
            "unsupported platform for prebuilt arlog releases; build from source with `cargo install --git https://github.com/izenberk/arlog`"
                .to_owned(),
        ))
    }
}

/// Replaces `target_path` with `staged_path` using atomic rename (Unix) or synchronous
/// rename-aside + rollback (Windows).
pub fn replace_target_binary(
    staged_path: TempPath,
    target_path: &Path,
    use_rename_aside: bool,
) -> Result<SwapOutcome, UpdateError> {
    if !use_rename_aside {
        staged_path.persist(target_path).map_err(|err| {
            UpdateError::Runtime(format!(
                "failed to atomically replace `{}`: {}",
                target_path.display(),
                err.error
            ))
        })?;
        return Ok(SwapOutcome {
            leftover_backup: None,
        });
    }

    // Validate target_path BEFORE touching or deleting any existing backup_path.
    let target_exists = match fs::symlink_metadata(target_path) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => false,
        Err(err) => {
            return Err(UpdateError::Runtime(format!(
                "failed to inspect target binary `{}`: {err}",
                target_path.display()
            )));
        }
        Ok(meta) => {
            if !meta.file_type().is_file() {
                return Err(UpdateError::Runtime(format!(
                    "target path `{}` is not a regular file",
                    target_path.display()
                )));
            }
            true
        }
    };

    let backup_path = ReleaseTarget::backup_path_for(target_path);
    match fs::symlink_metadata(&backup_path) {
        Ok(meta) => {
            if !meta.file_type().is_file() {
                return Err(UpdateError::Runtime(format!(
                    "backup path `{}` exists and is not a regular file; remove it before updating",
                    backup_path.display()
                )));
            }
            fs::remove_file(&backup_path).map_err(|err| {
                UpdateError::Runtime(format!(
                    "cannot remove previous backup `{}` (another `arlog` process may still be using it): {err}",
                    backup_path.display()
                ))
            })?;
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(UpdateError::Runtime(format!(
                "failed to inspect backup path `{}`: {err}",
                backup_path.display()
            )));
        }
    }

    if !target_exists {
        staged_path.persist(target_path).map_err(|err| {
            UpdateError::Runtime(format!(
                "failed to install `{}`: {}",
                target_path.display(),
                err.error
            ))
        })?;
        return Ok(SwapOutcome {
            leftover_backup: None,
        });
    }

    fs::rename(target_path, &backup_path).map_err(|err| {
        UpdateError::Runtime(format!(
            "failed to move existing `{}` aside to `{}`: {err}",
            target_path.display(),
            backup_path.display()
        ))
    })?;

    if let Err(persist_err) = staged_path.persist(target_path) {
        let rollback_msg = match fs::rename(&backup_path, target_path) {
            Ok(()) => "original binary restored".to_owned(),
            Err(rb_err) => format!(
                "CRITICAL: rollback from `{}` failed ({rb_err}); manually rename it back to `{}`",
                backup_path.display(),
                target_path.display()
            ),
        };
        return Err(UpdateError::Runtime(format!(
            "failed to move staged binary into `{}` ({}); {rollback_msg}",
            target_path.display(),
            persist_err.error
        )));
    }

    let leftover_backup = match fs::remove_file(&backup_path) {
        Ok(()) => None,
        Err(err) if err.kind() == io::ErrorKind::NotFound => None,
        Err(_) => Some(backup_path),
    };
    Ok(SwapOutcome { leftover_backup })
}

fn resolve_target_binary_path(
    current_exe: &Path,
    install_dir: Option<&Path>,
    target: &ReleaseTarget,
) -> Result<PathBuf, UpdateError> {
    if let Some(dir) = install_dir {
        let meta = fs::metadata(dir).map_err(|err| {
            UpdateError::Runtime(format!(
                "install directory `{}` is not accessible: {err}",
                dir.display()
            ))
        })?;
        if !meta.is_dir() {
            return Err(UpdateError::Runtime(format!(
                "install path `{}` is not a directory",
                dir.display()
            )));
        }
        let canon_dir = fs::canonicalize(dir).map_err(|err| {
            UpdateError::Runtime(format!(
                "failed to resolve install directory `{}`: {err}",
                dir.display()
            ))
        })?;
        let candidate = canon_dir.join(target.binary_name);
        if let Ok(existing) = fs::symlink_metadata(&candidate) {
            if existing.file_type().is_dir() {
                return Err(UpdateError::Runtime(format!(
                    "target path `{}` is a directory",
                    candidate.display()
                )));
            }
            if target.uses_rename_aside && !existing.file_type().is_file() {
                return Err(UpdateError::Runtime(format!(
                    "target path `{}` is not a regular file",
                    candidate.display()
                )));
            }
        }
        return Ok(candidate);
    }

    let canon = fs::canonicalize(current_exe).map_err(|err| {
        UpdateError::Runtime(format!(
            "failed to resolve current executable path `{}`: {err}",
            current_exe.display()
        ))
    })?;
    let meta = fs::symlink_metadata(&canon).map_err(|err| {
        UpdateError::Runtime(format!(
            "failed to inspect target executable `{}`: {err}",
            canon.display()
        ))
    })?;
    if !meta.file_type().is_file() {
        return Err(UpdateError::Runtime(format!(
            "resolved executable `{}` is not a regular file",
            canon.display()
        )));
    }
    Ok(canon)
}

fn write_line_broken_pipe_safe<WOut: Write>(
    stdout: &mut WOut,
    line: &str,
) -> Result<(), UpdateError> {
    match writeln!(stdout, "{line}").and_then(|()| stdout.flush()) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        Err(err) => Err(UpdateError::Runtime(format!(
            "failed to write stdout: {err}"
        ))),
    }
}

pub(crate) fn handle_update<WOut: Write>(
    args: UpdateArgs,
    workspace_override: Option<&Path>,
    branch_override: Option<&str>,
    tz_flag: Option<&str>,
    stdout: &mut WOut,
) -> Result<u8, UpdateError> {
    if workspace_override.is_some() {
        return Err(UpdateError::Usage(
            "`--workspace` cannot be specified with `update`".to_owned(),
        ));
    }
    if branch_override.is_some() {
        return Err(UpdateError::Usage(
            "`--branch` cannot be specified with `update`".to_owned(),
        ));
    }
    if tz_flag.is_some() {
        return Err(UpdateError::Usage(
            "`--tz` cannot be specified with `update`".to_owned(),
        ));
    }
    if let Some(version) = args.version.as_deref() {
        validate_release_tag(version)?;
    }

    let target_triple = detect_release_target()?;
    let current_exe = std::env::current_exe().map_err(|err| {
        UpdateError::Runtime(format!(
            "failed to determine current executable path: {err}"
        ))
    })?;
    let transport = SystemCurlTransport;

    run_update_with(
        args,
        env!("CARGO_PKG_VERSION"),
        &current_exe,
        target_triple,
        &transport,
        stdout,
    )
}

/// Core testable self-update workflow operating over an injected [`UpdateTransport`].
pub fn run_update_with<T: UpdateTransport, WOut: Write>(
    args: UpdateArgs,
    current_version: &str,
    current_exe: &Path,
    target_triple: &str,
    transport: &T,
    stdout: &mut WOut,
) -> Result<u8, UpdateError> {
    let target = ReleaseTarget::from_triple(target_triple)?;
    let target_tag = match args.version.as_deref() {
        Some(v) => validate_release_tag(v)?.to_owned(),
        None => {
            let resolved = transport.resolve_latest_tag()?;
            validate_release_tag(&resolved)
                .map(str::to_owned)
                .map_err(|err| {
                    UpdateError::Integrity(format!("invalid remote release tag: {err}"))
                })?
        }
    };
    let target_semver = target_tag.trim_start_matches('v');

    if args.check {
        if current_version == target_semver {
            write_line_broken_pipe_safe(
                stdout,
                &format!("Up to date: {BIN_NAME} v{current_version}"),
            )?;
        } else {
            write_line_broken_pipe_safe(
                stdout,
                &format!("Update available: {BIN_NAME} v{current_version} -> {target_tag}"),
            )?;
        }
        return Ok(EXIT_OK);
    }

    if current_version == target_semver && !args.force {
        write_line_broken_pipe_safe(
            stdout,
            &format!("{BIN_NAME} is already up to date (v{current_version})"),
        )?;
        return Ok(EXIT_OK);
    }

    let target_path =
        resolve_target_binary_path(current_exe, args.install_dir.as_deref(), &target)?;
    let target_dir = target_path.parent().ok_or_else(|| {
        UpdateError::Runtime(format!(
            "target binary path `{}` has no parent directory",
            target_path.display()
        ))
    })?;

    let staging = TempDir::new().map_err(|err| {
        UpdateError::Runtime(format!("failed to create staging temp directory: {err}"))
    })?;

    let archive_name = target.archive_name();
    let checksums_url = format!("{RELEASE_REPO_BASE}/download/{target_tag}/SHA256SUMS.txt");
    let archive_url = format!("{RELEASE_REPO_BASE}/download/{target_tag}/{archive_name}");

    let checksums_path = staging.path().join("SHA256SUMS.txt");
    transport.download_file(&checksums_url, &checksums_path, MAX_CHECKSUMS_BYTES)?;
    let checksums_meta = fs::symlink_metadata(&checksums_path)
        .map_err(|err| UpdateError::Runtime(format!("failed to inspect SHA256SUMS.txt: {err}")))?;
    if !checksums_meta.file_type().is_file() || checksums_meta.len() > MAX_CHECKSUMS_BYTES {
        return Err(UpdateError::Integrity(format!(
            "SHA256SUMS.txt is not a regular file or exceeds {MAX_CHECKSUMS_BYTES} bytes"
        )));
    }
    let checksums_text = fs::read_to_string(&checksums_path).map_err(|err| {
        UpdateError::Integrity(format!("failed to read SHA256SUMS.txt as UTF-8: {err}"))
    })?;
    let expected_hash = parse_checksum_for_archive(&checksums_text, &archive_name)?;

    let archive_path = staging.path().join(&archive_name);
    transport.download_file(&archive_url, &archive_path, MAX_ARCHIVE_BYTES)?;
    let archive_meta = fs::symlink_metadata(&archive_path)
        .map_err(|err| UpdateError::Runtime(format!("failed to inspect archive: {err}")))?;
    if !archive_meta.file_type().is_file()
        || archive_meta.len() == 0
        || archive_meta.len() > MAX_ARCHIVE_BYTES
    {
        return Err(UpdateError::Integrity(format!(
            "downloaded archive `{archive_name}` failed size/type validation (max {MAX_ARCHIVE_BYTES} bytes)"
        )));
    }

    let actual_hash_raw = transport.compute_sha256(&archive_path)?;
    let actual_hash = normalize_sha256_hex(&actual_hash_raw)?;
    if actual_hash != expected_hash {
        return Err(UpdateError::Integrity(format!(
            "SHA-256 checksum mismatch for `{archive_name}` (expected {expected_hash}, got {actual_hash})"
        )));
    }

    let extract_dir = staging.path().join("extract");
    fs::create_dir(&extract_dir)
        .map_err(|err| UpdateError::Runtime(format!("failed to create extract dir: {err}")))?;
    transport.extract_binary(&archive_path, &extract_dir, &target)?;

    let extracted_bin = extract_dir.join(target.binary_name);
    let extracted_meta = fs::symlink_metadata(&extracted_bin).map_err(|err| {
        UpdateError::Integrity(format!(
            "extracted `{}` binary missing from archive: {err}",
            target.binary_name
        ))
    })?;
    if !extracted_meta.file_type().is_file() {
        return Err(UpdateError::Integrity(format!(
            "extracted `{}` is not a regular file (symlinks are forbidden)",
            target.binary_name
        )));
    }
    if extracted_meta.len() == 0 || extracted_meta.len() > MAX_ARCHIVE_BYTES {
        return Err(UpdateError::Integrity(format!(
            "extracted `{}` binary failed size check (1..={MAX_ARCHIVE_BYTES} bytes)",
            target.binary_name
        )));
    }

    let mut stage_builder = Builder::new();
    stage_builder.prefix(".arlog-stage-");
    if target.archive_format == ArchiveFormat::Zip {
        stage_builder.suffix(".exe");
    }
    let mut staged_target = stage_builder.tempfile_in(target_dir).map_err(|err| {
        UpdateError::Runtime(format!(
            "cannot stage update in `{}` (check permissions or pass `--install-dir`): {err}",
            target_dir.display()
        ))
    })?;

    let src_file = File::open(&extracted_bin)
        .map_err(|err| UpdateError::Runtime(format!("failed to open extracted binary: {err}")))?;
    let mut bounded = src_file.take(MAX_ARCHIVE_BYTES.saturating_add(1));
    let copied = io::copy(&mut bounded, staged_target.as_file_mut())
        .map_err(|err| UpdateError::Runtime(format!("failed to copy staged binary: {err}")))?;
    if copied == 0 || copied > MAX_ARCHIVE_BYTES {
        return Err(UpdateError::Integrity(format!(
            "copied binary size ({copied} bytes) out of bounds"
        )));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        staged_target
            .as_file()
            .set_permissions(fs::Permissions::from_mode(0o755))
            .map_err(|err| {
                UpdateError::Runtime(format!("failed to set executable permissions: {err}"))
            })?;
    }

    staged_target
        .as_file()
        .sync_all()
        .map_err(|err| UpdateError::Runtime(format!("failed to sync staged binary: {err}")))?;

    // Close write descriptor before executing `--version` smoke-test (prevents ETXTBSY on Linux).
    let temp_path = staged_target.into_temp_path();
    let probed_version = transport.probe_binary_version(&temp_path)?;
    if !matches_expected_version_output(&probed_version, target_semver) {
        return Err(UpdateError::Integrity(format!(
            "staged binary `--version` mismatch: expected `{BIN_NAME} {target_semver}`, got `{probed_version}`"
        )));
    }

    let swap = replace_target_binary(temp_path, &target_path, target.uses_rename_aside)?;

    write_line_broken_pipe_safe(
        stdout,
        &format!(
            "Updated {BIN_NAME} to {target_tag} at {}",
            target_path.display()
        ),
    )?;
    if let Some(backup) = swap.leftover_backup {
        write_line_broken_pipe_safe(
            stdout,
            &format!(
                "Note: previous executable kept at {} until the next `arlog update`.",
                backup.display()
            ),
        )?;
    }
    Ok(EXIT_OK)
}
