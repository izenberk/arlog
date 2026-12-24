use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use tempfile::{NamedTempFile, TempDir};

use super::args::UpdateArgs;
use super::{EXIT_ERROR, EXIT_INTEGRITY, EXIT_OK, EXIT_USAGE};

pub const RELEASE_REPO_BASE: &str = "https://github.com/izenberk/arlog/releases";
pub const BIN_NAME: &str = "arlog";
pub const MAX_TAG_BYTES: usize = 32;
pub const MAX_CHECKSUMS_BYTES: u64 = 65_536;
pub const MAX_ARCHIVE_BYTES: u64 = 33_554_432;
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

pub trait UpdateTransport {
    fn resolve_latest_tag(&self) -> Result<String, UpdateError>;
    fn download_file(&self, url: &str, dest: &Path, max_bytes: u64) -> Result<(), UpdateError>;
    fn compute_sha256(&self, file: &Path) -> Result<String, UpdateError>;
    fn extract_binary(&self, archive: &Path, staging_dir: &Path) -> Result<(), UpdateError>;
    fn probe_binary_version(&self, binary: &Path) -> Result<String, UpdateError>;
}

#[derive(Debug, Default, Clone, Copy)]
pub struct SystemCurlTransport;

impl UpdateTransport for SystemCurlTransport {
    fn resolve_latest_tag(&self) -> Result<String, UpdateError> {
        let latest_url = format!("{RELEASE_REPO_BASE}/latest");
        let output = Command::new("curl")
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
                "/dev/null",
                "-w",
                "%{url_effective}",
                "--",
                &latest_url,
            ])
            .output()
            .map_err(|err| map_spawn_error("curl", &err))?;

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

        let output = Command::new("curl")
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
            .map_err(|err| map_spawn_error("curl", &err))?;

        if !output.status.success() {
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
        let output = match Command::new("sha256sum")
            .stdin(Stdio::null())
            .arg("--")
            .arg(file)
            .output()
        {
            Ok(out) => out,
            Err(err) if err.kind() == io::ErrorKind::NotFound => Command::new("shasum")
                .stdin(Stdio::null())
                .args(["-a", "256", "--"])
                .arg(file)
                .output()
                .map_err(|fallback_err| {
                    if fallback_err.kind() == io::ErrorKind::NotFound {
                        UpdateError::Runtime(
                            "neither `sha256sum` nor `shasum` found on PATH; cannot verify download integrity"
                                .to_owned(),
                        )
                    } else {
                        UpdateError::Runtime(format!("failed to execute `shasum`: {fallback_err}"))
                    }
                })?,
            Err(err) => {
                return Err(UpdateError::Runtime(format!(
                    "failed to execute `sha256sum`: {err}"
                )));
            }
        };

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(UpdateError::Runtime(format!(
                "SHA-256 verification tool failed: {}",
                stderr.trim()
            )));
        }

        let stdout = String::from_utf8(output.stdout).map_err(|_| {
            UpdateError::Integrity("SHA-256 tool output was not valid UTF-8".to_owned())
        })?;
        let token = stdout
            .split_whitespace()
            .next()
            .ok_or_else(|| UpdateError::Integrity("empty SHA-256 tool output".to_owned()))?;
        normalize_sha256_hex(token)
    }

    fn extract_binary(&self, archive: &Path, staging_dir: &Path) -> Result<(), UpdateError> {
        let output = Command::new("tar")
            .stdin(Stdio::null())
            .arg("-xzf")
            .arg(archive)
            .arg("-C")
            .arg(staging_dir)
            .arg(BIN_NAME)
            .output()
            .map_err(|err| map_spawn_error("tar", &err))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(UpdateError::Integrity(format!(
                "failed to extract `{BIN_NAME}` from archive: {}",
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
    #[cfg(not(any(
        all(target_os = "linux", target_arch = "x86_64"),
        all(target_os = "linux", target_arch = "aarch64"),
        all(target_os = "macos", target_arch = "aarch64"),
        all(target_os = "macos", target_arch = "x86_64"),
    )))]
    {
        Err(UpdateError::Runtime(
            "unsupported platform for prebuilt arlog releases; build from source with `cargo install --git https://github.com/izenberk/arlog`"
                .to_owned(),
        ))
    }
}

fn resolve_target_binary_path(
    current_exe: &Path,
    install_dir: Option<&Path>,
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
        let candidate = canon_dir.join(BIN_NAME);
        if let Ok(existing) = fs::symlink_metadata(&candidate)
            && existing.file_type().is_dir()
        {
            return Err(UpdateError::Runtime(format!(
                "target path `{}` is a directory",
                candidate.display()
            )));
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

    let target_path = resolve_target_binary_path(current_exe, args.install_dir.as_deref())?;
    let target_dir = target_path.parent().ok_or_else(|| {
        UpdateError::Runtime(format!(
            "target binary path `{}` has no parent directory",
            target_path.display()
        ))
    })?;

    let staging = TempDir::new().map_err(|err| {
        UpdateError::Runtime(format!("failed to create staging temp directory: {err}"))
    })?;

    let archive_name = format!("{BIN_NAME}-{target_triple}.tar.gz");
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
    transport.extract_binary(&archive_path, &extract_dir)?;

    let extracted_bin = extract_dir.join(BIN_NAME);
    let extracted_meta = fs::symlink_metadata(&extracted_bin).map_err(|err| {
        UpdateError::Integrity(format!(
            "extracted `{BIN_NAME}` binary missing from archive: {err}"
        ))
    })?;
    if !extracted_meta.file_type().is_file() {
        return Err(UpdateError::Integrity(format!(
            "extracted `{BIN_NAME}` is not a regular file (symlinks are forbidden)"
        )));
    }
    if extracted_meta.len() == 0 || extracted_meta.len() > MAX_ARCHIVE_BYTES {
        return Err(UpdateError::Integrity(format!(
            "extracted `{BIN_NAME}` binary failed size check (1..={MAX_ARCHIVE_BYTES} bytes)"
        )));
    }

    let mut staged_target = NamedTempFile::new_in(target_dir).map_err(|err| {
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

    temp_path.persist(&target_path).map_err(|err| {
        UpdateError::Runtime(format!(
            "failed to atomically replace `{}`: {}",
            target_path.display(),
            err.error
        ))
    })?;

    write_line_broken_pipe_safe(
        stdout,
        &format!(
            "Updated {BIN_NAME} to {target_tag} at {}",
            target_path.display()
        ),
    )?;
    Ok(EXIT_OK)
}
