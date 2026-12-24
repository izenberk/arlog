use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;

use crate::adapters::outbound::filestore::io::sync_dir;
use crate::core::domain::{
    MAX_POLICY_SEAL_FILE_BYTES, POLICY_DIR_ENV_VAR, POLICY_WORKSPACE_HASH_DOMAIN, PolicySealStatus,
    is_lowercase_hex,
};
use crate::error::ArlogError;

const POLICY_SEAL_FORMAT_V1: u16 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicySealRecord {
    pub format_version: u16,
    pub workspace_root: String,
    pub config_blake3: String,
    pub sealed_at_unix_secs: u64,
}

#[derive(Debug, Clone)]
pub struct PolicySealInfo {
    pub status: PolicySealStatus,
    pub seal_path: Option<PathBuf>,
    pub actual_config_blake3: String,
}

pub fn has_explicit_policy_dir_env() -> bool {
    std::env::var_os(POLICY_DIR_ENV_VAR).is_some()
}

pub fn workspace_has_existing_seal_file(workspace_root: &Path) -> bool {
    let Ok((policy_dir, legacy_dir)) = resolve_policy_dir_with_legacy() else {
        return has_explicit_policy_dir_env();
    };
    let Ok((_, _, seal_path)) = resolve_validated_seal_path(&policy_dir, workspace_root) else {
        return has_explicit_policy_dir_env();
    };
    if fs::symlink_metadata(&seal_path).is_ok() {
        return true;
    }
    if let Some(leg_dir) = legacy_dir
        && let Ok((_, _, leg_seal_path)) = resolve_validated_seal_path(&leg_dir, workspace_root)
        && fs::symlink_metadata(&leg_seal_path).is_ok()
    {
        return true;
    }
    false
}

/// Platform-testable out-of-workspace config directory resolver.
/// Precedence:
/// 1. Explicit `override_env_var`
/// 2. `XDG_CONFIG_HOME/arlog/<subdir>`
/// 3. On Windows (`is_windows == true`): `APPDATA/arlog/<subdir>` (returning `Some(HOME/.config/arlog/<subdir>)`
///    as `legacy_dir` when `HOME` is set and distinct), falling back to `HOME/.config/arlog/<subdir>`.
/// 4. On Unix (`is_windows == false`): `HOME/.config/arlog/<subdir>`.
pub fn resolve_user_config_dir_with_legacy<F>(
    override_env_var: &str,
    subdir: &str,
    mut get_env: F,
    is_windows: bool,
) -> Result<(PathBuf, Option<PathBuf>), String>
where
    F: FnMut(&str) -> Option<String>,
{
    if let Some(explicit) = get_env(override_env_var) {
        let trimmed = explicit.trim();
        if trimmed.is_empty() {
            return Err(format!("{override_env_var} is set but empty"));
        }
        return Ok((PathBuf::from(trimmed), None));
    }
    if let Some(xdg) = get_env("XDG_CONFIG_HOME")
        && !xdg.trim().is_empty()
    {
        return Ok((PathBuf::from(xdg).join("arlog").join(subdir), None));
    }
    if is_windows
        && let Some(appdata) = get_env("APPDATA")
        && !appdata.trim().is_empty()
    {
        let primary = PathBuf::from(appdata).join("arlog").join(subdir);
        let legacy_base = get_env("HOME")
            .filter(|h| !h.trim().is_empty())
            .or_else(|| get_env("USERPROFILE").filter(|u| !u.trim().is_empty()));
        let legacy = legacy_base
            .map(|h| PathBuf::from(h).join(".config").join("arlog").join(subdir))
            .filter(|leg| {
                !leg.to_string_lossy()
                    .eq_ignore_ascii_case(&primary.to_string_lossy())
            });
        return Ok((primary, legacy));
    }
    if let Some(home) = get_env("HOME")
        && !home.trim().is_empty()
    {
        return Ok((
            PathBuf::from(home)
                .join(".config")
                .join("arlog")
                .join(subdir),
            None,
        ));
    }
    Err(format!(
        "cannot resolve out-of-workspace {subdir} directory (set {override_env_var} or APPDATA/HOME/XDG_CONFIG_HOME)"
    ))
}

pub fn resolve_policy_dir_with_legacy() -> Result<(PathBuf, Option<PathBuf>), ArlogError> {
    resolve_user_config_dir_with_legacy(
        POLICY_DIR_ENV_VAR,
        "policies",
        |k| std::env::var(k).ok(),
        cfg!(windows),
    )
    .map_err(|reason| ArlogError::ConfigSealMismatch { reason })
}

pub fn resolve_policy_dir() -> Result<PathBuf, ArlogError> {
    resolve_policy_dir_with_legacy().map(|(primary, _)| primary)
}

pub fn compute_workspace_policy_key(
    workspace_root: &Path,
) -> Result<(PathBuf, String), ArlogError> {
    let canonical_ws = fs::canonicalize(workspace_root).map_err(|source| ArlogError::Io {
        context: "canonicalize workspace root for policy seal",
        source,
    })?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(POLICY_WORKSPACE_HASH_DOMAIN);
    hasher.update(canonical_ws.as_os_str().as_encoded_bytes());
    let key = hasher.finalize().to_hex().to_string();
    Ok((canonical_ws, key))
}

fn resolve_validated_seal_path(
    policy_dir: &Path,
    workspace_root: &Path,
) -> Result<(PathBuf, PathBuf, PathBuf), ArlogError> {
    let (canonical_ws, key) = compute_workspace_policy_key(workspace_root)?;
    let normalized_policy_dir = validate_policy_dir_outside_workspace(policy_dir, &canonical_ws)?;
    let seal_path = normalized_policy_dir.join(format!("{key}.json"));
    Ok((canonical_ws, normalized_policy_dir, seal_path))
}

pub fn verify_workspace_policy_seal(
    workspace_root: &Path,
    raw_config_bytes: &[u8],
) -> PolicySealInfo {
    let actual_config_blake3 = blake3::hash(raw_config_bytes).to_hex().to_string();
    let (policy_dir, legacy_dir) = match resolve_policy_dir_with_legacy() {
        Ok(dirs) => dirs,
        Err(err) => {
            if has_explicit_policy_dir_env() {
                return PolicySealInfo {
                    status: PolicySealStatus::InvalidSeal {
                        reason: err.to_string(),
                    },
                    seal_path: None,
                    actual_config_blake3,
                };
            }
            return PolicySealInfo {
                status: PolicySealStatus::Unsealed,
                seal_path: None,
                actual_config_blake3,
            };
        }
    };
    verify_workspace_policy_seal_with_dirs(
        workspace_root,
        raw_config_bytes,
        &policy_dir,
        legacy_dir.as_deref(),
    )
}

pub fn verify_workspace_policy_seal_with_dirs(
    workspace_root: &Path,
    raw_config_bytes: &[u8],
    policy_dir: &Path,
    legacy_dir: Option<&Path>,
) -> PolicySealInfo {
    let actual_config_blake3 = blake3::hash(raw_config_bytes).to_hex().to_string();

    let (_, normalized_policy_dir, seal_path) =
        match resolve_validated_seal_path(policy_dir, workspace_root) {
            Ok(resolved) => resolved,
            Err(err) => {
                return PolicySealInfo {
                    status: PolicySealStatus::InvalidSeal {
                        reason: err.to_string(),
                    },
                    seal_path: None,
                    actual_config_blake3,
                };
            }
        };

    if let Err(reason) = validate_existing_policy_dir_security(&normalized_policy_dir) {
        return PolicySealInfo {
            status: PolicySealStatus::InvalidSeal { reason },
            seal_path: Some(seal_path),
            actual_config_blake3,
        };
    }

    let meta = match fs::symlink_metadata(&seal_path) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            if let Some(leg_dir) = legacy_dir
                && let Ok((_, _, leg_seal_path)) =
                    resolve_validated_seal_path(leg_dir, workspace_root)
                && fs::symlink_metadata(&leg_seal_path).is_ok()
            {
                return PolicySealInfo {
                    status: PolicySealStatus::InvalidSeal {
                        reason: format!(
                            "legacy Windows policy seal found at `{}` while primary seal at `{}` is missing; run `arlog policy seal` or move the seal file to `%APPDATA%\\arlog\\policies`",
                            leg_seal_path.display(),
                            seal_path.display()
                        ),
                    },
                    seal_path: Some(seal_path),
                    actual_config_blake3,
                };
            }
            return PolicySealInfo {
                status: PolicySealStatus::Unsealed,
                seal_path: Some(seal_path),
                actual_config_blake3,
            };
        }
        Err(err) => {
            return PolicySealInfo {
                status: PolicySealStatus::InvalidSeal {
                    reason: format!("failed to stat policy seal: {err}"),
                },
                seal_path: Some(seal_path),
                actual_config_blake3,
            };
        }
    };

    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return PolicySealInfo {
            status: PolicySealStatus::InvalidSeal {
                reason: "policy seal path must be a regular file (symlinks are forbidden)"
                    .to_owned(),
            },
            seal_path: Some(seal_path),
            actual_config_blake3,
        };
    }

    if meta.len() > MAX_POLICY_SEAL_FILE_BYTES {
        return PolicySealInfo {
            status: PolicySealStatus::InvalidSeal {
                reason: format!(
                    "policy seal exceeds maximum size of {MAX_POLICY_SEAL_FILE_BYTES} bytes"
                ),
            },
            seal_path: Some(seal_path),
            actual_config_blake3,
        };
    }

    let raw_seal = match read_regular_file_bounded(&seal_path, &meta, MAX_POLICY_SEAL_FILE_BYTES) {
        Ok(bytes) => bytes,
        Err(err) => {
            return PolicySealInfo {
                status: PolicySealStatus::InvalidSeal {
                    reason: err.to_string(),
                },
                seal_path: Some(seal_path),
                actual_config_blake3,
            };
        }
    };

    let record: PolicySealRecord = match serde_json::from_slice(&raw_seal) {
        Ok(rec) => rec,
        Err(err) => {
            return PolicySealInfo {
                status: PolicySealStatus::InvalidSeal {
                    reason: format!("corrupt policy seal JSON: {err}"),
                },
                seal_path: Some(seal_path),
                actual_config_blake3,
            };
        }
    };

    if record.format_version != POLICY_SEAL_FORMAT_V1 {
        return PolicySealInfo {
            status: PolicySealStatus::InvalidSeal {
                reason: format!(
                    "unsupported policy seal format_version {} (expected {POLICY_SEAL_FORMAT_V1})",
                    record.format_version
                ),
            },
            seal_path: Some(seal_path),
            actual_config_blake3,
        };
    }

    if record.config_blake3.len() != 64 || !is_lowercase_hex(&record.config_blake3) {
        return PolicySealInfo {
            status: PolicySealStatus::InvalidSeal {
                reason: "policy seal config_blake3 is malformed".to_owned(),
            },
            seal_path: Some(seal_path),
            actual_config_blake3,
        };
    }

    let status = if record.config_blake3 == actual_config_blake3 {
        PolicySealStatus::Sealed {
            config_blake3: actual_config_blake3.clone(),
        }
    } else {
        PolicySealStatus::Mismatch {
            expected_blake3: record.config_blake3,
            actual_blake3: actual_config_blake3.clone(),
        }
    };

    PolicySealInfo {
        status,
        seal_path: Some(seal_path),
        actual_config_blake3,
    }
}

pub fn write_workspace_policy_seal(
    workspace_root: &Path,
    raw_config_bytes: &[u8],
) -> Result<(PathBuf, PolicySealRecord), ArlogError> {
    let policy_dir = resolve_policy_dir()?;
    let (canonical_ws, validated_dir, seal_path) =
        resolve_validated_seal_path(&policy_dir, workspace_root)?;

    ensure_secure_dir_recursive(&validated_dir, &canonical_ws)?;

    if let Ok(meta) = fs::symlink_metadata(&seal_path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(ArlogError::ConfigSealMismatch {
            reason: "refusing to overwrite symlink or non-regular policy seal path".to_owned(),
        });
    }

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let record = PolicySealRecord {
        format_version: POLICY_SEAL_FORMAT_V1,
        workspace_root: canonical_ws.to_string_lossy().into_owned(),
        config_blake3: blake3::hash(raw_config_bytes).to_hex().to_string(),
        sealed_at_unix_secs: now_secs,
    };

    let bytes = serde_json::to_vec_pretty(&record).map_err(|source| ArlogError::Serialization {
        context: "serialize policy seal record",
        source,
    })?;

    let mut tmp = NamedTempFile::new_in(&validated_dir).map_err(|source| ArlogError::Io {
        context: "create temporary policy seal file",
        source,
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|source| ArlogError::Io {
                context: "set policy seal file permissions",
                source,
            })?;
    }
    tmp.write_all(&bytes).map_err(|source| ArlogError::Io {
        context: "write policy seal file",
        source,
    })?;
    tmp.as_file().sync_all().map_err(|source| ArlogError::Io {
        context: "sync policy seal file",
        source,
    })?;
    tmp.persist(&seal_path).map_err(|err| ArlogError::Io {
        context: "persist policy seal file",
        source: err.error,
    })?;
    sync_dir(&validated_dir)?;

    Ok((seal_path, record))
}

/// Attempts to write/update the out-of-workspace policy seal on automatic Tier-2 CLI hooks
/// (`init`, `allowlist add|remove`). Fails closed if `ARLOG_POLICY_DIR` is explicitly set
/// or if an existing seal is already present; otherwise returns `Ok(None)` with a warning
/// message when default home directories are read-only (e.g., restricted CI sandboxes).
pub fn try_auto_seal_workspace_policy(
    workspace_root: &Path,
    raw_config_bytes: &[u8],
) -> Result<(Option<PathBuf>, Option<String>), ArlogError> {
    let existing = verify_workspace_policy_seal(workspace_root, raw_config_bytes);
    let must_succeed =
        has_explicit_policy_dir_env() || !matches!(existing.status, PolicySealStatus::Unsealed);

    match write_workspace_policy_seal(workspace_root, raw_config_bytes) {
        Ok((path, _)) => Ok((Some(path), None)),
        Err(err) if must_succeed => Err(err),
        Err(err) => Ok((
            None,
            Some(format!(
                "warning: could not write out-of-workspace policy seal ({err}); workspace remains UNSEALED"
            )),
        )),
    }
}

fn validate_policy_dir_outside_workspace(
    policy_dir: &Path,
    canonical_ws: &Path,
) -> Result<PathBuf, ArlogError> {
    if !policy_dir.is_absolute() {
        return Err(ArlogError::ConfigSealMismatch {
            reason: "policy seal directory must be an absolute path".to_owned(),
        });
    }
    if policy_dir
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(ArlogError::ConfigSealMismatch {
            reason: "policy seal directory must not contain `..` components".to_owned(),
        });
    }

    // Strip trailing path separators so Unix `lstat()` (`symlink_metadata`) inspects the
    // symlink itself rather than following it via a trailing `/`.
    let normalized_input: PathBuf = policy_dir.components().collect();
    let policy_dir = normalized_input.as_path();

    // Reject if the target path itself or any existing parent inside it is a symlink
    // or resolves inside the workspace root.
    let mut existing_prefix = policy_dir.to_path_buf();
    let mut trailing = Vec::new();
    while !existing_prefix.exists() {
        match fs::symlink_metadata(&existing_prefix) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(ArlogError::ConfigSealMismatch {
                    reason: "policy seal directory must not be a symlink".to_owned(),
                });
            }
            _ => {}
        }
        let Some(name) = existing_prefix.file_name() else {
            break;
        };
        trailing.push(name.to_os_string());
        if !existing_prefix.pop() {
            break;
        }
    }

    if let Ok(meta) = fs::symlink_metadata(&existing_prefix) {
        if meta.file_type().is_symlink() && existing_prefix == policy_dir {
            return Err(ArlogError::ConfigSealMismatch {
                reason: "policy seal directory must not be a symlink".to_owned(),
            });
        }
        if !meta.is_dir() {
            return Err(ArlogError::ConfigSealMismatch {
                reason: "policy seal directory path is not a directory".to_owned(),
            });
        }
    }

    let mut resolved = fs::canonicalize(&existing_prefix).map_err(|source| ArlogError::Io {
        context: "canonicalize policy seal directory ancestor",
        source,
    })?;
    for seg in trailing.into_iter().rev() {
        resolved.push(seg);
    }

    if resolved == canonical_ws || resolved.starts_with(canonical_ws) {
        return Err(ArlogError::ConfigSealMismatch {
            reason: "policy seal directory must live strictly outside the workspace root"
                .to_owned(),
        });
    }

    Ok(resolved)
}

fn ensure_secure_dir_recursive(dir: &Path, canonical_ws: &Path) -> Result<(), ArlogError> {
    if dir == canonical_ws || dir.starts_with(canonical_ws) {
        return Err(ArlogError::ConfigSealMismatch {
            reason: "policy seal directory must live strictly outside the workspace root"
                .to_owned(),
        });
    }

    let mut builder = DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir).map_err(|source| ArlogError::Io {
        context: "create policy seal directory",
        source,
    })?;

    let meta = fs::symlink_metadata(dir).map_err(|source| ArlogError::Io {
        context: "verify policy seal directory",
        source,
    })?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(ArlogError::ConfigSealMismatch {
            reason: "policy seal directory must be a real directory (symlinks forbidden)"
                .to_owned(),
        });
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o022 != 0 {
            return Err(ArlogError::ConfigSealMismatch {
                reason: format!(
                    "policy seal directory has group/world-writable mode {:04o} (expected no 0o022 bits)",
                    mode
                ),
            });
        }
    }
    Ok(())
}

fn validate_existing_policy_dir_security(dir: &Path) -> Result<(), String> {
    let normalized: PathBuf = dir.components().collect();
    match fs::symlink_metadata(&normalized) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(
                    "policy seal directory must be a real directory (symlinks forbidden)"
                        .to_owned(),
                );
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = meta.permissions().mode() & 0o777;
                if mode & 0o022 != 0 {
                    return Err(format!(
                        "policy seal directory has group/world-writable mode {:04o} (expected no 0o022 bits)",
                        mode
                    ));
                }
            }
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!("failed to stat policy seal directory: {err}")),
    }
}

fn read_regular_file_bounded(
    path: &Path,
    lmeta: &fs::Metadata,
    max_bytes: u64,
) -> Result<Vec<u8>, ArlogError> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(0x0800 | 0x20000); // O_NONBLOCK | O_NOFOLLOW
    }
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(0x0800 | 0x8000); // O_NONBLOCK | O_NOFOLLOW (0o100000)
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(0x0004 | 0x0100); // O_NONBLOCK | O_NOFOLLOW
    }

    let file = opts.open(path).map_err(|source| {
        if is_symlink_loop_io_err(&source) {
            ArlogError::ConfigSealMismatch {
                reason: "policy seal path must be a regular file (symlinks are forbidden)"
                    .to_owned(),
            }
        } else {
            ArlogError::Io {
                context: "open policy seal file",
                source,
            }
        }
    })?;
    let fmeta = file.metadata().map_err(|source| ArlogError::Io {
        context: "stat opened policy seal file",
        source,
    })?;
    if !fmeta.is_file() {
        return Err(ArlogError::ConfigSealMismatch {
            reason: "policy seal path must be a regular file (symlinks are forbidden)".to_owned(),
        });
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if lmeta.dev() != fmeta.dev() || lmeta.ino() != fmeta.ino() {
            return Err(ArlogError::ConfigSealMismatch {
                reason: "policy seal file changed concurrently during open".to_owned(),
            });
        }
        let mode = fmeta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(ArlogError::ConfigSealMismatch {
                reason: format!(
                    "policy seal file has overly permissive mode {:04o} (expected 0600)",
                    mode
                ),
            });
        }
    }
    #[cfg(not(unix))]
    let _ = lmeta;

    if fmeta.len() > max_bytes {
        return Err(ArlogError::PayloadLimitExceeded {
            size_bytes: usize::try_from(fmeta.len()).unwrap_or(usize::MAX),
            max_bytes: usize::try_from(max_bytes).unwrap_or(usize::MAX),
        });
    }

    let mut out = Vec::with_capacity(usize::try_from(fmeta.len()).unwrap_or(0));
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut out)
        .map_err(|source| ArlogError::Io {
            context: "read policy seal file",
            source,
        })?;
    if out.len() as u64 > max_bytes {
        return Err(ArlogError::PayloadLimitExceeded {
            size_bytes: out.len(),
            max_bytes: usize::try_from(max_bytes).unwrap_or(usize::MAX),
        });
    }
    Ok(out)
}

fn is_symlink_loop_io_err(err: &io::Error) -> bool {
    #[cfg(target_os = "linux")]
    {
        err.raw_os_error() == Some(40) // ELOOP
    }
    #[cfg(target_os = "macos")]
    {
        err.raw_os_error() == Some(62) // ELOOP
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = err;
        false
    }
}
