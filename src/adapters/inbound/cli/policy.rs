use std::fs::OpenOptions;
use std::io::{self, Read, Write};
use std::path::Path;

use serde_json::json;

use crate::adapters::outbound::filestore::{ARLOG_DIR_NAME, MAX_CONFIG_JSON_BYTES};
use crate::adapters::outbound::policy_seal::{
    verify_workspace_policy_seal, write_workspace_policy_seal,
};
use crate::adapters::outbound::{Blake3Hasher, FileStore, SystemClock};
use crate::core::domain::{Config, PolicySealStatus};
use crate::error::ArlogError;

use super::args::{PolicyArgs, PolicyCommand};
use super::workspace::discover_workspace_root;
use super::{EXIT_INTEGRITY, EXIT_OK};

const CONFIG_FILE_NAME: &str = "config.json";

pub(crate) fn handle_policy<WOut: Write>(
    args: PolicyArgs,
    cwd: &Path,
    workspace_override: Option<&Path>,
    branch_override: Option<&str>,
    tz_flag: Option<&str>,
    stdout: &mut WOut,
) -> Result<u8, ArlogError> {
    if branch_override.is_some() {
        return Err(ArlogError::InvalidInput {
            field: "branch",
            reason: "`--branch` cannot be specified with `policy` (policy is workspace-wide)",
        });
    }
    if tz_flag.is_some() {
        return Err(ArlogError::InvalidInput {
            field: "tz",
            reason: "`--tz` cannot be specified with `policy`",
        });
    }

    let root = discover_workspace_root(cwd, workspace_override)?;
    let arlog_dir = root.join(ARLOG_DIR_NAME);
    if !arlog_dir.join("HEAD").is_file() {
        return Err(ArlogError::NotInitialized);
    }
    let store = FileStore::new(&root, Blake3Hasher, SystemClock::new());
    let exclusive = matches!(args.command, PolicyCommand::Seal { .. });
    let _guard = store.acquire_workspace_lock(exclusive)?;

    let config_path = arlog_dir.join(CONFIG_FILE_NAME);
    let raw_bytes = read_validated_config_bytes(&config_path)?;

    match args.command {
        PolicyCommand::Seal { json } => handle_seal(&root, &raw_bytes, json, stdout),
        PolicyCommand::Status { json } => handle_status(&root, &raw_bytes, json, stdout),
    }
}

fn handle_seal<WOut: Write>(
    workspace_root: &Path,
    raw_config_bytes: &[u8],
    as_json: bool,
    stdout: &mut WOut,
) -> Result<u8, ArlogError> {
    let (seal_path, record) = write_workspace_policy_seal(workspace_root, raw_config_bytes)?;
    if as_json {
        let out = json!({
            "status": "sealed",
            "config_blake3": record.config_blake3,
            "seal_path": seal_path.to_string_lossy(),
            "sealed_at_unix_secs": record.sealed_at_unix_secs,
        });
        let rendered =
            serde_json::to_string_pretty(&out).map_err(|source| ArlogError::Serialization {
                context: "serialize policy seal output",
                source,
            })?;
        writeln_checked(stdout, &rendered)?;
    } else {
        writeln_checked(
            stdout,
            &format!(
                "Sealed .arlog/config.json (blake3: {}) at {}",
                record.config_blake3,
                seal_path.display()
            ),
        )?;
    }
    Ok(EXIT_OK)
}

fn handle_status<WOut: Write>(
    workspace_root: &Path,
    raw_config_bytes: &[u8],
    as_json: bool,
    stdout: &mut WOut,
) -> Result<u8, ArlogError> {
    let info = verify_workspace_policy_seal(workspace_root, raw_config_bytes);
    if as_json {
        let out = json!({
            "seal": info.status,
            "actual_config_blake3": info.actual_config_blake3,
            "seal_path": info.seal_path.as_ref().map(|p| p.to_string_lossy().into_owned()),
        });
        let rendered =
            serde_json::to_string_pretty(&out).map_err(|source| ArlogError::Serialization {
                context: "serialize policy status output",
                source,
            })?;
        writeln_checked(stdout, &rendered)?;
    } else {
        let seal_loc = info
            .seal_path
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "(unresolved)".to_owned());
        match &info.status {
            PolicySealStatus::Sealed { config_blake3 } => {
                writeln_checked(
                    stdout,
                    &format!("Policy Seal: SEALED (blake3: {config_blake3}, path: {seal_loc})"),
                )?;
            }
            PolicySealStatus::Unsealed => {
                writeln_checked(
                    stdout,
                    &format!(
                        "Policy Seal: UNSEALED (current config blake3: {}, expected path: {seal_loc})",
                        info.actual_config_blake3
                    ),
                )?;
                writeln_checked(
                    stdout,
                    "Run `arlog policy seal` to lock .arlog/config.json against workspace tampering.",
                )?;
            }
            PolicySealStatus::Mismatch {
                expected_blake3,
                actual_blake3,
            } => {
                writeln_checked(
                    stdout,
                    &format!(
                        "Policy Seal: MISMATCH (expected: {expected_blake3}, actual: {actual_blake3}, path: {seal_loc})"
                    ),
                )?;
            }
            PolicySealStatus::InvalidSeal { reason } => {
                writeln_checked(
                    stdout,
                    &format!("Policy Seal: INVALID ({reason}, path: {seal_loc})"),
                )?;
            }
        }
    }

    if info.status.is_tampered_or_invalid() {
        Ok(EXIT_INTEGRITY)
    } else {
        Ok(EXIT_OK)
    }
}

pub(crate) fn read_validated_config_bytes(config_path: &Path) -> Result<Vec<u8>, ArlogError> {
    let lmeta = std::fs::symlink_metadata(config_path).map_err(|source| ArlogError::Io {
        context: "stat workspace config",
        source,
    })?;
    if lmeta.file_type().is_symlink() || !lmeta.file_type().is_file() {
        return Err(ArlogError::InvalidInput {
            field: "config.json",
            reason: "target must be a regular non-symlink file",
        });
    }
    if lmeta.len() > MAX_CONFIG_JSON_BYTES {
        return Err(ArlogError::PayloadLimitExceeded {
            size_bytes: usize::try_from(lmeta.len()).unwrap_or(usize::MAX),
            max_bytes: usize::try_from(MAX_CONFIG_JSON_BYTES).unwrap_or(usize::MAX),
        });
    }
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
    let file = opts.open(config_path).map_err(|source| {
        if is_symlink_loop_io_err(&source) {
            ArlogError::InvalidInput {
                field: "config.json",
                reason: "target must be a regular non-symlink file",
            }
        } else {
            ArlogError::Io {
                context: "open workspace config",
                source,
            }
        }
    })?;
    let fmeta = file.metadata().map_err(|source| ArlogError::Io {
        context: "stat opened workspace config",
        source,
    })?;
    if !fmeta.is_file() {
        return Err(ArlogError::InvalidInput {
            field: "config.json",
            reason: "target must be a regular file",
        });
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if lmeta.dev() != fmeta.dev() || lmeta.ino() != fmeta.ino() {
            return Err(ArlogError::InvalidInput {
                field: "config.json",
                reason: "workspace config changed concurrently during open",
            });
        }
    }
    if fmeta.len() > MAX_CONFIG_JSON_BYTES {
        return Err(ArlogError::PayloadLimitExceeded {
            size_bytes: usize::try_from(fmeta.len()).unwrap_or(usize::MAX),
            max_bytes: usize::try_from(MAX_CONFIG_JSON_BYTES).unwrap_or(usize::MAX),
        });
    }
    let mut raw_bytes = Vec::with_capacity(usize::try_from(fmeta.len()).unwrap_or(0));
    file.take(MAX_CONFIG_JSON_BYTES.saturating_add(1))
        .read_to_end(&mut raw_bytes)
        .map_err(|source| ArlogError::Io {
            context: "read workspace config",
            source,
        })?;
    if (raw_bytes.len() as u64) > MAX_CONFIG_JSON_BYTES {
        return Err(ArlogError::PayloadLimitExceeded {
            size_bytes: raw_bytes.len(),
            max_bytes: usize::try_from(MAX_CONFIG_JSON_BYTES).unwrap_or(usize::MAX),
        });
    }
    let cfg: Config =
        serde_json::from_slice(&raw_bytes).map_err(|source| ArlogError::Serialization {
            context: "parse workspace config",
            source,
        })?;
    cfg.validate()?;
    Ok(raw_bytes)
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

fn writeln_checked<W: Write>(stdout: &mut W, line: &str) -> Result<(), ArlogError> {
    let mut buf = String::with_capacity(line.len().saturating_add(1));
    buf.push_str(line);
    buf.push('\n');
    match stdout
        .write_all(buf.as_bytes())
        .and_then(|()| stdout.flush())
    {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        Err(source) => Err(ArlogError::Io {
            context: "write stdout",
            source,
        }),
    }
}
