use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;

use serde::Serialize;
use serde::de::DeserializeOwned;
use tempfile::NamedTempFile;

use crate::core::domain::DEFAULT_BRANCH;
use crate::error::ArlogError;

pub const MAX_METADATA_JSON_BYTES: u64 = 65_536;
pub const MAX_STATE_JSON_BYTES: u64 = 16_777_216;

pub fn sync_dir(dir: &Path) -> Result<(), ArlogError> {
    match File::open(dir) {
        Ok(dir_file) => match dir_file.sync_all() {
            Ok(()) => Ok(()),
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::InvalidInput
                        | io::ErrorKind::PermissionDenied
                        | io::ErrorKind::Unsupported
                ) =>
            {
                Ok(())
            }
            Err(source) => Err(ArlogError::Io {
                context: "sync directory metadata",
                source,
            }),
        },
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::PermissionDenied | io::ErrorKind::Unsupported
            ) =>
        {
            Ok(())
        }
        Err(source) => Err(ArlogError::Io {
            context: "open directory for sync",
            source,
        }),
    }
}

pub fn atomic_write_json<T: Serialize>(
    path: &Path,
    value: &T,
    context: &'static str,
) -> Result<(), ArlogError> {
    let parent = path.parent().ok_or(ArlogError::InvalidInput {
        field: "path",
        reason: "atomic write target must have a parent directory",
    })?;
    let bytes = serde_json::to_vec_pretty(value)
        .map_err(|source| ArlogError::Serialization { context, source })?;
    atomic_write_bytes(parent, path, &bytes, context)
}

pub fn atomic_write_bytes(
    parent: &Path,
    path: &Path,
    bytes: &[u8],
    context: &'static str,
) -> Result<(), ArlogError> {
    let mut tmp =
        NamedTempFile::new_in(parent).map_err(|source| ArlogError::Io { context, source })?;
    tmp.write_all(bytes)
        .map_err(|source| ArlogError::Io { context, source })?;
    tmp.as_file()
        .sync_all()
        .map_err(|source| ArlogError::Io { context, source })?;
    tmp.persist(path).map_err(|err| ArlogError::Io {
        context,
        source: err.error,
    })?;
    sync_dir(parent)
}

/// Opens a regular non-symlink ledger file using `O_NONBLOCK | O_NOFOLLOW` on Unix
/// with pre/post `dev`/`ino` continuity verification.
/// Missing files preserve `ArlogError::Io` (`NotFound`); symlinks, FIFOs, and concurrent
/// swaps fail closed with `ArlogError::CorruptLedger`.
pub(crate) fn open_regular_file_nofollow(
    path: &Path,
    context: &'static str,
) -> Result<(File, u64), ArlogError> {
    let lmeta = fs::symlink_metadata(path).map_err(|source| ArlogError::Io { context, source })?;
    if lmeta.file_type().is_symlink() || !lmeta.file_type().is_file() {
        return Err(ArlogError::CorruptLedger {
            branch: DEFAULT_BRANCH.to_owned(),
            seq: None,
            reason: format!(
                "ledger file `{}` must be a regular non-symlink file",
                path.display()
            ),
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

    let file = opts.open(path).map_err(|source| {
        if is_eloop_err(&source) {
            ArlogError::CorruptLedger {
                branch: DEFAULT_BRANCH.to_owned(),
                seq: None,
                reason: format!("symlink detected while opening `{}`", path.display()),
            }
        } else {
            ArlogError::Io { context, source }
        }
    })?;

    let fmeta = file
        .metadata()
        .map_err(|source| ArlogError::Io { context, source })?;
    if !fmeta.is_file() {
        return Err(ArlogError::CorruptLedger {
            branch: DEFAULT_BRANCH.to_owned(),
            seq: None,
            reason: format!(
                "opened ledger file `{}` is not a regular file",
                path.display()
            ),
        });
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if lmeta.dev() != fmeta.dev() || lmeta.ino() != fmeta.ino() {
            return Err(ArlogError::CorruptLedger {
                branch: DEFAULT_BRANCH.to_owned(),
                seq: None,
                reason: format!(
                    "ledger file `{}` changed concurrently during open",
                    path.display()
                ),
            });
        }
    }
    Ok((file, fmeta.len()))
}

fn is_eloop_err(err: &std::io::Error) -> bool {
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

pub(crate) fn read_regular_file_bytes_bounded(
    path: &Path,
    max_bytes: u64,
    context: &'static str,
) -> Result<Vec<u8>, ArlogError> {
    let (file, file_len) = open_regular_file_nofollow(path, context)?;
    if file_len > max_bytes {
        return Err(ArlogError::PayloadLimitExceeded {
            size_bytes: usize::try_from(file_len).unwrap_or(usize::MAX),
            max_bytes: usize::try_from(max_bytes).unwrap_or(usize::MAX),
        });
    }

    let mut bytes = Vec::with_capacity(usize::try_from(file_len).unwrap_or(0));
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|source| ArlogError::Io { context, source })?;
    if (bytes.len() as u64) > max_bytes {
        return Err(ArlogError::PayloadLimitExceeded {
            size_bytes: bytes.len(),
            max_bytes: usize::try_from(max_bytes).unwrap_or(usize::MAX),
        });
    }

    Ok(bytes)
}

pub fn read_json_file_bounded<T: DeserializeOwned>(
    path: &Path,
    max_bytes: u64,
    context: &'static str,
) -> Result<T, ArlogError> {
    let bytes = read_regular_file_bytes_bounded(path, max_bytes, context)?;
    serde_json::from_slice(&bytes).map_err(|source| ArlogError::Serialization { context, source })
}
