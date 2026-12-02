use std::fs::File;
use std::io::{self, Read, Write};
use std::path::Path;

use serde::Serialize;
use serde::de::DeserializeOwned;
use tempfile::NamedTempFile;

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

pub fn read_json_file_bounded<T: DeserializeOwned>(
    path: &Path,
    max_bytes: u64,
    context: &'static str,
) -> Result<T, ArlogError> {
    let file = File::open(path).map_err(|source| ArlogError::Io { context, source })?;
    let file_len = file
        .metadata()
        .map_err(|source| ArlogError::Io { context, source })?
        .len();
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

    serde_json::from_slice(&bytes).map_err(|source| ArlogError::Serialization { context, source })
}
