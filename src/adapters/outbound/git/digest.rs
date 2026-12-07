use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};

use crate::core::domain::{
    MAX_GIT_HASH_FILE_BYTES, MAX_GIT_HASH_FILES, MAX_GIT_HASH_TOTAL_BYTES, UntrackedPolicy,
};
use crate::error::ArlogError;

use super::porcelain::PorcelainEntry;

const DOMAIN_TAG: &[u8] = b"arlog-git-tree-v1\0";
const STREAM_CHUNK_BYTES: usize = 8_192;

#[derive(Debug, Clone, Copy)]
pub(crate) struct DigestCaps {
    pub max_files: usize,
    pub max_file_bytes: usize,
    pub max_total_bytes: usize,
}

impl Default for DigestCaps {
    fn default() -> Self {
        Self {
            max_files: MAX_GIT_HASH_FILES,
            max_file_bytes: MAX_GIT_HASH_FILE_BYTES,
            max_total_bytes: MAX_GIT_HASH_TOTAL_BYTES,
        }
    }
}

pub(crate) fn compute_working_tree_digest(
    git_toplevel: &Path,
    head_sha: Option<&str>,
    untracked_policy: UntrackedPolicy,
    staged_raw: &[u8],
    entries: &[PorcelainEntry],
    caps: DigestCaps,
) -> Result<(String, bool), ArlogError> {
    let mut hasher = blake3::Hasher::new();
    hasher.update(DOMAIN_TAG);

    match head_sha {
        Some(sha) => {
            hasher.update(b"HEAD\0");
            hash_len_prefixed(&mut hasher, sha.as_bytes());
        }
        None => {
            hasher.update(b"UNBORN\0");
        }
    }

    hasher.update(b"POLICY\0");
    hasher.update(untracked_policy.as_str().as_bytes());
    hasher.update(b"\0");

    hasher.update(b"STAGED\0");
    hash_len_prefixed(&mut hasher, staged_raw);

    let mut files_hashed: usize = 0;
    let mut total_bytes_hashed: usize = 0;
    let mut digest_truncated = false;

    for entry in entries {
        hasher.update(b"ENTRY\0");
        hasher.update(&[entry.x, entry.y]);
        hash_len_prefixed(&mut hasher, &entry.path);
        match &entry.orig_path {
            Some(orig) => hash_len_prefixed(&mut hasher, orig),
            None => hash_len_prefixed(&mut hasher, &[]),
        }

        if entry.is_untracked() && untracked_policy == UntrackedPolicy::NamesOnly {
            hasher.update(b"UNTRACKED_NAME_ONLY\0");
            continue;
        }
        if entry.is_worktree_deleted() {
            hasher.update(b"DELETED\0");
            continue;
        }

        let rel_path = safe_relative_path(&entry.path)?;
        let full_path = git_toplevel.join(&rel_path);

        let lmeta = match fs::symlink_metadata(&full_path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                hasher.update(b"VANISHED\0");
                continue;
            }
            Err(err) => {
                return Err(ArlogError::WorkspaceStateUnavailable {
                    reason: format!("failed to stat workspace entry: {err}"),
                });
            }
        };

        if files_hashed >= caps.max_files {
            digest_truncated = true;
            hasher.update(b"TRUNC_COUNT\0");
            continue;
        }
        files_hashed = files_hashed.saturating_add(1);

        let ftype = lmeta.file_type();
        if ftype.is_symlink() {
            let target =
                fs::read_link(&full_path).map_err(|err| ArlogError::WorkspaceStateUnavailable {
                    reason: format!("failed to read symlink target: {err}"),
                })?;
            let target_bytes = os_str_to_bytes(target.as_os_str());
            let rem_total = caps.max_total_bytes.saturating_sub(total_bytes_hashed);
            let allowed = caps.max_file_bytes.min(rem_total);
            let to_hash = if target_bytes.len() > allowed {
                digest_truncated = true;
                target_bytes.get(..allowed).unwrap_or(&[])
            } else {
                target_bytes.as_slice()
            };
            total_bytes_hashed = total_bytes_hashed.saturating_add(to_hash.len());
            hasher.update(b"SYMLINK\0");
            hash_len_prefixed(&mut hasher, to_hash);
        } else if ftype.is_dir() {
            hasher.update(b"DIR\0");
        } else if ftype.is_file() {
            hash_regular_file(
                &full_path,
                &mut hasher,
                caps,
                &mut total_bytes_hashed,
                &mut digest_truncated,
            )?;
        } else {
            // FIFO / socket / block or char device: never open (prevents blocking on named pipes).
            hasher.update(b"SPECIAL\0");
        }
    }

    Ok((hasher.finalize().to_hex().to_string(), digest_truncated))
}

fn hash_regular_file(
    full_path: &Path,
    hasher: &mut blake3::Hasher,
    caps: DigestCaps,
    total_bytes_hashed: &mut usize,
    digest_truncated: &mut bool,
) -> Result<(), ArlogError> {
    let mut file = match File::open(full_path) {
        Ok(f) => f,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            hasher.update(b"VANISHED\0");
            return Ok(());
        }
        Err(err) => {
            return Err(ArlogError::WorkspaceStateUnavailable {
                reason: format!("failed to open workspace file for hashing: {err}"),
            });
        }
    };
    let meta = file
        .metadata()
        .map_err(|err| ArlogError::WorkspaceStateUnavailable {
            reason: format!("failed to stat opened workspace file: {err}"),
        })?;
    if !meta.is_file() {
        hasher.update(b"SPECIAL\0");
        return Ok(());
    }

    let rem_total = caps.max_total_bytes.saturating_sub(*total_bytes_hashed);
    let max_for_file = caps.max_file_bytes.min(rem_total);

    hasher.update(b"FILE\0");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let is_exec = u8::from(meta.permissions().mode() & 0o111 != 0);
        hasher.update(&[is_exec]);
    }
    #[cfg(not(unix))]
    {
        hasher.update(&[0u8]);
    }
    let mut buf = [0u8; STREAM_CHUNK_BYTES];
    let mut read_for_file: usize = 0;

    loop {
        let remaining = max_for_file.saturating_sub(read_for_file);
        if remaining == 0 {
            // Probe 1 byte to detect whether file has more data past the cap.
            let mut probe = [0u8; 1];
            match file.read(&mut probe) {
                Ok(0) => break,
                Ok(_) => {
                    *digest_truncated = true;
                    break;
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => {
                    return Err(ArlogError::WorkspaceStateUnavailable {
                        reason: format!("failed reading workspace file tail probe: {err}"),
                    });
                }
            }
        }

        let to_read = remaining.min(STREAM_CHUNK_BYTES);
        let Some(slice) = buf.get_mut(..to_read) else {
            break;
        };
        match file.read(slice) {
            Ok(0) => break,
            Ok(n) => {
                if let Some(data) = slice.get(..n) {
                    hasher.update(data);
                    read_for_file = read_for_file.saturating_add(n);
                    *total_bytes_hashed = total_bytes_hashed.saturating_add(n);
                }
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => {
                return Err(ArlogError::WorkspaceStateUnavailable {
                    reason: format!("failed reading workspace file: {err}"),
                });
            }
        }
    }

    hasher.update(b"\0END_FILE\0");
    hasher.update(&(read_for_file as u64).to_le_bytes());
    Ok(())
}

fn hash_len_prefixed(hasher: &mut blake3::Hasher, data: &[u8]) {
    hasher.update(&(data.len() as u64).to_le_bytes());
    hasher.update(data);
}

fn safe_relative_path(raw: &[u8]) -> Result<PathBuf, ArlogError> {
    let os_str = bytes_to_os_str(raw)?;
    let path = Path::new(os_str);
    if path.as_os_str().is_empty() {
        return Err(ArlogError::WorkspaceStateUnavailable {
            reason: "empty relative path in git porcelain entry".to_owned(),
        });
    }
    for comp in path.components() {
        if matches!(
            comp,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        ) {
            return Err(ArlogError::WorkspaceStateUnavailable {
                reason: "disallowed traversal or absolute path in git porcelain output".to_owned(),
            });
        }
    }
    Ok(path.to_path_buf())
}

fn bytes_to_os_str(raw: &[u8]) -> Result<&OsStr, ArlogError> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        Ok(OsStr::from_bytes(raw))
    }
    #[cfg(not(unix))]
    {
        std::str::from_utf8(raw).map(OsStr::new).map_err(|_| {
            ArlogError::WorkspaceStateUnavailable {
                reason: "non-UTF-8 git path is unsupported on this platform".to_owned(),
            }
        })
    }
}

fn os_str_to_bytes(os: &OsStr) -> Vec<u8> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        os.as_bytes().to_vec()
    }
    #[cfg(not(unix))]
    {
        os.to_string_lossy().as_bytes().to_vec()
    }
}
