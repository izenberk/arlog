use std::fs::{self, DirBuilder};
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};

use tempfile::NamedTempFile;
use zeroize::Zeroizing;

use crate::adapters::outbound::filestore::ARLOG_DIR_NAME;
use crate::adapters::outbound::filestore::io::sync_dir;
use crate::adapters::outbound::secure_fs::{
    SecureOpenError, read_regular_file_bounded_secure_zeroizing,
};
use crate::error::ArlogError;

pub(crate) fn reject_leaf_symlink_or_non_dir(dir: &Path) -> Result<(), ArlogError> {
    let trimmed: PathBuf = dir.components().collect();
    match fs::symlink_metadata(&trimmed) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(ArlogError::KeystoreSecurityViolation {
                    reason: format!(
                        "keystore directory `{}` must be a real non-symlink directory",
                        dir.display()
                    ),
                });
            }
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(ArlogError::Io {
            context: "stat keystore directory",
            source,
        }),
    }
}

pub(crate) fn validate_keystore_outside_workspace(
    keystore_root: &Path,
    workspace_root: &Path,
) -> Result<(PathBuf, PathBuf), ArlogError> {
    reject_leaf_symlink_or_non_dir(keystore_root)?;
    if keystore_root
        .components()
        .any(|c| matches!(c, Component::Normal(seg) if seg == ARLOG_DIR_NAME))
    {
        return Err(ArlogError::KeystoreSecurityViolation {
            reason: "keystore directory must never reside inside a `.arlog` directory".to_owned(),
        });
    }
    let canonical_ws = resolve_path_os_order(workspace_root)?;
    let canonical_ks = resolve_path_os_order(keystore_root)?;
    if canonical_ks
        .components()
        .any(|c| matches!(c, Component::Normal(seg) if seg == ARLOG_DIR_NAME))
    {
        return Err(ArlogError::KeystoreSecurityViolation {
            reason: "resolved keystore path must never reside inside a `.arlog` directory"
                .to_owned(),
        });
    }
    if canonical_ks.starts_with(&canonical_ws) {
        return Err(ArlogError::KeystoreSecurityViolation {
            reason: format!(
                "keystore path `{}` resolves inside the project workspace `{}`",
                keystore_root.display(),
                workspace_root.display()
            ),
        });
    }
    Ok((canonical_ks, canonical_ws))
}

/// Resolves a path strictly in OS kernel traversal order (left-to-right),
/// canonicalizing every existing prefix BEFORE applying `..` so symlinks followed by `..`
/// cannot escape containment checks.
fn resolve_path_os_order(path: &Path) -> Result<PathBuf, ArlogError> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|source| ArlogError::Io {
                context: "resolve current directory for keystore check",
                source,
            })?
            .join(path)
    };

    let mut cur = PathBuf::new();
    let mut existing_prefix = true;
    for comp in abs.components() {
        match comp {
            Component::Prefix(p) => cur.push(p.as_os_str()),
            Component::RootDir => cur.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                // Canonicalize before applying `..` if the current prefix exists so any symlink
                // is dereferenced first (matching OS pathname resolution).
                if existing_prefix && let Ok(canon) = fs::canonicalize(&cur) {
                    cur = canon;
                }
                cur.pop();
                if let Ok(canon) = fs::canonicalize(&cur) {
                    cur = canon;
                    existing_prefix = true;
                }
            }
            Component::Normal(seg) => {
                cur.push(seg);
                if existing_prefix {
                    match fs::symlink_metadata(&cur) {
                        Ok(_) => {
                            if let Ok(canon) = fs::canonicalize(&cur) {
                                cur = canon;
                            } else {
                                // Dangling symlink or unreadable target: fail closed.
                                return Err(ArlogError::KeystoreSecurityViolation {
                                    reason: format!(
                                        "keystore path component `{}` is an unresolvable or dangling symlink",
                                        cur.display()
                                    ),
                                });
                            }
                        }
                        Err(err) if err.kind() == io::ErrorKind::NotFound => {
                            existing_prefix = false;
                        }
                        Err(source) => {
                            return Err(ArlogError::Io {
                                context: "inspect keystore path component",
                                source,
                            });
                        }
                    }
                }
            }
        }
    }
    Ok(cur)
}

pub(crate) fn validate_existing_dir_safe(
    dir: &Path,
    workspace_root_canonical: &Path,
) -> Result<(), ArlogError> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(ArlogError::KeystoreSecurityViolation {
                    reason: format!(
                        "keystore directory `{}` must be a real non-symlink directory",
                        dir.display()
                    ),
                });
            }
            let canon = fs::canonicalize(dir).map_err(|source| ArlogError::Io {
                context: "canonicalize keystore directory",
                source,
            })?;
            if canon.starts_with(workspace_root_canonical)
                || canon
                    .components()
                    .any(|c| matches!(c, Component::Normal(seg) if seg == ARLOG_DIR_NAME))
            {
                return Err(ArlogError::KeystoreSecurityViolation {
                    reason: format!(
                        "keystore directory `{}` resolves inside workspace or `.arlog`",
                        dir.display()
                    ),
                });
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = meta.permissions().mode() & 0o777;
                if mode & 0o077 != 0 {
                    return Err(ArlogError::KeystoreSecurityViolation {
                        reason: format!(
                            "keystore directory `{}` has overly permissive mode {:04o} (expected 0700)",
                            dir.display(),
                            mode
                        ),
                    });
                }
            }
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(ArlogError::Io {
            context: "stat keystore directory",
            source,
        }),
    }
}

pub(crate) fn ensure_owner_only_dir_safe(
    dir: &Path,
    workspace_root_canonical: &Path,
) -> Result<(), ArlogError> {
    match fs::symlink_metadata(dir) {
        Ok(_) => validate_existing_dir_safe(dir, workspace_root_canonical),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            let mut builder = DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder.create(dir).map_err(|source| ArlogError::Io {
                context: "create keystore directory",
                source,
            })?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(|source| {
                    ArlogError::Io {
                        context: "set 0700 permissions on keystore directory",
                        source,
                    }
                })?;
            }
            validate_existing_dir_safe(dir, workspace_root_canonical)
        }
        Err(source) => Err(ArlogError::Io {
            context: "stat keystore directory",
            source,
        }),
    }
}

pub(crate) fn atomic_write_owner_only(
    parent: &Path,
    path: &Path,
    bytes: &[u8],
    context: &'static str,
) -> Result<(), ArlogError> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(ArlogError::KeystoreSecurityViolation {
            reason: format!(
                "keystore target `{}` must be a regular non-symlink file",
                path.display()
            ),
        });
    }
    let mut tmp =
        NamedTempFile::new_in(parent).map_err(|source| ArlogError::Io { context, source })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|source| ArlogError::Io {
                context: "set 0600 permissions on keystore file",
                source,
            })?;
    }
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

pub(crate) fn read_owner_only_bounded(
    path: &Path,
    max_bytes: u64,
    context: &'static str,
) -> Result<Zeroizing<Vec<u8>>, ArlogError> {
    match read_regular_file_bounded_secure_zeroizing(path, max_bytes, true) {
        Ok(bytes) => Ok(bytes),
        Err(SecureOpenError::NotFound(source) | SecureOpenError::Io(source)) => {
            Err(ArlogError::Io { context, source })
        }
        Err(SecureOpenError::Symlink) => Err(ArlogError::KeystoreSecurityViolation {
            reason: format!(
                "keystore file `{}` must be a regular non-symlink file",
                path.display()
            ),
        }),
        Err(SecureOpenError::NotRegularFile) => Err(ArlogError::KeystoreSecurityViolation {
            reason: format!("keystore file `{}` must be a regular file", path.display()),
        }),
        Err(SecureOpenError::ConcurrentSwap) => Err(ArlogError::KeystoreSecurityViolation {
            reason: format!(
                "keystore file `{}` changed concurrently during open (possible symlink swap)",
                path.display()
            ),
        }),
        Err(SecureOpenError::InsecurePermissions { mode }) => {
            Err(ArlogError::KeystoreSecurityViolation {
                reason: format!(
                    "keystore file `{}` has overly permissive mode {:04o} (expected 0600)",
                    path.display(),
                    mode
                ),
            })
        }
        Err(SecureOpenError::TooLarge {
            size_bytes,
            max_bytes,
        }) => Err(ArlogError::PayloadLimitExceeded {
            size_bytes: usize::try_from(size_bytes).unwrap_or(usize::MAX),
            max_bytes: usize::try_from(max_bytes).unwrap_or(usize::MAX),
        }),
    }
}
