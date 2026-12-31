use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::path::Path;

use zeroize::Zeroizing;

#[derive(Debug)]
pub(crate) enum SecureOpenError {
    NotFound(io::Error),
    Symlink,
    NotRegularFile,
    #[cfg_attr(not(unix), allow(dead_code))]
    ConcurrentSwap,
    TooLarge {
        size_bytes: u64,
        max_bytes: u64,
    },
    #[cfg_attr(not(unix), allow(dead_code))]
    InsecurePermissions {
        mode: u32,
    },
    Io(io::Error),
}

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct SecureOpenOptions {
    pub max_bytes: Option<u64>,
    pub require_owner_only: bool,
}

/// Applies portable Unix `O_NOFOLLOW` (and optionally `O_NONBLOCK`) via `rustix::fs::OFlags`.
/// On non-Unix platforms this is a no-op.
pub(crate) fn apply_nofollow_flags(opts: &mut OpenOptions, nonblock: bool) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut flags = rustix::fs::OFlags::NOFOLLOW;
        if nonblock {
            flags |= rustix::fs::OFlags::NONBLOCK;
        }
        opts.custom_flags(flags.bits() as i32);
    }
    #[cfg(not(unix))]
    {
        let _ = (opts, nonblock);
    }
}

/// Portable Unix check for symlink rejection errors returned by `open(..., O_NOFOLLOW)`:
/// `ELOOP` on Linux/macOS/OpenBSD, `EMLINK` on FreeBSD/DragonFlyBSD, and `EFTYPE` on NetBSD.
pub(crate) fn is_eloop_error(err: &io::Error) -> bool {
    #[cfg(unix)]
    {
        let Some(errno) = rustix::io::Errno::from_io_error(err) else {
            return false;
        };
        match errno {
            rustix::io::Errno::LOOP => true,
            #[cfg(any(target_os = "freebsd", target_os = "dragonfly"))]
            rustix::io::Errno::MLINK => true,
            #[cfg(target_os = "netbsd")]
            rustix::io::Errno::FTYPE => true,
            _ => false,
        }
    }
    #[cfg(not(unix))]
    {
        let _ = err;
        false
    }
}

/// Opens a regular non-symlink file using `O_NONBLOCK | O_NOFOLLOW` on Unix with
/// pre/post `dev`/`ino` continuity verification, optional owner-only Unix mode check
/// (`mode & 0o077 == 0`), and optional pre/post size cap validation.
pub(crate) fn open_regular_file_secure(
    path: &Path,
    options: SecureOpenOptions,
) -> Result<(File, fs::Metadata), SecureOpenError> {
    let lmeta = fs::symlink_metadata(path).map_err(|err| {
        if err.kind() == io::ErrorKind::NotFound {
            SecureOpenError::NotFound(err)
        } else {
            SecureOpenError::Io(err)
        }
    })?;
    if lmeta.file_type().is_symlink() {
        return Err(SecureOpenError::Symlink);
    }
    if !lmeta.file_type().is_file() {
        return Err(SecureOpenError::NotRegularFile);
    }
    if let Some(max_bytes) = options.max_bytes
        && lmeta.len() > max_bytes
    {
        return Err(SecureOpenError::TooLarge {
            size_bytes: lmeta.len(),
            max_bytes,
        });
    }

    let mut opts = OpenOptions::new();
    opts.read(true);
    apply_nofollow_flags(&mut opts, true);

    let file = opts.open(path).map_err(|err| {
        if is_eloop_error(&err) {
            SecureOpenError::Symlink
        } else if err.kind() == io::ErrorKind::NotFound {
            SecureOpenError::NotFound(err)
        } else {
            SecureOpenError::Io(err)
        }
    })?;

    let fmeta = file.metadata().map_err(SecureOpenError::Io)?;
    if !fmeta.is_file() {
        return Err(SecureOpenError::NotRegularFile);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if lmeta.dev() != fmeta.dev() || lmeta.ino() != fmeta.ino() {
            return Err(SecureOpenError::ConcurrentSwap);
        }
        if options.require_owner_only {
            let mode = fmeta.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                return Err(SecureOpenError::InsecurePermissions { mode });
            }
        }
    }
    #[cfg(not(unix))]
    let _ = options.require_owner_only;
    if let Some(max_bytes) = options.max_bytes
        && fmeta.len() > max_bytes
    {
        return Err(SecureOpenError::TooLarge {
            size_bytes: fmeta.len(),
            max_bytes,
        });
    }

    Ok((file, fmeta))
}

/// Opens (or creates) a lock file safely with `O_NONBLOCK | O_NOFOLLOW` on Unix,
/// pre/post `dev`/`ino` continuity verification, regular-file enforcement, and optional
/// fail-closed owner-only permission verification (`mode & 0o077 == 0`, never silently chmodding).
pub(crate) fn open_lock_file_secure(
    path: &Path,
    require_owner_only: bool,
) -> Result<File, SecureOpenError> {
    let pre_meta = match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(SecureOpenError::Symlink);
            }
            if !meta.file_type().is_file() {
                return Err(SecureOpenError::NotRegularFile);
            }
            Some(meta)
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => None,
        Err(err) => return Err(SecureOpenError::Io(err)),
    };

    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    if require_owner_only {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    apply_nofollow_flags(&mut opts, true);

    let file = opts.open(path).map_err(|err| {
        if is_eloop_error(&err) {
            SecureOpenError::Symlink
        } else {
            SecureOpenError::Io(err)
        }
    })?;

    let fmeta = file.metadata().map_err(SecureOpenError::Io)?;
    if !fmeta.is_file() {
        return Err(SecureOpenError::NotRegularFile);
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if let Some(lmeta) = pre_meta
            && (lmeta.dev() != fmeta.dev() || lmeta.ino() != fmeta.ino())
        {
            return Err(SecureOpenError::ConcurrentSwap);
        }
        if require_owner_only {
            let mode = fmeta.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                return Err(SecureOpenError::InsecurePermissions { mode });
            }
        }
    }
    #[cfg(not(unix))]
    let _ = (pre_meta, require_owner_only);

    Ok(file)
}

/// Opens and reads a regular non-symlink file strictly bounded by `max_bytes`.
pub(crate) fn read_regular_file_bounded_secure(
    path: &Path,
    max_bytes: u64,
    require_owner_only: bool,
) -> Result<Vec<u8>, SecureOpenError> {
    let (file, fmeta) = open_regular_file_secure(
        path,
        SecureOpenOptions {
            max_bytes: Some(max_bytes),
            require_owner_only,
        },
    )?;
    let cap = usize::try_from(fmeta.len().min(max_bytes)).unwrap_or(0);
    let mut bytes = Vec::with_capacity(cap);
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(SecureOpenError::Io)?;
    if (bytes.len() as u64) > max_bytes {
        return Err(SecureOpenError::TooLarge {
            size_bytes: bytes.len() as u64,
            max_bytes,
        });
    }
    Ok(bytes)
}

/// Opens and reads a sensitive regular non-symlink file into a `Zeroizing<Vec<u8>>`
/// buffer strictly bounded by `max_bytes`. Uses an explicit bounded chunk loop rather than
/// `Read::read_to_end` so stdlib's `reserve(32)` EOF probe never reallocates and frees an
/// un-zeroized copy of secret bytes; if concurrent file growth requires expansion, the prior
/// `Zeroizing<Vec<u8>>` is explicitly wiped on drop before deallocation.
pub(crate) fn read_regular_file_bounded_secure_zeroizing(
    path: &Path,
    max_bytes: u64,
    require_owner_only: bool,
) -> Result<Zeroizing<Vec<u8>>, SecureOpenError> {
    let (mut file, fmeta) = open_regular_file_secure(
        path,
        SecureOpenOptions {
            max_bytes: Some(max_bytes),
            require_owner_only,
        },
    )?;
    let max_usize = usize::try_from(max_bytes).unwrap_or(usize::MAX);
    let initial_cap = usize::try_from(fmeta.len().min(max_bytes)).unwrap_or(0);
    let mut bytes = Zeroizing::new(Vec::with_capacity(initial_cap));
    let mut chunk = Zeroizing::new([0u8; 4_096]);

    loop {
        let n = match file.read(&mut chunk[..]) {
            Ok(0) => break,
            Ok(n) => n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(SecureOpenError::Io(err)),
        };
        let next_len = bytes.len().saturating_add(n);
        if next_len > max_usize {
            return Err(SecureOpenError::TooLarge {
                size_bytes: next_len as u64,
                max_bytes,
            });
        }
        if next_len > bytes.capacity() {
            // Reallocate via a fresh Zeroizing<Vec<u8>> so the previous buffer is wiped on drop.
            let new_cap = next_len
                .max(bytes.capacity().saturating_mul(2))
                .min(max_usize);
            let mut grown = Zeroizing::new(Vec::with_capacity(new_cap));
            grown.extend_from_slice(&bytes);
            grown.extend_from_slice(&chunk[..n]);
            bytes = grown;
        } else {
            bytes.extend_from_slice(&chunk[..n]);
        }
    }

    Ok(bytes)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::time::{Duration, Instant};
    use tempfile::TempDir;

    #[test]
    fn o2_secure_fs_rejects_symlink_fifo_oversize_and_permissive_mode() {
        let dir = TempDir::new().expect("tempdir");

        // 1. Happy path owner-only file + exact-capacity zero-reallocation check
        let ok_path = dir.path().join("secret.bin");
        fs::write(&ok_path, b"hello").expect("write ok");
        fs::set_permissions(&ok_path, fs::Permissions::from_mode(0o600)).expect("chmod 0600");
        let got = read_regular_file_bounded_secure_zeroizing(&ok_path, 5, true).expect("read ok");
        assert_eq!(&*got, b"hello");
        assert_eq!(
            got.capacity(),
            5,
            "zeroizing reader must not trigger stdlib reserve(32) reallocation on exact size"
        );

        // 2. Permissive 0644 rejected when require_owner_only = true
        fs::set_permissions(&ok_path, fs::Permissions::from_mode(0o644)).expect("chmod 0644");
        assert!(matches!(
            read_regular_file_bounded_secure(&ok_path, 16, true),
            Err(SecureOpenError::InsecurePermissions { mode }) if mode == 0o644
        ));
        // Allowed when require_owner_only = false
        assert_eq!(
            read_regular_file_bounded_secure(&ok_path, 16, false).expect("read non-owner-only"),
            b"hello"
        );

        // 3. Oversized file rejected before unbounded read (both regular and zeroizing)
        assert!(matches!(
            read_regular_file_bounded_secure(&ok_path, 4, false),
            Err(SecureOpenError::TooLarge {
                size_bytes: 5,
                max_bytes: 4
            })
        ));
        assert!(matches!(
            read_regular_file_bounded_secure_zeroizing(&ok_path, 4, false),
            Err(SecureOpenError::TooLarge {
                size_bytes: 5,
                max_bytes: 4
            })
        ));

        // 4. Symlink rejected
        let link_path = dir.path().join("link.bin");
        symlink(&ok_path, &link_path).expect("symlink");
        assert!(matches!(
            open_regular_file_secure(&link_path, SecureOpenOptions::default()),
            Err(SecureOpenError::Symlink)
        ));

        // 5. FIFO rejected immediately without blocking (< 500ms)
        let fifo_path = dir.path().join("pipe.fifo");
        let mkfifo_ok = std::process::Command::new("mkfifo")
            .arg(&fifo_path)
            .status()
            .is_ok_and(|s| s.success());
        if mkfifo_ok {
            let started = Instant::now();
            let res = open_regular_file_secure(&fifo_path, SecureOpenOptions::default());
            assert!(
                started.elapsed() < Duration::from_millis(500),
                "opening FIFO must not block"
            );
            assert!(matches!(res, Err(SecureOpenError::NotRegularFile)));

            // Lock open also rejects FIFO without blocking
            let started_lock = Instant::now();
            let lock_res = open_lock_file_secure(&fifo_path, true);
            assert!(started_lock.elapsed() < Duration::from_millis(500));
            assert!(matches!(lock_res, Err(SecureOpenError::NotRegularFile)));
        }

        // 6. Lock open rejects symlink and permissive 0644 without mutating mode
        assert!(matches!(
            open_lock_file_secure(&link_path, false),
            Err(SecureOpenError::Symlink)
        ));
        assert!(matches!(
            open_lock_file_secure(&ok_path, true),
            Err(SecureOpenError::InsecurePermissions { mode }) if mode == 0o644
        ));
        let mode_after = fs::symlink_metadata(&ok_path)
            .expect("stat after")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode_after, 0o644, "lock open must not silently chmod 0644");

        // 7. Portable ELOOP detection via rustix::io::Errno::LOOP
        let eloop = io::Error::from_raw_os_error(rustix::io::Errno::LOOP.raw_os_error());
        assert!(is_eloop_error(&eloop));
        assert!(!is_eloop_error(&io::Error::from(io::ErrorKind::NotFound)));
    }
}
