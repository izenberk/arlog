use std::fs::{File, OpenOptions};
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

use fs4::fs_std::FileExt;

use crate::error::ArlogError;

const INITIAL_BACKOFF_MS: u64 = 2;
const MAX_BACKOFF_MS: u64 = 50;

pub struct FileLockGuard {
    file: File,
}

impl FileLockGuard {
    pub fn acquire_exclusive(lock_path: &Path, timeout_secs: u64) -> Result<Self, ArlogError> {
        Self::acquire(lock_path, timeout_secs, true)
    }

    pub fn acquire_shared(lock_path: &Path, timeout_secs: u64) -> Result<Self, ArlogError> {
        Self::acquire(lock_path, timeout_secs, false)
    }

    fn acquire(lock_path: &Path, timeout_secs: u64, exclusive: bool) -> Result<Self, ArlogError> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(lock_path)
            .map_err(|source| ArlogError::Io {
                context: "open workspace lock file",
                source,
            })?;

        let deadline = Instant::now() + Duration::from_secs(timeout_secs);
        let mut backoff_ms = INITIAL_BACKOFF_MS;

        loop {
            let acquired = if exclusive {
                FileExt::try_lock_exclusive(&file)
            } else {
                FileExt::try_lock_shared(&file)
            }
            .map_err(|source| ArlogError::Io {
                context: "try_lock workspace lock file",
                source,
            })?;

            if acquired {
                return Ok(Self { file });
            }

            let now = Instant::now();
            if now >= deadline {
                return Err(ArlogError::LockTimeout { timeout_secs });
            }

            let remaining = deadline.saturating_duration_since(now);
            let sleep_for = Duration::from_millis(backoff_ms).min(remaining);
            thread::sleep(sleep_for);
            backoff_ms = backoff_ms.saturating_mul(2).min(MAX_BACKOFF_MS);
        }
    }
}

impl Drop for FileLockGuard {
    fn drop(&mut self) {
        let _ = FileExt::unlock(&self.file);
    }
}
