use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io;
use std::path::{Component, Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use fs4::fs_std::FileExt;

use crate::adapters::outbound::crypto::keystore::{
    atomic_write_owner_only, ensure_owner_only_dir_safe, is_symlink_loop_io_err,
    read_owner_only_bounded, reject_leaf_symlink_or_non_dir, resolve_keystore_dir_with_legacy,
    validate_existing_dir_safe, validate_keystore_outside_workspace,
};
use crate::adapters::outbound::filestore::ARLOG_DIR_NAME;
use crate::adapters::outbound::relay::parse_relay_url;
use crate::core::domain::{
    LOCK_TIMEOUT_SECS, MAX_SYNC_REMOTE_PATH_BYTES, MAX_SYNC_REMOTE_WORKSPACES,
    MAX_SYNC_REMOTES_FILE_BYTES, SYNC_RELAY_ENV_VAR, SYNC_REMOTE_WORKSPACE_HASH_DOMAIN,
    SyncRemotesFile, SyncTarget, WorkspaceSyncRemoteEntry, is_bidi_char, validate_git_remote_name,
    validate_sync_remotes_file,
};
use crate::error::ArlogError;

const SYNC_REMOTES_FILE: &str = "sync_remotes.json";
const SYNC_REMOTES_LOCK_FILE: &str = "sync_remotes.lock";
const INITIAL_LOCK_BACKOFF_MS: u64 = 2;
const MAX_LOCK_BACKOFF_MS: u64 = 50;

pub fn compute_workspace_remote_key(
    workspace_root: &Path,
) -> Result<(PathBuf, String), ArlogError> {
    let canonical_ws = fs::canonicalize(workspace_root).map_err(|source| ArlogError::Io {
        context: "canonicalize workspace root for sync remote config",
        source,
    })?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(SYNC_REMOTE_WORKSPACE_HASH_DOMAIN);
    hasher.update(canonical_ws.as_os_str().as_encoded_bytes());
    let key = hasher.finalize().to_hex().to_string();
    Ok((canonical_ws, key))
}

/// Reads and strictly validates `ARLOG_RELAY` from the process environment.
/// - Unset -> `Ok(None)`
/// - Non-UTF-8, empty/whitespace, or failing `parse_relay_url` -> `Err(SyncRemoteConfigInvalid)`
pub fn read_env_relay_normalized() -> Result<Option<String>, ArlogError> {
    let Some(raw_os) = std::env::var_os(SYNC_RELAY_ENV_VAR) else {
        return Ok(None);
    };
    let Some(raw) = raw_os.to_str() else {
        return Err(ArlogError::SyncRemoteConfigInvalid {
            reason: format!("{SYNC_RELAY_ENV_VAR} is not valid UTF-8"),
        });
    };
    if raw.trim().is_empty() {
        return Err(ArlogError::SyncRemoteConfigInvalid {
            reason: format!("{SYNC_RELAY_ENV_VAR} is set but empty"),
        });
    }
    let endpoint = parse_relay_url(raw).map_err(|err| ArlogError::SyncRemoteConfigInvalid {
        reason: format!("{SYNC_RELAY_ENV_VAR} is invalid: {err}"),
    })?;
    Ok(Some(endpoint.normalized_url))
}

pub fn normalize_sync_target(target: SyncTarget) -> Result<SyncTarget, ArlogError> {
    match target {
        SyncTarget::Relay { url } => {
            let endpoint = parse_relay_url(&url)?;
            Ok(SyncTarget::Relay {
                url: endpoint.normalized_url,
            })
        }
        SyncTarget::Git { remote } => {
            validate_git_remote_name(&remote)?;
            Ok(SyncTarget::Git { remote })
        }
    }
}

struct SyncRemoteLockGuard {
    file: File,
}

impl SyncRemoteLockGuard {
    fn acquire(lock_path: &Path, exclusive: bool, timeout_secs: u64) -> Result<Self, ArlogError> {
        let pre_meta = match fs::symlink_metadata(lock_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                    return Err(ArlogError::KeystoreSecurityViolation {
                        reason: format!(
                            "sync remote lock `{}` must be a regular non-symlink file",
                            lock_path.display()
                        ),
                    });
                }
                Some(meta)
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => None,
            Err(source) => {
                return Err(ArlogError::Io {
                    context: "stat sync remote lock file",
                    source,
                });
            }
        };

        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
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

        let file = opts.open(lock_path).map_err(|source| {
            if is_symlink_loop_io_err(&source) {
                ArlogError::KeystoreSecurityViolation {
                    reason: format!(
                        "sync remote lock `{}` must be a regular non-symlink file",
                        lock_path.display()
                    ),
                }
            } else {
                ArlogError::Io {
                    context: "open sync remote lock file",
                    source,
                }
            }
        })?;
        let fmeta = file.metadata().map_err(|source| ArlogError::Io {
            context: "stat opened sync remote lock file",
            source,
        })?;
        if !fmeta.is_file() {
            return Err(ArlogError::KeystoreSecurityViolation {
                reason: format!(
                    "sync remote lock `{}` must be a regular file",
                    lock_path.display()
                ),
            });
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            if let Some(lmeta) = pre_meta
                && (lmeta.dev() != fmeta.dev() || lmeta.ino() != fmeta.ino())
            {
                return Err(ArlogError::KeystoreSecurityViolation {
                    reason: format!(
                        "sync remote lock `{}` changed concurrently during open",
                        lock_path.display()
                    ),
                });
            }
            let mode = fmeta.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                return Err(ArlogError::KeystoreSecurityViolation {
                    reason: format!(
                        "sync remote lock `{}` has overly permissive mode {:04o} (expected 0600)",
                        lock_path.display(),
                        mode
                    ),
                });
            }
        }
        #[cfg(not(unix))]
        let _ = pre_meta;

        let deadline = Instant::now() + Duration::from_secs(timeout_secs);
        let mut backoff_ms = INITIAL_LOCK_BACKOFF_MS;
        loop {
            let acquired = if exclusive {
                FileExt::try_lock_exclusive(&file)
            } else {
                FileExt::try_lock_shared(&file)
            }
            .map_err(|source| ArlogError::Io {
                context: "lock sync remote lock file",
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
            thread::sleep(Duration::from_millis(backoff_ms).min(remaining));
            backoff_ms = backoff_ms.saturating_mul(2).min(MAX_LOCK_BACKOFF_MS);
        }
    }
}

impl Drop for SyncRemoteLockGuard {
    fn drop(&mut self) {
        let _ = FileExt::unlock(&self.file);
    }
}

/// Out-of-workspace, owner-only (`0600`) store for machine-global and per-workspace
/// sync remote defaults, co-located inside the external keystore root (`ARLOG_KEYSTORE_DIR`).
#[derive(Debug, Clone)]
pub struct SyncRemoteStore {
    keystore_root: PathBuf,
    workspace_root_canonical: Option<PathBuf>,
    legacy_root: Option<PathBuf>,
}

impl SyncRemoteStore {
    pub fn open(keystore_root: &Path, workspace_root: Option<&Path>) -> Result<Self, ArlogError> {
        let legacy_root = resolve_keystore_dir_with_legacy()
            .ok()
            .and_then(|(primary, legacy)| (primary == keystore_root).then_some(legacy).flatten());
        match workspace_root {
            Some(ws) => {
                let (canonical_ks, canonical_ws) =
                    validate_keystore_outside_workspace(keystore_root, ws)?;
                validate_existing_dir_safe(&canonical_ks, &canonical_ws)?;
                Ok(Self {
                    keystore_root: canonical_ks,
                    workspace_root_canonical: Some(canonical_ws),
                    legacy_root,
                })
            }
            None => {
                reject_leaf_symlink_or_non_dir(keystore_root)?;
                let normalized_ks = resolve_standalone_keystore_dir(keystore_root)?;
                validate_standalone_dir_safe(&normalized_ks)?;
                Ok(Self {
                    keystore_root: normalized_ks,
                    workspace_root_canonical: None,
                    legacy_root,
                })
            }
        }
    }

    pub fn with_legacy_root(mut self, legacy_root: Option<PathBuf>) -> Self {
        self.legacy_root = legacy_root;
        self
    }

    fn fail_if_legacy_sync_remotes_exists(&self) -> Result<(), ArlogError> {
        if let Some(leg_root) = &self.legacy_root {
            let leg_path = leg_root.join(SYNC_REMOTES_FILE);
            if fs::symlink_metadata(&leg_path).is_ok() {
                return Err(ArlogError::SyncRemoteConfigInvalid {
                    reason: format!(
                        "legacy Windows sync_remotes.json found at `{}` while primary config at `{}` is missing; move files to `{}` or set `ARLOG_KEYSTORE_DIR`",
                        leg_path.display(),
                        self.config_path().display(),
                        self.keystore_root.display()
                    ),
                });
            }
        }
        Ok(())
    }

    pub fn config_path(&self) -> PathBuf {
        self.keystore_root.join(SYNC_REMOTES_FILE)
    }

    fn lock_path(&self) -> PathBuf {
        self.keystore_root.join(SYNC_REMOTES_LOCK_FILE)
    }

    pub fn load(&self) -> Result<SyncRemotesFile, ArlogError> {
        self.validate_dir_if_exists()?;
        match fs::symlink_metadata(&self.keystore_root) {
            Ok(_) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                self.fail_if_legacy_sync_remotes_exists()?;
                return Ok(SyncRemotesFile::default());
            }
            Err(source) => {
                return Err(ArlogError::Io {
                    context: "stat keystore directory for sync remote config",
                    source,
                });
            }
        }
        let _lock = SyncRemoteLockGuard::acquire(&self.lock_path(), false, LOCK_TIMEOUT_SECS)?;
        self.load_unlocked()
    }

    /// Read-only preflight check before `sync push/pull -u` so corrupt, tampered, or
    /// over-cap `sync_remotes.json` fails closed before any remote/ledger side effects occur.
    pub fn preflight_set_workspace(&self, workspace_root: &Path) -> Result<(), ArlogError> {
        let (_, ws_key) = compute_workspace_remote_key(workspace_root)?;
        let cfg = self.load()?;
        if !cfg.workspaces.contains_key(&ws_key)
            && cfg.workspaces.len() >= MAX_SYNC_REMOTE_WORKSPACES
        {
            return Err(ArlogError::SyncRemoteConfigInvalid {
                reason: format!(
                    "sync remote workspace limit exceeded (max {MAX_SYNC_REMOTE_WORKSPACES} workspaces; run `arlog sync remote clear --all-workspaces` to prune stale entries)"
                ),
            });
        }
        Ok(())
    }

    pub fn set_global(
        &self,
        target: Option<SyncTarget>,
        disable_git_fallback: Option<bool>,
    ) -> Result<SyncRemotesFile, ArlogError> {
        let normalized_target = match target {
            Some(t) => Some(normalize_sync_target(t)?),
            None => None,
        };
        self.mutate_locked(|cfg| {
            if let Some(t) = normalized_target {
                cfg.global_default = Some(t);
            }
            if let Some(disable) = disable_git_fallback {
                cfg.global_disable_git_fallback = disable;
            }
            Ok(())
        })
    }

    pub fn set_workspace(
        &self,
        workspace_root: &Path,
        target: Option<SyncTarget>,
        disable_git_fallback: Option<bool>,
    ) -> Result<SyncRemotesFile, ArlogError> {
        let (canonical_ws, ws_key) = compute_workspace_remote_key(workspace_root)?;
        let ws_display = sanitize_workspace_root_display(&canonical_ws)?;
        let normalized_target = match target {
            Some(t) => Some(normalize_sync_target(t)?),
            None => None,
        };
        self.mutate_locked(|cfg| {
            if !cfg.workspaces.contains_key(&ws_key)
                && cfg.workspaces.len() >= MAX_SYNC_REMOTE_WORKSPACES
            {
                return Err(ArlogError::SyncRemoteConfigInvalid {
                    reason: format!(
                        "sync remote workspace limit exceeded (max {MAX_SYNC_REMOTE_WORKSPACES} workspaces; run `arlog sync remote clear --all-workspaces` to prune stale entries)"
                    ),
                });
            }
            let entry = cfg
                .workspaces
                .entry(ws_key.clone())
                .or_insert_with(|| WorkspaceSyncRemoteEntry {
                    workspace_root: ws_display.clone(),
                    target: None,
                    disable_git_fallback: None,
                });
            entry.workspace_root = ws_display;
            if let Some(t) = normalized_target {
                entry.target = Some(t);
            }
            if let Some(disable) = disable_git_fallback {
                entry.disable_git_fallback = Some(disable);
            }
            if entry.is_empty() {
                cfg.workspaces.remove(&ws_key);
            }
            Ok(())
        })
    }

    pub fn clear_global(&self) -> Result<(SyncRemotesFile, bool), ArlogError> {
        let mut changed = false;
        let updated = self.mutate_locked(|cfg| {
            if cfg.global_default.is_some() || cfg.global_disable_git_fallback {
                changed = true;
            }
            cfg.global_default = None;
            cfg.global_disable_git_fallback = false;
            Ok(())
        })?;
        Ok((updated, changed))
    }

    pub fn clear_workspace(
        &self,
        workspace_root: &Path,
    ) -> Result<(SyncRemotesFile, bool), ArlogError> {
        let (_, ws_key) = compute_workspace_remote_key(workspace_root)?;
        let mut changed = false;
        let updated = self.mutate_locked(|cfg| {
            changed = cfg.workspaces.remove(&ws_key).is_some();
            Ok(())
        })?;
        Ok((updated, changed))
    }

    pub fn clear_all_workspaces(&self) -> Result<(SyncRemotesFile, usize), ArlogError> {
        let mut removed = 0usize;
        let updated = self.mutate_locked(|cfg| {
            removed = cfg.workspaces.len();
            cfg.workspaces.clear();
            Ok(())
        })?;
        Ok((updated, removed))
    }

    fn validate_dir_if_exists(&self) -> Result<(), ArlogError> {
        match &self.workspace_root_canonical {
            Some(ws) => validate_existing_dir_safe(&self.keystore_root, ws),
            None => validate_standalone_dir_safe(&self.keystore_root),
        }
    }

    fn ensure_dir_safe(&self) -> Result<(), ArlogError> {
        match &self.workspace_root_canonical {
            Some(ws) => ensure_owner_only_dir_safe(&self.keystore_root, ws),
            None => ensure_standalone_dir_safe(&self.keystore_root),
        }
    }

    fn load_unlocked(&self) -> Result<SyncRemotesFile, ArlogError> {
        self.validate_dir_if_exists()?;
        let path = self.config_path();
        match fs::symlink_metadata(&path) {
            Ok(_) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                self.fail_if_legacy_sync_remotes_exists()?;
                return Ok(SyncRemotesFile::default());
            }
            Err(source) => {
                return Err(ArlogError::Io {
                    context: "stat sync_remotes.json",
                    source,
                });
            }
        }
        let raw =
            read_owner_only_bounded(&path, MAX_SYNC_REMOTES_FILE_BYTES, "read sync_remotes.json")?;
        let parsed: SyncRemotesFile =
            serde_json::from_slice(&raw).map_err(|err| ArlogError::SyncRemoteConfigInvalid {
                reason: format!("malformed sync_remotes.json: {err}"),
            })?;
        validate_sync_remotes_file(&parsed, |url| {
            parse_relay_url(url).map(|ep| ep.normalized_url)
        })?;
        Ok(parsed)
    }

    fn mutate_locked<F>(&self, f: F) -> Result<SyncRemotesFile, ArlogError>
    where
        F: FnOnce(&mut SyncRemotesFile) -> Result<(), ArlogError>,
    {
        self.ensure_dir_safe()?;
        let _lock = SyncRemoteLockGuard::acquire(&self.lock_path(), true, LOCK_TIMEOUT_SECS)?;
        let mut cfg = self.load_unlocked()?;
        f(&mut cfg)?;
        validate_sync_remotes_file(&cfg, |url| parse_relay_url(url).map(|ep| ep.normalized_url))?;
        let bytes =
            serde_json::to_vec_pretty(&cfg).map_err(|source| ArlogError::Serialization {
                context: "serialize sync_remotes.json",
                source,
            })?;
        if (bytes.len() as u64) > MAX_SYNC_REMOTES_FILE_BYTES {
            return Err(ArlogError::PayloadLimitExceeded {
                size_bytes: bytes.len(),
                max_bytes: usize::try_from(MAX_SYNC_REMOTES_FILE_BYTES).unwrap_or(usize::MAX),
            });
        }
        atomic_write_owner_only(
            &self.keystore_root,
            &self.config_path(),
            &bytes,
            "write sync_remotes.json",
        )?;
        Ok(cfg)
    }
}

fn sanitize_workspace_root_display(canonical_ws: &Path) -> Result<String, ArlogError> {
    let raw = canonical_ws.to_string_lossy();
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_control() && !is_bidi_char(*c))
        .collect();
    if cleaned.is_empty() {
        return Err(ArlogError::SyncRemoteConfigInvalid {
            reason: "canonical workspace path could not be represented safely".to_owned(),
        });
    }
    if cleaned.len() <= MAX_SYNC_REMOTE_PATH_BYTES {
        Ok(cleaned)
    } else {
        let mut end = MAX_SYNC_REMOTE_PATH_BYTES;
        while end > 0 && !cleaned.is_char_boundary(end) {
            end -= 1;
        }
        Ok(cleaned.get(..end).unwrap_or("").to_owned())
    }
}

fn resolve_standalone_keystore_dir(dir: &Path) -> Result<PathBuf, ArlogError> {
    let abs = if dir.is_absolute() {
        dir.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|source| ArlogError::Io {
                context: "resolve current directory for sync remote config",
                source,
            })?
            .join(dir)
    };
    let mut cur = PathBuf::new();
    let mut existing_prefix = true;
    for comp in abs.components() {
        match comp {
            Component::Prefix(p) => cur.push(p.as_os_str()),
            Component::RootDir => cur.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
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
    if cur
        .components()
        .any(|c| matches!(c, Component::Normal(seg) if seg == ARLOG_DIR_NAME))
    {
        return Err(ArlogError::KeystoreSecurityViolation {
            reason: format!(
                "keystore directory `{}` must not live inside `.arlog`",
                cur.display()
            ),
        });
    }
    Ok(cur)
}

fn validate_standalone_dir_safe(dir: &Path) -> Result<(), ArlogError> {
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
            if canon
                .components()
                .any(|c| matches!(c, Component::Normal(seg) if seg == ARLOG_DIR_NAME))
            {
                return Err(ArlogError::KeystoreSecurityViolation {
                    reason: format!(
                        "keystore directory `{}` resolves inside `.arlog`",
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

fn ensure_standalone_dir_safe(dir: &Path) -> Result<(), ArlogError> {
    match fs::symlink_metadata(dir) {
        Ok(_) => validate_standalone_dir_safe(dir),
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
            validate_standalone_dir_safe(dir)
        }
        Err(source) => Err(ArlogError::Io {
            context: "stat keystore directory",
            source,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn store_round_trip_global_and_workspace_caps() {
        let ks_tmp = TempDir::new().unwrap();
        let ks_dir = ks_tmp.path().join("ks");
        let ws_tmp = TempDir::new().unwrap();

        let store = SyncRemoteStore::open(&ks_dir, None).unwrap();
        assert_eq!(store.load().unwrap(), SyncRemotesFile::default());

        let cfg = store
            .set_global(
                Some(SyncTarget::Relay {
                    url: "http://10.0.0.42:8787/".to_owned(),
                }),
                Some(true),
            )
            .unwrap();
        assert_eq!(
            cfg.global_default,
            Some(SyncTarget::Relay {
                url: "http://10.0.0.42:8787".to_owned()
            })
        );
        assert!(cfg.global_disable_git_fallback);

        let ws_store = SyncRemoteStore::open(&ks_dir, Some(ws_tmp.path())).unwrap();
        let cfg = ws_store
            .set_workspace(
                ws_tmp.path(),
                Some(SyncTarget::Git {
                    remote: "origin".to_owned(),
                }),
                None,
            )
            .unwrap();
        assert_eq!(cfg.workspaces.len(), 1);

        let (_, cleared) = ws_store.clear_workspace(ws_tmp.path()).unwrap();
        assert!(cleared);
        assert!(ws_store.load().unwrap().workspaces.is_empty());

        let (_, cleared_global) = store.clear_global().unwrap();
        assert!(cleared_global);
        assert_eq!(store.load().unwrap(), SyncRemotesFile::default());
    }

    #[test]
    fn store_rejects_workspace_cap_257_while_allowing_updates() {
        let ks_tmp = TempDir::new().unwrap();
        let ks_dir = ks_tmp.path().join("ks");
        let ws_parent = TempDir::new().unwrap();
        let store = SyncRemoteStore::open(&ks_dir, None).unwrap();

        let mut ws_paths = Vec::with_capacity(MAX_SYNC_REMOTE_WORKSPACES + 1);
        for i in 0..=MAX_SYNC_REMOTE_WORKSPACES {
            let p = ws_parent.path().join(format!("w{i}"));
            fs::create_dir(&p).unwrap();
            ws_paths.push(p);
        }

        for p in ws_paths.iter().take(MAX_SYNC_REMOTE_WORKSPACES) {
            store
                .set_workspace(
                    p,
                    Some(SyncTarget::Git {
                        remote: "origin".to_owned(),
                    }),
                    None,
                )
                .unwrap();
        }

        // #257 must fail closed.
        let err = store
            .set_workspace(
                &ws_paths[MAX_SYNC_REMOTE_WORKSPACES],
                Some(SyncTarget::Git {
                    remote: "origin".to_owned(),
                }),
                None,
            )
            .unwrap_err();
        assert!(matches!(err, ArlogError::SyncRemoteConfigInvalid { .. }));

        // Updating workspace #0 still succeeds at cap.
        store
            .set_workspace(
                &ws_paths[0],
                Some(SyncTarget::Relay {
                    url: "http://127.0.0.1:8787".to_owned(),
                }),
                None,
            )
            .unwrap();

        // Updating global default still succeeds at cap.
        store
            .set_global(
                Some(SyncTarget::Relay {
                    url: "http://127.0.0.1:8788".to_owned(),
                }),
                None,
            )
            .unwrap();
    }

    #[test]
    fn store_fails_closed_on_corrupt_json_and_oversized_file() {
        let ks_tmp = TempDir::new().unwrap();
        let ks_dir = ks_tmp.path().join("ks");
        let store = SyncRemoteStore::open(&ks_dir, None).unwrap();
        store
            .set_global(
                Some(SyncTarget::Relay {
                    url: "http://127.0.0.1:8787".to_owned(),
                }),
                None,
            )
            .unwrap();

        // Corrupt JSON
        fs::write(store.config_path(), b"{bad json").unwrap();
        assert!(matches!(
            store.load().unwrap_err(),
            ArlogError::SyncRemoteConfigInvalid { .. }
        ));

        // Oversized > 128 KiB
        let big = vec![b' '; (MAX_SYNC_REMOTES_FILE_BYTES as usize) + 64];
        fs::write(store.config_path(), big).unwrap();
        assert!(matches!(
            store.load().unwrap_err(),
            ArlogError::PayloadLimitExceeded { .. }
        ));
    }

    #[cfg(unix)]
    #[test]
    fn store_fails_closed_on_symlink_and_permissive_mode() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let ks_tmp = TempDir::new().unwrap();
        let ks_dir = ks_tmp.path().join("ks");
        let store = SyncRemoteStore::open(&ks_dir, None).unwrap();
        store
            .set_global(
                Some(SyncTarget::Relay {
                    url: "http://127.0.0.1:8787".to_owned(),
                }),
                None,
            )
            .unwrap();

        // Overly permissive mode 0644
        fs::set_permissions(store.config_path(), fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            store.load().unwrap_err(),
            ArlogError::KeystoreSecurityViolation { .. }
        ));

        // Restore and replace with symlink
        let target = ks_tmp.path().join("decoy.json");
        fs::write(&target, b"{}").unwrap();
        fs::remove_file(store.config_path()).unwrap();
        symlink(&target, store.config_path()).unwrap();
        assert!(matches!(
            store.load().unwrap_err(),
            ArlogError::KeystoreSecurityViolation { .. }
        ));

        // Symlinked keystore directory must fail closed at open().
        let real_ks = ks_tmp.path().join("real_ks");
        fs::create_dir(&real_ks).unwrap();
        fs::set_permissions(&real_ks, fs::Permissions::from_mode(0o700)).unwrap();
        let sym_ks = ks_tmp.path().join("sym_ks");
        symlink(&real_ks, &sym_ks).unwrap();
        assert!(matches!(
            SyncRemoteStore::open(&sym_ks, None).unwrap_err(),
            ArlogError::KeystoreSecurityViolation { .. }
        ));
        let ws_tmp = TempDir::new().unwrap();
        assert!(matches!(
            SyncRemoteStore::open(&sym_ks, Some(ws_tmp.path())).unwrap_err(),
            ArlogError::KeystoreSecurityViolation { .. }
        ));

        // Permissive 0644 lock file must fail closed (never silently chmodded to 0600).
        let ks2 = ks_tmp.path().join("ks2");
        let store2 = SyncRemoteStore::open(&ks2, None).unwrap();
        store2
            .set_global(
                Some(SyncTarget::Relay {
                    url: "http://127.0.0.1:8787".to_owned(),
                }),
                None,
            )
            .unwrap();
        let lock_path = ks2.join(SYNC_REMOTES_LOCK_FILE);
        fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            store2.load().unwrap_err(),
            ArlogError::KeystoreSecurityViolation { .. }
        ));
        let mode_after = fs::metadata(&lock_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode_after, 0o644,
            "lock file mode must not be silently mutated"
        );

        // Symlinked lock file must fail closed.
        let lock_decoy = ks_tmp.path().join("lock_decoy");
        fs::write(&lock_decoy, b"").unwrap();
        fs::remove_file(&lock_path).unwrap();
        symlink(&lock_decoy, &lock_path).unwrap();
        assert!(matches!(
            store2.load().unwrap_err(),
            ArlogError::KeystoreSecurityViolation { .. }
        ));
    }

    #[test]
    fn store_clear_all_workspaces_preserves_global_and_rejects_oversized_write() {
        let ks_tmp = TempDir::new().unwrap();
        let ks_dir = ks_tmp.path().join("ks");
        let ws_parent = TempDir::new().unwrap();
        let store = SyncRemoteStore::open(&ks_dir, None).unwrap();

        store
            .set_global(
                Some(SyncTarget::Relay {
                    url: "http://127.0.0.1:8787".to_owned(),
                }),
                Some(true),
            )
            .unwrap();
        let ws1 = ws_parent.path().join("ws1");
        let ws2 = ws_parent.path().join("ws2");
        fs::create_dir(&ws1).unwrap();
        fs::create_dir(&ws2).unwrap();
        store
            .set_workspace(
                &ws1,
                Some(SyncTarget::Git {
                    remote: "origin".to_owned(),
                }),
                None,
            )
            .unwrap();
        store
            .set_workspace(
                &ws2,
                Some(SyncTarget::Git {
                    remote: "upstream".to_owned(),
                }),
                None,
            )
            .unwrap();

        let (after_clear, removed) = store.clear_all_workspaces().unwrap();
        assert_eq!(removed, 2);
        assert!(after_clear.workspaces.is_empty());
        assert_eq!(
            after_clear.global_default,
            Some(SyncTarget::Relay {
                url: "http://127.0.0.1:8787".to_owned()
            })
        );
        assert!(after_clear.global_disable_git_fallback);

        // Seed 57 valid entries (~2.2 KiB each ~= 126 KiB < 128 KiB) so adding a few more trips the 128 KiB write cap.
        let mut near_limit = SyncRemotesFile::default();
        let long_path = format!("/{}", "a".repeat(2_050));
        for i in 0..57usize {
            near_limit.workspaces.insert(
                format!("{i:064x}"),
                WorkspaceSyncRemoteEntry {
                    workspace_root: long_path.clone(),
                    target: Some(SyncTarget::Git {
                        remote: "origin".to_owned(),
                    }),
                    disable_git_fallback: None,
                },
            );
        }
        let seed_bytes = serde_json::to_vec_pretty(&near_limit).unwrap();
        assert!((seed_bytes.len() as u64) < MAX_SYNC_REMOTES_FILE_BYTES);
        atomic_write_owner_only(
            &ks_dir,
            &store.config_path(),
            &seed_bytes,
            "seed near limit",
        )
        .unwrap();

        // Adding additional workspaces with long paths pushes serialized JSON > 128 KiB -> fail closed
        // without clobbering existing sync_remotes.json.
        let deep_ws = ws_parent.path().join("d".repeat(120)).join("e".repeat(120));
        fs::create_dir_all(&deep_ws).unwrap();
        let before = fs::read(store.config_path()).unwrap();
        let mut tripped = false;
        for i in 0..20usize {
            let p = deep_ws.join(format!("slot_{i}_{}", "x".repeat(100)));
            fs::create_dir_all(&p).unwrap();
            match store.set_workspace(
                &p,
                Some(SyncTarget::Git {
                    remote: "origin".to_owned(),
                }),
                None,
            ) {
                Ok(_) => {}
                Err(ArlogError::PayloadLimitExceeded { .. }) => {
                    tripped = true;
                    break;
                }
                Err(other) => panic!("unexpected error: {other}"),
            }
        }
        assert!(
            tripped,
            "expected PayloadLimitExceeded when exceeding 128 KiB"
        );
        assert!(!before.is_empty());
        assert!(
            store.load().is_ok(),
            "existing file must remain valid after rejected write"
        );
    }
}
