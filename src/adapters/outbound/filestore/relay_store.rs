use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use fs4::fs_std::FileExt;

use crate::adapters::outbound::secure_fs::{SecureOpenError, open_lock_file_secure};
use crate::core::domain::{
    MAX_RELAY_META_JSON_BYTES, MAX_RELAY_SNAPSHOT_BYTES, RelayWorkspaceMeta, validate_machine_id,
    validate_relay_quota_bytes, validate_workspace_id,
};
use crate::core::ports::RelayStore;
use crate::error::ArlogError;

use super::io::{atomic_write_bytes, atomic_write_json, sync_dir};

const RELAY_LOCK_FILE: &str = "relay.lock";
const RELAY_WORKSPACES_DIR: &str = "workspaces";
const RELAY_META_FILE: &str = "meta.json";
const RELAY_SNAPSHOTS_DIR: &str = "snapshots";

pub struct FileRelayStore {
    root: PathBuf,
    quota_bytes: u64,
    read_only: bool,
    lock_file: Option<File>,
}

impl Drop for FileRelayStore {
    fn drop(&mut self) {
        if let Some(file) = self.lock_file.take() {
            let _ = FileExt::unlock(&file);
        }
    }
}

impl FileRelayStore {
    /// Open (or initialize) a writable relay data directory under an exclusive single-process
    /// `relay.lock`, sweeping any orphaned snapshot or `.tmp*` staging files left by a prior crash.
    pub fn open(root: impl Into<PathBuf>, quota_bytes: u64) -> Result<Self, ArlogError> {
        validate_relay_quota_bytes(quota_bytes)?;
        let root = root.into();
        ensure_safe_dir(&root)?;
        let ws_dir = root.join(RELAY_WORKSPACES_DIR);
        ensure_safe_dir(&ws_dir)?;

        let lock_path = root.join(RELAY_LOCK_FILE);
        let lock_file = open_lock_file_secure(&lock_path, false).map_err(|err| match err {
            SecureOpenError::NotFound(source) | SecureOpenError::Io(source) => ArlogError::Io {
                context: "open relay lock file",
                source,
            },
            SecureOpenError::Symlink
            | SecureOpenError::NotRegularFile
            | SecureOpenError::ConcurrentSwap => ArlogError::InvalidInput {
                field: "relay lock file",
                reason: "relay lock file must be a regular non-symlink file",
            },
            SecureOpenError::InsecurePermissions { .. } => ArlogError::InvalidInput {
                field: "relay lock file",
                reason: "relay lock file has insecure permissions",
            },
            SecureOpenError::TooLarge {
                size_bytes,
                max_bytes,
            } => ArlogError::PayloadLimitExceeded {
                size_bytes: usize::try_from(size_bytes).unwrap_or(usize::MAX),
                max_bytes: usize::try_from(max_bytes).unwrap_or(usize::MAX),
            },
        })?;
        let acquired =
            FileExt::try_lock_exclusive(&lock_file).map_err(|source| ArlogError::Io {
                context: "acquire exclusive relay lock",
                source,
            })?;
        if !acquired {
            return Err(ArlogError::LockTimeout { timeout_secs: 0 });
        }

        let store = Self {
            root,
            quota_bytes,
            read_only: false,
            lock_file: Some(lock_file),
        };
        store.sweep_orphan_artifacts()?;
        Ok(store)
    }

    /// Open an existing relay data directory strictly read-only without creating files,
    /// sweeping disk, or contending on the exclusive `relay.lock` held by a live `arlog serve`.
    pub fn open_read_only(root: impl Into<PathBuf>, quota_bytes: u64) -> Result<Self, ArlogError> {
        validate_relay_quota_bytes(quota_bytes)?;
        let root = root.into();
        validate_existing_safe_dir(&root, "relay root directory")?;
        let ws_dir = root.join(RELAY_WORKSPACES_DIR);
        match fs::symlink_metadata(&ws_dir) {
            Ok(md) => {
                if md.file_type().is_symlink() || !md.file_type().is_dir() {
                    return Err(ArlogError::KeystoreSecurityViolation {
                        reason: "relay workspaces directory must be a non-symlink directory"
                            .to_owned(),
                    });
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(source) => {
                return Err(ArlogError::Io {
                    context: "stat relay workspaces directory",
                    source,
                });
            }
        }
        Ok(Self {
            root,
            quota_bytes,
            read_only: true,
            lock_file: None,
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn require_writable(&self, action: &str) -> Result<(), ArlogError> {
        if self.read_only {
            return Err(ArlogError::ReadOnlyMode {
                action: action.to_owned(),
            });
        }
        Ok(())
    }

    fn workspaces_dir(&self) -> PathBuf {
        self.root.join(RELAY_WORKSPACES_DIR)
    }

    fn workspace_dir(&self, workspace_id: &str) -> PathBuf {
        self.workspaces_dir().join(workspace_id)
    }

    fn workspace_meta_path(&self, workspace_id: &str) -> PathBuf {
        self.workspace_dir(workspace_id).join(RELAY_META_FILE)
    }

    fn snapshots_dir(&self, workspace_id: &str) -> PathBuf {
        self.workspace_dir(workspace_id).join(RELAY_SNAPSHOTS_DIR)
    }

    fn snapshot_path(&self, workspace_id: &str, machine_id: &str, snapshot_seq: u64) -> PathBuf {
        self.snapshots_dir(workspace_id)
            .join(format!("{machine_id}.{snapshot_seq}.arlog"))
    }

    /// Prune any stale or orphaned `.arlog` snapshot files or `.tmp*` staging files
    /// left behind after a crash or power loss.
    fn sweep_orphan_artifacts(&self) -> Result<(), ArlogError> {
        let ws_ids = self.list_workspaces()?;
        for ws in ws_ids {
            let Some(meta) = self.load_workspace(&ws)? else {
                continue;
            };
            // Sweep leftover `.tmp*` staging artifacts in `workspaces/<ws>/`
            let ws_dir = self.workspace_dir(&ws);
            reject_symlink(&ws_dir, "relay workspace directory")?;
            sweep_tmp_files_in_dir(&ws_dir)?;

            // Sweep leftover `.tmp*` staging files and unreferenced `.arlog` files in `snapshots/`
            let snap_dir = self.snapshots_dir(&ws);
            match fs::symlink_metadata(&snap_dir) {
                Ok(md) => {
                    if md.file_type().is_symlink() || !md.file_type().is_dir() {
                        return Err(ArlogError::KeystoreSecurityViolation {
                            reason: "relay snapshots directory must be a non-symlink directory"
                                .to_owned(),
                        });
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                Err(source) => {
                    return Err(ArlogError::Io {
                        context: "stat relay snapshots dir during startup sweep",
                        source,
                    });
                }
            }
            let mut removed_any = false;
            let entries = fs::read_dir(&snap_dir).map_err(|source| ArlogError::Io {
                context: "read relay snapshots dir during startup sweep",
                source,
            })?;
            for entry_res in entries {
                let entry = entry_res.map_err(|source| ArlogError::Io {
                    context: "iterate relay snapshots dir",
                    source,
                })?;
                let path = entry.path();
                let meta_fs = fs::symlink_metadata(&path).map_err(|source| ArlogError::Io {
                    context: "stat relay snapshot candidate",
                    source,
                })?;
                if !meta_fs.file_type().is_file() {
                    continue;
                }
                let Some(fname) = entry.file_name().to_str().map(str::to_owned) else {
                    continue;
                };
                if fname.starts_with(".tmp") {
                    if fs::remove_file(&path).is_ok() {
                        removed_any = true;
                    }
                    continue;
                }
                if !fname.ends_with(".arlog") {
                    continue;
                }
                let is_referenced = meta.slots.values().any(|slot| {
                    format!("{}.{}.arlog", slot.machine_id, slot.snapshot_seq) == fname
                });
                if !is_referenced && fs::remove_file(&path).is_ok() {
                    removed_any = true;
                }
            }
            if removed_any {
                sync_dir(&snap_dir)?;
            }
        }
        Ok(())
    }
}

impl RelayStore for FileRelayStore {
    fn quota_bytes(&self) -> u64 {
        self.quota_bytes
    }

    fn total_stored_bytes(&self) -> Result<u64, ArlogError> {
        let mut total = 0u64;
        for ws in self.list_workspaces()? {
            if let Some(meta) = self.load_workspace(&ws)? {
                total = total.saturating_add(meta.total_slot_bytes());
            }
        }
        Ok(total)
    }

    fn list_workspaces(&self) -> Result<Vec<String>, ArlogError> {
        let ws_dir = self.workspaces_dir();
        match fs::symlink_metadata(&ws_dir) {
            Ok(md) => {
                if md.file_type().is_symlink() || !md.file_type().is_dir() {
                    return Err(ArlogError::KeystoreSecurityViolation {
                        reason: "relay workspaces directory must be a non-symlink directory"
                            .to_owned(),
                    });
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(source) => {
                return Err(ArlogError::Io {
                    context: "stat relay workspaces directory",
                    source,
                });
            }
        }
        let mut out = Vec::new();
        let entries = fs::read_dir(&ws_dir).map_err(|source| ArlogError::Io {
            context: "read relay workspaces directory",
            source,
        })?;
        for entry_res in entries {
            let entry = entry_res.map_err(|source| ArlogError::Io {
                context: "iterate relay workspaces directory",
                source,
            })?;
            let path = entry.path();
            let ft = fs::symlink_metadata(&path)
                .map_err(|source| ArlogError::Io {
                    context: "stat relay workspace entry",
                    source,
                })?
                .file_type();
            if !ft.is_dir() {
                continue;
            }
            if let Some(name) = entry.file_name().to_str()
                && validate_workspace_id(name).is_ok()
                && fs::symlink_metadata(self.workspace_meta_path(name))
                    .is_ok_and(|m| m.file_type().is_file())
            {
                out.push(name.to_owned());
            }
        }
        out.sort();
        Ok(out)
    }

    fn load_workspace(&self, workspace_id: &str) -> Result<Option<RelayWorkspaceMeta>, ArlogError> {
        validate_workspace_id(workspace_id)?;
        let ws_dir = self.workspace_dir(workspace_id);
        match fs::symlink_metadata(&ws_dir) {
            Ok(md) => {
                if md.file_type().is_symlink() || !md.file_type().is_dir() {
                    return Err(ArlogError::KeystoreSecurityViolation {
                        reason: "relay workspace directory must be a non-symlink directory"
                            .to_owned(),
                    });
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(source) => {
                return Err(ArlogError::Io {
                    context: "stat relay workspace directory",
                    source,
                });
            }
        }
        let path = self.workspace_meta_path(workspace_id);
        let raw = match read_regular_file_bounded_no_symlink(
            &path,
            MAX_RELAY_META_JSON_BYTES,
            workspace_id,
            None,
            "read relay workspace meta.json",
        )? {
            Some(bytes) => bytes,
            None => return Ok(None),
        };
        let meta: RelayWorkspaceMeta =
            serde_json::from_slice(&raw).map_err(|_| ArlogError::CorruptLedger {
                branch: workspace_id.to_owned(),
                seq: None,
                reason: "corrupt relay workspace meta.json".to_owned(),
            })?;
        meta.validate().map_err(|_| ArlogError::CorruptLedger {
            branch: workspace_id.to_owned(),
            seq: None,
            reason: "invalid relay workspace meta.json schema".to_owned(),
        })?;
        if meta.workspace_id != workspace_id {
            return Err(ArlogError::CorruptLedger {
                branch: workspace_id.to_owned(),
                seq: None,
                reason: "relay meta.json workspace_id does not match directory".to_owned(),
            });
        }
        Ok(Some(meta))
    }

    fn create_workspace(&self, meta: &RelayWorkspaceMeta) -> Result<(), ArlogError> {
        self.require_writable("create_workspace")?;
        meta.validate()?;
        let ws_dir = self.workspace_dir(&meta.workspace_id);
        let snap_dir = self.snapshots_dir(&meta.workspace_id);
        ensure_safe_dir(&ws_dir)?;
        ensure_safe_dir(&snap_dir)?;
        let meta_path = self.workspace_meta_path(&meta.workspace_id);
        reject_symlink(&meta_path, "relay workspace meta.json")?;
        if fs::symlink_metadata(&meta_path).is_ok() {
            return Err(ArlogError::RelayConflict {
                reason: format!("workspace `{}` already exists", meta.workspace_id),
            });
        }
        atomic_write_json(&meta_path, meta, "write relay workspace meta.json")?;
        sync_dir(&self.workspaces_dir())
    }

    fn save_workspace_meta(&self, meta: &RelayWorkspaceMeta) -> Result<(), ArlogError> {
        self.require_writable("save_workspace_meta")?;
        meta.validate()?;
        let ws_dir = self.workspace_dir(&meta.workspace_id);
        validate_existing_safe_dir(&ws_dir, "relay workspace directory")?;
        let meta_path = self.workspace_meta_path(&meta.workspace_id);
        reject_symlink(&meta_path, "relay workspace meta.json")?;
        atomic_write_json(&meta_path, meta, "update relay workspace meta.json")
    }

    fn commit_snapshot(
        &self,
        workspace_id: &str,
        machine_id: &str,
        snapshot_seq: u64,
        previous_seq: Option<u64>,
        wire: &[u8],
        updated_meta: &RelayWorkspaceMeta,
    ) -> Result<(), ArlogError> {
        self.require_writable("commit_snapshot")?;
        validate_workspace_id(workspace_id)?;
        validate_machine_id(machine_id)?;
        updated_meta.validate()?;
        if updated_meta.workspace_id != workspace_id {
            return Err(ArlogError::InvalidInput {
                field: "workspace_id",
                reason: "updated_meta.workspace_id does not match target workspace_id",
            });
        }
        if wire.is_empty() || wire.len() > MAX_RELAY_SNAPSHOT_BYTES {
            return Err(ArlogError::PayloadLimitExceeded {
                size_bytes: wire.len(),
                max_bytes: MAX_RELAY_SNAPSHOT_BYTES,
            });
        }

        let ws_dir = self.workspace_dir(workspace_id);
        validate_existing_safe_dir(&ws_dir, "relay workspace directory")?;
        let snap_dir = self.snapshots_dir(workspace_id);
        ensure_safe_dir(&snap_dir)?;

        let new_snap_path = self.snapshot_path(workspace_id, machine_id, snapshot_seq);
        reject_symlink(&new_snap_path, "relay snapshot target file")?;
        let meta_path = self.workspace_meta_path(workspace_id);
        reject_symlink(&meta_path, "relay workspace meta.json")?;

        // Step 1: Atomically write & durably sync the new versioned snapshot file.
        // The previously committed `<machine_id>.<prev>.arlog` stays untouched until meta.json commits.
        atomic_write_bytes(&snap_dir, &new_snap_path, wire, "commit relay snapshot")?;

        // Step 2: Atomically commit updated meta.json pointing to `snapshot_seq`.
        // If Step 2 fails, remove the newly staged snapshot file best-effort so untracked disk does not leak.
        if let Err(err) =
            atomic_write_json(&meta_path, updated_meta, "commit relay workspace meta.json")
        {
            if previous_seq != Some(snapshot_seq) {
                let _ = fs::remove_file(&new_snap_path);
                let _ = sync_dir(&snap_dir);
            }
            return Err(err);
        }

        // Step 3: Best-effort cleanup of the superseded snapshot file + directory sync.
        if let Some(prev) = previous_seq
            && prev != snapshot_seq
        {
            let old_path = self.snapshot_path(workspace_id, machine_id, prev);
            let _ = fs::remove_file(&old_path);
            let _ = sync_dir(&snap_dir);
        }
        Ok(())
    }

    fn read_snapshot(
        &self,
        workspace_id: &str,
        machine_id: &str,
        snapshot_seq: u64,
        expected_blake3: &str,
    ) -> Result<Vec<u8>, ArlogError> {
        validate_workspace_id(workspace_id)?;
        validate_machine_id(machine_id)?;
        let ws_dir = self.workspace_dir(workspace_id);
        validate_existing_internal_dir(&ws_dir, workspace_id, Some(snapshot_seq))?;
        let snap_dir = self.snapshots_dir(workspace_id);
        validate_existing_internal_dir(&snap_dir, workspace_id, Some(snapshot_seq))?;

        let path = self.snapshot_path(workspace_id, machine_id, snapshot_seq);
        let Some(buf) = read_regular_file_bounded_no_symlink(
            &path,
            MAX_RELAY_SNAPSHOT_BYTES as u64,
            workspace_id,
            Some(snapshot_seq),
            "read relay snapshot file",
        )?
        else {
            return Err(ArlogError::CorruptLedger {
                branch: workspace_id.to_owned(),
                seq: Some(snapshot_seq),
                reason: format!(
                    "committed snapshot file missing for `{machine_id}` seq {snapshot_seq}"
                ),
            });
        };
        let actual = blake3::hash(&buf).to_hex().to_string();
        if actual != expected_blake3 {
            return Err(ArlogError::CorruptLedger {
                branch: workspace_id.to_owned(),
                seq: Some(snapshot_seq),
                reason: format!(
                    "relay snapshot BLAKE3 mismatch for `{machine_id}` seq {snapshot_seq}"
                ),
            });
        }
        Ok(buf)
    }
}

fn read_regular_file_bounded_no_symlink(
    path: &Path,
    max_bytes: u64,
    workspace_id: &str,
    seq: Option<u64>,
    context: &'static str,
) -> Result<Option<Vec<u8>>, ArlogError> {
    let lmeta = match fs::symlink_metadata(path) {
        Ok(md) => md,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(source) => return Err(ArlogError::Io { context, source }),
    };
    if lmeta.file_type().is_symlink() || !lmeta.file_type().is_file() {
        return Err(ArlogError::CorruptLedger {
            branch: workspace_id.to_owned(),
            seq,
            reason: "relay file path must be a regular non-symlink file".to_owned(),
        });
    }
    if lmeta.len() > max_bytes {
        return Err(ArlogError::CorruptLedger {
            branch: workspace_id.to_owned(),
            seq,
            reason: format!(
                "stored relay file size {} exceeds maximum bound of {max_bytes} bytes",
                lmeta.len()
            ),
        });
    }

    let file = File::open(path).map_err(|source| ArlogError::Io { context, source })?;
    let fmeta = file
        .metadata()
        .map_err(|source| ArlogError::Io { context, source })?;
    if !fmeta.is_file() {
        return Err(ArlogError::CorruptLedger {
            branch: workspace_id.to_owned(),
            seq,
            reason: "opened relay file is not a regular file".to_owned(),
        });
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if lmeta.dev() != fmeta.dev() || lmeta.ino() != fmeta.ino() {
            return Err(ArlogError::KeystoreSecurityViolation {
                reason: "relay file changed concurrently during open (possible symlink race)"
                    .to_owned(),
            });
        }
    }
    if fmeta.len() > max_bytes {
        return Err(ArlogError::CorruptLedger {
            branch: workspace_id.to_owned(),
            seq,
            reason: format!(
                "stored relay file size {} exceeds maximum bound of {max_bytes} bytes",
                fmeta.len()
            ),
        });
    }

    let mut buf = Vec::with_capacity(usize::try_from(fmeta.len()).unwrap_or(0));
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|source| ArlogError::Io { context, source })?;
    if (buf.len() as u64) > max_bytes {
        return Err(ArlogError::CorruptLedger {
            branch: workspace_id.to_owned(),
            seq,
            reason: format!(
                "stored relay file size {} exceeds maximum bound of {max_bytes} bytes",
                buf.len()
            ),
        });
    }
    Ok(Some(buf))
}

fn sweep_tmp_files_in_dir(dir: &Path) -> Result<(), ArlogError> {
    let mut removed_any = false;
    let entries = fs::read_dir(dir).map_err(|source| ArlogError::Io {
        context: "read relay dir during tmp sweep",
        source,
    })?;
    for entry_res in entries {
        let entry = entry_res.map_err(|source| ArlogError::Io {
            context: "iterate relay dir during tmp sweep",
            source,
        })?;
        let path = entry.path();
        let md = fs::symlink_metadata(&path).map_err(|source| ArlogError::Io {
            context: "stat relay tmp candidate",
            source,
        })?;
        if !md.file_type().is_file() {
            continue;
        }
        if let Some(name) = entry.file_name().to_str()
            && name.starts_with(".tmp")
            && fs::remove_file(&path).is_ok()
        {
            removed_any = true;
        }
    }
    if removed_any {
        sync_dir(dir)?;
    }
    Ok(())
}

fn reject_symlink(path: &Path, label: &'static str) -> Result<(), ArlogError> {
    match fs::symlink_metadata(path) {
        Ok(md) if md.file_type().is_symlink() => Err(ArlogError::KeystoreSecurityViolation {
            reason: format!("{label} must not be a symlink"),
        }),
        Ok(_) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(ArlogError::Io {
            context: "stat relay path",
            source,
        }),
    }
}

fn validate_existing_internal_dir(
    path: &Path,
    workspace_id: &str,
    seq: Option<u64>,
) -> Result<(), ArlogError> {
    let md = fs::symlink_metadata(path).map_err(|err| {
        if err.kind() == io::ErrorKind::NotFound {
            ArlogError::CorruptLedger {
                branch: workspace_id.to_owned(),
                seq,
                reason: "expected relay workspace storage directory is missing".to_owned(),
            }
        } else {
            ArlogError::Io {
                context: "stat relay internal directory",
                source: err,
            }
        }
    })?;
    if md.file_type().is_symlink() || !md.file_type().is_dir() {
        return Err(ArlogError::KeystoreSecurityViolation {
            reason: "relay internal storage directory must be a non-symlink directory".to_owned(),
        });
    }
    Ok(())
}

fn validate_existing_safe_dir(path: &Path, label: &'static str) -> Result<(), ArlogError> {
    let md = fs::symlink_metadata(path).map_err(|err| {
        if err.kind() == io::ErrorKind::NotFound {
            ArlogError::RelayNotFound {
                resource: format!("{label} `{}`", path.display()),
            }
        } else {
            ArlogError::Io {
                context: "stat relay directory",
                source: err,
            }
        }
    })?;
    if md.file_type().is_symlink() || !md.file_type().is_dir() {
        return Err(ArlogError::KeystoreSecurityViolation {
            reason: format!("{label} must be a non-symlink directory"),
        });
    }
    Ok(())
}

fn ensure_safe_dir(path: &Path) -> Result<(), ArlogError> {
    reject_symlink(path, "relay directory")?;
    if !path.exists() {
        fs::create_dir_all(path).map_err(|source| ArlogError::Io {
            context: "create relay directory",
            source,
        })?;
        if let Some(parent) = path.parent() {
            let _ = sync_dir(parent);
        }
    }
    let md = fs::symlink_metadata(path).map_err(|source| ArlogError::Io {
        context: "verify relay directory",
        source,
    })?;
    if md.file_type().is_symlink() || !md.file_type().is_dir() {
        return Err(ArlogError::KeystoreSecurityViolation {
            reason: "relay directory must be a non-symlink directory".to_owned(),
        });
    }
    Ok(())
}
