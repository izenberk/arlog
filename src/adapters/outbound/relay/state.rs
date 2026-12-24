use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use fs4::fs_std::FileExt;
use serde::{Deserialize, Serialize};

use crate::adapters::outbound::crypto::keystore::{
    atomic_write_owner_only, ensure_owner_only_dir_safe, read_owner_only_bounded,
    validate_existing_dir_safe, validate_keystore_outside_workspace,
};
use crate::core::domain::{
    LOCK_TIMEOUT_SECS, MAX_RELAY_CLIENT_ENTRIES, MAX_RELAY_CLIENT_STATE_BYTES,
    MAX_RELAY_MACHINES_PER_WORKSPACE, SCHEMA_VERSION_V1, validate_blake3_hex, validate_machine_id,
    validate_workspace_id,
};
use crate::error::ArlogError;

use super::url::parse_relay_url;

const RELAY_STATE_FILE: &str = "relay_state.json";
const RELAY_STATE_LOCK_FILE: &str = "relay_state.lock";
const INITIAL_LOCK_BACKOFF_MS: u64 = 2;
const MAX_LOCK_BACKOFF_MS: u64 = 50;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct RelayWorkspaceClientState {
    relay_url: String,
    workspace_id: String,
    #[serde(default)]
    admin_seq: u64,
    #[serde(default)]
    pushed_seq: BTreeMap<String, u64>,
    #[serde(default)]
    tracked_peers: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pushed_logical: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct RelayClientStateFile {
    schema_version: u16,
    #[serde(default)]
    entries: BTreeMap<String, RelayWorkspaceClientState>,
}

impl Default for RelayClientStateFile {
    fn default() -> Self {
        Self {
            schema_version: SCHEMA_VERSION_V1,
            entries: BTreeMap::new(),
        }
    }
}

impl RelayClientStateFile {
    fn validate(&self) -> Result<(), ArlogError> {
        if self.schema_version != SCHEMA_VERSION_V1 {
            return Err(ArlogError::UnsupportedSchemaVersion {
                found: self.schema_version,
                expected: SCHEMA_VERSION_V1,
            });
        }
        if self.entries.len() > MAX_RELAY_CLIENT_ENTRIES {
            return Err(ArlogError::PayloadLimitExceeded {
                size_bytes: self.entries.len(),
                max_bytes: MAX_RELAY_CLIENT_ENTRIES,
            });
        }
        for (key, entry) in &self.entries {
            let endpoint = parse_relay_url(&entry.relay_url)?;
            validate_workspace_id(&entry.workspace_id)?;
            let expected_key = state_entry_key(&endpoint.normalized_url, &entry.workspace_id);
            if *key != expected_key {
                return Err(ArlogError::InvalidInput {
                    field: "relay_state",
                    reason: "relay_state.json entry key does not match (relay_url, workspace_id)",
                });
            }
            if entry.pushed_seq.len() > MAX_RELAY_MACHINES_PER_WORKSPACE
                || entry.tracked_peers.len() > MAX_RELAY_MACHINES_PER_WORKSPACE
                || entry.pushed_logical.len() > MAX_RELAY_MACHINES_PER_WORKSPACE
            {
                return Err(ArlogError::MachineLimitExceeded {
                    max: MAX_RELAY_MACHINES_PER_WORKSPACE,
                });
            }
            for mid in entry.pushed_seq.keys() {
                validate_machine_id(mid)?;
            }
            for (mid, sha) in &entry.tracked_peers {
                validate_machine_id(mid)?;
                validate_blake3_hex("tracked_peer_blake3", sha)?;
            }
            for (mid, sha) in &entry.pushed_logical {
                validate_machine_id(mid)?;
                validate_blake3_hex("pushed_logical_blake3", sha)?;
            }
        }
        Ok(())
    }
}

struct OwnerOnlyLockGuard {
    file: File,
}

impl OwnerOnlyLockGuard {
    fn acquire(lock_path: &Path, exclusive: bool, timeout_secs: u64) -> Result<Self, ArlogError> {
        let pre_meta = match fs::symlink_metadata(lock_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                    return Err(ArlogError::KeystoreSecurityViolation {
                        reason: format!(
                            "relay state lock `{}` must be a regular non-symlink file",
                            lock_path.display()
                        ),
                    });
                }
                Some(meta)
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => None,
            Err(source) => {
                return Err(ArlogError::Io {
                    context: "stat relay state lock file",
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
            opts.custom_flags(0x20000); // O_NOFOLLOW
        }
        #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(0x8000); // O_NOFOLLOW (0o100000)
        }
        #[cfg(target_os = "macos")]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(0x0100); // O_NOFOLLOW
        }

        let file = opts.open(lock_path).map_err(|source| ArlogError::Io {
            context: "open relay state lock file",
            source,
        })?;

        let fmeta = file.metadata().map_err(|source| ArlogError::Io {
            context: "stat opened relay state lock file",
            source,
        })?;
        if !fmeta.is_file() {
            return Err(ArlogError::KeystoreSecurityViolation {
                reason: format!(
                    "relay state lock `{}` must be a regular file",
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
                        "relay state lock `{}` changed concurrently during open",
                        lock_path.display()
                    ),
                });
            }
            let mode = fmeta.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                file.set_permissions(fs::Permissions::from_mode(0o600))
                    .map_err(|source| ArlogError::Io {
                        context: "set 0600 permissions on relay state lock file",
                        source,
                    })?;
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
                context: "lock relay state lock file",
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

impl Drop for OwnerOnlyLockGuard {
    fn drop(&mut self) {
        let _ = FileExt::unlock(&self.file);
    }
}

/// Machine-local persistent store for relay monotonic counters (`snapshot_seq`, `admin_seq`)
/// and fetched peer digests, co-located in the external keystore outside `.arlog/`.
#[derive(Debug, Clone)]
pub struct RelayClientStateStore {
    keystore_root: PathBuf,
    workspace_root_canonical: PathBuf,
}

impl RelayClientStateStore {
    pub fn open(keystore_root: &Path, workspace_root: &Path) -> Result<Self, ArlogError> {
        let (canonical_ks, canonical_ws) =
            validate_keystore_outside_workspace(keystore_root, workspace_root)?;
        validate_existing_dir_safe(&canonical_ks, &canonical_ws)?;
        Ok(Self {
            keystore_root: canonical_ks,
            workspace_root_canonical: canonical_ws,
        })
    }

    pub fn state_path(&self) -> PathBuf {
        self.keystore_root.join(RELAY_STATE_FILE)
    }

    fn lock_path(&self) -> PathBuf {
        self.keystore_root.join(RELAY_STATE_LOCK_FILE)
    }

    pub fn admin_seq(&self, relay_url: &str, workspace_id: &str) -> Result<u64, ArlogError> {
        let endpoint = parse_relay_url(relay_url)?;
        validate_workspace_id(workspace_id)?;
        let state = self.load_shared_locked()?;
        let key = state_entry_key(&endpoint.normalized_url, workspace_id);
        Ok(state.entries.get(&key).map(|e| e.admin_seq).unwrap_or(0))
    }

    pub fn record_admin_seq(
        &self,
        relay_url: &str,
        workspace_id: &str,
        seq: u64,
    ) -> Result<(), ArlogError> {
        let endpoint = parse_relay_url(relay_url)?;
        validate_workspace_id(workspace_id)?;
        if seq == 0 {
            return Err(ArlogError::InvalidInput {
                field: "admin_seq",
                reason: "admin_seq must be >= 1",
            });
        }
        self.mutate_locked(|state| {
            let entry = get_or_insert_entry(state, &endpoint.normalized_url, workspace_id)?;
            entry.admin_seq = entry.admin_seq.max(seq);
            Ok(())
        })
    }

    pub fn pushed_snapshot_seq(
        &self,
        relay_url: &str,
        workspace_id: &str,
        machine_id: &str,
    ) -> Result<u64, ArlogError> {
        let endpoint = parse_relay_url(relay_url)?;
        validate_workspace_id(workspace_id)?;
        validate_machine_id(machine_id)?;
        let state = self.load_shared_locked()?;
        let key = state_entry_key(&endpoint.normalized_url, workspace_id);
        Ok(state
            .entries
            .get(&key)
            .and_then(|e| e.pushed_seq.get(machine_id).copied())
            .unwrap_or(0))
    }

    pub fn record_pushed_snapshot(
        &self,
        relay_url: &str,
        workspace_id: &str,
        machine_id: &str,
        seq: u64,
        blake3_hex: &str,
    ) -> Result<(), ArlogError> {
        let endpoint = parse_relay_url(relay_url)?;
        validate_workspace_id(workspace_id)?;
        validate_machine_id(machine_id)?;
        if seq == 0 {
            return Err(ArlogError::InvalidInput {
                field: "snapshot_seq",
                reason: "snapshot_seq must be >= 1",
            });
        }
        validate_blake3_hex("blake3_hex", blake3_hex)?;
        self.mutate_locked(|state| {
            let entry = get_or_insert_entry(state, &endpoint.normalized_url, workspace_id)?;
            if !entry.pushed_seq.contains_key(machine_id)
                && entry.pushed_seq.len() >= MAX_RELAY_MACHINES_PER_WORKSPACE
            {
                return Err(ArlogError::MachineLimitExceeded {
                    max: MAX_RELAY_MACHINES_PER_WORKSPACE,
                });
            }
            if !entry.tracked_peers.contains_key(machine_id)
                && entry.tracked_peers.len() >= MAX_RELAY_MACHINES_PER_WORKSPACE
            {
                return Err(ArlogError::MachineLimitExceeded {
                    max: MAX_RELAY_MACHINES_PER_WORKSPACE,
                });
            }
            let cur = entry.pushed_seq.entry(machine_id.to_owned()).or_insert(0);
            if seq >= *cur {
                *cur = seq;
                entry
                    .tracked_peers
                    .insert(machine_id.to_owned(), blake3_hex.to_owned());
            }
            Ok(())
        })
    }

    pub fn tracked_peers(
        &self,
        relay_url: &str,
        workspace_id: &str,
    ) -> Result<BTreeMap<String, String>, ArlogError> {
        let endpoint = parse_relay_url(relay_url)?;
        validate_workspace_id(workspace_id)?;
        let state = self.load_shared_locked()?;
        let key = state_entry_key(&endpoint.normalized_url, workspace_id);
        Ok(state
            .entries
            .get(&key)
            .map(|e| e.tracked_peers.clone())
            .unwrap_or_default())
    }

    pub fn record_tracked_peer(
        &self,
        relay_url: &str,
        workspace_id: &str,
        machine_id: &str,
        blake3_hex: &str,
    ) -> Result<(), ArlogError> {
        let endpoint = parse_relay_url(relay_url)?;
        validate_workspace_id(workspace_id)?;
        validate_machine_id(machine_id)?;
        validate_blake3_hex("blake3_hex", blake3_hex)?;
        self.mutate_locked(|state| {
            let entry = get_or_insert_entry(state, &endpoint.normalized_url, workspace_id)?;
            if !entry.tracked_peers.contains_key(machine_id)
                && entry.tracked_peers.len() >= MAX_RELAY_MACHINES_PER_WORKSPACE
            {
                return Err(ArlogError::MachineLimitExceeded {
                    max: MAX_RELAY_MACHINES_PER_WORKSPACE,
                });
            }
            entry
                .tracked_peers
                .insert(machine_id.to_owned(), blake3_hex.to_owned());
            Ok(())
        })
    }

    pub fn pushed_logical_digest(
        &self,
        relay_url: &str,
        workspace_id: &str,
        machine_id: &str,
    ) -> Result<Option<String>, ArlogError> {
        let endpoint = parse_relay_url(relay_url)?;
        validate_workspace_id(workspace_id)?;
        validate_machine_id(machine_id)?;
        let state = self.load_shared_locked()?;
        let key = state_entry_key(&endpoint.normalized_url, workspace_id);
        Ok(state
            .entries
            .get(&key)
            .and_then(|e| e.pushed_logical.get(machine_id).cloned()))
    }

    pub fn record_pushed_logical_digest(
        &self,
        relay_url: &str,
        workspace_id: &str,
        machine_id: &str,
        logical_blake3_hex: &str,
    ) -> Result<(), ArlogError> {
        let endpoint = parse_relay_url(relay_url)?;
        validate_workspace_id(workspace_id)?;
        validate_machine_id(machine_id)?;
        validate_blake3_hex("pushed_logical_blake3", logical_blake3_hex)?;
        self.mutate_locked(|state| {
            let entry = get_or_insert_entry(state, &endpoint.normalized_url, workspace_id)?;
            if !entry.pushed_logical.contains_key(machine_id)
                && entry.pushed_logical.len() >= MAX_RELAY_MACHINES_PER_WORKSPACE
            {
                return Err(ArlogError::MachineLimitExceeded {
                    max: MAX_RELAY_MACHINES_PER_WORKSPACE,
                });
            }
            entry
                .pushed_logical
                .insert(machine_id.to_owned(), logical_blake3_hex.to_owned());
            Ok(())
        })
    }

    fn load_shared_locked(&self) -> Result<RelayClientStateFile, ArlogError> {
        validate_existing_dir_safe(&self.keystore_root, &self.workspace_root_canonical)?;
        match fs::symlink_metadata(&self.keystore_root) {
            Ok(_) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                return Ok(RelayClientStateFile::default());
            }
            Err(source) => {
                return Err(ArlogError::Io {
                    context: "stat keystore directory for relay state",
                    source,
                });
            }
        }
        let _lock = OwnerOnlyLockGuard::acquire(&self.lock_path(), false, LOCK_TIMEOUT_SECS)?;
        self.load_unlocked()
    }

    fn load_unlocked(&self) -> Result<RelayClientStateFile, ArlogError> {
        validate_existing_dir_safe(&self.keystore_root, &self.workspace_root_canonical)?;
        let path = self.state_path();
        match fs::symlink_metadata(&path) {
            Ok(_) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                return Ok(RelayClientStateFile::default());
            }
            Err(source) => {
                return Err(ArlogError::Io {
                    context: "stat relay client state file",
                    source,
                });
            }
        }
        let raw = read_owner_only_bounded(
            &path,
            MAX_RELAY_CLIENT_STATE_BYTES,
            "read relay client state file",
        )?;
        let parsed: RelayClientStateFile =
            serde_json::from_slice(&raw).map_err(|source| ArlogError::Serialization {
                context: "parse relay client state file",
                source,
            })?;
        parsed.validate()?;
        Ok(parsed)
    }

    fn mutate_locked<F>(&self, f: F) -> Result<(), ArlogError>
    where
        F: FnOnce(&mut RelayClientStateFile) -> Result<(), ArlogError>,
    {
        ensure_owner_only_dir_safe(&self.keystore_root, &self.workspace_root_canonical)?;
        let _lock = OwnerOnlyLockGuard::acquire(&self.lock_path(), true, LOCK_TIMEOUT_SECS)?;

        let mut state = self.load_unlocked()?;
        f(&mut state)?;
        state.validate()?;
        let bytes =
            serde_json::to_vec_pretty(&state).map_err(|source| ArlogError::Serialization {
                context: "serialize relay client state file",
                source,
            })?;
        if (bytes.len() as u64) > MAX_RELAY_CLIENT_STATE_BYTES {
            return Err(ArlogError::PayloadLimitExceeded {
                size_bytes: bytes.len(),
                max_bytes: usize::try_from(MAX_RELAY_CLIENT_STATE_BYTES).unwrap_or(usize::MAX),
            });
        }
        atomic_write_owner_only(
            &self.keystore_root,
            &self.state_path(),
            &bytes,
            "write relay client state file",
        )
    }
}

fn state_entry_key(normalized_url: &str, workspace_id: &str) -> String {
    format!("{normalized_url}|{workspace_id}")
}

fn get_or_insert_entry<'a>(
    state: &'a mut RelayClientStateFile,
    normalized_url: &str,
    workspace_id: &str,
) -> Result<&'a mut RelayWorkspaceClientState, ArlogError> {
    let key = state_entry_key(normalized_url, workspace_id);
    if !state.entries.contains_key(&key) {
        if state.entries.len() >= MAX_RELAY_CLIENT_ENTRIES {
            return Err(ArlogError::PayloadLimitExceeded {
                size_bytes: state.entries.len().saturating_add(1),
                max_bytes: MAX_RELAY_CLIENT_ENTRIES,
            });
        }
        state.entries.insert(
            key.clone(),
            RelayWorkspaceClientState {
                relay_url: normalized_url.to_owned(),
                workspace_id: workspace_id.to_owned(),
                admin_seq: 0,
                pushed_seq: BTreeMap::new(),
                tracked_peers: BTreeMap::new(),
                pushed_logical: BTreeMap::new(),
            },
        );
    }
    state.entries.get_mut(&key).ok_or(ArlogError::InvalidInput {
        field: "relay_state",
        reason: "failed to locate relay state entry",
    })
}
