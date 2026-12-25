pub mod backward;
pub mod io;
pub mod lock;
pub mod recovery;
pub mod relay_store;
pub mod segments;
pub mod sessions;
pub mod sync;

pub use relay_store::FileRelayStore;

use std::fs::{self, OpenOptions};
use std::io::Read;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::adapters::outbound::filestore::backward::{
    read_event_backward, read_recent_backward_with_tip,
};
use crate::adapters::outbound::filestore::io::{
    MAX_METADATA_JSON_BYTES, MAX_STATE_JSON_BYTES, atomic_write_bytes, atomic_write_json,
    read_json_file_bounded, read_regular_file_bytes_bounded, sync_dir,
};
use crate::adapters::outbound::filestore::lock::FileLockGuard;
use crate::adapters::outbound::filestore::recovery::{
    META_FILE_NAME, STATE_FILE_NAME, prepare_unhalt_state, read_branch_for_audit_diagnosis,
    read_branch_for_audit_diagnosis_with_anomalies, read_branch_overlay,
    read_branch_snapshot_locked, read_full_chain, read_full_chain_strict,
    recover_and_reconcile_write,
};
use crate::adapters::outbound::filestore::segments::{
    append_line_with_rotation, segment_path_for_index,
};
use crate::core::domain::{
    BranchMeta, Config, DEFAULT_BRANCH, Event, GENESIS_HASH, LOCK_TIMEOUT_SECS,
    MAX_MACHINES_JSON_BYTES, MAX_SESSIONS_PER_UTC_DAY, MachineRegistry, SCHEMA_VERSION_V1,
    SessionState, TipCheckpoint, validate_branch_name, validate_identifier,
    validate_serialized_event_size, validate_session_id,
};
use crate::core::ports::{Clock, EventSigner, Hasher, LedgerStore, LedgerWriteTx, NoopEventSigner};
use crate::core::services::plan_session_rollover_with_signer;
use crate::error::ArlogError;

pub const ARLOG_DIR_NAME: &str = ".arlog";
pub use io::{
    MAX_METADATA_JSON_BYTES as MAX_CONFIG_JSON_BYTES, MAX_STATE_JSON_BYTES as MAX_STATE_BYTES,
};
pub use segments::{MAX_FORK_DEPTH, MAX_LINE_READ_BYTES, MAX_QUARANTINE_BYTES};

const LOCK_FILE_NAME: &str = "lock";
const HEAD_FILE_NAME: &str = "HEAD";
const CONFIG_FILE_NAME: &str = "config.json";
pub const MACHINES_FILE_NAME: &str = "machines.json";
const QUARANTINE_DIR_NAME: &str = "quarantine";
pub(crate) const SESSIONS_DIR_NAME: &str = "sessions";
pub(crate) const ARCHIVE_DIR_NAME: &str = "archive";
pub(crate) const BRANCHES_DIR_NAME: &str = "branches";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeadPointer {
    pub schema_version: u16,
    pub session_id: String,
    pub default_branch: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionRolloverResult {
    pub new_session_id: String,
    pub parent_session: String,
    pub source_branch: String,
    pub carried_tasks: usize,
    pub carried_gates: usize,
    pub carried_decisions: usize,
    pub carried_goal: bool,
    pub events_written: usize,
}

pub struct FileStore<H, C> {
    arlog_dir: PathBuf,
    hasher: H,
    clock: C,
    pinned_session: Option<String>,
}

impl<H: Hasher, C: Clock> FileStore<H, C> {
    pub fn new(workspace_root: impl AsRef<Path>, hasher: H, clock: C) -> Self {
        Self {
            arlog_dir: workspace_root.as_ref().join(ARLOG_DIR_NAME),
            hasher,
            clock,
            pinned_session: None,
        }
    }

    /// Creates a strictly read-only `FileStore` pinned to a specific historical or live
    /// `session_id` (resolving `.arlog/sessions/<ID>` first, then `.arlog/archive/<ID>`).
    /// All write/mutation methods on a pinned store fail closed with `ArlogError::ReadOnlyMode`.
    pub fn with_pinned_session(
        workspace_root: impl AsRef<Path>,
        hasher: H,
        clock: C,
        session_id: String,
    ) -> Result<Self, ArlogError> {
        validate_session_id(&session_id)?;
        Ok(Self {
            arlog_dir: workspace_root.as_ref().join(ARLOG_DIR_NAME),
            hasher,
            clock,
            pinned_session: Some(session_id),
        })
    }

    pub fn pinned_session(&self) -> Option<&str> {
        self.pinned_session.as_deref()
    }

    pub(crate) fn ensure_not_pinned(&self, action: &str) -> Result<(), ArlogError> {
        if self.pinned_session.is_some() {
            return Err(ArlogError::ReadOnlyMode {
                action: action.to_owned(),
            });
        }
        Ok(())
    }

    pub fn arlog_dir(&self) -> &Path {
        &self.arlog_dir
    }

    fn lock_path(&self) -> PathBuf {
        self.arlog_dir.join(LOCK_FILE_NAME)
    }

    pub(crate) fn head_path(&self) -> PathBuf {
        self.arlog_dir.join(HEAD_FILE_NAME)
    }

    fn config_path(&self) -> PathBuf {
        self.arlog_dir.join(CONFIG_FILE_NAME)
    }

    pub fn machines_path(&self) -> PathBuf {
        self.arlog_dir.join(MACHINES_FILE_NAME)
    }

    fn quarantine_dir(&self) -> PathBuf {
        self.arlog_dir.join(QUARANTINE_DIR_NAME)
    }

    pub(crate) fn branches_root(&self, session_id: &str) -> PathBuf {
        self.arlog_dir
            .join(SESSIONS_DIR_NAME)
            .join(session_id)
            .join(BRANCHES_DIR_NAME)
    }

    pub(crate) fn branch_dir(&self, session_id: &str, branch: &str) -> PathBuf {
        self.branches_root(session_id).join(branch)
    }

    fn verify_active_branch_dir(
        &self,
        session_id: &str,
        branch: &str,
    ) -> Result<(PathBuf, PathBuf), ArlogError> {
        let sessions_root = self.arlog_dir.join(SESSIONS_DIR_NAME);
        let _ = sessions::verify_dir_not_symlink(&sessions_root, branch, ".arlog/sessions")?;
        let session_dir = sessions_root.join(session_id);
        let _ = sessions::verify_dir_not_symlink(&session_dir, branch, "active session directory")?;
        let branches_root = session_dir.join(BRANCHES_DIR_NAME);
        let _ =
            sessions::verify_dir_not_symlink(&branches_root, branch, "active branches directory")?;
        let branch_dir = branches_root.join(branch);
        if !sessions::verify_dir_not_symlink(&branch_dir, branch, "branch directory")? {
            return Err(ArlogError::BranchNotFound {
                branch: branch.to_owned(),
            });
        }
        Ok((branches_root, branch_dir))
    }

    fn read_config_hint_with_bytes(&self) -> Option<(Vec<u8>, Config)> {
        let bytes = read_regular_file_bytes_bounded(
            &self.config_path(),
            MAX_METADATA_JSON_BYTES,
            "read workspace config hint",
        )
        .ok()?;
        let cfg: Config = serde_json::from_slice(&bytes).ok()?;
        cfg.validate().ok()?;
        Some((bytes, cfg))
    }

    fn lock_timeout_hint(&self) -> u64 {
        self.read_config_hint_with_bytes()
            .map(|(_, cfg)| cfg.lock_timeout_secs)
            .unwrap_or(LOCK_TIMEOUT_SECS)
    }

    fn lock_and_load_head_with_timeout(
        &self,
        exclusive: bool,
        timeout_secs: u64,
    ) -> Result<(FileLockGuard, HeadPointer), ArlogError> {
        if exclusive {
            self.ensure_not_pinned("acquire exclusive workspace lock")?;
        }
        if !self.head_path().is_file() {
            return Err(ArlogError::NotInitialized);
        }
        let guard = if exclusive {
            FileLockGuard::acquire_exclusive(&self.lock_path(), timeout_secs)?
        } else {
            FileLockGuard::acquire_shared(&self.lock_path(), timeout_secs)?
        };
        if !self.head_path().is_file() {
            return Err(ArlogError::NotInitialized);
        }

        let head: HeadPointer = read_json_file_bounded(
            &self.head_path(),
            MAX_METADATA_JSON_BYTES,
            "read HEAD pointer",
        )?;
        if head.schema_version != SCHEMA_VERSION_V1 {
            return Err(ArlogError::UnsupportedSchemaVersion {
                found: head.schema_version,
                expected: SCHEMA_VERSION_V1,
            });
        }
        validate_session_id(&head.session_id)?;
        validate_branch_name(&head.default_branch)?;
        Ok((guard, head))
    }

    pub(crate) fn lock_and_load_head(
        &self,
        exclusive: bool,
    ) -> Result<(FileLockGuard, HeadPointer), ArlogError> {
        let timeout_secs = self.lock_timeout_hint();
        self.lock_and_load_head_with_timeout(exclusive, timeout_secs)
    }

    pub(crate) fn lock_and_load_workspace(
        &self,
        exclusive: bool,
    ) -> Result<(FileLockGuard, HeadPointer, Config), ArlogError> {
        let hint = self.read_config_hint_with_bytes();
        let timeout_secs = hint
            .as_ref()
            .map(|(_, cfg)| cfg.lock_timeout_secs)
            .unwrap_or(LOCK_TIMEOUT_SECS);
        let (guard, head) = self.lock_and_load_head_with_timeout(exclusive, timeout_secs)?;
        let locked_bytes = read_regular_file_bytes_bounded(
            &self.config_path(),
            MAX_METADATA_JSON_BYTES,
            "read workspace config",
        )?;
        let config = match hint {
            Some((hint_bytes, hint_cfg)) if hint_bytes == locked_bytes => hint_cfg,
            _ => {
                let parsed: Config = serde_json::from_slice(&locked_bytes).map_err(|source| {
                    ArlogError::Serialization {
                        context: "read workspace config",
                        source,
                    }
                })?;
                parsed.validate()?;
                parsed
            }
        };
        Ok((guard, head, config))
    }

    pub fn load_config(&self) -> Result<Config, ArlogError> {
        let (_guard, _, config) = self.lock_and_load_workspace(false)?;
        Ok(config)
    }

    pub fn save_config(&self, config: &Config) -> Result<(), ArlogError> {
        self.ensure_not_pinned("save workspace config")?;
        config.validate()?;
        let (_guard, _) = self.lock_and_load_head(true)?;
        atomic_write_json(&self.config_path(), config, "save workspace config")
    }

    pub fn acquire_workspace_lock(&self, exclusive: bool) -> Result<FileLockGuard, ArlogError> {
        if exclusive {
            self.ensure_not_pinned("acquire exclusive workspace lock")?;
        }
        if !self.head_path().is_file() {
            return Err(ArlogError::NotInitialized);
        }
        let timeout_secs = self.lock_timeout_hint();
        let guard = if exclusive {
            FileLockGuard::acquire_exclusive(&self.lock_path(), timeout_secs)?
        } else {
            FileLockGuard::acquire_shared(&self.lock_path(), timeout_secs)?
        };
        if !self.head_path().is_file() {
            return Err(ArlogError::NotInitialized);
        }
        Ok(guard)
    }

    /// Atomically reads, mutates, validates, and writes `.arlog/config.json`
    /// under a single exclusive `.arlog/lock` acquisition.
    pub fn update_config<F, R>(&self, f: F) -> Result<R, ArlogError>
    where
        F: FnOnce(&mut Config) -> Result<R, ArlogError>,
    {
        self.ensure_not_pinned("update workspace config")?;
        let (_guard, _, mut config) = self.lock_and_load_workspace(true)?;
        let out = f(&mut config)?;
        config.validate()?;
        atomic_write_json(&self.config_path(), &config, "save workspace config")?;
        Ok(out)
    }

    /// Atomically reads, mutates, validates, writes `.arlog/config.json`, and runs
    /// `post_write` (such as policy auto-sealing) while holding a single exclusive
    /// `.arlog/lock`. `mutate` receives the exact locked `prior_bytes` so callers can
    /// verify the pre-existing policy seal under the exclusive lock before mutating.
    /// If `post_write` fails, atomically restores `prior_bytes` before releasing the lock.
    pub fn update_config_with_post_hook<F, P, R, POut>(
        &self,
        mutate: F,
        post_write: P,
    ) -> Result<(R, POut), ArlogError>
    where
        F: FnOnce(&[u8], &mut Config) -> Result<R, ArlogError>,
        P: FnOnce(&[u8]) -> Result<POut, ArlogError>,
    {
        self.update_config_with_pre_and_post_hooks(|_| Ok(()), mutate, post_write)
    }

    /// Variant of [`Self::update_config_with_post_hook`] that runs `pre_parse_check` on the
    /// raw locked `prior_bytes` *before* parsing or validating JSON (so tampered/corrupt
    /// `.arlog/config.json` fails closed with `ConfigSealMismatch` rather than a parse error).
    pub fn update_config_with_pre_and_post_hooks<Pre, F, P, R, POut>(
        &self,
        pre_parse_check: Pre,
        mutate: F,
        post_write: P,
    ) -> Result<(R, POut), ArlogError>
    where
        Pre: FnOnce(&[u8]) -> Result<(), ArlogError>,
        F: FnOnce(&[u8], &mut Config) -> Result<R, ArlogError>,
        P: FnOnce(&[u8]) -> Result<POut, ArlogError>,
    {
        self.ensure_not_pinned("update workspace config")?;
        let (_guard, _) = self.lock_and_load_head(true)?;
        let config_path = self.config_path();
        let prior_bytes = read_regular_config_bytes_bounded(&config_path)?;
        pre_parse_check(&prior_bytes)?;
        let mut config: Config =
            serde_json::from_slice(&prior_bytes).map_err(|source| ArlogError::Serialization {
                context: "read workspace config",
                source,
            })?;
        config.validate()?;

        let out = mutate(&prior_bytes, &mut config)?;
        config.validate()?;

        let new_bytes =
            serde_json::to_vec_pretty(&config).map_err(|source| ArlogError::Serialization {
                context: "save workspace config",
                source,
            })?;
        if (new_bytes.len() as u64) > MAX_METADATA_JSON_BYTES {
            return Err(ArlogError::PayloadLimitExceeded {
                size_bytes: new_bytes.len(),
                max_bytes: usize::try_from(MAX_METADATA_JSON_BYTES).unwrap_or(usize::MAX),
            });
        }

        atomic_write_bytes(
            self.arlog_dir(),
            &config_path,
            &new_bytes,
            "save workspace config",
        )?;

        match post_write(&new_bytes) {
            Ok(post_out) => Ok((out, post_out)),
            Err(post_err) => {
                if let Err(rb_err) = atomic_write_bytes(
                    self.arlog_dir(),
                    &config_path,
                    &prior_bytes,
                    "rollback workspace config",
                ) {
                    return Err(ArlogError::ConfigSealMismatch {
                        reason: format!(
                            "{post_err}; additionally failed to restore previous .arlog/config.json: {rb_err}"
                        ),
                    });
                }
                Err(post_err)
            }
        }
    }

    pub(crate) fn read_machine_registry_unlocked(
        &self,
    ) -> Result<Option<MachineRegistry>, ArlogError> {
        let path = self.machines_path();
        match fs::symlink_metadata(&path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                    return Err(ArlogError::InvalidInput {
                        field: "machines.json",
                        reason: "workspace machine registry must be a regular non-symlink file",
                    });
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(source) => {
                return Err(ArlogError::Io {
                    context: "stat workspace machine registry",
                    source,
                });
            }
        }
        let reg: MachineRegistry = read_json_file_bounded(
            &path,
            MAX_MACHINES_JSON_BYTES,
            "read workspace machine registry",
        )?;
        reg.validate()?;
        Ok(Some(reg))
    }

    pub fn load_machine_registry(&self) -> Result<Option<MachineRegistry>, ArlogError> {
        let (_guard, _) = self.lock_and_load_head(false)?;
        self.read_machine_registry_unlocked()
    }

    pub fn save_machine_registry(&self, registry: &MachineRegistry) -> Result<(), ArlogError> {
        self.ensure_not_pinned("save workspace machine registry")?;
        registry.validate()?;
        let (_guard, _) = self.lock_and_load_head(true)?;
        atomic_write_json(
            &self.machines_path(),
            registry,
            "save workspace machine registry",
        )
    }

    pub fn update_machine_registry<F, R>(&self, f: F) -> Result<R, ArlogError>
    where
        F: FnOnce(Option<MachineRegistry>) -> Result<(MachineRegistry, R), ArlogError>,
    {
        self.ensure_not_pinned("update workspace machine registry")?;
        let (_guard, _) = self.lock_and_load_head(true)?;
        let path = self.machines_path();
        let current = match fs::symlink_metadata(&path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                    return Err(ArlogError::InvalidInput {
                        field: "machines.json",
                        reason: "workspace machine registry must be a regular non-symlink file",
                    });
                }
                let reg: MachineRegistry = read_json_file_bounded(
                    &path,
                    MAX_MACHINES_JSON_BYTES,
                    "read workspace machine registry",
                )?;
                reg.validate()?;
                Some(reg)
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
            Err(source) => {
                return Err(ArlogError::Io {
                    context: "stat workspace machine registry",
                    source,
                });
            }
        };
        let (updated, out) = f(current)?;
        updated.validate()?;
        atomic_write_json(&path, &updated, "save workspace machine registry")?;
        Ok(out)
    }

    pub fn init_with_config(&self, config: &Config) -> Result<(), ArlogError> {
        self.init_with_config_and_post_hook(config, |_| Ok(()))
    }

    /// Initializes `.arlog/` with `config` and runs `post_write(&serialized_config_bytes)`
    /// while holding the same contiguous exclusive `.arlog/lock`.
    pub fn init_with_config_and_post_hook<P, POut>(
        &self,
        config: &Config,
        post_write: P,
    ) -> Result<POut, ArlogError>
    where
        P: FnOnce(&[u8]) -> Result<POut, ArlogError>,
    {
        self.ensure_not_pinned("initialize workspace")?;
        config.validate()?;
        if self.head_path().is_file() {
            return Err(ArlogError::AlreadyInitialized);
        }

        fs::create_dir_all(&self.arlog_dir).map_err(|source| ArlogError::Io {
            context: "create .arlog directory",
            source,
        })?;

        let _guard = FileLockGuard::acquire_exclusive(&self.lock_path(), config.lock_timeout_secs)?;

        if self.head_path().is_file() {
            return Err(ArlogError::AlreadyInitialized);
        }

        let session_id = self.derive_initial_session_id();
        validate_session_id(&session_id)?;
        let main_dir = self.branch_dir(&session_id, DEFAULT_BRANCH);
        fs::create_dir_all(self.quarantine_dir()).map_err(|source| ArlogError::Io {
            context: "create quarantine directory",
            source,
        })?;
        fs::create_dir_all(&main_dir).map_err(|source| ArlogError::Io {
            context: "create main branch directory",
            source,
        })?;

        let meta = BranchMeta {
            session_id: session_id.clone(),
            parent_session: None,
            branch: DEFAULT_BRANCH.to_owned(),
            parent_branch: None,
            fork_seq: None,
            anchor_hash: GENESIS_HASH.to_owned(),
            relocated_from_branch: None,
            relocated_through_seq: None,
        };
        let mut state = SessionState::new_root(session_id.clone(), DEFAULT_BRANCH);
        state.tip_checkpoint = Some(TipCheckpoint {
            segment_index: 1,
            byte_offset: 0,
            tip_seq: 0,
            tip_hash: GENESIS_HASH.to_owned(),
        });

        atomic_write_json(&main_dir.join(META_FILE_NAME), &meta, "write main meta")?;
        atomic_write_json(&main_dir.join(STATE_FILE_NAME), &state, "write main state")?;
        let seg = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(segment_path_for_index(&main_dir, 1))
            .map_err(|source| ArlogError::Io {
                context: "create main events.jsonl",
                source,
            })?;
        seg.sync_all().map_err(|source| ArlogError::Io {
            context: "sync main events.jsonl",
            source,
        })?;
        sync_dir(&main_dir)?;

        let config_bytes =
            serde_json::to_vec_pretty(config).map_err(|source| ArlogError::Serialization {
                context: "write workspace config",
                source,
            })?;
        atomic_write_bytes(
            self.arlog_dir(),
            &self.config_path(),
            &config_bytes,
            "write workspace config",
        )?;
        let head = HeadPointer {
            schema_version: SCHEMA_VERSION_V1,
            session_id,
            default_branch: DEFAULT_BRANCH.to_owned(),
        };
        atomic_write_json(&self.head_path(), &head, "write HEAD pointer")?;
        post_write(&config_bytes)
    }

    /// Creates a new genesis-anchored session (`YYYY-MM-DD-NNN`) with `parent_session`
    /// metadata and optional event-seeded carryover, swapping `.arlog/HEAD` atomically
    /// under exclusive workspace lock.
    pub fn rollover_session(
        &self,
        source_branch: &str,
        carry_open: bool,
        actor: &str,
    ) -> Result<SessionRolloverResult, ArlogError> {
        self.rollover_session_with_signer(source_branch, carry_open, actor, &NoopEventSigner)
    }

    pub fn rollover_session_with_signer<A: EventSigner>(
        &self,
        source_branch: &str,
        carry_open: bool,
        actor: &str,
        signer: &A,
    ) -> Result<SessionRolloverResult, ArlogError> {
        self.ensure_not_pinned("rollover session")?;
        signer.check_ready()?;
        validate_branch_name(source_branch)?;
        validate_identifier("actor", actor)?;
        let (_guard, head, config) = self.lock_and_load_workspace(true)?;

        let (source_branches_root, source_dir) =
            self.verify_active_branch_dir(&head.session_id, source_branch)?;

        let source_state = read_branch_overlay(&source_dir, &self.hasher)?;
        if source_state.halted {
            return Err(ArlogError::BranchHalted {
                branch: source_state.branch,
                reason: source_state
                    .halt_reason
                    .unwrap_or_else(|| "branch is halted".to_owned()),
            });
        }
        let source_events = if carry_open {
            read_full_chain(&source_branches_root, source_branch, &self.hasher)?
        } else {
            Vec::new()
        };

        let new_session_id = self.allocate_next_session_id(&head.session_id)?;
        let mut plan = plan_session_rollover_with_signer(
            &source_state,
            &source_events,
            &new_session_id,
            carry_open,
            actor,
            &self.clock,
            &self.hasher,
            signer,
        )?;

        let sessions_root = self.arlog_dir.join(SESSIONS_DIR_NAME);
        let new_session_dir = sessions_root.join(&new_session_id);
        fs::create_dir(&new_session_dir).map_err(|source| ArlogError::Io {
            context: "create rolled session directory",
            source,
        })?;

        let write_result = (|| -> Result<(), ArlogError> {
            let branches_root = new_session_dir.join(BRANCHES_DIR_NAME);
            let main_dir = branches_root.join(DEFAULT_BRANCH);
            fs::create_dir_all(&main_dir).map_err(|source| ArlogError::Io {
                context: "create rolled main branch directory",
                source,
            })?;

            let meta = BranchMeta {
                session_id: new_session_id.clone(),
                parent_session: Some(head.session_id.clone()),
                branch: DEFAULT_BRANCH.to_owned(),
                parent_branch: None,
                fork_seq: None,
                anchor_hash: GENESIS_HASH.to_owned(),
                relocated_from_branch: None,
                relocated_through_seq: None,
            };
            atomic_write_json(&main_dir.join(META_FILE_NAME), &meta, "write rolled meta")?;
            let seg = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(segment_path_for_index(&main_dir, 1))
                .map_err(|source| ArlogError::Io {
                    context: "create rolled events.jsonl",
                    source,
                })?;
            seg.sync_all().map_err(|source| ArlogError::Io {
                context: "sync rolled events.jsonl",
                source,
            })?;

            let mut last_tip_cp = TipCheckpoint {
                segment_index: 1,
                byte_offset: 0,
                tip_seq: 0,
                tip_hash: GENESIS_HASH.to_owned(),
            };
            for (ev, serialized) in &plan.events {
                let loc =
                    append_line_with_rotation(&main_dir, serialized, config.log_rotation_bytes)?;
                last_tip_cp = TipCheckpoint {
                    segment_index: loc.segment_index,
                    byte_offset: loc.end_byte_offset,
                    tip_seq: ev.seq,
                    tip_hash: ev.hash.clone(),
                };
            }

            plan.final_state.tip_checkpoint = Some(last_tip_cp);
            atomic_write_json(
                &main_dir.join(STATE_FILE_NAME),
                &plan.final_state,
                "write rolled state",
            )?;
            sync_dir(&main_dir)?;
            sync_dir(&branches_root)?;
            sync_dir(&new_session_dir)?;
            sync_dir(&sessions_root)?;

            let new_head = HeadPointer {
                schema_version: SCHEMA_VERSION_V1,
                session_id: new_session_id.clone(),
                default_branch: DEFAULT_BRANCH.to_owned(),
            };
            atomic_write_json(&self.head_path(), &new_head, "swap HEAD pointer")
        })();

        if write_result.is_err() {
            let _ = fs::remove_dir_all(&new_session_dir);
        }
        write_result?;

        Ok(SessionRolloverResult {
            new_session_id,
            parent_session: head.session_id,
            source_branch: source_branch.to_owned(),
            carried_tasks: plan.carried_tasks,
            carried_gates: plan.carried_gates,
            carried_decisions: plan.carried_decisions,
            carried_goal: plan.carried_goal,
            events_written: plan.events.len(),
        })
    }

    fn allocate_next_session_id(&self, active_session_id: &str) -> Result<String, ArlogError> {
        let ts = self.clock.utc_rfc3339();
        let date_prefix = ts.get(..10).unwrap_or("session");
        let prefix = format!("{date_prefix}-");

        let mut max_num: u16 = 0;
        let parse_suffix = |name: &str| -> Option<u16> {
            let rest = name.strip_prefix(&prefix)?;
            if rest.len() != 3 || !rest.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            rest.parse::<u16>().ok()
        };

        if let Some(n) = parse_suffix(active_session_id) {
            max_num = max_num.max(n);
        }

        let mut entries_scanned: usize = 0;
        for scan_root in [
            self.arlog_dir.join(SESSIONS_DIR_NAME),
            self.arlog_dir.join(ARCHIVE_DIR_NAME),
        ] {
            if sessions::verify_dir_not_symlink(
                &scan_root,
                DEFAULT_BRANCH,
                "session allocation directory",
            )? {
                for entry in fs::read_dir(&scan_root).map_err(|source| ArlogError::Io {
                    context: "scan sessions directory",
                    source,
                })? {
                    let entry = entry.map_err(|source| ArlogError::Io {
                        context: "read session entry",
                        source,
                    })?;
                    entries_scanned = entries_scanned.saturating_add(1);
                    if entries_scanned > crate::core::domain::MAX_SCAN_SESSIONS {
                        return Err(ArlogError::SessionLimitExceeded {
                            count: entries_scanned,
                            max: crate::core::domain::MAX_SCAN_SESSIONS,
                        });
                    }
                    let ftype = entry.file_type().map_err(|source| ArlogError::Io {
                        context: "stat session entry",
                        source,
                    })?;
                    if ftype.is_symlink() {
                        return Err(ArlogError::CorruptLedger {
                            branch: DEFAULT_BRANCH.to_owned(),
                            seq: None,
                            reason: format!("symlink detected inside {}", scan_root.display()),
                        });
                    }
                    if let Some(name) = entry.file_name().to_str()
                        && let Some(n) = parse_suffix(name)
                    {
                        max_num = max_num.max(n);
                    }
                }
            }
        }

        let next_num = max_num.saturating_add(1);
        if next_num > MAX_SESSIONS_PER_UTC_DAY {
            return Err(ArlogError::InvalidInput {
                field: "session_id",
                reason: "exceeded maximum of 999 sessions for current UTC date",
            });
        }
        let candidate = format!("{date_prefix}-{next_num:03}");
        validate_session_id(&candidate)?;
        Ok(candidate)
    }

    pub fn write_session_markdown(
        &self,
        branch: &str,
        markdown: &str,
    ) -> Result<PathBuf, ArlogError> {
        self.ensure_not_pinned("write session.md")?;
        validate_branch_name(branch)?;
        let (_guard, head) = self.lock_and_load_head(false)?;
        let (_branches_root, branch_dir) =
            self.verify_active_branch_dir(&head.session_id, branch)?;
        let target = branch_dir.join("session.md");
        atomic_write_bytes(
            &branch_dir,
            &target,
            markdown.as_bytes(),
            "write session.md",
        )?;
        Ok(target)
    }

    /// Reads at most the first 1,024 bytes of a regular-file `session.md` in `branch`
    /// and extracts its recorded `Last Seq` header, ignoring missing files and symlinks.
    pub fn session_markdown_last_seq(&self, branch: &str) -> Result<Option<u64>, ArlogError> {
        const MAX_SESSION_MD_HEADER_READ_BYTES: u64 = 1_024;
        const LAST_SEQ_PREFIX: &str = "- **Last Seq:** `";

        validate_branch_name(branch)?;
        let (_guard, head) = self.lock_and_load_head(false)?;
        let (_sid, _loc, branches_root) = self.resolve_read_target_unlocked(&head)?;
        let branch_dir = branches_root.join(branch);
        if !sessions::verify_dir_not_symlink(&branch_dir, branch, "branch directory")? {
            return Ok(None);
        }
        let target = branch_dir.join("session.md");
        let meta = match fs::symlink_metadata(&target) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Ok(None),
        };
        if !meta.file_type().is_file() {
            return Ok(None);
        }

        let Ok(file) = fs::File::open(&target) else {
            return Ok(None);
        };
        if !file.metadata().is_ok_and(|m| m.is_file()) {
            return Ok(None);
        }
        let mut buf = Vec::with_capacity(MAX_SESSION_MD_HEADER_READ_BYTES as usize);
        if std::io::Read::read_to_end(
            &mut std::io::Read::take(file, MAX_SESSION_MD_HEADER_READ_BYTES),
            &mut buf,
        )
        .is_err()
        {
            return Ok(None);
        }

        let header = String::from_utf8_lossy(&buf);
        for line in header.lines() {
            if let Some(rest) = line.strip_prefix(LAST_SEQ_PREFIX)
                && let Some(num_str) = rest.split('`').next()
                && let Ok(seq) = num_str.parse::<u64>()
            {
                return Ok(Some(seq));
            }
        }
        Ok(Some(0))
    }

    fn derive_initial_session_id(&self) -> String {
        let ts = self.clock.utc_rfc3339();
        let date_prefix = ts.get(..10).unwrap_or("session");
        format!("{date_prefix}-001")
    }
}

pub struct FileWriteTx<'a, H, C> {
    store: &'a FileStore<H, C>,
    session_id: String,
    branch: String,
    branch_dir: PathBuf,
    config: Config,
    tip_checkpoint: TipCheckpoint,
}

impl<H: Hasher, C: Clock> LedgerWriteTx for FileWriteTx<'_, H, C> {
    fn session_id(&self) -> &str {
        &self.session_id
    }

    fn branch(&self) -> &str {
        &self.branch
    }

    fn load_state(&mut self) -> Result<SessionState, ArlogError> {
        read_json_file_bounded(
            &self.branch_dir.join(STATE_FILE_NAME),
            MAX_STATE_JSON_BYTES,
            "read branch state",
        )
    }

    fn read_event(&mut self, seq: u64) -> Result<Option<Event>, ArlogError> {
        read_event_backward(
            &self.store.branches_root(&self.session_id),
            &self.branch,
            seq,
            &self.store.hasher,
        )
    }

    fn append_event(&mut self, event: &Event, serialized_line: &[u8]) -> Result<(), ArlogError> {
        event.validate_envelope()?;
        if event.branch != self.branch || event.session != self.session_id {
            return Err(ArlogError::InvalidInput {
                field: "event",
                reason: "event session or branch does not match active write transaction",
            });
        }
        let expected_seq =
            self.tip_checkpoint
                .tip_seq
                .checked_add(1)
                .ok_or(ArlogError::InvalidInput {
                    field: "seq",
                    reason: "branch sequence number overflow",
                })?;
        if event.seq != expected_seq {
            return Err(ArlogError::InvalidInput {
                field: "seq",
                reason: "event seq must equal branch tip seq + 1",
            });
        }
        if event.prev_hash != self.tip_checkpoint.tip_hash {
            return Err(ArlogError::HashChainMismatch {
                branch: self.branch.clone(),
                seq: event.seq,
                expected: self.tip_checkpoint.tip_hash.clone(),
                found: event.prev_hash.clone(),
            });
        }
        if !self.store.hasher.verify_event_hash(event)? {
            let expected = self.store.hasher.compute_event_hash(event)?;
            return Err(ArlogError::HashChainMismatch {
                branch: self.branch.clone(),
                seq: event.seq,
                expected,
                found: event.hash.clone(),
            });
        }

        validate_serialized_event_size(serialized_line)?;
        let decoded: Event = serde_json::from_slice(serialized_line).map_err(|source| {
            ArlogError::Serialization {
                context: "verify serialized event line",
                source,
            }
        })?;
        if decoded != *event {
            return Err(ArlogError::InvalidInput {
                field: "serialized_line",
                reason: "serialized bytes do not match event struct",
            });
        }

        let loc = append_line_with_rotation(
            &self.branch_dir,
            serialized_line,
            self.config.log_rotation_bytes,
        )?;
        self.tip_checkpoint = TipCheckpoint {
            segment_index: loc.segment_index,
            byte_offset: loc.end_byte_offset,
            tip_seq: event.seq,
            tip_hash: event.hash.clone(),
        };
        Ok(())
    }

    fn save_state(&mut self, state: &SessionState) -> Result<(), ArlogError> {
        let mut to_persist = state.clone();
        if to_persist.last_seq == self.tip_checkpoint.tip_seq
            && to_persist.last_hash == self.tip_checkpoint.tip_hash
        {
            to_persist.tip_checkpoint = Some(self.tip_checkpoint.clone());
        } else {
            to_persist.tip_checkpoint = None;
        }
        atomic_write_json(
            &self.branch_dir.join(STATE_FILE_NAME),
            &to_persist,
            "save branch state",
        )
    }

    fn create_fork(
        &mut self,
        meta: &BranchMeta,
        initial_state: &SessionState,
    ) -> Result<(), ArlogError> {
        validate_branch_name(&meta.branch)?;
        validate_session_id(&meta.session_id)?;
        validate_identifier("anchor_hash", &meta.anchor_hash)?;
        if meta.session_id != self.session_id {
            return Err(ArlogError::InvalidInput {
                field: "session_id",
                reason: "fork must belong to the active session",
            });
        }
        let (parent_branch, fork_seq) = match (&meta.parent_branch, meta.fork_seq) {
            (Some(parent), Some(seq)) if seq >= 1 => (parent.as_str(), seq),
            _ => {
                return Err(ArlogError::InvalidInput {
                    field: "fork_seq",
                    reason: "fork metadata must specify parent_branch and fork_seq >= 1",
                });
            }
        };
        validate_branch_name(parent_branch)?;

        if initial_state.branch != meta.branch
            || initial_state.session_id != meta.session_id
            || initial_state.last_seq != fork_seq
            || initial_state.last_hash != meta.anchor_hash
            || initial_state.anchor_hash != meta.anchor_hash
        {
            return Err(ArlogError::InvalidInput {
                field: "initial_state",
                reason: "fork initial_state does not match fork metadata",
            });
        }

        let branches_root = self.store.branches_root(&self.session_id);
        let anchor_ev =
            read_event_backward(&branches_root, parent_branch, fork_seq, &self.store.hasher)?
                .ok_or_else(|| ArlogError::EventNotFound {
                    branch: parent_branch.to_owned(),
                    seq: fork_seq,
                })?;
        if anchor_ev.hash != meta.anchor_hash {
            return Err(ArlogError::HashChainMismatch {
                branch: meta.branch.clone(),
                seq: fork_seq,
                expected: anchor_ev.hash.clone(),
                found: meta.anchor_hash.clone(),
            });
        }

        let new_dir = branches_root.join(&meta.branch);
        if new_dir.exists() {
            return Err(ArlogError::BranchAlreadyExists {
                branch: meta.branch.clone(),
            });
        }

        fs::create_dir(&new_dir).map_err(|source| ArlogError::Io {
            context: "create forked branch directory",
            source,
        })?;

        let mut persisted_state = initial_state.clone();
        persisted_state.tip_checkpoint = Some(TipCheckpoint {
            segment_index: 1,
            byte_offset: 0,
            tip_seq: fork_seq,
            tip_hash: meta.anchor_hash.clone(),
        });

        let write_result = (|| {
            atomic_write_json(&new_dir.join(META_FILE_NAME), meta, "write fork meta")?;
            atomic_write_json(
                &new_dir.join(STATE_FILE_NAME),
                &persisted_state,
                "write fork state",
            )?;
            let seg = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(segment_path_for_index(&new_dir, 1))
                .map_err(|source| ArlogError::Io {
                    context: "create initial fork segment",
                    source,
                })?;
            seg.sync_all().map_err(|source| ArlogError::Io {
                context: "sync initial fork segment",
                source,
            })?;
            sync_dir(&new_dir)?;
            sync_dir(&branches_root)
        })();

        if write_result.is_err() {
            let _ = fs::remove_dir_all(&new_dir);
        }
        write_result
    }

    fn load_machine_registry(&mut self) -> Result<Option<MachineRegistry>, ArlogError> {
        self.store.read_machine_registry_unlocked()
    }
}

impl<H: Hasher + 'static, C: Clock + 'static> LedgerStore for FileStore<H, C> {
    type WriteTx<'a>
        = FileWriteTx<'a, H, C>
    where
        Self: 'a;

    fn init(&self) -> Result<(), ArlogError> {
        self.init_with_config(&Config::default())
    }

    fn with_write_tx<F, R>(&self, branch: &str, f: F) -> Result<R, ArlogError>
    where
        F: FnOnce(&mut Self::WriteTx<'_>) -> Result<R, ArlogError>,
    {
        self.ensure_not_pinned("write ledger transaction")?;
        validate_branch_name(branch)?;
        let (_guard, head, config) = self.lock_and_load_workspace(true)?;

        let (_branches_root, branch_dir) =
            self.verify_active_branch_dir(&head.session_id, branch)?;

        let (_reconciled, tip_checkpoint) = recover_and_reconcile_write(
            &branch_dir,
            &self.quarantine_dir(),
            &config,
            &self.hasher,
            &self.clock,
        )?;

        let mut tx = FileWriteTx {
            store: self,
            session_id: head.session_id,
            branch: branch.to_owned(),
            branch_dir,
            config,
            tip_checkpoint,
        };
        f(&mut tx)
    }

    fn with_unhalt_tx<F, R>(&self, branch: &str, f: F) -> Result<R, ArlogError>
    where
        F: FnOnce(&mut Self::WriteTx<'_>, SessionState) -> Result<R, ArlogError>,
    {
        self.ensure_not_pinned("unhalt branch")?;
        validate_branch_name(branch)?;
        let (_guard, head, config) = self.lock_and_load_workspace(true)?;

        let (branches_root, branch_dir) =
            self.verify_active_branch_dir(&head.session_id, branch)?;

        let (rebuilt, tip_checkpoint) = prepare_unhalt_state(&branches_root, branch, &self.hasher)?;
        let mut tx = FileWriteTx {
            store: self,
            session_id: head.session_id,
            branch: branch.to_owned(),
            branch_dir,
            config,
            tip_checkpoint,
        };
        f(&mut tx, rebuilt)
    }

    fn read_recent(
        &self,
        branch: &str,
        limit: usize,
        since_seq: Option<u64>,
    ) -> Result<Vec<Event>, ArlogError> {
        let (events, _tip) = self.read_recent_with_tip(branch, limit, since_seq)?;
        Ok(events)
    }

    fn read_recent_with_tip(
        &self,
        branch: &str,
        limit: usize,
        since_seq: Option<u64>,
    ) -> Result<(Vec<Event>, u64), ArlogError> {
        validate_branch_name(branch)?;
        let (_guard, head) = self.lock_and_load_head(false)?;
        let (_sid, _loc, branches_root) = self.resolve_read_target_unlocked(&head)?;
        read_recent_backward_with_tip(&branches_root, branch, limit, since_seq, &self.hasher)
    }

    fn read_event(&self, branch: &str, seq: u64) -> Result<Option<Event>, ArlogError> {
        validate_branch_name(branch)?;
        let (_guard, head) = self.lock_and_load_head(false)?;
        let (_sid, _loc, branches_root) = self.resolve_read_target_unlocked(&head)?;
        read_event_backward(&branches_root, branch, seq, &self.hasher)
    }

    fn read_all(&self, branch: &str) -> Result<Vec<Event>, ArlogError> {
        validate_branch_name(branch)?;
        let (_guard, head) = self.lock_and_load_head(false)?;
        let (_sid, _loc, branches_root) = self.resolve_read_target_unlocked(&head)?;
        read_full_chain(&branches_root, branch, &self.hasher)
    }

    fn read_all_strict(&self, branch: &str) -> Result<Vec<Event>, ArlogError> {
        validate_branch_name(branch)?;
        let (_guard, head) = self.lock_and_load_head(false)?;
        let (_sid, _loc, branches_root) = self.resolve_read_target_unlocked(&head)?;
        read_full_chain_strict(&branches_root, branch, &self.hasher)
    }

    fn read_strict_chain_for_verification(
        &self,
        branch: &str,
    ) -> Result<(Vec<Event>, Option<MachineRegistry>, bool), ArlogError> {
        validate_branch_name(branch)?;
        let (_guard, head) = self.lock_and_load_head(false)?;
        let (_sid, _loc, branches_root) = self.resolve_read_target_unlocked(&head)?;
        let events = read_full_chain_strict(&branches_root, branch, &self.hasher)?;
        let registry = self.read_machine_registry_unlocked()?;
        Ok((events, registry, true))
    }

    fn read_branch_snapshot(&self, branch: &str) -> Result<(SessionState, Vec<Event>), ArlogError> {
        validate_branch_name(branch)?;
        let (_guard, head) = self.lock_and_load_head(false)?;
        let (_sid, _loc, branches_root) = self.resolve_read_target_unlocked(&head)?;
        read_branch_snapshot_locked(&branches_root, branch, &self.hasher)
    }

    fn load_state(&self, branch: &str) -> Result<SessionState, ArlogError> {
        validate_branch_name(branch)?;
        let (_guard, head) = self.lock_and_load_head(false)?;
        let (_sid, _loc, branches_root) = self.resolve_read_target_unlocked(&head)?;

        let branch_dir = branches_root.join(branch);
        if !sessions::verify_dir_not_symlink(&branch_dir, branch, "branch directory")? {
            return Err(ArlogError::BranchNotFound {
                branch: branch.to_owned(),
            });
        }
        let state = read_branch_overlay(&branch_dir, &self.hasher)?;
        Ok(state)
    }

    fn read_branch_for_audit(
        &self,
        branch: &str,
    ) -> Result<(SessionState, Vec<Event>), ArlogError> {
        validate_branch_name(branch)?;
        let (_guard, head) = self.lock_and_load_head(false)?;
        let (_sid, _loc, branches_root) = self.resolve_read_target_unlocked(&head)?;
        read_branch_for_audit_diagnosis(&branches_root, branch, &self.hasher)
    }

    fn read_branch_for_audit_with_anomalies(
        &self,
        branch: &str,
    ) -> Result<(SessionState, Vec<Event>, Option<String>), ArlogError> {
        validate_branch_name(branch)?;
        let (_guard, head) = self.lock_and_load_head(false)?;
        let (_sid, _loc, branches_root) = self.resolve_read_target_unlocked(&head)?;
        read_branch_for_audit_diagnosis_with_anomalies(&branches_root, branch, &self.hasher)
    }

    fn list_branches(&self) -> Result<Vec<String>, ArlogError> {
        let (_guard, head) = self.lock_and_load_head(false)?;
        let (_sid, _loc, branches_root) = self.resolve_read_target_unlocked(&head)?;
        list_branches_in_dir(&branches_root)
    }

    fn active_session_and_branch(&self) -> Result<(String, String), ArlogError> {
        let (_guard, head) = self.lock_and_load_head(false)?;
        let (sid, _loc, branches_root) = self.resolve_read_target_unlocked(&head)?;
        let default_branch = self.resolve_default_branch_unlocked(&head, &sid, &branches_root)?;
        Ok((sid, default_branch))
    }

    fn active_session_and_branches(&self) -> Result<(String, String, Vec<String>), ArlogError> {
        let (_guard, head) = self.lock_and_load_head(false)?;
        let (sid, _loc, branches_root) = self.resolve_read_target_unlocked(&head)?;
        let default_branch = self.resolve_default_branch_unlocked(&head, &sid, &branches_root)?;
        let branches = list_branches_in_dir(&branches_root)?;
        Ok((sid, default_branch, branches))
    }
}

fn list_branches_in_dir(branches_root: &Path) -> Result<Vec<String>, ArlogError> {
    let raw_names = sessions::list_branch_names_checked(branches_root, DEFAULT_BRANCH)?;
    let mut names = Vec::with_capacity(raw_names.len());
    for name in raw_names {
        let meta_path = branches_root.join(&name).join(META_FILE_NAME);
        match fs::symlink_metadata(&meta_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(ArlogError::CorruptLedger {
                        branch: name,
                        seq: None,
                        reason: "symlink detected at branch meta.json".to_owned(),
                    });
                }
                if meta.file_type().is_file() {
                    names.push(name);
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(source) => {
                return Err(ArlogError::Io {
                    context: "stat branch meta.json",
                    source,
                });
            }
        }
    }
    Ok(names)
}

fn read_regular_config_bytes_bounded(config_path: &Path) -> Result<Vec<u8>, ArlogError> {
    let lmeta = fs::symlink_metadata(config_path).map_err(|source| ArlogError::Io {
        context: "stat workspace config",
        source,
    })?;
    if lmeta.file_type().is_symlink() || !lmeta.file_type().is_file() {
        return Err(ArlogError::InvalidInput {
            field: "config.json",
            reason: "workspace config must be a regular non-symlink file",
        });
    }
    if lmeta.len() > MAX_METADATA_JSON_BYTES {
        return Err(ArlogError::PayloadLimitExceeded {
            size_bytes: usize::try_from(lmeta.len()).unwrap_or(usize::MAX),
            max_bytes: usize::try_from(MAX_METADATA_JSON_BYTES).unwrap_or(usize::MAX),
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
                reason: "workspace config must be a regular non-symlink file",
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
            reason: "workspace config must be a regular file",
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
    if fmeta.len() > MAX_METADATA_JSON_BYTES {
        return Err(ArlogError::PayloadLimitExceeded {
            size_bytes: usize::try_from(fmeta.len()).unwrap_or(usize::MAX),
            max_bytes: usize::try_from(MAX_METADATA_JSON_BYTES).unwrap_or(usize::MAX),
        });
    }
    let mut bytes = Vec::with_capacity(usize::try_from(fmeta.len()).unwrap_or(0));
    file.take(MAX_METADATA_JSON_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|source| ArlogError::Io {
            context: "read workspace config",
            source,
        })?;
    if (bytes.len() as u64) > MAX_METADATA_JSON_BYTES {
        return Err(ArlogError::PayloadLimitExceeded {
            size_bytes: bytes.len(),
            max_bytes: usize::try_from(MAX_METADATA_JSON_BYTES).unwrap_or(usize::MAX),
        });
    }
    Ok(bytes)
}

fn is_symlink_loop_io_err(err: &std::io::Error) -> bool {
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
