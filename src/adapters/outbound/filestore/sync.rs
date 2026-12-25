use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};

use crate::adapters::outbound::filestore::io::{
    MAX_METADATA_JSON_BYTES, MAX_STATE_JSON_BYTES, atomic_write_bytes, atomic_write_json,
    read_json_file_bounded, sync_dir,
};
use crate::adapters::outbound::filestore::recovery::{
    META_FILE_NAME, STATE_FILE_NAME, read_full_chain, scan_local_branch_events,
    validate_state_matches_meta, verify_state_not_ahead_of_log,
};
use crate::adapters::outbound::filestore::segments::{
    append_line_with_rotation, list_segments, segment_path_for_index,
};
use crate::adapters::outbound::filestore::{
    BRANCHES_DIR_NAME, FileStore, HeadPointer, SESSIONS_DIR_NAME,
};
use crate::core::domain::{
    BranchMeta, LocalBranchState, LocalWorkspaceSnapshot, MAX_SYNC_BRANCHES_PER_SESSION,
    MAX_SYNC_SESSIONS, PlannedBranchWrite, SCHEMA_VERSION_V1, SessionState, SyncBranchSnapshot,
    SyncBundlePayload, SyncHeadPointer, SyncPlan, SyncSessionSnapshot, TipCheckpoint,
    validate_branch_name, validate_serialized_event_size, validate_session_id,
};
use crate::core::ports::{Clock, Hasher, SignatureVerifier};
use crate::core::services::verify_event_attestations;
use crate::error::ArlogError;

const SYNC_STAGE_PREFIX: &str = ".sync-stage-";

struct StageDirGuard {
    path: PathBuf,
    armed: bool,
}

impl StageDirGuard {
    fn create(arlog_dir: &Path, stage_id: &str) -> Result<Self, ArlogError> {
        let path = arlog_dir.join(format!("{SYNC_STAGE_PREFIX}{stage_id}"));
        fs::create_dir(&path).map_err(|source| ArlogError::Io {
            context: "create sync staging directory",
            source,
        })?;
        Ok(Self { path, armed: true })
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for StageDirGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

enum RollbackOp {
    RestoreFile {
        path: PathBuf,
        orig_bytes: Option<Vec<u8>>,
    },
    RemoveCreatedDir {
        dir: PathBuf,
    },
    RestoreSwappedDir {
        live_dir: PathBuf,
        backup_dir: PathBuf,
    },
    RestoreFastForward {
        branch_dir: PathBuf,
        orig_segments: Vec<(PathBuf, u64)>,
        orig_state_bytes: Vec<u8>,
    },
}

#[derive(Default)]
struct PhaseBRollback {
    ops: Vec<RollbackOp>,
}

impl PhaseBRollback {
    /// Best-effort transactional rollback of every committed Phase B mutation in strict LIFO order
    /// across one or more `SyncPlan`s.
    /// Returns `true` if all backup swaps restored cleanly (safe to remove staging dir),
    /// or `false` if any swapped backup could not be restored (caller MUST preserve staging dir).
    fn rollback(&mut self) -> bool {
        let mut all_backups_restored = true;

        for op in self.ops.iter().rev() {
            match op {
                RollbackOp::RestoreFastForward {
                    branch_dir,
                    orig_segments,
                    orig_state_bytes,
                } => {
                    if let Ok(current_segs) = list_segments(branch_dir) {
                        for (_idx, path) in current_segs {
                            if let Some((_, orig_len)) =
                                orig_segments.iter().find(|(p, _)| p == &path)
                            {
                                if let Ok(file) = OpenOptions::new().write(true).open(&path) {
                                    let _ = file.set_len(*orig_len);
                                    let _ = file.sync_all();
                                }
                            } else {
                                let _ = fs::remove_file(&path);
                            }
                        }
                    }
                    let state_path = branch_dir.join(STATE_FILE_NAME);
                    let _ = atomic_write_bytes(
                        branch_dir,
                        &state_path,
                        orig_state_bytes,
                        "rollback fast-forward state.json",
                    );
                }
                RollbackOp::RestoreSwappedDir {
                    live_dir,
                    backup_dir,
                } => {
                    if live_dir.exists() {
                        let _ = fs::remove_dir_all(live_dir);
                    }
                    if fs::rename(backup_dir, live_dir).is_err() {
                        all_backups_restored = false;
                    }
                }
                RollbackOp::RemoveCreatedDir { dir } => {
                    let _ = fs::remove_dir_all(dir);
                }
                RollbackOp::RestoreFile { path, orig_bytes } => match orig_bytes {
                    Some(bytes) => {
                        if let Some(parent) = path.parent() {
                            let _ = atomic_write_bytes(parent, path, bytes, "rollback file");
                        }
                    }
                    None => {
                        let _ = fs::remove_file(path);
                    }
                },
            }
        }

        all_backups_restored
    }
}

impl<H: Hasher, C: Clock> FileStore<H, C> {
    /// Captures a hash-chain-verified, read-only `SyncBundlePayload` of all sessions, branches,
    /// events, `HEAD`, and `.arlog/machines.json` under shared workspace lock.
    pub fn export_sync_payload(&self) -> Result<SyncBundlePayload, ArlogError> {
        self.export_sync_payload_inner(
            None::<
                &dyn Fn(
                    &str,
                    &[crate::core::domain::Event],
                    &crate::core::domain::MachineRegistry,
                ) -> Result<(), ArlogError>,
            >,
        )
    }

    /// Captures a fully verified (full-chain anchors + Ed25519 attestations + monotonic
    /// attestation) read-only `SyncBundlePayload` under shared workspace lock.
    /// Strictly excludes `.arlog/config.json`, `.arlog/lock`, `.arlog/quarantine/`, and `session.md`.
    pub fn export_sync_payload_verified<V: SignatureVerifier>(
        &self,
        sig_verifier: &V,
    ) -> Result<SyncBundlePayload, ArlogError> {
        let verify_cb = |bname: &str,
                         full_chain: &[crate::core::domain::Event],
                         machines: &crate::core::domain::MachineRegistry|
         -> Result<(), ArlogError> {
            sig_verifier.verify_registry_keys(machines)?;
            let _ = verify_event_attestations(bname, full_chain, Some(machines), sig_verifier)?;
            Ok(())
        };
        self.export_sync_payload_inner(Some(&verify_cb))
    }

    /// Captures a fully verified (full-chain anchors + Ed25519 attestations + monotonic
    /// attestation) read-only `SyncBundlePayload` under shared workspace lock, and runs
    /// `post_lock_fn(&arlog_dir)` before releasing the lock.
    pub fn export_sync_payload_verified_with_post_lock<V, P, Q>(
        &self,
        sig_verifier: &V,
        post_lock_fn: P,
    ) -> Result<(SyncBundlePayload, Q), ArlogError>
    where
        V: SignatureVerifier,
        P: FnOnce(&Path) -> Result<Q, ArlogError>,
    {
        let verify_cb = |bname: &str,
                         full_chain: &[crate::core::domain::Event],
                         machines: &crate::core::domain::MachineRegistry|
         -> Result<(), ArlogError> {
            sig_verifier.verify_registry_keys(machines)?;
            let _ = verify_event_attestations(bname, full_chain, Some(machines), sig_verifier)?;
            Ok(())
        };
        let (_guard, head) = self.lock_and_load_head(false)?;
        let payload = self.export_sync_payload_locked(&head, Some(&verify_cb))?;
        let post = post_lock_fn(&self.arlog_dir)?;
        Ok((payload, post))
    }

    fn export_sync_payload_inner<F>(
        &self,
        attestation_check: Option<&F>,
    ) -> Result<SyncBundlePayload, ArlogError>
    where
        F: Fn(
                &str,
                &[crate::core::domain::Event],
                &crate::core::domain::MachineRegistry,
            ) -> Result<(), ArlogError>
            + ?Sized,
    {
        let (_guard, head) = self.lock_and_load_head(false)?;
        self.export_sync_payload_locked(&head, attestation_check)
    }

    fn export_sync_payload_locked<F>(
        &self,
        head: &HeadPointer,
        attestation_check: Option<&F>,
    ) -> Result<SyncBundlePayload, ArlogError>
    where
        F: Fn(
                &str,
                &[crate::core::domain::Event],
                &crate::core::domain::MachineRegistry,
            ) -> Result<(), ArlogError>
            + ?Sized,
    {
        let Some(machines) = self.read_machine_registry_unlocked()? else {
            return Err(ArlogError::MachineNotInitialized);
        };
        let local = self.snapshot_local_unlocked(head, Some(machines.clone()))?;

        let mut sessions = BTreeMap::new();
        for (sid, branch_map) in local.sessions {
            let branches_root = self.branches_root(&sid);
            let mut branches = BTreeMap::new();
            for (bname, bstate) in branch_map {
                if bstate.halted {
                    return Err(ArlogError::BranchHalted {
                        branch: bstate.meta.branch,
                        reason: bstate
                            .halt_reason
                            .unwrap_or_else(|| "cannot export halted branch".to_owned()),
                    });
                }
                // Verify full ancestry hash chain (and attestations when verifier provided) before exporting.
                let full_chain = read_full_chain(&branches_root, &bname, &self.hasher)?;
                if let Some(check) = attestation_check {
                    check(&bname, &full_chain, &machines)?;
                }
                branches.insert(
                    bname,
                    SyncBranchSnapshot {
                        meta: bstate.meta,
                        events: bstate.events,
                    },
                );
            }
            sessions.insert(
                sid.clone(),
                SyncSessionSnapshot {
                    session_id: sid,
                    branches,
                },
            );
        }

        let payload = SyncBundlePayload {
            schema_version: SCHEMA_VERSION_V1,
            workspace_id: machines.workspace_id.clone(),
            head: SyncHeadPointer {
                session_id: head.session_id.clone(),
                default_branch: head.default_branch.clone(),
            },
            machines,
            sessions,
        };
        payload.validate_structure()?;
        Ok(payload)
    }

    /// Acquires the workspace lock (`exclusive` unless `dry_run`), snapshots local ledger state,
    /// invokes `plan_fn` to verify and compute a `SyncPlan` entirely in memory, and (when not
    /// `dry_run` and `plan.has_changes()`) materializes & commits via staged atomic swap with
    /// transactional rollback on error. Never modifies `.arlog/config.json`.
    pub fn execute_sync_import<F, R>(
        &self,
        dry_run: bool,
        plan_fn: F,
    ) -> Result<(SyncPlan, R), ArlogError>
    where
        F: FnOnce(&LocalWorkspaceSnapshot) -> Result<(SyncPlan, R), ArlogError>,
    {
        let (plan, extra, ()) =
            self.execute_sync_import_with_post_lock(dry_run, plan_fn, |_| Ok(()))?;
        Ok((plan, extra))
    }

    /// Variant of `execute_sync_import` that also runs `post_lock_fn(&arlog_dir)` before
    /// releasing the workspace lock (used by `SyncWatcher` for race-free echo suppression).
    pub fn execute_sync_import_with_post_lock<F, P, R, Q>(
        &self,
        dry_run: bool,
        plan_fn: F,
        post_lock_fn: P,
    ) -> Result<(SyncPlan, R, Q), ArlogError>
    where
        F: FnOnce(&LocalWorkspaceSnapshot) -> Result<(SyncPlan, R), ArlogError>,
        P: FnOnce(&Path) -> Result<Q, ArlogError>,
    {
        self.ensure_not_pinned("sync import")?;
        let (_guard, head, config) = self.lock_and_load_workspace(!dry_run)?;
        let machines = self.read_machine_registry_unlocked()?;
        let local = self.snapshot_local_unlocked(&head, machines)?;

        let (plan, extra) = plan_fn(&local)?;
        if !dry_run && plan.has_changes() {
            self.commit_sync_plans_unlocked(&[&plan], config.log_rotation_bytes)?;
        }
        let post = post_lock_fn(&self.arlog_dir)?;
        Ok((plan, extra, post))
    }

    /// Acquires the workspace lock (`exclusive` unless `dry_run`), snapshots local ledger state,
    /// invokes `plan_fn` to verify and plan an ordered batch of incoming peer bundles in memory,
    /// and (when not `dry_run`) commits all non-empty `SyncPlan`s inside a SINGLE batch-scoped
    /// staging directory and unified LIFO transactional rollback log.
    /// If `plan_fn` or ANY plan commit fails, zero partial mutations remain in `.arlog/`.
    pub fn execute_sync_import_batch<F, R>(
        &self,
        dry_run: bool,
        plan_fn: F,
    ) -> Result<(Vec<SyncPlan>, R), ArlogError>
    where
        F: FnOnce(&LocalWorkspaceSnapshot) -> Result<(Vec<SyncPlan>, R), ArlogError>,
    {
        self.ensure_not_pinned("sync import")?;
        let (_guard, head, config) = self.lock_and_load_workspace(!dry_run)?;
        let machines = self.read_machine_registry_unlocked()?;
        let local = self.snapshot_local_unlocked(&head, machines)?;

        let (plans, extra) = plan_fn(&local)?;
        if dry_run {
            return Ok((plans, extra));
        }

        let active_plans: Vec<&SyncPlan> = plans.iter().filter(|p| p.has_changes()).collect();
        if !active_plans.is_empty() {
            self.commit_sync_plans_unlocked(&active_plans, config.log_rotation_bytes)?;
        }
        Ok((plans, extra))
    }

    fn snapshot_local_unlocked(
        &self,
        head: &HeadPointer,
        machines: Option<crate::core::domain::MachineRegistry>,
    ) -> Result<LocalWorkspaceSnapshot, ArlogError> {
        let sessions_root = self.arlog_dir.join(SESSIONS_DIR_NAME);
        let mut sessions: BTreeMap<String, BTreeMap<String, LocalBranchState>> = BTreeMap::new();

        if sessions_root.is_dir() {
            for entry in fs::read_dir(&sessions_root).map_err(|source| ArlogError::Io {
                context: "read sessions directory for sync snapshot",
                source,
            })? {
                let entry = entry.map_err(|source| ArlogError::Io {
                    context: "read session directory entry",
                    source,
                })?;
                let file_type = entry.file_type().map_err(|source| ArlogError::Io {
                    context: "stat session directory entry",
                    source,
                })?;
                if file_type.is_symlink() {
                    return Err(ArlogError::CorruptLedger {
                        branch: head.default_branch.clone(),
                        seq: None,
                        reason: "symlink detected inside .arlog/sessions/".to_owned(),
                    });
                }
                if !file_type.is_dir() {
                    continue;
                }
                let Some(sid) = entry.file_name().to_str().map(str::to_owned) else {
                    continue;
                };
                if validate_session_id(&sid).is_err() {
                    continue;
                }
                let branches_root = entry.path().join(BRANCHES_DIR_NAME);
                if !branches_root.is_dir() {
                    continue;
                }
                if sessions.len() >= MAX_SYNC_SESSIONS {
                    return Err(ArlogError::SyncBundleInvalid {
                        reason: format!(
                            "local workspace exceeds maximum of {MAX_SYNC_SESSIONS} sessions"
                        ),
                    });
                }
                let branch_map = self.snapshot_session_branches_unlocked(&sid, &branches_root)?;
                if !branch_map.is_empty() {
                    sessions.insert(sid, branch_map);
                }
            }
        }

        Ok(LocalWorkspaceSnapshot {
            head: SyncHeadPointer {
                session_id: head.session_id.clone(),
                default_branch: head.default_branch.clone(),
            },
            machines,
            sessions,
        })
    }

    fn snapshot_session_branches_unlocked(
        &self,
        session_id: &str,
        branches_root: &Path,
    ) -> Result<BTreeMap<String, LocalBranchState>, ArlogError> {
        let mut branches = BTreeMap::new();
        for entry in fs::read_dir(branches_root).map_err(|source| ArlogError::Io {
            context: "read session branches directory",
            source,
        })? {
            let entry = entry.map_err(|source| ArlogError::Io {
                context: "read branch directory entry",
                source,
            })?;
            let file_type = entry.file_type().map_err(|source| ArlogError::Io {
                context: "stat branch directory entry",
                source,
            })?;
            if file_type.is_symlink() {
                return Err(ArlogError::CorruptLedger {
                    branch: session_id.to_owned(),
                    seq: None,
                    reason: "symlink detected inside branches directory".to_owned(),
                });
            }
            if !file_type.is_dir() {
                continue;
            }
            let Some(bname) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            validate_branch_name(&bname)?;
            let bdir = entry.path();
            if !bdir.join(META_FILE_NAME).is_file() {
                continue;
            }
            if branches.len() >= MAX_SYNC_BRANCHES_PER_SESSION {
                return Err(ArlogError::SyncBundleInvalid {
                    reason: format!(
                        "session `{session_id}` exceeds maximum of {MAX_SYNC_BRANCHES_PER_SESSION} branches"
                    ),
                });
            }
            let meta: BranchMeta = read_json_file_bounded(
                &bdir.join(META_FILE_NAME),
                MAX_METADATA_JSON_BYTES,
                "read branch meta for sync",
            )?;
            meta.validate()?;
            if meta.session_id != session_id || meta.branch != bname {
                return Err(ArlogError::CorruptLedger {
                    branch: bname,
                    seq: None,
                    reason: "branch meta session/branch does not match directory path".to_owned(),
                });
            }
            let state: SessionState = read_json_file_bounded(
                &bdir.join(STATE_FILE_NAME),
                MAX_STATE_JSON_BYTES,
                "read branch state for sync",
            )?;
            validate_state_matches_meta(&meta, &state)?;
            let scan = scan_local_branch_events(&bdir, &meta, &self.hasher)?;
            if let Some(torn) = scan.torn_tail {
                return Err(ArlogError::CorruptLedger {
                    branch: bname,
                    seq: None,
                    reason: format!(
                        "branch has unresolved torn tail ({} bytes); recover locally before syncing",
                        torn.tail_len_bytes
                    ),
                });
            }
            if !state.halted {
                verify_state_not_ahead_of_log(&meta, &state, &scan.events)?;
            }
            branches.insert(
                bname,
                LocalBranchState {
                    meta,
                    events: scan.events,
                    halted: state.halted,
                    halt_reason: state.halt_reason,
                },
            );
        }
        Ok(branches)
    }

    fn commit_sync_plans_unlocked(
        &self,
        plans: &[&SyncPlan],
        log_rotation_bytes: u64,
    ) -> Result<(), ArlogError> {
        let mut stage = StageDirGuard::create(&self.arlog_dir, &self.clock.new_ulid())?;
        let mut rollback = PhaseBRollback::default();

        let commit_res = (|| -> Result<(), ArlogError> {
            for (plan_idx, plan) in plans.iter().enumerate() {
                let plan_stage = stage.path().join(format!("p{plan_idx}"));
                self.commit_single_plan_with_rollback(
                    plan,
                    &plan_stage,
                    log_rotation_bytes,
                    &mut rollback,
                )?;
            }
            Ok(())
        })();

        if commit_res.is_err() && !rollback.rollback() {
            // Preserve backup directories inside staging dir if rollback restoration failed.
            stage.disarm();
        }
        commit_res
    }

    fn commit_single_plan_with_rollback(
        &self,
        plan: &SyncPlan,
        plan_stage: &Path,
        log_rotation_bytes: u64,
        rollback: &mut PhaseBRollback,
    ) -> Result<(), ArlogError> {
        let staged_new_root = plan_stage.join("new");
        let staged_replace_root = plan_stage.join("replace");
        let backup_root = plan_stage.join("backup");
        fs::create_dir_all(&staged_new_root).map_err(|source| ArlogError::Io {
            context: "create sync staging new dir",
            source,
        })?;
        fs::create_dir_all(&staged_replace_root).map_err(|source| ArlogError::Io {
            context: "create sync staging replace dir",
            source,
        })?;
        fs::create_dir_all(&backup_root).map_err(|source| ArlogError::Io {
            context: "create sync staging backup dir",
            source,
        })?;

        // Phase A: Pre-validate ALL targets, event sizes, and materialize/verify every staged
        // branch BEFORE mutating a single file for this plan in live `.arlog/`.
        for bw in &plan.new_branches {
            let target_dir = self.branch_dir(&bw.session_id, &bw.branch);
            if target_dir.exists() {
                return Err(ArlogError::BranchAlreadyExists {
                    branch: bw.branch.clone(),
                });
            }
        }

        let mut staged_new_dirs: Vec<(PathBuf, &PlannedBranchWrite)> =
            Vec::with_capacity(plan.new_branches.len());
        for (idx, bw) in plan.new_branches.iter().enumerate() {
            let dir = staged_new_root.join(format!("b{idx}"));
            self.write_and_verify_staged_branch(&dir, bw, log_rotation_bytes)?;
            staged_new_dirs.push((dir, bw));
        }

        let mut staged_replace_dirs: Vec<(PathBuf, &PlannedBranchWrite)> =
            Vec::with_capacity(plan.replaced_branches.len());
        for (idx, bw) in plan.replaced_branches.iter().enumerate() {
            let dir = staged_replace_root.join(format!("r{idx}"));
            self.write_and_verify_staged_branch(&dir, bw, log_rotation_bytes)?;
            staged_replace_dirs.push((dir, bw));
        }

        let mut serialized_ff: Vec<(&str, &str, Vec<Vec<u8>>, &SessionState)> =
            Vec::with_capacity(plan.fast_forwards.len());
        for ff in &plan.fast_forwards {
            let mut lines = Vec::with_capacity(ff.appended_events.len());
            for ev in &ff.appended_events {
                let bytes = serde_json::to_vec(ev).map_err(|source| ArlogError::Serialization {
                    context: "serialize fast-forward sync event",
                    source,
                })?;
                validate_serialized_event_size(&bytes)?;
                if bytes.contains(&b'\n') || bytes.contains(&b'\r') {
                    return Err(ArlogError::InvalidInput {
                        field: "serialized_line",
                        reason: "must be single-line JSON without embedded newlines",
                    });
                }
                lines.push(bytes);
            }
            serialized_ff.push((&ff.session_id, &ff.branch, lines, &ff.rebuilt_state));
        }

        // Phase B: Transactional commit recording every mutation into the shared LIFO rollback log.
        // 1. Atomically persist merged `.arlog/machines.json` FIRST so every newly trusted
        //    peer key is visible on disk before any branch referencing it is exposed.
        if plan.registry_changed {
            let mpath = self.machines_path();
            let orig = if mpath.is_file() {
                Some(fs::read(&mpath).map_err(|source| ArlogError::Io {
                    context: "backup machines.json before sync commit",
                    source,
                })?)
            } else {
                None
            };
            rollback.ops.push(RollbackOp::RestoreFile {
                path: mpath.clone(),
                orig_bytes: orig,
            });
            atomic_write_json(
                &mpath,
                &plan.merged_registry,
                "commit merged workspace machine registry",
            )?;
        }

        // 2. Move brand-new sessions, remote branches, and auto-forked branches into place.
        let sessions_root = self.arlog_dir.join(SESSIONS_DIR_NAME);
        for (staged_dir, bw) in staged_new_dirs {
            let target_branches_root = self.branches_root(&bw.session_id);
            fs::create_dir_all(&target_branches_root).map_err(|source| ArlogError::Io {
                context: "create target session branches directory",
                source,
            })?;
            let target_dir = target_branches_root.join(&bw.branch);
            if target_dir.exists() {
                return Err(ArlogError::BranchAlreadyExists {
                    branch: bw.branch.clone(),
                });
            }
            fs::rename(&staged_dir, &target_dir).map_err(|source| ArlogError::Io {
                context: "commit staged new branch directory",
                source,
            })?;
            rollback
                .ops
                .push(RollbackOp::RemoveCreatedDir { dir: target_dir });
            sync_dir(&target_branches_root)?;
        }
        if sessions_root.is_dir() {
            sync_dir(&sessions_root)?;
        }

        // 3. Atomically update reparented local child branch `meta.json` AND `state.json`.
        for reparented in &plan.reparented_branches {
            let bdir = self.branch_dir(&reparented.meta.session_id, &reparented.meta.branch);
            let meta_path = bdir.join(META_FILE_NAME);
            let state_path = bdir.join(STATE_FILE_NAME);
            let orig_meta = fs::read(&meta_path).map_err(|source| ArlogError::Io {
                context: "backup reparented branch meta",
                source,
            })?;
            let orig_state = fs::read(&state_path).map_err(|source| ArlogError::Io {
                context: "backup reparented branch state",
                source,
            })?;
            rollback.ops.push(RollbackOp::RestoreFile {
                path: meta_path.clone(),
                orig_bytes: Some(orig_meta),
            });
            rollback.ops.push(RollbackOp::RestoreFile {
                path: state_path.clone(),
                orig_bytes: Some(orig_state),
            });
            atomic_write_json(
                &meta_path,
                &reparented.meta,
                "commit reparented branch meta",
            )?;
            atomic_write_json(
                &state_path,
                &reparented.rebuilt_state,
                "commit reparented branch state",
            )?;
        }

        // 4. Atomically swap diverged/replaced branches with backup rollback on failure.
        for (idx, (staged_dir, bw)) in staged_replace_dirs.into_iter().enumerate() {
            let branches_root = self.branches_root(&bw.session_id);
            let live_dir = branches_root.join(&bw.branch);
            let backup_dir = backup_root.join(format!("old-{idx}"));
            fs::rename(&live_dir, &backup_dir).map_err(|source| ArlogError::Io {
                context: "move replaced branch to backup",
                source,
            })?;
            rollback.ops.push(RollbackOp::RestoreSwappedDir {
                live_dir: live_dir.clone(),
                backup_dir: backup_dir.clone(),
            });
            if let Err(source) = fs::rename(&staged_dir, &live_dir) {
                return Err(ArlogError::Io {
                    context: "swap staged branch into place",
                    source,
                });
            }
            sync_dir(&branches_root)?;
        }

        // 5. Apply linear fast-forwards via WAL append + atomic state.json update.
        for (sid, branch, lines, rebuilt_state) in serialized_ff {
            let bdir = self.branch_dir(sid, branch);
            let orig_segments: Vec<(PathBuf, u64)> = list_segments(&bdir)?
                .into_iter()
                .map(|(_, p)| {
                    let len = fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
                    (p, len)
                })
                .collect();
            let orig_state_bytes =
                fs::read(bdir.join(STATE_FILE_NAME)).map_err(|source| ArlogError::Io {
                    context: "backup fast-forward branch state",
                    source,
                })?;
            rollback.ops.push(RollbackOp::RestoreFastForward {
                branch_dir: bdir.clone(),
                orig_segments,
                orig_state_bytes,
            });
            let mut last_loc = None;
            for line in &lines {
                last_loc = Some(append_line_with_rotation(&bdir, line, log_rotation_bytes)?);
            }
            let mut persisted_state = rebuilt_state.clone();
            if let Some(loc) = last_loc {
                persisted_state.tip_checkpoint = Some(TipCheckpoint {
                    segment_index: loc.segment_index,
                    byte_offset: loc.end_byte_offset,
                    tip_seq: persisted_state.last_seq,
                    tip_hash: persisted_state.last_hash.clone(),
                });
            }
            atomic_write_json(
                &bdir.join(STATE_FILE_NAME),
                &persisted_state,
                "commit fast-forwarded branch state",
            )?;
        }

        // 6. Atomically advance `.arlog/HEAD` if planned (recorded in rollback log!).
        if let Some(new_head) = &plan.new_head {
            let head_path = self.head_path();
            let orig_head = fs::read(&head_path).map_err(|source| ArlogError::Io {
                context: "backup HEAD before sync commit",
                source,
            })?;
            rollback.ops.push(RollbackOp::RestoreFile {
                path: head_path.clone(),
                orig_bytes: Some(orig_head),
            });
            let head_ptr = HeadPointer {
                schema_version: SCHEMA_VERSION_V1,
                session_id: new_head.session_id.clone(),
                default_branch: new_head.default_branch.clone(),
            };
            atomic_write_json(&head_path, &head_ptr, "commit updated HEAD pointer")?;
        }

        Ok(())
    }

    fn write_and_verify_staged_branch(
        &self,
        stage_dir: &Path,
        bw: &PlannedBranchWrite,
        log_rotation_bytes: u64,
    ) -> Result<(), ArlogError> {
        fs::create_dir_all(stage_dir).map_err(|source| ArlogError::Io {
            context: "create staged branch directory",
            source,
        })?;
        atomic_write_json(
            &stage_dir.join(META_FILE_NAME),
            &bw.meta,
            "write staged branch meta",
        )?;
        let seg = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(segment_path_for_index(stage_dir, 1))
            .map_err(|source| ArlogError::Io {
                context: "create staged events.jsonl",
                source,
            })?;
        seg.sync_all().map_err(|source| ArlogError::Io {
            context: "sync staged events.jsonl",
            source,
        })?;
        let mut tip_checkpoint = TipCheckpoint {
            segment_index: 1,
            byte_offset: 0,
            tip_seq: bw.meta.fork_seq.unwrap_or(0),
            tip_hash: bw.meta.anchor_hash.clone(),
        };
        for ev in &bw.local_events {
            let line = serde_json::to_vec(ev).map_err(|source| ArlogError::Serialization {
                context: "serialize staged sync event",
                source,
            })?;
            let loc = append_line_with_rotation(stage_dir, &line, log_rotation_bytes)?;
            tip_checkpoint = TipCheckpoint {
                segment_index: loc.segment_index,
                byte_offset: loc.end_byte_offset,
                tip_seq: ev.seq,
                tip_hash: ev.hash.clone(),
            };
        }
        let mut persisted_state = bw.rebuilt_state.clone();
        if persisted_state.last_seq == tip_checkpoint.tip_seq
            && persisted_state.last_hash == tip_checkpoint.tip_hash
        {
            persisted_state.tip_checkpoint = Some(tip_checkpoint);
        }
        atomic_write_json(
            &stage_dir.join(STATE_FILE_NAME),
            &persisted_state,
            "write staged branch state",
        )?;
        sync_dir(stage_dir)?;

        // Fail-closed pre-swap verification of the staged on-disk branch.
        let verified = scan_local_branch_events(stage_dir, &bw.meta, &self.hasher)?;
        if verified.torn_tail.is_some() || verified.events.len() != bw.local_events.len() {
            return Err(ArlogError::CorruptLedger {
                branch: bw.branch.clone(),
                seq: None,
                reason: "staged sync branch failed pre-swap integrity verification".to_owned(),
            });
        }
        Ok(())
    }
}
