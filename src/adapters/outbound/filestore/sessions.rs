use std::fs;
use std::path::{Path, PathBuf};

use crate::adapters::outbound::filestore::io::{
    MAX_METADATA_JSON_BYTES, MAX_STATE_JSON_BYTES, read_json_file_bounded, sync_dir,
};
use crate::adapters::outbound::filestore::recovery::{
    META_FILE_NAME, STATE_FILE_NAME, scan_local_branch_events, validate_state_matches_meta,
    verify_state_not_ahead_of_log,
};
use crate::adapters::outbound::filestore::{
    ARCHIVE_DIR_NAME, BRANCHES_DIR_NAME, FileStore, HeadPointer, SESSIONS_DIR_NAME,
};
use crate::core::domain::{
    BranchMeta, BranchSummary, DEFAULT_BRANCH, MAX_CORRUPT_REASON_BYTES, MAX_PRUNE_WALK_DEPTH,
    MAX_PRUNE_WALK_ENTRIES, MAX_SCAN_BRANCHES_PER_SESSION, MAX_SCAN_SESSIONS, SessionHealth,
    SessionLifecycleOp, SessionLifecyclePlan, SessionLocation, SessionSelector, SessionState,
    SessionSummary, TaskStatus, validate_branch_name, validate_session_id,
};
use crate::core::ports::{Clock, Hasher};
use crate::core::services::plan_session_lifecycle;
use crate::error::ArlogError;

impl<H: Hasher, C: Clock> FileStore<H, C> {
    pub fn pinned_session_location(&self) -> Result<Option<SessionLocation>, ArlogError> {
        if self.pinned_session.is_none() {
            return Ok(None);
        }
        let (_guard, head) = self.lock_and_load_head(false)?;
        let (_sid, loc, _branches_root) = self.resolve_read_target_unlocked(&head)?;
        Ok(Some(loc))
    }

    pub(crate) fn resolve_read_target_unlocked(
        &self,
        head: &HeadPointer,
    ) -> Result<(String, SessionLocation, PathBuf), ArlogError> {
        let Some(pinned) = self.pinned_session.as_deref() else {
            let sessions_root = self.arlog_dir.join(SESSIONS_DIR_NAME);
            let _ =
                verify_dir_not_symlink(&sessions_root, &head.default_branch, ".arlog/sessions")?;
            let session_dir = sessions_root.join(&head.session_id);
            let _ = verify_dir_not_symlink(
                &session_dir,
                &head.default_branch,
                "active session directory",
            )?;
            let branches_root = session_dir.join(BRANCHES_DIR_NAME);
            let _ = verify_dir_not_symlink(
                &branches_root,
                &head.default_branch,
                "active branches directory",
            )?;
            return Ok((
                head.session_id.clone(),
                SessionLocation::Live,
                branches_root,
            ));
        };

        validate_session_id(pinned)?;

        let sessions_root = self.arlog_dir.join(SESSIONS_DIR_NAME);
        if verify_dir_not_symlink(&sessions_root, &head.default_branch, ".arlog/sessions")? {
            let live_dir = sessions_root.join(pinned);
            if verify_dir_not_symlink(&live_dir, &head.default_branch, "live session directory")? {
                let branches_root = live_dir.join(BRANCHES_DIR_NAME);
                if !verify_dir_not_symlink(
                    &branches_root,
                    &head.default_branch,
                    "session branches directory",
                )? {
                    return Err(ArlogError::CorruptLedger {
                        branch: head.default_branch.clone(),
                        seq: None,
                        reason: format!("session `{pinned}` is missing branches/ directory"),
                    });
                }
                return Ok((pinned.to_owned(), SessionLocation::Live, branches_root));
            }
        }

        let archive_root = self.arlog_dir.join(ARCHIVE_DIR_NAME);
        if verify_dir_not_symlink(&archive_root, &head.default_branch, ".arlog/archive")? {
            let arch_dir = archive_root.join(pinned);
            if verify_dir_not_symlink(
                &arch_dir,
                &head.default_branch,
                "archived session directory",
            )? {
                let branches_root = arch_dir.join(BRANCHES_DIR_NAME);
                if !verify_dir_not_symlink(
                    &branches_root,
                    &head.default_branch,
                    "archived session branches directory",
                )? {
                    return Err(ArlogError::CorruptLedger {
                        branch: head.default_branch.clone(),
                        seq: None,
                        reason: format!(
                            "archived session `{pinned}` is missing branches/ directory"
                        ),
                    });
                }
                return Ok((pinned.to_owned(), SessionLocation::Archived, branches_root));
            }
        }

        Err(ArlogError::SessionNotFound {
            session_id: pinned.to_owned(),
        })
    }

    pub(crate) fn resolve_default_branch_unlocked(
        &self,
        head: &HeadPointer,
        session_id: &str,
        branches_root: &Path,
    ) -> Result<String, ArlogError> {
        if self.pinned_session.is_none() || session_id == head.session_id {
            let candidate = branches_root.join(&head.default_branch);
            if verify_dir_not_symlink(&candidate, &head.default_branch, "default branch dir")? {
                return Ok(head.default_branch.clone());
            }
        }

        let branches = list_branch_names_checked(branches_root, &head.default_branch)?;
        let valid_branches: Vec<&str> = branches
            .iter()
            .map(String::as_str)
            .filter(|b| validate_branch_name(b).is_ok())
            .collect();
        if valid_branches.contains(&head.default_branch.as_str()) {
            return Ok(head.default_branch.clone());
        }
        if valid_branches.contains(&DEFAULT_BRANCH) {
            return Ok(DEFAULT_BRANCH.to_owned());
        }
        if let Some(first) = valid_branches.first() {
            return Ok((*first).to_owned());
        }
        Err(ArlogError::CorruptLedger {
            branch: head.default_branch.clone(),
            seq: None,
            reason: format!("session `{session_id}` contains no valid branches"),
        })
    }

    /// Lists workspace sessions under a shared `.arlog/lock`.
    /// Returns `(head_session_id, live_session_count, sorted_summaries)`.
    pub fn list_sessions(
        &self,
        include_live: bool,
        include_archived: bool,
    ) -> Result<(String, usize, Vec<SessionSummary>), ArlogError> {
        let (_guard, head) = self.lock_and_load_head(false)?;
        let (live_count, rows) =
            self.scan_sessions_unlocked(&head, include_live, include_archived)?;
        Ok((head.session_id, live_count, rows))
    }

    /// Lists branches in the target session (active `HEAD` or pinned `--session <ID>`)
    /// under a shared `.arlog/lock`.
    /// Returns `(session_id, location, default_branch, sorted_branch_summaries)`.
    pub fn list_session_branches(
        &self,
    ) -> Result<(String, SessionLocation, String, Vec<BranchSummary>), ArlogError> {
        let (_guard, head) = self.lock_and_load_head(false)?;
        let (sid, location, branches_root) = self.resolve_read_target_unlocked(&head)?;
        let default_branch = self.resolve_default_branch_unlocked(&head, &sid, &branches_root)?;
        let branch_names = list_branch_names_checked(&branches_root, &head.default_branch)?;

        let mut summaries = Vec::with_capacity(branch_names.len());
        for bname in branch_names {
            let bdir = branches_root.join(&bname);
            let _ = verify_tree_and_sum_bytes(&bdir, &bname)?;
            let mut summary = summarize_branch_dir(&bdir, &sid, &bname, &self.hasher);
            summary.is_default = bname == default_branch;
            summaries.push(summary);
        }
        summaries.sort_by(|a, b| a.branch.cmp(&b.branch));

        Ok((sid, location, default_branch, summaries))
    }

    /// Plans and (when `!dry_run`) executes `arlog session archive` or `arlog session prune`
    /// under `.arlog/lock` (shared when `dry_run`, exclusive when mutating).
    pub fn execute_session_lifecycle(
        &self,
        op: SessionLifecycleOp,
        selector: &SessionSelector,
        force: bool,
        dry_run: bool,
    ) -> Result<SessionLifecyclePlan, ArlogError> {
        self.ensure_not_pinned("session lifecycle mutation")?;
        let (_guard, head) = self.lock_and_load_head(!dry_run)?;
        let all_sessions = match op {
            SessionLifecycleOp::PruneLive => {
                let (_live_count, rows) = self.scan_sessions_unlocked(&head, true, false)?;
                rows
            }
            SessionLifecycleOp::PruneArchived => {
                let (_live_count, rows) = self.scan_sessions_unlocked(&head, false, true)?;
                rows
            }
            SessionLifecycleOp::Archive => {
                // Summarize only live sessions; scan archive directory names only (symlink-checked,
                // zero branch/event hashing) for collision detection.
                let (_live_count, mut rows) = self.scan_sessions_unlocked(&head, true, false)?;
                let mut archive_scanned = rows.len();
                let archive_root = self.arlog_dir.join(ARCHIVE_DIR_NAME);
                if verify_dir_not_symlink(&archive_root, &head.default_branch, ".arlog/archive")? {
                    let archived_ids = collect_session_dir_ids(
                        &archive_root,
                        &head.default_branch,
                        &mut archive_scanned,
                    )?;
                    for sid in archived_ids {
                        rows.push(SessionSummary {
                            session_id: sid,
                            location: SessionLocation::Archived,
                            is_active: false,
                            parent_session: None,
                            default_branch: None,
                            branch_count: 0,
                            total_events: 0,
                            open_tasks: 0,
                            pending_gates: 0,
                            health: SessionHealth::Ok,
                            corrupt_reason: None,
                            disk_bytes: 0,
                        });
                    }
                }
                rows
            }
        };
        let plan = plan_session_lifecycle(&all_sessions, op, selector, force)?;

        if dry_run || plan.targets.is_empty() {
            return Ok(plan);
        }

        match op {
            SessionLifecycleOp::Archive => {
                self.commit_archive_unlocked(&head, &plan.targets)?;
            }
            SessionLifecycleOp::PruneLive => {
                let sessions_root = self.arlog_dir.join(SESSIONS_DIR_NAME);
                self.commit_prune_unlocked(&head, &sessions_root, &plan.targets)?;
            }
            SessionLifecycleOp::PruneArchived => {
                let archive_root = self.arlog_dir.join(ARCHIVE_DIR_NAME);
                self.commit_prune_unlocked(&head, &archive_root, &plan.targets)?;
            }
        }

        Ok(plan)
    }

    fn scan_sessions_unlocked(
        &self,
        head: &HeadPointer,
        include_live: bool,
        include_archived: bool,
    ) -> Result<(usize, Vec<SessionSummary>), ArlogError> {
        let mut total_scanned: usize = 0;
        let mut live_count: usize = 0;
        let mut rows: Vec<SessionSummary> = Vec::new();

        let sessions_root = self.arlog_dir.join(SESSIONS_DIR_NAME);
        if verify_dir_not_symlink(&sessions_root, &head.default_branch, ".arlog/sessions")? {
            let live_ids =
                collect_session_dir_ids(&sessions_root, &head.default_branch, &mut total_scanned)?;
            live_count = live_ids.len();
            if include_live {
                for sid in live_ids {
                    let sdir = sessions_root.join(&sid);
                    let is_active = sid == head.session_id;
                    let summary = self.summarize_session_dir(
                        &sdir,
                        &sid,
                        SessionLocation::Live,
                        is_active,
                        &head.default_branch,
                    )?;
                    rows.push(summary);
                }
            }
        }

        let archive_root = self.arlog_dir.join(ARCHIVE_DIR_NAME);
        if verify_dir_not_symlink(&archive_root, &head.default_branch, ".arlog/archive")? {
            let archived_ids =
                collect_session_dir_ids(&archive_root, &head.default_branch, &mut total_scanned)?;
            if include_archived {
                for sid in archived_ids {
                    let sdir = archive_root.join(&sid);
                    let summary = self.summarize_session_dir(
                        &sdir,
                        &sid,
                        SessionLocation::Archived,
                        false,
                        &head.default_branch,
                    )?;
                    rows.push(summary);
                }
            }
        }

        rows.sort_by(|a, b| {
            a.session_id.cmp(&b.session_id).then_with(|| {
                let rank = |loc: SessionLocation| match loc {
                    SessionLocation::Live => 0u8,
                    SessionLocation::Archived => 1u8,
                };
                rank(a.location).cmp(&rank(b.location))
            })
        });

        Ok((live_count, rows))
    }

    fn summarize_session_dir(
        &self,
        session_dir: &Path,
        session_id: &str,
        location: SessionLocation,
        is_active: bool,
        head_default_branch: &str,
    ) -> Result<SessionSummary, ArlogError> {
        let disk_bytes = verify_tree_and_sum_bytes(session_dir, head_default_branch)?;
        let branches_root = session_dir.join(BRANCHES_DIR_NAME);

        let branches_present = match fs::symlink_metadata(&branches_root) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(ArlogError::CorruptLedger {
                        branch: head_default_branch.to_owned(),
                        seq: None,
                        reason: format!(
                            "symlink detected at branches directory of session `{session_id}`"
                        ),
                    });
                }
                meta.file_type().is_dir()
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
            Err(source) => {
                return Err(ArlogError::Io {
                    context: "stat session branches directory",
                    source,
                });
            }
        };

        if !branches_present {
            return Ok(SessionSummary {
                session_id: session_id.to_owned(),
                location,
                is_active,
                parent_session: None,
                default_branch: None,
                branch_count: 0,
                total_events: 0,
                open_tasks: 0,
                pending_gates: 0,
                health: SessionHealth::Corrupt,
                corrupt_reason: Some("missing branches/ directory".to_owned()),
                disk_bytes,
            });
        }

        let branch_names = list_branch_names_checked(&branches_root, head_default_branch)?;
        if branch_names.is_empty() {
            return Ok(SessionSummary {
                session_id: session_id.to_owned(),
                location,
                is_active,
                parent_session: None,
                default_branch: None,
                branch_count: 0,
                total_events: 0,
                open_tasks: 0,
                pending_gates: 0,
                health: SessionHealth::Corrupt,
                corrupt_reason: Some("session contains no branches".to_owned()),
                disk_bytes,
            });
        }

        let valid_branches: Vec<&str> = branch_names
            .iter()
            .map(String::as_str)
            .filter(|b| validate_branch_name(b).is_ok())
            .collect();
        let default_branch = if is_active && valid_branches.contains(&head_default_branch) {
            Some(head_default_branch.to_owned())
        } else if valid_branches.contains(&DEFAULT_BRANCH) {
            Some(DEFAULT_BRANCH.to_owned())
        } else {
            valid_branches.first().map(|b| (*b).to_owned())
        };

        let mut parent_session: Option<Option<String>> = None;
        let mut total_events: u64 = 0;
        let mut open_tasks: usize = 0;
        let mut pending_gates: usize = 0;
        let mut any_halted = false;
        let mut first_corrupt: Option<String> = None;

        for bname in &branch_names {
            let bdir = branches_root.join(bname);
            let inspected = inspect_branch_for_summary(&bdir, session_id, bname, &self.hasher);
            match inspected {
                Ok((meta, summary)) => {
                    match &parent_session {
                        None => parent_session = Some(meta.parent_session.clone()),
                        Some(prev) if prev != &meta.parent_session => {
                            if first_corrupt.is_none() {
                                first_corrupt = Some(truncate_reason(&format!(
                                    "branch `{bname}` disagrees on parent_session metadata"
                                )));
                            }
                        }
                        Some(_) => {}
                    }
                    let local_events = summary.last_seq.saturating_sub(meta.fork_seq.unwrap_or(0));
                    total_events = total_events.saturating_add(local_events);
                    open_tasks = open_tasks.saturating_add(summary.open_tasks);
                    pending_gates = pending_gates.saturating_add(summary.pending_gates);
                    if summary.halted {
                        any_halted = true;
                    }
                    if let Some(reason) = summary.corrupt_reason
                        && first_corrupt.is_none()
                    {
                        first_corrupt = Some(truncate_reason(&format!("{bname}: {reason}")));
                    }
                }
                Err(reason) => {
                    if first_corrupt.is_none() {
                        first_corrupt = Some(truncate_reason(&format!("{bname}: {reason}")));
                    }
                }
            }
        }

        let health = if first_corrupt.is_some() {
            SessionHealth::Corrupt
        } else if any_halted {
            SessionHealth::Halted
        } else {
            SessionHealth::Ok
        };

        Ok(SessionSummary {
            session_id: session_id.to_owned(),
            location,
            is_active,
            parent_session: parent_session.flatten(),
            default_branch,
            branch_count: branch_names.len(),
            total_events,
            open_tasks,
            pending_gates,
            health,
            corrupt_reason: first_corrupt,
            disk_bytes,
        })
    }

    fn commit_archive_unlocked(
        &self,
        head: &HeadPointer,
        targets: &[SessionSummary],
    ) -> Result<(), ArlogError> {
        let sessions_root = self.arlog_dir.join(SESSIONS_DIR_NAME);
        let archive_root = self.arlog_dir.join(ARCHIVE_DIR_NAME);

        let archive_exists =
            verify_dir_not_symlink(&archive_root, &head.default_branch, ".arlog/archive")?;

        // Pre-flight disk verification for every target BEFORE creating `.arlog/archive/` or moving anything.
        for target in targets {
            let src = sessions_root.join(&target.session_id);
            let _ = verify_tree_and_sum_bytes(&src, &head.default_branch)?;
            if archive_exists {
                let dst = archive_root.join(&target.session_id);
                match fs::symlink_metadata(&dst) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() {
                            return Err(ArlogError::CorruptLedger {
                                branch: head.default_branch.clone(),
                                seq: None,
                                reason: format!(
                                    "symlink detected at archive destination `.arlog/archive/{}`",
                                    target.session_id
                                ),
                            });
                        }
                        return Err(ArlogError::SessionAlreadyArchived {
                            session_id: target.session_id.clone(),
                        });
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                    Err(source) => {
                        return Err(ArlogError::Io {
                            context: "stat archive destination",
                            source,
                        });
                    }
                }
            }
        }

        if !archive_exists {
            fs::create_dir(&archive_root).map_err(|source| ArlogError::Io {
                context: "create .arlog/archive directory",
                source,
            })?;
            sync_dir(&self.arlog_dir)?;
        }

        let mut moved: Vec<(PathBuf, PathBuf)> = Vec::with_capacity(targets.len());
        for target in targets {
            let src = sessions_root.join(&target.session_id);
            let dst = archive_root.join(&target.session_id);
            if let Err(source) = fs::rename(&src, &dst) {
                for (orig_src, orig_dst) in moved.iter().rev() {
                    let _ = fs::rename(orig_dst, orig_src);
                }
                return Err(ArlogError::Io {
                    context: "move session directory to .arlog/archive/",
                    source,
                });
            }
            moved.push((src, dst));
        }

        sync_dir(&archive_root)?;
        sync_dir(&sessions_root)?;
        Ok(())
    }

    fn commit_prune_unlocked(
        &self,
        head: &HeadPointer,
        parent_root: &Path,
        targets: &[SessionSummary],
    ) -> Result<(), ArlogError> {
        let _ = verify_dir_not_symlink(parent_root, &head.default_branch, "prune parent dir")?;

        // Pre-flight symlink-free walk of every target tree before deleting anything.
        for target in targets {
            let dir = parent_root.join(&target.session_id);
            let _ = verify_tree_and_sum_bytes(&dir, &head.default_branch)?;
        }

        for target in targets {
            let dir = parent_root.join(&target.session_id);
            remove_dir_tree_no_symlinks(&dir, &head.default_branch)?;
        }

        sync_dir(parent_root)?;
        Ok(())
    }
}

pub(crate) fn verify_dir_not_symlink(
    path: &Path,
    branch_ctx: &str,
    label: &str,
) -> Result<bool, ArlogError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(ArlogError::CorruptLedger {
                    branch: branch_ctx.to_owned(),
                    seq: None,
                    reason: format!("symlink detected at {label}"),
                });
            }
            if !meta.file_type().is_dir() {
                return Err(ArlogError::CorruptLedger {
                    branch: branch_ctx.to_owned(),
                    seq: None,
                    reason: format!("{label} is not a directory"),
                });
            }
            Ok(true)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(source) => Err(ArlogError::Io {
            context: "stat ledger directory",
            source,
        }),
    }
}

pub(crate) fn list_branch_names_checked(
    branches_root: &Path,
    branch_ctx: &str,
) -> Result<Vec<String>, ArlogError> {
    if !verify_dir_not_symlink(branches_root, branch_ctx, "branches directory")? {
        return Ok(Vec::new());
    }
    let mut names = Vec::new();
    let mut raw_entries_seen: usize = 0;
    for entry in fs::read_dir(branches_root).map_err(|source| ArlogError::Io {
        context: "read branches directory",
        source,
    })? {
        let entry = entry.map_err(|source| ArlogError::Io {
            context: "read branch directory entry",
            source,
        })?;
        raw_entries_seen = raw_entries_seen.saturating_add(1);
        if raw_entries_seen > MAX_SCAN_BRANCHES_PER_SESSION {
            return Err(ArlogError::SessionLimitExceeded {
                count: raw_entries_seen,
                max: MAX_SCAN_BRANCHES_PER_SESSION,
            });
        }
        let ftype = entry.file_type().map_err(|source| ArlogError::Io {
            context: "stat branch directory entry",
            source,
        })?;
        if ftype.is_symlink() {
            return Err(ArlogError::CorruptLedger {
                branch: branch_ctx.to_owned(),
                seq: None,
                reason: "symlink detected inside branches directory".to_owned(),
            });
        }
        if !ftype.is_dir() {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            return Err(ArlogError::CorruptLedger {
                branch: branch_ctx.to_owned(),
                seq: None,
                reason: "non-UTF-8 branch directory name detected".to_owned(),
            });
        };
        names.push(name);
    }
    names.sort();
    Ok(names)
}

fn collect_session_dir_ids(
    root: &Path,
    branch_ctx: &str,
    total_scanned: &mut usize,
) -> Result<Vec<String>, ArlogError> {
    let mut ids = Vec::new();
    for entry in fs::read_dir(root).map_err(|source| ArlogError::Io {
        context: "read sessions directory",
        source,
    })? {
        let entry = entry.map_err(|source| ArlogError::Io {
            context: "read session directory entry",
            source,
        })?;
        *total_scanned = total_scanned.saturating_add(1);
        if *total_scanned > MAX_SCAN_SESSIONS {
            return Err(ArlogError::SessionLimitExceeded {
                count: *total_scanned,
                max: MAX_SCAN_SESSIONS,
            });
        }
        let ftype = entry.file_type().map_err(|source| ArlogError::Io {
            context: "stat session directory entry",
            source,
        })?;
        if ftype.is_symlink() {
            return Err(ArlogError::CorruptLedger {
                branch: branch_ctx.to_owned(),
                seq: None,
                reason: format!("symlink detected inside {}", root.display()),
            });
        }
        if !ftype.is_dir() {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            return Err(ArlogError::CorruptLedger {
                branch: branch_ctx.to_owned(),
                seq: None,
                reason: format!(
                    "non-UTF-8 session directory entry inside {}",
                    root.display()
                ),
            });
        };
        if validate_session_id(&name).is_err() {
            return Err(ArlogError::CorruptLedger {
                branch: branch_ctx.to_owned(),
                seq: None,
                reason: format!("invalid session directory name `{name}`"),
            });
        }
        ids.push(name);
    }
    ids.sort();
    Ok(ids)
}

fn verify_tree_and_sum_bytes(root: &Path, branch_ctx: &str) -> Result<u64, ArlogError> {
    if !verify_dir_not_symlink(root, branch_ctx, "session directory")? {
        return Err(ArlogError::CorruptLedger {
            branch: branch_ctx.to_owned(),
            seq: None,
            reason: format!("expected session directory `{}` to exist", root.display()),
        });
    }

    let mut stack: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];
    let mut entries_seen: usize = 0;
    let mut total_bytes: u64 = 0;

    while let Some((dir, depth)) = stack.pop() {
        if depth > MAX_PRUNE_WALK_DEPTH {
            return Err(ArlogError::CorruptLedger {
                branch: branch_ctx.to_owned(),
                seq: None,
                reason: format!(
                    "session directory nesting exceeds maximum depth of {MAX_PRUNE_WALK_DEPTH}"
                ),
            });
        }
        for entry in fs::read_dir(&dir).map_err(|source| ArlogError::Io {
            context: "walk session directory tree",
            source,
        })? {
            let entry = entry.map_err(|source| ArlogError::Io {
                context: "read session tree entry",
                source,
            })?;
            entries_seen = entries_seen.saturating_add(1);
            if entries_seen > MAX_PRUNE_WALK_ENTRIES {
                return Err(ArlogError::CorruptLedger {
                    branch: branch_ctx.to_owned(),
                    seq: None,
                    reason: format!(
                        "session directory exceeds maximum of {MAX_PRUNE_WALK_ENTRIES} entries"
                    ),
                });
            }
            let ftype = entry.file_type().map_err(|source| ArlogError::Io {
                context: "stat session tree entry",
                source,
            })?;
            if ftype.is_symlink() {
                return Err(ArlogError::CorruptLedger {
                    branch: branch_ctx.to_owned(),
                    seq: None,
                    reason: format!("symlink detected inside session tree `{}`", root.display()),
                });
            }
            if ftype.is_dir() {
                stack.push((entry.path(), depth.saturating_add(1)));
            } else if ftype.is_file() {
                let meta = fs::symlink_metadata(entry.path()).map_err(|source| ArlogError::Io {
                    context: "stat session file size",
                    source,
                })?;
                if meta.file_type().is_symlink() {
                    return Err(ArlogError::CorruptLedger {
                        branch: branch_ctx.to_owned(),
                        seq: None,
                        reason: format!(
                            "symlink detected inside session tree `{}`",
                            root.display()
                        ),
                    });
                }
                total_bytes = total_bytes.saturating_add(meta.len());
            } else {
                return Err(ArlogError::CorruptLedger {
                    branch: branch_ctx.to_owned(),
                    seq: None,
                    reason: format!(
                        "non-regular filesystem entry detected inside session tree `{}`",
                        root.display()
                    ),
                });
            }
        }
    }

    Ok(total_bytes)
}

fn remove_dir_tree_no_symlinks(root: &Path, branch_ctx: &str) -> Result<(), ArlogError> {
    let mut entries_seen: usize = 0;
    remove_dir_recursive(root, branch_ctx, 0, &mut entries_seen)
}

fn remove_dir_recursive(
    dir: &Path,
    branch_ctx: &str,
    depth: usize,
    entries_seen: &mut usize,
) -> Result<(), ArlogError> {
    if depth > MAX_PRUNE_WALK_DEPTH {
        return Err(ArlogError::CorruptLedger {
            branch: branch_ctx.to_owned(),
            seq: None,
            reason: format!(
                "session directory nesting exceeds maximum depth of {MAX_PRUNE_WALK_DEPTH}"
            ),
        });
    }
    if !verify_dir_not_symlink(dir, branch_ctx, "pruned session directory")? {
        return Ok(());
    }
    for entry in fs::read_dir(dir).map_err(|source| ArlogError::Io {
        context: "read pruned session directory",
        source,
    })? {
        let entry = entry.map_err(|source| ArlogError::Io {
            context: "read pruned session entry",
            source,
        })?;
        *entries_seen = entries_seen.saturating_add(1);
        if *entries_seen > MAX_PRUNE_WALK_ENTRIES {
            return Err(ArlogError::CorruptLedger {
                branch: branch_ctx.to_owned(),
                seq: None,
                reason: format!(
                    "session directory exceeds maximum of {MAX_PRUNE_WALK_ENTRIES} entries"
                ),
            });
        }
        let ftype = entry.file_type().map_err(|source| ArlogError::Io {
            context: "stat pruned session entry",
            source,
        })?;
        if ftype.is_symlink() {
            return Err(ArlogError::CorruptLedger {
                branch: branch_ctx.to_owned(),
                seq: None,
                reason: format!("symlink detected during prune in `{}`", dir.display()),
            });
        }
        let path = entry.path();
        if ftype.is_dir() {
            remove_dir_recursive(&path, branch_ctx, depth.saturating_add(1), entries_seen)?;
        } else {
            fs::remove_file(&path).map_err(|source| ArlogError::Io {
                context: "remove pruned session file",
                source,
            })?;
        }
    }
    fs::remove_dir(dir).map_err(|source| ArlogError::Io {
        context: "remove pruned session directory",
        source,
    })
}

fn summarize_branch_dir<H: Hasher>(
    branch_dir: &Path,
    session_id: &str,
    branch_name: &str,
    hasher: &H,
) -> BranchSummary {
    match inspect_branch_for_summary(branch_dir, session_id, branch_name, hasher) {
        Ok((_meta, summary)) => summary,
        Err(reason) => BranchSummary {
            branch: branch_name.to_owned(),
            is_default: false,
            parent_branch: None,
            fork_seq: None,
            last_seq: 0,
            halted: false,
            halt_reason: None,
            open_tasks: 0,
            pending_gates: 0,
            corrupt_reason: Some(truncate_reason(&reason)),
        },
    }
}

fn inspect_branch_for_summary<H: Hasher>(
    branch_dir: &Path,
    session_id: &str,
    branch_name: &str,
    hasher: &H,
) -> Result<(BranchMeta, BranchSummary), String> {
    validate_branch_name(branch_name).map_err(|e| e.to_string())?;
    let meta: BranchMeta = read_json_file_bounded(
        &branch_dir.join(META_FILE_NAME),
        MAX_METADATA_JSON_BYTES,
        "read branch meta",
    )
    .map_err(|e| e.to_string())?;
    meta.validate().map_err(|e| e.to_string())?;
    if meta.session_id != session_id || meta.branch != branch_name {
        return Err("branch meta session_id or branch name mismatch".to_owned());
    }

    let mut state: SessionState = read_json_file_bounded(
        &branch_dir.join(STATE_FILE_NAME),
        MAX_STATE_JSON_BYTES,
        "read branch state",
    )
    .map_err(|e| e.to_string())?;
    validate_state_matches_meta(&meta, &state).map_err(|e| e.to_string())?;

    let mut corrupt_reason: Option<String> = None;
    if !state.halted {
        match scan_local_branch_events(branch_dir, &meta, hasher) {
            Ok(scan) => {
                if let Err(err) = verify_state_not_ahead_of_log(&meta, &state, &scan.events) {
                    corrupt_reason = Some(truncate_reason(&err.to_string()));
                } else {
                    for ev in &scan.events {
                        if ev.seq > state.last_seq {
                            state.apply_event(ev);
                        }
                    }
                    if let Some(torn) = scan.torn_tail {
                        corrupt_reason = Some(truncate_reason(&format!(
                            "unrecovered torn tail ({} bytes)",
                            torn.tail_len_bytes
                        )));
                    }
                }
            }
            Err(err) => {
                corrupt_reason = Some(truncate_reason(&err.to_string()));
            }
        }
    }

    let open_tasks = state
        .tasks
        .values()
        .filter(|t| {
            matches!(
                t.status,
                TaskStatus::Pending
                    | TaskStatus::InProgress
                    | TaskStatus::Blocked
                    | TaskStatus::Failed
            )
        })
        .count();
    let pending_gates = state.pending_gates.len();

    let summary = BranchSummary {
        branch: branch_name.to_owned(),
        is_default: false,
        parent_branch: meta.parent_branch.clone(),
        fork_seq: meta.fork_seq,
        last_seq: state.last_seq,
        halted: state.halted,
        halt_reason: state.halt_reason.clone(),
        open_tasks,
        pending_gates,
        corrupt_reason,
    };
    Ok((meta, summary))
}

fn truncate_reason(raw: &str) -> String {
    crate::adapters::outbound::projector::sanitize::sanitize_single_line(
        raw,
        MAX_CORRUPT_REASON_BYTES,
    )
}
