use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use crate::core::domain::{
    BranchMeta, BranchSyncOutcome, BranchSyncSummary, Event, FastForwardWrite, GENESIS_HASH,
    LocalBranchState, LocalWorkspaceSnapshot, MAX_BRANCH_NAME_BYTES, MAX_SYNC_BRANCHES_PER_SESSION,
    MAX_SYNC_SESSIONS, PlannedBranchWrite, ReparentedBranchWrite, SessionState, SyncBranchSnapshot,
    SyncBundlePayload, SyncHeadPointer, SyncPlan, SyncSessionSnapshot, validate_branch_name,
    validate_serialized_event_size,
};
use crate::core::ports::{Hasher, SignatureVerifier};
use crate::core::services::replay::verify_event_attestations_monotonic;
use crate::error::ArlogError;

const MAX_PLANNER_FORK_DEPTH: usize = 64;
const MAX_AUTOFORK_MACHINE_SHORT_BYTES: usize = 12;

#[derive(Clone)]
struct DagBranch {
    meta: BranchMeta,
    local_events: Arc<[Event]>,
}

/// Zero-duplication in-memory branch DAG for a single session.
/// Each branch stores only its own local events behind `Arc<[Event]>`, avoiding O(B * N)
/// ancestor cloning when a session contains many child forks of a large root branch.
#[derive(Clone, Default)]
struct SessionDag {
    branches: BTreeMap<String, DagBranch>,
}

impl SessionDag {
    fn insert(&mut self, name: String, meta: BranchMeta, local_events: Arc<[Event]>) {
        self.branches.insert(name, DagBranch { meta, local_events });
    }

    fn tip_seq(&self, branch: &str) -> u64 {
        let Some(entry) = self.branches.get(branch) else {
            return 0;
        };
        entry
            .local_events
            .last()
            .map(|e| e.seq)
            .unwrap_or_else(|| entry.meta.fork_seq.unwrap_or(0))
    }

    /// Returns root-to-tip slices of events belonging to `branch`, respecting monotonic
    /// minimum fork-seq ceilings along the ancestry chain without cloning any `Event`.
    fn segments_for(&self, branch: &str) -> Result<Vec<&[Event]>, ArlogError> {
        let mut stack: Vec<(&[Event], Option<u64>)> = Vec::new();
        let mut cur = branch;
        let mut next_limit: Option<u64> = None;
        let mut visited: BTreeSet<&str> = BTreeSet::new();

        loop {
            if stack.len() >= MAX_PLANNER_FORK_DEPTH {
                return Err(ArlogError::CorruptLedger {
                    branch: branch.to_owned(),
                    seq: None,
                    reason: format!(
                        "fork ancestry exceeds maximum depth of {MAX_PLANNER_FORK_DEPTH}"
                    ),
                });
            }
            if !visited.insert(cur) {
                return Err(ArlogError::CorruptLedger {
                    branch: branch.to_owned(),
                    seq: None,
                    reason: format!("cyclic fork ancestry detected at branch `{cur}`"),
                });
            }
            let entry = self
                .branches
                .get(cur)
                .ok_or_else(|| ArlogError::BranchNotFound {
                    branch: cur.to_owned(),
                })?;

            let slice = match next_limit {
                Some(limit) => {
                    let base = entry.meta.fork_seq.unwrap_or(0);
                    let take = usize::try_from(limit.saturating_sub(base))
                        .unwrap_or(entry.local_events.len())
                        .min(entry.local_events.len());
                    entry.local_events.get(..take).unwrap_or(&[])
                }
                None => &entry.local_events,
            };
            stack.push((slice, next_limit));

            match (&entry.meta.parent_branch, entry.meta.fork_seq) {
                (Some(parent), Some(f_seq)) => {
                    cur = parent.as_str();
                    next_limit = Some(next_limit.map_or(f_seq, |lim| lim.min(f_seq)));
                }
                (None, None) => break,
                _ => {
                    return Err(ArlogError::CorruptLedger {
                        branch: branch.to_owned(),
                        seq: entry.meta.fork_seq,
                        reason: "inconsistent parent_branch / fork_seq".to_owned(),
                    });
                }
            }
        }

        stack.reverse();
        Ok(stack.into_iter().map(|(s, _)| s).collect())
    }

    fn event_at(&self, branch: &str, target_seq: u64) -> Result<Option<&Event>, ArlogError> {
        if target_seq == 0 {
            return Ok(None);
        }
        let mut cur = branch;
        let mut visited: BTreeSet<&str> = BTreeSet::new();
        for _ in 0..MAX_PLANNER_FORK_DEPTH {
            if !visited.insert(cur) {
                return Err(ArlogError::CorruptLedger {
                    branch: branch.to_owned(),
                    seq: Some(target_seq),
                    reason: format!("cyclic fork ancestry detected at branch `{cur}`"),
                });
            }
            let entry = self
                .branches
                .get(cur)
                .ok_or_else(|| ArlogError::BranchNotFound {
                    branch: cur.to_owned(),
                })?;
            let base = entry.meta.fork_seq.unwrap_or(0);
            if target_seq > base {
                let offset = usize::try_from(target_seq - base - 1).unwrap_or(usize::MAX);
                return Ok(entry.local_events.get(offset));
            }
            match &entry.meta.parent_branch {
                Some(parent) => cur = parent.as_str(),
                None => return Ok(None),
            }
        }
        Err(ArlogError::CorruptLedger {
            branch: branch.to_owned(),
            seq: Some(target_seq),
            reason: format!("fork ancestry exceeds maximum depth of {MAX_PLANNER_FORK_DEPTH}"),
        })
    }

    fn has_signed_event_up_to(&self, branch: &str, up_to_seq: u64) -> Result<bool, ArlogError> {
        if up_to_seq == 0 {
            return Ok(false);
        }
        for seg in self.segments_for(branch)? {
            for ev in seg {
                if ev.seq > up_to_seq {
                    return Ok(false);
                }
                if ev.attestation.is_some() {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    fn slice_after(&self, branch: &str, after_seq: u64) -> Result<Vec<Event>, ArlogError> {
        let mut out = Vec::new();
        for seg in self.segments_for(branch)? {
            for ev in seg {
                if ev.seq > after_seq {
                    out.push(ev.clone());
                }
            }
        }
        Ok(out)
    }

    fn rebuild_state_cached(
        &self,
        branch: &str,
        state_cache: &mut BTreeMap<String, SessionState>,
    ) -> Result<SessionState, ArlogError> {
        let entry = self
            .branches
            .get(branch)
            .ok_or_else(|| ArlogError::BranchNotFound {
                branch: branch.to_owned(),
            })?;
        // Fast path: if parent's cached state is already at exact `fork_seq`, reuse it in O(1)
        // instead of re-folding large ancestor chains for every child fork.
        if let (Some(parent), Some(f_seq)) = (&entry.meta.parent_branch, entry.meta.fork_seq)
            && let Some(parent_state) = state_cache.get(parent)
            && parent_state.last_seq == f_seq
        {
            let mut state = SessionState::from_fork(&entry.meta, parent_state)?;
            for ev in entry.local_events.iter() {
                state.apply_event(ev);
            }
            state.halted = false;
            state.halt_reason = None;
            state_cache.insert(branch.to_owned(), state.clone());
            return Ok(state);
        }

        let segs = self.segments_for(branch)?;
        let state = rebuild_session_state_from_slices(&entry.meta, &segs);
        state_cache.insert(branch.to_owned(), state.clone());
        Ok(state)
    }

    fn verify_anchor(&self, meta: &BranchMeta) -> Result<(), ArlogError> {
        if let (Some(parent), Some(f_seq)) = (&meta.parent_branch, meta.fork_seq) {
            let anchor = self
                .event_at(parent, f_seq)?
                .ok_or_else(|| ArlogError::SyncConflict {
                    branch: meta.branch.clone(),
                    reason: format!("parent `{parent}` missing fork anchor seq {f_seq}"),
                })?;
            if anchor.seq != f_seq || anchor.hash != meta.anchor_hash {
                return Err(ArlogError::HashChainMismatch {
                    branch: meta.branch.clone(),
                    seq: f_seq,
                    expected: meta.anchor_hash.clone(),
                    found: anchor.hash.clone(),
                });
            }
        }
        Ok(())
    }
}

fn longest_common_prefix_dag(
    dag_a: &SessionDag,
    branch_a: &str,
    dag_b: &SessionDag,
    branch_b: &str,
) -> Result<u64, ArlogError> {
    let segs_a = dag_a.segments_for(branch_a)?;
    let segs_b = dag_b.segments_for(branch_b)?;
    let mut count = 0u64;
    for (ea, eb) in segs_a
        .iter()
        .flat_map(|s| s.iter())
        .zip(segs_b.iter().flat_map(|s| s.iter()))
    {
        if ea.seq == eb.seq && ea.hash == eb.hash {
            count = count.saturating_add(1);
        } else {
            break;
        }
    }
    Ok(count)
}

/// Pure, synchronous sync planner: verifies an incoming decrypted bundle against the
/// local workspace snapshot, merges the machine registry monotonically, classifies each
/// branch (UpToDate / LocalAhead / FastForward / CreatedRemote / AutoForked), reparents
/// local child forks anchored after the divergence point, and deterministically rebuilds
/// `SessionState` for every written branch.
pub fn plan_sync_import<H: Hasher, V: SignatureVerifier>(
    local: &LocalWorkspaceSnapshot,
    incoming: &SyncBundlePayload,
    sender_machine_id: &str,
    local_machine_id: Option<&str>,
    hasher: &H,
    sig_verifier: &V,
) -> Result<SyncPlan, ArlogError> {
    incoming.validate_structure()?;
    sig_verifier.verify_registry_keys(&incoming.machines)?;

    // Enforce cumulative session bound (`local ∪ incoming <= MAX_SYNC_SESSIONS`).
    let mut union_sessions: BTreeSet<&str> = local.sessions.keys().map(String::as_str).collect();
    for sid in incoming.sessions.keys() {
        union_sessions.insert(sid.as_str());
    }
    if union_sessions.len() > MAX_SYNC_SESSIONS {
        return Err(ArlogError::SyncConflict {
            branch: incoming.head.default_branch.clone(),
            reason: format!(
                "combined workspace session count ({}) exceeds maximum of {MAX_SYNC_SESSIONS}",
                union_sessions.len()
            ),
        });
    }

    let (merged_registry, registry_changed, machines_changed) = match &local.machines {
        Some(local_reg) => {
            local_reg.validate()?;
            sig_verifier.verify_registry_keys(local_reg)?;
            let mut merged = local_reg.clone();
            let changed = merged.merge_monotonic(&incoming.machines)?;
            (merged, changed > 0, changed)
        }
        None => {
            let count = incoming.machines.machines.len();
            (incoming.machines.clone(), true, count)
        }
    };

    match merged_registry.machines.get(sender_machine_id) {
        None => {
            return Err(ArlogError::SignatureVerificationFailed {
                seq: None,
                machine_id: sender_machine_id.to_owned(),
                reason: "bundle sender is not enrolled in merged workspace machine registry"
                    .to_owned(),
            });
        }
        Some(rec) if rec.is_revoked() => {
            return Err(ArlogError::SignatureVerificationFailed {
                seq: None,
                machine_id: sender_machine_id.to_owned(),
                reason: "bundle sender is revoked in workspace machine registry".to_owned(),
            });
        }
        Some(_) => {}
    }

    let mut new_branches: Vec<PlannedBranchWrite> = Vec::new();
    let mut fast_forwards: Vec<FastForwardWrite> = Vec::new();
    let mut replaced_branches: Vec<PlannedBranchWrite> = Vec::new();
    let mut reparented_branches: Vec<ReparentedBranchWrite> = Vec::new();
    let mut outcomes: Vec<BranchSyncSummary> = Vec::new();

    for (sid, remote_sess) in &incoming.sessions {
        let remote_order = topological_sort_branches(&remote_sess.branches, |b| &b.meta)?;
        let remote_dag = verify_and_build_remote_dag(
            sid,
            remote_sess,
            &remote_order,
            &merged_registry,
            hasher,
            sig_verifier,
        )?;

        let Some(local_sess) = local.sessions.get(sid) else {
            // Brand-new session: import every branch in topological order using cached parent states.
            let mut state_cache: BTreeMap<String, SessionState> = BTreeMap::new();
            for bname in &remote_order {
                let bsnap = remote_sess.branches.get(bname).ok_or_else(|| {
                    ArlogError::SyncBundleInvalid {
                        reason: format!("missing branch `{bname}` in session `{sid}`"),
                    }
                })?;
                let rebuilt_state = remote_dag.rebuild_state_cached(bname, &mut state_cache)?;
                let tip_seq = rebuilt_state.last_seq;
                new_branches.push(PlannedBranchWrite {
                    session_id: sid.clone(),
                    branch: bname.clone(),
                    meta: bsnap.meta.clone(),
                    local_events: bsnap.events.clone(),
                    rebuilt_state,
                });
                outcomes.push(BranchSyncSummary {
                    session_id: sid.clone(),
                    branch: bname.clone(),
                    outcome: BranchSyncOutcome::CreatedRemote { tip_seq },
                });
            }
            continue;
        };

        // Session exists locally: build verified local DAG without copying ancestor chains.
        let local_order = topological_sort_branches(local_sess, |b| &b.meta)?;
        let local_dag = build_and_verify_local_dag(sid, local_sess, &local_order)?;

        let mut taken_branches: BTreeSet<String> = local_sess.keys().cloned().collect();
        for bname in remote_sess.branches.keys() {
            taken_branches.insert(bname.clone());
        }
        if taken_branches.len() > MAX_SYNC_BRANCHES_PER_SESSION {
            return Err(ArlogError::SyncConflict {
                branch: sid.clone(),
                reason: format!(
                    "combined branch count exceeds maximum of {MAX_SYNC_BRANCHES_PER_SESSION} per session"
                ),
            });
        }

        let mut effective_dag = local_dag.clone();
        let mut effective_state_cache: BTreeMap<String, SessionState> = BTreeMap::new();
        let mut relocations: BTreeMap<String, (u64, String)> = BTreeMap::new();
        let mut replaced_names: BTreeSet<String> = BTreeSet::new();

        for bname in &remote_order {
            let r_snap =
                remote_sess
                    .branches
                    .get(bname)
                    .ok_or_else(|| ArlogError::SyncBundleInvalid {
                        reason: format!("missing branch `{bname}` in session `{sid}`"),
                    })?;
            let r_entry =
                remote_dag
                    .branches
                    .get(bname)
                    .ok_or_else(|| ArlogError::SyncBundleInvalid {
                        reason: format!("missing verified branch `{bname}` in session `{sid}`"),
                    })?;

            let Some(l_branch) = local_sess.get(bname) else {
                // New remote branch inside an existing session.
                effective_dag.verify_anchor(&r_snap.meta)?;
                effective_dag.insert(
                    bname.clone(),
                    r_snap.meta.clone(),
                    Arc::clone(&r_entry.local_events),
                );
                let rebuilt_state =
                    effective_dag.rebuild_state_cached(bname, &mut effective_state_cache)?;
                let tip_seq = rebuilt_state.last_seq;
                new_branches.push(PlannedBranchWrite {
                    session_id: sid.clone(),
                    branch: bname.clone(),
                    meta: r_snap.meta.clone(),
                    local_events: r_snap.events.clone(),
                    rebuilt_state,
                });
                outcomes.push(BranchSyncSummary {
                    session_id: sid.clone(),
                    branch: bname.clone(),
                    outcome: BranchSyncOutcome::CreatedRemote { tip_seq },
                });
                continue;
            };

            let lcp = longest_common_prefix_dag(&local_dag, bname, &remote_dag, bname)?;
            let local_len = local_dag.tip_seq(bname);
            let remote_len = remote_dag.tip_seq(bname);

            if lcp == local_len && lcp == remote_len {
                outcomes.push(BranchSyncSummary {
                    session_id: sid.clone(),
                    branch: bname.clone(),
                    outcome: BranchSyncOutcome::UpToDate,
                });
            } else if lcp == remote_len && local_len > remote_len {
                outcomes.push(BranchSyncSummary {
                    session_id: sid.clone(),
                    branch: bname.clone(),
                    outcome: BranchSyncOutcome::LocalAhead {
                        local_seq: local_len,
                        remote_seq: remote_len,
                    },
                });
            } else if lcp == local_len && remote_len > local_len {
                // Linear fast-forward.
                ensure_not_halted(l_branch)?;
                effective_dag.verify_anchor(&r_snap.meta)?;

                // Enforce monotonic attestation across local prefix -> appended remote delta.
                let local_seen_signed = local_dag.has_signed_event_up_to(bname, local_len)?;
                let appended = remote_dag.slice_after(bname, local_len)?;
                let _ = verify_event_attestations_monotonic(
                    bname,
                    &appended,
                    Some(&merged_registry),
                    sig_verifier,
                    local_seen_signed,
                )?;

                effective_dag.insert(
                    bname.clone(),
                    r_snap.meta.clone(),
                    Arc::clone(&r_entry.local_events),
                );
                effective_state_cache.remove(bname);
                let rebuilt_state =
                    effective_dag.rebuild_state_cached(bname, &mut effective_state_cache)?;

                if l_branch.meta == r_snap.meta {
                    for ev in &appended {
                        if ev.branch != l_branch.meta.expected_event_branch(ev.seq) {
                            return Err(ArlogError::SyncConflict {
                                branch: bname.clone(),
                                reason: format!(
                                    "fast-forward event seq {} has unexpected branch `{}`",
                                    ev.seq, ev.branch
                                ),
                            });
                        }
                    }
                    fast_forwards.push(FastForwardWrite {
                        session_id: sid.clone(),
                        branch: bname.clone(),
                        appended_events: appended,
                        rebuilt_state,
                    });
                } else {
                    replaced_branches.push(PlannedBranchWrite {
                        session_id: sid.clone(),
                        branch: bname.clone(),
                        meta: r_snap.meta.clone(),
                        local_events: r_snap.events.clone(),
                        rebuilt_state,
                    });
                    replaced_names.insert(bname.clone());
                }
                outcomes.push(BranchSyncSummary {
                    session_id: sid.clone(),
                    branch: bname.clone(),
                    outcome: BranchSyncOutcome::FastForward {
                        from_seq: local_len,
                        to_seq: remote_len,
                    },
                });
            } else {
                // Offline divergence: lcp < local_len && lcp < remote_len -> Auto-Fork local tail.
                ensure_not_halted(l_branch)?;
                if taken_branches.len() >= MAX_SYNC_BRANCHES_PER_SESSION {
                    return Err(ArlogError::SyncConflict {
                        branch: bname.clone(),
                        reason: format!(
                            "cannot allocate auto-fork branch: session `{sid}` reached maximum of {MAX_SYNC_BRANCHES_PER_SESSION} branches"
                        ),
                    });
                }

                let div_seq = lcp.saturating_add(1);
                let fork_name = derive_autofork_branch_name(
                    bname,
                    local_machine_id.unwrap_or("local"),
                    div_seq,
                    &taken_branches,
                )?;
                taken_branches.insert(fork_name.clone());

                // Check whether `bname` is a colliding child fork whose parent was relocated
                // above `lcp` (i.e. `lcp < l_branch.meta.fork_seq`). If so, anchor `fork_name`
                // directly onto the relocated parent fork at `l_branch.meta.fork_seq` and move
                // only `l_branch`'s own local events (`l_branch.events`), avoiding mixed-branch
                // tails and preserving valid DAG ancestry cleanly.
                let (fork_meta, fork_local_events) = if let (Some(l_parent), Some(l_fork_seq)) =
                    (&l_branch.meta.parent_branch, l_branch.meta.fork_seq)
                    && let Some((parent_lcp, relocated_parent)) = relocations.get(l_parent)
                    && l_fork_seq > *parent_lcp
                {
                    let (relocated_from_branch, relocated_through_seq) =
                        if l_branch.events.is_empty() {
                            (None, None)
                        } else {
                            (
                                Some(uniform_tail_branch(bname, &l_branch.events)?),
                                Some(local_len),
                            )
                        };
                    let meta = BranchMeta {
                        session_id: sid.clone(),
                        parent_session: l_branch.meta.parent_session.clone(),
                        branch: fork_name.clone(),
                        parent_branch: Some(relocated_parent.clone()),
                        fork_seq: Some(l_fork_seq),
                        anchor_hash: l_branch.meta.anchor_hash.clone(),
                        relocated_from_branch,
                        relocated_through_seq,
                    };
                    meta.validate()?;
                    effective_dag.verify_anchor(&meta)?;
                    (meta, l_branch.events.clone())
                } else {
                    let local_tail = local_dag.slice_after(bname, lcp)?;
                    let orig_branch = uniform_tail_branch(bname, &local_tail)?;
                    let (parent_branch, fork_seq, anchor_hash) = if lcp == 0 {
                        (None, None, GENESIS_HASH.to_owned())
                    } else {
                        let anchor_ev = local_dag.event_at(bname, lcp)?.ok_or_else(|| {
                            ArlogError::SyncConflict {
                                branch: bname.clone(),
                                reason: "missing shared anchor event at lcp".to_owned(),
                            }
                        })?;
                        (Some(bname.clone()), Some(lcp), anchor_ev.hash.clone())
                    };
                    let meta = BranchMeta {
                        session_id: sid.clone(),
                        parent_session: l_branch.meta.parent_session.clone(),
                        branch: fork_name.clone(),
                        parent_branch,
                        fork_seq,
                        anchor_hash,
                        relocated_from_branch: Some(orig_branch),
                        relocated_through_seq: Some(local_len),
                    };
                    meta.validate()?;
                    (meta, local_tail)
                };

                // Install remote's branch at `bname` in `effective_dag` first (so `fork_name`
                // anchored at `bname@lcp` resolves `1..=lcp` cleanly from `effective_dag`),
                // and verify remote's anchor too.
                effective_dag.verify_anchor(&r_snap.meta)?;
                effective_dag.insert(
                    bname.clone(),
                    r_snap.meta.clone(),
                    Arc::clone(&r_entry.local_events),
                );
                effective_state_cache.remove(bname);
                let remote_state =
                    effective_dag.rebuild_state_cached(bname, &mut effective_state_cache)?;

                effective_dag.insert(
                    fork_name.clone(),
                    fork_meta.clone(),
                    Arc::from(fork_local_events.clone()),
                );
                effective_dag.verify_anchor(&fork_meta)?;
                let fork_state =
                    effective_dag.rebuild_state_cached(&fork_name, &mut effective_state_cache)?;

                new_branches.push(PlannedBranchWrite {
                    session_id: sid.clone(),
                    branch: fork_name.clone(),
                    meta: fork_meta,
                    local_events: fork_local_events,
                    rebuilt_state: fork_state,
                });
                relocations.insert(bname.clone(), (lcp, fork_name.clone()));

                replaced_branches.push(PlannedBranchWrite {
                    session_id: sid.clone(),
                    branch: bname.clone(),
                    meta: r_snap.meta.clone(),
                    local_events: r_snap.events.clone(),
                    rebuilt_state: remote_state,
                });
                replaced_names.insert(bname.clone());

                outcomes.push(BranchSyncSummary {
                    session_id: sid.clone(),
                    branch: bname.clone(),
                    outcome: BranchSyncOutcome::AutoForked {
                        fork_branch: fork_name,
                        divergence_seq: div_seq,
                        local_tip_seq: local_len,
                        remote_tip_seq: remote_len,
                    },
                });
            }
        }

        // Reparent any untouched local child branch anchored on a relocated divergent tail
        // in topological order, updating BOTH `meta.json` and `state.json`.
        if !relocations.is_empty() {
            for cname in &local_order {
                if replaced_names.contains(cname) {
                    continue;
                }
                let Some(cstate) = local_sess.get(cname) else {
                    continue;
                };
                if let (Some(parent), Some(f_seq)) =
                    (&cstate.meta.parent_branch, cstate.meta.fork_seq)
                    && let Some((parent_lcp, fork_branch)) = relocations.get(parent)
                    && f_seq > *parent_lcp
                {
                    ensure_not_halted(cstate)?;
                    let mut updated_meta = cstate.meta.clone();
                    updated_meta.parent_branch = Some(fork_branch.clone());
                    updated_meta.validate()?;
                    effective_dag.verify_anchor(&updated_meta)?;
                    let local_ev_arc = effective_dag
                        .branches
                        .get(cname)
                        .map(|b| Arc::clone(&b.local_events))
                        .unwrap_or_else(|| Arc::from(cstate.events.clone()));
                    effective_dag.insert(cname.clone(), updated_meta.clone(), local_ev_arc);
                    effective_state_cache.remove(cname);
                    let rebuilt_state =
                        effective_dag.rebuild_state_cached(cname, &mut effective_state_cache)?;
                    reparented_branches.push(ReparentedBranchWrite {
                        meta: updated_meta,
                        rebuilt_state,
                    });
                }
            }
        }
    }

    let new_head = compute_new_head(local, incoming);

    Ok(SyncPlan {
        merged_registry,
        registry_changed,
        machines_changed,
        new_head,
        new_branches,
        fast_forwards,
        replaced_branches,
        reparented_branches,
        outcomes,
    })
}

/// Deterministically constructs a valid, collision-free auto-fork branch name bounded to
/// `<= MAX_BRANCH_NAME_BYTES` (64 bytes): `<branch>--div-<machine_short>-<div_seq>` (with
/// `-2`, `-3`, ... collision suffixes when needed).
pub fn derive_autofork_branch_name(
    base_branch: &str,
    machine_id: &str,
    div_seq: u64,
    taken: &BTreeSet<String>,
) -> Result<String, ArlogError> {
    let clean_machine = sanitize_token_segment(machine_id, MAX_AUTOFORK_MACHINE_SHORT_BYTES, "loc");

    for attempt in 1..=(MAX_SYNC_BRANCHES_PER_SESSION.saturating_add(2)) {
        let attempt_suffix = if attempt == 1 {
            String::new()
        } else {
            format!("-{attempt}")
        };

        let fixed_overhead = "--div--".len() + div_seq.to_string().len() + attempt_suffix.len();
        let max_m_len = MAX_BRANCH_NAME_BYTES
            .saturating_sub(fixed_overhead)
            .saturating_sub(2)
            .clamp(1, clean_machine.len());
        let m_part = trim_edge_punct(clean_machine.get(..max_m_len).unwrap_or("loc"), "loc");
        let suffix = format!("--div-{m_part}-{div_seq}{attempt_suffix}");

        let base_budget = MAX_BRANCH_NAME_BYTES.saturating_sub(suffix.len());
        let base_part = if base_budget == 0 {
            String::new()
        } else {
            sanitize_base_prefix(base_branch, base_budget)
        };

        let candidate = if base_part.is_empty() {
            format!("b{suffix}")
        } else {
            format!("{base_part}{suffix}")
        };

        let candidate = if candidate.len() <= MAX_BRANCH_NAME_BYTES
            && validate_branch_name(&candidate).is_ok()
        {
            candidate
        } else {
            let fallback = format!("div-{m_part}-{div_seq}{attempt_suffix}");
            if fallback.len() <= MAX_BRANCH_NAME_BYTES && validate_branch_name(&fallback).is_ok() {
                fallback
            } else {
                format!("div-{div_seq}{attempt_suffix}")
            }
        };

        if candidate.len() <= MAX_BRANCH_NAME_BYTES
            && validate_branch_name(&candidate).is_ok()
            && !taken.contains(&candidate)
        {
            return Ok(candidate);
        }
    }

    Err(ArlogError::SyncConflict {
        branch: base_branch.to_owned(),
        reason: "exhausted collision-free auto-fork branch name attempts".to_owned(),
    })
}

fn sanitize_token_segment(input: &str, max_bytes: usize, fallback: &str) -> String {
    let mut out = String::with_capacity(max_bytes);
    let mut prev_dot = false;
    for b in input.bytes() {
        if out.len() >= max_bytes {
            break;
        }
        let ch = if b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-') {
            prev_dot = false;
            b as char
        } else if b == b'.' && !prev_dot {
            prev_dot = true;
            '.'
        } else {
            prev_dot = false;
            '-'
        };
        out.push(ch);
    }
    trim_edge_punct(&out, fallback)
}

fn sanitize_base_prefix(base_branch: &str, max_bytes: usize) -> String {
    let mut slice = base_branch
        .get(..base_branch.len().min(max_bytes))
        .unwrap_or("");
    while let Some(trimmed) = slice.strip_suffix(['.', '-']) {
        slice = trimmed;
    }
    while let Some(trimmed) = slice.strip_prefix(['.', '-']) {
        slice = trimmed;
    }
    slice.replace("..", "_")
}

fn trim_edge_punct(s: &str, fallback: &str) -> String {
    let trimmed = s.trim_matches(|c: char| c == '.' || c == '-');
    if trimmed.is_empty() {
        fallback.to_owned()
    } else {
        trimmed.to_owned()
    }
}

pub fn rebuild_session_state(meta: &BranchMeta, full_events: &[Event]) -> SessionState {
    rebuild_session_state_from_slices(meta, &[full_events])
}

fn rebuild_session_state_from_slices(meta: &BranchMeta, slices: &[&[Event]]) -> SessionState {
    let mut rebuilt = SessionState::new_session_root(
        meta.session_id.clone(),
        meta.branch.clone(),
        meta.parent_session.clone(),
    );
    rebuilt.parent_branch = meta.parent_branch.clone();
    rebuilt.fork_seq = meta.fork_seq;
    rebuilt.anchor_hash = meta.anchor_hash.clone();
    if let Some(fork_seq) = meta.fork_seq {
        rebuilt.last_seq = fork_seq;
        rebuilt.last_hash = meta.anchor_hash.clone();
    }
    for slice in slices {
        for ev in *slice {
            rebuilt.apply_event(ev);
        }
    }
    rebuilt.halted = false;
    rebuilt.halt_reason = None;
    rebuilt
}

fn ensure_not_halted(branch: &LocalBranchState) -> Result<(), ArlogError> {
    if branch.halted {
        return Err(ArlogError::BranchHalted {
            branch: branch.meta.branch.clone(),
            reason: branch
                .halt_reason
                .clone()
                .unwrap_or_else(|| "branch is halted".to_owned()),
        });
    }
    Ok(())
}

fn uniform_tail_branch(branch_name: &str, tail: &[Event]) -> Result<String, ArlogError> {
    let first = tail.first().ok_or_else(|| ArlogError::SyncConflict {
        branch: branch_name.to_owned(),
        reason: "empty divergent local tail".to_owned(),
    })?;
    let expected = first.branch.as_str();
    if tail.iter().any(|ev| ev.branch != expected) {
        return Err(ArlogError::SyncConflict {
            branch: branch_name.to_owned(),
            reason: "divergent local tail spans multiple historical branch names and cannot be relocated without rewriting hashes".to_owned(),
        });
    }
    Ok(expected.to_owned())
}

fn topological_sort_branches<T, F>(
    branches: &BTreeMap<String, T>,
    get_meta: F,
) -> Result<Vec<String>, ArlogError>
where
    F: Fn(&T) -> &BranchMeta,
{
    let mut order = Vec::with_capacity(branches.len());
    let mut visited: BTreeSet<String> = BTreeSet::new();
    let mut visiting: BTreeSet<String> = BTreeSet::new();

    for name in branches.keys() {
        topo_visit(
            name,
            branches,
            &get_meta,
            0,
            &mut visited,
            &mut visiting,
            &mut order,
        )?;
    }
    Ok(order)
}

fn topo_visit<T, F>(
    name: &str,
    branches: &BTreeMap<String, T>,
    get_meta: &F,
    depth: usize,
    visited: &mut BTreeSet<String>,
    visiting: &mut BTreeSet<String>,
    order: &mut Vec<String>,
) -> Result<(), ArlogError>
where
    F: Fn(&T) -> &BranchMeta,
{
    if visited.contains(name) {
        return Ok(());
    }
    if depth >= MAX_PLANNER_FORK_DEPTH {
        return Err(ArlogError::CorruptLedger {
            branch: name.to_owned(),
            seq: None,
            reason: format!("fork ancestry exceeds maximum depth of {MAX_PLANNER_FORK_DEPTH}"),
        });
    }
    if !visiting.insert(name.to_owned()) {
        return Err(ArlogError::CorruptLedger {
            branch: name.to_owned(),
            seq: None,
            reason: format!("cyclic fork ancestry detected at branch `{name}`"),
        });
    }
    let item = branches
        .get(name)
        .ok_or_else(|| ArlogError::BranchNotFound {
            branch: name.to_owned(),
        })?;
    let meta = get_meta(item);
    if let Some(parent) = &meta.parent_branch {
        if !branches.contains_key(parent) {
            return Err(ArlogError::CorruptLedger {
                branch: name.to_owned(),
                seq: meta.fork_seq,
                reason: format!("parent branch `{parent}` missing from session"),
            });
        }
        topo_visit(
            parent,
            branches,
            get_meta,
            depth.saturating_add(1),
            visited,
            visiting,
            order,
        )?;
    }
    visiting.remove(name);
    visited.insert(name.to_owned());
    order.push(name.to_owned());
    Ok(())
}

fn verify_and_build_remote_dag<H: Hasher, V: SignatureVerifier>(
    session_id: &str,
    sess: &SyncSessionSnapshot,
    order: &[String],
    registry: &crate::core::domain::MachineRegistry,
    hasher: &H,
    sig_verifier: &V,
) -> Result<SessionDag, ArlogError> {
    let mut dag = SessionDag::default();

    for bname in order {
        let bsnap: &SyncBranchSnapshot =
            sess.branches
                .get(bname)
                .ok_or_else(|| ArlogError::SyncBundleInvalid {
                    reason: format!("missing branch `{bname}` in session `{session_id}`"),
                })?;
        bsnap.meta.validate()?;

        let prior_signed = match (&bsnap.meta.parent_branch, bsnap.meta.fork_seq) {
            (Some(parent), Some(f_seq)) => {
                let anchor =
                    dag.event_at(parent, f_seq)?
                        .ok_or_else(|| ArlogError::CorruptLedger {
                            branch: bname.clone(),
                            seq: Some(f_seq),
                            reason: format!("parent `{parent}` missing anchor seq {f_seq}"),
                        })?;
                if anchor.hash != bsnap.meta.anchor_hash {
                    return Err(ArlogError::HashChainMismatch {
                        branch: bname.clone(),
                        seq: f_seq,
                        expected: bsnap.meta.anchor_hash.clone(),
                        found: anchor.hash.clone(),
                    });
                }
                dag.has_signed_event_up_to(parent, f_seq)?
            }
            (None, None) => false,
            _ => {
                return Err(ArlogError::CorruptLedger {
                    branch: bname.clone(),
                    seq: bsnap.meta.fork_seq,
                    reason: "inconsistent parent_branch / fork_seq".to_owned(),
                });
            }
        };

        let mut expected_seq = bsnap.meta.fork_seq.unwrap_or(0).saturating_add(1);
        let mut expected_prev_hash = bsnap.meta.anchor_hash.as_str();

        for ev in &bsnap.events {
            ev.validate_envelope()?;
            let serialized =
                serde_json::to_vec(ev).map_err(|source| ArlogError::Serialization {
                    context: "validate sync event serialized size",
                    source,
                })?;
            validate_serialized_event_size(&serialized)?;
            if serialized.contains(&b'\n') || serialized.contains(&b'\r') {
                return Err(ArlogError::SyncBundleInvalid {
                    reason: format!(
                        "event seq {} on branch `{bname}` contains illegal newline bytes",
                        ev.seq
                    ),
                });
            }
            if ev.session != session_id {
                return Err(ArlogError::CorruptLedger {
                    branch: bname.clone(),
                    seq: Some(ev.seq),
                    reason: "event session does not match branch session".to_owned(),
                });
            }
            if ev.branch != bsnap.meta.expected_event_branch(ev.seq) {
                return Err(ArlogError::CorruptLedger {
                    branch: bname.clone(),
                    seq: Some(ev.seq),
                    reason: format!(
                        "event branch `{}` does not match expected `{}`",
                        ev.branch,
                        bsnap.meta.expected_event_branch(ev.seq)
                    ),
                });
            }
            if ev.seq != expected_seq {
                return Err(ArlogError::CorruptLedger {
                    branch: bname.clone(),
                    seq: Some(ev.seq),
                    reason: format!("expected seq {expected_seq}, found {}", ev.seq),
                });
            }
            if ev.prev_hash != expected_prev_hash {
                return Err(ArlogError::HashChainMismatch {
                    branch: bname.clone(),
                    seq: ev.seq,
                    expected: expected_prev_hash.to_owned(),
                    found: ev.prev_hash.clone(),
                });
            }
            if ev.hash.is_empty() || !hasher.verify_event_hash(ev)? {
                let expected = hasher.compute_event_hash(ev)?;
                return Err(ArlogError::HashChainMismatch {
                    branch: bname.clone(),
                    seq: ev.seq,
                    expected,
                    found: ev.hash.clone(),
                });
            }
            expected_prev_hash = ev.hash.as_str();
            expected_seq =
                expected_seq
                    .checked_add(1)
                    .ok_or_else(|| ArlogError::CorruptLedger {
                        branch: bname.clone(),
                        seq: Some(ev.seq),
                        reason: "sequence number overflow".to_owned(),
                    })?;
        }

        if let Some(through) = bsnap.meta.relocated_through_seq {
            let tip_seq = bsnap
                .events
                .last()
                .map(|e| e.seq)
                .unwrap_or(bsnap.meta.fork_seq.unwrap_or(0));
            if tip_seq < through {
                return Err(ArlogError::CorruptLedger {
                    branch: bname.clone(),
                    seq: Some(through),
                    reason: format!(
                        "relocated branch tip seq {tip_seq} is behind relocated_through_seq {through}"
                    ),
                });
            }
        }

        let _ = verify_event_attestations_monotonic(
            bname,
            &bsnap.events,
            Some(registry),
            sig_verifier,
            prior_signed,
        )?;

        dag.insert(
            bname.clone(),
            bsnap.meta.clone(),
            Arc::from(bsnap.events.as_slice()),
        );
    }
    Ok(dag)
}

fn build_and_verify_local_dag(
    session_id: &str,
    local_sess: &BTreeMap<String, LocalBranchState>,
    order: &[String],
) -> Result<SessionDag, ArlogError> {
    let mut dag = SessionDag::default();
    for bname in order {
        let lbranch = local_sess
            .get(bname)
            .ok_or_else(|| ArlogError::BranchNotFound {
                branch: bname.clone(),
            })?;
        lbranch.meta.validate()?;
        if let (Some(parent), Some(f_seq)) = (&lbranch.meta.parent_branch, lbranch.meta.fork_seq) {
            let anchor = dag.event_at(parent, f_seq)?.ok_or_else(|| {
                ArlogError::CorruptLedger {
                    branch: bname.clone(),
                    seq: Some(f_seq),
                    reason: format!(
                        "local parent `{parent}` missing anchor seq {f_seq} in session `{session_id}`"
                    ),
                }
            })?;
            if anchor.hash != lbranch.meta.anchor_hash {
                return Err(ArlogError::HashChainMismatch {
                    branch: bname.clone(),
                    seq: f_seq,
                    expected: lbranch.meta.anchor_hash.clone(),
                    found: anchor.hash.clone(),
                });
            }
        }
        dag.insert(
            bname.clone(),
            lbranch.meta.clone(),
            Arc::from(lbranch.events.as_slice()),
        );
    }
    Ok(dag)
}

fn compute_new_head(
    local: &LocalWorkspaceSnapshot,
    incoming: &SyncBundlePayload,
) -> Option<SyncHeadPointer> {
    if incoming.head.session_id == local.head.session_id {
        return None;
    }
    // Only treat the local workspace as an unbootstrapped empty init when it has at most
    // 1 session, zero events, and no `parent_session` (preventing HEAD rewind after
    // `arlog session new` without `--carry-open`).
    let local_unbootstrapped_empty = local.sessions.len() <= 1
        && local
            .sessions
            .get(&local.head.session_id)
            .is_none_or(|branches| {
                branches
                    .values()
                    .all(|b| b.events.is_empty() && b.meta.parent_session.is_none())
            });
    if local_unbootstrapped_empty {
        return Some(incoming.head.clone());
    }
    if is_session_descendant(
        &incoming.sessions,
        &local.sessions,
        &incoming.head.session_id,
        &local.head.session_id,
    ) {
        return Some(incoming.head.clone());
    }
    None
}

fn is_session_descendant(
    remote_sessions: &BTreeMap<String, SyncSessionSnapshot>,
    local_sessions: &BTreeMap<String, BTreeMap<String, LocalBranchState>>,
    candidate_session: &str,
    ancestor_session: &str,
) -> bool {
    let mut cur = candidate_session.to_owned();
    let mut visited = BTreeSet::new();
    for _ in 0..MAX_SYNC_SESSIONS {
        if !visited.insert(cur.clone()) {
            return false;
        }
        let parent = remote_sessions
            .get(&cur)
            .and_then(|s| {
                s.branches
                    .values()
                    .find_map(|b| b.meta.parent_session.clone())
            })
            .or_else(|| {
                local_sessions
                    .get(&cur)
                    .and_then(|bmap| bmap.values().find_map(|b| b.meta.parent_session.clone()))
            });
        let Some(p) = parent else {
            return false;
        };
        if p == ancestor_session {
            return true;
        }
        cur = p;
    }
    false
}

/// Pure in-memory state transition applying a validated `SyncPlan` onto a `LocalWorkspaceSnapshot`.
/// Used by multi-peer sync pulls to validate all incoming bundles sequentially in memory before
/// committing a single byte to `.arlog/`.
pub fn apply_plan_to_snapshot(snapshot: &mut LocalWorkspaceSnapshot, plan: &SyncPlan) {
    if plan.registry_changed || snapshot.machines.is_none() {
        snapshot.machines = Some(plan.merged_registry.clone());
    }
    for bw in &plan.new_branches {
        snapshot
            .sessions
            .entry(bw.session_id.clone())
            .or_default()
            .insert(
                bw.branch.clone(),
                LocalBranchState {
                    meta: bw.meta.clone(),
                    events: bw.local_events.clone(),
                    halted: bw.rebuilt_state.halted,
                    halt_reason: bw.rebuilt_state.halt_reason.clone(),
                },
            );
    }
    for rep in &plan.reparented_branches {
        if let Some(bstate) = snapshot
            .sessions
            .get_mut(&rep.meta.session_id)
            .and_then(|branches| branches.get_mut(&rep.meta.branch))
        {
            bstate.meta = rep.meta.clone();
        }
    }
    for bw in &plan.replaced_branches {
        snapshot
            .sessions
            .entry(bw.session_id.clone())
            .or_default()
            .insert(
                bw.branch.clone(),
                LocalBranchState {
                    meta: bw.meta.clone(),
                    events: bw.local_events.clone(),
                    halted: bw.rebuilt_state.halted,
                    halt_reason: bw.rebuilt_state.halt_reason.clone(),
                },
            );
    }
    for ff in &plan.fast_forwards {
        if let Some(bstate) = snapshot
            .sessions
            .get_mut(&ff.session_id)
            .and_then(|branches| branches.get_mut(&ff.branch))
        {
            bstate.events.extend(ff.appended_events.iter().cloned());
        }
    }
    if let Some(new_head) = &plan.new_head {
        snapshot.head = new_head.clone();
    }
}
