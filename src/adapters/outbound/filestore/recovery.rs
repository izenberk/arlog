use std::collections::HashSet;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use crate::adapters::outbound::filestore::io::{
    MAX_METADATA_JSON_BYTES, MAX_STATE_JSON_BYTES, atomic_write_json, open_regular_file_nofollow,
    read_json_file_bounded,
};
use crate::adapters::outbound::filestore::segments::{
    MAX_FORK_DEPTH, SegmentAnomaly, TornTailInfo, append_line_with_rotation, list_segments,
    quarantine_and_truncate_tail, scan_segment, scan_segment_from_offset,
    scan_segment_from_opened_file,
};
use crate::adapters::outbound::filestore::sessions::verify_dir_not_symlink;
use crate::core::domain::{
    BranchMeta, Config, Event, EventDetail, SCHEMA_VERSION_V1, SecurityViolation, SessionState,
    TipCheckpoint, VERIFIER_ACTOR, validate_branch_name,
};
use crate::core::ports::{Clock, Hasher};
use crate::error::ArlogError;

pub const META_FILE_NAME: &str = "meta.json";
pub const STATE_FILE_NAME: &str = "state.json";

pub struct LocalBranchScan {
    pub events: Vec<Event>,
    pub torn_tail: Option<TornTailInfo>,
    pub tip_checkpoint: TipCheckpoint,
}

pub fn scan_local_branch_events<H: Hasher>(
    branch_dir: &Path,
    meta: &BranchMeta,
    hasher: &H,
) -> Result<LocalBranchScan, ArlogError> {
    scan_local_branch_events_with_mode(branch_dir, meta, hasher, true)
}

fn scan_local_branch_events_with_mode<H: Hasher>(
    branch_dir: &Path,
    meta: &BranchMeta,
    hasher: &H,
    verify_hashes: bool,
) -> Result<LocalBranchScan, ArlogError> {
    if let Err(err) = meta.validate() {
        return Err(ArlogError::CorruptLedger {
            branch: meta.branch.clone(),
            seq: meta.fork_seq,
            reason: format!("invalid branch metadata: {err}"),
        });
    }

    let segments = list_segments(branch_dir)?;
    let mut events = Vec::new();
    let floor_seq = meta.fork_seq.unwrap_or(0);
    let mut expected_seq = floor_seq
        .checked_add(1)
        .ok_or_else(|| ArlogError::CorruptLedger {
            branch: meta.branch.clone(),
            seq: Some(floor_seq),
            reason: "sequence number overflow at branch base".to_owned(),
        })?;
    let mut expected_prev_hash = meta.anchor_hash.clone();
    let mut torn_tail = None;
    let mut tip_checkpoint = TipCheckpoint {
        segment_index: 1,
        byte_offset: 0,
        tip_seq: floor_seq,
        tip_hash: meta.anchor_hash.clone(),
    };

    for (idx, (seg_index, seg_path)) in segments.iter().enumerate() {
        let expected_seg_index = (idx as u64).saturating_add(1);
        if *seg_index != expected_seg_index {
            return Err(ArlogError::CorruptLedger {
                branch: meta.branch.clone(),
                seq: Some(expected_seq),
                reason: format!(
                    "missing log segment index {expected_seg_index} (found {seg_index})"
                ),
            });
        }

        let is_last_segment = idx + 1 == segments.len();
        let scan = scan_segment(seg_path, is_last_segment)?;
        let seg_had_events = !scan.events.is_empty();
        let seg_valid_end = scan.valid_end_offset;

        for ev in scan.events {
            if let Err(err) = ev.validate_envelope() {
                return Err(ArlogError::CorruptLedger {
                    branch: meta.branch.clone(),
                    seq: Some(ev.seq),
                    reason: format!("invalid event envelope: {err}"),
                });
            }
            if ev.branch != meta.expected_event_branch(ev.seq) || ev.session != meta.session_id {
                return Err(ArlogError::CorruptLedger {
                    branch: meta.branch.clone(),
                    seq: Some(ev.seq),
                    reason: "event session or branch does not match branch metadata".to_owned(),
                });
            }
            if ev.seq != expected_seq {
                return Err(ArlogError::CorruptLedger {
                    branch: meta.branch.clone(),
                    seq: Some(ev.seq),
                    reason: format!("sequence gap or out-of-order event: expected {expected_seq}"),
                });
            }
            if verify_hashes {
                if ev.prev_hash != expected_prev_hash {
                    return Err(ArlogError::HashChainMismatch {
                        branch: meta.branch.clone(),
                        seq: ev.seq,
                        expected: expected_prev_hash,
                        found: ev.prev_hash,
                    });
                }
                if !hasher.verify_event_hash(&ev)? {
                    let expected = hasher.compute_event_hash(&ev)?;
                    return Err(ArlogError::HashChainMismatch {
                        branch: meta.branch.clone(),
                        seq: ev.seq,
                        expected,
                        found: ev.hash,
                    });
                }
            }

            let ev_seq = ev.seq;
            expected_prev_hash = ev.hash.clone();
            events.push(ev);
            expected_seq = ev_seq
                .checked_add(1)
                .ok_or_else(|| ArlogError::CorruptLedger {
                    branch: meta.branch.clone(),
                    seq: Some(ev_seq),
                    reason: "sequence number overflow during local branch scan".to_owned(),
                })?;
        }

        if seg_had_events {
            tip_checkpoint = TipCheckpoint {
                segment_index: *seg_index,
                byte_offset: seg_valid_end,
                tip_seq: expected_seq.saturating_sub(1),
                tip_hash: expected_prev_hash.clone(),
            };
        }

        if let Some(anomaly) = scan.anomaly {
            match anomaly {
                SegmentAnomaly::TornTail(info) => {
                    torn_tail = Some(info);
                }
                SegmentAnomaly::MidLogCorruption {
                    byte_offset,
                    reason,
                } => {
                    return Err(ArlogError::CorruptLedger {
                        branch: meta.branch.clone(),
                        seq: Some(expected_seq),
                        reason: format!("mid-log corruption at byte {byte_offset}: {reason}"),
                    });
                }
            }
        }
    }

    if torn_tail.is_none()
        && let Some(through) = meta.relocated_through_seq
    {
        let tip_seq = events
            .last()
            .map(|e| e.seq)
            .unwrap_or(meta.fork_seq.unwrap_or(0));
        if tip_seq < through {
            return Err(ArlogError::CorruptLedger {
                branch: meta.branch.clone(),
                seq: Some(through),
                reason: format!(
                    "relocated branch log tip seq {tip_seq} is behind relocated_through_seq {through}"
                ),
            });
        }
    }

    Ok(LocalBranchScan {
        events,
        torn_tail,
        tip_checkpoint,
    })
}

/// Attempts an `O(delta)` incremental scan from `state.tip_checkpoint`.
/// Returns `Ok(Some(delta_scan))` when the checkpoint passes every precondition and delta
/// verification succeeds, `Ok(None)` when a full local scan fallback is required, or `Err`
/// on immediate symlink/IO violations.
fn try_incremental_local_scan<H: Hasher>(
    branch_dir: &Path,
    meta: &BranchMeta,
    state: &SessionState,
    hasher: &H,
) -> Result<Option<LocalBranchScan>, ArlogError> {
    let Some(cp) = state.tip_checkpoint.as_ref() else {
        return Ok(None);
    };
    if meta.validate().is_err() {
        return Ok(None);
    }

    let floor_seq = meta.fork_seq.unwrap_or(0);
    if cp.segment_index == 0
        || cp.tip_seq != state.last_seq
        || cp.tip_hash != state.last_hash
        || cp.tip_seq < floor_seq
    {
        return Ok(None);
    }
    if cp.tip_seq == floor_seq {
        if cp.segment_index != 1 || cp.byte_offset != 0 || cp.tip_hash != meta.anchor_hash {
            return Ok(None);
        }
    } else if cp.byte_offset == 0 {
        return Ok(None);
    }

    let segments = list_segments(branch_dir)?;
    for (idx, (seg_index, _)) in segments.iter().enumerate() {
        let expected_seg_index = (idx as u64).saturating_add(1);
        if *seg_index != expected_seg_index {
            return Ok(None);
        }
    }

    if segments.is_empty() {
        if cp.segment_index == 1
            && cp.byte_offset == 0
            && cp.tip_seq == floor_seq
            && cp.tip_hash == meta.anchor_hash
        {
            if let Some(through) = meta.relocated_through_seq
                && cp.tip_seq < through
            {
                return Ok(None);
            }
            return Ok(Some(LocalBranchScan {
                events: Vec::new(),
                torn_tail: None,
                tip_checkpoint: cp.clone(),
            }));
        }
        return Ok(None);
    }

    let Ok(start_idx) = usize::try_from(cp.segment_index.saturating_sub(1)) else {
        return Ok(None);
    };
    let Some((_, first_seg_path)) = segments.get(start_idx) else {
        return Ok(None);
    };

    let (mut first_file, first_len) =
        open_regular_file_nofollow(first_seg_path, "open checkpoint ledger segment")?;
    if first_len < cp.byte_offset {
        return Ok(None);
    }
    if cp.byte_offset > 0 {
        first_file
            .seek(SeekFrom::Start(cp.byte_offset.saturating_sub(1)))
            .map_err(|source| ArlogError::Io {
                context: "seek checkpoint newline boundary",
                source,
            })?;
        let mut boundary = [0u8; 1];
        if first_file.read_exact(&mut boundary).is_err() || boundary[0] != b'\n' {
            return Ok(None);
        }
    }

    let mut delta_events = Vec::new();
    let Some(mut expected_seq) = cp.tip_seq.checked_add(1) else {
        return Ok(None);
    };
    let mut expected_prev_hash = cp.tip_hash.clone();
    let mut torn_tail = None;
    let mut new_cp = cp.clone();
    let mut pending_first_file = Some((first_file, first_len));

    for (idx, (seg_index, seg_path)) in segments.iter().enumerate().skip(start_idx) {
        let is_last_segment = idx + 1 == segments.len();
        let scan = if let Some((file, file_len)) = pending_first_file.take() {
            scan_segment_from_opened_file(
                file,
                file_len,
                seg_path,
                cp.byte_offset,
                is_last_segment,
            )?
        } else {
            scan_segment_from_offset(seg_path, 0, is_last_segment)?
        };
        let seg_had_events = !scan.events.is_empty();
        let seg_valid_end = scan.valid_end_offset;

        for ev in scan.events {
            if ev.validate_envelope().is_err()
                || ev.branch != meta.expected_event_branch(ev.seq)
                || ev.session != meta.session_id
                || ev.seq != expected_seq
                || ev.prev_hash != expected_prev_hash
                || !hasher.verify_event_hash(&ev)?
            {
                return Ok(None);
            }
            let Some(next_seq) = ev.seq.checked_add(1) else {
                return Ok(None);
            };
            expected_seq = next_seq;
            expected_prev_hash = ev.hash.clone();
            delta_events.push(ev);
        }

        if seg_had_events {
            new_cp = TipCheckpoint {
                segment_index: *seg_index,
                byte_offset: seg_valid_end,
                tip_seq: expected_seq.saturating_sub(1),
                tip_hash: expected_prev_hash.clone(),
            };
        }

        if let Some(anomaly) = scan.anomaly {
            match anomaly {
                SegmentAnomaly::TornTail(info) => {
                    torn_tail = Some(info);
                }
                SegmentAnomaly::MidLogCorruption { .. } => {
                    return Ok(None);
                }
            }
        }
    }

    if torn_tail.is_none()
        && let Some(through) = meta.relocated_through_seq
        && new_cp.tip_seq < through
    {
        return Ok(None);
    }

    Ok(Some(LocalBranchScan {
        events: delta_events,
        torn_tail,
        tip_checkpoint: new_cp,
    }))
}

pub(crate) fn verify_state_not_ahead_of_log(
    meta: &BranchMeta,
    state: &SessionState,
    events: &[Event],
) -> Result<(), ArlogError> {
    let (log_tip_seq, log_tip_hash) = match events.last() {
        Some(ev) => (ev.seq, ev.hash.as_str()),
        None => (meta.fork_seq.unwrap_or(0), meta.anchor_hash.as_str()),
    };

    if state.last_seq > log_tip_seq {
        return Err(ArlogError::CorruptLedger {
            branch: meta.branch.clone(),
            seq: Some(state.last_seq),
            reason: format!(
                "state snapshot seq {} is ahead of ledger tip seq {log_tip_seq} (truncated or deleted log)",
                state.last_seq
            ),
        });
    }
    if state.last_seq == log_tip_seq && state.last_hash != log_tip_hash {
        return Err(ArlogError::HashChainMismatch {
            branch: meta.branch.clone(),
            seq: log_tip_seq,
            expected: log_tip_hash.to_owned(),
            found: state.last_hash.clone(),
        });
    }
    Ok(())
}

pub fn recover_and_reconcile_write<H: Hasher, C: Clock>(
    branch_dir: &Path,
    quarantine_dir: &Path,
    config: &Config,
    hasher: &H,
    clock: &C,
) -> Result<(SessionState, TipCheckpoint), ArlogError> {
    let meta: BranchMeta = read_json_file_bounded(
        &branch_dir.join(META_FILE_NAME),
        MAX_METADATA_JSON_BYTES,
        "read branch meta",
    )?;
    let state_path = branch_dir.join(STATE_FILE_NAME);
    let mut state: SessionState =
        read_json_file_bounded(&state_path, MAX_STATE_JSON_BYTES, "read branch state")?;
    validate_state_matches_meta(&meta, &state)?;

    if state.halted {
        return Err(ArlogError::BranchHalted {
            branch: state.branch,
            reason: state
                .halt_reason
                .unwrap_or_else(|| "corrupt ledger".to_owned()),
        });
    }

    let scan_res = match try_incremental_local_scan(branch_dir, &meta, &state, hasher) {
        Ok(Some(delta_scan)) => Ok(delta_scan),
        Ok(None) => scan_local_branch_events(branch_dir, &meta, hasher).and_then(|scan| {
            verify_state_not_ahead_of_log(&meta, &state, &scan.events)?;
            Ok(scan)
        }),
        Err(err) => Err(err),
    };

    let scan = match scan_res {
        Ok(scan) => scan,
        Err(err)
            if matches!(
                err,
                ArlogError::CorruptLedger { .. } | ArlogError::HashChainMismatch { .. }
            ) =>
        {
            state.halted = true;
            state.halt_reason = Some(err.to_string());
            state.tip_checkpoint = None;
            atomic_write_json(&state_path, &state, "persist halted branch state")?;
            return Err(err);
        }
        Err(err) => return Err(err),
    };

    let mut state_dirty = false;
    for ev in &scan.events {
        if ev.seq > state.last_seq {
            state.apply_event(ev);
            state_dirty = true;
        }
    }
    let mut tip_checkpoint = scan.tip_checkpoint;

    if let Some(torn) = scan.torn_tail {
        let q_name = format!(
            "{}-{}-{}.frag",
            meta.session_id,
            meta.branch,
            clock.new_ulid()
        );
        let copied = quarantine_and_truncate_tail(&torn, quarantine_dir, &q_name)?;

        let mut audit = Event {
            schema_version: SCHEMA_VERSION_V1,
            id: clock.new_ulid(),
            seq: state.last_seq.saturating_add(1),
            ts: clock.utc_rfc3339(),
            session: meta.session_id.clone(),
            branch: meta.branch.clone(),
            actor: VERIFIER_ACTOR.to_owned(),
            model_id: None,
            machine_id: None,
            attestation: None,
            prev_hash: state.last_hash.clone(),
            hash: String::new(),
            detail: EventDetail::SecurityAudit {
                violation_type: SecurityViolation::TornTailRecovered,
                attempted_action: format!(
                    "quarantined {copied} bytes (tail_len={}) to {q_name}",
                    torn.tail_len_bytes
                ),
                reason: "recovered torn tail fragment during write transaction".to_owned(),
                suppressed_count: None,
            },
        };
        audit.hash = hasher.compute_event_hash(&audit)?;
        let line_bytes =
            serde_json::to_vec(&audit).map_err(|source| ArlogError::Serialization {
                context: "serialize TornTailRecovered audit event",
                source,
            })?;
        let loc = append_line_with_rotation(branch_dir, &line_bytes, config.log_rotation_bytes)?;
        state.apply_event(&audit);
        tip_checkpoint = TipCheckpoint {
            segment_index: loc.segment_index,
            byte_offset: loc.end_byte_offset,
            tip_seq: audit.seq,
            tip_hash: audit.hash,
        };
        state_dirty = true;
    }

    if state.tip_checkpoint.as_ref() != Some(&tip_checkpoint) {
        state.tip_checkpoint = Some(tip_checkpoint.clone());
        state_dirty = true;
    }

    if state_dirty {
        atomic_write_json(&state_path, &state, "persist reconciled branch state")?;
    }

    Ok((state, tip_checkpoint))
}

pub(crate) fn validate_state_matches_meta(
    meta: &BranchMeta,
    state: &SessionState,
) -> Result<(), ArlogError> {
    if state.schema_version != SCHEMA_VERSION_V1 {
        return Err(ArlogError::UnsupportedSchemaVersion {
            found: state.schema_version,
            expected: SCHEMA_VERSION_V1,
        });
    }
    if state.branch != meta.branch || state.session_id != meta.session_id {
        return Err(ArlogError::CorruptLedger {
            branch: meta.branch.clone(),
            seq: Some(state.last_seq),
            reason: "state snapshot session or branch does not match branch metadata".to_owned(),
        });
    }
    Ok(())
}

pub(crate) fn read_branch_overlay<H: Hasher>(
    branch_dir: &Path,
    hasher: &H,
) -> Result<SessionState, ArlogError> {
    let meta: BranchMeta = read_json_file_bounded(
        &branch_dir.join(META_FILE_NAME),
        MAX_METADATA_JSON_BYTES,
        "read branch meta",
    )?;
    let mut state: SessionState = read_json_file_bounded(
        &branch_dir.join(STATE_FILE_NAME),
        MAX_STATE_JSON_BYTES,
        "read branch state",
    )?;
    validate_state_matches_meta(&meta, &state)?;

    if state.halted {
        return Ok(state);
    }

    let scan = match try_incremental_local_scan(branch_dir, &meta, &state, hasher)? {
        Some(delta) => delta,
        None => {
            let full = scan_local_branch_events(branch_dir, &meta, hasher)?;
            verify_state_not_ahead_of_log(&meta, &state, &full.events)?;
            full
        }
    };
    for ev in &scan.events {
        if ev.seq > state.last_seq {
            state.apply_event(ev);
        }
    }
    state.tip_checkpoint = Some(scan.tip_checkpoint);
    Ok(state)
}

/// Reads a point-in-time `(SessionState, Vec<Event>)` snapshot under an already-held shared lock.
/// When `state.halted` is true, returns `(state, Vec::new())` without reading event segments.
pub fn read_branch_snapshot_locked<H: Hasher>(
    branches_root: &Path,
    target_branch: &str,
    hasher: &H,
) -> Result<(SessionState, Vec<Event>), ArlogError> {
    validate_branch_name(target_branch)?;
    let branch_dir = branches_root.join(target_branch);
    if !verify_dir_not_symlink(&branch_dir, target_branch, "branch directory")? {
        return Err(ArlogError::BranchNotFound {
            branch: target_branch.to_owned(),
        });
    }
    let meta: BranchMeta = read_json_file_bounded(
        &branch_dir.join(META_FILE_NAME),
        MAX_METADATA_JSON_BYTES,
        "read branch meta",
    )?;
    let mut state: SessionState = read_json_file_bounded(
        &branch_dir.join(STATE_FILE_NAME),
        MAX_STATE_JSON_BYTES,
        "read branch state",
    )?;
    validate_state_matches_meta(&meta, &state)?;

    if state.halted {
        return Ok((state, Vec::new()));
    }

    let events = read_full_chain(branches_root, target_branch, hasher)?;
    verify_state_not_ahead_of_log(&meta, &state, &events)?;
    let mut reconciled = false;
    for ev in &events {
        if ev.seq > state.last_seq {
            state.apply_event(ev);
            reconciled = true;
        }
    }
    if reconciled {
        state.tip_checkpoint = None;
    }
    Ok((state, events))
}

/// Fail-closed pre-remediation check under `LOCK_EX`:
/// confirms `state.halted == true`, verifies zero torn tail or mid-log corruption locally
/// and full cryptographic hash chain across ancestry from genesis, and rebuilds clean
/// `SessionState` preserving `sae_windows` with `halted = false`.
pub fn prepare_unhalt_state<H: Hasher>(
    branches_root: &Path,
    branch: &str,
    hasher: &H,
) -> Result<(SessionState, TipCheckpoint), ArlogError> {
    let branch_dir = branches_root.join(branch);
    if !verify_dir_not_symlink(&branch_dir, branch, "branch directory")? {
        return Err(ArlogError::BranchNotFound {
            branch: branch.to_owned(),
        });
    }
    let meta: BranchMeta = read_json_file_bounded(
        &branch_dir.join(META_FILE_NAME),
        MAX_METADATA_JSON_BYTES,
        "read branch meta",
    )?;
    let existing_state: SessionState = read_json_file_bounded(
        &branch_dir.join(STATE_FILE_NAME),
        MAX_STATE_JSON_BYTES,
        "read branch state",
    )?;
    validate_state_matches_meta(&meta, &existing_state)?;

    if !existing_state.halted {
        return Err(ArlogError::InvalidInput {
            field: "branch",
            reason: "branch is not halted",
        });
    }

    let local_scan = scan_local_branch_events(&branch_dir, &meta, hasher)?;
    if let Some(torn) = local_scan.torn_tail {
        return Err(ArlogError::CorruptLedger {
            branch: meta.branch.clone(),
            seq: None,
            reason: format!(
                "cannot unhalt branch with unresolved torn tail ({} trailing bytes)",
                torn.tail_len_bytes
            ),
        });
    }

    let full_events = read_full_chain_strict(branches_root, branch, hasher)?;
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
    for ev in &full_events {
        rebuilt.apply_event(ev);
    }
    rebuilt.sae_windows = existing_state.sae_windows;
    rebuilt.halted = false;
    rebuilt.halt_reason = None;
    rebuilt.tip_checkpoint = Some(local_scan.tip_checkpoint.clone());

    Ok((rebuilt, local_scan.tip_checkpoint))
}

struct ChainSegment {
    meta: BranchMeta,
    events: Vec<Event>,
    take_until_seq: Option<u64>,
}

pub fn read_full_chain<H: Hasher>(
    branches_root: &Path,
    target_branch: &str,
    hasher: &H,
) -> Result<Vec<Event>, ArlogError> {
    let (events, _torn_tail) =
        read_full_chain_with_mode(branches_root, target_branch, hasher, true)?;
    Ok(events)
}

/// Reads the full branch event chain and fails closed if any unrecovered torn tail exists
/// on the target branch or any ancestor branch in its fork ancestry.
pub fn read_full_chain_strict<H: Hasher>(
    branches_root: &Path,
    target_branch: &str,
    hasher: &H,
) -> Result<Vec<Event>, ArlogError> {
    let (events, torn_tail) =
        read_full_chain_with_mode(branches_root, target_branch, hasher, true)?;
    if let Some(reason) = torn_tail {
        return Err(ArlogError::CorruptLedger {
            branch: target_branch.to_owned(),
            seq: events.last().map(|e| e.seq.saturating_add(1)),
            reason,
        });
    }
    Ok(events)
}

/// Read branch state and full ancestry event list for read-only audit diagnosis.
/// Fails closed on any unparseable/corrupt JSONL, missing segment, envelope error,
/// sequence gap, or fork cycle, while deferring hash-chain mismatch reporting to
/// the core audit verifier.
pub fn read_branch_for_audit_diagnosis<H: Hasher>(
    branches_root: &Path,
    target_branch: &str,
    hasher: &H,
) -> Result<(SessionState, Vec<Event>), ArlogError> {
    let (state, events, _torn_tail) =
        read_branch_for_audit_diagnosis_with_anomalies(branches_root, target_branch, hasher)?;
    Ok((state, events))
}

/// Same as `read_branch_for_audit_diagnosis`, also returning an optional sanitized description
/// of any unrecovered torn tail detected across the branch or its fork ancestry.
pub fn read_branch_for_audit_diagnosis_with_anomalies<H: Hasher>(
    branches_root: &Path,
    target_branch: &str,
    hasher: &H,
) -> Result<(SessionState, Vec<Event>, Option<String>), ArlogError> {
    validate_branch_name(target_branch)?;
    let branch_dir = branches_root.join(target_branch);
    if !verify_dir_not_symlink(&branch_dir, target_branch, "branch directory")? {
        return Err(ArlogError::BranchNotFound {
            branch: target_branch.to_owned(),
        });
    }
    let meta: BranchMeta = read_json_file_bounded(
        &branch_dir.join(META_FILE_NAME),
        MAX_METADATA_JSON_BYTES,
        "read branch meta",
    )?;
    let mut state: SessionState = read_json_file_bounded(
        &branch_dir.join(STATE_FILE_NAME),
        MAX_STATE_JSON_BYTES,
        "read branch state",
    )?;
    validate_state_matches_meta(&meta, &state)?;

    let (events, torn_tail) =
        read_full_chain_with_mode(branches_root, target_branch, hasher, false)?;
    if !state.halted {
        let mut reconciled = false;
        for ev in &events {
            if ev.seq > state.last_seq {
                state.apply_event(ev);
                reconciled = true;
            }
        }
        if reconciled {
            state.tip_checkpoint = None;
        }
    }
    Ok((state, events, torn_tail))
}

fn format_torn_tail_reason(branch: &str, info: &TornTailInfo) -> String {
    let seg_name = info
        .segment_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("events.jsonl");
    format!(
        "unrecovered torn tail on branch `{branch}` in `{seg_name}` ({} trailing bytes at offset {})",
        info.tail_len_bytes, info.valid_prefix_bytes
    )
}

fn read_full_chain_with_mode<H: Hasher>(
    branches_root: &Path,
    target_branch: &str,
    hasher: &H,
    verify_hashes: bool,
) -> Result<(Vec<Event>, Option<String>), ArlogError> {
    let mut visited = HashSet::new();
    let mut stack: Vec<ChainSegment> = Vec::new();
    let mut current_branch = target_branch.to_owned();
    let mut next_limit: Option<u64> = None;
    let mut first_torn_tail: Option<String> = None;

    loop {
        if stack.len() >= MAX_FORK_DEPTH {
            return Err(ArlogError::CorruptLedger {
                branch: target_branch.to_owned(),
                seq: None,
                reason: format!("fork ancestry exceeds maximum depth of {MAX_FORK_DEPTH}"),
            });
        }
        if !visited.insert(current_branch.clone()) {
            return Err(ArlogError::CorruptLedger {
                branch: target_branch.to_owned(),
                seq: None,
                reason: format!("cyclic fork ancestry detected at branch `{current_branch}`"),
            });
        }

        validate_branch_name(&current_branch)?;
        let dir: PathBuf = branches_root.join(&current_branch);
        if !verify_dir_not_symlink(&dir, &current_branch, "branch directory")? {
            return Err(ArlogError::BranchNotFound {
                branch: current_branch,
            });
        }
        let meta: BranchMeta = read_json_file_bounded(
            &dir.join(META_FILE_NAME),
            MAX_METADATA_JSON_BYTES,
            "read branch meta",
        )?;
        let scan = scan_local_branch_events_with_mode(&dir, &meta, hasher, verify_hashes)?;
        if first_torn_tail.is_none()
            && let Some(ref info) = scan.torn_tail
        {
            first_torn_tail = Some(format_torn_tail_reason(&meta.branch, info));
        }

        let parent = meta.parent_branch.clone();
        let fork_seq = meta.fork_seq;
        stack.push(ChainSegment {
            meta,
            events: scan.events,
            take_until_seq: next_limit,
        });

        match (parent, fork_seq) {
            (Some(parent_name), Some(f_seq)) => {
                current_branch = parent_name;
                // Propagate the monotonic minimum ceiling up the ancestry stack so a
                // grandchild forked at `fork_seq < parent.fork_seq` never inherits
                // excess events past its own fork anchor.
                next_limit = Some(next_limit.map_or(f_seq, |cur| cur.min(f_seq)));
            }
            (None, None) => break,
            _ => {
                return Err(ArlogError::CorruptLedger {
                    branch: target_branch.to_owned(),
                    seq: fork_seq,
                    reason: "inconsistent parent_branch / fork_seq in branch meta".to_owned(),
                });
            }
        }
    }

    if stack.len() == 1
        && let Some(seg) = stack.pop()
    {
        return Ok((seg.events, first_torn_tail));
    }

    stack.reverse();
    let stack_len = stack.len();
    let mut full_events: Vec<Event> = Vec::new();
    let mut prev_anchors: Vec<(u64, String)> = Vec::new();

    for (idx, seg) in stack.into_iter().enumerate() {
        let has_child = idx + 1 < stack_len;
        if let Some(fork_seq) = seg.meta.fork_seq {
            let anchor_hash = prev_anchors
                .iter()
                .find(|(seq, _)| *seq == fork_seq)
                .map(|(_, hash)| hash.as_str())
                .ok_or_else(|| ArlogError::CorruptLedger {
                    branch: seg.meta.branch.clone(),
                    seq: Some(fork_seq),
                    reason: format!("parent fork anchor seq {fork_seq} missing"),
                })?;
            if verify_hashes && anchor_hash != seg.meta.anchor_hash {
                return Err(ArlogError::HashChainMismatch {
                    branch: seg.meta.branch.clone(),
                    seq: fork_seq,
                    expected: seg.meta.anchor_hash.clone(),
                    found: anchor_hash.to_owned(),
                });
            }
            // Trim untruncated anchor index to this segment's own fork point.
            prev_anchors.retain(|(seq, _)| *seq <= fork_seq);
        }

        for ev in seg.events {
            if has_child {
                prev_anchors.push((ev.seq, ev.hash.clone()));
            }
            if seg.take_until_seq.is_none_or(|limit| ev.seq <= limit) {
                full_events.push(ev);
            }
        }
    }

    Ok((full_events, first_torn_tail))
}
