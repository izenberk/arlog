use std::collections::HashSet;
use std::path::{Path, PathBuf};

use crate::adapters::outbound::filestore::io::{MAX_METADATA_JSON_BYTES, read_json_file_bounded};
use crate::adapters::outbound::filestore::recovery::META_FILE_NAME;
use crate::adapters::outbound::filestore::segments::{
    MAX_FORK_DEPTH, SegmentAnomaly, TornTailInfo, list_segments, scan_segment,
};
use crate::adapters::outbound::filestore::sessions::verify_dir_not_symlink;
use crate::core::domain::{BranchMeta, Event, validate_branch_name};
use crate::core::ports::Hasher;
use crate::error::ArlogError;

struct BranchMetaFrame {
    dir: PathBuf,
    meta: BranchMeta,
    ceiling_seq: Option<u64>,
    ceiling_anchor: Option<(u64, String)>,
}

fn checked_next_seq(branch: &str, seq: u64) -> Result<u64, ArlogError> {
    seq.checked_add(1).ok_or_else(|| ArlogError::CorruptLedger {
        branch: branch.to_owned(),
        seq: Some(seq),
        reason: "sequence number overflow during backward ledger scan".to_owned(),
    })
}

fn resolve_ancestry_meta(
    branches_root: &Path,
    target_branch: &str,
) -> Result<Vec<BranchMetaFrame>, ArlogError> {
    let mut visited = HashSet::new();
    let mut frames = Vec::new();
    let mut current_branch = target_branch.to_owned();
    let mut ceiling_seq: Option<u64> = None;
    let mut ceiling_anchor: Option<(u64, String)> = None;

    loop {
        if frames.len() >= MAX_FORK_DEPTH {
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
        let dir = branches_root.join(&current_branch);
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
        if let Err(err) = meta.validate() {
            return Err(ArlogError::CorruptLedger {
                branch: meta.branch.clone(),
                seq: meta.fork_seq,
                reason: format!("invalid branch metadata: {err}"),
            });
        }

        let parent = meta.parent_branch.clone();
        let fork_seq = meta.fork_seq;
        let anchor_hash = meta.anchor_hash.clone();
        frames.push(BranchMetaFrame {
            dir,
            meta,
            ceiling_seq,
            ceiling_anchor: ceiling_anchor.clone(),
        });

        match (parent, fork_seq) {
            (Some(parent_name), Some(f_seq)) => {
                current_branch = parent_name;
                if ceiling_seq.is_none_or(|cur| f_seq < cur) {
                    ceiling_seq = Some(f_seq);
                    ceiling_anchor = Some((f_seq, anchor_hash));
                }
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

    Ok(frames)
}

fn validate_contiguous_segments(
    branch: &str,
    segments: &[(u64, PathBuf)],
) -> Result<(), ArlogError> {
    for (idx, (seg_index, _)) in segments.iter().enumerate() {
        let expected_seg_index = (idx as u64).saturating_add(1);
        if *seg_index != expected_seg_index {
            return Err(ArlogError::CorruptLedger {
                branch: branch.to_owned(),
                seq: None,
                reason: format!(
                    "missing log segment index {expected_seg_index} (found {seg_index})"
                ),
            });
        }
    }
    Ok(())
}

fn check_relocated_tip(
    meta: &BranchMeta,
    newest_seq: u64,
    saw_torn_tail: bool,
) -> Result<(), ArlogError> {
    if !saw_torn_tail
        && let Some(through) = meta.relocated_through_seq
        && newest_seq < through
    {
        return Err(ArlogError::CorruptLedger {
            branch: meta.branch.clone(),
            seq: Some(through),
            reason: format!(
                "relocated branch log tip seq {newest_seq} is behind relocated_through_seq {through}"
            ),
        });
    }
    Ok(())
}

fn check_empty_base_segment_seam(
    meta: &BranchMeta,
    seg_index: u64,
    events_empty: bool,
    next_seg_first: Option<&(u64, String)>,
) -> Result<(), ArlogError> {
    if seg_index == 1
        && events_empty
        && let Some((next_seq, next_prev_hash)) = next_seg_first
    {
        let floor_seq = meta.fork_seq.unwrap_or(0);
        let expected_first = checked_next_seq(&meta.branch, floor_seq)?;
        if *next_seq != expected_first {
            return Err(ArlogError::CorruptLedger {
                branch: meta.branch.clone(),
                seq: Some(*next_seq),
                reason: format!(
                    "empty base segment before seq {next_seq} (expected {expected_first})"
                ),
            });
        }
        if *next_prev_hash != meta.anchor_hash {
            return Err(ArlogError::HashChainMismatch {
                branch: meta.branch.clone(),
                seq: *next_seq,
                expected: meta.anchor_hash.clone(),
                found: next_prev_hash.clone(),
            });
        }
    }
    Ok(())
}

fn scan_and_verify_segment<H: Hasher>(
    meta: &BranchMeta,
    seg_index: u64,
    seg_path: &Path,
    is_last_segment: bool,
    hasher: &H,
) -> Result<(Vec<Event>, Option<TornTailInfo>), ArlogError> {
    let scan = scan_segment(seg_path, is_last_segment)?;
    let mut torn_tail = None;
    if let Some(anomaly) = scan.anomaly {
        match anomaly {
            SegmentAnomaly::TornTail(info) => torn_tail = Some(info),
            SegmentAnomaly::MidLogCorruption {
                byte_offset,
                reason,
            } => {
                return Err(ArlogError::CorruptLedger {
                    branch: meta.branch.clone(),
                    seq: None,
                    reason: format!("mid-log corruption at byte {byte_offset}: {reason}"),
                });
            }
        }
    }

    let floor_seq = meta.fork_seq.unwrap_or(0);
    let mut prev_seq_hash: Option<(u64, &str)> = None;
    for ev in &scan.events {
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
        if let Some((prev_seq, prev_hash)) = prev_seq_hash {
            let expected_seq = checked_next_seq(&meta.branch, prev_seq)?;
            if ev.seq != expected_seq {
                return Err(ArlogError::CorruptLedger {
                    branch: meta.branch.clone(),
                    seq: Some(ev.seq),
                    reason: format!("sequence gap or out-of-order event: expected {expected_seq}"),
                });
            }
            if ev.prev_hash != prev_hash {
                return Err(ArlogError::HashChainMismatch {
                    branch: meta.branch.clone(),
                    seq: ev.seq,
                    expected: prev_hash.to_owned(),
                    found: ev.prev_hash.clone(),
                });
            }
        } else if seg_index == 1 {
            let expected_first = checked_next_seq(&meta.branch, floor_seq)?;
            if ev.seq != expected_first {
                return Err(ArlogError::CorruptLedger {
                    branch: meta.branch.clone(),
                    seq: Some(ev.seq),
                    reason: format!(
                        "sequence gap or out-of-order event: expected {expected_first}"
                    ),
                });
            }
            if ev.prev_hash != meta.anchor_hash {
                return Err(ArlogError::HashChainMismatch {
                    branch: meta.branch.clone(),
                    seq: ev.seq,
                    expected: meta.anchor_hash.clone(),
                    found: ev.prev_hash.clone(),
                });
            }
        } else if ev.seq <= floor_seq {
            return Err(ArlogError::CorruptLedger {
                branch: meta.branch.clone(),
                seq: Some(ev.seq),
                reason: format!(
                    "event seq {} is not after branch fork floor {floor_seq}",
                    ev.seq
                ),
            });
        }

        if !hasher.verify_event_hash(ev)? {
            let expected = hasher.compute_event_hash(ev)?;
            return Err(ArlogError::HashChainMismatch {
                branch: meta.branch.clone(),
                seq: ev.seq,
                expected,
                found: ev.hash.clone(),
            });
        }
        prev_seq_hash = Some((ev.seq, ev.hash.as_str()));
    }

    Ok((scan.events, torn_tail))
}

fn check_cross_segment_seam(
    branch: &str,
    events: &[Event],
    next_seg_first: &mut Option<(u64, String)>,
) -> Result<(), ArlogError> {
    if let (Some(first), Some(last)) = (events.first(), events.last()) {
        if let Some((next_seq, next_prev_hash)) = next_seg_first.as_ref() {
            let expected_next = checked_next_seq(branch, last.seq)?;
            if expected_next != *next_seq {
                return Err(ArlogError::CorruptLedger {
                    branch: branch.to_owned(),
                    seq: Some(*next_seq),
                    reason: format!(
                        "sequence gap across segment boundary: expected {}, found {}",
                        next_seq.saturating_sub(1),
                        last.seq
                    ),
                });
            }
            if last.hash != *next_prev_hash {
                return Err(ArlogError::HashChainMismatch {
                    branch: branch.to_owned(),
                    seq: *next_seq,
                    expected: last.hash.clone(),
                    found: next_prev_hash.clone(),
                });
            }
        }
        *next_seg_first = Some((first.seq, first.prev_hash.clone()));
    }
    Ok(())
}

fn check_required_anchor(
    branch: &str,
    events: &[Event],
    required_anchor: &mut Option<(u64, String)>,
) -> Result<(), ArlogError> {
    let Some((anchor_seq, anchor_hash)) = required_anchor.as_ref() else {
        return Ok(());
    };
    let Some(last) = events.last() else {
        return Ok(());
    };
    let Some(first) = events.first() else {
        return Ok(());
    };
    if *anchor_seq >= first.seq && *anchor_seq <= last.seq {
        let anchor_ev = events
            .iter()
            .find(|ev| ev.seq == *anchor_seq)
            .ok_or_else(|| ArlogError::CorruptLedger {
                branch: branch.to_owned(),
                seq: Some(*anchor_seq),
                reason: format!("parent fork anchor seq {anchor_seq} missing"),
            })?;
        if anchor_ev.hash != *anchor_hash {
            return Err(ArlogError::HashChainMismatch {
                branch: branch.to_owned(),
                seq: *anchor_seq,
                expected: anchor_hash.clone(),
                found: anchor_ev.hash.clone(),
            });
        }
        *required_anchor = None;
    } else if last.seq < *anchor_seq {
        return Err(ArlogError::CorruptLedger {
            branch: branch.to_owned(),
            seq: Some(*anchor_seq),
            reason: format!("parent fork anchor seq {anchor_seq} missing"),
        });
    }
    Ok(())
}

/// Scans segments newest-to-oldest (crossing into parent branches only as needed) to return
/// up to `limit` chronological events matching `seq > since_seq` alongside the branch's tip `seq`.
/// Verifies envelopes, BLAKE3 hashes, segment seams, relocated tips, and fork anchors across
/// all visited segments.
pub fn read_recent_backward_with_tip<H: Hasher>(
    branches_root: &Path,
    target_branch: &str,
    limit: usize,
    since_seq: Option<u64>,
    hasher: &H,
) -> Result<(Vec<Event>, u64), ArlogError> {
    let frames = resolve_ancestry_meta(branches_root, target_branch)?;
    let mut tip_seq: Option<u64> = None;
    let mut chunks: Vec<Vec<Event>> = Vec::new();
    let mut collected_count: usize = 0;
    let mut required_anchor: Option<(u64, String)> = None;

    for (frame_idx, frame) in frames.iter().enumerate() {
        let floor_seq = frame.meta.fork_seq.unwrap_or(0);
        // When an intermediate ancestor was forked strictly above a descendant's ceiling,
        // its local events (> floor_seq) cannot intersect the descendant's range.
        if frame_idx > 0 && frame.ceiling_seq.is_some_and(|ceil| ceil <= floor_seq) {
            continue;
        }
        if required_anchor.is_none() && frame_idx > 0 {
            required_anchor = frame.ceiling_anchor.clone();
        }

        let segments = list_segments(&frame.dir)?;
        validate_contiguous_segments(&frame.meta.branch, &segments)?;

        let mut next_seg_first: Option<(u64, String)> = None;
        let mut frame_newest_seq: Option<u64> = None;
        let mut saw_torn_tail = false;
        let mut reached_floor_or_done = false;

        for rev_pos in (0..segments.len()).rev() {
            let Some((seg_index, seg_path)) = segments.get(rev_pos) else {
                break;
            };
            let is_last_segment = rev_pos + 1 == segments.len();
            let (events, torn_tail) = scan_and_verify_segment(
                &frame.meta,
                *seg_index,
                seg_path,
                is_last_segment,
                hasher,
            )?;
            if torn_tail.is_some() {
                saw_torn_tail = true;
            }
            check_empty_base_segment_seam(
                &frame.meta,
                *seg_index,
                events.is_empty(),
                next_seg_first.as_ref(),
            )?;
            check_cross_segment_seam(&frame.meta.branch, &events, &mut next_seg_first)?;

            if frame_newest_seq.is_none()
                && let Some(last) = events.last()
            {
                frame_newest_seq = Some(last.seq);
                check_relocated_tip(&frame.meta, last.seq, saw_torn_tail)?;
                if frame_idx == 0 && tip_seq.is_none() {
                    tip_seq = Some(last.seq);
                }
            }

            check_required_anchor(&frame.meta.branch, &events, &mut required_anchor)?;

            let seg_first_seq = events.first().map(|ev| ev.seq);
            if limit > 0 {
                let matching: Vec<Event> = events
                    .into_iter()
                    .filter(|ev| {
                        frame.ceiling_seq.is_none_or(|ceil| ev.seq <= ceil)
                            && since_seq.is_none_or(|min_seq| ev.seq > min_seq)
                    })
                    .collect();
                if !matching.is_empty() {
                    collected_count = collected_count.saturating_add(matching.len());
                    chunks.push(matching);
                }
            }

            let have_tip = frame_idx > 0 || tip_seq.is_some();
            let enough_events = limit == 0 || collected_count >= limit;
            let hit_since_seq = since_seq
                .is_some_and(|min_seq| seg_first_seq.is_some_and(|first| first <= min_seq));

            if required_anchor.is_none() && have_tip && (enough_events || hit_since_seq) {
                reached_floor_or_done = true;
                break;
            }
        }

        if let Some((anchor_seq, _)) = required_anchor {
            return Err(ArlogError::CorruptLedger {
                branch: frame.meta.branch.clone(),
                seq: Some(anchor_seq),
                reason: format!("parent fork anchor seq {anchor_seq} missing"),
            });
        }

        if frame_newest_seq.is_none() {
            check_relocated_tip(&frame.meta, floor_seq, saw_torn_tail)?;
        }

        if frame_idx == 0 && tip_seq.is_none() {
            tip_seq = Some(floor_seq);
            if let Some(fork_seq) = frame.meta.fork_seq {
                // Empty forked branch: must still validate parent fork anchor even when
                // limit == 0 or since_seq >= fork_seq.
                required_anchor = Some((fork_seq, frame.meta.anchor_hash.clone()));
            }
        }

        let enough_events = limit == 0 || collected_count >= limit;
        let hit_since_floor = since_seq.is_some_and(|min_seq| floor_seq <= min_seq);
        if required_anchor.is_none() && (reached_floor_or_done || enough_events || hit_since_floor)
        {
            break;
        }

        if required_anchor.is_none()
            && let Some(fork_seq) = frame.meta.fork_seq
        {
            let next_anchor_seq = frame
                .ceiling_seq
                .map_or(fork_seq, |ceil| ceil.min(fork_seq));
            if next_anchor_seq == fork_seq {
                required_anchor = Some((fork_seq, frame.meta.anchor_hash.clone()));
            }
        }
    }

    chunks.reverse();
    let total_len: usize = chunks.iter().map(Vec::len).sum();
    let mut skip = total_len.saturating_sub(limit);
    let mut result = Vec::with_capacity(total_len.min(limit));
    for chunk in chunks {
        if skip >= chunk.len() {
            skip -= chunk.len();
            continue;
        }
        result.extend(chunk.into_iter().skip(skip));
        skip = 0;
    }

    Ok((result, tip_seq.unwrap_or(0)))
}

/// Scans only the owning branch's segments newest-to-oldest to locate a single event by `seq`.
/// Verifies envelopes, BLAKE3 hashes, segment seams, relocated tips, and any visited fork anchor.
pub fn read_event_backward<H: Hasher>(
    branches_root: &Path,
    target_branch: &str,
    target_seq: u64,
    hasher: &H,
) -> Result<Option<Event>, ArlogError> {
    if target_seq == 0 {
        return Ok(None);
    }
    let frames = resolve_ancestry_meta(branches_root, target_branch)?;

    let mut owner: Option<&BranchMetaFrame> = None;
    for frame in &frames {
        if frame.ceiling_seq.is_some_and(|ceil| target_seq > ceil) {
            return Ok(None);
        }
        if target_seq > frame.meta.fork_seq.unwrap_or(0) {
            owner = Some(frame);
            break;
        }
    }

    let Some(frame) = owner else {
        return Ok(None);
    };

    let segments = list_segments(&frame.dir)?;
    validate_contiguous_segments(&frame.meta.branch, &segments)?;

    let floor_seq = frame.meta.fork_seq.unwrap_or(0);
    let mut next_seg_first: Option<(u64, String)> = None;
    let mut required_anchor = frame.ceiling_anchor.clone();
    let mut frame_newest_seq: Option<u64> = None;
    let mut saw_torn_tail = false;

    for rev_pos in (0..segments.len()).rev() {
        let Some((seg_index, seg_path)) = segments.get(rev_pos) else {
            break;
        };
        let is_last_segment = rev_pos + 1 == segments.len();
        let (events, torn_tail) =
            scan_and_verify_segment(&frame.meta, *seg_index, seg_path, is_last_segment, hasher)?;
        if torn_tail.is_some() {
            saw_torn_tail = true;
        }
        check_empty_base_segment_seam(
            &frame.meta,
            *seg_index,
            events.is_empty(),
            next_seg_first.as_ref(),
        )?;
        check_cross_segment_seam(&frame.meta.branch, &events, &mut next_seg_first)?;

        if frame_newest_seq.is_none()
            && let Some(last) = events.last()
        {
            frame_newest_seq = Some(last.seq);
            check_relocated_tip(&frame.meta, last.seq, saw_torn_tail)?;
        }

        check_required_anchor(&frame.meta.branch, &events, &mut required_anchor)?;

        if let (Some(first), Some(last)) = (events.first(), events.last()) {
            if target_seq >= first.seq && target_seq <= last.seq {
                return Ok(events.into_iter().find(|ev| ev.seq == target_seq));
            }
            if last.seq < target_seq {
                return Ok(None);
            }
        }
    }

    if frame_newest_seq.is_none() {
        check_relocated_tip(&frame.meta, floor_seq, saw_torn_tail)?;
    }

    if let Some((anchor_seq, _)) = required_anchor {
        return Err(ArlogError::CorruptLedger {
            branch: frame.meta.branch.clone(),
            seq: Some(anchor_seq),
            reason: format!("parent fork anchor seq {anchor_seq} missing"),
        });
    }

    Ok(None)
}
