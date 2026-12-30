use crate::core::domain::{
    EventDetail, MAX_ARTIFACT_PATH_BYTES, MAX_RECLAIM_REASON_BYTES, SessionState, TaskClaimAction,
};
use crate::core::ports::LedgerWriteTx;
use crate::error::ArlogError;

use super::REDACT_MARKER_PREFIX;

pub(super) fn load_unhalted_state<Tx: LedgerWriteTx>(
    tx: &mut Tx,
) -> Result<SessionState, ArlogError> {
    let state = tx.load_state()?;
    if state.halted {
        return Err(ArlogError::BranchHalted {
            branch: state.branch,
            reason: state
                .halt_reason
                .unwrap_or_else(|| "branch is halted".to_owned()),
        });
    }
    Ok(state)
}

pub(super) fn validate_appendable_payload(detail: &EventDetail) -> Result<(), ArlogError> {
    detail.validate()?;
    match detail {
        EventDetail::Intent { goal, cleared } if !*cleared && goal.trim().is_empty() => {
            Err(ArlogError::InvalidInput {
                field: "goal",
                reason: "must not be empty",
            })
        }
        EventDetail::Rationale {
            decision, reason, ..
        } => {
            if decision.trim().is_empty() {
                return Err(ArlogError::InvalidInput {
                    field: "decision",
                    reason: "must not be empty",
                });
            }
            if reason.trim().is_empty() {
                return Err(ArlogError::InvalidInput {
                    field: "reason",
                    reason: "must not be empty",
                });
            }
            Ok(())
        }
        EventDetail::ToolCall { summary, .. } if summary.trim().is_empty() => {
            Err(ArlogError::InvalidInput {
                field: "summary",
                reason: "must not be empty",
            })
        }
        EventDetail::FileDiff { summary, .. } if summary.trim().is_empty() => {
            Err(ArlogError::InvalidInput {
                field: "summary",
                reason: "must not be empty",
            })
        }
        _ => Ok(()),
    }
}

pub(super) fn raw_detail_bytes(detail: &EventDetail) -> usize {
    match detail {
        EventDetail::Intent { goal, .. } => goal.len(),
        EventDetail::Rationale {
            task,
            decision,
            reason,
        } => task
            .as_ref()
            .map_or(0, String::len)
            .saturating_add(decision.len())
            .saturating_add(reason.len()),
        EventDetail::ToolCall {
            tool,
            target,
            cmd,
            summary,
            err,
            ..
        } => tool
            .len()
            .saturating_add(target.as_ref().map_or(0, String::len))
            .saturating_add(cmd.as_ref().map_or(0, String::len))
            .saturating_add(summary.len())
            .saturating_add(err.as_ref().map_or(0, String::len)),
        EventDetail::FileDiff {
            task,
            path,
            paths,
            summary,
            ..
        } => paths.iter().fold(
            task.as_ref()
                .map_or(0, String::len)
                .saturating_add(path.len())
                .saturating_add(summary.len()),
            |acc, p| acc.saturating_add(p.len()),
        ),
        EventDetail::StateUpdate {
            task,
            note,
            artifacts,
            spec_path,
            context_files,
            depends_on,
            claim,
            ..
        } => {
            let base = task
                .len()
                .saturating_add(note.as_ref().map_or(0, String::len))
                .saturating_add(spec_path.as_ref().map_or(0, String::len))
                .saturating_add(match claim {
                    Some(TaskClaimAction::Reclaim { reason }) => reason.len(),
                    _ => 0,
                });
            let with_artifacts = artifacts
                .iter()
                .fold(base, |acc, a| acc.saturating_add(a.len()));
            let with_context = context_files
                .iter()
                .fold(with_artifacts, |acc, c| acc.saturating_add(c.len()));
            depends_on
                .iter()
                .fold(with_context, |acc, d| acc.saturating_add(d.len()))
        }
        EventDetail::Proof {
            task,
            cmd,
            output_snippet,
            env_fingerprint,
            ..
        } => {
            let env_bytes = env_fingerprint.as_ref().map_or(0, |fp| {
                fp.os
                    .len()
                    .saturating_add(fp.arch.len())
                    .saturating_add(fp.toolchain.as_ref().map_or(0, String::len))
            });
            task.len()
                .saturating_add(cmd.len())
                .saturating_add(output_snippet.len())
                .saturating_add(env_bytes)
        }
        EventDetail::HumanRequest {
            request_id,
            task,
            question,
            options,
            ..
        } => options.iter().fold(
            request_id
                .len()
                .saturating_add(task.len())
                .saturating_add(question.len()),
            |acc, o| acc.saturating_add(o.len()),
        ),
        EventDetail::HumanDecision {
            request_id,
            task,
            decision,
            rationale,
            session_id,
            ..
        } => request_id
            .as_ref()
            .map_or(0, String::len)
            .saturating_add(task.as_ref().map_or(0, String::len))
            .saturating_add(decision.len())
            .saturating_add(rationale.len())
            .saturating_add(session_id.len()),
        EventDetail::SecurityAudit {
            attempted_action,
            reason,
            ..
        } => attempted_action.len().saturating_add(reason.len()),
    }
}

fn clamp_path_in_place(s: &mut String) {
    if s.len() > MAX_ARTIFACT_PATH_BYTES {
        let trimmed = trim_utf8_safe(s, MAX_ARTIFACT_PATH_BYTES);
        *s = if trimmed.trim().is_empty() {
            "[REDACTED]".to_owned()
        } else {
            trimmed.to_owned()
        };
    }
}

pub(super) fn clamp_post_redaction_bounds(detail: &mut EventDetail) {
    match detail {
        EventDetail::FileDiff { path, paths, .. } => {
            clamp_path_in_place(path);
            for entry in paths {
                clamp_path_in_place(entry);
            }
        }
        EventDetail::StateUpdate {
            spec_path,
            context_files,
            claim,
            ..
        } => {
            if let Some(sp) = spec_path {
                clamp_path_in_place(sp);
            }
            for cf in context_files {
                clamp_path_in_place(cf);
            }
            if let Some(TaskClaimAction::Reclaim { reason }) = claim
                && reason.len() > MAX_RECLAIM_REASON_BYTES
            {
                let trimmed = trim_utf8_safe(reason, MAX_RECLAIM_REASON_BYTES);
                *reason = if trimmed.trim().is_empty() {
                    "[REDACTED]".to_owned()
                } else {
                    trimmed.to_owned()
                };
            }
        }
        EventDetail::Proof {
            env_fingerprint: Some(fp),
            ..
        } => {
            fp.clamp_toolchain_to_bounds();
        }
        _ => {}
    }
}

pub(super) struct ZeroizeDetailGuard(Option<EventDetail>);

impl ZeroizeDetailGuard {
    pub(super) fn new(detail: EventDetail) -> Self {
        Self(Some(detail))
    }

    pub(super) fn as_ref(&self) -> Option<&EventDetail> {
        self.0.as_ref()
    }

    pub(super) fn as_mut(&mut self) -> Option<&mut EventDetail> {
        self.0.as_mut()
    }

    pub(super) fn take(&mut self) -> Option<EventDetail> {
        self.0.take()
    }
}

impl Drop for ZeroizeDetailGuard {
    fn drop(&mut self) {
        if let Some(mut detail) = self.0.take() {
            detail.zeroize_sensitive();
        }
    }
}

pub(super) fn push_bounded(out: &mut String, piece: &str, max_bytes: usize) {
    let rem = max_bytes.saturating_sub(out.len());
    if rem == 0 {
        return;
    }
    if piece.len() <= rem {
        out.push_str(piece);
        return;
    }
    let mut cut = rem;
    while cut > 0 && !piece.is_char_boundary(cut) {
        cut -= 1;
    }
    if let Some(slice) = piece.get(..cut) {
        out.push_str(slice);
    }
}

pub(super) fn trim_utf8_safe(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut cut = max_bytes;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    if let Some(bracket_pos) = s.get(..cut).and_then(|prefix| prefix.rfind('['))
        && let Some(from_bracket) = s.get(bracket_pos..)
        && from_bracket.starts_with(REDACT_MARKER_PREFIX)
        && let Some(before_cut) = s.get(bracket_pos..cut)
        && !before_cut.contains(']')
        && let Some(after_cut) = s.get(cut..)
        && after_cut.contains(']')
    {
        cut = bracket_pos;
    }
    s.get(..cut).unwrap_or("")
}
