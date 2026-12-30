use std::collections::{BTreeMap, BTreeSet};

use crate::core::domain::{
    AUDIT_HIGH_RETRY_THRESHOLD, CompletionEvidence, Event, EventDetail, GitStateBinding,
    ProofStage, SecurityViolation, SessionState, TaskRecord, TaskStatus, VERIFIER_ACTOR,
    WaiverKind, find_suspicious_test_modification, is_non_code_path, strip_invisible_spoof_chars,
    truncate_utf8_summary,
};
use crate::core::services::diagnostics::stats::{compute_task_last_activity, is_task_stale};
use crate::core::services::diagnostics::{
    EventKind, event_task_name, summarize_event_detail, task_status_label,
};

use super::{
    AuditEventRef, AuditExtraContext, AuditRiskFlag, AuditTaskSummary, MAX_EVENT_SUMMARY_BYTES,
    MAX_FLAG_DETAIL_BYTES, MAX_RECENT_DIGEST_EVENTS, RiskFlagCode, RiskSeverity,
};

pub(super) fn collect_gate_and_security_flags(
    state: &SessionState,
    scoped: &[&Event],
    task_filter: Option<&str>,
    flags: &mut Vec<AuditRiskFlag>,
) {
    for gate in state.pending_gates.values() {
        if !gate.blocking {
            continue;
        }
        if task_filter.is_some_and(|t| gate.task != t) {
            continue;
        }
        flags.push(AuditRiskFlag {
            severity: RiskSeverity::High,
            code: RiskFlagCode::UnresolvedBlockingGate,
            task: Some(gate.task.clone()),
            seq: Some(gate.requested_seq),
            detail: truncate_utf8_summary(
                &format!("gate `{}` pending: {}", gate.request_id, gate.question),
                MAX_FLAG_DETAIL_BYTES,
            )
            .unwrap_or_default(),
        });
    }

    if task_filter.is_none() {
        let mut reported_violations = BTreeSet::new();
        for (violation, window) in &state.sae_windows {
            if window.count == 0 && window.suppressed_count == 0 {
                continue;
            }
            reported_violations.insert(*violation);
            let code = map_security_violation_flag(*violation);
            flags.push(AuditRiskFlag {
                severity: RiskSeverity::High,
                code,
                task: None,
                seq: None,
                detail: format!(
                    "{violation:?}: {} recorded, {} suppressed",
                    window.count, window.suppressed_count
                ),
            });
        }
        // Also surface ancestor/historical SecurityAudit events even if sae_windows was reset (e.g., on forks).
        let mut audit_only: BTreeMap<crate::core::domain::SecurityViolation, (u64, usize)> =
            BTreeMap::new();
        for ev in scoped {
            if let EventDetail::SecurityAudit { violation_type, .. } = &ev.detail
                && !reported_violations.contains(violation_type)
            {
                let entry = audit_only.entry(*violation_type).or_insert((0, 0));
                if ev.seq > entry.0 {
                    entry.0 = ev.seq;
                }
                entry.1 = entry.1.saturating_add(1);
            }
        }
        for (violation, (latest_seq, count)) in audit_only {
            let code = map_security_violation_flag(violation);
            flags.push(AuditRiskFlag {
                severity: RiskSeverity::High,
                code,
                task: None,
                seq: Some(latest_seq),
                detail: format!("{violation:?}: {count} recorded (latest #{latest_seq})"),
            });
        }
    }
}

pub(super) fn collect_task_flags(
    state: &SessionState,
    events: &[Event],
    task_filter: Option<&str>,
    flags: &mut Vec<AuditRiskFlag>,
) {
    let task_activity = compute_task_last_activity(state, events);
    let event_by_seq: BTreeMap<u64, &Event> = events.iter().map(|ev| (ev.seq, ev)).collect();

    for (name, rec) in &state.tasks {
        if task_filter.is_some_and(|t| name != t) {
            continue;
        }

        if rec.status == TaskStatus::Completed {
            match &rec.completion_evidence {
                Some(CompletionEvidence::HumanWaiver { decision_seq }) => {
                    let waiver_kind = state
                        .decisions
                        .get(decision_seq)
                        .and_then(|d| d.waiver_kind);
                    if waiver_kind == Some(WaiverKind::NonCode) {
                        if let Some(offending) =
                            find_first_code_diff_path_for_task(name, rec, events)
                        {
                            let raw = format!(
                                "non-code waiver #{decision_seq} cited on task with code/config diff `{offending}`"
                            );
                            flags.push(AuditRiskFlag {
                                severity: RiskSeverity::High,
                                code: RiskFlagCode::NonCodeWaiverCodeDiff,
                                task: Some(name.clone()),
                                seq: Some(*decision_seq),
                                detail: truncate_utf8_summary(&raw, MAX_FLAG_DETAIL_BYTES)
                                    .unwrap_or_else(|| {
                                        format!(
                                            "non-code waiver #{decision_seq} cited with code/config diff"
                                        )
                                    }),
                            });
                        } else {
                            flags.push(AuditRiskFlag {
                                severity: RiskSeverity::Low,
                                code: RiskFlagCode::NonCodeWaiverCompletion,
                                task: Some(name.clone()),
                                seq: Some(*decision_seq),
                                detail: format!(
                                    "completed via Tier-2 non-code human waiver #{decision_seq}"
                                ),
                            });
                        }
                    } else {
                        flags.push(AuditRiskFlag {
                            severity: RiskSeverity::High,
                            code: RiskFlagCode::WaiverCompletion,
                            task: Some(name.clone()),
                            seq: Some(*decision_seq),
                            detail: format!("completed via Tier-2 human waiver #{decision_seq}"),
                        });
                    }
                }
                Some(CompletionEvidence::Proof { seq }) => {
                    if let Some(ev) = event_by_seq.get(seq)
                        && let EventDetail::Proof {
                            task: proof_task, ..
                        } = &ev.detail
                        && proof_task != name
                    {
                        let raw = format!(
                            "reused clean-tree proof #{seq} originally recorded for task `{proof_task}`"
                        );
                        flags.push(AuditRiskFlag {
                            severity: RiskSeverity::Low,
                            code: RiskFlagCode::CrossTaskProofReuse,
                            task: Some(name.clone()),
                            seq: Some(*seq),
                            detail: truncate_utf8_summary(&raw, MAX_FLAG_DETAIL_BYTES)
                                .unwrap_or_else(|| format!("reused cross-task proof #{seq}")),
                        });
                    }
                }
                Some(CompletionEvidence::ProofSet { seqs }) => {
                    let mut reused_sources: BTreeSet<&str> = BTreeSet::new();
                    let mut latest_reused_seq: Option<u64> = None;
                    for &seq in seqs {
                        if let Some(ev) = event_by_seq.get(&seq)
                            && let EventDetail::Proof {
                                task: proof_task, ..
                            } = &ev.detail
                            && proof_task != name
                        {
                            reused_sources.insert(proof_task.as_str());
                            latest_reused_seq =
                                Some(latest_reused_seq.map_or(seq, |prev| prev.max(seq)));
                        }
                    }
                    if let Some(r_seq) = latest_reused_seq {
                        let sources: Vec<&str> = reused_sources.into_iter().collect();
                        let raw = format!(
                            "reused clean-tree proof_set including proof #{r_seq} from task(s): {}",
                            sources.join(", ")
                        );
                        flags.push(AuditRiskFlag {
                            severity: RiskSeverity::Low,
                            code: RiskFlagCode::CrossTaskProofReuse,
                            task: Some(name.clone()),
                            seq: Some(r_seq),
                            detail: truncate_utf8_summary(&raw, MAX_FLAG_DETAIL_BYTES)
                                .unwrap_or_else(|| format!("reused cross-task proof #{r_seq}")),
                        });
                    }
                }
                None => {}
            }
        }

        if let Some(reclaim) = &rec.last_reclaim {
            flags.push(AuditRiskFlag {
                severity: RiskSeverity::Medium,
                code: RiskFlagCode::ForcedClaimReclaim,
                task: Some(name.clone()),
                seq: Some(reclaim.seq),
                detail: truncate_utf8_summary(
                    &format!(
                        "claim reclaimed {} -> {}: {}",
                        reclaim.from_actor, reclaim.to_actor, reclaim.reason
                    ),
                    MAX_FLAG_DETAIL_BYTES,
                )
                .unwrap_or_default(),
            });
        }

        if rec.latest_proof_stage == Some(ProofStage::Red) {
            flags.push(AuditRiskFlag {
                severity: RiskSeverity::Medium,
                code: RiskFlagCode::FailedProofUnrecovered,
                task: Some(name.clone()),
                seq: rec.latest_proof_seq,
                detail: "latest recorded proof is RED".to_owned(),
            });
        }

        if rec.failed_proofs >= AUDIT_HIGH_RETRY_THRESHOLD {
            flags.push(AuditRiskFlag {
                severity: RiskSeverity::Medium,
                code: RiskFlagCode::HighRetryLoop,
                task: Some(name.clone()),
                seq: rec.last_failed_proof_seq.or(rec.latest_proof_seq),
                detail: format!("{} failed (RED) proof runs recorded", rec.failed_proofs),
            });
        }

        let last_act = task_activity.get(name).copied().unwrap_or(0);
        if is_task_stale(rec.status, last_act, state.last_seq) {
            flags.push(AuditRiskFlag {
                severity: RiskSeverity::Medium,
                code: RiskFlagCode::StaleOpenTask,
                task: Some(name.clone()),
                seq: Some(last_act),
                detail: format!(
                    "status {} idle since #{last_act} (tip #{})",
                    task_status_label(rec.status),
                    state.last_seq
                ),
            });
        }

        if rec.status == TaskStatus::Cancelled && rec.failed_proofs > 0 {
            let recovered_green = rec.latest_proof_stage == Some(ProofStage::Green)
                && rec.latest_proof_verified
                && match (rec.latest_proof_seq, rec.last_failed_proof_seq) {
                    (Some(g_seq), Some(f_seq)) => g_seq > f_seq,
                    _ => false,
                };
            if !recovered_green {
                flags.push(AuditRiskFlag {
                    severity: RiskSeverity::Medium,
                    code: RiskFlagCode::AbandonedFailedTask,
                    task: Some(name.clone()),
                    seq: rec.last_failed_proof_seq.or(rec.latest_proof_seq),
                    detail: format!(
                        "task cancelled after {} failed (RED) proof(s) without recovery",
                        rec.failed_proofs
                    ),
                });
            }
        }

        if rec.status == TaskStatus::Completed && rec.latest_rationale_seq.is_none() {
            flags.push(AuditRiskFlag {
                severity: RiskSeverity::Low,
                code: RiskFlagCode::MissingTaskRationale,
                task: Some(name.clone()),
                seq: (last_act > 0).then_some(last_act),
                detail: "completed task has no linked rationale event".to_owned(),
            });
        }
    }
}

fn find_first_code_diff_path_for_task<'a>(
    task_name: &str,
    rec: &'a TaskRecord,
    events: &'a [Event],
) -> Option<&'a str> {
    for ev in events {
        match &ev.detail {
            EventDetail::FileDiff {
                task: Some(ev_task),
                path,
                paths,
                ..
            } if ev_task == task_name => {
                if paths.is_empty() && path.contains(',') {
                    for segment in path.split(',') {
                        let trimmed = segment.trim();
                        if !trimmed.is_empty() && !is_non_code_path(trimmed) {
                            return Some(trimmed);
                        }
                    }
                } else {
                    let trimmed = path.trim();
                    if !trimmed.is_empty() && !is_non_code_path(trimmed) {
                        return Some(trimmed);
                    }
                }
                for entry in paths {
                    let trimmed = entry.trim();
                    if !trimmed.is_empty() && !is_non_code_path(trimmed) {
                        return Some(trimmed);
                    }
                }
            }
            EventDetail::StateUpdate {
                task: ev_task,
                artifacts,
                ..
            } if ev_task == task_name => {
                for artifact in artifacts {
                    let trimmed = artifact.trim();
                    if !trimmed.is_empty() && !is_non_code_path(trimmed) {
                        return Some(trimmed);
                    }
                }
            }
            _ => {}
        }
    }
    for modified in &rec.modified_files {
        let trimmed = modified.trim();
        if !trimmed.is_empty() && !is_non_code_path(trimmed) {
            return Some(trimmed);
        }
    }
    None
}

fn map_security_violation_flag(violation: SecurityViolation) -> RiskFlagCode {
    match violation {
        SecurityViolation::TaskClaimViolation => RiskFlagCode::TaskClaimViolation,
        _ => RiskFlagCode::SecurityAlert,
    }
}

pub(super) fn collect_identity_flags(scoped: &[&Event], flags: &mut Vec<AuditRiskFlag>) {
    let mut non_verifier_count = 0usize;
    let mut identities: BTreeSet<(&str, Option<&str>)> = BTreeSet::new();
    for ev in scoped {
        if ev.actor == VERIFIER_ACTOR {
            continue;
        }
        non_verifier_count = non_verifier_count.saturating_add(1);
        identities.insert((ev.actor.as_str(), ev.model_id.as_deref()));
    }
    if non_verifier_count >= 2
        && identities.len() == 1
        && let Some((actor, model)) = identities.into_iter().next()
    {
        let id_str = match model {
            Some(m) => format!("{actor} ({m})"),
            None => actor.to_owned(),
        };
        flags.push(AuditRiskFlag {
            severity: RiskSeverity::Low,
            code: RiskFlagCode::SingleIdentityExecution,
            task: None,
            seq: None,
            detail: format!(
                "all {non_verifier_count} non-verifier events authored by single identity `{id_str}`"
            ),
        });
    }
}

pub(super) fn collect_test_tampering_flags(scoped: &[&Event], flags: &mut Vec<AuditRiskFlag>) {
    let mut flagged: BTreeMap<Option<String>, (u64, String)> = BTreeMap::new();
    for ev in scoped {
        let EventDetail::FileDiff {
            task,
            path,
            paths,
            added,
            removed,
            ..
        } = &ev.detail
        else {
            continue;
        };
        let hit_path = find_suspicious_test_modification(path, paths, *added, *removed);
        if let Some(p) = hit_path {
            let entry = flagged
                .entry(task.clone())
                .or_insert_with(|| (ev.seq, p.to_owned()));
            if ev.seq >= entry.0 {
                entry.0 = ev.seq;
                entry.1 = p.to_owned();
            }
        }
    }
    for (task, (seq, path)) in flagged {
        let detail = truncate_utf8_summary(
            &format!("test file deletion or test-runner manifest edit detected ({path})"),
            MAX_FLAG_DETAIL_BYTES,
        )
        .unwrap_or_else(|| "test file deletion or test-runner manifest edit detected".to_owned());
        flags.push(AuditRiskFlag {
            severity: RiskSeverity::Medium,
            code: RiskFlagCode::TestSuiteModified,
            task,
            seq: Some(seq),
            detail,
        });
    }
}

pub(super) fn collect_live_workspace_flags(
    state: &SessionState,
    events: &[Event],
    extra: &AuditExtraContext,
    task_filter: Option<&str>,
    flags: &mut Vec<AuditRiskFlag>,
) {
    if let Some(err_msg) = &extra.live_git_error {
        let detail = truncate_utf8_summary(
            &format!("live workspace git probe failed during audit: {err_msg}"),
            MAX_FLAG_DETAIL_BYTES,
        )
        .unwrap_or_else(|| "live workspace git probe failed during audit".to_owned());
        flags.push(AuditRiskFlag {
            severity: RiskSeverity::Medium,
            code: RiskFlagCode::LiveWorkspaceProbeFailed,
            task: None,
            seq: None,
            detail,
        });
    }

    if !extra.external_symlinks.is_empty() {
        let sample = extra
            .external_symlinks
            .iter()
            .take(3)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ");
        let detail = truncate_utf8_summary(
            &format!(
                "{} external/dangling/cyclic symlink(s) in workspace tree: {sample}",
                extra.external_symlinks.len()
            ),
            MAX_FLAG_DETAIL_BYTES,
        )
        .unwrap_or_else(|| {
            "external/dangling/cyclic symlink detected in workspace tree".to_owned()
        });
        flags.push(AuditRiskFlag {
            severity: RiskSeverity::Medium,
            code: RiskFlagCode::ExternalSymlinkInTree,
            task: None,
            seq: None,
            detail,
        });
    }

    let Some(GitStateBinding::Git {
        head_sha: live_head,
        is_dirty: live_dirty,
        working_tree_digest: live_digest,
        ..
    }) = &extra.live_git_state
    else {
        return;
    };

    // Suppress drift while another task is actively IN_PROGRESS on the branch.
    if state
        .tasks
        .values()
        .any(|rec| rec.status == TaskStatus::InProgress)
    {
        return;
    }

    let latest_completed = state
        .tasks
        .iter()
        .filter(|(_, rec)| rec.status == TaskStatus::Completed)
        .max_by_key(|(_, rec)| rec.last_updated_seq);

    let Some((task_name, rec)) = latest_completed else {
        return;
    };
    if task_filter.is_some_and(|t| t != task_name) {
        return;
    }

    // Anchor to the immutable cited completion evidence proof(s) rather than mutable
    // `latest_proof_git`, so a post-completion trivial proof cannot erase drift.
    let anchored = resolve_completion_evidence_git_anchor(rec, events);
    let Some((
        anchor_seq,
        GitStateBinding::Git {
            head_sha: proof_head,
            working_tree_digest: proof_digest,
            ..
        },
    )) = anchored
    else {
        return;
    };

    let drifted = (live_head == proof_head && live_digest != proof_digest)
        || (live_head != proof_head && *live_dirty);
    if drifted {
        flags.push(AuditRiskFlag {
            severity: RiskSeverity::Medium,
            code: RiskFlagCode::PostCompletionDrift,
            task: Some(task_name.clone()),
            seq: anchor_seq,
            detail: format!(
                "live working tree diverged after latest completed task `{task_name}` with no active IN_PROGRESS task"
            ),
        });
    }
}

fn resolve_completion_evidence_git_anchor<'a>(
    rec: &'a TaskRecord,
    events: &'a [Event],
) -> Option<(Option<u64>, &'a GitStateBinding)> {
    match rec.completion_evidence.as_ref() {
        Some(CompletionEvidence::Proof { seq }) => {
            for ev in events.iter().rev() {
                if ev.seq == *seq
                    && let EventDetail::Proof {
                        git_state: Some(gs),
                        ..
                    } = &ev.detail
                {
                    return Some((Some(*seq), gs));
                }
            }
            rec.latest_proof_git
                .as_ref()
                .map(|gs| (rec.latest_proof_seq, gs))
        }
        Some(CompletionEvidence::ProofSet { seqs }) => {
            for &seq in seqs.iter().rev() {
                for ev in events.iter().rev() {
                    if ev.seq == seq
                        && let EventDetail::Proof {
                            git_state: Some(gs),
                            ..
                        } = &ev.detail
                    {
                        return Some((Some(seq), gs));
                    }
                }
            }
            rec.latest_proof_git
                .as_ref()
                .map(|gs| (rec.latest_proof_seq, gs))
        }
        Some(CompletionEvidence::HumanWaiver { .. }) => None,
        None => rec
            .latest_proof_git
            .as_ref()
            .map(|gs| (rec.latest_proof_seq, gs)),
    }
}

fn task_audit_rank(rec: &TaskRecord) -> u8 {
    match rec.status {
        TaskStatus::Blocked => 0,
        TaskStatus::Failed => 1,
        TaskStatus::InProgress => 2,
        TaskStatus::Pending => 3,
        TaskStatus::Completed => 4,
        TaskStatus::Cancelled => 5,
    }
}

pub(super) fn collect_task_summaries(
    state: &SessionState,
    task_filter: Option<&str>,
) -> Vec<AuditTaskSummary> {
    let mut items: Vec<(&String, &TaskRecord)> = state
        .tasks
        .iter()
        .filter(|(name, _)| task_filter.is_none_or(|t| name.as_str() == t))
        .collect();
    items.sort_by(|(na, ra), (nb, rb)| {
        task_audit_rank(ra)
            .cmp(&task_audit_rank(rb))
            .then_with(|| rb.last_updated_seq.cmp(&ra.last_updated_seq))
            .then_with(|| na.cmp(nb))
    });

    items
        .into_iter()
        .map(|(name, rec)| {
            let evidence = rec.completion_evidence.as_ref().map(|ev| match ev {
                CompletionEvidence::Proof { .. } => "proof",
                CompletionEvidence::ProofSet { .. } => "proof_set",
                CompletionEvidence::HumanWaiver { .. } => "human_waiver",
            });
            AuditTaskSummary {
                name: name.clone(),
                status: task_status_label(rec.status),
                proofs: rec.attempts,
                failed_proofs: rec.failed_proofs,
                latest_proof_seq: rec.latest_proof_seq,
                latest_proof_stage: rec.latest_proof_stage,
                latest_rationale_seq: rec.latest_rationale_seq,
                evidence,
                modified_files_count: rec.modified_files.len(),
            }
        })
        .collect()
}

pub(super) fn collect_recent_event_refs(scoped: &[&Event]) -> Vec<AuditEventRef> {
    let skip = scoped.len().saturating_sub(MAX_RECENT_DIGEST_EVENTS);
    scoped
        .iter()
        .skip(skip)
        .map(|ev| AuditEventRef {
            seq: ev.seq,
            event_type: EventKind::of_detail(&ev.detail),
            actor: ev.actor.clone(),
            model_id: ev.model_id.clone(),
            task: event_task_name(&ev.detail).map(str::to_owned),
            summary: truncate_utf8_summary(
                &strip_invisible_spoof_chars(&summarize_event_detail(&ev.detail)),
                MAX_EVENT_SUMMARY_BYTES,
            )
            .unwrap_or_default(),
        })
        .collect()
}
