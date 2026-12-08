use std::fmt::Write as _;

use crate::core::domain::{
    CompletionEvidence, GovernancePolicy, OrchestrationMode, ProofStage, SessionState,
};

use super::sanitize::sanitize_single_line;
use super::{
    MAX_DASHBOARD_COMPLETED_TASKS, MAX_IDENTIFIER_DISPLAY_BYTES, MAX_SINGLE_LINE_BYTES,
    VerificationBadge, a2h_intent_str, authority_tier_str, format_git_binding_token,
    proof_stage_str, security_violation_str, short_hash, sorted_pending_gates, task_status_str,
    verification_badge, windowed_tasks,
};

pub(crate) fn render_dashboard(
    state: &SessionState,
    show_all_completed: bool,
    policy: GovernancePolicy,
) -> String {
    let mut out = String::with_capacity(1024);

    let session = sanitize_single_line(&state.session_id, MAX_IDENTIFIER_DISPLAY_BYTES);
    let branch = sanitize_single_line(&state.branch, MAX_IDENTIFIER_DISPLAY_BYTES);
    let last_hash = short_hash(&state.last_hash);

    let _ = writeln!(out, "=== ARLOG HUMAN CONTROL DASHBOARD ===");
    if state.halted {
        let reason = state
            .halt_reason
            .as_deref()
            .map(|r| sanitize_single_line(r, MAX_SINGLE_LINE_BYTES))
            .filter(|r| !r.is_empty())
            .unwrap_or_else(|| "branch halted due to integrity violation".to_owned());
        let _ = writeln!(out, "Status  : [HALTED] {reason}");
    }
    let _ = writeln!(out, "Session : {session}");
    if let Some(parent_session) = &state.parent_session {
        let safe_parent = sanitize_single_line(parent_session, MAX_IDENTIFIER_DISPLAY_BYTES);
        if !safe_parent.is_empty() {
            let _ = writeln!(out, "Parent  : {safe_parent}");
        }
    }
    let _ = writeln!(
        out,
        "Branch  : {branch} (seq: {}, hash: {last_hash})",
        state.last_seq
    );
    if policy.mode != OrchestrationMode::HumanManual || state.autonomous_grant.is_some() {
        let _ = writeln!(
            out,
            "Mode    : {} (max_audit_rounds: {})",
            policy.mode.as_str(),
            policy.max_audit_rounds
        );
    }
    if let Some(grant) = &state.autonomous_grant {
        let effective_cap = grant.max_tasks.min(policy.autonomous_max_tasks);
        let safe_actor = sanitize_single_line(&grant.actor, MAX_IDENTIFIER_DISPLAY_BYTES);
        let _ = writeln!(
            out,
            "Grant   : #{}, {}/{} tasks used (by {safe_actor})",
            grant.decision_seq,
            grant.consumed_tasks.len(),
            effective_cap
        );
    }

    if state.parent_branch.is_some() || state.fork_seq.is_some() {
        let parent = state
            .parent_branch
            .as_deref()
            .map(|p| sanitize_single_line(p, MAX_IDENTIFIER_DISPLAY_BYTES))
            .filter(|p| !p.is_empty())
            .unwrap_or_else(|| "(unknown)".to_owned());
        let fork_seq = state
            .fork_seq
            .map(|s| format!("#{s}"))
            .unwrap_or_else(|| "(unknown)".to_owned());
        let anchor = short_hash(&state.anchor_hash);
        let _ = writeln!(out, "Forked  : {parent}@{fork_seq} (anchor: {anchor})");
    }

    let goal = state
        .current_goal
        .as_deref()
        .map(|g| sanitize_single_line(g, MAX_SINGLE_LINE_BYTES))
        .filter(|g| !g.is_empty())
        .unwrap_or_else(|| "(none)".to_owned());
    let _ = writeln!(out, "Goal    : {goal}");

    // [Tasks]
    let _ = writeln!(out);
    let _ = writeln!(out, "[Tasks]");
    let max_completed = if show_all_completed {
        None
    } else {
        Some(MAX_DASHBOARD_COMPLETED_TASKS)
    };
    let windowed = windowed_tasks(state, max_completed);
    if windowed.visible.is_empty()
        && windowed.archived_completed == 0
        && windowed.archived_cancelled == 0
    {
        let _ = writeln!(out, "  (none)");
    } else {
        for (name, record) in windowed.visible {
            let safe_name = sanitize_single_line(name, MAX_IDENTIFIER_DISPLAY_BYTES);
            let status = task_status_str(record.status);
            let badge = verification_badge(record, state);
            let phase_tag = record
                .phase
                .map(|p| format!(" [{}]", p.as_str()))
                .unwrap_or_default();
            let class_tag = if !record.task_class.is_default() || record.phase.is_some() {
                format!(" [{}]", record.task_class.as_str().to_ascii_uppercase())
            } else {
                String::new()
            };
            let _ = writeln!(
                out,
                "- {safe_name} [{status}]{class_tag}{phase_tag} [{}]",
                badge.as_str()
            );

            if record.audit_round_in_window > 0
                || record.total_audit_rounds > 0
                || record.latest_audit_verdict.is_some()
            {
                let _ = writeln!(
                    out,
                    "    Audit    : remediations {}/{} (total {})",
                    record.audit_round_in_window,
                    policy.max_audit_rounds,
                    record.total_audit_rounds
                );
                if let Some(verdict) = &record.latest_audit_verdict {
                    let v_actor =
                        sanitize_single_line(&verdict.actor, MAX_IDENTIFIER_DISPLAY_BYTES);
                    let v_model = verdict
                        .model_id
                        .as_deref()
                        .map(|m| {
                            format!(
                                " ({})",
                                sanitize_single_line(m, MAX_IDENTIFIER_DISPLAY_BYTES)
                            )
                        })
                        .unwrap_or_default();
                    let v_sum = sanitize_single_line(&verdict.summary, MAX_SINGLE_LINE_BYTES);
                    let _ = writeln!(
                        out,
                        "    Verdict  : #{} {} by {v_actor}{v_model}: {v_sum}",
                        verdict.seq,
                        verdict.outcome.as_str()
                    );
                }
            }
            if !record.lineage.is_empty() {
                let trail: Vec<String> = record
                    .lineage
                    .iter()
                    .rev()
                    .take(4)
                    .rev()
                    .map(|e| {
                        let a = sanitize_single_line(&e.actor, 32);
                        let m = e
                            .model_id
                            .as_deref()
                            .map(|mv| format!("/{}", sanitize_single_line(mv, 32)))
                            .unwrap_or_default();
                        format!("#{} {}({a}{m})", e.seq, e.kind.as_str())
                    })
                    .collect();
                let _ = writeln!(out, "    Lineage  : {}", trail.join(" -> "));
            }

            if let Some(claim) = &record.claim {
                let holder = sanitize_single_line(&claim.actor, MAX_IDENTIFIER_DISPLAY_BYTES);
                let _ = writeln!(out, "    Claim    : {holder} (seq #{})", claim.claimed_seq);
            }
            if let Some(reclaim) = &record.last_reclaim {
                let from = sanitize_single_line(&reclaim.from_actor, MAX_IDENTIFIER_DISPLAY_BYTES);
                let to = sanitize_single_line(&reclaim.to_actor, MAX_IDENTIFIER_DISPLAY_BYTES);
                let reason = sanitize_single_line(&reclaim.reason, MAX_SINGLE_LINE_BYTES);
                let _ = writeln!(
                    out,
                    "    Reclaim  : #{} {from} -> {to} ({reason})",
                    reclaim.seq
                );
            }
            if let Some(sp) = &record.spec_path {
                let safe_sp = sanitize_single_line(sp, MAX_SINGLE_LINE_BYTES);
                let _ = writeln!(out, "    Spec     : {safe_sp}");
            }

            let proof_summary = format_proof_summary(record, badge);
            let _ = writeln!(out, "    Proof    : {proof_summary}");
            let _ = writeln!(
                out,
                "    Proofs   : {} ({} failed)",
                record.attempts, record.failed_proofs
            );

            if let Some(rat_seq) = record.latest_rationale_seq {
                let _ = writeln!(out, "    Rationale: #{rat_seq}");
            }
            if let Some(err) = &record.last_error {
                let safe_err = sanitize_single_line(err, MAX_SINGLE_LINE_BYTES);
                if !safe_err.is_empty() {
                    let _ = writeln!(out, "    Error    : {safe_err}");
                }
            }
            if !record.modified_files.is_empty() {
                let files: Vec<String> = record
                    .modified_files
                    .iter()
                    .map(|f| sanitize_single_line(f, MAX_SINGLE_LINE_BYTES))
                    .collect();
                let _ = writeln!(out, "    Files    : {}", files.join(", "));
            }
        }
        if windowed.archived_completed > 0 {
            let _ = writeln!(
                out,
                "  ... ({} older completed tasks archived; run 'arlog status --all' to view all)",
                windowed.archived_completed
            );
        }
        if windowed.archived_cancelled > 0 {
            let _ = writeln!(
                out,
                "  ... ({} cancelled tasks archived; run 'arlog status --all' to view all)",
                windowed.archived_cancelled
            );
        }
    }

    // [Pending Human Gates]
    let _ = writeln!(out);
    let _ = writeln!(out, "[Pending Human Gates]");
    let gates = sorted_pending_gates(state);
    if gates.is_empty() {
        let _ = writeln!(out, "  (none)");
    } else {
        for gate in gates {
            let req_id = sanitize_single_line(&gate.request_id, MAX_IDENTIFIER_DISPLAY_BYTES);
            let task = sanitize_single_line(&gate.task, MAX_IDENTIFIER_DISPLAY_BYTES);
            let intent = a2h_intent_str(gate.intent);
            let mode = if gate.blocking {
                "BLOCKING"
            } else {
                "NON_BLOCKING"
            };
            let _ = writeln!(
                out,
                "- [{req_id}] {task} | {intent} | {mode} | seq #{}",
                gate.requested_seq
            );
            let question = sanitize_single_line(&gate.question, MAX_SINGLE_LINE_BYTES);
            let _ = writeln!(out, "    Question : {question}");
            if !gate.options.is_empty() {
                let opts: Vec<String> = gate
                    .options
                    .iter()
                    .map(|o| sanitize_single_line(o, MAX_SINGLE_LINE_BYTES))
                    .collect();
                let _ = writeln!(out, "    Options  : {}", opts.join(" | "));
            }
        }
    }

    // [Decisions]
    let _ = writeln!(out);
    let _ = writeln!(out, "[Decisions]");
    if state.decisions.is_empty() {
        let _ = writeln!(out, "  (none)");
    } else {
        let mut active_count = 0usize;
        let mut superseded_count = 0usize;
        let mut active_waivers = 0usize;
        for decision in state.decisions.values() {
            if decision.superseded_by.is_none() {
                active_count = active_count.saturating_add(1);
                if decision.is_proof_waiver {
                    active_waivers = active_waivers.saturating_add(1);
                }
            } else {
                superseded_count = superseded_count.saturating_add(1);
            }
        }
        let _ = writeln!(
            out,
            "  Active: {active_count} | Superseded: {superseded_count} | Waivers: {active_waivers}"
        );
        for decision in state.decisions.values() {
            let tier = authority_tier_str(decision.authority_tier);
            let state_tag = match decision.superseded_by {
                Some(sup_seq) => format!("SUPERSEDED by #{sup_seq}"),
                None => "ACTIVE".to_owned(),
            };
            let waiver_tag = if decision.is_proof_waiver {
                " [WAIVER]"
            } else {
                ""
            };
            let _ = write!(
                out,
                "- #{} [{tier}] [{state_tag}]{waiver_tag}",
                decision.seq
            );
            if let Some(req_id) = &decision.request_id {
                let safe_req = sanitize_single_line(req_id, MAX_IDENTIFIER_DISPLAY_BYTES);
                let _ = write!(out, " req={safe_req}");
            }
            if let Some(task) = &decision.task {
                let safe_task = sanitize_single_line(task, MAX_IDENTIFIER_DISPLAY_BYTES);
                let _ = write!(out, " task={safe_task}");
            }
            let _ = writeln!(out);
            if let Some(summary) = &decision.summary {
                let safe_summary = sanitize_single_line(summary, MAX_SINGLE_LINE_BYTES);
                if !safe_summary.is_empty() {
                    let _ = writeln!(out, "    Summary  : {safe_summary}");
                }
            }
        }
    }

    // [Security Audit Alerts]
    let _ = writeln!(out);
    let _ = writeln!(out, "[Security Audit Alerts]");
    let mut alert_count = 0usize;
    for (violation, window) in &state.sae_windows {
        if window.count == 0 && window.suppressed_count == 0 {
            continue;
        }
        alert_count = alert_count.saturating_add(1);
        let _ = writeln!(
            out,
            "- {}: {} recorded ({} suppressed)",
            security_violation_str(*violation),
            window.count,
            window.suppressed_count
        );
    }
    if alert_count == 0 {
        let _ = writeln!(out, "  (none)");
    }

    out
}

fn format_proof_summary(
    record: &crate::core::domain::TaskRecord,
    badge: VerificationBadge,
) -> String {
    let git_suffix = record
        .latest_proof_git
        .as_ref()
        .map(|g| format!(" [{}]", format_git_binding_token(g)))
        .unwrap_or_default();
    match (
        badge,
        &record.completion_evidence,
        record.latest_proof_seq,
        record.latest_proof_stage,
    ) {
        (VerificationBadge::Waived, Some(CompletionEvidence::HumanWaiver { decision_seq }), ..) => {
            format!("WAIVED (decision #{decision_seq})")
        }
        (VerificationBadge::Proven, Some(CompletionEvidence::ProofSet { seqs }), ..)
            if record.latest_proof_verified =>
        {
            use crate::core::domain::MAX_PROOF_SET_SEQS;
            let mut joined = String::new();
            for (idx, seq) in seqs.iter().take(MAX_PROOF_SET_SEQS).enumerate() {
                if idx > 0 {
                    joined.push_str(", ");
                }
                let _ = write!(joined, "#{seq}");
            }
            if seqs.len() > MAX_PROOF_SET_SEQS {
                let extra = seqs.len().saturating_sub(MAX_PROOF_SET_SEQS);
                let _ = write!(joined, ", ... (+{extra} more)");
            }
            format!("OS-VERIFIED GREEN (proof_set: {joined}){git_suffix}")
        }
        (VerificationBadge::Proven, _, Some(seq), Some(ProofStage::Green))
            if record.latest_proof_verified =>
        {
            format!("OS-VERIFIED GREEN (#{seq}){git_suffix}")
        }
        (_, _, Some(seq), Some(stage)) => {
            let prefix = if record.latest_proof_verified {
                "OS-VERIFIED "
            } else {
                ""
            };
            format!("{prefix}{} (#{seq}){git_suffix}", proof_stage_str(stage))
        }
        _ => "NONE".to_owned(),
    }
}
