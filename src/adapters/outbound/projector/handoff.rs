use std::fmt::Write as _;

use crate::core::domain::{
    CompletionEvidence, Event, EventDetail, GovernancePolicy, OrchestrationMode, PendingHumanGate,
    RecordedDecision, SaeRateWindow, SecurityViolation, SessionState, TaskRecord,
};

use super::sanitize::{sanitize_single_line, yaml_quote};
use super::{
    MAX_HANDOFF_BYTES, MAX_HANDOFF_COMPLETED_TASKS, MAX_HANDOFF_DELTA_FIELD_BYTES,
    MAX_HANDOFF_MODIFIED_FILES, MAX_IDENTIFIER_DISPLAY_BYTES, MAX_SINGLE_LINE_BYTES,
    a2h_intent_str, authority_tier_str, format_display_ts, format_git_binding_token,
    proof_stage_str, security_violation_str, short_hash, sorted_pending_gates, task_status_str,
    verification_badge, windowed_tasks,
};

// Worst-case empty section + omission footer reservations (in UTF-8 bytes)
// for sections not yet emitted so total output never exceeds MAX_HANDOFF_BYTES.
const RESERVE_SECURITY_ALERTS: usize = 68; // "security_alerts: []\n" + "security_alerts_omitted: <u64>\n"
const RESERVE_TASKS: usize = 144; // "tasks: []\n" + "tasks_omitted: <u64>\n" + "completed_tasks_archived: <u64>\n" + "cancelled_tasks_archived: <u64>\n"
const RESERVE_DECISIONS: usize = 108; // "decisions: []\n" + superseded + omitted
const RESERVE_DELTA_EVENTS: usize = 64; // "delta_events: []\n" + "delta_events_omitted: <u64>\n"

pub(crate) fn render_compact_handoff(
    state: &SessionState,
    delta: &[Event],
    display_tz_offset_secs: i32,
    policy: GovernancePolicy,
) -> String {
    let mut out = String::with_capacity(2048);

    // Tier 0: Mandatory Header (never evicted, strictly bounded < 2.5 KB)
    append_header(&mut out, state, policy);

    // Tier 1: Pending Human Gates (blocking first, formatted lazily)
    let gates = sorted_pending_gates(state);
    let reserve_after_gates = RESERVE_SECURITY_ALERTS
        .saturating_add(RESERVE_TASKS)
        .saturating_add(RESERVE_DECISIONS)
        .saturating_add(RESERVE_DELTA_EVENTS);
    append_budgeted_list(
        &mut out,
        "pending_gates",
        "pending_gates_omitted",
        gates.into_iter(),
        format_gate_entry,
        reserve_after_gates,
    );

    // Tier 2: Security Audit Alerts (bounded by enum variants <= 7, formatted lazily)
    let alerts: Vec<(SecurityViolation, SaeRateWindow)> = state
        .sae_windows
        .iter()
        .filter(|(_, w)| w.count > 0 || w.suppressed_count > 0)
        .map(|(v, w)| (*v, *w))
        .collect();
    let reserve_after_alerts = RESERVE_TASKS
        .saturating_add(RESERVE_DECISIONS)
        .saturating_add(RESERVE_DELTA_EVENTS);
    append_budgeted_list(
        &mut out,
        "security_alerts",
        "security_alerts_omitted",
        alerts.into_iter(),
        |(v, w)| format_alert_entry(v, w),
        reserve_after_alerts,
    );

    // Tier 3: Tasks (all active + newest K completed; cancelled tasks archived, formatted lazily)
    let windowed = windowed_tasks(state, Some(MAX_HANDOFF_COMPLETED_TASKS));
    let archived_line = if windowed.archived_completed > 0 {
        format!(
            "completed_tasks_archived: {}\n",
            windowed.archived_completed
        )
    } else {
        String::new()
    };
    let cancelled_line = if windowed.archived_cancelled > 0 {
        format!(
            "cancelled_tasks_archived: {}\n",
            windowed.archived_cancelled
        )
    } else {
        String::new()
    };
    let reserve_after_tasks = RESERVE_DECISIONS
        .saturating_add(RESERVE_DELTA_EVENTS)
        .saturating_add(archived_line.len())
        .saturating_add(cancelled_line.len());
    append_budgeted_list(
        &mut out,
        "tasks",
        "tasks_omitted",
        windowed.visible.into_iter(),
        |(name, rec)| format_task_entry(name, rec, state, policy),
        reserve_after_tasks,
    );
    if !archived_line.is_empty()
        && out
            .len()
            .saturating_add(archived_line.len())
            .saturating_add(cancelled_line.len())
            .saturating_add(RESERVE_DECISIONS)
            .saturating_add(RESERVE_DELTA_EVENTS)
            <= MAX_HANDOFF_BYTES
    {
        out.push_str(&archived_line);
    }
    if !cancelled_line.is_empty()
        && out
            .len()
            .saturating_add(cancelled_line.len())
            .saturating_add(RESERVE_DECISIONS)
            .saturating_add(RESERVE_DELTA_EVENTS)
            <= MAX_HANDOFF_BYTES
    {
        out.push_str(&cancelled_line);
    }

    // Tier 4: Active Decisions (non-superseded, newest-first, formatted lazily)
    let mut active_decisions: Vec<&RecordedDecision> = Vec::new();
    let mut superseded_count = 0usize;
    for decision in state.decisions.values() {
        if decision.superseded_by.is_none() {
            active_decisions.push(decision);
        } else {
            superseded_count = superseded_count.saturating_add(1);
        }
    }
    active_decisions.reverse();
    let superseded_line = if superseded_count > 0 {
        format!("decisions_superseded_omitted: {superseded_count}\n")
    } else {
        String::new()
    };
    let reserve_after_decisions = RESERVE_DELTA_EVENTS.saturating_add(superseded_line.len());
    append_budgeted_list(
        &mut out,
        "decisions",
        "decisions_omitted",
        active_decisions.into_iter(),
        format_decision_entry,
        reserve_after_decisions,
    );
    if !superseded_line.is_empty()
        && out
            .len()
            .saturating_add(superseded_line.len())
            .saturating_add(RESERVE_DELTA_EVENTS)
            <= MAX_HANDOFF_BYTES
    {
        out.push_str(&superseded_line);
    }

    // Tier 5: Delta Events (pack newest first within remaining budget, emit in caller order)
    append_delta_events(&mut out, state, delta, display_tz_offset_secs);

    out
}

fn append_header(out: &mut String, state: &SessionState, policy: GovernancePolicy) {
    let session = yaml_quote(&sanitize_single_line(
        &state.session_id,
        MAX_IDENTIFIER_DISPLAY_BYTES,
    ));
    let branch = yaml_quote(&sanitize_single_line(
        &state.branch,
        MAX_IDENTIFIER_DISPLAY_BYTES,
    ));
    let last_hash = yaml_quote(&short_hash(&state.last_hash));

    let _ = writeln!(out, "schema_version: {}", state.schema_version);
    let _ = writeln!(out, "session: {session}");
    if let Some(parent_session) = &state.parent_session {
        let safe_parent = yaml_quote(&sanitize_single_line(
            parent_session,
            MAX_IDENTIFIER_DISPLAY_BYTES,
        ));
        let _ = writeln!(out, "parent_session: {safe_parent}");
    }
    let _ = writeln!(out, "branch: {branch}");
    if policy.mode != OrchestrationMode::HumanManual {
        let _ = writeln!(
            out,
            "orchestration_mode: {}",
            yaml_quote(policy.mode.as_str())
        );
    }
    if let Some(grant) = &state.autonomous_grant {
        let cap = grant.max_tasks.min(policy.autonomous_max_tasks);
        let _ = writeln!(
            out,
            "autonomous_grant: \"#{} {}/{} tasks\"",
            grant.decision_seq,
            grant.consumed_tasks.len(),
            cap
        );
    }
    let _ = writeln!(out, "last_seq: {}", state.last_seq);
    let _ = writeln!(out, "last_hash: {last_hash}");
    let _ = writeln!(out, "halted: {}", state.halted);

    if state.halted || state.halt_reason.is_some() {
        let reason = state
            .halt_reason
            .as_deref()
            .map(|r| sanitize_single_line(r, MAX_SINGLE_LINE_BYTES))
            .filter(|r| !r.is_empty())
            .unwrap_or_else(|| "branch halted due to integrity violation".to_owned());
        let _ = writeln!(out, "halt_reason: {}", yaml_quote(&reason));
    }

    if state.parent_branch.is_some() || state.fork_seq.is_some() {
        let _ = writeln!(out, "fork:");
        if let Some(parent) = &state.parent_branch {
            let safe_parent =
                yaml_quote(&sanitize_single_line(parent, MAX_IDENTIFIER_DISPLAY_BYTES));
            let _ = writeln!(out, "  parent_branch: {safe_parent}");
        }
        if let Some(fork_seq) = state.fork_seq {
            let _ = writeln!(out, "  fork_seq: {fork_seq}");
        }
        let anchor = yaml_quote(&short_hash(&state.anchor_hash));
        let _ = writeln!(out, "  anchor_hash: {anchor}");
    }

    match &state.current_goal {
        Some(goal) => {
            let safe_goal = sanitize_single_line(goal, MAX_SINGLE_LINE_BYTES);
            if safe_goal.is_empty() {
                let _ = writeln!(out, "goal: null");
            } else {
                let _ = writeln!(out, "goal: {}", yaml_quote(&safe_goal));
            }
        }
        None => {
            let _ = writeln!(out, "goal: null");
        }
    }
}

fn append_budgeted_list<T, I, F>(
    out: &mut String,
    key: &str,
    omitted_key: &str,
    items: I,
    mut format_item: F,
    reserve_after: usize,
) where
    I: ExactSizeIterator<Item = T>,
    F: FnMut(T) -> String,
{
    let total = items.len();
    if total == 0 {
        let line = format!("{key}: []\n");
        if out.len().saturating_add(line.len()) <= MAX_HANDOFF_BYTES {
            out.push_str(&line);
        }
        return;
    }

    let header = format!("{key}:\n");
    let mut kept_count = 0usize;

    for (idx, item) in items.enumerate() {
        let entry = format_item(item);
        let remaining_after_this = total.saturating_sub(idx.saturating_add(1));
        let omitted_reserve = if remaining_after_this > 0 {
            omitted_line_len(omitted_key, remaining_after_this)
        } else {
            0
        };
        let extra = if kept_count == 0 {
            header.len().saturating_add(entry.len())
        } else {
            entry.len()
        };
        if out
            .len()
            .saturating_add(extra)
            .saturating_add(omitted_reserve)
            .saturating_add(reserve_after)
            <= MAX_HANDOFF_BYTES
        {
            if kept_count == 0 {
                out.push_str(&header);
            }
            out.push_str(&entry);
            kept_count = kept_count.saturating_add(1);
        } else {
            break;
        }
    }

    let omitted = total.saturating_sub(kept_count);
    if kept_count == 0 {
        let empty_line = format!("{key}: []\n");
        if out.len().saturating_add(empty_line.len()) <= MAX_HANDOFF_BYTES {
            out.push_str(&empty_line);
        }
    }

    if omitted > 0 {
        let omitted_line = format!("{omitted_key}: {omitted}\n");
        if out.len().saturating_add(omitted_line.len()) <= MAX_HANDOFF_BYTES {
            out.push_str(&omitted_line);
        }
    }
}

fn append_delta_events(
    out: &mut String,
    state: &SessionState,
    delta: &[Event],
    display_tz_offset_secs: i32,
) {
    if delta.is_empty() {
        let line = "delta_events: []\n";
        if out.len().saturating_add(line.len()) <= MAX_HANDOFF_BYTES {
            out.push_str(line);
        }
        return;
    }

    let header = "delta_events:\n";
    let total = delta.len();
    let mut kept_rev: Vec<String> = Vec::new();
    let mut used = 0usize;

    // Pack newest-to-oldest so recent context survives under budget pressure.
    for (rev_idx, event) in delta.iter().rev().enumerate() {
        let entry = format_delta_event(state, event, display_tz_offset_secs);
        let remaining_older = total.saturating_sub(rev_idx.saturating_add(1));
        let omitted_reserve = if remaining_older > 0 {
            omitted_line_len("delta_events_omitted", remaining_older)
        } else {
            0
        };
        let candidate_used = if kept_rev.is_empty() {
            header.len().saturating_add(entry.len())
        } else {
            used.saturating_add(entry.len())
        };
        if out
            .len()
            .saturating_add(candidate_used)
            .saturating_add(omitted_reserve)
            <= MAX_HANDOFF_BYTES
        {
            used = candidate_used;
            kept_rev.push(entry);
        } else {
            break;
        }
    }

    let omitted = total.saturating_sub(kept_rev.len());
    if kept_rev.is_empty() {
        let empty_line = "delta_events: []\n";
        if out.len().saturating_add(empty_line.len()) <= MAX_HANDOFF_BYTES {
            out.push_str(empty_line);
        }
    } else {
        out.push_str(header);
        // Restore caller-supplied order.
        for entry in kept_rev.iter().rev() {
            out.push_str(entry);
        }
    }

    if omitted > 0 {
        let omitted_line = format!("delta_events_omitted: {omitted}\n");
        if out.len().saturating_add(omitted_line.len()) <= MAX_HANDOFF_BYTES {
            out.push_str(&omitted_line);
        }
    }
}

fn omitted_line_len(key: &str, count: usize) -> usize {
    // "<key>: <count>\n"
    let digits = count.checked_ilog10().map_or(1, |d| (d as usize) + 1);
    key.len()
        .saturating_add(2)
        .saturating_add(digits)
        .saturating_add(1)
}

fn format_gate_entry(gate: &PendingHumanGate) -> String {
    let mut out = String::new();
    let req_id = yaml_quote(&sanitize_single_line(
        &gate.request_id,
        MAX_IDENTIFIER_DISPLAY_BYTES,
    ));
    let task = yaml_quote(&sanitize_single_line(
        &gate.task,
        MAX_IDENTIFIER_DISPLAY_BYTES,
    ));
    let question = yaml_quote(&sanitize_single_line(&gate.question, MAX_SINGLE_LINE_BYTES));

    let _ = writeln!(out, "  - request_id: {req_id}");
    let _ = writeln!(out, "    task: {task}");
    let _ = writeln!(
        out,
        "    intent: {}",
        yaml_quote(a2h_intent_str(gate.intent))
    );
    let _ = writeln!(out, "    blocking: {}", gate.blocking);
    let _ = writeln!(out, "    seq: {}", gate.requested_seq);
    let _ = writeln!(out, "    question: {question}");
    out
}

fn format_alert_entry(violation: SecurityViolation, window: SaeRateWindow) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "  - violation: {}",
        yaml_quote(security_violation_str(violation))
    );
    let _ = writeln!(out, "    count: {}", window.count);
    let _ = writeln!(out, "    suppressed: {}", window.suppressed_count);
    out
}

fn format_task_entry(
    name: &str,
    record: &TaskRecord,
    state: &SessionState,
    policy: GovernancePolicy,
) -> String {
    let mut out = String::new();
    let safe_name = yaml_quote(&sanitize_single_line(name, MAX_IDENTIFIER_DISPLAY_BYTES));
    let badge = verification_badge(record, state);

    let _ = writeln!(out, "  - name: {safe_name}");
    let _ = writeln!(
        out,
        "    status: {}",
        yaml_quote(task_status_str(record.status))
    );
    if !record.task_class.is_default() || record.phase.is_some() {
        let _ = writeln!(out, "    class: {}", yaml_quote(record.task_class.as_str()));
    }
    if let Some(phase) = record.phase {
        let _ = writeln!(out, "    phase: {}", yaml_quote(phase.as_str()));
    }
    if record.audit_round_in_window > 0 || record.total_audit_rounds > 0 {
        let _ = writeln!(
            out,
            "    audit_rounds: \"{}/{} (total {})\"",
            record.audit_round_in_window, policy.max_audit_rounds, record.total_audit_rounds
        );
    }
    if let Some(verdict) = &record.latest_audit_verdict {
        let v_summary = format!(
            "#{} {} by {}",
            verdict.seq,
            verdict.outcome.as_str(),
            verdict.actor
        );
        let _ = writeln!(
            out,
            "    latest_audit: {}",
            yaml_quote(&sanitize_single_line(&v_summary, MAX_SINGLE_LINE_BYTES))
        );
    }
    let _ = writeln!(out, "    verification: {}", yaml_quote(badge.as_str()));
    if let Some(claim) = &record.claim {
        let holder = yaml_quote(&sanitize_single_line(
            &claim.actor,
            MAX_IDENTIFIER_DISPLAY_BYTES,
        ));
        let _ = writeln!(out, "    claimed_by: {holder}");
    }
    if let Some(reclaim) = &record.last_reclaim {
        let reclaim_summary = format!(
            "#{} {} -> {}: {}",
            reclaim.seq, reclaim.from_actor, reclaim.to_actor, reclaim.reason
        );
        let _ = writeln!(
            out,
            "    last_reclaim: {}",
            yaml_quote(&sanitize_single_line(
                &reclaim_summary,
                MAX_SINGLE_LINE_BYTES
            ))
        );
    }
    let _ = writeln!(out, "    proofs: {}", record.attempts);
    let _ = writeln!(out, "    failed_proofs: {}", record.failed_proofs);

    if let Some(proof_seq) = record.latest_proof_seq {
        let _ = writeln!(out, "    latest_proof_seq: {proof_seq}");
    }
    if let Some(stage) = record.latest_proof_stage {
        let _ = writeln!(
            out,
            "    latest_proof_stage: {}",
            yaml_quote(proof_stage_str(stage))
        );
    }
    if let Some(rat_seq) = record.latest_rationale_seq {
        let _ = writeln!(out, "    latest_rationale_seq: {rat_seq}");
    }
    if let Some(ev) = &record.completion_evidence {
        let ev_str = format_completion_evidence(ev);
        let _ = writeln!(
            out,
            "    evidence: {}",
            yaml_quote(&sanitize_single_line(&ev_str, MAX_SINGLE_LINE_BYTES))
        );
    }
    if let Some(err) = &record.last_error {
        let safe_err = sanitize_single_line(err, MAX_SINGLE_LINE_BYTES);
        if !safe_err.is_empty() {
            let _ = writeln!(out, "    last_error: {}", yaml_quote(&safe_err));
        }
    }
    if !record.modified_files.is_empty() {
        let mut items: Vec<String> = record
            .modified_files
            .iter()
            .take(MAX_HANDOFF_MODIFIED_FILES)
            .map(|f| yaml_quote(&sanitize_single_line(f, MAX_SINGLE_LINE_BYTES)))
            .collect();
        if record.modified_files.len() > MAX_HANDOFF_MODIFIED_FILES {
            let extra = record
                .modified_files
                .len()
                .saturating_sub(MAX_HANDOFF_MODIFIED_FILES);
            items.push(yaml_quote(&format!("... (+{extra} more)")));
        }
        let _ = writeln!(out, "    modified_files: [{}]", items.join(", "));
    }
    out
}

fn format_decision_entry(decision: &RecordedDecision) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "  - seq: {}", decision.seq);
    let _ = writeln!(
        out,
        "    tier: {}",
        yaml_quote(authority_tier_str(decision.authority_tier))
    );
    if decision.is_proof_waiver {
        let _ = writeln!(out, "    waiver: true");
    }
    if let Some(req_id) = &decision.request_id {
        let safe_req = yaml_quote(&sanitize_single_line(req_id, MAX_IDENTIFIER_DISPLAY_BYTES));
        let _ = writeln!(out, "    request_id: {safe_req}");
    }
    if let Some(task) = &decision.task {
        let safe_task = yaml_quote(&sanitize_single_line(task, MAX_IDENTIFIER_DISPLAY_BYTES));
        let _ = writeln!(out, "    task: {safe_task}");
    }
    if let Some(summary) = &decision.summary {
        let safe_summary = sanitize_single_line(summary, MAX_SINGLE_LINE_BYTES);
        if !safe_summary.is_empty() {
            let _ = writeln!(out, "    summary: {}", yaml_quote(&safe_summary));
        }
    }
    out
}

fn format_delta_event(state: &SessionState, event: &Event, display_tz_offset_secs: i32) -> String {
    let mut out = String::new();
    let actor = yaml_quote(&sanitize_single_line(
        &event.actor,
        MAX_IDENTIFIER_DISPLAY_BYTES,
    ));
    let ts = yaml_quote(&format_display_ts(&event.ts, display_tz_offset_secs));

    let _ = writeln!(out, "  - seq: {}", event.seq);
    let _ = writeln!(
        out,
        "    type: {}",
        yaml_quote(event_type_snake(&event.detail))
    );
    let _ = writeln!(out, "    actor: {actor}");
    if let Some(model_id) = &event.model_id {
        let safe_model = yaml_quote(&sanitize_single_line(
            model_id,
            MAX_IDENTIFIER_DISPLAY_BYTES,
        ));
        let _ = writeln!(out, "    model_id: {safe_model}");
    }
    let _ = writeln!(out, "    ts: {ts}");

    if event.branch != state.branch {
        let safe_branch = yaml_quote(&sanitize_single_line(
            &event.branch,
            MAX_IDENTIFIER_DISPLAY_BYTES,
        ));
        let _ = writeln!(out, "    branch_mismatch: {safe_branch}");
    }

    match &event.detail {
        EventDetail::Intent { goal, cleared } => {
            if *cleared || goal.trim().is_empty() {
                let _ = writeln!(out, "    cleared: true");
            } else {
                let _ = writeln!(
                    out,
                    "    goal: {}",
                    yaml_quote(&sanitize_single_line(goal, MAX_HANDOFF_DELTA_FIELD_BYTES))
                );
            }
        }
        EventDetail::Rationale {
            task,
            decision,
            reason,
        } => {
            if let Some(task_name) = task {
                let _ = writeln!(
                    out,
                    "    task: {}",
                    yaml_quote(&sanitize_single_line(
                        task_name,
                        MAX_IDENTIFIER_DISPLAY_BYTES
                    ))
                );
            }
            let _ = writeln!(
                out,
                "    decision: {}",
                yaml_quote(&sanitize_single_line(
                    decision,
                    MAX_HANDOFF_DELTA_FIELD_BYTES
                ))
            );
            let _ = writeln!(
                out,
                "    reason: {}",
                yaml_quote(&sanitize_single_line(reason, MAX_HANDOFF_DELTA_FIELD_BYTES))
            );
        }
        EventDetail::ToolCall {
            tool,
            target,
            cmd,
            exit_code,
            summary,
            err,
        } => {
            let _ = writeln!(
                out,
                "    tool: {}",
                yaml_quote(&sanitize_single_line(tool, MAX_IDENTIFIER_DISPLAY_BYTES))
            );
            if let Some(target) = target {
                let _ = writeln!(
                    out,
                    "    target: {}",
                    yaml_quote(&sanitize_single_line(target, MAX_SINGLE_LINE_BYTES))
                );
            }
            if let Some(cmd) = cmd {
                let _ = writeln!(
                    out,
                    "    cmd: {}",
                    yaml_quote(&sanitize_single_line(cmd, MAX_SINGLE_LINE_BYTES))
                );
            }
            if let Some(code) = exit_code {
                let _ = writeln!(out, "    exit_code: {code}");
            }
            let _ = writeln!(
                out,
                "    summary: {}",
                yaml_quote(&sanitize_single_line(
                    summary,
                    MAX_HANDOFF_DELTA_FIELD_BYTES
                ))
            );
            if let Some(err) = err {
                let _ = writeln!(
                    out,
                    "    err: {}",
                    yaml_quote(&sanitize_single_line(err, MAX_HANDOFF_DELTA_FIELD_BYTES))
                );
            }
        }
        EventDetail::FileDiff {
            task,
            path,
            paths,
            added,
            removed,
            summary,
        } => {
            if let Some(task_name) = task {
                let _ = writeln!(
                    out,
                    "    task: {}",
                    yaml_quote(&sanitize_single_line(
                        task_name,
                        MAX_IDENTIFIER_DISPLAY_BYTES
                    ))
                );
            }
            let display_path = if paths.is_empty() {
                path.clone()
            } else {
                paths.join(", ")
            };
            let _ = writeln!(
                out,
                "    path: {}",
                yaml_quote(&sanitize_single_line(&display_path, MAX_SINGLE_LINE_BYTES))
            );
            let _ = writeln!(out, "    added: {added}");
            let _ = writeln!(out, "    removed: {removed}");
            let _ = writeln!(
                out,
                "    summary: {}",
                yaml_quote(&sanitize_single_line(
                    summary,
                    MAX_HANDOFF_DELTA_FIELD_BYTES
                ))
            );
        }
        EventDetail::Proof {
            task,
            cmd,
            exit_code,
            stage,
            output_snippet: _,
            verified_by_os,
            duration_ms,
            output_bytes,
            output_blake3: _,
            git_state,
        } => {
            // Raw output_snippet is strictly omitted in compact handoff (90% token saving).
            let _ = writeln!(
                out,
                "    task: {}",
                yaml_quote(&sanitize_single_line(task, MAX_IDENTIFIER_DISPLAY_BYTES))
            );
            let _ = writeln!(
                out,
                "    cmd: {}",
                yaml_quote(&sanitize_single_line(cmd, MAX_SINGLE_LINE_BYTES))
            );
            let _ = writeln!(out, "    exit_code: {exit_code}");
            let _ = writeln!(out, "    stage: {}", yaml_quote(proof_stage_str(*stage)));
            let _ = writeln!(out, "    verified_by_os: {verified_by_os}");
            if let Some(ms) = duration_ms {
                let _ = writeln!(out, "    duration_ms: {ms}");
            }
            if let Some(bytes) = output_bytes {
                let _ = writeln!(out, "    output_bytes: {bytes}");
            }
            if let Some(binding) = git_state {
                let _ = writeln!(
                    out,
                    "    git: {}",
                    yaml_quote(&format_git_binding_token(binding))
                );
            }
        }
        EventDetail::StateUpdate {
            task,
            status,
            evidence,
            note,
            artifacts,
            claim,
            task_class,
            phase,
            audit_verdict,
            ..
        } => {
            let _ = writeln!(
                out,
                "    task: {}",
                yaml_quote(&sanitize_single_line(task, MAX_IDENTIFIER_DISPLAY_BYTES))
            );
            let _ = writeln!(out, "    status: {}", yaml_quote(task_status_str(*status)));
            if let Some(cls) = task_class {
                let _ = writeln!(out, "    task_class: {}", yaml_quote(cls.as_str()));
            }
            if let Some(p) = phase {
                let _ = writeln!(out, "    phase: {}", yaml_quote(p.as_str()));
            }
            if let Some(verdict) = audit_verdict {
                let verdict_str = format!("{}: {}", verdict.outcome.as_str(), verdict.summary);
                let _ = writeln!(
                    out,
                    "    audit_verdict: {}",
                    yaml_quote(&sanitize_single_line(
                        &verdict_str,
                        MAX_HANDOFF_DELTA_FIELD_BYTES
                    ))
                );
            }
            if let Some(claim_action) = claim {
                let claim_label = match claim_action {
                    crate::core::domain::TaskClaimAction::Claim => "claim".to_owned(),
                    crate::core::domain::TaskClaimAction::Release => "release".to_owned(),
                    crate::core::domain::TaskClaimAction::Reclaim { reason } => {
                        format!("reclaim: {reason}")
                    }
                };
                let _ = writeln!(
                    out,
                    "    claim: {}",
                    yaml_quote(&sanitize_single_line(
                        &claim_label,
                        MAX_HANDOFF_DELTA_FIELD_BYTES
                    ))
                );
            }
            if let Some(ev) = evidence {
                let ev_str = format_completion_evidence(ev);
                let _ = writeln!(
                    out,
                    "    evidence: {}",
                    yaml_quote(&sanitize_single_line(&ev_str, MAX_SINGLE_LINE_BYTES))
                );
            }
            if let Some(note) = note {
                let _ = writeln!(
                    out,
                    "    note: {}",
                    yaml_quote(&sanitize_single_line(note, MAX_HANDOFF_DELTA_FIELD_BYTES))
                );
            }
            if !artifacts.is_empty() {
                let mut items: Vec<String> = artifacts
                    .iter()
                    .take(MAX_HANDOFF_MODIFIED_FILES)
                    .map(|a| yaml_quote(&sanitize_single_line(a, MAX_SINGLE_LINE_BYTES)))
                    .collect();
                if artifacts.len() > MAX_HANDOFF_MODIFIED_FILES {
                    let extra = artifacts.len().saturating_sub(MAX_HANDOFF_MODIFIED_FILES);
                    items.push(yaml_quote(&format!("... (+{extra} more)")));
                }
                let _ = writeln!(out, "    artifacts: [{}]", items.join(", "));
            }
        }
        EventDetail::HumanRequest {
            request_id,
            task,
            intent,
            question,
            options: _,
            blocking,
        } => {
            let _ = writeln!(
                out,
                "    request_id: {}",
                yaml_quote(&sanitize_single_line(
                    request_id,
                    MAX_IDENTIFIER_DISPLAY_BYTES
                ))
            );
            let _ = writeln!(
                out,
                "    task: {}",
                yaml_quote(&sanitize_single_line(task, MAX_IDENTIFIER_DISPLAY_BYTES))
            );
            let _ = writeln!(out, "    intent: {}", yaml_quote(a2h_intent_str(*intent)));
            let _ = writeln!(out, "    blocking: {blocking}");
            let _ = writeln!(
                out,
                "    question: {}",
                yaml_quote(&sanitize_single_line(
                    question,
                    MAX_HANDOFF_DELTA_FIELD_BYTES
                ))
            );
        }
        EventDetail::HumanDecision {
            request_id,
            task,
            decision,
            rationale,
            authority_tier,
            session_id: _,
            supersedes_seq,
            is_proof_waiver,
            autonomous_grant_tasks,
            orchestration_mode,
        } => {
            if let Some(grant_tasks) = autonomous_grant_tasks {
                let _ = writeln!(out, "    autonomous_grant_tasks: {grant_tasks}");
            }
            if let Some(mode) = orchestration_mode {
                let _ = writeln!(out, "    orchestration_mode: {}", yaml_quote(mode.as_str()));
            }
            if let Some(req_id) = request_id {
                let _ = writeln!(
                    out,
                    "    request_id: {}",
                    yaml_quote(&sanitize_single_line(req_id, MAX_IDENTIFIER_DISPLAY_BYTES))
                );
            }
            if let Some(task) = task {
                let _ = writeln!(
                    out,
                    "    task: {}",
                    yaml_quote(&sanitize_single_line(task, MAX_IDENTIFIER_DISPLAY_BYTES))
                );
            }
            let _ = writeln!(
                out,
                "    tier: {}",
                yaml_quote(authority_tier_str(*authority_tier))
            );
            if *is_proof_waiver {
                let _ = writeln!(out, "    waiver: true");
            }
            if let Some(sup_seq) = supersedes_seq {
                let _ = writeln!(out, "    supersedes_seq: {sup_seq}");
            }
            let _ = writeln!(
                out,
                "    decision: {}",
                yaml_quote(&sanitize_single_line(
                    decision,
                    MAX_HANDOFF_DELTA_FIELD_BYTES
                ))
            );
            let _ = writeln!(
                out,
                "    rationale: {}",
                yaml_quote(&sanitize_single_line(
                    rationale,
                    MAX_HANDOFF_DELTA_FIELD_BYTES
                ))
            );
        }
        EventDetail::SecurityAudit {
            violation_type,
            attempted_action,
            reason,
            suppressed_count,
        } => {
            let _ = writeln!(
                out,
                "    violation: {}",
                yaml_quote(security_violation_str(*violation_type))
            );
            let _ = writeln!(
                out,
                "    attempted_action: {}",
                yaml_quote(&sanitize_single_line(
                    attempted_action,
                    MAX_SINGLE_LINE_BYTES
                ))
            );
            let _ = writeln!(
                out,
                "    reason: {}",
                yaml_quote(&sanitize_single_line(reason, MAX_HANDOFF_DELTA_FIELD_BYTES))
            );
            if let Some(sup) = suppressed_count {
                let _ = writeln!(out, "    suppressed_count: {sup}");
            }
        }
    }

    out
}

fn format_completion_evidence(ev: &CompletionEvidence) -> String {
    use crate::core::domain::MAX_PROOF_SET_SEQS;

    match ev {
        CompletionEvidence::Proof { seq } => format!("proof:#{seq}"),
        CompletionEvidence::ProofSet { seqs } => {
            let mut out = String::from("proof_set:");
            for (idx, seq) in seqs.iter().take(MAX_PROOF_SET_SEQS).enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                let _ = write!(out, "#{seq}");
            }
            if seqs.len() > MAX_PROOF_SET_SEQS {
                let extra = seqs.len().saturating_sub(MAX_PROOF_SET_SEQS);
                let _ = write!(out, ",...(+{extra})");
            }
            out
        }
        CompletionEvidence::HumanWaiver { decision_seq } => {
            format!("waiver:#{decision_seq}")
        }
    }
}

fn event_type_snake(detail: &EventDetail) -> &'static str {
    match detail {
        EventDetail::Intent { .. } => "intent",
        EventDetail::Rationale { .. } => "rationale",
        EventDetail::ToolCall { .. } => "tool_call",
        EventDetail::FileDiff { .. } => "file_diff",
        EventDetail::Proof { .. } => "proof",
        EventDetail::StateUpdate { .. } => "state_update",
        EventDetail::HumanRequest { .. } => "human_request",
        EventDetail::HumanDecision { .. } => "human_decision",
        EventDetail::SecurityAudit { .. } => "security_audit",
    }
}
