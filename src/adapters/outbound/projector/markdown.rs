use std::fmt::Write as _;

use crate::core::domain::{
    CompletionEvidence, Event, EventDetail, GovernancePolicy, OrchestrationMode, ProofStage,
    SessionState,
};

use super::sanitize::{
    markdown_fence, markdown_inline_code, sanitize_multiline, sanitize_single_line,
};
use super::{
    MAX_IDENTIFIER_DISPLAY_BYTES, MAX_MARKDOWN_PROOF_SNIPPET_BYTES, MarkdownProofMode,
    a2h_intent_str, authority_tier_str, format_display_ts, format_git_binding_token,
    proof_stage_str, security_violation_str, short_hash, sorted_pending_gates, sorted_tasks,
    task_status_str, verification_badge,
};

// Full-fidelity single-line ceiling for Markdown non-snippet fields (upstream max event is 64 KB).
const MAX_MARKDOWN_FIELD_BYTES: usize = 65_536;

pub(crate) fn render_markdown_session(
    state: &SessionState,
    events: &[Event],
    display_tz_offset_secs: i32,
    proof_mode: MarkdownProofMode,
    policy: GovernancePolicy,
) -> String {
    let mut out = String::with_capacity(2048);

    let session = sanitize_single_line(&state.session_id, MAX_IDENTIFIER_DISPLAY_BYTES);
    let branch = sanitize_single_line(&state.branch, MAX_IDENTIFIER_DISPLAY_BYTES);
    let last_hash = sanitize_single_line(&state.last_hash, MAX_IDENTIFIER_DISPLAY_BYTES);

    let _ = writeln!(out, "# arlog Session Log");
    let _ = writeln!(out);

    if state.halted {
        let reason = state
            .halt_reason
            .as_deref()
            .map(|r| sanitize_single_line(r, MAX_MARKDOWN_FIELD_BYTES))
            .filter(|r| !r.is_empty())
            .unwrap_or_else(|| "branch halted due to integrity violation".to_owned());
        let _ = writeln!(out, "> **BRANCH HALTED:** {reason}");
        let _ = writeln!(out);
    }

    let _ = writeln!(out, "- **Session:** {}", markdown_inline_code(&session));
    if let Some(parent_session) = &state.parent_session {
        let safe_parent = sanitize_single_line(parent_session, MAX_IDENTIFIER_DISPLAY_BYTES);
        if !safe_parent.is_empty() {
            let _ = writeln!(
                out,
                "- **Parent Session:** {}",
                markdown_inline_code(&safe_parent)
            );
        }
    }
    let _ = writeln!(out, "- **Branch:** {}", markdown_inline_code(&branch));
    if policy.mode != OrchestrationMode::HumanManual || state.autonomous_grant.is_some() {
        let _ = writeln!(
            out,
            "- **Orchestration Mode:** `{}` (max_audit_rounds: `{}`)",
            policy.mode.as_str(),
            policy.max_audit_rounds
        );
    }
    if let Some(grant) = &state.autonomous_grant {
        let cap = grant.max_tasks.min(policy.autonomous_max_tasks);
        let safe_actor = sanitize_single_line(&grant.actor, MAX_IDENTIFIER_DISPLAY_BYTES);
        let _ = writeln!(
            out,
            "- **Autonomous Grant:** `#{} ({}/{} tasks used, by {})`",
            grant.decision_seq,
            grant.consumed_tasks.len(),
            cap,
            safe_actor
        );
    }
    let _ = writeln!(out, "- **Last Seq:** `{}`", state.last_seq);
    let _ = writeln!(out, "- **Last Hash:** {}", markdown_inline_code(&last_hash));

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
        let _ = writeln!(
            out,
            "- **Forked From:** {}@{} (anchor: {})",
            markdown_inline_code(&parent),
            fork_seq,
            markdown_inline_code(&anchor)
        );
    }

    let goal = state
        .current_goal
        .as_deref()
        .map(|g| sanitize_single_line(g, MAX_MARKDOWN_FIELD_BYTES))
        .filter(|g| !g.is_empty())
        .unwrap_or_else(|| "(none)".to_owned());
    let _ = writeln!(out, "- **Goal:** {goal}");

    // State Summary
    let _ = writeln!(out);
    let _ = writeln!(out, "## State Summary");
    let _ = writeln!(out);

    let _ = writeln!(out, "### Tasks");
    let tasks = sorted_tasks(state);
    if tasks.is_empty() {
        let _ = writeln!(out, "_None._");
    } else {
        for (name, record) in tasks {
            let safe_name = sanitize_single_line(name, MAX_IDENTIFIER_DISPLAY_BYTES);
            let status = task_status_str(record.status);
            let badge = verification_badge(record, state);
            let _ = write!(
                out,
                "- {} `[{}]` `[{}]` (attempts: {}",
                markdown_inline_code(&safe_name),
                status,
                badge.as_str(),
                record.attempts
            );
            if let Some(seq) = record.latest_proof_seq {
                let stage = record
                    .latest_proof_stage
                    .map(proof_stage_str)
                    .unwrap_or("UNKNOWN");
                let _ = write!(out, ", latest proof: #{seq} {stage}");
            }
            if let Some(rat_seq) = record.latest_rationale_seq {
                let _ = write!(out, ", latest rationale: #{rat_seq}");
            }
            if let Some(ev) = &record.completion_evidence {
                match ev {
                    CompletionEvidence::Proof { seq } => {
                        let _ = write!(out, ", evidence: proof #{seq}");
                    }
                    CompletionEvidence::ProofSet { seqs } => {
                        let joined = format_seq_list(seqs, ", ");
                        let _ = write!(out, ", evidence: proof set {joined}");
                    }
                    CompletionEvidence::HumanWaiver { decision_seq } => {
                        let _ = write!(out, ", evidence: waiver #{decision_seq}");
                    }
                }
            }
            let _ = writeln!(out, ")");
            if record.phase.is_some()
                || !record.task_class.is_default()
                || record.total_audit_rounds > 0
                || record.latest_audit_verdict.is_some()
            {
                let phase_str = record.phase.map_or("NONE", |p| p.as_str());
                let show_audit_rounds = record.task_class
                    == crate::core::domain::TaskClass::Feature
                    || record.total_audit_rounds > 0
                    || record.latest_audit_verdict.is_some();
                if show_audit_rounds {
                    let _ = writeln!(
                        out,
                        "  - Governance: class=`{}`, phase=`{}`, remediations=`{}/{}` (total `{}`)",
                        record.task_class.as_str(),
                        phase_str,
                        record.audit_round_in_window,
                        policy.max_audit_rounds,
                        record.total_audit_rounds
                    );
                } else {
                    let _ = writeln!(
                        out,
                        "  - Governance: class=`{}`, phase=`{}`",
                        record.task_class.as_str(),
                        phase_str,
                    );
                }
                if let Some(verdict) = &record.latest_audit_verdict {
                    let safe_actor =
                        sanitize_single_line(&verdict.actor, MAX_IDENTIFIER_DISPLAY_BYTES);
                    let safe_summary =
                        sanitize_single_line(&verdict.summary, MAX_MARKDOWN_FIELD_BYTES);
                    let _ = writeln!(
                        out,
                        "  - Latest audit (#{} `{}` by `{}`): {}",
                        verdict.seq,
                        verdict.outcome.as_str(),
                        safe_actor,
                        safe_summary
                    );
                }
            }
            if !record.lineage.is_empty() {
                let trail: Vec<String> = record
                    .lineage
                    .iter()
                    .map(|e| {
                        let a = sanitize_single_line(&e.actor, MAX_IDENTIFIER_DISPLAY_BYTES);
                        let m = e
                            .model_id
                            .as_deref()
                            .map(|mv| {
                                format!(
                                    "/{}",
                                    sanitize_single_line(mv, MAX_IDENTIFIER_DISPLAY_BYTES)
                                )
                            })
                            .unwrap_or_default();
                        format!("`#{}` {} ({a}{m})", e.seq, e.kind.as_str())
                    })
                    .collect();
                let _ = writeln!(out, "  - Lineage: {}", trail.join(" -> "));
            }
            if let Some(err) = &record.last_error {
                let safe_err = sanitize_single_line(err, MAX_MARKDOWN_FIELD_BYTES);
                if !safe_err.is_empty() {
                    let _ = writeln!(out, "  - Last error: {safe_err}");
                }
            }
            if !record.modified_files.is_empty() {
                let safe_files: Vec<String> = record
                    .modified_files
                    .iter()
                    .map(|f| {
                        markdown_inline_code(&sanitize_single_line(f, MAX_MARKDOWN_FIELD_BYTES))
                    })
                    .collect();
                let _ = writeln!(out, "  - Modified files: {}", safe_files.join(", "));
            }
        }
    }

    let _ = writeln!(out);
    let _ = writeln!(out, "### Pending Human Gates");
    let gates = sorted_pending_gates(state);
    if gates.is_empty() {
        let _ = writeln!(out, "_None._");
    } else {
        for gate in gates {
            let req_id = sanitize_single_line(&gate.request_id, MAX_IDENTIFIER_DISPLAY_BYTES);
            let task = sanitize_single_line(&gate.task, MAX_IDENTIFIER_DISPLAY_BYTES);
            let question = sanitize_single_line(&gate.question, MAX_MARKDOWN_FIELD_BYTES);
            let mode = if gate.blocking {
                "BLOCKING"
            } else {
                "NON_BLOCKING"
            };
            let _ = writeln!(
                out,
                "- {} on {} (`{}`, `{}`, seq #{}): {}",
                markdown_inline_code(&req_id),
                markdown_inline_code(&task),
                a2h_intent_str(gate.intent),
                mode,
                gate.requested_seq,
                question
            );
        }
    }

    let _ = writeln!(out);
    let _ = writeln!(out, "### Decisions");
    if state.decisions.is_empty() {
        let _ = writeln!(out, "_None._");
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
            "- Active: `{active_count}` | Superseded: `{superseded_count}` | Waivers: `{active_waivers}`"
        );
    }

    let _ = writeln!(out);
    let _ = writeln!(out, "### Security Audit Alerts");
    let mut has_alerts = false;
    for (violation, window) in &state.sae_windows {
        if window.count == 0 && window.suppressed_count == 0 {
            continue;
        }
        has_alerts = true;
        let _ = writeln!(
            out,
            "- `{}`: {} recorded ({} suppressed)",
            security_violation_str(*violation),
            window.count,
            window.suppressed_count
        );
    }
    if !has_alerts {
        let _ = writeln!(out, "_None._");
    }

    // Event Timeline
    let _ = writeln!(out);
    let _ = writeln!(out, "## Event Timeline");
    let _ = writeln!(out);

    if events.is_empty() {
        let _ = writeln!(out, "_No events recorded._");
        return out;
    }

    for event in events {
        render_event(&mut out, state, event, display_tz_offset_secs, proof_mode);
    }

    out
}

fn render_event(
    out: &mut String,
    state: &SessionState,
    event: &Event,
    display_tz_offset_secs: i32,
    proof_mode: MarkdownProofMode,
) {
    let ts = format_display_ts(&event.ts, display_tz_offset_secs);
    let actor = sanitize_single_line(&event.actor, MAX_IDENTIFIER_DISPLAY_BYTES);
    let id = sanitize_single_line(&event.id, MAX_IDENTIFIER_DISPLAY_BYTES);
    let hash = short_hash(&event.hash);
    let prev_hash = short_hash(&event.prev_hash);

    let _ = writeln!(
        out,
        "### #{} - {} ({ts})",
        event.seq,
        event_type_label(&event.detail)
    );
    let model_segment = event
        .model_id
        .as_deref()
        .map(|m| sanitize_single_line(m, MAX_IDENTIFIER_DISPLAY_BYTES))
        .filter(|m| !m.is_empty())
        .map(|m| format!(" | **Model:** {}", markdown_inline_code(&m)))
        .unwrap_or_default();
    let _ = writeln!(
        out,
        "- **Actor:** {}{model_segment} | **ID:** {} | **Hash:** {} (prev: {})",
        markdown_inline_code(&actor),
        markdown_inline_code(&id),
        markdown_inline_code(&hash),
        markdown_inline_code(&prev_hash)
    );

    if event.branch != state.branch {
        let ev_branch = sanitize_single_line(&event.branch, MAX_IDENTIFIER_DISPLAY_BYTES);
        let st_branch = sanitize_single_line(&state.branch, MAX_IDENTIFIER_DISPLAY_BYTES);
        let _ = writeln!(
            out,
            "- **Branch Mismatch:** event branch {} differs from state branch {}",
            markdown_inline_code(&ev_branch),
            markdown_inline_code(&st_branch)
        );
    }

    match &event.detail {
        EventDetail::Intent { goal, cleared } => {
            if *cleared || goal.trim().is_empty() {
                let _ = writeln!(out, "- **Goal:** _(cleared)_");
            } else {
                let safe_goal = sanitize_single_line(goal, MAX_MARKDOWN_FIELD_BYTES);
                let _ = writeln!(out, "- **Goal:** {safe_goal}");
            }
        }
        EventDetail::Rationale {
            task,
            decision,
            reason,
        } => {
            if let Some(task_name) = task {
                let safe_task = sanitize_single_line(task_name, MAX_IDENTIFIER_DISPLAY_BYTES);
                let _ = writeln!(out, "- **Task:** {}", markdown_inline_code(&safe_task));
            }
            let safe_dec = sanitize_single_line(decision, MAX_MARKDOWN_FIELD_BYTES);
            let safe_reason = sanitize_single_line(reason, MAX_MARKDOWN_FIELD_BYTES);
            let _ = writeln!(out, "- **Decision:** {safe_dec}");
            let _ = writeln!(out, "- **Reason:** {safe_reason}");
        }
        EventDetail::ToolCall {
            tool,
            target,
            cmd,
            exit_code,
            summary,
            err,
        } => {
            let safe_tool = sanitize_single_line(tool, MAX_IDENTIFIER_DISPLAY_BYTES);
            let _ = writeln!(out, "- **Tool:** {}", markdown_inline_code(&safe_tool));
            if let Some(target) = target {
                let safe_target = sanitize_single_line(target, MAX_MARKDOWN_FIELD_BYTES);
                let _ = writeln!(out, "- **Target:** {}", markdown_inline_code(&safe_target));
            }
            if let Some(cmd) = cmd {
                let safe_cmd = sanitize_single_line(cmd, MAX_MARKDOWN_FIELD_BYTES);
                let _ = writeln!(out, "- **Command:** {}", markdown_inline_code(&safe_cmd));
            }
            if let Some(code) = exit_code {
                let _ = writeln!(out, "- **Exit Code:** `{code}`");
            }
            let safe_summary = sanitize_single_line(summary, MAX_MARKDOWN_FIELD_BYTES);
            let _ = writeln!(out, "- **Summary:** {safe_summary}");
            if let Some(err) = err {
                let safe_err = sanitize_single_line(err, MAX_MARKDOWN_FIELD_BYTES);
                let _ = writeln!(out, "- **Error:** {safe_err}");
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
                let safe_task = sanitize_single_line(task_name, MAX_IDENTIFIER_DISPLAY_BYTES);
                let _ = writeln!(out, "- **Task:** {}", markdown_inline_code(&safe_task));
            }
            let display_path = if paths.is_empty() {
                path.clone()
            } else {
                paths.join(", ")
            };
            let safe_path = sanitize_single_line(&display_path, MAX_MARKDOWN_FIELD_BYTES);
            let safe_summary = sanitize_single_line(summary, MAX_MARKDOWN_FIELD_BYTES);
            let _ = writeln!(
                out,
                "- **Path:** {} (`+{added}` / `-{removed}`)",
                markdown_inline_code(&safe_path)
            );
            let _ = writeln!(out, "- **Summary:** {safe_summary}");
        }
        EventDetail::Proof {
            task,
            cmd,
            exit_code,
            stage,
            output_snippet,
            verified_by_os,
            duration_ms,
            output_bytes,
            output_blake3,
            git_state,
        } => {
            let safe_task = sanitize_single_line(task, MAX_IDENTIFIER_DISPLAY_BYTES);
            let safe_cmd = sanitize_single_line(cmd, MAX_MARKDOWN_FIELD_BYTES);
            let trust_badge = if *verified_by_os {
                "OS-VERIFIED"
            } else {
                "UNVERIFIED"
            };
            let _ = write!(
                out,
                "- **Task:** {} | **Stage:** `{}` | **Verification:** `[{}]` | **Exit Code:** `{exit_code}`",
                markdown_inline_code(&safe_task),
                proof_stage_str(*stage),
                trust_badge
            );
            if let Some(ms) = duration_ms {
                let _ = write!(out, " | **Duration:** `{ms}ms`");
            }
            if let Some(binding) = git_state {
                let token = format_git_binding_token(binding);
                let _ = write!(out, " | **Git:** {}", markdown_inline_code(&token));
            }
            let _ = writeln!(out);
            let _ = writeln!(out, "- **Command:** {}", markdown_inline_code(&safe_cmd));
            if output_bytes.is_some() || output_blake3.is_some() {
                let _ = write!(out, "- **Output Provenance:**");
                if let Some(bytes) = output_bytes {
                    let _ = write!(out, " `{bytes} B`");
                }
                if let Some(digest) = output_blake3 {
                    let safe_digest = sanitize_single_line(digest, MAX_IDENTIFIER_DISPLAY_BYTES);
                    let _ = write!(out, " (blake3: {})", markdown_inline_code(&safe_digest));
                }
                let _ = writeln!(out);
            }
            if proof_mode != MarkdownProofMode::Omit && !output_snippet.is_empty() {
                let safe_snippet =
                    sanitize_multiline(output_snippet, MAX_MARKDOWN_PROOF_SNIPPET_BYTES);
                if !safe_snippet.is_empty() {
                    let fence = markdown_fence(&safe_snippet);
                    let body = safe_snippet.strip_suffix('\n').unwrap_or(&safe_snippet);
                    let should_fold =
                        proof_mode == MarkdownProofMode::FoldGreen && *stage == ProofStage::Green;
                    if should_fold {
                        let line_count = body.lines().count().max(1);
                        let line_word = if line_count == 1 { "line" } else { "lines" };
                        let display_bytes = output_bytes.unwrap_or(safe_snippet.len() as u64);
                        let _ = writeln!(out);
                        let _ = writeln!(out, "<details>");
                        let _ = writeln!(
                            out,
                            "<summary>Output ({line_count} {line_word}, {display_bytes} B)</summary>"
                        );
                        let _ = writeln!(out);
                        let _ = writeln!(out, "{fence}text");
                        let _ = writeln!(out, "{body}");
                        let _ = writeln!(out, "{fence}");
                        let _ = writeln!(out);
                        let _ = writeln!(out, "</details>");
                    } else {
                        let _ = writeln!(out);
                        let _ = writeln!(out, "{fence}text");
                        let _ = writeln!(out, "{body}");
                        let _ = writeln!(out, "{fence}");
                    }
                }
            }
        }
        EventDetail::StateUpdate {
            task,
            status,
            evidence,
            note,
            artifacts,
            spec_path,
            depends_on,
            claim,
            task_class,
            phase,
            audit_verdict,
            ..
        } => {
            let safe_task = sanitize_single_line(task, MAX_IDENTIFIER_DISPLAY_BYTES);
            let _ = write!(
                out,
                "- **Task:** {} | **Status:** `{}`",
                markdown_inline_code(&safe_task),
                task_status_str(*status)
            );
            if let Some(cls) = task_class {
                let _ = write!(out, " | **Class:** `{}`", cls.as_str());
            }
            if let Some(p) = phase {
                let _ = write!(out, " | **Phase:** `{}`", p.as_str());
            }
            let _ = writeln!(out);
            if let Some(claim_action) = claim {
                match claim_action {
                    crate::core::domain::TaskClaimAction::Claim => {
                        let _ = writeln!(out, "- **Claim:** claimed");
                    }
                    crate::core::domain::TaskClaimAction::Release => {
                        let _ = writeln!(out, "- **Claim:** released");
                    }
                    crate::core::domain::TaskClaimAction::Reclaim { reason } => {
                        let safe_reason = sanitize_single_line(reason, MAX_MARKDOWN_FIELD_BYTES);
                        let _ = writeln!(out, "- **Claim:** forcibly reclaimed ({safe_reason})");
                    }
                }
            }
            if let Some(verdict) = audit_verdict {
                let safe_summary = sanitize_single_line(&verdict.summary, MAX_MARKDOWN_FIELD_BYTES);
                let _ = writeln!(
                    out,
                    "- **Audit Verdict:** `{}` — {safe_summary}",
                    verdict.outcome.as_str()
                );
            }
            if let Some(sp) = spec_path {
                let safe_sp = sanitize_single_line(sp, MAX_MARKDOWN_FIELD_BYTES);
                let _ = writeln!(out, "- **Spec:** {}", markdown_inline_code(&safe_sp));
            }
            if !depends_on.is_empty() {
                let safe_deps: Vec<String> = depends_on
                    .iter()
                    .map(|d| {
                        markdown_inline_code(&sanitize_single_line(d, MAX_IDENTIFIER_DISPLAY_BYTES))
                    })
                    .collect();
                let _ = writeln!(out, "- **Depends On:** {}", safe_deps.join(", "));
            }
            if let Some(ev) = evidence {
                match ev {
                    CompletionEvidence::Proof { seq } => {
                        let _ = writeln!(out, "- **Evidence:** OS-verified proof `#{seq}`");
                    }
                    CompletionEvidence::ProofSet { seqs } => {
                        let formatted = format_backtick_seq_list(seqs);
                        let _ = writeln!(out, "- **Evidence:** OS-verified proof set {formatted}");
                    }
                    CompletionEvidence::HumanWaiver { decision_seq } => {
                        let _ = writeln!(out, "- **Evidence:** Human waiver `#{decision_seq}`");
                    }
                }
            }
            if let Some(note) = note {
                let safe_note = sanitize_single_line(note, MAX_MARKDOWN_FIELD_BYTES);
                let _ = writeln!(out, "- **Note:** {safe_note}");
            }
            if !artifacts.is_empty() {
                let safe_artifacts: Vec<String> = artifacts
                    .iter()
                    .map(|a| {
                        markdown_inline_code(&sanitize_single_line(a, MAX_MARKDOWN_FIELD_BYTES))
                    })
                    .collect();
                let _ = writeln!(out, "- **Artifacts:** {}", safe_artifacts.join(", "));
            }
        }
        EventDetail::HumanRequest {
            request_id,
            task,
            intent,
            question,
            options,
            blocking,
        } => {
            let safe_req = sanitize_single_line(request_id, MAX_IDENTIFIER_DISPLAY_BYTES);
            let safe_task = sanitize_single_line(task, MAX_IDENTIFIER_DISPLAY_BYTES);
            let safe_q = sanitize_single_line(question, MAX_MARKDOWN_FIELD_BYTES);
            let mode = if *blocking {
                "BLOCKING"
            } else {
                "NON_BLOCKING"
            };
            let _ = writeln!(
                out,
                "- **Request:** {} | **Task:** {} | **Intent:** `{}` (`{mode}`)",
                markdown_inline_code(&safe_req),
                markdown_inline_code(&safe_task),
                a2h_intent_str(*intent)
            );
            let _ = writeln!(out, "- **Question:** {safe_q}");
            if !options.is_empty() {
                let safe_opts: Vec<String> = options
                    .iter()
                    .map(|o| {
                        markdown_inline_code(&sanitize_single_line(o, MAX_MARKDOWN_FIELD_BYTES))
                    })
                    .collect();
                let _ = writeln!(out, "- **Options:** {}", safe_opts.join(", "));
            }
        }
        EventDetail::HumanDecision {
            request_id,
            task,
            decision,
            rationale,
            authority_tier,
            session_id,
            supersedes_seq,
            is_proof_waiver,
            autonomous_grant_tasks,
            orchestration_mode,
        } => {
            let safe_session = sanitize_single_line(session_id, MAX_IDENTIFIER_DISPLAY_BYTES);
            let _ = write!(
                out,
                "- **Authority:** `{}` | **Session:** {}",
                authority_tier_str(*authority_tier),
                markdown_inline_code(&safe_session)
            );
            if *is_proof_waiver {
                let _ = write!(out, " | **Proof Waiver:** `true`");
            }
            if let Some(grant_tasks) = autonomous_grant_tasks {
                let _ = write!(out, " | **Autonomous Grant:** `{grant_tasks} tasks`");
            }
            if let Some(mode) = orchestration_mode {
                let _ = write!(out, " | **Orchestration Mode:** `{}`", mode.as_str());
            }
            if let Some(sup) = supersedes_seq {
                let _ = write!(out, " | **Supersedes:** `#{sup}`");
            }
            let _ = writeln!(out);
            if let Some(req_id) = request_id {
                let safe_req = sanitize_single_line(req_id, MAX_IDENTIFIER_DISPLAY_BYTES);
                let _ = writeln!(out, "- **Request:** {}", markdown_inline_code(&safe_req));
            }
            if let Some(task) = task {
                let safe_task = sanitize_single_line(task, MAX_IDENTIFIER_DISPLAY_BYTES);
                let _ = writeln!(out, "- **Task:** {}", markdown_inline_code(&safe_task));
            }
            let safe_dec = sanitize_single_line(decision, MAX_MARKDOWN_FIELD_BYTES);
            let safe_rat = sanitize_single_line(rationale, MAX_MARKDOWN_FIELD_BYTES);
            let _ = writeln!(out, "- **Decision:** {safe_dec}");
            let _ = writeln!(out, "- **Rationale:** {safe_rat}");
        }
        EventDetail::SecurityAudit {
            violation_type,
            attempted_action,
            reason,
            suppressed_count,
        } => {
            let safe_action = sanitize_single_line(attempted_action, MAX_MARKDOWN_FIELD_BYTES);
            let safe_reason = sanitize_single_line(reason, MAX_MARKDOWN_FIELD_BYTES);
            let _ = writeln!(
                out,
                "- **Violation:** `{}`",
                security_violation_str(*violation_type)
            );
            let _ = writeln!(
                out,
                "- **Attempted Action:** {}",
                markdown_inline_code(&safe_action)
            );
            let _ = writeln!(out, "- **Reason:** {safe_reason}");
            if let Some(sup) = suppressed_count {
                let _ = writeln!(out, "- **Suppressed Count:** `{sup}`");
            }
        }
    }

    let _ = writeln!(out);
}

fn format_seq_list(seqs: &[u64], sep: &str) -> String {
    use crate::core::domain::MAX_PROOF_SET_SEQS;
    let mut out = String::new();
    for (idx, seq) in seqs.iter().take(MAX_PROOF_SET_SEQS).enumerate() {
        if idx > 0 {
            out.push_str(sep);
        }
        let _ = write!(out, "#{seq}");
    }
    if seqs.len() > MAX_PROOF_SET_SEQS {
        let extra = seqs.len().saturating_sub(MAX_PROOF_SET_SEQS);
        let _ = write!(out, "{sep}... (+{extra} more)");
    }
    out
}

fn format_backtick_seq_list(seqs: &[u64]) -> String {
    use crate::core::domain::MAX_PROOF_SET_SEQS;
    let mut out = String::new();
    for (idx, seq) in seqs.iter().take(MAX_PROOF_SET_SEQS).enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        let _ = write!(out, "`#{seq}`");
    }
    if seqs.len() > MAX_PROOF_SET_SEQS {
        let extra = seqs.len().saturating_sub(MAX_PROOF_SET_SEQS);
        let _ = write!(out, ", ... (+{extra} more)");
    }
    out
}

fn event_type_label(detail: &EventDetail) -> &'static str {
    match detail {
        EventDetail::Intent { .. } => "INTENT",
        EventDetail::Rationale { .. } => "RATIONALE",
        EventDetail::ToolCall { .. } => "TOOL_CALL",
        EventDetail::FileDiff { .. } => "FILE_DIFF",
        EventDetail::Proof { .. } => "PROOF",
        EventDetail::StateUpdate { .. } => "STATE_UPDATE",
        EventDetail::HumanRequest { .. } => "HUMAN_REQUEST",
        EventDetail::HumanDecision { .. } => "HUMAN_DECISION",
        EventDetail::SecurityAudit { .. } => "SECURITY_AUDIT",
    }
}
