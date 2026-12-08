use std::fmt::Write as _;

use crate::core::domain::{
    AuthorityTier, GovernancePolicy, OrchestrationMode, PendingHumanGate, RecordedDecision,
    SaeRateWindow, SecurityViolation, SessionState, TaskRecord, validate_task_handoff_budget,
};
use crate::error::ArlogError;

use super::sanitize::{sanitize_single_line, yaml_quote};
use super::{
    MAX_IDENTIFIER_DISPLAY_BYTES, MAX_SINGLE_LINE_BYTES, a2h_intent_str, authority_tier_str,
    format_git_binding_token, proof_stage_str, security_violation_str, short_hash, task_status_str,
    verification_badge,
};

const TIGHT_BUDGET_THRESHOLD: usize = 768;
const TIGHT_QUOTED_ID_CAP: usize = 48;
const TIGHT_QUOTED_TEXT_CAP: usize = 80;
const RESERVE_GATES_FLOOR: usize = 32; // "pending_gates_count: <usize>\n"
const RESERVE_ALERTS_FLOOR: usize = 32; // "security_alerts_count: <usize>\n"

pub(crate) fn render_task_handoff(
    state: &SessionState,
    task: &str,
    max_bytes: usize,
    policy: GovernancePolicy,
) -> Result<String, ArlogError> {
    validate_task_handoff_budget(max_bytes)?;
    let record = state
        .tasks
        .get(task)
        .ok_or_else(|| ArlogError::TaskNotFound {
            task: task.to_owned(),
        })?;

    let tight = max_bytes <= TIGHT_BUDGET_THRESHOLD;
    let id_cap = if tight {
        TIGHT_QUOTED_ID_CAP
    } else {
        MAX_IDENTIFIER_DISPLAY_BYTES
    };
    let text_cap = if tight {
        TIGHT_QUOTED_TEXT_CAP
    } else {
        MAX_SINGLE_LINE_BYTES
    };

    let has_gates = state.pending_gates.values().any(|g| g.task == task);
    let has_alerts = state
        .sae_windows
        .values()
        .any(|w| w.count > 0 || w.suppressed_count > 0);
    let tier1_floor = (if has_gates { RESERVE_GATES_FLOOR } else { 0 })
        .saturating_add(if has_alerts { RESERVE_ALERTS_FLOOR } else { 0 });

    let mut out = String::with_capacity(max_bytes.min(2048));

    // Tier 0: Mandatory Core (task, status, halted, claim) + bounded secondary header
    // Strictly reserves `tier1_floor` so safety-critical gates & alerts are never starved at 512 B.
    append_tier0_header(
        &mut out,
        state,
        task,
        record,
        policy,
        id_cap,
        text_cap,
        max_bytes.saturating_sub(tier1_floor),
    );

    // Tier 1: Safety-critical (task blocking/pending gates + active security alerts)
    let alerts_floor = if has_alerts { RESERVE_ALERTS_FLOOR } else { 0 };
    append_tier1_gates(
        &mut out,
        state,
        task,
        id_cap,
        text_cap,
        max_bytes.saturating_sub(alerts_floor),
    );
    append_tier1_alerts(&mut out, state, max_bytes);

    // Tier 2: Actionable task context (goal, spec_path, audit verdict, proof, rationale, depends_on, context_files)
    append_tier2_scalars(&mut out, state, record, text_cap, max_bytes);
    append_tier2_audit_verdict(&mut out, record, id_cap, text_cap, max_bytes);
    append_tier2_proof_and_rationale(&mut out, record, text_cap, max_bytes);
    append_tier2_pointers(&mut out, state, record, id_cap, text_cap, max_bytes);

    // Tier 3: Supporting context (active decisions, lineage, modified_files, last_error)
    append_tier3_decisions(&mut out, state, task, text_cap, max_bytes);
    append_tier3_lineage(&mut out, record, id_cap, max_bytes);
    append_tier3_modified_and_error(&mut out, record, text_cap, max_bytes);

    Ok(out)
}

fn try_push(out: &mut String, chunk: &str, limit_bytes: usize) -> bool {
    if out.len().saturating_add(chunk.len()) <= limit_bytes {
        out.push_str(chunk);
        true
    } else {
        false
    }
}

/// Sanitizes to a single line and quotes as a YAML double-quoted string whose
/// **post-escape** byte length never exceeds `max_quoted_bytes` (must be >= 2).
fn yaml_quote_bounded(raw: &str, max_quoted_bytes: usize) -> String {
    use super::sanitize::TRUNCATION_SUFFIX;

    let cap = max_quoted_bytes.max(2);
    let inner_limit = cap.saturating_sub(2);
    let clean = sanitize_single_line(raw, inner_limit);
    let quoted = yaml_quote(&clean);
    if quoted.len() <= cap {
        return quoted;
    }

    // `yaml_quote` grew past `cap` due to `\"` / `\\` escapes; strip any existing truncation
    // marker so we never slice mid-suffix, then shrink on UTF-8 char boundaries.
    let base = clean.strip_suffix(TRUNCATION_SUFFIX).unwrap_or(&clean);
    let suffix = if inner_limit >= TRUNCATION_SUFFIX.len() {
        TRUNCATION_SUFFIX
    } else {
        ""
    };
    let mut end = base.len().min(inner_limit.saturating_sub(suffix.len()));
    while end > 0 && !base.is_char_boundary(end) {
        end -= 1;
    }
    loop {
        let mut combined = String::with_capacity(end.saturating_add(suffix.len()));
        combined.push_str(base.get(..end).unwrap_or(""));
        combined.push_str(suffix);
        let candidate = yaml_quote(&combined);
        if candidate.len() <= cap {
            return candidate;
        }
        if end == 0 {
            return "\"\"".to_owned();
        }
        end -= 1;
        while end > 0 && !base.is_char_boundary(end) {
            end -= 1;
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn append_tier0_header(
    out: &mut String,
    state: &SessionState,
    task: &str,
    record: &TaskRecord,
    policy: GovernancePolicy,
    id_cap: usize,
    text_cap: usize,
    tier0_limit: usize,
) {
    // 1. Mandatory core (always emitted first; bounded post-quote <= ~167 B at 512 B budget)
    let safe_task = yaml_quote_bounded(task, id_cap);
    let status = yaml_quote(task_status_str(record.status));
    let _ = try_push(
        out,
        &format!(
            "schema_version: {}\ntask: {safe_task}\nstatus: {status}\nhalted: {}\n",
            state.schema_version, state.halted
        ),
        tier0_limit,
    );

    match &record.claim {
        Some(claim) => {
            let holder = yaml_quote_bounded(&claim.actor, id_cap);
            let claim_session = yaml_quote_bounded(&claim.session_id, id_cap);
            let full = format!(
                "claim:\n  actor: {holder}\n  session: {claim_session}\n  seq: {}\n",
                claim.claimed_seq
            );
            if !try_push(out, &full, tier0_limit) {
                let compact = format!("claim: {holder}\n");
                let _ = try_push(out, &compact, tier0_limit);
            }
        }
        None => {
            let _ = try_push(out, "claim: null\n", tier0_limit);
        }
    }

    // 2. Secondary header metadata (emitted only if remaining tier0 budget allows)
    let session = yaml_quote_bounded(&state.session_id, id_cap);
    let branch = yaml_quote_bounded(&state.branch, id_cap);
    let last_hash = yaml_quote_bounded(&short_hash(&state.last_hash), id_cap);
    let badge = yaml_quote(verification_badge(record, state).as_str());

    let _ = try_push(out, &format!("session: {session}\n"), tier0_limit);
    let _ = try_push(out, &format!("branch: {branch}\n"), tier0_limit);
    let _ = try_push(
        out,
        &format!("last_seq: {}\nlast_hash: {last_hash}\n", state.last_seq),
        tier0_limit,
    );
    let _ = try_push(out, &format!("verification: {badge}\n"), tier0_limit);
    if policy.mode != OrchestrationMode::HumanManual {
        let _ = try_push(
            out,
            &format!("mode: {}\n", yaml_quote(policy.mode.as_str())),
            tier0_limit,
        );
    }
    if !record.task_class.is_default() || record.phase.is_some() {
        let _ = try_push(
            out,
            &format!("task_class: {}\n", yaml_quote(record.task_class.as_str())),
            tier0_limit,
        );
    }
    if let Some(phase) = record.phase {
        let _ = try_push(
            out,
            &format!("phase: {}\n", yaml_quote(phase.as_str())),
            tier0_limit,
        );
    }
    if record.audit_round_in_window > 0 || record.total_audit_rounds > 0 {
        let _ = try_push(
            out,
            &format!(
                "audit_round: \"{}/{} (total {})\"\n",
                record.audit_round_in_window, policy.max_audit_rounds, record.total_audit_rounds
            ),
            tier0_limit,
        );
    }
    if let Some(parent_session) = &state.parent_session {
        let safe_parent = yaml_quote_bounded(parent_session, id_cap);
        let _ = try_push(
            out,
            &format!("parent_session: {safe_parent}\n"),
            tier0_limit,
        );
    }
    if let Some(grant) = &state.autonomous_grant {
        let cap = grant.max_tasks.min(policy.autonomous_max_tasks);
        let _ = try_push(
            out,
            &format!(
                "autonomous_grant: \"#{} {}/{}\"\n",
                grant.decision_seq,
                grant.consumed_tasks.len(),
                cap
            ),
            tier0_limit,
        );
    }

    if state.halted
        && let Some(reason) = &state.halt_reason
    {
        let safe_reason = yaml_quote_bounded(reason, text_cap);
        let _ = try_push(out, &format!("halt_reason: {safe_reason}\n"), tier0_limit);
    }

    if let Some(reclaim) = &record.last_reclaim {
        let from = yaml_quote_bounded(&reclaim.from_actor, id_cap);
        let to = yaml_quote_bounded(&reclaim.to_actor, id_cap);
        let reason = yaml_quote_bounded(&reclaim.reason, text_cap);
        let full = format!(
            "last_reclaim:\n  seq: {}\n  from: {from}\n  to: {to}\n  reason: {reason}\n",
            reclaim.seq
        );
        if !try_push(out, &full, tier0_limit) {
            let compact = format!("last_reclaim_seq: {}\n", reclaim.seq);
            let _ = try_push(out, &compact, tier0_limit);
        }
    }
}

fn append_tier1_gates(
    out: &mut String,
    state: &SessionState,
    task: &str,
    id_cap: usize,
    text_cap: usize,
    limit_bytes: usize,
) {
    let mut gates: Vec<&PendingHumanGate> = state
        .pending_gates
        .values()
        .filter(|g| g.task == task)
        .collect();
    gates.sort_by(|a, b| {
        b.blocking
            .cmp(&a.blocking)
            .then_with(|| a.requested_seq.cmp(&b.requested_seq))
            .then_with(|| a.request_id.cmp(&b.request_id))
    });

    if gates.is_empty() {
        let _ = try_push(out, "pending_gates: []\n", limit_bytes);
        return;
    }

    let mut block = String::from("pending_gates:\n");
    let mut written = 0usize;
    for gate in &gates {
        let req_id = yaml_quote_bounded(&gate.request_id, id_cap);
        let intent = yaml_quote(a2h_intent_str(gate.intent));
        let question = yaml_quote_bounded(&gate.question, text_cap);
        let entry = format!(
            "  - request_id: {req_id}\n    intent: {intent}\n    blocking: {}\n    seq: {}\n    question: {question}\n",
            gate.blocking, gate.requested_seq
        );
        let remaining = gates.len().saturating_sub(written.saturating_add(1));
        let omit_reserve = if remaining > 0 { 32 } else { 0 };
        if out
            .len()
            .saturating_add(block.len())
            .saturating_add(entry.len())
            .saturating_add(omit_reserve)
            <= limit_bytes
        {
            block.push_str(&entry);
            written = written.saturating_add(1);
        } else {
            break;
        }
    }

    if written > 0 {
        let _ = try_push(out, &block, limit_bytes);
        let omitted = gates.len().saturating_sub(written);
        if omitted > 0 {
            let _ = try_push(
                out,
                &format!("pending_gates_omitted: {omitted}\n"),
                limit_bytes,
            );
        }
    } else if let Some(first_gate) = gates.first() {
        // Ultra-tight budget fallback: strictly quoted valid YAML 1.2 scalar.
        let blocking_count = gates.iter().filter(|g| g.blocking).count();
        let first_req = sanitize_single_line(&first_gate.request_id, TIGHT_QUOTED_ID_CAP);
        let summary_text = format!(
            "{} ({} blocking, first: {first_req})",
            gates.len(),
            blocking_count
        );
        let fallback = format!(
            "pending_gates_summary: {}\n",
            yaml_quote_bounded(&summary_text, TIGHT_QUOTED_TEXT_CAP)
        );
        if !try_push(out, &fallback, limit_bytes) {
            let minimal = format!("pending_gates_count: {}\n", gates.len());
            let _ = try_push(out, &minimal, limit_bytes);
        }
    }
}

fn append_tier1_alerts(out: &mut String, state: &SessionState, max_bytes: usize) {
    let alerts: Vec<(SecurityViolation, SaeRateWindow)> = state
        .sae_windows
        .iter()
        .filter(|(_, w)| w.count > 0 || w.suppressed_count > 0)
        .map(|(v, w)| (*v, *w))
        .collect();

    if alerts.is_empty() {
        let _ = try_push(out, "security_alerts: []\n", max_bytes);
        return;
    }

    let mut block = String::from("security_alerts:\n");
    let mut written = 0usize;
    for (violation, window) in &alerts {
        let entry = format!(
            "  - violation: {}\n    count: {}\n    suppressed: {}\n",
            yaml_quote(security_violation_str(*violation)),
            window.count,
            window.suppressed_count
        );
        if out
            .len()
            .saturating_add(block.len())
            .saturating_add(entry.len())
            <= max_bytes
        {
            block.push_str(&entry);
            written = written.saturating_add(1);
        } else {
            break;
        }
    }

    if written > 0 {
        let _ = try_push(out, &block, max_bytes);
        let omitted = alerts.len().saturating_sub(written);
        if omitted > 0 {
            let _ = try_push(
                out,
                &format!("security_alerts_omitted: {omitted}\n"),
                max_bytes,
            );
        }
    } else {
        let tokens: Vec<String> = alerts
            .iter()
            .map(|(v, w)| format!("{}:{}", security_violation_str(*v), w.count))
            .collect();
        let compact = format!(
            "security_alerts: [{}]\n",
            tokens
                .iter()
                .map(|t| yaml_quote(t))
                .collect::<Vec<_>>()
                .join(", ")
        );
        if !try_push(out, &compact, max_bytes) {
            let minimal = format!("security_alerts_count: {}\n", alerts.len());
            let _ = try_push(out, &minimal, max_bytes);
        }
    }
}

fn append_tier2_scalars(
    out: &mut String,
    state: &SessionState,
    record: &TaskRecord,
    text_cap: usize,
    max_bytes: usize,
) {
    if let Some(goal) = &state.current_goal {
        let safe_goal = yaml_quote_bounded(goal, text_cap);
        let _ = try_push(out, &format!("goal: {safe_goal}\n"), max_bytes);
    }
    if let Some(sp) = &record.spec_path {
        let safe_sp = yaml_quote_bounded(sp, text_cap);
        let _ = try_push(out, &format!("spec_path: {safe_sp}\n"), max_bytes);
    }
}

fn append_tier2_audit_verdict(
    out: &mut String,
    record: &TaskRecord,
    id_cap: usize,
    text_cap: usize,
    max_bytes: usize,
) {
    let Some(verdict) = &record.latest_audit_verdict else {
        return;
    };
    let actor = yaml_quote_bounded(&verdict.actor, id_cap);
    let outcome = yaml_quote(verdict.outcome.as_str());
    let summary = yaml_quote_bounded(&verdict.summary, text_cap);
    let mut block = format!(
        "latest_audit:\n  seq: {}\n  outcome: {outcome}\n  actor: {actor}\n",
        verdict.seq
    );
    if let Some(m) = &verdict.model_id {
        let model = yaml_quote_bounded(m, id_cap);
        let _ = writeln!(block, "  model_id: {model}");
    }
    let _ = writeln!(block, "  summary: {summary}");
    if !try_push(out, &block, max_bytes) {
        let compact = format!("latest_audit_outcome: {outcome}\n");
        let _ = try_push(out, &compact, max_bytes);
    }
}

fn append_tier2_proof_and_rationale(
    out: &mut String,
    record: &TaskRecord,
    text_cap: usize,
    max_bytes: usize,
) {
    let mut proof_block = String::new();
    let _ = writeln!(proof_block, "proofs: {}", record.attempts);
    let _ = writeln!(proof_block, "failed_proofs: {}", record.failed_proofs);
    if let Some(seq) = record.latest_proof_seq {
        let _ = writeln!(proof_block, "latest_proof_seq: {seq}");
    }
    if let Some(stage) = record.latest_proof_stage {
        let _ = writeln!(
            proof_block,
            "latest_proof_stage: {}",
            yaml_quote(proof_stage_str(stage))
        );
    }
    if let Some(git) = &record.latest_proof_git {
        let _ = writeln!(
            proof_block,
            "latest_proof_git: {}",
            yaml_quote_bounded(&format_git_binding_token(git), text_cap)
        );
    }
    let _ = try_push(out, &proof_block, max_bytes);

    if let Some(rat_seq) = record.latest_rationale_seq {
        let mut rat_block = format!("latest_rationale_seq: {rat_seq}\n");
        if let Some(summary) = &record.latest_rationale_summary {
            let safe_summary = yaml_quote_bounded(summary, text_cap);
            let _ = writeln!(rat_block, "latest_rationale: {safe_summary}");
        }
        if !try_push(out, &rat_block, max_bytes) {
            let _ = try_push(
                out,
                &format!("latest_rationale_seq: {rat_seq}\n"),
                max_bytes,
            );
        }
    }
}

fn append_tier2_pointers(
    out: &mut String,
    state: &SessionState,
    record: &TaskRecord,
    id_cap: usize,
    text_cap: usize,
    max_bytes: usize,
) {
    if !record.depends_on.is_empty() {
        let mut block = String::from("depends_on:\n");
        let mut written = 0usize;
        for dep in &record.depends_on {
            let status = state
                .tasks
                .get(dep)
                .map_or("UNRESOLVED", |r| task_status_str(r.status));
            let safe_dep = yaml_quote_bounded(dep, id_cap);
            let entry = format!(
                "  - {{ task: {safe_dep}, status: {} }}\n",
                yaml_quote(status)
            );
            let remaining = record
                .depends_on
                .len()
                .saturating_sub(written.saturating_add(1));
            let reserve = if remaining > 0 { 26 } else { 0 };
            if out
                .len()
                .saturating_add(block.len())
                .saturating_add(entry.len())
                .saturating_add(reserve)
                <= max_bytes
            {
                block.push_str(&entry);
                written = written.saturating_add(1);
            } else {
                break;
            }
        }
        if written > 0 {
            let _ = try_push(out, &block, max_bytes);
        }
        let omitted = record.depends_on.len().saturating_sub(written);
        if omitted > 0 {
            let _ = try_push(out, &format!("depends_on_omitted: {omitted}\n"), max_bytes);
        }
    }

    if !record.context_files.is_empty() {
        let mut block = String::from("context_files:\n");
        let mut written = 0usize;
        for path in &record.context_files {
            let entry = format!("  - {}\n", yaml_quote_bounded(path, text_cap));
            let remaining = record
                .context_files
                .len()
                .saturating_sub(written.saturating_add(1));
            let reserve = if remaining > 0 { 30 } else { 0 };
            if out
                .len()
                .saturating_add(block.len())
                .saturating_add(entry.len())
                .saturating_add(reserve)
                <= max_bytes
            {
                block.push_str(&entry);
                written = written.saturating_add(1);
            } else {
                break;
            }
        }
        if written > 0 {
            let _ = try_push(out, &block, max_bytes);
        }
        let omitted = record.context_files.len().saturating_sub(written);
        if omitted > 0 {
            let _ = try_push(
                out,
                &format!("context_files_omitted: {omitted}\n"),
                max_bytes,
            );
        }
    }
}

fn append_tier3_decisions(
    out: &mut String,
    state: &SessionState,
    task: &str,
    text_cap: usize,
    max_bytes: usize,
) {
    let mut relevant: Vec<&RecordedDecision> = state
        .decisions
        .values()
        .filter(|d| {
            d.superseded_by.is_none()
                && (d.authority_tier == AuthorityTier::HumanCli || d.task.as_deref() == Some(task))
        })
        .collect();
    relevant.reverse();

    if relevant.is_empty() {
        return;
    }

    let mut block = String::from("decisions:\n");
    let mut written = 0usize;
    for dec in &relevant {
        let mut entry = format!(
            "  - seq: {}\n    tier: {}\n",
            dec.seq,
            yaml_quote(authority_tier_str(dec.authority_tier))
        );
        if let Some(summary) = &dec.summary {
            let safe_summary = yaml_quote_bounded(summary, text_cap);
            let _ = writeln!(entry, "    summary: {safe_summary}");
        }
        let remaining = relevant.len().saturating_sub(written.saturating_add(1));
        let reserve = if remaining > 0 { 26 } else { 0 };
        if out
            .len()
            .saturating_add(block.len())
            .saturating_add(entry.len())
            .saturating_add(reserve)
            <= max_bytes
        {
            block.push_str(&entry);
            written = written.saturating_add(1);
        } else {
            break;
        }
    }

    if written > 0 {
        let _ = try_push(out, &block, max_bytes);
        let omitted = relevant.len().saturating_sub(written);
        if omitted > 0 {
            let _ = try_push(out, &format!("decisions_omitted: {omitted}\n"), max_bytes);
        }
    }
}

fn append_tier3_lineage(out: &mut String, record: &TaskRecord, id_cap: usize, max_bytes: usize) {
    if record.lineage.is_empty() {
        return;
    }
    let mut block = String::from("lineage:\n");
    let mut written = 0usize;
    let total = record.lineage.len();
    for entry in record.lineage.iter().rev() {
        let actor = yaml_quote_bounded(&entry.actor, id_cap);
        let kind = yaml_quote(entry.kind.as_str());
        let mut line = format!("  - {{ seq: {}, kind: {kind}, actor: {actor}", entry.seq);
        if let Some(role) = entry.role {
            let _ = write!(line, ", role: {}", yaml_quote(role.as_str()));
        }
        if let Some(m) = &entry.model_id {
            let _ = write!(line, ", model: {}", yaml_quote_bounded(m, id_cap));
        }
        if let Some(round) = entry.round {
            let _ = write!(line, ", round: {round}");
        }
        line.push_str(" }\n");
        let remaining = total.saturating_sub(written.saturating_add(1));
        let reserve = if remaining > 0 || record.lineage_omitted > 0 {
            28
        } else {
            0
        };
        if out
            .len()
            .saturating_add(block.len())
            .saturating_add(line.len())
            .saturating_add(reserve)
            <= max_bytes
        {
            block.push_str(&line);
            written = written.saturating_add(1);
        } else {
            break;
        }
    }
    if written > 0 {
        let _ = try_push(out, &block, max_bytes);
        let omitted = total
            .saturating_sub(written)
            .saturating_add(record.lineage_omitted as usize);
        if omitted > 0 {
            let _ = try_push(out, &format!("lineage_omitted: {omitted}\n"), max_bytes);
        }
    }
}

fn append_tier3_modified_and_error(
    out: &mut String,
    record: &TaskRecord,
    text_cap: usize,
    max_bytes: usize,
) {
    if let Some(err) = &record.last_error {
        let safe_err = yaml_quote_bounded(err, text_cap);
        let _ = try_push(out, &format!("last_error: {safe_err}\n"), max_bytes);
    }
    if !record.modified_files.is_empty() {
        let mut block = String::from("modified_files:\n");
        let mut written = 0usize;
        for file in &record.modified_files {
            let entry = format!("  - {}\n", yaml_quote_bounded(file, text_cap));
            let remaining = record
                .modified_files
                .len()
                .saturating_sub(written.saturating_add(1));
            let reserve = if remaining > 0 { 30 } else { 0 };
            if out
                .len()
                .saturating_add(block.len())
                .saturating_add(entry.len())
                .saturating_add(reserve)
                <= max_bytes
            {
                block.push_str(&entry);
                written = written.saturating_add(1);
            } else {
                break;
            }
        }
        if written > 0 {
            let _ = try_push(out, &block, max_bytes);
            let omitted = record.modified_files.len().saturating_sub(written);
            if omitted > 0 {
                let _ = try_push(
                    out,
                    &format!("modified_files_omitted: {omitted}\n"),
                    max_bytes,
                );
            }
        }
    }
}
