use std::collections::BTreeSet;

use crate::core::domain::{
    AuthorityTier, DEFAULT_BRANCH, Event, EventDetail, MAX_EVENT_BYTES, PendingHumanGate,
    SCHEMA_VERSION_V1, SessionState, TaskStatus, VERIFIER_ACTOR, validate_identifier,
    validate_session_id,
};
use crate::core::ports::{Clock, EventSigner, Hasher, NoopEventSigner};
use crate::error::ArlogError;

const CARRYOVER_RATIONALE_BUDGET: usize = MAX_EVENT_BYTES - 4_096;

#[derive(Debug, Clone)]
pub struct RolloverPlan {
    pub initial_state: SessionState,
    pub final_state: SessionState,
    pub events: Vec<(Event, Vec<u8>)>,
    pub carried_tasks: usize,
    pub carried_gates: usize,
    pub carried_decisions: usize,
    pub carried_goal: bool,
}

/// Pure, deterministic planner for `arlog session new [--carry-open]`.
/// Produces a fresh genesis-anchored session state and explicit carryover events
/// without touching the filesystem.
pub fn plan_session_rollover<C: Clock, H: Hasher>(
    source_state: &SessionState,
    source_events: &[Event],
    new_session_id: &str,
    carry_open: bool,
    actor: &str,
    clock: &C,
    hasher: &H,
) -> Result<RolloverPlan, ArlogError> {
    plan_session_rollover_with_signer(
        source_state,
        source_events,
        new_session_id,
        carry_open,
        actor,
        clock,
        hasher,
        &NoopEventSigner,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn plan_session_rollover_with_signer<C: Clock, H: Hasher, A: EventSigner>(
    source_state: &SessionState,
    source_events: &[Event],
    new_session_id: &str,
    carry_open: bool,
    actor: &str,
    clock: &C,
    hasher: &H,
    signer: &A,
) -> Result<RolloverPlan, ArlogError> {
    signer.check_ready()?;
    validate_session_id(new_session_id)?;
    if actor.trim().is_empty() {
        return Err(ArlogError::InvalidInput {
            field: "actor",
            reason: "must not be empty or whitespace-only",
        });
    }
    validate_identifier("actor", actor)?;
    if actor.trim() == VERIFIER_ACTOR {
        return Err(ArlogError::VerifierImpersonation {
            actor: actor.to_owned(),
        });
    }
    if source_state.halted {
        return Err(ArlogError::BranchHalted {
            branch: source_state.branch.clone(),
            reason: source_state
                .halt_reason
                .clone()
                .unwrap_or_else(|| "branch is halted".to_owned()),
        });
    }

    let initial_state = SessionState::new_session_root(
        new_session_id.to_owned(),
        DEFAULT_BRANCH,
        Some(source_state.session_id.clone()),
    );
    let mut final_state = initial_state.clone();
    let mut events: Vec<(Event, Vec<u8>)> = Vec::new();
    let mut carried_tasks = 0usize;
    let mut carried_gates = 0usize;
    let mut carried_decisions = 0usize;
    let mut carried_goal = false;

    if !carry_open {
        return Ok(RolloverPlan {
            initial_state,
            final_state,
            events,
            carried_tasks,
            carried_gates,
            carried_decisions,
            carried_goal,
        });
    }

    let mut push_event = |detail: EventDetail| -> Result<(), ArlogError> {
        let next_seq =
            final_state
                .last_seq
                .checked_add(1)
                .ok_or_else(|| ArlogError::CorruptLedger {
                    branch: final_state.branch.clone(),
                    seq: Some(final_state.last_seq),
                    reason: "sequence number overflow during session rollover".to_owned(),
                })?;
        let mut ev = Event {
            schema_version: SCHEMA_VERSION_V1,
            id: clock.new_ulid(),
            seq: next_seq,
            ts: clock.utc_rfc3339(),
            session: new_session_id.to_owned(),
            branch: DEFAULT_BRANCH.to_owned(),
            actor: actor.to_owned(),
            model_id: None,
            machine_id: signer.machine_id().map(str::to_owned),
            attestation: None,
            prev_hash: final_state.last_hash.clone(),
            hash: String::new(),
            detail,
        };
        ev.hash = hasher.compute_event_hash(&ev)?;
        ev.attestation = signer.sign_event(&ev)?;
        ev.validate_envelope()?;
        let serialized = serde_json::to_vec(&ev).map_err(|source| ArlogError::Serialization {
            context: "serialize rollover carryover event",
            source,
        })?;
        if serialized.len() > MAX_EVENT_BYTES {
            return Err(ArlogError::PayloadLimitExceeded {
                size_bytes: serialized.len(),
                max_bytes: MAX_EVENT_BYTES,
            });
        }
        final_state.apply_event(&ev);
        events.push((ev, serialized));
        Ok(())
    };

    // 1. Active branch goal
    if let Some(goal) = &source_state.current_goal
        && !goal.trim().is_empty()
    {
        push_event(EventDetail::Intent {
            goal: goal.clone(),
            cleared: false,
        })?;
        carried_goal = true;
    }

    // 2. Non-superseded, non-waiver Tier-2 HumanCli decisions (ascending seq)
    for (&orig_seq, rec) in &source_state.decisions {
        if rec.authority_tier != AuthorityTier::HumanCli
            || rec.superseded_by.is_some()
            || rec.is_proof_waiver
        {
            continue;
        }
        let (decision_text, orig_rationale) = source_events
            .iter()
            .find_map(|ev| {
                if ev.seq == orig_seq
                    && let EventDetail::HumanDecision {
                        decision,
                        rationale,
                        ..
                    } = &ev.detail
                {
                    Some((decision.clone(), rationale.clone()))
                } else {
                    None
                }
            })
            .unwrap_or_else(|| {
                (
                    rec.summary
                        .clone()
                        .unwrap_or_else(|| format!("Carried decision #{orig_seq}")),
                    "Carried over active Tier-2 decision".to_owned(),
                )
            });

        let prefix = format!("[carried from {}#{}] ", source_state.session_id, orig_seq);
        let decision_json_len = serde_json::to_vec(&decision_text)
            .map(|b| b.len())
            .unwrap_or(decision_text.len());
        let prefix_json_len = serde_json::to_vec(&prefix)
            .map(|b| b.len())
            .unwrap_or(prefix.len());
        let mut max_tail = CARRYOVER_RATIONALE_BUDGET
            .saturating_sub(decision_json_len)
            .saturating_sub(prefix_json_len);
        // Ensure JSON-escaped rationale + decision + envelope never exceeds MAX_EVENT_BYTES
        // even when orig_rationale contains heavy escape sequences (e.g. quotes/newlines).
        let bounded_rationale = loop {
            let candidate = format!("{prefix}{}", truncate_utf8(&orig_rationale, max_tail));
            let candidate_json_len = serde_json::to_vec(&candidate)
                .map(|b| b.len())
                .unwrap_or(candidate.len());
            if decision_json_len.saturating_add(candidate_json_len) <= CARRYOVER_RATIONALE_BUDGET
                || max_tail == 0
            {
                break candidate;
            }
            max_tail /= 2;
        };

        push_event(EventDetail::HumanDecision {
            request_id: None,
            task: rec.task.clone(),
            decision: decision_text,
            rationale: bounded_rationale,
            authority_tier: AuthorityTier::HumanCli,
            session_id: new_session_id.to_owned(),
            supersedes_seq: None,
            is_proof_waiver: false,
        })?;
        carried_decisions = carried_decisions.saturating_add(1);
    }

    // 3. Open tasks (PENDING, IN_PROGRESS, BLOCKED, FAILED)
    let mut carried_task_names: BTreeSet<&str> = BTreeSet::new();
    for (task_name, rec) in &source_state.tasks {
        if matches!(
            rec.status,
            TaskStatus::Pending | TaskStatus::InProgress | TaskStatus::Blocked | TaskStatus::Failed
        ) {
            push_event(EventDetail::StateUpdate {
                task: task_name.clone(),
                status: rec.status,
                evidence: None,
                note: Some(format!(
                    "Carried over from session {}",
                    source_state.session_id
                )),
                artifacts: Vec::new(),
                spec_path: rec.spec_path.clone(),
                context_files: rec.context_files.clone(),
                depends_on: rec.depends_on.clone(),
                claim: None,
            })?;
            carried_task_names.insert(task_name.as_str());
            carried_tasks = carried_tasks.saturating_add(1);
        }
    }

    // 4. Unresolved pending human gates targeting carried open tasks or pre-task requests
    //    (skipping only gates whose task is already terminal: COMPLETED or CANCELLED).
    let mut gates: Vec<&PendingHumanGate> = source_state
        .pending_gates
        .values()
        .filter(|g| {
            carried_task_names.contains(g.task.as_str())
                || !source_state.tasks.contains_key(g.task.as_str())
        })
        .collect();
    gates.sort_by(|a, b| {
        a.requested_seq
            .cmp(&b.requested_seq)
            .then_with(|| a.request_id.cmp(&b.request_id))
    });

    for gate in gates {
        push_event(EventDetail::HumanRequest {
            request_id: gate.request_id.clone(),
            task: gate.task.clone(),
            intent: gate.intent,
            question: gate.question.clone(),
            options: gate.options.clone(),
            blocking: gate.blocking,
        })?;
        carried_gates = carried_gates.saturating_add(1);
    }

    Ok(RolloverPlan {
        initial_state,
        final_state,
        events,
        carried_tasks,
        carried_gates,
        carried_decisions,
        carried_goal,
    })
}

fn truncate_utf8(input: &str, max_bytes: usize) -> &str {
    if input.len() <= max_bytes {
        return input;
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    input.get(..end).unwrap_or("")
}
