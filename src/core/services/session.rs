use std::collections::BTreeSet;

use crate::core::domain::{
    AuthorityTier, DEFAULT_BRANCH, Event, EventDetail, MAX_EVENT_BYTES, MAX_SESSION_EXPLICIT_IDS,
    MAX_SESSION_KEEP_LAST, PendingHumanGate, SCHEMA_VERSION_V1, SessionHealth, SessionLifecycleOp,
    SessionLifecyclePlan, SessionLocation, SessionSelector, SessionState, SessionSummary,
    TaskStatus, VERIFIER_ACTOR, validate_identifier, validate_iso_date, validate_session_id,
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
            waiver_kind: None,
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

const MAX_BLOCKED_REASON_ENTRIES: usize = 10;

/// Extracts a validated `YYYY-MM-DD` date prefix from a dated session ID (`YYYY-MM-DD-...`).
/// Non-dated custom session IDs return `None` so `--before` never accidentally selects them.
pub fn parse_session_date_prefix(session_id: &str) -> Option<&str> {
    if session_id.len() < 11 || session_id.as_bytes().get(10) != Some(&b'-') {
        return None;
    }
    let prefix = session_id.get(..10)?;
    validate_iso_date(prefix).ok()?;
    Some(prefix)
}

/// Pure, deterministic planner for `arlog session archive` and `arlog session prune`.
/// Validates selector bounds, active `HEAD` protection, archive-collision rules, and
/// halted/open/corrupt `--force` gating across the entire batch before any disk mutation.
pub fn plan_session_lifecycle(
    sessions: &[SessionSummary],
    op: SessionLifecycleOp,
    selector: &SessionSelector,
    force: bool,
) -> Result<SessionLifecyclePlan, ArlogError> {
    let target_location = op.target_location();
    let verb = op.verb();

    let mut scoped: Vec<&SessionSummary> = sessions
        .iter()
        .filter(|s| s.location == target_location)
        .collect();

    let archived_ids: BTreeSet<&str> = sessions
        .iter()
        .filter(|s| s.location == SessionLocation::Archived)
        .map(|s| s.session_id.as_str())
        .collect();

    let mut candidates: Vec<&SessionSummary> = Vec::new();
    let mut skipped_active = false;

    match selector {
        SessionSelector::Ids(ids) => {
            if ids.is_empty() {
                return Err(ArlogError::InvalidInput {
                    field: "ids",
                    reason: "must specify at least one session ID or retention selector",
                });
            }
            if ids.len() > MAX_SESSION_EXPLICIT_IDS {
                return Err(ArlogError::InvalidInput {
                    field: "ids",
                    reason: "exceeds maximum of 1024 explicit session IDs per invocation",
                });
            }
            let mut unique_ids: BTreeSet<&str> = BTreeSet::new();
            for raw_id in ids {
                validate_session_id(raw_id)?;
                unique_ids.insert(raw_id.as_str());
            }
            for id in unique_ids {
                let found = scoped
                    .iter()
                    .copied()
                    .find(|s| s.session_id == id)
                    .ok_or_else(|| ArlogError::SessionNotFound {
                        session_id: id.to_owned(),
                    })?;
                candidates.push(found);
            }
        }
        SessionSelector::KeepLast(keep_n) => {
            let min_keep = match target_location {
                SessionLocation::Live => 1,
                SessionLocation::Archived => 0,
            };
            if *keep_n < min_keep || *keep_n > MAX_SESSION_KEEP_LAST {
                return Err(ArlogError::InvalidInput {
                    field: "keep_last",
                    reason: if target_location == SessionLocation::Live {
                        "must be between 1 and 4096 for live sessions"
                    } else {
                        "must be between 0 and 4096 for archived sessions"
                    },
                });
            }
            // Sort newest lexicographical session_id first.
            scoped.sort_by(|a, b| b.session_id.cmp(&a.session_id));

            match target_location {
                SessionLocation::Live => {
                    let active_count = scoped.iter().filter(|s| s.is_active).count();
                    let active_in_top_n = scoped.iter().take(*keep_n).any(|s| s.is_active);
                    if active_count > 0 && !active_in_top_n {
                        skipped_active = true;
                    }
                    let mut remaining_non_active_keep = keep_n.saturating_sub(active_count);
                    for s in scoped {
                        if s.is_active {
                            continue;
                        }
                        if remaining_non_active_keep > 0 {
                            remaining_non_active_keep -= 1;
                        } else {
                            candidates.push(s);
                        }
                    }
                }
                SessionLocation::Archived => {
                    for s in scoped.into_iter().skip(*keep_n) {
                        candidates.push(s);
                    }
                }
            }
        }
        SessionSelector::BeforeDate(cutoff) => {
            validate_iso_date(cutoff)?;
            for s in scoped {
                if let Some(date_prefix) = parse_session_date_prefix(&s.session_id)
                    && date_prefix < cutoff.as_str()
                {
                    if s.is_active {
                        skipped_active = true;
                    } else {
                        candidates.push(s);
                    }
                }
            }
        }
    }

    candidates.sort_by(|a, b| a.session_id.cmp(&b.session_id));

    // Pre-flight safety checks across ALL candidates before any filesystem mutation.
    for s in &candidates {
        if s.is_active {
            return Err(ArlogError::SessionLifecycleBlocked {
                reason: format!("cannot {verb} active HEAD session `{}`", s.session_id),
            });
        }
    }

    if op == SessionLifecycleOp::Archive {
        for s in &candidates {
            if archived_ids.contains(s.session_id.as_str()) {
                return Err(ArlogError::SessionAlreadyArchived {
                    session_id: s.session_id.clone(),
                });
            }
        }
    }

    if !force {
        let mut blocked_details: Vec<String> = Vec::new();
        let mut total_blocked: usize = 0;
        for s in &candidates {
            let mut reasons: Vec<String> = Vec::new();
            match s.health {
                SessionHealth::Corrupt => reasons.push("corrupt".to_owned()),
                SessionHealth::Halted => reasons.push("halted".to_owned()),
                SessionHealth::Ok => {}
            }
            if s.open_tasks > 0 {
                reasons.push(format!("{} open task(s)", s.open_tasks));
            }
            if s.pending_gates > 0 {
                reasons.push(format!("{} pending gate(s)", s.pending_gates));
            }
            if !reasons.is_empty() {
                total_blocked = total_blocked.saturating_add(1);
                if blocked_details.len() < MAX_BLOCKED_REASON_ENTRIES {
                    blocked_details.push(format!("{} ({})", s.session_id, reasons.join(", ")));
                }
            }
        }
        if total_blocked > 0 {
            let overflow = total_blocked.saturating_sub(blocked_details.len());
            let suffix = if overflow > 0 {
                format!(" (+{overflow} more)")
            } else {
                String::new()
            };
            return Err(ArlogError::SessionLifecycleBlocked {
                reason: format!(
                    "cannot {verb} {total_blocked} session(s) without --force: {}{suffix}",
                    blocked_details.join("; ")
                ),
            });
        }
    }

    Ok(SessionLifecyclePlan {
        op,
        targets: candidates.into_iter().cloned().collect(),
        skipped_active,
    })
}

#[cfg(test)]
mod lifecycle_tests {
    use super::*;

    fn mk_session(
        id: &str,
        location: SessionLocation,
        is_active: bool,
        health: SessionHealth,
        open_tasks: usize,
        pending_gates: usize,
    ) -> SessionSummary {
        SessionSummary {
            session_id: id.to_owned(),
            location,
            is_active,
            parent_session: None,
            default_branch: Some("main".to_owned()),
            branch_count: 1,
            total_events: 2,
            open_tasks,
            pending_gates,
            health,
            corrupt_reason: (health == SessionHealth::Corrupt).then(|| "bad json".to_owned()),
            disk_bytes: 512,
        }
    }

    #[test]
    fn iso_date_validation_and_prefix_parsing() {
        assert!(validate_iso_date("2024-02-29").is_ok()); // leap year
        assert!(validate_iso_date("2000-02-29").is_ok()); // divisible by 400
        assert!(validate_iso_date("2026-02-29").is_err()); // non-leap
        assert!(validate_iso_date("1900-02-29").is_err()); // century non-leap
        assert!(validate_iso_date("2026-13-01").is_err());
        assert!(validate_iso_date("2026-04-31").is_err());
        assert!(validate_iso_date("2026-00-10").is_err());
        assert!(validate_iso_date("0000-01-01").is_err());
        assert!(validate_iso_date("2026/01/01").is_err());

        assert_eq!(
            parse_session_date_prefix("2026-12-24-001"),
            Some("2026-12-24")
        );
        assert_eq!(parse_session_date_prefix("2026-12-24"), None);
        assert_eq!(parse_session_date_prefix("legacy-s1"), None);
        assert_eq!(parse_session_date_prefix("2026-02-30-001"), None);
    }

    #[test]
    fn keep_last_retains_head_and_newest_sessions() {
        let sessions = vec![
            mk_session(
                "2026-12-20-001",
                SessionLocation::Live,
                false,
                SessionHealth::Ok,
                0,
                0,
            ),
            mk_session(
                "2026-12-21-001",
                SessionLocation::Live,
                false,
                SessionHealth::Ok,
                0,
                0,
            ),
            mk_session(
                "2026-12-22-001",
                SessionLocation::Live,
                true,
                SessionHealth::Ok,
                0,
                0,
            ),
            mk_session(
                "2026-12-23-001",
                SessionLocation::Live,
                false,
                SessionHealth::Ok,
                0,
                0,
            ),
        ];

        // keep-last 1 retains only HEAD even though 2026-12-23-001 is lexicographically newer
        let plan = plan_session_lifecycle(
            &sessions,
            SessionLifecycleOp::Archive,
            &SessionSelector::KeepLast(1),
            false,
        )
        .expect("keep-last 1 should succeed");
        let ids: Vec<&str> = plan.targets.iter().map(|s| s.session_id.as_str()).collect();
        assert_eq!(
            ids,
            vec!["2026-12-20-001", "2026-12-21-001", "2026-12-23-001"]
        );
        assert!(plan.skipped_active);

        // keep-last 2 retains HEAD + newest non-active (2026-12-23-001)
        let plan2 = plan_session_lifecycle(
            &sessions,
            SessionLifecycleOp::PruneLive,
            &SessionSelector::KeepLast(2),
            false,
        )
        .expect("keep-last 2 should succeed");
        let ids2: Vec<&str> = plan2
            .targets
            .iter()
            .map(|s| s.session_id.as_str())
            .collect();
        assert_eq!(ids2, vec!["2026-12-20-001", "2026-12-21-001"]);
    }

    #[test]
    fn before_date_ignores_custom_ids_and_skips_head() {
        let sessions = vec![
            mk_session(
                "2026-11-01-001",
                SessionLocation::Live,
                true,
                SessionHealth::Ok,
                0,
                0,
            ),
            mk_session(
                "2026-11-15-001",
                SessionLocation::Live,
                false,
                SessionHealth::Ok,
                0,
                0,
            ),
            mk_session(
                "2026-12-01-001",
                SessionLocation::Live,
                false,
                SessionHealth::Ok,
                0,
                0,
            ),
            mk_session(
                "custom-session",
                SessionLocation::Live,
                false,
                SessionHealth::Ok,
                0,
                0,
            ),
        ];
        let plan = plan_session_lifecycle(
            &sessions,
            SessionLifecycleOp::Archive,
            &SessionSelector::BeforeDate("2026-12-01".to_owned()),
            false,
        )
        .expect("before selector should succeed");
        let ids: Vec<&str> = plan.targets.iter().map(|s| s.session_id.as_str()).collect();
        assert_eq!(ids, vec!["2026-11-15-001"]);
        assert!(plan.skipped_active);
    }

    #[test]
    fn safety_gates_block_head_collision_and_unforced_risks() {
        let sessions = vec![
            mk_session(
                "2026-12-20-001",
                SessionLocation::Live,
                false,
                SessionHealth::Ok,
                0,
                0,
            ),
            mk_session(
                "2026-12-20-001",
                SessionLocation::Archived,
                false,
                SessionHealth::Ok,
                0,
                0,
            ),
            mk_session(
                "2026-12-21-001",
                SessionLocation::Live,
                false,
                SessionHealth::Halted,
                0,
                0,
            ),
            mk_session(
                "2026-12-22-001",
                SessionLocation::Live,
                false,
                SessionHealth::Ok,
                1,
                0,
            ),
            mk_session(
                "2026-12-23-001",
                SessionLocation::Live,
                false,
                SessionHealth::Corrupt,
                0,
                0,
            ),
            mk_session(
                "2026-12-24-001",
                SessionLocation::Live,
                true,
                SessionHealth::Ok,
                0,
                0,
            ),
        ];

        // HEAD blocked even with --force
        let err = plan_session_lifecycle(
            &sessions,
            SessionLifecycleOp::PruneLive,
            &SessionSelector::Ids(vec!["2026-12-24-001".to_owned()]),
            true,
        )
        .expect_err("HEAD must be blocked even with force");
        assert!(matches!(err, ArlogError::SessionLifecycleBlocked { .. }));

        // Archive collision blocked even with --force
        let err = plan_session_lifecycle(
            &sessions,
            SessionLifecycleOp::Archive,
            &SessionSelector::Ids(vec!["2026-12-20-001".to_owned()]),
            true,
        )
        .expect_err("archive collision must be blocked");
        assert!(matches!(err, ArlogError::SessionAlreadyArchived { .. }));

        // Halted/open/corrupt blocked without --force
        let err = plan_session_lifecycle(
            &sessions,
            SessionLifecycleOp::PruneLive,
            &SessionSelector::Ids(vec![
                "2026-12-21-001".to_owned(),
                "2026-12-22-001".to_owned(),
                "2026-12-23-001".to_owned(),
            ]),
            false,
        )
        .expect_err("risky sessions must block without force");
        assert!(matches!(err, ArlogError::SessionLifecycleBlocked { .. }));

        // Allowed with --force
        let plan = plan_session_lifecycle(
            &sessions,
            SessionLifecycleOp::PruneLive,
            &SessionSelector::Ids(vec![
                "2026-12-21-001".to_owned(),
                "2026-12-22-001".to_owned(),
                "2026-12-23-001".to_owned(),
            ]),
            true,
        )
        .expect("force should permit pruning halted/open/corrupt historical sessions");
        assert_eq!(plan.targets.len(), 3);

        // keep-last 0 allowed for PruneArchived, rejected for PruneLive
        assert!(matches!(
            plan_session_lifecycle(
                &sessions,
                SessionLifecycleOp::PruneLive,
                &SessionSelector::KeepLast(0),
                false,
            ),
            Err(ArlogError::InvalidInput {
                field: "keep_last",
                ..
            })
        ));
        let archived_plan = plan_session_lifecycle(
            &sessions,
            SessionLifecycleOp::PruneArchived,
            &SessionSelector::KeepLast(0),
            false,
        )
        .expect("keep-last 0 allowed for archived");
        assert_eq!(archived_plan.targets.len(), 1);
        assert_eq!(archived_plan.targets[0].session_id, "2026-12-20-001");
    }

    #[test]
    fn explicit_ids_cap_enforced() {
        let too_many: Vec<String> = (0..=MAX_SESSION_EXPLICIT_IDS)
            .map(|i| format!("2026-01-01-{i:04}"))
            .collect();
        let err = plan_session_lifecycle(
            &[],
            SessionLifecycleOp::Archive,
            &SessionSelector::Ids(too_many),
            false,
        )
        .expect_err("should enforce MAX_SESSION_EXPLICIT_IDS");
        assert!(matches!(err, ArlogError::InvalidInput { field: "ids", .. }));
    }

    #[test]
    fn rt_property_plan_session_lifecycle_invariants() {
        let mut seed: u64 = 0x5E55_1040_CAFE_BABE;
        let mut next_u64 = || {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            seed
        };

        for case in 0..120 {
            let count = ((next_u64() % 12) + 1) as usize;
            let mut sessions = Vec::new();
            let active_idx = (next_u64() % count as u64) as usize;
            for i in 0..count {
                let day = ((next_u64() % 28) + 1) as u8;
                let month = ((next_u64() % 12) + 1) as u8;
                let sid = if next_u64().is_multiple_of(5) {
                    format!("custom-{case}-{i}")
                } else {
                    format!("2026-{month:02}-{day:02}-{i:03}")
                };
                let loc = if i == active_idx || !next_u64().is_multiple_of(3) {
                    SessionLocation::Live
                } else {
                    SessionLocation::Archived
                };
                let health = match next_u64() % 5 {
                    0 => SessionHealth::Halted,
                    1 => SessionHealth::Corrupt,
                    _ => SessionHealth::Ok,
                };
                let open_tasks = if next_u64().is_multiple_of(4) { 1 } else { 0 };
                let pending_gates = if next_u64().is_multiple_of(4) { 1 } else { 0 };
                sessions.push(mk_session(
                    &sid,
                    loc,
                    i == active_idx && loc == SessionLocation::Live,
                    health,
                    open_tasks,
                    pending_gates,
                ));
                // Occasionally add a duplicate archived entry for collision coverage
                if loc == SessionLocation::Live && next_u64().is_multiple_of(7) {
                    sessions.push(mk_session(
                        &sid,
                        SessionLocation::Archived,
                        false,
                        SessionHealth::Ok,
                        0,
                        0,
                    ));
                }
            }

            let archived_ids: BTreeSet<&str> = sessions
                .iter()
                .filter(|s| s.location == SessionLocation::Archived)
                .map(|s| s.session_id.as_str())
                .collect();

            let ops = [
                SessionLifecycleOp::Archive,
                SessionLifecycleOp::PruneLive,
                SessionLifecycleOp::PruneArchived,
            ];
            let selectors = [
                SessionSelector::KeepLast(1),
                SessionSelector::KeepLast(3),
                SessionSelector::BeforeDate("2026-07-01".to_owned()),
            ];

            for op in ops {
                for selector in &selectors {
                    for force in [false, true] {
                        if let Ok(plan) = plan_session_lifecycle(&sessions, op, selector, force) {
                            // (a) Never targets active HEAD regardless of force
                            assert!(plan.targets.iter().all(|t| !t.is_active));
                            // (b) Archive targets never collide with archived IDs
                            if op == SessionLifecycleOp::Archive {
                                assert!(
                                    plan.targets
                                        .iter()
                                        .all(|t| !archived_ids.contains(t.session_id.as_str()))
                                );
                            }
                            // (c) Unforced targets are strictly clean
                            if !force {
                                assert!(plan.targets.iter().all(|t| {
                                    t.health == SessionHealth::Ok
                                        && t.open_tasks == 0
                                        && t.pending_gates == 0
                                }));
                            }
                            // (d) Strictly sorted and deduplicated
                            for pair in plan.targets.windows(2) {
                                assert!(pair[0].session_id < pair[1].session_id);
                            }
                        }
                    }
                }
            }
        }
    }
}
