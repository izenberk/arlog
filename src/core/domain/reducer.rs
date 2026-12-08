use crate::core::domain::bounds::{
    MAX_AUTONOMOUS_MAX_TASKS, MAX_DECISION_SUMMARY_BYTES, MAX_TASK_CONTEXT_FILES,
    MAX_TASK_DEPENDS_ON, MAX_TASK_IMPLEMENTER_ACTORS, MAX_TASK_IMPLEMENTER_MODELS,
    MAX_TASK_LINEAGE_ENTRIES, MAX_TASK_MODIFIED_FILES, VERIFIER_ACTOR, truncate_utf8_summary,
};
use crate::core::domain::event::{
    A2HIntent, AuditVerdictOutcome, AuthorityTier, Event, EventDetail, ProofStage, TaskClaimAction,
    TaskClass, TaskPhase, TaskStatus,
};
use crate::core::domain::state::{
    AutonomousRunGrant, LineageEventKind, PendingHumanGate, PhaseLineageEntry,
    RecordedAuditVerdict, RecordedDecision, SessionState, TaskClaim, TaskReclaimRecord, TaskRecord,
};

pub const CIRCUIT_BREAKER_GATE_PREFIX: &str = "cb-audit-";

fn push_unique_bounded(items: &mut Vec<String>, value: &str, max_len: usize) {
    if items.len() < max_len && !items.iter().any(|existing| existing == value) {
        items.push(value.to_owned());
    }
}

fn push_unique_bounded_file(files: &mut Vec<String>, path: &str) {
    push_unique_bounded(files, path, MAX_TASK_MODIFIED_FILES);
}

fn push_lineage_bounded(record: &mut TaskRecord, entry: PhaseLineageEntry) {
    if record.lineage.len() >= MAX_TASK_LINEAGE_ENTRIES {
        record.lineage.remove(0);
        record.lineage_omitted = record.lineage_omitted.saturating_add(1);
    }
    record.lineage.push(entry);
}

fn record_implementer_provenance(record: &mut TaskRecord, actor: &str, model_id: Option<&str>) {
    if actor != VERIFIER_ACTOR && !record.implementer_actors.iter().any(|e| e == actor) {
        if record.implementer_actors.len() < MAX_TASK_IMPLEMENTER_ACTORS {
            record.implementer_actors.push(actor.to_owned());
        } else {
            record.implementer_actors_overflow = true;
        }
    }
    if let Some(m) = model_id
        && !record.implementer_models.iter().any(|e| e == m)
    {
        if record.implementer_models.len() < MAX_TASK_IMPLEMENTER_MODELS {
            record.implementer_models.push(m.to_owned());
        } else {
            record.implementer_models_overflow = true;
        }
    }
}

fn default_task_record() -> TaskRecord {
    TaskRecord {
        status: TaskStatus::InProgress,
        latest_proof_seq: None,
        latest_proof_stage: None,
        latest_proof_verified: false,
        latest_proof_git: None,
        latest_rationale_seq: None,
        latest_rationale_summary: None,
        modified_files: Vec::new(),
        spec_path: None,
        context_files: Vec::new(),
        depends_on: Vec::new(),
        claim: None,
        last_reclaim: None,
        attempts: 0,
        failed_proofs: 0,
        last_failed_proof_seq: None,
        last_updated_seq: 0,
        last_error: None,
        completion_evidence: None,
        task_class: TaskClass::Feature,
        step_contract_enabled: false,
        phase: None,
        implemented_seq: None,
        implemented_proof_seq: None,
        implemented_actor: None,
        implemented_model: None,
        last_remediation_seq: None,
        implementer_actors: Vec::new(),
        implementer_actors_overflow: false,
        implementer_models: Vec::new(),
        implementer_models_overflow: false,
        audit_round_in_window: 0,
        total_audit_rounds: 0,
        latest_audit_verdict: None,
        circuit_breaker_gate_id: None,
        lineage: Vec::new(),
        lineage_omitted: 0,
    }
}

impl SessionState {
    pub fn apply_event(&mut self, event: &Event) {
        self.last_seq = event.seq;
        self.last_hash = event.hash.clone();

        match &event.detail {
            EventDetail::Intent { goal, cleared } => {
                if *cleared || goal.trim().is_empty() {
                    self.current_goal = None;
                } else {
                    self.current_goal = Some(goal.clone());
                }
            }
            EventDetail::Proof {
                task,
                cmd,
                exit_code,
                stage,
                verified_by_os,
                git_state,
                ..
            } => {
                let record = self
                    .tasks
                    .entry(task.clone())
                    .or_insert_with(default_task_record);
                record.latest_proof_seq = Some(event.seq);
                record.latest_proof_stage = Some(*stage);
                record.latest_proof_verified = *verified_by_os && *exit_code == 0;
                record.latest_proof_git = git_state.clone();
                record.attempts = record.attempts.saturating_add(1);
                if *stage == ProofStage::Red || *exit_code != 0 {
                    record.failed_proofs = record.failed_proofs.saturating_add(1);
                    record.last_failed_proof_seq = Some(event.seq);
                }
                record.last_updated_seq = event.seq;
                if *exit_code != 0 {
                    record.last_error = Some(format!("proof `{cmd}` failed (exit {exit_code})"));
                } else {
                    record.last_error = None;
                }
                // CRITICAL-1: Any proof executed after AUDITED invalidates the prior audit pass.
                if record.phase == Some(TaskPhase::Audited) {
                    record.phase = Some(TaskPhase::SpecLocked);
                    record.implemented_seq = None;
                    record.implemented_proof_seq = None;
                }
            }
            EventDetail::StateUpdate {
                task,
                status,
                evidence,
                note,
                artifacts,
                spec_path,
                context_files,
                depends_on,
                claim,
                task_class,
                step_contract,
                phase,
                audit_verdict,
                spec_approval_seq: _,
            } => {
                let record = self
                    .tasks
                    .entry(task.clone())
                    .or_insert_with(default_task_record);
                record.status = *status;
                record.last_updated_seq = event.seq;
                if let Some(cls) = task_class {
                    record.task_class = *cls;
                }
                if let Some(enabled) = step_contract {
                    record.step_contract_enabled = *enabled;
                }
                if *status == TaskStatus::Completed {
                    record.completion_evidence = evidence.clone();
                } else if *status == TaskStatus::Cancelled {
                    record.completion_evidence = None;
                }
                if *status == TaskStatus::Failed && note.is_some() {
                    record.last_error = note.clone();
                }
                if !artifacts.is_empty() {
                    record_implementer_provenance(record, &event.actor, event.model_id.as_deref());
                }
                for artifact in artifacts {
                    push_unique_bounded_file(&mut record.modified_files, artifact);
                }
                if let Some(sp) = spec_path {
                    record.spec_path = Some(sp.clone());
                }
                for cf in context_files {
                    push_unique_bounded(&mut record.context_files, cf, MAX_TASK_CONTEXT_FILES);
                }
                for dep in depends_on {
                    push_unique_bounded(&mut record.depends_on, dep, MAX_TASK_DEPENDS_ON);
                }
                if let Some(action) = claim {
                    match action {
                        TaskClaimAction::Claim => {
                            if record.phase == Some(TaskPhase::SpecLocked)
                                || (!record.step_contract_enabled && record.phase.is_none())
                            {
                                record_implementer_provenance(
                                    record,
                                    &event.actor,
                                    event.model_id.as_deref(),
                                );
                            }
                            record.claim = Some(TaskClaim {
                                actor: event.actor.clone(),
                                session_id: event.session.clone(),
                                claimed_seq: event.seq,
                            });
                        }
                        TaskClaimAction::Release => {
                            record.claim = None;
                        }
                        TaskClaimAction::Reclaim { reason } => {
                            if record.phase == Some(TaskPhase::SpecLocked)
                                || (!record.step_contract_enabled && record.phase.is_none())
                            {
                                record_implementer_provenance(
                                    record,
                                    &event.actor,
                                    event.model_id.as_deref(),
                                );
                            }
                            let from_actor = record
                                .claim
                                .as_ref()
                                .map(|c| c.actor.clone())
                                .unwrap_or_else(|| "(unclaimed)".to_owned());
                            record.claim = Some(TaskClaim {
                                actor: event.actor.clone(),
                                session_id: event.session.clone(),
                                claimed_seq: event.seq,
                            });
                            record.last_reclaim = Some(TaskReclaimRecord {
                                seq: event.seq,
                                from_actor,
                                to_actor: event.actor.clone(),
                                reason: reason.clone(),
                            });
                        }
                    }
                }
                if let Some(next_phase) = phase {
                    match next_phase {
                        TaskPhase::SpecLocked => {
                            record.phase = Some(TaskPhase::SpecLocked);
                            record.claim = None;
                            push_lineage_bounded(
                                record,
                                PhaseLineageEntry {
                                    seq: event.seq,
                                    actor: event.actor.clone(),
                                    model_id: event.model_id.clone(),
                                    role: event.role,
                                    kind: LineageEventKind::SpecLocked,
                                    round: None,
                                },
                            );
                        }
                        TaskPhase::Implemented => {
                            record.phase = Some(TaskPhase::Implemented);
                            record.implemented_seq = Some(event.seq);
                            record.implemented_proof_seq = record.latest_proof_seq;
                            record.implemented_actor = Some(event.actor.clone());
                            record.implemented_model = event.model_id.clone();
                            record.claim = None;
                            record_implementer_provenance(
                                record,
                                &event.actor,
                                event.model_id.as_deref(),
                            );
                            push_lineage_bounded(
                                record,
                                PhaseLineageEntry {
                                    seq: event.seq,
                                    actor: event.actor.clone(),
                                    model_id: event.model_id.clone(),
                                    role: event.role,
                                    kind: LineageEventKind::Implemented,
                                    round: None,
                                },
                            );
                        }
                        TaskPhase::Audited => {
                            record.phase = Some(TaskPhase::Audited);
                        }
                    }
                }
                if let Some(verdict) = audit_verdict {
                    match verdict.outcome {
                        AuditVerdictOutcome::Pass => {
                            record.phase = Some(TaskPhase::Audited);
                            record.latest_audit_verdict = Some(RecordedAuditVerdict {
                                seq: event.seq,
                                round: record.total_audit_rounds,
                                actor: event.actor.clone(),
                                model_id: event.model_id.clone(),
                                outcome: AuditVerdictOutcome::Pass,
                                summary: verdict.summary.clone(),
                            });
                            push_lineage_bounded(
                                record,
                                PhaseLineageEntry {
                                    seq: event.seq,
                                    actor: event.actor.clone(),
                                    model_id: event.model_id.clone(),
                                    role: event.role,
                                    kind: LineageEventKind::AuditPass,
                                    round: Some(record.total_audit_rounds),
                                },
                            );
                        }
                        AuditVerdictOutcome::NeedsRemediation => {
                            record.audit_round_in_window =
                                record.audit_round_in_window.saturating_add(1);
                            record.total_audit_rounds = record.total_audit_rounds.saturating_add(1);
                            record.last_remediation_seq = Some(event.seq);
                            record.phase = Some(TaskPhase::SpecLocked);
                            record.latest_audit_verdict = Some(RecordedAuditVerdict {
                                seq: event.seq,
                                round: record.total_audit_rounds,
                                actor: event.actor.clone(),
                                model_id: event.model_id.clone(),
                                outcome: AuditVerdictOutcome::NeedsRemediation,
                                summary: verdict.summary.clone(),
                            });
                            push_lineage_bounded(
                                record,
                                PhaseLineageEntry {
                                    seq: event.seq,
                                    actor: event.actor.clone(),
                                    model_id: event.model_id.clone(),
                                    role: event.role,
                                    kind: LineageEventKind::AuditNeedsRemediation,
                                    round: Some(record.total_audit_rounds),
                                },
                            );
                        }
                    }
                }
                if *status == TaskStatus::Completed {
                    push_lineage_bounded(
                        record,
                        PhaseLineageEntry {
                            seq: event.seq,
                            actor: event.actor.clone(),
                            model_id: event.model_id.clone(),
                            role: event.role,
                            kind: LineageEventKind::Completed,
                            round: None,
                        },
                    );
                }
                if matches!(status, TaskStatus::Completed | TaskStatus::Cancelled) {
                    record.claim = None;
                }
                let consumes_autonomous_grant = *phase == Some(TaskPhase::SpecLocked)
                    || (record.task_class == TaskClass::Chore
                        && !record.step_contract_enabled
                        && *status != TaskStatus::Cancelled);
                if consumes_autonomous_grant
                    && let Some(grant) = &mut self.autonomous_grant
                    && !grant.consumed_tasks.iter().any(|t| t == task)
                    && grant.consumed_tasks.len() < MAX_AUTONOMOUS_MAX_TASKS as usize
                {
                    grant.consumed_tasks.push(task.clone());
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
                self.pending_gates.insert(
                    request_id.clone(),
                    PendingHumanGate {
                        request_id: request_id.clone(),
                        task: task.clone(),
                        intent: *intent,
                        question: question.clone(),
                        options: options.clone(),
                        blocking: *blocking,
                        requested_seq: event.seq,
                    },
                );
                if *blocking {
                    let record = self
                        .tasks
                        .entry(task.clone())
                        .or_insert_with(default_task_record);
                    if !matches!(record.status, TaskStatus::Completed | TaskStatus::Cancelled) {
                        record.status = TaskStatus::Blocked;
                    }
                    if event.actor == VERIFIER_ACTOR
                        && *intent == A2HIntent::Escalate
                        && request_id.starts_with(CIRCUIT_BREAKER_GATE_PREFIX)
                    {
                        record.circuit_breaker_gate_id = Some(request_id.clone());
                        push_lineage_bounded(
                            record,
                            PhaseLineageEntry {
                                seq: event.seq,
                                actor: event.actor.clone(),
                                model_id: event.model_id.clone(),
                                role: event.role,
                                kind: LineageEventKind::CircuitBreakerEscalated,
                                round: Some(record.total_audit_rounds),
                            },
                        );
                    }
                    record.last_updated_seq = event.seq;
                }
            }
            EventDetail::HumanDecision {
                request_id,
                task,
                decision,
                authority_tier,
                session_id,
                supersedes_seq,
                is_proof_waiver,
                autonomous_grant_tasks,
                orchestration_mode,
                ..
            } => {
                self.decisions.insert(
                    event.seq,
                    RecordedDecision {
                        seq: event.seq,
                        request_id: request_id.clone(),
                        task: task.clone(),
                        authority_tier: *authority_tier,
                        session_id: session_id.clone(),
                        is_proof_waiver: *is_proof_waiver,
                        superseded_by: None,
                        summary: truncate_utf8_summary(decision, MAX_DECISION_SUMMARY_BYTES),
                        autonomous_grant_tasks: *autonomous_grant_tasks,
                        orchestration_mode: *orchestration_mode,
                    },
                );
                if let Some(sup_seq) = supersedes_seq {
                    if let Some(prior) = self.decisions.get_mut(sup_seq) {
                        prior.superseded_by = Some(event.seq);
                    }
                    if self
                        .autonomous_grant
                        .as_ref()
                        .is_some_and(|grant| grant.decision_seq == *sup_seq)
                    {
                        self.autonomous_grant = None;
                    }
                }
                if let Some(grant_tasks) = autonomous_grant_tasks
                    && *authority_tier == AuthorityTier::HumanCli
                {
                    self.autonomous_grant = Some(AutonomousRunGrant {
                        decision_seq: event.seq,
                        actor: event.actor.clone(),
                        max_tasks: *grant_tasks,
                        consumed_tasks: Vec::new(),
                    });
                }
                if let Some(req_id) = request_id {
                    let can_clear = self.pending_gates.get(req_id).is_some_and(|gate| {
                        !gate.blocking || *authority_tier == AuthorityTier::HumanCli
                    });
                    if can_clear && let Some(cleared) = self.pending_gates.remove(req_id) {
                        let still_blocked = self
                            .pending_gates
                            .values()
                            .any(|g| g.blocking && g.task == cleared.task);
                        if let Some(record) = self.tasks.get_mut(&cleared.task) {
                            let cleared_cb = record.circuit_breaker_gate_id.as_deref()
                                == Some(cleared.request_id.as_str());
                            if cleared_cb && *authority_tier == AuthorityTier::HumanCli {
                                record.circuit_breaker_gate_id = None;
                                record.audit_round_in_window = 0;
                                record.phase = Some(TaskPhase::SpecLocked);
                                push_lineage_bounded(
                                    record,
                                    PhaseLineageEntry {
                                        seq: event.seq,
                                        actor: event.actor.clone(),
                                        model_id: event.model_id.clone(),
                                        role: event.role,
                                        kind: LineageEventKind::CircuitBreakerReset,
                                        round: Some(record.total_audit_rounds),
                                    },
                                );
                            }
                            if !still_blocked && record.status == TaskStatus::Blocked {
                                record.status = TaskStatus::InProgress;
                                record.last_updated_seq = event.seq;
                            }
                        }
                    }
                }
            }
            EventDetail::Rationale {
                task: Some(task),
                decision,
                ..
            } => {
                let record = self
                    .tasks
                    .entry(task.clone())
                    .or_insert_with(default_task_record);
                record.latest_rationale_seq = Some(event.seq);
                record.latest_rationale_summary =
                    truncate_utf8_summary(decision, MAX_DECISION_SUMMARY_BYTES);
                record.last_updated_seq = event.seq;
            }
            EventDetail::FileDiff {
                task: Some(task),
                path,
                paths,
                ..
            } => {
                let record = self
                    .tasks
                    .entry(task.clone())
                    .or_insert_with(default_task_record);
                record_implementer_provenance(record, &event.actor, event.model_id.as_deref());
                if !paths.is_empty() {
                    for entry in paths {
                        let trimmed = entry.trim();
                        if !trimmed.is_empty() {
                            push_unique_bounded_file(&mut record.modified_files, trimmed);
                        }
                    }
                } else {
                    for segment in path.split(',') {
                        let trimmed = segment.trim();
                        if !trimmed.is_empty() {
                            push_unique_bounded_file(&mut record.modified_files, trimmed);
                        }
                    }
                }
                // CRITICAL-1: Any file_diff logged after AUDITED invalidates the prior audit pass.
                if record.phase == Some(TaskPhase::Audited) {
                    record.phase = Some(TaskPhase::SpecLocked);
                    record.implemented_seq = None;
                    record.implemented_proof_seq = None;
                }
                record.last_updated_seq = event.seq;
            }
            EventDetail::Rationale { task: None, .. }
            | EventDetail::ToolCall { .. }
            | EventDetail::FileDiff { task: None, .. }
            | EventDetail::SecurityAudit { .. } => {}
        }
    }
}
