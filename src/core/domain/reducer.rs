use crate::core::domain::bounds::{
    MAX_DECISION_SUMMARY_BYTES, MAX_TASK_CONTEXT_FILES, MAX_TASK_DEPENDS_ON,
    MAX_TASK_MODIFIED_FILES, truncate_utf8_summary,
};
use crate::core::domain::event::{
    A2HIntent, AuthorityTier, Event, EventDetail, ProofStage, TaskClaimAction, TaskStatus,
};
use crate::core::domain::state::{
    PendingHumanGate, RecordedDecision, SessionState, TaskClaim, TaskReclaimRecord, TaskRecord,
};

fn push_unique_bounded(items: &mut Vec<String>, value: &str, max_len: usize) {
    if items.len() < max_len && !items.iter().any(|existing| existing == value) {
        items.push(value.to_owned());
    }
}

fn push_unique_bounded_file(files: &mut Vec<String>, path: &str) {
    push_unique_bounded(files, path, MAX_TASK_MODIFIED_FILES);
}

fn default_task_record() -> TaskRecord {
    TaskRecord {
        status: TaskStatus::InProgress,
        latest_proof_seq: None,
        latest_proof_stage: None,
        latest_proof_verified: false,
        latest_proof_git: None,
        latest_proof_env: None,
        latest_proof_machine_id: None,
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
                env_fingerprint,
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
                record.latest_proof_env = env_fingerprint.clone();
                record.latest_proof_machine_id = event.machine_id.clone();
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
            } => {
                let record = self
                    .tasks
                    .entry(task.clone())
                    .or_insert_with(default_task_record);
                record.status = *status;
                record.last_updated_seq = event.seq;
                if *status == TaskStatus::Completed {
                    record.completion_evidence = evidence.clone();
                } else if *status == TaskStatus::Cancelled {
                    record.completion_evidence = None;
                }
                if *status == TaskStatus::Failed && note.is_some() {
                    record.last_error = note.clone();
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
                            record.claim = Some(TaskClaim {
                                actor: event.actor.clone(),
                                session_id: event.session.clone(),
                                claimed_seq: event.seq,
                                machine_id: event.machine_id.clone(),
                            });
                        }
                        TaskClaimAction::Release => {
                            record.claim = None;
                        }
                        TaskClaimAction::Reclaim { reason } => {
                            let from_actor = record
                                .claim
                                .as_ref()
                                .map(TaskClaim::display_holder)
                                .unwrap_or_else(|| "(unclaimed)".to_owned());
                            record.claim = Some(TaskClaim {
                                actor: event.actor.clone(),
                                session_id: event.session.clone(),
                                claimed_seq: event.seq,
                                machine_id: event.machine_id.clone(),
                            });
                            let to_actor = match &event.machine_id {
                                Some(mid) => format!("{}@{mid}", event.actor),
                                None => event.actor.clone(),
                            };
                            record.last_reclaim = Some(TaskReclaimRecord {
                                seq: event.seq,
                                from_actor,
                                to_actor,
                                reason: reason.clone(),
                            });
                        }
                    }
                }
                if matches!(status, TaskStatus::Completed | TaskStatus::Cancelled) {
                    record.claim = None;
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
                if !(matches!(intent, A2HIntent::Inform) && !*blocking) {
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
                }
                if *blocking {
                    let record = self
                        .tasks
                        .entry(task.clone())
                        .or_insert_with(default_task_record);
                    if !matches!(record.status, TaskStatus::Completed | TaskStatus::Cancelled) {
                        record.status = TaskStatus::Blocked;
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
                waiver_kind,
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
                        waiver_kind: *waiver_kind,
                        superseded_by: None,
                        summary: truncate_utf8_summary(decision, MAX_DECISION_SUMMARY_BYTES),
                    },
                );
                if let Some(sup_seq) = supersedes_seq
                    && let Some(prior) = self.decisions.get_mut(sup_seq)
                {
                    prior.superseded_by = Some(event.seq);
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
                        if !still_blocked
                            && let Some(record) = self.tasks.get_mut(&cleared.task)
                            && record.status == TaskStatus::Blocked
                        {
                            record.status = TaskStatus::InProgress;
                            record.last_updated_seq = event.seq;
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
                record.last_updated_seq = event.seq;
            }
            EventDetail::Rationale { task: None, .. }
            | EventDetail::ToolCall { .. }
            | EventDetail::FileDiff { task: None, .. }
            | EventDetail::SecurityAudit { .. } => {}
        }
    }
}
