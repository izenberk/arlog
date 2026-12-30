use crate::core::domain::{
    A2HIntent, AuthorityTier, CompletionEvidence, Event, EventDetail, HumanDecisionInput,
    HumanRequestInput, MAX_EVENT_BYTES, MAX_HUMAN_OPTIONS, SecurityViolation, TaskClaimAction,
    TaskStatus, VERIFIER_ACTOR, validate_actor_input, validate_branch_name, validate_identifier,
    validate_model_id,
};
use crate::core::ports::{
    Clock, EnvironmentProvider, EventSigner, Hasher, LedgerStore, LedgerWriteTx, ProofRunner,
    Redactor, SignatureVerifier, WorkspaceStateProvider,
};
use crate::core::services::{DEFAULT_GOAL_ACTOR, MAX_RAW_INPUT_BYTES, sanitize_env_fingerprint};
use crate::error::ArlogError;

use super::CommandService;
use super::completion::{
    ClaimPolicyFailure, CompletionCheckContext, enforce_task_claim_policy, ensure_no_blocking_gate,
    ensure_no_branch_blocking_gate, validate_completion_evidence,
};
use super::validation::{
    ZeroizeDetailGuard, clamp_post_redaction_bounds, load_unhalted_state, raw_detail_bytes,
    validate_appendable_payload,
};

impl<S, C, R, H, V, W, A, E, SV> CommandService<S, C, R, H, V, W, A, E, SV>
where
    S: LedgerStore,
    C: Clock,
    R: Redactor,
    H: Hasher,
    V: ProofRunner,
    W: WorkspaceStateProvider,
    A: EventSigner,
    E: EnvironmentProvider,
    SV: SignatureVerifier,
{
    pub(super) fn clear_goal_impl(&self, branch: &str) -> Result<Event, ArlogError> {
        self.signer.check_ready()?;
        validate_branch_name(branch)?;
        self.store.with_write_tx(branch, |tx| {
            let mut state = load_unhalted_state(tx)?;
            self.sign_and_persist(
                tx,
                &mut state,
                DEFAULT_GOAL_ACTOR,
                None,
                EventDetail::Intent {
                    goal: String::new(),
                    cleared: true,
                },
                "clear_goal",
            )
        })
    }

    pub(super) fn append_event_impl(
        &self,
        branch: &str,
        actor: &str,
        model_id: Option<&str>,
        caller_tier: AuthorityTier,
        payload: EventDetail,
    ) -> Result<Event, ArlogError> {
        let mut guard = ZeroizeDetailGuard::new(payload);
        self.signer.check_ready()?;
        validate_branch_name(branch)?;
        validate_actor_input(actor)?;
        if let Some(m) = model_id {
            validate_model_id(m)?;
        }

        let needs_git_freshness = actor != VERIFIER_ACTOR
            && guard
                .as_ref()
                .is_some_and(|detail| raw_detail_bytes(detail) <= MAX_RAW_INPUT_BYTES)
            && matches!(
                guard.as_ref(),
                Some(EventDetail::StateUpdate {
                    status: TaskStatus::Completed,
                    evidence: Some(
                        CompletionEvidence::Proof { .. } | CompletionEvidence::ProofSet { .. }
                    ),
                    ..
                })
            );
        let current_env = if needs_git_freshness && self.require_local_env_proof {
            let pre_state = self.store.load_state(branch)?;
            if pre_state.halted {
                return Err(ArlogError::BranchHalted {
                    branch: branch.to_owned(),
                    reason: pre_state
                        .halt_reason
                        .unwrap_or_else(|| "branch is halted".to_owned()),
                });
            }
            let mut fp = self.env_provider.capture_environment_fresh();
            if let Some(ref mut f) = fp {
                sanitize_env_fingerprint(f, &self.redactor);
                f.validate()?;
            }
            fp
        } else {
            None
        };

        self.store.with_write_tx(branch, |tx| {
            let mut state = load_unhalted_state(tx)?;

            if actor == VERIFIER_ACTOR {
                return self.record_sae_violation(
                    tx,
                    &mut state,
                    SecurityViolation::UnauthorizedHardGate,
                    "append_event",
                    "external caller attempted to impersonate arlog-verifier",
                    ArlogError::VerifierImpersonation {
                        actor: actor.to_owned(),
                    },
                );
            }

            let detail = guard.as_mut().ok_or(ArlogError::InvalidInput {
                field: "payload",
                reason: "missing event payload",
            })?;

            if matches!(
                detail,
                EventDetail::Proof { .. }
                    | EventDetail::SecurityAudit { .. }
                    | EventDetail::HumanRequest { .. }
                    | EventDetail::HumanDecision { .. }
            ) {
                return self.record_sae_violation(
                    tx,
                    &mut state,
                    SecurityViolation::UnauthorizedHardGate,
                    "append_event",
                    "privileged event variant rejected via generic append_event",
                    ArlogError::InvalidInput {
                        field: "payload",
                        reason: "privileged event variants must use dedicated commands",
                    },
                );
            }

            if matches!(detail, EventDetail::Intent { .. }) && caller_tier != AuthorityTier::HumanCli
            {
                return self.record_sae_violation(
                    tx,
                    &mut state,
                    SecurityViolation::UnauthorizedHardGate,
                    "append_event:intent",
                    "Tier 1 caller attempted to mutate branch goal via append_event",
                    ArlogError::UnauthorizedAuthority {
                        required: AuthorityTier::HumanCli,
                        actual: caller_tier,
                    },
                );
            }

            let raw_bytes = raw_detail_bytes(detail);
            if raw_bytes > MAX_RAW_INPUT_BYTES {
                let reason = format!(
                    "raw input size {raw_bytes} bytes exceeds pre-redaction ceiling of {MAX_RAW_INPUT_BYTES} bytes"
                );
                return self.record_sae_violation(
                    tx,
                    &mut state,
                    SecurityViolation::PayloadLimitExceeded,
                    "append_event",
                    &reason,
                    ArlogError::PayloadLimitExceeded {
                        size_bytes: raw_bytes,
                        max_bytes: MAX_EVENT_BYTES,
                    },
                );
            }

            validate_appendable_payload(detail)?;

            if let Err(violation) = enforce_task_claim_policy(
                &state,
                actor,
                self.signer.machine_id(),
                caller_tier,
                detail,
            ) {
                return match violation {
                    ClaimPolicyFailure::Direct(err) => Err(err),
                    ClaimPolicyFailure::SecurityAudit {
                        action,
                        reason,
                        err,
                    } => self.record_sae_violation(
                        tx,
                        &mut state,
                        SecurityViolation::TaskClaimViolation,
                        action,
                        &reason,
                        err,
                    ),
                };
            }

            if let EventDetail::StateUpdate {
                task,
                status,
                evidence,
                ..
            } = detail
            {
                if matches!(
                    status,
                    TaskStatus::Completed
                        | TaskStatus::InProgress
                        | TaskStatus::Pending
                        | TaskStatus::Cancelled
                        | TaskStatus::Failed
                ) {
                    ensure_no_blocking_gate(&state, task)?;
                }
                if *status == TaskStatus::Completed
                    && !matches!(evidence, Some(CompletionEvidence::HumanWaiver { .. }))
                {
                    ensure_no_branch_blocking_gate(&state)?;
                }
            }

            if let EventDetail::StateUpdate {
                task,
                status: TaskStatus::Completed,
                evidence: Some(ev),
                ..
            } = detail
            {
                let current_workspace_state = if matches!(
                    ev,
                    CompletionEvidence::Proof { .. } | CompletionEvidence::ProofSet { .. }
                ) {
                    Some(self.workspace_state.capture_workspace_state()?)
                } else {
                    None
                };
                let registry = tx.load_machine_registry()?;
                let check_ctx = CompletionCheckContext {
                    current_workspace_state: current_workspace_state.as_ref(),
                    current_env: current_env.as_ref(),
                    local_machine_id: self.signer.machine_id(),
                    require_local_env_proof: self.require_local_env_proof,
                    require_git_binding: self.require_git_binding,
                    allow_cross_task_proof_reuse: self.allow_cross_task_proof_reuse,
                    hasher: &self.hasher,
                    sig_verifier: &self.sig_verifier,
                    registry: registry.as_ref(),
                    required_completion_suite: self.required_completion_suite.as_ref(),
                };
                validate_completion_evidence(tx, &state, task, ev, &check_ctx)?;
            }

            self.redactor.sanitize_payload(detail);
            clamp_post_redaction_bounds(detail);
            let sanitized_detail = guard.take().ok_or(ArlogError::InvalidInput {
                field: "payload",
                reason: "missing event payload",
            })?;

            self.sign_and_persist(
                tx,
                &mut state,
                actor,
                model_id,
                sanitized_detail,
                "append_event",
            )
        })
    }

    pub(super) fn manage_task_claim_impl(
        &self,
        branch: &str,
        actor: &str,
        caller_tier: AuthorityTier,
        task: &str,
        action: TaskClaimAction,
    ) -> Result<Event, ArlogError> {
        let mut action_guard = ZeroizeDetailGuard::new(EventDetail::StateUpdate {
            task: task.to_owned(),
            status: TaskStatus::InProgress,
            evidence: None,
            note: None,
            artifacts: Vec::new(),
            spec_path: None,
            context_files: Vec::new(),
            depends_on: Vec::new(),
            claim: Some(action),
        });

        self.signer.check_ready()?;
        validate_branch_name(branch)?;
        validate_actor_input(actor)?;
        validate_identifier("task", task)?;

        let raw_bytes = action_guard.as_ref().map_or(0, raw_detail_bytes);
        if raw_bytes > MAX_RAW_INPUT_BYTES {
            return self.reject_oversized_raw_input(branch, raw_bytes, "manage_task_claim");
        }

        self.store.with_write_tx(branch, |tx| {
            let mut state = load_unhalted_state(tx)?;

            if actor == VERIFIER_ACTOR {
                return self.record_sae_violation(
                    tx,
                    &mut state,
                    SecurityViolation::UnauthorizedHardGate,
                    "manage_task_claim",
                    "external caller attempted to impersonate arlog-verifier",
                    ArlogError::VerifierImpersonation {
                        actor: actor.to_owned(),
                    },
                );
            }

            let detail = action_guard.as_mut().ok_or(ArlogError::InvalidInput {
                field: "claim",
                reason: "missing claim payload",
            })?;

            if let EventDetail::StateUpdate {
                status,
                claim: Some(claim_action),
                ..
            } = detail
            {
                let existing = state.tasks.get(task);
                match claim_action {
                    TaskClaimAction::Release => {
                        let rec = existing.ok_or_else(|| ArlogError::TaskNotFound {
                            task: task.to_owned(),
                        })?;
                        if matches!(rec.status, TaskStatus::Completed | TaskStatus::Cancelled) {
                            return Err(ArlogError::InvalidInput {
                                field: "claim",
                                reason: "cannot release a terminal (COMPLETED/CANCELLED) task",
                            });
                        }
                        if rec.claim.is_none() {
                            return Err(ArlogError::InvalidInput {
                                field: "claim",
                                reason: "task has no active claim to release",
                            });
                        }
                        *status = rec.status;
                    }
                    TaskClaimAction::Claim | TaskClaimAction::Reclaim { .. } => {
                        if let Some(rec) = existing {
                            if matches!(rec.status, TaskStatus::Completed | TaskStatus::Cancelled) {
                                return Err(ArlogError::InvalidInput {
                                    field: "claim",
                                    reason: "cannot claim or reclaim a terminal (COMPLETED/CANCELLED) task",
                                });
                            }
                            *status = if rec.status == TaskStatus::Blocked {
                                TaskStatus::Blocked
                            } else {
                                TaskStatus::InProgress
                            };
                        } else {
                            *status = TaskStatus::InProgress;
                        }
                    }
                }
            }

            validate_appendable_payload(detail)?;

            if let Err(violation) = enforce_task_claim_policy(
                &state,
                actor,
                self.signer.machine_id(),
                caller_tier,
                detail,
            ) {
                return match violation {
                    ClaimPolicyFailure::Direct(err) => Err(err),
                    ClaimPolicyFailure::SecurityAudit {
                        action,
                        reason,
                        err,
                    } => self.record_sae_violation(
                        tx,
                        &mut state,
                        SecurityViolation::TaskClaimViolation,
                        action,
                        &reason,
                        err,
                    ),
                };
            }

            self.redactor.sanitize_payload(detail);
            clamp_post_redaction_bounds(detail);
            let sanitized_detail = action_guard.take().ok_or(ArlogError::InvalidInput {
                field: "claim",
                reason: "missing claim payload",
            })?;

            self.sign_and_persist(
                tx,
                &mut state,
                actor,
                None,
                sanitized_detail,
                "manage_task_claim",
            )
        })
    }

    pub(super) fn request_human_impl(
        &self,
        branch: &str,
        actor: &str,
        model_id: Option<&str>,
        req: HumanRequestInput,
    ) -> Result<Event, ArlogError> {
        self.signer.check_ready()?;
        validate_branch_name(branch)?;
        validate_actor_input(actor)?;
        if let Some(m) = model_id {
            validate_model_id(m)?;
        }
        validate_identifier("request_id", &req.request_id)?;
        validate_identifier("task", &req.task)?;
        if req.options.len() > MAX_HUMAN_OPTIONS {
            return Err(ArlogError::InvalidInput {
                field: "options",
                reason: "exceeds maximum of 16 options",
            });
        }
        if matches!(req.intent, A2HIntent::Authorize | A2HIntent::Escalate) && !req.blocking {
            return Err(ArlogError::InvalidInput {
                field: "blocking",
                reason: "AUTHORIZE and ESCALATE requests must be blocking",
            });
        }
        let raw_bytes = req
            .options
            .iter()
            .fold(req.question.len(), |acc, o| acc.saturating_add(o.len()));
        if raw_bytes > MAX_RAW_INPUT_BYTES {
            drop(req);
            return self.reject_oversized_raw_input(branch, raw_bytes, "request_human");
        }
        if req.question.trim().is_empty() {
            return Err(ArlogError::InvalidInput {
                field: "question",
                reason: "must not be empty",
            });
        }
        for opt in &req.options {
            if opt.trim().is_empty() {
                return Err(ArlogError::InvalidInput {
                    field: "options",
                    reason: "option must not be empty",
                });
            }
        }

        let clean_question = self.redactor.sanitize_text(req.question);
        let mut clean_options = Vec::with_capacity(req.options.len());
        for opt in req.options {
            clean_options.push(self.redactor.sanitize_text(opt));
        }

        self.store.with_write_tx(branch, |tx| {
            let mut state = load_unhalted_state(tx)?;

            if actor == VERIFIER_ACTOR {
                return self.record_sae_violation(
                    tx,
                    &mut state,
                    SecurityViolation::UnauthorizedHardGate,
                    "request_human",
                    "external caller attempted to impersonate arlog-verifier",
                    ArlogError::VerifierImpersonation {
                        actor: actor.to_owned(),
                    },
                );
            }

            if state.pending_gates.contains_key(&req.request_id) {
                return Err(ArlogError::InvalidInput {
                    field: "request_id",
                    reason: "a pending human gate with this request_id already exists",
                });
            }

            if let Some(holder_actor) = state
                .tasks
                .get(&req.task)
                .and_then(|r| r.claim.as_ref())
                .filter(|h| !h.is_held_by(actor, self.signer.machine_id()))
                .map(|h| h.display_holder())
            {
                let reason = format!(
                    "actor `{actor}` attempted request_human on claimed task `{}` held by `{holder_actor}`",
                    req.task
                );
                return self.record_sae_violation(
                    tx,
                    &mut state,
                    SecurityViolation::TaskClaimViolation,
                    "request_human",
                    &reason,
                    ArlogError::UnauthorizedTaskMutation {
                        task: req.task,
                        holder: holder_actor,
                        attempted_actor: actor.to_owned(),
                    },
                );
            }

            let detail = EventDetail::HumanRequest {
                request_id: req.request_id,
                task: req.task,
                intent: req.intent,
                question: clean_question,
                options: clean_options,
                blocking: req.blocking,
            };
            self.sign_and_persist(
                tx,
                &mut state,
                actor,
                model_id,
                detail,
                "request_human",
            )
        })
    }

    pub(super) fn record_human_decision_impl(
        &self,
        branch: &str,
        actor: &str,
        model_id: Option<&str>,
        dec: HumanDecisionInput,
    ) -> Result<Event, ArlogError> {
        self.signer.check_ready()?;
        validate_branch_name(branch)?;
        validate_actor_input(actor)?;
        if let Some(m) = model_id {
            validate_model_id(m)?;
        }
        if let Some(req_id) = &dec.request_id {
            validate_identifier("request_id", req_id)?;
        }
        if let Some(task_name) = &dec.task {
            validate_identifier("task", task_name)?;
        }
        let raw_bytes = dec.decision.len().saturating_add(dec.rationale.len());
        if raw_bytes > MAX_RAW_INPUT_BYTES {
            drop(dec);
            return self.reject_oversized_raw_input(branch, raw_bytes, "record_human_decision");
        }
        if dec.decision.trim().is_empty() {
            return Err(ArlogError::InvalidInput {
                field: "decision",
                reason: "must not be empty",
            });
        }
        if dec.rationale.trim().is_empty() {
            return Err(ArlogError::InvalidInput {
                field: "rationale",
                reason: "must not be empty",
            });
        }
        if dec.waiver_kind.is_some() && !dec.is_proof_waiver {
            return Err(ArlogError::InvalidInput {
                field: "waiver_kind",
                reason: "waiver_kind requires is_proof_waiver to be true",
            });
        }
        if dec.is_proof_waiver && dec.task.is_none() {
            return Err(ArlogError::InvalidInput {
                field: "task",
                reason: "proof waiver must specify a target task",
            });
        }

        let clean_decision = self.redactor.sanitize_text(dec.decision);
        let clean_rationale = self.redactor.sanitize_text(dec.rationale);

        self.store.with_write_tx(branch, |tx| {
            let mut state = load_unhalted_state(tx)?;

            if actor == VERIFIER_ACTOR {
                return self.record_sae_violation(
                    tx,
                    &mut state,
                    SecurityViolation::UnauthorizedHardGate,
                    "record_human_decision",
                    "external caller attempted to impersonate arlog-verifier",
                    ArlogError::VerifierImpersonation {
                        actor: actor.to_owned(),
                    },
                );
            }

            if dec.authority_tier != AuthorityTier::HumanCli {
                let conflict = dec
                    .task
                    .as_deref()
                    .or_else(|| {
                        dec.request_id
                            .as_deref()
                            .and_then(|rid| state.pending_gates.get(rid))
                            .map(|g| g.task.as_str())
                    })
                    .and_then(|task_name| {
                        state
                            .tasks
                            .get(task_name)
                            .and_then(|r| r.claim.as_ref())
                            .filter(|h| !h.is_held_by(actor, self.signer.machine_id()))
                            .map(|h| (task_name.to_owned(), h.display_holder()))
                    });
                if let Some((task_name, holder_actor)) = conflict {
                    let reason = format!(
                        "actor `{actor}` attempted record_human_decision on claimed task `{task_name}` held by `{holder_actor}`"
                    );
                    return self.record_sae_violation(
                        tx,
                        &mut state,
                        SecurityViolation::TaskClaimViolation,
                        "record_human_decision",
                        &reason,
                        ArlogError::UnauthorizedTaskMutation {
                            task: task_name,
                            holder: holder_actor,
                            attempted_actor: actor.to_owned(),
                        },
                    );
                }
            }

            if dec.is_proof_waiver && dec.authority_tier != AuthorityTier::HumanCli {
                return self.record_sae_violation(
                    tx,
                    &mut state,
                    SecurityViolation::UnauthorizedHardGate,
                    "record_human_decision:waiver",
                    "Tier 1 agent attempted to issue a proof waiver",
                    ArlogError::UnauthorizedAuthority {
                        required: AuthorityTier::HumanCli,
                        actual: dec.authority_tier,
                    },
                );
            }

            if let Some(sup_seq) = dec.supersedes_seq {
                if dec.authority_tier != AuthorityTier::HumanCli {
                    return self.record_sae_violation(
                        tx,
                        &mut state,
                        SecurityViolation::HumanDecisionOverrideAttempt,
                        "record_human_decision:supersede",
                        "Tier 1 agent attempted to supersede a prior decision",
                        ArlogError::UnauthorizedAuthority {
                            required: AuthorityTier::HumanCli,
                            actual: dec.authority_tier,
                        },
                    );
                }
                if sup_seq == 0 {
                    return Err(ArlogError::InvalidInput {
                        field: "supersedes_seq",
                        reason: "must be >= 1",
                    });
                }
                let prior =
                    state
                        .decisions
                        .get(&sup_seq)
                        .ok_or_else(|| ArlogError::EventNotFound {
                            branch: branch.to_owned(),
                            seq: sup_seq,
                        })?;
                if prior.superseded_by.is_some() {
                    return Err(ArlogError::InvalidInput {
                        field: "supersedes_seq",
                        reason: "target decision has already been superseded",
                    });
                }
            }

            if let Some(req_id) = &dec.request_id {
                let gate = state
                    .pending_gates
                    .get(req_id)
                    .ok_or(ArlogError::InvalidInput {
                        field: "request_id",
                        reason: "no active pending human gate matches request_id",
                    })?;
                if gate.blocking && dec.authority_tier != AuthorityTier::HumanCli {
                    return self.record_sae_violation(
                        tx,
                        &mut state,
                        SecurityViolation::UnauthorizedHardGate,
                        &format!("record_human_decision:{req_id}"),
                        "Tier 1 agent attempted to resolve a blocking hard gate",
                        ArlogError::UnauthorizedAuthority {
                            required: AuthorityTier::HumanCli,
                            actual: dec.authority_tier,
                        },
                    );
                }
                if let Some(dec_task) = &dec.task
                    && dec_task != &gate.task
                {
                    return Err(ArlogError::InvalidInput {
                        field: "task",
                        reason: "decision task must match target pending gate task",
                    });
                }
            }

            let detail = EventDetail::HumanDecision {
                request_id: dec.request_id,
                task: dec.task,
                decision: clean_decision,
                rationale: clean_rationale,
                authority_tier: dec.authority_tier,
                session_id: tx.session_id().to_owned(),
                supersedes_seq: dec.supersedes_seq,
                is_proof_waiver: dec.is_proof_waiver,
                waiver_kind: dec.waiver_kind,
            };
            self.sign_and_persist(
                tx,
                &mut state,
                actor,
                model_id,
                detail,
                "record_human_decision",
            )
        })
    }
}
