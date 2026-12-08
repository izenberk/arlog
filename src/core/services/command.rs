use zeroize::Zeroizing;

use crate::core::domain::{
    A2HIntent, AgentRole, AuditVerdict, AuditVerdictOutcome, AuthorityTier, BranchMeta,
    CIRCUIT_BREAKER_GATE_PREFIX, CompletionEvidence, DEFAULT_PROOF_TIMEOUT_SECS, Event,
    EventDetail, GitStateBinding, GovernancePolicy, HumanDecisionInput, HumanRequestInput,
    MAX_ACTIVE_CLAIMS_PER_BRANCH, MAX_ARTIFACT_PATH_BYTES, MAX_AUDIT_VERDICT_SUMMARY_BYTES,
    MAX_EVENT_BYTES, MAX_HUMAN_OPTIONS, MAX_PROOF_OUTPUT_BYTES, MAX_PROOF_SUITE_STEPS,
    MAX_PROOF_TIMEOUT_SECS, MAX_RECLAIM_REASON_BYTES, OrchestrationMode, ProofStage,
    ProofSuiteRunResult, ProofSuiteStep, SCHEMA_VERSION_V1, SaeDecision, SecurityViolation,
    SessionState, TaskClaimAction, TaskPhase, TaskStatus, VERIFIER_ACTOR, validate_actor_input,
    validate_autonomous_max_tasks, validate_branch_name, validate_identifier,
    validate_max_audit_rounds, validate_model_id,
};
use crate::core::ports::{
    Clock, CommandPort, Hasher, LedgerStore, LedgerWriteTx, NoopWorkspaceStateProvider,
    ProofRunner, Redactor, WorkspaceStateProvider,
};
use crate::error::ArlogError;

use super::governance::{GovernanceFailure, circuit_breaker_request_id, enforce_step_contract};
use super::replay::replay_state_until;
use super::{
    DEFAULT_GOAL_ACTOR, MAX_AUDIT_ACTION_BYTES, MAX_AUDIT_REASON_BYTES,
    MAX_PROOF_CMD_DISPLAY_BYTES, MAX_RAW_INPUT_BYTES,
};

const REDACT_MARKER_PREFIX: &str = "[REDACTED:";

pub struct CommandService<S, C, R, H, V, W = NoopWorkspaceStateProvider> {
    store: S,
    clock: C,
    redactor: R,
    hasher: H,
    verifier: V,
    workspace_state: W,
    governance: GovernancePolicy,
}

impl<S, C, R, H, V> CommandService<S, C, R, H, V, NoopWorkspaceStateProvider>
where
    S: LedgerStore,
    C: Clock,
    R: Redactor,
    H: Hasher,
    V: ProofRunner,
{
    pub fn new(store: S, clock: C, redactor: R, hasher: H, verifier: V) -> Self {
        Self::with_workspace_state(
            store,
            clock,
            redactor,
            hasher,
            verifier,
            NoopWorkspaceStateProvider,
        )
    }
}

impl<S, C, R, H, V, W> CommandService<S, C, R, H, V, W>
where
    S: LedgerStore,
    C: Clock,
    R: Redactor,
    H: Hasher,
    V: ProofRunner,
    W: WorkspaceStateProvider,
{
    pub fn with_workspace_state(
        store: S,
        clock: C,
        redactor: R,
        hasher: H,
        verifier: V,
        workspace_state: W,
    ) -> Self {
        Self {
            store,
            clock,
            redactor,
            hasher,
            verifier,
            workspace_state,
            governance: GovernancePolicy::default(),
        }
    }

    pub fn with_governance(mut self, policy: GovernancePolicy) -> Self {
        self.governance = policy;
        self
    }

    pub fn governance_policy(&self) -> GovernancePolicy {
        self.governance
    }

    #[allow(clippy::too_many_arguments)]
    fn sign_and_persist<Tx: LedgerWriteTx>(
        &self,
        tx: &mut Tx,
        state: &mut SessionState,
        actor: &str,
        model_id: Option<&str>,
        role: Option<AgentRole>,
        detail: EventDetail,
        action_label: &str,
    ) -> Result<Event, ArlogError> {
        let next_seq = state
            .last_seq
            .checked_add(1)
            .ok_or_else(|| ArlogError::CorruptLedger {
                branch: state.branch.clone(),
                seq: Some(state.last_seq),
                reason: "sequence number overflow".to_owned(),
            })?;

        let mut event = Event {
            schema_version: SCHEMA_VERSION_V1,
            id: self.clock.new_ulid(),
            seq: next_seq,
            ts: self.clock.utc_rfc3339(),
            session: tx.session_id().to_owned(),
            branch: tx.branch().to_owned(),
            actor: actor.to_owned(),
            model_id: model_id.map(str::to_owned),
            role,
            prev_hash: state.last_hash.clone(),
            hash: String::new(),
            detail,
        };
        event.hash = self.hasher.compute_event_hash(&event)?;
        event.validate_envelope()?;

        let serialized =
            serde_json::to_vec(&event).map_err(|source| ArlogError::Serialization {
                context: "serialize event",
                source,
            })?;
        if serialized.len() > MAX_EVENT_BYTES {
            let size_bytes = serialized.len();
            let reason = format!(
                "serialized event size {size_bytes} bytes exceeds limit of {MAX_EVENT_BYTES} bytes"
            );
            return self.record_sae_violation(
                tx,
                state,
                SecurityViolation::PayloadLimitExceeded,
                action_label,
                &reason,
                ArlogError::PayloadLimitExceeded {
                    size_bytes,
                    max_bytes: MAX_EVENT_BYTES,
                },
            );
        }

        tx.append_event(&event, &serialized)?;
        state.apply_event(&event);
        tx.save_state(state)?;
        Ok(event)
    }

    fn record_sae_violation<Tx: LedgerWriteTx, T>(
        &self,
        tx: &mut Tx,
        state: &mut SessionState,
        violation: SecurityViolation,
        attempted_action: &str,
        reason: &str,
        domain_err: ArlogError,
    ) -> Result<T, ArlogError> {
        let decision = state
            .sae_windows
            .entry(violation)
            .or_default()
            .record_violation(self.clock.unix_secs());

        match decision {
            SaeDecision::Allow { flushed_suppressed } => {
                let clean_action = self.redact_and_bound(attempted_action, MAX_AUDIT_ACTION_BYTES);
                let clean_reason = self.redact_and_bound(reason, MAX_AUDIT_REASON_BYTES);
                let next_seq =
                    state
                        .last_seq
                        .checked_add(1)
                        .ok_or_else(|| ArlogError::CorruptLedger {
                            branch: state.branch.clone(),
                            seq: Some(state.last_seq),
                            reason: "sequence number overflow".to_owned(),
                        })?;

                let mut audit = Event {
                    schema_version: SCHEMA_VERSION_V1,
                    id: self.clock.new_ulid(),
                    seq: next_seq,
                    ts: self.clock.utc_rfc3339(),
                    session: tx.session_id().to_owned(),
                    branch: tx.branch().to_owned(),
                    actor: VERIFIER_ACTOR.to_owned(),
                    model_id: None,
                    role: None,
                    prev_hash: state.last_hash.clone(),
                    hash: String::new(),
                    detail: EventDetail::SecurityAudit {
                        violation_type: violation,
                        attempted_action: clean_action,
                        reason: clean_reason,
                        suppressed_count: (flushed_suppressed > 0).then_some(flushed_suppressed),
                    },
                };
                audit.hash = self.hasher.compute_event_hash(&audit)?;
                let serialized =
                    serde_json::to_vec(&audit).map_err(|source| ArlogError::Serialization {
                        context: "serialize security audit event",
                        source,
                    })?;

                tx.append_event(&audit, &serialized)?;
                state.apply_event(&audit);
                tx.save_state(state)?;
                Err(domain_err)
            }
            SaeDecision::Suppress { suppressed_count } => {
                tx.save_state(state)?;
                Err(ArlogError::RateLimitExceeded {
                    violation,
                    suppressed_count,
                })
            }
        }
    }

    fn redact_and_bound(&self, raw: &str, max_bytes: usize) -> String {
        let raw_cap = max_bytes.saturating_mul(2);
        let bounded_raw = Zeroizing::new(trim_utf8_safe(raw, raw_cap).to_owned());
        let sanitized = self.redactor.sanitize_text(bounded_raw);
        trim_utf8_safe(&sanitized, max_bytes).to_owned()
    }

    fn format_proof_cmd(&self, program: &str, args: &[&str]) -> String {
        let raw_cap = MAX_PROOF_CMD_DISPLAY_BYTES.saturating_mul(2);
        let mut raw = Zeroizing::new(String::with_capacity(program.len().min(raw_cap)));
        push_bounded(&mut raw, program, raw_cap);
        for arg in args {
            if raw.len() >= raw_cap {
                break;
            }
            push_bounded(&mut raw, " ", raw_cap);
            push_bounded(&mut raw, arg, raw_cap);
        }
        let sanitized = self.redactor.sanitize_text(raw);
        trim_utf8_safe(&sanitized, MAX_PROOF_CMD_DISPLAY_BYTES).to_owned()
    }
    fn reject_oversized_raw_input<T>(
        &self,
        branch: &str,
        raw_bytes: usize,
        action_label: &str,
    ) -> Result<T, ArlogError> {
        let reason = format!(
            "raw input size {raw_bytes} bytes exceeds pre-redaction ceiling of {MAX_RAW_INPUT_BYTES} bytes"
        );
        self.store.with_write_tx(branch, |tx| {
            let mut state = load_unhalted_state(tx)?;
            self.record_sae_violation(
                tx,
                &mut state,
                SecurityViolation::PayloadLimitExceeded,
                action_label,
                &reason,
                ArlogError::PayloadLimitExceeded {
                    size_bytes: raw_bytes,
                    max_bytes: MAX_EVENT_BYTES,
                },
            )
        })
    }

    pub fn run_proof_with_timeout(
        &self,
        branch: &str,
        task: &str,
        program: &str,
        args: &[&str],
        timeout_override: Option<u64>,
    ) -> Result<Event, ArlogError> {
        validate_branch_name(branch)?;
        validate_identifier("task", task)?;
        if let Some(timeout) = timeout_override
            && !(1..=MAX_PROOF_TIMEOUT_SECS).contains(&timeout)
        {
            return Err(ArlogError::InvalidInput {
                field: "timeout_secs",
                reason: "must be between 1 and 3600 seconds",
            });
        }

        // Fast read-only pre-flight check strictly outside write lock.
        let pre_state = self.store.load_state(branch)?;
        if pre_state.halted {
            return Err(ArlogError::BranchHalted {
                branch: branch.to_owned(),
                reason: pre_state
                    .halt_reason
                    .unwrap_or_else(|| "branch is halted".to_owned()),
            });
        }

        let reported_timeout_secs = timeout_override.unwrap_or(DEFAULT_PROOF_TIMEOUT_SECS);
        // Probe workspace git state strictly outside `.arlog/lock` before running command.
        let pre_git_state = self.workspace_state.capture_workspace_state()?;

        // Execute external command strictly outside `.arlog/lock`.
        let exec_res = self.verifier.execute_proof_with_timeout_override(
            program,
            args,
            timeout_override,
            DEFAULT_PROOF_TIMEOUT_SECS,
            MAX_PROOF_OUTPUT_BYTES,
        );
        // Probe workspace git state strictly outside `.arlog/lock` after command exits cleanly.
        let bound_git_state = if matches!(&exec_res, Ok(res) if !res.timed_out) {
            let post_git_state = self.workspace_state.capture_workspace_state()?;
            Some(reconcile_proof_git_state(pre_git_state, post_git_state))
        } else {
            None
        };
        let cmd_display = self.format_proof_cmd(program, args);

        self.store.with_write_tx(branch, |tx| {
            let mut state = load_unhalted_state(tx)?;

            match exec_res {
                Ok(res) if !res.timed_out => {
                    let stage = if res.exit_code == 0 {
                        ProofStage::Green
                    } else {
                        ProofStage::Red
                    };
                    let (output_bytes, output_blake3) = if res.truncated {
                        (Some(res.output_bytes), res.output_blake3)
                    } else {
                        (None, None)
                    };
                    let detail = EventDetail::Proof {
                        task: task.to_owned(),
                        cmd: cmd_display.clone(),
                        exit_code: res.exit_code,
                        stage,
                        output_snippet: res.output_snippet,
                        verified_by_os: true,
                        duration_ms: Some(res.duration_ms),
                        output_bytes,
                        output_blake3,
                        git_state: bound_git_state,
                    };
                    self.sign_and_persist(
                        tx,
                        &mut state,
                        VERIFIER_ACTOR,
                        None,
                        None,
                        detail,
                        "run_proof",
                    )
                }
                Ok(res) => {
                    let reason = if res.output_snippet.is_empty() {
                        format!("proof `{cmd_display}` timed out (exit {})", res.exit_code)
                    } else {
                        format!(
                            "proof `{cmd_display}` timed out (exit {}): {}",
                            res.exit_code, res.output_snippet
                        )
                    };
                    self.record_sae_violation(
                        tx,
                        &mut state,
                        SecurityViolation::ProofTimeout,
                        &cmd_display,
                        &reason,
                        ArlogError::ProofTimeout {
                            cmd: cmd_display.clone(),
                            timeout_secs: reported_timeout_secs,
                        },
                    )
                }
                Err(ArlogError::AllowlistDenied { cmd }) => self.record_sae_violation(
                    tx,
                    &mut state,
                    SecurityViolation::AllowlistDenied,
                    &cmd,
                    "proof command denied by strict allowlist",
                    ArlogError::AllowlistDenied { cmd: cmd.clone() },
                ),
                Err(ArlogError::ProofExecutionFailed { cmd, reason }) => self.record_sae_violation(
                    tx,
                    &mut state,
                    SecurityViolation::ProofFailed,
                    &cmd,
                    &reason,
                    ArlogError::ProofExecutionFailed {
                        cmd: cmd.clone(),
                        reason: reason.clone(),
                    },
                ),
                Err(other) => Err(other),
            }
        })
    }

    pub fn run_proof_suite(
        &self,
        branch: &str,
        task: &str,
        steps: &[ProofSuiteStep],
    ) -> Result<ProofSuiteRunResult, ArlogError> {
        validate_branch_name(branch)?;
        validate_identifier("task", task)?;
        if steps.is_empty() {
            return Err(ArlogError::InvalidInput {
                field: "proof_suites",
                reason: "suite must contain at least one step",
            });
        }
        if steps.len() > MAX_PROOF_SUITE_STEPS {
            return Err(ArlogError::InvalidInput {
                field: "proof_suites",
                reason: "suite exceeds maximum of 32 steps",
            });
        }

        // Fast read-only pre-flight check strictly outside write lock.
        let pre_state = self.store.load_state(branch)?;
        if pre_state.halted {
            return Err(ArlogError::BranchHalted {
                branch: branch.to_owned(),
                reason: pre_state
                    .halt_reason
                    .unwrap_or_else(|| "branch is halted".to_owned()),
            });
        }

        let total_steps = steps.len();
        let mut events = Vec::with_capacity(total_steps);

        for (idx, step) in steps.iter().enumerate() {
            let arg_refs: Vec<&str> = step.args.iter().map(String::as_str).collect();
            let ev = self.run_proof_with_timeout(
                branch,
                task,
                &step.program,
                &arg_refs,
                step.timeout_secs,
            )?;
            let is_red = matches!(
                ev.detail,
                EventDetail::Proof {
                    stage: ProofStage::Red,
                    ..
                }
            );
            events.push(ev);
            if is_red {
                return Ok(ProofSuiteRunResult {
                    passed: false,
                    total_steps,
                    failed_step: Some(idx.saturating_add(1)),
                    events,
                });
            }
        }

        Ok(ProofSuiteRunResult {
            passed: true,
            total_steps,
            failed_step: None,
            events,
        })
    }

    pub fn clear_goal(&self, branch: &str) -> Result<Event, ArlogError> {
        validate_branch_name(branch)?;
        self.store.with_write_tx(branch, |tx| {
            let mut state = load_unhalted_state(tx)?;
            self.sign_and_persist(
                tx,
                &mut state,
                DEFAULT_GOAL_ACTOR,
                None,
                None,
                EventDetail::Intent {
                    goal: String::new(),
                    cleared: true,
                },
                "clear_goal",
            )
        })
    }

    pub fn append_event_with_model(
        &self,
        branch: &str,
        actor: &str,
        model_id: Option<&str>,
        caller_tier: AuthorityTier,
        payload: EventDetail,
    ) -> Result<Event, ArlogError> {
        self.append_event_with_context(branch, actor, model_id, None, caller_tier, payload)
    }

    pub fn append_event_with_context(
        &self,
        branch: &str,
        actor: &str,
        model_id: Option<&str>,
        role: Option<AgentRole>,
        caller_tier: AuthorityTier,
        payload: EventDetail,
    ) -> Result<Event, ArlogError> {
        let mut guard = ZeroizeDetailGuard::new(payload);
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
                }) | Some(EventDetail::StateUpdate {
                    phase: Some(TaskPhase::Implemented),
                    ..
                })
            );
        let current_workspace_state = if needs_git_freshness {
            let pre_state = self.store.load_state(branch)?;
            if pre_state.halted {
                return Err(ArlogError::BranchHalted {
                    branch: branch.to_owned(),
                    reason: pre_state
                        .halt_reason
                        .unwrap_or_else(|| "branch is halted".to_owned()),
                });
            }
            Some(self.workspace_state.capture_workspace_state()?)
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

            if let EventDetail::StateUpdate {
                audit_verdict: Some(verdict),
                ..
            } = detail
            {
                let trimmed = verdict.summary.trim();
                if trimmed.len() != verdict.summary.len() {
                    verdict.summary = trimmed.to_owned();
                }
            }

            validate_appendable_payload(detail)?;

            if let Err(violation) = enforce_task_claim_policy(&state, actor, caller_tier, detail) {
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
                phase,
                audit_verdict,
                ..
            } = detail
                && (phase.is_some()
                    || audit_verdict.is_some()
                    || matches!(
                        status,
                        TaskStatus::Completed
                            | TaskStatus::InProgress
                            | TaskStatus::Pending
                            | TaskStatus::Cancelled
                            | TaskStatus::Failed
                    ))
            {
                ensure_no_blocking_gate(&state, task)?;
            }

            if let Err(violation) = enforce_step_contract(
                &state,
                self.governance,
                actor,
                caller_tier,
                detail,
                current_workspace_state.as_ref(),
            ) {
                return match violation {
                    GovernanceFailure::Direct(err) => Err(err),
                    GovernanceFailure::SecurityAudit {
                        action,
                        reason,
                        err,
                    } => self.record_sae_violation(
                        tx,
                        &mut state,
                        SecurityViolation::StepContractViolation,
                        action,
                        &reason,
                        err,
                    ),
                };
            }

            // CRITICAL-2 overflow backstop: if >32 distinct actors ever touched implementation,
            // scan persisted branch events under LOCK_EX so the 33rd+ actor can never self-audit.
            if let EventDetail::StateUpdate {
                task,
                audit_verdict: Some(_),
                ..
            } = detail
                && state
                    .tasks
                    .get(task)
                    .is_some_and(|r| r.implementer_actors_overflow)
                && actor_ever_implemented_task(tx, state.last_seq, task, actor)?
            {
                let reason = format!(
                    "actor `{actor}` previously implemented task `{task}` (verified via ledger scan) and cannot self-audit"
                );
                return self.record_sae_violation(
                    tx,
                    &mut state,
                    SecurityViolation::StepContractViolation,
                    "step_contract:self_audit",
                    &reason,
                    ArlogError::SelfAuditForbidden {
                        task: task.clone(),
                        actor: actor.to_owned(),
                    },
                );
            }

            if let EventDetail::StateUpdate {
                task,
                status: TaskStatus::Completed,
                evidence: Some(ev),
                ..
            } = detail
            {
                validate_completion_evidence(
                    tx,
                    &state,
                    task,
                    ev,
                    current_workspace_state.as_ref(),
                )?;
            }

            let remediation_task = match detail {
                EventDetail::StateUpdate {
                    task,
                    audit_verdict:
                        Some(AuditVerdict {
                            outcome: AuditVerdictOutcome::NeedsRemediation,
                            ..
                        }),
                    ..
                } => Some(task.clone()),
                _ => None,
            };

            self.redactor.sanitize_payload(detail);
            clamp_post_redaction_bounds(detail);
            let sanitized_detail = guard.take().ok_or(ArlogError::InvalidInput {
                field: "payload",
                reason: "missing event payload",
            })?;

            let event = self.sign_and_persist(
                tx,
                &mut state,
                actor,
                model_id,
                role,
                sanitized_detail,
                "append_event",
            )?;

            if let Some(target_task) = remediation_task
                && let Some(rec) = state.tasks.get(&target_task)
                && rec.audit_round_in_window >= self.governance.max_audit_rounds
                && rec.circuit_breaker_gate_id.is_none()
            {
                let req_id = circuit_breaker_request_id(&target_task, event.seq);
                let rounds = rec.audit_round_in_window;
                let max_rounds = self.governance.max_audit_rounds;
                let total = rec.total_audit_rounds;
                let cb_detail = EventDetail::HumanRequest {
                    request_id: req_id,
                    task: target_task.clone(),
                    intent: A2HIntent::Escalate,
                    question: format!(
                        "Audit circuit breaker tripped for task `{target_task}` after {rounds}/{max_rounds} remediation rounds (cumulative total: {total}). Approve via CLI to grant a fresh remediation window or cancel/fork."
                    ),
                    options: vec![
                        "Grant fresh remediation window".to_owned(),
                        "Cancel or fork task".to_owned(),
                    ],
                    blocking: true,
                };
                let _ = self.sign_and_persist(
                    tx,
                    &mut state,
                    VERIFIER_ACTOR,
                    None,
                    None,
                    cb_detail,
                    "audit_circuit_breaker",
                )?;
            }

            Ok(event)
        })
    }

    pub fn record_role_violation(
        &self,
        branch: &str,
        role: AgentRole,
        action: &str,
        reason: &str,
    ) -> Result<(), ArlogError> {
        validate_branch_name(branch)?;
        let domain_err = ArlogError::RoleUnauthorized {
            role,
            action: action.to_owned(),
        };
        self.store.with_write_tx(branch, |tx| {
            let mut state = load_unhalted_state(tx)?;
            self.record_sae_violation(
                tx,
                &mut state,
                SecurityViolation::RoleViolation,
                action,
                reason,
                domain_err,
            )
        })
    }

    pub fn grant_autonomous_run(
        &self,
        branch: &str,
        actor: &str,
        max_tasks: u32,
        rationale: Zeroizing<String>,
    ) -> Result<Event, ArlogError> {
        validate_autonomous_max_tasks(max_tasks)?;
        self.record_human_decision_with_context(
            branch,
            actor,
            None,
            None,
            HumanDecisionInput {
                request_id: None,
                task: None,
                decision: Zeroizing::new(format!("GRANT_AUTONOMOUS_RUN (max_tasks: {max_tasks})")),
                rationale,
                authority_tier: AuthorityTier::HumanCli,
                supersedes_seq: None,
                is_proof_waiver: false,
                autonomous_grant_tasks: Some(max_tasks),
                orchestration_mode: None,
            },
        )
    }

    pub fn record_mode_change(
        &self,
        branch: &str,
        actor: &str,
        mode: OrchestrationMode,
        max_audit_rounds: u32,
        autonomous_max_tasks: u32,
        rationale: Zeroizing<String>,
    ) -> Result<Event, ArlogError> {
        validate_max_audit_rounds(max_audit_rounds)?;
        validate_autonomous_max_tasks(autonomous_max_tasks)?;
        self.record_human_decision_with_context(
            branch,
            actor,
            None,
            None,
            HumanDecisionInput {
                request_id: None,
                task: None,
                decision: Zeroizing::new(format!(
                    "SET_ORCHESTRATION_MODE ({}, max_audit_rounds: {max_audit_rounds}, autonomous_max_tasks: {autonomous_max_tasks})",
                    mode.as_str()
                )),
                rationale,
                authority_tier: AuthorityTier::HumanCli,
                supersedes_seq: None,
                is_proof_waiver: false,
                autonomous_grant_tasks: None,
                orchestration_mode: Some(mode),
            },
        )
    }

    pub fn revoke_autonomous_run(
        &self,
        branch: &str,
        actor: &str,
        reason: Zeroizing<String>,
    ) -> Result<Event, ArlogError> {
        validate_branch_name(branch)?;
        validate_actor_input(actor)?;
        if reason.len() > MAX_RAW_INPUT_BYTES {
            let raw_bytes = reason.len();
            drop(reason);
            return self.reject_oversized_raw_input(branch, raw_bytes, "revoke_autonomous_run");
        }
        if reason.trim().is_empty() {
            return Err(ArlogError::InvalidInput {
                field: "reason",
                reason: "must not be empty",
            });
        }
        let clean_reason = self.redactor.sanitize_text(reason);
        if clean_reason.trim().is_empty() {
            return Err(ArlogError::InvalidInput {
                field: "reason",
                reason: "must not be empty",
            });
        }

        // Resolve and revoke atomically inside LOCK_EX to eliminate grant/revoke TOCTOU.
        self.store.with_write_tx(branch, |tx| {
            let mut state = load_unhalted_state(tx)?;
            if actor == VERIFIER_ACTOR {
                return self.record_sae_violation(
                    tx,
                    &mut state,
                    SecurityViolation::UnauthorizedHardGate,
                    "revoke_autonomous_run",
                    "external caller attempted to impersonate arlog-verifier",
                    ArlogError::VerifierImpersonation {
                        actor: actor.to_owned(),
                    },
                );
            }
            let grant = state
                .autonomous_grant
                .clone()
                .ok_or(ArlogError::InvalidInput {
                    field: "autonomous_grant",
                    reason: "no active autonomous run grant exists on this branch",
                })?;
            let detail = EventDetail::HumanDecision {
                request_id: None,
                task: None,
                decision: format!("REVOKE_AUTONOMOUS_RUN (grant #{})", grant.decision_seq),
                rationale: clean_reason.clone(),
                authority_tier: AuthorityTier::HumanCli,
                session_id: tx.session_id().to_owned(),
                supersedes_seq: Some(grant.decision_seq),
                is_proof_waiver: false,
                autonomous_grant_tasks: None,
                orchestration_mode: None,
            };
            self.sign_and_persist(
                tx,
                &mut state,
                actor,
                None,
                None,
                detail,
                "revoke_autonomous_run",
            )
        })
    }

    pub fn manage_task_claim(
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
            task_class: None,
            step_contract: None,
            phase: None,
            audit_verdict: None,
            spec_approval_seq: None,
        });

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

            if let EventDetail::StateUpdate {
                audit_verdict: Some(verdict),
                ..
            } = detail
            {
                let trimmed = verdict.summary.trim();
                if trimmed.len() != verdict.summary.len() {
                    verdict.summary = trimmed.to_owned();
                }
            }

            validate_appendable_payload(detail)?;

            if let Err(violation) = enforce_task_claim_policy(&state, actor, caller_tier, detail) {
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
                None,
                sanitized_detail,
                "manage_task_claim",
            )
        })
    }

    pub fn request_human_with_model(
        &self,
        branch: &str,
        actor: &str,
        model_id: Option<&str>,
        req: HumanRequestInput,
    ) -> Result<Event, ArlogError> {
        self.request_human_with_context(branch, actor, model_id, None, req)
    }

    pub fn request_human_with_context(
        &self,
        branch: &str,
        actor: &str,
        model_id: Option<&str>,
        role: Option<AgentRole>,
        req: HumanRequestInput,
    ) -> Result<Event, ArlogError> {
        validate_branch_name(branch)?;
        validate_actor_input(actor)?;
        if let Some(m) = model_id {
            validate_model_id(m)?;
        }
        validate_identifier("request_id", &req.request_id)?;
        if req.request_id.starts_with(CIRCUIT_BREAKER_GATE_PREFIX) {
            return Err(ArlogError::InvalidInput {
                field: "request_id",
                reason: "prefix `cb-audit-` is reserved for ledger circuit-breaker escalations",
            });
        }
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
                .filter(|h| h.actor != actor)
                .map(|h| h.actor.clone())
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
                role,
                detail,
                "request_human",
            )
        })
    }

    pub fn record_human_decision_with_model(
        &self,
        branch: &str,
        actor: &str,
        model_id: Option<&str>,
        dec: HumanDecisionInput,
    ) -> Result<Event, ArlogError> {
        self.record_human_decision_with_context(branch, actor, model_id, None, dec)
    }

    pub fn record_human_decision_with_context(
        &self,
        branch: &str,
        actor: &str,
        model_id: Option<&str>,
        role: Option<AgentRole>,
        dec: HumanDecisionInput,
    ) -> Result<Event, ArlogError> {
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
                            .filter(|h| h.actor != actor)
                            .map(|h| (task_name.to_owned(), h.actor.clone()))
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

            if let Some(grant_tasks) = dec.autonomous_grant_tasks {
                if dec.authority_tier != AuthorityTier::HumanCli {
                    return self.record_sae_violation(
                        tx,
                        &mut state,
                        SecurityViolation::UnauthorizedHardGate,
                        "record_human_decision:autonomous_grant",
                        "Tier 1 agent attempted to issue an autonomous run grant",
                        ArlogError::UnauthorizedAuthority {
                            required: AuthorityTier::HumanCli,
                            actual: dec.authority_tier,
                        },
                    );
                }
                validate_autonomous_max_tasks(grant_tasks)?;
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

            if dec.orchestration_mode.is_some() && dec.authority_tier != AuthorityTier::HumanCli {
                return self.record_sae_violation(
                    tx,
                    &mut state,
                    SecurityViolation::UnauthorizedHardGate,
                    "record_human_decision:orchestration_mode",
                    "Tier 1 agent attempted to record an orchestration mode change",
                    ArlogError::UnauthorizedAuthority {
                        required: AuthorityTier::HumanCli,
                        actual: dec.authority_tier,
                    },
                );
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
                autonomous_grant_tasks: dec.autonomous_grant_tasks,
                orchestration_mode: dec.orchestration_mode,
            };
            self.sign_and_persist(
                tx,
                &mut state,
                actor,
                model_id,
                role,
                detail,
                "record_human_decision",
            )
        })
    }
}

impl<S, C, R, H, V, W> CommandPort for CommandService<S, C, R, H, V, W>
where
    S: LedgerStore,
    C: Clock,
    R: Redactor,
    H: Hasher,
    V: ProofRunner,
    W: WorkspaceStateProvider,
{
    fn init_workspace(&self) -> Result<(), ArlogError> {
        self.store.init()
    }

    fn set_goal(&self, branch: &str, goal: Zeroizing<String>) -> Result<Event, ArlogError> {
        validate_branch_name(branch)?;
        if goal.len() > MAX_RAW_INPUT_BYTES {
            let raw_bytes = goal.len();
            drop(goal);
            return self.reject_oversized_raw_input(branch, raw_bytes, "set_goal");
        }
        if goal.trim().is_empty() {
            return Err(ArlogError::InvalidInput {
                field: "goal",
                reason: "must not be empty",
            });
        }
        let clean_goal = self.redactor.sanitize_text(goal);
        if clean_goal.trim().is_empty() {
            return Err(ArlogError::InvalidInput {
                field: "goal",
                reason: "must not be empty",
            });
        }

        self.store.with_write_tx(branch, |tx| {
            let mut state = load_unhalted_state(tx)?;
            self.sign_and_persist(
                tx,
                &mut state,
                DEFAULT_GOAL_ACTOR,
                None,
                None,
                EventDetail::Intent {
                    goal: clean_goal,
                    cleared: false,
                },
                "set_goal",
            )
        })
    }

    fn append_event(
        &self,
        branch: &str,
        actor: &str,
        caller_tier: AuthorityTier,
        payload: EventDetail,
    ) -> Result<Event, ArlogError> {
        self.append_event_with_model(branch, actor, None, caller_tier, payload)
    }

    fn run_proof(
        &self,
        branch: &str,
        task: &str,
        program: &str,
        args: &[&str],
    ) -> Result<Event, ArlogError> {
        self.run_proof_with_timeout(branch, task, program, args, None)
    }

    fn request_human(
        &self,
        branch: &str,
        actor: &str,
        req: HumanRequestInput,
    ) -> Result<Event, ArlogError> {
        self.request_human_with_model(branch, actor, None, req)
    }

    fn record_human_decision(
        &self,
        branch: &str,
        actor: &str,
        dec: HumanDecisionInput,
    ) -> Result<Event, ArlogError> {
        self.record_human_decision_with_model(branch, actor, None, dec)
    }

    fn fork_branch(
        &self,
        source_branch: &str,
        at_seq: u64,
        new_branch: &str,
    ) -> Result<BranchMeta, ArlogError> {
        validate_branch_name(source_branch)?;
        validate_branch_name(new_branch)?;
        if source_branch == new_branch {
            return Err(ArlogError::InvalidInput {
                field: "new_branch",
                reason: "new_branch must differ from source_branch",
            });
        }
        if at_seq == 0 {
            return Err(ArlogError::InvalidInput {
                field: "at_seq",
                reason: "must be >= 1",
            });
        }

        // O(N) shared-lock pre-replay outside LOCK_EX.
        let pre_state = self.store.load_state(source_branch)?;
        if pre_state.halted {
            return Err(ArlogError::BranchHalted {
                branch: source_branch.to_owned(),
                reason: pre_state
                    .halt_reason
                    .unwrap_or_else(|| "branch is halted".to_owned()),
            });
        }
        let events = self.store.read_all(source_branch)?;
        let base_state = replay_state_until(source_branch, &events, at_seq, &self.hasher)?;
        let anchor_hash = base_state.last_hash.clone();

        // Atomic in-lock anchor verification and fork creation.
        self.store.with_write_tx(source_branch, |tx| {
            let source_state = load_unhalted_state(tx)?;
            if at_seq > source_state.last_seq {
                return Err(ArlogError::EventNotFound {
                    branch: source_branch.to_owned(),
                    seq: at_seq,
                });
            }
            let anchor_ev = tx
                .read_event(at_seq)?
                .ok_or_else(|| ArlogError::EventNotFound {
                    branch: source_branch.to_owned(),
                    seq: at_seq,
                })?;
            if anchor_ev.hash != anchor_hash {
                return Err(ArlogError::HashChainMismatch {
                    branch: source_branch.to_owned(),
                    seq: at_seq,
                    expected: anchor_hash.clone(),
                    found: anchor_ev.hash,
                });
            }

            let meta = BranchMeta {
                session_id: tx.session_id().to_owned(),
                parent_session: source_state.parent_session.clone(),
                branch: new_branch.to_owned(),
                parent_branch: Some(source_branch.to_owned()),
                fork_seq: Some(at_seq),
                anchor_hash,
            };
            let initial_state = SessionState::from_fork(&meta, &base_state)?;
            tx.create_fork(&meta, &initial_state)?;
            Ok(meta)
        })
    }

    fn unhalt_branch(
        &self,
        branch: &str,
        actor: &str,
        reason: Zeroizing<String>,
    ) -> Result<Event, ArlogError> {
        validate_branch_name(branch)?;
        validate_identifier("actor", actor)?;
        if actor == VERIFIER_ACTOR {
            return Err(ArlogError::VerifierImpersonation {
                actor: actor.to_owned(),
            });
        }
        if reason.len() > MAX_RAW_INPUT_BYTES {
            return Err(ArlogError::PayloadLimitExceeded {
                size_bytes: reason.len(),
                max_bytes: MAX_RAW_INPUT_BYTES,
            });
        }
        let clean_reason = self.redactor.sanitize_text(reason);
        if clean_reason.trim().is_empty() {
            return Err(ArlogError::InvalidInput {
                field: "reason",
                reason: "must not be empty",
            });
        }

        self.store.with_unhalt_tx(branch, |tx, mut rebuilt_state| {
            let detail = EventDetail::HumanDecision {
                request_id: None,
                task: None,
                decision: "UNHALT_BRANCH".to_owned(),
                rationale: clean_reason,
                authority_tier: AuthorityTier::HumanCli,
                session_id: tx.session_id().to_owned(),
                supersedes_seq: None,
                is_proof_waiver: false,
                autonomous_grant_tasks: None,
                orchestration_mode: None,
            };
            self.sign_and_persist(
                tx,
                &mut rebuilt_state,
                actor,
                None,
                None,
                detail,
                "unhalt_branch",
            )
        })
    }
}

fn load_unhalted_state<Tx: LedgerWriteTx>(tx: &mut Tx) -> Result<SessionState, ArlogError> {
    let state = tx.load_state()?;
    if state.halted {
        return Err(ArlogError::BranchHalted {
            branch: state.branch,
            reason: state
                .halt_reason
                .unwrap_or_else(|| "branch is halted".to_owned()),
        });
    }
    Ok(state)
}

fn validate_appendable_payload(detail: &EventDetail) -> Result<(), ArlogError> {
    detail.validate()?;
    match detail {
        EventDetail::Intent { goal, cleared } if !*cleared && goal.trim().is_empty() => {
            Err(ArlogError::InvalidInput {
                field: "goal",
                reason: "must not be empty",
            })
        }
        EventDetail::Rationale {
            decision, reason, ..
        } => {
            if decision.trim().is_empty() {
                return Err(ArlogError::InvalidInput {
                    field: "decision",
                    reason: "must not be empty",
                });
            }
            if reason.trim().is_empty() {
                return Err(ArlogError::InvalidInput {
                    field: "reason",
                    reason: "must not be empty",
                });
            }
            Ok(())
        }
        EventDetail::ToolCall { summary, .. } if summary.trim().is_empty() => {
            Err(ArlogError::InvalidInput {
                field: "summary",
                reason: "must not be empty",
            })
        }
        EventDetail::FileDiff { summary, .. } if summary.trim().is_empty() => {
            Err(ArlogError::InvalidInput {
                field: "summary",
                reason: "must not be empty",
            })
        }
        _ => Ok(()),
    }
}

fn raw_detail_bytes(detail: &EventDetail) -> usize {
    match detail {
        EventDetail::Intent { goal, .. } => goal.len(),
        EventDetail::Rationale {
            task,
            decision,
            reason,
        } => task
            .as_ref()
            .map_or(0, String::len)
            .saturating_add(decision.len())
            .saturating_add(reason.len()),
        EventDetail::ToolCall {
            tool,
            target,
            cmd,
            summary,
            err,
            ..
        } => tool
            .len()
            .saturating_add(target.as_ref().map_or(0, String::len))
            .saturating_add(cmd.as_ref().map_or(0, String::len))
            .saturating_add(summary.len())
            .saturating_add(err.as_ref().map_or(0, String::len)),
        EventDetail::FileDiff {
            task,
            path,
            paths,
            summary,
            ..
        } => paths.iter().fold(
            task.as_ref()
                .map_or(0, String::len)
                .saturating_add(path.len())
                .saturating_add(summary.len()),
            |acc, p| acc.saturating_add(p.len()),
        ),
        EventDetail::StateUpdate {
            task,
            note,
            artifacts,
            spec_path,
            context_files,
            depends_on,
            claim,
            audit_verdict,
            ..
        } => {
            let base = task
                .len()
                .saturating_add(note.as_ref().map_or(0, String::len))
                .saturating_add(spec_path.as_ref().map_or(0, String::len))
                .saturating_add(match claim {
                    Some(TaskClaimAction::Reclaim { reason }) => reason.len(),
                    _ => 0,
                })
                .saturating_add(audit_verdict.as_ref().map_or(0, |v| v.summary.len()));
            let with_artifacts = artifacts
                .iter()
                .fold(base, |acc, a| acc.saturating_add(a.len()));
            let with_context = context_files
                .iter()
                .fold(with_artifacts, |acc, c| acc.saturating_add(c.len()));
            depends_on
                .iter()
                .fold(with_context, |acc, d| acc.saturating_add(d.len()))
        }
        EventDetail::Proof {
            task,
            cmd,
            output_snippet,
            ..
        } => task
            .len()
            .saturating_add(cmd.len())
            .saturating_add(output_snippet.len()),
        EventDetail::HumanRequest {
            request_id,
            task,
            question,
            options,
            ..
        } => options.iter().fold(
            request_id
                .len()
                .saturating_add(task.len())
                .saturating_add(question.len()),
            |acc, o| acc.saturating_add(o.len()),
        ),
        EventDetail::HumanDecision {
            request_id,
            task,
            decision,
            rationale,
            session_id,
            ..
        } => request_id
            .as_ref()
            .map_or(0, String::len)
            .saturating_add(task.as_ref().map_or(0, String::len))
            .saturating_add(decision.len())
            .saturating_add(rationale.len())
            .saturating_add(session_id.len()),
        EventDetail::SecurityAudit {
            attempted_action,
            reason,
            ..
        } => attempted_action.len().saturating_add(reason.len()),
    }
}

fn clamp_path_in_place(s: &mut String) {
    if s.len() > MAX_ARTIFACT_PATH_BYTES {
        let trimmed = trim_utf8_safe(s, MAX_ARTIFACT_PATH_BYTES);
        *s = if trimmed.trim().is_empty() {
            "[REDACTED]".to_owned()
        } else {
            trimmed.to_owned()
        };
    }
}

fn clamp_post_redaction_bounds(detail: &mut EventDetail) {
    match detail {
        EventDetail::FileDiff { path, paths, .. } => {
            clamp_path_in_place(path);
            for entry in paths {
                clamp_path_in_place(entry);
            }
        }
        EventDetail::StateUpdate {
            spec_path,
            context_files,
            claim,
            audit_verdict,
            ..
        } => {
            if let Some(sp) = spec_path {
                clamp_path_in_place(sp);
            }
            for cf in context_files {
                clamp_path_in_place(cf);
            }
            if let Some(TaskClaimAction::Reclaim { reason }) = claim
                && reason.len() > MAX_RECLAIM_REASON_BYTES
            {
                let trimmed = trim_utf8_safe(reason, MAX_RECLAIM_REASON_BYTES);
                *reason = if trimmed.trim().is_empty() {
                    "[REDACTED]".to_owned()
                } else {
                    trimmed.to_owned()
                };
            }
            if let Some(verdict) = audit_verdict
                && verdict.summary.len() > MAX_AUDIT_VERDICT_SUMMARY_BYTES
            {
                let trimmed = trim_utf8_safe(&verdict.summary, MAX_AUDIT_VERDICT_SUMMARY_BYTES);
                verdict.summary = if trimmed.trim().is_empty() {
                    "[REDACTED]".to_owned()
                } else {
                    trimmed.to_owned()
                };
            }
        }
        _ => {}
    }
}

fn actor_ever_implemented_task<Tx: LedgerWriteTx>(
    tx: &mut Tx,
    last_seq: u64,
    task: &str,
    actor: &str,
) -> Result<bool, ArlogError> {
    for seq in 1..=last_seq {
        let Some(ev) = tx.read_event(seq)? else {
            continue;
        };
        if ev.actor != actor {
            continue;
        }
        let touched = match &ev.detail {
            EventDetail::FileDiff { task: Some(t), .. } => t == task,
            EventDetail::StateUpdate {
                task: t,
                artifacts,
                claim,
                phase,
                ..
            } if t == task => {
                *phase == Some(TaskPhase::Implemented)
                    || !artifacts.is_empty()
                    || matches!(
                        claim,
                        Some(TaskClaimAction::Claim | TaskClaimAction::Reclaim { .. })
                    )
            }
            _ => false,
        };
        if touched {
            return Ok(true);
        }
    }
    Ok(false)
}

enum ClaimPolicyFailure {
    Direct(ArlogError),
    SecurityAudit {
        action: &'static str,
        reason: String,
        err: ArlogError,
    },
}

fn find_other_active_claim<'a>(
    state: &'a SessionState,
    exclude_task: &str,
) -> Option<(&'a str, &'a str)> {
    let mut active_count = 0usize;
    let mut first_other: Option<(&str, &str)> = None;
    for (name, rec) in &state.tasks {
        if let Some(claim) = &rec.claim {
            active_count = active_count.saturating_add(1);
            if name != exclude_task && first_other.is_none() {
                first_other = Some((name.as_str(), claim.actor.as_str()));
            }
        }
    }
    if active_count >= MAX_ACTIVE_CLAIMS_PER_BRANCH {
        first_other
    } else {
        None
    }
}

fn enforce_task_claim_policy(
    state: &SessionState,
    actor: &str,
    caller_tier: AuthorityTier,
    detail: &EventDetail,
) -> Result<(), ClaimPolicyFailure> {
    match detail {
        EventDetail::StateUpdate {
            task,
            status,
            claim,
            audit_verdict,
            ..
        } => {
            if audit_verdict.is_some() {
                return Ok(());
            }
            let existing = state.tasks.get(task);
            let existing_claim = existing.and_then(|r| r.claim.as_ref());

            match claim {
                Some(TaskClaimAction::Claim) => {
                    if matches!(status, TaskStatus::Completed | TaskStatus::Cancelled)
                        || existing.is_some_and(|r| {
                            matches!(r.status, TaskStatus::Completed | TaskStatus::Cancelled)
                        })
                    {
                        return Err(ClaimPolicyFailure::Direct(ArlogError::InvalidInput {
                            field: "claim",
                            reason: "cannot claim a terminal (COMPLETED/CANCELLED) task",
                        }));
                    }
                    if let Some(holder) = existing_claim
                        && holder.actor != actor
                    {
                        return Err(ClaimPolicyFailure::SecurityAudit {
                            action: "claim_task",
                            reason: format!(
                                "actor `{actor}` attempted to claim task `{task}` already held by `{}`",
                                holder.actor
                            ),
                            err: ArlogError::TaskClaimConflict {
                                task: task.clone(),
                                holder: holder.actor.clone(),
                                attempted_actor: actor.to_owned(),
                            },
                        });
                    }
                    if let Some((active_task, active_holder)) = find_other_active_claim(state, task)
                    {
                        return Err(ClaimPolicyFailure::SecurityAudit {
                            action: "claim_task",
                            reason: format!(
                                "actor `{actor}` attempted concurrent claim on `{task}` while `{active_task}` is claimed by `{active_holder}`"
                            ),
                            err: ArlogError::ActiveClaimLimitExceeded {
                                active_task: active_task.to_owned(),
                                active_holder: active_holder.to_owned(),
                                attempted_task: task.clone(),
                            },
                        });
                    }
                    Ok(())
                }
                Some(TaskClaimAction::Release) => {
                    if let Some(holder) = existing_claim
                        && holder.actor != actor
                        && caller_tier != AuthorityTier::HumanCli
                    {
                        return Err(ClaimPolicyFailure::SecurityAudit {
                            action: "release_task_claim",
                            reason: format!(
                                "actor `{actor}` attempted to release claim on `{task}` held by `{}`",
                                holder.actor
                            ),
                            err: ArlogError::UnauthorizedTaskMutation {
                                task: task.clone(),
                                holder: holder.actor.clone(),
                                attempted_actor: actor.to_owned(),
                            },
                        });
                    }
                    Ok(())
                }
                Some(TaskClaimAction::Reclaim { .. }) => {
                    if matches!(status, TaskStatus::Completed | TaskStatus::Cancelled)
                        || existing.is_some_and(|r| {
                            matches!(r.status, TaskStatus::Completed | TaskStatus::Cancelled)
                        })
                    {
                        return Err(ClaimPolicyFailure::Direct(ArlogError::InvalidInput {
                            field: "claim",
                            reason: "cannot reclaim a terminal (COMPLETED/CANCELLED) task",
                        }));
                    }
                    if let Some((active_task, active_holder)) = find_other_active_claim(state, task)
                    {
                        return Err(ClaimPolicyFailure::SecurityAudit {
                            action: "reclaim_task",
                            reason: format!(
                                "actor `{actor}` attempted to reclaim `{task}` while another task `{active_task}` is actively claimed by `{active_holder}`"
                            ),
                            err: ArlogError::ActiveClaimLimitExceeded {
                                active_task: active_task.to_owned(),
                                active_holder: active_holder.to_owned(),
                                attempted_task: task.clone(),
                            },
                        });
                    }
                    Ok(())
                }
                None => {
                    if let Some(holder) = existing_claim
                        && holder.actor != actor
                        && caller_tier != AuthorityTier::HumanCli
                    {
                        return Err(ClaimPolicyFailure::SecurityAudit {
                            action: "append_event:state_update",
                            reason: format!(
                                "actor `{actor}` attempted state_update on claimed task `{task}` held by `{}`",
                                holder.actor
                            ),
                            err: ArlogError::UnauthorizedTaskMutation {
                                task: task.clone(),
                                holder: holder.actor.clone(),
                                attempted_actor: actor.to_owned(),
                            },
                        });
                    }
                    Ok(())
                }
            }
        }
        EventDetail::FileDiff {
            task: Some(task), ..
        } => {
            if let Some(holder) = state.tasks.get(task).and_then(|r| r.claim.as_ref())
                && holder.actor != actor
                && caller_tier != AuthorityTier::HumanCli
            {
                return Err(ClaimPolicyFailure::SecurityAudit {
                    action: "append_event:file_diff",
                    reason: format!(
                        "actor `{actor}` attempted file_diff on claimed task `{task}` held by `{}`",
                        holder.actor
                    ),
                    err: ArlogError::UnauthorizedTaskMutation {
                        task: task.clone(),
                        holder: holder.actor.clone(),
                        attempted_actor: actor.to_owned(),
                    },
                });
            }
            Ok(())
        }
        EventDetail::Rationale {
            task: Some(task), ..
        } => {
            if let Some(holder) = state.tasks.get(task).and_then(|r| r.claim.as_ref())
                && holder.actor != actor
                && caller_tier != AuthorityTier::HumanCli
            {
                return Err(ClaimPolicyFailure::SecurityAudit {
                    action: "append_event:rationale",
                    reason: format!(
                        "actor `{actor}` attempted rationale on claimed task `{task}` held by `{}`",
                        holder.actor
                    ),
                    err: ArlogError::UnauthorizedTaskMutation {
                        task: task.clone(),
                        holder: holder.actor.clone(),
                        attempted_actor: actor.to_owned(),
                    },
                });
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn ensure_no_blocking_gate(state: &SessionState, task: &str) -> Result<(), ArlogError> {
    if let Some(gate) = state
        .pending_gates
        .values()
        .find(|g| g.blocking && g.task == task)
    {
        return Err(ArlogError::TaskBlockedByHumanGate {
            task: task.to_owned(),
            request_id: gate.request_id.clone(),
        });
    }
    Ok(())
}

fn reconcile_proof_git_state(pre: GitStateBinding, post: GitStateBinding) -> GitStateBinding {
    if pre == post {
        return post;
    }
    match post {
        GitStateBinding::Git {
            head_sha,
            is_dirty,
            working_tree_digest,
            untracked_policy,
            digest_truncated,
            ..
        } => GitStateBinding::Git {
            head_sha,
            is_dirty,
            working_tree_digest,
            untracked_policy,
            digest_truncated,
            mutated_during_proof: true,
        },
        GitStateBinding::NotAGitRepo => match pre {
            GitStateBinding::Git {
                head_sha,
                is_dirty,
                working_tree_digest,
                untracked_policy,
                digest_truncated,
                ..
            } => GitStateBinding::Git {
                head_sha,
                is_dirty,
                working_tree_digest,
                untracked_policy,
                digest_truncated,
                mutated_during_proof: true,
            },
            GitStateBinding::NotAGitRepo => GitStateBinding::NotAGitRepo,
        },
    }
}

fn validate_proof_git_freshness(
    task: &str,
    proof_seq: u64,
    proof_git_state: Option<&GitStateBinding>,
    current_workspace_state: Option<&GitStateBinding>,
) -> Result<(), ArlogError> {
    let Some(proof_binding) = proof_git_state else {
        // Legacy pre-Slice-15 Proof without git_state remains backward-compatible.
        return Ok(());
    };
    let current = current_workspace_state.ok_or_else(|| ArlogError::WorkspaceStateUnavailable {
        reason: "current workspace git state was not captured prior to completion".to_owned(),
    })?;

    match (proof_binding, current) {
        (GitStateBinding::NotAGitRepo, GitStateBinding::NotAGitRepo) => Ok(()),
        (GitStateBinding::NotAGitRepo, GitStateBinding::Git { .. }) => {
            Err(ArlogError::StaleProof {
                task: task.to_owned(),
                proof_seq,
                reason: "workspace became a git repository after non-git proof ran".to_owned(),
            })
        }
        (GitStateBinding::Git { .. }, GitStateBinding::NotAGitRepo) => {
            Err(ArlogError::StaleProof {
                task: task.to_owned(),
                proof_seq,
                reason: "workspace is no longer a git repository since proof ran".to_owned(),
            })
        }
        (
            GitStateBinding::Git {
                mutated_during_proof: true,
                ..
            },
            _,
        ) => Err(ArlogError::StaleProof {
            task: task.to_owned(),
            proof_seq,
            reason: "workspace mutated while proof was executing".to_owned(),
        }),
        (
            GitStateBinding::Git {
                digest_truncated: true,
                ..
            },
            _,
        ) => Err(ArlogError::StaleProof {
            task: task.to_owned(),
            proof_seq,
            reason: "proof working-tree digest was truncated; cannot verify freshness".to_owned(),
        }),
        (
            _,
            GitStateBinding::Git {
                digest_truncated: true,
                ..
            },
        ) => Err(ArlogError::StaleProof {
            task: task.to_owned(),
            proof_seq,
            reason: "current workspace working-tree digest is truncated; cannot verify freshness"
                .to_owned(),
        }),
        (
            GitStateBinding::Git {
                head_sha: proof_head,
                is_dirty: proof_dirty,
                working_tree_digest: proof_digest,
                untracked_policy: proof_policy,
                ..
            },
            GitStateBinding::Git {
                head_sha: cur_head,
                is_dirty: cur_dirty,
                working_tree_digest: cur_digest,
                untracked_policy: cur_policy,
                ..
            },
        ) => {
            if proof_policy != cur_policy {
                return Err(ArlogError::StaleProof {
                    task: task.to_owned(),
                    proof_seq,
                    reason: format!(
                        "git untracked policy changed from `{}` to `{}` since proof ran",
                        proof_policy.as_str(),
                        cur_policy.as_str()
                    ),
                });
            }
            if proof_head != cur_head {
                return Err(ArlogError::StaleProof {
                    task: task.to_owned(),
                    proof_seq,
                    reason: "git HEAD commit changed since proof ran".to_owned(),
                });
            }
            if proof_dirty != cur_dirty || proof_digest != cur_digest {
                return Err(ArlogError::StaleProof {
                    task: task.to_owned(),
                    proof_seq,
                    reason: "working tree changed since proof ran".to_owned(),
                });
            }
            Ok(())
        }
    }
}

fn validate_single_green_proof<Tx: LedgerWriteTx>(
    tx: &mut Tx,
    task: &str,
    seq: u64,
) -> Result<Option<GitStateBinding>, ArlogError> {
    let referenced = tx
        .read_event(seq)?
        .ok_or_else(|| ArlogError::InvalidCompletionEvidence {
            task: task.to_owned(),
            reason: "referenced proof event not found on branch timeline",
        })?;
    match &referenced.detail {
        EventDetail::Proof {
            task: proof_task,
            exit_code,
            stage,
            verified_by_os,
            git_state,
            ..
        } => {
            if !*verified_by_os {
                return Err(ArlogError::InvalidCompletionEvidence {
                    task: task.to_owned(),
                    reason: "proof event was not verified by OS",
                });
            }
            if *exit_code != 0 || *stage != ProofStage::Green {
                return Err(ArlogError::InvalidCompletionEvidence {
                    task: task.to_owned(),
                    reason: "proof event must be a passing GREEN proof with exit_code 0",
                });
            }
            if proof_task != task {
                return Err(ArlogError::InvalidCompletionEvidence {
                    task: task.to_owned(),
                    reason: "proof event task does not match StateUpdate task",
                });
            }
            Ok(git_state.clone())
        }
        _ => Err(ArlogError::InvalidCompletionEvidence {
            task: task.to_owned(),
            reason: "completion evidence must reference a Proof event",
        }),
    }
}

fn validate_completion_evidence<Tx: LedgerWriteTx>(
    tx: &mut Tx,
    state: &SessionState,
    task: &str,
    evidence: &CompletionEvidence,
    current_workspace_state: Option<&GitStateBinding>,
) -> Result<(), ArlogError> {
    evidence.validate_bounds(task)?;
    match evidence {
        CompletionEvidence::Proof { seq } => {
            let proof_git_state = validate_single_green_proof(tx, task, *seq)?;

            let is_latest = state
                .tasks
                .get(task)
                .and_then(|record| record.latest_proof_seq)
                == Some(*seq);
            if !is_latest {
                return Err(ArlogError::InvalidCompletionEvidence {
                    task: task.to_owned(),
                    reason: "proof is stale or superseded by a newer proof for this task",
                });
            }
            validate_proof_git_freshness(
                task,
                *seq,
                proof_git_state.as_ref(),
                current_workspace_state,
            )?;
            Ok(())
        }
        CompletionEvidence::ProofSet { seqs } => {
            let max_seq = seqs.iter().copied().max().unwrap_or(0);
            let task_record = state.tasks.get(task);
            let is_latest = task_record.and_then(|record| record.latest_proof_seq) == Some(max_seq);
            if !is_latest {
                return Err(ArlogError::InvalidCompletionEvidence {
                    task: task.to_owned(),
                    reason: "proof_set must include the latest proof for this task",
                });
            }
            let last_failed_seq = task_record.and_then(|record| record.last_failed_proof_seq);
            for &seq in seqs {
                if let Some(fail_seq) = last_failed_seq
                    && seq <= fail_seq
                {
                    return Err(ArlogError::InvalidCompletionEvidence {
                        task: task.to_owned(),
                        reason: "proof in proof_set predates a failed proof for this task",
                    });
                }
                let proof_git_state = validate_single_green_proof(tx, task, seq)?;
                validate_proof_git_freshness(
                    task,
                    seq,
                    proof_git_state.as_ref(),
                    current_workspace_state,
                )?;
            }
            Ok(())
        }
        CompletionEvidence::HumanWaiver { decision_seq } => {
            let recorded = state.decisions.get(decision_seq).ok_or_else(|| {
                ArlogError::InvalidCompletionEvidence {
                    task: task.to_owned(),
                    reason: "referenced human waiver decision not found",
                }
            })?;
            if recorded.authority_tier != AuthorityTier::HumanCli || !recorded.is_proof_waiver {
                return Err(ArlogError::InvalidCompletionEvidence {
                    task: task.to_owned(),
                    reason: "referenced decision is not a Tier 2 HumanCli proof waiver",
                });
            }
            if recorded.task.as_deref() != Some(task) {
                return Err(ArlogError::InvalidCompletionEvidence {
                    task: task.to_owned(),
                    reason: "human waiver task does not match StateUpdate task",
                });
            }
            if recorded.superseded_by.is_some() {
                return Err(ArlogError::InvalidCompletionEvidence {
                    task: task.to_owned(),
                    reason: "human waiver decision has been superseded/revoked",
                });
            }

            let referenced = tx.read_event(*decision_seq)?.ok_or_else(|| {
                ArlogError::InvalidCompletionEvidence {
                    task: task.to_owned(),
                    reason: "referenced human waiver event not found in ledger",
                }
            })?;
            match &referenced.detail {
                EventDetail::HumanDecision {
                    authority_tier: AuthorityTier::HumanCli,
                    is_proof_waiver: true,
                    task: Some(dec_task),
                    ..
                } if dec_task == task => Ok(()),
                _ => Err(ArlogError::InvalidCompletionEvidence {
                    task: task.to_owned(),
                    reason: "ledger event does not match a Tier 2 HumanCli proof waiver",
                }),
            }
        }
    }
}

struct ZeroizeDetailGuard(Option<EventDetail>);

impl ZeroizeDetailGuard {
    fn new(detail: EventDetail) -> Self {
        Self(Some(detail))
    }

    fn as_ref(&self) -> Option<&EventDetail> {
        self.0.as_ref()
    }

    fn as_mut(&mut self) -> Option<&mut EventDetail> {
        self.0.as_mut()
    }

    fn take(&mut self) -> Option<EventDetail> {
        self.0.take()
    }
}

impl Drop for ZeroizeDetailGuard {
    fn drop(&mut self) {
        if let Some(mut detail) = self.0.take() {
            detail.zeroize_sensitive();
        }
    }
}

fn push_bounded(out: &mut String, piece: &str, max_bytes: usize) {
    let rem = max_bytes.saturating_sub(out.len());
    if rem == 0 {
        return;
    }
    if piece.len() <= rem {
        out.push_str(piece);
        return;
    }
    let mut cut = rem;
    while cut > 0 && !piece.is_char_boundary(cut) {
        cut -= 1;
    }
    if let Some(slice) = piece.get(..cut) {
        out.push_str(slice);
    }
}

fn trim_utf8_safe(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut cut = max_bytes;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    if let Some(bracket_pos) = s.get(..cut).and_then(|prefix| prefix.rfind('['))
        && let Some(from_bracket) = s.get(bracket_pos..)
        && from_bracket.starts_with(REDACT_MARKER_PREFIX)
        && let Some(before_cut) = s.get(bracket_pos..cut)
        && !before_cut.contains(']')
        && let Some(after_cut) = s.get(cut..)
        && after_cut.contains(']')
    {
        cut = bracket_pos;
    }
    s.get(..cut).unwrap_or("")
}
