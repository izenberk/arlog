use zeroize::Zeroizing;

use crate::core::domain::{
    A2HIntent, AttestationStatus, AuthorityTier, BranchMeta, CompletionEvidence,
    DEFAULT_PROOF_TIMEOUT_SECS, EnvFingerprint, Event, EventDetail, GitStateBinding,
    HumanDecisionInput, HumanRequestInput, MAX_ACTIVE_CLAIMS_PER_BRANCH, MAX_ARTIFACT_PATH_BYTES,
    MAX_EVENT_BYTES, MAX_HUMAN_OPTIONS, MAX_PROOF_OUTPUT_BYTES, MAX_PROOF_SUITE_STEPS,
    MAX_PROOF_TIMEOUT_SECS, MAX_RECLAIM_REASON_BYTES, MachineRegistry, ProofStage,
    ProofSuiteRunResult, ProofSuiteStep, RequiredCompletionSuite, SCHEMA_VERSION_V1, SaeDecision,
    SecurityViolation, SessionState, TaskClaimAction, TaskStatus, VERIFIER_ACTOR,
    canonical_proof_cmd_bytes, evaluate_required_suite_coverage, format_truncation_diagnostics,
    validate_actor_input, validate_branch_name, validate_identifier, validate_model_id,
};
use crate::core::ports::{
    Clock, CommandPort, EnvironmentProvider, EventSigner, Hasher, LedgerStore, LedgerWriteTx,
    NoopEnvironmentProvider, NoopEventSigner, NoopSignatureVerifier, NoopWorkspaceStateProvider,
    ProofRunner, Redactor, SignatureVerifier, WorkspaceStateProvider,
};
use crate::error::ArlogError;

use super::replay::replay_state_until;
use super::{
    DEFAULT_GOAL_ACTOR, MAX_AUDIT_ACTION_BYTES, MAX_AUDIT_REASON_BYTES,
    MAX_PROOF_CMD_DISPLAY_BYTES, MAX_RAW_INPUT_BYTES, sanitize_env_fingerprint,
};

const REDACT_MARKER_PREFIX: &str = "[REDACTED:";

pub struct CommandService<
    S,
    C,
    R,
    H,
    V,
    W = NoopWorkspaceStateProvider,
    A = NoopEventSigner,
    E = NoopEnvironmentProvider,
    SV = NoopSignatureVerifier,
> {
    store: S,
    clock: C,
    redactor: R,
    hasher: H,
    verifier: V,
    workspace_state: W,
    signer: A,
    env_provider: E,
    sig_verifier: SV,
    require_local_env_proof: bool,
    require_git_binding: bool,
    allow_cross_task_proof_reuse: bool,
    required_completion_suite: Option<RequiredCompletionSuite>,
}

impl<S, C, R, H, V>
    CommandService<
        S,
        C,
        R,
        H,
        V,
        NoopWorkspaceStateProvider,
        NoopEventSigner,
        NoopEnvironmentProvider,
        NoopSignatureVerifier,
    >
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

impl<S, C, R, H, V, W>
    CommandService<
        S,
        C,
        R,
        H,
        V,
        W,
        NoopEventSigner,
        NoopEnvironmentProvider,
        NoopSignatureVerifier,
    >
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
        Self::with_workspace_state_and_signer(
            store,
            clock,
            redactor,
            hasher,
            verifier,
            workspace_state,
            NoopEventSigner,
        )
    }
}

impl<S, C, R, H, V, W, A>
    CommandService<S, C, R, H, V, W, A, NoopEnvironmentProvider, NoopSignatureVerifier>
where
    S: LedgerStore,
    C: Clock,
    R: Redactor,
    H: Hasher,
    V: ProofRunner,
    W: WorkspaceStateProvider,
    A: EventSigner,
{
    pub fn with_workspace_state_and_signer(
        store: S,
        clock: C,
        redactor: R,
        hasher: H,
        verifier: V,
        workspace_state: W,
        signer: A,
    ) -> Self {
        Self::with_v2_ports(
            store,
            clock,
            redactor,
            hasher,
            verifier,
            workspace_state,
            signer,
            NoopEnvironmentProvider,
            NoopSignatureVerifier,
            false,
        )
    }
}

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
    #[allow(clippy::too_many_arguments)]
    pub fn with_v2_ports(
        store: S,
        clock: C,
        redactor: R,
        hasher: H,
        verifier: V,
        workspace_state: W,
        signer: A,
        env_provider: E,
        sig_verifier: SV,
        require_local_env_proof: bool,
    ) -> Self {
        Self {
            store,
            clock,
            redactor,
            hasher,
            verifier,
            workspace_state,
            signer,
            env_provider,
            sig_verifier,
            require_local_env_proof,
            require_git_binding: false,
            allow_cross_task_proof_reuse: false,
            required_completion_suite: None,
        }
    }

    pub fn with_required_completion_suite(
        mut self,
        suite: Option<RequiredCompletionSuite>,
    ) -> Self {
        self.required_completion_suite = suite;
        self
    }

    pub fn with_require_git_binding(mut self, require: bool) -> Self {
        self.require_git_binding = require;
        self
    }

    pub fn with_allow_cross_task_proof_reuse(mut self, allow: bool) -> Self {
        self.allow_cross_task_proof_reuse = allow;
        self
    }

    #[allow(clippy::too_many_arguments)]
    fn sign_and_persist<Tx: LedgerWriteTx>(
        &self,
        tx: &mut Tx,
        state: &mut SessionState,
        actor: &str,
        model_id: Option<&str>,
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
            machine_id: self.signer.machine_id().map(str::to_owned),
            attestation: None,
            prev_hash: state.last_hash.clone(),
            hash: String::new(),
            detail,
        };
        event.hash = self.hasher.compute_event_hash(&event)?;
        event.attestation = self.signer.sign_event(&event)?;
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
                    machine_id: self.signer.machine_id().map(str::to_owned),
                    attestation: None,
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
                audit.attestation = self.signer.sign_event(&audit)?;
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
        self.signer.check_ready()?;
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
        // Probe environment & canonical command hash outside `.arlog/lock`; capture
        // `post_git_state` inside `.arlog/lock` below to eliminate pre-lock TOCTOU.
        let (env_fingerprint, cmd_blake3) = if matches!(&exec_res, Ok(res) if !res.timed_out) {
            let mut env_fp = self.env_provider.capture_environment_fresh();
            if let Some(ref mut fp) = env_fp {
                sanitize_env_fingerprint(fp, &self.redactor);
                fp.validate()?;
            }
            let cmd_hash = self
                .hasher
                .compute_bytes_hash(&canonical_proof_cmd_bytes(program, args));
            (env_fp, cmd_hash)
        } else {
            (None, None)
        };
        let cmd_display = self.format_proof_cmd(program, args);

        self.store.with_write_tx(branch, |tx| {
            let mut state = load_unhalted_state(tx)?;

            match exec_res {
                Ok(res) if !res.timed_out => {
                    let post_git_state = self.workspace_state.capture_workspace_state()?;
                    let bound_git_state =
                        Some(reconcile_proof_git_state(pre_git_state, post_git_state));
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
                        env_fingerprint,
                        env_scrubbed: res.env_scrubbed,
                        env_passed_keys: res.env_passed_keys,
                        cmd_blake3,
                    };
                    self.sign_and_persist(tx, &mut state, VERIFIER_ACTOR, None, detail, "run_proof")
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
        self.signer.check_ready()?;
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

    pub fn append_event_with_model(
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

    pub fn request_human_with_model(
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

    pub fn record_human_decision_with_model(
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

impl<S, C, R, H, V, W, A, E, SV> CommandPort for CommandService<S, C, R, H, V, W, A, E, SV>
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
    fn init_workspace(&self) -> Result<(), ArlogError> {
        self.store.init()
    }

    fn set_goal(&self, branch: &str, goal: Zeroizing<String>) -> Result<Event, ArlogError> {
        self.signer.check_ready()?;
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
        self.signer.check_ready()?;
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
                relocated_from_branch: None,
                relocated_through_seq: None,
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
        self.signer.check_ready()?;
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
                waiver_kind: None,
            };
            self.sign_and_persist(tx, &mut rebuilt_state, actor, None, detail, "unhalt_branch")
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
            ..
        } => {
            let base = task
                .len()
                .saturating_add(note.as_ref().map_or(0, String::len))
                .saturating_add(spec_path.as_ref().map_or(0, String::len))
                .saturating_add(match claim {
                    Some(TaskClaimAction::Reclaim { reason }) => reason.len(),
                    _ => 0,
                });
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
            env_fingerprint,
            ..
        } => {
            let env_bytes = env_fingerprint.as_ref().map_or(0, |fp| {
                fp.os
                    .len()
                    .saturating_add(fp.arch.len())
                    .saturating_add(fp.toolchain.as_ref().map_or(0, String::len))
            });
            task.len()
                .saturating_add(cmd.len())
                .saturating_add(output_snippet.len())
                .saturating_add(env_bytes)
        }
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
        }
        EventDetail::Proof {
            env_fingerprint: Some(fp),
            ..
        } => {
            fp.clamp_toolchain_to_bounds();
        }
        _ => {}
    }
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
) -> Option<(&'a str, String)> {
    let mut active_count = 0usize;
    let mut first_other: Option<(&str, String)> = None;
    for (name, rec) in &state.tasks {
        if let Some(claim) = &rec.claim {
            active_count = active_count.saturating_add(1);
            if name != exclude_task && first_other.is_none() {
                first_other = Some((name.as_str(), claim.display_holder()));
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
    caller_machine_id: Option<&str>,
    caller_tier: AuthorityTier,
    detail: &EventDetail,
) -> Result<(), ClaimPolicyFailure> {
    match detail {
        EventDetail::StateUpdate {
            task,
            status,
            claim,
            ..
        } => {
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
                        && !holder.is_held_by(actor, caller_machine_id)
                    {
                        let holder_label = holder.display_holder();
                        return Err(ClaimPolicyFailure::SecurityAudit {
                            action: "claim_task",
                            reason: format!(
                                "actor `{actor}` attempted to claim task `{task}` already held by `{holder_label}`"
                            ),
                            err: ArlogError::TaskClaimConflict {
                                task: task.clone(),
                                holder: holder_label,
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
                                active_holder,
                                attempted_task: task.clone(),
                            },
                        });
                    }
                    Ok(())
                }
                Some(TaskClaimAction::Release) => {
                    if let Some(holder) = existing_claim
                        && !holder.is_held_by(actor, caller_machine_id)
                        && caller_tier != AuthorityTier::HumanCli
                    {
                        let holder_label = holder.display_holder();
                        return Err(ClaimPolicyFailure::SecurityAudit {
                            action: "release_task_claim",
                            reason: format!(
                                "actor `{actor}` attempted to release claim on `{task}` held by `{holder_label}`"
                            ),
                            err: ArlogError::UnauthorizedTaskMutation {
                                task: task.clone(),
                                holder: holder_label,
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
                                active_holder,
                                attempted_task: task.clone(),
                            },
                        });
                    }
                    Ok(())
                }
                None => {
                    if let Some(holder) = existing_claim
                        && !holder.is_held_by(actor, caller_machine_id)
                        && caller_tier != AuthorityTier::HumanCli
                    {
                        let holder_label = holder.display_holder();
                        return Err(ClaimPolicyFailure::SecurityAudit {
                            action: "append_event:state_update",
                            reason: format!(
                                "actor `{actor}` attempted state_update on claimed task `{task}` held by `{holder_label}`"
                            ),
                            err: ArlogError::UnauthorizedTaskMutation {
                                task: task.clone(),
                                holder: holder_label,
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
                && !holder.is_held_by(actor, caller_machine_id)
                && caller_tier != AuthorityTier::HumanCli
            {
                let holder_label = holder.display_holder();
                return Err(ClaimPolicyFailure::SecurityAudit {
                    action: "append_event:file_diff",
                    reason: format!(
                        "actor `{actor}` attempted file_diff on claimed task `{task}` held by `{holder_label}`"
                    ),
                    err: ArlogError::UnauthorizedTaskMutation {
                        task: task.clone(),
                        holder: holder_label,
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
                && !holder.is_held_by(actor, caller_machine_id)
                && caller_tier != AuthorityTier::HumanCli
            {
                let holder_label = holder.display_holder();
                return Err(ClaimPolicyFailure::SecurityAudit {
                    action: "append_event:rationale",
                    reason: format!(
                        "actor `{actor}` attempted rationale on claimed task `{task}` held by `{holder_label}`"
                    ),
                    err: ArlogError::UnauthorizedTaskMutation {
                        task: task.clone(),
                        holder: holder_label,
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

fn ensure_no_branch_blocking_gate(state: &SessionState) -> Result<(), ArlogError> {
    if let Some(gate) = state.pending_gates.values().find(|g| g.blocking) {
        return Err(ArlogError::TaskBlockedByHumanGate {
            task: gate.task.clone(),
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
            truncation_reasons,
            truncated_paths,
            ..
        } => GitStateBinding::Git {
            head_sha,
            is_dirty,
            working_tree_digest,
            untracked_policy,
            digest_truncated,
            mutated_during_proof: true,
            truncation_reasons,
            truncated_paths,
        },
        GitStateBinding::NotAGitRepo => match pre {
            GitStateBinding::Git {
                head_sha,
                is_dirty,
                working_tree_digest,
                untracked_policy,
                digest_truncated,
                truncation_reasons,
                truncated_paths,
                ..
            } => GitStateBinding::Git {
                head_sha,
                is_dirty,
                working_tree_digest,
                untracked_policy,
                digest_truncated,
                mutated_during_proof: true,
                truncation_reasons,
                truncated_paths,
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
    require_git_binding: bool,
) -> Result<(), ArlogError> {
    let Some(proof_binding) = proof_git_state else {
        if require_git_binding {
            return Err(ArlogError::StaleProof {
                task: task.to_owned(),
                proof_seq,
                reason: "proof lacks git state binding and require_git_binding is enabled"
                    .to_owned(),
            });
        }
        // Legacy pre-Slice-15 Proof without git_state remains backward-compatible.
        return Ok(());
    };
    let current = current_workspace_state.ok_or_else(|| ArlogError::WorkspaceStateUnavailable {
        reason: "current workspace git state was not captured prior to completion".to_owned(),
    })?;

    match (proof_binding, current) {
        (GitStateBinding::NotAGitRepo, GitStateBinding::NotAGitRepo) => {
            if require_git_binding {
                Err(ArlogError::StaleProof {
                    task: task.to_owned(),
                    proof_seq,
                    reason: "workspace is not a git repository and require_git_binding is enabled"
                        .to_owned(),
                })
            } else {
                Ok(())
            }
        }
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
                truncation_reasons,
                truncated_paths,
                ..
            },
            _,
        ) => {
            let diag = format_truncation_diagnostics(truncation_reasons, truncated_paths);
            let reason = if diag.is_empty() {
                "proof working-tree digest was truncated; cannot verify freshness".to_owned()
            } else {
                format!("proof working-tree digest was truncated ({diag}); cannot verify freshness")
            };
            Err(ArlogError::StaleProof {
                task: task.to_owned(),
                proof_seq,
                reason,
            })
        }
        (
            _,
            GitStateBinding::Git {
                digest_truncated: true,
                truncation_reasons,
                truncated_paths,
                ..
            },
        ) => {
            let diag = format_truncation_diagnostics(truncation_reasons, truncated_paths);
            let reason = if diag.is_empty() {
                "current workspace working-tree digest is truncated; cannot verify freshness"
                    .to_owned()
            } else {
                format!(
                    "current workspace working-tree digest is truncated ({diag}); cannot verify freshness"
                )
            };
            Err(ArlogError::StaleProof {
                task: task.to_owned(),
                proof_seq,
                reason,
            })
        }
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

struct CompletionCheckContext<'a, H, SV> {
    current_workspace_state: Option<&'a GitStateBinding>,
    current_env: Option<&'a EnvFingerprint>,
    local_machine_id: Option<&'a str>,
    require_local_env_proof: bool,
    require_git_binding: bool,
    allow_cross_task_proof_reuse: bool,
    hasher: &'a H,
    sig_verifier: &'a SV,
    registry: Option<&'a MachineRegistry>,
    required_completion_suite: Option<&'a RequiredCompletionSuite>,
}

fn validate_cross_task_clean_git_requirement(
    task: &str,
    proof_seq: u64,
    proof_git_state: Option<&GitStateBinding>,
    current_workspace_state: Option<&GitStateBinding>,
) -> Result<(), ArlogError> {
    match proof_git_state {
        Some(GitStateBinding::Git {
            head_sha: Some(_),
            is_dirty: false,
            digest_truncated: false,
            mutated_during_proof: false,
            ..
        }) => {}
        Some(GitStateBinding::Git {
            digest_truncated: true,
            truncation_reasons,
            truncated_paths,
            ..
        }) => {
            let diag = format_truncation_diagnostics(truncation_reasons, truncated_paths);
            let reason = if diag.is_empty() {
                "cross-task proof reuse requires a non-truncated clean Git working tree".to_owned()
            } else {
                format!(
                    "cross-task proof reuse rejected because proof digest was truncated ({diag})"
                )
            };
            return Err(ArlogError::StaleProof {
                task: task.to_owned(),
                proof_seq,
                reason,
            });
        }
        _ => {
            return Err(ArlogError::StaleProof {
                task: task.to_owned(),
                proof_seq,
                reason:
                    "cross-task proof reuse requires a committed Git HEAD with a clean working tree"
                        .to_owned(),
            });
        }
    }
    match current_workspace_state {
        Some(GitStateBinding::Git {
            head_sha: Some(_),
            is_dirty: false,
            digest_truncated: false,
            mutated_during_proof: false,
            ..
        }) => Ok(()),
        Some(GitStateBinding::Git {
            digest_truncated: true,
            truncation_reasons,
            truncated_paths,
            ..
        }) => {
            let diag = format_truncation_diagnostics(truncation_reasons, truncated_paths);
            let reason = if diag.is_empty() {
                "cross-task proof reuse requires a non-truncated clean local Git working tree"
                    .to_owned()
            } else {
                format!(
                    "cross-task proof reuse rejected because local digest is truncated ({diag})"
                )
            };
            Err(ArlogError::StaleProof {
                task: task.to_owned(),
                proof_seq,
                reason,
            })
        }
        _ => Err(ArlogError::StaleProof {
            task: task.to_owned(),
            proof_seq,
            reason:
                "cross-task proof reuse requires a clean local Git working tree on the matching commit"
                    .to_owned(),
        }),
    }
}

fn validate_remote_clean_git_requirement(
    task: &str,
    proof_seq: u64,
    proof_git_state: Option<&GitStateBinding>,
    current_workspace_state: Option<&GitStateBinding>,
) -> Result<(), ArlogError> {
    match proof_git_state {
        Some(GitStateBinding::Git {
            head_sha: Some(_),
            is_dirty: false,
            digest_truncated: false,
            mutated_during_proof: false,
            ..
        }) => {}
        _ => {
            return Err(ArlogError::StaleProof {
                task: task.to_owned(),
                proof_seq,
                reason: "remote proof requires a committed Git HEAD with a clean working tree"
                    .to_owned(),
            });
        }
    }
    match current_workspace_state {
        Some(GitStateBinding::Git {
            head_sha: Some(_),
            is_dirty: false,
            digest_truncated: false,
            mutated_during_proof: false,
            ..
        }) => Ok(()),
        _ => Err(ArlogError::StaleProof {
            task: task.to_owned(),
            proof_seq,
            reason: "local workspace must have a clean Git working tree on the matching commit to accept a remote proof"
                .to_owned(),
        }),
    }
}

fn verify_cited_event_integrity_and_attestation<H: Hasher, SV: SignatureVerifier>(
    branch: &str,
    seq: u64,
    referenced: &Event,
    ctx: &CompletionCheckContext<'_, H, SV>,
) -> Result<(), ArlogError> {
    referenced.validate_envelope()?;
    if !ctx.hasher.verify_event_hash(referenced)? {
        let expected = ctx.hasher.compute_event_hash(referenced)?;
        return Err(ArlogError::HashChainMismatch {
            branch: branch.to_owned(),
            seq,
            expected,
            found: referenced.hash.clone(),
        });
    }

    // Fail closed on forged, untrusted, revoked, or unattested completion evidence
    // whenever the workspace is enrolled or the event carries machine/attestation metadata.
    if referenced.machine_id.is_some() || referenced.attestation.is_some() {
        let Some(reg) = ctx.registry else {
            return Err(ArlogError::SignatureVerificationFailed {
                seq: Some(seq),
                machine_id: referenced.machine_id.clone().unwrap_or_default(),
                reason:
                    "workspace has no .arlog/machines.json registry to verify event attestation"
                        .to_owned(),
            });
        };
        match ctx.sig_verifier.verify_event_attestation(referenced, reg)? {
            AttestationStatus::Verified { .. } => Ok(()),
            AttestationStatus::Invalid { machine_id, reason } => {
                Err(ArlogError::SignatureVerificationFailed {
                    seq: Some(seq),
                    machine_id,
                    reason,
                })
            }
            AttestationStatus::UntrustedMachine { machine_id } => {
                Err(ArlogError::SignatureVerificationFailed {
                    seq: Some(seq),
                    machine_id,
                    reason: "evidence signed by unenrolled or untrusted machine".to_owned(),
                })
            }
            AttestationStatus::RevokedMachine { machine_id } => {
                Err(ArlogError::SignatureVerificationFailed {
                    seq: Some(seq),
                    machine_id,
                    reason: "evidence signed by revoked machine".to_owned(),
                })
            }
            AttestationStatus::UnsignedLegacy => Err(ArlogError::SignatureVerificationFailed {
                seq: Some(seq),
                machine_id: referenced.machine_id.clone().unwrap_or_default(),
                reason: "evidence event lacks cryptographic attestation".to_owned(),
            }),
        }
    } else if ctx.registry.is_some() {
        Err(ArlogError::SignatureVerificationFailed {
            seq: Some(seq),
            machine_id: String::new(),
            reason: "enrolled workspace requires Ed25519-attested evidence for task completion"
                .to_owned(),
        })
    } else {
        Ok(())
    }
}

fn validate_single_green_proof<Tx: LedgerWriteTx, H: Hasher, SV: SignatureVerifier>(
    tx: &mut Tx,
    state: &SessionState,
    task: &str,
    seq: u64,
    ctx: &CompletionCheckContext<'_, H, SV>,
) -> Result<(Option<String>, bool), ArlogError> {
    let referenced = tx
        .read_event(seq)?
        .ok_or_else(|| ArlogError::InvalidCompletionEvidence {
            task: task.to_owned(),
            reason: "referenced proof event not found on branch timeline",
        })?;
    verify_cited_event_integrity_and_attestation(tx.branch(), seq, &referenced, ctx)?;

    let EventDetail::Proof {
        task: proof_task,
        exit_code,
        stage,
        verified_by_os,
        git_state,
        env_fingerprint,
        cmd_blake3,
        ..
    } = &referenced.detail
    else {
        return Err(ArlogError::InvalidCompletionEvidence {
            task: task.to_owned(),
            reason: "completion evidence must reference a Proof event",
        });
    };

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
    let is_cross_task = proof_task != task;
    if is_cross_task {
        if !ctx.allow_cross_task_proof_reuse {
            return Err(ArlogError::InvalidCompletionEvidence {
                task: task.to_owned(),
                reason: "proof event task does not match StateUpdate task",
            });
        }
        if let Some(src_fail_seq) = state
            .tasks
            .get(proof_task.as_str())
            .and_then(|record| record.last_failed_proof_seq)
            && seq <= src_fail_seq
        {
            return Err(ArlogError::InvalidCompletionEvidence {
                task: task.to_owned(),
                reason: "cross-task proof predates a failed proof on its source task",
            });
        }
        validate_cross_task_clean_git_requirement(
            task,
            seq,
            git_state.as_ref(),
            ctx.current_workspace_state,
        )?;
    }

    // Remote attested proofs require a clean Git working tree on a matching committed HEAD.
    let is_remote = referenced
        .machine_id
        .as_deref()
        .is_some_and(|proof_mid| ctx.local_machine_id != Some(proof_mid));
    if is_remote {
        validate_remote_clean_git_requirement(
            task,
            seq,
            git_state.as_ref(),
            ctx.current_workspace_state,
        )?;
    }

    validate_proof_git_freshness(
        task,
        seq,
        git_state.as_ref(),
        ctx.current_workspace_state,
        ctx.require_git_binding,
    )?;

    // Opt-in local policy: require proof environment fingerprint to match local host/toolchain.
    if ctx.require_local_env_proof {
        let Some(local_env) = ctx.current_env else {
            return Err(ArlogError::StaleProof {
                task: task.to_owned(),
                proof_seq: seq,
                reason:
                    "local environment fingerprint unavailable while require_local_env_proof is enabled"
                        .to_owned(),
            });
        };
        let Some(proof_env) = env_fingerprint else {
            return Err(ArlogError::StaleProof {
                task: task.to_owned(),
                proof_seq: seq,
                reason:
                    "proof lacks environment fingerprint while require_local_env_proof is enabled"
                        .to_owned(),
            });
        };
        if proof_env != local_env {
            return Err(ArlogError::StaleProof {
                task: task.to_owned(),
                proof_seq: seq,
                reason: format!(
                    "proof environment `{}` differs from local environment `{}` (require_local_env_proof is enabled)",
                    proof_env.display_token(),
                    local_env.display_token()
                ),
            });
        }
    }

    Ok((cmd_blake3.clone(), is_cross_task))
}

fn validate_completion_evidence<Tx: LedgerWriteTx, H: Hasher, SV: SignatureVerifier>(
    tx: &mut Tx,
    state: &SessionState,
    task: &str,
    evidence: &CompletionEvidence,
    ctx: &CompletionCheckContext<'_, H, SV>,
) -> Result<(), ArlogError> {
    evidence.validate_bounds(task)?;
    match evidence {
        CompletionEvidence::Proof { seq } => {
            let (cmd_hash, is_cross_task) =
                validate_single_green_proof(tx, state, task, *seq, ctx)?;
            let task_record = state.tasks.get(task);
            if let Some(fail_seq) = task_record.and_then(|record| record.last_failed_proof_seq)
                && *seq <= fail_seq
            {
                return Err(ArlogError::InvalidCompletionEvidence {
                    task: task.to_owned(),
                    reason: "proof predates a failed proof for this task",
                });
            }
            if !is_cross_task {
                let is_latest =
                    task_record.and_then(|record| record.latest_proof_seq) == Some(*seq);
                if !is_latest {
                    return Err(ArlogError::InvalidCompletionEvidence {
                        task: task.to_owned(),
                        reason: "proof is stale or superseded by a newer proof for this task",
                    });
                }
            }
            if let Some(suite) = ctx.required_completion_suite {
                let missing =
                    evaluate_required_suite_coverage(suite, &[cmd_hash.as_deref()], ctx.hasher);
                if !missing.is_empty() {
                    return Err(ArlogError::RequiredSuiteIncomplete {
                        task: task.to_owned(),
                        required_suite: suite.name.clone(),
                        missing_steps: missing,
                    });
                }
            }
            Ok(())
        }
        CompletionEvidence::ProofSet { seqs } => {
            let task_record = state.tasks.get(task);
            let last_failed_seq = task_record.and_then(|record| record.last_failed_proof_seq);
            let mut cmd_hashes: Vec<Option<String>> = Vec::with_capacity(seqs.len());
            let mut max_same_task_seq: Option<u64> = None;
            for &seq in seqs {
                if let Some(fail_seq) = last_failed_seq
                    && seq <= fail_seq
                {
                    return Err(ArlogError::InvalidCompletionEvidence {
                        task: task.to_owned(),
                        reason: "proof in proof_set predates a failed proof for this task",
                    });
                }
                let (cmd_hash, is_cross_task) =
                    validate_single_green_proof(tx, state, task, seq, ctx)?;
                if !is_cross_task {
                    max_same_task_seq = Some(max_same_task_seq.map_or(seq, |prev| prev.max(seq)));
                }
                cmd_hashes.push(cmd_hash);
            }
            if let Some(max_same) = max_same_task_seq {
                let is_latest =
                    task_record.and_then(|record| record.latest_proof_seq) == Some(max_same);
                if !is_latest {
                    return Err(ArlogError::InvalidCompletionEvidence {
                        task: task.to_owned(),
                        reason: "proof_set must include the latest proof for this task",
                    });
                }
            }
            if let Some(suite) = ctx.required_completion_suite {
                let hash_refs: Vec<Option<&str>> =
                    cmd_hashes.iter().map(Option::as_deref).collect();
                let missing = evaluate_required_suite_coverage(suite, &hash_refs, ctx.hasher);
                if !missing.is_empty() {
                    return Err(ArlogError::RequiredSuiteIncomplete {
                        task: task.to_owned(),
                        required_suite: suite.name.clone(),
                        missing_steps: missing,
                    });
                }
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
            verify_cited_event_integrity_and_attestation(
                tx.branch(),
                *decision_seq,
                &referenced,
                ctx,
            )?;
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
