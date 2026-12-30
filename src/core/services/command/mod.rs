mod completion;
mod events;
mod proof;
mod validation;

use zeroize::Zeroizing;

use crate::core::domain::{
    AuthorityTier, BranchMeta, Event, EventDetail, HumanDecisionInput, HumanRequestInput,
    MAX_EVENT_BYTES, ProofSuiteRunResult, ProofSuiteStep, RequiredCompletionSuite,
    SCHEMA_VERSION_V1, SaeDecision, SecurityViolation, SessionState, TaskClaimAction,
    VERIFIER_ACTOR, validate_branch_name, validate_identifier,
};
use crate::core::ports::{
    ActorContext, Clock, CommandPort, EnvironmentProvider, EventSigner, Hasher, LedgerStore,
    LedgerWriteTx, NoopEnvironmentProvider, NoopEventSigner, NoopSignatureVerifier,
    NoopWorkspaceStateProvider, ProofRunner, Redactor, SignatureVerifier, WorkspaceStateProvider,
};
use crate::error::ArlogError;

use super::replay::replay_state_until;
use super::{
    DEFAULT_GOAL_ACTOR, MAX_AUDIT_ACTION_BYTES, MAX_AUDIT_REASON_BYTES,
    MAX_PROOF_CMD_DISPLAY_BYTES, MAX_RAW_INPUT_BYTES,
};
use validation::{load_unhalted_state, push_bounded, trim_utf8_safe};

pub(super) const REDACT_MARKER_PREFIX: &str = "[REDACTED:";

#[derive(Debug, Clone, Default)]
pub struct CommandServiceConfig {
    pub require_local_env_proof: bool,
    pub require_git_binding: bool,
    pub allow_cross_task_proof_reuse: bool,
    pub required_completion_suite: Option<RequiredCompletionSuite>,
}

pub struct CommandPorts<
    W = NoopWorkspaceStateProvider,
    A = NoopEventSigner,
    E = NoopEnvironmentProvider,
    SV = NoopSignatureVerifier,
> {
    pub workspace_state: W,
    pub signer: A,
    pub env_provider: E,
    pub sig_verifier: SV,
}

impl Default for CommandPorts {
    fn default() -> Self {
        Self {
            workspace_state: NoopWorkspaceStateProvider,
            signer: NoopEventSigner,
            env_provider: NoopEnvironmentProvider,
            sig_verifier: NoopSignatureVerifier,
        }
    }
}

impl<W, A, E, SV> CommandPorts<W, A, E, SV> {
    pub fn with_workspace_state<W2>(self, workspace_state: W2) -> CommandPorts<W2, A, E, SV> {
        CommandPorts {
            workspace_state,
            signer: self.signer,
            env_provider: self.env_provider,
            sig_verifier: self.sig_verifier,
        }
    }

    pub fn with_signer<A2>(self, signer: A2) -> CommandPorts<W, A2, E, SV> {
        CommandPorts {
            workspace_state: self.workspace_state,
            signer,
            env_provider: self.env_provider,
            sig_verifier: self.sig_verifier,
        }
    }

    pub fn with_env_provider<E2>(self, env_provider: E2) -> CommandPorts<W, A, E2, SV> {
        CommandPorts {
            workspace_state: self.workspace_state,
            signer: self.signer,
            env_provider,
            sig_verifier: self.sig_verifier,
        }
    }

    pub fn with_sig_verifier<SV2>(self, sig_verifier: SV2) -> CommandPorts<W, A, E, SV2> {
        CommandPorts {
            workspace_state: self.workspace_state,
            signer: self.signer,
            env_provider: self.env_provider,
            sig_verifier,
        }
    }
}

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
        Self::with_ports(
            store,
            clock,
            redactor,
            hasher,
            verifier,
            CommandPorts::default(),
            CommandServiceConfig::default(),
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
    pub fn with_ports(
        store: S,
        clock: C,
        redactor: R,
        hasher: H,
        verifier: V,
        ports: CommandPorts<W, A, E, SV>,
        config: CommandServiceConfig,
    ) -> Self {
        Self {
            store,
            clock,
            redactor,
            hasher,
            verifier,
            workspace_state: ports.workspace_state,
            signer: ports.signer,
            env_provider: ports.env_provider,
            sig_verifier: ports.sig_verifier,
            require_local_env_proof: config.require_local_env_proof,
            require_git_binding: config.require_git_binding,
            allow_cross_task_proof_reuse: config.allow_cross_task_proof_reuse,
            required_completion_suite: config.required_completion_suite,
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

    pub fn with_require_local_env_proof(mut self, require: bool) -> Self {
        self.require_local_env_proof = require;
        self
    }

    pub fn with_allow_cross_task_proof_reuse(mut self, allow: bool) -> Self {
        self.allow_cross_task_proof_reuse = allow;
        self
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn sign_and_persist<Tx: LedgerWriteTx>(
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

    pub(super) fn record_sae_violation<Tx: LedgerWriteTx, T>(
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

    pub(super) fn redact_and_bound(&self, raw: &str, max_bytes: usize) -> String {
        let raw_cap = max_bytes.saturating_mul(2);
        let bounded_raw = Zeroizing::new(trim_utf8_safe(raw, raw_cap).to_owned());
        let sanitized = self.redactor.sanitize_text(bounded_raw);
        trim_utf8_safe(&sanitized, max_bytes).to_owned()
    }

    pub(super) fn format_proof_cmd(&self, program: &str, args: &[&str]) -> String {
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
    pub(super) fn reject_oversized_raw_input<T>(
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

    fn clear_goal(&self, branch: &str) -> Result<Event, ArlogError> {
        self.clear_goal_impl(branch)
    }

    fn append_event<'a>(
        &self,
        branch: &str,
        actor: impl Into<ActorContext<'a>>,
        caller_tier: AuthorityTier,
        payload: EventDetail,
    ) -> Result<Event, ArlogError> {
        let ctx = actor.into();
        self.append_event_impl(branch, ctx.actor, ctx.model_id, caller_tier, payload)
    }

    fn manage_task_claim(
        &self,
        branch: &str,
        actor: &str,
        caller_tier: AuthorityTier,
        task: &str,
        action: TaskClaimAction,
    ) -> Result<Event, ArlogError> {
        self.manage_task_claim_impl(branch, actor, caller_tier, task, action)
    }

    fn run_proof_with_timeout(
        &self,
        branch: &str,
        task: &str,
        program: &str,
        args: &[&str],
        timeout_override_secs: Option<u64>,
    ) -> Result<Event, ArlogError> {
        self.run_proof_with_timeout_impl(branch, task, program, args, timeout_override_secs)
    }

    fn run_proof_suite(
        &self,
        branch: &str,
        task: &str,
        steps: &[ProofSuiteStep],
    ) -> Result<ProofSuiteRunResult, ArlogError> {
        self.run_proof_suite_impl(branch, task, steps)
    }

    fn request_human<'a>(
        &self,
        branch: &str,
        actor: impl Into<ActorContext<'a>>,
        req: HumanRequestInput,
    ) -> Result<Event, ArlogError> {
        let ctx = actor.into();
        self.request_human_impl(branch, ctx.actor, ctx.model_id, req)
    }

    fn record_human_decision<'a>(
        &self,
        branch: &str,
        actor: impl Into<ActorContext<'a>>,
        dec: HumanDecisionInput,
    ) -> Result<Event, ArlogError> {
        let ctx = actor.into();
        self.record_human_decision_impl(branch, ctx.actor, ctx.model_id, dec)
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
