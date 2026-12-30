use zeroize::Zeroizing;

use crate::core::domain::{
    AuthorityTier, BranchMeta, Event, EventDetail, HumanDecisionInput, HumanRequestInput,
    MachineRegistry, ProofSuiteRunResult, ProofSuiteStep, SessionState, TaskClaimAction,
    TaskContextPacket,
};
use crate::core::ports::SignatureVerifier;
use crate::core::services::{
    AttestationVerificationSummary, AuditContext, AuditDigestOutput, AuditDigestRequest,
    ChainVerificationReport, EventFilter, EventInspection, LedgerStats, ProofDetail,
    ProofDetailRequest,
};
use crate::error::ArlogError;

/// Identifies the acting principal (human or agent) and optional LLM model ID for
/// Tier-1/Tier-2 ledger writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActorContext<'a> {
    pub actor: &'a str,
    pub model_id: Option<&'a str>,
}

impl<'a> ActorContext<'a> {
    pub const fn new(actor: &'a str) -> Self {
        Self {
            actor,
            model_id: None,
        }
    }

    pub const fn with_model_id(mut self, model_id: Option<&'a str>) -> Self {
        self.model_id = model_id;
        self
    }
}

impl<'a> From<&'a str> for ActorContext<'a> {
    fn from(actor: &'a str) -> Self {
        Self::new(actor)
    }
}

impl<'a> From<&'a String> for ActorContext<'a> {
    fn from(actor: &'a String) -> Self {
        Self::new(actor.as_str())
    }
}

pub trait CommandPort {
    fn init_workspace(&self) -> Result<(), ArlogError>;

    fn set_goal(&self, branch: &str, goal: Zeroizing<String>) -> Result<Event, ArlogError>;

    fn clear_goal(&self, branch: &str) -> Result<Event, ArlogError>;

    fn append_event<'a>(
        &self,
        branch: &str,
        actor: impl Into<ActorContext<'a>>,
        caller_tier: AuthorityTier,
        payload: EventDetail,
    ) -> Result<Event, ArlogError>;

    fn manage_task_claim(
        &self,
        branch: &str,
        actor: &str,
        caller_tier: AuthorityTier,
        task: &str,
        action: TaskClaimAction,
    ) -> Result<Event, ArlogError>;

    fn run_proof_with_timeout(
        &self,
        branch: &str,
        task: &str,
        program: &str,
        args: &[&str],
        timeout_override_secs: Option<u64>,
    ) -> Result<Event, ArlogError>;

    fn run_proof(
        &self,
        branch: &str,
        task: &str,
        program: &str,
        args: &[&str],
    ) -> Result<Event, ArlogError> {
        self.run_proof_with_timeout(branch, task, program, args, None)
    }

    fn run_proof_suite(
        &self,
        branch: &str,
        task: &str,
        steps: &[ProofSuiteStep],
    ) -> Result<ProofSuiteRunResult, ArlogError>;

    fn request_human<'a>(
        &self,
        branch: &str,
        actor: impl Into<ActorContext<'a>>,
        req: HumanRequestInput,
    ) -> Result<Event, ArlogError>;

    fn record_human_decision<'a>(
        &self,
        branch: &str,
        actor: impl Into<ActorContext<'a>>,
        dec: HumanDecisionInput,
    ) -> Result<Event, ArlogError>;

    fn fork_branch(
        &self,
        source_branch: &str,
        at_seq: u64,
        new_branch: &str,
    ) -> Result<BranchMeta, ArlogError>;

    fn unhalt_branch(
        &self,
        branch: &str,
        actor: &str,
        reason: Zeroizing<String>,
    ) -> Result<Event, ArlogError>;
}

pub trait QueryPort {
    fn get_state(&self, branch: &str) -> Result<SessionState, ArlogError>;

    fn get_recent_events(
        &self,
        branch: &str,
        limit: usize,
        since_seq: Option<u64>,
    ) -> Result<Vec<Event>, ArlogError>;

    fn get_filtered_events_with_tip(
        &self,
        branch: &str,
        filter: &EventFilter,
        limit: usize,
        since_seq: Option<u64>,
    ) -> Result<(Vec<Event>, u64), ArlogError>;

    fn get_filtered_events(
        &self,
        branch: &str,
        filter: &EventFilter,
        limit: usize,
        since_seq: Option<u64>,
    ) -> Result<Vec<Event>, ArlogError> {
        self.get_filtered_events_with_tip(branch, filter, limit, since_seq)
            .map(|(events, _)| events)
    }

    fn get_handoff(&self, branch: &str, tail_limit: usize) -> Result<String, ArlogError>;

    fn get_task_handoff(
        &self,
        branch: &str,
        task: &str,
        max_bytes: usize,
    ) -> Result<String, ArlogError>;

    fn get_task_context(&self, branch: &str, task: &str) -> Result<TaskContextPacket, ArlogError>;

    fn get_event(&self, branch: &str, seq: u64) -> Result<Event, ArlogError>;

    fn get_event_inspection(
        &self,
        branch: &str,
        seq: u64,
        proof_offset: usize,
        proof_max_bytes: usize,
        require_proof_slice_flags: bool,
    ) -> Result<EventInspection, ArlogError>;

    fn get_proof_detail(
        &self,
        branch: &str,
        req: &ProofDetailRequest,
    ) -> Result<ProofDetail, ArlogError>;

    fn get_ledger_stats(
        &self,
        branch: &str,
        session_md_last_seq: Option<u64>,
    ) -> Result<LedgerStats, ArlogError>;

    fn get_audit_digest<V: SignatureVerifier>(
        &self,
        branch: &str,
        ctx: &AuditContext<'_, V>,
        req: &AuditDigestRequest,
    ) -> Result<AuditDigestOutput, ArlogError>;

    fn verify_chain(&self, branch: &str) -> Result<u64, ArlogError>;

    fn verify_branch_full<V: SignatureVerifier>(
        &self,
        branch: &str,
        sig_verifier: &V,
    ) -> Result<ChainVerificationReport, ArlogError>;

    fn verify_attestations<V: SignatureVerifier>(
        &self,
        branch: &str,
        registry: Option<&MachineRegistry>,
        sig_verifier: &V,
    ) -> Result<AttestationVerificationSummary, ArlogError>;

    fn replay_at(&self, branch: &str, target_seq: u64) -> Result<SessionState, ArlogError>;

    fn list_branches(&self) -> Result<Vec<String>, ArlogError>;
}
