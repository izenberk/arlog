mod rules_integrity;
mod rules_workflow;

use rules_integrity::{
    collect_attestation_flags, collect_policy_seal_flags, collect_proof_flags,
    collect_required_suite_flags,
};
use rules_workflow::{
    collect_gate_and_security_flags, collect_identity_flags, collect_live_workspace_flags,
    collect_recent_event_refs, collect_task_flags, collect_task_summaries,
    collect_test_tampering_flags,
};

use std::collections::BTreeMap;

use serde::Serialize;

use crate::core::domain::{
    DEFAULT_AUDIT_DIGEST_MAX_CHARS, EnvFingerprint, Event, GitStateBinding, MAX_AUDIT_DIGEST_BYTES,
    MAX_AUDIT_DIGEST_MAX_CHARS, MIN_AUDIT_DIGEST_MAX_CHARS, MachineRegistry, PolicySealStatus,
    ProofStage, RequiredCompletionSuite, SessionState, UNTRUSTED_DATA_TRUST_LABEL,
    strip_invisible_spoof_chars, truncate_utf8_summary, validate_identifier,
};
use crate::core::ports::{Hasher, NoopSignatureVerifier, SignatureVerifier};
use crate::core::services::replay::verify_event_chain;
use crate::error::ArlogError;

use super::{EventKind, event_task_name};

pub(super) const MAX_RECENT_DIGEST_EVENTS: usize = 20;
pub(super) const MAX_FLAG_DETAIL_BYTES: usize = 160;
pub(super) const MAX_EVENT_SUMMARY_BYTES: usize = 140;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditDigestRequest {
    pub task: Option<String>,
    pub since_seq: Option<u64>,
    pub max_chars: usize,
}

impl AuditDigestRequest {
    pub fn validate(&self) -> Result<(), ArlogError> {
        if !(MIN_AUDIT_DIGEST_MAX_CHARS..=MAX_AUDIT_DIGEST_MAX_CHARS).contains(&self.max_chars) {
            return Err(ArlogError::InvalidInput {
                field: "max_chars",
                reason: "must be between 512 and 16384 characters",
            });
        }
        if let Some(task) = &self.task {
            validate_identifier("task", task)?;
        }
        Ok(())
    }
}

impl Default for AuditDigestRequest {
    fn default() -> Self {
        Self {
            task: None,
            since_seq: None,
            max_chars: DEFAULT_AUDIT_DIGEST_MAX_CHARS,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RiskSeverity {
    Critical,
    High,
    Medium,
    Low,
}

impl RiskSeverity {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Critical => "CRITICAL",
            Self::High => "HIGH",
            Self::Medium => "MEDIUM",
            Self::Low => "LOW",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RiskFlagCode {
    BranchHalted,
    ChainIntegrityFailed,
    ConfigSealMismatch,
    UntrustedMachineSignature,
    UnverifiedProof,
    WaiverCompletion,
    NonCodeWaiverCodeDiff,
    ProofMutatedWorkspace,
    ProofDigestTruncated,
    UnresolvedBlockingGate,
    TaskClaimViolation,
    SecurityAlert,
    ForcedClaimReclaim,
    FailedProofUnrecovered,
    HighRetryLoop,
    CrossEnvProofMismatch,
    MissingRequiredSuiteProof,
    ProofEnvUnscrubbed,
    ZeroTestsDetected,
    TestSuiteModified,
    AbandonedFailedTask,
    ExternalSymlinkInTree,
    PostCompletionDrift,
    LiveWorkspaceProbeFailed,
    UnsealedConfig,
    ProofDirtyTree,
    ProofNonGit,
    StaleOpenTask,
    MissingTaskRationale,
    SupersededProofRisk,
    NonCodeWaiverCompletion,
    CrossTaskProofReuse,
    SingleIdentityExecution,
}

impl RiskFlagCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BranchHalted => "BRANCH_HALTED",
            Self::ChainIntegrityFailed => "CHAIN_INTEGRITY_FAILED",
            Self::ConfigSealMismatch => "CONFIG_SEAL_MISMATCH",
            Self::UntrustedMachineSignature => "UNTRUSTED_MACHINE_SIGNATURE",
            Self::UnverifiedProof => "UNVERIFIED_PROOF",
            Self::WaiverCompletion => "WAIVER_COMPLETION",
            Self::NonCodeWaiverCodeDiff => "NON_CODE_WAIVER_CODE_DIFF",
            Self::ProofMutatedWorkspace => "PROOF_MUTATED_WORKSPACE",
            Self::ProofDigestTruncated => "PROOF_DIGEST_TRUNCATED",
            Self::UnresolvedBlockingGate => "UNRESOLVED_BLOCKING_GATE",
            Self::TaskClaimViolation => "TASK_CLAIM_VIOLATION",
            Self::SecurityAlert => "SECURITY_ALERT",
            Self::ForcedClaimReclaim => "FORCED_CLAIM_RECLAIM",
            Self::FailedProofUnrecovered => "FAILED_PROOF_UNRECOVERED",
            Self::HighRetryLoop => "HIGH_RETRY_LOOP",
            Self::CrossEnvProofMismatch => "CROSS_ENV_PROOF_MISMATCH",
            Self::MissingRequiredSuiteProof => "MISSING_REQUIRED_SUITE_PROOF",
            Self::ProofEnvUnscrubbed => "PROOF_ENV_UNSCRUBBED",
            Self::ZeroTestsDetected => "ZERO_TESTS_DETECTED",
            Self::TestSuiteModified => "TEST_SUITE_MODIFIED",
            Self::AbandonedFailedTask => "ABANDONED_FAILED_TASK",
            Self::ExternalSymlinkInTree => "EXTERNAL_SYMLINK_IN_TREE",
            Self::PostCompletionDrift => "POST_COMPLETION_DRIFT",
            Self::LiveWorkspaceProbeFailed => "LIVE_WORKSPACE_PROBE_FAILED",
            Self::UnsealedConfig => "UNSEALED_CONFIG",
            Self::ProofDirtyTree => "PROOF_DIRTY_TREE",
            Self::ProofNonGit => "PROOF_NON_GIT",
            Self::StaleOpenTask => "STALE_OPEN_TASK",
            Self::MissingTaskRationale => "MISSING_TASK_RATIONALE",
            Self::SupersededProofRisk => "SUPERSEDED_PROOF_RISK",
            Self::NonCodeWaiverCompletion => "NON_CODE_WAIVER_COMPLETION",
            Self::CrossTaskProofReuse => "CROSS_TASK_PROOF_REUSE",
            Self::SingleIdentityExecution => "SINGLE_IDENTITY_EXECUTION",
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct AuditExtraContext {
    pub policy_seal_status: Option<PolicySealStatus>,
    pub live_git_state: Option<GitStateBinding>,
    pub external_symlinks: Vec<String>,
    pub live_git_error: Option<String>,
    pub torn_tail_reason: Option<String>,
    pub allow_cross_task_proof_reuse: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AuditRiskFlag {
    pub severity: RiskSeverity,
    pub code: RiskFlagCode,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub task: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seq: Option<u64>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AuditTaskSummary {
    pub name: String,
    pub status: &'static str,
    pub proofs: u32,
    pub failed_proofs: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latest_proof_seq: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latest_proof_stage: Option<ProofStage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latest_rationale_seq: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence: Option<&'static str>,
    pub modified_files_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AuditEventRef {
    pub seq: u64,
    #[serde(rename = "type")]
    pub event_type: EventKind,
    pub actor: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub task: Option<String>,
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AuditDigest {
    pub data_trust: &'static str,
    pub session: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_session: Option<String>,
    pub branch: String,
    pub last_seq: u64,
    pub total_events: usize,
    pub scoped_events: usize,
    pub integrity_ok: bool,
    pub chain_verified: bool,
    pub halted: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub halt_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub chain_error: Option<String>,
    pub risk_flags: Vec<AuditRiskFlag>,
    pub tasks: Vec<AuditTaskSummary>,
    pub recent_events: Vec<AuditEventRef>,
    pub truncated: bool,
    #[serde(skip_serializing_if = "is_zero")]
    pub omitted_events: usize,
    #[serde(skip_serializing_if = "is_zero")]
    pub omitted_tasks: usize,
    #[serde(skip_serializing_if = "is_zero")]
    pub omitted_flags: usize,
}

fn is_zero(v: &usize) -> bool {
    *v == 0
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditDigestOutput {
    pub digest: AuditDigest,
    pub serialized_json: String,
    pub highest_severity: Option<RiskSeverity>,
}

#[derive(Debug, Clone, Copy)]
pub struct AuditContext<'a, V: SignatureVerifier = NoopSignatureVerifier> {
    pub registry: Option<&'a MachineRegistry>,
    pub sig_verifier: &'a V,
    pub local_env: Option<&'a EnvFingerprint>,
    pub required_suite: Option<&'a RequiredCompletionSuite>,
    pub extra: Option<&'a AuditExtraContext>,
}

impl AuditContext<'static, NoopSignatureVerifier> {
    pub const fn minimal() -> Self {
        Self {
            registry: None,
            sig_verifier: &NoopSignatureVerifier,
            local_env: None,
            required_suite: None,
            extra: None,
        }
    }
}

impl<'a, V: SignatureVerifier> AuditContext<'a, V> {
    pub const fn new(sig_verifier: &'a V) -> Self {
        Self {
            registry: None,
            sig_verifier,
            local_env: None,
            required_suite: None,
            extra: None,
        }
    }

    pub const fn with_registry(mut self, registry: Option<&'a MachineRegistry>) -> Self {
        self.registry = registry;
        self
    }

    pub const fn with_local_env(mut self, local_env: Option<&'a EnvFingerprint>) -> Self {
        self.local_env = local_env;
        self
    }

    pub const fn with_required_suite(
        mut self,
        required_suite: Option<&'a RequiredCompletionSuite>,
    ) -> Self {
        self.required_suite = required_suite;
        self
    }

    pub const fn with_extra(mut self, extra: &'a AuditExtraContext) -> Self {
        self.extra = Some(extra);
        self
    }
}

pub fn build_audit_digest<H: Hasher, V: SignatureVerifier>(
    state: &SessionState,
    events: &[Event],
    hasher: &H,
    ctx: &AuditContext<'_, V>,
    req: &AuditDigestRequest,
) -> Result<AuditDigestOutput, ArlogError> {
    let default_extra = AuditExtraContext::default();
    let extra = ctx.extra.unwrap_or(&default_extra);
    let registry = ctx.registry;
    let sig_verifier = ctx.sig_verifier;
    let local_env = ctx.local_env;
    let required_suite = ctx.required_suite;
    req.validate()?;

    let (hash_chain_verified, hash_chain_error) =
        match verify_event_chain(&state.branch, events, hasher) {
            Ok(_) => (true, None),
            Err(err) => (
                false,
                truncate_utf8_summary(&err.to_string(), MAX_FLAG_DETAIL_BYTES),
            ),
        };
    let torn_tail_error = extra
        .torn_tail_reason
        .as_deref()
        .and_then(|r| truncate_utf8_summary(r, MAX_FLAG_DETAIL_BYTES));
    let chain_verified = hash_chain_verified && extra.torn_tail_reason.is_none();
    let chain_error = hash_chain_error.clone().or_else(|| torn_tail_error.clone());
    let integrity_ok = !state.halted && chain_verified;

    let scoped: Vec<&Event> = events
        .iter()
        .filter(|ev| {
            req.since_seq.is_none_or(|min_seq| ev.seq > min_seq)
                && req
                    .task
                    .as_deref()
                    .is_none_or(|t| event_task_name(&ev.detail) == Some(t))
        })
        .collect();

    let mut flags: Vec<AuditRiskFlag> = Vec::new();
    if state.halted {
        flags.push(AuditRiskFlag {
            severity: RiskSeverity::Critical,
            code: RiskFlagCode::BranchHalted,
            task: None,
            seq: Some(state.last_seq),
            detail: state
                .halt_reason
                .as_deref()
                .and_then(|r| truncate_utf8_summary(r, MAX_FLAG_DETAIL_BYTES))
                .unwrap_or_else(|| "branch is halted".to_owned()),
        });
    }
    if !hash_chain_verified {
        flags.push(AuditRiskFlag {
            severity: RiskSeverity::Critical,
            code: RiskFlagCode::ChainIntegrityFailed,
            task: None,
            seq: None,
            detail: hash_chain_error
                .unwrap_or_else(|| "BLAKE3 hash chain verification failed".to_owned()),
        });
    }
    if extra.torn_tail_reason.is_some() {
        flags.push(AuditRiskFlag {
            severity: RiskSeverity::Critical,
            code: RiskFlagCode::ChainIntegrityFailed,
            task: None,
            seq: events.last().map(|e| e.seq.saturating_add(1)),
            detail: torn_tail_error
                .unwrap_or_else(|| "unrecovered torn tail detected on ledger segment".to_owned()),
        });
    }

    collect_attestation_flags(events, registry, sig_verifier, &mut flags);
    collect_proof_flags(
        state,
        events,
        &scoped,
        hasher,
        registry,
        sig_verifier,
        local_env,
        &mut flags,
    );
    collect_gate_and_security_flags(state, &scoped, req.task.as_deref(), &mut flags);
    collect_task_flags(state, events, req.task.as_deref(), &mut flags);
    collect_test_tampering_flags(&scoped, &mut flags);
    if let Some(suite) = required_suite {
        collect_required_suite_flags(
            state,
            events,
            hasher,
            registry,
            sig_verifier,
            suite,
            req.task.as_deref(),
            req.since_seq,
            extra.allow_cross_task_proof_reuse,
            &mut flags,
        );
    }
    collect_identity_flags(&scoped, &mut flags);
    if let Some(seal_status) = &extra.policy_seal_status {
        collect_policy_seal_flags(seal_status, &mut flags);
    }
    collect_live_workspace_flags(state, events, extra, req.task.as_deref(), &mut flags);

    let attestation_ok = !flags.iter().any(|f| {
        matches!(
            f.code,
            RiskFlagCode::UntrustedMachineSignature | RiskFlagCode::ConfigSealMismatch
        )
    });
    let integrity_ok = integrity_ok && attestation_ok;

    flags.sort_by(|a, b| {
        a.severity
            .cmp(&b.severity)
            .then_with(|| a.code.cmp(&b.code))
            .then_with(|| a.seq.cmp(&b.seq))
            .then_with(|| a.task.cmp(&b.task))
    });

    let highest_severity = flags.first().map(|f| f.severity);

    for flag in &mut flags {
        flag.detail = strip_invisible_spoof_chars(&flag.detail);
    }

    let tasks = collect_task_summaries(state, req.task.as_deref());
    let recent_events = collect_recent_event_refs(&scoped);
    let initial_omitted_events = scoped.len().saturating_sub(recent_events.len());

    let mut digest = AuditDigest {
        data_trust: UNTRUSTED_DATA_TRUST_LABEL,
        session: state.session_id.clone(),
        parent_session: state.parent_session.clone(),
        branch: state.branch.clone(),
        last_seq: state.last_seq,
        total_events: events.len(),
        scoped_events: scoped.len(),
        integrity_ok,
        chain_verified,
        halted: state.halted,
        halt_reason: state
            .halt_reason
            .as_deref()
            .map(strip_invisible_spoof_chars)
            .and_then(|r| truncate_utf8_summary(&r, MAX_FLAG_DETAIL_BYTES)),
        chain_error: chain_error.map(|e| strip_invisible_spoof_chars(&e)),
        risk_flags: flags,
        tasks,
        recent_events,
        truncated: false,
        omitted_events: initial_omitted_events,
        omitted_tasks: 0,
        omitted_flags: 0,
    };

    let serialized_json = enforce_digest_budget(&mut digest, req.max_chars)?;
    Ok(AuditDigestOutput {
        digest,
        serialized_json,
        highest_severity,
    })
}

pub(super) fn record_grouped(
    map: &mut BTreeMap<(RiskSeverity, RiskFlagCode, String), (u64, usize)>,
    severity: RiskSeverity,
    code: RiskFlagCode,
    task: &str,
    seq: u64,
) {
    let entry = map
        .entry((severity, code, task.to_owned()))
        .or_insert((0, 0));
    if seq > entry.0 {
        entry.0 = seq;
    }
    entry.1 = entry.1.saturating_add(1);
}

fn fits_budget(json: &str, max_chars: usize) -> bool {
    json.len() <= MAX_AUDIT_DIGEST_BYTES && json.chars().count() <= max_chars
}

fn serialize_digest(digest: &AuditDigest) -> Result<String, ArlogError> {
    serde_json::to_string(digest).map_err(|source| ArlogError::Serialization {
        context: "serialize audit digest JSON",
        source,
    })
}

fn enforce_digest_budget(digest: &mut AuditDigest, max_chars: usize) -> Result<String, ArlogError> {
    let mut json = serialize_digest(digest)?;
    if fits_budget(&json, max_chars) {
        return Ok(json);
    }

    digest.truncated = true;

    // Step 1: Drop oldest recent_events first (preserving newest context).
    while !digest.recent_events.is_empty() {
        digest.recent_events.remove(0);
        digest.omitted_events = digest.omitted_events.saturating_add(1);
        json = serialize_digest(digest)?;
        if fits_budget(&json, max_chars) {
            return Ok(json);
        }
    }

    // Step 2: Drop lowest-priority task summaries from the back.
    while !digest.tasks.is_empty() {
        digest.tasks.pop();
        digest.omitted_tasks = digest.omitted_tasks.saturating_add(1);
        json = serialize_digest(digest)?;
        if fits_budget(&json, max_chars) {
            return Ok(json);
        }
    }

    // Step 3: Drop LOW then MEDIUM risk flags (preserving CRITICAL and HIGH).
    while let Some(last) = digest.risk_flags.last() {
        if matches!(last.severity, RiskSeverity::Low | RiskSeverity::Medium) {
            digest.risk_flags.pop();
            digest.omitted_flags = digest.omitted_flags.saturating_add(1);
            json = serialize_digest(digest)?;
            if fits_budget(&json, max_chars) {
                return Ok(json);
            }
        } else {
            break;
        }
    }

    // Step 4: Compact detail strings while keeping CRITICAL/HIGH flag codes intact.
    for cap in [64usize, 32, 16, 0] {
        for flag in &mut digest.risk_flags {
            flag.detail = if cap == 0 {
                String::new()
            } else {
                truncate_utf8_summary(&flag.detail, cap).unwrap_or_default()
            };
        }
        if cap <= 32 {
            digest.halt_reason = digest
                .halt_reason
                .as_deref()
                .and_then(|r| truncate_utf8_summary(r, cap));
            digest.chain_error = digest
                .chain_error
                .as_deref()
                .and_then(|r| truncate_utf8_summary(r, cap));
        }
        if cap == 0 {
            for flag in &mut digest.risk_flags {
                if let Some(task) = flag.task.as_deref()
                    && task.len() > 32
                {
                    flag.task = truncate_utf8_summary(task, 32);
                }
            }
        }
        json = serialize_digest(digest)?;
        if fits_budget(&json, max_chars) {
            return Ok(json);
        }
    }

    // Step 5: Absolute safety valve if extreme number of HIGH flags exceeds tight max_chars (e.g. 512).
    while let Some(last) = digest.risk_flags.last() {
        if last.severity == RiskSeverity::High {
            digest.risk_flags.pop();
            digest.omitted_flags = digest.omitted_flags.saturating_add(1);
            json = serialize_digest(digest)?;
            if fits_budget(&json, max_chars) {
                return Ok(json);
            }
        } else {
            break;
        }
    }

    while digest.risk_flags.len() > 1 {
        digest.risk_flags.pop();
        digest.omitted_flags = digest.omitted_flags.saturating_add(1);
        json = serialize_digest(digest)?;
        if fits_budget(&json, max_chars) {
            return Ok(json);
        }
    }

    Ok(json)
}
