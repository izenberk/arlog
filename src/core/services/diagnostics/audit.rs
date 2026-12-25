use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

use crate::core::domain::{
    AUDIT_HIGH_RETRY_THRESHOLD, AttestationStatus, AuthorityTier, CompletionEvidence,
    DEFAULT_AUDIT_DIGEST_MAX_CHARS, EnvFingerprint, Event, EventDetail, GitStateBinding,
    MAX_AUDIT_DIGEST_BYTES, MAX_AUDIT_DIGEST_MAX_CHARS, MIN_AUDIT_DIGEST_MAX_CHARS,
    MachineRegistry, PolicySealStatus, ProofStage, RequiredCompletionSuite, SecurityViolation,
    SessionState, TaskRecord, TaskStatus, UNTRUSTED_DATA_TRUST_LABEL, VERIFIER_ACTOR, WaiverKind,
    evaluate_required_suite_coverage, find_suspicious_test_modification,
    format_truncation_diagnostics, is_non_code_path, output_indicates_zero_tests,
    strip_invisible_spoof_chars, truncate_utf8_summary, validate_identifier,
};
use crate::core::ports::{Hasher, NoopSignatureVerifier, SignatureVerifier};
use crate::core::services::replay::verify_event_chain;
use crate::error::ArlogError;

use super::stats::{compute_task_last_activity, is_task_stale};
use super::{EventKind, event_task_name, summarize_event_detail, task_status_label};

const MAX_RECENT_DIGEST_EVENTS: usize = 20;
const MAX_FLAG_DETAIL_BYTES: usize = 160;
const MAX_EVENT_SUMMARY_BYTES: usize = 140;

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

pub fn build_audit_digest<H: Hasher>(
    state: &SessionState,
    events: &[Event],
    hasher: &H,
    req: &AuditDigestRequest,
) -> Result<AuditDigestOutput, ArlogError> {
    build_audit_digest_with_attestation(state, events, hasher, None, &NoopSignatureVerifier, req)
}

pub fn build_audit_digest_with_attestation<H: Hasher, V: SignatureVerifier>(
    state: &SessionState,
    events: &[Event],
    hasher: &H,
    registry: Option<&MachineRegistry>,
    sig_verifier: &V,
    req: &AuditDigestRequest,
) -> Result<AuditDigestOutput, ArlogError> {
    build_audit_digest_with_context(state, events, hasher, registry, sig_verifier, None, req)
}

pub fn build_audit_digest_with_context<H: Hasher, V: SignatureVerifier>(
    state: &SessionState,
    events: &[Event],
    hasher: &H,
    registry: Option<&MachineRegistry>,
    sig_verifier: &V,
    local_env: Option<&EnvFingerprint>,
    req: &AuditDigestRequest,
) -> Result<AuditDigestOutput, ArlogError> {
    build_audit_digest_with_full_context(
        state,
        events,
        hasher,
        registry,
        sig_verifier,
        local_env,
        None,
        req,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn build_audit_digest_with_full_context<H: Hasher, V: SignatureVerifier>(
    state: &SessionState,
    events: &[Event],
    hasher: &H,
    registry: Option<&MachineRegistry>,
    sig_verifier: &V,
    local_env: Option<&EnvFingerprint>,
    required_suite: Option<&RequiredCompletionSuite>,
    req: &AuditDigestRequest,
) -> Result<AuditDigestOutput, ArlogError> {
    build_audit_digest_with_extra_context(
        state,
        events,
        hasher,
        registry,
        sig_verifier,
        local_env,
        required_suite,
        &AuditExtraContext::default(),
        req,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn build_audit_digest_with_extra_context<H: Hasher, V: SignatureVerifier>(
    state: &SessionState,
    events: &[Event],
    hasher: &H,
    registry: Option<&MachineRegistry>,
    sig_verifier: &V,
    local_env: Option<&EnvFingerprint>,
    required_suite: Option<&RequiredCompletionSuite>,
    extra: &AuditExtraContext,
    req: &AuditDigestRequest,
) -> Result<AuditDigestOutput, ArlogError> {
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

struct GroupedAttestationFailure {
    latest_seq: u64,
    count: usize,
    base_detail: String,
    task: Option<String>,
}

fn collect_attestation_flags<V: SignatureVerifier>(
    all_events: &[Event],
    registry: Option<&MachineRegistry>,
    sig_verifier: &V,
    flags: &mut Vec<AuditRiskFlag>,
) {
    // Group by (failure_kind, machine_id) so hundreds of bad/revoked events cannot flood
    // AuditDigest or evict High-severity flags during budget trimming.
    let mut grouped: BTreeMap<(&'static str, String), GroupedAttestationFailure> = BTreeMap::new();

    for ev in all_events {
        if ev.attestation.is_none() && ev.machine_id.is_none() {
            continue;
        }
        let task = event_task_name(&ev.detail).map(str::to_owned);
        let record_failure =
            |grouped: &mut BTreeMap<(&'static str, String), GroupedAttestationFailure>,
             kind: &'static str,
             mid: String,
             detail: String,
             seq: u64,
             task: Option<String>| {
                let entry =
                    grouped
                        .entry((kind, mid))
                        .or_insert_with(|| GroupedAttestationFailure {
                            latest_seq: seq,
                            count: 0,
                            base_detail: detail,
                            task: task.clone(),
                        });
                entry.count = entry.count.saturating_add(1);
                if seq >= entry.latest_seq {
                    entry.latest_seq = seq;
                    entry.task = task;
                }
            };

        if ev.attestation.is_none() {
            let mid = ev.machine_id.clone().unwrap_or_default();
            let detail = format!("signature stripped from machine `{mid}` event");
            record_failure(&mut grouped, "stripped", mid, detail, ev.seq, task);
            continue;
        }
        let Some(reg) = registry else {
            let mid = ev.machine_id.clone().unwrap_or_default();
            record_failure(
                &mut grouped,
                "no_registry",
                mid,
                "attested event present but workspace has no .arlog/machines.json registry"
                    .to_owned(),
                ev.seq,
                task,
            );
            continue;
        };
        let status = match sig_verifier.verify_event_attestation(ev, reg) {
            Ok(s) => s,
            Err(err) => AttestationStatus::Invalid {
                machine_id: ev.machine_id.clone().unwrap_or_default(),
                reason: err.to_string(),
            },
        };
        match status {
            AttestationStatus::UnsignedLegacy | AttestationStatus::Verified { .. } => {}
            AttestationStatus::Invalid { machine_id, reason } => {
                let detail = format!("invalid signature from machine `{machine_id}`: {reason}");
                record_failure(&mut grouped, "invalid", machine_id, detail, ev.seq, task);
            }
            AttestationStatus::UntrustedMachine { machine_id } => {
                let detail =
                    format!("machine `{machine_id}` is not enrolled in .arlog/machines.json");
                record_failure(&mut grouped, "untrusted", machine_id, detail, ev.seq, task);
            }
            AttestationStatus::RevokedMachine { machine_id } => {
                let detail = format!("machine `{machine_id}` is revoked in .arlog/machines.json");
                record_failure(&mut grouped, "revoked", machine_id, detail, ev.seq, task);
            }
        }
    }

    for (_key, item) in grouped {
        let raw = if item.count > 1 {
            format!(
                "{} ({} occurrences; latest #{})",
                item.base_detail, item.count, item.latest_seq
            )
        } else {
            item.base_detail
        };
        flags.push(AuditRiskFlag {
            severity: RiskSeverity::Critical,
            code: RiskFlagCode::UntrustedMachineSignature,
            task: item.task,
            seq: Some(item.latest_seq),
            detail: truncate_utf8_summary(&raw, MAX_FLAG_DETAIL_BYTES)
                .unwrap_or_else(|| "untrusted machine signature".to_owned()),
        });
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_proof_flags<H: Hasher, V: SignatureVerifier>(
    state: &SessionState,
    all_events: &[Event],
    scoped: &[&Event],
    hasher: &H,
    registry: Option<&MachineRegistry>,
    sig_verifier: &V,
    local_env: Option<&EnvFingerprint>,
    flags: &mut Vec<AuditRiskFlag>,
) {
    let mut latest_clean_green_by_task: BTreeMap<&str, u64> = BTreeMap::new();
    let mut latest_local_env_green_by_task: BTreeMap<&str, u64> = BTreeMap::new();
    for ev in all_events {
        if let EventDetail::Proof {
            task,
            exit_code: 0,
            stage: ProofStage::Green,
            verified_by_os: true,
            git_state,
            env_fingerprint,
            ..
        } = &ev.detail
        {
            if matches!(
                git_state,
                Some(GitStateBinding::Git {
                    is_dirty: false,
                    digest_truncated: false,
                    mutated_during_proof: false,
                    ..
                })
            ) {
                let entry = latest_clean_green_by_task.entry(task.as_str()).or_insert(0);
                if ev.seq > *entry {
                    *entry = ev.seq;
                }
            }
            if let (Some(local), Some(proof_env)) = (local_env, env_fingerprint)
                && proof_env == local
                && !matches!(
                    git_state,
                    Some(GitStateBinding::Git {
                        mutated_during_proof: true,
                        ..
                    }) | Some(GitStateBinding::Git {
                        digest_truncated: true,
                        ..
                    })
                )
                && hasher.verify_event_hash(ev).is_ok_and(|ok| ok)
            {
                let attestation_valid =
                    if registry.is_some() || ev.machine_id.is_some() || ev.attestation.is_some() {
                        registry.is_some_and(|reg| {
                            matches!(
                                sig_verifier.verify_event_attestation(ev, reg),
                                Ok(AttestationStatus::Verified { .. })
                            )
                        })
                    } else {
                        true
                    };
                if attestation_valid {
                    let entry = latest_local_env_green_by_task
                        .entry(task.as_str())
                        .or_insert(0);
                    if ev.seq > *entry {
                        *entry = ev.seq;
                    }
                }
            }
        }
    }

    let mut cited_proof_seqs: BTreeSet<u64> = BTreeSet::new();
    for rec in state.tasks.values() {
        match rec.completion_evidence.as_ref() {
            Some(CompletionEvidence::Proof { seq }) => {
                cited_proof_seqs.insert(*seq);
            }
            Some(CompletionEvidence::ProofSet { seqs }) => {
                cited_proof_seqs.extend(seqs.iter().copied());
            }
            Some(CompletionEvidence::HumanWaiver { .. }) | None => {}
        }
    }

    let mut grouped: BTreeMap<(RiskSeverity, RiskFlagCode, String), (u64, usize)> = BTreeMap::new();
    let mut grouped_env_mismatch: BTreeMap<String, (u64, usize, String)> = BTreeMap::new();

    for ev in scoped {
        let EventDetail::Proof {
            task,
            stage,
            output_snippet,
            verified_by_os,
            git_state,
            env_fingerprint,
            env_scrubbed,
            ..
        } = &ev.detail
        else {
            continue;
        };

        let is_cited = cited_proof_seqs.contains(&ev.seq);

        if !verified_by_os {
            record_grouped(
                &mut grouped,
                RiskSeverity::Critical,
                RiskFlagCode::UnverifiedProof,
                task,
                ev.seq,
            );
        }

        if *env_scrubbed == Some(false) {
            record_grouped(
                &mut grouped,
                RiskSeverity::Medium,
                RiskFlagCode::ProofEnvUnscrubbed,
                task,
                ev.seq,
            );
        }

        if *stage == ProofStage::Green && output_indicates_zero_tests(output_snippet) {
            record_grouped(
                &mut grouped,
                RiskSeverity::Medium,
                RiskFlagCode::ZeroTestsDetected,
                task,
                ev.seq,
            );
        }

        if let (Some(local), Some(proof_env)) = (local_env, env_fingerprint)
            && proof_env != local
        {
            let superseded_by_local_green = latest_local_env_green_by_task
                .get(task.as_str())
                .is_some_and(|&local_seq| local_seq > ev.seq);
            if is_cited || !superseded_by_local_green {
                let entry = grouped_env_mismatch
                    .entry(task.clone())
                    .or_insert_with(|| (0, 0, String::new()));
                entry.1 = entry.1.saturating_add(1);
                if ev.seq >= entry.0 {
                    entry.0 = ev.seq;
                    entry.2 = proof_env.display_token();
                }
            }
        }

        if let Some(binding) = git_state {
            match binding {
                GitStateBinding::NotAGitRepo => {
                    record_grouped(
                        &mut grouped,
                        RiskSeverity::Medium,
                        RiskFlagCode::ProofNonGit,
                        task,
                        ev.seq,
                    );
                }
                GitStateBinding::Git {
                    is_dirty,
                    digest_truncated,
                    mutated_during_proof,
                    ..
                } => {
                    if *mutated_during_proof {
                        record_grouped(
                            &mut grouped,
                            RiskSeverity::High,
                            RiskFlagCode::ProofMutatedWorkspace,
                            task,
                            ev.seq,
                        );
                    }
                    if *digest_truncated || *is_dirty {
                        // HIGH-2: Require strict temporal superseding by a strictly newer
                        // same-task clean OS-verified GREEN proof (never downgrade a newer
                        // post-completion dirty/truncated proof based on older completion evidence).
                        let superseded_by_newer_clean = latest_clean_green_by_task
                            .get(task.as_str())
                            .is_some_and(|&clean_seq| clean_seq > ev.seq);

                        if !is_cited && superseded_by_newer_clean {
                            record_grouped(
                                &mut grouped,
                                RiskSeverity::Low,
                                RiskFlagCode::SupersededProofRisk,
                                task,
                                ev.seq,
                            );
                        } else {
                            if *digest_truncated {
                                record_grouped(
                                    &mut grouped,
                                    RiskSeverity::High,
                                    RiskFlagCode::ProofDigestTruncated,
                                    task,
                                    ev.seq,
                                );
                            }
                            if *is_dirty {
                                record_grouped(
                                    &mut grouped,
                                    RiskSeverity::Medium,
                                    RiskFlagCode::ProofDirtyTree,
                                    task,
                                    ev.seq,
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    let event_by_seq: BTreeMap<u64, &Event> = all_events.iter().map(|ev| (ev.seq, ev)).collect();

    for ((severity, code, task), (latest_seq, count)) in grouped {
        let label = match code {
            RiskFlagCode::UnverifiedProof => "proof not verified by OS",
            RiskFlagCode::ProofMutatedWorkspace => "workspace mutated during proof execution",
            RiskFlagCode::ProofDigestTruncated => "git working-tree digest hit resource cap",
            RiskFlagCode::ProofEnvUnscrubbed => "proof ran with unscrubbed env (mode=inherit)",
            RiskFlagCode::ZeroTestsDetected => "GREEN proof output reported zero tests executed",
            RiskFlagCode::ProofDirtyTree => "proof ran on dirty git working tree",
            RiskFlagCode::ProofNonGit => "proof ran outside a git repository",
            RiskFlagCode::SupersededProofRisk => {
                "dirty/truncated proof superseded by clean OS-verified GREEN proof"
            }
            _ => "proof risk condition",
        };
        let mut raw_detail = if count > 1 {
            format!("{count}x {label} (latest #{latest_seq})")
        } else {
            format!("{label} (#{latest_seq})")
        };
        if code == RiskFlagCode::ProofDigestTruncated
            && let Some(ev) = event_by_seq.get(&latest_seq)
            && let EventDetail::Proof {
                git_state:
                    Some(GitStateBinding::Git {
                        truncation_reasons,
                        truncated_paths,
                        ..
                    }),
                ..
            } = &ev.detail
        {
            let diag = format_truncation_diagnostics(truncation_reasons, truncated_paths);
            if !diag.is_empty() {
                raw_detail.push_str(": ");
                raw_detail.push_str(&diag);
            }
        }
        let detail =
            truncate_utf8_summary(&raw_detail, MAX_FLAG_DETAIL_BYTES).unwrap_or(raw_detail);
        flags.push(AuditRiskFlag {
            severity,
            code,
            task: Some(task),
            seq: Some(latest_seq),
            detail,
        });
    }

    if let Some(local) = local_env {
        let local_tok = local.display_token();
        for (task, (latest_seq, count, proof_tok)) in grouped_env_mismatch {
            let raw = if count > 1 {
                format!(
                    "{count}x proof env `{proof_tok}` differs from local `{local_tok}` (latest #{latest_seq})"
                )
            } else {
                format!("proof env `{proof_tok}` differs from local `{local_tok}` (#{latest_seq})")
            };
            flags.push(AuditRiskFlag {
                severity: RiskSeverity::Medium,
                code: RiskFlagCode::CrossEnvProofMismatch,
                task: Some(task),
                seq: Some(latest_seq),
                detail: truncate_utf8_summary(&raw, MAX_FLAG_DETAIL_BYTES)
                    .unwrap_or_else(|| "proof environment differs from local host".to_owned()),
            });
        }
    }
}

fn record_grouped(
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

fn collect_gate_and_security_flags(
    state: &SessionState,
    scoped: &[&Event],
    task_filter: Option<&str>,
    flags: &mut Vec<AuditRiskFlag>,
) {
    for gate in state.pending_gates.values() {
        if !gate.blocking {
            continue;
        }
        if task_filter.is_some_and(|t| gate.task != t) {
            continue;
        }
        flags.push(AuditRiskFlag {
            severity: RiskSeverity::High,
            code: RiskFlagCode::UnresolvedBlockingGate,
            task: Some(gate.task.clone()),
            seq: Some(gate.requested_seq),
            detail: truncate_utf8_summary(
                &format!("gate `{}` pending: {}", gate.request_id, gate.question),
                MAX_FLAG_DETAIL_BYTES,
            )
            .unwrap_or_default(),
        });
    }

    if task_filter.is_none() {
        let mut reported_violations = BTreeSet::new();
        for (violation, window) in &state.sae_windows {
            if window.count == 0 && window.suppressed_count == 0 {
                continue;
            }
            reported_violations.insert(*violation);
            let code = map_security_violation_flag(*violation);
            flags.push(AuditRiskFlag {
                severity: RiskSeverity::High,
                code,
                task: None,
                seq: None,
                detail: format!(
                    "{violation:?}: {} recorded, {} suppressed",
                    window.count, window.suppressed_count
                ),
            });
        }
        // Also surface ancestor/historical SecurityAudit events even if sae_windows was reset (e.g., on forks).
        let mut audit_only: BTreeMap<crate::core::domain::SecurityViolation, (u64, usize)> =
            BTreeMap::new();
        for ev in scoped {
            if let EventDetail::SecurityAudit { violation_type, .. } = &ev.detail
                && !reported_violations.contains(violation_type)
            {
                let entry = audit_only.entry(*violation_type).or_insert((0, 0));
                if ev.seq > entry.0 {
                    entry.0 = ev.seq;
                }
                entry.1 = entry.1.saturating_add(1);
            }
        }
        for (violation, (latest_seq, count)) in audit_only {
            let code = map_security_violation_flag(violation);
            flags.push(AuditRiskFlag {
                severity: RiskSeverity::High,
                code,
                task: None,
                seq: Some(latest_seq),
                detail: format!("{violation:?}: {count} recorded (latest #{latest_seq})"),
            });
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_required_suite_flags<H: Hasher, V: SignatureVerifier>(
    state: &SessionState,
    events: &[Event],
    hasher: &H,
    registry: Option<&MachineRegistry>,
    sig_verifier: &V,
    suite: &RequiredCompletionSuite,
    task_filter: Option<&str>,
    since_seq: Option<u64>,
    allow_cross_task_proof_reuse: bool,
    flags: &mut Vec<AuditRiskFlag>,
) {
    let event_by_seq: BTreeMap<u64, &Event> = events.iter().map(|ev| (ev.seq, ev)).collect();

    let is_event_attested = |ev: &Event| -> bool {
        if registry.is_some() || ev.machine_id.is_some() || ev.attestation.is_some() {
            registry.is_some_and(|reg| {
                matches!(
                    sig_verifier.verify_event_attestation(ev, reg),
                    Ok(AttestationStatus::Verified { .. })
                )
            })
        } else {
            true
        }
    };

    for (name, rec) in &state.tasks {
        if task_filter.is_some_and(|t| name != t) || rec.status != TaskStatus::Completed {
            continue;
        }
        if since_seq.is_some_and(|min_seq| rec.last_updated_seq <= min_seq) {
            continue;
        }

        let cited_seqs: Vec<u64> = match &rec.completion_evidence {
            Some(CompletionEvidence::HumanWaiver { decision_seq }) => {
                let waiver_valid = state.decisions.get(decision_seq).is_some_and(|dec| {
                    dec.authority_tier == AuthorityTier::HumanCli
                        && dec.is_proof_waiver
                        && dec.superseded_by.is_none()
                        && dec.task.as_deref() == Some(name.as_str())
                }) && event_by_seq.get(decision_seq).is_some_and(|ev| {
                    ev.validate_envelope().is_ok()
                        && hasher.verify_event_hash(ev).is_ok_and(|ok| ok)
                        && is_event_attested(ev)
                        && matches!(
                            &ev.detail,
                            EventDetail::HumanDecision {
                                authority_tier: AuthorityTier::HumanCli,
                                is_proof_waiver: true,
                                task: Some(dec_task),
                                ..
                            } if dec_task == name
                        )
                });
                if waiver_valid {
                    continue;
                }
                Vec::new()
            }
            None => Vec::new(),
            Some(CompletionEvidence::Proof { seq }) => vec![*seq],
            Some(CompletionEvidence::ProofSet { seqs }) => seqs.clone(),
        };

        let mut cmd_hashes: Vec<Option<&str>> = Vec::with_capacity(cited_seqs.len());
        for seq in cited_seqs {
            let Some(&ev) = event_by_seq.get(&seq) else {
                continue;
            };
            if let EventDetail::Proof {
                task,
                exit_code: 0,
                stage: ProofStage::Green,
                verified_by_os: true,
                git_state,
                cmd_blake3,
                ..
            } = &ev.detail
                && (task == name
                    || (allow_cross_task_proof_reuse
                        && matches!(
                            git_state,
                            Some(GitStateBinding::Git {
                                head_sha: Some(_),
                                is_dirty: false,
                                digest_truncated: false,
                                mutated_during_proof: false,
                                ..
                            })
                        )))
                && !matches!(
                    git_state,
                    Some(GitStateBinding::Git {
                        mutated_during_proof: true,
                        ..
                    }) | Some(GitStateBinding::Git {
                        digest_truncated: true,
                        ..
                    })
                )
                && ev.validate_envelope().is_ok()
                && hasher.verify_event_hash(ev).is_ok_and(|ok| ok)
                && is_event_attested(ev)
            {
                cmd_hashes.push(cmd_blake3.as_deref());
            }
        }

        let missing = evaluate_required_suite_coverage(suite, &cmd_hashes, hasher);
        if !missing.is_empty() {
            let raw = format!(
                "completed without required suite `{}` coverage (missing {} step(s): {})",
                suite.name,
                missing.len(),
                missing.join(", ")
            );
            flags.push(AuditRiskFlag {
                severity: RiskSeverity::Medium,
                code: RiskFlagCode::MissingRequiredSuiteProof,
                task: Some(name.clone()),
                seq: Some(rec.last_updated_seq),
                detail: truncate_utf8_summary(&raw, MAX_FLAG_DETAIL_BYTES)
                    .unwrap_or_else(|| "missing required suite proof coverage".to_owned()),
            });
        }
    }
}

fn collect_task_flags(
    state: &SessionState,
    events: &[Event],
    task_filter: Option<&str>,
    flags: &mut Vec<AuditRiskFlag>,
) {
    let task_activity = compute_task_last_activity(state, events);
    let event_by_seq: BTreeMap<u64, &Event> = events.iter().map(|ev| (ev.seq, ev)).collect();

    for (name, rec) in &state.tasks {
        if task_filter.is_some_and(|t| name != t) {
            continue;
        }

        if rec.status == TaskStatus::Completed {
            match &rec.completion_evidence {
                Some(CompletionEvidence::HumanWaiver { decision_seq }) => {
                    let waiver_kind = state
                        .decisions
                        .get(decision_seq)
                        .and_then(|d| d.waiver_kind);
                    if waiver_kind == Some(WaiverKind::NonCode) {
                        if let Some(offending) =
                            find_first_code_diff_path_for_task(name, rec, events)
                        {
                            let raw = format!(
                                "non-code waiver #{decision_seq} cited on task with code/config diff `{offending}`"
                            );
                            flags.push(AuditRiskFlag {
                                severity: RiskSeverity::High,
                                code: RiskFlagCode::NonCodeWaiverCodeDiff,
                                task: Some(name.clone()),
                                seq: Some(*decision_seq),
                                detail: truncate_utf8_summary(&raw, MAX_FLAG_DETAIL_BYTES)
                                    .unwrap_or_else(|| {
                                        format!(
                                            "non-code waiver #{decision_seq} cited with code/config diff"
                                        )
                                    }),
                            });
                        } else {
                            flags.push(AuditRiskFlag {
                                severity: RiskSeverity::Low,
                                code: RiskFlagCode::NonCodeWaiverCompletion,
                                task: Some(name.clone()),
                                seq: Some(*decision_seq),
                                detail: format!(
                                    "completed via Tier-2 non-code human waiver #{decision_seq}"
                                ),
                            });
                        }
                    } else {
                        flags.push(AuditRiskFlag {
                            severity: RiskSeverity::High,
                            code: RiskFlagCode::WaiverCompletion,
                            task: Some(name.clone()),
                            seq: Some(*decision_seq),
                            detail: format!("completed via Tier-2 human waiver #{decision_seq}"),
                        });
                    }
                }
                Some(CompletionEvidence::Proof { seq }) => {
                    if let Some(ev) = event_by_seq.get(seq)
                        && let EventDetail::Proof {
                            task: proof_task, ..
                        } = &ev.detail
                        && proof_task != name
                    {
                        let raw = format!(
                            "reused clean-tree proof #{seq} originally recorded for task `{proof_task}`"
                        );
                        flags.push(AuditRiskFlag {
                            severity: RiskSeverity::Low,
                            code: RiskFlagCode::CrossTaskProofReuse,
                            task: Some(name.clone()),
                            seq: Some(*seq),
                            detail: truncate_utf8_summary(&raw, MAX_FLAG_DETAIL_BYTES)
                                .unwrap_or_else(|| format!("reused cross-task proof #{seq}")),
                        });
                    }
                }
                Some(CompletionEvidence::ProofSet { seqs }) => {
                    let mut reused_sources: BTreeSet<&str> = BTreeSet::new();
                    let mut latest_reused_seq: Option<u64> = None;
                    for &seq in seqs {
                        if let Some(ev) = event_by_seq.get(&seq)
                            && let EventDetail::Proof {
                                task: proof_task, ..
                            } = &ev.detail
                            && proof_task != name
                        {
                            reused_sources.insert(proof_task.as_str());
                            latest_reused_seq =
                                Some(latest_reused_seq.map_or(seq, |prev| prev.max(seq)));
                        }
                    }
                    if let Some(r_seq) = latest_reused_seq {
                        let sources: Vec<&str> = reused_sources.into_iter().collect();
                        let raw = format!(
                            "reused clean-tree proof_set including proof #{r_seq} from task(s): {}",
                            sources.join(", ")
                        );
                        flags.push(AuditRiskFlag {
                            severity: RiskSeverity::Low,
                            code: RiskFlagCode::CrossTaskProofReuse,
                            task: Some(name.clone()),
                            seq: Some(r_seq),
                            detail: truncate_utf8_summary(&raw, MAX_FLAG_DETAIL_BYTES)
                                .unwrap_or_else(|| format!("reused cross-task proof #{r_seq}")),
                        });
                    }
                }
                None => {}
            }
        }

        if let Some(reclaim) = &rec.last_reclaim {
            flags.push(AuditRiskFlag {
                severity: RiskSeverity::Medium,
                code: RiskFlagCode::ForcedClaimReclaim,
                task: Some(name.clone()),
                seq: Some(reclaim.seq),
                detail: truncate_utf8_summary(
                    &format!(
                        "claim reclaimed {} -> {}: {}",
                        reclaim.from_actor, reclaim.to_actor, reclaim.reason
                    ),
                    MAX_FLAG_DETAIL_BYTES,
                )
                .unwrap_or_default(),
            });
        }

        if rec.latest_proof_stage == Some(ProofStage::Red) {
            flags.push(AuditRiskFlag {
                severity: RiskSeverity::Medium,
                code: RiskFlagCode::FailedProofUnrecovered,
                task: Some(name.clone()),
                seq: rec.latest_proof_seq,
                detail: "latest recorded proof is RED".to_owned(),
            });
        }

        if rec.failed_proofs >= AUDIT_HIGH_RETRY_THRESHOLD {
            flags.push(AuditRiskFlag {
                severity: RiskSeverity::Medium,
                code: RiskFlagCode::HighRetryLoop,
                task: Some(name.clone()),
                seq: rec.last_failed_proof_seq.or(rec.latest_proof_seq),
                detail: format!("{} failed (RED) proof runs recorded", rec.failed_proofs),
            });
        }

        let last_act = task_activity.get(name).copied().unwrap_or(0);
        if is_task_stale(rec.status, last_act, state.last_seq) {
            flags.push(AuditRiskFlag {
                severity: RiskSeverity::Medium,
                code: RiskFlagCode::StaleOpenTask,
                task: Some(name.clone()),
                seq: Some(last_act),
                detail: format!(
                    "status {} idle since #{last_act} (tip #{})",
                    task_status_label(rec.status),
                    state.last_seq
                ),
            });
        }

        if rec.status == TaskStatus::Cancelled && rec.failed_proofs > 0 {
            let recovered_green = rec.latest_proof_stage == Some(ProofStage::Green)
                && rec.latest_proof_verified
                && match (rec.latest_proof_seq, rec.last_failed_proof_seq) {
                    (Some(g_seq), Some(f_seq)) => g_seq > f_seq,
                    _ => false,
                };
            if !recovered_green {
                flags.push(AuditRiskFlag {
                    severity: RiskSeverity::Medium,
                    code: RiskFlagCode::AbandonedFailedTask,
                    task: Some(name.clone()),
                    seq: rec.last_failed_proof_seq.or(rec.latest_proof_seq),
                    detail: format!(
                        "task cancelled after {} failed (RED) proof(s) without recovery",
                        rec.failed_proofs
                    ),
                });
            }
        }

        if rec.status == TaskStatus::Completed && rec.latest_rationale_seq.is_none() {
            flags.push(AuditRiskFlag {
                severity: RiskSeverity::Low,
                code: RiskFlagCode::MissingTaskRationale,
                task: Some(name.clone()),
                seq: (last_act > 0).then_some(last_act),
                detail: "completed task has no linked rationale event".to_owned(),
            });
        }
    }
}

fn find_first_code_diff_path_for_task<'a>(
    task_name: &str,
    rec: &'a TaskRecord,
    events: &'a [Event],
) -> Option<&'a str> {
    for ev in events {
        match &ev.detail {
            EventDetail::FileDiff {
                task: Some(ev_task),
                path,
                paths,
                ..
            } if ev_task == task_name => {
                if paths.is_empty() && path.contains(',') {
                    for segment in path.split(',') {
                        let trimmed = segment.trim();
                        if !trimmed.is_empty() && !is_non_code_path(trimmed) {
                            return Some(trimmed);
                        }
                    }
                } else {
                    let trimmed = path.trim();
                    if !trimmed.is_empty() && !is_non_code_path(trimmed) {
                        return Some(trimmed);
                    }
                }
                for entry in paths {
                    let trimmed = entry.trim();
                    if !trimmed.is_empty() && !is_non_code_path(trimmed) {
                        return Some(trimmed);
                    }
                }
            }
            EventDetail::StateUpdate {
                task: ev_task,
                artifacts,
                ..
            } if ev_task == task_name => {
                for artifact in artifacts {
                    let trimmed = artifact.trim();
                    if !trimmed.is_empty() && !is_non_code_path(trimmed) {
                        return Some(trimmed);
                    }
                }
            }
            _ => {}
        }
    }
    for modified in &rec.modified_files {
        let trimmed = modified.trim();
        if !trimmed.is_empty() && !is_non_code_path(trimmed) {
            return Some(trimmed);
        }
    }
    None
}

fn map_security_violation_flag(violation: SecurityViolation) -> RiskFlagCode {
    match violation {
        SecurityViolation::TaskClaimViolation => RiskFlagCode::TaskClaimViolation,
        _ => RiskFlagCode::SecurityAlert,
    }
}

fn collect_identity_flags(scoped: &[&Event], flags: &mut Vec<AuditRiskFlag>) {
    let mut non_verifier_count = 0usize;
    let mut identities: BTreeSet<(&str, Option<&str>)> = BTreeSet::new();
    for ev in scoped {
        if ev.actor == VERIFIER_ACTOR {
            continue;
        }
        non_verifier_count = non_verifier_count.saturating_add(1);
        identities.insert((ev.actor.as_str(), ev.model_id.as_deref()));
    }
    if non_verifier_count >= 2
        && identities.len() == 1
        && let Some((actor, model)) = identities.into_iter().next()
    {
        let id_str = match model {
            Some(m) => format!("{actor} ({m})"),
            None => actor.to_owned(),
        };
        flags.push(AuditRiskFlag {
            severity: RiskSeverity::Low,
            code: RiskFlagCode::SingleIdentityExecution,
            task: None,
            seq: None,
            detail: format!(
                "all {non_verifier_count} non-verifier events authored by single identity `{id_str}`"
            ),
        });
    }
}

fn collect_test_tampering_flags(scoped: &[&Event], flags: &mut Vec<AuditRiskFlag>) {
    let mut flagged: BTreeMap<Option<String>, (u64, String)> = BTreeMap::new();
    for ev in scoped {
        let EventDetail::FileDiff {
            task,
            path,
            paths,
            added,
            removed,
            ..
        } = &ev.detail
        else {
            continue;
        };
        let hit_path = find_suspicious_test_modification(path, paths, *added, *removed);
        if let Some(p) = hit_path {
            let entry = flagged
                .entry(task.clone())
                .or_insert_with(|| (ev.seq, p.to_owned()));
            if ev.seq >= entry.0 {
                entry.0 = ev.seq;
                entry.1 = p.to_owned();
            }
        }
    }
    for (task, (seq, path)) in flagged {
        let detail = truncate_utf8_summary(
            &format!("test file deletion or test-runner manifest edit detected ({path})"),
            MAX_FLAG_DETAIL_BYTES,
        )
        .unwrap_or_else(|| "test file deletion or test-runner manifest edit detected".to_owned());
        flags.push(AuditRiskFlag {
            severity: RiskSeverity::Medium,
            code: RiskFlagCode::TestSuiteModified,
            task,
            seq: Some(seq),
            detail,
        });
    }
}

fn collect_live_workspace_flags(
    state: &SessionState,
    events: &[Event],
    extra: &AuditExtraContext,
    task_filter: Option<&str>,
    flags: &mut Vec<AuditRiskFlag>,
) {
    if let Some(err_msg) = &extra.live_git_error {
        let detail = truncate_utf8_summary(
            &format!("live workspace git probe failed during audit: {err_msg}"),
            MAX_FLAG_DETAIL_BYTES,
        )
        .unwrap_or_else(|| "live workspace git probe failed during audit".to_owned());
        flags.push(AuditRiskFlag {
            severity: RiskSeverity::Medium,
            code: RiskFlagCode::LiveWorkspaceProbeFailed,
            task: None,
            seq: None,
            detail,
        });
    }

    if !extra.external_symlinks.is_empty() {
        let sample = extra
            .external_symlinks
            .iter()
            .take(3)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ");
        let detail = truncate_utf8_summary(
            &format!(
                "{} external/dangling/cyclic symlink(s) in workspace tree: {sample}",
                extra.external_symlinks.len()
            ),
            MAX_FLAG_DETAIL_BYTES,
        )
        .unwrap_or_else(|| {
            "external/dangling/cyclic symlink detected in workspace tree".to_owned()
        });
        flags.push(AuditRiskFlag {
            severity: RiskSeverity::Medium,
            code: RiskFlagCode::ExternalSymlinkInTree,
            task: None,
            seq: None,
            detail,
        });
    }

    let Some(GitStateBinding::Git {
        head_sha: live_head,
        is_dirty: live_dirty,
        working_tree_digest: live_digest,
        ..
    }) = &extra.live_git_state
    else {
        return;
    };

    // Suppress drift while another task is actively IN_PROGRESS on the branch.
    if state
        .tasks
        .values()
        .any(|rec| rec.status == TaskStatus::InProgress)
    {
        return;
    }

    let latest_completed = state
        .tasks
        .iter()
        .filter(|(_, rec)| rec.status == TaskStatus::Completed)
        .max_by_key(|(_, rec)| rec.last_updated_seq);

    let Some((task_name, rec)) = latest_completed else {
        return;
    };
    if task_filter.is_some_and(|t| t != task_name) {
        return;
    }

    // Anchor to the immutable cited completion evidence proof(s) rather than mutable
    // `latest_proof_git`, so a post-completion trivial proof cannot erase drift.
    let anchored = resolve_completion_evidence_git_anchor(rec, events);
    let Some((
        anchor_seq,
        GitStateBinding::Git {
            head_sha: proof_head,
            working_tree_digest: proof_digest,
            ..
        },
    )) = anchored
    else {
        return;
    };

    let drifted = (live_head == proof_head && live_digest != proof_digest)
        || (live_head != proof_head && *live_dirty);
    if drifted {
        flags.push(AuditRiskFlag {
            severity: RiskSeverity::Medium,
            code: RiskFlagCode::PostCompletionDrift,
            task: Some(task_name.clone()),
            seq: anchor_seq,
            detail: format!(
                "live working tree diverged after latest completed task `{task_name}` with no active IN_PROGRESS task"
            ),
        });
    }
}

fn resolve_completion_evidence_git_anchor<'a>(
    rec: &'a TaskRecord,
    events: &'a [Event],
) -> Option<(Option<u64>, &'a GitStateBinding)> {
    match rec.completion_evidence.as_ref() {
        Some(CompletionEvidence::Proof { seq }) => {
            for ev in events.iter().rev() {
                if ev.seq == *seq
                    && let EventDetail::Proof {
                        git_state: Some(gs),
                        ..
                    } = &ev.detail
                {
                    return Some((Some(*seq), gs));
                }
            }
            rec.latest_proof_git
                .as_ref()
                .map(|gs| (rec.latest_proof_seq, gs))
        }
        Some(CompletionEvidence::ProofSet { seqs }) => {
            for &seq in seqs.iter().rev() {
                for ev in events.iter().rev() {
                    if ev.seq == seq
                        && let EventDetail::Proof {
                            git_state: Some(gs),
                            ..
                        } = &ev.detail
                    {
                        return Some((Some(seq), gs));
                    }
                }
            }
            rec.latest_proof_git
                .as_ref()
                .map(|gs| (rec.latest_proof_seq, gs))
        }
        Some(CompletionEvidence::HumanWaiver { .. }) => None,
        None => rec
            .latest_proof_git
            .as_ref()
            .map(|gs| (rec.latest_proof_seq, gs)),
    }
}

fn collect_policy_seal_flags(status: &PolicySealStatus, flags: &mut Vec<AuditRiskFlag>) {
    match status {
        PolicySealStatus::Sealed { .. } => {}
        PolicySealStatus::Unsealed => {
            flags.push(AuditRiskFlag {
                severity: RiskSeverity::Medium,
                code: RiskFlagCode::UnsealedConfig,
                task: None,
                seq: None,
                detail: "workspace .arlog/config.json has no out-of-workspace Tier-2 policy seal (run `arlog policy seal`)"
                    .to_owned(),
            });
        }
        PolicySealStatus::Mismatch {
            expected_blake3,
            actual_blake3,
        } => {
            let exp_short = expected_blake3.get(..12).unwrap_or(expected_blake3);
            let act_short = actual_blake3.get(..12).unwrap_or(actual_blake3);
            flags.push(AuditRiskFlag {
                severity: RiskSeverity::Critical,
                code: RiskFlagCode::ConfigSealMismatch,
                task: None,
                seq: None,
                detail: format!(
                    ".arlog/config.json digest {act_short}.. does not match Tier-2 policy seal {exp_short}.. (possible policy tampering; inspect and run `arlog policy seal`)"
                ),
            });
        }
        PolicySealStatus::InvalidSeal { reason } => {
            let detail = truncate_utf8_summary(reason, MAX_FLAG_DETAIL_BYTES)
                .unwrap_or_else(|| "out-of-workspace policy seal is corrupt or invalid".to_owned());
            flags.push(AuditRiskFlag {
                severity: RiskSeverity::Critical,
                code: RiskFlagCode::ConfigSealMismatch,
                task: None,
                seq: None,
                detail,
            });
        }
    }
}

fn task_audit_rank(rec: &TaskRecord) -> u8 {
    match rec.status {
        TaskStatus::Blocked => 0,
        TaskStatus::Failed => 1,
        TaskStatus::InProgress => 2,
        TaskStatus::Pending => 3,
        TaskStatus::Completed => 4,
        TaskStatus::Cancelled => 5,
    }
}

fn collect_task_summaries(
    state: &SessionState,
    task_filter: Option<&str>,
) -> Vec<AuditTaskSummary> {
    let mut items: Vec<(&String, &TaskRecord)> = state
        .tasks
        .iter()
        .filter(|(name, _)| task_filter.is_none_or(|t| name.as_str() == t))
        .collect();
    items.sort_by(|(na, ra), (nb, rb)| {
        task_audit_rank(ra)
            .cmp(&task_audit_rank(rb))
            .then_with(|| rb.last_updated_seq.cmp(&ra.last_updated_seq))
            .then_with(|| na.cmp(nb))
    });

    items
        .into_iter()
        .map(|(name, rec)| {
            let evidence = rec.completion_evidence.as_ref().map(|ev| match ev {
                CompletionEvidence::Proof { .. } => "proof",
                CompletionEvidence::ProofSet { .. } => "proof_set",
                CompletionEvidence::HumanWaiver { .. } => "human_waiver",
            });
            AuditTaskSummary {
                name: name.clone(),
                status: task_status_label(rec.status),
                proofs: rec.attempts,
                failed_proofs: rec.failed_proofs,
                latest_proof_seq: rec.latest_proof_seq,
                latest_proof_stage: rec.latest_proof_stage,
                latest_rationale_seq: rec.latest_rationale_seq,
                evidence,
                modified_files_count: rec.modified_files.len(),
            }
        })
        .collect()
}

fn collect_recent_event_refs(scoped: &[&Event]) -> Vec<AuditEventRef> {
    let skip = scoped.len().saturating_sub(MAX_RECENT_DIGEST_EVENTS);
    scoped
        .iter()
        .skip(skip)
        .map(|ev| AuditEventRef {
            seq: ev.seq,
            event_type: EventKind::of_detail(&ev.detail),
            actor: ev.actor.clone(),
            model_id: ev.model_id.clone(),
            task: event_task_name(&ev.detail).map(str::to_owned),
            summary: truncate_utf8_summary(
                &strip_invisible_spoof_chars(&summarize_event_detail(&ev.detail)),
                MAX_EVENT_SUMMARY_BYTES,
            )
            .unwrap_or_default(),
        })
        .collect()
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
