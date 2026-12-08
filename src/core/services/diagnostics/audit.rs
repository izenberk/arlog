use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

use crate::core::domain::{
    AUDIT_HIGH_RETRY_THRESHOLD, AuditVerdictOutcome, CompletionEvidence,
    DEFAULT_AUDIT_DIGEST_MAX_CHARS, Event, EventDetail, GitStateBinding, GovernancePolicy,
    MAX_AUDIT_DIGEST_BYTES, MAX_AUDIT_DIGEST_MAX_CHARS, MIN_AUDIT_DIGEST_MAX_CHARS,
    OrchestrationMode, ProofStage, SecurityViolation, SessionState, TaskClass, TaskPhase,
    TaskRecord, TaskStatus, VERIFIER_ACTOR, truncate_utf8_summary, validate_identifier,
};
use crate::core::ports::Hasher;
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RiskFlagCode {
    BranchHalted,
    ChainIntegrityFailed,
    UnverifiedProof,
    WaiverCompletion,
    ProofMutatedWorkspace,
    ProofDigestTruncated,
    UnresolvedBlockingGate,
    TaskClaimViolation,
    StepContractViolation,
    RoleViolation,
    AuditCircuitBreakerTripped,
    SecurityAlert,
    ForcedClaimReclaim,
    SameModelAudit,
    FailedProofUnrecovered,
    HighRetryLoop,
    ProofDirtyTree,
    ProofNonGit,
    StaleOpenTask,
    MissingTaskRationale,
    SupersededProofRisk,
    UnroledOrchestratedMutation,
    SingleIdentityExecution,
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub task_class: Option<TaskClass>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub phase: Option<TaskPhase>,
    #[serde(skip_serializing_if = "is_zero_u32")]
    pub audit_rounds: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latest_audit_outcome: Option<AuditVerdictOutcome>,
}

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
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
pub struct AuditAutonomousGrantSummary {
    pub decision_seq: u64,
    pub actor: String,
    pub consumed: usize,
    pub max_tasks: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AuditDigest {
    pub session: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_session: Option<String>,
    pub branch: String,
    #[serde(skip_serializing_if = "OrchestrationMode::is_default")]
    pub orchestration_mode: OrchestrationMode,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub autonomous_grant: Option<AuditAutonomousGrantSummary>,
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
}

pub fn build_audit_digest<H: Hasher>(
    state: &SessionState,
    events: &[Event],
    hasher: &H,
    req: &AuditDigestRequest,
) -> Result<AuditDigestOutput, ArlogError> {
    build_audit_digest_with_policy(state, events, hasher, req, GovernancePolicy::default())
}

pub fn build_audit_digest_with_policy<H: Hasher>(
    state: &SessionState,
    events: &[Event],
    hasher: &H,
    req: &AuditDigestRequest,
    policy: GovernancePolicy,
) -> Result<AuditDigestOutput, ArlogError> {
    if !(MIN_AUDIT_DIGEST_MAX_CHARS..=MAX_AUDIT_DIGEST_MAX_CHARS).contains(&req.max_chars) {
        return Err(ArlogError::InvalidInput {
            field: "max_chars",
            reason: "must be between 512 and 16384 characters",
        });
    }
    if let Some(task) = &req.task {
        validate_identifier("task", task)?;
    }

    let (chain_verified, chain_error) = match verify_event_chain(&state.branch, events, hasher) {
        Ok(_) => (true, None),
        Err(err) => (
            false,
            truncate_utf8_summary(&err.to_string(), MAX_FLAG_DETAIL_BYTES),
        ),
    };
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
    if !chain_verified {
        flags.push(AuditRiskFlag {
            severity: RiskSeverity::Critical,
            code: RiskFlagCode::ChainIntegrityFailed,
            task: None,
            seq: None,
            detail: chain_error
                .clone()
                .unwrap_or_else(|| "BLAKE3 hash chain verification failed".to_owned()),
        });
    }

    collect_proof_flags(state, events, &scoped, &mut flags);
    collect_gate_and_security_flags(state, &scoped, req.task.as_deref(), &mut flags);
    collect_task_flags(state, events, req.task.as_deref(), &mut flags);
    collect_identity_flags(state, events, &scoped, policy, &mut flags);

    flags.sort_by(|a, b| {
        a.severity
            .cmp(&b.severity)
            .then_with(|| a.code.cmp(&b.code))
            .then_with(|| a.seq.cmp(&b.seq))
            .then_with(|| a.task.cmp(&b.task))
    });

    let tasks = collect_task_summaries(state, req.task.as_deref());
    let recent_events = collect_recent_event_refs(&scoped);
    let initial_omitted_events = scoped.len().saturating_sub(recent_events.len());

    let mut digest = AuditDigest {
        session: state.session_id.clone(),
        parent_session: state.parent_session.clone(),
        branch: state.branch.clone(),
        orchestration_mode: policy.mode,
        autonomous_grant: state
            .autonomous_grant
            .as_ref()
            .map(|g| AuditAutonomousGrantSummary {
                decision_seq: g.decision_seq,
                actor: truncate_utf8_summary(&g.actor, 64).unwrap_or_else(|| g.actor.clone()),
                consumed: g.consumed_tasks.len(),
                max_tasks: g.max_tasks.min(policy.autonomous_max_tasks),
            }),
        last_seq: state.last_seq,
        total_events: events.len(),
        scoped_events: scoped.len(),
        integrity_ok,
        chain_verified,
        halted: state.halted,
        halt_reason: state
            .halt_reason
            .as_deref()
            .and_then(|r| truncate_utf8_summary(r, MAX_FLAG_DETAIL_BYTES)),
        chain_error,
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
    })
}

fn collect_proof_flags(
    state: &SessionState,
    all_events: &[Event],
    scoped: &[&Event],
    flags: &mut Vec<AuditRiskFlag>,
) {
    let mut latest_clean_green_by_task: BTreeMap<&str, u64> = BTreeMap::new();
    for ev in all_events {
        if let EventDetail::Proof {
            task,
            exit_code: 0,
            stage: ProofStage::Green,
            verified_by_os: true,
            git_state:
                Some(GitStateBinding::Git {
                    is_dirty: false,
                    digest_truncated: false,
                    mutated_during_proof: false,
                    ..
                }),
            ..
        } = &ev.detail
        {
            let entry = latest_clean_green_by_task.entry(task.as_str()).or_insert(0);
            if ev.seq > *entry {
                *entry = ev.seq;
            }
        }
    }

    let mut grouped: BTreeMap<(RiskSeverity, RiskFlagCode, String), (u64, usize)> = BTreeMap::new();

    for ev in scoped {
        let EventDetail::Proof {
            task,
            verified_by_os,
            git_state,
            ..
        } = &ev.detail
        else {
            continue;
        };

        if !verified_by_os {
            record_grouped(
                &mut grouped,
                RiskSeverity::Critical,
                RiskFlagCode::UnverifiedProof,
                task,
                ev.seq,
            );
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
                        let task_rec = state.tasks.get(task.as_str());
                        let is_cited = task_rec
                            .and_then(|r| r.completion_evidence.as_ref())
                            .is_some_and(|ce| match ce {
                                CompletionEvidence::Proof { seq } => *seq == ev.seq,
                                CompletionEvidence::ProofSet { seqs } => seqs.contains(&ev.seq),
                                CompletionEvidence::HumanWaiver { .. } => false,
                            });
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

    for ((severity, code, task), (latest_seq, count)) in grouped {
        let label = match code {
            RiskFlagCode::UnverifiedProof => "proof not verified by OS",
            RiskFlagCode::ProofMutatedWorkspace => "workspace mutated during proof execution",
            RiskFlagCode::ProofDigestTruncated => "git working-tree digest hit resource cap",
            RiskFlagCode::ProofDirtyTree => "proof ran on dirty git working tree",
            RiskFlagCode::ProofNonGit => "proof ran outside a git repository",
            RiskFlagCode::SupersededProofRisk => {
                "dirty/truncated proof superseded by clean OS-verified GREEN proof"
            }
            _ => "proof risk condition",
        };
        let detail = if count > 1 {
            format!("{count}x {label} (latest #{latest_seq})")
        } else {
            format!("{label} (#{latest_seq})")
        };
        flags.push(AuditRiskFlag {
            severity,
            code,
            task: Some(task),
            seq: Some(latest_seq),
            detail,
        });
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

fn collect_task_flags(
    state: &SessionState,
    events: &[Event],
    task_filter: Option<&str>,
    flags: &mut Vec<AuditRiskFlag>,
) {
    let task_activity = compute_task_last_activity(state, events);

    for (name, rec) in &state.tasks {
        if task_filter.is_some_and(|t| name != t) {
            continue;
        }

        if rec.status == TaskStatus::Completed
            && let Some(CompletionEvidence::HumanWaiver { decision_seq }) = &rec.completion_evidence
        {
            flags.push(AuditRiskFlag {
                severity: RiskSeverity::High,
                code: RiskFlagCode::WaiverCompletion,
                task: Some(name.clone()),
                seq: Some(*decision_seq),
                detail: format!("completed via Tier-2 human waiver #{decision_seq}"),
            });
        }

        if let Some(gate_id) = &rec.circuit_breaker_gate_id {
            flags.push(AuditRiskFlag {
                severity: RiskSeverity::High,
                code: RiskFlagCode::AuditCircuitBreakerTripped,
                task: Some(name.clone()),
                seq: Some(rec.last_updated_seq),
                detail: truncate_utf8_summary(
                    &format!(
                        "audit circuit breaker tripped after {} rounds (gate `{gate_id}`)",
                        rec.total_audit_rounds
                    ),
                    MAX_FLAG_DETAIL_BYTES,
                )
                .unwrap_or_default(),
            });
        }

        if let Some(verdict) = &rec.latest_audit_verdict
            && let Some(auditor_model) = &verdict.model_id
            && (rec.implemented_model.as_deref() == Some(auditor_model.as_str())
                || rec.implementer_models.iter().any(|m| m == auditor_model))
        {
            flags.push(AuditRiskFlag {
                severity: RiskSeverity::Medium,
                code: RiskFlagCode::SameModelAudit,
                task: Some(name.clone()),
                seq: Some(verdict.seq),
                detail: truncate_utf8_summary(
                    &format!(
                        "auditor `{}` used same model_id `{auditor_model}` as implementer",
                        verdict.actor
                    ),
                    MAX_FLAG_DETAIL_BYTES,
                )
                .unwrap_or_default(),
            });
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

fn map_security_violation_flag(violation: SecurityViolation) -> RiskFlagCode {
    match violation {
        SecurityViolation::TaskClaimViolation => RiskFlagCode::TaskClaimViolation,
        SecurityViolation::StepContractViolation => RiskFlagCode::StepContractViolation,
        SecurityViolation::RoleViolation => RiskFlagCode::RoleViolation,
        _ => RiskFlagCode::SecurityAlert,
    }
}

/// HIGH-4: Track all orchestrated windows across `all_events` so repeated `arlog mode set`
/// adjustments (e.g., changing `max_audit_rounds`) never erase earlier unroled mutations.
fn collect_orchestrated_seqs(
    state: &SessionState,
    all_events: &[Event],
    policy: GovernancePolicy,
) -> BTreeSet<u64> {
    let mut orchestrated_seqs = BTreeSet::new();
    let mut has_mode_decision = false;
    let mut in_orchestrated = false;
    let mut latest_mode: Option<(u64, OrchestrationMode)> = None;

    for ev in all_events {
        if let EventDetail::HumanDecision {
            authority_tier: crate::core::domain::AuthorityTier::HumanCli,
            orchestration_mode: Some(mode),
            ..
        } = &ev.detail
        {
            has_mode_decision = true;
            in_orchestrated = *mode != OrchestrationMode::HumanManual;
            latest_mode = Some((ev.seq, *mode));
            continue;
        }
        if in_orchestrated {
            orchestrated_seqs.insert(ev.seq);
        }
    }

    if policy.mode == OrchestrationMode::HumanManual {
        return orchestrated_seqs;
    }

    // Fallback when config is orchestrated but no active orchestrated typed mode decision covers the tail:
    // (a) Rolled-over session (`parent_session.is_some()`) with no mode decision yet -> orchestrated from seq 1.
    if !has_mode_decision && state.parent_session.is_some() {
        for ev in all_events {
            orchestrated_seqs.insert(ev.seq);
        }
        return orchestrated_seqs;
    }

    // (b) Pre-v1.3.1 session or manual config edit after a HumanManual mode decision:
    //     count from the earliest orchestrated signal after the trailing HumanManual decision (if any).
    let needs_fallback =
        !has_mode_decision || latest_mode.is_some_and(|(_, m)| m == OrchestrationMode::HumanManual);
    if needs_fallback {
        let search_after = latest_mode.map_or(0, |(seq, _)| seq);
        let mut fallback_active = false;
        for ev in all_events {
            if ev.seq <= search_after {
                continue;
            }
            if !fallback_active {
                let is_orchestrated_signal = ev.role.is_some()
                    || matches!(
                        &ev.detail,
                        EventDetail::HumanDecision {
                            autonomous_grant_tasks: Some(_),
                            ..
                        } | EventDetail::StateUpdate { phase: Some(_), .. }
                            | EventDetail::StateUpdate {
                                step_contract: Some(true),
                                ..
                            }
                    );
                if is_orchestrated_signal {
                    fallback_active = true;
                }
            }
            if fallback_active {
                orchestrated_seqs.insert(ev.seq);
            }
        }
    }

    orchestrated_seqs
}

fn collect_identity_flags(
    state: &SessionState,
    all_events: &[Event],
    scoped: &[&Event],
    policy: GovernancePolicy,
    flags: &mut Vec<AuditRiskFlag>,
) {
    let orchestrated_seqs = collect_orchestrated_seqs(state, all_events, policy);
    let mut non_verifier_count = 0usize;
    let mut identities: BTreeSet<(&str, Option<&str>)> = BTreeSet::new();
    let mut unroled_mutations = 0usize;
    let mut latest_unroled_seq: Option<u64> = None;
    for ev in scoped {
        if ev.actor == VERIFIER_ACTOR {
            continue;
        }
        non_verifier_count = non_verifier_count.saturating_add(1);
        identities.insert((ev.actor.as_str(), ev.model_id.as_deref()));

        if orchestrated_seqs.contains(&ev.seq) && ev.role.is_none() {
            let is_rollover_carryover = matches!(
                &ev.detail,
                EventDetail::StateUpdate {
                    note: Some(n),
                    ..
                } if n.starts_with("Carried over from session ")
            );
            let is_tier1_mutation = !is_rollover_carryover
                && matches!(
                    ev.detail,
                    EventDetail::Rationale { .. }
                        | EventDetail::ToolCall { .. }
                        | EventDetail::FileDiff { .. }
                        | EventDetail::StateUpdate { .. }
                        | EventDetail::HumanRequest { .. }
                        | EventDetail::HumanDecision {
                            authority_tier: crate::core::domain::AuthorityTier::AgentRecorded,
                            ..
                        }
                );
            if is_tier1_mutation {
                unroled_mutations = unroled_mutations.saturating_add(1);
                latest_unroled_seq = Some(ev.seq);
            }
        }
    }
    if unroled_mutations > 0 {
        flags.push(AuditRiskFlag {
            severity: RiskSeverity::Low,
            code: RiskFlagCode::UnroledOrchestratedMutation,
            task: None,
            seq: latest_unroled_seq,
            detail: format!(
                "{unroled_mutations} Tier-1 mutation(s) recorded without explicit MCP --role in `{}` mode",
                policy.mode.as_str()
            ),
        });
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
                task_class: (!rec.task_class.is_default() || rec.phase.is_some())
                    .then_some(rec.task_class),
                phase: rec.phase,
                audit_rounds: rec.total_audit_rounds,
                latest_audit_outcome: rec.latest_audit_verdict.as_ref().map(|v| v.outcome),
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
                &summarize_event_detail(&ev.detail),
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

    // Step 2b: Drop optional autonomous_grant summary before evicting risk flags.
    if digest.autonomous_grant.is_some() {
        digest.autonomous_grant = None;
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
