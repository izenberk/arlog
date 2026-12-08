use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::core::domain::bounds::{
    DEFAULT_AUTONOMOUS_MAX_TASKS, DEFAULT_MAX_AUDIT_ROUNDS, MAX_ARTIFACT_PATH_BYTES,
    MAX_FILE_DIFF_PATHS, MAX_HUMAN_OPTIONS, MAX_ID_BYTES, MAX_PROOF_OUTPUT_BYTES,
    MAX_PROOF_SET_SEQS, MAX_RECLAIM_REASON_BYTES, MAX_STATE_UPDATE_ARTIFACTS,
    MAX_TASK_CONTEXT_FILES, MAX_TASK_DEPENDS_ON, SCHEMA_VERSION_V1, contains_bidi_char,
    is_lowercase_hex, validate_audit_verdict_summary, validate_autonomous_max_tasks,
    validate_branch_name, validate_context_path, validate_identifier, validate_model_id,
};
use crate::error::ArlogError;

fn is_false(v: &bool) -> bool {
    !*v
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    pub schema_version: u16,
    pub id: String,
    pub seq: u64,
    pub ts: String,
    pub session: String,
    pub branch: String,
    pub actor: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<AgentRole>,
    pub prev_hash: String,
    pub hash: String,
    #[serde(flatten)]
    pub detail: EventDetail,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "payload", rename_all = "snake_case")]
pub enum EventDetail {
    Intent {
        goal: String,
        #[serde(default, skip_serializing_if = "is_false")]
        cleared: bool,
    },
    Rationale {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        task: Option<String>,
        decision: String,
        reason: String,
    },
    ToolCall {
        tool: String,
        target: Option<String>,
        cmd: Option<String>,
        exit_code: Option<i32>,
        summary: String,
        err: Option<String>,
    },
    FileDiff {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        task: Option<String>,
        path: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        paths: Vec<String>,
        added: u32,
        removed: u32,
        summary: String,
    },
    Proof {
        task: String,
        cmd: String,
        exit_code: i32,
        stage: ProofStage,
        output_snippet: String,
        verified_by_os: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        duration_ms: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        output_bytes: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        output_blake3: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        git_state: Option<GitStateBinding>,
    },
    StateUpdate {
        task: String,
        status: TaskStatus,
        evidence: Option<CompletionEvidence>,
        note: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        artifacts: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        spec_path: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        context_files: Vec<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        depends_on: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        claim: Option<TaskClaimAction>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        task_class: Option<TaskClass>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        step_contract: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        phase: Option<TaskPhase>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        audit_verdict: Option<AuditVerdict>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        spec_approval_seq: Option<u64>,
    },
    HumanRequest {
        request_id: String,
        task: String,
        intent: A2HIntent,
        question: String,
        options: Vec<String>,
        blocking: bool,
    },
    HumanDecision {
        request_id: Option<String>,
        task: Option<String>,
        decision: String,
        rationale: String,
        authority_tier: AuthorityTier,
        session_id: String,
        supersedes_seq: Option<u64>,
        #[serde(default)]
        is_proof_waiver: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        autonomous_grant_tasks: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        orchestration_mode: Option<OrchestrationMode>,
    },
    SecurityAudit {
        violation_type: SecurityViolation,
        attempted_action: String,
        reason: String,
        suppressed_count: Option<u64>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum A2HIntent {
    Inform,
    Collect,
    Authorize,
    Escalate,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AuthorityTier {
    AgentRecorded,
    HumanCli,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SecurityViolation {
    AllowlistDenied,
    ProofTimeout,
    ProofFailed,
    UnauthorizedHardGate,
    HumanDecisionOverrideAttempt,
    PayloadLimitExceeded,
    TornTailRecovered,
    TaskClaimViolation,
    StepContractViolation,
    RoleViolation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrchestrationMode {
    #[default]
    HumanManual,
    MasterSupervised,
    MasterAutonomous,
}

impl OrchestrationMode {
    pub const fn is_default(&self) -> bool {
        matches!(self, Self::HumanManual)
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HumanManual => "human_manual",
            Self::MasterSupervised => "master_supervised",
            Self::MasterAutonomous => "master_autonomous",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskClass {
    #[default]
    Feature,
    Chore,
}

impl TaskClass {
    pub const fn is_default(&self) -> bool {
        matches!(self, Self::Feature)
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Feature => "feature",
            Self::Chore => "chore",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TaskPhase {
    SpecLocked,
    Implemented,
    Audited,
}

impl TaskPhase {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SpecLocked => "SPEC_LOCKED",
            Self::Implemented => "IMPLEMENTED",
            Self::Audited => "AUDITED",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AuditVerdictOutcome {
    Pass,
    NeedsRemediation,
}

impl AuditVerdictOutcome {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::NeedsRemediation => "NEEDS_REMEDIATION",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditVerdict {
    pub outcome: AuditVerdictOutcome,
    pub summary: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentRole {
    Orchestrator,
    Architect,
    Implementer,
    Auditor,
}

impl AgentRole {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Orchestrator => "orchestrator",
            Self::Architect => "architect",
            Self::Implementer => "implementer",
            Self::Auditor => "auditor",
        }
    }

    pub fn parse_str(raw: &str) -> Result<Self, ArlogError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "orchestrator" => Ok(Self::Orchestrator),
            "architect" => Ok(Self::Architect),
            "implementer" => Ok(Self::Implementer),
            "auditor" => Ok(Self::Auditor),
            _ => Err(ArlogError::InvalidInput {
                field: "role",
                reason: "must be one of: orchestrator, architect, implementer, auditor",
            }),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GovernancePolicy {
    pub mode: OrchestrationMode,
    pub max_audit_rounds: u32,
    pub autonomous_max_tasks: u32,
}

impl Default for GovernancePolicy {
    fn default() -> Self {
        Self {
            mode: OrchestrationMode::HumanManual,
            max_audit_rounds: DEFAULT_MAX_AUDIT_ROUNDS,
            autonomous_max_tasks: DEFAULT_AUTONOMOUS_MAX_TASKS,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum TaskClaimAction {
    Claim,
    Release,
    Reclaim { reason: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UntrackedPolicy {
    #[default]
    IncludeContent,
    NamesOnly,
    Ignore,
}

impl UntrackedPolicy {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::IncludeContent => "include_content",
            Self::NamesOnly => "names_only",
            Self::Ignore => "ignore",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum GitStateBinding {
    Git {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        head_sha: Option<String>,
        is_dirty: bool,
        working_tree_digest: String,
        untracked_policy: UntrackedPolicy,
        #[serde(default, skip_serializing_if = "is_false")]
        digest_truncated: bool,
        #[serde(default, skip_serializing_if = "is_false")]
        mutated_during_proof: bool,
    },
    NotAGitRepo,
}

impl GitStateBinding {
    pub fn validate(&self) -> Result<(), ArlogError> {
        match self {
            Self::NotAGitRepo => Ok(()),
            Self::Git {
                head_sha,
                working_tree_digest,
                ..
            } => {
                if let Some(sha) = head_sha
                    && !((sha.len() == 40 || sha.len() == 64) && is_lowercase_hex(sha))
                {
                    return Err(ArlogError::InvalidInput {
                        field: "git_state.head_sha",
                        reason: "must be a 40- or 64-character lowercase hexadecimal commit SHA",
                    });
                }
                if working_tree_digest.len() != 64 || !is_lowercase_hex(working_tree_digest) {
                    return Err(ArlogError::InvalidInput {
                        field: "git_state.working_tree_digest",
                        reason: "must be a 64-character lowercase hexadecimal BLAKE3 digest",
                    });
                }
                Ok(())
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ProofStage {
    Red,
    Green,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TaskStatus {
    Pending,
    InProgress,
    Completed,
    Blocked,
    Failed,
    Cancelled,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CompletionEvidence {
    Proof { seq: u64 },
    ProofSet { seqs: Vec<u64> },
    HumanWaiver { decision_seq: u64 },
}

impl CompletionEvidence {
    pub fn referenced_seq(&self) -> u64 {
        match self {
            Self::Proof { seq } => *seq,
            Self::ProofSet { seqs } => seqs.iter().copied().max().unwrap_or(0),
            Self::HumanWaiver { decision_seq } => *decision_seq,
        }
    }

    pub fn validate_bounds(&self, task: &str) -> Result<(), ArlogError> {
        match self {
            Self::Proof { seq } if *seq == 0 => Err(ArlogError::InvalidCompletionEvidence {
                task: task.to_owned(),
                reason: "completion evidence seq must be >= 1",
            }),
            Self::HumanWaiver { decision_seq } if *decision_seq == 0 => {
                Err(ArlogError::InvalidCompletionEvidence {
                    task: task.to_owned(),
                    reason: "completion evidence seq must be >= 1",
                })
            }
            Self::ProofSet { seqs } => {
                if seqs.is_empty() {
                    return Err(ArlogError::InvalidCompletionEvidence {
                        task: task.to_owned(),
                        reason: "proof_set must contain at least one proof seq",
                    });
                }
                if seqs.len() > MAX_PROOF_SET_SEQS {
                    return Err(ArlogError::InvalidCompletionEvidence {
                        task: task.to_owned(),
                        reason: "proof_set exceeds maximum of 32 proof seqs",
                    });
                }
                for (i, &seq) in seqs.iter().enumerate() {
                    if seq == 0 {
                        return Err(ArlogError::InvalidCompletionEvidence {
                            task: task.to_owned(),
                            reason: "completion evidence seq must be >= 1",
                        });
                    }
                    if seqs
                        .get(i.saturating_add(1)..)
                        .is_some_and(|rest| rest.contains(&seq))
                    {
                        return Err(ArlogError::InvalidCompletionEvidence {
                            task: task.to_owned(),
                            reason: "proof_set must not contain duplicate seq numbers",
                        });
                    }
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }
}

impl Event {
    pub fn validate_envelope(&self) -> Result<(), ArlogError> {
        if self.schema_version != SCHEMA_VERSION_V1 {
            return Err(ArlogError::UnsupportedSchemaVersion {
                found: self.schema_version,
                expected: SCHEMA_VERSION_V1,
            });
        }
        if self.seq == 0 {
            return Err(ArlogError::InvalidInput {
                field: "seq",
                reason: "must be >= 1",
            });
        }
        validate_identifier("id", &self.id)?;
        validate_identifier("ts", &self.ts)?;
        validate_identifier("session", &self.session)?;
        validate_branch_name(&self.branch)?;
        validate_identifier("actor", &self.actor)?;
        if let Some(model_id) = &self.model_id {
            validate_model_id(model_id)?;
        }
        validate_identifier("prev_hash", &self.prev_hash)?;
        if self.hash.len() > MAX_ID_BYTES || self.hash.chars().any(char::is_control) {
            return Err(ArlogError::InvalidInput {
                field: "hash",
                reason: "must be <= 128 bytes without control characters",
            });
        }
        self.detail.validate()?;
        if let EventDetail::StateUpdate {
            task,
            evidence,
            spec_approval_seq,
            ..
        } = &self.detail
        {
            if let Some(ev) = evidence
                && ev.referenced_seq() >= self.seq
            {
                return Err(ArlogError::InvalidCompletionEvidence {
                    task: task.clone(),
                    reason: "completion evidence must reference a prior event seq",
                });
            }
            if let Some(approval_seq) = spec_approval_seq
                && (*approval_seq == 0 || *approval_seq >= self.seq)
            {
                return Err(ArlogError::InvalidInput {
                    field: "spec_approval_seq",
                    reason: "must be >= 1 and reference a prior event seq",
                });
            }
        }
        Ok(())
    }
}

impl EventDetail {
    pub fn validate(&self) -> Result<(), ArlogError> {
        match self {
            Self::Intent { goal, cleared } => {
                if *cleared && !goal.is_empty() {
                    return Err(ArlogError::InvalidInput {
                        field: "goal",
                        reason: "cleared intent must have an empty goal string",
                    });
                }
                Ok(())
            }
            Self::Rationale { task, .. } => {
                if let Some(task_name) = task {
                    validate_identifier("task", task_name)?;
                }
                Ok(())
            }
            Self::SecurityAudit { .. } => Ok(()),
            Self::ToolCall { tool, .. } => validate_identifier("tool", tool),
            Self::FileDiff {
                task, path, paths, ..
            } => {
                if let Some(task_name) = task {
                    validate_identifier("task", task_name)?;
                }
                if path.trim().is_empty()
                    || path.len() > MAX_ARTIFACT_PATH_BYTES
                    || path.chars().any(char::is_control)
                    || contains_bidi_char(path)
                {
                    return Err(ArlogError::InvalidInput {
                        field: "path",
                        reason: "must be 1..=512 non-whitespace bytes without control or BiDi characters",
                    });
                }
                if paths.len() > MAX_FILE_DIFF_PATHS {
                    return Err(ArlogError::InvalidInput {
                        field: "paths",
                        reason: "exceeds maximum of 32 paths",
                    });
                }
                for entry in paths {
                    if entry.trim().is_empty()
                        || entry.len() > MAX_ARTIFACT_PATH_BYTES
                        || entry.chars().any(char::is_control)
                        || contains_bidi_char(entry)
                    {
                        return Err(ArlogError::InvalidInput {
                            field: "paths",
                            reason: "each path must be 1..=512 non-whitespace bytes without control or BiDi characters",
                        });
                    }
                }
                Ok(())
            }
            Self::Proof {
                task,
                output_snippet,
                output_blake3,
                git_state,
                ..
            } => {
                validate_identifier("task", task)?;
                if output_snippet.len() > MAX_PROOF_OUTPUT_BYTES {
                    return Err(ArlogError::InvalidInput {
                        field: "output_snippet",
                        reason: "exceeds maximum proof output size of 16384 bytes",
                    });
                }
                if let Some(hex) = output_blake3
                    && (hex.len() != 64 || !is_lowercase_hex(hex))
                {
                    return Err(ArlogError::InvalidInput {
                        field: "output_blake3",
                        reason: "must be a 64-character lowercase hexadecimal BLAKE3 digest",
                    });
                }
                if let Some(binding) = git_state {
                    binding.validate()?;
                }
                Ok(())
            }
            Self::StateUpdate {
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
                spec_approval_seq,
            } => {
                validate_identifier("task", task)?;
                if artifacts.len() > MAX_STATE_UPDATE_ARTIFACTS {
                    return Err(ArlogError::InvalidInput {
                        field: "artifacts",
                        reason: "exceeds maximum of 32 artifacts",
                    });
                }
                for artifact in artifacts {
                    if artifact.is_empty()
                        || artifact.len() > MAX_ARTIFACT_PATH_BYTES
                        || artifact.chars().any(char::is_control)
                    {
                        return Err(ArlogError::InvalidInput {
                            field: "artifacts",
                            reason: "each artifact must be 1..=512 bytes without control characters",
                        });
                    }
                }
                if let Some(sp) = spec_path {
                    validate_context_path("spec_path", sp)?;
                }
                if context_files.len() > MAX_TASK_CONTEXT_FILES {
                    return Err(ArlogError::InvalidInput {
                        field: "context_files",
                        reason: "exceeds maximum of 16 context files",
                    });
                }
                for path in context_files {
                    validate_context_path("context_files", path)?;
                }
                if depends_on.len() > MAX_TASK_DEPENDS_ON {
                    return Err(ArlogError::InvalidInput {
                        field: "depends_on",
                        reason: "exceeds maximum of 8 dependencies",
                    });
                }
                for dep in depends_on {
                    validate_identifier("depends_on", dep)?;
                    if dep.trim().is_empty() || dep != dep.trim() || contains_bidi_char(dep) {
                        return Err(ArlogError::InvalidInput {
                            field: "depends_on",
                            reason: "dependency task id must not be blank, padded, or contain BiDi characters",
                        });
                    }
                    if dep == task {
                        return Err(ArlogError::InvalidInput {
                            field: "depends_on",
                            reason: "task must not depend on itself",
                        });
                    }
                }
                if let Some(claim_action) = claim {
                    match claim_action {
                        TaskClaimAction::Claim => {
                            if matches!(status, TaskStatus::Completed | TaskStatus::Cancelled) {
                                return Err(ArlogError::InvalidInput {
                                    field: "claim",
                                    reason: "cannot claim a terminal (COMPLETED/CANCELLED) task",
                                });
                            }
                        }
                        TaskClaimAction::Release => {}
                        TaskClaimAction::Reclaim { reason } => {
                            if matches!(status, TaskStatus::Completed | TaskStatus::Cancelled) {
                                return Err(ArlogError::InvalidInput {
                                    field: "claim",
                                    reason: "cannot reclaim a terminal (COMPLETED/CANCELLED) task",
                                });
                            }
                            let trimmed = reason.trim();
                            if trimmed.is_empty()
                                || reason.len() > MAX_RECLAIM_REASON_BYTES
                                || reason.chars().any(char::is_control)
                            {
                                return Err(ArlogError::InvalidInput {
                                    field: "claim.reason",
                                    reason: "must be non-empty, <= 1024 bytes, without control characters",
                                });
                            }
                        }
                    }
                }
                if let Some(approval_seq) = spec_approval_seq {
                    if *approval_seq == 0 {
                        return Err(ArlogError::InvalidInput {
                            field: "spec_approval_seq",
                            reason: "must be >= 1",
                        });
                    }
                    if *phase != Some(TaskPhase::SpecLocked) {
                        return Err(ArlogError::InvalidInput {
                            field: "spec_approval_seq",
                            reason: "is only allowed when phase is SPEC_LOCKED",
                        });
                    }
                }
                if let Some(verdict) = audit_verdict {
                    validate_audit_verdict_summary(&verdict.summary)?;
                    if *status != TaskStatus::InProgress {
                        return Err(ArlogError::InvalidInput {
                            field: "audit_verdict",
                            reason: "audit_verdict requires status IN_PROGRESS",
                        });
                    }
                    if evidence.is_some()
                        || note.is_some()
                        || claim.is_some()
                        || !artifacts.is_empty()
                        || spec_path.is_some()
                        || !context_files.is_empty()
                        || !depends_on.is_empty()
                        || task_class.is_some()
                        || step_contract.is_some()
                        || spec_approval_seq.is_some()
                    {
                        return Err(ArlogError::InvalidInput {
                            field: "audit_verdict",
                            reason: "audit_verdict cannot be combined with note, artifacts, pointers, claim, class, step_contract, spec_approval_seq, or completion evidence",
                        });
                    }
                    match verdict.outcome {
                        AuditVerdictOutcome::Pass if *phase != Some(TaskPhase::Audited) => {
                            return Err(ArlogError::InvalidInput {
                                field: "phase",
                                reason: "audit_verdict PASS requires phase AUDITED",
                            });
                        }
                        AuditVerdictOutcome::NeedsRemediation if phase.is_some() => {
                            return Err(ArlogError::InvalidInput {
                                field: "phase",
                                reason: "audit_verdict NEEDS_REMEDIATION must not specify phase",
                            });
                        }
                        _ => {}
                    }
                } else if *phase == Some(TaskPhase::Audited) {
                    return Err(ArlogError::InvalidInput {
                        field: "audit_verdict",
                        reason: "phase AUDITED requires audit_verdict with outcome PASS",
                    });
                }
                if matches!(phase, Some(TaskPhase::SpecLocked | TaskPhase::Implemented)) {
                    if matches!(status, TaskStatus::Completed | TaskStatus::Cancelled) {
                        return Err(ArlogError::InvalidInput {
                            field: "phase",
                            reason: "SPEC_LOCKED/IMPLEMENTED phase cannot be combined with terminal status",
                        });
                    }
                    if matches!(
                        claim,
                        Some(TaskClaimAction::Claim | TaskClaimAction::Reclaim { .. })
                    ) {
                        return Err(ArlogError::InvalidInput {
                            field: "claim",
                            reason: "phase handoff (SPEC_LOCKED/IMPLEMENTED) auto-releases claims and cannot be combined with claim/reclaim",
                        });
                    }
                }
                if *status == TaskStatus::Cancelled
                    && note.as_deref().is_none_or(|n| n.trim().is_empty())
                {
                    return Err(ArlogError::InvalidInput {
                        field: "note",
                        reason: "CANCELLED state_update requires a non-empty note explaining why",
                    });
                }
                match (*status == TaskStatus::Completed, evidence) {
                    (true, None) => {
                        Err(ArlogError::MissingVerificationProof { task: task.clone() })
                    }
                    (false, Some(_)) => Err(ArlogError::InvalidCompletionEvidence {
                        task: task.clone(),
                        reason: "completion evidence is only valid when status is COMPLETED",
                    }),
                    (true, Some(ev)) => ev.validate_bounds(task),
                    (false, None) => Ok(()),
                }
            }
            Self::HumanRequest {
                request_id,
                task,
                intent,
                options,
                blocking,
                ..
            } => {
                validate_identifier("request_id", request_id)?;
                validate_identifier("task", task)?;
                if options.len() > MAX_HUMAN_OPTIONS {
                    return Err(ArlogError::InvalidInput {
                        field: "options",
                        reason: "exceeds maximum of 16 options",
                    });
                }
                if matches!(intent, A2HIntent::Authorize | A2HIntent::Escalate) && !blocking {
                    return Err(ArlogError::InvalidInput {
                        field: "blocking",
                        reason: "AUTHORIZE and ESCALATE requests must be blocking",
                    });
                }
                Ok(())
            }
            Self::HumanDecision {
                request_id,
                task,
                authority_tier,
                session_id,
                is_proof_waiver,
                autonomous_grant_tasks,
                orchestration_mode,
                ..
            } => {
                if let Some(req_id) = request_id {
                    validate_identifier("request_id", req_id)?;
                }
                if let Some(task_name) = task {
                    validate_identifier("task", task_name)?;
                }
                validate_identifier("session_id", session_id)?;
                if orchestration_mode.is_some() && *authority_tier != AuthorityTier::HumanCli {
                    return Err(ArlogError::UnauthorizedAuthority {
                        required: AuthorityTier::HumanCli,
                        actual: *authority_tier,
                    });
                }
                if let Some(grant_tasks) = autonomous_grant_tasks {
                    if *authority_tier != AuthorityTier::HumanCli {
                        return Err(ArlogError::UnauthorizedAuthority {
                            required: AuthorityTier::HumanCli,
                            actual: *authority_tier,
                        });
                    }
                    validate_autonomous_max_tasks(*grant_tasks)?;
                }
                if *is_proof_waiver {
                    if *authority_tier != AuthorityTier::HumanCli {
                        return Err(ArlogError::UnauthorizedAuthority {
                            required: AuthorityTier::HumanCli,
                            actual: *authority_tier,
                        });
                    }
                    if task.is_none() {
                        return Err(ArlogError::InvalidInput {
                            field: "task",
                            reason: "proof waiver must specify a target task",
                        });
                    }
                }
                Ok(())
            }
        }
    }

    pub fn zeroize_sensitive(&mut self) {
        match self {
            Self::Intent { goal, .. } => goal.zeroize(),
            Self::Rationale {
                task,
                decision,
                reason,
            } => {
                if let Some(t) = task {
                    t.zeroize();
                }
                decision.zeroize();
                reason.zeroize();
            }
            Self::ToolCall {
                tool,
                target,
                cmd,
                summary,
                err,
                ..
            } => {
                tool.zeroize();
                if let Some(v) = target {
                    v.zeroize();
                }
                if let Some(v) = cmd {
                    v.zeroize();
                }
                summary.zeroize();
                if let Some(v) = err {
                    v.zeroize();
                }
            }
            Self::FileDiff {
                task,
                path,
                paths,
                summary,
                ..
            } => {
                if let Some(t) = task {
                    t.zeroize();
                }
                path.zeroize();
                for entry in paths {
                    entry.zeroize();
                }
                summary.zeroize();
            }
            Self::Proof {
                task,
                cmd,
                output_snippet,
                ..
            } => {
                task.zeroize();
                cmd.zeroize();
                output_snippet.zeroize();
            }
            Self::StateUpdate {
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
                task.zeroize();
                if let Some(v) = note {
                    v.zeroize();
                }
                for artifact in artifacts {
                    artifact.zeroize();
                }
                if let Some(sp) = spec_path {
                    sp.zeroize();
                }
                for cf in context_files {
                    cf.zeroize();
                }
                for dep in depends_on {
                    dep.zeroize();
                }
                if let Some(TaskClaimAction::Reclaim { reason }) = claim {
                    reason.zeroize();
                }
                if let Some(verdict) = audit_verdict {
                    verdict.summary.zeroize();
                }
            }
            Self::HumanRequest {
                question, options, ..
            } => {
                question.zeroize();
                for opt in options {
                    opt.zeroize();
                }
            }
            Self::HumanDecision {
                decision,
                rationale,
                ..
            } => {
                decision.zeroize();
                rationale.zeroize();
            }
            Self::SecurityAudit {
                attempted_action,
                reason,
                ..
            } => {
                attempted_action.zeroize();
                reason.zeroize();
            }
        }
    }
}
