use thiserror::Error;

use crate::core::domain::{AgentRole, AuthorityTier, SecurityViolation};

#[derive(Debug, Error)]
pub enum ArlogError {
    #[error("arlog workspace is already initialized")]
    AlreadyInitialized,

    #[error("arlog workspace is not initialized")]
    NotInitialized,

    #[error("invalid input for `{field}`: {reason}")]
    InvalidInput {
        field: &'static str,
        reason: &'static str,
    },

    #[error("serialized payload size {size_bytes} bytes exceeds limit of {max_bytes} bytes")]
    PayloadLimitExceeded { size_bytes: usize, max_bytes: usize },

    #[error("unsupported schema version {found} (expected {expected})")]
    UnsupportedSchemaVersion { found: u16, expected: u16 },

    #[error("branch `{branch}` not found")]
    BranchNotFound { branch: String },

    #[error("branch `{branch}` already exists")]
    BranchAlreadyExists { branch: String },

    #[error("branch `{branch}` is halted pending human remediation: {reason}")]
    BranchHalted { branch: String, reason: String },

    #[error("event seq {seq} not found on branch `{branch}`")]
    EventNotFound { branch: String, seq: u64 },

    #[error("task `{task}` not found")]
    TaskNotFound { task: String },

    #[error(
        "task `{task}` is already claimed by `{holder}` (attempted claim by `{attempted_actor}`)"
    )]
    TaskClaimConflict {
        task: String,
        holder: String,
        attempted_actor: String,
    },

    #[error(
        "branch already has an active task claim on `{active_task}` held by `{active_holder}` (cannot claim `{attempted_task}`)"
    )]
    ActiveClaimLimitExceeded {
        active_task: String,
        active_holder: String,
        attempted_task: String,
    },

    #[error("task `{task}` is claimed by `{holder}`; actor `{attempted_actor}` cannot mutate it")]
    UnauthorizedTaskMutation {
        task: String,
        holder: String,
        attempted_actor: String,
    },

    #[error("step contract violation for task `{task}`: {reason}")]
    StepContractViolation { task: String, reason: String },

    #[error("actor `{actor}` cannot audit task `{task}` after implementing it")]
    SelfAuditForbidden { task: String, actor: String },

    #[error("MCP role `{role:?}` is not authorized to perform `{action}`")]
    RoleUnauthorized { role: AgentRole, action: String },

    #[error(
        "autonomous run task budget exhausted ({consumed}/{max_tasks} tasks consumed); issue a fresh Tier-2 grant"
    )]
    AutonomousBudgetExhausted { max_tasks: u32, consumed: usize },

    #[error(
        "master_autonomous mode requires an active Tier-2 run grant before locking task `{task}`"
    )]
    AutonomousGrantRequired { task: String },

    #[error("task `{task}` cannot be marked COMPLETED without valid verification proof or waiver")]
    MissingVerificationProof { task: String },

    #[error("invalid completion evidence for task `{task}`: {reason}")]
    InvalidCompletionEvidence { task: String, reason: &'static str },

    #[error("stale proof #{proof_seq} for task `{task}`: {reason}")]
    StaleProof {
        task: String,
        proof_seq: u64,
        reason: String,
    },

    #[error("workspace git state unavailable: {reason}")]
    WorkspaceStateUnavailable { reason: String },

    #[error("task `{task}` is blocked by pending human gate `{request_id}`")]
    TaskBlockedByHumanGate { task: String, request_id: String },

    #[error("unauthorized authority tier: required {required:?}, got {actual:?}")]
    UnauthorizedAuthority {
        required: AuthorityTier,
        actual: AuthorityTier,
    },

    #[error("operation `{action}` is disabled in read-only mode")]
    ReadOnlyMode { action: String },

    #[error("external caller attempted to impersonate verifier actor `{actor}`")]
    VerifierImpersonation { actor: String },

    #[error("proof command `{cmd}` denied by strict allowlist")]
    AllowlistDenied { cmd: String },

    #[error("proof command `{cmd}` exceeded timeout of {timeout_secs}s")]
    ProofTimeout { cmd: String, timeout_secs: u64 },

    #[error("proof command `{cmd}` failed to execute: {reason}")]
    ProofExecutionFailed { cmd: String, reason: String },

    #[error(
        "security audit rate limit exceeded for {violation:?} (suppressed: {suppressed_count})"
    )]
    RateLimitExceeded {
        violation: SecurityViolation,
        suppressed_count: u64,
    },

    #[error("failed to acquire workspace lock within {timeout_secs}s")]
    LockTimeout { timeout_secs: u64 },

    #[error("corrupt ledger on branch `{branch}` (seq: {seq:?}): {reason}")]
    CorruptLedger {
        branch: String,
        seq: Option<u64>,
        reason: String,
    },

    #[error(
        "hash chain mismatch on branch `{branch}` at seq {seq}: expected `{expected}`, found `{found}`"
    )]
    HashChainMismatch {
        branch: String,
        seq: u64,
        expected: String,
        found: String,
    },

    #[error("serialization failure in {context}: {source}")]
    Serialization {
        context: &'static str,
        #[source]
        source: serde_json::Error,
    },

    #[error("I/O failure in {context}: {source}")]
    Io {
        context: &'static str,
        #[source]
        source: std::io::Error,
    },
}
