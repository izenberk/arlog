use thiserror::Error;

use crate::core::domain::{AuthorityTier, SecurityViolation};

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

    #[error(
        "active MCP branch `{branch}` from session `{old_session}` does not exist in rolled-over session `{new_session}` (default branch: `{default_branch}`)"
    )]
    SessionBranchStale {
        old_session: Box<str>,
        new_session: Box<str>,
        branch: Box<str>,
        default_branch: Box<str>,
    },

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

    #[error("task `{task}` cannot be marked COMPLETED without valid verification proof or waiver")]
    MissingVerificationProof { task: String },

    #[error("invalid completion evidence for task `{task}`: {reason}")]
    InvalidCompletionEvidence { task: String, reason: &'static str },

    #[error(
        "task `{task}` cannot be marked COMPLETED: required suite `{required_suite}` is missing {} step(s): {}",
        missing_steps.len(),
        missing_steps.join(", ")
    )]
    RequiredSuiteIncomplete {
        task: String,
        required_suite: String,
        missing_steps: Vec<String>,
    },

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

    #[error("keystore security violation: {reason}")]
    KeystoreSecurityViolation { reason: String },

    #[error("policy seal mismatch: {reason}")]
    ConfigSealMismatch { reason: String },

    #[error("local machine identity is not initialized (run `arlog machine init`)")]
    MachineNotInitialized,

    #[error("machine `{machine_id}` is already revoked")]
    MachineAlreadyRevoked { machine_id: String },

    #[error("machine `{machine_id}` not found in workspace registry")]
    MachineNotFound { machine_id: String },

    #[error("enrolled machine limit exceeded (maximum {max} machines per workspace)")]
    MachineLimitExceeded { max: usize },

    #[error("signature verification failed for machine `{machine_id}` (seq: {seq:?}): {reason}")]
    SignatureVerificationFailed {
        seq: Option<u64>,
        machine_id: String,
        reason: String,
    },

    #[error("keystore crypto failure in {context}: {reason}")]
    KeystoreCryptoError {
        context: &'static str,
        reason: String,
    },

    #[error("invalid recovery token: {reason}")]
    InvalidRecoveryToken { reason: &'static str },

    #[error("invalid sync bundle: {reason}")]
    SyncBundleInvalid { reason: String },

    #[error("sync crypto failure in {context}: {reason}")]
    SyncCryptoError {
        context: &'static str,
        reason: String,
    },

    #[error("sync conflict on branch `{branch}`: {reason}")]
    SyncConflict { branch: String, reason: String },

    #[error("sync transport failed for remote `{remote}`: {reason}")]
    SyncTransportFailed { remote: String, reason: String },

    #[error("sync transport for remote `{remote}` exceeded timeout of {timeout_secs}s")]
    SyncTimeout { remote: String, timeout_secs: u64 },

    #[error("relay authentication failed: {reason}")]
    RelayUnauthorized { reason: String },

    #[error("relay access forbidden: {reason}")]
    RelayForbidden { reason: String },

    #[error("relay conflict: {reason}")]
    RelayConflict { reason: String },

    #[error("relay replay protection rejected request: {reason}")]
    RelayReplayRejected { reason: String },

    #[error(
        "relay storage quota exceeded (used {used_bytes} + incoming {incoming_bytes} > quota {quota_bytes} bytes)"
    )]
    RelayQuotaExceeded {
        used_bytes: u64,
        incoming_bytes: u64,
        quota_bytes: u64,
    },

    #[error("relay workspace limit exceeded (maximum {max} workspaces per relay)")]
    RelayWorkspaceLimitExceeded { max: usize },

    #[error("relay resource not found: {resource}")]
    RelayNotFound { resource: String },

    #[error("sync remote configuration invalid: {reason}")]
    SyncRemoteConfigInvalid { reason: String },

    #[error("sync remote not configured: {reason}")]
    SyncRemoteNotConfigured { reason: String },

    #[error("session `{session_id}` not found")]
    SessionNotFound { session_id: String },

    #[error("session `{session_id}` is already archived in .arlog/archive/")]
    SessionAlreadyArchived { session_id: String },

    #[error("session lifecycle operation blocked: {reason}")]
    SessionLifecycleBlocked { reason: String },

    #[error("session/branch scan limit exceeded ({count} > maximum {max})")]
    SessionLimitExceeded { count: usize, max: usize },
}
