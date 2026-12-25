use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::core::domain::bounds::{
    GENESIS_HASH, LOCK_TIMEOUT_SECS, LOG_ROTATION_BYTES, MAX_ALLOWLIST_RULES,
    MAX_ARG_PREFIXES_PER_RULE, MAX_ID_BYTES, MAX_LOG_ROTATION_BYTES, MAX_PATTERN_BYTES,
    MAX_PROOF_SUITE_ARG_BYTES, MAX_PROOF_SUITE_STEP_ARGS, MAX_PROOF_SUITE_STEPS,
    MAX_PROOF_SUITE_TOTAL_ARGV_BYTES, MAX_PROOF_SUITES, MAX_PROOF_TIMEOUT_SECS,
    MAX_REDACT_PATTERNS, SAE_MAX_EVENTS_PER_WINDOW, SAE_WINDOW_SECS, SCHEMA_VERSION_V1,
    parse_tz_offset_secs, validate_branch_name, validate_green_output_max_bytes,
    validate_identifier,
};
use crate::core::domain::event::{
    A2HIntent, AuthorityTier, CompletionEvidence, EnvFingerprint, Event, GitStateBinding,
    ProofStage, SecurityViolation, TaskStatus, UntrackedPolicy, WaiverKind,
};
use crate::core::domain::policy::{
    ProofEnvPolicy, ProofSandboxConfig, RequiredCompletionSuite, allowlist_permits_command,
    command_matches_denied_arg_pattern, validate_denied_arg_patterns, validate_extra_watched_paths,
};
use crate::error::ArlogError;

fn is_false(v: &bool) -> bool {
    !*v
}

const FORBIDDEN_SHELL_WRAPPERS: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "dash",
    "ash",
    "ksh",
    "fish",
    "csh",
    "tcsh",
    "cmd",
    "cmd.exe",
    "powershell",
    "powershell.exe",
    "pwsh",
    "pwsh.exe",
    "env",
    "xargs",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TipCheckpoint {
    pub segment_index: u64,
    pub byte_offset: u64,
    pub tip_seq: u64,
    pub tip_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionState {
    pub schema_version: u16,
    pub session_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_session: Option<String>,
    pub branch: String,
    pub parent_branch: Option<String>,
    pub fork_seq: Option<u64>,
    pub anchor_hash: String,
    pub last_seq: u64,
    pub last_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tip_checkpoint: Option<TipCheckpoint>,
    pub current_goal: Option<String>,
    pub tasks: BTreeMap<String, TaskRecord>,
    pub pending_gates: BTreeMap<String, PendingHumanGate>,
    pub decisions: BTreeMap<u64, RecordedDecision>,
    pub sae_windows: BTreeMap<SecurityViolation, SaeRateWindow>,
    pub halted: bool,
    pub halt_reason: Option<String>,
}

impl SessionState {
    pub fn new_root(session_id: impl Into<String>, branch: impl Into<String>) -> Self {
        Self::new_session_root(session_id, branch, None)
    }

    pub fn new_session_root(
        session_id: impl Into<String>,
        branch: impl Into<String>,
        parent_session: Option<String>,
    ) -> Self {
        Self {
            schema_version: SCHEMA_VERSION_V1,
            session_id: session_id.into(),
            parent_session,
            branch: branch.into(),
            parent_branch: None,
            fork_seq: None,
            anchor_hash: GENESIS_HASH.to_owned(),
            last_seq: 0,
            last_hash: GENESIS_HASH.to_owned(),
            tip_checkpoint: None,
            current_goal: None,
            tasks: BTreeMap::new(),
            pending_gates: BTreeMap::new(),
            decisions: BTreeMap::new(),
            sae_windows: BTreeMap::new(),
            halted: false,
            halt_reason: None,
        }
    }

    pub fn from_fork(meta: &BranchMeta, base_state: &Self) -> Result<Self, ArlogError> {
        validate_identifier("session_id", &meta.session_id)?;
        if let Some(parent_session) = &meta.parent_session {
            validate_identifier("parent_session", parent_session)?;
        }
        validate_branch_name(&meta.branch)?;
        validate_identifier("anchor_hash", &meta.anchor_hash)?;
        let fork_seq = meta.fork_seq.ok_or(ArlogError::InvalidInput {
            field: "fork_seq",
            reason: "fork metadata must specify fork_seq >= 1",
        })?;
        if fork_seq == 0 {
            return Err(ArlogError::InvalidInput {
                field: "fork_seq",
                reason: "must be >= 1",
            });
        }
        if base_state.last_seq != fork_seq {
            return Err(ArlogError::InvalidInput {
                field: "fork_seq",
                reason: "base_state last_seq must equal fork_seq",
            });
        }

        Ok(Self {
            schema_version: SCHEMA_VERSION_V1,
            session_id: meta.session_id.clone(),
            parent_session: meta
                .parent_session
                .clone()
                .or_else(|| base_state.parent_session.clone()),
            branch: meta.branch.clone(),
            parent_branch: meta.parent_branch.clone(),
            fork_seq: Some(fork_seq),
            anchor_hash: meta.anchor_hash.clone(),
            last_seq: fork_seq,
            last_hash: meta.anchor_hash.clone(),
            tip_checkpoint: None,
            current_goal: base_state.current_goal.clone(),
            tasks: base_state.tasks.clone(),
            pending_gates: base_state.pending_gates.clone(),
            decisions: base_state.decisions.clone(),
            sae_windows: BTreeMap::new(),
            halted: false,
            halt_reason: None,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskClaim {
    pub actor: String,
    pub session_id: String,
    pub claimed_seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine_id: Option<String>,
}

impl TaskClaim {
    pub fn display_holder(&self) -> String {
        match &self.machine_id {
            Some(mid) => format!("{}@{mid}", self.actor),
            None => self.actor.clone(),
        }
    }

    pub fn is_held_by(&self, actor: &str, caller_machine_id: Option<&str>) -> bool {
        if self.actor != actor {
            return false;
        }
        match &self.machine_id {
            Some(holder_mid) => caller_machine_id == Some(holder_mid.as_str()),
            None => true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskReclaimRecord {
    pub seq: u64,
    pub from_actor: String,
    pub to_actor: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskDependencyStatus {
    pub task: String,
    pub status: Option<TaskStatus>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompletionGateSummary {
    pub required_suite: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskContextPacket {
    pub schema_version: u16,
    pub session_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_session: Option<String>,
    pub branch: String,
    pub last_seq: u64,
    pub last_hash: String,
    pub halted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub halt_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_goal: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completion_gate: Option<CompletionGateSummary>,
    pub task: String,
    pub record: TaskRecord,
    pub dependencies: Vec<TaskDependencyStatus>,
    pub pending_gates: Vec<PendingHumanGate>,
    pub security_alerts: BTreeMap<SecurityViolation, SaeRateWindow>,
    pub decisions: Vec<RecordedDecision>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskRecord {
    pub status: TaskStatus,
    pub latest_proof_seq: Option<u64>,
    pub latest_proof_stage: Option<ProofStage>,
    pub latest_proof_verified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_proof_git: Option<GitStateBinding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_proof_env: Option<EnvFingerprint>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_proof_machine_id: Option<String>,
    pub latest_rationale_seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_rationale_summary: Option<String>,
    pub modified_files: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spec_path: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub context_files: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub depends_on: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim: Option<TaskClaim>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_reclaim: Option<TaskReclaimRecord>,
    pub attempts: u32,
    #[serde(default)]
    pub failed_proofs: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_failed_proof_seq: Option<u64>,
    #[serde(default)]
    pub last_updated_seq: u64,
    pub last_error: Option<String>,
    pub completion_evidence: Option<CompletionEvidence>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingHumanGate {
    pub request_id: String,
    pub task: String,
    pub intent: A2HIntent,
    pub question: String,
    pub options: Vec<String>,
    pub blocking: bool,
    pub requested_seq: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordedDecision {
    pub seq: u64,
    pub request_id: Option<String>,
    pub task: Option<String>,
    pub authority_tier: AuthorityTier,
    pub session_id: String,
    pub is_proof_waiver: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waiver_kind: Option<WaiverKind>,
    pub superseded_by: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SaeRateWindow {
    pub window_start_secs: u64,
    pub count: u64,
    pub suppressed_count: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SaeDecision {
    Allow { flushed_suppressed: u64 },
    Suppress { suppressed_count: u64 },
}

impl SaeRateWindow {
    pub fn record_violation(&mut self, now_secs: u64) -> SaeDecision {
        if self.count == 0 || now_secs.saturating_sub(self.window_start_secs) >= SAE_WINDOW_SECS {
            let flushed_suppressed = self.suppressed_count;
            self.window_start_secs = now_secs;
            self.count = 1;
            self.suppressed_count = 0;
            return SaeDecision::Allow { flushed_suppressed };
        }

        if self.count < SAE_MAX_EVENTS_PER_WINDOW {
            self.count = self.count.saturating_add(1);
            SaeDecision::Allow {
                flushed_suppressed: 0,
            }
        } else {
            self.suppressed_count = self.suppressed_count.saturating_add(1);
            SaeDecision::Suppress {
                suppressed_count: self.suppressed_count,
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BranchMeta {
    pub session_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_session: Option<String>,
    pub branch: String,
    pub parent_branch: Option<String>,
    pub fork_seq: Option<u64>,
    pub anchor_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relocated_from_branch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relocated_through_seq: Option<u64>,
}

impl BranchMeta {
    pub fn validate(&self) -> Result<(), ArlogError> {
        crate::core::domain::bounds::validate_session_id(&self.session_id)?;
        if let Some(parent_session) = &self.parent_session {
            crate::core::domain::bounds::validate_session_id(parent_session)?;
            if parent_session == &self.session_id {
                return Err(ArlogError::InvalidInput {
                    field: "parent_session",
                    reason: "session cannot be its own parent_session",
                });
            }
        }
        validate_branch_name(&self.branch)?;
        validate_identifier("anchor_hash", &self.anchor_hash)?;
        match (&self.parent_branch, self.fork_seq) {
            (Some(parent), Some(f_seq)) => {
                validate_branch_name(parent)?;
                if parent == &self.branch {
                    return Err(ArlogError::InvalidInput {
                        field: "parent_branch",
                        reason: "branch cannot be its own parent",
                    });
                }
                if f_seq == 0 || f_seq == u64::MAX {
                    return Err(ArlogError::InvalidInput {
                        field: "fork_seq",
                        reason: "must be between 1 and u64::MAX - 1 when parent_branch is set",
                    });
                }
            }
            (None, None) => {
                if self.anchor_hash != GENESIS_HASH {
                    return Err(ArlogError::InvalidInput {
                        field: "anchor_hash",
                        reason: "root branch anchor_hash must be GENESIS",
                    });
                }
            }
            _ => {
                return Err(ArlogError::InvalidInput {
                    field: "parent_branch",
                    reason: "parent_branch and fork_seq must either both be set or both be null",
                });
            }
        }
        match (&self.relocated_from_branch, self.relocated_through_seq) {
            (Some(orig), Some(through)) => {
                validate_branch_name(orig)?;
                if orig == &self.branch {
                    return Err(ArlogError::InvalidInput {
                        field: "relocated_from_branch",
                        reason: "relocated_from_branch must differ from branch",
                    });
                }
                let min_through =
                    self.fork_seq
                        .unwrap_or(0)
                        .checked_add(1)
                        .ok_or(ArlogError::InvalidInput {
                            field: "fork_seq",
                            reason: "fork_seq overflow while validating relocated_through_seq",
                        })?;
                if through < min_through {
                    return Err(ArlogError::InvalidInput {
                        field: "relocated_through_seq",
                        reason: "must be strictly greater than fork_seq (and >= 1)",
                    });
                }
            }
            (None, None) => {}
            _ => {
                return Err(ArlogError::InvalidInput {
                    field: "relocated_from_branch",
                    reason: "relocated_from_branch and relocated_through_seq must either both be set or both be null",
                });
            }
        }
        Ok(())
    }

    pub fn expected_event_branch(&self, seq: u64) -> &str {
        if let (Some(orig), Some(through)) =
            (&self.relocated_from_branch, self.relocated_through_seq)
            && seq <= through
        {
            return orig.as_str();
        }
        self.branch.as_str()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AllowlistRule {
    pub program: String,
    #[serde(default)]
    pub allowed_arg_prefixes: Vec<String>,
    pub timeout_secs: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProofSuiteStep {
    pub program: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_secs: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProofSuiteRunResult {
    pub passed: bool,
    pub total_steps: usize,
    pub failed_step: Option<usize>,
    pub events: Vec<Event>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Config {
    pub schema_version: u16,
    #[serde(default)]
    pub allowlist: Vec<AllowlistRule>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub proof_suites: BTreeMap<String, Vec<ProofSuiteStep>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub green_output_max_bytes: Option<usize>,
    #[serde(default)]
    pub custom_redact_patterns: Vec<String>,
    pub lock_timeout_secs: u64,
    pub log_rotation_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_tz: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_untracked_policy: Option<UntrackedPolicy>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub require_local_env_proof: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required_completion_suite: Option<String>,
    #[serde(default, skip_serializing_if = "ProofEnvPolicy::is_default")]
    pub proof_env: ProofEnvPolicy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof_sandbox: Option<ProofSandboxConfig>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub suite_only: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub denied_arg_patterns: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_watched_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub require_git_binding: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_cross_task_proof_reuse: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            schema_version: SCHEMA_VERSION_V1,
            allowlist: Vec::new(),
            proof_suites: BTreeMap::new(),
            green_output_max_bytes: None,
            custom_redact_patterns: Vec::new(),
            lock_timeout_secs: LOCK_TIMEOUT_SECS,
            log_rotation_bytes: LOG_ROTATION_BYTES,
            display_tz: None,
            git_untracked_policy: None,
            require_local_env_proof: false,
            required_completion_suite: None,
            proof_env: ProofEnvPolicy::default(),
            proof_sandbox: None,
            suite_only: false,
            denied_arg_patterns: Vec::new(),
            extra_watched_paths: Vec::new(),
            require_git_binding: false,
            allow_cross_task_proof_reuse: false,
        }
    }
}

impl Config {
    pub fn effective_git_untracked_policy(&self) -> UntrackedPolicy {
        self.git_untracked_policy.unwrap_or_default()
    }

    pub fn resolved_required_completion_suite(&self) -> Option<RequiredCompletionSuite> {
        let name = self.required_completion_suite.as_ref()?;
        let steps = self.proof_suites.get(name)?;
        if steps.is_empty() {
            return None;
        }
        Some(RequiredCompletionSuite {
            name: name.clone(),
            steps: steps.clone(),
        })
    }

    pub fn validate(&self) -> Result<(), ArlogError> {
        if self.schema_version != SCHEMA_VERSION_V1 {
            return Err(ArlogError::UnsupportedSchemaVersion {
                found: self.schema_version,
                expected: SCHEMA_VERSION_V1,
            });
        }
        if self.allowlist.len() > MAX_ALLOWLIST_RULES {
            return Err(ArlogError::InvalidInput {
                field: "allowlist",
                reason: "exceeds maximum of 128 allowlist rules",
            });
        }
        if self.custom_redact_patterns.len() > MAX_REDACT_PATTERNS {
            return Err(ArlogError::InvalidInput {
                field: "custom_redact_patterns",
                reason: "exceeds maximum of 64 custom redaction patterns",
            });
        }
        for pattern in &self.custom_redact_patterns {
            if pattern.is_empty() || pattern.len() > MAX_PATTERN_BYTES {
                return Err(ArlogError::InvalidInput {
                    field: "custom_redact_patterns",
                    reason: "pattern must be non-empty and <= 256 bytes",
                });
            }
        }
        if !(1..=60).contains(&self.lock_timeout_secs) {
            return Err(ArlogError::InvalidInput {
                field: "lock_timeout_secs",
                reason: "must be between 1 and 60 seconds",
            });
        }
        if !(1..=MAX_LOG_ROTATION_BYTES).contains(&self.log_rotation_bytes) {
            return Err(ArlogError::InvalidInput {
                field: "log_rotation_bytes",
                reason: "must be between 1 byte and 100 MB",
            });
        }
        for rule in &self.allowlist {
            validate_allowlist_rule(rule)?;
        }
        if self.proof_suites.len() > MAX_PROOF_SUITES {
            return Err(ArlogError::InvalidInput {
                field: "proof_suites",
                reason: "exceeds maximum of 32 proof suites",
            });
        }
        for (suite_name, steps) in &self.proof_suites {
            validate_proof_suite(suite_name, steps)?;
        }
        if let Some(max_bytes) = self.green_output_max_bytes {
            validate_green_output_max_bytes(max_bytes)?;
        }
        if let Some(tz) = &self.display_tz {
            parse_tz_offset_secs(tz)?;
        }
        self.proof_env.validate()?;
        if let Some(sandbox) = &self.proof_sandbox {
            sandbox.validate()?;
        }
        validate_denied_arg_patterns(&self.denied_arg_patterns)?;
        validate_extra_watched_paths(&self.extra_watched_paths)?;
        if let Some(suite_name) = &self.required_completion_suite {
            validate_identifier("required_completion_suite", suite_name)?;
            if suite_name.chars().any(char::is_whitespace) {
                return Err(ArlogError::InvalidInput {
                    field: "required_completion_suite",
                    reason: "suite name must not contain whitespace",
                });
            }
            let Some(steps) = self.proof_suites.get(suite_name) else {
                return Err(ArlogError::InvalidInput {
                    field: "required_completion_suite",
                    reason: "must reference an existing suite declared in proof_suites",
                });
            };
            if steps.is_empty() {
                return Err(ArlogError::InvalidInput {
                    field: "required_completion_suite",
                    reason: "referenced suite in proof_suites must contain at least one step",
                });
            }
            for step in steps {
                let arg_refs: Vec<&str> = step.args.iter().map(String::as_str).collect();
                if !allowlist_permits_command(&self.allowlist, &step.program, &arg_refs) {
                    return Err(ArlogError::InvalidInput {
                        field: "required_completion_suite",
                        reason: "required completion suite contains a step not permitted by allowlist",
                    });
                }
                if command_matches_denied_arg_pattern(&arg_refs, &self.denied_arg_patterns)
                    .is_some()
                {
                    return Err(ArlogError::InvalidInput {
                        field: "required_completion_suite",
                        reason: "required completion suite contains a step matching denied_arg_patterns",
                    });
                }
            }
        }
        Ok(())
    }
}

/// Rejects Windows path syntax tricks that can bypass extension, shell-wrapper, or CWD guards:
/// trailing dots (`npm.cmd.`), NTFS alternate data streams (`cmd.exe::$DATA`),
/// drive-relative paths (`C:cmd.exe`), and remote UNC paths (`\\server\share\...`).
pub fn has_unsafe_windows_path_syntax(program: &str) -> bool {
    if program.ends_with('.') || program.starts_with("\\\\") || program.starts_with("//") {
        return true;
    }
    let bytes = program.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b':' {
            let valid_drive_prefix = idx == 1
                && bytes.first().is_some_and(u8::is_ascii_alphabetic)
                && matches!(bytes.get(2), Some(b'\\') | Some(b'/'));
            if !valid_drive_prefix {
                return true;
            }
        }
    }
    false
}

pub fn is_forbidden_shell_wrapper(basename: &str) -> bool {
    let segment = basename.rsplit(['/', '\\', ':']).next().unwrap_or("");
    let cleaned = segment.trim_end_matches(['.', ' ', '\t']);
    let lower = cleaned.to_ascii_lowercase();
    if lower.is_empty() || FORBIDDEN_SHELL_WRAPPERS.contains(&lower.as_str()) {
        return true;
    }
    let stem = lower
        .strip_suffix(".exe")
        .or_else(|| lower.strip_suffix(".cmd"))
        .or_else(|| lower.strip_suffix(".bat"))
        .or_else(|| lower.strip_suffix(".com"))
        .or_else(|| lower.strip_suffix(".pif"));
    stem.is_some_and(|s| FORBIDDEN_SHELL_WRAPPERS.contains(&s))
}

pub(crate) fn validate_program_name(field: &'static str, program: &str) -> Result<(), ArlogError> {
    if program.is_empty()
        || program.len() > MAX_ID_BYTES
        || program.contains("..")
        || program.ends_with('/')
        || program.ends_with('\\')
        || has_unsafe_windows_path_syntax(program)
        || program.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(ArlogError::InvalidInput {
            field,
            reason: "program must be <= 128 bytes without whitespace, control chars, '..', trailing separator/dot, ADS colon, drive-relative, or UNC prefix",
        });
    }
    let basename = program.rsplit(['/', '\\']).next().unwrap_or("");
    if is_forbidden_shell_wrapper(basename) {
        return Err(ArlogError::InvalidInput {
            field,
            reason: "shell and command wrappers are forbidden in proof allowlist",
        });
    }
    Ok(())
}

fn validate_allowlist_rule(rule: &AllowlistRule) -> Result<(), ArlogError> {
    validate_program_name("allowlist", &rule.program)?;
    if rule.allowed_arg_prefixes.len() > MAX_ARG_PREFIXES_PER_RULE {
        return Err(ArlogError::InvalidInput {
            field: "allowlist",
            reason: "exceeds maximum of 32 allowed_arg_prefixes per rule",
        });
    }
    for prefix in &rule.allowed_arg_prefixes {
        if prefix.is_empty() || prefix.len() > MAX_ID_BYTES || prefix.chars().any(char::is_control)
        {
            return Err(ArlogError::InvalidInput {
                field: "allowlist",
                reason: "arg prefix must be non-empty, <= 128 bytes, without control characters",
            });
        }
        let mut has_token = false;
        for token in prefix.split_whitespace() {
            has_token = true;
            if token == "*" {
                return Err(ArlogError::InvalidInput {
                    field: "allowlist",
                    reason: "wildcard '*' is forbidden in allowed_arg_prefixes",
                });
            }
        }
        if !has_token {
            return Err(ArlogError::InvalidInput {
                field: "allowlist",
                reason: "arg prefix must contain at least one non-whitespace token",
            });
        }
    }
    if let Some(timeout) = rule.timeout_secs
        && !(1..=MAX_PROOF_TIMEOUT_SECS).contains(&timeout)
    {
        return Err(ArlogError::InvalidInput {
            field: "allowlist",
            reason: "timeout_secs must be between 1 and 3600 seconds",
        });
    }
    Ok(())
}

fn validate_proof_suite(suite_name: &str, steps: &[ProofSuiteStep]) -> Result<(), ArlogError> {
    validate_identifier("proof_suites", suite_name)?;
    if suite_name.chars().any(char::is_whitespace) {
        return Err(ArlogError::InvalidInput {
            field: "proof_suites",
            reason: "suite name must not contain whitespace",
        });
    }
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
    for step in steps {
        validate_program_name("proof_suites", &step.program)?;
        if step.args.len() > MAX_PROOF_SUITE_STEP_ARGS {
            return Err(ArlogError::InvalidInput {
                field: "proof_suites",
                reason: "suite step exceeds maximum of 128 arguments",
            });
        }
        let mut total_argv_bytes: usize = 0;
        for arg in &step.args {
            if arg.len() > MAX_PROOF_SUITE_ARG_BYTES {
                return Err(ArlogError::InvalidInput {
                    field: "proof_suites",
                    reason: "suite step argument exceeds maximum of 4096 bytes",
                });
            }
            if arg.contains('\0') {
                return Err(ArlogError::InvalidInput {
                    field: "proof_suites",
                    reason: "suite step argument must not contain NUL bytes",
                });
            }
            total_argv_bytes =
                total_argv_bytes
                    .checked_add(arg.len())
                    .ok_or(ArlogError::InvalidInput {
                        field: "proof_suites",
                        reason: "suite step combined argument bytes overflow",
                    })?;
            if total_argv_bytes > MAX_PROOF_SUITE_TOTAL_ARGV_BYTES {
                return Err(ArlogError::InvalidInput {
                    field: "proof_suites",
                    reason: "suite step combined arguments exceed maximum of 32768 bytes",
                });
            }
        }
        if let Some(timeout) = step.timeout_secs
            && !(1..=MAX_PROOF_TIMEOUT_SECS).contains(&timeout)
        {
            return Err(ArlogError::InvalidInput {
                field: "proof_suites",
                reason: "step timeout_secs must be between 1 and 3600 seconds",
            });
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ProofExecutionResult {
    pub exit_code: i32,
    pub output_snippet: String,
    pub timed_out: bool,
    pub truncated: bool,
    pub duration_ms: u64,
    pub output_bytes: u64,
    pub output_blake3: Option<String>,
    pub env_scrubbed: Option<bool>,
    pub env_passed_keys: Vec<String>,
}

#[derive(Clone)]
pub struct HumanRequestInput {
    pub request_id: String,
    pub task: String,
    pub intent: A2HIntent,
    pub question: Zeroizing<String>,
    pub options: Vec<Zeroizing<String>>,
    pub blocking: bool,
}

impl fmt::Debug for HumanRequestInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HumanRequestInput")
            .field("request_id", &self.request_id)
            .field("task", &self.task)
            .field("intent", &self.intent)
            .field("question", &"[REDACTED_INPUT]")
            .field("options_len", &self.options.len())
            .field("blocking", &self.blocking)
            .finish()
    }
}

#[derive(Clone)]
pub struct HumanDecisionInput {
    pub request_id: Option<String>,
    pub task: Option<String>,
    pub decision: Zeroizing<String>,
    pub rationale: Zeroizing<String>,
    pub authority_tier: AuthorityTier,
    pub supersedes_seq: Option<u64>,
    pub is_proof_waiver: bool,
    pub waiver_kind: Option<WaiverKind>,
}

impl fmt::Debug for HumanDecisionInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HumanDecisionInput")
            .field("request_id", &self.request_id)
            .field("task", &self.task)
            .field("decision", &"[REDACTED_INPUT]")
            .field("rationale", &"[REDACTED_INPUT]")
            .field("authority_tier", &self.authority_tier)
            .field("supersedes_seq", &self.supersedes_seq)
            .field("is_proof_waiver", &self.is_proof_waiver)
            .field("waiver_kind", &self.waiver_kind)
            .finish()
    }
}
