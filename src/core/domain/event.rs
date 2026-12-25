use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::core::domain::bounds::{
    ATTESTATION_ALG_ED25519, MAX_ARTIFACT_PATH_BYTES, MAX_DIGEST_TRUNCATED_PATH_BYTES,
    MAX_DIGEST_TRUNCATED_PATHS, MAX_DIGEST_TRUNCATION_REASONS, MAX_ENV_ARCH_BYTES,
    MAX_ENV_FINGERPRINT_BYTES, MAX_ENV_OS_BYTES, MAX_ENV_TOOLCHAIN_BYTES, MAX_FILE_DIFF_PATHS,
    MAX_HUMAN_OPTIONS, MAX_ID_BYTES, MAX_PROOF_OUTPUT_BYTES, MAX_PROOF_SET_SEQS,
    MAX_RECLAIM_REASON_BYTES, MAX_STATE_UPDATE_ARTIFACTS, MAX_TASK_CONTEXT_FILES,
    MAX_TASK_DEPENDS_ON, SCHEMA_VERSION_V1, contains_bidi_char, is_bidi_char,
    is_invisible_spoof_char, is_lowercase_hex, validate_branch_name, validate_context_path,
    validate_env_token, validate_identifier, validate_key_id, validate_machine_id,
    validate_model_id,
};
use crate::core::domain::machine::is_canonical_b64url_64;
use crate::core::domain::policy::validate_env_passed_keys;
use crate::error::ArlogError;

fn is_false(v: &bool) -> bool {
    !*v
}

/// Bounded execution environment fingerprint recorded on OS-verified proofs (`<= 512` B JSON).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvFingerprint {
    pub os: String,
    pub arch: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub toolchain: Option<String>,
}

impl EnvFingerprint {
    pub fn validate(&self) -> Result<(), ArlogError> {
        validate_env_token("env_fingerprint.os", &self.os, MAX_ENV_OS_BYTES)?;
        validate_env_token("env_fingerprint.arch", &self.arch, MAX_ENV_ARCH_BYTES)?;
        if let Some(tc) = &self.toolchain
            && (tc.trim().is_empty()
                || tc != tc.trim()
                || tc.len() > MAX_ENV_TOOLCHAIN_BYTES
                || tc.chars().any(char::is_control)
                || contains_bidi_char(tc)
                || tc.contains('\u{FEFF}'))
        {
            return Err(ArlogError::InvalidInput {
                field: "env_fingerprint.toolchain",
                reason: "must be non-blank, trimmed, <= 256 bytes, without control, BiDi, or BOM characters",
            });
        }
        let serialized = serde_json::to_vec(self).map_err(|source| ArlogError::Serialization {
            context: "validate env_fingerprint size",
            source,
        })?;
        if serialized.len() > MAX_ENV_FINGERPRINT_BYTES {
            return Err(ArlogError::InvalidInput {
                field: "env_fingerprint",
                reason: "serialized environment fingerprint exceeds maximum of 512 bytes",
            });
        }
        Ok(())
    }

    /// Re-sanitizes and clamps `toolchain` to `<= MAX_ENV_TOOLCHAIN_BYTES` and ensures the
    /// serialized `EnvFingerprint` JSON fits within `<= MAX_ENV_FINGERPRINT_BYTES`, degrading
    /// `toolchain` to `None` if it becomes empty or cannot fit.
    pub fn clamp_toolchain_to_bounds(&mut self) {
        let Some(raw) = self.toolchain.take() else {
            return;
        };
        let mut clean = String::with_capacity(raw.len().min(MAX_ENV_TOOLCHAIN_BYTES));
        let mut prev_space = false;
        for ch in raw.chars() {
            if ch.is_whitespace() {
                if !clean.is_empty() && !prev_space {
                    if clean.len().saturating_add(1) > MAX_ENV_TOOLCHAIN_BYTES {
                        break;
                    }
                    clean.push(' ');
                    prev_space = true;
                }
                continue;
            }
            if ch.is_control() || is_bidi_char(ch) || ch == '\u{FEFF}' {
                continue;
            }
            prev_space = false;
            if clean.len().saturating_add(ch.len_utf8()) > MAX_ENV_TOOLCHAIN_BYTES {
                break;
            }
            clean.push(ch);
        }
        let mut candidate = clean.trim().to_owned();
        while !candidate.is_empty() {
            self.toolchain = Some(candidate.clone());
            if serde_json::to_vec(self).is_ok_and(|b| b.len() <= MAX_ENV_FINGERPRINT_BYTES) {
                return;
            }
            let mut end = candidate.len().saturating_sub(1);
            while end > 0 && !candidate.is_char_boundary(end) {
                end -= 1;
            }
            candidate.truncate(end);
            let trimmed = candidate.trim_end().to_owned();
            candidate = trimmed;
        }
        self.toolchain = None;
    }

    pub fn display_token(&self) -> String {
        match &self.toolchain {
            Some(tc) => format!("{}/{} ({tc})", self.os, self.arch),
            None => format!("{}/{}", self.os, self.arch),
        }
    }

    pub fn zeroize_sensitive(&mut self) {
        self.os.zeroize();
        self.arch.zeroize();
        if let Some(tc) = &mut self.toolchain {
            tc.zeroize();
        }
    }
}

/// Canonical base64url (no padding) length of a 64-byte Ed25519 signature.
pub const ED25519_SIG_B64_LEN: usize = 86;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventAttestation {
    pub alg: String,
    pub key_id: String,
    pub signature: String,
}

impl EventAttestation {
    pub fn validate(&self) -> Result<(), ArlogError> {
        if self.alg != ATTESTATION_ALG_ED25519 {
            return Err(ArlogError::InvalidInput {
                field: "attestation.alg",
                reason: "unsupported attestation algorithm (expected `ed25519`)",
            });
        }
        validate_key_id(&self.key_id)?;
        if !is_canonical_b64url_64(&self.signature) {
            return Err(ArlogError::InvalidInput {
                field: "attestation.signature",
                reason: "must be a canonical 86-character base64url (no-pad) 64-byte Ed25519 signature",
            });
        }
        Ok(())
    }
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
    pub machine_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attestation: Option<EventAttestation>,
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
        #[serde(default, skip_serializing_if = "Option::is_none")]
        env_fingerprint: Option<EnvFingerprint>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        env_scrubbed: Option<bool>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        env_passed_keys: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cmd_blake3: Option<String>,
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
        waiver_kind: Option<WaiverKind>,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DigestTruncationReason {
    FileCount,
    FileSize,
    TotalBytes,
    Submodules,
    Symlinks,
    ExtraWatchedPaths,
}

impl DigestTruncationReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FileCount => "file_count",
            Self::FileSize => "file_size",
            Self::TotalBytes => "total_bytes",
            Self::Submodules => "submodules",
            Self::Symlinks => "symlinks",
            Self::ExtraWatchedPaths => "extra_watched_paths",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WaiverKind {
    NonCode,
}

impl WaiverKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NonCode => "non_code",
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
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        truncation_reasons: Vec<DigestTruncationReason>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        truncated_paths: Vec<String>,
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
                digest_truncated,
                truncation_reasons,
                truncated_paths,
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
                if !*digest_truncated
                    && (!truncation_reasons.is_empty() || !truncated_paths.is_empty())
                {
                    return Err(ArlogError::InvalidInput {
                        field: "git_state.truncation_reasons",
                        reason: "truncation diagnostics are only permitted when digest_truncated is true",
                    });
                }
                if truncation_reasons.len() > MAX_DIGEST_TRUNCATION_REASONS {
                    return Err(ArlogError::InvalidInput {
                        field: "git_state.truncation_reasons",
                        reason: "exceeds maximum of 6 truncation reasons",
                    });
                }
                for (i, reason) in truncation_reasons.iter().enumerate() {
                    if truncation_reasons
                        .get(i.saturating_add(1)..)
                        .is_some_and(|rest| rest.contains(reason))
                    {
                        return Err(ArlogError::InvalidInput {
                            field: "git_state.truncation_reasons",
                            reason: "truncation reasons must be unique",
                        });
                    }
                }
                if truncated_paths.len() > MAX_DIGEST_TRUNCATED_PATHS {
                    return Err(ArlogError::InvalidInput {
                        field: "git_state.truncated_paths",
                        reason: "exceeds maximum of 16 truncated paths",
                    });
                }
                for path in truncated_paths {
                    if path.is_empty()
                        || path.len() > MAX_DIGEST_TRUNCATED_PATH_BYTES
                        || path
                            .chars()
                            .any(|c| c.is_control() || is_invisible_spoof_char(c))
                    {
                        return Err(ArlogError::InvalidInput {
                            field: "git_state.truncated_paths",
                            reason: "each truncated path must be 1..=256 bytes without control or invisible characters",
                        });
                    }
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
        if let Some(machine_id) = &self.machine_id {
            validate_machine_id(machine_id)?;
            if self.attestation.is_none() {
                return Err(ArlogError::InvalidInput {
                    field: "attestation",
                    reason: "event with machine_id must include cryptographic attestation",
                });
            }
        }
        if let Some(att) = &self.attestation {
            if self.machine_id.is_none() {
                return Err(ArlogError::InvalidInput {
                    field: "machine_id",
                    reason: "attested event must specify machine_id",
                });
            }
            att.validate()?;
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
            evidence: Some(ev),
            ..
        } = &self.detail
            && ev.referenced_seq() >= self.seq
        {
            return Err(ArlogError::InvalidCompletionEvidence {
                task: task.clone(),
                reason: "completion evidence must reference a prior event seq",
            });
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
                env_fingerprint,
                env_scrubbed,
                env_passed_keys,
                cmd_blake3,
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
                if let Some(hex) = cmd_blake3
                    && (hex.len() != 64 || !is_lowercase_hex(hex))
                {
                    return Err(ArlogError::InvalidInput {
                        field: "cmd_blake3",
                        reason: "must be a 64-character lowercase hexadecimal BLAKE3 digest",
                    });
                }
                if let Some(binding) = git_state {
                    binding.validate()?;
                }
                if let Some(fp) = env_fingerprint {
                    fp.validate()?;
                }
                validate_env_passed_keys(*env_scrubbed, env_passed_keys)?;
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
                waiver_kind,
                ..
            } => {
                if let Some(req_id) = request_id {
                    validate_identifier("request_id", req_id)?;
                }
                if let Some(task_name) = task {
                    validate_identifier("task", task_name)?;
                }
                validate_identifier("session_id", session_id)?;
                if waiver_kind.is_some() && !*is_proof_waiver {
                    return Err(ArlogError::InvalidInput {
                        field: "waiver_kind",
                        reason: "waiver_kind is only permitted when is_proof_waiver is true",
                    });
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
                git_state,
                env_fingerprint,
                env_passed_keys,
                cmd_blake3,
                ..
            } => {
                task.zeroize();
                cmd.zeroize();
                output_snippet.zeroize();
                if let Some(GitStateBinding::Git {
                    truncated_paths, ..
                }) = git_state
                {
                    for p in truncated_paths {
                        p.zeroize();
                    }
                }
                if let Some(fp) = env_fingerprint {
                    fp.zeroize_sensitive();
                }
                for key in env_passed_keys {
                    key.zeroize();
                }
                if let Some(hash) = cmd_blake3 {
                    hash.zeroize();
                }
            }
            Self::StateUpdate {
                task,
                note,
                artifacts,
                spec_path,
                context_files,
                depends_on,
                claim,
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
