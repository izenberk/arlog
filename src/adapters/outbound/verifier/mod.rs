mod allowlist;
mod capture;
mod process;

use std::path::{Path, PathBuf};

use crate::core::domain::{
    AllowlistRule, MAX_PROOF_TIMEOUT_SECS, ProofEnvPolicy, ProofExecutionResult, SAFE_ENV_BASELINE,
    validate_green_output_max_bytes,
};
use crate::core::ports::{ProofRunner, Redactor};
use crate::error::ArlogError;

pub const MIN_PROOF_OUTPUT_BYTES: usize = 256;
pub const MAX_PROOF_ARGS: usize = 128;
pub const MAX_PROOF_ARG_BYTES: usize = 4_096;
pub const MAX_PROOF_TOTAL_ARGV_BYTES: usize = 32_768;
pub const MAX_PROOF_DRAIN_BYTES: u64 = 67_108_864;
pub const TIMEOUT_GRACE_MS: u64 = 2_000;
pub const POST_EXIT_DRAIN_MS: u64 = 200;
pub const POLL_INTERVAL_MS: u64 = 10;
pub const CAPTURE_READ_CHUNK_BYTES: usize = 4_096;
pub const CAPTURE_OVERLAP_BYTES: usize = 512;

pub const SAFE_ENV_ALLOWLIST: &[&str] = SAFE_ENV_BASELINE;

pub struct OsProofVerifier<R> {
    workspace_root: PathBuf,
    allowlist: Vec<AllowlistRule>,
    green_output_max_bytes: Option<usize>,
    proof_env: ProofEnvPolicy,
    redactor: R,
}

impl<R: Redactor> OsProofVerifier<R> {
    pub fn new(
        workspace_root: impl Into<PathBuf>,
        allowlist: Vec<AllowlistRule>,
        redactor: R,
    ) -> Result<Self, ArlogError> {
        let workspace_root = workspace_root.into();
        if !workspace_root.is_dir() {
            return Err(ArlogError::InvalidInput {
                field: "workspace_root",
                reason: "must be an existing directory",
            });
        }
        let allowlist = allowlist::validate_allowlist(allowlist)?;
        Ok(Self {
            workspace_root,
            allowlist,
            green_output_max_bytes: None,
            proof_env: ProofEnvPolicy::default(),
            redactor,
        })
    }

    pub fn with_green_output_max_bytes(
        mut self,
        max_bytes: Option<usize>,
    ) -> Result<Self, ArlogError> {
        if let Some(cap) = max_bytes {
            validate_green_output_max_bytes(cap)?;
        }
        self.green_output_max_bytes = max_bytes;
        Ok(self)
    }

    pub fn with_proof_env(mut self, policy: ProofEnvPolicy) -> Result<Self, ArlogError> {
        policy.validate()?;
        self.proof_env = policy;
        Ok(self)
    }

    pub fn proof_env(&self) -> &ProofEnvPolicy {
        &self.proof_env
    }

    pub fn workspace_root(&self) -> &Path {
        &self.workspace_root
    }

    pub fn allowlist(&self) -> &[AllowlistRule] {
        &self.allowlist
    }

    pub fn green_output_max_bytes(&self) -> Option<usize> {
        self.green_output_max_bytes
    }
}

impl<R: Redactor> ProofRunner for OsProofVerifier<R> {
    fn execute_proof(
        &self,
        program: &str,
        args: &[&str],
        timeout_secs: u64,
        max_output_bytes: usize,
    ) -> Result<ProofExecutionResult, ArlogError> {
        self.execute_proof_with_timeout_override(
            program,
            args,
            None,
            timeout_secs,
            max_output_bytes,
        )
    }

    fn execute_proof_with_timeout_override(
        &self,
        program: &str,
        args: &[&str],
        timeout_override: Option<u64>,
        default_timeout_secs: u64,
        max_output_bytes: usize,
    ) -> Result<ProofExecutionResult, ArlogError> {
        if let Some(override_secs) = timeout_override
            && !(1..=MAX_PROOF_TIMEOUT_SECS).contains(&override_secs)
        {
            return Err(ArlogError::InvalidInput {
                field: "timeout_secs",
                reason: "must be between 1 and 3600 seconds",
            });
        }
        allowlist::validate_exec_inputs(program, args, default_timeout_secs, max_output_bytes)?;
        let cmd_display = allowlist::format_redacted_cmd_display(program, args, &self.redactor);
        let rule = allowlist::match_allowlist(&self.allowlist, program, args, &cmd_display)?;
        let effective_timeout_secs = timeout_override
            .or(rule.timeout_secs)
            .unwrap_or(default_timeout_secs);

        process::run_sandboxed(
            &process::SandboxExecSpec {
                workspace_root: &self.workspace_root,
                program,
                args,
                cmd_display: &cmd_display,
                effective_timeout_secs,
                max_output_bytes,
                green_output_max_bytes: self.green_output_max_bytes,
                proof_env: &self.proof_env,
            },
            &self.redactor,
        )
    }
}
