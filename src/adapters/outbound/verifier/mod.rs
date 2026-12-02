mod allowlist;
mod capture;
mod process;

use std::path::{Path, PathBuf};

use crate::core::domain::{AllowlistRule, ProofExecutionResult};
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

pub const SAFE_ENV_ALLOWLIST: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "TMPDIR",
    "TEMP",
    "TMP",
    "TERM",
    "LANG",
    "LC_ALL",
    "TZ",
    "NO_COLOR",
    "CI",
    "CARGO_HOME",
    "RUSTUP_HOME",
    "GOPATH",
    "GOMODCACHE",
    "VIRTUAL_ENV",
    "NODE_PATH",
    "XDG_CACHE_HOME",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
];

pub struct OsProofVerifier<R> {
    workspace_root: PathBuf,
    allowlist: Vec<AllowlistRule>,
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
            redactor,
        })
    }

    pub fn workspace_root(&self) -> &Path {
        &self.workspace_root
    }

    pub fn allowlist(&self) -> &[AllowlistRule] {
        &self.allowlist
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
        allowlist::validate_exec_inputs(program, args, timeout_secs, max_output_bytes)?;
        let cmd_display = allowlist::format_redacted_cmd_display(program, args, &self.redactor);
        let rule = allowlist::match_allowlist(&self.allowlist, program, args, &cmd_display)?;
        let effective_timeout_secs = rule.timeout_secs.unwrap_or(timeout_secs);

        process::run_sandboxed(
            &self.workspace_root,
            program,
            args,
            &cmd_display,
            effective_timeout_secs,
            max_output_bytes,
            &self.redactor,
        )
    }
}
