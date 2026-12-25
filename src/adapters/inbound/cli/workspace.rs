use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde_json::{Map, Value, json};

use crate::adapters::outbound::crypto::{
    BlockedSignerReason, FileKeystore, OptionalEventSigner, resolve_keystore_dir,
};
use crate::adapters::outbound::filestore::io::atomic_write_json;
use crate::adapters::outbound::filestore::{
    ARLOG_DIR_NAME, MACHINES_FILE_NAME, MAX_CONFIG_JSON_BYTES,
};
use crate::adapters::outbound::git::LiveWorkspaceAudit;
use crate::adapters::outbound::policy_seal::{
    verify_workspace_policy_seal, workspace_has_existing_seal_file,
};
use crate::adapters::outbound::{
    Blake3Hasher, Ed25519SignatureVerifier, FileStore, GitWorkspaceStateProvider,
    OsEnvironmentProvider, OsProofVerifier, RegexRedactor, SystemClock, TextProjector,
};
use crate::core::domain::{
    Config, EnvFingerprint, MAX_MACHINES_JSON_BYTES, MachineRegistry, PolicySealStatus,
    ProofSuiteStep, RequiredCompletionSuite, parse_tz_offset_secs, validate_identifier,
};
use crate::core::ports::{EnvironmentProvider, EventSigner, LedgerStore};
use crate::core::services::{CommandService, QueryService, sanitize_env_fingerprint};
use crate::error::ArlogError;

use super::{MAX_MCP_JSON_BYTES, MAX_WORKSPACE_WALK_DEPTH};

pub const MCP_JSON_FILE_NAME: &str = ".mcp.json";
const CONFIG_FILE_NAME: &str = "config.json";
const MAX_MCP_BIN_BYTES: usize = 1_024;

pub type ConcreteStore = FileStore<Arc<Blake3Hasher>, Arc<SystemClock>>;
pub type ConcreteVerifier = OsProofVerifier<Arc<RegexRedactor>>;
pub type ConcreteCommandService = CommandService<
    Arc<ConcreteStore>,
    Arc<SystemClock>,
    Arc<RegexRedactor>,
    Arc<Blake3Hasher>,
    Arc<ConcreteVerifier>,
    Arc<GitWorkspaceStateProvider>,
    Arc<OptionalEventSigner>,
    Arc<OsEnvironmentProvider>,
    Ed25519SignatureVerifier,
>;
pub type ConcreteQueryService = QueryService<Arc<ConcreteStore>, Arc<Blake3Hasher>, TextProjector>;

pub struct WorkspaceRuntime {
    pub root: PathBuf,
    pub store: Arc<ConcreteStore>,
    pub command: ConcreteCommandService,
    pub query: ConcreteQueryService,
    pub projector: TextProjector,
    proof_suites: BTreeMap<String, Vec<ProofSuiteStep>>,
    required_completion_suite: Option<RequiredCompletionSuite>,
    suite_only: bool,
    allow_cross_task_proof_reuse: bool,
    signer: Arc<OptionalEventSigner>,
    redactor: Arc<RegexRedactor>,
    env_provider: Arc<OsEnvironmentProvider>,
    workspace_state_provider: Arc<GitWorkspaceStateProvider>,
    clock: Arc<SystemClock>,
    hasher: Arc<Blake3Hasher>,
    applied_config_digest: Option<[u8; 32]>,
    policy_seal_status: PolicySealStatus,
    machines_digest: Option<[u8; 32]>,
    tz_override: Option<i32>,
}

impl WorkspaceRuntime {
    pub fn open(root: PathBuf) -> Result<Self, ArlogError> {
        Self::open_with_tz_override(root, None)
    }

    pub fn open_with_tz_override(
        root: PathBuf,
        tz_override: Option<i32>,
    ) -> Result<Self, ArlogError> {
        Self::open_with_options(root, tz_override, None)
    }

    pub fn open_with_options(
        root: PathBuf,
        tz_override: Option<i32>,
        session_override: Option<&str>,
    ) -> Result<Self, ArlogError> {
        if !root.join(ARLOG_DIR_NAME).join("HEAD").is_file() {
            return Err(ArlogError::NotInitialized);
        }

        let clock = Arc::new(SystemClock::new());
        let hasher = Arc::new(Blake3Hasher);
        let store = match session_override {
            Some(sid) => Arc::new(FileStore::with_pinned_session(
                &root,
                Arc::clone(&hasher),
                Arc::clone(&clock),
                sid.to_owned(),
            )?),
            None => Arc::new(FileStore::new(
                &root,
                Arc::clone(&hasher),
                Arc::clone(&clock),
            )),
        };
        if session_override.is_some() {
            let _ = store.pinned_session_location()?;
        }

        let config_path = store.arlog_dir().join(CONFIG_FILE_NAME);
        let (config, applied_config_digest, policy_seal_status, machines_digest, signer) = {
            let _guard = store.acquire_workspace_lock(false)?;
            let has_seal = workspace_has_existing_seal_file(&root);
            let (config, applied_config_digest, policy_seal_status) =
                match read_regular_file_bounded(
                    &config_path,
                    MAX_CONFIG_JSON_BYTES,
                    "read workspace config",
                    "config.json",
                ) {
                    Ok(raw_bytes) => {
                        let digest = *blake3::hash(&raw_bytes).as_bytes();
                        let seal_status = verify_workspace_policy_seal(&root, &raw_bytes).status;
                        if seal_status.is_tampered_or_invalid() {
                            // Never apply tampered/unverified config on startup; build a locked-down
                            // Config::default() runtime so read-only audit remains operational while all
                            // Tier-1 mutations and proofs fail closed with CONFIG_SEAL_MISMATCH.
                            // Keep `applied_config_digest = None` so sealing the unchanged file later
                            // triggers a full parse and reload on the next MCP call.
                            (Config::default(), None, seal_status)
                        } else {
                            let parsed: Config =
                                serde_json::from_slice(&raw_bytes).map_err(|source| {
                                    ArlogError::Serialization {
                                        context: "parse workspace config",
                                        source,
                                    }
                                })?;
                            parsed.validate()?;
                            (parsed, Some(digest), seal_status)
                        }
                    }
                    Err(err) if has_seal => (
                        Config::default(),
                        None,
                        PolicySealStatus::InvalidSeal {
                            reason: format!(
                                "sealed .arlog/config.json is unreadable or tampered: {err}"
                            ),
                        },
                    ),
                    Err(err) => return Err(err),
                };
            let (machines_digest, signer) = load_signer_for_workspace(&root, store.arlog_dir())?;
            (
                config,
                applied_config_digest,
                policy_seal_status,
                machines_digest,
                signer,
            )
        };
        let effective_tz = resolve_effective_tz_offset(tz_override, config.display_tz.as_deref())?;
        let proof_suites = config.proof_suites.clone();
        let required_completion_suite = config.resolved_required_completion_suite();
        let suite_only = config.suite_only;
        let allow_cross_task_proof_reuse = config.allow_cross_task_proof_reuse;
        let required_suite_name = required_completion_suite.as_ref().map(|s| s.name.clone());
        let redactor = Arc::new(RegexRedactor::new(&config.custom_redact_patterns)?);
        let env_provider =
            Arc::new(OsEnvironmentProvider::new(&root).with_proof_env(config.proof_env.clone())?);
        let workspace_state_provider = Arc::new(
            GitWorkspaceStateProvider::new(&root, config.effective_git_untracked_policy())
                .with_extra_watched_paths(config.extra_watched_paths.clone()),
        );
        let local_env = if session_override.is_some() {
            None
        } else {
            capture_canonical_local_env(&env_provider, redactor.as_ref())
        };
        let command = build_command_service(
            &root,
            &store,
            &clock,
            &hasher,
            Arc::clone(&redactor),
            config,
            Arc::clone(&signer),
            Arc::clone(&env_provider),
            Arc::clone(&workspace_state_provider),
        )?;
        let projector = TextProjector::with_tz_offset_secs(effective_tz)
            .with_local_env(local_env)
            .with_required_completion_suite(required_suite_name.clone());
        let query = QueryService::new(Arc::clone(&store), Arc::clone(&hasher), projector.clone())
            .with_required_completion_suite(required_suite_name);

        Ok(Self {
            root,
            store,
            command,
            query,
            projector,
            proof_suites,
            required_completion_suite,
            suite_only,
            allow_cross_task_proof_reuse,
            signer,
            redactor,
            env_provider,
            workspace_state_provider,
            clock,
            hasher,
            applied_config_digest,
            policy_seal_status,
            machines_digest,
            tz_override,
        })
    }

    pub fn policy_seal_status(&self) -> &PolicySealStatus {
        &self.policy_seal_status
    }

    pub fn suite_only(&self) -> bool {
        self.suite_only
    }

    pub fn allow_cross_task_proof_reuse(&self) -> bool {
        self.allow_cross_task_proof_reuse
    }

    pub fn capture_live_audit_workspace(&self) -> Result<LiveWorkspaceAudit, ArlogError> {
        self.workspace_state_provider.capture_live_workspace_audit()
    }

    pub fn ensure_policy_seal_valid(&self) -> Result<(), ArlogError> {
        match &self.policy_seal_status {
            PolicySealStatus::Sealed { .. } | PolicySealStatus::Unsealed => Ok(()),
            PolicySealStatus::Mismatch {
                expected_blake3,
                actual_blake3,
            } => Err(ArlogError::ConfigSealMismatch {
                reason: format!(
                    ".arlog/config.json digest {}.. does not match Tier-2 policy seal {}.. (inspect .arlog/config.json and run `arlog policy seal`)",
                    actual_blake3.get(..12).unwrap_or(actual_blake3),
                    expected_blake3.get(..12).unwrap_or(expected_blake3),
                ),
            }),
            PolicySealStatus::InvalidSeal { reason } => Err(ArlogError::ConfigSealMismatch {
                reason: reason.clone(),
            }),
        }
    }

    pub fn signer(&self) -> &OptionalEventSigner {
        self.signer.as_ref()
    }

    pub fn local_env(&self) -> Option<EnvFingerprint> {
        if self.store.pinned_session().is_some() {
            return None;
        }
        capture_canonical_local_env(&self.env_provider, self.redactor.as_ref())
    }

    /// Checks `.arlog/config.json` and `.arlog/machines.json` by bounded BLAKE3 content digest
    /// and rebuilds the redactor, proof verifier, signer, command service, and display projector
    /// when either file changes. Fails closed on any I/O, size, parse, or validation error.
    pub fn reload_config_if_changed(&mut self) -> Result<bool, ArlogError> {
        let (raw_bytes, digest, next_seal_status, machines_digest, signer) = {
            let _guard = self.store.acquire_workspace_lock(false)?;
            let config_path = self.store.arlog_dir().join(CONFIG_FILE_NAME);
            let was_sealed_or_tampered =
                !matches!(self.policy_seal_status, PolicySealStatus::Unsealed)
                    || workspace_has_existing_seal_file(&self.root);
            let raw_bytes = match read_regular_file_bounded(
                &config_path,
                MAX_CONFIG_JSON_BYTES,
                "read workspace config",
                "config.json",
            ) {
                Ok(bytes) => bytes,
                Err(err) if was_sealed_or_tampered => {
                    self.policy_seal_status = PolicySealStatus::InvalidSeal {
                        reason: format!(
                            "sealed .arlog/config.json is unreadable or tampered: {err}"
                        ),
                    };
                    return Ok(false);
                }
                Err(err) => return Err(err),
            };
            let digest = *blake3::hash(&raw_bytes).as_bytes();
            let next_seal_status = verify_workspace_policy_seal(&self.root, &raw_bytes).status;

            // If the policy seal is mismatched or invalid, NEVER parse/apply the tampered file and
            // NEVER blind read-only audit tools — keep the last trusted in-memory read-only runtime
            // while all Tier-1 writes and proof executions fail closed with CONFIG_SEAL_MISMATCH.
            if next_seal_status.is_tampered_or_invalid() {
                self.policy_seal_status = next_seal_status;
                return Ok(false);
            }

            let machines_path = self.store.arlog_dir().join(MACHINES_FILE_NAME);
            let current_machines_digest = match std::fs::symlink_metadata(&machines_path) {
                Ok(_) => {
                    let m_bytes = read_regular_file_bounded(
                        &machines_path,
                        MAX_MACHINES_JSON_BYTES,
                        "read workspace machine registry",
                        "machines.json",
                    )?;
                    Some(*blake3::hash(&m_bytes).as_bytes())
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
                Err(source) => {
                    return Err(ArlogError::Io {
                        context: "stat workspace machine registry",
                        source,
                    });
                }
            };
            if Some(digest) == self.applied_config_digest
                && current_machines_digest == self.machines_digest
            {
                self.policy_seal_status = next_seal_status;
                return Ok(false);
            }

            let (machines_digest, signer) =
                load_signer_for_workspace(&self.root, self.store.arlog_dir())?;
            (raw_bytes, digest, next_seal_status, machines_digest, signer)
        };

        let config: Config =
            serde_json::from_slice(&raw_bytes).map_err(|source| ArlogError::Serialization {
                context: "parse workspace config",
                source,
            })?;
        config.validate()?;
        let effective_tz =
            resolve_effective_tz_offset(self.tz_override, config.display_tz.as_deref())?;
        let proof_suites = config.proof_suites.clone();
        let required_completion_suite = config.resolved_required_completion_suite();
        let suite_only = config.suite_only;
        let allow_cross_task_proof_reuse = config.allow_cross_task_proof_reuse;
        let required_suite_name = required_completion_suite.as_ref().map(|s| s.name.clone());
        let redactor = Arc::new(RegexRedactor::new(&config.custom_redact_patterns)?);
        let env_provider = Arc::new(
            OsEnvironmentProvider::new(&self.root).with_proof_env(config.proof_env.clone())?,
        );
        let workspace_state_provider = Arc::new(
            GitWorkspaceStateProvider::new(&self.root, config.effective_git_untracked_policy())
                .with_extra_watched_paths(config.extra_watched_paths.clone()),
        );
        let local_env = if self.store.pinned_session().is_some() {
            None
        } else {
            capture_canonical_local_env(&env_provider, redactor.as_ref())
        };
        self.command = build_command_service(
            &self.root,
            &self.store,
            &self.clock,
            &self.hasher,
            Arc::clone(&redactor),
            config,
            Arc::clone(&signer),
            Arc::clone(&env_provider),
            Arc::clone(&workspace_state_provider),
        )?;
        self.signer = signer;
        self.redactor = redactor;
        self.env_provider = env_provider;
        self.workspace_state_provider = workspace_state_provider;
        self.proof_suites = proof_suites;
        self.required_completion_suite = required_completion_suite;
        self.suite_only = suite_only;
        self.allow_cross_task_proof_reuse = allow_cross_task_proof_reuse;
        self.projector = TextProjector::with_tz_offset_secs(effective_tz)
            .with_local_env(local_env)
            .with_required_completion_suite(required_suite_name.clone());
        self.query = QueryService::new(
            Arc::clone(&self.store),
            Arc::clone(&self.hasher),
            self.projector.clone(),
        )
        .with_required_completion_suite(required_suite_name);
        self.policy_seal_status = next_seal_status;
        self.applied_config_digest = Some(digest);
        self.machines_digest = machines_digest;
        Ok(true)
    }

    pub fn required_completion_suite(&self) -> Option<&RequiredCompletionSuite> {
        self.required_completion_suite.as_ref()
    }

    pub fn proof_suite(&self, name: &str) -> Result<&[ProofSuiteStep], ArlogError> {
        validate_identifier("suite", name)?;
        self.proof_suites
            .get(name)
            .map(Vec::as_slice)
            .ok_or(ArlogError::InvalidInput {
                field: "suite",
                reason: "unknown proof suite (not declared in .arlog/config.json)",
            })
    }

    pub fn resolve_branch(&self, requested: Option<&str>) -> Result<String, ArlogError> {
        match requested {
            Some(branch) => Ok(branch.to_owned()),
            None => {
                let (_session, default_branch) = self.store.active_session_and_branch()?;
                Ok(default_branch)
            }
        }
    }
}

fn resolve_effective_tz_offset(
    tz_override: Option<i32>,
    config_tz: Option<&str>,
) -> Result<i32, ArlogError> {
    if let Some(secs) = tz_override {
        return Ok(secs);
    }
    match config_tz {
        Some(spec) => parse_tz_offset_secs(spec),
        None => Ok(0),
    }
}

fn load_signer_for_workspace(
    workspace_root: &Path,
    arlog_dir: &Path,
) -> Result<(Option<[u8; 32]>, Arc<OptionalEventSigner>), ArlogError> {
    let machines_path = arlog_dir.join(MACHINES_FILE_NAME);
    match std::fs::symlink_metadata(&machines_path) {
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Ok((None, Arc::new(OptionalEventSigner::Disabled)));
        }
        Err(source) => {
            return Err(ArlogError::Io {
                context: "stat workspace machine registry",
                source,
            });
        }
    }
    let raw = read_regular_file_bounded(
        &machines_path,
        MAX_MACHINES_JSON_BYTES,
        "read workspace machine registry",
        "machines.json",
    )?;
    let digest = *blake3::hash(&raw).as_bytes();
    let registry: MachineRegistry =
        serde_json::from_slice(&raw).map_err(|source| ArlogError::Serialization {
            context: "parse workspace machine registry",
            source,
        })?;
    registry.validate()?;

    let signer = match resolve_keystore_dir()
        .and_then(|dir| FileKeystore::open_for_workspace(dir, workspace_root))
        .and_then(|ks| ks.load_device_signer())
    {
        Ok(dev_signer) => {
            let mid = dev_signer.machine_id().unwrap_or_default().to_owned();
            match registry.machines.get(&mid) {
                Some(rec) if rec.is_revoked() => {
                    OptionalEventSigner::blocked(BlockedSignerReason::Revoked { machine_id: mid })
                }
                Some(rec)
                    if rec.key_id != dev_signer.key_id()
                        || rec.public_key != dev_signer.public_key_b64() =>
                {
                    OptionalEventSigner::blocked(BlockedSignerReason::CryptoError {
                        reason: format!(
                            "local device key for `{mid}` does not match .arlog/machines.json"
                        ),
                    })
                }
                Some(_) => OptionalEventSigner::enabled(dev_signer),
                None => {
                    OptionalEventSigner::blocked(BlockedSignerReason::Untrusted { machine_id: mid })
                }
            }
        }
        Err(ArlogError::MachineNotInitialized) => {
            OptionalEventSigner::blocked(BlockedSignerReason::NotInitialized)
        }
        Err(ArlogError::KeystoreSecurityViolation { reason }) => {
            OptionalEventSigner::blocked(BlockedSignerReason::SecurityViolation { reason })
        }
        Err(err) => OptionalEventSigner::blocked(BlockedSignerReason::CryptoError {
            reason: err.to_string(),
        }),
    };
    Ok((Some(digest), Arc::new(signer)))
}

fn capture_canonical_local_env(
    env_provider: &OsEnvironmentProvider,
    redactor: &RegexRedactor,
) -> Option<EnvFingerprint> {
    let mut fp = env_provider.capture_environment()?;
    sanitize_env_fingerprint(&mut fp, redactor);
    if fp.validate().is_ok() {
        Some(fp)
    } else {
        fp.toolchain = None;
        fp.validate().ok().map(|()| fp)
    }
}

#[allow(clippy::too_many_arguments)]
fn build_command_service(
    root: &Path,
    store: &Arc<ConcreteStore>,
    clock: &Arc<SystemClock>,
    hasher: &Arc<Blake3Hasher>,
    redactor: Arc<RegexRedactor>,
    config: Config,
    signer: Arc<OptionalEventSigner>,
    env_provider: Arc<OsEnvironmentProvider>,
    workspace_state: Arc<GitWorkspaceStateProvider>,
) -> Result<ConcreteCommandService, ArlogError> {
    let require_local_env_proof = config.require_local_env_proof;
    let require_git_binding = config.require_git_binding;
    let allow_cross_task_proof_reuse = config.allow_cross_task_proof_reuse;
    let required_completion_suite = config.resolved_required_completion_suite();
    let verifier = Arc::new(
        OsProofVerifier::new(root, config.allowlist, Arc::clone(&redactor))?
            .with_green_output_max_bytes(config.green_output_max_bytes)?
            .with_proof_env(config.proof_env)?
            .with_proof_sandbox(config.proof_sandbox)?
            .with_denied_arg_patterns(config.denied_arg_patterns)?,
    );
    Ok(CommandService::with_v2_ports(
        Arc::clone(store),
        Arc::clone(clock),
        redactor,
        Arc::clone(hasher),
        verifier,
        workspace_state,
        signer,
        env_provider,
        Ed25519SignatureVerifier,
        require_local_env_proof,
    )
    .with_required_completion_suite(required_completion_suite)
    .with_require_git_binding(require_git_binding)
    .with_allow_cross_task_proof_reuse(allow_cross_task_proof_reuse))
}

fn read_regular_file_bounded(
    path: &Path,
    max_bytes: u64,
    context: &'static str,
    field: &'static str,
) -> Result<Vec<u8>, ArlogError> {
    // Check symlink_metadata BEFORE File::open to block both symlink redirection
    // and indefinite blocking on FIFOs / special device files.
    let lmeta =
        std::fs::symlink_metadata(path).map_err(|source| ArlogError::Io { context, source })?;
    if lmeta.file_type().is_symlink() || !lmeta.file_type().is_file() {
        return Err(ArlogError::InvalidInput {
            field,
            reason: "target must be a regular non-symlink file",
        });
    }
    let initial_len = lmeta.len();
    if initial_len > max_bytes {
        return Err(ArlogError::PayloadLimitExceeded {
            size_bytes: usize::try_from(initial_len).unwrap_or(usize::MAX),
            max_bytes: usize::try_from(max_bytes).unwrap_or(usize::MAX),
        });
    }

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(0x0800 | 0x20000); // O_NONBLOCK | O_NOFOLLOW
    }
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(0x0800 | 0x8000); // O_NONBLOCK | O_NOFOLLOW (0o100000)
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(0x0004 | 0x0100); // O_NONBLOCK | O_NOFOLLOW
    }
    let file = opts.open(path).map_err(|source| {
        if is_symlink_loop_io_err(&source) {
            ArlogError::InvalidInput {
                field,
                reason: "target must be a regular non-symlink file",
            }
        } else {
            ArlogError::Io { context, source }
        }
    })?;
    let meta = file
        .metadata()
        .map_err(|source| ArlogError::Io { context, source })?;
    if !meta.is_file() {
        return Err(ArlogError::InvalidInput {
            field,
            reason: "target must be a regular file",
        });
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if lmeta.dev() != meta.dev() || lmeta.ino() != meta.ino() {
            return Err(ArlogError::InvalidInput {
                field,
                reason: "target file changed concurrently during open",
            });
        }
    }
    let file_len = meta.len();
    if file_len > max_bytes {
        return Err(ArlogError::PayloadLimitExceeded {
            size_bytes: usize::try_from(file_len).unwrap_or(usize::MAX),
            max_bytes: usize::try_from(max_bytes).unwrap_or(usize::MAX),
        });
    }

    let mut bytes = Vec::with_capacity(usize::try_from(file_len).unwrap_or(0));
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|source| ArlogError::Io { context, source })?;
    if (bytes.len() as u64) > max_bytes {
        return Err(ArlogError::PayloadLimitExceeded {
            size_bytes: bytes.len(),
            max_bytes: usize::try_from(max_bytes).unwrap_or(usize::MAX),
        });
    }
    Ok(bytes)
}

fn is_symlink_loop_io_err(err: &io::Error) -> bool {
    #[cfg(target_os = "linux")]
    {
        err.raw_os_error() == Some(40) // ELOOP
    }
    #[cfg(target_os = "macos")]
    {
        err.raw_os_error() == Some(62) // ELOOP
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = err;
        false
    }
}

/// Discovers the workspace root containing `.arlog/HEAD`.
/// Uses `override_root` directly when provided; otherwise walks upward from `cwd`
/// up to `MAX_WORKSPACE_WALK_DEPTH` parent directories.
pub fn discover_workspace_root(
    cwd: &Path,
    override_root: Option<&Path>,
) -> Result<PathBuf, ArlogError> {
    if let Some(root) = override_root {
        if root.join(ARLOG_DIR_NAME).join("HEAD").is_file() {
            return Ok(root.to_path_buf());
        }
        return Err(ArlogError::NotInitialized);
    }

    let mut cur: Option<&Path> = Some(cwd);
    for _ in 0..=MAX_WORKSPACE_WALK_DEPTH {
        let Some(dir) = cur else {
            break;
        };
        if dir.join(ARLOG_DIR_NAME).join("HEAD").is_file() {
            return Ok(dir.to_path_buf());
        }
        cur = dir.parent();
    }

    Err(ArlogError::NotInitialized)
}

/// Validates and computes the merged `.mcp.json` document BEFORE mutating disk,
/// ensuring malformed or oversized existing `.mcp.json` fails closed without clobbering.
pub fn prepare_mcp_json_merge(workspace_root: &Path, mcp_bin: &str) -> Result<Value, ArlogError> {
    if mcp_bin.trim().is_empty()
        || mcp_bin.len() > MAX_MCP_BIN_BYTES
        || mcp_bin.chars().any(char::is_control)
    {
        return Err(ArlogError::InvalidInput {
            field: "mcp_bin",
            reason: "must be non-empty, <= 1024 bytes, without control characters",
        });
    }

    let mcp_path = workspace_root.join(MCP_JSON_FILE_NAME);
    let mut root_obj = if mcp_path.exists() {
        read_existing_mcp_json(&mcp_path)?
    } else {
        Map::new()
    };

    let servers_val = root_obj
        .entry("mcpServers".to_owned())
        .or_insert_with(|| Value::Object(Map::new()));
    let servers_map = servers_val
        .as_object_mut()
        .ok_or(ArlogError::InvalidInput {
            field: ".mcp.json",
            reason: "`mcpServers` must be a JSON object",
        })?;

    servers_map.insert(
        "arlog".to_owned(),
        json!({
            "command": mcp_bin,
            "args": ["mcp"],
        }),
    );

    Ok(Value::Object(root_obj))
}

pub fn write_mcp_json_atomic(workspace_root: &Path, doc: &Value) -> Result<PathBuf, ArlogError> {
    let mcp_path = workspace_root.join(MCP_JSON_FILE_NAME);
    atomic_write_json(&mcp_path, doc, "write .mcp.json")?;
    Ok(mcp_path)
}

fn read_existing_mcp_json(path: &Path) -> Result<Map<String, Value>, ArlogError> {
    let meta = std::fs::symlink_metadata(path).map_err(|source| ArlogError::Io {
        context: "stat existing .mcp.json",
        source,
    })?;
    if !meta.file_type().is_file() {
        return Err(ArlogError::InvalidInput {
            field: ".mcp.json",
            reason: "existing .mcp.json must be a regular file",
        });
    }
    let file_len = meta.len();
    let max_u64 = MAX_MCP_JSON_BYTES as u64;
    if file_len > max_u64 {
        return Err(ArlogError::PayloadLimitExceeded {
            size_bytes: usize::try_from(file_len).unwrap_or(usize::MAX),
            max_bytes: MAX_MCP_JSON_BYTES,
        });
    }

    let file = File::open(path).map_err(|source| ArlogError::Io {
        context: "open existing .mcp.json",
        source,
    })?;
    let opened_meta = file.metadata().map_err(|source| ArlogError::Io {
        context: "stat opened .mcp.json",
        source,
    })?;
    if !opened_meta.is_file() {
        return Err(ArlogError::InvalidInput {
            field: ".mcp.json",
            reason: "existing .mcp.json must be a regular file",
        });
    }

    let mut bytes = Vec::with_capacity(usize::try_from(file_len).unwrap_or(0));
    file.take(max_u64.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|source| ArlogError::Io {
            context: "read existing .mcp.json",
            source,
        })?;
    if bytes.len() > MAX_MCP_JSON_BYTES {
        return Err(ArlogError::PayloadLimitExceeded {
            size_bytes: bytes.len(),
            max_bytes: MAX_MCP_JSON_BYTES,
        });
    }

    let parsed: Value =
        serde_json::from_slice(&bytes).map_err(|source| ArlogError::Serialization {
            context: "parse existing .mcp.json",
            source,
        })?;
    parsed.as_object().cloned().ok_or(ArlogError::InvalidInput {
        field: ".mcp.json",
        reason: "root JSON value must be an object",
    })
}
