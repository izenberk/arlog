use std::collections::BTreeMap;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde_json::{Map, Value, json};

use crate::adapters::outbound::filestore::io::atomic_write_json;
use crate::adapters::outbound::filestore::{ARLOG_DIR_NAME, MAX_CONFIG_JSON_BYTES};
use crate::adapters::outbound::{
    Blake3Hasher, FileStore, GitWorkspaceStateProvider, OsProofVerifier, RegexRedactor,
    SystemClock, TextProjector,
};
use crate::core::domain::{
    Config, GovernancePolicy, ProofSuiteStep, parse_tz_offset_secs, validate_identifier,
};
use crate::core::ports::LedgerStore;
use crate::core::services::{CommandService, QueryService};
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
>;
pub type ConcreteQueryService = QueryService<Arc<ConcreteStore>, Arc<Blake3Hasher>, TextProjector>;

pub struct WorkspaceRuntime {
    pub root: PathBuf,
    pub store: Arc<ConcreteStore>,
    pub command: ConcreteCommandService,
    pub query: ConcreteQueryService,
    pub projector: TextProjector,
    proof_suites: BTreeMap<String, Vec<ProofSuiteStep>>,
    clock: Arc<SystemClock>,
    hasher: Arc<Blake3Hasher>,
    config_digest: [u8; 32],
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
        if !root.join(ARLOG_DIR_NAME).join("HEAD").is_file() {
            return Err(ArlogError::NotInitialized);
        }

        let clock = Arc::new(SystemClock::new());
        let hasher = Arc::new(Blake3Hasher);
        let store = Arc::new(FileStore::new(
            &root,
            Arc::clone(&hasher),
            Arc::clone(&clock),
        ));

        let config_path = store.arlog_dir().join(CONFIG_FILE_NAME);
        let (config, config_digest) = load_config_and_digest(&config_path)?;
        let effective_tz = resolve_effective_tz_offset(tz_override, config.display_tz.as_deref())?;
        let proof_suites = config.proof_suites.clone();
        let governance = config.governance_policy();
        let command = build_command_service(&root, &store, &clock, &hasher, config)?;
        let projector = TextProjector::with_tz_offset_secs(effective_tz);
        let query = QueryService::new(Arc::clone(&store), Arc::clone(&hasher), projector)
            .with_governance(governance);

        Ok(Self {
            root,
            store,
            command,
            query,
            projector,
            proof_suites,
            clock,
            hasher,
            config_digest,
            tz_override,
        })
    }

    /// Checks `.arlog/config.json` by bounded BLAKE3 content digest and rebuilds
    /// the redactor, proof verifier, command service, and display projector when the file changes.
    /// Fails closed on any I/O, size, parse, or validation error.
    pub fn reload_config_if_changed(&mut self) -> Result<bool, ArlogError> {
        let config_path = self.store.arlog_dir().join(CONFIG_FILE_NAME);
        let raw_bytes = read_regular_file_bounded(
            &config_path,
            MAX_CONFIG_JSON_BYTES,
            "read workspace config",
            "config.json",
        )?;
        let digest = *blake3::hash(&raw_bytes).as_bytes();
        if digest == self.config_digest {
            return Ok(false);
        }

        let config: Config =
            serde_json::from_slice(&raw_bytes).map_err(|source| ArlogError::Serialization {
                context: "parse workspace config",
                source,
            })?;
        config.validate()?;
        let effective_tz =
            resolve_effective_tz_offset(self.tz_override, config.display_tz.as_deref())?;
        let proof_suites = config.proof_suites.clone();
        let governance = config.governance_policy();
        self.command =
            build_command_service(&self.root, &self.store, &self.clock, &self.hasher, config)?;
        self.proof_suites = proof_suites;
        self.projector = TextProjector::with_tz_offset_secs(effective_tz);
        self.query = QueryService::new(
            Arc::clone(&self.store),
            Arc::clone(&self.hasher),
            self.projector,
        )
        .with_governance(governance);
        self.config_digest = digest;
        Ok(true)
    }

    pub fn governance_policy(&self) -> GovernancePolicy {
        self.command.governance_policy()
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

fn load_config_and_digest(config_path: &Path) -> Result<(Config, [u8; 32]), ArlogError> {
    let raw_bytes = read_regular_file_bounded(
        config_path,
        MAX_CONFIG_JSON_BYTES,
        "read workspace config",
        "config.json",
    )?;
    let digest = *blake3::hash(&raw_bytes).as_bytes();
    let config: Config =
        serde_json::from_slice(&raw_bytes).map_err(|source| ArlogError::Serialization {
            context: "parse workspace config",
            source,
        })?;
    config.validate()?;
    Ok((config, digest))
}

fn build_command_service(
    root: &Path,
    store: &Arc<ConcreteStore>,
    clock: &Arc<SystemClock>,
    hasher: &Arc<Blake3Hasher>,
    config: Config,
) -> Result<ConcreteCommandService, ArlogError> {
    let untracked_policy = config.effective_git_untracked_policy();
    let governance = config.governance_policy();
    let redactor = Arc::new(RegexRedactor::new(&config.custom_redact_patterns)?);
    let verifier = Arc::new(
        OsProofVerifier::new(root, config.allowlist, Arc::clone(&redactor))?
            .with_green_output_max_bytes(config.green_output_max_bytes)?,
    );
    let workspace_state = Arc::new(GitWorkspaceStateProvider::new(root, untracked_policy));
    Ok(CommandService::with_workspace_state(
        Arc::clone(store),
        Arc::clone(clock),
        redactor,
        Arc::clone(hasher),
        verifier,
        workspace_state,
    )
    .with_governance(governance))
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
    if !lmeta.file_type().is_file() {
        return Err(ArlogError::InvalidInput {
            field,
            reason: "target must be a regular file",
        });
    }
    let initial_len = lmeta.len();
    if initial_len > max_bytes {
        return Err(ArlogError::PayloadLimitExceeded {
            size_bytes: usize::try_from(initial_len).unwrap_or(usize::MAX),
            max_bytes: usize::try_from(max_bytes).unwrap_or(usize::MAX),
        });
    }

    let file = File::open(path).map_err(|source| ArlogError::Io { context, source })?;
    let meta = file
        .metadata()
        .map_err(|source| ArlogError::Io { context, source })?;
    if !meta.is_file() {
        return Err(ArlogError::InvalidInput {
            field,
            reason: "target must be a regular file",
        });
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
