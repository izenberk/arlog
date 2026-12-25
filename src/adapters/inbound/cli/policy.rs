use std::fs::OpenOptions;
use std::io::{self, Read, Write};
use std::path::Path;

use serde_json::json;

use crate::adapters::outbound::filestore::{ARLOG_DIR_NAME, MAX_CONFIG_JSON_BYTES};
use crate::adapters::outbound::policy_seal::{
    try_auto_seal_workspace_policy, verify_workspace_policy_seal, write_workspace_policy_seal,
};
use crate::adapters::outbound::projector::sanitize::sanitize_single_line;
use crate::adapters::outbound::{Blake3Hasher, FileStore, SystemClock};
use crate::core::domain::{Config, PolicySealStatus, ProofEnvMode, UntrackedPolicy};
use crate::error::ArlogError;

use super::args::{
    PolicyArgs, PolicyCommand, PolicyDeniedArgsCommand, PolicyEnvCommand, PolicySetArgs,
    PolicyWatchedPathsCommand,
};
use super::workspace::discover_workspace_root;
use super::{EXIT_INTEGRITY, EXIT_OK};

const CONFIG_FILE_NAME: &str = "config.json";

pub(crate) fn handle_policy<WOut: Write, WErr: Write>(
    args: PolicyArgs,
    cwd: &Path,
    workspace_override: Option<&Path>,
    branch_override: Option<&str>,
    tz_flag: Option<&str>,
    stdout: &mut WOut,
    stderr: &mut WErr,
) -> Result<u8, ArlogError> {
    if branch_override.is_some() {
        return Err(ArlogError::InvalidInput {
            field: "branch",
            reason: "`--branch` cannot be specified with `policy` (policy is workspace-wide)",
        });
    }
    if tz_flag.is_some() {
        return Err(ArlogError::InvalidInput {
            field: "tz",
            reason: "`--tz` cannot be specified with `policy`",
        });
    }

    let root = discover_workspace_root(cwd, workspace_override)?;
    let arlog_dir = root.join(ARLOG_DIR_NAME);
    if !arlog_dir.join("HEAD").is_file() {
        return Err(ArlogError::NotInitialized);
    }
    let store = FileStore::new(&root, Blake3Hasher, SystemClock::new());

    match args.command {
        PolicyCommand::Seal { json } => {
            let _guard = store.acquire_workspace_lock(true)?;
            let raw_bytes = read_validated_config_bytes(&arlog_dir.join(CONFIG_FILE_NAME))?;
            handle_seal(&root, &raw_bytes, json, stdout)
        }
        PolicyCommand::Status { json } => {
            let _guard = store.acquire_workspace_lock(false)?;
            let raw_bytes = read_raw_config_bytes(&arlog_dir.join(CONFIG_FILE_NAME))?;
            handle_status(&root, &raw_bytes, json, stdout)
        }
        PolicyCommand::Show { json } => handle_show(&root, &store, json, stdout),
        PolicyCommand::Set(set_args) => handle_set(&root, &store, set_args, stdout, stderr),
        PolicyCommand::Env(env_args) => handle_env(&root, &store, env_args.command, stdout, stderr),
        PolicyCommand::DeniedArgs(da_args) => {
            handle_denied_args(&root, &store, da_args.command, stdout, stderr)
        }
        PolicyCommand::WatchedPaths(wp_args) => {
            handle_watched_paths(&root, &store, wp_args.command, stdout, stderr)
        }
    }
}

pub(crate) fn ensure_locked_policy_seal_valid(
    workspace_root: &Path,
    prior_raw_config: &[u8],
) -> Result<(), ArlogError> {
    match verify_workspace_policy_seal(workspace_root, prior_raw_config).status {
        PolicySealStatus::Sealed { .. } | PolicySealStatus::Unsealed => Ok(()),
        PolicySealStatus::Mismatch {
            expected_blake3,
            actual_blake3,
        } => Err(ArlogError::ConfigSealMismatch {
            reason: format!(
                ".arlog/config.json digest {}.. does not match Tier-2 policy seal {}.. (inspect .arlog/config.json and run `arlog policy seal`)",
                actual_blake3.get(..12).unwrap_or(&actual_blake3),
                expected_blake3.get(..12).unwrap_or(&expected_blake3),
            ),
        }),
        PolicySealStatus::InvalidSeal { reason } => Err(ArlogError::ConfigSealMismatch { reason }),
    }
}

fn handle_show<WOut: Write>(
    root: &Path,
    store: &FileStore<Blake3Hasher, SystemClock>,
    as_json: bool,
    stdout: &mut WOut,
) -> Result<u8, ArlogError> {
    let _guard = store.acquire_workspace_lock(false)?;
    let raw_bytes = read_raw_config_bytes(&root.join(ARLOG_DIR_NAME).join(CONFIG_FILE_NAME))?;
    ensure_locked_policy_seal_valid(root, &raw_bytes)?;
    let cfg: Config =
        serde_json::from_slice(&raw_bytes).map_err(|source| ArlogError::Serialization {
            context: "parse workspace config",
            source,
        })?;
    cfg.validate()?;
    let seal = verify_workspace_policy_seal(root, &raw_bytes);

    if as_json {
        let out = json!({
            "seal": seal.status,
            "config": cfg,
        });
        let rendered =
            serde_json::to_string_pretty(&out).map_err(|source| ArlogError::Serialization {
                context: "serialize policy show output",
                source,
            })?;
        writeln_checked(stdout, &rendered)?;
        return Ok(EXIT_OK);
    }

    let seal_label = match &seal.status {
        PolicySealStatus::Sealed { .. } => "SEALED",
        PolicySealStatus::Unsealed => "UNSEALED",
        PolicySealStatus::Mismatch { .. } => "MISMATCH",
        PolicySealStatus::InvalidSeal { .. } => "INVALID",
    };
    let env_mode = match cfg.proof_env.mode {
        ProofEnvMode::Scrub => "scrub",
        ProofEnvMode::Inherit => "inherit",
    };
    writeln_checked(stdout, &format!("Policy Seal:                {seal_label}"))?;
    writeln_checked(
        stdout,
        &format!(
            "Required Completion Suite:  {}",
            cfg.required_completion_suite
                .as_deref()
                .map(|s| sanitize_single_line(s, 256))
                .unwrap_or_else(|| "(none)".to_owned())
        ),
    )?;
    writeln_checked(
        stdout,
        &format!("Suite Only:                 {}", cfg.suite_only),
    )?;
    writeln_checked(
        stdout,
        &format!("Require Git Binding:        {}", cfg.require_git_binding),
    )?;
    writeln_checked(
        stdout,
        &format!(
            "Require Local Env Proof:    {}",
            cfg.require_local_env_proof
        ),
    )?;
    writeln_checked(
        stdout,
        &format!(
            "Allow Cross-Task Reuse:     {}",
            cfg.allow_cross_task_proof_reuse
        ),
    )?;
    writeln_checked(
        stdout,
        &format!(
            "Git Untracked Policy:       {}",
            cfg.effective_git_untracked_policy().as_str()
        ),
    )?;
    writeln_checked(stdout, &format!("Proof Env Mode:             {env_mode}"))?;
    writeln_checked(
        stdout,
        &format!(
            "Proof Env Passthrough ({}): {}",
            cfg.proof_env.passthrough.len(),
            if cfg.proof_env.passthrough.is_empty() {
                "(none)".to_owned()
            } else {
                cfg.proof_env.passthrough.join(", ")
            }
        ),
    )?;
    writeln_checked(
        stdout,
        &format!(
            "Proof Env Extra Deny ({}):  {}",
            cfg.proof_env.extra_deny.len(),
            if cfg.proof_env.extra_deny.is_empty() {
                "(none)".to_owned()
            } else {
                cfg.proof_env.extra_deny.join(", ")
            }
        ),
    )?;
    writeln_checked(
        stdout,
        &format!(
            "Denied Arg Patterns ({}):   {}",
            cfg.denied_arg_patterns.len(),
            if cfg.denied_arg_patterns.is_empty() {
                "(none)".to_owned()
            } else {
                sanitize_single_line(&cfg.denied_arg_patterns.join(", "), 2_048)
            }
        ),
    )?;
    writeln_checked(
        stdout,
        &format!(
            "Extra Watched Paths ({}):   {}",
            cfg.extra_watched_paths.len(),
            if cfg.extra_watched_paths.is_empty() {
                "(none)".to_owned()
            } else {
                sanitize_single_line(&cfg.extra_watched_paths.join(", "), 2_048)
            }
        ),
    )?;
    writeln_checked(
        stdout,
        &format!(
            "Display TZ:                 {}",
            cfg.display_tz.as_deref().unwrap_or("(UTC default)")
        ),
    )?;
    writeln_checked(
        stdout,
        &format!(
            "Green Output Max Bytes:     {}",
            cfg.green_output_max_bytes
                .map(|b| b.to_string())
                .unwrap_or_else(|| "(default 16384)".to_owned())
        ),
    )?;
    writeln_checked(
        stdout,
        &format!("Lock Timeout Secs:          {}s", cfg.lock_timeout_secs),
    )?;
    writeln_checked(
        stdout,
        &format!(
            "Allowlist Rules / Suites:   {} / {}",
            cfg.allowlist.len(),
            cfg.proof_suites.len()
        ),
    )?;
    Ok(EXIT_OK)
}

fn handle_set<WOut: Write, WErr: Write>(
    root: &Path,
    store: &FileStore<Blake3Hasher, SystemClock>,
    args: PolicySetArgs,
    stdout: &mut WOut,
    stderr: &mut WErr,
) -> Result<u8, ArlogError> {
    if !args.has_any_change() {
        return Err(ArlogError::InvalidInput {
            field: "policy",
            reason: "must supply at least one policy option to update",
        });
    }

    let (changes, (_, seal_warn)) = store.update_config_with_pre_and_post_hooks(
        |prior_raw| ensure_locked_policy_seal_valid(root, prior_raw),
        |_prior_raw, cfg| {
            let mut updated: Vec<&'static str> = Vec::new();
            if args.clear_required_suite {
                cfg.required_completion_suite = None;
                updated.push("required_completion_suite=null");
            } else if let Some(suite) = &args.required_suite {
                cfg.required_completion_suite = Some(suite.clone());
                updated.push("required_completion_suite");
            }
            if let Some(v) = args.suite_only {
                cfg.suite_only = v;
                updated.push("suite_only");
            }
            if let Some(v) = args.require_git_binding {
                cfg.require_git_binding = v;
                updated.push("require_git_binding");
            }
            if let Some(v) = args.require_local_env_proof {
                cfg.require_local_env_proof = v;
                updated.push("require_local_env_proof");
            }
            if let Some(v) = args.allow_cross_task_proof_reuse {
                cfg.allow_cross_task_proof_reuse = v;
                updated.push("allow_cross_task_proof_reuse");
            }
            if args.clear_git_untracked_policy {
                cfg.git_untracked_policy = None;
                updated.push("git_untracked_policy=default");
            } else if let Some(pol) = args.git_untracked_policy {
                cfg.git_untracked_policy = Some(UntrackedPolicy::from(pol));
                updated.push("git_untracked_policy");
            }
            if let Some(mode) = args.proof_env_mode {
                cfg.proof_env.mode = ProofEnvMode::from(mode);
                updated.push("proof_env.mode");
            }
            if args.clear_display_tz {
                cfg.display_tz = None;
                updated.push("display_tz=null");
            } else if let Some(tz) = &args.display_tz {
                cfg.display_tz = Some(tz.clone());
                updated.push("display_tz");
            }
            if args.clear_green_output_max_bytes {
                cfg.green_output_max_bytes = None;
                updated.push("green_output_max_bytes=default");
            } else if let Some(n) = args.green_output_max_bytes {
                cfg.green_output_max_bytes = Some(n);
                updated.push("green_output_max_bytes");
            }
            if let Some(secs) = args.lock_timeout_secs {
                cfg.lock_timeout_secs = secs;
                updated.push("lock_timeout_secs");
            }
            Ok(updated)
        },
        |raw_cfg| try_auto_seal_workspace_policy(root, raw_cfg),
    )?;

    if let Some(warn) = seal_warn {
        let _ = writeln!(stderr, "{warn}");
    }

    writeln_checked(
        stdout,
        &format!("Updated workspace policy: {}", changes.join(", ")),
    )?;
    Ok(EXIT_OK)
}

fn handle_env<WOut: Write, WErr: Write>(
    root: &Path,
    store: &FileStore<Blake3Hasher, SystemClock>,
    cmd: PolicyEnvCommand,
    stdout: &mut WOut,
    stderr: &mut WErr,
) -> Result<u8, ArlogError> {
    let (summary, (_, seal_warn)) = store.update_config_with_pre_and_post_hooks(
        |prior_raw| ensure_locked_policy_seal_valid(root, prior_raw),
        |_prior_raw, cfg| match &cmd {
            PolicyEnvCommand::AddPassthrough { key } => {
                if cfg.proof_env.passthrough.iter().any(|k| k == key) {
                    return Err(ArlogError::InvalidInput {
                        field: "proof_env.passthrough",
                        reason: "environment variable is already in passthrough list",
                    });
                }
                cfg.proof_env.passthrough.push(key.clone());
                Ok(format!("Added `{key}` to proof_env.passthrough"))
            }
            PolicyEnvCommand::RemovePassthrough { key } => {
                let before = cfg.proof_env.passthrough.len();
                cfg.proof_env.passthrough.retain(|k| k != key);
                if cfg.proof_env.passthrough.len() == before {
                    return Err(ArlogError::InvalidInput {
                        field: "proof_env.passthrough",
                        reason: "environment variable not found in passthrough list",
                    });
                }
                Ok(format!("Removed `{key}` from proof_env.passthrough"))
            }
            PolicyEnvCommand::AddDeny { pattern } => {
                if cfg.proof_env.extra_deny.iter().any(|p| p == pattern) {
                    return Err(ArlogError::InvalidInput {
                        field: "proof_env.extra_deny",
                        reason: "pattern is already in extra_deny list",
                    });
                }
                cfg.proof_env.extra_deny.push(pattern.clone());
                Ok(format!("Added `{pattern}` to proof_env.extra_deny"))
            }
            PolicyEnvCommand::RemoveDeny { pattern } => {
                let before = cfg.proof_env.extra_deny.len();
                cfg.proof_env.extra_deny.retain(|p| p != pattern);
                if cfg.proof_env.extra_deny.len() == before {
                    return Err(ArlogError::InvalidInput {
                        field: "proof_env.extra_deny",
                        reason: "pattern not found in extra_deny list",
                    });
                }
                Ok(format!("Removed `{pattern}` from proof_env.extra_deny"))
            }
        },
        |raw_cfg| try_auto_seal_workspace_policy(root, raw_cfg),
    )?;

    if let Some(warn) = seal_warn {
        let _ = writeln!(stderr, "{warn}");
    }
    writeln_checked(stdout, &summary)?;
    Ok(EXIT_OK)
}

fn handle_denied_args<WOut: Write, WErr: Write>(
    root: &Path,
    store: &FileStore<Blake3Hasher, SystemClock>,
    cmd: PolicyDeniedArgsCommand,
    stdout: &mut WOut,
    stderr: &mut WErr,
) -> Result<u8, ArlogError> {
    let (summary, (_, seal_warn)) = store.update_config_with_pre_and_post_hooks(
        |prior_raw| ensure_locked_policy_seal_valid(root, prior_raw),
        |_prior_raw, cfg| match &cmd {
            PolicyDeniedArgsCommand::Add { pattern } => {
                if cfg.denied_arg_patterns.iter().any(|p| p == pattern) {
                    return Err(ArlogError::InvalidInput {
                        field: "denied_arg_patterns",
                        reason: "pattern is already present in denied_arg_patterns",
                    });
                }
                cfg.denied_arg_patterns.push(pattern.clone());
                Ok(format!("Added `{pattern}` to denied_arg_patterns"))
            }
            PolicyDeniedArgsCommand::Remove { pattern } => {
                let before = cfg.denied_arg_patterns.len();
                cfg.denied_arg_patterns.retain(|p| p != pattern);
                if cfg.denied_arg_patterns.len() == before {
                    return Err(ArlogError::InvalidInput {
                        field: "denied_arg_patterns",
                        reason: "pattern not found in denied_arg_patterns",
                    });
                }
                Ok(format!("Removed `{pattern}` from denied_arg_patterns"))
            }
        },
        |raw_cfg| try_auto_seal_workspace_policy(root, raw_cfg),
    )?;

    if let Some(warn) = seal_warn {
        let _ = writeln!(stderr, "{warn}");
    }
    writeln_checked(stdout, &summary)?;
    Ok(EXIT_OK)
}

fn handle_watched_paths<WOut: Write, WErr: Write>(
    root: &Path,
    store: &FileStore<Blake3Hasher, SystemClock>,
    cmd: PolicyWatchedPathsCommand,
    stdout: &mut WOut,
    stderr: &mut WErr,
) -> Result<u8, ArlogError> {
    let (summary, (_, seal_warn)) = store.update_config_with_pre_and_post_hooks(
        |prior_raw| ensure_locked_policy_seal_valid(root, prior_raw),
        |_prior_raw, cfg| match &cmd {
            PolicyWatchedPathsCommand::Add { path } => {
                if cfg.extra_watched_paths.iter().any(|p| p == path) {
                    return Err(ArlogError::InvalidInput {
                        field: "extra_watched_paths",
                        reason: "path is already present in extra_watched_paths",
                    });
                }
                cfg.extra_watched_paths.push(path.clone());
                Ok(format!("Added `{path}` to extra_watched_paths"))
            }
            PolicyWatchedPathsCommand::Remove { path } => {
                let before = cfg.extra_watched_paths.len();
                cfg.extra_watched_paths.retain(|p| p != path);
                if cfg.extra_watched_paths.len() == before {
                    return Err(ArlogError::InvalidInput {
                        field: "extra_watched_paths",
                        reason: "path not found in extra_watched_paths",
                    });
                }
                Ok(format!("Removed `{path}` from extra_watched_paths"))
            }
        },
        |raw_cfg| try_auto_seal_workspace_policy(root, raw_cfg),
    )?;

    if let Some(warn) = seal_warn {
        let _ = writeln!(stderr, "{warn}");
    }
    writeln_checked(stdout, &summary)?;
    Ok(EXIT_OK)
}

fn handle_seal<WOut: Write>(
    workspace_root: &Path,
    raw_config_bytes: &[u8],
    as_json: bool,
    stdout: &mut WOut,
) -> Result<u8, ArlogError> {
    let (seal_path, record) = write_workspace_policy_seal(workspace_root, raw_config_bytes)?;
    if as_json {
        let out = json!({
            "status": "sealed",
            "config_blake3": record.config_blake3,
            "seal_path": seal_path.to_string_lossy(),
            "sealed_at_unix_secs": record.sealed_at_unix_secs,
        });
        let rendered =
            serde_json::to_string_pretty(&out).map_err(|source| ArlogError::Serialization {
                context: "serialize policy seal output",
                source,
            })?;
        writeln_checked(stdout, &rendered)?;
    } else {
        writeln_checked(
            stdout,
            &format!(
                "Sealed .arlog/config.json (blake3: {}) at {}",
                record.config_blake3,
                seal_path.display()
            ),
        )?;
    }
    Ok(EXIT_OK)
}

fn handle_status<WOut: Write>(
    workspace_root: &Path,
    raw_config_bytes: &[u8],
    as_json: bool,
    stdout: &mut WOut,
) -> Result<u8, ArlogError> {
    let info = verify_workspace_policy_seal(workspace_root, raw_config_bytes);
    if as_json {
        let out = json!({
            "seal": info.status,
            "actual_config_blake3": info.actual_config_blake3,
            "seal_path": info.seal_path.as_ref().map(|p| p.to_string_lossy().into_owned()),
        });
        let rendered =
            serde_json::to_string_pretty(&out).map_err(|source| ArlogError::Serialization {
                context: "serialize policy status output",
                source,
            })?;
        writeln_checked(stdout, &rendered)?;
    } else {
        let seal_loc = info
            .seal_path
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "(unresolved)".to_owned());
        match &info.status {
            PolicySealStatus::Sealed { config_blake3 } => {
                writeln_checked(
                    stdout,
                    &format!("Policy Seal: SEALED (blake3: {config_blake3}, path: {seal_loc})"),
                )?;
            }
            PolicySealStatus::Unsealed => {
                writeln_checked(
                    stdout,
                    &format!(
                        "Policy Seal: UNSEALED (current config blake3: {}, expected path: {seal_loc})",
                        info.actual_config_blake3
                    ),
                )?;
                writeln_checked(
                    stdout,
                    "Run `arlog policy seal` to lock .arlog/config.json against workspace tampering.",
                )?;
            }
            PolicySealStatus::Mismatch {
                expected_blake3,
                actual_blake3,
            } => {
                writeln_checked(
                    stdout,
                    &format!(
                        "Policy Seal: MISMATCH (expected: {expected_blake3}, actual: {actual_blake3}, path: {seal_loc})"
                    ),
                )?;
            }
            PolicySealStatus::InvalidSeal { reason } => {
                writeln_checked(
                    stdout,
                    &format!("Policy Seal: INVALID ({reason}, path: {seal_loc})"),
                )?;
            }
        }
    }

    if info.status.is_tampered_or_invalid() {
        Ok(EXIT_INTEGRITY)
    } else {
        Ok(EXIT_OK)
    }
}

pub(crate) fn read_validated_config_bytes(config_path: &Path) -> Result<Vec<u8>, ArlogError> {
    let raw_bytes = read_raw_config_bytes(config_path)?;
    let cfg: Config =
        serde_json::from_slice(&raw_bytes).map_err(|source| ArlogError::Serialization {
            context: "parse workspace config",
            source,
        })?;
    cfg.validate()?;
    Ok(raw_bytes)
}

fn read_raw_config_bytes(config_path: &Path) -> Result<Vec<u8>, ArlogError> {
    let lmeta = std::fs::symlink_metadata(config_path).map_err(|source| ArlogError::Io {
        context: "stat workspace config",
        source,
    })?;
    if lmeta.file_type().is_symlink() || !lmeta.file_type().is_file() {
        return Err(ArlogError::InvalidInput {
            field: "config.json",
            reason: "target must be a regular non-symlink file",
        });
    }
    if lmeta.len() > MAX_CONFIG_JSON_BYTES {
        return Err(ArlogError::PayloadLimitExceeded {
            size_bytes: usize::try_from(lmeta.len()).unwrap_or(usize::MAX),
            max_bytes: usize::try_from(MAX_CONFIG_JSON_BYTES).unwrap_or(usize::MAX),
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
    let file = opts.open(config_path).map_err(|source| {
        if is_symlink_loop_io_err(&source) {
            ArlogError::InvalidInput {
                field: "config.json",
                reason: "target must be a regular non-symlink file",
            }
        } else {
            ArlogError::Io {
                context: "open workspace config",
                source,
            }
        }
    })?;
    let fmeta = file.metadata().map_err(|source| ArlogError::Io {
        context: "stat opened workspace config",
        source,
    })?;
    if !fmeta.is_file() {
        return Err(ArlogError::InvalidInput {
            field: "config.json",
            reason: "target must be a regular file",
        });
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if lmeta.dev() != fmeta.dev() || lmeta.ino() != fmeta.ino() {
            return Err(ArlogError::InvalidInput {
                field: "config.json",
                reason: "workspace config changed concurrently during open",
            });
        }
    }
    if fmeta.len() > MAX_CONFIG_JSON_BYTES {
        return Err(ArlogError::PayloadLimitExceeded {
            size_bytes: usize::try_from(fmeta.len()).unwrap_or(usize::MAX),
            max_bytes: usize::try_from(MAX_CONFIG_JSON_BYTES).unwrap_or(usize::MAX),
        });
    }
    let mut raw_bytes = Vec::with_capacity(usize::try_from(fmeta.len()).unwrap_or(0));
    file.take(MAX_CONFIG_JSON_BYTES.saturating_add(1))
        .read_to_end(&mut raw_bytes)
        .map_err(|source| ArlogError::Io {
            context: "read workspace config",
            source,
        })?;
    if (raw_bytes.len() as u64) > MAX_CONFIG_JSON_BYTES {
        return Err(ArlogError::PayloadLimitExceeded {
            size_bytes: raw_bytes.len(),
            max_bytes: usize::try_from(MAX_CONFIG_JSON_BYTES).unwrap_or(usize::MAX),
        });
    }
    Ok(raw_bytes)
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

fn writeln_checked<W: Write>(stdout: &mut W, line: &str) -> Result<(), ArlogError> {
    let mut buf = String::with_capacity(line.len().saturating_add(1));
    buf.push_str(line);
    buf.push('\n');
    match stdout
        .write_all(buf.as_bytes())
        .and_then(|()| stdout.flush())
    {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        Err(source) => Err(ArlogError::Io {
            context: "write stdout",
            source,
        }),
    }
}
