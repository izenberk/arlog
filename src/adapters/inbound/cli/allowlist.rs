use std::collections::HashSet;
use std::io::{self, Write};

use crate::adapters::outbound::policy_seal::{
    try_auto_seal_workspace_policy, verify_workspace_policy_seal,
};
use crate::core::domain::{AllowlistRule, PolicySealStatus};
use crate::error::ArlogError;

use super::EXIT_OK;
use super::args::{AllowlistAddArgs, AllowlistArgs, AllowlistCommand, AllowlistRemoveArgs};
use super::workspace::WorkspaceRuntime;

pub(crate) fn handle_allowlist<WOut: Write, WErr: Write>(
    args: AllowlistArgs,
    rt: &WorkspaceRuntime,
    branch_override: Option<&str>,
    stdout: &mut WOut,
    stderr: &mut WErr,
) -> Result<u8, ArlogError> {
    if branch_override.is_some() {
        return Err(ArlogError::InvalidInput {
            field: "branch",
            reason: "`--branch` cannot be specified with `allowlist` (config is workspace-wide)",
        });
    }

    match args.command {
        AllowlistCommand::List { json } => handle_list(rt, json, stdout),
        AllowlistCommand::Add(add_args) => handle_add(add_args, rt, stdout, stderr),
        AllowlistCommand::Remove(remove_args) => handle_remove(remove_args, rt, stdout, stderr),
    }
}

fn handle_list<WOut: Write>(
    rt: &WorkspaceRuntime,
    as_json: bool,
    stdout: &mut WOut,
) -> Result<u8, ArlogError> {
    let config = rt.store.load_config()?;
    if as_json {
        let rendered = serde_json::to_string_pretty(&config.allowlist).map_err(|source| {
            ArlogError::Serialization {
                context: "serialize allowlist json",
                source,
            }
        })?;
        writeln_checked(stdout, &rendered)?;
        return Ok(EXIT_OK);
    }

    if config.allowlist.is_empty() {
        writeln_checked(stdout, "(allowlist is empty — deny-by-default)")?;
        return Ok(EXIT_OK);
    }

    for rule in &config.allowlist {
        let prefixes = if rule.allowed_arg_prefixes.is_empty() {
            "(any args)".to_owned()
        } else {
            rule.allowed_arg_prefixes.join(", ")
        };
        let timeout = rule
            .timeout_secs
            .map(|t| format!("{t}s"))
            .unwrap_or_else(|| "default (60s)".to_owned());
        writeln_checked(
            stdout,
            &format!(
                "- {} | prefixes: {} | timeout: {}",
                rule.program, prefixes, timeout
            ),
        )?;
    }
    Ok(EXIT_OK)
}

fn handle_add<WOut: Write, WErr: Write>(
    args: AllowlistAddArgs,
    rt: &WorkspaceRuntime,
    stdout: &mut WOut,
    stderr: &mut WErr,
) -> Result<u8, ArlogError> {
    rt.ensure_policy_seal_valid()?;
    if args.prefix.is_empty() && !args.allow_any_args {
        return Err(ArlogError::InvalidInput {
            field: "prefix",
            reason: "must supply at least one `--prefix` or pass `--allow-any-args`",
        });
    }

    let mut deduped_prefixes = Vec::with_capacity(args.prefix.len());
    let mut seen = HashSet::new();
    for prefix in args.prefix {
        if seen.insert(prefix.clone()) {
            deduped_prefixes.push(prefix);
        }
    }

    let rule = AllowlistRule {
        program: args.program.clone(),
        allowed_arg_prefixes: deduped_prefixes,
        timeout_secs: args.timeout,
    };

    let (replaced, (_, seal_warn)) = rt.store.update_config_with_post_hook(
        |prior_raw, cfg| {
            ensure_locked_policy_seal_valid(&rt.root, prior_raw)?;
            if let Some(existing) = cfg.allowlist.iter_mut().find(|r| r.program == rule.program) {
                if !args.replace {
                    return Err(ArlogError::InvalidInput {
                        field: "allowlist",
                        reason: "program already exists in allowlist (pass `--replace` to overwrite)",
                    });
                }
                *existing = rule.clone();
                Ok(true)
            } else {
                cfg.allowlist.push(rule.clone());
                Ok(false)
            }
        },
        |raw_cfg| try_auto_seal_workspace_policy(&rt.root, raw_cfg),
    )?;

    if let Some(warn) = seal_warn {
        let _ = writeln!(stderr, "{warn}");
    }

    let verb = if replaced { "Updated" } else { "Added" };
    let prefixes_desc = if rule.allowed_arg_prefixes.is_empty() {
        "(any args)".to_owned()
    } else {
        rule.allowed_arg_prefixes.join(", ")
    };
    writeln_checked(
        stdout,
        &format!(
            "{verb} allowlist rule for `{}` (prefixes: {prefixes_desc})",
            rule.program
        ),
    )?;
    Ok(EXIT_OK)
}

fn handle_remove<WOut: Write, WErr: Write>(
    args: AllowlistRemoveArgs,
    rt: &WorkspaceRuntime,
    stdout: &mut WOut,
    stderr: &mut WErr,
) -> Result<u8, ArlogError> {
    rt.ensure_policy_seal_valid()?;
    let program = args.program;
    let (_, (_, seal_warn)) = rt.store.update_config_with_post_hook(
        |prior_raw, cfg| {
            ensure_locked_policy_seal_valid(&rt.root, prior_raw)?;
            let before = cfg.allowlist.len();
            cfg.allowlist.retain(|r| r.program != program);
            if cfg.allowlist.len() == before {
                return Err(ArlogError::InvalidInput {
                    field: "allowlist",
                    reason: "program not found in allowlist",
                });
            }
            Ok(())
        },
        |raw_cfg| try_auto_seal_workspace_policy(&rt.root, raw_cfg),
    )?;

    if let Some(warn) = seal_warn {
        let _ = writeln!(stderr, "{warn}");
    }

    writeln_checked(stdout, &format!("Removed allowlist rule for `{program}`"))?;
    Ok(EXIT_OK)
}

fn ensure_locked_policy_seal_valid(
    workspace_root: &std::path::Path,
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
