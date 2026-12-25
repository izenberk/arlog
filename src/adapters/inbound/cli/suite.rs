use std::io::{self, Write};
use std::path::Path;

use serde_json::json;

use crate::adapters::outbound::filestore::ARLOG_DIR_NAME;
use crate::adapters::outbound::policy_seal::try_auto_seal_workspace_policy;
use crate::adapters::outbound::projector::sanitize::sanitize_single_line;
use crate::adapters::outbound::{Blake3Hasher, FileStore, SystemClock};
use crate::core::domain::{
    ProofSuiteStep, allowlist_permits_command, command_matches_denied_arg_pattern,
    validate_identifier,
};
use crate::error::ArlogError;

use super::EXIT_OK;
use super::args::{SuiteAddArgs, SuiteArgs, SuiteCommand, SuiteRemoveArgs, SuiteShowArgs};
use super::policy::ensure_locked_policy_seal_valid;
use super::workspace::discover_workspace_root;

pub(crate) fn handle_suite<WOut: Write, WErr: Write>(
    args: SuiteArgs,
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
            reason: "`--branch` cannot be specified with `suite` (suites are workspace-wide)",
        });
    }
    if tz_flag.is_some() {
        return Err(ArlogError::InvalidInput {
            field: "tz",
            reason: "`--tz` cannot be specified with `suite`",
        });
    }

    let root = discover_workspace_root(cwd, workspace_override)?;
    if !root.join(ARLOG_DIR_NAME).join("HEAD").is_file() {
        return Err(ArlogError::NotInitialized);
    }
    let store = FileStore::new(&root, Blake3Hasher, SystemClock::new());

    match args.command {
        SuiteCommand::List { json } => handle_list(&store, json, stdout),
        SuiteCommand::Show(a) => handle_show(&store, a, stdout),
        SuiteCommand::Add(a) => handle_add(&root, &store, a, stdout, stderr),
        SuiteCommand::Remove(a) => handle_remove(&root, &store, a, stdout, stderr),
    }
}

fn handle_list<WOut: Write>(
    store: &FileStore<Blake3Hasher, SystemClock>,
    as_json: bool,
    stdout: &mut WOut,
) -> Result<u8, ArlogError> {
    let cfg = store.load_config()?;
    if as_json {
        let out = json!({
            "required_completion_suite": cfg.required_completion_suite,
            "suites": cfg.proof_suites,
        });
        let rendered =
            serde_json::to_string_pretty(&out).map_err(|source| ArlogError::Serialization {
                context: "serialize suite list json",
                source,
            })?;
        writeln_checked(stdout, &rendered)?;
        return Ok(EXIT_OK);
    }

    if cfg.proof_suites.is_empty() {
        writeln_checked(stdout, "(no proof suites configured)")?;
        return Ok(EXIT_OK);
    }

    for (name, steps) in &cfg.proof_suites {
        let req_tag = if cfg.required_completion_suite.as_deref() == Some(name.as_str()) {
            " [required]"
        } else {
            ""
        };
        let safe_name = sanitize_single_line(name, 256);
        writeln_checked(
            stdout,
            &format!("- {safe_name}{req_tag}: {} step(s)", steps.len()),
        )?;
    }
    Ok(EXIT_OK)
}

fn handle_show<WOut: Write>(
    store: &FileStore<Blake3Hasher, SystemClock>,
    args: SuiteShowArgs,
    stdout: &mut WOut,
) -> Result<u8, ArlogError> {
    validate_suite_name(&args.name)?;
    let cfg = store.load_config()?;
    let steps = cfg
        .proof_suites
        .get(&args.name)
        .ok_or(ArlogError::InvalidInput {
            field: "suite",
            reason: "proof suite not found in .arlog/config.json",
        })?;
    let is_required = cfg.required_completion_suite.as_deref() == Some(args.name.as_str());

    if args.json {
        let out = json!({
            "name": args.name,
            "required": is_required,
            "steps": steps,
        });
        let rendered =
            serde_json::to_string_pretty(&out).map_err(|source| ArlogError::Serialization {
                context: "serialize suite show json",
                source,
            })?;
        writeln_checked(stdout, &rendered)?;
        return Ok(EXIT_OK);
    }

    let req_tag = if is_required { " [required]" } else { "" };
    let safe_name = sanitize_single_line(&args.name, 256);
    writeln_checked(
        stdout,
        &format!("Suite `{safe_name}`{req_tag} ({} step(s)):", steps.len()),
    )?;
    for (idx, step) in steps.iter().enumerate() {
        let raw_cmd = if step.args.is_empty() {
            step.program.clone()
        } else {
            format!("{} {}", step.program, step.args.join(" "))
        };
        let cmd = sanitize_single_line(&raw_cmd, 1_024);
        let timeout = step
            .timeout_secs
            .map(|t| format!(" (timeout: {t}s)"))
            .unwrap_or_default();
        writeln_checked(stdout, &format!("  {}. {cmd}{timeout}", idx + 1))?;
    }
    Ok(EXIT_OK)
}

fn handle_add<WOut: Write, WErr: Write>(
    root: &Path,
    store: &FileStore<Blake3Hasher, SystemClock>,
    args: SuiteAddArgs,
    stdout: &mut WOut,
    stderr: &mut WErr,
) -> Result<u8, ArlogError> {
    validate_suite_name(&args.name)?;
    let Some((program, rest)) = args.cmd.split_first() else {
        return Err(ArlogError::InvalidInput {
            field: "cmd",
            reason: "must supply a program after `--`",
        });
    };
    let step = ProofSuiteStep {
        program: program.clone(),
        args: rest.to_vec(),
        timeout_secs: args.timeout,
    };

    let (step_count, (_, seal_warn)) = store.update_config_with_pre_and_post_hooks(
        |prior_raw| ensure_locked_policy_seal_valid(root, prior_raw),
        |_prior_raw, cfg| {
            let arg_refs: Vec<&str> = step.args.iter().map(String::as_str).collect();
            if !allowlist_permits_command(&cfg.allowlist, &step.program, &arg_refs) {
                return Err(ArlogError::InvalidInput {
                    field: "suite",
                    reason: "step command is not permitted by current allowlist (run `arlog allowlist add` first)",
                });
            }
            if command_matches_denied_arg_pattern(&arg_refs, &cfg.denied_arg_patterns).is_some() {
                return Err(ArlogError::InvalidInput {
                    field: "suite",
                    reason: "step arguments match a configured denied_arg_patterns rule",
                });
            }
            if args.replace {
                cfg.proof_suites
                    .insert(args.name.clone(), vec![step.clone()]);
            } else {
                cfg.proof_suites
                    .entry(args.name.clone())
                    .or_default()
                    .push(step.clone());
            }
            Ok(cfg.proof_suites.get(&args.name).map_or(0, Vec::len))
        },
        |raw_cfg| try_auto_seal_workspace_policy(root, raw_cfg),
    )?;

    if let Some(warn) = seal_warn {
        let _ = writeln!(stderr, "{warn}");
    }

    let action = if args.replace {
        "Replaced"
    } else {
        "Added step to"
    };
    writeln_checked(
        stdout,
        &format!(
            "{action} proof suite `{}` (now {step_count} step(s))",
            args.name
        ),
    )?;
    Ok(EXIT_OK)
}

fn handle_remove<WOut: Write, WErr: Write>(
    root: &Path,
    store: &FileStore<Blake3Hasher, SystemClock>,
    args: SuiteRemoveArgs,
    stdout: &mut WOut,
    stderr: &mut WErr,
) -> Result<u8, ArlogError> {
    validate_suite_name(&args.name)?;
    let (cleared_req, (_, seal_warn)) = store.update_config_with_pre_and_post_hooks(
        |prior_raw| ensure_locked_policy_seal_valid(root, prior_raw),
        |_prior_raw, cfg| {
            if !cfg.proof_suites.contains_key(&args.name) {
                return Err(ArlogError::InvalidInput {
                    field: "suite",
                    reason: "proof suite not found in .arlog/config.json",
                });
            }
            let is_required =
                cfg.required_completion_suite.as_deref() == Some(args.name.as_str());
            if is_required && !args.clear_required {
                return Err(ArlogError::InvalidInput {
                    field: "suite",
                    reason: "cannot remove active required_completion_suite without `--clear-required`",
                });
            }
            cfg.proof_suites.remove(&args.name);
            if is_required {
                cfg.required_completion_suite = None;
            }
            Ok(is_required)
        },
        |raw_cfg| try_auto_seal_workspace_policy(root, raw_cfg),
    )?;

    if let Some(warn) = seal_warn {
        let _ = writeln!(stderr, "{warn}");
    }

    if cleared_req {
        writeln_checked(
            stdout,
            &format!(
                "Removed proof suite `{}` and cleared required_completion_suite",
                args.name
            ),
        )?;
    } else {
        writeln_checked(stdout, &format!("Removed proof suite `{}`", args.name))?;
    }
    Ok(EXIT_OK)
}

fn validate_suite_name(name: &str) -> Result<(), ArlogError> {
    validate_identifier("suite", name)?;
    if name.chars().any(char::is_whitespace) {
        return Err(ArlogError::InvalidInput {
            field: "suite",
            reason: "suite name must not contain whitespace",
        });
    }
    Ok(())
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
