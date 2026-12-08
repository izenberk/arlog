use std::io::{self, Write};

use serde_json::json;
use zeroize::Zeroizing;

use crate::core::domain::{
    MAX_ARTIFACT_PATH_BYTES, OrchestrationMode, contains_bidi_char, validate_autonomous_max_tasks,
    validate_max_audit_rounds, validate_model_id,
};
use crate::core::ports::QueryPort;
use crate::error::ArlogError;

use super::EXIT_OK;
use super::args::{
    ModeArgs, ModeCommand, ModeGrantArgs, ModeMcpConfigArgs, ModeRevokeGrantArgs, ModeSetArgs,
};
use super::workspace::WorkspaceRuntime;

pub(crate) fn handle_mode<WOut: Write>(
    args: ModeArgs,
    rt: &WorkspaceRuntime,
    branch_override: Option<&str>,
    stdout: &mut WOut,
) -> Result<u8, ArlogError> {
    match args.command {
        ModeCommand::Show { json } => handle_show(rt, branch_override, json, stdout),
        ModeCommand::Set(set_args) => {
            if branch_override.is_some() {
                return Err(ArlogError::InvalidInput {
                    field: "branch",
                    reason: "`--branch` cannot be specified with `mode set` (config is workspace-wide)",
                });
            }
            handle_set(set_args, rt, stdout)
        }
        ModeCommand::Grant(grant_args) => handle_grant(grant_args, rt, branch_override, stdout),
        ModeCommand::RevokeGrant(revoke_args) => {
            handle_revoke_grant(revoke_args, rt, branch_override, stdout)
        }
        ModeCommand::McpConfig(cfg_args) => {
            handle_mcp_config(cfg_args, branch_override, None, stdout)
        }
    }
}

pub(crate) fn handle_mcp_config<WOut: Write>(
    args: ModeMcpConfigArgs,
    branch_override: Option<&str>,
    tz_flag: Option<&str>,
    stdout: &mut WOut,
) -> Result<u8, ArlogError> {
    if branch_override.is_some() {
        return Err(ArlogError::InvalidInput {
            field: "branch",
            reason: "`--branch` cannot be specified with `mode mcp-config`",
        });
    }
    if tz_flag.is_some() {
        return Err(ArlogError::InvalidInput {
            field: "tz",
            reason: "`--tz` cannot be specified with `mode mcp-config`",
        });
    }
    let binary = args.binary.trim();
    if binary.is_empty()
        || binary.len() > MAX_ARTIFACT_PATH_BYTES
        || binary.chars().any(char::is_control)
        || contains_bidi_char(binary)
    {
        return Err(ArlogError::InvalidInput {
            field: "binary",
            reason: "must be 1..=512 non-whitespace bytes without control or BiDi characters",
        });
    }
    let build_entry =
        |role: &str, default_actor: &str, model: Option<&str>| -> Result<_, ArlogError> {
            let mut argv: Vec<String> = vec![
                "mcp".to_owned(),
                "--role".to_owned(),
                role.to_owned(),
                "--default-actor".to_owned(),
                default_actor.to_owned(),
            ];
            if let Some(m) = model {
                let trimmed = m.trim();
                if contains_bidi_char(trimmed) {
                    return Err(ArlogError::InvalidInput {
                        field: "model_id",
                        reason: "must not contain BiDi control characters",
                    });
                }
                validate_model_id(trimmed)?;
                argv.push("--model-id".to_owned());
                argv.push(trimmed.to_owned());
            }
            Ok(json!({
                "command": binary,
                "args": argv,
            }))
        };

    let payload = json!({
        "mcpServers": {
            "arlog-orchestrator": build_entry("orchestrator", "master-orchestrator", args.orchestrator_model.as_deref())?,
            "arlog-architect": build_entry("architect", "spec-architect", args.architect_model.as_deref())?,
            "arlog-implementer": build_entry("implementer", "spec-implementer", args.implementer_model.as_deref())?,
            "arlog-auditor": build_entry("auditor", "redteam-auditor", args.auditor_model.as_deref())?,
        }
    });
    let rendered =
        serde_json::to_string_pretty(&payload).map_err(|source| ArlogError::Serialization {
            context: "serialize mode mcp-config JSON",
            source,
        })?;
    writeln_checked(stdout, &rendered)?;
    Ok(EXIT_OK)
}

fn handle_show<WOut: Write>(
    rt: &WorkspaceRuntime,
    branch_override: Option<&str>,
    as_json: bool,
    stdout: &mut WOut,
) -> Result<u8, ArlogError> {
    let config = rt.store.load_config()?;
    let policy = config.governance_policy();
    let branch = rt.resolve_branch(branch_override)?;
    let state = rt.query.get_state(&branch)?;

    if as_json {
        let payload = json!({
            "branch": branch,
            "orchestration_mode": policy.mode,
            "max_audit_rounds": policy.max_audit_rounds,
            "autonomous_max_tasks": policy.autonomous_max_tasks,
            "autonomous_grant": state.autonomous_grant,
        });
        let rendered =
            serde_json::to_string_pretty(&payload).map_err(|source| ArlogError::Serialization {
                context: "serialize mode show JSON",
                source,
            })?;
        writeln_checked(stdout, &rendered)?;
        return Ok(EXIT_OK);
    }

    writeln_checked(
        stdout,
        &format!("Orchestration Mode   : {}", policy.mode.as_str()),
    )?;
    writeln_checked(
        stdout,
        &format!("Max Audit Rounds     : {}", policy.max_audit_rounds),
    )?;
    writeln_checked(
        stdout,
        &format!("Autonomous Max Tasks : {}", policy.autonomous_max_tasks),
    )?;
    if let Some(grant) = &state.autonomous_grant {
        let cap = grant.max_tasks.min(policy.autonomous_max_tasks);
        writeln_checked(
            stdout,
            &format!(
                "Active Grant ({branch}): #{} by {} ({}/{} tasks consumed)",
                grant.decision_seq,
                grant.actor,
                grant.consumed_tasks.len(),
                cap
            ),
        )?;
    } else {
        writeln_checked(stdout, &format!("Active Grant ({branch}): (none)"))?;
    }
    Ok(EXIT_OK)
}

fn handle_set<WOut: Write>(
    args: ModeSetArgs,
    rt: &WorkspaceRuntime,
    stdout: &mut WOut,
) -> Result<u8, ArlogError> {
    let target_mode: OrchestrationMode = args.mode.into();
    if let Some(rounds) = args.max_audit_rounds {
        validate_max_audit_rounds(rounds)?;
    }
    if let Some(max_tasks) = args.autonomous_max_tasks {
        validate_autonomous_max_tasks(max_tasks)?;
    }

    let current_cfg = rt.store.load_config()?;
    let next_max_audit_rounds = args
        .max_audit_rounds
        .unwrap_or_else(|| current_cfg.effective_max_audit_rounds());
    let next_autonomous_max_tasks = args
        .autonomous_max_tasks
        .unwrap_or_else(|| current_cfg.effective_autonomous_max_tasks());

    // Record the Tier-2 mode-change anchor on the active branch FIRST (fails closed if halted)
    // before mutating `.arlog/config.json`, ensuring config and ledger stay consistent.
    let branch = rt.resolve_branch(None)?;
    let rationale = args.rationale.unwrap_or_else(|| {
        format!(
            "Orchestration mode set to {} via arlog CLI",
            target_mode.as_str()
        )
    });
    let event = rt.command.record_mode_change(
        &branch,
        &args.actor,
        target_mode,
        next_max_audit_rounds,
        next_autonomous_max_tasks,
        Zeroizing::new(rationale),
    )?;

    let policy = rt.store.update_config(|cfg| {
        cfg.orchestration_mode = target_mode;
        if let Some(rounds) = args.max_audit_rounds {
            cfg.max_audit_rounds = Some(rounds);
        }
        if let Some(max_tasks) = args.autonomous_max_tasks {
            cfg.autonomous_max_tasks = Some(max_tasks);
        }
        Ok(cfg.governance_policy())
    })?;

    writeln_checked(
        stdout,
        &format!(
            "Set orchestration_mode={} (max_audit_rounds={}, autonomous_max_tasks={}, decision seq #{})",
            policy.mode.as_str(),
            policy.max_audit_rounds,
            policy.autonomous_max_tasks,
            event.seq
        ),
    )?;
    Ok(EXIT_OK)
}

fn handle_grant<WOut: Write>(
    args: ModeGrantArgs,
    rt: &WorkspaceRuntime,
    branch_override: Option<&str>,
    stdout: &mut WOut,
) -> Result<u8, ArlogError> {
    validate_autonomous_max_tasks(args.tasks)?;
    let config = rt.store.load_config()?;
    let configured_cap = config.effective_autonomous_max_tasks();
    if args.tasks > configured_cap {
        return Err(ArlogError::InvalidInput {
            field: "tasks",
            reason: "requested grant exceeds configured `autonomous_max_tasks` in .arlog/config.json (raise cap via `arlog mode set ... --autonomous-max-tasks` first)",
        });
    }
    let branch = rt.resolve_branch(branch_override)?;
    let event = rt.command.grant_autonomous_run(
        &branch,
        &args.actor,
        args.tasks,
        Zeroizing::new(args.rationale),
    )?;
    writeln_checked(
        stdout,
        &format!(
            "Granted master_autonomous run on branch `{}` for up to {} task(s) (decision seq #{})",
            event.branch, args.tasks, event.seq
        ),
    )?;
    Ok(EXIT_OK)
}

fn handle_revoke_grant<WOut: Write>(
    args: ModeRevokeGrantArgs,
    rt: &WorkspaceRuntime,
    branch_override: Option<&str>,
    stdout: &mut WOut,
) -> Result<u8, ArlogError> {
    let branch = rt.resolve_branch(branch_override)?;
    let event =
        rt.command
            .revoke_autonomous_run(&branch, &args.actor, Zeroizing::new(args.reason))?;
    writeln_checked(
        stdout,
        &format!(
            "Revoked active autonomous run grant on branch `{}` (decision seq #{})",
            event.branch, event.seq
        ),
    )?;
    Ok(EXIT_OK)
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
