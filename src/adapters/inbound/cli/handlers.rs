use std::io::{self, BufRead, Write};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::thread;
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use crate::adapters::outbound::policy_seal::try_auto_seal_workspace_policy;
use crate::adapters::outbound::{Blake3Hasher, FileStore, MarkdownProofMode, SystemClock};
use crate::core::domain::{
    AuthorityTier, Config, EventDetail, HumanDecisionInput, InitPreset, MAX_TAIL_TYPE_FILTERS,
    PROOF_ENV_SCRUB_RED_HINT, ProofStage, TAIL_FOLLOW_STOP_SLICE_MS, build_preset_config,
    validate_branch_name,
};
use crate::core::ports::{CommandPort, LedgerStore, QueryPort};
use crate::core::services::{
    EventFilter, EventKind, TAIL_CSV_HEADER, format_event_csv_row, parse_proof_stage_filter,
};
use crate::error::ArlogError;

use super::args::{
    ApproveArgs, ClaimArgs, DecideArgs, ForkArgs, GoalArgs, InitArgs, McpArgs, ProveArgs,
    ReplayArgs, ReportArgs, RevokeArgs, SessionArgs, SessionCommand, StatusArgs, TailArgs,
    UnhaltArgs,
};
use super::signals::install_cooperative_shutdown;
use super::workspace::{
    WorkspaceRuntime, discover_workspace_root, prepare_mcp_json_merge, write_mcp_json_atomic,
};
use super::{EXIT_ERROR, EXIT_INTEGRITY, EXIT_OK, EXIT_USAGE, MAX_TAIL_POLL_MS, MIN_TAIL_POLL_MS};

enum WriteStatus {
    Ok,
    BrokenPipe,
}

fn write_out<W: Write>(stdout: &mut W, text: &str) -> Result<WriteStatus, ArlogError> {
    match stdout
        .write_all(text.as_bytes())
        .and_then(|()| stdout.flush())
    {
        Ok(()) => Ok(WriteStatus::Ok),
        Err(err) if err.kind() == io::ErrorKind::BrokenPipe => Ok(WriteStatus::BrokenPipe),
        Err(source) => Err(ArlogError::Io {
            context: "write stdout",
            source,
        }),
    }
}

fn writeln_out<W: Write>(stdout: &mut W, line: &str) -> Result<WriteStatus, ArlogError> {
    let mut buf = String::with_capacity(line.len().saturating_add(1));
    buf.push_str(line);
    buf.push('\n');
    write_out(stdout, &buf)
}

pub(crate) fn handle_init<WOut: Write, WErr: Write>(
    args: InitArgs,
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
            reason: "`--branch` cannot be specified with `init`",
        });
    }
    if tz_flag.is_some() {
        return Err(ArlogError::InvalidInput {
            field: "tz",
            reason: "`--tz` cannot be specified with `init`",
        });
    }

    let target_root = workspace_override.unwrap_or(cwd);
    if target_root
        .join(crate::adapters::outbound::filestore::ARLOG_DIR_NAME)
        .join("HEAD")
        .is_file()
    {
        return Err(ArlogError::AlreadyInitialized);
    }

    // Pre-validate .mcp.json merge BEFORE initializing .arlog/ so malformed .mcp.json
    // fails closed without leaving a half-bootstrapped workspace.
    let prepared_mcp = if args.no_mcp_json {
        None
    } else {
        Some(prepare_mcp_json_merge(target_root, &args.mcp_bin)?)
    };

    let initial_config = match args.preset {
        Some(preset_arg) => build_preset_config(InitPreset::from(preset_arg)),
        None => Config::default(),
    };

    let clock = Arc::new(SystemClock::new());
    let hasher = Arc::new(Blake3Hasher);
    let store = FileStore::new(target_root, hasher, clock);
    if let (_, Some(warn)) = store.init_with_config_and_post_hook(&initial_config, |raw_cfg| {
        try_auto_seal_workspace_policy(target_root, raw_cfg)
    })? {
        let _ = writeln!(stderr, "{warn}");
    }

    let mcp_note = if let Some(doc) = prepared_mcp {
        let mcp_path = write_mcp_json_atomic(target_root, &doc)?;
        format!(" and updated {}", mcp_path.display())
    } else {
        String::new()
    };

    let (session_id, default_branch) = store.active_session_and_branch()?;
    let preset_note = match args.preset {
        Some(p) => format!(", preset: {}", InitPreset::from(p).as_str()),
        None => String::new(),
    };
    let msg = format!(
        "Initialized arlog workspace at {} (session: {session_id}, branch: {default_branch}{preset_note}){mcp_note}",
        store.arlog_dir().display()
    );
    let _ = writeln_out(stdout, &msg)?;

    if args.preset.is_none()
        && let Some(hint) = detect_manifest_allowlist_hint(target_root)
    {
        let _ = writeln_out(stdout, &hint)?;
    }

    Ok(EXIT_OK)
}

fn detect_manifest_allowlist_hint(root: &Path) -> Option<String> {
    const MANIFESTS: &[(&str, &str, &str)] = &[
        (
            "Cargo.toml",
            "rust",
            "arlog allowlist add cargo --prefix fmt --prefix clippy --prefix test --prefix check",
        ),
        (
            "pnpm-lock.yaml",
            "pnpm",
            "arlog allowlist add pnpm --prefix test --prefix run --prefix exec",
        ),
        (
            "yarn.lock",
            "yarn",
            "arlog allowlist add yarn --prefix test --prefix run",
        ),
        (
            "bun.lock",
            "bun",
            "arlog allowlist add bun --prefix test --prefix run",
        ),
        (
            "bun.lockb",
            "bun",
            "arlog allowlist add bun --prefix test --prefix run",
        ),
        (
            "uv.lock",
            "python-uv",
            "arlog allowlist add uv --prefix \"run pytest\" --prefix \"run ruff\" --prefix \"run mypy\"",
        ),
        (
            "package.json",
            "node",
            "arlog allowlist add npm --prefix test --prefix run",
        ),
        (
            "go.mod",
            "go",
            "arlog allowlist add go --prefix test --prefix vet --prefix build",
        ),
        (
            "pyproject.toml",
            "python",
            "arlog allowlist add pytest --prefix -q --prefix -k --prefix tests",
        ),
    ];
    for (manifest, preset_name, cmd_hint) in MANIFESTS {
        if root.join(manifest).is_file() {
            return Some(format!(
                "Hint: detected {manifest} (allowlist is deny-by-default). Configure verification via `{cmd_hint}` (or initialize fresh workspaces with `--preset {preset_name}`)."
            ));
        }
    }
    None
}

pub(crate) fn handle_session<WOut: Write>(
    args: SessionArgs,
    rt: &WorkspaceRuntime,
    branch_override: Option<&str>,
    stdout: &mut WOut,
) -> Result<u8, ArlogError> {
    match args.command {
        SessionCommand::New(new_args) => {
            let source_branch = rt.resolve_branch(branch_override)?;
            let res = rt.store.rollover_session_with_signer(
                &source_branch,
                new_args.carry_open,
                &new_args.actor,
                rt.signer(),
            )?;
            let summary = if new_args.carry_open {
                format!(
                    "Started new session `{}` (parent: `{}`, source branch: `{}`; carried goal={}, tasks={}, gates={}, decisions={}, events={})",
                    res.new_session_id,
                    res.parent_session,
                    res.source_branch,
                    res.carried_goal,
                    res.carried_tasks,
                    res.carried_gates,
                    res.carried_decisions,
                    res.events_written
                )
            } else {
                format!(
                    "Started new session `{}` (parent: `{}`, branch: `main`)",
                    res.new_session_id, res.parent_session
                )
            };
            let _ = writeln_out(stdout, &summary)?;
            Ok(EXIT_OK)
        }
        SessionCommand::List(list_args) => {
            super::sessions::handle_session_list(list_args, rt, branch_override, stdout)
        }
        SessionCommand::Archive(archive_args) => {
            super::sessions::handle_session_archive(archive_args, rt, branch_override, stdout)
        }
        SessionCommand::Prune(prune_args) => {
            super::sessions::handle_session_prune(prune_args, rt, branch_override, stdout)
        }
    }
}

pub(crate) fn handle_goal<WOut: Write>(
    args: GoalArgs,
    rt: &WorkspaceRuntime,
    branch_override: Option<&str>,
    stdout: &mut WOut,
) -> Result<u8, ArlogError> {
    let branch = rt.resolve_branch(branch_override)?;
    if args.clear {
        let event = rt.command.clear_goal(&branch)?;
        let line = format!(
            "Cleared goal on branch `{}` (seq #{})",
            event.branch, event.seq
        );
        let _ = writeln_out(stdout, &line)?;
        return Ok(EXIT_OK);
    }
    let Some(text) = args.text else {
        return Err(ArlogError::InvalidInput {
            field: "goal",
            reason: "must provide goal text or `--clear`",
        });
    };
    let event = rt.command.set_goal(&branch, Zeroizing::new(text))?;
    let line = format!(
        "Recorded goal on branch `{}` (seq #{})",
        event.branch, event.seq
    );
    let _ = writeln_out(stdout, &line)?;
    Ok(EXIT_OK)
}

pub(crate) fn handle_prove<WOut: Write, WErr: Write>(
    args: ProveArgs,
    rt: &WorkspaceRuntime,
    branch_override: Option<&str>,
    stdout: &mut WOut,
    stderr: &mut WErr,
) -> Result<u8, ArlogError> {
    rt.ensure_policy_seal_valid()?;
    let branch = rt.resolve_branch(branch_override)?;

    if let Some(suite_name) = args.suite.as_deref() {
        let steps = rt.proof_suite(suite_name)?;
        let result = rt.command.run_proof_suite(&branch, &args.task, steps)?;
        for event in &result.events {
            let line = rt.projector.format_event_line(event);
            let _ = writeln_out(stdout, &line)?;
        }
        let seq_list: Vec<String> = result
            .events
            .iter()
            .map(|e| format!("#{}", e.seq))
            .collect();
        let summary = if result.passed {
            format!(
                "Suite `{suite_name}` PASSED ({}/{} steps, seqs: {})",
                result.events.len(),
                result.total_steps,
                seq_list.join(", ")
            )
        } else {
            format!(
                "Suite `{suite_name}` FAILED at step {}/{} (seqs: {})",
                result.failed_step.unwrap_or(result.events.len()),
                result.total_steps,
                seq_list.join(", ")
            )
        };
        let _ = writeln_out(stdout, &summary)?;
        if !result.passed
            && result.events.iter().any(|ev| {
                matches!(
                    &ev.detail,
                    EventDetail::Proof {
                        stage: ProofStage::Red,
                        env_scrubbed: Some(true),
                        ..
                    }
                )
            })
        {
            let _ = writeln!(stderr, "hint: {PROOF_ENV_SCRUB_RED_HINT}");
        }
        return if result.passed || args.allow_red {
            Ok(EXIT_OK)
        } else {
            Ok(EXIT_INTEGRITY)
        };
    }

    let Some((program, rest)) = args.cmd.split_first() else {
        return Err(ArlogError::InvalidInput {
            field: "cmd",
            reason: "must specify a command after `--`",
        });
    };
    let arg_refs: Vec<&str> = rest.iter().map(String::as_str).collect();
    let event = rt
        .command
        .run_proof(&branch, &args.task, program, &arg_refs)?;

    let line = rt.projector.format_event_line(&event);
    let _ = writeln_out(stdout, &line)?;

    match &event.detail {
        EventDetail::Proof {
            stage: ProofStage::Green,
            ..
        } => Ok(EXIT_OK),
        EventDetail::Proof {
            stage: ProofStage::Red,
            env_scrubbed,
            ..
        } => {
            if *env_scrubbed == Some(true) {
                let _ = writeln!(stderr, "hint: {PROOF_ENV_SCRUB_RED_HINT}");
            }
            if args.allow_red {
                Ok(EXIT_OK)
            } else {
                Ok(EXIT_INTEGRITY)
            }
        }
        _ => Ok(EXIT_OK),
    }
}

fn render_markdown_report(
    rt: &WorkspaceRuntime,
    branch: &str,
    mode: MarkdownProofMode,
) -> Result<String, ArlogError> {
    validate_branch_name(branch)?;
    let state = rt.query.get_state(branch)?;
    let events = if state.halted {
        Vec::new()
    } else {
        rt.store.read_all(branch)?
    };
    Ok(rt.projector.to_markdown_with_mode(&state, &events, mode))
}

pub(crate) fn handle_report<WOut: Write>(
    args: ReportArgs,
    rt: &WorkspaceRuntime,
    branch_override: Option<&str>,
    stdout: &mut WOut,
) -> Result<u8, ArlogError> {
    let branch = rt.resolve_branch(branch_override)?;
    let mode = if args.summary {
        MarkdownProofMode::Omit
    } else if args.expand_proofs {
        MarkdownProofMode::Inline
    } else {
        MarkdownProofMode::FoldGreen
    };
    let markdown = render_markdown_report(rt, &branch, mode)?;

    if args.write {
        let path = rt.store.write_session_markdown(&branch, &markdown)?;
        if args.stdout {
            let _ = write_out(stdout, &markdown)?;
        } else {
            let _ = writeln_out(stdout, &format!("Wrote {}", path.display()))?;
        }
        return Ok(EXIT_OK);
    }

    let _ = write_out(stdout, &markdown)?;
    Ok(EXIT_OK)
}

pub(crate) fn handle_claim<WOut: Write>(
    args: ClaimArgs,
    rt: &WorkspaceRuntime,
    branch_override: Option<&str>,
    stdout: &mut WOut,
) -> Result<u8, ArlogError> {
    let branch = rt.resolve_branch(branch_override)?;
    let action = if args.release {
        crate::core::domain::TaskClaimAction::Release
    } else if args.reclaim {
        let reason = args.reason.ok_or(ArlogError::InvalidInput {
            field: "reason",
            reason: "`--reclaim` requires `--reason <TEXT>`",
        })?;
        crate::core::domain::TaskClaimAction::Reclaim { reason }
    } else {
        crate::core::domain::TaskClaimAction::Claim
    };
    let event = rt.command.manage_task_claim(
        &branch,
        &args.actor,
        AuthorityTier::HumanCli,
        &args.task,
        action,
    )?;
    let line = rt.projector.format_event_line(&event);
    let _ = writeln_out(stdout, &line)?;
    Ok(EXIT_OK)
}

pub(crate) fn handle_status<WOut: Write>(
    args: StatusArgs,
    rt: &WorkspaceRuntime,
    branch_override: Option<&str>,
    stdout: &mut WOut,
) -> Result<u8, ArlogError> {
    let branch = rt.resolve_branch(branch_override)?;
    validate_branch_name(&branch)?;

    if args.max_bytes.is_some() && args.task.is_none() {
        return Err(ArlogError::InvalidInput {
            field: "max_bytes",
            reason: "`--max-bytes` requires `--task <TASK>`",
        });
    }

    if args.write_session_md {
        let markdown = render_markdown_report(rt, &branch, MarkdownProofMode::FoldGreen)?;
        let path = rt.store.write_session_markdown(&branch, &markdown)?;
        if args.markdown {
            let _ = write_out(stdout, &markdown)?;
            return Ok(EXIT_OK);
        }
        if !args.handoff && !args.json && args.task.is_none() {
            let _ = writeln_out(stdout, &format!("Wrote {}", path.display()))?;
            return Ok(EXIT_OK);
        }
    }

    if let Some(task) = args.task.as_deref() {
        if args.json {
            let packet = rt.query.get_task_context(&branch, task)?;
            let json_str = serde_json::to_string_pretty(&packet).map_err(|source| {
                ArlogError::Serialization {
                    context: "serialize task context packet JSON",
                    source,
                }
            })?;
            let _ = writeln_out(stdout, &json_str)?;
            return Ok(EXIT_OK);
        }
        let max_bytes = args
            .max_bytes
            .unwrap_or(crate::core::domain::DEFAULT_TASK_HANDOFF_BYTES);
        let handoff = rt.query.get_task_handoff(&branch, task, max_bytes)?;
        let _ = write_out(stdout, &handoff)?;
        return Ok(EXIT_OK);
    }

    if args.handoff {
        let handoff = rt.query.get_handoff(&branch, args.tail)?;
        let _ = write_out(stdout, &handoff)?;
        return Ok(EXIT_OK);
    }

    if args.markdown {
        let md = render_markdown_report(rt, &branch, MarkdownProofMode::FoldGreen)?;
        let _ = write_out(stdout, &md)?;
        return Ok(EXIT_OK);
    }

    let state = rt.query.get_state(&branch)?;
    if args.json {
        let json_str =
            serde_json::to_string_pretty(&state).map_err(|source| ArlogError::Serialization {
                context: "serialize status state JSON",
                source,
            })?;
        let _ = writeln_out(stdout, &json_str)?;
        return Ok(EXIT_OK);
    }

    let mut dashboard = rt.projector.to_dashboard_with_options(&state, args.all);
    if !state.halted
        && rt.store.pinned_session().is_none()
        && let Ok(Some(md_seq)) = rt.store.session_markdown_last_seq(&branch)
        && md_seq < state.last_seq
    {
        use std::fmt::Write as _;
        let _ = writeln!(
            dashboard,
            "\n[Report Notice]\n  session.md is stale (at seq #{md_seq}, ledger at #{}); run 'arlog report --write' to refresh",
            state.last_seq
        );
    }
    let _ = write_out(stdout, &dashboard)?;
    Ok(EXIT_OK)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TailFormat {
    Text,
    Json,
    Csv,
}

fn build_tail_filter(args: &TailArgs) -> Result<EventFilter, ArlogError> {
    let mut types = Vec::new();
    for raw in &args.event_types {
        let kind = EventKind::from_str_name(raw)?;
        if !types.contains(&kind) {
            types.push(kind);
        }
        if types.len() > MAX_TAIL_TYPE_FILTERS {
            return Err(ArlogError::InvalidInput {
                field: "type",
                reason: "exceeds maximum of 9 event type filters",
            });
        }
    }
    let stage = match args.stage.as_deref() {
        Some(raw) => Some(parse_proof_stage_filter(raw)?),
        None => None,
    };
    let filter = EventFilter {
        types,
        task: args.task.clone(),
        actor: args.actor.clone(),
        stage,
    };
    filter.validate()?;
    Ok(filter)
}

pub(crate) fn handle_tail<WOut: Write, WErr: Write>(
    args: TailArgs,
    rt: &WorkspaceRuntime,
    branch_override: Option<&str>,
    stdout: &mut WOut,
    stderr: &mut WErr,
) -> Result<u8, ArlogError> {
    if !(MIN_TAIL_POLL_MS..=MAX_TAIL_POLL_MS).contains(&args.poll_ms) {
        return Err(ArlogError::InvalidInput {
            field: "poll_ms",
            reason: "must be between 50 and 5000 milliseconds",
        });
    }
    let filter = build_tail_filter(&args)?;
    let format = if args.json {
        TailFormat::Json
    } else if args.csv {
        TailFormat::Csv
    } else {
        TailFormat::Text
    };
    let branch = rt.resolve_branch(branch_override)?;
    let shutdown = if args.follow {
        Some(install_cooperative_shutdown()?)
    } else {
        None
    };
    let (initial, scanned_tip_seq) =
        rt.query
            .get_filtered_events_with_tip(&branch, &filter, args.limit, args.since_seq)?;

    if format == TailFormat::Csv
        && matches!(
            writeln_out(stdout, TAIL_CSV_HEADER)?,
            WriteStatus::BrokenPipe
        )
    {
        return Ok(EXIT_OK);
    }

    let mut last_seen_seq = args.since_seq.unwrap_or(0).max(scanned_tip_seq);
    for event in &initial {
        last_seen_seq = last_seen_seq.max(event.seq);
        if matches!(
            emit_tail_event(stdout, &rt.projector, event, format)?,
            WriteStatus::BrokenPipe
        ) {
            return Ok(EXIT_OK);
        }
    }

    let Some(shutdown) = shutdown else {
        return Ok(EXIT_OK);
    };

    let stop = shutdown.stop_flag();
    let sleep_dur = Duration::from_millis(args.poll_ms);
    let slice = Duration::from_millis(TAIL_FOLLOW_STOP_SLICE_MS);
    while !stop.load(Ordering::Acquire) {
        // Never hold any workspace file lock while sleeping; wake promptly on stop signal.
        let deadline = Instant::now().checked_add(sleep_dur);
        while !stop.load(Ordering::Acquire) {
            let Some(dl) = deadline else {
                thread::sleep(sleep_dur.min(slice));
                break;
            };
            let now = Instant::now();
            if now >= dl {
                break;
            }
            thread::sleep(dl.saturating_duration_since(now).min(slice));
        }
        if stop.load(Ordering::Acquire) {
            break;
        }
        let next_batch = rt
            .query
            .get_recent_events(&branch, 1_000, Some(last_seen_seq))?;
        for event in &next_batch {
            last_seen_seq = last_seen_seq.max(event.seq);
            if !filter.matches(event) {
                continue;
            }
            if matches!(
                emit_tail_event(stdout, &rt.projector, event, format)?,
                WriteStatus::BrokenPipe
            ) {
                return Ok(EXIT_OK);
            }
        }
    }
    if stop.load(Ordering::Acquire) {
        let _ = writeln!(
            stderr,
            "arlog: received termination signal; shutting down gracefully"
        );
        let _ = stderr.flush();
    }
    Ok(EXIT_OK)
}

fn emit_tail_event<W: Write>(
    stdout: &mut W,
    projector: &crate::adapters::outbound::TextProjector,
    event: &crate::core::domain::Event,
    format: TailFormat,
) -> Result<WriteStatus, ArlogError> {
    match format {
        TailFormat::Json => {
            let line =
                serde_json::to_string(event).map_err(|source| ArlogError::Serialization {
                    context: "serialize tail event JSON",
                    source,
                })?;
            writeln_out(stdout, &line)
        }
        TailFormat::Csv => {
            let ts = projector.format_timestamp(&event.ts);
            let line = format_event_csv_row(event, &ts);
            writeln_out(stdout, &line)
        }
        TailFormat::Text => {
            let line = projector.format_event_line(event);
            writeln_out(stdout, &line)
        }
    }
}

pub(crate) fn handle_verify<WOut: Write>(
    rt: &WorkspaceRuntime,
    branch_override: Option<&str>,
    stdout: &mut WOut,
) -> Result<u8, ArlogError> {
    let branch = rt.resolve_branch(branch_override)?;
    let verified_tip = rt.query.verify_chain(&branch)?;
    let registry = rt.store.load_machine_registry()?;
    let att = rt.query.verify_attestations(
        &branch,
        registry.as_ref(),
        &crate::adapters::outbound::Ed25519SignatureVerifier,
    )?;
    let msg = if att.verified_signed > 0 {
        format!(
            "VERIFIED branch `{branch}` (events: {verified_tip}, signed: {}, legacy: {})",
            att.verified_signed, att.unsigned_legacy
        )
    } else {
        format!("VERIFIED branch `{branch}` (events: {verified_tip})")
    };
    let _ = writeln_out(stdout, &msg)?;
    Ok(EXIT_OK)
}

pub(crate) fn handle_replay<WOut: Write>(
    args: ReplayArgs,
    rt: &WorkspaceRuntime,
    branch_override: Option<&str>,
    stdout: &mut WOut,
) -> Result<u8, ArlogError> {
    let branch = rt.resolve_branch(branch_override)?;
    let state = rt.query.replay_at(&branch, args.at)?;
    if args.json {
        let json_str =
            serde_json::to_string_pretty(&state).map_err(|source| ArlogError::Serialization {
                context: "serialize replayed state JSON",
                source,
            })?;
        let _ = writeln_out(stdout, &json_str)?;
    } else {
        let dash = rt.projector.to_dashboard_with_options(&state, false);
        let _ = write_out(stdout, &dash)?;
    }
    Ok(EXIT_OK)
}

pub(crate) fn handle_fork<WOut: Write>(
    args: ForkArgs,
    rt: &WorkspaceRuntime,
    branch_override: Option<&str>,
    stdout: &mut WOut,
) -> Result<u8, ArlogError> {
    let source_branch = rt.resolve_branch(branch_override)?;
    let meta = rt
        .command
        .fork_branch(&source_branch, args.at, &args.name)?;
    let msg = format!(
        "Forked branch `{}` from `{}`@#{} (anchor: {})",
        meta.branch,
        source_branch,
        args.at,
        meta.anchor_hash.get(..12).unwrap_or(&meta.anchor_hash)
    );
    let _ = writeln_out(stdout, &msg)?;
    Ok(EXIT_OK)
}

pub(crate) fn handle_decide<WOut: Write>(
    args: DecideArgs,
    rt: &WorkspaceRuntime,
    branch_override: Option<&str>,
    stdout: &mut WOut,
) -> Result<u8, ArlogError> {
    let branch = rt.resolve_branch(branch_override)?;
    let input = HumanDecisionInput {
        request_id: args.req,
        task: args.task,
        decision: Zeroizing::new(args.decision),
        rationale: Zeroizing::new(args.rationale),
        authority_tier: AuthorityTier::HumanCli,
        supersedes_seq: None,
        is_proof_waiver: args.waive_proof,
        waiver_kind: args.waiver_kind.and_then(|k| k.into_domain()),
    };
    let event = rt
        .command
        .record_human_decision(&branch, &args.actor, input)?;
    let msg = format!(
        "Recorded Tier 2 HumanCli decision on branch `{}` (seq #{})",
        event.branch, event.seq
    );
    let _ = writeln_out(stdout, &msg)?;
    Ok(EXIT_OK)
}

pub(crate) fn handle_approve<WOut: Write, WErr: Write>(
    args: ApproveArgs,
    rt: &WorkspaceRuntime,
    branch_override: Option<&str>,
    stdout: &mut WOut,
    stderr: &mut WErr,
) -> Result<u8, ArlogError> {
    let branch = rt.resolve_branch(branch_override)?;
    let (req_id, task_opt) = match (args.req, args.task) {
        (Some(req_id), Some(task_name)) => (req_id, Some(task_name)),
        (Some(req_id), None) => {
            let inferred_task = rt
                .query
                .get_state(&branch)
                .ok()
                .and_then(|s| s.pending_gates.get(&req_id).map(|g| g.task.clone()));
            (req_id, inferred_task)
        }
        (None, Some(task_name)) => {
            let state = rt.query.get_state(&branch)?;
            let mut matching: Vec<&str> = state
                .pending_gates
                .values()
                .filter(|g| g.blocking && g.task == task_name)
                .map(|g| g.request_id.as_str())
                .collect();
            matching.sort_unstable();
            match matching.as_slice() {
                [] => {
                    let _ = writeln!(
                        stderr,
                        "error: no pending blocking human gate found for task `{task_name}`"
                    );
                    return Ok(EXIT_USAGE);
                }
                [single] => ((*single).to_owned(), Some(task_name)),
                many => {
                    let _ = writeln!(
                        stderr,
                        "error: multiple blocking human gates match task `{task_name}` ({}); re-run with `--req <REQUEST_ID>`",
                        many.join(", ")
                    );
                    return Ok(EXIT_USAGE);
                }
            }
        }
        (None, None) => {
            let _ = writeln!(
                stderr,
                "error: `approve` requires either `--req <REQUEST_ID>` or `--task <TASK>`"
            );
            return Ok(EXIT_USAGE);
        }
    };

    let input = HumanDecisionInput {
        request_id: Some(req_id.clone()),
        task: task_opt,
        decision: Zeroizing::new("APPROVED".to_owned()),
        rationale: Zeroizing::new(args.rationale),
        authority_tier: AuthorityTier::HumanCli,
        supersedes_seq: None,
        is_proof_waiver: false,
        waiver_kind: None,
    };
    let event = rt
        .command
        .record_human_decision(&branch, &args.actor, input)?;
    let msg = format!(
        "Approved gate `{req_id}` on branch `{}` (seq #{})",
        event.branch, event.seq
    );
    let _ = writeln_out(stdout, &msg)?;
    Ok(EXIT_OK)
}

pub(crate) fn handle_revoke<WOut: Write>(
    args: RevokeArgs,
    rt: &WorkspaceRuntime,
    branch_override: Option<&str>,
    stdout: &mut WOut,
) -> Result<u8, ArlogError> {
    let branch = rt.resolve_branch(branch_override)?;
    let input = HumanDecisionInput {
        request_id: None,
        task: None,
        decision: Zeroizing::new(format!("REVOKED #{}", args.seq)),
        rationale: Zeroizing::new(args.reason),
        authority_tier: AuthorityTier::HumanCli,
        supersedes_seq: Some(args.seq),
        is_proof_waiver: false,
        waiver_kind: None,
    };
    let event = rt
        .command
        .record_human_decision(&branch, &args.actor, input)?;
    let msg = format!(
        "Revoked decision #{} on branch `{}` (superseded by seq #{})",
        args.seq, event.branch, event.seq
    );
    let _ = writeln_out(stdout, &msg)?;
    Ok(EXIT_OK)
}

pub(crate) fn handle_unhalt<WOut: Write>(
    args: UnhaltArgs,
    rt: &WorkspaceRuntime,
    branch_override: Option<&str>,
    stdout: &mut WOut,
) -> Result<u8, ArlogError> {
    let branch = rt.resolve_branch(branch_override)?;
    let event = rt
        .command
        .unhalt_branch(&branch, &args.actor, Zeroizing::new(args.reason))?;
    let msg = format!(
        "Unhalted branch `{}` after verifying full hash chain (audit seq #{})",
        event.branch, event.seq
    );
    let _ = writeln_out(stdout, &msg)?;
    Ok(EXIT_OK)
}

pub(crate) struct McpLaunchContext<'a> {
    pub cwd: &'a Path,
    pub workspace_override: Option<&'a Path>,
    pub branch_override: Option<&'a str>,
    pub tz_override: Option<i32>,
}

pub(crate) fn handle_mcp<RIn: BufRead, WOut: Write, WErr: Write>(
    args: McpArgs,
    ctx: McpLaunchContext<'_>,
    stdin: RIn,
    stdout: &mut WOut,
    stderr: &mut WErr,
) -> u8 {
    // MCP stdout purity: NEVER write diagnostics to stdout in `arlog mcp`.
    if args.read_only && (args.default_actor.is_some() || args.model_id.is_some()) {
        let _ = writeln!(
            stderr,
            "error: `--read-only` cannot be combined with `--default-actor` or `--model-id`"
        );
        return EXIT_USAGE;
    }

    let (default_actor, default_model_id) = if args.read_only {
        (None, None)
    } else {
        let actor = match args.default_actor {
            Some(flag_val) => Some(flag_val),
            None => match std::env::var("ARLOG_ACTOR") {
                Ok(val) => Some(val),
                Err(std::env::VarError::NotPresent) => None,
                Err(std::env::VarError::NotUnicode(_)) => {
                    let _ = writeln!(stderr, "error: invalid ARLOG_ACTOR: must be valid UTF-8");
                    return EXIT_USAGE;
                }
            },
        };
        let model = match args.model_id {
            Some(flag_val) => Some(flag_val),
            None => match std::env::var("ARLOG_MODEL_ID") {
                Ok(val) => Some(val),
                Err(std::env::VarError::NotPresent) => None,
                Err(std::env::VarError::NotUnicode(_)) => {
                    let _ = writeln!(stderr, "error: invalid ARLOG_MODEL_ID: must be valid UTF-8");
                    return EXIT_USAGE;
                }
            },
        };
        (actor, model)
    };

    let root = match discover_workspace_root(ctx.cwd, ctx.workspace_override) {
        Ok(root) => root,
        Err(err) => {
            let _ = writeln!(stderr, "error: {err}");
            return EXIT_ERROR;
        }
    };
    crate::adapters::inbound::mcp::serve_mcp_with_config(
        root,
        ctx.branch_override,
        crate::adapters::inbound::mcp::McpServerConfig {
            tz_override: ctx.tz_override,
            default_actor,
            default_model_id,
            read_only: args.read_only,
        },
        stdin,
        stdout,
        stderr,
    )
}

pub(crate) fn open_runtime_with_session(
    cwd: &Path,
    workspace_override: Option<&Path>,
    tz_override: Option<i32>,
    session_override: Option<&str>,
) -> Result<WorkspaceRuntime, ArlogError> {
    let root = discover_workspace_root(cwd, workspace_override)?;
    WorkspaceRuntime::open_with_options(root, tz_override, session_override)
}
