use std::fmt::Write as _;
use std::io::{self, Write};

use serde::Serialize;

use crate::adapters::outbound::projector::sanitize::sanitize_single_line;
use crate::core::domain::{
    BranchSummary, MAX_CORRUPT_REASON_BYTES, MAX_SYNC_SESSIONS, SessionHealth, SessionLifecycleOp,
    SessionLocation, SessionSelector, SessionSummary,
};
use crate::error::ArlogError;

use super::EXIT_OK;
use super::args::{
    BranchArgs, BranchCommand, BranchListArgs, SessionArchiveArgs, SessionListArgs,
    SessionPruneArgs,
};
use super::workspace::WorkspaceRuntime;

#[derive(Debug, Serialize)]
struct SessionListJson<'a> {
    head_session: &'a str,
    live_count: usize,
    max_sync_sessions: usize,
    sessions: &'a [SessionSummary],
}

#[derive(Debug, Serialize)]
struct BranchListJson<'a> {
    session_id: &'a str,
    location: SessionLocation,
    default_branch: &'a str,
    branches: &'a [BranchSummary],
}

#[derive(Debug, Serialize)]
struct SessionLifecycleJson<'a> {
    operation: &'static str,
    target_location: SessionLocation,
    dry_run: bool,
    count: usize,
    skipped_active: bool,
    sessions: &'a [SessionSummary],
}

pub(crate) fn handle_branch<WOut: Write>(
    args: BranchArgs,
    rt: &WorkspaceRuntime,
    branch_override: Option<&str>,
    stdout: &mut WOut,
) -> Result<u8, ArlogError> {
    if branch_override.is_some() {
        return Err(ArlogError::InvalidInput {
            field: "branch",
            reason: "`--branch` cannot be specified with `branch list`",
        });
    }
    match args.command {
        BranchCommand::List(list_args) => handle_branch_list(list_args, rt, stdout),
    }
}

fn handle_branch_list<WOut: Write>(
    args: BranchListArgs,
    rt: &WorkspaceRuntime,
    stdout: &mut WOut,
) -> Result<u8, ArlogError> {
    let (session_id, location, default_branch, branches) = rt.store.list_session_branches()?;
    let output = if args.json {
        let payload = BranchListJson {
            session_id: &session_id,
            location,
            default_branch: &default_branch,
            branches: &branches,
        };
        let mut s =
            serde_json::to_string_pretty(&payload).map_err(|source| ArlogError::Serialization {
                context: "serialize branch list JSON",
                source,
            })?;
        s.push('\n');
        s
    } else {
        render_branch_list_text(&session_id, location, &default_branch, &branches)
    };
    write_stdout(stdout, &output)
}

pub(crate) fn handle_session_list<WOut: Write>(
    args: SessionListArgs,
    rt: &WorkspaceRuntime,
    branch_override: Option<&str>,
    stdout: &mut WOut,
) -> Result<u8, ArlogError> {
    if branch_override.is_some() {
        return Err(ArlogError::InvalidInput {
            field: "branch",
            reason: "`--branch` cannot be specified with `session list`",
        });
    }
    let include_live = !args.archived;
    let include_archived = args.archived || args.all;
    let (head_session, live_count, sessions) =
        rt.store.list_sessions(include_live, include_archived)?;

    let output = if args.json {
        let payload = SessionListJson {
            head_session: &head_session,
            live_count,
            max_sync_sessions: MAX_SYNC_SESSIONS,
            sessions: &sessions,
        };
        let mut s =
            serde_json::to_string_pretty(&payload).map_err(|source| ArlogError::Serialization {
                context: "serialize session list JSON",
                source,
            })?;
        s.push('\n');
        s
    } else {
        render_session_list_text(
            &head_session,
            live_count,
            &sessions,
            include_live,
            include_archived,
        )
    };
    write_stdout(stdout, &output)
}

pub(crate) fn handle_session_archive<WOut: Write>(
    args: SessionArchiveArgs,
    rt: &WorkspaceRuntime,
    branch_override: Option<&str>,
    stdout: &mut WOut,
) -> Result<u8, ArlogError> {
    if branch_override.is_some() {
        return Err(ArlogError::InvalidInput {
            field: "branch",
            reason: "`--branch` cannot be specified with `session archive`",
        });
    }
    let selector = build_selector(args.ids, args.keep_last, args.before)?;
    let plan = rt.store.execute_session_lifecycle(
        SessionLifecycleOp::Archive,
        &selector,
        args.force,
        args.dry_run,
    )?;

    emit_lifecycle_output(&plan, args.dry_run, args.json, stdout)
}

pub(crate) fn handle_session_prune<WOut: Write>(
    args: SessionPruneArgs,
    rt: &WorkspaceRuntime,
    branch_override: Option<&str>,
    stdout: &mut WOut,
) -> Result<u8, ArlogError> {
    if branch_override.is_some() {
        return Err(ArlogError::InvalidInput {
            field: "branch",
            reason: "`--branch` cannot be specified with `session prune`",
        });
    }
    let selector = build_selector(args.ids, args.keep_last, args.before)?;
    let op = if args.archived {
        SessionLifecycleOp::PruneArchived
    } else {
        SessionLifecycleOp::PruneLive
    };
    let plan = rt
        .store
        .execute_session_lifecycle(op, &selector, args.force, args.dry_run)?;

    emit_lifecycle_output(&plan, args.dry_run, args.json, stdout)
}

fn build_selector(
    ids: Vec<String>,
    keep_last: Option<usize>,
    before: Option<String>,
) -> Result<SessionSelector, ArlogError> {
    match (ids.is_empty(), keep_last, before) {
        (false, None, None) => Ok(SessionSelector::Ids(ids)),
        (true, Some(n), None) => Ok(SessionSelector::KeepLast(n)),
        (true, None, Some(date)) => Ok(SessionSelector::BeforeDate(date)),
        _ => Err(ArlogError::InvalidInput {
            field: "selector",
            reason: "must specify exactly one of <SESSION_ID>..., --keep-last <N>, or --before <YYYY-MM-DD>",
        }),
    }
}

fn emit_lifecycle_output<WOut: Write>(
    plan: &crate::core::domain::SessionLifecyclePlan,
    dry_run: bool,
    json: bool,
    stdout: &mut WOut,
) -> Result<u8, ArlogError> {
    let output = if json {
        let payload = SessionLifecycleJson {
            operation: plan.op.verb(),
            target_location: plan.op.target_location(),
            dry_run,
            count: plan.targets.len(),
            skipped_active: plan.skipped_active,
            sessions: &plan.targets,
        };
        let mut s =
            serde_json::to_string_pretty(&payload).map_err(|source| ArlogError::Serialization {
                context: "serialize session lifecycle JSON",
                source,
            })?;
        s.push('\n');
        s
    } else {
        render_lifecycle_text(plan, dry_run)
    };
    write_stdout(stdout, &output)
}

fn render_session_list_text(
    head_session: &str,
    live_count: usize,
    sessions: &[SessionSummary],
    include_live: bool,
    include_archived: bool,
) -> String {
    let mut out = String::with_capacity(512);
    let scope = match (include_live, include_archived) {
        (true, false) => "live",
        (false, true) => "archived",
        (true, true) => "all",
        (false, false) => "none",
    };
    let _ = writeln!(out, "=== arlog Sessions ({scope}) ===");
    let _ = writeln!(
        out,
        "Active HEAD: {head_session} | Live sessions: {live_count} / {MAX_SYNC_SESSIONS}"
    );
    if sessions.is_empty() {
        let _ = writeln!(out, "(no sessions found)");
        return out;
    }
    for s in sessions {
        let marker = if s.is_active {
            "[HEAD]"
        } else if s.location == SessionLocation::Archived {
            "[archived]"
        } else {
            "[live]"
        };
        let parent = s.parent_session.as_deref().unwrap_or("-");
        let health = match s.health {
            SessionHealth::Ok => "ok",
            SessionHealth::Halted => "HALTED",
            SessionHealth::Corrupt => "CORRUPT",
        };
        let _ = writeln!(
            out,
            "  {:<18} {:<10} health={:<7} branches={:<3} events={:<5} open={:<2} gates={:<2} parent={} size={}",
            s.session_id,
            marker,
            health,
            s.branch_count,
            s.total_events,
            s.open_tasks,
            s.pending_gates,
            parent,
            format_bytes(s.disk_bytes)
        );
        if let Some(reason) = &s.corrupt_reason {
            let clean = sanitize_single_line(reason, MAX_CORRUPT_REASON_BYTES);
            let _ = writeln!(out, "    corrupt: {clean}");
        }
    }
    out
}

fn render_branch_list_text(
    session_id: &str,
    location: SessionLocation,
    default_branch: &str,
    branches: &[BranchSummary],
) -> String {
    let mut out = String::with_capacity(512);
    let loc_tag = match location {
        SessionLocation::Live => "",
        SessionLocation::Archived => " [archived]",
    };
    let _ = writeln!(out, "=== arlog Branches ===");
    let _ = writeln!(
        out,
        "Session: {session_id}{loc_tag} | Default: {default_branch} | Count: {}",
        branches.len()
    );
    for b in branches {
        let prefix = if b.is_default { "*" } else { " " };
        let origin = match (&b.parent_branch, b.fork_seq) {
            (Some(p), Some(seq)) => format!("fork({p}#{seq})"),
            _ => "root".to_owned(),
        };
        let status = if b.corrupt_reason.is_some() {
            "CORRUPT"
        } else if b.halted {
            "HALTED"
        } else {
            "ok"
        };
        let _ = writeln!(
            out,
            " {prefix} {:<20} {:<18} seq={:<5} open={:<2} gates={:<2} status={status}",
            b.branch, origin, b.last_seq, b.open_tasks, b.pending_gates
        );
        if let Some(reason) = &b.corrupt_reason {
            let clean = sanitize_single_line(reason, MAX_CORRUPT_REASON_BYTES);
            let _ = writeln!(out, "     corrupt: {clean}");
        } else if let Some(reason) = &b.halt_reason
            && b.halted
        {
            let clean = sanitize_single_line(reason, MAX_CORRUPT_REASON_BYTES);
            let _ = writeln!(out, "     halted: {clean}");
        }
    }
    out
}

fn render_lifecycle_text(
    plan: &crate::core::domain::SessionLifecyclePlan,
    dry_run: bool,
) -> String {
    let mut out = String::with_capacity(256);
    let action_label = match (plan.op, dry_run) {
        (SessionLifecycleOp::Archive, true) => "Dry-run: would archive",
        (SessionLifecycleOp::Archive, false) => "Archived",
        (SessionLifecycleOp::PruneLive, true) => "Dry-run: would prune live",
        (SessionLifecycleOp::PruneLive, false) => "Pruned live",
        (SessionLifecycleOp::PruneArchived, true) => "Dry-run: would prune archived",
        (SessionLifecycleOp::PruneArchived, false) => "Pruned archived",
    };
    if plan.targets.is_empty() {
        let _ = writeln!(out, "{action_label} 0 session(s).");
    } else {
        let total_bytes: u64 = plan.targets.iter().map(|s| s.disk_bytes).sum();
        let _ = writeln!(
            out,
            "{action_label} {} session(s) ({}):",
            plan.targets.len(),
            format_bytes(total_bytes)
        );
        for s in &plan.targets {
            let _ = writeln!(
                out,
                "  - {} (events={}, branches={}, health={}, size={})",
                s.session_id,
                s.total_events,
                s.branch_count,
                s.health.as_str(),
                format_bytes(s.disk_bytes)
            );
        }
    }
    if plan.skipped_active {
        let _ = writeln!(out, "Note: active HEAD session was retained.");
    }
    out
}

fn format_bytes(bytes: u64) -> String {
    const KIB: u64 = 1_024;
    const MIB: u64 = 1_024 * 1_024;
    if bytes >= MIB {
        format!("{:.1} MiB", bytes as f64 / MIB as f64)
    } else if bytes >= KIB {
        format!("{:.1} KiB", bytes as f64 / KIB as f64)
    } else {
        format!("{bytes} B")
    }
}

fn write_stdout<WOut: Write>(stdout: &mut WOut, text: &str) -> Result<u8, ArlogError> {
    match stdout
        .write_all(text.as_bytes())
        .and_then(|()| stdout.flush())
    {
        Ok(()) => Ok(EXIT_OK),
        Err(err) if err.kind() == io::ErrorKind::BrokenPipe => Ok(EXIT_OK),
        Err(source) => Err(ArlogError::Io {
            context: "write stdout",
            source,
        }),
    }
}
