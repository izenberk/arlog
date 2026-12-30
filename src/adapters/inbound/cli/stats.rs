use std::fmt::Write as _;
use std::io::{self, Write};

use crate::core::ports::QueryPort;
use crate::core::services::LedgerStats;
use crate::error::ArlogError;

use super::EXIT_OK;
use super::args::StatsArgs;
use super::workspace::WorkspaceRuntime;

pub(crate) fn handle_stats<WOut: Write>(
    args: StatsArgs,
    rt: &WorkspaceRuntime,
    branch_override: Option<&str>,
    stdout: &mut WOut,
) -> Result<u8, ArlogError> {
    let branch = rt.resolve_branch(branch_override)?;
    let md_last_seq = rt.store.session_markdown_last_seq(&branch).ok().flatten();
    let stats = rt.query.get_ledger_stats(&branch, md_last_seq)?;

    let output = if args.json {
        let mut rendered =
            serde_json::to_string_pretty(&stats).map_err(|source| ArlogError::Serialization {
                context: "serialize ledger stats JSON",
                source,
            })?;
        rendered.push('\n');
        rendered
    } else {
        render_stats_text(&stats)
    };

    match stdout
        .write_all(output.as_bytes())
        .and_then(|()| stdout.flush())
    {
        Ok(()) => Ok(EXIT_OK),
        Err(err) if err.kind() == io::ErrorKind::BrokenPipe => Ok(EXIT_OK),
        Err(source) => Err(ArlogError::Io {
            context: "write stats stdout",
            source,
        }),
    }
}

fn render_stats_text(stats: &LedgerStats) -> String {
    let mut out = String::with_capacity(1024);
    let _ = writeln!(out, "=== arlog Ledger Stats ===");
    let _ = writeln!(out, "Session:  {}", stats.session_id);
    if let Some(parent) = &stats.parent_session {
        let _ = writeln!(out, "Parent:   {parent}");
    }
    let _ = writeln!(
        out,
        "Branch:   {} (last_seq: #{}, events: {}, serialized: {} B)",
        stats.branch, stats.last_seq, stats.total_events, stats.total_serialized_bytes
    );
    if stats.halted {
        let reason = stats
            .halt_reason
            .as_deref()
            .unwrap_or("branch halted pending human remediation");
        let _ = writeln!(out, "Status:   HALTED ({reason})");
    } else {
        let _ = writeln!(out, "Status:   HEALTHY");
    }

    let _ = writeln!(out, "\n[Event Breakdown]");
    if stats.total_events == 0 {
        let _ = writeln!(out, "  (no events recorded)");
    } else {
        for item in &stats.by_type {
            if item.count == 0 {
                continue;
            }
            let _ = writeln!(
                out,
                "  {:<15} {:>5} ({:>5.1}%)  {:>9} B ({:>5.1}%)",
                item.event_type.as_str(),
                item.count,
                item.pct_events,
                item.bytes,
                item.pct_bytes
            );
        }
    }

    let _ = writeln!(out, "\n[Tasks]");
    let _ = writeln!(
        out,
        "  total: {} | completed: {} ({:.1}%) | in_progress: {} | pending: {} | blocked: {} | failed: {} | cancelled: {}",
        stats.tasks.total,
        stats.tasks.completed,
        stats.tasks.completion_rate_pct,
        stats.tasks.in_progress,
        stats.tasks.pending,
        stats.tasks.blocked,
        stats.tasks.failed,
        stats.tasks.cancelled
    );
    if !stats.tasks.stale_open.is_empty() {
        let _ = writeln!(out, "  stale_open: {}", stats.tasks.stale_open.join(", "));
    }

    let _ = writeln!(out, "\n[Proofs]");
    let avg_part = stats
        .proofs
        .avg_duration_ms
        .map(|ms| format!(" | avg_duration: {ms}ms"))
        .unwrap_or_default();
    let _ = writeln!(
        out,
        "  total: {} | GREEN: {} | RED: {} (fail rate: {:.1}%) | os_verified: {} | unverified: {}{avg_part}",
        stats.proofs.total,
        stats.proofs.green,
        stats.proofs.red,
        stats.proofs.failure_rate_pct,
        stats.proofs.os_verified,
        stats.proofs.unverified
    );

    let _ = writeln!(out, "\n[Budgets & Freshness]");
    let _ = writeln!(
        out,
        "  handoff:    {} / {} B ({:.1}%)",
        stats.handoff.bytes, stats.handoff.max_bytes, stats.handoff.utilization_pct
    );
    let md_status = match (
        stats.session_md.exists,
        stats.session_md.last_seq,
        stats.session_md.stale,
    ) {
        (false, _, _) => "not generated".to_owned(),
        (true, Some(seq), true) => format!("STALE (at #{seq}, tip #{})", stats.last_seq),
        (true, Some(seq), false) => format!("fresh (at #{seq})"),
        (true, None, _) => "present (unknown seq)".to_owned(),
    };
    let _ = writeln!(out, "  session.md: {md_status}");

    if !stats.actors.is_empty() || !stats.models.is_empty() {
        let _ = writeln!(out, "\n[Identities]");
        if !stats.actors.is_empty() {
            let _ = writeln!(out, "  actors: {}", stats.actors.join(", "));
        }
        if !stats.models.is_empty() {
            let _ = writeln!(out, "  models: {}", stats.models.join(", "));
        }
    }

    out
}
