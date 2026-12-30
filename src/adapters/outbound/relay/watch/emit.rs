use std::io::{self, Write};

use crate::core::domain::WatchEventRecord;
use crate::error::ArlogError;

pub(super) enum EmitStatus {
    Ok,
    BrokenPipe,
}

pub(super) fn emit_record<WOut: Write, WErr: Write>(
    record: &WatchEventRecord,
    json_mode: bool,
    stdout: &mut WOut,
    stderr: &mut WErr,
) -> Result<EmitStatus, ArlogError> {
    if json_mode {
        let line = serde_json::to_string(record).map_err(|source| ArlogError::Serialization {
            context: "serialize watch event JSON",
            source,
        })?;
        let status = write_line_checked(stdout, &line)?;
        if let WatchEventRecord::PeerQuarantined { peer, .. } = record {
            let _ = writeln!(
                stderr,
                "SECURITY ALERT [QUARANTINED peer={} reason={} sha={}]: {}",
                peer.machine_id,
                peer.reason.as_str(),
                short_sha(&peer.blake3_hex),
                peer.detail
            );
            let _ = stderr.flush();
        } else if let WatchEventRecord::FatalRevoked { remote, detail, .. } = record {
            let _ = writeln!(
                stderr,
                "SECURITY ALERT [LOCAL MACHINE REVOKED on {remote}]: {detail}"
            );
            let _ = stderr.flush();
        }
        return Ok(status);
    }

    match record {
        WatchEventRecord::Started {
            ts,
            remote,
            workspace_id,
            machine_id,
            fallback_poll_secs,
        } => write_line_checked(
            stdout,
            &format!(
                "[{ts}] WATCHING relay {remote} (workspace: {workspace_id}, machine: {machine_id}, fallback: {fallback_poll_secs}s)"
            ),
        ),
        WatchEventRecord::SseConnected { ts, remote } => {
            write_line_checked(stdout, &format!("[{ts}] CONNECTED SSE stream {remote}"))
        }
        WatchEventRecord::SseDisconnected {
            ts,
            remote,
            reason,
            retry_in_ms,
        } => {
            let _ = writeln!(
                stderr,
                "[{ts}] warning: SSE stream {remote} disconnected ({reason}); reconnecting in {retry_in_ms}ms"
            );
            let _ = stderr.flush();
            Ok(EmitStatus::Ok)
        }
        WatchEventRecord::Pushed {
            ts,
            machine_id,
            bundle_id,
            commit_oid,
            bytes,
            events,
            ..
        } => write_line_checked(
            stdout,
            &format!(
                "[{ts}] PUSHED {machine_id} bundle {bundle_id} ({bytes} B, {events} events, sha={})",
                short_sha(commit_oid)
            ),
        ),
        WatchEventRecord::Pulled {
            ts,
            peer_machine_id,
            bundle_id,
            commit_oid,
            applied,
            auto_forked,
            machines_changed,
            ..
        } => {
            let verb = if *auto_forked {
                "PULLED (AUTO-FORKED)"
            } else if *applied {
                "PULLED"
            } else {
                "UP-TO-DATE"
            };
            write_line_checked(
                stdout,
                &format!(
                    "[{ts}] {verb} peer {peer_machine_id} bundle {bundle_id} (sha={}, machines_changed={machines_changed})",
                    short_sha(commit_oid)
                ),
            )
        }
        WatchEventRecord::PeerQuarantined { ts, peer } => {
            let _ = writeln!(
                stderr,
                "[{ts}] SECURITY ALERT [QUARANTINED peer={} reason={} sha={}]: {}",
                peer.machine_id,
                peer.reason.as_str(),
                short_sha(&peer.blake3_hex),
                peer.detail
            );
            let _ = stderr.flush();
            Ok(EmitStatus::Ok)
        }
        WatchEventRecord::PeerCleared {
            ts,
            machine_id,
            reason,
        } => write_line_checked(
            stdout,
            &format!("[{ts}] CLEARED quarantine for peer {machine_id} ({reason})"),
        ),
        WatchEventRecord::TransientError {
            ts,
            context,
            detail,
        } => {
            let _ = writeln!(stderr, "[{ts}] warning ({context}): {detail}");
            let _ = stderr.flush();
            Ok(EmitStatus::Ok)
        }
        WatchEventRecord::FatalRevoked {
            ts, remote, detail, ..
        } => {
            let _ = writeln!(
                stderr,
                "[{ts}] SECURITY ALERT [LOCAL MACHINE REVOKED on {remote}]: {detail}"
            );
            let _ = stderr.flush();
            Ok(EmitStatus::Ok)
        }
        WatchEventRecord::Stopped {
            ts,
            pushes,
            pulls_applied,
            peers_quarantined,
            sse_reconnects,
        } => write_line_checked(
            stdout,
            &format!(
                "[{ts}] STOPPED watch (pushes={pushes}, pulls_applied={pulls_applied}, quarantined={peers_quarantined}, sse_reconnects={sse_reconnects})"
            ),
        ),
    }
}

fn write_line_checked<W: Write>(out: &mut W, line: &str) -> Result<EmitStatus, ArlogError> {
    match writeln!(out, "{line}").and_then(|()| out.flush()) {
        Ok(()) => Ok(EmitStatus::Ok),
        Err(err) if err.kind() == io::ErrorKind::BrokenPipe => Ok(EmitStatus::BrokenPipe),
        Err(source) => Err(ArlogError::Io {
            context: "write sync watch output",
            source,
        }),
    }
}

fn short_sha(sha: &str) -> &str {
    sha.get(..12).unwrap_or(sha)
}
