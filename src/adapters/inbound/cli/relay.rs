use std::io::Write;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::Ordering;
use std::time::Duration;

use crate::adapters::inbound::relay::{RelayServer, RelayServerConfig};
use crate::adapters::outbound::SystemClock;
use crate::adapters::outbound::crypto::Ed25519RelayAuthVerifier;
use crate::adapters::outbound::filestore::FileRelayStore;
use crate::core::domain::{validate_relay_quota_bytes, validate_relay_timeout_secs};
use crate::core::services::RelayService;
use crate::error::ArlogError;

use super::EXIT_OK;
use super::args::{ServeArgs, ServeBootstrapArgs, ServeCommand, ServeRunArgs, ServeStatusArgs};
use super::signals::install_cooperative_shutdown;

pub(crate) fn handle_serve<WOut: Write, WErr: Write>(
    args: ServeArgs,
    workspace_override: Option<&Path>,
    branch_override: Option<&str>,
    tz_flag: Option<&str>,
    stdout: &mut WOut,
    stderr: &mut WErr,
) -> Result<u8, ArlogError> {
    if workspace_override.is_some() {
        return Err(ArlogError::InvalidInput {
            field: "--workspace",
            reason: "`--workspace` is not applicable to `arlog serve` (use `--data-dir`)",
        });
    }
    if branch_override.is_some() {
        return Err(ArlogError::InvalidInput {
            field: "--branch",
            reason: "`--branch` is not applicable to `arlog serve`",
        });
    }
    if tz_flag.is_some() {
        return Err(ArlogError::InvalidInput {
            field: "--tz",
            reason: "`--tz` is not applicable to `arlog serve`",
        });
    }

    match args.command {
        ServeCommand::Bootstrap(a) => handle_serve_bootstrap(a, stdout),
        ServeCommand::Status(a) => handle_serve_status(a, stdout),
        ServeCommand::Run(a) => handle_serve_run(a, stdout, stderr),
    }
}

fn handle_serve_run<WOut: Write, WErr: Write>(
    args: ServeRunArgs,
    stdout: &mut WOut,
    stderr: &mut WErr,
) -> Result<u8, ArlogError> {
    let bind_addr: SocketAddr = args.bind.parse().map_err(|_| ArlogError::InvalidInput {
        field: "bind",
        reason: "must be a valid IP:port socket address (e.g. 127.0.0.1:8787)",
    })?;
    validate_relay_timeout_secs(args.timeout)?;
    validate_relay_quota_bytes(args.quota_bytes)?;

    let store = FileRelayStore::open(&args.data_dir, args.quota_bytes)?;
    let svc = RelayService::new(store, Ed25519RelayAuthVerifier, SystemClock::new());
    let config = RelayServerConfig::new(bind_addr, Duration::from_secs(args.timeout));
    let server = RelayServer::bind(svc, config)?;
    let local_addr = server.local_addr();
    let shutdown = install_cooperative_shutdown()?;
    let stop = shutdown.stop_flag();

    writeln!(
        stdout,
        "LISTENING on http://{local_addr} (data_dir: {}, quota: {} bytes, max_conns: {}, timeout: {}s)",
        args.data_dir.display(),
        args.quota_bytes,
        crate::core::domain::MAX_RELAY_CONNS,
        args.timeout
    )
    .map_err(|source| ArlogError::Io {
        context: "write relay listen banner",
        source,
    })?;
    stdout.flush().map_err(|source| ArlogError::Io {
        context: "flush relay listen banner",
        source,
    })?;

    if !local_addr.ip().is_loopback() {
        let _ = writeln!(
            stderr,
            "warning: binding to non-loopback address {local_addr}; arlog serve is designed for trusted private networks (LAN/Tailscale/WireGuard/SSH tunnel)"
        );
    }

    server.run(std::sync::Arc::clone(&stop))?;
    if stop.load(Ordering::Acquire) {
        let _ = writeln!(
            stderr,
            "arlog: received termination signal; shutting down gracefully"
        );
        let _ = stderr.flush();
    }
    Ok(EXIT_OK)
}

fn handle_serve_bootstrap<WOut: Write>(
    args: ServeBootstrapArgs,
    stdout: &mut WOut,
) -> Result<u8, ArlogError> {
    let store = FileRelayStore::open(&args.data_dir, args.quota_bytes)?;
    let svc = RelayService::new(store, Ed25519RelayAuthVerifier, SystemClock::new());
    let meta = svc.bootstrap_workspace(&args.workspace_id, &args.root_pubkey)?;
    if args.json {
        let rendered =
            serde_json::to_string_pretty(&meta).map_err(|source| ArlogError::Serialization {
                context: "serialize relay bootstrap metadata",
                source,
            })?;
        writeln!(stdout, "{rendered}").map_err(|source| ArlogError::Io {
            context: "write relay bootstrap JSON",
            source,
        })?;
    } else {
        writeln!(
            stdout,
            "BOOTSTRAPPED relay workspace `{}` (root_key_id: {}) in {}",
            meta.workspace_id,
            meta.root_key_id,
            args.data_dir.display()
        )
        .map_err(|source| ArlogError::Io {
            context: "write relay bootstrap summary",
            source,
        })?;
    }
    Ok(EXIT_OK)
}

fn handle_serve_status<WOut: Write>(
    args: ServeStatusArgs,
    stdout: &mut WOut,
) -> Result<u8, ArlogError> {
    let store = FileRelayStore::open_read_only(&args.data_dir, args.quota_bytes)?;
    let svc = RelayService::new(store, Ed25519RelayAuthVerifier, SystemClock::new());
    let status = svc.status()?;
    if args.json {
        let rendered =
            serde_json::to_string_pretty(&status).map_err(|source| ArlogError::Serialization {
                context: "serialize relay status snapshot",
                source,
            })?;
        writeln!(stdout, "{rendered}").map_err(|source| ArlogError::Io {
            context: "write relay status JSON",
            source,
        })?;
    } else {
        writeln!(
            stdout,
            "RELAY {} — workspaces: {}, slots: {}, used: {} / {} bytes",
            args.data_dir.display(),
            status.workspaces,
            status.total_slots,
            status.total_bytes,
            status.quota_bytes
        )
        .map_err(|source| ArlogError::Io {
            context: "write relay status summary",
            source,
        })?;
    }
    Ok(EXIT_OK)
}
