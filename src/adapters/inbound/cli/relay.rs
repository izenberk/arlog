use std::io::Write;
use std::path::Path;

use crate::adapters::outbound::SystemClock;
use crate::adapters::outbound::crypto::Ed25519RelayAuthVerifier;
use crate::adapters::outbound::filestore::FileRelayStore;
use crate::core::services::RelayService;
use crate::error::ArlogError;

use super::EXIT_OK;
use super::args::{ServeArgs, ServeBootstrapArgs, ServeCommand, ServeStatusArgs};

pub(crate) fn handle_serve<WOut: Write>(
    args: ServeArgs,
    workspace_override: Option<&Path>,
    branch_override: Option<&str>,
    tz_flag: Option<&str>,
    stdout: &mut WOut,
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
    }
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
