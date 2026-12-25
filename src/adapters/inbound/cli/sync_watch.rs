use std::io::{BufRead, Write};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use crate::adapters::outbound::crypto::resolve_keystore_dir;
use crate::adapters::outbound::{SyncWatchConfig, SyncWatcher, parse_relay_url};
use crate::core::domain::{validate_relay_timeout_secs, validate_watch_fallback_secs};
use crate::error::ArlogError;

use super::args::SyncWatchArgs;
use super::machine::{PASSPHRASE_ENV_VAR, PassphraseInput, resolve_optional_passphrase_with_stdin};
use super::signals::install_cooperative_shutdown;
use super::sync_remote_config::resolve_workspace_relay_only;
use super::{EXIT_INTEGRITY, EXIT_OK};

pub(crate) fn handle_sync_watch<RIn: BufRead, WOut: Write, WErr: Write>(
    args: SyncWatchArgs,
    workspace_root: &Path,
    stdin: &mut RIn,
    stdout: &mut WOut,
    stderr: &mut WErr,
) -> Result<u8, ArlogError> {
    let (relay_url, _source) =
        resolve_workspace_relay_only(workspace_root, args.relay.as_deref(), "sync watch")?;
    let endpoint = parse_relay_url(&relay_url)?;
    validate_relay_timeout_secs(args.timeout)?;
    validate_watch_fallback_secs(args.fallback_secs)?;

    let mut config = SyncWatchConfig::default_for_endpoint(endpoint);
    config.request_timeout = Duration::from_secs(args.timeout);
    config.fallback_poll = Duration::from_secs(args.fallback_secs);
    config.validate()?;

    let shutdown = install_cooperative_shutdown()?;
    let stop = shutdown.stop_flag();

    let passphrase = resolve_optional_passphrase_with_stdin(
        PassphraseInput::new(args.passphrase, args.passphrase_file, args.passphrase_stdin),
        PASSPHRASE_ENV_VAR,
        "passphrase",
        stdin,
    )?;
    if stop.load(Ordering::Acquire) {
        drop(passphrase);
        let _ = writeln!(
            stderr,
            "arlog: received termination signal; shutting down gracefully"
        );
        let _ = stderr.flush();
        return Ok(EXIT_OK);
    }

    let keystore_dir = resolve_keystore_dir()?;
    let watcher = SyncWatcher::open(workspace_root, keystore_dir, config, passphrase.as_ref())?;
    drop(passphrase);

    if stop.load(Ordering::Acquire) {
        let _ = writeln!(
            stderr,
            "arlog: received termination signal; shutting down gracefully"
        );
        let _ = stderr.flush();
        return Ok(EXIT_OK);
    }

    match watcher.run(Arc::clone(&stop), args.json, stdout, stderr) {
        Ok(_stats) => {
            if stop.load(Ordering::Acquire) {
                let _ = writeln!(
                    stderr,
                    "arlog: received termination signal; shutting down gracefully"
                );
                let _ = stderr.flush();
            }
            Ok(EXIT_OK)
        }
        Err(ArlogError::RelayForbidden { .. }) => Ok(EXIT_INTEGRITY),
        Err(err) => Err(err),
    }
}
