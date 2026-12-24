use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, Read, Write};
use std::path::Path;

use serde::Serialize;

use crate::adapters::outbound::crypto::{
    Ed25519SignatureVerifier, FileKeystore, open_and_verify_sync_bundle,
    parse_sync_bundle_envelope, resolve_keystore_dir, seal_sync_bundle, verify_bundle_signature,
};
use crate::adapters::outbound::filestore::io::atomic_write_bytes;
use crate::adapters::outbound::{Blake3Hasher, FileStore, SystemClock};
use crate::core::domain::{
    BranchSyncOutcome, BranchSyncSummary, MAX_SYNC_BUNDLE_BYTES, SyncHeadPointer,
};
use crate::core::ports::{Clock, EventSigner};
use crate::core::services::plan_sync_import;
use crate::error::ArlogError;

use super::args::{SyncArgs, SyncCommand, SyncExportArgs, SyncImportArgs};
use super::machine::{PASSPHRASE_ENV_VAR, PassphraseInput, resolve_optional_passphrase_with_stdin};
use super::sync_remote::{handle_sync_pull, handle_sync_push, handle_sync_status};
use super::sync_remote_config::handle_sync_remote;
use super::sync_watch::handle_sync_watch;
use super::workspace::discover_workspace_root;
use super::{CliContext, EXIT_OK};

#[derive(Debug, Serialize)]
struct SyncExportReport {
    bundle_id: String,
    workspace_id: String,
    sender_machine_id: String,
    sender_key_id: String,
    sessions: usize,
    branches: usize,
    events: usize,
    bytes: usize,
    output_path: String,
}

#[derive(Debug, Serialize)]
struct SyncImportReport {
    bundle_id: String,
    workspace_id: String,
    sender_machine_id: String,
    dry_run: bool,
    applied: bool,
    machines_changed: usize,
    new_head: Option<SyncHeadPointer>,
    outcomes: Vec<BranchSyncSummary>,
}

pub(crate) fn handle_sync<RIn: BufRead, WOut: Write, WErr: Write>(
    args: SyncArgs,
    ctx: CliContext<'_>,
    stdin: &mut RIn,
    stdout: &mut WOut,
    stderr: &mut WErr,
) -> Result<u8, ArlogError> {
    if ctx.branch_override.is_some() {
        return Err(ArlogError::InvalidInput {
            field: "--branch",
            reason: "`--branch` is not applicable to `arlog sync`",
        });
    }
    if ctx.tz_flag.is_some() {
        return Err(ArlogError::InvalidInput {
            field: "--tz",
            reason: "`--tz` is not applicable to `arlog sync`",
        });
    }

    if let SyncCommand::Remote(remote_args) = args.command {
        return handle_sync_remote(remote_args, ctx.cwd, ctx.workspace_override, stdout);
    }

    let root = discover_workspace_root(ctx.cwd, ctx.workspace_override)?;
    let clock = SystemClock::new();
    let store = FileStore::new(&root, Blake3Hasher, SystemClock::new());

    match args.command {
        SyncCommand::Export(export_args) => {
            handle_sync_export(export_args, &root, &store, &clock, stdin, stdout)
        }
        SyncCommand::Import(import_args) => {
            handle_sync_import(import_args, &root, &store, stdin, stdout)
        }
        SyncCommand::Push(push_args) => {
            handle_sync_push(push_args, &root, &store, &clock, stdin, stdout)
        }
        SyncCommand::Pull(pull_args) => {
            handle_sync_pull(pull_args, &root, &store, stdin, stdout, stderr)
        }
        SyncCommand::Status(status_args) => handle_sync_status(status_args, &root, &store, stdout),
        SyncCommand::Watch(watch_args) => {
            handle_sync_watch(watch_args, &root, stdin, stdout, stderr)
        }
        SyncCommand::Remote(_) => unreachable!(),
    }
}

fn handle_sync_export<RIn: BufRead, WOut: Write>(
    args: SyncExportArgs,
    workspace_root: &Path,
    store: &FileStore<Blake3Hasher, SystemClock>,
    clock: &SystemClock,
    stdin: &mut RIn,
    stdout: &mut WOut,
) -> Result<u8, ArlogError> {
    let out_path = args.out;
    let parent = out_path.parent().filter(|p| !p.as_os_str().is_empty());
    let parent_dir = match parent {
        Some(p) => p,
        None => Path::new("."),
    };
    if !parent_dir.is_dir() {
        return Err(ArlogError::InvalidInput {
            field: "--out",
            reason: "output parent directory does not exist",
        });
    }
    match fs::symlink_metadata(&out_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || meta.file_type().is_dir() {
                return Err(ArlogError::InvalidInput {
                    field: "--out",
                    reason: "output path must not be a symlink or directory",
                });
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(source) => {
            return Err(ArlogError::Io {
                context: "stat sync bundle output path",
                source,
            });
        }
    }

    let passphrase = resolve_optional_passphrase_with_stdin(
        PassphraseInput::new(args.passphrase, args.passphrase_file, args.passphrase_stdin),
        PASSPHRASE_ENV_VAR,
        "passphrase",
        stdin,
    )?;
    let keystore = FileKeystore::open_for_workspace(resolve_keystore_dir()?, workspace_root)?;
    let signer = keystore.load_device_signer()?;
    let local_mid = signer
        .machine_id()
        .ok_or(ArlogError::MachineNotInitialized)?
        .to_owned();

    let payload = store.export_sync_payload_verified(&Ed25519SignatureVerifier)?;
    match payload.machines.machines.get(&local_mid) {
        None => {
            return Err(ArlogError::SignatureVerificationFailed {
                seq: None,
                machine_id: local_mid,
                reason: "local machine is not enrolled in .arlog/machines.json (run `arlog machine init`)".to_owned(),
            });
        }
        Some(rec) if rec.is_revoked() => {
            return Err(ArlogError::MachineAlreadyRevoked {
                machine_id: local_mid,
            });
        }
        Some(rec) if rec.key_id != signer.key_id() || rec.public_key != signer.public_key_b64() => {
            return Err(ArlogError::KeystoreCryptoError {
                context: "verify local signing identity",
                reason: format!(
                    "local device key for `{local_mid}` does not match .arlog/machines.json"
                ),
            });
        }
        Some(_) => {}
    }

    let master_key = keystore.load_workspace_key(&payload.workspace_id, passphrase.as_ref())?;
    let (header, wire) = seal_sync_bundle(
        &payload,
        &master_key,
        &signer,
        clock.new_ulid(),
        clock.utc_rfc3339(),
    )?;

    atomic_write_bytes(parent_dir, &out_path, &wire, "write encrypted sync bundle")?;

    let report = SyncExportReport {
        bundle_id: header.bundle_id,
        workspace_id: header.workspace_id,
        sender_machine_id: header.sender_machine_id,
        sender_key_id: header.sender_key_id,
        sessions: payload.sessions.len(),
        branches: payload.total_branches(),
        events: payload.total_events(),
        bytes: wire.len(),
        output_path: out_path.display().to_string(),
    };

    if args.json {
        let json =
            serde_json::to_string_pretty(&report).map_err(|source| ArlogError::Serialization {
                context: "serialize sync export report",
                source,
            })?;
        writeln!(stdout, "{json}").map_err(|source| ArlogError::Io {
            context: "write sync export JSON",
            source,
        })?;
    } else {
        writeln!(
            stdout,
            "EXPORTED E2EE sync bundle {} ({} bytes) -> {}",
            report.bundle_id, report.bytes, report.output_path
        )
        .map_err(|source| ArlogError::Io {
            context: "write sync export summary",
            source,
        })?;
        writeln!(
            stdout,
            "  workspace: {} | sender: {} ({}) | sessions: {} | branches: {} | events: {}",
            report.workspace_id,
            report.sender_machine_id,
            report.sender_key_id,
            report.sessions,
            report.branches,
            report.events
        )
        .map_err(|source| ArlogError::Io {
            context: "write sync export summary",
            source,
        })?;
    }

    Ok(EXIT_OK)
}

fn handle_sync_import<RIn: BufRead, WOut: Write>(
    args: SyncImportArgs,
    workspace_root: &Path,
    store: &FileStore<Blake3Hasher, SystemClock>,
    stdin: &mut RIn,
    stdout: &mut WOut,
) -> Result<u8, ArlogError> {
    let wire = read_bundle_file_bounded(&args.input)?;
    let pre_parsed = parse_sync_bundle_envelope(&wire)?;
    let bundle_workspace_id = pre_parsed.header.workspace_id.clone();

    // In an enrolled workspace, verify workspace_id and Ed25519 sender signature BEFORE
    // running Argon2id keystore unlock (prevents KDF DoS from untrusted/wrong-workspace bundles).
    if let Some(local_reg) = store.load_machine_registry()? {
        if bundle_workspace_id != local_reg.workspace_id {
            return Err(ArlogError::SyncBundleInvalid {
                reason: format!(
                    "bundle workspace_id `{bundle_workspace_id}` does not match local workspace `{}`",
                    local_reg.workspace_id
                ),
            });
        }
        verify_bundle_signature(&pre_parsed, &local_reg)?;
    }

    let passphrase = resolve_optional_passphrase_with_stdin(
        PassphraseInput::new(args.passphrase, args.passphrase_file, args.passphrase_stdin),
        PASSPHRASE_ENV_VAR,
        "passphrase",
        stdin,
    )?;
    let keystore = FileKeystore::open_for_workspace(resolve_keystore_dir()?, workspace_root)?;
    let master_key = keystore.load_workspace_key(&bundle_workspace_id, passphrase.as_ref())?;
    let local_machine_id = match keystore.load_device_signer() {
        Ok(s) => s.machine_id().map(str::to_owned),
        Err(ArlogError::MachineNotInitialized) => None,
        Err(err) => return Err(err),
    };

    let dry_run = args.dry_run;
    let (plan, header) = store.execute_sync_import(dry_run, |local| {
        let (hdr, payload) =
            open_and_verify_sync_bundle(&wire, local.machines.as_ref(), &master_key)?;
        let plan = plan_sync_import(
            local,
            &payload,
            &hdr.sender_machine_id,
            local_machine_id.as_deref(),
            &Blake3Hasher,
            &Ed25519SignatureVerifier,
        )?;
        Ok((plan, hdr))
    })?;

    let applied = !dry_run && plan.has_changes();
    let report = SyncImportReport {
        bundle_id: header.bundle_id,
        workspace_id: header.workspace_id,
        sender_machine_id: header.sender_machine_id,
        dry_run,
        applied,
        machines_changed: plan.machines_changed,
        new_head: plan.new_head,
        outcomes: plan.outcomes,
    };

    if args.json {
        let json =
            serde_json::to_string_pretty(&report).map_err(|source| ArlogError::Serialization {
                context: "serialize sync import report",
                source,
            })?;
        writeln!(stdout, "{json}").map_err(|source| ArlogError::Io {
            context: "write sync import JSON",
            source,
        })?;
    } else {
        let verb = if report.dry_run {
            "DRY-RUN sync import"
        } else if report.applied {
            "IMPORTED E2EE sync bundle"
        } else {
            "UP-TO-DATE sync bundle"
        };
        writeln!(
            stdout,
            "{verb} {} (workspace: {}, sender: {}, machines_changed: {})",
            report.bundle_id,
            report.workspace_id,
            report.sender_machine_id,
            report.machines_changed
        )
        .map_err(|source| ArlogError::Io {
            context: "write sync import summary",
            source,
        })?;
        if let Some(head) = &report.new_head {
            writeln!(
                stdout,
                "  head -> session `{}` (default_branch: `{}`)",
                head.session_id, head.default_branch
            )
            .map_err(|source| ArlogError::Io {
                context: "write sync import summary",
                source,
            })?;
        }
        for item in &report.outcomes {
            let desc = match &item.outcome {
                BranchSyncOutcome::UpToDate => "up-to-date".to_owned(),
                BranchSyncOutcome::LocalAhead {
                    local_seq,
                    remote_seq,
                } => format!("local-ahead (local #{local_seq} > remote #{remote_seq})"),
                BranchSyncOutcome::FastForward { from_seq, to_seq } => {
                    format!("fast-forward (#{from_seq} -> #{to_seq})")
                }
                BranchSyncOutcome::CreatedRemote { tip_seq } => {
                    format!("created-remote (tip #{tip_seq})")
                }
                BranchSyncOutcome::AutoForked {
                    fork_branch,
                    divergence_seq,
                    local_tip_seq,
                    remote_tip_seq,
                } => format!(
                    "auto-forked at #{divergence_seq} -> `{fork_branch}` (local #{local_tip_seq}, remote #{remote_tip_seq})"
                ),
            };
            writeln!(stdout, "  - {}/{}: {desc}", item.session_id, item.branch).map_err(
                |source| ArlogError::Io {
                    context: "write sync import summary",
                    source,
                },
            )?;
        }
    }

    Ok(EXIT_OK)
}

pub(crate) fn format_branch_outcome(outcome: &BranchSyncOutcome) -> String {
    match outcome {
        BranchSyncOutcome::UpToDate => "up-to-date".to_owned(),
        BranchSyncOutcome::LocalAhead {
            local_seq,
            remote_seq,
        } => format!("local-ahead (local #{local_seq} > remote #{remote_seq})"),
        BranchSyncOutcome::FastForward { from_seq, to_seq } => {
            format!("fast-forward (#{from_seq} -> #{to_seq})")
        }
        BranchSyncOutcome::CreatedRemote { tip_seq } => {
            format!("created-remote (tip #{tip_seq})")
        }
        BranchSyncOutcome::AutoForked {
            fork_branch,
            divergence_seq,
            local_tip_seq,
            remote_tip_seq,
        } => format!(
            "auto-forked at #{divergence_seq} -> `{fork_branch}` (local #{local_tip_seq}, remote #{remote_tip_seq})"
        ),
    }
}

fn read_bundle_file_bounded(path: &Path) -> Result<Vec<u8>, ArlogError> {
    let max_u64 = MAX_SYNC_BUNDLE_BYTES as u64;
    let lmeta = fs::symlink_metadata(path).map_err(|source| ArlogError::Io {
        context: "stat sync bundle input file",
        source,
    })?;
    if lmeta.file_type().is_symlink() || !lmeta.file_type().is_file() {
        return Err(ArlogError::InvalidInput {
            field: "--in",
            reason: "sync bundle input must be a regular non-symlink file",
        });
    }
    if lmeta.len() > max_u64 {
        return Err(ArlogError::PayloadLimitExceeded {
            size_bytes: usize::try_from(lmeta.len()).unwrap_or(usize::MAX),
            max_bytes: MAX_SYNC_BUNDLE_BYTES,
        });
    }

    let mut open_opts = OpenOptions::new();
    open_opts.read(true);
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // O_NONBLOCK | O_NOFOLLOW (blocks FIFO hang and symlink swap TOCTOU).
        open_opts.custom_flags(0x0800 | 0x20000);
    }
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // O_NONBLOCK | O_NOFOLLOW (0o100000) on Linux aarch64.
        open_opts.custom_flags(0x0800 | 0x8000);
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // O_NONBLOCK | O_NOFOLLOW on macOS.
        open_opts.custom_flags(0x0004 | 0x0100);
    }
    let file = open_opts.open(path).map_err(|source| ArlogError::Io {
        context: "open sync bundle input file",
        source,
    })?;
    let fmeta = file.metadata().map_err(|source| ArlogError::Io {
        context: "stat opened sync bundle input file",
        source,
    })?;
    if !fmeta.is_file() {
        return Err(ArlogError::InvalidInput {
            field: "--in",
            reason: "sync bundle input must be a regular file",
        });
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if lmeta.dev() != fmeta.dev() || lmeta.ino() != fmeta.ino() {
            return Err(ArlogError::InvalidInput {
                field: "--in",
                reason: "sync bundle input file changed concurrently during open",
            });
        }
    }
    if fmeta.len() > max_u64 {
        return Err(ArlogError::PayloadLimitExceeded {
            size_bytes: usize::try_from(fmeta.len()).unwrap_or(usize::MAX),
            max_bytes: MAX_SYNC_BUNDLE_BYTES,
        });
    }

    let cap = usize::try_from(fmeta.len()).unwrap_or(0);
    let mut bytes = Vec::with_capacity(cap);
    file.take(max_u64.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|source| ArlogError::Io {
            context: "read sync bundle input file",
            source,
        })?;
    if bytes.len() > MAX_SYNC_BUNDLE_BYTES {
        return Err(ArlogError::PayloadLimitExceeded {
            size_bytes: bytes.len(),
            max_bytes: MAX_SYNC_BUNDLE_BYTES,
        });
    }
    Ok(bytes)
}
