use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::Path;

use zeroize::Zeroizing;

use crate::adapters::outbound::crypto::{
    FileKeystore, compute_key_id, decode_ed25519_pubkey, decode_recovery_token, decode_root_token,
    encode_recovery_token, encode_root_token, resolve_keystore_dir,
};
use crate::adapters::outbound::{Blake3Hasher, FileStore, SystemClock};
use crate::core::domain::{
    MAX_RECOVERY_TOKEN_BYTES, MAX_RELAY_TOKEN_BYTES, MachineRecord, MachineRegistry,
    validate_machine_id, validate_machine_label,
};
use crate::core::ports::{Clock, EventSigner};
use crate::error::ArlogError;

use super::EXIT_OK;
use super::args::{
    KeyArgs, KeyCommand, KeyExportRecoveryArgs, KeyImportRecoveryArgs, KeyInitRootArgs,
    MachineArgs, MachineCommand, MachineInitArgs, MachineListArgs, MachineRevokeArgs,
    MachineTrustArgs,
};
use super::workspace::discover_workspace_root;

pub const PASSPHRASE_ENV_VAR: &str = "ARLOG_PASSPHRASE";

pub(crate) fn handle_machine<WOut: Write>(
    args: MachineArgs,
    cwd: &Path,
    workspace_override: Option<&Path>,
    branch_override: Option<&str>,
    tz_flag: Option<&str>,
    stdout: &mut WOut,
) -> Result<u8, ArlogError> {
    if branch_override.is_some() {
        return Err(ArlogError::InvalidInput {
            field: "--branch",
            reason: "`--branch` is not applicable to `arlog machine`",
        });
    }
    if tz_flag.is_some() {
        return Err(ArlogError::InvalidInput {
            field: "--tz",
            reason: "`--tz` is not applicable to `arlog machine`",
        });
    }

    let root = discover_workspace_root(cwd, workspace_override)?;
    let clock = SystemClock::new();
    let store = FileStore::new(&root, Blake3Hasher, SystemClock::new());

    match args.command {
        MachineCommand::Init(init_args) => {
            handle_machine_init(init_args, &root, &store, &clock, stdout)
        }
        MachineCommand::List(list_args) => handle_machine_list(list_args, &store, stdout),
        MachineCommand::Trust(trust_args) => {
            handle_machine_trust(trust_args, &store, &clock, stdout)
        }
        MachineCommand::Revoke(revoke_args) => {
            handle_machine_revoke(revoke_args, &store, &clock, stdout)
        }
    }
}

pub(crate) fn handle_key<WOut: Write>(
    args: KeyArgs,
    cwd: &Path,
    workspace_override: Option<&Path>,
    branch_override: Option<&str>,
    tz_flag: Option<&str>,
    stdout: &mut WOut,
) -> Result<u8, ArlogError> {
    if branch_override.is_some() {
        return Err(ArlogError::InvalidInput {
            field: "--branch",
            reason: "`--branch` is not applicable to `arlog key`",
        });
    }
    if tz_flag.is_some() {
        return Err(ArlogError::InvalidInput {
            field: "--tz",
            reason: "`--tz` is not applicable to `arlog key`",
        });
    }

    let root = discover_workspace_root(cwd, workspace_override)?;
    let store = FileStore::new(&root, Blake3Hasher, SystemClock::new());

    match args.command {
        KeyCommand::ExportRecovery(export_args) => {
            handle_key_export_recovery(export_args, &root, &store, stdout)
        }
        KeyCommand::ImportRecovery(import_args) => {
            handle_key_import_recovery(import_args, &root, &store, stdout)
        }
        KeyCommand::InitRoot(init_args) => handle_key_init_root(init_args, &root, &store, stdout),
        KeyCommand::ExportRoot(export_args) => {
            handle_key_export_root(export_args, &root, &store, stdout)
        }
        KeyCommand::ImportRoot(import_args) => {
            handle_key_import_root(import_args, &root, &store, stdout)
        }
    }
}

fn handle_machine_init<WOut: Write>(
    args: MachineInitArgs,
    workspace_root: &Path,
    store: &FileStore<Blake3Hasher, SystemClock>,
    clock: &SystemClock,
    stdout: &mut WOut,
) -> Result<u8, ArlogError> {
    if let Some(id) = &args.id {
        validate_machine_id(id)?;
    }
    if let Some(label) = &args.name {
        validate_machine_label(label)?;
    }
    let passphrase = resolve_optional_passphrase(args.passphrase)?;

    let ks_dir = resolve_keystore_dir()?;
    let keystore = FileKeystore::open_for_workspace(ks_dir, workspace_root)?;
    let (signer, device_created) = keystore.load_or_create_device(args.id.as_deref())?;
    let machine_id = signer
        .machine_id()
        .ok_or(ArlogError::MachineNotInitialized)?
        .to_owned();
    let key_id = signer.key_id().to_owned();
    let public_key = signer.public_key_b64();
    let enrolled_at = clock.utc_rfc3339();
    let label = args.name;

    let workspace_id = store.update_machine_registry(|existing| {
        let mut reg = match existing {
            Some(r) => r,
            None => MachineRegistry::new(clock.new_ulid()),
        };
        let record = MachineRecord {
            machine_id: machine_id.clone(),
            key_id: key_id.clone(),
            public_key: public_key.clone(),
            label: label.clone(),
            enrolled_at: enrolled_at.clone(),
            revoked_at: None,
            revoke_reason: None,
        };
        reg.enroll(record)?;
        let ws_id = reg.workspace_id.clone();
        Ok((reg, ws_id))
    })?;

    let ws_key_created = if keystore.has_workspace_key(&workspace_id) {
        false
    } else {
        let _ = keystore.create_workspace_key(&workspace_id, passphrase.as_ref())?;
        true
    };

    writeln!(
        stdout,
        "INITIALIZED machine `{machine_id}` (key_id: {key_id}, workspace_id: {workspace_id})"
    )
    .map_err(|source| ArlogError::Io {
        context: "write machine init output",
        source,
    })?;
    writeln!(stdout, "  public_key : {public_key}").map_err(|source| ArlogError::Io {
        context: "write machine init output",
        source,
    })?;
    writeln!(
        stdout,
        "  keystore   : {} (device: {}, workspace_key: {})",
        keystore.root().display(),
        if device_created { "created" } else { "reused" },
        if ws_key_created { "created" } else { "reused" }
    )
    .map_err(|source| ArlogError::Io {
        context: "write machine init output",
        source,
    })?;
    Ok(EXIT_OK)
}

fn handle_machine_list<WOut: Write>(
    args: MachineListArgs,
    store: &FileStore<Blake3Hasher, SystemClock>,
    stdout: &mut WOut,
) -> Result<u8, ArlogError> {
    let Some(reg) = store.load_machine_registry()? else {
        if args.json {
            writeln!(stdout, "null").map_err(|source| ArlogError::Io {
                context: "write machine list JSON",
                source,
            })?;
        } else {
            writeln!(
                stdout,
                "No machines enrolled (run `arlog machine init` to enable signed cross-machine identity)."
            )
            .map_err(|source| ArlogError::Io {
                context: "write machine list output",
                source,
            })?;
        }
        return Ok(EXIT_OK);
    };

    if args.json {
        let json =
            serde_json::to_string_pretty(&reg).map_err(|source| ArlogError::Serialization {
                context: "serialize machine registry JSON",
                source,
            })?;
        writeln!(stdout, "{json}").map_err(|source| ArlogError::Io {
            context: "write machine list JSON",
            source,
        })?;
        return Ok(EXIT_OK);
    }

    writeln!(
        stdout,
        "Workspace: {} ({} machine(s))",
        reg.workspace_id,
        reg.machines.len()
    )
    .map_err(|source| ArlogError::Io {
        context: "write machine list output",
        source,
    })?;
    for rec in reg.machines.values() {
        let state = if let Some(revoked_at) = &rec.revoked_at {
            format!(
                "REVOKED at {revoked_at} ({})",
                rec.revoke_reason.as_deref().unwrap_or("unspecified")
            )
        } else {
            "ACTIVE".to_owned()
        };
        let label = rec
            .label
            .as_deref()
            .map(|l| format!(" \"{l}\""))
            .unwrap_or_default();
        writeln!(
            stdout,
            "- {}{label} [{}] key_id={} pubkey={}",
            rec.machine_id, state, rec.key_id, rec.public_key
        )
        .map_err(|source| ArlogError::Io {
            context: "write machine list output",
            source,
        })?;
    }
    Ok(EXIT_OK)
}

fn handle_machine_trust<WOut: Write>(
    args: MachineTrustArgs,
    store: &FileStore<Blake3Hasher, SystemClock>,
    clock: &SystemClock,
    stdout: &mut WOut,
) -> Result<u8, ArlogError> {
    validate_machine_id(&args.id)?;
    if let Some(label) = &args.name {
        validate_machine_label(label)?;
    }
    let verifying_key = decode_ed25519_pubkey(&args.pubkey)?;
    let key_id = compute_key_id(&verifying_key.to_bytes());
    let enrolled_at = clock.utc_rfc3339();
    let machine_id = args.id;
    let public_key = args.pubkey;
    let label = args.name;

    store.update_machine_registry(|existing| {
        let mut reg = match existing {
            Some(r) => r,
            None => MachineRegistry::new(clock.new_ulid()),
        };
        reg.enroll(MachineRecord {
            machine_id: machine_id.clone(),
            key_id: key_id.clone(),
            public_key: public_key.clone(),
            label: label.clone(),
            enrolled_at: enrolled_at.clone(),
            revoked_at: None,
            revoke_reason: None,
        })?;
        Ok((reg, ()))
    })?;

    writeln!(stdout, "TRUSTED machine `{machine_id}` (key_id: {key_id})").map_err(|source| {
        ArlogError::Io {
            context: "write machine trust output",
            source,
        }
    })?;
    Ok(EXIT_OK)
}

fn handle_machine_revoke<WOut: Write>(
    args: MachineRevokeArgs,
    store: &FileStore<Blake3Hasher, SystemClock>,
    clock: &SystemClock,
    stdout: &mut WOut,
) -> Result<u8, ArlogError> {
    let machine_id = args.id;
    let reason = args.reason;
    let revoked_at = clock.utc_rfc3339();

    store.update_machine_registry(|existing| {
        let mut reg = existing.ok_or_else(|| ArlogError::MachineNotFound {
            machine_id: machine_id.clone(),
        })?;
        reg.revoke(&machine_id, revoked_at.clone(), reason.clone())?;
        Ok((reg, ()))
    })?;

    writeln!(stdout, "REVOKED machine `{machine_id}` ({reason})").map_err(|source| {
        ArlogError::Io {
            context: "write machine revoke output",
            source,
        }
    })?;
    Ok(EXIT_OK)
}

fn handle_key_export_recovery<WOut: Write>(
    args: KeyExportRecoveryArgs,
    workspace_root: &Path,
    store: &FileStore<Blake3Hasher, SystemClock>,
    stdout: &mut WOut,
) -> Result<u8, ArlogError> {
    let Some(reg) = store.load_machine_registry()? else {
        return Err(ArlogError::MachineNotInitialized);
    };
    let unlock_pass = resolve_optional_passphrase(args.passphrase)?;
    let wrap_pass = args.wrap_passphrase.map(Zeroizing::new);

    let keystore = FileKeystore::open_for_workspace(resolve_keystore_dir()?, workspace_root)?;
    let master_key = keystore.load_workspace_key(&reg.workspace_id, unlock_pass.as_ref())?;
    let token = encode_recovery_token(&reg.workspace_id, &master_key, wrap_pass.as_ref())?;

    writeln!(stdout, "{}", token.as_str()).map_err(|source| ArlogError::Io {
        context: "write recovery token output",
        source,
    })?;
    Ok(EXIT_OK)
}

fn handle_key_import_recovery<WOut: Write>(
    args: KeyImportRecoveryArgs,
    workspace_root: &Path,
    store: &FileStore<Blake3Hasher, SystemClock>,
    stdout: &mut WOut,
) -> Result<u8, ArlogError> {
    let token_raw = match (args.token, args.token_file) {
        (Some(t), None) => Zeroizing::new(t),
        (None, Some(path)) => {
            let lmeta = fs::symlink_metadata(&path).map_err(|source| ArlogError::Io {
                context: "stat recovery token file",
                source,
            })?;
            if lmeta.file_type().is_symlink() || !lmeta.file_type().is_file() {
                return Err(ArlogError::InvalidRecoveryToken {
                    reason: "recovery token file must be a regular non-symlink file",
                });
            }
            if lmeta.len() > MAX_RECOVERY_TOKEN_BYTES as u64 {
                return Err(ArlogError::InvalidRecoveryToken {
                    reason: "recovery token file exceeds 512 bytes",
                });
            }
            let file = File::open(&path).map_err(|source| ArlogError::Io {
                context: "open recovery token file",
                source,
            })?;
            let fmeta = file.metadata().map_err(|source| ArlogError::Io {
                context: "stat opened recovery token file",
                source,
            })?;
            if !fmeta.is_file() {
                return Err(ArlogError::InvalidRecoveryToken {
                    reason: "recovery token file must be a regular file",
                });
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if lmeta.dev() != fmeta.dev() || lmeta.ino() != fmeta.ino() {
                    return Err(ArlogError::InvalidRecoveryToken {
                        reason: "recovery token file changed concurrently during open",
                    });
                }
            }
            if fmeta.len() > MAX_RECOVERY_TOKEN_BYTES as u64 {
                return Err(ArlogError::InvalidRecoveryToken {
                    reason: "recovery token file exceeds 512 bytes",
                });
            }
            let mut raw_bytes = Zeroizing::new(Vec::with_capacity(
                usize::try_from(fmeta.len()).unwrap_or(0),
            ));
            file.take((MAX_RECOVERY_TOKEN_BYTES as u64).saturating_add(1))
                .read_to_end(&mut raw_bytes)
                .map_err(|source| ArlogError::Io {
                    context: "read recovery token file",
                    source,
                })?;
            if raw_bytes.len() > MAX_RECOVERY_TOKEN_BYTES {
                return Err(ArlogError::InvalidRecoveryToken {
                    reason: "recovery token file exceeds 512 bytes",
                });
            }
            let content = std::str::from_utf8(&raw_bytes)
                .map_err(|_| ArlogError::InvalidRecoveryToken {
                    reason: "recovery token file is not valid UTF-8",
                })?
                .to_owned();
            Zeroizing::new(content)
        }
        _ => {
            return Err(ArlogError::InvalidInput {
                field: "token",
                reason: "provide exactly one of --token or --token-file",
            });
        }
    };

    let token_pass = resolve_optional_passphrase(args.passphrase)?;
    let lock_pass = args.lock_passphrase.map(Zeroizing::new);
    let (workspace_id, master_key) = decode_recovery_token(&token_raw, token_pass.as_ref())?;

    if let Some(reg) = store.load_machine_registry()?
        && reg.workspace_id != workspace_id
    {
        return Err(ArlogError::InvalidRecoveryToken {
            reason: "recovery token workspace_id does not match this workspace's .arlog/machines.json",
        });
    }

    let keystore = FileKeystore::open_for_workspace(resolve_keystore_dir()?, workspace_root)?;
    keystore.save_workspace_key(&workspace_id, &master_key, lock_pass.as_ref())?;

    writeln!(
        stdout,
        "IMPORTED workspace key for `{workspace_id}` into {}",
        keystore.root().display()
    )
    .map_err(|source| ArlogError::Io {
        context: "write recovery import output",
        source,
    })?;
    Ok(EXIT_OK)
}

fn handle_key_init_root<WOut: Write>(
    args: KeyInitRootArgs,
    workspace_root: &Path,
    store: &FileStore<Blake3Hasher, SystemClock>,
    stdout: &mut WOut,
) -> Result<u8, ArlogError> {
    let Some(reg) = store.load_machine_registry()? else {
        return Err(ArlogError::MachineNotInitialized);
    };
    let passphrase = resolve_optional_passphrase(args.passphrase)?;
    let keystore = FileKeystore::open_for_workspace(resolve_keystore_dir()?, workspace_root)?;
    let (signer, created) =
        keystore.init_or_load_root_key(&reg.workspace_id, passphrase.as_ref())?;
    let pubkey = signer.public_key_b64();
    if args.json {
        #[derive(serde::Serialize)]
        struct InitRootReport<'a> {
            workspace_id: &'a str,
            root_key_id: &'a str,
            root_public_key: &'a str,
            created: bool,
        }
        let report = InitRootReport {
            workspace_id: signer.workspace_id(),
            root_key_id: signer.key_id(),
            root_public_key: &pubkey,
            created,
        };
        let rendered =
            serde_json::to_string_pretty(&report).map_err(|source| ArlogError::Serialization {
                context: "serialize root key init report",
                source,
            })?;
        writeln!(stdout, "{rendered}").map_err(|source| ArlogError::Io {
            context: "write root key init JSON",
            source,
        })?;
    } else {
        let verb = if created { "INITIALIZED" } else { "LOADED" };
        writeln!(
            stdout,
            "{verb} workspace root authority for `{}` (root_key_id: {}, root_public_key: {pubkey})",
            signer.workspace_id(),
            signer.key_id()
        )
        .map_err(|source| ArlogError::Io {
            context: "write root key init output",
            source,
        })?;
    }
    Ok(EXIT_OK)
}

fn handle_key_export_root<WOut: Write>(
    args: KeyExportRecoveryArgs,
    workspace_root: &Path,
    store: &FileStore<Blake3Hasher, SystemClock>,
    stdout: &mut WOut,
) -> Result<u8, ArlogError> {
    let Some(reg) = store.load_machine_registry()? else {
        return Err(ArlogError::MachineNotInitialized);
    };
    let unlock_pass = resolve_optional_passphrase(args.passphrase)?;
    let wrap_pass = args.wrap_passphrase.map(Zeroizing::new);
    let keystore = FileKeystore::open_for_workspace(resolve_keystore_dir()?, workspace_root)?;
    let seed = keystore.load_root_seed(&reg.workspace_id, unlock_pass.as_ref())?;
    let token = encode_root_token(&reg.workspace_id, &seed, wrap_pass.as_ref())?;
    writeln!(stdout, "{}", token.as_str()).map_err(|source| ArlogError::Io {
        context: "write root token output",
        source,
    })?;
    Ok(EXIT_OK)
}

fn handle_key_import_root<WOut: Write>(
    args: KeyImportRecoveryArgs,
    workspace_root: &Path,
    store: &FileStore<Blake3Hasher, SystemClock>,
    stdout: &mut WOut,
) -> Result<u8, ArlogError> {
    let token_raw = read_token_arg(args.token, args.token_file, MAX_RELAY_TOKEN_BYTES)?;
    let token_pass = resolve_optional_passphrase(args.passphrase)?;
    let lock_pass = args.lock_passphrase.map(Zeroizing::new);
    let (workspace_id, seed) = decode_root_token(&token_raw, token_pass.as_ref())?;

    if let Some(reg) = store.load_machine_registry()?
        && reg.workspace_id != workspace_id
    {
        return Err(ArlogError::InvalidRecoveryToken {
            reason: "root token workspace_id does not match this workspace's .arlog/machines.json",
        });
    }

    let keystore = FileKeystore::open_for_workspace(resolve_keystore_dir()?, workspace_root)?;
    keystore.store_root_seed(&workspace_id, &seed, lock_pass.as_ref())?;
    writeln!(
        stdout,
        "IMPORTED workspace root authority for `{workspace_id}` into {}",
        keystore.root().display()
    )
    .map_err(|source| ArlogError::Io {
        context: "write root import output",
        source,
    })?;
    Ok(EXIT_OK)
}

fn read_token_arg(
    token: Option<String>,
    token_file: Option<std::path::PathBuf>,
    max_bytes: usize,
) -> Result<Zeroizing<String>, ArlogError> {
    match (token, token_file) {
        (Some(t), None) => Ok(Zeroizing::new(t)),
        (None, Some(path)) => {
            let lmeta = fs::symlink_metadata(&path).map_err(|source| ArlogError::Io {
                context: "stat token file",
                source,
            })?;
            if lmeta.file_type().is_symlink() || !lmeta.file_type().is_file() {
                return Err(ArlogError::InvalidRecoveryToken {
                    reason: "token file must be a regular non-symlink file",
                });
            }
            if lmeta.len() > max_bytes as u64 {
                return Err(ArlogError::InvalidRecoveryToken {
                    reason: "token file exceeds 512 bytes",
                });
            }
            let file = File::open(&path).map_err(|source| ArlogError::Io {
                context: "open token file",
                source,
            })?;
            let fmeta = file.metadata().map_err(|source| ArlogError::Io {
                context: "stat opened token file",
                source,
            })?;
            if !fmeta.is_file() {
                return Err(ArlogError::InvalidRecoveryToken {
                    reason: "token file must be a regular file",
                });
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if lmeta.dev() != fmeta.dev() || lmeta.ino() != fmeta.ino() {
                    return Err(ArlogError::InvalidRecoveryToken {
                        reason: "token file changed concurrently during open",
                    });
                }
            }
            if fmeta.len() > max_bytes as u64 {
                return Err(ArlogError::InvalidRecoveryToken {
                    reason: "token file exceeds 512 bytes",
                });
            }
            let mut raw_bytes = Zeroizing::new(Vec::with_capacity(
                usize::try_from(fmeta.len()).unwrap_or(0),
            ));
            file.take((max_bytes as u64).saturating_add(1))
                .read_to_end(&mut raw_bytes)
                .map_err(|source| ArlogError::Io {
                    context: "read token file",
                    source,
                })?;
            if raw_bytes.len() > max_bytes {
                return Err(ArlogError::InvalidRecoveryToken {
                    reason: "token file exceeds 512 bytes",
                });
            }
            let content = std::str::from_utf8(&raw_bytes)
                .map_err(|_| ArlogError::InvalidRecoveryToken {
                    reason: "token file is not valid UTF-8",
                })?
                .to_owned();
            Ok(Zeroizing::new(content))
        }
        _ => Err(ArlogError::InvalidInput {
            field: "token",
            reason: "provide exactly one of --token or --token-file",
        }),
    }
}

pub(crate) fn resolve_optional_passphrase(
    cli_value: Option<String>,
) -> Result<Option<Zeroizing<String>>, ArlogError> {
    if let Some(val) = cli_value {
        if val.is_empty() {
            return Err(ArlogError::InvalidInput {
                field: "passphrase",
                reason: "passphrase must not be empty",
            });
        }
        return Ok(Some(Zeroizing::new(val)));
    }
    if let Ok(env_val) = std::env::var(PASSPHRASE_ENV_VAR)
        && !env_val.is_empty()
    {
        return Ok(Some(Zeroizing::new(env_val)));
    }
    Ok(None)
}
