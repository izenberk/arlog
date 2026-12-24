use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, Read, Write};
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use crate::adapters::outbound::crypto::{
    FileKeystore, compute_key_id, decode_ed25519_pubkey, decode_recovery_token, decode_root_token,
    encode_recovery_token, encode_root_token, resolve_keystore_dir,
};
use crate::adapters::outbound::{
    Blake3Hasher, FileStore, RelayClientStateStore, RelayHttpClient, SystemClock, parse_relay_url,
};
use crate::core::domain::{
    MAX_RECOVERY_TOKEN_BYTES, MAX_RELAY_TOKEN_BYTES, MachineRecord, MachineRegistry,
    RelayAdminMutation, validate_machine_id, validate_machine_label, validate_relay_timeout_secs,
    validate_revoke_reason, validate_workspace_id,
};
use crate::core::ports::{Clock, EventSigner};
use crate::error::ArlogError;

use super::EXIT_OK;
use super::args::{
    KeyArgs, KeyCommand, KeyExportRecoveryArgs, KeyImportRecoveryArgs, KeyInitRootArgs,
    MachineArgs, MachineCommand, MachineEnrollArgs, MachineInitArgs, MachineListArgs,
    MachineRevokeArgs, MachineTrustArgs,
};
use super::sync_remote_config::resolve_workspace_relay_only;
use super::workspace::discover_workspace_root;

pub const PASSPHRASE_ENV_VAR: &str = "ARLOG_PASSPHRASE";
pub const WRAP_PASSPHRASE_ENV_VAR: &str = "ARLOG_WRAP_PASSPHRASE";
pub const LOCK_PASSPHRASE_ENV_VAR: &str = "ARLOG_LOCK_PASSPHRASE";
pub const MAX_PASSPHRASE_BYTES: usize = 4_096;

pub(crate) struct PassphraseInput {
    pub value: Option<Zeroizing<String>>,
    pub file: Option<PathBuf>,
    pub stdin: bool,
}

impl PassphraseInput {
    pub(crate) fn new(value: Option<String>, file: Option<PathBuf>, stdin: bool) -> Self {
        Self {
            value: value.map(Zeroizing::new),
            file,
            stdin,
        }
    }
}

pub(crate) fn handle_machine<RIn: BufRead, WOut: Write>(
    args: MachineArgs,
    cwd: &Path,
    workspace_override: Option<&Path>,
    branch_override: Option<&str>,
    tz_flag: Option<&str>,
    stdin: &mut RIn,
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
            handle_machine_init(init_args, &root, &store, &clock, stdin, stdout)
        }
        MachineCommand::List(list_args) => handle_machine_list(list_args, &store, stdout),
        MachineCommand::Trust(trust_args) => {
            handle_machine_trust(trust_args, &store, &clock, stdout)
        }
        MachineCommand::Enroll(enroll_args) => {
            handle_machine_enroll(enroll_args, &root, &store, stdin, stdout)
        }
        MachineCommand::Revoke(revoke_args) => {
            handle_machine_revoke(revoke_args, &root, &store, &clock, stdin, stdout)
        }
    }
}

pub(crate) fn handle_key<RIn: BufRead, WOut: Write>(
    args: KeyArgs,
    cwd: &Path,
    workspace_override: Option<&Path>,
    branch_override: Option<&str>,
    tz_flag: Option<&str>,
    stdin: &mut RIn,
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
            handle_key_export_recovery(export_args, &root, &store, stdin, stdout)
        }
        KeyCommand::ImportRecovery(import_args) => {
            handle_key_import_recovery(import_args, &root, &store, stdin, stdout)
        }
        KeyCommand::InitRoot(init_args) => {
            handle_key_init_root(init_args, &root, &store, stdin, stdout)
        }
        KeyCommand::ExportRoot(export_args) => {
            handle_key_export_root(export_args, &root, &store, stdin, stdout)
        }
        KeyCommand::ImportRoot(import_args) => {
            handle_key_import_root(import_args, &root, &store, stdin, stdout)
        }
    }
}

fn handle_machine_init<RIn: BufRead, WOut: Write>(
    args: MachineInitArgs,
    workspace_root: &Path,
    store: &FileStore<Blake3Hasher, SystemClock>,
    clock: &SystemClock,
    stdin: &mut RIn,
    stdout: &mut WOut,
) -> Result<u8, ArlogError> {
    if let Some(id) = &args.id {
        validate_machine_id(id)?;
    }
    if let Some(label) = &args.name {
        validate_machine_label(label)?;
    }
    let passphrase = resolve_optional_passphrase_with_stdin(
        PassphraseInput::new(args.passphrase, args.passphrase_file, args.passphrase_stdin),
        PASSPHRASE_ENV_VAR,
        "passphrase",
        stdin,
    )?;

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

fn resolve_relay_admin_workspace_id(
    local_reg: Option<&MachineRegistry>,
    flag_workspace_id: Option<&str>,
) -> Result<String, ArlogError> {
    if let Some(ws) = flag_workspace_id {
        validate_workspace_id(ws)?;
    }
    match (local_reg, flag_workspace_id) {
        (Some(reg), Some(flag_ws)) => {
            if reg.workspace_id != flag_ws {
                return Err(ArlogError::InvalidInput {
                    field: "--workspace-id",
                    reason: "does not match enrolled local workspace_id in .arlog/machines.json",
                });
            }
            Ok(reg.workspace_id.clone())
        }
        (Some(reg), None) => Ok(reg.workspace_id.clone()),
        (None, Some(flag_ws)) => Ok(flag_ws.to_owned()),
        (None, None) => Err(ArlogError::InvalidInput {
            field: "--workspace-id",
            reason: "workspace is not enrolled locally; pass `--workspace-id <ULID>`",
        }),
    }
}

fn handle_machine_enroll<RIn: BufRead, WOut: Write>(
    args: MachineEnrollArgs,
    workspace_root: &Path,
    store: &FileStore<Blake3Hasher, SystemClock>,
    stdin: &mut RIn,
    stdout: &mut WOut,
) -> Result<u8, ArlogError> {
    validate_machine_id(&args.id)?;
    if let Some(label) = &args.name {
        validate_machine_label(label)?;
    }
    if args.admin_seq == Some(0) {
        return Err(ArlogError::InvalidInput {
            field: "--admin-seq",
            reason: "`--admin-seq` must be >= 1",
        });
    }
    validate_relay_timeout_secs(args.timeout)?;
    let (relay_url, _source) =
        resolve_workspace_relay_only(workspace_root, args.relay.as_deref(), "machine enroll")?;
    let endpoint = parse_relay_url(&relay_url)?;

    let local_reg = store.load_machine_registry()?;
    let workspace_id =
        resolve_relay_admin_workspace_id(local_reg.as_ref(), args.workspace_id.as_deref())?;

    let (public_key, key_id, label) = match args.pubkey {
        Some(pk) => {
            let vk = decode_ed25519_pubkey(&pk)?;
            let kid = compute_key_id(&vk.to_bytes());
            if let Some(reg) = &local_reg
                && let Some(rec) = reg.machines.get(&args.id)
            {
                if rec.is_revoked() {
                    return Err(ArlogError::MachineAlreadyRevoked {
                        machine_id: args.id,
                    });
                }
                if rec.public_key != pk || rec.key_id != kid {
                    return Err(ArlogError::InvalidInput {
                        field: "--pubkey",
                        reason: "provided public key does not match existing entry in local .arlog/machines.json",
                    });
                }
            }
            (pk, kid, args.name)
        }
        None => {
            let Some(reg) = &local_reg else {
                return Err(ArlogError::InvalidInput {
                    field: "--pubkey",
                    reason: "workspace has no local .arlog/machines.json; pass `--pubkey <B64URL>`",
                });
            };
            let Some(rec) = reg.machines.get(&args.id) else {
                return Err(ArlogError::InvalidInput {
                    field: "--pubkey",
                    reason: "machine not found in local .arlog/machines.json; pass `--pubkey <B64URL>`",
                });
            };
            if rec.is_revoked() {
                return Err(ArlogError::MachineAlreadyRevoked {
                    machine_id: args.id,
                });
            }
            (
                rec.public_key.clone(),
                rec.key_id.clone(),
                args.name.or_else(|| rec.label.clone()),
            )
        }
    };

    let passphrase = resolve_optional_passphrase_with_stdin(
        PassphraseInput::new(args.passphrase, args.passphrase_file, args.passphrase_stdin),
        PASSPHRASE_ENV_VAR,
        "passphrase",
        stdin,
    )?;
    let keystore = FileKeystore::open_for_workspace(resolve_keystore_dir()?, workspace_root)?;
    let state_store = RelayClientStateStore::open(keystore.root(), workspace_root)?;
    let root_signer = keystore.load_root_signer(&workspace_id, passphrase.as_ref())?;

    let mutation = RelayAdminMutation::EnrollMachine {
        machine_id: args.id.clone(),
        key_id: key_id.clone(),
        public_key,
        label,
    };
    let relay_label = endpoint.normalized_url.clone();
    let client = RelayHttpClient::new(endpoint, args.timeout, SystemClock::new())?;
    let resp =
        client.submit_admin_mutation(&root_signer, &state_store, &mutation, args.admin_seq)?;

    if args.json {
        #[derive(serde::Serialize)]
        struct MachineEnrollReport<'a> {
            relay: &'a str,
            workspace_id: &'a str,
            machine_id: &'a str,
            key_id: &'a str,
            admin_seq: u64,
            enrolled_machines: usize,
            revoked_machines: usize,
        }
        let report = MachineEnrollReport {
            relay: &relay_label,
            workspace_id: &resp.workspace_id,
            machine_id: &args.id,
            key_id: &key_id,
            admin_seq: resp.admin_seq,
            enrolled_machines: resp.enrolled_machines,
            revoked_machines: resp.revoked_machines,
        };
        let rendered =
            serde_json::to_string_pretty(&report).map_err(|source| ArlogError::Serialization {
                context: "serialize machine enroll report",
                source,
            })?;
        writeln!(stdout, "{rendered}").map_err(|source| ArlogError::Io {
            context: "write machine enroll JSON",
            source,
        })?;
    } else {
        writeln!(
            stdout,
            "ENROLLED machine `{}` (key_id: {key_id}) on relay {relay_label} (workspace: {}, admin_seq: {}, enrolled: {}, revoked: {})",
            args.id,
            resp.workspace_id,
            resp.admin_seq,
            resp.enrolled_machines,
            resp.revoked_machines
        )
        .map_err(|source| ArlogError::Io {
            context: "write machine enroll output",
            source,
        })?;
    }

    Ok(EXIT_OK)
}

fn handle_machine_revoke<RIn: BufRead, WOut: Write>(
    args: MachineRevokeArgs,
    workspace_root: &Path,
    store: &FileStore<Blake3Hasher, SystemClock>,
    clock: &SystemClock,
    stdin: &mut RIn,
    stdout: &mut WOut,
) -> Result<u8, ArlogError> {
    validate_machine_id(&args.id)?;
    validate_revoke_reason(&args.reason)?;
    if args.admin_seq == Some(0) {
        return Err(ArlogError::InvalidInput {
            field: "--admin-seq",
            reason: "`--admin-seq` must be >= 1",
        });
    }
    validate_relay_timeout_secs(args.timeout)?;

    let machine_id = args.id;
    let reason = args.reason;
    let revoked_at = clock.utc_rfc3339();

    if let Some(relay_url) = args.relay {
        let endpoint = parse_relay_url(&relay_url)?;
        let local_reg = store.load_machine_registry()?;
        let workspace_id =
            resolve_relay_admin_workspace_id(local_reg.as_ref(), args.workspace_id.as_deref())?;

        if !args.relay_only {
            let Some(reg) = &local_reg else {
                return Err(ArlogError::MachineNotFound {
                    machine_id: machine_id.clone(),
                });
            };
            if !reg.machines.contains_key(&machine_id) {
                return Err(ArlogError::MachineNotFound {
                    machine_id: machine_id.clone(),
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
        let state_store = RelayClientStateStore::open(keystore.root(), workspace_root)?;
        let root_signer = keystore.load_root_signer(&workspace_id, passphrase.as_ref())?;

        let mutation = RelayAdminMutation::RevokeMachine {
            machine_id: machine_id.clone(),
            reason: reason.clone(),
        };
        let relay_label = endpoint.normalized_url.clone();
        let client = RelayHttpClient::new(endpoint, args.timeout, SystemClock::new())?;
        // Revoke on the relay FIRST so compromised peers lose access & SSE streams immediately.
        let resp =
            client.submit_admin_mutation(&root_signer, &state_store, &mutation, args.admin_seq)?;

        let local_updated = if args.relay_only {
            false
        } else {
            store.update_machine_registry(|existing| {
                let mut reg = existing.ok_or_else(|| ArlogError::MachineNotFound {
                    machine_id: machine_id.clone(),
                })?;
                if let Some(entry) = reg.machines.get(&machine_id)
                    && entry.is_revoked()
                {
                    return Ok((reg, false));
                }
                reg.revoke(&machine_id, revoked_at.clone(), reason.clone())?;
                Ok((reg, true))
            })?
        };

        if args.json {
            #[derive(serde::Serialize)]
            struct MachineRelayRevokeReport<'a> {
                relay: &'a str,
                workspace_id: &'a str,
                machine_id: &'a str,
                reason: &'a str,
                admin_seq: u64,
                enrolled_machines: usize,
                revoked_machines: usize,
                relay_only: bool,
                local_revoked: bool,
            }
            let report = MachineRelayRevokeReport {
                relay: &relay_label,
                workspace_id: &resp.workspace_id,
                machine_id: &machine_id,
                reason: &reason,
                admin_seq: resp.admin_seq,
                enrolled_machines: resp.enrolled_machines,
                revoked_machines: resp.revoked_machines,
                relay_only: args.relay_only,
                local_revoked: local_updated,
            };
            let rendered = serde_json::to_string_pretty(&report).map_err(|source| {
                ArlogError::Serialization {
                    context: "serialize machine relay revoke report",
                    source,
                }
            })?;
            writeln!(stdout, "{rendered}").map_err(|source| ArlogError::Io {
                context: "write machine relay revoke JSON",
                source,
            })?;
        } else {
            writeln!(
                stdout,
                "REVOKED machine `{machine_id}` on relay {relay_label} (workspace: {}, admin_seq: {}, local_revoked: {}): {reason}",
                resp.workspace_id, resp.admin_seq, local_updated
            )
            .map_err(|source| ArlogError::Io {
                context: "write machine relay revoke output",
                source,
            })?;
        }
        return Ok(EXIT_OK);
    }

    store.update_machine_registry(|existing| {
        let mut reg = existing.ok_or_else(|| ArlogError::MachineNotFound {
            machine_id: machine_id.clone(),
        })?;
        reg.revoke(&machine_id, revoked_at.clone(), reason.clone())?;
        Ok((reg, ()))
    })?;

    if args.json {
        #[derive(serde::Serialize)]
        struct MachineLocalRevokeReport<'a> {
            machine_id: &'a str,
            reason: &'a str,
            local_revoked: bool,
        }
        let report = MachineLocalRevokeReport {
            machine_id: &machine_id,
            reason: &reason,
            local_revoked: true,
        };
        let rendered =
            serde_json::to_string_pretty(&report).map_err(|source| ArlogError::Serialization {
                context: "serialize machine revoke report",
                source,
            })?;
        writeln!(stdout, "{rendered}").map_err(|source| ArlogError::Io {
            context: "write machine revoke JSON",
            source,
        })?;
    } else {
        writeln!(stdout, "REVOKED machine `{machine_id}` ({reason})").map_err(|source| {
            ArlogError::Io {
                context: "write machine revoke output",
                source,
            }
        })?;
    }
    Ok(EXIT_OK)
}

fn handle_key_export_recovery<RIn: BufRead, WOut: Write>(
    args: KeyExportRecoveryArgs,
    workspace_root: &Path,
    store: &FileStore<Blake3Hasher, SystemClock>,
    stdin: &mut RIn,
    stdout: &mut WOut,
) -> Result<u8, ArlogError> {
    if args.passphrase_stdin && args.wrap_passphrase_stdin {
        return Err(ArlogError::InvalidInput {
            field: "passphrase",
            reason: "cannot use both --passphrase-stdin and --wrap-passphrase-stdin",
        });
    }
    let Some(reg) = store.load_machine_registry()? else {
        return Err(ArlogError::MachineNotInitialized);
    };
    let unlock_pass = resolve_optional_passphrase_with_stdin(
        PassphraseInput::new(args.passphrase, args.passphrase_file, args.passphrase_stdin),
        PASSPHRASE_ENV_VAR,
        "passphrase",
        stdin,
    )?;
    let wrap_pass = resolve_optional_passphrase_with_stdin(
        PassphraseInput::new(
            args.wrap_passphrase,
            args.wrap_passphrase_file,
            args.wrap_passphrase_stdin,
        ),
        WRAP_PASSPHRASE_ENV_VAR,
        "wrap_passphrase",
        stdin,
    )?;

    let keystore = FileKeystore::open_for_workspace(resolve_keystore_dir()?, workspace_root)?;
    let master_key = keystore.load_workspace_key(&reg.workspace_id, unlock_pass.as_ref())?;
    let token = encode_recovery_token(&reg.workspace_id, &master_key, wrap_pass.as_ref())?;

    writeln!(stdout, "{}", token.as_str()).map_err(|source| ArlogError::Io {
        context: "write recovery token output",
        source,
    })?;
    Ok(EXIT_OK)
}

fn handle_key_import_recovery<RIn: BufRead, WOut: Write>(
    args: KeyImportRecoveryArgs,
    workspace_root: &Path,
    store: &FileStore<Blake3Hasher, SystemClock>,
    stdin: &mut RIn,
    stdout: &mut WOut,
) -> Result<u8, ArlogError> {
    if args.passphrase_stdin && args.lock_passphrase_stdin {
        return Err(ArlogError::InvalidInput {
            field: "passphrase",
            reason: "cannot use both --passphrase-stdin and --lock-passphrase-stdin",
        });
    }
    let token_raw = read_token_arg(args.token, args.token_file, MAX_RECOVERY_TOKEN_BYTES)?;

    let token_pass = resolve_optional_passphrase_with_stdin(
        PassphraseInput::new(args.passphrase, args.passphrase_file, args.passphrase_stdin),
        PASSPHRASE_ENV_VAR,
        "passphrase",
        stdin,
    )?;
    let lock_pass = resolve_optional_passphrase_with_stdin(
        PassphraseInput::new(
            args.lock_passphrase,
            args.lock_passphrase_file,
            args.lock_passphrase_stdin,
        ),
        LOCK_PASSPHRASE_ENV_VAR,
        "lock_passphrase",
        stdin,
    )?;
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

fn handle_key_init_root<RIn: BufRead, WOut: Write>(
    args: KeyInitRootArgs,
    workspace_root: &Path,
    store: &FileStore<Blake3Hasher, SystemClock>,
    stdin: &mut RIn,
    stdout: &mut WOut,
) -> Result<u8, ArlogError> {
    let Some(reg) = store.load_machine_registry()? else {
        return Err(ArlogError::MachineNotInitialized);
    };
    let passphrase = resolve_optional_passphrase_with_stdin(
        PassphraseInput::new(args.passphrase, args.passphrase_file, args.passphrase_stdin),
        PASSPHRASE_ENV_VAR,
        "passphrase",
        stdin,
    )?;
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

fn handle_key_export_root<RIn: BufRead, WOut: Write>(
    args: KeyExportRecoveryArgs,
    workspace_root: &Path,
    store: &FileStore<Blake3Hasher, SystemClock>,
    stdin: &mut RIn,
    stdout: &mut WOut,
) -> Result<u8, ArlogError> {
    if args.passphrase_stdin && args.wrap_passphrase_stdin {
        return Err(ArlogError::InvalidInput {
            field: "passphrase",
            reason: "cannot use both --passphrase-stdin and --wrap-passphrase-stdin",
        });
    }
    let Some(reg) = store.load_machine_registry()? else {
        return Err(ArlogError::MachineNotInitialized);
    };
    let unlock_pass = resolve_optional_passphrase_with_stdin(
        PassphraseInput::new(args.passphrase, args.passphrase_file, args.passphrase_stdin),
        PASSPHRASE_ENV_VAR,
        "passphrase",
        stdin,
    )?;
    let wrap_pass = resolve_optional_passphrase_with_stdin(
        PassphraseInput::new(
            args.wrap_passphrase,
            args.wrap_passphrase_file,
            args.wrap_passphrase_stdin,
        ),
        WRAP_PASSPHRASE_ENV_VAR,
        "wrap_passphrase",
        stdin,
    )?;
    let keystore = FileKeystore::open_for_workspace(resolve_keystore_dir()?, workspace_root)?;
    let seed = keystore.load_root_seed(&reg.workspace_id, unlock_pass.as_ref())?;
    let token = encode_root_token(&reg.workspace_id, &seed, wrap_pass.as_ref())?;
    writeln!(stdout, "{}", token.as_str()).map_err(|source| ArlogError::Io {
        context: "write root token output",
        source,
    })?;
    Ok(EXIT_OK)
}

fn handle_key_import_root<RIn: BufRead, WOut: Write>(
    args: KeyImportRecoveryArgs,
    workspace_root: &Path,
    store: &FileStore<Blake3Hasher, SystemClock>,
    stdin: &mut RIn,
    stdout: &mut WOut,
) -> Result<u8, ArlogError> {
    if args.passphrase_stdin && args.lock_passphrase_stdin {
        return Err(ArlogError::InvalidInput {
            field: "passphrase",
            reason: "cannot use both --passphrase-stdin and --lock-passphrase-stdin",
        });
    }
    let token_raw = read_token_arg(args.token, args.token_file, MAX_RELAY_TOKEN_BYTES)?;
    let token_pass = resolve_optional_passphrase_with_stdin(
        PassphraseInput::new(args.passphrase, args.passphrase_file, args.passphrase_stdin),
        PASSPHRASE_ENV_VAR,
        "passphrase",
        stdin,
    )?;
    let lock_pass = resolve_optional_passphrase_with_stdin(
        PassphraseInput::new(
            args.lock_passphrase,
            args.lock_passphrase_file,
            args.lock_passphrase_stdin,
        ),
        LOCK_PASSPHRASE_ENV_VAR,
        "lock_passphrase",
        stdin,
    )?;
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
            let mut opts = OpenOptions::new();
            opts.read(true);
            #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.custom_flags(0x0800 | 0x20000); // O_NONBLOCK | O_NOFOLLOW
            }
            #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.custom_flags(0x0800 | 0x8000); // O_NONBLOCK | O_NOFOLLOW (0o100000)
            }
            #[cfg(target_os = "macos")]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.custom_flags(0x0004 | 0x0100); // O_NONBLOCK | O_NOFOLLOW
            }
            let file = opts.open(&path).map_err(|source| {
                if is_symlink_loop_io_err(&source) {
                    ArlogError::InvalidRecoveryToken {
                        reason: "token file must be a regular non-symlink file",
                    }
                } else {
                    ArlogError::Io {
                        context: "open token file",
                        source,
                    }
                }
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

pub(crate) fn resolve_optional_passphrase_with_stdin<R: BufRead>(
    input: PassphraseInput,
    env_var: &'static str,
    field: &'static str,
    stdin: &mut R,
) -> Result<Option<Zeroizing<String>>, ArlogError> {
    let source_count = usize::from(input.value.is_some())
        + usize::from(input.file.is_some())
        + usize::from(input.stdin);
    if source_count > 1 {
        return Err(ArlogError::InvalidInput {
            field,
            reason: "specify at most one passphrase source (value, --*-file, or --*-stdin)",
        });
    }

    if let Some(val) = input.value {
        if val.is_empty() {
            return Err(ArlogError::InvalidInput {
                field,
                reason: "passphrase must not be empty",
            });
        }
        if val.len() > MAX_PASSPHRASE_BYTES {
            return Err(ArlogError::InvalidInput {
                field,
                reason: "passphrase exceeds maximum size of 4096 bytes",
            });
        }
        return Ok(Some(val));
    }

    if let Some(path) = input.file {
        return read_passphrase_file_secure(&path, field).map(Some);
    }

    if input.stdin {
        return read_passphrase_stdin_bounded(stdin, field).map(Some);
    }

    if let Ok(env_val) = std::env::var(env_var) {
        let env_val = Zeroizing::new(env_val);
        if !env_val.is_empty() {
            if env_val.len() > MAX_PASSPHRASE_BYTES {
                return Err(ArlogError::InvalidInput {
                    field,
                    reason: "environment passphrase exceeds maximum size of 4096 bytes",
                });
            }
            return Ok(Some(env_val));
        }
    }
    Ok(None)
}

fn read_passphrase_file_secure(
    path: &Path,
    field: &'static str,
) -> Result<Zeroizing<String>, ArlogError> {
    let max_u64 = MAX_PASSPHRASE_BYTES as u64;
    let lmeta = fs::symlink_metadata(path).map_err(|source| ArlogError::Io {
        context: "stat passphrase file",
        source,
    })?;
    if lmeta.file_type().is_symlink() || !lmeta.file_type().is_file() {
        return Err(ArlogError::InvalidInput {
            field,
            reason: "passphrase file must be a regular non-symlink file",
        });
    }
    if lmeta.len() > max_u64 {
        return Err(ArlogError::InvalidInput {
            field,
            reason: "passphrase file exceeds maximum size of 4096 bytes",
        });
    }

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(0x0800 | 0x20000); // O_NONBLOCK | O_NOFOLLOW
    }
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(0x0800 | 0x8000); // O_NONBLOCK | O_NOFOLLOW (0o100000)
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(0x0004 | 0x0100); // O_NONBLOCK | O_NOFOLLOW
    }

    let file = opts.open(path).map_err(|source| {
        if is_symlink_loop_io_err(&source) {
            ArlogError::InvalidInput {
                field,
                reason: "passphrase file must be a regular non-symlink file",
            }
        } else {
            ArlogError::Io {
                context: "open passphrase file",
                source,
            }
        }
    })?;
    let fmeta = file.metadata().map_err(|source| ArlogError::Io {
        context: "stat opened passphrase file",
        source,
    })?;
    if !fmeta.is_file() {
        return Err(ArlogError::InvalidInput {
            field,
            reason: "passphrase file must be a regular file",
        });
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if lmeta.dev() != fmeta.dev() || lmeta.ino() != fmeta.ino() {
            return Err(ArlogError::InvalidInput {
                field,
                reason: "passphrase file changed concurrently during open",
            });
        }
        let mode = fmeta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(ArlogError::InvalidInput {
                field,
                reason: "passphrase file must have owner-only Unix permissions (0600 or 0400)",
            });
        }
    }
    if fmeta.len() > max_u64 {
        return Err(ArlogError::InvalidInput {
            field,
            reason: "passphrase file exceeds maximum size of 4096 bytes",
        });
    }

    let mut raw = Zeroizing::new(Vec::with_capacity(
        usize::try_from(fmeta.len()).unwrap_or(0),
    ));
    file.take(max_u64.saturating_add(1))
        .read_to_end(&mut raw)
        .map_err(|source| ArlogError::Io {
            context: "read passphrase file",
            source,
        })?;
    parse_bounded_passphrase_bytes(&raw, field)
}

fn read_passphrase_stdin_bounded<R: BufRead>(
    stdin: &mut R,
    field: &'static str,
) -> Result<Zeroizing<String>, ArlogError> {
    let max_u64 = MAX_PASSPHRASE_BYTES as u64;
    let mut raw = Zeroizing::new(Vec::new());
    stdin
        .take(max_u64.saturating_add(1))
        .read_to_end(&mut raw)
        .map_err(|source| ArlogError::Io {
            context: "read passphrase from stdin",
            source,
        })?;
    parse_bounded_passphrase_bytes(&raw, field)
}

fn parse_bounded_passphrase_bytes(
    raw: &[u8],
    field: &'static str,
) -> Result<Zeroizing<String>, ArlogError> {
    if raw.len() > MAX_PASSPHRASE_BYTES {
        return Err(ArlogError::InvalidInput {
            field,
            reason: "passphrase exceeds maximum size of 4096 bytes",
        });
    }
    let decoded = std::str::from_utf8(raw).map_err(|_| ArlogError::InvalidInput {
        field,
        reason: "passphrase must be valid UTF-8",
    })?;
    let stripped = if let Some(s) = decoded.strip_suffix("\r\n") {
        s
    } else if let Some(s) = decoded.strip_suffix('\n') {
        s
    } else {
        decoded
    };
    if stripped.is_empty() || stripped.chars().all(|c| c == '\r' || c == '\n') {
        return Err(ArlogError::InvalidInput {
            field,
            reason: "passphrase must not be empty",
        });
    }
    Ok(Zeroizing::new(stripped.to_owned()))
}

fn is_symlink_loop_io_err(err: &io::Error) -> bool {
    #[cfg(target_os = "linux")]
    {
        err.raw_os_error() == Some(40) // ELOOP
    }
    #[cfg(target_os = "macos")]
    {
        err.raw_os_error() == Some(62) // ELOOP
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = err;
        false
    }
}
