use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, Write};
use std::path::Path;
use std::sync::Arc;

use serde::Serialize;

use crate::adapters::outbound::crypto::{
    Ed25519EventSigner, Ed25519SignatureVerifier, FileKeystore, open_and_verify_sync_bundle,
    parse_sync_bundle_envelope, resolve_keystore_dir, seal_sync_bundle, verify_bundle_signature,
};
use crate::adapters::outbound::relay::logical_digest_from_payload;
use crate::adapters::outbound::{
    Blake3Hasher, FileStore, GitRefSyncTransport, RelayClientStateStore, RelaySyncTransport,
    SystemClock, parse_relay_url, redact_relay_url,
};
use crate::core::domain::{
    BranchSyncSummary, MAX_ENROLLED_MACHINES, MachineRegistry, RemoteMachineRefStatus,
    RemoteRefSyncState, RemoteRefTrustStatus, RemoteSyncRef, SyncBundleHeader, SyncHeadPointer,
    SyncTarget, format_machine_sync_ref, validate_git_remote_name, validate_machine_id,
    validate_relay_timeout_secs, validate_sync_timeout_secs, validate_workspace_id,
};
use crate::core::ports::{Clock, EventSigner, SyncTransport};
use crate::core::services::{apply_plan_to_snapshot, plan_sync_import, verify_event_attestations};
use crate::error::ArlogError;

use super::EXIT_OK;
use super::args::{SyncPullArgs, SyncPushArgs, SyncStatusArgs};
use super::machine::{PASSPHRASE_ENV_VAR, PassphraseInput, resolve_optional_passphrase_with_stdin};
use super::sync::format_branch_outcome;
use super::sync_remote_config::{
    persist_workspace_default_target, preflight_workspace_default_target,
    resolve_workspace_sync_target,
};

#[derive(Debug, Serialize)]
struct SyncPushReport {
    remote: String,
    remote_ref: String,
    commit_oid: String,
    bundle_id: String,
    workspace_id: String,
    sender_machine_id: String,
    sender_key_id: String,
    sessions: usize,
    branches: usize,
    events: usize,
    bytes: usize,
}

#[derive(Debug, Serialize)]
struct SyncPullPeerReport {
    machine_id: String,
    remote_ref: String,
    commit_oid: String,
    bundle_id: String,
    applied: bool,
    machines_changed: usize,
    new_head: Option<SyncHeadPointer>,
    outcomes: Vec<BranchSyncSummary>,
}

#[derive(Debug, Serialize)]
struct SyncPullReport {
    remote: String,
    workspace_id: String,
    dry_run: bool,
    applied: bool,
    peers: Vec<SyncPullPeerReport>,
}

#[derive(Debug, Serialize)]
struct SyncStatusReport {
    remote: String,
    remote_url: String,
    offline: bool,
    workspace_id: Option<String>,
    local_machine_id: Option<String>,
    local_ref: Option<String>,
    refs: Vec<RemoteMachineRefStatus>,
}

pub(crate) fn handle_sync_push<RIn: BufRead, WOut: Write>(
    args: SyncPushArgs,
    workspace_root: &Path,
    store: &FileStore<Blake3Hasher, SystemClock>,
    clock: &SystemClock,
    stdin: &mut RIn,
    stdout: &mut WOut,
) -> Result<u8, ArlogError> {
    let resolved = resolve_workspace_sync_target(
        workspace_root,
        args.relay.as_deref(),
        args.remote.as_deref(),
    )?;
    let set_default_target = if args.set_default {
        preflight_workspace_default_target(workspace_root)?;
        Some(resolved.target.clone())
    } else {
        None
    };

    let passphrase_input =
        PassphraseInput::new(args.passphrase, args.passphrase_file, args.passphrase_stdin);

    let report = match resolved.target {
        SyncTarget::Relay { url: relay_url } => {
            let endpoint = parse_relay_url(&relay_url)?;
            validate_relay_timeout_secs(args.timeout)?;
            let passphrase = resolve_optional_passphrase_with_stdin(
                passphrase_input,
                PASSPHRASE_ENV_VAR,
                "passphrase",
                stdin,
            )?;
            let keystore =
                FileKeystore::open_for_workspace(resolve_keystore_dir()?, workspace_root)?;
            let signer = Arc::new(keystore.load_device_signer()?);
            let normalized_url = endpoint.normalized_url.clone();
            let state_store = RelayClientStateStore::open(keystore.root(), workspace_root)?;
            let transport = RelaySyncTransport::new(
                endpoint,
                args.timeout,
                Arc::clone(&signer),
                state_store.clone(),
                SystemClock::new(),
            )?;
            handle_sync_push_with_transport(
                &transport,
                Some((&state_store, normalized_url.as_str())),
                &keystore,
                &signer,
                passphrase.as_ref(),
                store,
                clock,
            )?
        }
        SyncTarget::Git { remote } => {
            validate_git_remote_name(&remote)?;
            validate_sync_timeout_secs(args.timeout)?;
            let transport = GitRefSyncTransport::new(workspace_root, remote, args.timeout)?;
            let passphrase = resolve_optional_passphrase_with_stdin(
                passphrase_input,
                PASSPHRASE_ENV_VAR,
                "passphrase",
                stdin,
            )?;
            let keystore =
                FileKeystore::open_for_workspace(resolve_keystore_dir()?, workspace_root)?;
            let signer = keystore.load_device_signer()?;
            handle_sync_push_with_transport(
                &transport,
                None,
                &keystore,
                &signer,
                passphrase.as_ref(),
                store,
                clock,
            )?
        }
    };

    if let Some(target) = set_default_target {
        persist_workspace_default_target(workspace_root, target)?;
    }

    emit_push_report(stdout, &report, args.json)
}

#[allow(clippy::too_many_arguments)]
fn handle_sync_push_with_transport<T: SyncTransport>(
    transport: &T,
    relay_state_ctx: Option<(&RelayClientStateStore, &str)>,
    keystore: &FileKeystore,
    signer: &Ed25519EventSigner,
    passphrase: Option<&zeroize::Zeroizing<String>>,
    store: &FileStore<Blake3Hasher, SystemClock>,
    clock: &SystemClock,
) -> Result<SyncPushReport, ArlogError> {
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
                reason: "local machine is not enrolled in .arlog/machines.json (run `arlog machine init`)"
                    .to_owned(),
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

    let master_key = keystore.load_workspace_key(&payload.workspace_id, passphrase)?;
    let (header, wire) = seal_sync_bundle(
        &payload,
        &master_key,
        signer,
        clock.new_ulid(),
        clock.utc_rfc3339(),
    )?;

    let pushed = transport.push_bundle(&payload.workspace_id, &local_mid, &wire)?;
    if let Some((state_store, relay_url)) = relay_state_ctx
        && let Ok(logical) = logical_digest_from_payload(&payload)
    {
        let logical_hex = blake3::Hash::from(logical).to_hex().to_string();
        let _ = state_store.record_pushed_logical_digest(
            relay_url,
            &payload.workspace_id,
            &local_mid,
            &logical_hex,
        );
    }
    Ok(SyncPushReport {
        remote: transport.remote_name().to_owned(),
        remote_ref: pushed.ref_name,
        commit_oid: pushed.commit_oid,
        bundle_id: header.bundle_id,
        workspace_id: header.workspace_id,
        sender_machine_id: header.sender_machine_id,
        sender_key_id: header.sender_key_id,
        sessions: payload.sessions.len(),
        branches: payload.total_branches(),
        events: payload.total_events(),
        bytes: wire.len(),
    })
}

fn emit_push_report<WOut: Write>(
    stdout: &mut WOut,
    report: &SyncPushReport,
    json_mode: bool,
) -> Result<u8, ArlogError> {
    if json_mode {
        write_pretty_json(stdout, report, "serialize sync push report")?;
    } else {
        writeln!(
            stdout,
            "PUSHED E2EE sync snapshot {} ({} bytes) -> {} {}",
            report.bundle_id, report.bytes, report.remote, report.remote_ref
        )
        .map_err(|source| ArlogError::Io {
            context: "write sync push summary",
            source,
        })?;
        writeln!(
            stdout,
            "  commit: {} | workspace: {} | sender: {} ({}) | sessions: {} | branches: {} | events: {}",
            short_oid(&report.commit_oid),
            report.workspace_id,
            report.sender_machine_id,
            report.sender_key_id,
            report.sessions,
            report.branches,
            report.events
        )
        .map_err(|source| ArlogError::Io {
            context: "write sync push summary",
            source,
        })?;
    }

    Ok(EXIT_OK)
}

pub(crate) fn handle_sync_pull<RIn: BufRead, WOut: Write, WErr: Write>(
    args: SyncPullArgs,
    workspace_root: &Path,
    store: &FileStore<Blake3Hasher, SystemClock>,
    stdin: &mut RIn,
    stdout: &mut WOut,
    stderr: &mut WErr,
) -> Result<u8, ArlogError> {
    if let Some(mid) = &args.machine {
        validate_machine_id(mid)?;
    }
    if let Some(ws) = &args.workspace_id {
        validate_workspace_id(ws)?;
    }

    let resolved = resolve_workspace_sync_target(
        workspace_root,
        args.relay.as_deref(),
        args.remote.as_deref(),
    )?;
    let set_default_target = if args.set_default && !args.dry_run {
        preflight_workspace_default_target(workspace_root)?;
        Some(resolved.target.clone())
    } else {
        None
    };

    let passphrase_input =
        PassphraseInput::new(args.passphrase, args.passphrase_file, args.passphrase_stdin);

    let report = match resolved.target {
        SyncTarget::Relay { url: relay_url } => {
            let endpoint = parse_relay_url(&relay_url)?;
            validate_relay_timeout_secs(args.timeout)?;
            let keystore =
                FileKeystore::open_for_workspace(resolve_keystore_dir()?, workspace_root)?;
            let signer = Arc::new(keystore.load_device_signer()?);
            let local_machine_id = signer.machine_id().map(str::to_owned);
            let state_store = RelayClientStateStore::open(keystore.root(), workspace_root)?;
            let transport = RelaySyncTransport::new(
                endpoint,
                args.timeout,
                signer,
                state_store,
                SystemClock::new(),
            )?;
            handle_sync_pull_with_transport(
                &transport,
                &keystore,
                local_machine_id,
                args.machine,
                args.workspace_id,
                passphrase_input,
                args.dry_run,
                store,
                stdin,
                stderr,
            )?
        }
        SyncTarget::Git { remote } => {
            let transport = GitRefSyncTransport::new(workspace_root, remote, args.timeout)?;
            let keystore =
                FileKeystore::open_for_workspace(resolve_keystore_dir()?, workspace_root)?;
            let local_machine_id = match keystore.load_device_signer() {
                Ok(s) => s.machine_id().map(str::to_owned),
                Err(ArlogError::MachineNotInitialized) => None,
                Err(err) => return Err(err),
            };
            handle_sync_pull_with_transport(
                &transport,
                &keystore,
                local_machine_id,
                args.machine,
                args.workspace_id,
                passphrase_input,
                args.dry_run,
                store,
                stdin,
                stderr,
            )?
        }
    };

    if let Some(target) = set_default_target {
        persist_workspace_default_target(workspace_root, target)?;
    }

    emit_pull_report(stdout, &report, args.json)
}

#[allow(clippy::too_many_arguments)]
fn handle_sync_pull_with_transport<T: SyncTransport, RIn: BufRead, WErr: Write>(
    transport: &T,
    keystore: &FileKeystore,
    local_machine_id: Option<String>,
    machine_filter: Option<String>,
    workspace_id_flag: Option<String>,
    passphrase_input: PassphraseInput,
    dry_run: bool,
    store: &FileStore<Blake3Hasher, SystemClock>,
    stdin: &mut RIn,
    stderr: &mut WErr,
) -> Result<SyncPullReport, ArlogError> {
    let local_registry = store.load_machine_registry()?;

    let (workspace_id, remote_refs) = resolve_pull_workspace_and_refs(
        transport,
        keystore,
        local_registry.as_ref(),
        workspace_id_flag.as_deref(),
    )?;

    let target_refs = select_target_pull_refs(
        remote_refs,
        machine_filter.as_deref(),
        local_registry.is_some(),
        local_machine_id.as_deref(),
        transport.remote_name(),
    )?;

    let passphrase = resolve_optional_passphrase_with_stdin(
        passphrase_input,
        PASSPHRASE_ENV_VAR,
        "passphrase",
        stdin,
    )?;

    if target_refs.is_empty() {
        return Ok(SyncPullReport {
            remote: transport.remote_name().to_owned(),
            workspace_id,
            dry_run,
            applied: false,
            peers: Vec::new(),
        });
    }

    // Fail closed BEFORE fetching any remote blobs (prevents up to 4 GiB RAM/bandwidth DoS):
    // 1. Workspace key must already exist in local external keystore.
    if !keystore.has_workspace_key(&workspace_id) {
        return Err(ArlogError::KeystoreCryptoError {
            context: "locate workspace E2EE key before sync pull",
            reason: format!(
                "workspace E2EE key for `{workspace_id}` not found in keystore (run `arlog key import-recovery` first)"
            ),
        });
    }
    // 2. Peer ref count cannot exceed MAX_ENROLLED_MACHINES (32).
    if target_refs.len() > MAX_ENROLLED_MACHINES {
        return Err(ArlogError::MachineLimitExceeded {
            max: MAX_ENROLLED_MACHINES,
        });
    }
    // 3. In an enrolled workspace, reject already-revoked refs or all-untrusted sets pre-fetch.
    if let Some(reg) = &local_registry {
        let mut active_known = 0usize;
        for rref in &target_refs {
            if let Some(rec) = reg.machines.get(&rref.machine_id) {
                if rec.is_revoked() {
                    return Err(ArlogError::SignatureVerificationFailed {
                        seq: None,
                        machine_id: rref.machine_id.clone(),
                        reason: "remote peer machine is already revoked in .arlog/machines.json"
                            .to_owned(),
                    });
                }
                active_known = active_known.saturating_add(1);
            }
        }
        if active_known == 0 {
            let first_mid = target_refs
                .first()
                .map(|r| r.machine_id.clone())
                .unwrap_or_default();
            return Err(ArlogError::SignatureVerificationFailed {
                seq: None,
                machine_id: first_mid,
                reason: "no targeted remote ref belongs to a machine currently trusted in .arlog/machines.json (run `arlog machine trust` first)".to_owned(),
            });
        }
    }

    // Fetch all targeted bundles and perform envelope + ref-binding + pre-KDF signature checks.
    struct FetchedPeer {
        remote_ref: RemoteSyncRef,
        wire: Vec<u8>,
        created_at: String,
        known_in_local_reg: bool,
    }

    let mut fetched = Vec::with_capacity(target_refs.len());
    let mut verified_known_count = 0usize;
    for rref in target_refs {
        let wire = transport.fetch_bundle(&rref)?;
        let parsed = parse_sync_bundle_envelope(&wire)?;
        if parsed.header.workspace_id != workspace_id {
            return Err(ArlogError::SyncBundleInvalid {
                reason: format!(
                    "remote ref `{}` bundle workspace_id `{}` does not match `{workspace_id}`",
                    rref.ref_name, parsed.header.workspace_id
                ),
            });
        }
        if parsed.header.sender_machine_id != rref.machine_id {
            return Err(ArlogError::SyncBundleInvalid {
                reason: format!(
                    "remote ref `{}` sender_machine_id `{}` does not match ref machine `{}` (ref spoofing rejected)",
                    rref.ref_name, parsed.header.sender_machine_id, rref.machine_id
                ),
            });
        }
        let mut known = false;
        if let Some(reg) = &local_registry
            && reg.machines.contains_key(&rref.machine_id)
        {
            verify_bundle_signature(&parsed, reg)?;
            known = true;
            verified_known_count = verified_known_count.saturating_add(1);
        }
        fetched.push(FetchedPeer {
            created_at: parsed.header.created_at,
            known_in_local_reg: known,
            remote_ref: rref,
            wire,
        });
    }

    if local_registry.is_some() && verified_known_count == 0 {
        let first_mid = fetched
            .first()
            .map(|f| f.remote_ref.machine_id.clone())
            .unwrap_or_default();
        return Err(ArlogError::SignatureVerificationFailed {
            seq: None,
            machine_id: first_mid,
            reason: "no fetched remote bundle is signed by a machine currently trusted in .arlog/machines.json (run `arlog machine trust` first)".to_owned(),
        });
    }

    // Deterministic order: already-trusted peers first (so newly enrolled peers become trusted
    // during rolling validation), then chronological `created_at ASC`, then `machine_id ASC`.
    fetched.sort_by(|a, b| {
        b.known_in_local_reg
            .cmp(&a.known_in_local_reg)
            .then_with(|| a.created_at.cmp(&b.created_at))
            .then_with(|| a.remote_ref.machine_id.cmp(&b.remote_ref.machine_id))
    });

    let master_key = keystore.load_workspace_key(&workspace_id, passphrase.as_ref())?;

    let (plans, headers): (Vec<_>, Vec<SyncBundleHeader>) =
        store.execute_sync_import_batch(dry_run, |local| {
            let mut working = local.clone();
            let mut plans = Vec::with_capacity(fetched.len());
            let mut headers = Vec::with_capacity(fetched.len());

            for item in &fetched {
                let (hdr, payload) = open_and_verify_sync_bundle(
                    &item.wire,
                    working.machines.as_ref(),
                    &master_key,
                )?;
                let plan = plan_sync_import(
                    &working,
                    &payload,
                    &hdr.sender_machine_id,
                    local_machine_id.as_deref(),
                    &Blake3Hasher,
                    &Ed25519SignatureVerifier,
                )?;
                apply_plan_to_snapshot(&mut working, &plan);
                plans.push(plan);
                headers.push(hdr);
            }

            // Monotonic revocation safety across a multi-peer batch:
            // 1. Every bundle sender in the batch must remain active in the final merged registry.
            // 2. Every newly imported event across ALL plans must re-verify against the final
            //    merged registry (blocking transitive revoked-machine event smuggling when Peer A
            //    carries events from Machine C while Peer B revokes Machine C in the same batch).
            if let Some(final_reg) = &working.machines {
                for hdr in &headers {
                    if final_reg.get_active(&hdr.sender_machine_id).is_none() {
                        return Err(ArlogError::SignatureVerificationFailed {
                            seq: None,
                            machine_id: hdr.sender_machine_id.clone(),
                            reason: "bundle sender machine is revoked in merged workspace registry"
                                .to_owned(),
                        });
                    }
                }
                for plan in &plans {
                    for bw in &plan.new_branches {
                        let _ = verify_event_attestations(
                            &bw.branch,
                            &bw.local_events,
                            Some(final_reg),
                            &Ed25519SignatureVerifier,
                        )?;
                    }
                    for bw in &plan.replaced_branches {
                        let _ = verify_event_attestations(
                            &bw.branch,
                            &bw.local_events,
                            Some(final_reg),
                            &Ed25519SignatureVerifier,
                        )?;
                    }
                    for ff in &plan.fast_forwards {
                        let _ = verify_event_attestations(
                            &ff.branch,
                            &ff.appended_events,
                            Some(final_reg),
                            &Ed25519SignatureVerifier,
                        )?;
                    }
                }
            }

            Ok((plans, headers))
        })?;

    if !dry_run {
        for item in &fetched {
            if let Err(err) = transport.record_fetched_tracking_ref(&item.remote_ref) {
                let _ = writeln!(
                    stderr,
                    "warning: synced ledger committed, but updating local tracking ref for `{}` failed: {err}",
                    item.remote_ref.machine_id
                );
            }
        }
    }

    let mut any_applied = false;
    let mut peer_reports = Vec::with_capacity(plans.len());
    for ((item, plan), hdr) in fetched.into_iter().zip(plans).zip(headers) {
        let applied = !dry_run && plan.has_changes();
        if applied {
            any_applied = true;
        }
        peer_reports.push(SyncPullPeerReport {
            machine_id: item.remote_ref.machine_id,
            remote_ref: item.remote_ref.ref_name,
            commit_oid: item.remote_ref.commit_oid,
            bundle_id: hdr.bundle_id,
            applied,
            machines_changed: plan.machines_changed,
            new_head: plan.new_head,
            outcomes: plan.outcomes,
        });
    }

    Ok(SyncPullReport {
        remote: transport.remote_name().to_owned(),
        workspace_id,
        dry_run,
        applied: any_applied,
        peers: peer_reports,
    })
}

struct RelayOfflineStatusTransport {
    remote_label: String,
    normalized_url: String,
    state_store: RelayClientStateStore,
}

impl SyncTransport for RelayOfflineStatusTransport {
    fn remote_name(&self) -> &str {
        &self.remote_label
    }

    fn remote_url_redacted(&self) -> Result<String, ArlogError> {
        Ok(self.remote_label.clone())
    }

    fn list_remote_refs(
        &self,
        _workspace_id: Option<&str>,
    ) -> Result<Vec<RemoteSyncRef>, ArlogError> {
        Ok(Vec::new())
    }

    fn list_local_tracking_refs(
        &self,
        workspace_id: &str,
    ) -> Result<BTreeMap<String, String>, ArlogError> {
        self.state_store
            .tracked_peers(&self.normalized_url, workspace_id)
    }

    fn push_bundle(
        &self,
        _workspace_id: &str,
        _machine_id: &str,
        _wire: &[u8],
    ) -> Result<RemoteSyncRef, ArlogError> {
        Err(ArlogError::ReadOnlyMode {
            action: "relay offline status".to_owned(),
        })
    }

    fn fetch_bundle(&self, _remote_ref: &RemoteSyncRef) -> Result<Vec<u8>, ArlogError> {
        Err(ArlogError::ReadOnlyMode {
            action: "relay offline status".to_owned(),
        })
    }

    fn record_fetched_tracking_ref(&self, _remote_ref: &RemoteSyncRef) -> Result<(), ArlogError> {
        Err(ArlogError::ReadOnlyMode {
            action: "relay offline status".to_owned(),
        })
    }
}

pub(crate) fn handle_sync_status<WOut: Write>(
    args: SyncStatusArgs,
    workspace_root: &Path,
    store: &FileStore<Blake3Hasher, SystemClock>,
    stdout: &mut WOut,
) -> Result<u8, ArlogError> {
    if let Some(ws) = &args.workspace_id {
        validate_workspace_id(ws)?;
    }

    let resolved = resolve_workspace_sync_target(
        workspace_root,
        args.relay.as_deref(),
        args.remote.as_deref(),
    )?;

    match resolved.target {
        SyncTarget::Relay { url: relay_url } => {
            let endpoint = parse_relay_url(&relay_url)?;
            validate_relay_timeout_secs(args.timeout)?;
            let keystore =
                FileKeystore::open_for_workspace(resolve_keystore_dir()?, workspace_root)?;
            let state_store = RelayClientStateStore::open(keystore.root(), workspace_root)?;
            if args.offline {
                let local_machine_id = match keystore.load_device_signer() {
                    Ok(s) => s.machine_id().map(str::to_owned),
                    Err(ArlogError::MachineNotInitialized) => None,
                    Err(err) => return Err(err),
                };
                let transport = RelayOfflineStatusTransport {
                    remote_label: redact_relay_url(&endpoint.normalized_url),
                    normalized_url: endpoint.normalized_url,
                    state_store,
                };
                handle_sync_status_with_transport(
                    &transport,
                    &keystore,
                    local_machine_id,
                    args.workspace_id,
                    true,
                    args.json,
                    store,
                    stdout,
                )
            } else {
                let signer = Arc::new(keystore.load_device_signer()?);
                let local_machine_id = signer.machine_id().map(str::to_owned);
                let transport = RelaySyncTransport::new(
                    endpoint,
                    args.timeout,
                    signer,
                    state_store,
                    SystemClock::new(),
                )?;
                handle_sync_status_with_transport(
                    &transport,
                    &keystore,
                    local_machine_id,
                    args.workspace_id,
                    false,
                    args.json,
                    store,
                    stdout,
                )
            }
        }
        SyncTarget::Git { remote } => {
            let transport = GitRefSyncTransport::new(workspace_root, remote, args.timeout)?;
            let keystore =
                FileKeystore::open_for_workspace(resolve_keystore_dir()?, workspace_root)?;
            let local_machine_id = match keystore.load_device_signer() {
                Ok(s) => s.machine_id().map(str::to_owned),
                Err(ArlogError::MachineNotInitialized) => None,
                Err(err) => return Err(err),
            };
            handle_sync_status_with_transport(
                &transport,
                &keystore,
                local_machine_id,
                args.workspace_id,
                args.offline,
                args.json,
                store,
                stdout,
            )
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_sync_status_with_transport<T: SyncTransport, WOut: Write>(
    transport: &T,
    keystore: &FileKeystore,
    local_machine_id: Option<String>,
    workspace_id_flag: Option<String>,
    offline: bool,
    json_mode: bool,
    store: &FileStore<Blake3Hasher, SystemClock>,
    stdout: &mut WOut,
) -> Result<u8, ArlogError> {
    let remote_url = transport.remote_url_redacted()?;
    let local_registry = store.load_machine_registry()?;

    if let (Some(reg), Some(flag_ws)) = (&local_registry, workspace_id_flag.as_deref())
        && reg.workspace_id != flag_ws
    {
        return Err(ArlogError::InvalidInput {
            field: "--workspace-id",
            reason: "does not match enrolled local workspace_id in .arlog/machines.json",
        });
    }

    let mut workspace_id = local_registry
        .as_ref()
        .map(|r| r.workspace_id.clone())
        .or(workspace_id_flag);

    let remote_refs = if offline {
        Vec::new()
    } else {
        let listed = transport.list_remote_refs(workspace_id.as_deref())?;
        if workspace_id.is_none() {
            let distinct: BTreeSet<&str> = listed.iter().map(|r| r.workspace_id.as_str()).collect();
            if distinct.len() == 1 {
                workspace_id = distinct.into_iter().next().map(str::to_owned);
            } else {
                let matching: Vec<&str> = distinct
                    .into_iter()
                    .filter(|ws| keystore.has_workspace_key(ws))
                    .collect();
                if matching.len() == 1 {
                    workspace_id = Some(matching[0].to_owned());
                }
            }
        }
        if let Some(ws) = workspace_id.as_deref() {
            listed
                .into_iter()
                .filter(|r| r.workspace_id == ws)
                .collect()
        } else {
            listed
        }
    };

    let tracking_map = match workspace_id.as_deref() {
        Some(ws) => transport.list_local_tracking_refs(ws)?,
        None => BTreeMap::new(),
    };

    let local_ref = match (workspace_id.as_deref(), local_machine_id.as_deref()) {
        (Some(ws), Some(mid)) => format_machine_sync_ref(ws, mid).ok(),
        _ => None,
    };

    let mut all_machines: BTreeSet<String> = BTreeSet::new();
    let mut remote_by_machine: BTreeMap<String, &RemoteSyncRef> = BTreeMap::new();
    for r in &remote_refs {
        all_machines.insert(r.machine_id.clone());
        remote_by_machine.insert(r.machine_id.clone(), r);
    }
    for mid in tracking_map.keys() {
        all_machines.insert(mid.clone());
    }

    let mut refs = Vec::with_capacity(all_machines.len());
    for mid in all_machines {
        let remote_entry = remote_by_machine.get(&mid).copied();
        let remote_oid = remote_entry.map(|r| r.commit_oid.clone());
        let local_tracking_oid = tracking_map.get(&mid).cloned();
        let ref_name = remote_entry
            .map(|r| r.ref_name.clone())
            .or_else(|| {
                workspace_id
                    .as_deref()
                    .and_then(|ws| format_machine_sync_ref(ws, &mid).ok())
            })
            .unwrap_or_default();
        let trust_status = classify_trust_status(&mid, local_registry.as_ref());
        let ref_state = match (&remote_oid, &local_tracking_oid) {
            (Some(r), Some(l)) if r == l => RemoteRefSyncState::Synced,
            (Some(_), Some(_)) => RemoteRefSyncState::RemoteUpdated,
            (Some(_), None) => RemoteRefSyncState::NotFetched,
            (None, Some(_)) => RemoteRefSyncState::LocalOnly,
            (None, None) => RemoteRefSyncState::NotFetched,
        };
        refs.push(RemoteMachineRefStatus {
            machine_id: mid,
            ref_name,
            remote_oid,
            local_tracking_oid,
            trust_status,
            ref_state,
        });
    }

    let report = SyncStatusReport {
        remote: transport.remote_name().to_owned(),
        remote_url,
        offline,
        workspace_id,
        local_machine_id,
        local_ref,
        refs,
    };

    if json_mode {
        write_pretty_json(stdout, &report, "serialize sync status report")?;
    } else {
        writeln!(
            stdout,
            "Sync status for remote `{}` ({}){}",
            report.remote,
            report.remote_url,
            if report.offline { " [offline]" } else { "" }
        )
        .map_err(|source| ArlogError::Io {
            context: "write sync status summary",
            source,
        })?;
        writeln!(
            stdout,
            "  workspace: {} | local_machine: {}",
            report.workspace_id.as_deref().unwrap_or("<unenrolled>"),
            report
                .local_machine_id
                .as_deref()
                .unwrap_or("<not initialized>")
        )
        .map_err(|source| ArlogError::Io {
            context: "write sync status summary",
            source,
        })?;
        if let Some(lref) = &report.local_ref {
            writeln!(stdout, "  local_ref: {lref}").map_err(|source| ArlogError::Io {
                context: "write sync status summary",
                source,
            })?;
        }
        if report.refs.is_empty() {
            writeln!(stdout, "  refs: (none)").map_err(|source| ArlogError::Io {
                context: "write sync status summary",
                source,
            })?;
        } else {
            for item in &report.refs {
                let state = match item.ref_state {
                    RemoteRefSyncState::Synced => "synced",
                    RemoteRefSyncState::RemoteUpdated => "remote-updated",
                    RemoteRefSyncState::NotFetched => "not-fetched",
                    RemoteRefSyncState::LocalOnly => "local-only",
                };
                let trust = match item.trust_status {
                    RemoteRefTrustStatus::Active => "ACTIVE",
                    RemoteRefTrustStatus::Revoked => "REVOKED",
                    RemoteRefTrustStatus::Untrusted => "UNTRUSTED",
                    RemoteRefTrustStatus::Bootstrap => "BOOTSTRAP",
                };
                writeln!(
                    stdout,
                    "  - {} [{trust}] ({state}) remote={} local={}",
                    item.machine_id,
                    item.remote_oid.as_deref().map(short_oid).unwrap_or("-"),
                    item.local_tracking_oid
                        .as_deref()
                        .map(short_oid)
                        .unwrap_or("-"),
                )
                .map_err(|source| ArlogError::Io {
                    context: "write sync status summary",
                    source,
                })?;
            }
        }
    }

    Ok(EXIT_OK)
}

fn resolve_pull_workspace_and_refs<T: SyncTransport>(
    transport: &T,
    keystore: &FileKeystore,
    local_registry: Option<&MachineRegistry>,
    flag_workspace_id: Option<&str>,
) -> Result<(String, Vec<RemoteSyncRef>), ArlogError> {
    if let Some(reg) = local_registry {
        if let Some(flag_ws) = flag_workspace_id
            && flag_ws != reg.workspace_id
        {
            return Err(ArlogError::InvalidInput {
                field: "--workspace-id",
                reason: "does not match enrolled local workspace_id in .arlog/machines.json",
            });
        }
        let refs = transport.list_remote_refs(Some(&reg.workspace_id))?;
        return Ok((reg.workspace_id.clone(), refs));
    }

    if let Some(flag_ws) = flag_workspace_id {
        let refs = transport.list_remote_refs(Some(flag_ws))?;
        if refs.is_empty() {
            return Err(ArlogError::SyncTransportFailed {
                remote: transport.remote_name().to_owned(),
                reason: format!(
                    "no remote refs found under refs/arlog/{flag_ws}/machines/* to bootstrap from"
                ),
            });
        }
        return Ok((flag_ws.to_owned(), refs));
    }

    let all_refs = transport.list_remote_refs(None)?;
    let distinct: BTreeSet<String> = all_refs.iter().map(|r| r.workspace_id.clone()).collect();
    if distinct.is_empty() {
        return Err(ArlogError::SyncTransportFailed {
            remote: transport.remote_name().to_owned(),
            reason: "no remote refs/arlog/*/machines/* snapshots found to bootstrap from"
                .to_owned(),
        });
    }
    let chosen_ws = if distinct.len() == 1 {
        distinct.into_iter().next().unwrap_or_default()
    } else {
        let matching: Vec<String> = distinct
            .into_iter()
            .filter(|ws| keystore.has_workspace_key(ws))
            .collect();
        if matching.len() == 1 {
            matching[0].clone()
        } else {
            return Err(ArlogError::InvalidInput {
                field: "--workspace-id",
                reason: "multiple workspaces found on remote; pass `--workspace-id <ULID>` to select one",
            });
        }
    };
    let filtered = all_refs
        .into_iter()
        .filter(|r| r.workspace_id == chosen_ws)
        .collect();
    Ok((chosen_ws, filtered))
}

fn select_target_pull_refs(
    remote_refs: Vec<RemoteSyncRef>,
    machine_filter: Option<&str>,
    is_enrolled: bool,
    local_machine_id: Option<&str>,
    remote_name: &str,
) -> Result<Vec<RemoteSyncRef>, ArlogError> {
    if let Some(target_mid) = machine_filter {
        let matched: Vec<RemoteSyncRef> = remote_refs
            .into_iter()
            .filter(|r| r.machine_id == target_mid)
            .collect();
        if matched.is_empty() {
            return Err(ArlogError::SyncTransportFailed {
                remote: remote_name.to_owned(),
                reason: format!("remote sync ref for machine `{target_mid}` not found"),
            });
        }
        return Ok(matched);
    }

    if is_enrolled && let Some(local_mid) = local_machine_id {
        return Ok(remote_refs
            .into_iter()
            .filter(|r| r.machine_id != local_mid)
            .collect());
    }

    Ok(remote_refs)
}

fn classify_trust_status(
    machine_id: &str,
    local_registry: Option<&MachineRegistry>,
) -> RemoteRefTrustStatus {
    let Some(reg) = local_registry else {
        return RemoteRefTrustStatus::Bootstrap;
    };
    match reg.machines.get(machine_id) {
        Some(rec) if rec.is_revoked() => RemoteRefTrustStatus::Revoked,
        Some(_) => RemoteRefTrustStatus::Active,
        None => RemoteRefTrustStatus::Untrusted,
    }
}

fn emit_pull_report<WOut: Write>(
    stdout: &mut WOut,
    report: &SyncPullReport,
    json_mode: bool,
) -> Result<u8, ArlogError> {
    if json_mode {
        write_pretty_json(stdout, report, "serialize sync pull report")?;
        return Ok(EXIT_OK);
    }

    let verb = if report.dry_run {
        "DRY-RUN sync pull"
    } else if report.applied {
        "PULLED E2EE sync snapshots"
    } else {
        "UP-TO-DATE sync pull"
    };
    writeln!(
        stdout,
        "{verb} from `{}` (workspace: {}, peers: {})",
        report.remote,
        report.workspace_id,
        report.peers.len()
    )
    .map_err(|source| ArlogError::Io {
        context: "write sync pull summary",
        source,
    })?;

    for peer in &report.peers {
        writeln!(
            stdout,
            "  peer {} ({}) bundle {} [machines_changed: {}]:",
            peer.machine_id,
            short_oid(&peer.commit_oid),
            peer.bundle_id,
            peer.machines_changed
        )
        .map_err(|source| ArlogError::Io {
            context: "write sync pull summary",
            source,
        })?;
        if let Some(head) = &peer.new_head {
            writeln!(
                stdout,
                "    head -> session `{}` (default_branch: `{}`)",
                head.session_id, head.default_branch
            )
            .map_err(|source| ArlogError::Io {
                context: "write sync pull summary",
                source,
            })?;
        }
        for item in &peer.outcomes {
            writeln!(
                stdout,
                "    - {}/{}: {}",
                item.session_id,
                item.branch,
                format_branch_outcome(&item.outcome)
            )
            .map_err(|source| ArlogError::Io {
                context: "write sync pull summary",
                source,
            })?;
        }
    }

    Ok(EXIT_OK)
}

fn write_pretty_json<WOut: Write, T: Serialize>(
    stdout: &mut WOut,
    value: &T,
    context: &'static str,
) -> Result<(), ArlogError> {
    let json = serde_json::to_string_pretty(value)
        .map_err(|source| ArlogError::Serialization { context, source })?;
    writeln!(stdout, "{json}").map_err(|source| ArlogError::Io { context, source })
}

fn short_oid(oid: &str) -> &str {
    oid.get(..12).unwrap_or(oid)
}
