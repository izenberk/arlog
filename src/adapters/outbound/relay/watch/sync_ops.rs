use std::collections::BTreeSet;
use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use crate::adapters::outbound::Blake3Hasher;
use crate::adapters::outbound::crypto::{
    Ed25519EventSigner, Ed25519SignatureVerifier, open_and_verify_sync_bundle,
    parse_sync_bundle_envelope, seal_sync_bundle, verify_bundle_signature,
};
use crate::core::domain::{
    BranchSyncOutcome, MachineRegistry, QuarantineReason, QuarantinedPeer, RelayNotification,
    RelaySnapshotSlot, RemoteSyncRef, WatchEventRecord, format_machine_sync_ref,
};
use crate::core::ports::{Clock, SyncTransport};
use crate::core::services::{
    WatchState, apply_plan_to_snapshot, plan_sync_import, verify_event_attestations,
};
use crate::error::ArlogError;

use super::super::fingerprint::{
    WorkspaceFingerprint, compute_workspace_fingerprint, logical_digest_from_local,
    logical_digest_from_payload,
};
use super::super::http_client::sanitize_server_text;
use super::emit::{EmitStatus, emit_record};
use super::{SyncWatcher, WatchStats};

impl SyncWatcher {
    pub(super) fn has_unpushed_local_state(&self, current_logical: [u8; 32]) -> bool {
        let local_pushed = self
            .state_store
            .pushed_snapshot_seq(
                &self.config.endpoint.normalized_url,
                &self.workspace_id,
                &self.local_machine_id,
            )
            .unwrap_or(0);
        if local_pushed == 0 {
            return true;
        }
        let current_hex = blake3::Hash::from(current_logical).to_hex().to_string();
        match self.state_store.pushed_logical_digest(
            &self.config.endpoint.normalized_url,
            &self.workspace_id,
            &self.local_machine_id,
        ) {
            Ok(Some(stored_hex)) => stored_hex != current_hex,
            Ok(None) => false,
            Err(_) => true,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn push_local_snapshot<WOut: Write, WErr: Write>(
        &self,
        last_fp: &mut WorkspaceFingerprint,
        last_logical_digest: &mut [u8; 32],
        stats: &mut WatchStats,
        stop: &AtomicBool,
        json_mode: bool,
        stdout: &mut WOut,
        stderr: &mut WErr,
    ) -> Result<PushOutcome, ArlogError> {
        let (payload, capture_fp) = match self.store.export_sync_payload_verified_with_post_lock(
            &Ed25519SignatureVerifier,
            compute_workspace_fingerprint,
        ) {
            Ok(pair) => pair,
            Err(err) if is_fatal_local_integrity_error(&err) => {
                return Err(err);
            }
            Err(err) => {
                let rec = WatchEventRecord::TransientError {
                    ts: self.clock.utc_rfc3339(),
                    context: "push_capture".to_owned(),
                    detail: sanitize_server_text(&err.to_string()),
                };
                return Ok(match emit_record(&rec, json_mode, stdout, stderr)? {
                    EmitStatus::Ok => PushOutcome::TransientFailed,
                    EmitStatus::BrokenPipe => PushOutcome::BrokenPipe,
                });
            }
        };

        if let Err(err) =
            verify_local_machine_active(&payload.machines, &self.local_machine_id, &self.signer)
        {
            let detail = sanitize_server_text(&err.to_string());
            let rec = WatchEventRecord::FatalRevoked {
                ts: self.clock.utc_rfc3339(),
                remote: self.remote_label.clone(),
                detail: detail.clone(),
            };
            let _ = emit_record(&rec, json_mode, stdout, stderr);
            return Err(ArlogError::RelayForbidden { reason: detail });
        }

        let pushed_logical = logical_digest_from_payload(&payload)?;
        let (header, wire) = seal_sync_bundle(
            &payload,
            &self.master_key,
            &self.signer,
            self.clock.new_ulid(),
            self.clock.utc_rfc3339(),
        )?;

        match self.transport.push_bundle_cancellable(
            &self.workspace_id,
            &self.local_machine_id,
            &wire,
            Some(stop),
        ) {
            Ok(pushed) => {
                *last_logical_digest = pushed_logical;
                *last_fp = capture_fp;
                let logical_hex = blake3::Hash::from(pushed_logical).to_hex().to_string();
                let _ = self.state_store.record_pushed_logical_digest(
                    &self.config.endpoint.normalized_url,
                    &self.workspace_id,
                    &self.local_machine_id,
                    &logical_hex,
                );
                stats.pushes = stats.pushes.saturating_add(1);
                let rec = WatchEventRecord::Pushed {
                    ts: self.clock.utc_rfc3339(),
                    remote: self.remote_label.clone(),
                    machine_id: self.local_machine_id.clone(),
                    bundle_id: header.bundle_id,
                    commit_oid: pushed.commit_oid,
                    bytes: wire.len(),
                    sessions: payload.sessions.len(),
                    branches: payload.total_branches(),
                    events: payload.total_events(),
                };
                Ok(match emit_record(&rec, json_mode, stdout, stderr)? {
                    EmitStatus::Ok => PushOutcome::Pushed,
                    EmitStatus::BrokenPipe => PushOutcome::BrokenPipe,
                })
            }
            Err(_) if stop.load(Ordering::Acquire) => Ok(PushOutcome::TransientFailed),
            Err(ArlogError::RelayForbidden { reason }) => {
                let rec = WatchEventRecord::FatalRevoked {
                    ts: self.clock.utc_rfc3339(),
                    remote: self.remote_label.clone(),
                    detail: reason.clone(),
                };
                let _ = emit_record(&rec, json_mode, stdout, stderr);
                Err(ArlogError::RelayForbidden { reason })
            }
            Err(ArlogError::RelayConflict { reason }) => {
                let rec = WatchEventRecord::TransientError {
                    ts: self.clock.utc_rfc3339(),
                    context: "push_conflict".to_owned(),
                    detail: sanitize_server_text(&reason),
                };
                Ok(match emit_record(&rec, json_mode, stdout, stderr)? {
                    EmitStatus::Ok => PushOutcome::ConflictPaused,
                    EmitStatus::BrokenPipe => PushOutcome::BrokenPipe,
                })
            }
            Err(err) => {
                let rec = WatchEventRecord::TransientError {
                    ts: self.clock.utc_rfc3339(),
                    context: "push".to_owned(),
                    detail: sanitize_server_text(&err.to_string()),
                };
                Ok(match emit_record(&rec, json_mode, stdout, stderr)? {
                    EmitStatus::Ok => PushOutcome::TransientFailed,
                    EmitStatus::BrokenPipe => PushOutcome::BrokenPipe,
                })
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn pull_from_hint<WOut: Write, WErr: Write>(
        &self,
        hint: &RelayNotification,
        watch_state: &mut WatchState,
        last_fp: &mut WorkspaceFingerprint,
        last_logical_digest: &mut [u8; 32],
        stats: &mut WatchStats,
        stop: &AtomicBool,
        json_mode: bool,
        stdout: &mut WOut,
        stderr: &mut WErr,
    ) -> Result<HintPullOutcome, ArlogError> {
        let tracked = self
            .transport
            .list_local_tracking_refs(&self.workspace_id)
            .unwrap_or_default();
        if tracked.get(&hint.machine_id).map(String::as_str) == Some(hint.blake3_hex.as_str()) {
            return Ok(HintPullOutcome::Done);
        }
        if watch_state.is_peer_quarantined(&hint.machine_id, &hint.blake3_hex) {
            return Ok(HintPullOutcome::Done);
        }

        // If the hinted peer is not yet in local machines.json, escalate to FullPull so
        // any trusted peer's enrollment snapshot is imported first before quarantining.
        let local_reg = self.store.load_machine_registry()?;
        let is_known = local_reg
            .as_ref()
            .is_some_and(|reg| reg.machines.contains_key(&hint.machine_id));
        if !is_known {
            return Ok(HintPullOutcome::NeedsFullPull);
        }

        let slot = RelaySnapshotSlot {
            machine_id: hint.machine_id.clone(),
            snapshot_seq: hint.snapshot_seq,
            bundle_id: hint.bundle_id.clone(),
            created_at: hint.updated_at.clone(),
            size_bytes: hint.size_bytes,
            blake3_hex: hint.blake3_hex.clone(),
            updated_at: hint.updated_at.clone(),
        };
        match self.pull_single_peer_slot(
            &slot,
            local_reg.as_ref(),
            watch_state,
            last_fp,
            last_logical_digest,
            stats,
            stop,
            json_mode,
            stdout,
            stderr,
        )? {
            PeerPullOutcome::BrokenPipe => Ok(HintPullOutcome::BrokenPipe),
            PeerPullOutcome::Done { machines_changed } if machines_changed > 0 => {
                Ok(HintPullOutcome::NeedsFullPull)
            }
            PeerPullOutcome::Done { .. } => Ok(HintPullOutcome::Done),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn pull_all_peers<WOut: Write, WErr: Write>(
        &self,
        watch_state: &mut WatchState,
        last_fp: &mut WorkspaceFingerprint,
        last_logical_digest: &mut [u8; 32],
        stats: &mut WatchStats,
        stop: &AtomicBool,
        json_mode: bool,
        stdout: &mut WOut,
        stderr: &mut WErr,
    ) -> Result<PullPassOutcome, ArlogError> {
        let slots = match self.transport.client().list_slots_as_machine_cancellable(
            &self.signer,
            &self.workspace_id,
            Some(stop),
        ) {
            Ok(slots) => slots,
            Err(_) if stop.load(Ordering::Acquire) => return Ok(PullPassOutcome::TransientFailed),
            Err(ArlogError::RelayForbidden { reason }) => {
                let rec = WatchEventRecord::FatalRevoked {
                    ts: self.clock.utc_rfc3339(),
                    remote: self.remote_label.clone(),
                    detail: reason.clone(),
                };
                let _ = emit_record(&rec, json_mode, stdout, stderr);
                return Err(ArlogError::RelayForbidden { reason });
            }
            Err(err) => {
                let rec = WatchEventRecord::TransientError {
                    ts: self.clock.utc_rfc3339(),
                    context: "list_slots".to_owned(),
                    detail: sanitize_server_text(&err.to_string()),
                };
                return Ok(match emit_record(&rec, json_mode, stdout, stderr)? {
                    EmitStatus::Ok => PullPassOutcome::TransientFailed,
                    EmitStatus::BrokenPipe => PullPassOutcome::BrokenPipe,
                });
            }
        };

        // Prune quarantined entries for peers no longer present on the relay (prevents cap DoS).
        let active_slot_ids: BTreeSet<String> =
            slots.iter().map(|s| s.machine_id.clone()).collect();
        let _ = watch_state.prune_absent_peers(&active_slot_ids);

        let self_slot_present = slots.iter().any(|s| s.machine_id == self.local_machine_id);
        let tracked = self
            .transport
            .list_local_tracking_refs(&self.workspace_id)
            .unwrap_or_default();
        let mut local_reg = self.store.load_machine_registry()?;

        let mut peer_slots: Vec<RelaySnapshotSlot> = slots
            .into_iter()
            .filter(|s| s.machine_id != self.local_machine_id)
            .collect();

        // Deterministic order: active trusted peers first (so newly enrolled peers become
        // trusted during rolling validation), then machine_id ASC.
        peer_slots.sort_by(|a, b| {
            let a_trusted = local_reg
                .as_ref()
                .and_then(|r| r.get_active(&a.machine_id))
                .is_some();
            let b_trusted = local_reg
                .as_ref()
                .and_then(|r| r.get_active(&b.machine_id))
                .is_some();
            b_trusted
                .cmp(&a_trusted)
                .then_with(|| a.machine_id.cmp(&b.machine_id))
        });

        for slot in peer_slots {
            if stop.load(Ordering::Acquire) {
                break;
            }
            if tracked.get(&slot.machine_id).map(String::as_str) == Some(slot.blake3_hex.as_str()) {
                continue;
            }
            if watch_state.is_peer_quarantined(&slot.machine_id, &slot.blake3_hex) {
                continue;
            }

            match self.pull_single_peer_slot(
                &slot,
                local_reg.as_ref(),
                watch_state,
                last_fp,
                last_logical_digest,
                stats,
                stop,
                json_mode,
                stdout,
                stderr,
            )? {
                PeerPullOutcome::BrokenPipe => return Ok(PullPassOutcome::BrokenPipe),
                PeerPullOutcome::Done { machines_changed } => {
                    if machines_changed > 0 {
                        local_reg = self.store.load_machine_registry()?;
                    }
                }
            }
        }

        Ok(PullPassOutcome::Ok { self_slot_present })
    }

    #[allow(clippy::too_many_arguments)]
    fn pull_single_peer_slot<WOut: Write, WErr: Write>(
        &self,
        slot: &RelaySnapshotSlot,
        local_reg: Option<&MachineRegistry>,
        watch_state: &mut WatchState,
        last_fp: &mut WorkspaceFingerprint,
        last_logical_digest: &mut [u8; 32],
        stats: &mut WatchStats,
        stop: &AtomicBool,
        json_mode: bool,
        stdout: &mut WOut,
        stderr: &mut WErr,
    ) -> Result<PeerPullOutcome, ArlogError> {
        // 1. Pre-fetch trust check against local .arlog/machines.json (0 bytes fetched on fail).
        let Some(reg) = local_reg else {
            return self.record_quarantine(
                slot,
                QuarantineReason::PeerUntrusted,
                "local workspace is not enrolled in .arlog/machines.json",
                watch_state,
                stats,
                json_mode,
                stdout,
                stderr,
            );
        };
        match reg.machines.get(&slot.machine_id) {
            None => {
                return self.record_quarantine(
                    slot,
                    QuarantineReason::PeerUntrusted,
                    "peer machine is not trusted in local .arlog/machines.json (run `arlog machine trust`)",
                    watch_state,
                    stats,
                    json_mode,
                    stdout,
                    stderr,
                );
            }
            Some(rec) if rec.is_revoked() => {
                return self.record_quarantine(
                    slot,
                    QuarantineReason::PeerRevoked,
                    "peer machine is revoked in local .arlog/machines.json",
                    watch_state,
                    stats,
                    json_mode,
                    stdout,
                    stderr,
                );
            }
            Some(_) => {}
        }

        let ref_name = format_machine_sync_ref(&self.workspace_id, &slot.machine_id)?;
        let remote_ref = RemoteSyncRef {
            workspace_id: self.workspace_id.clone(),
            machine_id: slot.machine_id.clone(),
            ref_name,
            commit_oid: slot.blake3_hex.clone(),
        };

        // 2. Fetch opaque encrypted snapshot bytes (lock-free, stop-cancellable).
        let wire = match self
            .transport
            .fetch_bundle_cancellable(&remote_ref, Some(stop))
        {
            Ok(bytes) => bytes,
            Err(_) if stop.load(Ordering::Acquire) => {
                return Ok(PeerPullOutcome::Done {
                    machines_changed: 0,
                });
            }
            Err(ArlogError::RelayForbidden { reason }) => {
                let rec = WatchEventRecord::FatalRevoked {
                    ts: self.clock.utc_rfc3339(),
                    remote: self.remote_label.clone(),
                    detail: reason.clone(),
                };
                let _ = emit_record(&rec, json_mode, stdout, stderr);
                return Err(ArlogError::RelayForbidden { reason });
            }
            Err(
                err @ (ArlogError::SyncBundleInvalid { .. }
                | ArlogError::PayloadLimitExceeded { .. }),
            ) => {
                return self.record_quarantine(
                    slot,
                    QuarantineReason::BundleInvalid,
                    &err.to_string(),
                    watch_state,
                    stats,
                    json_mode,
                    stdout,
                    stderr,
                );
            }
            Err(err) => {
                let rec = WatchEventRecord::TransientError {
                    ts: self.clock.utc_rfc3339(),
                    context: format!("fetch:{}", slot.machine_id),
                    detail: sanitize_server_text(&err.to_string()),
                };
                return Ok(match emit_record(&rec, json_mode, stdout, stderr)? {
                    EmitStatus::Ok => PeerPullOutcome::Done {
                        machines_changed: 0,
                    },
                    EmitStatus::BrokenPipe => PeerPullOutcome::BrokenPipe,
                });
            }
        };

        // 3. Pre-lock envelope, slot binding, and outer Ed25519 signature checks.
        let parsed = match parse_sync_bundle_envelope(&wire) {
            Ok(p) => p,
            Err(err) => {
                return self.record_quarantine(
                    slot,
                    QuarantineReason::BundleInvalid,
                    &err.to_string(),
                    watch_state,
                    stats,
                    json_mode,
                    stdout,
                    stderr,
                );
            }
        };
        if parsed.header.workspace_id != self.workspace_id {
            return self.record_quarantine(
                slot,
                QuarantineReason::BundleInvalid,
                "bundle workspace_id does not match local workspace",
                watch_state,
                stats,
                json_mode,
                stdout,
                stderr,
            );
        }
        if parsed.header.sender_machine_id != slot.machine_id {
            return self.record_quarantine(
                slot,
                QuarantineReason::BundleInvalid,
                "bundle sender_machine_id does not match slot machine_id (spoofing rejected)",
                watch_state,
                stats,
                json_mode,
                stdout,
                stderr,
            );
        }
        if let Err(err) = verify_bundle_signature(&parsed, reg) {
            return self.record_quarantine(
                slot,
                QuarantineReason::SignatureInvalid,
                &err.to_string(),
                watch_state,
                stats,
                json_mode,
                stdout,
                stderr,
            );
        }

        // 4. Single-peer atomic verify + decrypt + plan + commit under exclusive lock.
        //    Track `peer_attributable` strictly inside `plan_fn` so local `.arlog/` corruption
        //    or post-lock errors NEVER falsely quarantine a healthy peer.
        let mut peer_attributable_error = false;
        let import_res = self.store.execute_sync_import_with_post_lock(
            false,
            |local| {
                let pre_logical = logical_digest_from_local(local)?;
                let (hdr, payload) = match open_and_verify_sync_bundle(
                    &wire,
                    local.machines.as_ref(),
                    &self.master_key,
                ) {
                    Ok(res) => res,
                    Err(err) => {
                        peer_attributable_error = true;
                        return Err(err);
                    }
                };
                let plan = match plan_sync_import(
                    local,
                    &payload,
                    &hdr.sender_machine_id,
                    Some(&self.local_machine_id),
                    &Blake3Hasher,
                    &Ed25519SignatureVerifier,
                ) {
                    Ok(plan) => plan,
                    Err(err) => {
                        peer_attributable_error = true;
                        return Err(err);
                    }
                };

                let mut after = local.clone();
                apply_plan_to_snapshot(&mut after, &plan);

                // Monotonic revocation re-verification against the merged registry.
                if let Some(final_reg) = &after.machines {
                    if final_reg.get_active(&hdr.sender_machine_id).is_none() {
                        peer_attributable_error = true;
                        return Err(ArlogError::SignatureVerificationFailed {
                            seq: None,
                            machine_id: hdr.sender_machine_id.clone(),
                            reason: "bundle sender machine is revoked in merged workspace registry"
                                .to_owned(),
                        });
                    }
                    for bw in &plan.new_branches {
                        if let Err(err) = verify_event_attestations(
                            &bw.branch,
                            &bw.local_events,
                            Some(final_reg),
                            &Ed25519SignatureVerifier,
                        ) {
                            peer_attributable_error = true;
                            return Err(err);
                        }
                    }
                    for bw in &plan.replaced_branches {
                        if let Err(err) = verify_event_attestations(
                            &bw.branch,
                            &bw.local_events,
                            Some(final_reg),
                            &Ed25519SignatureVerifier,
                        ) {
                            peer_attributable_error = true;
                            return Err(err);
                        }
                    }
                    for ff in &plan.fast_forwards {
                        if let Err(err) = verify_event_attestations(
                            &ff.branch,
                            &ff.appended_events,
                            Some(final_reg),
                            &Ed25519SignatureVerifier,
                        ) {
                            peer_attributable_error = true;
                            return Err(err);
                        }
                    }
                }

                let post_logical = logical_digest_from_local(&after)?;
                Ok((plan, (hdr, pre_logical, post_logical)))
            },
            compute_workspace_fingerprint,
        );

        let (plan, (hdr, pre_logical, post_logical), post_disk_fp) = match import_res {
            Ok(res) => res,
            Err(err) if peer_attributable_error => {
                let reason = classify_peer_quarantine_reason(&err);
                return self.record_quarantine(
                    slot,
                    reason,
                    &err.to_string(),
                    watch_state,
                    stats,
                    json_mode,
                    stdout,
                    stderr,
                );
            }
            Err(err) if is_fatal_local_integrity_error(&err) => {
                return Err(err);
            }
            Err(err) => {
                let rec = WatchEventRecord::TransientError {
                    ts: self.clock.utc_rfc3339(),
                    context: format!("import:{}", slot.machine_id),
                    detail: sanitize_server_text(&err.to_string()),
                };
                return Ok(match emit_record(&rec, json_mode, stdout, stderr)? {
                    EmitStatus::Ok => PeerPullOutcome::Done {
                        machines_changed: 0,
                    },
                    EmitStatus::BrokenPipe => PeerPullOutcome::BrokenPipe,
                });
            }
        };

        if let Err(err) = self.transport.record_fetched_tracking_ref(&remote_ref) {
            let rec = WatchEventRecord::TransientError {
                ts: self.clock.utc_rfc3339(),
                context: format!("track:{}", slot.machine_id),
                detail: sanitize_server_text(&err.to_string()),
            };
            if matches!(
                emit_record(&rec, json_mode, stdout, stderr)?,
                EmitStatus::BrokenPipe
            ) {
                return Ok(PeerPullOutcome::BrokenPipe);
            }
        }

        if watch_state.clear_peer_quarantine(&slot.machine_id) {
            let rec = WatchEventRecord::PeerCleared {
                ts: self.clock.utc_rfc3339(),
                machine_id: slot.machine_id.clone(),
                reason: "valid snapshot verified and imported".to_owned(),
            };
            if matches!(
                emit_record(&rec, json_mode, stdout, stderr)?,
                EmitStatus::BrokenPipe
            ) {
                return Ok(PeerPullOutcome::BrokenPipe);
            }
        }

        let auto_forked = plan
            .outcomes
            .iter()
            .any(|item| matches!(item.outcome, BranchSyncOutcome::AutoForked { .. }));
        let applied = plan.has_changes();
        let machines_changed = plan.machines_changed;

        if applied {
            stats.pulls_applied = stats.pulls_applied.saturating_add(1);
            if pre_logical == *last_logical_digest && !watch_state.is_push_pending() && !auto_forked
            {
                *last_logical_digest = post_logical;
                *last_fp = post_disk_fp;
            } else {
                *last_fp = post_disk_fp;
                watch_state.note_local_change(Instant::now());
            }
        }

        if machines_changed > 0 {
            let cleared = watch_state.clear_untrusted_quarantines();
            for mid in cleared {
                let rec = WatchEventRecord::PeerCleared {
                    ts: self.clock.utc_rfc3339(),
                    machine_id: mid,
                    reason: "peer trust registry updated from verified snapshot".to_owned(),
                };
                if matches!(
                    emit_record(&rec, json_mode, stdout, stderr)?,
                    EmitStatus::BrokenPipe
                ) {
                    return Ok(PeerPullOutcome::BrokenPipe);
                }
            }
        }

        let rec = WatchEventRecord::Pulled {
            ts: self.clock.utc_rfc3339(),
            remote: self.remote_label.clone(),
            peer_machine_id: slot.machine_id.clone(),
            bundle_id: hdr.bundle_id,
            commit_oid: slot.blake3_hex.clone(),
            applied,
            auto_forked,
            machines_changed,
        };
        Ok(match emit_record(&rec, json_mode, stdout, stderr)? {
            EmitStatus::Ok => PeerPullOutcome::Done { machines_changed },
            EmitStatus::BrokenPipe => PeerPullOutcome::BrokenPipe,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn record_quarantine<WOut: Write, WErr: Write>(
        &self,
        slot: &RelaySnapshotSlot,
        reason: QuarantineReason,
        raw_detail: &str,
        watch_state: &mut WatchState,
        stats: &mut WatchStats,
        json_mode: bool,
        stdout: &mut WOut,
        stderr: &mut WErr,
    ) -> Result<PeerPullOutcome, ArlogError> {
        let already_same = watch_state.is_peer_quarantined(&slot.machine_id, &slot.blake3_hex);
        let entry = QuarantinedPeer {
            machine_id: slot.machine_id.clone(),
            blake3_hex: slot.blake3_hex.clone(),
            snapshot_seq: Some(slot.snapshot_seq),
            reason,
            detail: sanitize_server_text(raw_detail),
        };
        let inserted = watch_state.quarantine_peer(entry.clone());
        if inserted || !already_same {
            stats.peers_quarantined = stats.peers_quarantined.saturating_add(1);
            let rec = WatchEventRecord::PeerQuarantined {
                ts: self.clock.utc_rfc3339(),
                peer: entry,
            };
            if matches!(
                emit_record(&rec, json_mode, stdout, stderr)?,
                EmitStatus::BrokenPipe
            ) {
                return Ok(PeerPullOutcome::BrokenPipe);
            }
        }
        Ok(PeerPullOutcome::Done {
            machines_changed: 0,
        })
    }
}

pub(super) enum PushOutcome {
    Pushed,
    TransientFailed,
    ConflictPaused,
    BrokenPipe,
}

pub(super) enum PullPassOutcome {
    Ok { self_slot_present: bool },
    TransientFailed,
    BrokenPipe,
}

pub(super) enum HintPullOutcome {
    Done,
    NeedsFullPull,
    BrokenPipe,
}

enum PeerPullOutcome {
    Done { machines_changed: usize },
    BrokenPipe,
}

pub(super) fn is_fatal_local_integrity_error(err: &ArlogError) -> bool {
    matches!(
        err,
        ArlogError::CorruptLedger { .. }
            | ArlogError::HashChainMismatch { .. }
            | ArlogError::NotInitialized
            | ArlogError::BranchHalted { .. }
            | ArlogError::SyncBundleInvalid { .. }
    )
}

pub(super) fn verify_local_machine_active(
    machines: &MachineRegistry,
    local_mid: &str,
    signer: &Ed25519EventSigner,
) -> Result<(), ArlogError> {
    match machines.machines.get(local_mid) {
        None => Err(ArlogError::SignatureVerificationFailed {
            seq: None,
            machine_id: local_mid.to_owned(),
            reason:
                "local machine is not enrolled in .arlog/machines.json (run `arlog machine init`)"
                    .to_owned(),
        }),
        Some(rec) if rec.is_revoked() => Err(ArlogError::MachineAlreadyRevoked {
            machine_id: local_mid.to_owned(),
        }),
        Some(rec) if rec.key_id != signer.key_id() || rec.public_key != signer.public_key_b64() => {
            Err(ArlogError::KeystoreCryptoError {
                context: "verify local signing identity",
                reason: format!(
                    "local device key for `{local_mid}` does not match .arlog/machines.json"
                ),
            })
        }
        Some(_) => Ok(()),
    }
}

fn classify_peer_quarantine_reason(err: &ArlogError) -> QuarantineReason {
    match err {
        ArlogError::MachineAlreadyRevoked { .. } => QuarantineReason::PeerRevoked,
        ArlogError::SignatureVerificationFailed { .. } => QuarantineReason::SignatureInvalid,
        ArlogError::SyncCryptoError { .. } => QuarantineReason::DecryptFailed,
        ArlogError::HashChainMismatch { .. }
        | ArlogError::CorruptLedger { .. }
        | ArlogError::BranchNotFound { .. } => QuarantineReason::ChainInvalid,
        ArlogError::SyncConflict { .. } => QuarantineReason::SyncConflict,
        _ => QuarantineReason::BundleInvalid,
    }
}
