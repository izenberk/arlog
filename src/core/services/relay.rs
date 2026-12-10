use std::collections::BTreeMap;

use parking_lot::RwLock;

use crate::core::domain::{
    MAX_RELAY_CLOCK_SKEW_SECS, MAX_RELAY_MACHINES_PER_WORKSPACE, MAX_RELAY_META_JSON_BYTES,
    MAX_RELAY_SNAPSHOT_BYTES, MAX_RELAY_WORKSPACES, RelayActorKind, RelayAdminMutation,
    RelayAuthEnvelope, RelayMachineEntry, RelayNotification, RelaySnapshotSlot,
    RelayStatusSnapshot, RelayWorkspaceMeta, SCHEMA_VERSION_V1, validate_machine_id,
    validate_workspace_id,
};
use crate::core::ports::{Clock, RelayAuthVerifier, RelayStore};
use crate::error::ArlogError;

pub const RELAY_ADMIN_ROUTE_SUFFIX: &str = "admin";
pub const RELAY_SLOTS_ROUTE_SUFFIX: &str = "slots";
pub const RELAY_EVENTS_ROUTE_SUFFIX: &str = "events";

pub fn relay_admin_path(workspace_id: &str) -> String {
    format!("/v1/workspaces/{workspace_id}/{RELAY_ADMIN_ROUTE_SUFFIX}")
}

pub fn relay_slots_path(workspace_id: &str) -> String {
    format!("/v1/workspaces/{workspace_id}/{RELAY_SLOTS_ROUTE_SUFFIX}")
}

pub fn relay_events_path(workspace_id: &str) -> String {
    format!("/v1/workspaces/{workspace_id}/{RELAY_EVENTS_ROUTE_SUFFIX}")
}

pub fn relay_snapshot_path(workspace_id: &str, machine_id: &str) -> String {
    format!("/v1/workspaces/{workspace_id}/snapshots/{machine_id}")
}

pub struct RelayService<S, V, C> {
    store: S,
    verifier: V,
    clock: C,
    op_lock: RwLock<()>,
}

impl<S, V, C> RelayService<S, V, C>
where
    S: RelayStore,
    V: RelayAuthVerifier,
    C: Clock,
{
    pub fn new(store: S, verifier: V, clock: C) -> Self {
        Self {
            store,
            verifier,
            clock,
            op_lock: RwLock::new(()),
        }
    }

    pub fn store(&self) -> &S {
        &self.store
    }

    pub fn verifier(&self) -> &V {
        &self.verifier
    }

    /// One-time local bootstrap on the relay host pinning `root_public_key` for `workspace_id`.
    pub fn bootstrap_workspace(
        &self,
        workspace_id: &str,
        root_public_key: &str,
    ) -> Result<RelayWorkspaceMeta, ArlogError> {
        validate_workspace_id(workspace_id)?;
        let root_key_id = self.verifier.derive_key_id(root_public_key)?;

        let _guard = self.op_lock.write();
        if self.store.load_workspace(workspace_id)?.is_some() {
            return Err(ArlogError::RelayConflict {
                reason: format!("workspace `{workspace_id}` is already bootstrapped on this relay"),
            });
        }
        let existing = self.store.list_workspaces()?;
        if existing.len() >= MAX_RELAY_WORKSPACES {
            return Err(ArlogError::RelayWorkspaceLimitExceeded {
                max: MAX_RELAY_WORKSPACES,
            });
        }

        let meta = RelayWorkspaceMeta {
            schema_version: SCHEMA_VERSION_V1,
            workspace_id: workspace_id.to_owned(),
            root_key_id,
            root_public_key: root_public_key.to_owned(),
            admin_seq: 0,
            created_at: self.clock.utc_rfc3339(),
            machines: BTreeMap::new(),
            slots: BTreeMap::new(),
        };
        meta.validate()?;
        self.store.create_workspace(&meta)?;
        Ok(meta)
    }

    /// Pre-verify signed request headers (`±300s` replay window, workspace existence, role/slot
    /// isolation, revocation, key_id, Ed25519 signature, monotonic `seq`, and projected quota)
    /// under a shared read lock BEFORE the HTTP adapter buffers any request body bytes.
    pub fn preverify_authenticated_head(
        &self,
        auth: &RelayAuthEnvelope,
        expected_method: &str,
        expected_path: &str,
        target_slot_machine: Option<&str>,
        content_length: usize,
    ) -> Result<(), ArlogError> {
        auth.validate()?;
        self.verify_clock_and_route(auth, expected_method, expected_path)?;

        if expected_method == "POST" {
            if auth.actor_kind != RelayActorKind::Root {
                return Err(ArlogError::RelayForbidden {
                    reason: "relay admin mutations require workspace root authority".to_owned(),
                });
            }
        } else if expected_method == "PUT" {
            let target_mid = target_slot_machine.ok_or(ArlogError::InvalidInput {
                field: "machine_id",
                reason: "missing target slot machine_id",
            })?;
            validate_machine_id(target_mid)?;
            if auth.actor_kind != RelayActorKind::Machine {
                return Err(ArlogError::RelayForbidden {
                    reason: "only an enrolled machine may push to a snapshot slot".to_owned(),
                });
            }
            let caller_mid = auth.machine_id.as_deref().unwrap_or("");
            if caller_mid != target_mid {
                return Err(ArlogError::RelayForbidden {
                    reason: format!(
                        "machine `{caller_mid}` cannot push to slot owned by `{target_mid}`"
                    ),
                });
            }
        }

        let _guard = self.op_lock.read();
        let meta = self.authenticate_locked(auth, &auth.body_blake3_hex)?;

        if expected_method == "POST" {
            let incoming_seq = auth.seq.ok_or_else(|| ArlogError::RelayConflict {
                reason: "admin_seq is required for root admin mutations".to_owned(),
            })?;
            if incoming_seq == 0 || incoming_seq <= meta.admin_seq {
                return Err(ArlogError::RelayConflict {
                    reason: format!(
                        "non-monotonic admin_seq {} (must be strictly greater than stored {})",
                        incoming_seq, meta.admin_seq
                    ),
                });
            }
        } else if expected_method == "PUT"
            && let Some(target_mid) = target_slot_machine
        {
            let incoming_seq = auth.seq.ok_or_else(|| ArlogError::RelayConflict {
                reason: "snapshot_seq is required for snapshot push".to_owned(),
            })?;
            let previous_slot = meta.slots.get(target_mid);
            let stored_seq = previous_slot.map(|s| s.snapshot_seq).unwrap_or(0);
            if incoming_seq == 0 || incoming_seq <= stored_seq {
                return Err(ArlogError::RelayConflict {
                    reason: format!(
                        "non-monotonic snapshot_seq {incoming_seq} for `{target_mid}` (must be > {stored_seq})"
                    ),
                });
            }
            let incoming_bytes = content_length as u64;
            let previous_bytes = previous_slot.map(|s| s.size_bytes).unwrap_or(0);
            let total_used = self.store.total_stored_bytes()?;
            let effective_base = total_used.saturating_sub(previous_bytes);
            let projected_used = effective_base.saturating_add(incoming_bytes);
            let quota = self.store.quota_bytes();
            if projected_used > quota {
                return Err(ArlogError::RelayQuotaExceeded {
                    used_bytes: effective_base,
                    incoming_bytes,
                    quota_bytes: quota,
                });
            }
        }

        Ok(())
    }

    /// Parse a signed admin JSON body once and apply it atomically under root authority.
    pub fn apply_admin_mutation_json(
        &self,
        auth: &RelayAuthEnvelope,
        body_bytes: &[u8],
    ) -> Result<(RelayWorkspaceMeta, RelayAdminMutation), ArlogError> {
        let max_admin_bytes = usize::try_from(MAX_RELAY_META_JSON_BYTES).unwrap_or(usize::MAX);
        if body_bytes.len() > max_admin_bytes {
            return Err(ArlogError::PayloadLimitExceeded {
                size_bytes: body_bytes.len(),
                max_bytes: max_admin_bytes,
            });
        }
        if auth.actor_kind != RelayActorKind::Root {
            return Err(ArlogError::RelayForbidden {
                reason: "relay admin mutations require workspace root authority".to_owned(),
            });
        }
        let expected_path = relay_admin_path(&auth.workspace_id);
        let body_sha = self.preverify_request_envelope(auth, "POST", &expected_path, body_bytes)?;

        let _guard = self.op_lock.write();
        let mut meta = self.authenticate_locked(auth, &body_sha)?;

        let parsed_body: RelayAdminMutation =
            serde_json::from_slice(body_bytes).map_err(|source| ArlogError::Serialization {
                context: "parse signed relay admin mutation body",
                source,
            })?;
        parsed_body.validate()?;

        self.commit_admin_mutation_locked(auth, &mut meta, &parsed_body)?;
        Ok((meta, parsed_body))
    }

    /// Root-gated remote admin mutation (`EnrollMachine` or `RevokeMachine`) protected by
    /// root Ed25519 signature, `±300s` replay window, strict JSON binding to signed `body_bytes`,
    /// and strictly monotonic `admin_seq`.
    pub fn apply_admin_mutation(
        &self,
        auth: &RelayAuthEnvelope,
        body_bytes: &[u8],
        mutation: RelayAdminMutation,
    ) -> Result<RelayWorkspaceMeta, ArlogError> {
        let max_admin_bytes = usize::try_from(MAX_RELAY_META_JSON_BYTES).unwrap_or(usize::MAX);
        if body_bytes.len() > max_admin_bytes {
            return Err(ArlogError::PayloadLimitExceeded {
                size_bytes: body_bytes.len(),
                max_bytes: max_admin_bytes,
            });
        }
        mutation.validate()?;
        let parsed_body: RelayAdminMutation =
            serde_json::from_slice(body_bytes).map_err(|source| ArlogError::Serialization {
                context: "parse signed relay admin mutation body",
                source,
            })?;
        parsed_body.validate()?;
        if parsed_body != mutation {
            return Err(ArlogError::RelayUnauthorized {
                reason: "signed admin request body does not match requested mutation".to_owned(),
            });
        }
        if auth.actor_kind != RelayActorKind::Root {
            return Err(ArlogError::RelayForbidden {
                reason: "relay admin mutations require workspace root authority".to_owned(),
            });
        }

        let expected_path = relay_admin_path(&auth.workspace_id);
        let body_sha = self.preverify_request_envelope(auth, "POST", &expected_path, body_bytes)?;

        let _guard = self.op_lock.write();
        let mut meta = self.authenticate_locked(auth, &body_sha)?;
        self.commit_admin_mutation_locked(auth, &mut meta, &parsed_body)?;
        Ok(meta)
    }

    fn commit_admin_mutation_locked(
        &self,
        auth: &RelayAuthEnvelope,
        meta: &mut RelayWorkspaceMeta,
        mutation: &RelayAdminMutation,
    ) -> Result<(), ArlogError> {
        let incoming_seq = auth.seq.ok_or_else(|| ArlogError::RelayConflict {
            reason: "admin_seq is required for root admin mutations".to_owned(),
        })?;
        if incoming_seq == 0 || incoming_seq <= meta.admin_seq {
            return Err(ArlogError::RelayConflict {
                reason: format!(
                    "non-monotonic admin_seq {} (must be strictly greater than stored {})",
                    incoming_seq, meta.admin_seq
                ),
            });
        }

        let now_rfc3339 = self.clock.utc_rfc3339();
        match mutation {
            RelayAdminMutation::EnrollMachine {
                machine_id,
                key_id,
                public_key,
                label,
            } => {
                self.verifier.verify_pubkey_and_key_id(public_key, key_id)?;
                if let Some(existing) = meta.machines.get(machine_id) {
                    if existing.is_revoked() {
                        return Err(ArlogError::MachineAlreadyRevoked {
                            machine_id: machine_id.clone(),
                        });
                    }
                    if existing.public_key != *public_key || existing.key_id != *key_id {
                        return Err(ArlogError::InvalidInput {
                            field: "machine_id",
                            reason: "machine_id is already enrolled with a different public key",
                        });
                    }
                    let mut updated = existing.clone();
                    if label.is_some() {
                        updated.label = label.clone();
                    }
                    updated.validate()?;
                    meta.machines.insert(machine_id.clone(), updated);
                } else {
                    if meta.machines.len() >= MAX_RELAY_MACHINES_PER_WORKSPACE {
                        return Err(ArlogError::MachineLimitExceeded {
                            max: MAX_RELAY_MACHINES_PER_WORKSPACE,
                        });
                    }
                    let entry = RelayMachineEntry {
                        machine_id: machine_id.clone(),
                        key_id: key_id.clone(),
                        public_key: public_key.clone(),
                        label: label.clone(),
                        enrolled_at: now_rfc3339,
                        revoked_at: None,
                        revoke_reason: None,
                    };
                    entry.validate()?;
                    meta.machines.insert(machine_id.clone(), entry);
                }
            }
            RelayAdminMutation::RevokeMachine { machine_id, reason } => {
                let Some(entry) = meta.machines.get_mut(machine_id) else {
                    return Err(ArlogError::MachineNotFound {
                        machine_id: machine_id.clone(),
                    });
                };
                if entry.is_revoked() {
                    return Err(ArlogError::MachineAlreadyRevoked {
                        machine_id: machine_id.clone(),
                    });
                }
                entry.revoked_at = Some(now_rfc3339);
                entry.revoke_reason = Some(reason.clone());
                entry.validate()?;
            }
        }

        meta.admin_seq = incoming_seq;
        meta.validate()?;
        self.store.save_workspace_meta(meta)
    }

    /// Push a verified encrypted `ARLOGBN2` snapshot to the authenticated machine's own slot.
    pub fn push_snapshot(
        &self,
        auth: &RelayAuthEnvelope,
        target_machine_id: &str,
        wire: &[u8],
    ) -> Result<RelayNotification, ArlogError> {
        validate_machine_id(target_machine_id)?;
        if wire.is_empty() {
            return Err(ArlogError::SyncBundleInvalid {
                reason: "empty snapshot payload".to_owned(),
            });
        }
        if wire.len() > MAX_RELAY_SNAPSHOT_BYTES {
            return Err(ArlogError::PayloadLimitExceeded {
                size_bytes: wire.len(),
                max_bytes: MAX_RELAY_SNAPSHOT_BYTES,
            });
        }
        if auth.actor_kind != RelayActorKind::Machine {
            return Err(ArlogError::RelayForbidden {
                reason: "only an enrolled machine may push to a snapshot slot".to_owned(),
            });
        }
        let caller_mid = auth.machine_id.as_deref().unwrap_or("");
        if caller_mid != target_machine_id {
            return Err(ArlogError::RelayForbidden {
                reason: format!(
                    "machine `{caller_mid}` cannot push to slot owned by `{target_machine_id}`"
                ),
            });
        }

        let expected_path = relay_snapshot_path(&auth.workspace_id, target_machine_id);
        // Compute body digest outside the exclusive write lock so large payloads never stall readers.
        let body_sha = self.preverify_request_envelope(auth, "PUT", &expected_path, wire)?;

        let _guard = self.op_lock.write();
        let mut meta = self.authenticate_locked(auth, &body_sha)?;

        let incoming_seq = auth.seq.ok_or_else(|| ArlogError::RelayConflict {
            reason: "snapshot_seq is required for snapshot push".to_owned(),
        })?;
        let previous_slot = meta.slots.get(target_machine_id).cloned();
        let stored_seq = previous_slot.as_ref().map(|s| s.snapshot_seq).unwrap_or(0);
        if incoming_seq == 0 || incoming_seq <= stored_seq {
            return Err(ArlogError::RelayConflict {
                reason: format!(
                    "non-monotonic snapshot_seq {incoming_seq} for `{target_machine_id}` (must be > {stored_seq})"
                ),
            });
        }

        let entry =
            meta.machines
                .get(target_machine_id)
                .ok_or_else(|| ArlogError::RelayUnauthorized {
                    reason: format!("machine `{target_machine_id}` is not enrolled"),
                })?;
        let (bundle_id, created_at) = self.verifier.verify_bundle_envelope_for_slot(
            wire,
            &auth.workspace_id,
            target_machine_id,
            &entry.key_id,
            &entry.public_key,
        )?;

        let incoming_bytes = wire.len() as u64;
        let previous_bytes = previous_slot.as_ref().map(|s| s.size_bytes).unwrap_or(0);
        let total_used = self.store.total_stored_bytes()?;
        let effective_base = total_used.saturating_sub(previous_bytes);
        let projected_used = effective_base.saturating_add(incoming_bytes);
        let quota = self.store.quota_bytes();
        if projected_used > quota {
            return Err(ArlogError::RelayQuotaExceeded {
                used_bytes: effective_base,
                incoming_bytes,
                quota_bytes: quota,
            });
        }

        // Reuse the already-verified BLAKE3 digest of `wire`.
        let blake3_hex = body_sha;
        let updated_at = self.clock.utc_rfc3339();
        let slot = RelaySnapshotSlot {
            machine_id: target_machine_id.to_owned(),
            snapshot_seq: incoming_seq,
            bundle_id: bundle_id.clone(),
            created_at,
            size_bytes: incoming_bytes,
            blake3_hex: blake3_hex.clone(),
            updated_at: updated_at.clone(),
        };
        slot.validate()?;
        meta.slots.insert(target_machine_id.to_owned(), slot);
        meta.validate()?;

        self.store.commit_snapshot(
            &auth.workspace_id,
            target_machine_id,
            incoming_seq,
            previous_slot.map(|s| s.snapshot_seq),
            wire,
            &meta,
        )?;

        Ok(RelayNotification {
            workspace_id: auth.workspace_id.clone(),
            machine_id: target_machine_id.to_owned(),
            snapshot_seq: incoming_seq,
            bundle_id,
            size_bytes: incoming_bytes,
            blake3_hex,
            updated_at,
        })
    }

    /// Authenticate an active enrolled machine or root authority for SSE watch stream access.
    pub fn authorize_event_stream(&self, auth: &RelayAuthEnvelope) -> Result<(), ArlogError> {
        let expected_path = relay_events_path(&auth.workspace_id);
        let body_sha = self.preverify_request_envelope(auth, "GET", &expected_path, &[])?;
        let _guard = self.op_lock.read();
        let _meta = self.authenticate_locked(auth, &body_sha)?;
        Ok(())
    }

    /// List all stored snapshot slots in the authenticated workspace.
    pub fn list_slots(
        &self,
        auth: &RelayAuthEnvelope,
    ) -> Result<Vec<RelaySnapshotSlot>, ArlogError> {
        let expected_path = relay_slots_path(&auth.workspace_id);
        let body_sha = self.preverify_request_envelope(auth, "GET", &expected_path, &[])?;
        let _guard = self.op_lock.read();
        let meta = self.authenticate_locked(auth, &body_sha)?;
        Ok(meta.slots.into_values().collect())
    }

    /// Fetch the latest verified encrypted snapshot bytes for `target_machine_id`.
    pub fn pull_snapshot(
        &self,
        auth: &RelayAuthEnvelope,
        target_machine_id: &str,
    ) -> Result<(RelaySnapshotSlot, Vec<u8>), ArlogError> {
        validate_machine_id(target_machine_id)?;
        let expected_path = relay_snapshot_path(&auth.workspace_id, target_machine_id);
        let body_sha = self.preverify_request_envelope(auth, "GET", &expected_path, &[])?;
        let _guard = self.op_lock.read();
        let meta = self.authenticate_locked(auth, &body_sha)?;

        let Some(slot) = meta.slots.get(target_machine_id).cloned() else {
            return Err(ArlogError::RelayNotFound {
                resource: format!("snapshot slot `{}/{target_machine_id}`", auth.workspace_id),
            });
        };
        let bytes = self.store.read_snapshot(
            &auth.workspace_id,
            target_machine_id,
            slot.snapshot_seq,
            &slot.blake3_hex,
        )?;
        Ok((slot, bytes))
    }

    /// Return read-only relay status telemetry for local host administration.
    pub fn status(&self) -> Result<RelayStatusSnapshot, ArlogError> {
        let _guard = self.op_lock.read();
        let mut workspace_ids = self.store.list_workspaces()?;
        workspace_ids.sort();
        let mut total_slots = 0usize;
        let mut total_bytes = 0u64;
        for ws in &workspace_ids {
            if let Some(meta) = self.store.load_workspace(ws)? {
                total_slots = total_slots.saturating_add(meta.slots.len());
                total_bytes = total_bytes.saturating_add(meta.total_slot_bytes());
            }
        }
        Ok(RelayStatusSnapshot {
            workspaces: workspace_ids.len(),
            total_slots,
            total_bytes,
            quota_bytes: self.store.quota_bytes(),
            workspace_ids,
        })
    }

    fn verify_clock_and_route(
        &self,
        auth: &RelayAuthEnvelope,
        expected_method: &str,
        expected_path: &str,
    ) -> Result<(), ArlogError> {
        let now = self.clock.unix_secs();
        let skew = now.abs_diff(auth.timestamp_unix);
        if skew > MAX_RELAY_CLOCK_SKEW_SECS {
            return Err(ArlogError::RelayReplayRejected {
                reason: format!(
                    "request timestamp skew {skew}s exceeds maximum window of {MAX_RELAY_CLOCK_SKEW_SECS}s"
                ),
            });
        }

        if auth.method != expected_method || auth.path != expected_path {
            return Err(ArlogError::RelayUnauthorized {
                reason: format!(
                    "signed route `{}` `{}` does not match target `{expected_method}` `{expected_path}`",
                    auth.method, auth.path
                ),
            });
        }
        Ok(())
    }

    fn preverify_request_envelope(
        &self,
        auth: &RelayAuthEnvelope,
        expected_method: &str,
        expected_path: &str,
        body_bytes: &[u8],
    ) -> Result<String, ArlogError> {
        auth.validate()?;
        self.verify_clock_and_route(auth, expected_method, expected_path)?;

        let actual_body_sha = self.verifier.compute_blake3_hex(body_bytes);
        if actual_body_sha != auth.body_blake3_hex {
            return Err(ArlogError::RelayUnauthorized {
                reason: "request body BLAKE3 digest does not match signed body_blake3_hex"
                    .to_owned(),
            });
        }
        Ok(actual_body_sha)
    }

    fn authenticate_locked(
        &self,
        auth: &RelayAuthEnvelope,
        _verified_body_sha: &str,
    ) -> Result<RelayWorkspaceMeta, ArlogError> {
        let Some(meta) = self.store.load_workspace(&auth.workspace_id)? else {
            return Err(ArlogError::RelayNotFound {
                resource: format!("workspace `{}`", auth.workspace_id),
            });
        };
        meta.validate()?;

        let canonical_msg = auth.canonical_signing_message();
        match auth.actor_kind {
            RelayActorKind::Root => {
                if auth.key_id != meta.root_key_id {
                    return Err(ArlogError::RelayUnauthorized {
                        reason: "root key_id does not match bootstrapped workspace root authority"
                            .to_owned(),
                    });
                }
                self.verifier.verify_ed25519_request(
                    &meta.root_public_key,
                    &canonical_msg,
                    &auth.signature_b64,
                )?;
            }
            RelayActorKind::Machine => {
                let mid =
                    auth.machine_id
                        .as_deref()
                        .ok_or_else(|| ArlogError::RelayUnauthorized {
                            reason: "missing machine_id on machine request".to_owned(),
                        })?;
                let Some(entry) = meta.machines.get(mid) else {
                    return Err(ArlogError::RelayUnauthorized {
                        reason: format!(
                            "machine `{mid}` is not enrolled on relay for workspace `{}`",
                            auth.workspace_id
                        ),
                    });
                };
                if entry.is_revoked() {
                    return Err(ArlogError::RelayForbidden {
                        reason: format!("machine `{mid}` has been revoked on this relay"),
                    });
                }
                if auth.key_id != entry.key_id {
                    return Err(ArlogError::RelayUnauthorized {
                        reason: format!(
                            "machine `{mid}` key_id `{}` does not match enrolled key_id `{}`",
                            auth.key_id, entry.key_id
                        ),
                    });
                }
                self.verifier.verify_ed25519_request(
                    &entry.public_key,
                    &canonical_msg,
                    &auth.signature_b64,
                )?;
            }
        }

        Ok(meta)
    }
}
