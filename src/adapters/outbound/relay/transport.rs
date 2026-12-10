use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use crate::adapters::outbound::crypto::Ed25519EventSigner;
use crate::core::domain::{
    RemoteSyncRef, format_machine_sync_ref, validate_machine_id, validate_workspace_id,
};
use crate::core::ports::{Clock, EventSigner, SyncTransport};
use crate::error::ArlogError;

use super::http_client::RelayHttpClient;
use super::sse::RelaySseStream;
use super::state::RelayClientStateStore;
use super::url::{RelayEndpoint, redact_relay_url};

/// Outbound `SyncTransport` adapter talking to an `arlog serve` zero-knowledge relay over HTTP/1.1.
pub struct RelaySyncTransport<C> {
    client: RelayHttpClient<C>,
    signer: Arc<Ed25519EventSigner>,
    state_store: RelayClientStateStore,
    remote_label: String,
}

impl<C> fmt::Debug for RelaySyncTransport<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelaySyncTransport")
            .field("remote", &self.remote_label)
            .field("machine_id", &self.signer.machine_id())
            .field("key_id", &self.signer.key_id())
            .finish()
    }
}

impl<C: Clock> RelaySyncTransport<C> {
    pub fn new(
        endpoint: RelayEndpoint,
        timeout_secs: u64,
        signer: Arc<Ed25519EventSigner>,
        state_store: RelayClientStateStore,
        clock: C,
    ) -> Result<Self, ArlogError> {
        let remote_label = redact_relay_url(&endpoint.normalized_url);
        let client = RelayHttpClient::new(endpoint, timeout_secs, clock)?;
        Ok(Self {
            client,
            signer,
            state_store,
            remote_label,
        })
    }

    pub fn client(&self) -> &RelayHttpClient<C> {
        &self.client
    }

    pub fn open_event_stream(
        &self,
        workspace_id: &str,
        stop: &AtomicBool,
    ) -> Result<RelaySseStream, ArlogError> {
        self.client
            .open_event_stream_as_machine(&self.signer, workspace_id, stop)
    }

    pub fn push_bundle_cancellable(
        &self,
        workspace_id: &str,
        machine_id: &str,
        wire: &[u8],
        stop: Option<&AtomicBool>,
    ) -> Result<RemoteSyncRef, ArlogError> {
        validate_workspace_id(workspace_id)?;
        validate_machine_id(machine_id)?;

        let relay_url = &self.client.endpoint().normalized_url;
        let local_seq =
            self.state_store
                .pushed_snapshot_seq(relay_url, workspace_id, machine_id)?;
        let base_seq = if local_seq == 0 {
            let slots =
                self.client
                    .list_slots_as_machine_cancellable(&self.signer, workspace_id, stop)?;
            slots
                .into_iter()
                .find(|s| s.machine_id == machine_id)
                .map(|s| s.snapshot_seq)
                .unwrap_or(0)
        } else {
            local_seq
        };
        let next_seq = base_seq.checked_add(1).ok_or(ArlogError::InvalidInput {
            field: "snapshot_seq",
            reason: "local snapshot_seq counter overflow",
        })?;

        let notif = self.client.push_snapshot_as_machine_cancellable(
            &self.signer,
            workspace_id,
            machine_id,
            next_seq,
            wire,
            stop,
        )?;
        self.state_store.record_pushed_snapshot(
            relay_url,
            workspace_id,
            machine_id,
            notif.snapshot_seq,
            &notif.blake3_hex,
        )?;

        let ref_name = format_machine_sync_ref(workspace_id, machine_id)?;
        Ok(RemoteSyncRef {
            workspace_id: workspace_id.to_owned(),
            machine_id: machine_id.to_owned(),
            ref_name,
            commit_oid: notif.blake3_hex,
        })
    }

    pub fn fetch_bundle_cancellable(
        &self,
        remote_ref: &RemoteSyncRef,
        stop: Option<&AtomicBool>,
    ) -> Result<Vec<u8>, ArlogError> {
        let (meta, bytes) = self.client.pull_snapshot_as_machine_cancellable(
            &self.signer,
            &remote_ref.workspace_id,
            &remote_ref.machine_id,
            stop,
        )?;
        if meta.blake3_hex != remote_ref.commit_oid {
            return Err(ArlogError::RelayConflict {
                reason: format!(
                    "snapshot slot for `{}` updated concurrently during fetch (expected {}, got {}); retry pull",
                    remote_ref.machine_id, remote_ref.commit_oid, meta.blake3_hex
                ),
            });
        }
        Ok(bytes)
    }
}

impl<C: Clock> SyncTransport for RelaySyncTransport<C> {
    fn remote_name(&self) -> &str {
        &self.remote_label
    }

    fn remote_url_redacted(&self) -> Result<String, ArlogError> {
        Ok(self.remote_label.clone())
    }

    fn list_remote_refs(
        &self,
        workspace_id: Option<&str>,
    ) -> Result<Vec<RemoteSyncRef>, ArlogError> {
        let ws = workspace_id.ok_or(ArlogError::InvalidInput {
            field: "--workspace-id",
            reason: "relay sync requires an enrolled workspace or explicit `--workspace-id <ULID>`",
        })?;
        validate_workspace_id(ws)?;
        let slots = self.client.list_slots_as_machine(&self.signer, ws)?;
        let mut refs = Vec::with_capacity(slots.len());
        for slot in slots {
            let ref_name = format_machine_sync_ref(ws, &slot.machine_id)?;
            refs.push(RemoteSyncRef {
                workspace_id: ws.to_owned(),
                machine_id: slot.machine_id,
                ref_name,
                commit_oid: slot.blake3_hex,
            });
        }
        refs.sort_by(|a, b| a.machine_id.cmp(&b.machine_id));
        Ok(refs)
    }

    fn list_local_tracking_refs(
        &self,
        workspace_id: &str,
    ) -> Result<BTreeMap<String, String>, ArlogError> {
        self.state_store
            .tracked_peers(&self.client.endpoint().normalized_url, workspace_id)
    }

    fn push_bundle(
        &self,
        workspace_id: &str,
        machine_id: &str,
        wire: &[u8],
    ) -> Result<RemoteSyncRef, ArlogError> {
        self.push_bundle_cancellable(workspace_id, machine_id, wire, None)
    }

    fn fetch_bundle(&self, remote_ref: &RemoteSyncRef) -> Result<Vec<u8>, ArlogError> {
        self.fetch_bundle_cancellable(remote_ref, None)
    }

    fn record_fetched_tracking_ref(&self, remote_ref: &RemoteSyncRef) -> Result<(), ArlogError> {
        self.state_store.record_tracked_peer(
            &self.client.endpoint().normalized_url,
            &remote_ref.workspace_id,
            &remote_ref.machine_id,
            &remote_ref.commit_oid,
        )
    }
}
