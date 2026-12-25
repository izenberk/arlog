use std::collections::BTreeMap;
use std::sync::Arc;

use zeroize::Zeroizing;

use crate::core::domain::{
    AttestationStatus, BranchMeta, EnvFingerprint, Event, EventAttestation, EventDetail,
    GitStateBinding, MachineRegistry, ProofExecutionResult, RelayWorkspaceMeta, RemoteSyncRef,
    SessionState,
};
use crate::error::ArlogError;

pub trait LedgerWriteTx {
    fn session_id(&self) -> &str;

    fn branch(&self) -> &str;

    fn load_state(&mut self) -> Result<SessionState, ArlogError>;

    fn read_event(&mut self, seq: u64) -> Result<Option<Event>, ArlogError>;

    fn append_event(&mut self, event: &Event, serialized_line: &[u8]) -> Result<(), ArlogError>;

    fn save_state(&mut self, state: &SessionState) -> Result<(), ArlogError>;

    fn create_fork(
        &mut self,
        meta: &BranchMeta,
        initial_state: &SessionState,
    ) -> Result<(), ArlogError>;

    /// Loads `.arlog/machines.json` lock-free under the already-held exclusive transaction lock.
    fn load_machine_registry(&mut self) -> Result<Option<MachineRegistry>, ArlogError> {
        Ok(None)
    }
}

pub trait LedgerStore {
    type WriteTx<'a>: LedgerWriteTx
    where
        Self: 'a;

    fn init(&self) -> Result<(), ArlogError>;

    fn with_write_tx<F, R>(&self, branch: &str, f: F) -> Result<R, ArlogError>
    where
        F: FnOnce(&mut Self::WriteTx<'_>) -> Result<R, ArlogError>;

    fn with_unhalt_tx<F, R>(&self, branch: &str, f: F) -> Result<R, ArlogError>
    where
        F: FnOnce(&mut Self::WriteTx<'_>, SessionState) -> Result<R, ArlogError>;

    fn read_recent(
        &self,
        branch: &str,
        limit: usize,
        since_seq: Option<u64>,
    ) -> Result<Vec<Event>, ArlogError>;

    /// Reads recent events on `branch` along with the branch's tip `seq` atomically under a
    /// single lock (enabling TOCTOU-free `tail --follow` cursor advancement without full scans).
    fn read_recent_with_tip(
        &self,
        branch: &str,
        limit: usize,
        since_seq: Option<u64>,
    ) -> Result<(Vec<Event>, u64), ArlogError> {
        let events = self.read_all(branch)?;
        let tip = events.last().map_or(0, |ev| ev.seq);
        let filtered: Vec<Event> = events
            .into_iter()
            .filter(|ev| since_seq.is_none_or(|min_seq| ev.seq > min_seq))
            .collect();
        let skip = filtered.len().saturating_sub(limit);
        Ok((filtered.into_iter().skip(skip).collect(), tip))
    }

    /// Reads a single event by `seq` on `branch` (preferring backward-segment scanning).
    fn read_event(&self, branch: &str, seq: u64) -> Result<Option<Event>, ArlogError> {
        Ok(self.read_all(branch)?.into_iter().find(|ev| ev.seq == seq))
    }

    fn read_all(&self, branch: &str) -> Result<Vec<Event>, ArlogError>;

    /// Reads the full branch event chain and fails closed if any unrecovered torn tail exists
    /// on the target branch or any ancestor branch in its fork ancestry.
    fn read_all_strict(&self, branch: &str) -> Result<Vec<Event>, ArlogError> {
        self.read_all(branch)
    }

    /// Atomically reads the strict full chain (failing closed on any torn tail) and
    /// `.arlog/machines.json` under a single shared lock.
    /// Returns `(events, registry, hashes_already_verified)`.
    fn read_strict_chain_for_verification(
        &self,
        branch: &str,
    ) -> Result<(Vec<Event>, Option<MachineRegistry>, bool), ArlogError> {
        Ok((self.read_all_strict(branch)?, None, false))
    }

    /// Atomically reads `(state, events)` under a single shared lock for consistent reporting.
    /// When `state.halted` is true, returns `(state, Vec::new())`.
    fn read_branch_snapshot(&self, branch: &str) -> Result<(SessionState, Vec<Event>), ArlogError> {
        let state = self.load_state(branch)?;
        let events = if state.halted {
            Vec::new()
        } else {
            self.read_all(branch)?
        };
        Ok((state, events))
    }

    fn load_state(&self, branch: &str) -> Result<SessionState, ArlogError>;

    /// Read branch state and all persisted JSONL events for read-only audit diagnosis.
    /// Fails closed on corrupt/unparseable JSONL, while allowing implementations to return
    /// syntactically valid events with hash mismatches so the core analyzer can report
    /// `CHAIN_INTEGRITY_FAILED` cleanly.
    fn read_branch_for_audit(
        &self,
        branch: &str,
    ) -> Result<(SessionState, Vec<Event>), ArlogError> {
        Ok((self.load_state(branch)?, self.read_all(branch)?))
    }

    /// Read branch state, persisted JSONL events, and any unrecovered torn-tail anomaly
    /// description for read-only audit diagnosis.
    fn read_branch_for_audit_with_anomalies(
        &self,
        branch: &str,
    ) -> Result<(SessionState, Vec<Event>, Option<String>), ArlogError> {
        let (state, events) = self.read_branch_for_audit(branch)?;
        Ok((state, events, None))
    }

    fn list_branches(&self) -> Result<Vec<String>, ArlogError>;

    fn active_session_and_branch(&self) -> Result<(String, String), ArlogError>;

    /// Reads active `(session_id, default_branch, branches)` atomically under a single shared lock.
    fn active_session_and_branches(&self) -> Result<(String, String, Vec<String>), ArlogError> {
        let (session_id, default_branch) = self.active_session_and_branch()?;
        let branches = self.list_branches()?;
        Ok((session_id, default_branch, branches))
    }
}

pub trait Clock {
    fn new_ulid(&self) -> String;

    fn utc_rfc3339(&self) -> String;

    fn unix_secs(&self) -> u64;
}

pub trait Redactor {
    fn sanitize_text(&self, raw: Zeroizing<String>) -> String;

    fn sanitize_payload(&self, payload: &mut EventDetail);
}

pub trait Hasher {
    fn compute_event_hash(&self, event: &Event) -> Result<String, ArlogError>;

    fn verify_event_hash(&self, event: &Event) -> Result<bool, ArlogError>;

    fn compute_bytes_hash(&self, _data: &[u8]) -> Option<String> {
        None
    }
}

pub trait Projector {
    fn to_markdown_session(&self, state: &SessionState, events: &[Event]) -> String;

    fn to_compact_handoff(&self, state: &SessionState, delta: &[Event]) -> String;

    fn to_task_handoff(
        &self,
        state: &SessionState,
        task: &str,
        max_bytes: usize,
    ) -> Result<String, ArlogError>;

    fn to_dashboard(&self, state: &SessionState) -> String;
}

pub trait ProofRunner {
    fn execute_proof(
        &self,
        program: &str,
        args: &[&str],
        timeout_secs: u64,
        max_output_bytes: usize,
    ) -> Result<ProofExecutionResult, ArlogError>;

    fn execute_proof_with_timeout_override(
        &self,
        program: &str,
        args: &[&str],
        timeout_override: Option<u64>,
        default_timeout_secs: u64,
        max_output_bytes: usize,
    ) -> Result<ProofExecutionResult, ArlogError> {
        self.execute_proof(
            program,
            args,
            timeout_override.unwrap_or(default_timeout_secs),
            max_output_bytes,
        )
    }
}

pub trait WorkspaceStateProvider {
    fn capture_workspace_state(&self) -> Result<GitStateBinding, ArlogError>;
}

#[derive(Debug, Default, Clone, Copy)]
pub struct NoopWorkspaceStateProvider;

impl WorkspaceStateProvider for NoopWorkspaceStateProvider {
    fn capture_workspace_state(&self) -> Result<GitStateBinding, ArlogError> {
        Ok(GitStateBinding::NotAGitRepo)
    }
}

pub trait EnvironmentProvider {
    fn capture_environment(&self) -> Option<EnvFingerprint>;

    fn capture_environment_fresh(&self) -> Option<EnvFingerprint> {
        self.capture_environment()
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct NoopEnvironmentProvider;

impl EnvironmentProvider for NoopEnvironmentProvider {
    fn capture_environment(&self) -> Option<EnvFingerprint> {
        None
    }
}

pub trait EventSigner {
    fn check_ready(&self) -> Result<(), ArlogError> {
        Ok(())
    }

    fn machine_id(&self) -> Option<&str>;

    fn sign_event(&self, event: &Event) -> Result<Option<EventAttestation>, ArlogError>;
}

#[derive(Debug, Default, Clone, Copy)]
pub struct NoopEventSigner;

impl EventSigner for NoopEventSigner {
    fn machine_id(&self) -> Option<&str> {
        None
    }

    fn sign_event(&self, _event: &Event) -> Result<Option<EventAttestation>, ArlogError> {
        Ok(None)
    }
}

pub trait SignatureVerifier {
    fn verify_event_attestation(
        &self,
        event: &Event,
        registry: &MachineRegistry,
    ) -> Result<AttestationStatus, ArlogError>;

    /// Cryptographically validates all Ed25519 public keys and derived `key_id`s in a registry.
    fn verify_registry_keys(&self, registry: &MachineRegistry) -> Result<(), ArlogError> {
        registry.validate()
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct NoopSignatureVerifier;

impl SignatureVerifier for NoopSignatureVerifier {
    fn verify_event_attestation(
        &self,
        event: &Event,
        _registry: &MachineRegistry,
    ) -> Result<AttestationStatus, ArlogError> {
        if event.attestation.is_none() {
            Ok(AttestationStatus::UnsignedLegacy)
        } else {
            Ok(AttestationStatus::Invalid {
                machine_id: event.machine_id.clone().unwrap_or_default(),
                reason: "signature verification adapter not configured".to_owned(),
            })
        }
    }
}

pub trait SyncTransport {
    fn remote_name(&self) -> &str;

    fn remote_url_redacted(&self) -> Result<String, ArlogError>;

    fn list_remote_refs(
        &self,
        workspace_id: Option<&str>,
    ) -> Result<Vec<RemoteSyncRef>, ArlogError>;

    fn list_local_tracking_refs(
        &self,
        workspace_id: &str,
    ) -> Result<BTreeMap<String, String>, ArlogError>;

    fn push_bundle(
        &self,
        workspace_id: &str,
        machine_id: &str,
        wire: &[u8],
    ) -> Result<RemoteSyncRef, ArlogError>;

    fn fetch_bundle(&self, remote_ref: &RemoteSyncRef) -> Result<Vec<u8>, ArlogError>;

    fn record_fetched_tracking_ref(&self, remote_ref: &RemoteSyncRef) -> Result<(), ArlogError>;
}

impl<T: SyncTransport + ?Sized> SyncTransport for &T {
    fn remote_name(&self) -> &str {
        (**self).remote_name()
    }

    fn remote_url_redacted(&self) -> Result<String, ArlogError> {
        (**self).remote_url_redacted()
    }

    fn list_remote_refs(
        &self,
        workspace_id: Option<&str>,
    ) -> Result<Vec<RemoteSyncRef>, ArlogError> {
        (**self).list_remote_refs(workspace_id)
    }

    fn list_local_tracking_refs(
        &self,
        workspace_id: &str,
    ) -> Result<BTreeMap<String, String>, ArlogError> {
        (**self).list_local_tracking_refs(workspace_id)
    }

    fn push_bundle(
        &self,
        workspace_id: &str,
        machine_id: &str,
        wire: &[u8],
    ) -> Result<RemoteSyncRef, ArlogError> {
        (**self).push_bundle(workspace_id, machine_id, wire)
    }

    fn fetch_bundle(&self, remote_ref: &RemoteSyncRef) -> Result<Vec<u8>, ArlogError> {
        (**self).fetch_bundle(remote_ref)
    }

    fn record_fetched_tracking_ref(&self, remote_ref: &RemoteSyncRef) -> Result<(), ArlogError> {
        (**self).record_fetched_tracking_ref(remote_ref)
    }
}

impl<T: SyncTransport + ?Sized> SyncTransport for Arc<T> {
    fn remote_name(&self) -> &str {
        (**self).remote_name()
    }

    fn remote_url_redacted(&self) -> Result<String, ArlogError> {
        (**self).remote_url_redacted()
    }

    fn list_remote_refs(
        &self,
        workspace_id: Option<&str>,
    ) -> Result<Vec<RemoteSyncRef>, ArlogError> {
        (**self).list_remote_refs(workspace_id)
    }

    fn list_local_tracking_refs(
        &self,
        workspace_id: &str,
    ) -> Result<BTreeMap<String, String>, ArlogError> {
        (**self).list_local_tracking_refs(workspace_id)
    }

    fn push_bundle(
        &self,
        workspace_id: &str,
        machine_id: &str,
        wire: &[u8],
    ) -> Result<RemoteSyncRef, ArlogError> {
        (**self).push_bundle(workspace_id, machine_id, wire)
    }

    fn fetch_bundle(&self, remote_ref: &RemoteSyncRef) -> Result<Vec<u8>, ArlogError> {
        (**self).fetch_bundle(remote_ref)
    }

    fn record_fetched_tracking_ref(&self, remote_ref: &RemoteSyncRef) -> Result<(), ArlogError> {
        (**self).record_fetched_tracking_ref(remote_ref)
    }
}

impl<T: LedgerStore + ?Sized + 'static> LedgerStore for &'static T {
    type WriteTx<'a>
        = T::WriteTx<'a>
    where
        Self: 'a;

    fn init(&self) -> Result<(), ArlogError> {
        (**self).init()
    }

    fn with_write_tx<F, R>(&self, branch: &str, f: F) -> Result<R, ArlogError>
    where
        F: FnOnce(&mut Self::WriteTx<'_>) -> Result<R, ArlogError>,
    {
        (**self).with_write_tx(branch, f)
    }

    fn with_unhalt_tx<F, R>(&self, branch: &str, f: F) -> Result<R, ArlogError>
    where
        F: FnOnce(&mut Self::WriteTx<'_>, SessionState) -> Result<R, ArlogError>,
    {
        (**self).with_unhalt_tx(branch, f)
    }

    fn read_recent(
        &self,
        branch: &str,
        limit: usize,
        since_seq: Option<u64>,
    ) -> Result<Vec<Event>, ArlogError> {
        (**self).read_recent(branch, limit, since_seq)
    }

    fn read_recent_with_tip(
        &self,
        branch: &str,
        limit: usize,
        since_seq: Option<u64>,
    ) -> Result<(Vec<Event>, u64), ArlogError> {
        (**self).read_recent_with_tip(branch, limit, since_seq)
    }

    fn read_event(&self, branch: &str, seq: u64) -> Result<Option<Event>, ArlogError> {
        (**self).read_event(branch, seq)
    }

    fn read_all(&self, branch: &str) -> Result<Vec<Event>, ArlogError> {
        (**self).read_all(branch)
    }

    fn read_all_strict(&self, branch: &str) -> Result<Vec<Event>, ArlogError> {
        (**self).read_all_strict(branch)
    }

    fn read_strict_chain_for_verification(
        &self,
        branch: &str,
    ) -> Result<(Vec<Event>, Option<MachineRegistry>, bool), ArlogError> {
        (**self).read_strict_chain_for_verification(branch)
    }

    fn read_branch_snapshot(&self, branch: &str) -> Result<(SessionState, Vec<Event>), ArlogError> {
        (**self).read_branch_snapshot(branch)
    }

    fn load_state(&self, branch: &str) -> Result<SessionState, ArlogError> {
        (**self).load_state(branch)
    }

    fn read_branch_for_audit(
        &self,
        branch: &str,
    ) -> Result<(SessionState, Vec<Event>), ArlogError> {
        (**self).read_branch_for_audit(branch)
    }

    fn read_branch_for_audit_with_anomalies(
        &self,
        branch: &str,
    ) -> Result<(SessionState, Vec<Event>, Option<String>), ArlogError> {
        (**self).read_branch_for_audit_with_anomalies(branch)
    }

    fn list_branches(&self) -> Result<Vec<String>, ArlogError> {
        (**self).list_branches()
    }

    fn active_session_and_branch(&self) -> Result<(String, String), ArlogError> {
        (**self).active_session_and_branch()
    }

    fn active_session_and_branches(&self) -> Result<(String, String, Vec<String>), ArlogError> {
        (**self).active_session_and_branches()
    }
}

impl<T: LedgerStore + ?Sized + 'static> LedgerStore for Arc<T> {
    type WriteTx<'a>
        = T::WriteTx<'a>
    where
        Self: 'a;

    fn init(&self) -> Result<(), ArlogError> {
        (**self).init()
    }

    fn with_write_tx<F, R>(&self, branch: &str, f: F) -> Result<R, ArlogError>
    where
        F: FnOnce(&mut Self::WriteTx<'_>) -> Result<R, ArlogError>,
    {
        (**self).with_write_tx(branch, f)
    }

    fn with_unhalt_tx<F, R>(&self, branch: &str, f: F) -> Result<R, ArlogError>
    where
        F: FnOnce(&mut Self::WriteTx<'_>, SessionState) -> Result<R, ArlogError>,
    {
        (**self).with_unhalt_tx(branch, f)
    }

    fn read_recent(
        &self,
        branch: &str,
        limit: usize,
        since_seq: Option<u64>,
    ) -> Result<Vec<Event>, ArlogError> {
        (**self).read_recent(branch, limit, since_seq)
    }

    fn read_recent_with_tip(
        &self,
        branch: &str,
        limit: usize,
        since_seq: Option<u64>,
    ) -> Result<(Vec<Event>, u64), ArlogError> {
        (**self).read_recent_with_tip(branch, limit, since_seq)
    }

    fn read_event(&self, branch: &str, seq: u64) -> Result<Option<Event>, ArlogError> {
        (**self).read_event(branch, seq)
    }

    fn read_all(&self, branch: &str) -> Result<Vec<Event>, ArlogError> {
        (**self).read_all(branch)
    }

    fn read_all_strict(&self, branch: &str) -> Result<Vec<Event>, ArlogError> {
        (**self).read_all_strict(branch)
    }

    fn read_strict_chain_for_verification(
        &self,
        branch: &str,
    ) -> Result<(Vec<Event>, Option<MachineRegistry>, bool), ArlogError> {
        (**self).read_strict_chain_for_verification(branch)
    }

    fn read_branch_snapshot(&self, branch: &str) -> Result<(SessionState, Vec<Event>), ArlogError> {
        (**self).read_branch_snapshot(branch)
    }

    fn load_state(&self, branch: &str) -> Result<SessionState, ArlogError> {
        (**self).load_state(branch)
    }

    fn read_branch_for_audit(
        &self,
        branch: &str,
    ) -> Result<(SessionState, Vec<Event>), ArlogError> {
        (**self).read_branch_for_audit(branch)
    }

    fn read_branch_for_audit_with_anomalies(
        &self,
        branch: &str,
    ) -> Result<(SessionState, Vec<Event>, Option<String>), ArlogError> {
        (**self).read_branch_for_audit_with_anomalies(branch)
    }

    fn list_branches(&self) -> Result<Vec<String>, ArlogError> {
        (**self).list_branches()
    }

    fn active_session_and_branch(&self) -> Result<(String, String), ArlogError> {
        (**self).active_session_and_branch()
    }

    fn active_session_and_branches(&self) -> Result<(String, String, Vec<String>), ArlogError> {
        (**self).active_session_and_branches()
    }
}

impl<T: Clock + ?Sized> Clock for &T {
    fn new_ulid(&self) -> String {
        (**self).new_ulid()
    }

    fn utc_rfc3339(&self) -> String {
        (**self).utc_rfc3339()
    }

    fn unix_secs(&self) -> u64 {
        (**self).unix_secs()
    }
}

impl<T: Clock + ?Sized> Clock for Arc<T> {
    fn new_ulid(&self) -> String {
        (**self).new_ulid()
    }

    fn utc_rfc3339(&self) -> String {
        (**self).utc_rfc3339()
    }

    fn unix_secs(&self) -> u64 {
        (**self).unix_secs()
    }
}

impl<T: Redactor + ?Sized> Redactor for &T {
    fn sanitize_text(&self, raw: Zeroizing<String>) -> String {
        (**self).sanitize_text(raw)
    }

    fn sanitize_payload(&self, payload: &mut EventDetail) {
        (**self).sanitize_payload(payload);
    }
}

impl<T: Redactor + ?Sized> Redactor for Arc<T> {
    fn sanitize_text(&self, raw: Zeroizing<String>) -> String {
        (**self).sanitize_text(raw)
    }

    fn sanitize_payload(&self, payload: &mut EventDetail) {
        (**self).sanitize_payload(payload);
    }
}

impl<T: Hasher + ?Sized> Hasher for &T {
    fn compute_event_hash(&self, event: &Event) -> Result<String, ArlogError> {
        (**self).compute_event_hash(event)
    }

    fn verify_event_hash(&self, event: &Event) -> Result<bool, ArlogError> {
        (**self).verify_event_hash(event)
    }

    fn compute_bytes_hash(&self, data: &[u8]) -> Option<String> {
        (**self).compute_bytes_hash(data)
    }
}

impl<T: Hasher + ?Sized> Hasher for Arc<T> {
    fn compute_event_hash(&self, event: &Event) -> Result<String, ArlogError> {
        (**self).compute_event_hash(event)
    }

    fn verify_event_hash(&self, event: &Event) -> Result<bool, ArlogError> {
        (**self).verify_event_hash(event)
    }

    fn compute_bytes_hash(&self, data: &[u8]) -> Option<String> {
        (**self).compute_bytes_hash(data)
    }
}

impl<T: Projector + ?Sized> Projector for &T {
    fn to_markdown_session(&self, state: &SessionState, events: &[Event]) -> String {
        (**self).to_markdown_session(state, events)
    }

    fn to_compact_handoff(&self, state: &SessionState, delta: &[Event]) -> String {
        (**self).to_compact_handoff(state, delta)
    }

    fn to_task_handoff(
        &self,
        state: &SessionState,
        task: &str,
        max_bytes: usize,
    ) -> Result<String, ArlogError> {
        (**self).to_task_handoff(state, task, max_bytes)
    }

    fn to_dashboard(&self, state: &SessionState) -> String {
        (**self).to_dashboard(state)
    }
}

impl<T: Projector + ?Sized> Projector for Arc<T> {
    fn to_markdown_session(&self, state: &SessionState, events: &[Event]) -> String {
        (**self).to_markdown_session(state, events)
    }

    fn to_compact_handoff(&self, state: &SessionState, delta: &[Event]) -> String {
        (**self).to_compact_handoff(state, delta)
    }

    fn to_task_handoff(
        &self,
        state: &SessionState,
        task: &str,
        max_bytes: usize,
    ) -> Result<String, ArlogError> {
        (**self).to_task_handoff(state, task, max_bytes)
    }

    fn to_dashboard(&self, state: &SessionState) -> String {
        (**self).to_dashboard(state)
    }
}

impl<T: ProofRunner + ?Sized> ProofRunner for &T {
    fn execute_proof(
        &self,
        program: &str,
        args: &[&str],
        timeout_secs: u64,
        max_output_bytes: usize,
    ) -> Result<ProofExecutionResult, ArlogError> {
        (**self).execute_proof(program, args, timeout_secs, max_output_bytes)
    }

    fn execute_proof_with_timeout_override(
        &self,
        program: &str,
        args: &[&str],
        timeout_override: Option<u64>,
        default_timeout_secs: u64,
        max_output_bytes: usize,
    ) -> Result<ProofExecutionResult, ArlogError> {
        (**self).execute_proof_with_timeout_override(
            program,
            args,
            timeout_override,
            default_timeout_secs,
            max_output_bytes,
        )
    }
}

impl<T: ProofRunner + ?Sized> ProofRunner for Arc<T> {
    fn execute_proof(
        &self,
        program: &str,
        args: &[&str],
        timeout_secs: u64,
        max_output_bytes: usize,
    ) -> Result<ProofExecutionResult, ArlogError> {
        (**self).execute_proof(program, args, timeout_secs, max_output_bytes)
    }

    fn execute_proof_with_timeout_override(
        &self,
        program: &str,
        args: &[&str],
        timeout_override: Option<u64>,
        default_timeout_secs: u64,
        max_output_bytes: usize,
    ) -> Result<ProofExecutionResult, ArlogError> {
        (**self).execute_proof_with_timeout_override(
            program,
            args,
            timeout_override,
            default_timeout_secs,
            max_output_bytes,
        )
    }
}

impl<T: WorkspaceStateProvider + ?Sized> WorkspaceStateProvider for &T {
    fn capture_workspace_state(&self) -> Result<GitStateBinding, ArlogError> {
        (**self).capture_workspace_state()
    }
}

impl<T: WorkspaceStateProvider + ?Sized> WorkspaceStateProvider for Arc<T> {
    fn capture_workspace_state(&self) -> Result<GitStateBinding, ArlogError> {
        (**self).capture_workspace_state()
    }
}

impl<T: EnvironmentProvider + ?Sized> EnvironmentProvider for &T {
    fn capture_environment(&self) -> Option<EnvFingerprint> {
        (**self).capture_environment()
    }

    fn capture_environment_fresh(&self) -> Option<EnvFingerprint> {
        (**self).capture_environment_fresh()
    }
}

impl<T: EnvironmentProvider + ?Sized> EnvironmentProvider for Arc<T> {
    fn capture_environment(&self) -> Option<EnvFingerprint> {
        (**self).capture_environment()
    }

    fn capture_environment_fresh(&self) -> Option<EnvFingerprint> {
        (**self).capture_environment_fresh()
    }
}

impl<T: EventSigner + ?Sized> EventSigner for &T {
    fn check_ready(&self) -> Result<(), ArlogError> {
        (**self).check_ready()
    }

    fn machine_id(&self) -> Option<&str> {
        (**self).machine_id()
    }

    fn sign_event(&self, event: &Event) -> Result<Option<EventAttestation>, ArlogError> {
        (**self).sign_event(event)
    }
}

impl<T: EventSigner + ?Sized> EventSigner for Arc<T> {
    fn check_ready(&self) -> Result<(), ArlogError> {
        (**self).check_ready()
    }

    fn machine_id(&self) -> Option<&str> {
        (**self).machine_id()
    }

    fn sign_event(&self, event: &Event) -> Result<Option<EventAttestation>, ArlogError> {
        (**self).sign_event(event)
    }
}

impl<T: SignatureVerifier + ?Sized> SignatureVerifier for &T {
    fn verify_event_attestation(
        &self,
        event: &Event,
        registry: &MachineRegistry,
    ) -> Result<AttestationStatus, ArlogError> {
        (**self).verify_event_attestation(event, registry)
    }

    fn verify_registry_keys(&self, registry: &MachineRegistry) -> Result<(), ArlogError> {
        (**self).verify_registry_keys(registry)
    }
}

impl<T: SignatureVerifier + ?Sized> SignatureVerifier for Arc<T> {
    fn verify_event_attestation(
        &self,
        event: &Event,
        registry: &MachineRegistry,
    ) -> Result<AttestationStatus, ArlogError> {
        (**self).verify_event_attestation(event, registry)
    }

    fn verify_registry_keys(&self, registry: &MachineRegistry) -> Result<(), ArlogError> {
        (**self).verify_registry_keys(registry)
    }
}

pub trait RelayAuthVerifier {
    fn derive_key_id(&self, public_key_b64: &str) -> Result<String, ArlogError>;

    fn verify_pubkey_and_key_id(
        &self,
        public_key_b64: &str,
        expected_key_id: &str,
    ) -> Result<(), ArlogError>;

    fn verify_ed25519_request(
        &self,
        public_key_b64: &str,
        message: &[u8],
        signature_b64: &str,
    ) -> Result<(), ArlogError>;

    fn compute_blake3_hex(&self, data: &[u8]) -> String;

    /// Zero-knowledge validation of a raw `ARLOGBN2` bundle wire slice: parses header,
    /// verifies workspace/machine/key_id match, and verifies the outer Ed25519 signature
    /// without ever decrypting ciphertext. Returns `(bundle_id, created_at)`.
    fn verify_bundle_envelope_for_slot(
        &self,
        wire: &[u8],
        expected_workspace_id: &str,
        expected_machine_id: &str,
        expected_key_id: &str,
        expected_public_key_b64: &str,
    ) -> Result<(String, String), ArlogError>;
}

impl<T: RelayAuthVerifier + ?Sized> RelayAuthVerifier for &T {
    fn derive_key_id(&self, public_key_b64: &str) -> Result<String, ArlogError> {
        (**self).derive_key_id(public_key_b64)
    }

    fn verify_pubkey_and_key_id(
        &self,
        public_key_b64: &str,
        expected_key_id: &str,
    ) -> Result<(), ArlogError> {
        (**self).verify_pubkey_and_key_id(public_key_b64, expected_key_id)
    }

    fn verify_ed25519_request(
        &self,
        public_key_b64: &str,
        message: &[u8],
        signature_b64: &str,
    ) -> Result<(), ArlogError> {
        (**self).verify_ed25519_request(public_key_b64, message, signature_b64)
    }

    fn compute_blake3_hex(&self, data: &[u8]) -> String {
        (**self).compute_blake3_hex(data)
    }

    fn verify_bundle_envelope_for_slot(
        &self,
        wire: &[u8],
        expected_workspace_id: &str,
        expected_machine_id: &str,
        expected_key_id: &str,
        expected_public_key_b64: &str,
    ) -> Result<(String, String), ArlogError> {
        (**self).verify_bundle_envelope_for_slot(
            wire,
            expected_workspace_id,
            expected_machine_id,
            expected_key_id,
            expected_public_key_b64,
        )
    }
}

impl<T: RelayAuthVerifier + ?Sized> RelayAuthVerifier for Arc<T> {
    fn derive_key_id(&self, public_key_b64: &str) -> Result<String, ArlogError> {
        (**self).derive_key_id(public_key_b64)
    }

    fn verify_pubkey_and_key_id(
        &self,
        public_key_b64: &str,
        expected_key_id: &str,
    ) -> Result<(), ArlogError> {
        (**self).verify_pubkey_and_key_id(public_key_b64, expected_key_id)
    }

    fn verify_ed25519_request(
        &self,
        public_key_b64: &str,
        message: &[u8],
        signature_b64: &str,
    ) -> Result<(), ArlogError> {
        (**self).verify_ed25519_request(public_key_b64, message, signature_b64)
    }

    fn compute_blake3_hex(&self, data: &[u8]) -> String {
        (**self).compute_blake3_hex(data)
    }

    fn verify_bundle_envelope_for_slot(
        &self,
        wire: &[u8],
        expected_workspace_id: &str,
        expected_machine_id: &str,
        expected_key_id: &str,
        expected_public_key_b64: &str,
    ) -> Result<(String, String), ArlogError> {
        (**self).verify_bundle_envelope_for_slot(
            wire,
            expected_workspace_id,
            expected_machine_id,
            expected_key_id,
            expected_public_key_b64,
        )
    }
}

pub trait RelayStore {
    fn quota_bytes(&self) -> u64;

    fn total_stored_bytes(&self) -> Result<u64, ArlogError>;

    fn list_workspaces(&self) -> Result<Vec<String>, ArlogError>;

    fn load_workspace(&self, workspace_id: &str) -> Result<Option<RelayWorkspaceMeta>, ArlogError>;

    fn create_workspace(&self, meta: &RelayWorkspaceMeta) -> Result<(), ArlogError>;

    fn save_workspace_meta(&self, meta: &RelayWorkspaceMeta) -> Result<(), ArlogError>;

    fn commit_snapshot(
        &self,
        workspace_id: &str,
        machine_id: &str,
        snapshot_seq: u64,
        previous_seq: Option<u64>,
        wire: &[u8],
        updated_meta: &RelayWorkspaceMeta,
    ) -> Result<(), ArlogError>;

    fn read_snapshot(
        &self,
        workspace_id: &str,
        machine_id: &str,
        snapshot_seq: u64,
        expected_blake3: &str,
    ) -> Result<Vec<u8>, ArlogError>;
}

impl<T: RelayStore + ?Sized> RelayStore for &T {
    fn quota_bytes(&self) -> u64 {
        (**self).quota_bytes()
    }

    fn total_stored_bytes(&self) -> Result<u64, ArlogError> {
        (**self).total_stored_bytes()
    }

    fn list_workspaces(&self) -> Result<Vec<String>, ArlogError> {
        (**self).list_workspaces()
    }

    fn load_workspace(&self, workspace_id: &str) -> Result<Option<RelayWorkspaceMeta>, ArlogError> {
        (**self).load_workspace(workspace_id)
    }

    fn create_workspace(&self, meta: &RelayWorkspaceMeta) -> Result<(), ArlogError> {
        (**self).create_workspace(meta)
    }

    fn save_workspace_meta(&self, meta: &RelayWorkspaceMeta) -> Result<(), ArlogError> {
        (**self).save_workspace_meta(meta)
    }

    fn commit_snapshot(
        &self,
        workspace_id: &str,
        machine_id: &str,
        snapshot_seq: u64,
        previous_seq: Option<u64>,
        wire: &[u8],
        updated_meta: &RelayWorkspaceMeta,
    ) -> Result<(), ArlogError> {
        (**self).commit_snapshot(
            workspace_id,
            machine_id,
            snapshot_seq,
            previous_seq,
            wire,
            updated_meta,
        )
    }

    fn read_snapshot(
        &self,
        workspace_id: &str,
        machine_id: &str,
        snapshot_seq: u64,
        expected_blake3: &str,
    ) -> Result<Vec<u8>, ArlogError> {
        (**self).read_snapshot(workspace_id, machine_id, snapshot_seq, expected_blake3)
    }
}

impl<T: RelayStore + ?Sized> RelayStore for Arc<T> {
    fn quota_bytes(&self) -> u64 {
        (**self).quota_bytes()
    }

    fn total_stored_bytes(&self) -> Result<u64, ArlogError> {
        (**self).total_stored_bytes()
    }

    fn list_workspaces(&self) -> Result<Vec<String>, ArlogError> {
        (**self).list_workspaces()
    }

    fn load_workspace(&self, workspace_id: &str) -> Result<Option<RelayWorkspaceMeta>, ArlogError> {
        (**self).load_workspace(workspace_id)
    }

    fn create_workspace(&self, meta: &RelayWorkspaceMeta) -> Result<(), ArlogError> {
        (**self).create_workspace(meta)
    }

    fn save_workspace_meta(&self, meta: &RelayWorkspaceMeta) -> Result<(), ArlogError> {
        (**self).save_workspace_meta(meta)
    }

    fn commit_snapshot(
        &self,
        workspace_id: &str,
        machine_id: &str,
        snapshot_seq: u64,
        previous_seq: Option<u64>,
        wire: &[u8],
        updated_meta: &RelayWorkspaceMeta,
    ) -> Result<(), ArlogError> {
        (**self).commit_snapshot(
            workspace_id,
            machine_id,
            snapshot_seq,
            previous_seq,
            wire,
            updated_meta,
        )
    }

    fn read_snapshot(
        &self,
        workspace_id: &str,
        machine_id: &str,
        snapshot_seq: u64,
        expected_blake3: &str,
    ) -> Result<Vec<u8>, ArlogError> {
        (**self).read_snapshot(workspace_id, machine_id, snapshot_seq, expected_blake3)
    }
}
