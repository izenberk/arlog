use std::sync::Arc;

use zeroize::Zeroizing;

use crate::core::domain::{
    BranchMeta, Event, EventDetail, GitStateBinding, GovernancePolicy, ProofExecutionResult,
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

    fn read_all(&self, branch: &str) -> Result<Vec<Event>, ArlogError>;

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

    fn list_branches(&self) -> Result<Vec<String>, ArlogError>;

    fn active_session_and_branch(&self) -> Result<(String, String), ArlogError>;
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
}

pub trait Projector {
    fn to_markdown_session(&self, state: &SessionState, events: &[Event]) -> String;

    fn to_markdown_session_with_policy(
        &self,
        state: &SessionState,
        events: &[Event],
        _policy: GovernancePolicy,
    ) -> String {
        self.to_markdown_session(state, events)
    }

    fn to_compact_handoff(&self, state: &SessionState, delta: &[Event]) -> String;

    fn to_compact_handoff_with_policy(
        &self,
        state: &SessionState,
        delta: &[Event],
        _policy: GovernancePolicy,
    ) -> String {
        self.to_compact_handoff(state, delta)
    }

    fn to_task_handoff(
        &self,
        state: &SessionState,
        task: &str,
        max_bytes: usize,
    ) -> Result<String, ArlogError>;

    fn to_task_handoff_with_policy(
        &self,
        state: &SessionState,
        task: &str,
        max_bytes: usize,
        _policy: GovernancePolicy,
    ) -> Result<String, ArlogError> {
        self.to_task_handoff(state, task, max_bytes)
    }

    fn to_dashboard(&self, state: &SessionState) -> String;

    fn to_dashboard_with_policy(&self, state: &SessionState, _policy: GovernancePolicy) -> String {
        self.to_dashboard(state)
    }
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

    fn read_all(&self, branch: &str) -> Result<Vec<Event>, ArlogError> {
        (**self).read_all(branch)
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

    fn list_branches(&self) -> Result<Vec<String>, ArlogError> {
        (**self).list_branches()
    }

    fn active_session_and_branch(&self) -> Result<(String, String), ArlogError> {
        (**self).active_session_and_branch()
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

    fn read_all(&self, branch: &str) -> Result<Vec<Event>, ArlogError> {
        (**self).read_all(branch)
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

    fn list_branches(&self) -> Result<Vec<String>, ArlogError> {
        (**self).list_branches()
    }

    fn active_session_and_branch(&self) -> Result<(String, String), ArlogError> {
        (**self).active_session_and_branch()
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
}

impl<T: Hasher + ?Sized> Hasher for Arc<T> {
    fn compute_event_hash(&self, event: &Event) -> Result<String, ArlogError> {
        (**self).compute_event_hash(event)
    }

    fn verify_event_hash(&self, event: &Event) -> Result<bool, ArlogError> {
        (**self).verify_event_hash(event)
    }
}

impl<T: Projector + ?Sized> Projector for &T {
    fn to_markdown_session(&self, state: &SessionState, events: &[Event]) -> String {
        (**self).to_markdown_session(state, events)
    }

    fn to_markdown_session_with_policy(
        &self,
        state: &SessionState,
        events: &[Event],
        policy: GovernancePolicy,
    ) -> String {
        (**self).to_markdown_session_with_policy(state, events, policy)
    }

    fn to_compact_handoff(&self, state: &SessionState, delta: &[Event]) -> String {
        (**self).to_compact_handoff(state, delta)
    }

    fn to_compact_handoff_with_policy(
        &self,
        state: &SessionState,
        delta: &[Event],
        policy: GovernancePolicy,
    ) -> String {
        (**self).to_compact_handoff_with_policy(state, delta, policy)
    }

    fn to_task_handoff(
        &self,
        state: &SessionState,
        task: &str,
        max_bytes: usize,
    ) -> Result<String, ArlogError> {
        (**self).to_task_handoff(state, task, max_bytes)
    }

    fn to_task_handoff_with_policy(
        &self,
        state: &SessionState,
        task: &str,
        max_bytes: usize,
        policy: GovernancePolicy,
    ) -> Result<String, ArlogError> {
        (**self).to_task_handoff_with_policy(state, task, max_bytes, policy)
    }

    fn to_dashboard(&self, state: &SessionState) -> String {
        (**self).to_dashboard(state)
    }

    fn to_dashboard_with_policy(&self, state: &SessionState, policy: GovernancePolicy) -> String {
        (**self).to_dashboard_with_policy(state, policy)
    }
}

impl<T: Projector + ?Sized> Projector for Arc<T> {
    fn to_markdown_session(&self, state: &SessionState, events: &[Event]) -> String {
        (**self).to_markdown_session(state, events)
    }

    fn to_markdown_session_with_policy(
        &self,
        state: &SessionState,
        events: &[Event],
        policy: GovernancePolicy,
    ) -> String {
        (**self).to_markdown_session_with_policy(state, events, policy)
    }

    fn to_compact_handoff(&self, state: &SessionState, delta: &[Event]) -> String {
        (**self).to_compact_handoff(state, delta)
    }

    fn to_compact_handoff_with_policy(
        &self,
        state: &SessionState,
        delta: &[Event],
        policy: GovernancePolicy,
    ) -> String {
        (**self).to_compact_handoff_with_policy(state, delta, policy)
    }

    fn to_task_handoff(
        &self,
        state: &SessionState,
        task: &str,
        max_bytes: usize,
    ) -> Result<String, ArlogError> {
        (**self).to_task_handoff(state, task, max_bytes)
    }

    fn to_task_handoff_with_policy(
        &self,
        state: &SessionState,
        task: &str,
        max_bytes: usize,
        policy: GovernancePolicy,
    ) -> Result<String, ArlogError> {
        (**self).to_task_handoff_with_policy(state, task, max_bytes, policy)
    }

    fn to_dashboard(&self, state: &SessionState) -> String {
        (**self).to_dashboard(state)
    }

    fn to_dashboard_with_policy(&self, state: &SessionState, policy: GovernancePolicy) -> String {
        (**self).to_dashboard_with_policy(state, policy)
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
