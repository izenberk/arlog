use zeroize::Zeroizing;

use crate::core::domain::{BranchMeta, Event, EventDetail, ProofExecutionResult, SessionState};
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

    fn read_recent(
        &self,
        branch: &str,
        limit: usize,
        since_seq: Option<u64>,
    ) -> Result<Vec<Event>, ArlogError>;

    fn read_all(&self, branch: &str) -> Result<Vec<Event>, ArlogError>;

    fn load_state(&self, branch: &str) -> Result<SessionState, ArlogError>;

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

    fn to_compact_handoff(&self, state: &SessionState, delta: &[Event]) -> String;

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
}
