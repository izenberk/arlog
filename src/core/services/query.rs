use crate::core::domain::{Event, SessionState, validate_branch_name};
use crate::core::ports::{Hasher, LedgerStore, Projector, QueryPort};
use crate::error::ArlogError;

use super::replay::{replay_state_until, verify_event_chain};
use super::{MAX_HANDOFF_TAIL_LIMIT, MAX_RECENT_EVENTS_LIMIT};

pub struct QueryService<S, H, P> {
    store: S,
    hasher: H,
    projector: P,
}

impl<S, H, P> QueryService<S, H, P>
where
    S: LedgerStore,
    H: Hasher,
    P: Projector,
{
    pub fn new(store: S, hasher: H, projector: P) -> Self {
        Self {
            store,
            hasher,
            projector,
        }
    }
}

impl<S, H, P> QueryPort for QueryService<S, H, P>
where
    S: LedgerStore,
    H: Hasher,
    P: Projector,
{
    fn get_state(&self, branch: &str) -> Result<SessionState, ArlogError> {
        validate_branch_name(branch)?;
        self.store.load_state(branch)
    }

    fn get_recent_events(
        &self,
        branch: &str,
        limit: usize,
        since_seq: Option<u64>,
    ) -> Result<Vec<Event>, ArlogError> {
        validate_branch_name(branch)?;
        if limit == 0 || limit > MAX_RECENT_EVENTS_LIMIT {
            return Err(ArlogError::InvalidInput {
                field: "limit",
                reason: "must be between 1 and 1000",
            });
        }
        self.store.read_recent(branch, limit, since_seq)
    }

    fn get_handoff(&self, branch: &str, tail_limit: usize) -> Result<String, ArlogError> {
        validate_branch_name(branch)?;
        if tail_limit > MAX_HANDOFF_TAIL_LIMIT {
            return Err(ArlogError::InvalidInput {
                field: "tail_limit",
                reason: "must be <= 100",
            });
        }
        let state = self.store.load_state(branch)?;
        let delta = if tail_limit == 0 || state.halted {
            Vec::new()
        } else {
            self.store.read_recent(branch, tail_limit, None)?
        };
        Ok(self.projector.to_compact_handoff(&state, &delta))
    }

    fn verify_chain(&self, branch: &str) -> Result<u64, ArlogError> {
        validate_branch_name(branch)?;
        let events = self.store.read_all(branch)?;
        verify_event_chain(branch, &events, &self.hasher)
    }

    fn replay_at(&self, branch: &str, target_seq: u64) -> Result<SessionState, ArlogError> {
        validate_branch_name(branch)?;
        if target_seq == 0 {
            return Err(ArlogError::InvalidInput {
                field: "target_seq",
                reason: "must be >= 1",
            });
        }
        let events = self.store.read_all(branch)?;
        let mut replayed = replay_state_until(branch, &events, target_seq, &self.hasher)?;
        if let Ok(current) = self.store.load_state(branch)
            && current.session_id == replayed.session_id
        {
            replayed.parent_session = current.parent_session;
        }
        Ok(replayed)
    }

    fn list_branches(&self) -> Result<Vec<String>, ArlogError> {
        self.store.list_branches()
    }
}
