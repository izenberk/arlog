use zeroize::Zeroizing;

use crate::core::domain::{
    AuthorityTier, BranchMeta, Event, EventDetail, HumanDecisionInput, HumanRequestInput,
    SessionState,
};
use crate::error::ArlogError;

pub trait CommandPort {
    fn init_workspace(&self) -> Result<(), ArlogError>;

    fn set_goal(&self, branch: &str, goal: Zeroizing<String>) -> Result<Event, ArlogError>;

    fn append_event(
        &self,
        branch: &str,
        actor: &str,
        caller_tier: AuthorityTier,
        payload: EventDetail,
    ) -> Result<Event, ArlogError>;

    fn run_proof(
        &self,
        branch: &str,
        task: &str,
        program: &str,
        args: &[&str],
    ) -> Result<Event, ArlogError>;

    fn request_human(
        &self,
        branch: &str,
        actor: &str,
        req: HumanRequestInput,
    ) -> Result<Event, ArlogError>;

    fn record_human_decision(
        &self,
        branch: &str,
        actor: &str,
        dec: HumanDecisionInput,
    ) -> Result<Event, ArlogError>;

    fn fork_branch(
        &self,
        source_branch: &str,
        at_seq: u64,
        new_branch: &str,
    ) -> Result<BranchMeta, ArlogError>;

    fn unhalt_branch(
        &self,
        branch: &str,
        actor: &str,
        reason: Zeroizing<String>,
    ) -> Result<Event, ArlogError>;
}

pub trait QueryPort {
    fn get_state(&self, branch: &str) -> Result<SessionState, ArlogError>;

    fn get_recent_events(
        &self,
        branch: &str,
        limit: usize,
        since_seq: Option<u64>,
    ) -> Result<Vec<Event>, ArlogError>;

    fn get_handoff(&self, branch: &str, tail_limit: usize) -> Result<String, ArlogError>;

    fn verify_chain(&self, branch: &str) -> Result<u64, ArlogError>;

    fn replay_at(&self, branch: &str, target_seq: u64) -> Result<SessionState, ArlogError>;

    fn list_branches(&self) -> Result<Vec<String>, ArlogError>;
}
