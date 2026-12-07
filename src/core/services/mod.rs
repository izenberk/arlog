use crate::core::domain::MAX_EVENT_BYTES;

pub mod command;
pub mod query;
pub mod replay;
pub mod session;

pub use command::CommandService;
pub use query::QueryService;
pub use replay::{replay_state_until, verify_event_chain};
pub use session::{RolloverPlan, plan_session_rollover};

pub const DEFAULT_GOAL_ACTOR: &str = "dev";
pub const MAX_RECENT_EVENTS_LIMIT: usize = 1_000;
pub const MAX_HANDOFF_TAIL_LIMIT: usize = 100;
pub const MAX_AUDIT_ACTION_BYTES: usize = 256;
pub const MAX_AUDIT_REASON_BYTES: usize = 2_048;
pub const MAX_PROOF_CMD_DISPLAY_BYTES: usize = 512;
pub const MAX_RAW_INPUT_BYTES: usize = MAX_EVENT_BYTES * 4;
