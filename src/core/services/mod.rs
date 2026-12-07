use crate::core::domain::MAX_EVENT_BYTES;

pub mod command;
pub mod diagnostics;
pub mod governance;
pub mod query;
pub mod replay;
pub mod session;

pub use command::CommandService;
pub use diagnostics::{
    AuditDigest, AuditDigestOutput, AuditDigestRequest, AuditEventRef, AuditRiskFlag,
    AuditTaskSummary, EventFilter, EventKind, EventTypeStat, HandoffBudgetStat, LedgerStats,
    ProofDetail, ProofDetailRequest, ProofStats, RiskFlagCode, RiskSeverity, SessionMdStat,
    TAIL_CSV_HEADER, TaskStats, build_audit_digest, build_audit_digest_with_policy,
    compute_ledger_stats, event_task_name, extract_proof_detail, filter_recent_events,
    format_csv_field, format_event_csv_row, neutralize_spreadsheet_cell, parse_proof_stage_filter,
};
pub use governance::{circuit_breaker_request_id, requires_full_step_contract};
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
