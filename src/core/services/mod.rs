use crate::core::domain::{EnvFingerprint, MAX_EVENT_BYTES};
use crate::core::ports::Redactor;
use zeroize::Zeroizing;

pub mod command;
pub mod diagnostics;
pub mod query;
pub mod relay;
pub mod replay;
pub mod session;
pub mod sync_planner;
pub mod watch;

pub use command::CommandService;
pub use diagnostics::{
    AuditDigest, AuditDigestOutput, AuditDigestRequest, AuditEventRef, AuditExtraContext,
    AuditRiskFlag, AuditTaskSummary, EventFilter, EventInspection, EventKind, EventTypeStat,
    HandoffBudgetStat, LedgerStats, ProofDetail, ProofDetailRequest, ProofStats, RiskFlagCode,
    RiskSeverity, SessionMdStat, TAIL_CSV_HEADER, TaskStats, build_audit_digest,
    build_audit_digest_with_attestation, build_audit_digest_with_context,
    build_audit_digest_with_extra_context, build_audit_digest_with_full_context,
    compute_ledger_stats, event_task_name, extract_proof_detail, extract_proof_detail_from_event,
    filter_recent_events, format_csv_field, format_event_csv_row, neutralize_spreadsheet_cell,
    parse_proof_stage_filter,
};
pub use query::QueryService;
pub use relay::{
    RELAY_ADMIN_ROUTE_SUFFIX, RELAY_EVENTS_ROUTE_SUFFIX, RELAY_SLOTS_ROUTE_SUFFIX, RelayService,
    relay_admin_path, relay_events_path, relay_slots_path, relay_snapshot_path,
};
pub use replay::{
    AttestationVerificationSummary, ChainVerificationReport, replay_state_until,
    verify_event_attestations, verify_event_chain, verify_event_chain_with_hash_mode,
};
pub use session::{
    RolloverPlan, parse_session_date_prefix, plan_session_lifecycle, plan_session_rollover,
    plan_session_rollover_with_signer,
};
pub use sync_planner::{
    apply_plan_to_snapshot, derive_autofork_branch_name, plan_sync_import, rebuild_session_state,
};
pub use watch::{BackoffPolicy, DebouncePolicy, WatchState};

/// Canonically redacts `EnvFingerprint::toolchain` via `Redactor` and re-clamps bounds so
/// proof capture, local-env checks, audit digest, and projections always produce identical values.
pub fn sanitize_env_fingerprint<R: Redactor>(fp: &mut EnvFingerprint, redactor: &R) {
    if let Some(raw_tc) = fp.toolchain.take() {
        let sanitized = redactor.sanitize_text(Zeroizing::new(raw_tc));
        fp.toolchain = Some(sanitized);
    }
    fp.clamp_toolchain_to_bounds();
}

pub const DEFAULT_GOAL_ACTOR: &str = "dev";
pub const MAX_RECENT_EVENTS_LIMIT: usize = 1_000;
pub const MAX_HANDOFF_TAIL_LIMIT: usize = 100;
pub const MAX_AUDIT_ACTION_BYTES: usize = 256;
pub const MAX_AUDIT_REASON_BYTES: usize = 2_048;
pub const MAX_PROOF_CMD_DISPLAY_BYTES: usize = 512;
pub const MAX_RAW_INPUT_BYTES: usize = MAX_EVENT_BYTES * 4;
