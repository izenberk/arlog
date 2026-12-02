mod dashboard;
mod handoff;
mod markdown;
mod sanitize;

use std::cmp::Ordering;

use crate::core::domain::{
    A2HIntent, AuthorityTier, CompletionEvidence, Event, PendingHumanGate, ProofStage,
    SecurityViolation, SessionState, TaskRecord, TaskStatus,
};
use crate::core::ports::Projector;

pub use sanitize::TRUNCATION_SUFFIX;

pub const MAX_HANDOFF_BYTES: usize = 16_384;
pub const MAX_SINGLE_LINE_BYTES: usize = 256;
pub const MAX_IDENTIFIER_DISPLAY_BYTES: usize = 128;
pub const MAX_MARKDOWN_PROOF_SNIPPET_BYTES: usize = 16_384;
pub const MAX_HANDOFF_MODIFIED_FILES: usize = 8;
pub const SHORT_HASH_DISPLAY_LEN: usize = 12;

#[derive(Debug, Default, Clone, Copy)]
pub struct TextProjector;

impl TextProjector {
    pub const fn new() -> Self {
        Self
    }

    /// Renders a single ANSI/control-sanitized one-line event summary suitable for `arlog tail`.
    pub fn format_event_line(&self, event: &Event) -> String {
        use crate::core::domain::EventDetail;
        use sanitize::sanitize_single_line;

        let ts = sanitize_single_line(&event.ts, MAX_IDENTIFIER_DISPLAY_BYTES);
        let actor = sanitize_single_line(&event.actor, MAX_IDENTIFIER_DISPLAY_BYTES);
        let branch = sanitize_single_line(&event.branch, MAX_IDENTIFIER_DISPLAY_BYTES);

        let (kind, detail_summary) = match &event.detail {
            EventDetail::Intent { goal } => (
                "INTENT",
                format!("goal={}", sanitize_single_line(goal, MAX_SINGLE_LINE_BYTES)),
            ),
            EventDetail::Rationale { decision, reason } => (
                "RATIONALE",
                format!(
                    "decision={} reason={}",
                    sanitize_single_line(decision, MAX_SINGLE_LINE_BYTES),
                    sanitize_single_line(reason, MAX_SINGLE_LINE_BYTES)
                ),
            ),
            EventDetail::ToolCall {
                tool,
                exit_code,
                summary,
                ..
            } => {
                let code = exit_code.map(|c| format!(" exit={c}")).unwrap_or_default();
                (
                    "TOOL_CALL",
                    format!(
                        "tool={}{code} summary={}",
                        sanitize_single_line(tool, MAX_IDENTIFIER_DISPLAY_BYTES),
                        sanitize_single_line(summary, MAX_SINGLE_LINE_BYTES)
                    ),
                )
            }
            EventDetail::FileDiff {
                path,
                added,
                removed,
                ..
            } => (
                "FILE_DIFF",
                format!(
                    "{} (+{added}/-{removed})",
                    sanitize_single_line(path, MAX_SINGLE_LINE_BYTES)
                ),
            ),
            EventDetail::Proof {
                task,
                cmd,
                exit_code,
                stage,
                verified_by_os,
                ..
            } => (
                "PROOF",
                format!(
                    "task={} stage={} verified={} exit={} cmd={}",
                    sanitize_single_line(task, MAX_IDENTIFIER_DISPLAY_BYTES),
                    proof_stage_str(*stage),
                    verified_by_os,
                    exit_code,
                    sanitize_single_line(cmd, MAX_SINGLE_LINE_BYTES)
                ),
            ),
            EventDetail::StateUpdate { task, status, .. } => (
                "STATE_UPDATE",
                format!(
                    "task={} status={}",
                    sanitize_single_line(task, MAX_IDENTIFIER_DISPLAY_BYTES),
                    task_status_str(*status)
                ),
            ),
            EventDetail::HumanRequest {
                request_id,
                task,
                intent,
                blocking,
                ..
            } => (
                "HUMAN_REQUEST",
                format!(
                    "req={} task={} intent={} blocking={}",
                    sanitize_single_line(request_id, MAX_IDENTIFIER_DISPLAY_BYTES),
                    sanitize_single_line(task, MAX_IDENTIFIER_DISPLAY_BYTES),
                    a2h_intent_str(*intent),
                    blocking
                ),
            ),
            EventDetail::HumanDecision {
                request_id,
                task,
                decision,
                authority_tier,
                is_proof_waiver,
                ..
            } => {
                let req = request_id
                    .as_deref()
                    .map(|r| {
                        format!(
                            " req={}",
                            sanitize_single_line(r, MAX_IDENTIFIER_DISPLAY_BYTES)
                        )
                    })
                    .unwrap_or_default();
                let task_s = task
                    .as_deref()
                    .map(|t| {
                        format!(
                            " task={}",
                            sanitize_single_line(t, MAX_IDENTIFIER_DISPLAY_BYTES)
                        )
                    })
                    .unwrap_or_default();
                let waiver = if *is_proof_waiver { " waiver=true" } else { "" };
                (
                    "HUMAN_DECISION",
                    format!(
                        "tier={}{req}{task_s}{waiver} decision={}",
                        authority_tier_str(*authority_tier),
                        sanitize_single_line(decision, MAX_SINGLE_LINE_BYTES)
                    ),
                )
            }
            EventDetail::SecurityAudit {
                violation_type,
                attempted_action,
                suppressed_count,
                ..
            } => {
                let sup = suppressed_count
                    .map(|n| format!(" suppressed={n}"))
                    .unwrap_or_default();
                (
                    "SECURITY_AUDIT",
                    format!(
                        "violation={}{sup} action={}",
                        security_violation_str(*violation_type),
                        sanitize_single_line(attempted_action, MAX_SINGLE_LINE_BYTES)
                    ),
                )
            }
        };

        format!(
            "#{} [{ts}] [{branch}] ({actor}) {kind}: {detail_summary}",
            event.seq
        )
    }
}

impl Projector for TextProjector {
    fn to_markdown_session(&self, state: &SessionState, events: &[Event]) -> String {
        markdown::render_markdown_session(state, events)
    }

    fn to_compact_handoff(&self, state: &SessionState, delta: &[Event]) -> String {
        handoff::render_compact_handoff(state, delta)
    }

    fn to_dashboard(&self, state: &SessionState) -> String {
        dashboard::render_dashboard(state)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum VerificationBadge {
    Proven,
    Waived,
    Unverified,
}

impl VerificationBadge {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Proven => "PROVEN",
            Self::Waived => "WAIVED",
            Self::Unverified => "UNVERIFIED",
        }
    }
}

pub(crate) fn verification_badge(record: &TaskRecord, state: &SessionState) -> VerificationBadge {
    if record.latest_proof_verified && record.latest_proof_stage == Some(ProofStage::Green) {
        return VerificationBadge::Proven;
    }

    if record.status == TaskStatus::Completed
        && let Some(CompletionEvidence::HumanWaiver { decision_seq }) = record.completion_evidence
    {
        let active_human_waiver = state.decisions.get(&decision_seq).is_some_and(|d| {
            d.authority_tier == AuthorityTier::HumanCli
                && d.is_proof_waiver
                && d.superseded_by.is_none()
        });
        if active_human_waiver {
            return VerificationBadge::Waived;
        }
    }

    VerificationBadge::Unverified
}

pub(crate) fn task_priority_rank(status: TaskStatus) -> u8 {
    match status {
        TaskStatus::Blocked => 0,
        TaskStatus::Failed => 1,
        TaskStatus::InProgress => 2,
        TaskStatus::Pending => 3,
        TaskStatus::Completed => 4,
    }
}

pub(crate) fn sorted_tasks(state: &SessionState) -> Vec<(&str, &TaskRecord)> {
    let mut items: Vec<(&str, &TaskRecord)> =
        state.tasks.iter().map(|(k, v)| (k.as_str(), v)).collect();
    items.sort_by(|(name_a, rec_a), (name_b, rec_b)| {
        task_priority_rank(rec_a.status)
            .cmp(&task_priority_rank(rec_b.status))
            .then_with(|| name_a.cmp(name_b))
    });
    items
}

pub(crate) fn sorted_pending_gates(state: &SessionState) -> Vec<&PendingHumanGate> {
    let mut gates: Vec<&PendingHumanGate> = state.pending_gates.values().collect();
    gates.sort_by(|a, b| match (a.blocking, b.blocking) {
        (true, false) => Ordering::Less,
        (false, true) => Ordering::Greater,
        _ => a
            .requested_seq
            .cmp(&b.requested_seq)
            .then_with(|| a.request_id.cmp(&b.request_id)),
    });
    gates
}

pub(crate) fn short_hash(hash: &str) -> String {
    let clean = sanitize::sanitize_single_line(hash, MAX_IDENTIFIER_DISPLAY_BYTES);
    if clean.is_empty() {
        return "(none)".to_owned();
    }
    if clean == "GENESIS" || clean.len() <= SHORT_HASH_DISPLAY_LEN {
        return clean;
    }
    let mut end = SHORT_HASH_DISPLAY_LEN.min(clean.len());
    while end > 0 && !clean.is_char_boundary(end) {
        end -= 1;
    }
    clean.get(..end).unwrap_or("").to_owned()
}

pub(crate) const fn task_status_str(status: TaskStatus) -> &'static str {
    match status {
        TaskStatus::Pending => "PENDING",
        TaskStatus::InProgress => "IN_PROGRESS",
        TaskStatus::Completed => "COMPLETED",
        TaskStatus::Blocked => "BLOCKED",
        TaskStatus::Failed => "FAILED",
    }
}

pub(crate) const fn proof_stage_str(stage: ProofStage) -> &'static str {
    match stage {
        ProofStage::Red => "RED",
        ProofStage::Green => "GREEN",
    }
}

pub(crate) const fn a2h_intent_str(intent: A2HIntent) -> &'static str {
    match intent {
        A2HIntent::Inform => "INFORM",
        A2HIntent::Collect => "COLLECT",
        A2HIntent::Authorize => "AUTHORIZE",
        A2HIntent::Escalate => "ESCALATE",
    }
}

pub(crate) const fn authority_tier_str(tier: AuthorityTier) -> &'static str {
    match tier {
        AuthorityTier::AgentRecorded => "AGENT_RECORDED",
        AuthorityTier::HumanCli => "HUMAN_CLI",
    }
}

pub(crate) const fn security_violation_str(violation: SecurityViolation) -> &'static str {
    match violation {
        SecurityViolation::AllowlistDenied => "ALLOWLIST_DENIED",
        SecurityViolation::ProofTimeout => "PROOF_TIMEOUT",
        SecurityViolation::ProofFailed => "PROOF_FAILED",
        SecurityViolation::UnauthorizedHardGate => "UNAUTHORIZED_HARD_GATE",
        SecurityViolation::HumanDecisionOverrideAttempt => "HUMAN_DECISION_OVERRIDE_ATTEMPT",
        SecurityViolation::PayloadLimitExceeded => "PAYLOAD_LIMIT_EXCEEDED",
        SecurityViolation::TornTailRecovered => "TORN_TAIL_RECOVERED",
    }
}

#[cfg(test)]
mod tests {
    use super::TRUNCATION_SUFFIX;
    use super::sanitize::{
        markdown_fence, markdown_inline_code, sanitize_multiline, sanitize_single_line, yaml_quote,
    };

    #[test]
    fn strips_ansi_csi_osc_dcs_c1_and_bidi() {
        let input = "\x1b[32m[PROVEN]\x1b[0m \x1b]8;;https://evil\x07click\x1b]8;;\x07 \u{009B}31mred\x1bPignored\x1b\\ ok\u{202E}rtl\0";
        let clean = sanitize_single_line(input, 256);
        assert_eq!(clean, "[PROVEN] click red okrtl");
        assert!(!clean.contains('\x1b'));
        assert!(!clean.contains('\0'));
        assert!(!clean.contains('\u{202E}'));
    }

    #[test]
    fn utf8_boundary_truncation_never_panics() {
        let thai = "ก".repeat(120); // 360 bytes
        let out = sanitize_single_line(&thai, 256);
        assert!(out.len() <= 256);
        assert!(out.ends_with(TRUNCATION_SUFFIX));

        let tiny = sanitize_single_line(&thai, 5);
        assert!(tiny.len() <= 5);
        assert_eq!(tiny, "ก");
    }

    #[test]
    fn dynamic_fences_exceed_longest_backtick_run() {
        assert_eq!(markdown_fence("hello"), "```");
        assert_eq!(markdown_fence("```rust\ncode\n```"), "````");
        assert_eq!(markdown_fence("`````"), "``````");
        assert_eq!(markdown_inline_code("`foo`"), "`` `foo` ``");
    }

    #[test]
    fn multiline_preserves_lf_drops_cr_and_ansi() {
        let raw = "\x1b[31mline1\r\nline2\rSPOOF\n\tindented\0";
        let clean = sanitize_multiline(raw, 256);
        assert_eq!(clean, "line1\nline2SPOOF\n\tindented");
    }

    #[test]
    fn yaml_quote_escapes_special_and_control_chars() {
        let quoted = yaml_quote("a\"b\\c\nstatus: COMPLETED\x7f\u{0085}");
        assert_eq!(quoted, "\"a\\\"b\\\\c\\nstatus: COMPLETED\\u007f\\u0085\"");
    }
}
