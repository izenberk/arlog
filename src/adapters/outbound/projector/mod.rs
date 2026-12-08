mod dashboard;
mod handoff;
mod markdown;
mod sanitize;
mod task_handoff;

use std::cmp::Ordering;

use time::format_description::well_known::Rfc3339;
use time::{Date, Month, OffsetDateTime, Time, UtcOffset};

use crate::core::domain::{
    A2HIntent, AuthorityTier, CompletionEvidence, Event, GitStateBinding, GovernancePolicy,
    PendingHumanGate, ProofStage, SecurityViolation, SessionState, TaskRecord, TaskStatus,
};
use crate::core::ports::Projector;
use crate::error::ArlogError;

pub use sanitize::TRUNCATION_SUFFIX;

pub const MAX_HANDOFF_BYTES: usize = 16_384;
pub const MAX_SINGLE_LINE_BYTES: usize = 256;
pub const MAX_HANDOFF_DELTA_FIELD_BYTES: usize = 512;
pub const MAX_IDENTIFIER_DISPLAY_BYTES: usize = 128;
pub const MAX_MARKDOWN_PROOF_SNIPPET_BYTES: usize = 16_384;
pub const MAX_HANDOFF_MODIFIED_FILES: usize = 8;
pub const MAX_HANDOFF_COMPLETED_TASKS: usize = 5;
pub const MAX_DASHBOARD_COMPLETED_TASKS: usize = 5;
pub const SHORT_HASH_DISPLAY_LEN: usize = 12;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MarkdownProofMode {
    /// Fold passing (`GREEN`) proof output inside `<details>` blocks; keep `RED` inline.
    #[default]
    FoldGreen,
    /// Render all proof outputs inline.
    Inline,
    /// Omit proof output snippets (`--summary` / `--no-proof-output`); retain metadata & provenance.
    Omit,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct TextProjector {
    display_tz_offset_secs: i32,
}

impl TextProjector {
    pub const fn new() -> Self {
        Self {
            display_tz_offset_secs: 0,
        }
    }

    pub const fn with_tz_offset_secs(offset_secs: i32) -> Self {
        Self {
            display_tz_offset_secs: offset_secs,
        }
    }

    pub const fn tz_offset_secs(&self) -> i32 {
        self.display_tz_offset_secs
    }

    pub fn format_timestamp(&self, raw_ts: &str) -> String {
        format_display_ts(raw_ts, self.display_tz_offset_secs)
    }

    pub fn to_dashboard_with_options(
        &self,
        state: &SessionState,
        show_all_completed: bool,
    ) -> String {
        dashboard::render_dashboard(state, show_all_completed, GovernancePolicy::default())
    }

    pub fn to_dashboard_with_options_and_policy(
        &self,
        state: &SessionState,
        show_all_completed: bool,
        policy: GovernancePolicy,
    ) -> String {
        dashboard::render_dashboard(state, show_all_completed, policy)
    }

    pub fn to_markdown_with_mode(
        &self,
        state: &SessionState,
        events: &[Event],
        mode: MarkdownProofMode,
    ) -> String {
        markdown::render_markdown_session(
            state,
            events,
            self.display_tz_offset_secs,
            mode,
            GovernancePolicy::default(),
        )
    }

    pub fn to_markdown_with_mode_and_policy(
        &self,
        state: &SessionState,
        events: &[Event],
        mode: MarkdownProofMode,
        policy: GovernancePolicy,
    ) -> String {
        markdown::render_markdown_session(state, events, self.display_tz_offset_secs, mode, policy)
    }

    /// Renders a single ANSI/control-sanitized one-line event summary suitable for `arlog tail`.
    pub fn format_event_line(&self, event: &Event) -> String {
        use crate::core::domain::EventDetail;
        use sanitize::sanitize_single_line;

        let ts = format_display_ts(&event.ts, self.display_tz_offset_secs);
        let actor = sanitize_single_line(&event.actor, MAX_IDENTIFIER_DISPLAY_BYTES);
        let branch = sanitize_single_line(&event.branch, MAX_IDENTIFIER_DISPLAY_BYTES);

        let (kind, detail_summary) = match &event.detail {
            EventDetail::Intent { goal, cleared } => (
                "INTENT",
                if *cleared || goal.trim().is_empty() {
                    "cleared=true".to_owned()
                } else {
                    format!("goal={}", sanitize_single_line(goal, MAX_SINGLE_LINE_BYTES))
                },
            ),
            EventDetail::Rationale {
                task,
                decision,
                reason,
            } => {
                let task_s = task
                    .as_deref()
                    .map(|t| {
                        format!(
                            "task={} ",
                            sanitize_single_line(t, MAX_IDENTIFIER_DISPLAY_BYTES)
                        )
                    })
                    .unwrap_or_default();
                (
                    "RATIONALE",
                    format!(
                        "{task_s}decision={} reason={}",
                        sanitize_single_line(decision, MAX_SINGLE_LINE_BYTES),
                        sanitize_single_line(reason, MAX_SINGLE_LINE_BYTES)
                    ),
                )
            }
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
                task,
                path,
                paths,
                added,
                removed,
                ..
            } => {
                let task_s = task
                    .as_deref()
                    .map(|t| {
                        format!(
                            "task={} ",
                            sanitize_single_line(t, MAX_IDENTIFIER_DISPLAY_BYTES)
                        )
                    })
                    .unwrap_or_default();
                let display_path = if paths.is_empty() {
                    path.clone()
                } else {
                    paths.join(", ")
                };
                (
                    "FILE_DIFF",
                    format!(
                        "{task_s}{} (+{added}/-{removed})",
                        sanitize_single_line(&display_path, MAX_SINGLE_LINE_BYTES)
                    ),
                )
            }
            EventDetail::Proof {
                task,
                cmd,
                exit_code,
                stage,
                verified_by_os,
                duration_ms,
                git_state,
                ..
            } => {
                let dur = duration_ms
                    .map(|ms| format!(" duration={ms}ms"))
                    .unwrap_or_default();
                let git = git_state
                    .as_ref()
                    .map(|g| format!(" git={}", format_git_binding_token(g)))
                    .unwrap_or_default();
                (
                    "PROOF",
                    format!(
                        "task={} stage={} verified={} exit={}{dur}{git} cmd={}",
                        sanitize_single_line(task, MAX_IDENTIFIER_DISPLAY_BYTES),
                        proof_stage_str(*stage),
                        verified_by_os,
                        exit_code,
                        sanitize_single_line(cmd, MAX_SINGLE_LINE_BYTES)
                    ),
                )
            }
            EventDetail::StateUpdate {
                task,
                status,
                claim,
                task_class,
                phase,
                audit_verdict,
                ..
            } => {
                let class_part = task_class
                    .map(|c| format!(" class={}", c.as_str()))
                    .unwrap_or_default();
                let claim_part = claim
                    .as_ref()
                    .map(|c| match c {
                        crate::core::domain::TaskClaimAction::Claim => " claim=claim",
                        crate::core::domain::TaskClaimAction::Release => " claim=release",
                        crate::core::domain::TaskClaimAction::Reclaim { .. } => " claim=reclaim",
                    })
                    .unwrap_or_default();
                let phase_part = phase
                    .map(|p| format!(" phase={}", p.as_str()))
                    .unwrap_or_default();
                let verdict_part = audit_verdict
                    .as_ref()
                    .map(|v| format!(" verdict={}", v.outcome.as_str()))
                    .unwrap_or_default();
                (
                    "STATE_UPDATE",
                    format!(
                        "task={} status={}{class_part}{claim_part}{phase_part}{verdict_part}",
                        sanitize_single_line(task, MAX_IDENTIFIER_DISPLAY_BYTES),
                        task_status_str(*status)
                    ),
                )
            }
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

        let model_part = event
            .model_id
            .as_deref()
            .map(|m| {
                format!(
                    " model={}",
                    sanitize_single_line(m, MAX_IDENTIFIER_DISPLAY_BYTES)
                )
            })
            .unwrap_or_default();
        let role_part = event
            .role
            .map(|r| format!(" role={}", r.as_str()))
            .unwrap_or_default();

        format!(
            "#{} [{ts}] [{branch}] ({actor}{model_part}{role_part}) {kind}: {detail_summary}",
            event.seq
        )
    }
}

impl Projector for TextProjector {
    fn to_markdown_session(&self, state: &SessionState, events: &[Event]) -> String {
        self.to_markdown_with_mode(state, events, MarkdownProofMode::FoldGreen)
    }

    fn to_markdown_session_with_policy(
        &self,
        state: &SessionState,
        events: &[Event],
        policy: GovernancePolicy,
    ) -> String {
        self.to_markdown_with_mode_and_policy(state, events, MarkdownProofMode::FoldGreen, policy)
    }

    fn to_compact_handoff(&self, state: &SessionState, delta: &[Event]) -> String {
        handoff::render_compact_handoff(
            state,
            delta,
            self.display_tz_offset_secs,
            GovernancePolicy::default(),
        )
    }

    fn to_compact_handoff_with_policy(
        &self,
        state: &SessionState,
        delta: &[Event],
        policy: GovernancePolicy,
    ) -> String {
        handoff::render_compact_handoff(state, delta, self.display_tz_offset_secs, policy)
    }

    fn to_task_handoff(
        &self,
        state: &SessionState,
        task: &str,
        max_bytes: usize,
    ) -> Result<String, ArlogError> {
        task_handoff::render_task_handoff(state, task, max_bytes, GovernancePolicy::default())
    }

    fn to_task_handoff_with_policy(
        &self,
        state: &SessionState,
        task: &str,
        max_bytes: usize,
        policy: GovernancePolicy,
    ) -> Result<String, ArlogError> {
        task_handoff::render_task_handoff(state, task, max_bytes, policy)
    }

    fn to_dashboard(&self, state: &SessionState) -> String {
        self.to_dashboard_with_options(state, false)
    }

    fn to_dashboard_with_policy(&self, state: &SessionState, policy: GovernancePolicy) -> String {
        self.to_dashboard_with_options_and_policy(state, false, policy)
    }
}

/// Converts a stored RFC 3339 UTC timestamp string to the configured fixed display offset.
/// When `offset_secs == 0` or the stored string is non-standard, returns the sanitized raw string.
pub(crate) fn format_display_ts(raw_ts: &str, offset_secs: i32) -> String {
    if offset_secs == 0 {
        return sanitize::sanitize_single_line(raw_ts, MAX_IDENTIFIER_DISPLAY_BYTES);
    }
    if let Ok(target_offset) = UtcOffset::from_whole_seconds(offset_secs)
        && let Some(dt) = parse_rfc3339_timestamp(raw_ts.trim())
        && let Ok(formatted) = dt.to_offset(target_offset).format(&Rfc3339)
    {
        return sanitize::sanitize_single_line(&formatted, MAX_IDENTIFIER_DISPLAY_BYTES);
    }
    sanitize::sanitize_single_line(raw_ts, MAX_IDENTIFIER_DISPLAY_BYTES)
}

fn parse_ascii_u32(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty() || bytes.len() > 9 {
        return None;
    }
    let mut acc: u32 = 0;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add(u32::from(b - b'0'))?;
    }
    Some(acc)
}

fn parse_rfc3339_timestamp(s: &str) -> Option<OffsetDateTime> {
    // Expected: YYYY-MM-DDTHH:MM:SS[.<frac>](Z|z|±HH:MM)
    let b = s.as_bytes();
    if b.len() < 20 || b.len() > MAX_IDENTIFIER_DISPLAY_BYTES {
        return None;
    }
    if b[4] != b'-'
        || b[7] != b'-'
        || !matches!(b[10], b'T' | b't' | b' ')
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }

    let year = i32::try_from(parse_ascii_u32(b.get(0..4)?)?).ok()?;
    let month_u8 = u8::try_from(parse_ascii_u32(b.get(5..7)?)?).ok()?;
    let day = u8::try_from(parse_ascii_u32(b.get(8..10)?)?).ok()?;
    let hour = u8::try_from(parse_ascii_u32(b.get(11..13)?)?).ok()?;
    let minute = u8::try_from(parse_ascii_u32(b.get(14..16)?)?).ok()?;
    let second = u8::try_from(parse_ascii_u32(b.get(17..19)?)?).ok()?;

    let mut idx = 19usize;
    let mut nanos: u32 = 0;
    if b.get(idx) == Some(&b'.') {
        idx += 1;
        let frac_start = idx;
        while let Some(&ch) = b.get(idx) {
            if ch.is_ascii_digit() {
                idx += 1;
            } else {
                break;
            }
        }
        let frac_len = idx.saturating_sub(frac_start);
        if frac_len == 0 {
            return None;
        }
        let usable = frac_len.min(9);
        let mut val = parse_ascii_u32(b.get(frac_start..frac_start + usable)?)?;
        for _ in usable..9 {
            val = val.checked_mul(10)?;
        }
        nanos = val;
    }

    let tz_bytes = b.get(idx..)?;
    let src_offset_secs: i32 = match tz_bytes {
        [b'Z'] | [b'z'] => 0,
        [sign_b @ (b'+' | b'-'), h1, h2, b':', m1, m2] => {
            let h = i32::try_from(parse_ascii_u32(&[*h1, *h2])?).ok()?;
            let m = i32::try_from(parse_ascii_u32(&[*m1, *m2])?).ok()?;
            if h > 23 || m > 59 {
                return None;
            }
            let total = h * 3_600 + m * 60;
            if *sign_b == b'-' { -total } else { total }
        }
        _ => return None,
    };

    let month = Month::try_from(month_u8).ok()?;
    let date = Date::from_calendar_date(year, month, day).ok()?;
    let time = Time::from_hms_nano(hour, minute, second, nanos).ok()?;
    let offset = UtcOffset::from_whole_seconds(src_offset_secs).ok()?;
    Some(OffsetDateTime::new_in_offset(date, time, offset))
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
        && let Some(CompletionEvidence::HumanWaiver { decision_seq }) = &record.completion_evidence
    {
        let active_human_waiver = state.decisions.get(decision_seq).is_some_and(|d| {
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
        TaskStatus::Cancelled => 5,
    }
}

pub(crate) fn task_recency_seq(record: &TaskRecord) -> u64 {
    record
        .last_updated_seq
        .max(record.latest_proof_seq.unwrap_or(0))
}

pub(crate) fn sorted_tasks(state: &SessionState) -> Vec<(&str, &TaskRecord)> {
    let mut items: Vec<(&str, &TaskRecord)> =
        state.tasks.iter().map(|(k, v)| (k.as_str(), v)).collect();
    items.sort_by(|(name_a, rec_a), (name_b, rec_b)| {
        task_priority_rank(rec_a.status)
            .cmp(&task_priority_rank(rec_b.status))
            .then_with(|| {
                if matches!(rec_a.status, TaskStatus::Completed | TaskStatus::Cancelled) {
                    task_recency_seq(rec_b).cmp(&task_recency_seq(rec_a))
                } else {
                    Ordering::Equal
                }
            })
            .then_with(|| name_a.cmp(name_b))
    });
    items
}

pub(crate) struct WindowedTasks<'a> {
    pub(crate) visible: Vec<(&'a str, &'a TaskRecord)>,
    pub(crate) archived_completed: usize,
    pub(crate) archived_cancelled: usize,
}

pub(crate) fn windowed_tasks(
    state: &SessionState,
    max_completed: Option<usize>,
) -> WindowedTasks<'_> {
    let all = sorted_tasks(state);
    let Some(limit) = max_completed else {
        return WindowedTasks {
            visible: all,
            archived_completed: 0,
            archived_cancelled: 0,
        };
    };

    let mut visible = Vec::with_capacity(all.len());
    let mut completed_seen = 0usize;
    let mut archived_completed = 0usize;
    let mut archived_cancelled = 0usize;

    for (name, rec) in all {
        match rec.status {
            TaskStatus::Completed => {
                if completed_seen < limit {
                    visible.push((name, rec));
                    completed_seen = completed_seen.saturating_add(1);
                } else {
                    archived_completed = archived_completed.saturating_add(1);
                }
            }
            TaskStatus::Cancelled => {
                archived_cancelled = archived_cancelled.saturating_add(1);
            }
            _ => {
                visible.push((name, rec));
            }
        }
    }

    WindowedTasks {
        visible,
        archived_completed,
        archived_cancelled,
    }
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

pub(crate) fn format_git_binding_token(binding: &GitStateBinding) -> String {
    match binding {
        GitStateBinding::NotAGitRepo => "non-git".to_owned(),
        GitStateBinding::Git {
            head_sha,
            is_dirty,
            digest_truncated,
            mutated_during_proof,
            ..
        } => {
            let base = match head_sha.as_deref() {
                Some(sha) => sha.get(..7).unwrap_or(sha),
                None => "unborn",
            };
            let mut token = String::with_capacity(base.len().saturating_add(24));
            token.push_str(base);
            if *is_dirty {
                token.push_str("+dirty");
            }
            if *mutated_during_proof {
                token.push_str("!mutated");
            }
            if *digest_truncated {
                token.push_str("!truncated");
            }
            sanitize::sanitize_single_line(&token, MAX_IDENTIFIER_DISPLAY_BYTES)
        }
    }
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
        TaskStatus::Cancelled => "CANCELLED",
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
        SecurityViolation::TaskClaimViolation => "TASK_CLAIM_VIOLATION",
        SecurityViolation::StepContractViolation => "STEP_CONTRACT_VIOLATION",
        SecurityViolation::RoleViolation => "ROLE_VIOLATION",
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
