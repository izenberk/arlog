pub mod audit;
pub mod stats;

use serde::Serialize;

use crate::core::domain::{
    EnvFingerprint, Event, EventDetail, GitStateBinding, MAX_PROOF_DETAIL_MAX_BYTES,
    MAX_TAIL_TYPE_FILTERS, MIN_PROOF_DETAIL_MAX_BYTES, PROOF_ENV_SCRUB_RED_HINT, ProofStage,
    TaskStatus, UNTRUSTED_DATA_TRUST_LABEL, validate_identifier,
};
use crate::core::services::MAX_RECENT_EVENTS_LIMIT;
use crate::error::ArlogError;

pub use audit::{
    AuditDigest, AuditDigestOutput, AuditDigestRequest, AuditEventRef, AuditExtraContext,
    AuditRiskFlag, AuditTaskSummary, RiskFlagCode, RiskSeverity, build_audit_digest,
    build_audit_digest_with_attestation, build_audit_digest_with_context,
    build_audit_digest_with_extra_context, build_audit_digest_with_full_context,
};
pub use stats::{
    EventTypeStat, HandoffBudgetStat, LedgerStats, ProofStats, SessionMdStat, TaskStats,
    compute_ledger_stats,
};

pub const TAIL_CSV_HEADER: &str = "seq,ts,branch,type,actor,model_id,task,stage,status,summary";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    Intent,
    Rationale,
    ToolCall,
    FileDiff,
    Proof,
    StateUpdate,
    HumanRequest,
    HumanDecision,
    SecurityAudit,
}

impl EventKind {
    pub const ALL: [Self; 9] = [
        Self::Intent,
        Self::Rationale,
        Self::ToolCall,
        Self::FileDiff,
        Self::Proof,
        Self::StateUpdate,
        Self::HumanRequest,
        Self::HumanDecision,
        Self::SecurityAudit,
    ];

    pub const fn of_detail(detail: &EventDetail) -> Self {
        match detail {
            EventDetail::Intent { .. } => Self::Intent,
            EventDetail::Rationale { .. } => Self::Rationale,
            EventDetail::ToolCall { .. } => Self::ToolCall,
            EventDetail::FileDiff { .. } => Self::FileDiff,
            EventDetail::Proof { .. } => Self::Proof,
            EventDetail::StateUpdate { .. } => Self::StateUpdate,
            EventDetail::HumanRequest { .. } => Self::HumanRequest,
            EventDetail::HumanDecision { .. } => Self::HumanDecision,
            EventDetail::SecurityAudit { .. } => Self::SecurityAudit,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Intent => "intent",
            Self::Rationale => "rationale",
            Self::ToolCall => "tool_call",
            Self::FileDiff => "file_diff",
            Self::Proof => "proof",
            Self::StateUpdate => "state_update",
            Self::HumanRequest => "human_request",
            Self::HumanDecision => "human_decision",
            Self::SecurityAudit => "security_audit",
        }
    }

    pub fn from_str_name(raw: &str) -> Result<Self, ArlogError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "intent" => Ok(Self::Intent),
            "rationale" => Ok(Self::Rationale),
            "tool_call" => Ok(Self::ToolCall),
            "file_diff" => Ok(Self::FileDiff),
            "proof" => Ok(Self::Proof),
            "state_update" => Ok(Self::StateUpdate),
            "human_request" => Ok(Self::HumanRequest),
            "human_decision" => Ok(Self::HumanDecision),
            "security_audit" => Ok(Self::SecurityAudit),
            _ => Err(ArlogError::InvalidInput {
                field: "type",
                reason: "must be one of intent, rationale, tool_call, file_diff, proof, state_update, human_request, human_decision, security_audit",
            }),
        }
    }
}

pub fn parse_proof_stage_filter(raw: &str) -> Result<ProofStage, ArlogError> {
    match raw.trim().to_ascii_uppercase().as_str() {
        "RED" => Ok(ProofStage::Red),
        "GREEN" => Ok(ProofStage::Green),
        _ => Err(ArlogError::InvalidInput {
            field: "stage",
            reason: "must be `RED` or `GREEN`",
        }),
    }
}

pub fn event_task_name(detail: &EventDetail) -> Option<&str> {
    match detail {
        EventDetail::Rationale { task, .. }
        | EventDetail::FileDiff { task, .. }
        | EventDetail::HumanDecision { task, .. } => task.as_deref(),
        EventDetail::Proof { task, .. }
        | EventDetail::StateUpdate { task, .. }
        | EventDetail::HumanRequest { task, .. } => Some(task.as_str()),
        EventDetail::Intent { .. }
        | EventDetail::ToolCall { .. }
        | EventDetail::SecurityAudit { .. } => None,
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct EventFilter {
    pub types: Vec<EventKind>,
    pub task: Option<String>,
    pub actor: Option<String>,
    pub stage: Option<ProofStage>,
}

impl EventFilter {
    pub fn is_empty(&self) -> bool {
        self.types.is_empty() && self.task.is_none() && self.actor.is_none() && self.stage.is_none()
    }

    pub fn validate(&self) -> Result<(), ArlogError> {
        if self.types.len() > MAX_TAIL_TYPE_FILTERS {
            return Err(ArlogError::InvalidInput {
                field: "type",
                reason: "exceeds maximum of 9 event type filters",
            });
        }
        if let Some(task) = &self.task {
            validate_identifier("task", task)?;
        }
        if let Some(actor) = &self.actor {
            validate_identifier("actor", actor)?;
        }
        Ok(())
    }

    pub fn matches(&self, event: &Event) -> bool {
        if !self.types.is_empty() && !self.types.contains(&EventKind::of_detail(&event.detail)) {
            return false;
        }
        if let Some(expected_task) = &self.task
            && event_task_name(&event.detail) != Some(expected_task.as_str())
        {
            return false;
        }
        if let Some(expected_actor) = &self.actor
            && event.actor != *expected_actor
        {
            return false;
        }
        if let Some(expected_stage) = self.stage {
            match &event.detail {
                EventDetail::Proof { stage, .. } if *stage == expected_stage => {}
                _ => return false,
            }
        }
        true
    }
}

pub fn filter_recent_events<'a>(
    events: &'a [Event],
    filter: &EventFilter,
    limit: usize,
    since_seq: Option<u64>,
) -> Result<Vec<&'a Event>, ArlogError> {
    if limit == 0 || limit > MAX_RECENT_EVENTS_LIMIT {
        return Err(ArlogError::InvalidInput {
            field: "limit",
            reason: "must be between 1 and 1000",
        });
    }
    filter.validate()?;

    let matched: Vec<&'a Event> = events
        .iter()
        .filter(|ev| since_seq.is_none_or(|min_seq| ev.seq > min_seq) && filter.matches(ev))
        .collect();
    let skip = matched.len().saturating_sub(limit);
    Ok(matched.into_iter().skip(skip).collect())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProofDetailRequest {
    pub seq: u64,
    pub offset: usize,
    pub max_bytes: usize,
}

impl ProofDetailRequest {
    pub fn validate(&self) -> Result<(), ArlogError> {
        if self.seq == 0 {
            return Err(ArlogError::InvalidInput {
                field: "seq",
                reason: "must be >= 1",
            });
        }
        if !(MIN_PROOF_DETAIL_MAX_BYTES..=MAX_PROOF_DETAIL_MAX_BYTES).contains(&self.max_bytes) {
            return Err(ArlogError::InvalidInput {
                field: "max_bytes",
                reason: "must be between 1 and 16384 bytes",
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProofDetail {
    pub data_trust: &'static str,
    pub branch: String,
    pub seq: u64,
    pub task: String,
    pub cmd: String,
    pub exit_code: i32,
    pub stage: ProofStage,
    pub verified_by_os: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub git_state: Option<GitStateBinding>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub env_fingerprint: Option<EnvFingerprint>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub env_scrubbed: Option<bool>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub env_passed_keys: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub machine_id: Option<String>,
    pub captured_bytes: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub original_output_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_blake3: Option<String>,
    pub truncated_at_capture: bool,
    pub offset: usize,
    pub returned_bytes: usize,
    pub has_more: bool,
    pub next_offset: usize,
    pub content: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EventInspection {
    pub data_trust: &'static str,
    pub branch: String,
    pub event: Event,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proof_detail: Option<ProofDetail>,
}

pub fn extract_proof_detail_from_event(
    branch: &str,
    event: &Event,
    req: &ProofDetailRequest,
) -> Result<ProofDetail, ArlogError> {
    req.validate()?;

    let EventDetail::Proof {
        task,
        cmd,
        exit_code,
        stage,
        output_snippet,
        verified_by_os,
        duration_ms,
        output_bytes,
        output_blake3,
        git_state,
        env_fingerprint,
        env_scrubbed,
        env_passed_keys,
        ..
    } = &event.detail
    else {
        return Err(ArlogError::InvalidInput {
            field: "seq",
            reason: "target event is not a proof event",
        });
    };

    let captured_bytes = output_snippet.len();
    let (start, end) = if req.offset >= captured_bytes {
        (captured_bytes, captured_bytes)
    } else {
        let mut s = req.offset;
        while s < captured_bytes && !output_snippet.is_char_boundary(s) {
            s = s.saturating_add(1);
        }
        let mut e = s.saturating_add(req.max_bytes).min(captured_bytes);
        while e > s && !output_snippet.is_char_boundary(e) {
            e -= 1;
        }
        if s < captured_bytes && e == s {
            return Err(ArlogError::InvalidInput {
                field: "max_bytes",
                reason: "too small to fit next UTF-8 character",
            });
        }
        (s, e)
    };

    let content = output_snippet.get(start..end).unwrap_or("").to_owned();
    let returned_bytes = content.len();
    let truncated_at_capture = output_bytes.is_some_and(|orig| orig > captured_bytes as u64);

    Ok(ProofDetail {
        data_trust: UNTRUSTED_DATA_TRUST_LABEL,
        branch: branch.to_owned(),
        seq: event.seq,
        task: task.clone(),
        cmd: cmd.clone(),
        exit_code: *exit_code,
        stage: *stage,
        verified_by_os: *verified_by_os,
        duration_ms: *duration_ms,
        git_state: git_state.clone(),
        env_fingerprint: env_fingerprint.clone(),
        env_scrubbed: *env_scrubbed,
        env_passed_keys: env_passed_keys.clone(),
        hint: (*stage == ProofStage::Red && *env_scrubbed == Some(true))
            .then(|| PROOF_ENV_SCRUB_RED_HINT.to_owned()),
        machine_id: event.machine_id.clone(),
        captured_bytes,
        original_output_bytes: *output_bytes,
        output_blake3: output_blake3.clone(),
        truncated_at_capture,
        offset: start,
        returned_bytes,
        has_more: end < captured_bytes,
        next_offset: end,
        content,
    })
}

pub fn extract_proof_detail(
    branch: &str,
    events: &[Event],
    req: &ProofDetailRequest,
) -> Result<ProofDetail, ArlogError> {
    req.validate()?;

    let event =
        events
            .iter()
            .find(|ev| ev.seq == req.seq)
            .ok_or_else(|| ArlogError::EventNotFound {
                branch: branch.to_owned(),
                seq: req.seq,
            })?;

    extract_proof_detail_from_event(branch, event, req)
}

#[inline]
fn is_bidi_or_bom(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}'
            | '\u{200E}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}'
    )
}

#[inline]
fn is_formula_trigger_raw(ch: char) -> bool {
    matches!(ch, '=' | '+' | '-' | '@' | '\t' | '\r')
}

#[inline]
fn is_formula_trigger_clean(ch: char) -> bool {
    matches!(ch, '=' | '+' | '-' | '@')
}

fn consume_csi_body(bytes: &[u8], mut idx: usize) -> usize {
    while let Some(&b) = bytes.get(idx) {
        if (0x30..=0x3F).contains(&b) {
            idx = idx.saturating_add(1);
        } else {
            break;
        }
    }
    while let Some(&b) = bytes.get(idx) {
        if (0x20..=0x2F).contains(&b) {
            idx = idx.saturating_add(1);
        } else {
            break;
        }
    }
    if let Some(&b) = bytes.get(idx)
        && (0x40..=0x7E).contains(&b)
    {
        idx = idx.saturating_add(1);
    }
    idx
}

fn consume_osc_body(bytes: &[u8], mut idx: usize) -> usize {
    while let Some(&b) = bytes.get(idx) {
        if b == 0x07 {
            return idx.saturating_add(1);
        }
        if b == 0x1B && bytes.get(idx.saturating_add(1)) == Some(&b'\\') {
            return idx.saturating_add(2);
        }
        if b == 0xC2 && bytes.get(idx.saturating_add(1)) == Some(&0x9C) {
            return idx.saturating_add(2);
        }
        idx = idx.saturating_add(1);
    }
    idx
}

fn consume_escape_seq(bytes: &[u8], esc_idx: usize) -> usize {
    let next = esc_idx.saturating_add(1);
    match bytes.get(next).copied() {
        Some(b'[') => consume_csi_body(bytes, next.saturating_add(1)),
        Some(b']') => consume_osc_body(bytes, next.saturating_add(1)),
        Some(b'P' | b'X' | b'^' | b'_') => consume_osc_body(bytes, next.saturating_add(1)),
        Some(0x30..=0x7E) => next.saturating_add(1),
        _ => next,
    }
}

/// Neutralizes spreadsheet formula-injection payloads (OWASP CSV Injection) while stripping
/// ANSI/VT escape sequences, BiDi overrides, and control characters. Checks leading triggers
/// both BEFORE and AFTER stripping escapes/control/BiDi characters so hidden prefixes like
/// `\t=1+1`, `\u{FEFF}=CMD()`, or `\x1b[31m=CMD()` cannot smuggle past sanitization.
pub fn neutralize_spreadsheet_cell(input: &str) -> String {
    let raw_triggered = input
        .chars()
        .find(|&ch| ch != ' ')
        .is_some_and(is_formula_trigger_raw);

    let bytes = input.as_bytes();
    let mut clean = String::with_capacity(input.len().saturating_add(1));
    let mut idx = 0usize;
    let mut pending_space = false;

    while let Some(&b) = bytes.get(idx) {
        if b == 0x1B {
            idx = consume_escape_seq(bytes, idx);
            continue;
        }
        let Some(rest) = input.get(idx..) else {
            break;
        };
        let Some(ch) = rest.chars().next() else {
            break;
        };
        idx = idx.saturating_add(ch.len_utf8());

        if ch == '\u{009B}' {
            idx = consume_csi_body(bytes, idx);
            continue;
        }
        if matches!(
            ch,
            '\u{009D}' | '\u{0090}' | '\u{0098}' | '\u{009E}' | '\u{009F}'
        ) {
            idx = consume_osc_body(bytes, idx);
            continue;
        }
        if is_bidi_or_bom(ch) {
            continue;
        }
        if matches!(
            ch,
            '\r' | '\n' | '\t' | '\u{0085}' | '\u{2028}' | '\u{2029}'
        ) {
            if !clean.is_empty() {
                pending_space = true;
            }
            continue;
        }
        if ch.is_control() {
            continue;
        }
        if pending_space {
            if !clean.ends_with(' ') {
                clean.push(' ');
            }
            pending_space = false;
        }
        clean.push(ch);
    }

    let clean_triggered = clean
        .chars()
        .find(|&ch| ch != ' ')
        .is_some_and(is_formula_trigger_clean);

    if raw_triggered || clean_triggered {
        let mut out = String::with_capacity(clean.len().saturating_add(1));
        out.push('\'');
        out.push_str(&clean);
        out
    } else {
        clean
    }
}

/// Encodes a single cell as RFC-4180 CSV after applying spreadsheet formula neutralization.
pub fn format_csv_field(cell: &str) -> String {
    let safe = neutralize_spreadsheet_cell(cell);
    if safe.contains([',', '"', '\n', '\r']) {
        let mut out = String::with_capacity(safe.len().saturating_add(4));
        out.push('"');
        for ch in safe.chars() {
            if ch == '"' {
                out.push('"');
            }
            out.push(ch);
        }
        out.push('"');
        out
    } else {
        safe
    }
}

pub fn format_event_csv_row(event: &Event, formatted_ts: &str) -> String {
    let kind = EventKind::of_detail(&event.detail).as_str();
    let model = event.model_id.as_deref().unwrap_or("");
    let task = event_task_name(&event.detail).unwrap_or("");
    let stage = match &event.detail {
        EventDetail::Proof {
            stage: ProofStage::Red,
            ..
        } => "RED",
        EventDetail::Proof {
            stage: ProofStage::Green,
            ..
        } => "GREEN",
        _ => "",
    };
    let status = match &event.detail {
        EventDetail::StateUpdate { status, .. } => task_status_label(*status),
        _ => "",
    };
    let summary = summarize_event_detail(&event.detail);

    format!(
        "{},{},{},{},{},{},{},{},{},{}",
        event.seq,
        format_csv_field(formatted_ts),
        format_csv_field(&event.branch),
        kind,
        format_csv_field(&event.actor),
        format_csv_field(model),
        format_csv_field(task),
        stage,
        status,
        format_csv_field(&summary),
    )
}

pub(crate) const fn task_status_label(status: TaskStatus) -> &'static str {
    match status {
        TaskStatus::Pending => "PENDING",
        TaskStatus::InProgress => "IN_PROGRESS",
        TaskStatus::Completed => "COMPLETED",
        TaskStatus::Blocked => "BLOCKED",
        TaskStatus::Failed => "FAILED",
        TaskStatus::Cancelled => "CANCELLED",
    }
}

pub(crate) fn summarize_event_detail(detail: &EventDetail) -> String {
    match detail {
        EventDetail::Intent { goal, cleared } => {
            if *cleared || goal.trim().is_empty() {
                "goal cleared".to_owned()
            } else {
                goal.clone()
            }
        }
        EventDetail::Rationale { decision, .. } => decision.clone(),
        EventDetail::ToolCall { tool, summary, .. } => format!("{tool}: {summary}"),
        EventDetail::FileDiff {
            path,
            paths,
            added,
            removed,
            summary,
            ..
        } => {
            let display_path = if paths.is_empty() {
                path.clone()
            } else {
                paths.join(", ")
            };
            format!("{display_path} (+{added}/-{removed}): {summary}")
        }
        EventDetail::Proof {
            cmd,
            exit_code,
            verified_by_os,
            ..
        } => format!("cmd={cmd} exit={exit_code} os_verified={verified_by_os}"),
        EventDetail::StateUpdate {
            status,
            note,
            claim,
            ..
        } => {
            let mut prefix = task_status_label(*status).to_owned();
            if let Some(c) = claim {
                let claim_label = match c {
                    crate::core::domain::TaskClaimAction::Claim => "claim",
                    crate::core::domain::TaskClaimAction::Release => "release",
                    crate::core::domain::TaskClaimAction::Reclaim { .. } => "reclaim",
                };
                prefix.push_str(&format!(" [claim={claim_label}]"));
            }
            if let Some(n) = note.as_deref().filter(|s| !s.trim().is_empty()) {
                format!("{prefix}: {n}")
            } else {
                prefix
            }
        }
        EventDetail::HumanRequest {
            request_id,
            question,
            ..
        } => format!("{request_id}: {question}"),
        EventDetail::HumanDecision {
            decision,
            is_proof_waiver,
            ..
        } => {
            if *is_proof_waiver {
                format!("[WAIVER] {decision}")
            } else {
                decision.clone()
            }
        }
        EventDetail::SecurityAudit {
            attempted_action,
            reason,
            ..
        } => format!("{attempted_action}: {reason}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formula_injection_neutralizes_direct_spaced_tab_cr_and_bidi_prefixes() {
        assert_eq!(
            neutralize_spreadsheet_cell("=CMD|'/C calc'!A0"),
            "'=CMD|'/C calc'!A0"
        );
        assert_eq!(neutralize_spreadsheet_cell("+1+1"), "'+1+1");
        assert_eq!(neutralize_spreadsheet_cell("-2+3"), "'-2+3");
        assert_eq!(neutralize_spreadsheet_cell("@SUM(A1:A2)"), "'@SUM(A1:A2)");
        assert_eq!(neutralize_spreadsheet_cell("  =1+1"), "'  =1+1");
        assert_eq!(neutralize_spreadsheet_cell("\t=1+1"), "'=1+1");
        assert_eq!(neutralize_spreadsheet_cell("\r+1"), "'+1");
        assert_eq!(neutralize_spreadsheet_cell("\u{FEFF}=1+1"), "'=1+1");
        assert_eq!(neutralize_spreadsheet_cell("\u{202E}-1"), "'-1");
        // Safe timestamps and normal text remain untouched
        assert_eq!(
            neutralize_spreadsheet_cell("2026-12-07T10:00:00+07:00"),
            "2026-12-07T10:00:00+07:00"
        );
        assert_eq!(
            format_csv_field("=SUM(1,2), \"quoted\""),
            "\"'=SUM(1,2), \"\"quoted\"\"\""
        );
    }
}
