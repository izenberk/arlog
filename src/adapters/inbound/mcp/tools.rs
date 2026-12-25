use serde::Deserialize;
use serde::de::IgnoredAny;
use serde_json::{Map, Value, json};
use zeroize::{Zeroize, Zeroizing};

use crate::adapters::inbound::cli::workspace::WorkspaceRuntime;
use crate::core::domain::{
    A2HIntent, AuthorityTier, CompletionEvidence, DEFAULT_AUDIT_DIGEST_MAX_CHARS,
    DEFAULT_PROOF_DETAIL_MAX_BYTES, DEFAULT_TASK_HANDOFF_BYTES, EventDetail, HumanDecisionInput,
    HumanRequestInput, MAX_AUDIT_DIGEST_MAX_CHARS, MAX_PROOF_DETAIL_MAX_BYTES,
    MAX_TAIL_TYPE_FILTERS, MAX_TASK_HANDOFF_BYTES, MIN_AUDIT_DIGEST_MAX_CHARS,
    MIN_PROOF_DETAIL_MAX_BYTES, MIN_TASK_HANDOFF_BYTES, PROOF_ENV_SCRUB_RED_HINT, ProofStage,
    TaskClaimAction, TaskStatus, UNTRUSTED_DATA_TRUST_LABEL, validate_branch_name,
};
use crate::core::ports::{CommandPort, LedgerStore, QueryPort};
use crate::core::services::{
    AuditDigestRequest, AuditExtraContext, EventFilter, EventKind, ProofDetailRequest,
    parse_proof_stage_filter,
};
use crate::error::ArlogError;

use super::protocol::ProtocolError;
use super::{
    DEFAULT_MCP_HANDOFF_TAIL, DEFAULT_MCP_RECENT_LIMIT, ERR_INVALID_PARAMS, MAX_PROOF_ARGS,
};

pub struct McpBranchState {
    pub session_id: String,
    pub active_branch: String,
}

pub enum ToolDispatchOutcome {
    Ok(String),
    ToolError(ArlogError),
    ProtocolError(ProtocolError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
enum StateFormat {
    #[default]
    Handoff,
    Json,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct GetStateArgs {
    branch: Option<String>,
    #[serde(default)]
    format: StateFormat,
    tail_limit: Option<usize>,
    task: Option<String>,
    max_bytes: Option<usize>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct GetRecentEventsArgs {
    branch: Option<String>,
    limit: Option<usize>,
    since_seq: Option<u64>,
    types: Option<Vec<String>>,
    task: Option<String>,
    actor: Option<String>,
    stage: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum AppendEventKind {
    Rationale,
    ToolCall,
    FileDiff,
    StateUpdate,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AppendEventArgs {
    branch: Option<String>,
    actor: Option<String>,
    model_id: Option<String>,
    #[serde(rename = "type")]
    event_type: AppendEventKind,
    #[allow(dead_code)]
    payload: IgnoredAny,
}

impl Drop for AppendEventArgs {
    fn drop(&mut self) {
        if let Some(a) = &mut self.actor {
            a.zeroize();
        }
        if let Some(m) = &mut self.model_id {
            m.zeroize();
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RationalePayload {
    #[serde(default)]
    task: Option<String>,
    decision: String,
    reason: String,
}

impl Drop for RationalePayload {
    fn drop(&mut self) {
        if let Some(t) = &mut self.task {
            t.zeroize();
        }
        self.decision.zeroize();
        self.reason.zeroize();
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ToolCallPayload {
    tool: String,
    target: Option<String>,
    cmd: Option<String>,
    exit_code: Option<i32>,
    summary: String,
    err: Option<String>,
}

impl Drop for ToolCallPayload {
    fn drop(&mut self) {
        self.tool.zeroize();
        if let Some(v) = &mut self.target {
            v.zeroize();
        }
        if let Some(v) = &mut self.cmd {
            v.zeroize();
        }
        self.summary.zeroize();
        if let Some(v) = &mut self.err {
            v.zeroize();
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileDiffPayload {
    #[serde(default)]
    task: Option<String>,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    paths: Vec<String>,
    added: u32,
    removed: u32,
    summary: String,
}

impl Drop for FileDiffPayload {
    fn drop(&mut self) {
        if let Some(t) = &mut self.task {
            t.zeroize();
        }
        if let Some(p) = &mut self.path {
            p.zeroize();
        }
        for entry in &mut self.paths {
            entry.zeroize();
        }
        self.summary.zeroize();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum McpClaimKind {
    Claim,
    Release,
    Reclaim,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct McpTaskClaimAction {
    action: McpClaimKind,
    #[serde(default)]
    reason: Option<String>,
}

impl Drop for McpTaskClaimAction {
    fn drop(&mut self) {
        if let Some(reason) = &mut self.reason {
            reason.zeroize();
        }
    }
}

impl McpTaskClaimAction {
    fn into_domain(mut self) -> Result<TaskClaimAction, ProtocolError> {
        match self.action {
            McpClaimKind::Claim => {
                if self.reason.is_some() {
                    return Err(ProtocolError::new(
                        None,
                        ERR_INVALID_PARAMS,
                        "`claim.reason` is only allowed when `claim.action` is \"reclaim\"",
                    ));
                }
                Ok(TaskClaimAction::Claim)
            }
            McpClaimKind::Release => {
                if self.reason.is_some() {
                    return Err(ProtocolError::new(
                        None,
                        ERR_INVALID_PARAMS,
                        "`claim.reason` is only allowed when `claim.action` is \"reclaim\"",
                    ));
                }
                Ok(TaskClaimAction::Release)
            }
            McpClaimKind::Reclaim => {
                let reason = self.reason.take().ok_or_else(|| {
                    ProtocolError::new(
                        None,
                        ERR_INVALID_PARAMS,
                        "`claim.action` = \"reclaim\" requires `claim.reason`",
                    )
                })?;
                Ok(TaskClaimAction::Reclaim { reason })
            }
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct StateUpdatePayload {
    task: String,
    status: TaskStatus,
    evidence: Option<CompletionEvidence>,
    note: Option<String>,
    #[serde(default)]
    artifacts: Vec<String>,
    #[serde(default)]
    spec_path: Option<String>,
    #[serde(default)]
    context_files: Vec<String>,
    #[serde(default)]
    depends_on: Vec<String>,
    #[serde(default)]
    claim: Option<McpTaskClaimAction>,
}

impl Drop for StateUpdatePayload {
    fn drop(&mut self) {
        self.task.zeroize();
        if let Some(v) = &mut self.note {
            v.zeroize();
        }
        for artifact in &mut self.artifacts {
            artifact.zeroize();
        }
        if let Some(sp) = &mut self.spec_path {
            sp.zeroize();
        }
        for cf in &mut self.context_files {
            cf.zeroize();
        }
        for dep in &mut self.depends_on {
            dep.zeroize();
        }
        let _ = self.claim.take();
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RunProofArgs {
    branch: Option<String>,
    task: String,
    program: String,
    #[serde(default)]
    args: Vec<String>,
}

impl Drop for RunProofArgs {
    fn drop(&mut self) {
        self.task.zeroize();
        self.program.zeroize();
        for arg in &mut self.args {
            arg.zeroize();
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RunProofSuiteArgs {
    branch: Option<String>,
    task: String,
    suite: String,
}

impl Drop for RunProofSuiteArgs {
    fn drop(&mut self) {
        self.task.zeroize();
        self.suite.zeroize();
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RequestHumanArgs {
    branch: Option<String>,
    actor: Option<String>,
    model_id: Option<String>,
    request_id: String,
    task: String,
    intent: A2HIntent,
    question: String,
    #[serde(default)]
    options: Vec<String>,
    blocking: Option<bool>,
}

impl Drop for RequestHumanArgs {
    fn drop(&mut self) {
        if let Some(a) = &mut self.actor {
            a.zeroize();
        }
        if let Some(m) = &mut self.model_id {
            m.zeroize();
        }
        self.question.zeroize();
        for opt in &mut self.options {
            opt.zeroize();
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RecordDecisionArgs {
    branch: Option<String>,
    actor: Option<String>,
    model_id: Option<String>,
    request_id: Option<String>,
    task: Option<String>,
    decision: String,
    rationale: String,
}

impl Drop for RecordDecisionArgs {
    fn drop(&mut self) {
        if let Some(a) = &mut self.actor {
            a.zeroize();
        }
        if let Some(m) = &mut self.model_id {
            m.zeroize();
        }
        self.decision.zeroize();
        self.rationale.zeroize();
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct VerifyChainArgs {
    branch: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct GetBranchStateArgs {
    branch: Option<String>,
    #[serde(default)]
    switch: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct GetAuditDigestArgs {
    branch: Option<String>,
    task: Option<String>,
    since_seq: Option<u64>,
    max_chars: Option<usize>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct GetProofDetailArgs {
    branch: Option<String>,
    seq: u64,
    #[serde(default)]
    offset: usize,
    max_bytes: Option<usize>,
}

pub fn is_mutating_tool(tool_name: &str) -> bool {
    matches!(
        tool_name,
        "arlog_append_event"
            | "arlog_run_proof"
            | "arlog_run_proof_suite"
            | "arlog_request_human"
            | "arlog_record_decision"
    )
}

fn is_known_tool(tool_name: &str) -> bool {
    matches!(
        tool_name,
        "arlog_get_state"
            | "arlog_get_recent_events"
            | "arlog_append_event"
            | "arlog_run_proof"
            | "arlog_run_proof_suite"
            | "arlog_request_human"
            | "arlog_record_decision"
            | "arlog_verify_chain"
            | "arlog_get_branch_state"
            | "arlog_get_audit_digest"
            | "arlog_get_proof_detail"
    )
}

struct ResolvedMcpBranch {
    effective_branch: String,
    commit_on_ok: Option<McpBranchState>,
}

fn resolve_mcp_branch_for_rollover(
    branch_state: &McpBranchState,
    rt: &WorkspaceRuntime,
    is_mutating: bool,
    is_branch_omitted: bool,
) -> Result<ResolvedMcpBranch, ArlogError> {
    let (cur_session, default_branch, branches) = rt.store.active_session_and_branches()?;
    if cur_session == branch_state.session_id || !is_branch_omitted {
        return Ok(ResolvedMcpBranch {
            effective_branch: branch_state.active_branch.clone(),
            commit_on_ok: None,
        });
    }

    if branches.iter().any(|b| b == &branch_state.active_branch) {
        return Ok(ResolvedMcpBranch {
            effective_branch: branch_state.active_branch.clone(),
            commit_on_ok: Some(McpBranchState {
                session_id: cur_session,
                active_branch: branch_state.active_branch.clone(),
            }),
        });
    }

    if !is_mutating {
        return Ok(ResolvedMcpBranch {
            effective_branch: default_branch.clone(),
            commit_on_ok: Some(McpBranchState {
                session_id: cur_session,
                active_branch: default_branch,
            }),
        });
    }

    Err(ArlogError::SessionBranchStale {
        old_session: branch_state.session_id.clone().into_boxed_str(),
        new_session: cur_session.into_boxed_str(),
        branch: branch_state.active_branch.clone().into_boxed_str(),
        default_branch: default_branch.into_boxed_str(),
    })
}

pub fn dispatch_tool_call(
    tool_name: &str,
    raw_arguments: Option<&Value>,
    default_actor: &str,
    default_model_id: Option<&str>,
    read_only: bool,
    branch_state: &mut McpBranchState,
    rt: &mut WorkspaceRuntime,
) -> ToolDispatchOutcome {
    if read_only && is_mutating_tool(tool_name) {
        return ToolDispatchOutcome::ToolError(ArlogError::ReadOnlyMode {
            action: tool_name.to_owned(),
        });
    }

    if is_mutating_tool(tool_name)
        && let Err(err) = rt.ensure_policy_seal_valid()
    {
        return ToolDispatchOutcome::ToolError(err);
    }

    let empty_obj = Value::Object(Map::new());
    let args_val = raw_arguments.unwrap_or(&empty_obj);
    if !args_val.is_object() {
        return ToolDispatchOutcome::ProtocolError(ProtocolError::new(
            None,
            ERR_INVALID_PARAMS,
            "`arguments` must be a JSON object",
        ));
    }

    if !is_known_tool(tool_name) {
        return ToolDispatchOutcome::ProtocolError(ProtocolError::new(
            None,
            ERR_INVALID_PARAMS,
            format!("unknown tool `{tool_name}`"),
        ));
    }

    let is_branch_omitted = matches!(args_val.get("branch"), None | Some(Value::Null));
    let resolved = match resolve_mcp_branch_for_rollover(
        branch_state,
        rt,
        is_mutating_tool(tool_name),
        is_branch_omitted,
    ) {
        Ok(r) => r,
        Err(err) => return ToolDispatchOutcome::ToolError(err),
    };

    let active_branch = resolved.effective_branch.as_str();
    let outcome = match tool_name {
        "arlog_get_state" => handle_get_state(args_val, active_branch, rt),
        "arlog_get_recent_events" => handle_get_recent_events(args_val, active_branch, rt),
        "arlog_append_event" => {
            handle_append_event(args_val, default_actor, default_model_id, active_branch, rt)
        }
        "arlog_run_proof" => handle_run_proof(args_val, active_branch, rt),
        "arlog_run_proof_suite" => handle_run_proof_suite(args_val, active_branch, rt),
        "arlog_request_human" => {
            handle_request_human(args_val, default_actor, default_model_id, active_branch, rt)
        }
        "arlog_record_decision" => {
            handle_record_decision(args_val, default_actor, default_model_id, active_branch, rt)
        }
        "arlog_verify_chain" => handle_verify_chain(args_val, active_branch, rt),
        "arlog_get_branch_state" => {
            return handle_get_branch_state(
                args_val,
                branch_state,
                &resolved.effective_branch,
                resolved.commit_on_ok,
                rt,
            );
        }
        "arlog_get_audit_digest" => handle_get_audit_digest(args_val, active_branch, rt),
        "arlog_get_proof_detail" => handle_get_proof_detail(args_val, active_branch, rt),
        _ => ToolDispatchOutcome::ProtocolError(ProtocolError::new(
            None,
            ERR_INVALID_PARAMS,
            format!("unknown tool `{tool_name}`"),
        )),
    };

    if matches!(outcome, ToolDispatchOutcome::Ok(_))
        && let Some(next_state) = resolved.commit_on_ok
    {
        *branch_state = next_state;
    }

    outcome
}

/// Deserializes by shared borrow so the caller's `ZeroizingValue` retains full ownership
/// of the raw JSON tree and wipes all string buffers on drop (including on parse failure).
fn parse_args<T: for<'de> Deserialize<'de>>(val: &Value) -> Result<T, ToolDispatchOutcome> {
    T::deserialize(val).map_err(|err| {
        ToolDispatchOutcome::ProtocolError(ProtocolError::new(
            None,
            ERR_INVALID_PARAMS,
            format!("invalid tool arguments: {err}"),
        ))
    })
}

fn encode_json_result<T: serde::Serialize>(
    value: &T,
    context: &'static str,
) -> ToolDispatchOutcome {
    match serde_json::to_string(value) {
        Ok(text) => ToolDispatchOutcome::Ok(text),
        Err(source) => {
            ToolDispatchOutcome::ToolError(ArlogError::Serialization { context, source })
        }
    }
}

fn handle_get_state(
    raw: &Value,
    active_branch: &str,
    rt: &WorkspaceRuntime,
) -> ToolDispatchOutcome {
    let args: GetStateArgs = match parse_args(raw) {
        Ok(a) => a,
        Err(out) => return out,
    };
    let branch = args.branch.as_deref().unwrap_or(active_branch);

    if args.max_bytes.is_some() && args.task.is_none() {
        return ToolDispatchOutcome::ToolError(ArlogError::InvalidInput {
            field: "max_bytes",
            reason: "`max_bytes` is only valid when `task` is provided",
        });
    }

    if let Some(task) = args.task.as_deref() {
        if args.tail_limit.is_some() {
            return ToolDispatchOutcome::ToolError(ArlogError::InvalidInput {
                field: "tail_limit",
                reason: "`tail_limit` cannot be combined with task-scoped handoff (`task`)",
            });
        }
        return match args.format {
            StateFormat::Handoff => {
                let max_bytes = args.max_bytes.unwrap_or(DEFAULT_TASK_HANDOFF_BYTES);
                match rt.query.get_task_handoff(branch, task, max_bytes) {
                    Ok(handoff) => ToolDispatchOutcome::Ok(handoff),
                    Err(err) => ToolDispatchOutcome::ToolError(err),
                }
            }
            StateFormat::Json => {
                if args.max_bytes.is_some() {
                    return ToolDispatchOutcome::ToolError(ArlogError::InvalidInput {
                        field: "max_bytes",
                        reason: "`max_bytes` cannot be used with format `json`",
                    });
                }
                match rt.query.get_task_context(branch, task) {
                    Ok(packet) => encode_json_result(&packet, "serialize task context json"),
                    Err(err) => ToolDispatchOutcome::ToolError(err),
                }
            }
        };
    }

    let tail_limit = args.tail_limit.unwrap_or(DEFAULT_MCP_HANDOFF_TAIL);

    match args.format {
        StateFormat::Handoff => match rt.query.get_handoff(branch, tail_limit) {
            Ok(handoff) => ToolDispatchOutcome::Ok(handoff),
            Err(err) => ToolDispatchOutcome::ToolError(err),
        },
        StateFormat::Json => {
            if tail_limit > 100 {
                return ToolDispatchOutcome::ToolError(ArlogError::InvalidInput {
                    field: "tail_limit",
                    reason: "must be <= 100",
                });
            }
            match rt.query.get_state(branch) {
                Ok(state) => encode_json_result(&state, "serialize state json"),
                Err(err) => ToolDispatchOutcome::ToolError(err),
            }
        }
    }
}

fn handle_get_recent_events(
    raw: &Value,
    active_branch: &str,
    rt: &WorkspaceRuntime,
) -> ToolDispatchOutcome {
    let args: GetRecentEventsArgs = match parse_args(raw) {
        Ok(a) => a,
        Err(out) => return out,
    };
    let branch = args.branch.as_deref().unwrap_or(active_branch);
    let limit = args.limit.unwrap_or(DEFAULT_MCP_RECENT_LIMIT);

    let mut types = Vec::new();
    if let Some(raw_types) = args.types {
        if raw_types.is_empty() {
            return ToolDispatchOutcome::ToolError(ArlogError::InvalidInput {
                field: "type",
                reason: "must contain between 1 and 9 event types when provided",
            });
        }
        if raw_types.len() > MAX_TAIL_TYPE_FILTERS {
            return ToolDispatchOutcome::ToolError(ArlogError::InvalidInput {
                field: "type",
                reason: "exceeds maximum of 9 event type filters",
            });
        }
        for raw_kind in &raw_types {
            match EventKind::from_str_name(raw_kind) {
                Ok(kind) => {
                    if !types.contains(&kind) {
                        types.push(kind);
                    }
                }
                Err(err) => return ToolDispatchOutcome::ToolError(err),
            }
        }
    }

    let stage = match args.stage.as_deref() {
        Some(raw_stage) => match parse_proof_stage_filter(raw_stage) {
            Ok(parsed) => Some(parsed),
            Err(err) => return ToolDispatchOutcome::ToolError(err),
        },
        None => None,
    };

    let filter = EventFilter {
        types,
        task: args.task,
        actor: args.actor,
        stage,
    };

    match rt
        .query
        .get_filtered_events_with_tip(branch, &filter, limit, args.since_seq)
    {
        Ok((events, scanned_tip_seq)) => encode_json_result(
            &json!({
                "data_trust": UNTRUSTED_DATA_TRUST_LABEL,
                "branch": branch,
                "count": events.len(),
                "scanned_tip_seq": scanned_tip_seq,
                "events": events,
            }),
            "serialize recent events",
        ),
        Err(err) => ToolDispatchOutcome::ToolError(err),
    }
}

fn handle_append_event(
    raw: &Value,
    default_actor: &str,
    default_model_id: Option<&str>,
    active_branch: &str,
    rt: &WorkspaceRuntime,
) -> ToolDispatchOutcome {
    let args: AppendEventArgs = match parse_args(raw) {
        Ok(a) => a,
        Err(out) => return out,
    };
    let Some(payload_val) = raw.get("payload") else {
        return ToolDispatchOutcome::ProtocolError(ProtocolError::new(
            None,
            ERR_INVALID_PARAMS,
            "missing required field `payload`",
        ));
    };
    let branch = args.branch.as_deref().unwrap_or(active_branch);
    let actor = args.actor.as_deref().unwrap_or(default_actor);
    let model_id = args.model_id.as_deref().or(default_model_id);

    let detail = match args.event_type {
        AppendEventKind::Rationale => {
            let mut p: RationalePayload = match parse_args(payload_val) {
                Ok(v) => v,
                Err(out) => return out,
            };
            EventDetail::Rationale {
                task: p.task.take(),
                decision: std::mem::take(&mut p.decision),
                reason: std::mem::take(&mut p.reason),
            }
        }
        AppendEventKind::ToolCall => {
            let mut p: ToolCallPayload = match parse_args(payload_val) {
                Ok(v) => v,
                Err(out) => return out,
            };
            EventDetail::ToolCall {
                tool: std::mem::take(&mut p.tool),
                target: p.target.take(),
                cmd: p.cmd.take(),
                exit_code: p.exit_code,
                summary: std::mem::take(&mut p.summary),
                err: p.err.take(),
            }
        }
        AppendEventKind::FileDiff => {
            let mut p: FileDiffPayload = match parse_args(payload_val) {
                Ok(v) => v,
                Err(out) => return out,
            };
            let paths = std::mem::take(&mut p.paths);
            let path = if !paths.is_empty() {
                let first = paths[0].trim();
                if let Some(explicit) = p.path.take()
                    && explicit.trim() != first
                {
                    return ToolDispatchOutcome::ProtocolError(ProtocolError::new(
                        None,
                        ERR_INVALID_PARAMS,
                        "file_diff `path` conflicts with `paths[0]`; omit `path` when supplying `paths`",
                    ));
                }
                paths[0].clone()
            } else {
                match p.path.take() {
                    Some(single) if !single.trim().is_empty() => single,
                    _ => {
                        return ToolDispatchOutcome::ProtocolError(ProtocolError::new(
                            None,
                            ERR_INVALID_PARAMS,
                            "file_diff requires non-empty `path` or `paths`",
                        ));
                    }
                }
            };
            EventDetail::FileDiff {
                task: p.task.take(),
                path,
                paths,
                added: p.added,
                removed: p.removed,
                summary: std::mem::take(&mut p.summary),
            }
        }
        AppendEventKind::StateUpdate => {
            let mut p: StateUpdatePayload = match parse_args(payload_val) {
                Ok(v) => v,
                Err(out) => return out,
            };
            let claim = match p.claim.take() {
                Some(c) => match c.into_domain() {
                    Ok(domain_claim) => Some(domain_claim),
                    Err(err) => return ToolDispatchOutcome::ProtocolError(err),
                },
                None => None,
            };
            EventDetail::StateUpdate {
                task: std::mem::take(&mut p.task),
                status: p.status,
                evidence: p.evidence.take(),
                note: p.note.take(),
                artifacts: std::mem::take(&mut p.artifacts),
                spec_path: p.spec_path.take(),
                context_files: std::mem::take(&mut p.context_files),
                depends_on: std::mem::take(&mut p.depends_on),
                claim,
            }
        }
    };

    match rt.command.append_event_with_model(
        branch,
        actor,
        model_id,
        AuthorityTier::AgentRecorded,
        detail,
    ) {
        Ok(event) => encode_json_result(&event, "serialize appended event"),
        Err(err) => ToolDispatchOutcome::ToolError(err),
    }
}

fn handle_run_proof(
    raw: &Value,
    active_branch: &str,
    rt: &WorkspaceRuntime,
) -> ToolDispatchOutcome {
    if rt.suite_only() {
        return ToolDispatchOutcome::ToolError(ArlogError::AllowlistDenied {
            cmd: "suite_only mode enabled; use arlog_run_proof_suite".to_owned(),
        });
    }
    let args: RunProofArgs = match parse_args(raw) {
        Ok(a) => a,
        Err(out) => return out,
    };
    if args.args.len() > MAX_PROOF_ARGS {
        return ToolDispatchOutcome::ProtocolError(ProtocolError::new(
            None,
            ERR_INVALID_PARAMS,
            format!("`args` exceeds maximum of {MAX_PROOF_ARGS} elements"),
        ));
    }
    let branch = args.branch.as_deref().unwrap_or(active_branch);
    let arg_refs: Vec<&str> = args.args.iter().map(String::as_str).collect();

    match rt
        .command
        .run_proof(branch, &args.task, &args.program, &arg_refs)
    {
        Ok(event) => {
            let show_hint = matches!(
                &event.detail,
                EventDetail::Proof {
                    stage: ProofStage::Red,
                    env_scrubbed: Some(true),
                    ..
                }
            );
            if show_hint {
                match serde_json::to_value(&event) {
                    Ok(Value::Object(mut map)) => {
                        map.insert(
                            "hint".to_owned(),
                            Value::String(PROOF_ENV_SCRUB_RED_HINT.to_owned()),
                        );
                        encode_json_result(&Value::Object(map), "serialize proof event")
                    }
                    Ok(other) => encode_json_result(&other, "serialize proof event"),
                    Err(source) => ToolDispatchOutcome::ToolError(ArlogError::Serialization {
                        context: "serialize proof event",
                        source,
                    }),
                }
            } else {
                encode_json_result(&event, "serialize proof event")
            }
        }
        Err(err) => ToolDispatchOutcome::ToolError(err),
    }
}

fn handle_run_proof_suite(
    raw: &Value,
    active_branch: &str,
    rt: &WorkspaceRuntime,
) -> ToolDispatchOutcome {
    let args: RunProofSuiteArgs = match parse_args(raw) {
        Ok(a) => a,
        Err(out) => return out,
    };
    let branch = args.branch.as_deref().unwrap_or(active_branch);
    let steps = match rt.proof_suite(&args.suite) {
        Ok(steps) => steps,
        Err(err) => return ToolDispatchOutcome::ToolError(err),
    };

    match rt.command.run_proof_suite(branch, &args.task, steps) {
        Ok(result) => {
            let proof_seqs: Vec<u64> = result.events.iter().map(|ev| ev.seq).collect();
            let show_hint = !result.passed
                && result.events.iter().any(|ev| {
                    matches!(
                        &ev.detail,
                        EventDetail::Proof {
                            stage: ProofStage::Red,
                            env_scrubbed: Some(true),
                            ..
                        }
                    )
                });
            let mut body = json!({
                "branch": branch,
                "task": args.task,
                "suite": args.suite,
                "passed": result.passed,
                "completed_steps": result.events.len(),
                "total_steps": result.total_steps,
                "failed_step": result.failed_step,
                "proof_seqs": proof_seqs,
                "events": result.events,
            });
            if show_hint && let Some(obj) = body.as_object_mut() {
                obj.insert(
                    "hint".to_owned(),
                    Value::String(PROOF_ENV_SCRUB_RED_HINT.to_owned()),
                );
            }
            encode_json_result(&body, "serialize proof suite result")
        }
        Err(err) => ToolDispatchOutcome::ToolError(err),
    }
}

fn handle_request_human(
    raw: &Value,
    default_actor: &str,
    default_model_id: Option<&str>,
    active_branch: &str,
    rt: &WorkspaceRuntime,
) -> ToolDispatchOutcome {
    let mut args: RequestHumanArgs = match parse_args(raw) {
        Ok(a) => a,
        Err(out) => return out,
    };
    let branch = args.branch.as_deref().unwrap_or(active_branch);
    let actor = args.actor.as_deref().unwrap_or(default_actor);
    let model_id = args.model_id.as_deref().or(default_model_id);
    let blocking = args.blocking.unwrap_or(matches!(
        args.intent,
        A2HIntent::Authorize | A2HIntent::Escalate
    ));

    let question = Zeroizing::new(std::mem::take(&mut args.question));
    let options = std::mem::take(&mut args.options)
        .into_iter()
        .map(Zeroizing::new)
        .collect();

    let input = HumanRequestInput {
        request_id: std::mem::take(&mut args.request_id),
        task: std::mem::take(&mut args.task),
        intent: args.intent,
        question,
        options,
        blocking,
    };

    match rt
        .command
        .request_human_with_model(branch, actor, model_id, input)
    {
        Ok(event) => encode_json_result(&event, "serialize human request event"),
        Err(err) => ToolDispatchOutcome::ToolError(err),
    }
}

fn handle_record_decision(
    raw: &Value,
    default_actor: &str,
    default_model_id: Option<&str>,
    active_branch: &str,
    rt: &WorkspaceRuntime,
) -> ToolDispatchOutcome {
    let mut args: RecordDecisionArgs = match parse_args(raw) {
        Ok(a) => a,
        Err(out) => return out,
    };
    let branch = args.branch.as_deref().unwrap_or(active_branch);
    let actor = args.actor.as_deref().unwrap_or(default_actor);
    let model_id = args.model_id.as_deref().or(default_model_id);

    // Strictly hardcode Tier 1 AgentRecorded — never allow waiver or superseding via MCP.
    let input = HumanDecisionInput {
        request_id: args.request_id.take(),
        task: args.task.take(),
        decision: Zeroizing::new(std::mem::take(&mut args.decision)),
        rationale: Zeroizing::new(std::mem::take(&mut args.rationale)),
        authority_tier: AuthorityTier::AgentRecorded,
        supersedes_seq: None,
        is_proof_waiver: false,
        waiver_kind: None,
    };

    match rt
        .command
        .record_human_decision_with_model(branch, actor, model_id, input)
    {
        Ok(event) => encode_json_result(&event, "serialize decision event"),
        Err(err) => ToolDispatchOutcome::ToolError(err),
    }
}

fn handle_verify_chain(
    raw: &Value,
    active_branch: &str,
    rt: &WorkspaceRuntime,
) -> ToolDispatchOutcome {
    let args: VerifyChainArgs = match parse_args(raw) {
        Ok(a) => a,
        Err(out) => return out,
    };
    let branch = args.branch.as_deref().unwrap_or(active_branch);

    let verified_events = match rt.query.verify_chain(branch) {
        Ok(n) => n,
        Err(err) => return ToolDispatchOutcome::ToolError(err),
    };
    let registry = match rt.store.load_machine_registry() {
        Ok(reg) => reg,
        Err(err) => return ToolDispatchOutcome::ToolError(err),
    };
    let att = match rt.query.verify_attestations(
        branch,
        registry.as_ref(),
        &crate::adapters::outbound::Ed25519SignatureVerifier,
    ) {
        Ok(a) => a,
        Err(err) => return ToolDispatchOutcome::ToolError(err),
    };

    let payload = if att.verified_signed > 0 {
        json!({
            "branch": branch,
            "verified": true,
            "verified_events": verified_events,
            "signed_events": att.verified_signed,
            "legacy_events": att.unsigned_legacy,
        })
    } else {
        json!({
            "branch": branch,
            "verified": true,
            "verified_events": verified_events,
        })
    };
    encode_json_result(&payload, "serialize verify chain result")
}

fn handle_get_branch_state(
    raw: &Value,
    branch_state: &mut McpBranchState,
    default_target_branch: &str,
    commit_on_ok: Option<McpBranchState>,
    rt: &WorkspaceRuntime,
) -> ToolDispatchOutcome {
    let args: GetBranchStateArgs = match parse_args(raw) {
        Ok(a) => a,
        Err(out) => return out,
    };
    let target_branch = args.branch.as_deref().unwrap_or(default_target_branch);

    let state = match rt.query.get_state(target_branch) {
        Ok(s) => s,
        Err(err) => return ToolDispatchOutcome::ToolError(err),
    };
    let branches = match rt.query.list_branches() {
        Ok(b) => b,
        Err(err) => return ToolDispatchOutcome::ToolError(err),
    };

    if args.switch {
        branch_state.active_branch = target_branch.to_owned();
        branch_state.session_id = state.session_id.clone();
    } else if let Some(next_state) = commit_on_ok {
        *branch_state = next_state;
    }

    encode_json_result(
        &json!({
            "active_branch": branch_state.active_branch.as_str(),
            "switched": args.switch,
            "branches": branches,
            "state": state,
        }),
        "serialize branch state",
    )
}

fn handle_get_audit_digest(
    raw: &Value,
    active_branch: &str,
    rt: &WorkspaceRuntime,
) -> ToolDispatchOutcome {
    let args: GetAuditDigestArgs = match parse_args(raw) {
        Ok(a) => a,
        Err(out) => return out,
    };
    let branch = args.branch.as_deref().unwrap_or(active_branch);
    if let Err(err) = validate_branch_name(branch) {
        return ToolDispatchOutcome::ToolError(err);
    }
    let req = AuditDigestRequest {
        task: args.task,
        since_seq: args.since_seq,
        max_chars: args.max_chars.unwrap_or(DEFAULT_AUDIT_DIGEST_MAX_CHARS),
    };
    if let Err(err) = req.validate() {
        return ToolDispatchOutcome::ToolError(err);
    }
    let registry = match rt.store.load_machine_registry() {
        Ok(reg) => reg,
        Err(err) => return ToolDispatchOutcome::ToolError(err),
    };
    let local_env = rt.local_env();
    let (live_git_state, external_symlinks, live_git_error) =
        match rt.capture_live_audit_workspace() {
            Ok(w) => (Some(w.git_state), w.external_symlinks, None),
            Err(err) => (None, Vec::new(), Some(err.to_string())),
        };
    let extra = AuditExtraContext {
        policy_seal_status: Some(rt.policy_seal_status().clone()),
        live_git_state,
        external_symlinks,
        live_git_error,
        torn_tail_reason: None,
        allow_cross_task_proof_reuse: rt.allow_cross_task_proof_reuse(),
    };
    match rt.query.get_audit_digest_with_extra_context(
        branch,
        registry.as_ref(),
        &crate::adapters::outbound::Ed25519SignatureVerifier,
        local_env.as_ref(),
        rt.required_completion_suite(),
        &extra,
        &req,
    ) {
        Ok(output) => ToolDispatchOutcome::Ok(output.serialized_json),
        Err(err) => ToolDispatchOutcome::ToolError(err),
    }
}

fn handle_get_proof_detail(
    raw: &Value,
    active_branch: &str,
    rt: &WorkspaceRuntime,
) -> ToolDispatchOutcome {
    let args: GetProofDetailArgs = match parse_args(raw) {
        Ok(a) => a,
        Err(out) => return out,
    };
    let branch = args.branch.as_deref().unwrap_or(active_branch);
    let req = ProofDetailRequest {
        seq: args.seq,
        offset: args.offset,
        max_bytes: args.max_bytes.unwrap_or(DEFAULT_PROOF_DETAIL_MAX_BYTES),
    };
    match rt.query.get_proof_detail(branch, &req) {
        Ok(detail) => encode_json_result(&detail, "serialize proof detail"),
        Err(err) => ToolDispatchOutcome::ToolError(err),
    }
}

pub fn tool_definitions(read_only: bool) -> Value {
    let mut tools = vec![
        json!({
            "name": "arlog_get_state",
            "description": "Fetch the materialized branch state snapshot and recent delta events in compact YAML handoff (default, <=16 KiB) or JSON format. Pass `task` to fetch a compact task-scoped context packet (default <=2 KiB, configurable 512..=8192 bytes) or JSON TaskContextPacket.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "branch": { "type": "string", "description": "Optional target branch (defaults to active MCP branch)." },
                    "format": { "type": "string", "enum": ["handoff", "json"], "default": "handoff" },
                    "tail_limit": { "type": "integer", "minimum": 0, "maximum": 100, "default": 10 },
                    "task": { "type": "string", "description": "Optional task ID for compact task-scoped handoff or JSON TaskContextPacket." },
                    "max_bytes": {
                        "type": "integer",
                        "minimum": MIN_TASK_HANDOFF_BYTES,
                        "maximum": MAX_TASK_HANDOFF_BYTES,
                        "default": DEFAULT_TASK_HANDOFF_BYTES,
                        "description": "Byte cap for task-scoped YAML handoff (requires `task` and format `handoff`)."
                    }
                }
            }
        }),
        json!({
            "name": "arlog_get_recent_events",
            "description": "Read recent ledger events on the target branch bounded by limit, optional monotonic since_seq cursor, and optional EventFilter (`types`, `task`, `actor`, `stage`). Returns `scanned_tip_seq` for cursor advancement.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "branch": { "type": "string" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 1000, "default": 20 },
                    "since_seq": { "type": "integer", "minimum": 0 },
                    "types": {
                        "type": "array",
                        "minItems": 1,
                        "maxItems": MAX_TAIL_TYPE_FILTERS,
                        "items": {
                            "type": "string",
                            "enum": [
                                "intent",
                                "rationale",
                                "tool_call",
                                "file_diff",
                                "proof",
                                "state_update",
                                "human_request",
                                "human_decision",
                                "security_audit"
                            ]
                        }
                    },
                    "task": { "type": "string" },
                    "actor": { "type": "string" },
                    "stage": { "type": "string", "enum": ["RED", "GREEN"] }
                }
            }
        }),
        json!({
            "name": "arlog_verify_chain",
            "description": "Verify the full BLAKE3 cryptographic hash chain from genesis through tip on the target branch.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "branch": { "type": "string" }
                }
            }
        }),
        json!({
            "name": "arlog_get_branch_state",
            "description": "Inspect branch state, list available branches, and optionally switch this MCP session's in-memory active branch without mutating .arlog/HEAD.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "branch": { "type": "string" },
                    "switch": { "type": "boolean", "default": false }
                }
            }
        }),
        json!({
            "name": "arlog_get_audit_digest",
            "description": "Run inline BLAKE3 verification and return a deterministic, character-budgeted JSON audit digest with severity-ranked risk flags, task summaries, and notable event references for cross-model review.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "branch": { "type": "string" },
                    "task": { "type": "string" },
                    "since_seq": { "type": "integer", "minimum": 0 },
                    "max_chars": {
                        "type": "integer",
                        "minimum": MIN_AUDIT_DIGEST_MAX_CHARS,
                        "maximum": MAX_AUDIT_DIGEST_MAX_CHARS,
                        "default": DEFAULT_AUDIT_DIGEST_MAX_CHARS
                    }
                }
            }
        }),
        json!({
            "name": "arlog_get_proof_detail",
            "description": "Fetch a UTF-8-safe byte-ranged slice of a persisted Proof event's output_snippet together with capture provenance (captured_bytes, original_output_bytes, output_blake3, truncated_at_capture, next_offset).",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["seq"],
                "properties": {
                    "branch": { "type": "string" },
                    "seq": { "type": "integer", "minimum": 1 },
                    "offset": { "type": "integer", "minimum": 0, "default": 0 },
                    "max_bytes": {
                        "type": "integer",
                        "minimum": MIN_PROOF_DETAIL_MAX_BYTES,
                        "maximum": MAX_PROOF_DETAIL_MAX_BYTES,
                        "default": DEFAULT_PROOF_DETAIL_MAX_BYTES
                    }
                }
            }
        }),
    ];

    if !read_only {
        tools.extend([
            json!({
                "name": "arlog_append_event",
                "description": "Append a Tier-1 non-privileged ledger event (rationale, tool_call, file_diff with `path` or `paths` array, or state_update). state_update accepts optional `artifacts`, pointers (`spec_path`, `context_files`, `depends_on`), and single-writer `claim` (`claim`/`release`/`reclaim`). Marking COMPLETED requires OS-verified proof (`proof`/`proof_set`) or Tier-2 waiver.",
                "inputSchema": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["type", "payload"],
                    "properties": {
                        "branch": { "type": "string" },
                        "actor": { "type": "string" },
                        "model_id": { "type": "string" },
                        "type": { "type": "string", "enum": ["rationale", "tool_call", "file_diff", "state_update"] },
                        "payload": { "type": "object" }
                    }
                }
            }),
            json!({
                "name": "arlog_run_proof",
                "description": "Execute an allowlisted OS command directly (no shell wrapper) under timeout and output caps to record an OS-verified Proof event.",
                "inputSchema": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["task", "program"],
                    "properties": {
                        "branch": { "type": "string" },
                        "task": { "type": "string" },
                        "program": { "type": "string" },
                        "args": {
                            "type": "array",
                            "maxItems": MAX_PROOF_ARGS,
                            "items": { "type": "string" }
                        }
                    }
                }
            }),
            json!({
                "name": "arlog_run_proof_suite",
                "description": "Execute a named zero-shell proof suite declared in .arlog/config.json sequentially (fail-fast), recording an OS-verified Proof event per step and returning proof_seqs for proof_set completion evidence.",
                "inputSchema": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["task", "suite"],
                    "properties": {
                        "branch": { "type": "string" },
                        "task": { "type": "string" },
                        "suite": { "type": "string" }
                    }
                }
            }),
            json!({
                "name": "arlog_request_human",
                "description": "Submit a HumanRequest (INFORM, COLLECT, AUTHORIZE, or ESCALATE). AUTHORIZE and ESCALATE create blocking hard gates.",
                "inputSchema": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["request_id", "task", "intent", "question"],
                    "properties": {
                        "branch": { "type": "string" },
                        "actor": { "type": "string" },
                        "model_id": { "type": "string" },
                        "request_id": { "type": "string" },
                        "task": { "type": "string" },
                        "intent": { "type": "string", "enum": ["INFORM", "COLLECT", "AUTHORIZE", "ESCALATE"] },
                        "question": { "type": "string" },
                        "options": {
                            "type": "array",
                            "maxItems": 16,
                            "items": { "type": "string" }
                        },
                        "blocking": { "type": "boolean" }
                    }
                }
            }),
            json!({
                "name": "arlog_record_decision",
                "description": "Record a Tier-1 AgentRecorded soft decision bound to the current session (cannot resolve blocking hard gates, issue proof waivers, or supersede prior decisions).",
                "inputSchema": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["decision", "rationale"],
                    "properties": {
                        "branch": { "type": "string" },
                        "actor": { "type": "string" },
                        "model_id": { "type": "string" },
                        "request_id": { "type": "string" },
                        "task": { "type": "string" },
                        "decision": { "type": "string" },
                        "rationale": { "type": "string" }
                    }
                }
            }),
        ]);
    }

    json!({ "tools": tools })
}
