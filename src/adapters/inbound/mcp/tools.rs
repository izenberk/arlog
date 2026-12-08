use serde::Deserialize;
use serde::de::IgnoredAny;
use serde_json::{Map, Value, json};
use zeroize::{Zeroize, Zeroizing};

use crate::adapters::inbound::cli::workspace::WorkspaceRuntime;
use crate::core::domain::{
    A2HIntent, AgentRole, AuditVerdict, AuditVerdictOutcome, AuthorityTier, CompletionEvidence,
    DEFAULT_AUDIT_DIGEST_MAX_CHARS, DEFAULT_PROOF_DETAIL_MAX_BYTES, DEFAULT_TASK_HANDOFF_BYTES,
    EventDetail, HumanDecisionInput, HumanRequestInput, MAX_AUDIT_DIGEST_MAX_CHARS,
    MAX_PROOF_DETAIL_MAX_BYTES, MAX_TASK_HANDOFF_BYTES, MIN_AUDIT_DIGEST_MAX_CHARS,
    MIN_PROOF_DETAIL_MAX_BYTES, MIN_TASK_HANDOFF_BYTES, TaskClaimAction, TaskClass, TaskPhase,
    TaskStatus,
};
use crate::core::ports::{CommandPort, QueryPort};
use crate::core::services::{AuditDigestRequest, ProofDetailRequest};
use crate::error::ArlogError;

use super::protocol::ProtocolError;
use super::{
    DEFAULT_MCP_HANDOFF_TAIL, DEFAULT_MCP_RECENT_LIMIT, ERR_INVALID_PARAMS, MAX_PROOF_ARGS,
};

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
struct McpAuditVerdict {
    outcome: AuditVerdictOutcome,
    summary: String,
}

impl Drop for McpAuditVerdict {
    fn drop(&mut self) {
        self.summary.zeroize();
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
    #[serde(default)]
    task_class: Option<TaskClass>,
    #[serde(default)]
    step_contract: Option<bool>,
    #[serde(default)]
    phase: Option<TaskPhase>,
    #[serde(default)]
    audit_verdict: Option<McpAuditVerdict>,
    #[serde(default)]
    spec_approval_seq: Option<u64>,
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
        let _ = self.audit_verdict.take();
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

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SubmitAuditVerdictArgs {
    branch: Option<String>,
    actor: Option<String>,
    model_id: Option<String>,
    task: String,
    outcome: AuditVerdictOutcome,
    summary: String,
}

impl Drop for SubmitAuditVerdictArgs {
    fn drop(&mut self) {
        if let Some(a) = &mut self.actor {
            a.zeroize();
        }
        if let Some(m) = &mut self.model_id {
            m.zeroize();
        }
        self.task.zeroize();
        self.summary.zeroize();
    }
}

pub fn is_mutating_tool(tool_name: &str) -> bool {
    matches!(
        tool_name,
        "arlog_append_event"
            | "arlog_submit_audit_verdict"
            | "arlog_run_proof"
            | "arlog_run_proof_suite"
            | "arlog_request_human"
            | "arlog_record_decision"
    )
}

#[allow(clippy::too_many_arguments)]
pub fn dispatch_tool_call(
    tool_name: &str,
    raw_arguments: Option<&Value>,
    default_actor: &str,
    pinned_actor: Option<&str>,
    default_model_id: Option<&str>,
    read_only: bool,
    role: Option<AgentRole>,
    active_branch: &mut String,
    rt: &mut WorkspaceRuntime,
) -> ToolDispatchOutcome {
    if read_only && is_mutating_tool(tool_name) {
        return ToolDispatchOutcome::ToolError(ArlogError::ReadOnlyMode {
            action: tool_name.to_owned(),
        });
    }

    // MEDIUM-4: Enforce unconditional tool-level role denials BEFORE checking whether
    // `arguments` is a JSON object so malformed hostile calls still record RoleViolation SAE.
    if let Some(active_role) = role {
        let tool_denied_reason: Option<&'static str> = match (active_role, tool_name) {
            (AgentRole::Orchestrator | AgentRole::Architect, "arlog_run_proof")
            | (AgentRole::Orchestrator | AgentRole::Architect, "arlog_run_proof_suite") => {
                Some("only implementer role may execute OS verification proofs")
            }
            (AgentRole::Auditor, "arlog_run_proof")
            | (AgentRole::Auditor, "arlog_run_proof_suite")
            | (AgentRole::Auditor, "arlog_request_human")
            | (AgentRole::Auditor, "arlog_record_decision") => {
                Some("auditor role is restricted to read/audit tools and verdict-only state_update")
            }
            (
                AgentRole::Orchestrator | AgentRole::Architect | AgentRole::Implementer,
                "arlog_submit_audit_verdict",
            ) => Some("only auditor role may invoke arlog_submit_audit_verdict"),
            _ => None,
        };
        if let Some(reason) = tool_denied_reason {
            // HIGH-3: Always record RoleViolation SAE on the server's active_branch
            // so caller-supplied `branch` cannot evade SAE or pollute another branch.
            return reject_role_violation(rt, active_branch, active_role, tool_name, reason);
        }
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

    match tool_name {
        "arlog_get_state" => handle_get_state(args_val, active_branch, rt),
        "arlog_get_recent_events" => handle_get_recent_events(args_val, active_branch, rt),
        "arlog_append_event" => handle_append_event(
            args_val,
            default_actor,
            pinned_actor,
            default_model_id,
            role,
            active_branch,
            rt,
        ),
        "arlog_submit_audit_verdict" => handle_submit_audit_verdict(
            args_val,
            default_actor,
            pinned_actor,
            default_model_id,
            role,
            active_branch,
            rt,
        ),
        "arlog_run_proof" => handle_run_proof(args_val, active_branch, rt),
        "arlog_run_proof_suite" => handle_run_proof_suite(args_val, active_branch, rt),
        "arlog_request_human" => handle_request_human(
            args_val,
            default_actor,
            pinned_actor,
            default_model_id,
            role,
            active_branch,
            rt,
        ),
        "arlog_record_decision" => handle_record_decision(
            args_val,
            default_actor,
            pinned_actor,
            default_model_id,
            role,
            active_branch,
            rt,
        ),
        "arlog_verify_chain" => handle_verify_chain(args_val, active_branch, rt),
        "arlog_get_branch_state" => handle_get_branch_state(args_val, active_branch, rt),
        "arlog_get_audit_digest" => handle_get_audit_digest(args_val, active_branch, rt),
        "arlog_get_proof_detail" => handle_get_proof_detail(args_val, active_branch, rt),
        _ => ToolDispatchOutcome::ProtocolError(ProtocolError::new(
            None,
            ERR_INVALID_PARAMS,
            format!("unknown tool `{tool_name}`"),
        )),
    }
}

fn check_pinned_identity(
    role: Option<AgentRole>,
    pinned_actor: Option<&str>,
    pinned_model_id: Option<&str>,
    req_actor: Option<&str>,
    req_model_id: Option<&str>,
    active_branch: &str,
    rt: &WorkspaceRuntime,
) -> Option<ToolDispatchOutcome> {
    let active_role = role?;
    if let (Some(pinned), Some(requested)) = (pinned_actor, req_actor)
        && requested != pinned
    {
        return Some(reject_role_violation(
            rt,
            active_branch,
            active_role,
            "actor_override",
            "roled MCP server forbids overriding startup --default-actor",
        ));
    }
    if let (Some(pinned), Some(requested)) = (pinned_model_id, req_model_id)
        && requested != pinned
    {
        return Some(reject_role_violation(
            rt,
            active_branch,
            active_role,
            "model_id_override",
            "roled MCP server forbids overriding startup --model-id",
        ));
    }
    None
}

fn reject_role_violation(
    rt: &WorkspaceRuntime,
    branch: &str,
    role: AgentRole,
    action: &str,
    reason: &str,
) -> ToolDispatchOutcome {
    match rt
        .command
        .record_role_violation(branch, role, action, reason)
    {
        Ok(()) => ToolDispatchOutcome::ToolError(ArlogError::RoleUnauthorized {
            role,
            action: action.to_owned(),
        }),
        Err(err) => ToolDispatchOutcome::ToolError(err),
    }
}

fn check_append_event_role(
    role: AgentRole,
    detail: &EventDetail,
) -> Option<(&'static str, &'static str)> {
    match role {
        AgentRole::Orchestrator => match detail {
            EventDetail::FileDiff { .. } => Some((
                "append_event:file_diff",
                "orchestrator role cannot log file_diff mutations",
            )),
            EventDetail::StateUpdate {
                phase: Some(TaskPhase::Implemented),
                ..
            } => Some((
                "append_event:state_update:IMPLEMENTED",
                "orchestrator role cannot transition tasks to IMPLEMENTED",
            )),
            EventDetail::StateUpdate {
                audit_verdict: Some(_),
                ..
            }
            | EventDetail::StateUpdate {
                phase: Some(TaskPhase::Audited),
                ..
            } => Some((
                "append_event:state_update:AUDITED",
                "orchestrator role cannot submit audit verdicts",
            )),
            _ => None,
        },
        AgentRole::Architect => match detail {
            EventDetail::FileDiff { .. } => Some((
                "append_event:file_diff",
                "architect role cannot log file_diff mutations",
            )),
            EventDetail::StateUpdate {
                phase: Some(TaskPhase::Implemented | TaskPhase::Audited),
                ..
            } => Some((
                "append_event:state_update:phase",
                "architect role cannot transition tasks to IMPLEMENTED or AUDITED",
            )),
            EventDetail::StateUpdate {
                audit_verdict: Some(_),
                ..
            } => Some((
                "append_event:state_update:audit_verdict",
                "architect role cannot submit audit verdicts",
            )),
            EventDetail::StateUpdate {
                status: TaskStatus::Completed | TaskStatus::Cancelled,
                ..
            } => Some((
                "append_event:state_update:terminal",
                "architect role cannot mark tasks COMPLETED or CANCELLED",
            )),
            _ => None,
        },
        AgentRole::Implementer => match detail {
            EventDetail::StateUpdate {
                phase: Some(TaskPhase::SpecLocked | TaskPhase::Audited),
                ..
            } => Some((
                "append_event:state_update:phase",
                "implementer role cannot transition tasks to SPEC_LOCKED or AUDITED",
            )),
            EventDetail::StateUpdate {
                audit_verdict: Some(_),
                ..
            } => Some((
                "append_event:state_update:audit_verdict",
                "implementer role cannot submit audit verdicts",
            )),
            EventDetail::StateUpdate {
                status: TaskStatus::Completed | TaskStatus::Cancelled,
                ..
            } => Some((
                "append_event:state_update:terminal",
                "implementer role cannot mark tasks COMPLETED or CANCELLED",
            )),
            EventDetail::StateUpdate {
                claim: Some(TaskClaimAction::Reclaim { .. }),
                ..
            } => Some((
                "append_event:state_update:reclaim",
                "implementer role cannot forcibly reclaim another actor's task claim",
            )),
            _ => None,
        },
        AgentRole::Auditor => match detail {
            EventDetail::StateUpdate {
                task: _,
                status: TaskStatus::InProgress,
                evidence: None,
                note: None,
                artifacts,
                spec_path: None,
                context_files,
                depends_on,
                claim: None,
                task_class: None,
                step_contract: None,
                phase,
                audit_verdict: Some(verdict),
                spec_approval_seq: None,
            } if artifacts.is_empty()
                && context_files.is_empty()
                && depends_on.is_empty()
                && matches!(
                    (verdict.outcome, phase),
                    (AuditVerdictOutcome::Pass, Some(TaskPhase::Audited))
                        | (AuditVerdictOutcome::NeedsRemediation, None)
                ) =>
            {
                None
            }
            _ => Some((
                "append_event:auditor_restricted",
                "auditor role may only submit verdict-only IN_PROGRESS state_update events (PASS+AUDITED or NEEDS_REMEDIATION with no note/pointers/claims)",
            )),
        },
    }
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

    match rt.query.get_recent_events(branch, limit, args.since_seq) {
        Ok(events) => encode_json_result(
            &json!({
                "branch": branch,
                "count": events.len(),
                "events": events,
            }),
            "serialize recent events",
        ),
        Err(err) => ToolDispatchOutcome::ToolError(err),
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_append_event(
    raw: &Value,
    default_actor: &str,
    pinned_actor: Option<&str>,
    default_model_id: Option<&str>,
    role: Option<AgentRole>,
    active_branch: &str,
    rt: &WorkspaceRuntime,
) -> ToolDispatchOutcome {
    let args: AppendEventArgs = match parse_args(raw) {
        Ok(a) => a,
        Err(out) => return out,
    };
    if let Some(err_out) = check_pinned_identity(
        role,
        pinned_actor,
        default_model_id,
        args.actor.as_deref(),
        args.model_id.as_deref(),
        active_branch,
        rt,
    ) {
        return err_out;
    }
    // HIGH-1: Enforce unconditional event-type role denials BEFORE deserializing `payload`,
    // so malformed payloads on forbidden event types still emit RoleViolation SAE.
    if let Some(active_role) = role {
        let forbidden_kind = match (active_role, args.event_type) {
            (AgentRole::Auditor, AppendEventKind::Rationale) => Some((
                "append_event:rationale",
                "auditor role is restricted to verdict-only state_update events",
            )),
            (AgentRole::Auditor, AppendEventKind::ToolCall) => Some((
                "append_event:tool_call",
                "auditor role is restricted to verdict-only state_update events",
            )),
            (AgentRole::Auditor, AppendEventKind::FileDiff) => Some((
                "append_event:file_diff",
                "auditor role is restricted to verdict-only state_update events",
            )),
            (AgentRole::Orchestrator | AgentRole::Architect, AppendEventKind::FileDiff) => Some((
                "append_event:file_diff",
                "only implementer role may log file_diff mutations",
            )),
            _ => None,
        };
        if let Some((action, reason)) = forbidden_kind {
            return reject_role_violation(rt, active_branch, active_role, action, reason);
        }
    }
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
            let audit_verdict = p.audit_verdict.take().map(|mut v| AuditVerdict {
                outcome: v.outcome,
                summary: std::mem::take(&mut v.summary),
            });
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
                task_class: p.task_class,
                step_contract: p.step_contract,
                phase: p.phase,
                audit_verdict,
                spec_approval_seq: p.spec_approval_seq,
            }
        }
    };

    if let Some(active_role) = role
        && let Some((action, reason)) = check_append_event_role(active_role, &detail)
    {
        return reject_role_violation(rt, active_branch, active_role, action, reason);
    }

    match rt.command.append_event_with_context(
        branch,
        actor,
        model_id,
        role,
        AuthorityTier::AgentRecorded,
        detail,
    ) {
        Ok(event) => encode_json_result(&event, "serialize appended event"),
        Err(err) => ToolDispatchOutcome::ToolError(err),
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_submit_audit_verdict(
    raw: &Value,
    default_actor: &str,
    pinned_actor: Option<&str>,
    default_model_id: Option<&str>,
    role: Option<AgentRole>,
    active_branch: &str,
    rt: &WorkspaceRuntime,
) -> ToolDispatchOutcome {
    let mut args: SubmitAuditVerdictArgs = match parse_args(raw) {
        Ok(a) => a,
        Err(out) => return out,
    };
    if let Some(err_out) = check_pinned_identity(
        role,
        pinned_actor,
        default_model_id,
        args.actor.as_deref(),
        args.model_id.as_deref(),
        active_branch,
        rt,
    ) {
        return err_out;
    }
    let branch = args.branch.as_deref().unwrap_or(active_branch);
    let actor = args.actor.as_deref().unwrap_or(default_actor);
    let model_id = args.model_id.as_deref().or(default_model_id);
    let phase = (args.outcome == AuditVerdictOutcome::Pass).then_some(TaskPhase::Audited);

    let detail = EventDetail::StateUpdate {
        task: std::mem::take(&mut args.task),
        status: TaskStatus::InProgress,
        evidence: None,
        note: None,
        artifacts: Vec::new(),
        spec_path: None,
        context_files: Vec::new(),
        depends_on: Vec::new(),
        claim: None,
        task_class: None,
        step_contract: None,
        phase,
        audit_verdict: Some(AuditVerdict {
            outcome: args.outcome,
            summary: std::mem::take(&mut args.summary),
        }),
        spec_approval_seq: None,
    };

    match rt.command.append_event_with_context(
        branch,
        actor,
        model_id,
        role,
        AuthorityTier::AgentRecorded,
        detail,
    ) {
        Ok(event) => encode_json_result(&event, "serialize audit verdict event"),
        Err(err) => ToolDispatchOutcome::ToolError(err),
    }
}

fn handle_run_proof(
    raw: &Value,
    active_branch: &str,
    rt: &WorkspaceRuntime,
) -> ToolDispatchOutcome {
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
        Ok(event) => encode_json_result(&event, "serialize proof event"),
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
            encode_json_result(
                &json!({
                    "branch": branch,
                    "task": args.task,
                    "suite": args.suite,
                    "passed": result.passed,
                    "completed_steps": result.events.len(),
                    "total_steps": result.total_steps,
                    "failed_step": result.failed_step,
                    "proof_seqs": proof_seqs,
                    "events": result.events,
                }),
                "serialize proof suite result",
            )
        }
        Err(err) => ToolDispatchOutcome::ToolError(err),
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_request_human(
    raw: &Value,
    default_actor: &str,
    pinned_actor: Option<&str>,
    default_model_id: Option<&str>,
    role: Option<AgentRole>,
    active_branch: &str,
    rt: &WorkspaceRuntime,
) -> ToolDispatchOutcome {
    let mut args: RequestHumanArgs = match parse_args(raw) {
        Ok(a) => a,
        Err(out) => return out,
    };
    if let Some(err_out) = check_pinned_identity(
        role,
        pinned_actor,
        default_model_id,
        args.actor.as_deref(),
        args.model_id.as_deref(),
        active_branch,
        rt,
    ) {
        return err_out;
    }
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
        .request_human_with_context(branch, actor, model_id, role, input)
    {
        Ok(event) => encode_json_result(&event, "serialize human request event"),
        Err(err) => ToolDispatchOutcome::ToolError(err),
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_record_decision(
    raw: &Value,
    default_actor: &str,
    pinned_actor: Option<&str>,
    default_model_id: Option<&str>,
    role: Option<AgentRole>,
    active_branch: &str,
    rt: &WorkspaceRuntime,
) -> ToolDispatchOutcome {
    let mut args: RecordDecisionArgs = match parse_args(raw) {
        Ok(a) => a,
        Err(out) => return out,
    };
    if let Some(err_out) = check_pinned_identity(
        role,
        pinned_actor,
        default_model_id,
        args.actor.as_deref(),
        args.model_id.as_deref(),
        active_branch,
        rt,
    ) {
        return err_out;
    }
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
        autonomous_grant_tasks: None,
        orchestration_mode: None,
    };

    match rt
        .command
        .record_human_decision_with_context(branch, actor, model_id, role, input)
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

    match rt.query.verify_chain(branch) {
        Ok(verified_events) => encode_json_result(
            &json!({
                "branch": branch,
                "verified": true,
                "verified_events": verified_events,
            }),
            "serialize verify chain result",
        ),
        Err(err) => ToolDispatchOutcome::ToolError(err),
    }
}

fn handle_get_branch_state(
    raw: &Value,
    active_branch: &mut String,
    rt: &WorkspaceRuntime,
) -> ToolDispatchOutcome {
    let args: GetBranchStateArgs = match parse_args(raw) {
        Ok(a) => a,
        Err(out) => return out,
    };
    let target_branch = args.branch.as_deref().unwrap_or(active_branch.as_str());

    let state = match rt.query.get_state(target_branch) {
        Ok(s) => s,
        Err(err) => return ToolDispatchOutcome::ToolError(err),
    };
    let branches = match rt.query.list_branches() {
        Ok(b) => b,
        Err(err) => return ToolDispatchOutcome::ToolError(err),
    };

    if args.switch {
        *active_branch = target_branch.to_owned();
    }

    encode_json_result(
        &json!({
            "active_branch": active_branch.as_str(),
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
    let req = AuditDigestRequest {
        task: args.task,
        since_seq: args.since_seq,
        max_chars: args.max_chars.unwrap_or(DEFAULT_AUDIT_DIGEST_MAX_CHARS),
    };
    match rt.query.get_audit_digest(branch, &req) {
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

pub fn tool_definitions(read_only: bool, role: Option<AgentRole>) -> Value {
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
            "description": "Read recent ledger events on the target branch bounded by limit and optional monotonic since_seq cursor.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "branch": { "type": "string" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 1000, "default": 20 },
                    "since_seq": { "type": "integer", "minimum": 0 }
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

    let submit_audit_verdict_tool = json!({
        "name": "arlog_submit_audit_verdict",
        "description": "Dedicated verdict-only audit submission for independent reviewers (`PASS` advances IMPLEMENTED -> AUDITED; `NEEDS_REMEDIATION` rolls back to SPEC_LOCKED and triggers the circuit breaker at max_audit_rounds). Enforces distinct-actor separation from task implementers.",
        "inputSchema": {
            "type": "object",
            "additionalProperties": false,
            "required": ["task", "outcome", "summary"],
            "properties": {
                "branch": { "type": "string" },
                "actor": { "type": "string" },
                "model_id": { "type": "string" },
                "task": { "type": "string" },
                "outcome": { "type": "string", "enum": ["PASS", "NEEDS_REMEDIATION"] },
                "summary": { "type": "string" }
            }
        }
    });

    if !read_only && role == Some(AgentRole::Auditor) {
        tools.push(submit_audit_verdict_tool);
    } else if !read_only {
        tools.extend([
            json!({
                "name": "arlog_append_event",
                "description": "Append a Tier-1 non-privileged ledger event (rationale, tool_call, file_diff with `path` or `paths` array, or state_update). state_update accepts optional `artifacts`, pointers (`spec_path`, `context_files`, `depends_on`), single-writer `claim`, and governance fields (`task_class`, `step_contract`, `phase`: SPEC_LOCKED/IMPLEMENTED/AUDITED, `audit_verdict`, `spec_approval_seq`). Marking COMPLETED requires OS-verified proof (`proof`/`proof_set`) or Tier-2 waiver (plus AUDITED PASS under Step Contract).",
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
        if role.is_none() {
            tools.push(submit_audit_verdict_tool);
        }
    }

    json!({ "tools": tools })
}
