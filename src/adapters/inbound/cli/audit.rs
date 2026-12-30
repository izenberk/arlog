use std::fmt::Write as _;
use std::io::{self, Write};

use crate::adapters::outbound::projector::sanitize::{sanitize_multiline, sanitize_single_line};
use crate::adapters::outbound::{Ed25519SignatureVerifier, TextProjector};
use crate::core::domain::{
    AuthorityTier, CompletionEvidence, DEFAULT_AUDIT_DIGEST_MAX_CHARS,
    DEFAULT_PROOF_DETAIL_MAX_BYTES, EventDetail, GitStateBinding, MAX_PROOF_OUTPUT_BYTES,
    ProofStage, TaskClaimAction, format_truncation_diagnostics, validate_branch_name,
};
use crate::core::ports::QueryPort;
use crate::core::services::{
    AuditContext, AuditDigest, AuditDigestRequest, AuditExtraContext, EventInspection, EventKind,
    ProofDetail, ProofDetailRequest, RiskSeverity,
};
use crate::error::ArlogError;

use super::args::{AuditArgs, AuditFailOnArg, AuditFormatArg, ProofDetailArgs, ShowArgs};
use super::workspace::WorkspaceRuntime;
use super::{EXIT_ERROR, EXIT_INTEGRITY, EXIT_OK};

const MAX_TEXT_FIELD_BYTES: usize = 4_096;

impl From<AuditFailOnArg> for RiskSeverity {
    fn from(value: AuditFailOnArg) -> Self {
        match value {
            AuditFailOnArg::Critical => Self::Critical,
            AuditFailOnArg::High => Self::High,
            AuditFailOnArg::Medium => Self::Medium,
            AuditFailOnArg::Low => Self::Low,
        }
    }
}

pub(crate) fn audit_exit_code(
    integrity_ok: bool,
    highest_severity: Option<RiskSeverity>,
    fail_on: Option<RiskSeverity>,
) -> u8 {
    if !integrity_ok {
        return EXIT_INTEGRITY;
    }
    if let (Some(highest), Some(threshold)) = (highest_severity, fail_on)
        && highest <= threshold
    {
        return EXIT_ERROR;
    }
    EXIT_OK
}

pub(crate) fn handle_audit<WOut: Write>(
    args: AuditArgs,
    rt: &WorkspaceRuntime,
    branch_override: Option<&str>,
    stdout: &mut WOut,
) -> Result<u8, ArlogError> {
    let branch = rt.resolve_branch(branch_override)?;
    validate_branch_name(&branch)?;
    let req = AuditDigestRequest {
        task: args.task,
        since_seq: args.since_seq,
        max_chars: args.max_chars.unwrap_or(DEFAULT_AUDIT_DIGEST_MAX_CHARS),
    };
    req.validate()?;
    let registry = rt.store.load_machine_registry()?;
    let output = if rt.store.pinned_session().is_some() {
        let extra = AuditExtraContext::default();
        let ctx = AuditContext::new(&Ed25519SignatureVerifier)
            .with_registry(registry.as_ref())
            .with_extra(&extra);
        rt.query.get_audit_digest(&branch, &ctx, &req)?
    } else {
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
        let ctx = AuditContext::new(&Ed25519SignatureVerifier)
            .with_registry(registry.as_ref())
            .with_local_env(local_env.as_ref())
            .with_required_suite(rt.required_completion_suite())
            .with_extra(&extra);
        rt.query.get_audit_digest(&branch, &ctx, &req)?
    };

    let is_json = args.json || matches!(args.format, Some(AuditFormatArg::Json));
    let rendered = if is_json {
        let mut s = output.serialized_json;
        s.push('\n');
        s
    } else {
        render_audit_text(&output.digest)
    };

    let exit_code = audit_exit_code(
        output.digest.integrity_ok,
        output.highest_severity,
        args.fail_on.map(RiskSeverity::from),
    );

    write_stdout_with_exit(stdout, rendered.as_bytes(), exit_code, "write audit stdout")
}

pub(crate) fn handle_show<WOut: Write>(
    args: ShowArgs,
    rt: &WorkspaceRuntime,
    branch_override: Option<&str>,
    stdout: &mut WOut,
) -> Result<u8, ArlogError> {
    let branch = rt.resolve_branch(branch_override)?;
    let require_proof_slice_flags = args.offset.is_some() || args.max_bytes.is_some() || args.raw;
    let offset = args.offset.unwrap_or(0);
    let max_bytes = args.max_bytes.unwrap_or(DEFAULT_PROOF_DETAIL_MAX_BYTES);

    let inspection = rt.query.get_event_inspection(
        &branch,
        args.seq,
        offset,
        max_bytes,
        require_proof_slice_flags,
    )?;

    if args.raw {
        let Some(detail) = inspection.proof_detail.as_ref() else {
            return Err(ArlogError::InvalidInput {
                field: "seq",
                reason: "`--raw` is only valid for proof events",
            });
        };
        return write_stdout_with_exit(
            stdout,
            detail.content.as_bytes(),
            EXIT_OK,
            "write show raw stdout",
        );
    }

    let rendered = if args.json {
        let mut s = serde_json::to_string_pretty(&inspection).map_err(|source| {
            ArlogError::Serialization {
                context: "serialize event inspection JSON",
                source,
            }
        })?;
        s.push('\n');
        s
    } else {
        render_event_inspection_text(&inspection, &rt.projector)
    };

    write_stdout_with_exit(stdout, rendered.as_bytes(), EXIT_OK, "write show stdout")
}

pub(crate) fn handle_proof_detail<WOut: Write>(
    args: ProofDetailArgs,
    rt: &WorkspaceRuntime,
    branch_override: Option<&str>,
    stdout: &mut WOut,
) -> Result<u8, ArlogError> {
    let branch = rt.resolve_branch(branch_override)?;
    let req = ProofDetailRequest {
        seq: args.seq,
        offset: args.offset,
        max_bytes: args.max_bytes.unwrap_or(DEFAULT_PROOF_DETAIL_MAX_BYTES),
    };
    let detail = rt.query.get_proof_detail(&branch, &req)?;

    if args.raw {
        return write_stdout_with_exit(
            stdout,
            detail.content.as_bytes(),
            EXIT_OK,
            "write proof-detail raw stdout",
        );
    }

    let rendered = if args.json {
        let mut s =
            serde_json::to_string_pretty(&detail).map_err(|source| ArlogError::Serialization {
                context: "serialize proof detail JSON",
                source,
            })?;
        s.push('\n');
        s
    } else {
        render_proof_detail_text(&detail)
    };

    write_stdout_with_exit(
        stdout,
        rendered.as_bytes(),
        EXIT_OK,
        "write proof-detail stdout",
    )
}

fn write_stdout_with_exit<WOut: Write>(
    stdout: &mut WOut,
    bytes: &[u8],
    exit_code: u8,
    context: &'static str,
) -> Result<u8, ArlogError> {
    match stdout.write_all(bytes).and_then(|()| stdout.flush()) {
        Ok(()) => Ok(exit_code),
        Err(err) if err.kind() == io::ErrorKind::BrokenPipe => Ok(exit_code),
        Err(source) => Err(ArlogError::Io { context, source }),
    }
}

fn clean_inline(raw: &str) -> String {
    sanitize_single_line(raw, MAX_TEXT_FIELD_BYTES)
}

fn clean_block(raw: &str) -> String {
    sanitize_multiline(raw, MAX_PROOF_OUTPUT_BYTES)
}

fn render_audit_text(digest: &AuditDigest) -> String {
    let mut out = String::with_capacity(1024);
    let _ = writeln!(out, "=== arlog Audit Digest ===");
    let _ = writeln!(out, "Session:   {}", clean_inline(&digest.session));
    if let Some(parent) = &digest.parent_session {
        let _ = writeln!(out, "Parent:    {}", clean_inline(parent));
    }
    let _ = writeln!(
        out,
        "Branch:    {} (last_seq: #{}, events: {}/{})",
        clean_inline(&digest.branch),
        digest.last_seq,
        digest.scoped_events,
        digest.total_events
    );
    let integrity_label = if digest.integrity_ok { "OK" } else { "FAILED" };
    let chain_label = if digest.chain_verified {
        "verified"
    } else {
        "failed"
    };
    let halted_label = if digest.halted { "yes" } else { "no" };
    let _ = writeln!(
        out,
        "Integrity: {integrity_label} (chain: {chain_label}, halted: {halted_label})"
    );
    if let Some(reason) = &digest.halt_reason {
        let _ = writeln!(out, "Halt:      {}", clean_inline(reason));
    }
    if let Some(err) = &digest.chain_error {
        let _ = writeln!(out, "Chain Err: {}", clean_inline(err));
    }

    let _ = writeln!(out, "\n[Risk Flags] ({})", digest.risk_flags.len());
    if digest.risk_flags.is_empty() {
        let _ = writeln!(out, "  (none)");
    } else {
        for flag in &digest.risk_flags {
            let mut scope = String::new();
            if let Some(seq) = flag.seq {
                let _ = write!(scope, " seq=#{seq}");
            }
            if let Some(task) = &flag.task {
                let _ = write!(scope, " task={}", clean_inline(task));
            }
            if flag.detail.is_empty() {
                let _ = writeln!(
                    out,
                    "  [{}] {}{scope}",
                    flag.severity.as_str(),
                    flag.code.as_str()
                );
            } else {
                let _ = writeln!(
                    out,
                    "  [{}] {}{scope}: {}",
                    flag.severity.as_str(),
                    flag.code.as_str(),
                    clean_inline(&flag.detail)
                );
            }
        }
    }

    let _ = writeln!(out, "\n[Tasks] ({})", digest.tasks.len());
    if digest.tasks.is_empty() {
        let _ = writeln!(out, "  (none)");
    } else {
        for task in &digest.tasks {
            let mut meta = format!("proofs={} failed={}", task.proofs, task.failed_proofs);
            if let Some(seq) = task.latest_proof_seq {
                let stage = task
                    .latest_proof_stage
                    .map(|s| match s {
                        ProofStage::Red => "RED",
                        ProofStage::Green => "GREEN",
                    })
                    .unwrap_or("?");
                let _ = write!(meta, " latest_proof=#{seq}({stage})");
            }
            if let Some(ev) = task.evidence {
                let _ = write!(meta, " evidence={ev}");
            }
            let _ = writeln!(
                out,
                "  - {} [{}] ({meta}, files={})",
                clean_inline(&task.name),
                task.status,
                task.modified_files_count
            );
        }
    }

    let _ = writeln!(out, "\n[Recent Events] ({})", digest.recent_events.len());
    if digest.recent_events.is_empty() {
        let _ = writeln!(out, "  (none)");
    } else {
        for ev in &digest.recent_events {
            let task_suffix = ev
                .task
                .as_deref()
                .map(|t| format!(" task={}", clean_inline(t)))
                .unwrap_or_default();
            let _ = writeln!(
                out,
                "  #{} [{}] {}{task_suffix}: {}",
                ev.seq,
                ev.event_type.as_str(),
                clean_inline(&ev.actor),
                clean_inline(&ev.summary)
            );
        }
    }

    if digest.truncated
        || digest.omitted_flags > 0
        || digest.omitted_tasks > 0
        || digest.omitted_events > 0
    {
        let _ = writeln!(
            out,
            "\n[Truncation] truncated={} omitted_flags={} omitted_tasks={} omitted_events={}",
            digest.truncated, digest.omitted_flags, digest.omitted_tasks, digest.omitted_events
        );
    }

    out
}

fn render_event_inspection_text(inspection: &EventInspection, projector: &TextProjector) -> String {
    let ev = &inspection.event;
    let mut out = String::with_capacity(1024);
    let _ = writeln!(out, "=== arlog Event #{} ===", ev.seq);
    let _ = writeln!(
        out,
        "Type:      {}",
        EventKind::of_detail(&ev.detail).as_str()
    );
    let _ = writeln!(out, "Session:   {}", clean_inline(&ev.session));
    let _ = writeln!(out, "Branch:    {}", clean_inline(&ev.branch));
    let _ = writeln!(out, "Timestamp: {}", projector.format_timestamp(&ev.ts));
    let _ = writeln!(out, "ID:        {}", clean_inline(&ev.id));
    let _ = writeln!(out, "Actor:     {}", clean_inline(&ev.actor));
    if let Some(model_id) = &ev.model_id {
        let _ = writeln!(out, "Model:     {}", clean_inline(model_id));
    }
    if let Some(machine_id) = &ev.machine_id {
        let _ = writeln!(out, "Machine:   {}", clean_inline(machine_id));
    }
    if let Some(att) = &ev.attestation {
        let _ = writeln!(
            out,
            "Signed:    {} (key_id: {})",
            clean_inline(&att.alg),
            clean_inline(&att.key_id)
        );
    }
    let _ = writeln!(out, "Prev Hash: {}", clean_inline(&ev.prev_hash));
    let _ = writeln!(out, "Hash:      {}", clean_inline(&ev.hash));
    let _ = writeln!(out);

    if let Some(detail) = &inspection.proof_detail {
        append_proof_detail_body(&mut out, detail);
        return out;
    }

    match &ev.detail {
        EventDetail::Intent { goal, cleared } => {
            let _ = writeln!(out, "[Intent]");
            if *cleared {
                let _ = writeln!(out, "  Cleared: true");
            } else {
                let _ = writeln!(out, "  Goal:    {}", clean_inline(goal));
            }
        }
        EventDetail::Rationale {
            task,
            decision,
            reason,
        } => {
            let _ = writeln!(out, "[Rationale]");
            if let Some(t) = task {
                let _ = writeln!(out, "  Task:     {}", clean_inline(t));
            }
            let _ = writeln!(out, "  Decision: {}", clean_inline(decision));
            let _ = writeln!(out, "  Reason:   {}", clean_inline(reason));
        }
        EventDetail::ToolCall {
            tool,
            target,
            cmd,
            exit_code,
            summary,
            err,
        } => {
            let _ = writeln!(out, "[ToolCall]");
            let _ = writeln!(out, "  Tool:      {}", clean_inline(tool));
            if let Some(t) = target {
                let _ = writeln!(out, "  Target:    {}", clean_inline(t));
            }
            if let Some(c) = cmd {
                let _ = writeln!(out, "  Command:   {}", clean_inline(c));
            }
            if let Some(code) = exit_code {
                let _ = writeln!(out, "  Exit Code: {code}");
            }
            let _ = writeln!(out, "  Summary:   {}", clean_inline(summary));
            if let Some(e) = err {
                let _ = writeln!(out, "  Error:     {}", clean_inline(e));
            }
        }
        EventDetail::FileDiff {
            task,
            path,
            paths,
            added,
            removed,
            summary,
        } => {
            let _ = writeln!(out, "[FileDiff]");
            if let Some(t) = task {
                let _ = writeln!(out, "  Task:    {}", clean_inline(t));
            }
            if paths.is_empty() {
                let _ = writeln!(out, "  Path:    {}", clean_inline(path));
            } else {
                let joined: Vec<String> = paths.iter().map(|p| clean_inline(p)).collect();
                let _ = writeln!(out, "  Paths:   {}", joined.join(", "));
            }
            let _ = writeln!(out, "  Delta:   +{added} / -{removed}");
            let _ = writeln!(out, "  Summary: {}", clean_inline(summary));
        }
        EventDetail::Proof { .. } => {
            // Handled above via `inspection.proof_detail`.
        }
        EventDetail::StateUpdate {
            task,
            status,
            evidence,
            note,
            artifacts,
            spec_path,
            context_files,
            depends_on,
            claim,
        } => {
            let _ = writeln!(out, "[StateUpdate]");
            let _ = writeln!(out, "  Task:          {}", clean_inline(task));
            let _ = writeln!(out, "  Status:        {status:?}");
            if let Some(ev_src) = evidence {
                match ev_src {
                    CompletionEvidence::Proof { seq } => {
                        let _ = writeln!(out, "  Evidence:      proof #{seq}");
                    }
                    CompletionEvidence::ProofSet { seqs } => {
                        let rendered: Vec<String> = seqs.iter().map(|s| format!("#{s}")).collect();
                        let _ =
                            writeln!(out, "  Evidence:      proof_set [{}]", rendered.join(", "));
                    }
                    CompletionEvidence::HumanWaiver { decision_seq } => {
                        let _ = writeln!(out, "  Evidence:      human_waiver #{decision_seq}");
                    }
                }
            }
            if let Some(n) = note {
                let _ = writeln!(out, "  Note:          {}", clean_inline(n));
            }
            if let Some(sp) = spec_path {
                let _ = writeln!(out, "  Spec Path:     {}", clean_inline(sp));
            }
            if !context_files.is_empty() {
                let items: Vec<String> = context_files.iter().map(|s| clean_inline(s)).collect();
                let _ = writeln!(out, "  Context Files: {}", items.join(", "));
            }
            if !depends_on.is_empty() {
                let items: Vec<String> = depends_on.iter().map(|s| clean_inline(s)).collect();
                let _ = writeln!(out, "  Depends On:    {}", items.join(", "));
            }
            if !artifacts.is_empty() {
                let items: Vec<String> = artifacts.iter().map(|s| clean_inline(s)).collect();
                let _ = writeln!(out, "  Artifacts:     {}", items.join(", "));
            }
            if let Some(c) = claim {
                match c {
                    TaskClaimAction::Claim => {
                        let _ = writeln!(out, "  Claim:         claim");
                    }
                    TaskClaimAction::Release => {
                        let _ = writeln!(out, "  Claim:         release");
                    }
                    TaskClaimAction::Reclaim { reason } => {
                        let _ =
                            writeln!(out, "  Claim:         reclaim ({})", clean_inline(reason));
                    }
                }
            }
        }
        EventDetail::HumanRequest {
            request_id,
            task,
            intent,
            question,
            options,
            blocking,
        } => {
            let _ = writeln!(out, "[HumanRequest]");
            let _ = writeln!(out, "  Request ID: {}", clean_inline(request_id));
            let _ = writeln!(out, "  Task:       {}", clean_inline(task));
            let _ = writeln!(out, "  Intent:     {intent:?}");
            let _ = writeln!(out, "  Blocking:   {blocking}");
            let _ = writeln!(out, "  Question:   {}", clean_inline(question));
            if !options.is_empty() {
                let items: Vec<String> = options.iter().map(|s| clean_inline(s)).collect();
                let _ = writeln!(out, "  Options:    {}", items.join(" | "));
            }
        }
        EventDetail::HumanDecision {
            request_id,
            task,
            decision,
            rationale,
            authority_tier,
            session_id,
            supersedes_seq,
            is_proof_waiver,
            waiver_kind,
        } => {
            let tier = match authority_tier {
                AuthorityTier::AgentRecorded => "AGENT_RECORDED",
                AuthorityTier::HumanCli => "HUMAN_CLI",
            };
            let _ = writeln!(out, "[HumanDecision]");
            let _ = writeln!(out, "  Authority:    {tier}");
            let _ = writeln!(out, "  Session:      {}", clean_inline(session_id));
            if let Some(rid) = request_id {
                let _ = writeln!(out, "  Request ID:   {}", clean_inline(rid));
            }
            if let Some(t) = task {
                let _ = writeln!(out, "  Task:         {}", clean_inline(t));
            }
            let _ = writeln!(out, "  Decision:     {}", clean_inline(decision));
            let _ = writeln!(out, "  Rationale:    {}", clean_inline(rationale));
            let _ = writeln!(out, "  Proof Waiver: {is_proof_waiver}");
            if let Some(kind) = waiver_kind {
                let _ = writeln!(out, "  Waiver Kind:  {}", kind.as_str());
            }
            if let Some(sup) = supersedes_seq {
                let _ = writeln!(out, "  Supersedes:   #{sup}");
            }
        }
        EventDetail::SecurityAudit {
            violation_type,
            attempted_action,
            reason,
            suppressed_count,
        } => {
            let _ = writeln!(out, "[SecurityAudit]");
            let _ = writeln!(out, "  Violation:  {violation_type:?}");
            let _ = writeln!(out, "  Action:     {}", clean_inline(attempted_action));
            let _ = writeln!(out, "  Reason:     {}", clean_inline(reason));
            if let Some(sup) = suppressed_count {
                let _ = writeln!(out, "  Suppressed: {sup}");
            }
        }
    }

    out
}

fn render_proof_detail_text(detail: &ProofDetail) -> String {
    let mut out = String::with_capacity(1024);
    let _ = writeln!(
        out,
        "=== arlog Proof Detail #{} (branch: {}) ===",
        detail.seq,
        clean_inline(&detail.branch)
    );
    append_proof_detail_body(&mut out, detail);
    out
}

fn append_proof_detail_body(out: &mut String, detail: &ProofDetail) {
    let stage = match detail.stage {
        ProofStage::Red => "RED",
        ProofStage::Green => "GREEN",
    };
    let _ = writeln!(out, "[Proof]");
    let _ = writeln!(out, "  Task:           {}", clean_inline(&detail.task));
    let _ = writeln!(out, "  Command:        {}", clean_inline(&detail.cmd));
    let _ = writeln!(
        out,
        "  Result:         {stage} (exit_code={}, verified_by_os={})",
        detail.exit_code, detail.verified_by_os
    );
    if let Some(ms) = detail.duration_ms {
        let _ = writeln!(out, "  Duration:       {ms}ms");
    }
    if let Some(machine) = &detail.machine_id {
        let _ = writeln!(out, "  Machine:        {}", clean_inline(machine));
    }
    if let Some(env_fp) = &detail.env_fingerprint {
        let _ = writeln!(
            out,
            "  Environment:    {}",
            clean_inline(&env_fp.display_token())
        );
    }
    if let Some(scrubbed) = detail.env_scrubbed {
        let _ = writeln!(out, "  Env Scrubbed:   {scrubbed}");
    }
    if !detail.env_passed_keys.is_empty() {
        let keys: Vec<String> = detail
            .env_passed_keys
            .iter()
            .map(|k| clean_inline(k))
            .collect();
        let _ = writeln!(out, "  Env Passed ({}): {}", keys.len(), keys.join(", "));
    }
    if let Some(git) = &detail.git_state {
        match git {
            GitStateBinding::NotAGitRepo => {
                let _ = writeln!(out, "  Git State:      not_a_git_repo");
            }
            GitStateBinding::Git {
                head_sha,
                is_dirty,
                working_tree_digest,
                untracked_policy,
                digest_truncated,
                mutated_during_proof,
                truncation_reasons,
                truncated_paths,
            } => {
                let head = head_sha.as_deref().unwrap_or("(none)");
                let dirty = if *is_dirty { "dirty" } else { "clean" };
                let clean_digest = clean_inline(working_tree_digest);
                let mut prefix_end = clean_digest.len().min(12);
                while prefix_end > 0 && !clean_digest.is_char_boundary(prefix_end) {
                    prefix_end -= 1;
                }
                let short_digest = clean_digest.get(..prefix_end).unwrap_or("");
                let mut extras = format!(
                    ", digest={short_digest}, untracked={}",
                    untracked_policy.as_str()
                );
                if *digest_truncated {
                    extras.push_str(", digest_truncated=true");
                }
                if *mutated_during_proof {
                    extras.push_str(", mutated_during_proof=true");
                }
                let _ = writeln!(
                    out,
                    "  Git State:      head={}, tree={dirty}{extras}",
                    clean_inline(head)
                );
                if *digest_truncated {
                    let diag = format_truncation_diagnostics(truncation_reasons, truncated_paths);
                    if !diag.is_empty() {
                        let _ = writeln!(out, "  Truncated:      {}", clean_inline(&diag));
                    }
                }
            }
        }
    }
    if let Some(hint) = &detail.hint {
        let _ = writeln!(out, "  Hint:           {}", clean_inline(hint));
    }
    let orig_str = detail
        .original_output_bytes
        .map(|b| format!("{b} B"))
        .unwrap_or_else(|| "unknown".to_owned());
    let _ = writeln!(
        out,
        "  Capture:        captured={} B, original={orig_str}, truncated_at_capture={}",
        detail.captured_bytes, detail.truncated_at_capture
    );
    if let Some(b3) = &detail.output_blake3 {
        let _ = writeln!(out, "  Output BLAKE3:  {}", clean_inline(b3));
    }
    let _ = writeln!(
        out,
        "  Slice:          offset={}, returned={} B, has_more={}, next_offset={}",
        detail.offset, detail.returned_bytes, detail.has_more, detail.next_offset
    );

    let _ = writeln!(out, "\n[Output]");
    if detail.content.is_empty() {
        let _ = writeln!(out, "(empty)");
    } else {
        let sanitized = clean_block(&detail.content);
        out.push_str(&sanitized);
        if !sanitized.ends_with('\n') {
            out.push('\n');
        }
    }
}
