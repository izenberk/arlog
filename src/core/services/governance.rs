use crate::core::domain::{
    AuditVerdictOutcome, AuthorityTier, CIRCUIT_BREAKER_GATE_PREFIX, CompletionEvidence,
    EventDetail, GitStateBinding, GovernancePolicy, MAX_ID_BYTES, OrchestrationMode, ProofStage,
    SessionState, TaskClass, TaskPhase, TaskStatus,
};
use crate::error::ArlogError;

pub enum GovernanceFailure {
    Direct(ArlogError),
    SecurityAudit {
        action: &'static str,
        reason: String,
        err: ArlogError,
    },
}

pub fn requires_full_step_contract(
    mode: OrchestrationMode,
    task_class: TaskClass,
    step_contract_enabled: bool,
) -> bool {
    match mode {
        OrchestrationMode::HumanManual => step_contract_enabled,
        OrchestrationMode::MasterSupervised | OrchestrationMode::MasterAutonomous => {
            task_class == TaskClass::Feature || step_contract_enabled
        }
    }
}

/// Builds a deterministic, valid `request_id` (`<= 128` bytes, no control chars) for
/// automatic circuit-breaker `ESCALATE` human gates.
pub fn circuit_breaker_request_id(task: &str, trigger_seq: u64) -> String {
    let suffix = format!("-s{trigger_seq}");
    let max_task_bytes = MAX_ID_BYTES
        .saturating_sub(CIRCUIT_BREAKER_GATE_PREFIX.len())
        .saturating_sub(suffix.len());
    let mut end = task.len().min(max_task_bytes);
    while end > 0 && !task.is_char_boundary(end) {
        end -= 1;
    }
    let slug = task.get(..end).unwrap_or("");
    format!("{CIRCUIT_BREAKER_GATE_PREFIX}{slug}{suffix}")
}

/// Pure Step Contract & governance enforcement under `LOCK_EX` before persisting a `StateUpdate`.
pub fn enforce_step_contract(
    state: &SessionState,
    policy: GovernancePolicy,
    actor: &str,
    caller_tier: AuthorityTier,
    detail: &EventDetail,
    current_workspace_state: Option<&GitStateBinding>,
) -> Result<(), GovernanceFailure> {
    let EventDetail::StateUpdate {
        task,
        status,
        evidence,
        spec_path,
        task_class,
        step_contract,
        phase,
        audit_verdict,
        spec_approval_seq,
        ..
    } = detail
    else {
        return Ok(());
    };

    let existing = state.tasks.get(task);

    // 1. Anti-downgrade guard: Tier-1 cannot downgrade an existing governed Feature task to Chore
    //    or disable Step Contract in orchestrated modes.
    if policy.mode != OrchestrationMode::HumanManual && caller_tier != AuthorityTier::HumanCli {
        if existing.is_some_and(|r| r.task_class == TaskClass::Feature)
            && *task_class == Some(TaskClass::Chore)
        {
            return Err(step_audit(
                "step_contract:downgrade",
                task,
                "Tier-1 caller cannot downgrade an existing feature task to chore in orchestrated mode",
            ));
        }
        let target_is_feature = task_class
            .unwrap_or_else(|| existing.map_or(TaskClass::Feature, |r| r.task_class))
            == TaskClass::Feature;
        if *step_contract == Some(false)
            && (target_is_feature || existing.is_some_and(|r| r.step_contract_enabled))
        {
            return Err(step_audit(
                "step_contract:disable",
                task,
                "Tier-1 caller cannot disable Step Contract on a governed task in orchestrated mode",
            ));
        }
    }

    let effective_class =
        task_class.unwrap_or_else(|| existing.map_or(TaskClass::Feature, |r| r.task_class));
    let effective_opt_in =
        step_contract.unwrap_or_else(|| existing.is_some_and(|r| r.step_contract_enabled));
    let full_contract = requires_full_step_contract(policy.mode, effective_class, effective_opt_in);

    // 1b. Autonomous grant enforcement for lightweight `chore` tasks in `master_autonomous`:
    //     Fail closed on the first Tier-1 non-CANCELLED StateUpdate if no grant or budget exhausted.
    if policy.mode == OrchestrationMode::MasterAutonomous
        && caller_tier != AuthorityTier::HumanCli
        && effective_class == TaskClass::Chore
        && !full_contract
        && *status != TaskStatus::Cancelled
    {
        verify_autonomous_grant(state, policy, task)?;
    }

    // 2. SPEC_LOCKED transition validation.
    if *phase == Some(TaskPhase::SpecLocked) {
        if existing
            .is_some_and(|r| matches!(r.status, TaskStatus::Completed | TaskStatus::Cancelled))
        {
            return Err(step_audit(
                "step_contract:spec_locked",
                task,
                "cannot reopen a terminal (COMPLETED/CANCELLED) task via SPEC_LOCKED",
            ));
        }
        let effective_spec = spec_path
            .as_deref()
            .or_else(|| existing.and_then(|r| r.spec_path.as_deref()));
        if effective_spec.is_none() {
            return Err(step_audit(
                "step_contract:spec_locked",
                task,
                "SPEC_LOCKED requires a valid `spec_path` pointer on the task",
            ));
        }
        if full_contract && caller_tier != AuthorityTier::HumanCli {
            match policy.mode {
                OrchestrationMode::HumanManual => {}
                OrchestrationMode::MasterSupervised => {
                    verify_tier2_spec_approval(state, task, *spec_approval_seq)?;
                }
                OrchestrationMode::MasterAutonomous => {
                    verify_autonomous_grant(state, policy, task)?;
                }
            }
        }
    }

    // 3. IMPLEMENTED transition validation.
    if *phase == Some(TaskPhase::Implemented) {
        if *status != TaskStatus::InProgress {
            return Err(step_audit(
                "step_contract:implemented",
                task,
                "IMPLEMENTED transition requires status IN_PROGRESS",
            ));
        }
        if full_contract
            && !matches!(
                existing.and_then(|r| r.phase),
                Some(TaskPhase::SpecLocked | TaskPhase::Implemented)
            )
        {
            return Err(step_audit(
                "step_contract:implemented",
                task,
                "IMPLEMENTED requires task to be in SPEC_LOCKED or IMPLEMENTED phase on a Step-Contract task",
            ));
        }
        let rec = existing.ok_or_else(|| {
            step_audit(
                "step_contract:implemented",
                task,
                "IMPLEMENTED requires an OS-verified Proof(GREEN) for the task",
            )
        })?;
        if rec.audit_round_in_window >= policy.max_audit_rounds {
            return Err(step_audit(
                "step_contract:circuit_breaker",
                task,
                "remediation round window is exhausted under current max_audit_rounds; Tier-2 human approval required",
            ));
        }
        let Some(proof_seq) = rec.latest_proof_seq else {
            return Err(step_audit(
                "step_contract:implemented",
                task,
                "IMPLEMENTED requires an OS-verified Proof(GREEN) for the task",
            ));
        };
        if !rec.latest_proof_verified || rec.latest_proof_stage != Some(ProofStage::Green) {
            return Err(step_audit(
                "step_contract:implemented",
                task,
                "latest proof for task must be OS-verified GREEN before IMPLEMENTED",
            ));
        }
        if rec
            .last_remediation_seq
            .is_some_and(|rem_seq| proof_seq <= rem_seq)
        {
            return Err(step_audit(
                "step_contract:anti_replay",
                task,
                "IMPLEMENTED requires a fresh Proof(GREEN) recorded after the latest NEEDS_REMEDIATION rollback",
            ));
        }
        if let (Some(proof_git), Some(current_git)) =
            (rec.latest_proof_git.as_ref(), current_workspace_state)
        {
            verify_implemented_git_freshness(task, proof_seq, proof_git, current_git)?;
        }
    }

    // 4. Audit verdict (PASS / NEEDS_REMEDIATION) validation.
    if audit_verdict.is_some() {
        let rec = existing.ok_or_else(|| {
            step_audit(
                "step_contract:audit_verdict",
                task,
                "cannot submit audit verdict for an unknown task (must be in IMPLEMENTED phase)",
            )
        })?;
        if rec.phase != Some(TaskPhase::Implemented) {
            return Err(step_audit(
                "step_contract:audit_verdict",
                task,
                "audit verdict is only allowed when task is in IMPLEMENTED phase",
            ));
        }
        let Some(impl_proof_seq) = rec.implemented_proof_seq else {
            return Err(step_audit(
                "step_contract:audit_verdict",
                task,
                "task lacks an OS-verified Proof(GREEN) anchored at IMPLEMENTED",
            ));
        };
        if !rec.latest_proof_verified
            || rec.latest_proof_stage != Some(ProofStage::Green)
            || rec
                .last_remediation_seq
                .is_some_and(|rem_seq| impl_proof_seq <= rem_seq)
        {
            return Err(step_audit(
                "step_contract:audit_verdict",
                task,
                "IMPLEMENTED proof is stale or predates latest NEEDS_REMEDIATION rollback",
            ));
        }
        if rec.audit_round_in_window >= policy.max_audit_rounds {
            return Err(step_audit(
                "step_contract:circuit_breaker",
                task,
                "remediation round window is exhausted under current max_audit_rounds; Tier-2 human approval required",
            ));
        }
        if rec.implemented_actor.as_deref() == Some(actor)
            || rec.implementer_actors.iter().any(|a| a == actor)
        {
            let reason = format!(
                "actor `{actor}` previously implemented task `{task}` and cannot self-audit"
            );
            return Err(GovernanceFailure::SecurityAudit {
                action: "step_contract:self_audit",
                reason,
                err: ArlogError::SelfAuditForbidden {
                    task: task.clone(),
                    actor: actor.to_owned(),
                },
            });
        }
    }

    // 5. COMPLETED transition validation under Step Contract.
    if *status == TaskStatus::Completed
        && full_contract
        && !matches!(evidence, Some(CompletionEvidence::HumanWaiver { .. }))
    {
        let rec = existing.ok_or_else(|| {
            step_audit(
                "step_contract:completed",
                task,
                "Step Contract requires SPEC_LOCKED -> IMPLEMENTED -> AUDITED(PASS) before COMPLETED",
            )
        })?;
        if rec.phase != Some(TaskPhase::Audited) {
            return Err(step_audit(
                "step_contract:completed",
                task,
                "Step Contract requires phase AUDITED (PASS) before marking task COMPLETED",
            ));
        }
        let Some(verdict) = &rec.latest_audit_verdict else {
            return Err(step_audit(
                "step_contract:completed",
                task,
                "missing recorded AUDITED(PASS) verdict before COMPLETED",
            ));
        };
        let Some(impl_seq) = rec.implemented_seq else {
            return Err(step_audit(
                "step_contract:completed",
                task,
                "missing recorded IMPLEMENTED transition before COMPLETED",
            ));
        };
        let Some(audited_proof_seq) = rec.implemented_proof_seq else {
            return Err(step_audit(
                "step_contract:completed",
                task,
                "missing audited Proof(GREEN) anchored at IMPLEMENTED",
            ));
        };
        if verdict.outcome != AuditVerdictOutcome::Pass || verdict.seq < impl_seq {
            return Err(step_audit(
                "step_contract:completed",
                task,
                "latest audit verdict must be PASS recorded after IMPLEMENTED",
            ));
        }
        if let Some(ev) = evidence {
            let rem_seq = rec.last_remediation_seq.unwrap_or(0);
            let evidence_valid = match ev {
                CompletionEvidence::Proof { seq } => {
                    *seq > rem_seq && *seq <= verdict.seq && *seq == audited_proof_seq
                }
                CompletionEvidence::ProofSet { seqs } => {
                    let max_seq = seqs.iter().copied().max().unwrap_or(0);
                    seqs.iter().all(|&s| s > rem_seq && s <= verdict.seq)
                        && max_seq == audited_proof_seq
                }
                CompletionEvidence::HumanWaiver { .. } => true,
            };
            if !evidence_valid {
                return Err(step_audit(
                    "step_contract:anti_replay",
                    task,
                    "completion evidence must reference only the audited Proof(GREEN) recorded after remediation and at or before AUDITED(PASS)",
                ));
            }
        }
    }

    Ok(())
}

fn is_valid_spec_approval_decision(d: &crate::core::domain::RecordedDecision, task: &str) -> bool {
    if d.authority_tier != AuthorityTier::HumanCli
        || d.superseded_by.is_some()
        || d.is_proof_waiver
        || d.autonomous_grant_tasks.is_some()
        || d.orchestration_mode.is_some()
        || d.task.as_deref() != Some(task)
    {
        return false;
    }
    if d.request_id
        .as_deref()
        .is_some_and(|rid| rid.starts_with(CIRCUIT_BREAKER_GATE_PREFIX))
    {
        return false;
    }
    let Some(summary) = d.summary.as_deref() else {
        return false;
    };
    let upper = summary.trim().to_ascii_uppercase();
    if upper.is_empty() {
        return false;
    }
    const REJECTION_STEMS: &[&str] = &[
        "REJECT", "DENY", "DENIED", "CANCEL", "REVOK", "BLOCK", "UNHALT", "FAIL",
    ];
    !(upper == "NO"
        || upper.starts_with("NO:")
        || upper.starts_with("NO ")
        || REJECTION_STEMS.iter().any(|stem| upper.starts_with(stem)))
}

fn verify_tier2_spec_approval(
    state: &SessionState,
    task: &str,
    spec_approval_seq: Option<u64>,
) -> Result<(), GovernanceFailure> {
    if let Some(aseq) = spec_approval_seq {
        let valid = state
            .decisions
            .get(&aseq)
            .is_some_and(|d| is_valid_spec_approval_decision(d, task));
        if valid {
            return Ok(());
        }
        return Err(step_audit(
            "step_contract:spec_approval",
            task,
            "spec_approval_seq must reference an active non-waiver, non-rejection Tier-2 HumanCli approval targeting this task",
        ));
    }

    let approved = state
        .decisions
        .values()
        .any(|d| is_valid_spec_approval_decision(d, task));
    if approved {
        Ok(())
    } else {
        Err(step_audit(
            "step_contract:spec_approval",
            task,
            "master_supervised requires a Tier-2 human approval decision for this task before SPEC_LOCKED",
        ))
    }
}

fn verify_autonomous_grant(
    state: &SessionState,
    policy: GovernancePolicy,
    task: &str,
) -> Result<(), GovernanceFailure> {
    let Some(grant) = &state.autonomous_grant else {
        return Err(GovernanceFailure::SecurityAudit {
            action: "step_contract:autonomous_grant",
            reason: format!(
                "master_autonomous mode has no active Tier-2 run grant for task `{task}`"
            ),
            err: ArlogError::AutonomousGrantRequired {
                task: task.to_owned(),
            },
        });
    };
    let effective_cap = grant.max_tasks.min(policy.autonomous_max_tasks);
    let already_consumed = grant.consumed_tasks.iter().any(|t| t == task);
    if !already_consumed && grant.consumed_tasks.len() >= effective_cap as usize {
        let consumed = grant.consumed_tasks.len();
        return Err(GovernanceFailure::SecurityAudit {
            action: "step_contract:autonomous_budget",
            reason: format!(
                "autonomous run budget exhausted ({consumed}/{effective_cap} tasks) when attempting to lock `{task}`"
            ),
            err: ArlogError::AutonomousBudgetExhausted {
                max_tasks: effective_cap,
                consumed,
            },
        });
    }
    Ok(())
}

fn verify_implemented_git_freshness(
    task: &str,
    proof_seq: u64,
    proof_git: &GitStateBinding,
    current_git: &GitStateBinding,
) -> Result<(), GovernanceFailure> {
    match (proof_git, current_git) {
        (
            GitStateBinding::Git {
                mutated_during_proof: true,
                ..
            },
            _,
        ) => Err(GovernanceFailure::Direct(ArlogError::StaleProof {
            task: task.to_owned(),
            proof_seq,
            reason: "workspace mutated during proof execution; re-run proof cleanly before IMPLEMENTED"
                .to_owned(),
        })),
        (
            GitStateBinding::Git {
                digest_truncated: true,
                ..
            },
            _,
        ) => Err(GovernanceFailure::Direct(ArlogError::StaleProof {
            task: task.to_owned(),
            proof_seq,
            reason: "proof git working-tree digest hit resource cap; cannot verify freshness for IMPLEMENTED"
                .to_owned(),
        })),
        (
            GitStateBinding::Git {
                head_sha: p_head,
                working_tree_digest: p_digest,
                untracked_policy: p_policy,
                ..
            },
            GitStateBinding::Git {
                head_sha: c_head,
                working_tree_digest: c_digest,
                untracked_policy: c_policy,
                digest_truncated: c_truncated,
                ..
            },
        ) => {
            if *c_truncated {
                return Err(GovernanceFailure::Direct(ArlogError::StaleProof {
                    task: task.to_owned(),
                    proof_seq,
                    reason: "current workspace working-tree digest hit resource cap".to_owned(),
                }));
            }
            if p_policy != c_policy {
                return Err(GovernanceFailure::Direct(ArlogError::StaleProof {
                    task: task.to_owned(),
                    proof_seq,
                    reason: "git_untracked_policy changed since proof ran; re-run proof".to_owned(),
                }));
            }
            if p_head != c_head || p_digest != c_digest {
                return Err(GovernanceFailure::Direct(ArlogError::StaleProof {
                    task: task.to_owned(),
                    proof_seq,
                    reason: "workspace files or HEAD changed after Proof(GREEN); re-run proof before IMPLEMENTED"
                        .to_owned(),
                }));
            }
            Ok(())
        }
        (GitStateBinding::NotAGitRepo, _) => Ok(()),
        (GitStateBinding::Git { .. }, GitStateBinding::NotAGitRepo) => {
            Err(GovernanceFailure::Direct(ArlogError::StaleProof {
                task: task.to_owned(),
                proof_seq,
                reason: "proof was captured in a git repo, but workspace is no longer a git repo"
                    .to_owned(),
            }))
        }
    }
}

fn step_audit(action: &'static str, task: &str, reason: &str) -> GovernanceFailure {
    GovernanceFailure::SecurityAudit {
        action,
        reason: reason.to_owned(),
        err: ArlogError::StepContractViolation {
            task: task.to_owned(),
            reason: reason.to_owned(),
        },
    }
}
