use crate::core::domain::{
    AttestationStatus, AuthorityTier, CompletionEvidence, EnvFingerprint, Event, EventDetail,
    GitStateBinding, MAX_ACTIVE_CLAIMS_PER_BRANCH, MachineRegistry, ProofStage,
    RequiredCompletionSuite, SessionState, TaskClaimAction, TaskStatus,
    evaluate_required_suite_coverage, format_truncation_diagnostics,
};
use crate::core::ports::{Hasher, LedgerWriteTx, SignatureVerifier};
use crate::error::ArlogError;

use super::proof::validate_proof_git_freshness;

pub(super) enum ClaimPolicyFailure {
    Direct(ArlogError),
    SecurityAudit {
        action: &'static str,
        reason: String,
        err: ArlogError,
    },
}

fn find_other_active_claim<'a>(
    state: &'a SessionState,
    exclude_task: &str,
) -> Option<(&'a str, String)> {
    let mut active_count = 0usize;
    let mut first_other: Option<(&str, String)> = None;
    for (name, rec) in &state.tasks {
        if let Some(claim) = &rec.claim {
            active_count = active_count.saturating_add(1);
            if name != exclude_task && first_other.is_none() {
                first_other = Some((name.as_str(), claim.display_holder()));
            }
        }
    }
    if active_count >= MAX_ACTIVE_CLAIMS_PER_BRANCH {
        first_other
    } else {
        None
    }
}

pub(super) fn enforce_task_claim_policy(
    state: &SessionState,
    actor: &str,
    caller_machine_id: Option<&str>,
    caller_tier: AuthorityTier,
    detail: &EventDetail,
) -> Result<(), ClaimPolicyFailure> {
    match detail {
        EventDetail::StateUpdate {
            task,
            status,
            claim,
            ..
        } => {
            let existing = state.tasks.get(task);
            let existing_claim = existing.and_then(|r| r.claim.as_ref());

            match claim {
                Some(TaskClaimAction::Claim) => {
                    if matches!(status, TaskStatus::Completed | TaskStatus::Cancelled)
                        || existing.is_some_and(|r| {
                            matches!(r.status, TaskStatus::Completed | TaskStatus::Cancelled)
                        })
                    {
                        return Err(ClaimPolicyFailure::Direct(ArlogError::InvalidInput {
                            field: "claim",
                            reason: "cannot claim a terminal (COMPLETED/CANCELLED) task",
                        }));
                    }
                    if let Some(holder) = existing_claim
                        && !holder.is_held_by(actor, caller_machine_id)
                    {
                        let holder_label = holder.display_holder();
                        return Err(ClaimPolicyFailure::SecurityAudit {
                            action: "claim_task",
                            reason: format!(
                                "actor `{actor}` attempted to claim task `{task}` already held by `{holder_label}`"
                            ),
                            err: ArlogError::TaskClaimConflict {
                                task: task.clone(),
                                holder: holder_label,
                                attempted_actor: actor.to_owned(),
                            },
                        });
                    }
                    if let Some((active_task, active_holder)) = find_other_active_claim(state, task)
                    {
                        return Err(ClaimPolicyFailure::SecurityAudit {
                            action: "claim_task",
                            reason: format!(
                                "actor `{actor}` attempted concurrent claim on `{task}` while `{active_task}` is claimed by `{active_holder}`"
                            ),
                            err: ArlogError::ActiveClaimLimitExceeded {
                                active_task: active_task.to_owned(),
                                active_holder,
                                attempted_task: task.clone(),
                            },
                        });
                    }
                    Ok(())
                }
                Some(TaskClaimAction::Release) => {
                    if let Some(holder) = existing_claim
                        && !holder.is_held_by(actor, caller_machine_id)
                        && caller_tier != AuthorityTier::HumanCli
                    {
                        let holder_label = holder.display_holder();
                        return Err(ClaimPolicyFailure::SecurityAudit {
                            action: "release_task_claim",
                            reason: format!(
                                "actor `{actor}` attempted to release claim on `{task}` held by `{holder_label}`"
                            ),
                            err: ArlogError::UnauthorizedTaskMutation {
                                task: task.clone(),
                                holder: holder_label,
                                attempted_actor: actor.to_owned(),
                            },
                        });
                    }
                    Ok(())
                }
                Some(TaskClaimAction::Reclaim { .. }) => {
                    if matches!(status, TaskStatus::Completed | TaskStatus::Cancelled)
                        || existing.is_some_and(|r| {
                            matches!(r.status, TaskStatus::Completed | TaskStatus::Cancelled)
                        })
                    {
                        return Err(ClaimPolicyFailure::Direct(ArlogError::InvalidInput {
                            field: "claim",
                            reason: "cannot reclaim a terminal (COMPLETED/CANCELLED) task",
                        }));
                    }
                    if let Some((active_task, active_holder)) = find_other_active_claim(state, task)
                    {
                        return Err(ClaimPolicyFailure::SecurityAudit {
                            action: "reclaim_task",
                            reason: format!(
                                "actor `{actor}` attempted to reclaim `{task}` while another task `{active_task}` is actively claimed by `{active_holder}`"
                            ),
                            err: ArlogError::ActiveClaimLimitExceeded {
                                active_task: active_task.to_owned(),
                                active_holder,
                                attempted_task: task.clone(),
                            },
                        });
                    }
                    Ok(())
                }
                None => {
                    if let Some(holder) = existing_claim
                        && !holder.is_held_by(actor, caller_machine_id)
                        && caller_tier != AuthorityTier::HumanCli
                    {
                        let holder_label = holder.display_holder();
                        return Err(ClaimPolicyFailure::SecurityAudit {
                            action: "append_event:state_update",
                            reason: format!(
                                "actor `{actor}` attempted state_update on claimed task `{task}` held by `{holder_label}`"
                            ),
                            err: ArlogError::UnauthorizedTaskMutation {
                                task: task.clone(),
                                holder: holder_label,
                                attempted_actor: actor.to_owned(),
                            },
                        });
                    }
                    Ok(())
                }
            }
        }
        EventDetail::FileDiff {
            task: Some(task), ..
        } => {
            if let Some(holder) = state.tasks.get(task).and_then(|r| r.claim.as_ref())
                && !holder.is_held_by(actor, caller_machine_id)
                && caller_tier != AuthorityTier::HumanCli
            {
                let holder_label = holder.display_holder();
                return Err(ClaimPolicyFailure::SecurityAudit {
                    action: "append_event:file_diff",
                    reason: format!(
                        "actor `{actor}` attempted file_diff on claimed task `{task}` held by `{holder_label}`"
                    ),
                    err: ArlogError::UnauthorizedTaskMutation {
                        task: task.clone(),
                        holder: holder_label,
                        attempted_actor: actor.to_owned(),
                    },
                });
            }
            Ok(())
        }
        EventDetail::Rationale {
            task: Some(task), ..
        } => {
            if let Some(holder) = state.tasks.get(task).and_then(|r| r.claim.as_ref())
                && !holder.is_held_by(actor, caller_machine_id)
                && caller_tier != AuthorityTier::HumanCli
            {
                let holder_label = holder.display_holder();
                return Err(ClaimPolicyFailure::SecurityAudit {
                    action: "append_event:rationale",
                    reason: format!(
                        "actor `{actor}` attempted rationale on claimed task `{task}` held by `{holder_label}`"
                    ),
                    err: ArlogError::UnauthorizedTaskMutation {
                        task: task.clone(),
                        holder: holder_label,
                        attempted_actor: actor.to_owned(),
                    },
                });
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

pub(super) fn ensure_no_blocking_gate(state: &SessionState, task: &str) -> Result<(), ArlogError> {
    if let Some(gate) = state
        .pending_gates
        .values()
        .find(|g| g.blocking && g.task == task)
    {
        return Err(ArlogError::TaskBlockedByHumanGate {
            task: task.to_owned(),
            request_id: gate.request_id.clone(),
        });
    }
    Ok(())
}

pub(super) fn ensure_no_branch_blocking_gate(state: &SessionState) -> Result<(), ArlogError> {
    if let Some(gate) = state.pending_gates.values().find(|g| g.blocking) {
        return Err(ArlogError::TaskBlockedByHumanGate {
            task: gate.task.clone(),
            request_id: gate.request_id.clone(),
        });
    }
    Ok(())
}

pub(super) struct CompletionCheckContext<'a, H, SV> {
    pub(super) current_workspace_state: Option<&'a GitStateBinding>,
    pub(super) current_env: Option<&'a EnvFingerprint>,
    pub(super) local_machine_id: Option<&'a str>,
    pub(super) require_local_env_proof: bool,
    pub(super) require_git_binding: bool,
    pub(super) allow_cross_task_proof_reuse: bool,
    pub(super) hasher: &'a H,
    pub(super) sig_verifier: &'a SV,
    pub(super) registry: Option<&'a MachineRegistry>,
    pub(super) required_completion_suite: Option<&'a RequiredCompletionSuite>,
}

fn validate_cross_task_clean_git_requirement(
    task: &str,
    proof_seq: u64,
    proof_git_state: Option<&GitStateBinding>,
    current_workspace_state: Option<&GitStateBinding>,
) -> Result<(), ArlogError> {
    match proof_git_state {
        Some(GitStateBinding::Git {
            head_sha: Some(_),
            is_dirty: false,
            digest_truncated: false,
            mutated_during_proof: false,
            ..
        }) => {}
        Some(GitStateBinding::Git {
            digest_truncated: true,
            truncation_reasons,
            truncated_paths,
            ..
        }) => {
            let diag = format_truncation_diagnostics(truncation_reasons, truncated_paths);
            let reason = if diag.is_empty() {
                "cross-task proof reuse requires a non-truncated clean Git working tree".to_owned()
            } else {
                format!(
                    "cross-task proof reuse rejected because proof digest was truncated ({diag})"
                )
            };
            return Err(ArlogError::StaleProof {
                task: task.to_owned(),
                proof_seq,
                reason,
            });
        }
        _ => {
            return Err(ArlogError::StaleProof {
                task: task.to_owned(),
                proof_seq,
                reason:
                    "cross-task proof reuse requires a committed Git HEAD with a clean working tree"
                        .to_owned(),
            });
        }
    }
    match current_workspace_state {
        Some(GitStateBinding::Git {
            head_sha: Some(_),
            is_dirty: false,
            digest_truncated: false,
            mutated_during_proof: false,
            ..
        }) => Ok(()),
        Some(GitStateBinding::Git {
            digest_truncated: true,
            truncation_reasons,
            truncated_paths,
            ..
        }) => {
            let diag = format_truncation_diagnostics(truncation_reasons, truncated_paths);
            let reason = if diag.is_empty() {
                "cross-task proof reuse requires a non-truncated clean local Git working tree"
                    .to_owned()
            } else {
                format!(
                    "cross-task proof reuse rejected because local digest is truncated ({diag})"
                )
            };
            Err(ArlogError::StaleProof {
                task: task.to_owned(),
                proof_seq,
                reason,
            })
        }
        _ => Err(ArlogError::StaleProof {
            task: task.to_owned(),
            proof_seq,
            reason:
                "cross-task proof reuse requires a clean local Git working tree on the matching commit"
                    .to_owned(),
        }),
    }
}

fn validate_remote_clean_git_requirement(
    task: &str,
    proof_seq: u64,
    proof_git_state: Option<&GitStateBinding>,
    current_workspace_state: Option<&GitStateBinding>,
) -> Result<(), ArlogError> {
    match proof_git_state {
        Some(GitStateBinding::Git {
            head_sha: Some(_),
            is_dirty: false,
            digest_truncated: false,
            mutated_during_proof: false,
            ..
        }) => {}
        _ => {
            return Err(ArlogError::StaleProof {
                task: task.to_owned(),
                proof_seq,
                reason: "remote proof requires a committed Git HEAD with a clean working tree"
                    .to_owned(),
            });
        }
    }
    match current_workspace_state {
        Some(GitStateBinding::Git {
            head_sha: Some(_),
            is_dirty: false,
            digest_truncated: false,
            mutated_during_proof: false,
            ..
        }) => Ok(()),
        _ => Err(ArlogError::StaleProof {
            task: task.to_owned(),
            proof_seq,
            reason: "local workspace must have a clean Git working tree on the matching commit to accept a remote proof"
                .to_owned(),
        }),
    }
}

fn verify_cited_event_integrity_and_attestation<H: Hasher, SV: SignatureVerifier>(
    branch: &str,
    seq: u64,
    referenced: &Event,
    ctx: &CompletionCheckContext<'_, H, SV>,
) -> Result<(), ArlogError> {
    referenced.validate_envelope()?;
    if !ctx.hasher.verify_event_hash(referenced)? {
        let expected = ctx.hasher.compute_event_hash(referenced)?;
        return Err(ArlogError::HashChainMismatch {
            branch: branch.to_owned(),
            seq,
            expected,
            found: referenced.hash.clone(),
        });
    }

    // Fail closed on forged, untrusted, revoked, or unattested completion evidence
    // whenever the workspace is enrolled or the event carries machine/attestation metadata.
    if referenced.machine_id.is_some() || referenced.attestation.is_some() {
        let Some(reg) = ctx.registry else {
            return Err(ArlogError::SignatureVerificationFailed {
                seq: Some(seq),
                machine_id: referenced.machine_id.clone().unwrap_or_default(),
                reason:
                    "workspace has no .arlog/machines.json registry to verify event attestation"
                        .to_owned(),
            });
        };
        match ctx.sig_verifier.verify_event_attestation(referenced, reg)? {
            AttestationStatus::Verified { .. } => Ok(()),
            AttestationStatus::Invalid { machine_id, reason } => {
                Err(ArlogError::SignatureVerificationFailed {
                    seq: Some(seq),
                    machine_id,
                    reason,
                })
            }
            AttestationStatus::UntrustedMachine { machine_id } => {
                Err(ArlogError::SignatureVerificationFailed {
                    seq: Some(seq),
                    machine_id,
                    reason: "evidence signed by unenrolled or untrusted machine".to_owned(),
                })
            }
            AttestationStatus::RevokedMachine { machine_id } => {
                Err(ArlogError::SignatureVerificationFailed {
                    seq: Some(seq),
                    machine_id,
                    reason: "evidence signed by revoked machine".to_owned(),
                })
            }
            AttestationStatus::UnsignedLegacy => Err(ArlogError::SignatureVerificationFailed {
                seq: Some(seq),
                machine_id: referenced.machine_id.clone().unwrap_or_default(),
                reason: "evidence event lacks cryptographic attestation".to_owned(),
            }),
        }
    } else if ctx.registry.is_some() {
        Err(ArlogError::SignatureVerificationFailed {
            seq: Some(seq),
            machine_id: String::new(),
            reason: "enrolled workspace requires Ed25519-attested evidence for task completion"
                .to_owned(),
        })
    } else {
        Ok(())
    }
}

fn validate_single_green_proof<Tx: LedgerWriteTx, H: Hasher, SV: SignatureVerifier>(
    tx: &mut Tx,
    state: &SessionState,
    task: &str,
    seq: u64,
    ctx: &CompletionCheckContext<'_, H, SV>,
) -> Result<(Option<String>, bool), ArlogError> {
    let referenced = tx
        .read_event(seq)?
        .ok_or_else(|| ArlogError::InvalidCompletionEvidence {
            task: task.to_owned(),
            reason: "referenced proof event not found on branch timeline",
        })?;
    verify_cited_event_integrity_and_attestation(tx.branch(), seq, &referenced, ctx)?;

    let EventDetail::Proof {
        task: proof_task,
        exit_code,
        stage,
        verified_by_os,
        git_state,
        env_fingerprint,
        cmd_blake3,
        ..
    } = &referenced.detail
    else {
        return Err(ArlogError::InvalidCompletionEvidence {
            task: task.to_owned(),
            reason: "completion evidence must reference a Proof event",
        });
    };

    if !*verified_by_os {
        return Err(ArlogError::InvalidCompletionEvidence {
            task: task.to_owned(),
            reason: "proof event was not verified by OS",
        });
    }
    if *exit_code != 0 || *stage != ProofStage::Green {
        return Err(ArlogError::InvalidCompletionEvidence {
            task: task.to_owned(),
            reason: "proof event must be a passing GREEN proof with exit_code 0",
        });
    }
    let is_cross_task = proof_task != task;
    if is_cross_task {
        if !ctx.allow_cross_task_proof_reuse {
            return Err(ArlogError::InvalidCompletionEvidence {
                task: task.to_owned(),
                reason: "proof event task does not match StateUpdate task",
            });
        }
        if let Some(src_fail_seq) = state
            .tasks
            .get(proof_task.as_str())
            .and_then(|record| record.last_failed_proof_seq)
            && seq <= src_fail_seq
        {
            return Err(ArlogError::InvalidCompletionEvidence {
                task: task.to_owned(),
                reason: "cross-task proof predates a failed proof on its source task",
            });
        }
        validate_cross_task_clean_git_requirement(
            task,
            seq,
            git_state.as_ref(),
            ctx.current_workspace_state,
        )?;
    }

    // Remote attested proofs require a clean Git working tree on a matching committed HEAD.
    let is_remote = referenced
        .machine_id
        .as_deref()
        .is_some_and(|proof_mid| ctx.local_machine_id != Some(proof_mid));
    if is_remote {
        validate_remote_clean_git_requirement(
            task,
            seq,
            git_state.as_ref(),
            ctx.current_workspace_state,
        )?;
    }

    validate_proof_git_freshness(
        task,
        seq,
        git_state.as_ref(),
        ctx.current_workspace_state,
        ctx.require_git_binding,
    )?;

    // Opt-in local policy: require proof environment fingerprint to match local host/toolchain.
    if ctx.require_local_env_proof {
        let Some(local_env) = ctx.current_env else {
            return Err(ArlogError::StaleProof {
                task: task.to_owned(),
                proof_seq: seq,
                reason:
                    "local environment fingerprint unavailable while require_local_env_proof is enabled"
                        .to_owned(),
            });
        };
        let Some(proof_env) = env_fingerprint else {
            return Err(ArlogError::StaleProof {
                task: task.to_owned(),
                proof_seq: seq,
                reason:
                    "proof lacks environment fingerprint while require_local_env_proof is enabled"
                        .to_owned(),
            });
        };
        if proof_env != local_env {
            return Err(ArlogError::StaleProof {
                task: task.to_owned(),
                proof_seq: seq,
                reason: format!(
                    "proof environment `{}` differs from local environment `{}` (require_local_env_proof is enabled)",
                    proof_env.display_token(),
                    local_env.display_token()
                ),
            });
        }
    }

    Ok((cmd_blake3.clone(), is_cross_task))
}

pub(super) fn validate_completion_evidence<Tx: LedgerWriteTx, H: Hasher, SV: SignatureVerifier>(
    tx: &mut Tx,
    state: &SessionState,
    task: &str,
    evidence: &CompletionEvidence,
    ctx: &CompletionCheckContext<'_, H, SV>,
) -> Result<(), ArlogError> {
    evidence.validate_bounds(task)?;
    match evidence {
        CompletionEvidence::Proof { seq } => {
            let (cmd_hash, is_cross_task) =
                validate_single_green_proof(tx, state, task, *seq, ctx)?;
            let task_record = state.tasks.get(task);
            if let Some(fail_seq) = task_record.and_then(|record| record.last_failed_proof_seq)
                && *seq <= fail_seq
            {
                return Err(ArlogError::InvalidCompletionEvidence {
                    task: task.to_owned(),
                    reason: "proof predates a failed proof for this task",
                });
            }
            if !is_cross_task {
                let is_latest =
                    task_record.and_then(|record| record.latest_proof_seq) == Some(*seq);
                if !is_latest {
                    return Err(ArlogError::InvalidCompletionEvidence {
                        task: task.to_owned(),
                        reason: "proof is stale or superseded by a newer proof for this task",
                    });
                }
            }
            if let Some(suite) = ctx.required_completion_suite {
                let missing =
                    evaluate_required_suite_coverage(suite, &[cmd_hash.as_deref()], ctx.hasher);
                if !missing.is_empty() {
                    return Err(ArlogError::RequiredSuiteIncomplete {
                        task: task.to_owned(),
                        required_suite: suite.name.clone(),
                        missing_steps: missing,
                    });
                }
            }
            Ok(())
        }
        CompletionEvidence::ProofSet { seqs } => {
            let task_record = state.tasks.get(task);
            let last_failed_seq = task_record.and_then(|record| record.last_failed_proof_seq);
            let mut cmd_hashes: Vec<Option<String>> = Vec::with_capacity(seqs.len());
            let mut max_same_task_seq: Option<u64> = None;
            for &seq in seqs {
                if let Some(fail_seq) = last_failed_seq
                    && seq <= fail_seq
                {
                    return Err(ArlogError::InvalidCompletionEvidence {
                        task: task.to_owned(),
                        reason: "proof in proof_set predates a failed proof for this task",
                    });
                }
                let (cmd_hash, is_cross_task) =
                    validate_single_green_proof(tx, state, task, seq, ctx)?;
                if !is_cross_task {
                    max_same_task_seq = Some(max_same_task_seq.map_or(seq, |prev| prev.max(seq)));
                }
                cmd_hashes.push(cmd_hash);
            }
            if let Some(max_same) = max_same_task_seq {
                let is_latest =
                    task_record.and_then(|record| record.latest_proof_seq) == Some(max_same);
                if !is_latest {
                    return Err(ArlogError::InvalidCompletionEvidence {
                        task: task.to_owned(),
                        reason: "proof_set must include the latest proof for this task",
                    });
                }
            }
            if let Some(suite) = ctx.required_completion_suite {
                let hash_refs: Vec<Option<&str>> =
                    cmd_hashes.iter().map(Option::as_deref).collect();
                let missing = evaluate_required_suite_coverage(suite, &hash_refs, ctx.hasher);
                if !missing.is_empty() {
                    return Err(ArlogError::RequiredSuiteIncomplete {
                        task: task.to_owned(),
                        required_suite: suite.name.clone(),
                        missing_steps: missing,
                    });
                }
            }
            Ok(())
        }
        CompletionEvidence::HumanWaiver { decision_seq } => {
            let recorded = state.decisions.get(decision_seq).ok_or_else(|| {
                ArlogError::InvalidCompletionEvidence {
                    task: task.to_owned(),
                    reason: "referenced human waiver decision not found",
                }
            })?;
            if recorded.authority_tier != AuthorityTier::HumanCli || !recorded.is_proof_waiver {
                return Err(ArlogError::InvalidCompletionEvidence {
                    task: task.to_owned(),
                    reason: "referenced decision is not a Tier 2 HumanCli proof waiver",
                });
            }
            if recorded.task.as_deref() != Some(task) {
                return Err(ArlogError::InvalidCompletionEvidence {
                    task: task.to_owned(),
                    reason: "human waiver task does not match StateUpdate task",
                });
            }
            if recorded.superseded_by.is_some() {
                return Err(ArlogError::InvalidCompletionEvidence {
                    task: task.to_owned(),
                    reason: "human waiver decision has been superseded/revoked",
                });
            }

            let referenced = tx.read_event(*decision_seq)?.ok_or_else(|| {
                ArlogError::InvalidCompletionEvidence {
                    task: task.to_owned(),
                    reason: "referenced human waiver event not found in ledger",
                }
            })?;
            verify_cited_event_integrity_and_attestation(
                tx.branch(),
                *decision_seq,
                &referenced,
                ctx,
            )?;
            match &referenced.detail {
                EventDetail::HumanDecision {
                    authority_tier: AuthorityTier::HumanCli,
                    is_proof_waiver: true,
                    task: Some(dec_task),
                    ..
                } if dec_task == task => Ok(()),
                _ => Err(ArlogError::InvalidCompletionEvidence {
                    task: task.to_owned(),
                    reason: "ledger event does not match a Tier 2 HumanCli proof waiver",
                }),
            }
        }
    }
}
