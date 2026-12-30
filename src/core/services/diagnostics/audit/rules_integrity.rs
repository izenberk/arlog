use std::collections::{BTreeMap, BTreeSet};

use crate::core::domain::{
    AttestationStatus, AuthorityTier, CompletionEvidence, EnvFingerprint, Event, EventDetail,
    GitStateBinding, MachineRegistry, PolicySealStatus, ProofStage, RequiredCompletionSuite,
    SessionState, TaskStatus, evaluate_required_suite_coverage, format_truncation_diagnostics,
    output_indicates_zero_tests, truncate_utf8_summary,
};
use crate::core::ports::{Hasher, SignatureVerifier};
use crate::core::services::diagnostics::event_task_name;

use super::{AuditRiskFlag, MAX_FLAG_DETAIL_BYTES, RiskFlagCode, RiskSeverity, record_grouped};

struct GroupedAttestationFailure {
    latest_seq: u64,
    count: usize,
    base_detail: String,
    task: Option<String>,
}

pub(super) fn collect_attestation_flags<V: SignatureVerifier>(
    all_events: &[Event],
    registry: Option<&MachineRegistry>,
    sig_verifier: &V,
    flags: &mut Vec<AuditRiskFlag>,
) {
    // Group by (failure_kind, machine_id) so hundreds of bad/revoked events cannot flood
    // AuditDigest or evict High-severity flags during budget trimming.
    let mut grouped: BTreeMap<(&'static str, String), GroupedAttestationFailure> = BTreeMap::new();

    for ev in all_events {
        if ev.attestation.is_none() && ev.machine_id.is_none() {
            continue;
        }
        let task = event_task_name(&ev.detail).map(str::to_owned);
        let record_failure =
            |grouped: &mut BTreeMap<(&'static str, String), GroupedAttestationFailure>,
             kind: &'static str,
             mid: String,
             detail: String,
             seq: u64,
             task: Option<String>| {
                let entry =
                    grouped
                        .entry((kind, mid))
                        .or_insert_with(|| GroupedAttestationFailure {
                            latest_seq: seq,
                            count: 0,
                            base_detail: detail,
                            task: task.clone(),
                        });
                entry.count = entry.count.saturating_add(1);
                if seq >= entry.latest_seq {
                    entry.latest_seq = seq;
                    entry.task = task;
                }
            };

        if ev.attestation.is_none() {
            let mid = ev.machine_id.clone().unwrap_or_default();
            let detail = format!("signature stripped from machine `{mid}` event");
            record_failure(&mut grouped, "stripped", mid, detail, ev.seq, task);
            continue;
        }
        let Some(reg) = registry else {
            let mid = ev.machine_id.clone().unwrap_or_default();
            record_failure(
                &mut grouped,
                "no_registry",
                mid,
                "attested event present but workspace has no .arlog/machines.json registry"
                    .to_owned(),
                ev.seq,
                task,
            );
            continue;
        };
        let status = match sig_verifier.verify_event_attestation(ev, reg) {
            Ok(s) => s,
            Err(err) => AttestationStatus::Invalid {
                machine_id: ev.machine_id.clone().unwrap_or_default(),
                reason: err.to_string(),
            },
        };
        match status {
            AttestationStatus::UnsignedLegacy | AttestationStatus::Verified { .. } => {}
            AttestationStatus::Invalid { machine_id, reason } => {
                let detail = format!("invalid signature from machine `{machine_id}`: {reason}");
                record_failure(&mut grouped, "invalid", machine_id, detail, ev.seq, task);
            }
            AttestationStatus::UntrustedMachine { machine_id } => {
                let detail =
                    format!("machine `{machine_id}` is not enrolled in .arlog/machines.json");
                record_failure(&mut grouped, "untrusted", machine_id, detail, ev.seq, task);
            }
            AttestationStatus::RevokedMachine { machine_id } => {
                let detail = format!("machine `{machine_id}` is revoked in .arlog/machines.json");
                record_failure(&mut grouped, "revoked", machine_id, detail, ev.seq, task);
            }
        }
    }

    for (_key, item) in grouped {
        let raw = if item.count > 1 {
            format!(
                "{} ({} occurrences; latest #{})",
                item.base_detail, item.count, item.latest_seq
            )
        } else {
            item.base_detail
        };
        flags.push(AuditRiskFlag {
            severity: RiskSeverity::Critical,
            code: RiskFlagCode::UntrustedMachineSignature,
            task: item.task,
            seq: Some(item.latest_seq),
            detail: truncate_utf8_summary(&raw, MAX_FLAG_DETAIL_BYTES)
                .unwrap_or_else(|| "untrusted machine signature".to_owned()),
        });
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn collect_proof_flags<H: Hasher, V: SignatureVerifier>(
    state: &SessionState,
    all_events: &[Event],
    scoped: &[&Event],
    hasher: &H,
    registry: Option<&MachineRegistry>,
    sig_verifier: &V,
    local_env: Option<&EnvFingerprint>,
    flags: &mut Vec<AuditRiskFlag>,
) {
    let mut latest_clean_green_by_task: BTreeMap<&str, u64> = BTreeMap::new();
    let mut latest_local_env_green_by_task: BTreeMap<&str, u64> = BTreeMap::new();
    for ev in all_events {
        if let EventDetail::Proof {
            task,
            exit_code: 0,
            stage: ProofStage::Green,
            verified_by_os: true,
            git_state,
            env_fingerprint,
            ..
        } = &ev.detail
        {
            if matches!(
                git_state,
                Some(GitStateBinding::Git {
                    is_dirty: false,
                    digest_truncated: false,
                    mutated_during_proof: false,
                    ..
                })
            ) {
                let entry = latest_clean_green_by_task.entry(task.as_str()).or_insert(0);
                if ev.seq > *entry {
                    *entry = ev.seq;
                }
            }
            if let (Some(local), Some(proof_env)) = (local_env, env_fingerprint)
                && proof_env == local
                && !matches!(
                    git_state,
                    Some(GitStateBinding::Git {
                        mutated_during_proof: true,
                        ..
                    }) | Some(GitStateBinding::Git {
                        digest_truncated: true,
                        ..
                    })
                )
                && hasher.verify_event_hash(ev).is_ok_and(|ok| ok)
            {
                let attestation_valid =
                    if registry.is_some() || ev.machine_id.is_some() || ev.attestation.is_some() {
                        registry.is_some_and(|reg| {
                            matches!(
                                sig_verifier.verify_event_attestation(ev, reg),
                                Ok(AttestationStatus::Verified { .. })
                            )
                        })
                    } else {
                        true
                    };
                if attestation_valid {
                    let entry = latest_local_env_green_by_task
                        .entry(task.as_str())
                        .or_insert(0);
                    if ev.seq > *entry {
                        *entry = ev.seq;
                    }
                }
            }
        }
    }

    let mut cited_proof_seqs: BTreeSet<u64> = BTreeSet::new();
    for rec in state.tasks.values() {
        match rec.completion_evidence.as_ref() {
            Some(CompletionEvidence::Proof { seq }) => {
                cited_proof_seqs.insert(*seq);
            }
            Some(CompletionEvidence::ProofSet { seqs }) => {
                cited_proof_seqs.extend(seqs.iter().copied());
            }
            Some(CompletionEvidence::HumanWaiver { .. }) | None => {}
        }
    }

    let mut grouped: BTreeMap<(RiskSeverity, RiskFlagCode, String), (u64, usize)> = BTreeMap::new();
    let mut grouped_env_mismatch: BTreeMap<String, (u64, usize, String)> = BTreeMap::new();

    for ev in scoped {
        let EventDetail::Proof {
            task,
            stage,
            output_snippet,
            verified_by_os,
            git_state,
            env_fingerprint,
            env_scrubbed,
            ..
        } = &ev.detail
        else {
            continue;
        };

        let is_cited = cited_proof_seqs.contains(&ev.seq);

        if !verified_by_os {
            record_grouped(
                &mut grouped,
                RiskSeverity::Critical,
                RiskFlagCode::UnverifiedProof,
                task,
                ev.seq,
            );
        }

        if *env_scrubbed == Some(false) {
            record_grouped(
                &mut grouped,
                RiskSeverity::Medium,
                RiskFlagCode::ProofEnvUnscrubbed,
                task,
                ev.seq,
            );
        }

        if *stage == ProofStage::Green && output_indicates_zero_tests(output_snippet) {
            record_grouped(
                &mut grouped,
                RiskSeverity::Medium,
                RiskFlagCode::ZeroTestsDetected,
                task,
                ev.seq,
            );
        }

        if let (Some(local), Some(proof_env)) = (local_env, env_fingerprint)
            && proof_env != local
        {
            let superseded_by_local_green = latest_local_env_green_by_task
                .get(task.as_str())
                .is_some_and(|&local_seq| local_seq > ev.seq);
            if is_cited || !superseded_by_local_green {
                let entry = grouped_env_mismatch
                    .entry(task.clone())
                    .or_insert_with(|| (0, 0, String::new()));
                entry.1 = entry.1.saturating_add(1);
                if ev.seq >= entry.0 {
                    entry.0 = ev.seq;
                    entry.2 = proof_env.display_token();
                }
            }
        }

        if let Some(binding) = git_state {
            match binding {
                GitStateBinding::NotAGitRepo => {
                    record_grouped(
                        &mut grouped,
                        RiskSeverity::Medium,
                        RiskFlagCode::ProofNonGit,
                        task,
                        ev.seq,
                    );
                }
                GitStateBinding::Git {
                    is_dirty,
                    digest_truncated,
                    mutated_during_proof,
                    ..
                } => {
                    if *mutated_during_proof {
                        record_grouped(
                            &mut grouped,
                            RiskSeverity::High,
                            RiskFlagCode::ProofMutatedWorkspace,
                            task,
                            ev.seq,
                        );
                    }
                    if *digest_truncated || *is_dirty {
                        // HIGH-2: Require strict temporal superseding by a strictly newer
                        // same-task clean OS-verified GREEN proof (never downgrade a newer
                        // post-completion dirty/truncated proof based on older completion evidence).
                        let superseded_by_newer_clean = latest_clean_green_by_task
                            .get(task.as_str())
                            .is_some_and(|&clean_seq| clean_seq > ev.seq);

                        if !is_cited && superseded_by_newer_clean {
                            record_grouped(
                                &mut grouped,
                                RiskSeverity::Low,
                                RiskFlagCode::SupersededProofRisk,
                                task,
                                ev.seq,
                            );
                        } else {
                            if *digest_truncated {
                                record_grouped(
                                    &mut grouped,
                                    RiskSeverity::High,
                                    RiskFlagCode::ProofDigestTruncated,
                                    task,
                                    ev.seq,
                                );
                            }
                            if *is_dirty {
                                record_grouped(
                                    &mut grouped,
                                    RiskSeverity::Medium,
                                    RiskFlagCode::ProofDirtyTree,
                                    task,
                                    ev.seq,
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    let event_by_seq: BTreeMap<u64, &Event> = all_events.iter().map(|ev| (ev.seq, ev)).collect();

    for ((severity, code, task), (latest_seq, count)) in grouped {
        let label = match code {
            RiskFlagCode::UnverifiedProof => "proof not verified by OS",
            RiskFlagCode::ProofMutatedWorkspace => "workspace mutated during proof execution",
            RiskFlagCode::ProofDigestTruncated => "git working-tree digest hit resource cap",
            RiskFlagCode::ProofEnvUnscrubbed => "proof ran with unscrubbed env (mode=inherit)",
            RiskFlagCode::ZeroTestsDetected => "GREEN proof output reported zero tests executed",
            RiskFlagCode::ProofDirtyTree => "proof ran on dirty git working tree",
            RiskFlagCode::ProofNonGit => "proof ran outside a git repository",
            RiskFlagCode::SupersededProofRisk => {
                "dirty/truncated proof superseded by clean OS-verified GREEN proof"
            }
            _ => "proof risk condition",
        };
        let mut raw_detail = if count > 1 {
            format!("{count}x {label} (latest #{latest_seq})")
        } else {
            format!("{label} (#{latest_seq})")
        };
        if code == RiskFlagCode::ProofDigestTruncated
            && let Some(ev) = event_by_seq.get(&latest_seq)
            && let EventDetail::Proof {
                git_state:
                    Some(GitStateBinding::Git {
                        truncation_reasons,
                        truncated_paths,
                        ..
                    }),
                ..
            } = &ev.detail
        {
            let diag = format_truncation_diagnostics(truncation_reasons, truncated_paths);
            if !diag.is_empty() {
                raw_detail.push_str(": ");
                raw_detail.push_str(&diag);
            }
        }
        let detail =
            truncate_utf8_summary(&raw_detail, MAX_FLAG_DETAIL_BYTES).unwrap_or(raw_detail);
        flags.push(AuditRiskFlag {
            severity,
            code,
            task: Some(task),
            seq: Some(latest_seq),
            detail,
        });
    }

    if let Some(local) = local_env {
        let local_tok = local.display_token();
        for (task, (latest_seq, count, proof_tok)) in grouped_env_mismatch {
            let raw = if count > 1 {
                format!(
                    "{count}x proof env `{proof_tok}` differs from local `{local_tok}` (latest #{latest_seq})"
                )
            } else {
                format!("proof env `{proof_tok}` differs from local `{local_tok}` (#{latest_seq})")
            };
            flags.push(AuditRiskFlag {
                severity: RiskSeverity::Medium,
                code: RiskFlagCode::CrossEnvProofMismatch,
                task: Some(task),
                seq: Some(latest_seq),
                detail: truncate_utf8_summary(&raw, MAX_FLAG_DETAIL_BYTES)
                    .unwrap_or_else(|| "proof environment differs from local host".to_owned()),
            });
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn collect_required_suite_flags<H: Hasher, V: SignatureVerifier>(
    state: &SessionState,
    events: &[Event],
    hasher: &H,
    registry: Option<&MachineRegistry>,
    sig_verifier: &V,
    suite: &RequiredCompletionSuite,
    task_filter: Option<&str>,
    since_seq: Option<u64>,
    allow_cross_task_proof_reuse: bool,
    flags: &mut Vec<AuditRiskFlag>,
) {
    let event_by_seq: BTreeMap<u64, &Event> = events.iter().map(|ev| (ev.seq, ev)).collect();

    let is_event_attested = |ev: &Event| -> bool {
        if registry.is_some() || ev.machine_id.is_some() || ev.attestation.is_some() {
            registry.is_some_and(|reg| {
                matches!(
                    sig_verifier.verify_event_attestation(ev, reg),
                    Ok(AttestationStatus::Verified { .. })
                )
            })
        } else {
            true
        }
    };

    for (name, rec) in &state.tasks {
        if task_filter.is_some_and(|t| name != t) || rec.status != TaskStatus::Completed {
            continue;
        }
        if since_seq.is_some_and(|min_seq| rec.last_updated_seq <= min_seq) {
            continue;
        }

        let cited_seqs: Vec<u64> = match &rec.completion_evidence {
            Some(CompletionEvidence::HumanWaiver { decision_seq }) => {
                let waiver_valid = state.decisions.get(decision_seq).is_some_and(|dec| {
                    dec.authority_tier == AuthorityTier::HumanCli
                        && dec.is_proof_waiver
                        && dec.superseded_by.is_none()
                        && dec.task.as_deref() == Some(name.as_str())
                }) && event_by_seq.get(decision_seq).is_some_and(|ev| {
                    ev.validate_envelope().is_ok()
                        && hasher.verify_event_hash(ev).is_ok_and(|ok| ok)
                        && is_event_attested(ev)
                        && matches!(
                            &ev.detail,
                            EventDetail::HumanDecision {
                                authority_tier: AuthorityTier::HumanCli,
                                is_proof_waiver: true,
                                task: Some(dec_task),
                                ..
                            } if dec_task == name
                        )
                });
                if waiver_valid {
                    continue;
                }
                Vec::new()
            }
            None => Vec::new(),
            Some(CompletionEvidence::Proof { seq }) => vec![*seq],
            Some(CompletionEvidence::ProofSet { seqs }) => seqs.clone(),
        };

        let mut cmd_hashes: Vec<Option<&str>> = Vec::with_capacity(cited_seqs.len());
        for seq in cited_seqs {
            let Some(&ev) = event_by_seq.get(&seq) else {
                continue;
            };
            if let EventDetail::Proof {
                task,
                exit_code: 0,
                stage: ProofStage::Green,
                verified_by_os: true,
                git_state,
                cmd_blake3,
                ..
            } = &ev.detail
                && (task == name
                    || (allow_cross_task_proof_reuse
                        && matches!(
                            git_state,
                            Some(GitStateBinding::Git {
                                head_sha: Some(_),
                                is_dirty: false,
                                digest_truncated: false,
                                mutated_during_proof: false,
                                ..
                            })
                        )))
                && !matches!(
                    git_state,
                    Some(GitStateBinding::Git {
                        mutated_during_proof: true,
                        ..
                    }) | Some(GitStateBinding::Git {
                        digest_truncated: true,
                        ..
                    })
                )
                && ev.validate_envelope().is_ok()
                && hasher.verify_event_hash(ev).is_ok_and(|ok| ok)
                && is_event_attested(ev)
            {
                cmd_hashes.push(cmd_blake3.as_deref());
            }
        }

        let missing = evaluate_required_suite_coverage(suite, &cmd_hashes, hasher);
        if !missing.is_empty() {
            let raw = format!(
                "completed without required suite `{}` coverage (missing {} step(s): {})",
                suite.name,
                missing.len(),
                missing.join(", ")
            );
            flags.push(AuditRiskFlag {
                severity: RiskSeverity::Medium,
                code: RiskFlagCode::MissingRequiredSuiteProof,
                task: Some(name.clone()),
                seq: Some(rec.last_updated_seq),
                detail: truncate_utf8_summary(&raw, MAX_FLAG_DETAIL_BYTES)
                    .unwrap_or_else(|| "missing required suite proof coverage".to_owned()),
            });
        }
    }
}

pub(super) fn collect_policy_seal_flags(status: &PolicySealStatus, flags: &mut Vec<AuditRiskFlag>) {
    match status {
        PolicySealStatus::Sealed { .. } => {}
        PolicySealStatus::Unsealed => {
            flags.push(AuditRiskFlag {
                severity: RiskSeverity::Medium,
                code: RiskFlagCode::UnsealedConfig,
                task: None,
                seq: None,
                detail: "workspace .arlog/config.json has no out-of-workspace Tier-2 policy seal (run `arlog policy seal`)"
                    .to_owned(),
            });
        }
        PolicySealStatus::Mismatch {
            expected_blake3,
            actual_blake3,
        } => {
            let exp_short = expected_blake3.get(..12).unwrap_or(expected_blake3);
            let act_short = actual_blake3.get(..12).unwrap_or(actual_blake3);
            flags.push(AuditRiskFlag {
                severity: RiskSeverity::Critical,
                code: RiskFlagCode::ConfigSealMismatch,
                task: None,
                seq: None,
                detail: format!(
                    ".arlog/config.json digest {act_short}.. does not match Tier-2 policy seal {exp_short}.. (possible policy tampering; inspect and run `arlog policy seal`)"
                ),
            });
        }
        PolicySealStatus::InvalidSeal { reason } => {
            let detail = truncate_utf8_summary(reason, MAX_FLAG_DETAIL_BYTES)
                .unwrap_or_else(|| "out-of-workspace policy seal is corrupt or invalid".to_owned());
            flags.push(AuditRiskFlag {
                severity: RiskSeverity::Critical,
                code: RiskFlagCode::ConfigSealMismatch,
                task: None,
                seq: None,
                detail,
            });
        }
    }
}
