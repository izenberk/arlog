use crate::core::domain::{
    DEFAULT_PROOF_TIMEOUT_SECS, Event, EventDetail, GitStateBinding, MAX_PROOF_OUTPUT_BYTES,
    MAX_PROOF_SUITE_STEPS, MAX_PROOF_TIMEOUT_SECS, ProofStage, ProofSuiteRunResult, ProofSuiteStep,
    SecurityViolation, VERIFIER_ACTOR, canonical_proof_cmd_bytes, format_truncation_diagnostics,
    validate_branch_name, validate_identifier,
};
use crate::core::ports::{
    Clock, EnvironmentProvider, EventSigner, Hasher, LedgerStore, ProofRunner, Redactor,
    SignatureVerifier, WorkspaceStateProvider,
};
use crate::core::services::sanitize_env_fingerprint;
use crate::error::ArlogError;

use super::CommandService;
use super::validation::load_unhalted_state;

impl<S, C, R, H, V, W, A, E, SV> CommandService<S, C, R, H, V, W, A, E, SV>
where
    S: LedgerStore,
    C: Clock,
    R: Redactor,
    H: Hasher,
    V: ProofRunner,
    W: WorkspaceStateProvider,
    A: EventSigner,
    E: EnvironmentProvider,
    SV: SignatureVerifier,
{
    pub(super) fn run_proof_with_timeout_impl(
        &self,
        branch: &str,
        task: &str,
        program: &str,
        args: &[&str],
        timeout_override: Option<u64>,
    ) -> Result<Event, ArlogError> {
        self.signer.check_ready()?;
        validate_branch_name(branch)?;
        validate_identifier("task", task)?;
        if let Some(timeout) = timeout_override
            && !(1..=MAX_PROOF_TIMEOUT_SECS).contains(&timeout)
        {
            return Err(ArlogError::InvalidInput {
                field: "timeout_secs",
                reason: "must be between 1 and 3600 seconds",
            });
        }

        // Fast read-only pre-flight check strictly outside write lock.
        let pre_state = self.store.load_state(branch)?;
        if pre_state.halted {
            return Err(ArlogError::BranchHalted {
                branch: branch.to_owned(),
                reason: pre_state
                    .halt_reason
                    .unwrap_or_else(|| "branch is halted".to_owned()),
            });
        }

        let reported_timeout_secs = timeout_override.unwrap_or(DEFAULT_PROOF_TIMEOUT_SECS);
        // Probe workspace git state strictly outside `.arlog/lock` before running command.
        let pre_git_state = self.workspace_state.capture_workspace_state()?;

        // Execute external command strictly outside `.arlog/lock`.
        let exec_res = self.verifier.execute_proof_with_timeout_override(
            program,
            args,
            timeout_override,
            DEFAULT_PROOF_TIMEOUT_SECS,
            MAX_PROOF_OUTPUT_BYTES,
        );
        // Probe environment & canonical command hash outside `.arlog/lock`; capture
        // `post_git_state` inside `.arlog/lock` below to eliminate pre-lock TOCTOU.
        let (env_fingerprint, cmd_blake3) = if matches!(&exec_res, Ok(res) if !res.timed_out) {
            let mut env_fp = self.env_provider.capture_environment_fresh();
            if let Some(ref mut fp) = env_fp {
                sanitize_env_fingerprint(fp, &self.redactor);
                fp.validate()?;
            }
            let cmd_hash = self
                .hasher
                .compute_bytes_hash(&canonical_proof_cmd_bytes(program, args));
            (env_fp, cmd_hash)
        } else {
            (None, None)
        };
        let cmd_display = self.format_proof_cmd(program, args);

        self.store.with_write_tx(branch, |tx| {
            let mut state = load_unhalted_state(tx)?;

            match exec_res {
                Ok(res) if !res.timed_out => {
                    let post_git_state = self.workspace_state.capture_workspace_state()?;
                    let bound_git_state =
                        Some(reconcile_proof_git_state(pre_git_state, post_git_state));
                    let stage = if res.exit_code == 0 {
                        ProofStage::Green
                    } else {
                        ProofStage::Red
                    };
                    let (output_bytes, output_blake3) = if res.truncated {
                        (Some(res.output_bytes), res.output_blake3)
                    } else {
                        (None, None)
                    };
                    let detail = EventDetail::Proof {
                        task: task.to_owned(),
                        cmd: cmd_display.clone(),
                        exit_code: res.exit_code,
                        stage,
                        output_snippet: res.output_snippet,
                        verified_by_os: true,
                        duration_ms: Some(res.duration_ms),
                        output_bytes,
                        output_blake3,
                        git_state: bound_git_state,
                        env_fingerprint,
                        env_scrubbed: res.env_scrubbed,
                        env_passed_keys: res.env_passed_keys,
                        cmd_blake3,
                    };
                    self.sign_and_persist(tx, &mut state, VERIFIER_ACTOR, None, detail, "run_proof")
                }
                Ok(res) => {
                    let reason = if res.output_snippet.is_empty() {
                        format!("proof `{cmd_display}` timed out (exit {})", res.exit_code)
                    } else {
                        format!(
                            "proof `{cmd_display}` timed out (exit {}): {}",
                            res.exit_code, res.output_snippet
                        )
                    };
                    self.record_sae_violation(
                        tx,
                        &mut state,
                        SecurityViolation::ProofTimeout,
                        &cmd_display,
                        &reason,
                        ArlogError::ProofTimeout {
                            cmd: cmd_display.clone(),
                            timeout_secs: reported_timeout_secs,
                        },
                    )
                }
                Err(ArlogError::AllowlistDenied { cmd }) => self.record_sae_violation(
                    tx,
                    &mut state,
                    SecurityViolation::AllowlistDenied,
                    &cmd,
                    "proof command denied by strict allowlist",
                    ArlogError::AllowlistDenied { cmd: cmd.clone() },
                ),
                Err(ArlogError::ProofExecutionFailed { cmd, reason }) => self.record_sae_violation(
                    tx,
                    &mut state,
                    SecurityViolation::ProofFailed,
                    &cmd,
                    &reason,
                    ArlogError::ProofExecutionFailed {
                        cmd: cmd.clone(),
                        reason: reason.clone(),
                    },
                ),
                Err(other) => Err(other),
            }
        })
    }

    pub(super) fn run_proof_suite_impl(
        &self,
        branch: &str,
        task: &str,
        steps: &[ProofSuiteStep],
    ) -> Result<ProofSuiteRunResult, ArlogError> {
        self.signer.check_ready()?;
        validate_branch_name(branch)?;
        validate_identifier("task", task)?;
        if steps.is_empty() {
            return Err(ArlogError::InvalidInput {
                field: "proof_suites",
                reason: "suite must contain at least one step",
            });
        }
        if steps.len() > MAX_PROOF_SUITE_STEPS {
            return Err(ArlogError::InvalidInput {
                field: "proof_suites",
                reason: "suite exceeds maximum of 32 steps",
            });
        }

        // Fast read-only pre-flight check strictly outside write lock.
        let pre_state = self.store.load_state(branch)?;
        if pre_state.halted {
            return Err(ArlogError::BranchHalted {
                branch: branch.to_owned(),
                reason: pre_state
                    .halt_reason
                    .unwrap_or_else(|| "branch is halted".to_owned()),
            });
        }

        let total_steps = steps.len();
        let mut events = Vec::with_capacity(total_steps);

        for (idx, step) in steps.iter().enumerate() {
            let arg_refs: Vec<&str> = step.args.iter().map(String::as_str).collect();
            let ev = self.run_proof_with_timeout_impl(
                branch,
                task,
                &step.program,
                &arg_refs,
                step.timeout_secs,
            )?;
            let is_red = matches!(
                ev.detail,
                EventDetail::Proof {
                    stage: ProofStage::Red,
                    ..
                }
            );
            events.push(ev);
            if is_red {
                return Ok(ProofSuiteRunResult {
                    passed: false,
                    total_steps,
                    failed_step: Some(idx.saturating_add(1)),
                    events,
                });
            }
        }

        Ok(ProofSuiteRunResult {
            passed: true,
            total_steps,
            failed_step: None,
            events,
        })
    }
}

fn reconcile_proof_git_state(pre: GitStateBinding, post: GitStateBinding) -> GitStateBinding {
    if pre == post {
        return post;
    }
    match post {
        GitStateBinding::Git {
            head_sha,
            is_dirty,
            working_tree_digest,
            untracked_policy,
            digest_truncated,
            truncation_reasons,
            truncated_paths,
            ..
        } => GitStateBinding::Git {
            head_sha,
            is_dirty,
            working_tree_digest,
            untracked_policy,
            digest_truncated,
            mutated_during_proof: true,
            truncation_reasons,
            truncated_paths,
        },
        GitStateBinding::NotAGitRepo => match pre {
            GitStateBinding::Git {
                head_sha,
                is_dirty,
                working_tree_digest,
                untracked_policy,
                digest_truncated,
                truncation_reasons,
                truncated_paths,
                ..
            } => GitStateBinding::Git {
                head_sha,
                is_dirty,
                working_tree_digest,
                untracked_policy,
                digest_truncated,
                mutated_during_proof: true,
                truncation_reasons,
                truncated_paths,
            },
            GitStateBinding::NotAGitRepo => GitStateBinding::NotAGitRepo,
        },
    }
}

pub(super) fn validate_proof_git_freshness(
    task: &str,
    proof_seq: u64,
    proof_git_state: Option<&GitStateBinding>,
    current_workspace_state: Option<&GitStateBinding>,
    require_git_binding: bool,
) -> Result<(), ArlogError> {
    let Some(proof_binding) = proof_git_state else {
        if require_git_binding {
            return Err(ArlogError::StaleProof {
                task: task.to_owned(),
                proof_seq,
                reason: "proof lacks git state binding and require_git_binding is enabled"
                    .to_owned(),
            });
        }
        // Legacy pre-Slice-15 Proof without git_state remains backward-compatible.
        return Ok(());
    };
    let current = current_workspace_state.ok_or_else(|| ArlogError::WorkspaceStateUnavailable {
        reason: "current workspace git state was not captured prior to completion".to_owned(),
    })?;

    match (proof_binding, current) {
        (GitStateBinding::NotAGitRepo, GitStateBinding::NotAGitRepo) => {
            if require_git_binding {
                Err(ArlogError::StaleProof {
                    task: task.to_owned(),
                    proof_seq,
                    reason: "workspace is not a git repository and require_git_binding is enabled"
                        .to_owned(),
                })
            } else {
                Ok(())
            }
        }
        (GitStateBinding::NotAGitRepo, GitStateBinding::Git { .. }) => {
            Err(ArlogError::StaleProof {
                task: task.to_owned(),
                proof_seq,
                reason: "workspace became a git repository after non-git proof ran".to_owned(),
            })
        }
        (GitStateBinding::Git { .. }, GitStateBinding::NotAGitRepo) => {
            Err(ArlogError::StaleProof {
                task: task.to_owned(),
                proof_seq,
                reason: "workspace is no longer a git repository since proof ran".to_owned(),
            })
        }
        (
            GitStateBinding::Git {
                mutated_during_proof: true,
                ..
            },
            _,
        ) => Err(ArlogError::StaleProof {
            task: task.to_owned(),
            proof_seq,
            reason: "workspace mutated while proof was executing".to_owned(),
        }),
        (
            GitStateBinding::Git {
                digest_truncated: true,
                truncation_reasons,
                truncated_paths,
                ..
            },
            _,
        ) => {
            let diag = format_truncation_diagnostics(truncation_reasons, truncated_paths);
            let reason = if diag.is_empty() {
                "proof working-tree digest was truncated; cannot verify freshness".to_owned()
            } else {
                format!("proof working-tree digest was truncated ({diag}); cannot verify freshness")
            };
            Err(ArlogError::StaleProof {
                task: task.to_owned(),
                proof_seq,
                reason,
            })
        }
        (
            _,
            GitStateBinding::Git {
                digest_truncated: true,
                truncation_reasons,
                truncated_paths,
                ..
            },
        ) => {
            let diag = format_truncation_diagnostics(truncation_reasons, truncated_paths);
            let reason = if diag.is_empty() {
                "current workspace working-tree digest is truncated; cannot verify freshness"
                    .to_owned()
            } else {
                format!(
                    "current workspace working-tree digest is truncated ({diag}); cannot verify freshness"
                )
            };
            Err(ArlogError::StaleProof {
                task: task.to_owned(),
                proof_seq,
                reason,
            })
        }
        (
            GitStateBinding::Git {
                head_sha: proof_head,
                is_dirty: proof_dirty,
                working_tree_digest: proof_digest,
                untracked_policy: proof_policy,
                ..
            },
            GitStateBinding::Git {
                head_sha: cur_head,
                is_dirty: cur_dirty,
                working_tree_digest: cur_digest,
                untracked_policy: cur_policy,
                ..
            },
        ) => {
            if proof_policy != cur_policy {
                return Err(ArlogError::StaleProof {
                    task: task.to_owned(),
                    proof_seq,
                    reason: format!(
                        "git untracked policy changed from `{}` to `{}` since proof ran",
                        proof_policy.as_str(),
                        cur_policy.as_str()
                    ),
                });
            }
            if proof_head != cur_head {
                return Err(ArlogError::StaleProof {
                    task: task.to_owned(),
                    proof_seq,
                    reason: "git HEAD commit changed since proof ran".to_owned(),
                });
            }
            if proof_dirty != cur_dirty || proof_digest != cur_digest {
                return Err(ArlogError::StaleProof {
                    task: task.to_owned(),
                    proof_seq,
                    reason: "working tree changed since proof ran".to_owned(),
                });
            }
            Ok(())
        }
    }
}
