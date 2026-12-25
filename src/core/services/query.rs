use std::collections::BTreeMap;

use crate::core::domain::{
    AuthorityTier, CompletionGateSummary, EnvFingerprint, Event, EventDetail,
    MAX_HANDOFF_BUDGET_BYTES, MAX_PROOF_DETAIL_MAX_BYTES, MIN_PROOF_DETAIL_MAX_BYTES,
    MachineRegistry, PendingHumanGate, RecordedDecision, RequiredCompletionSuite, SaeRateWindow,
    SecurityViolation, SessionState, TaskContextPacket, TaskDependencyStatus,
    UNTRUSTED_DATA_TRUST_LABEL, validate_branch_name, validate_identifier,
    validate_task_handoff_budget,
};
use crate::core::ports::{Hasher, LedgerStore, Projector, QueryPort, SignatureVerifier};
use crate::error::ArlogError;

use super::diagnostics::{
    AuditDigestOutput, AuditDigestRequest, AuditExtraContext, EventFilter, EventInspection,
    LedgerStats, ProofDetail, ProofDetailRequest, build_audit_digest_with_extra_context,
    compute_ledger_stats, extract_proof_detail_from_event, filter_recent_events,
};
use super::replay::{
    AttestationVerificationSummary, ChainVerificationReport, replay_state_until,
    verify_event_attestations, verify_event_chain, verify_event_chain_with_hash_mode,
};
use super::{MAX_HANDOFF_TAIL_LIMIT, MAX_RECENT_EVENTS_LIMIT};

const DEFAULT_STATS_HANDOFF_TAIL: usize = 10;

pub struct QueryService<S, H, P> {
    store: S,
    hasher: H,
    projector: P,
    required_completion_suite: Option<String>,
}

impl<S, H, P> QueryService<S, H, P>
where
    S: LedgerStore,
    H: Hasher,
    P: Projector,
{
    pub fn new(store: S, hasher: H, projector: P) -> Self {
        Self {
            store,
            hasher,
            projector,
            required_completion_suite: None,
        }
    }

    pub fn with_required_completion_suite(mut self, suite: Option<String>) -> Self {
        self.required_completion_suite = suite;
        self
    }

    pub fn get_filtered_events_with_tip(
        &self,
        branch: &str,
        filter: &EventFilter,
        limit: usize,
        since_seq: Option<u64>,
    ) -> Result<(Vec<Event>, u64), ArlogError> {
        validate_branch_name(branch)?;
        if limit == 0 || limit > MAX_RECENT_EVENTS_LIMIT {
            return Err(ArlogError::InvalidInput {
                field: "limit",
                reason: "must be between 1 and 1000",
            });
        }
        filter.validate()?;
        if filter.is_empty() {
            return self.store.read_recent_with_tip(branch, limit, since_seq);
        }
        let events = self.store.read_all(branch)?;
        let scanned_tip_seq = events.last().map_or(0, |ev| ev.seq);
        let matched = filter_recent_events(&events, filter, limit, since_seq)?;
        Ok((matched.into_iter().cloned().collect(), scanned_tip_seq))
    }

    pub fn get_filtered_events(
        &self,
        branch: &str,
        filter: &EventFilter,
        limit: usize,
        since_seq: Option<u64>,
    ) -> Result<Vec<Event>, ArlogError> {
        self.get_filtered_events_with_tip(branch, filter, limit, since_seq)
            .map(|(events, _)| events)
    }

    pub fn get_ledger_stats(
        &self,
        branch: &str,
        session_md_last_seq: Option<u64>,
    ) -> Result<LedgerStats, ArlogError> {
        validate_branch_name(branch)?;
        let (state, events) = self.store.read_branch_for_audit(branch)?;
        if !state.halted {
            verify_event_chain(branch, &events, &self.hasher)?;
        }
        let delta = if state.halted {
            &[][..]
        } else {
            let skip = events.len().saturating_sub(DEFAULT_STATS_HANDOFF_TAIL);
            events.get(skip..).unwrap_or(&[])
        };
        let handoff = self.projector.to_compact_handoff(&state, delta);
        Ok(compute_ledger_stats(
            &state,
            &events,
            handoff.len(),
            MAX_HANDOFF_BUDGET_BYTES,
            session_md_last_seq,
        ))
    }

    pub fn get_audit_digest(
        &self,
        branch: &str,
        req: &AuditDigestRequest,
    ) -> Result<AuditDigestOutput, ArlogError> {
        self.get_audit_digest_with_extra_context(
            branch,
            None,
            &crate::core::ports::NoopSignatureVerifier,
            None,
            None,
            &AuditExtraContext::default(),
            req,
        )
    }

    pub fn get_audit_digest_with_attestation<V: SignatureVerifier>(
        &self,
        branch: &str,
        registry: Option<&MachineRegistry>,
        sig_verifier: &V,
        req: &AuditDigestRequest,
    ) -> Result<AuditDigestOutput, ArlogError> {
        self.get_audit_digest_with_extra_context(
            branch,
            registry,
            sig_verifier,
            None,
            None,
            &AuditExtraContext::default(),
            req,
        )
    }

    pub fn get_audit_digest_with_context<V: SignatureVerifier>(
        &self,
        branch: &str,
        registry: Option<&MachineRegistry>,
        sig_verifier: &V,
        local_env: Option<&EnvFingerprint>,
        req: &AuditDigestRequest,
    ) -> Result<AuditDigestOutput, ArlogError> {
        self.get_audit_digest_with_extra_context(
            branch,
            registry,
            sig_verifier,
            local_env,
            None,
            &AuditExtraContext::default(),
            req,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn get_audit_digest_with_full_context<V: SignatureVerifier>(
        &self,
        branch: &str,
        registry: Option<&MachineRegistry>,
        sig_verifier: &V,
        local_env: Option<&EnvFingerprint>,
        required_suite: Option<&RequiredCompletionSuite>,
        req: &AuditDigestRequest,
    ) -> Result<AuditDigestOutput, ArlogError> {
        self.get_audit_digest_with_extra_context(
            branch,
            registry,
            sig_verifier,
            local_env,
            required_suite,
            &AuditExtraContext::default(),
            req,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn get_audit_digest_with_extra_context<V: SignatureVerifier>(
        &self,
        branch: &str,
        registry: Option<&MachineRegistry>,
        sig_verifier: &V,
        local_env: Option<&EnvFingerprint>,
        required_suite: Option<&RequiredCompletionSuite>,
        extra: &AuditExtraContext,
        req: &AuditDigestRequest,
    ) -> Result<AuditDigestOutput, ArlogError> {
        validate_branch_name(branch)?;
        req.validate()?;
        let (state, events, torn_tail_reason) =
            self.store.read_branch_for_audit_with_anomalies(branch)?;
        let mut effective_extra = extra.clone();
        if effective_extra.torn_tail_reason.is_none() {
            effective_extra.torn_tail_reason = torn_tail_reason;
        }
        build_audit_digest_with_extra_context(
            &state,
            &events,
            &self.hasher,
            registry,
            sig_verifier,
            local_env,
            required_suite,
            &effective_extra,
            req,
        )
    }

    /// Single-pass full verification combining strict hash-chain verification and
    /// Ed25519 attestation checks under a single shared store lock without double hashing.
    pub fn verify_branch_full<V: SignatureVerifier>(
        &self,
        branch: &str,
        sig_verifier: &V,
    ) -> Result<ChainVerificationReport, ArlogError> {
        validate_branch_name(branch)?;
        let (events, registry, hashes_verified) =
            self.store.read_strict_chain_for_verification(branch)?;
        let verified_events =
            verify_event_chain_with_hash_mode(branch, &events, &self.hasher, !hashes_verified)?;
        let attestations =
            verify_event_attestations(branch, &events, registry.as_ref(), sig_verifier)?;
        Ok(ChainVerificationReport {
            verified_events,
            attestations,
        })
    }

    pub fn verify_attestations<V: SignatureVerifier>(
        &self,
        branch: &str,
        registry: Option<&MachineRegistry>,
        sig_verifier: &V,
    ) -> Result<AttestationVerificationSummary, ArlogError> {
        validate_branch_name(branch)?;
        let events = self.store.read_all_strict(branch)?;
        verify_event_attestations(branch, &events, registry, sig_verifier)
    }

    pub fn get_event(&self, branch: &str, seq: u64) -> Result<Event, ArlogError> {
        validate_branch_name(branch)?;
        if seq == 0 {
            return Err(ArlogError::InvalidInput {
                field: "seq",
                reason: "must be >= 1",
            });
        }
        self.store
            .read_event(branch, seq)?
            .ok_or_else(|| ArlogError::EventNotFound {
                branch: branch.to_owned(),
                seq,
            })
    }

    pub fn get_event_inspection(
        &self,
        branch: &str,
        seq: u64,
        proof_offset: usize,
        proof_max_bytes: usize,
        require_proof_slice_flags: bool,
    ) -> Result<EventInspection, ArlogError> {
        validate_branch_name(branch)?;
        if seq == 0 {
            return Err(ArlogError::InvalidInput {
                field: "seq",
                reason: "must be >= 1",
            });
        }
        if !(MIN_PROOF_DETAIL_MAX_BYTES..=MAX_PROOF_DETAIL_MAX_BYTES).contains(&proof_max_bytes) {
            return Err(ArlogError::InvalidInput {
                field: "max_bytes",
                reason: "must be between 1 and 16384 bytes",
            });
        }

        let event = self.get_event(branch, seq)?;
        if matches!(event.detail, EventDetail::Proof { .. }) {
            let req = ProofDetailRequest {
                seq,
                offset: proof_offset,
                max_bytes: proof_max_bytes,
            };
            let detail = extract_proof_detail_from_event(branch, &event, &req)?;
            Ok(EventInspection {
                data_trust: UNTRUSTED_DATA_TRUST_LABEL,
                branch: branch.to_owned(),
                event,
                proof_detail: Some(detail),
            })
        } else if require_proof_slice_flags {
            Err(ArlogError::InvalidInput {
                field: "seq",
                reason: "`--offset`, `--max-bytes`, and `--raw` are only valid for proof events",
            })
        } else {
            Ok(EventInspection {
                data_trust: UNTRUSTED_DATA_TRUST_LABEL,
                branch: branch.to_owned(),
                event,
                proof_detail: None,
            })
        }
    }

    pub fn get_proof_detail(
        &self,
        branch: &str,
        req: &ProofDetailRequest,
    ) -> Result<ProofDetail, ArlogError> {
        validate_branch_name(branch)?;
        req.validate()?;
        let event =
            self.store
                .read_event(branch, req.seq)?
                .ok_or_else(|| ArlogError::EventNotFound {
                    branch: branch.to_owned(),
                    seq: req.seq,
                })?;
        extract_proof_detail_from_event(branch, &event, req)
    }

    pub fn get_task_handoff(
        &self,
        branch: &str,
        task: &str,
        max_bytes: usize,
    ) -> Result<String, ArlogError> {
        validate_branch_name(branch)?;
        validate_identifier("task", task)?;
        validate_task_handoff_budget(max_bytes)?;
        let state = self.store.load_state(branch)?;
        self.projector.to_task_handoff(&state, task, max_bytes)
    }

    pub fn get_task_context(
        &self,
        branch: &str,
        task: &str,
    ) -> Result<TaskContextPacket, ArlogError> {
        validate_branch_name(branch)?;
        validate_identifier("task", task)?;
        let state = self.store.load_state(branch)?;
        let record = state
            .tasks
            .get(task)
            .cloned()
            .ok_or_else(|| ArlogError::TaskNotFound {
                task: task.to_owned(),
            })?;

        let dependencies: Vec<TaskDependencyStatus> = record
            .depends_on
            .iter()
            .map(|dep| TaskDependencyStatus {
                task: dep.clone(),
                status: state.tasks.get(dep).map(|r| r.status),
            })
            .collect();

        let mut pending_gates: Vec<PendingHumanGate> = state
            .pending_gates
            .values()
            .filter(|g| g.task == task)
            .cloned()
            .collect();
        pending_gates.sort_by(|a, b| {
            b.blocking
                .cmp(&a.blocking)
                .then_with(|| a.requested_seq.cmp(&b.requested_seq))
                .then_with(|| a.request_id.cmp(&b.request_id))
        });

        let security_alerts: BTreeMap<SecurityViolation, SaeRateWindow> = state
            .sae_windows
            .iter()
            .filter(|(_, w)| w.count > 0 || w.suppressed_count > 0)
            .map(|(v, w)| (*v, *w))
            .collect();

        let mut decisions: Vec<RecordedDecision> = state
            .decisions
            .values()
            .filter(|d| {
                d.superseded_by.is_none()
                    && (d.authority_tier == AuthorityTier::HumanCli
                        || d.task.as_deref() == Some(task))
            })
            .cloned()
            .collect();
        decisions.reverse();

        Ok(TaskContextPacket {
            schema_version: state.schema_version,
            session_id: state.session_id,
            parent_session: state.parent_session,
            branch: state.branch,
            last_seq: state.last_seq,
            last_hash: state.last_hash,
            halted: state.halted,
            halt_reason: state.halt_reason,
            current_goal: state.current_goal,
            completion_gate: self.required_completion_suite.as_ref().map(|name| {
                CompletionGateSummary {
                    required_suite: name.clone(),
                }
            }),
            task: task.to_owned(),
            record,
            dependencies,
            pending_gates,
            security_alerts,
            decisions,
        })
    }
}

impl<S, H, P> QueryPort for QueryService<S, H, P>
where
    S: LedgerStore,
    H: Hasher,
    P: Projector,
{
    fn get_state(&self, branch: &str) -> Result<SessionState, ArlogError> {
        validate_branch_name(branch)?;
        self.store.load_state(branch)
    }

    fn get_recent_events(
        &self,
        branch: &str,
        limit: usize,
        since_seq: Option<u64>,
    ) -> Result<Vec<Event>, ArlogError> {
        validate_branch_name(branch)?;
        if limit == 0 || limit > MAX_RECENT_EVENTS_LIMIT {
            return Err(ArlogError::InvalidInput {
                field: "limit",
                reason: "must be between 1 and 1000",
            });
        }
        self.store.read_recent(branch, limit, since_seq)
    }

    fn get_handoff(&self, branch: &str, tail_limit: usize) -> Result<String, ArlogError> {
        validate_branch_name(branch)?;
        if tail_limit > MAX_HANDOFF_TAIL_LIMIT {
            return Err(ArlogError::InvalidInput {
                field: "tail_limit",
                reason: "must be <= 100",
            });
        }
        let state = self.store.load_state(branch)?;
        let delta = if tail_limit == 0 || state.halted {
            Vec::new()
        } else {
            self.store.read_recent(branch, tail_limit, None)?
        };
        Ok(self.projector.to_compact_handoff(&state, &delta))
    }

    fn verify_chain(&self, branch: &str) -> Result<u64, ArlogError> {
        validate_branch_name(branch)?;
        let (events, _registry, hashes_verified) =
            self.store.read_strict_chain_for_verification(branch)?;
        verify_event_chain_with_hash_mode(branch, &events, &self.hasher, !hashes_verified)
    }

    fn replay_at(&self, branch: &str, target_seq: u64) -> Result<SessionState, ArlogError> {
        validate_branch_name(branch)?;
        if target_seq == 0 {
            return Err(ArlogError::InvalidInput {
                field: "target_seq",
                reason: "must be >= 1",
            });
        }
        let events = self.store.read_all(branch)?;
        let mut replayed = replay_state_until(branch, &events, target_seq, &self.hasher)?;
        if let Ok(current) = self.store.load_state(branch)
            && current.session_id == replayed.session_id
        {
            replayed.parent_session = current.parent_session;
        }
        Ok(replayed)
    }

    fn list_branches(&self) -> Result<Vec<String>, ArlogError> {
        self.store.list_branches()
    }
}
