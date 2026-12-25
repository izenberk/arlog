use crate::core::domain::{
    AttestationStatus, Event, EventDetail, GENESIS_HASH, MachineRegistry, SecurityViolation,
    SessionState, validate_branch_name,
};
use crate::core::ports::{Hasher, SignatureVerifier};
use crate::error::ArlogError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AttestationVerificationSummary {
    pub verified_signed: u64,
    pub unsigned_legacy: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ChainVerificationReport {
    pub verified_events: u64,
    pub attestations: AttestationVerificationSummary,
}

pub fn is_exempt_unsigned_recovery_event(ev: &Event) -> bool {
    matches!(
        &ev.detail,
        EventDetail::SecurityAudit {
            violation_type: SecurityViolation::TornTailRecovered,
            ..
        }
    )
}

pub fn verify_event_attestations<V: SignatureVerifier>(
    branch: &str,
    events: &[Event],
    registry: Option<&MachineRegistry>,
    verifier: &V,
) -> Result<AttestationVerificationSummary, ArlogError> {
    let (summary, _seen_signed) =
        verify_event_attestations_monotonic(branch, events, registry, verifier, false)?;
    Ok(summary)
}

/// Verifies event attestations along a causal chain while enforcing monotonic attestation:
/// once any signed event has been observed (`prior_signed` or earlier in `events`),
/// subsequent unsigned non-`TornTailRecovered` events fail closed with
/// `SignatureVerificationFailed` (preventing unsigned legacy event smuggling).
pub fn verify_event_attestations_monotonic<V: SignatureVerifier>(
    branch: &str,
    events: &[Event],
    registry: Option<&MachineRegistry>,
    verifier: &V,
    prior_signed: bool,
) -> Result<(AttestationVerificationSummary, bool), ArlogError> {
    validate_branch_name(branch)?;
    let mut summary = AttestationVerificationSummary::default();
    let mut seen_signed = prior_signed;
    for ev in events {
        if ev.attestation.is_none() {
            if let Some(mid) = &ev.machine_id {
                return Err(ArlogError::SignatureVerificationFailed {
                    seq: Some(ev.seq),
                    machine_id: mid.clone(),
                    reason: "signature stripped: event carries machine_id without attestation"
                        .to_owned(),
                });
            }
            if seen_signed && !is_exempt_unsigned_recovery_event(ev) {
                return Err(ArlogError::SignatureVerificationFailed {
                    seq: Some(ev.seq),
                    machine_id: String::new(),
                    reason: "unsigned event cannot appear after signed events on an attested chain"
                        .to_owned(),
                });
            }
            summary.unsigned_legacy = summary.unsigned_legacy.saturating_add(1);
            continue;
        }
        let Some(reg) = registry else {
            return Err(ArlogError::SignatureVerificationFailed {
                seq: Some(ev.seq),
                machine_id: ev.machine_id.clone().unwrap_or_default(),
                reason: "attested event present but workspace has no .arlog/machines.json registry"
                    .to_owned(),
            });
        };
        match verifier.verify_event_attestation(ev, reg)? {
            AttestationStatus::UnsignedLegacy => {
                if seen_signed && !is_exempt_unsigned_recovery_event(ev) {
                    return Err(ArlogError::SignatureVerificationFailed {
                        seq: Some(ev.seq),
                        machine_id: String::new(),
                        reason:
                            "unsigned event cannot appear after signed events on an attested chain"
                                .to_owned(),
                    });
                }
                summary.unsigned_legacy = summary.unsigned_legacy.saturating_add(1);
            }
            AttestationStatus::Verified { .. } => {
                seen_signed = true;
                summary.verified_signed = summary.verified_signed.saturating_add(1);
            }
            AttestationStatus::Invalid { machine_id, reason } => {
                return Err(ArlogError::SignatureVerificationFailed {
                    seq: Some(ev.seq),
                    machine_id,
                    reason,
                });
            }
            AttestationStatus::UntrustedMachine { machine_id } => {
                return Err(ArlogError::SignatureVerificationFailed {
                    seq: Some(ev.seq),
                    machine_id,
                    reason: "machine is not enrolled in .arlog/machines.json".to_owned(),
                });
            }
            AttestationStatus::RevokedMachine { machine_id } => {
                return Err(ArlogError::SignatureVerificationFailed {
                    seq: Some(ev.seq),
                    machine_id,
                    reason: "machine has been revoked in .arlog/machines.json".to_owned(),
                });
            }
        }
    }
    Ok((summary, seen_signed))
}

pub fn verify_event_chain<H: Hasher>(
    branch: &str,
    events: &[Event],
    hasher: &H,
) -> Result<u64, ArlogError> {
    verify_event_chain_with_hash_mode(branch, events, hasher, true)
}

/// Verifies contiguous sequence, session, envelope, and `prev_hash` linkage across `events`.
/// When `verify_hashes` is `false`, assumes the caller/store already cryptographically verified
/// each event's BLAKE3 digest during the read pass and avoids re-hashing every event.
pub fn verify_event_chain_with_hash_mode<H: Hasher>(
    branch: &str,
    events: &[Event],
    hasher: &H,
    verify_hashes: bool,
) -> Result<u64, ArlogError> {
    validate_branch_name(branch)?;
    let Some(first) = events.first() else {
        return Ok(0);
    };

    let session_id = first.session.as_str();
    let mut expected_seq: u64 = 1;
    let mut expected_prev_hash = GENESIS_HASH;

    for ev in events {
        verify_single_link(
            branch,
            session_id,
            expected_seq,
            expected_prev_hash,
            ev,
            hasher,
            verify_hashes,
        )?;
        expected_prev_hash = ev.hash.as_str();
        expected_seq = expected_seq
            .checked_add(1)
            .ok_or_else(|| ArlogError::CorruptLedger {
                branch: branch.to_owned(),
                seq: Some(ev.seq),
                reason: "sequence number overflow during chain verification".to_owned(),
            })?;
    }

    Ok(events.len() as u64)
}

pub fn replay_state_until<H: Hasher>(
    branch: &str,
    events: &[Event],
    target_seq: u64,
    hasher: &H,
) -> Result<SessionState, ArlogError> {
    validate_branch_name(branch)?;
    if target_seq == 0 {
        return Err(ArlogError::InvalidInput {
            field: "target_seq",
            reason: "must be >= 1",
        });
    }

    let Some(first) = events.first() else {
        return Err(ArlogError::EventNotFound {
            branch: branch.to_owned(),
            seq: target_seq,
        });
    };

    let session_id = first.session.as_str();
    let mut state = SessionState::new_root(session_id, branch);
    let mut expected_seq: u64 = 1;
    let mut expected_prev_hash = GENESIS_HASH;

    for ev in events {
        verify_single_link(
            branch,
            session_id,
            expected_seq,
            expected_prev_hash,
            ev,
            hasher,
            true,
        )?;
        state.apply_event(ev);
        if ev.seq == target_seq {
            return Ok(state);
        }
        expected_prev_hash = ev.hash.as_str();
        expected_seq = expected_seq
            .checked_add(1)
            .ok_or_else(|| ArlogError::CorruptLedger {
                branch: branch.to_owned(),
                seq: Some(ev.seq),
                reason: "sequence number overflow during replay".to_owned(),
            })?;
    }

    Err(ArlogError::EventNotFound {
        branch: branch.to_owned(),
        seq: target_seq,
    })
}

fn verify_single_link<H: Hasher>(
    branch: &str,
    expected_session: &str,
    expected_seq: u64,
    expected_prev_hash: &str,
    ev: &Event,
    hasher: &H,
    verify_hashes: bool,
) -> Result<(), ArlogError> {
    ev.validate_envelope()?;
    if ev.session != expected_session {
        return Err(ArlogError::CorruptLedger {
            branch: branch.to_owned(),
            seq: Some(ev.seq),
            reason: "session id mismatch within branch chain".to_owned(),
        });
    }
    if ev.seq != expected_seq {
        return Err(ArlogError::CorruptLedger {
            branch: branch.to_owned(),
            seq: Some(ev.seq),
            reason: format!("expected seq {expected_seq}, found {}", ev.seq),
        });
    }
    if ev.prev_hash != expected_prev_hash {
        return Err(ArlogError::HashChainMismatch {
            branch: branch.to_owned(),
            seq: ev.seq,
            expected: expected_prev_hash.to_owned(),
            found: ev.prev_hash.clone(),
        });
    }
    if ev.hash.is_empty() || (verify_hashes && !hasher.verify_event_hash(ev)?) {
        let expected = hasher.compute_event_hash(ev)?;
        return Err(ArlogError::HashChainMismatch {
            branch: branch.to_owned(),
            seq: ev.seq,
            expected,
            found: ev.hash.clone(),
        });
    }
    Ok(())
}
