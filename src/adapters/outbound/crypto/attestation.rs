use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use zeroize::Zeroizing;

use crate::core::domain::{
    ATTESTATION_ALG_ED25519, AttestationStatus, ED25519_PUBKEY_BYTES, ED25519_SIG_BYTES, Event,
    EventAttestation, KEY_ID_HEX_LEN, MachineRegistry, validate_key_id, validate_machine_id,
};
use crate::core::ports::{EventSigner, SignatureVerifier};
use crate::error::ArlogError;

pub const EVENT_SIG_DOMAIN_V2: &[u8] = b"arlog-event-sig-v2\0";

pub fn compute_key_id(public_key_bytes: &[u8; ED25519_PUBKEY_BYTES]) -> String {
    let digest = blake3::hash(public_key_bytes);
    let hex = digest.to_hex();
    hex.as_str()
        .get(..KEY_ID_HEX_LEN)
        .unwrap_or_default()
        .to_owned()
}

pub fn canonical_event_sig_message(event_hash: &str, machine_id: &str, key_id: &str) -> Vec<u8> {
    let cap = EVENT_SIG_DOMAIN_V2
        .len()
        .saturating_add(24)
        .saturating_add(event_hash.len())
        .saturating_add(machine_id.len())
        .saturating_add(key_id.len());
    let mut out = Vec::with_capacity(cap);
    out.extend_from_slice(EVENT_SIG_DOMAIN_V2);
    push_len_prefixed(&mut out, event_hash.as_bytes());
    push_len_prefixed(&mut out, machine_id.as_bytes());
    push_len_prefixed(&mut out, key_id.as_bytes());
    out
}

fn push_len_prefixed(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
    buf.extend_from_slice(bytes);
}

pub fn decode_ed25519_pubkey(b64: &str) -> Result<VerifyingKey, ArlogError> {
    let raw = URL_SAFE_NO_PAD
        .decode(b64.as_bytes())
        .map_err(|_| ArlogError::InvalidInput {
            field: "public_key",
            reason: "invalid base64url encoding for Ed25519 public key",
        })?;
    let bytes: [u8; ED25519_PUBKEY_BYTES] =
        raw.as_slice()
            .try_into()
            .map_err(|_| ArlogError::InvalidInput {
                field: "public_key",
                reason: "Ed25519 public key must decode to exactly 32 bytes",
            })?;
    let verifying_key = VerifyingKey::from_bytes(&bytes).map_err(|_| ArlogError::InvalidInput {
        field: "public_key",
        reason: "bytes do not represent a valid Ed25519 verifying key",
    })?;
    if verifying_key.is_weak() {
        return Err(ArlogError::InvalidInput {
            field: "public_key",
            reason: "small-order or weak Ed25519 public keys are forbidden",
        });
    }
    Ok(verifying_key)
}

pub fn verify_ed25519_bytes(
    public_key_b64: &str,
    message: &[u8],
    sig_bytes: &[u8; ED25519_SIG_BYTES],
) -> Result<(), String> {
    let verifying_key = decode_ed25519_pubkey(public_key_b64).map_err(|e| e.to_string())?;
    let sig = Signature::from_bytes(sig_bytes);
    verifying_key
        .verify_strict(message, &sig)
        .map_err(|_| "Ed25519 strict signature verification failed".to_owned())
}

pub fn verify_ed25519_raw(
    public_key_b64: &str,
    message: &[u8],
    signature_b64: &str,
) -> Result<(), String> {
    let sig_raw = URL_SAFE_NO_PAD
        .decode(signature_b64.as_bytes())
        .map_err(|_| "invalid base64url encoding for Ed25519 signature".to_owned())?;
    let sig_bytes: [u8; ED25519_SIG_BYTES] = sig_raw
        .as_slice()
        .try_into()
        .map_err(|_| "Ed25519 signature must decode to exactly 64 bytes".to_owned())?;
    verify_ed25519_bytes(public_key_b64, message, &sig_bytes)
}

pub struct Ed25519EventSigner {
    machine_id: String,
    key_id: String,
    signing_key: SigningKey,
}

impl fmt::Debug for Ed25519EventSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ed25519EventSigner")
            .field("machine_id", &self.machine_id)
            .field("key_id", &self.key_id)
            .field("signing_key", &"[REDACTED_KEY]")
            .finish()
    }
}

impl Ed25519EventSigner {
    pub fn from_seed(
        machine_id: String,
        seed: Zeroizing<[u8; ED25519_PUBKEY_BYTES]>,
    ) -> Result<Self, ArlogError> {
        validate_machine_id(&machine_id)?;
        let signing_key = SigningKey::from_bytes(&seed);
        let pub_bytes = signing_key.verifying_key().to_bytes();
        let key_id = compute_key_id(&pub_bytes);
        validate_key_id(&key_id)?;
        Ok(Self {
            machine_id,
            key_id,
            signing_key,
        })
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    pub fn public_key_b64(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.signing_key.verifying_key().to_bytes())
    }

    pub fn sign_bytes(&self, message: &[u8]) -> [u8; ED25519_SIG_BYTES] {
        self.signing_key.sign(message).to_bytes()
    }

    pub fn sign_raw(&self, message: &[u8]) -> String {
        URL_SAFE_NO_PAD.encode(self.sign_bytes(message))
    }
}

impl EventSigner for Ed25519EventSigner {
    fn machine_id(&self) -> Option<&str> {
        Some(&self.machine_id)
    }

    fn sign_event(&self, event: &Event) -> Result<Option<EventAttestation>, ArlogError> {
        let mid = event
            .machine_id
            .as_deref()
            .ok_or(ArlogError::InvalidInput {
                field: "machine_id",
                reason: "event must set machine_id before signing",
            })?;
        if mid != self.machine_id {
            return Err(ArlogError::InvalidInput {
                field: "machine_id",
                reason: "event machine_id does not match active signer machine_id",
            });
        }
        let msg = canonical_event_sig_message(&event.hash, mid, &self.key_id);
        let sig_b64 = self.sign_raw(&msg);
        Ok(Some(EventAttestation {
            alg: ATTESTATION_ALG_ED25519.to_owned(),
            key_id: self.key_id.clone(),
            signature: sig_b64,
        }))
    }
}

#[derive(Debug, Default)]
pub enum OptionalEventSigner {
    #[default]
    Disabled,
    Enabled(Box<Ed25519EventSigner>),
    Blocked(BlockedSignerReason),
}

#[derive(Debug, Clone)]
pub enum BlockedSignerReason {
    NotInitialized,
    Revoked { machine_id: String },
    SecurityViolation { reason: String },
    Untrusted { machine_id: String },
    CryptoError { reason: String },
}

impl OptionalEventSigner {
    pub fn enabled(signer: Ed25519EventSigner) -> Self {
        Self::Enabled(Box::new(signer))
    }

    pub fn blocked(reason: BlockedSignerReason) -> Self {
        Self::Blocked(reason)
    }

    fn blocked_error(reason: &BlockedSignerReason) -> ArlogError {
        match reason {
            BlockedSignerReason::NotInitialized => ArlogError::MachineNotInitialized,
            BlockedSignerReason::Revoked { machine_id } => ArlogError::MachineAlreadyRevoked {
                machine_id: machine_id.clone(),
            },
            BlockedSignerReason::SecurityViolation { reason } => {
                ArlogError::KeystoreSecurityViolation {
                    reason: reason.clone(),
                }
            }
            BlockedSignerReason::Untrusted { machine_id } => {
                ArlogError::SignatureVerificationFailed {
                    seq: None,
                    machine_id: machine_id.clone(),
                    reason: "local machine is not enrolled in .arlog/machines.json (run `arlog machine init`)"
                        .to_owned(),
                }
            }
            BlockedSignerReason::CryptoError { reason } => ArlogError::KeystoreCryptoError {
                context: "load local device signing key",
                reason: reason.clone(),
            },
        }
    }
}

impl EventSigner for OptionalEventSigner {
    fn check_ready(&self) -> Result<(), ArlogError> {
        match self {
            Self::Disabled | Self::Enabled(_) => Ok(()),
            Self::Blocked(reason) => Err(Self::blocked_error(reason)),
        }
    }

    fn machine_id(&self) -> Option<&str> {
        match self {
            Self::Disabled | Self::Blocked(_) => None,
            Self::Enabled(s) => s.machine_id(),
        }
    }

    fn sign_event(&self, event: &Event) -> Result<Option<EventAttestation>, ArlogError> {
        match self {
            Self::Disabled => Ok(None),
            Self::Enabled(s) => s.sign_event(event),
            Self::Blocked(reason) => Err(Self::blocked_error(reason)),
        }
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct Ed25519SignatureVerifier;

impl SignatureVerifier for Ed25519SignatureVerifier {
    fn verify_event_attestation(
        &self,
        event: &Event,
        registry: &MachineRegistry,
    ) -> Result<AttestationStatus, ArlogError> {
        let Some(att) = &event.attestation else {
            if let Some(mid) = &event.machine_id {
                return Ok(AttestationStatus::Invalid {
                    machine_id: mid.clone(),
                    reason: "signature stripped: event has machine_id without attestation"
                        .to_owned(),
                });
            }
            return Ok(AttestationStatus::UnsignedLegacy);
        };
        if let Err(err) = att.validate() {
            return Ok(AttestationStatus::Invalid {
                machine_id: event.machine_id.clone().unwrap_or_default(),
                reason: err.to_string(),
            });
        }
        let Some(machine_id) = event.machine_id.as_deref() else {
            return Ok(AttestationStatus::Invalid {
                machine_id: String::new(),
                reason: "attested event missing machine_id".to_owned(),
            });
        };
        let Some(record) = registry.machines.get(machine_id) else {
            return Ok(AttestationStatus::UntrustedMachine {
                machine_id: machine_id.to_owned(),
            });
        };
        if record.is_revoked() {
            return Ok(AttestationStatus::RevokedMachine {
                machine_id: machine_id.to_owned(),
            });
        }
        let verifying_key = match decode_ed25519_pubkey(&record.public_key) {
            Ok(vk) => vk,
            Err(err) => {
                return Ok(AttestationStatus::Invalid {
                    machine_id: machine_id.to_owned(),
                    reason: format!("invalid registry public key: {err}"),
                });
            }
        };
        let derived_key_id = compute_key_id(&verifying_key.to_bytes());
        if derived_key_id != record.key_id {
            return Ok(AttestationStatus::Invalid {
                machine_id: machine_id.to_owned(),
                reason: format!(
                    "registry key_id `{}` does not match public_key fingerprint `{derived_key_id}`",
                    record.key_id
                ),
            });
        }
        if record.key_id != att.key_id {
            return Ok(AttestationStatus::Invalid {
                machine_id: machine_id.to_owned(),
                reason: format!(
                    "key_id mismatch: event has `{}`, registry expects `{}`",
                    att.key_id, record.key_id
                ),
            });
        }
        let msg = canonical_event_sig_message(&event.hash, machine_id, &att.key_id);
        match verify_ed25519_raw(&record.public_key, &msg, &att.signature) {
            Ok(()) => Ok(AttestationStatus::Verified {
                machine_id: machine_id.to_owned(),
                key_id: att.key_id.clone(),
            }),
            Err(reason) => Ok(AttestationStatus::Invalid {
                machine_id: machine_id.to_owned(),
                reason,
            }),
        }
    }

    fn verify_registry_keys(&self, registry: &MachineRegistry) -> Result<(), ArlogError> {
        registry.validate()?;
        for (mid, rec) in &registry.machines {
            let vk = decode_ed25519_pubkey(&rec.public_key).map_err(|err| {
                ArlogError::SignatureVerificationFailed {
                    seq: None,
                    machine_id: mid.clone(),
                    reason: format!("invalid public key in machine registry: {err}"),
                }
            })?;
            let derived = compute_key_id(&vk.to_bytes());
            if derived != rec.key_id {
                return Err(ArlogError::SignatureVerificationFailed {
                    seq: None,
                    machine_id: mid.clone(),
                    reason: format!(
                        "registry key_id `{}` does not match public_key fingerprint `{derived}`",
                        rec.key_id
                    ),
                });
            }
        }
        Ok(())
    }
}
