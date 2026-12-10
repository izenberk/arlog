use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signer as _, SigningKey};
use zeroize::Zeroizing;

use crate::core::domain::{
    ED25519_PUBKEY_BYTES, ED25519_SIG_BYTES, RELAY_PROTOCOL_VERSION_V1, RelayActorKind,
    RelayAuthEnvelope, canonical_relay_request_message, validate_key_id, validate_workspace_id,
};
use crate::core::ports::{EventSigner, RelayAuthVerifier};
use crate::error::ArlogError;

use super::attestation::{
    Ed25519EventSigner, compute_key_id, decode_ed25519_pubkey, verify_ed25519_raw,
};
use super::bundle::{parse_sync_bundle_envelope, verify_bundle_signature_with_pubkey};

pub struct Ed25519RootSigner {
    workspace_id: String,
    key_id: String,
    signing_key: SigningKey,
}

impl fmt::Debug for Ed25519RootSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ed25519RootSigner")
            .field("workspace_id", &self.workspace_id)
            .field("key_id", &self.key_id)
            .field("signing_key", &"[REDACTED_KEY]")
            .finish()
    }
}

impl Ed25519RootSigner {
    pub fn from_seed(
        workspace_id: String,
        seed: Zeroizing<[u8; ED25519_PUBKEY_BYTES]>,
    ) -> Result<Self, ArlogError> {
        validate_workspace_id(&workspace_id)?;
        let signing_key = SigningKey::from_bytes(&seed);
        let pub_bytes = signing_key.verifying_key().to_bytes();
        let key_id = compute_key_id(&pub_bytes);
        validate_key_id(&key_id)?;
        Ok(Self {
            workspace_id,
            key_id,
            signing_key,
        })
    }

    pub fn workspace_id(&self) -> &str {
        &self.workspace_id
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

pub fn sign_relay_request_machine(
    signer: &Ed25519EventSigner,
    workspace_id: &str,
    method: &str,
    path: &str,
    timestamp_unix: u64,
    seq: Option<u64>,
    body: &[u8],
) -> Result<RelayAuthEnvelope, ArlogError> {
    let mid = signer
        .machine_id()
        .ok_or(ArlogError::MachineNotInitialized)?
        .to_owned();
    let body_blake3_hex = blake3::hash(body).to_hex().to_string();
    let msg = canonical_relay_request_message(
        method,
        path,
        RelayActorKind::Machine,
        workspace_id,
        Some(&mid),
        signer.key_id(),
        timestamp_unix,
        seq,
        &body_blake3_hex,
    );
    let signature_b64 = signer.sign_raw(&msg);
    let env = RelayAuthEnvelope {
        protocol_version: RELAY_PROTOCOL_VERSION_V1,
        method: method.to_owned(),
        path: path.to_owned(),
        actor_kind: RelayActorKind::Machine,
        workspace_id: workspace_id.to_owned(),
        machine_id: Some(mid),
        key_id: signer.key_id().to_owned(),
        timestamp_unix,
        seq,
        body_blake3_hex,
        signature_b64,
    };
    env.validate()?;
    Ok(env)
}

pub fn sign_relay_request_root(
    signer: &Ed25519RootSigner,
    method: &str,
    path: &str,
    timestamp_unix: u64,
    seq: Option<u64>,
    body: &[u8],
) -> Result<RelayAuthEnvelope, ArlogError> {
    let body_blake3_hex = blake3::hash(body).to_hex().to_string();
    let msg = canonical_relay_request_message(
        method,
        path,
        RelayActorKind::Root,
        signer.workspace_id(),
        None,
        signer.key_id(),
        timestamp_unix,
        seq,
        &body_blake3_hex,
    );
    let signature_b64 = signer.sign_raw(&msg);
    let env = RelayAuthEnvelope {
        protocol_version: RELAY_PROTOCOL_VERSION_V1,
        method: method.to_owned(),
        path: path.to_owned(),
        actor_kind: RelayActorKind::Root,
        workspace_id: signer.workspace_id().to_owned(),
        machine_id: None,
        key_id: signer.key_id().to_owned(),
        timestamp_unix,
        seq,
        body_blake3_hex,
        signature_b64,
    };
    env.validate()?;
    Ok(env)
}

#[derive(Debug, Default, Clone, Copy)]
pub struct Ed25519RelayAuthVerifier;

impl RelayAuthVerifier for Ed25519RelayAuthVerifier {
    fn derive_key_id(&self, public_key_b64: &str) -> Result<String, ArlogError> {
        let vk = decode_ed25519_pubkey(public_key_b64)?;
        let pub_bytes = vk.to_bytes();
        let key_id = compute_key_id(&pub_bytes);
        validate_key_id(&key_id)?;
        Ok(key_id)
    }

    fn verify_pubkey_and_key_id(
        &self,
        public_key_b64: &str,
        expected_key_id: &str,
    ) -> Result<(), ArlogError> {
        let derived = self.derive_key_id(public_key_b64)?;
        if derived != expected_key_id {
            return Err(ArlogError::InvalidInput {
                field: "key_id",
                reason: "key_id does not match Ed25519 public key fingerprint",
            });
        }
        Ok(())
    }

    fn verify_ed25519_request(
        &self,
        public_key_b64: &str,
        message: &[u8],
        signature_b64: &str,
    ) -> Result<(), ArlogError> {
        verify_ed25519_raw(public_key_b64, message, signature_b64)
            .map_err(|reason| ArlogError::RelayUnauthorized { reason })
    }

    fn compute_blake3_hex(&self, data: &[u8]) -> String {
        blake3::hash(data).to_hex().to_string()
    }

    fn verify_bundle_envelope_for_slot(
        &self,
        wire: &[u8],
        expected_workspace_id: &str,
        expected_machine_id: &str,
        expected_key_id: &str,
        expected_public_key_b64: &str,
    ) -> Result<(String, String), ArlogError> {
        let parsed = parse_sync_bundle_envelope(wire)?;
        if parsed.header.workspace_id != expected_workspace_id {
            return Err(ArlogError::SyncBundleInvalid {
                reason: format!(
                    "bundle header workspace_id `{}` does not match target workspace `{expected_workspace_id}`",
                    parsed.header.workspace_id
                ),
            });
        }
        if parsed.header.sender_machine_id != expected_machine_id {
            return Err(ArlogError::RelayForbidden {
                reason: format!(
                    "bundle header sender_machine_id `{}` does not match slot machine `{expected_machine_id}`",
                    parsed.header.sender_machine_id
                ),
            });
        }
        if parsed.header.sender_key_id != expected_key_id {
            return Err(ArlogError::SignatureVerificationFailed {
                seq: None,
                machine_id: expected_machine_id.to_owned(),
                reason: format!(
                    "bundle header sender_key_id `{}` does not match enrolled key_id `{expected_key_id}`",
                    parsed.header.sender_key_id
                ),
            });
        }
        verify_bundle_signature_with_pubkey(&parsed, expected_public_key_b64, expected_key_id)?;
        Ok((parsed.header.bundle_id, parsed.header.created_at))
    }
}
