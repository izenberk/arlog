use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

use crate::core::domain::{
    ED25519_SIG_BYTES, MAX_SYNC_BUNDLE_BYTES, MAX_SYNC_HEADER_BYTES, MachineRegistry,
    SYNC_BUNDLE_FORMAT_V1, SYNC_BUNDLE_KDF_SALT_BYTES, SYNC_BUNDLE_NONCE_BYTES, SyncBundleHeader,
    SyncBundlePayload, WORKSPACE_KEY_BYTES,
};
use crate::core::ports::{EventSigner, SignatureVerifier};
use crate::error::ArlogError;

use super::attestation::{
    Ed25519EventSigner, Ed25519SignatureVerifier, compute_key_id, decode_ed25519_pubkey,
    verify_ed25519_bytes,
};
use super::keystore::fill_random;

pub const SYNC_BUNDLE_MAGIC: &[u8; 8] = b"ARLOGBN2";
pub const SYNC_BUNDLE_KDF_CONTEXT: &str = "arlog-bundle-key-v2";
pub const SYNC_BUNDLE_SIG_DOMAIN: &[u8] = b"arlog-bundle-v2\0";

const AEAD_TAG_BYTES: usize = 16;
const FIXED_PREFIX_BYTES: usize =
    SYNC_BUNDLE_MAGIC.len() + 2 + SYNC_BUNDLE_KDF_SALT_BYTES + SYNC_BUNDLE_NONCE_BYTES + 4; // 54
const SIG_AND_CT_LEN_BYTES: usize = ED25519_SIG_BYTES + 4; // 68
const MIN_BUNDLE_BYTES: usize = FIXED_PREFIX_BYTES + 1 + SIG_AND_CT_LEN_BYTES + AEAD_TAG_BYTES;

#[derive(Debug)]
pub struct ParsedSyncBundle<'a> {
    pub header: SyncBundleHeader,
    pub kdf_salt: [u8; SYNC_BUNDLE_KDF_SALT_BYTES],
    pub nonce: [u8; SYNC_BUNDLE_NONCE_BYTES],
    pub aad: &'a [u8],
    pub signature: [u8; ED25519_SIG_BYTES],
    pub ciphertext: &'a [u8],
}

pub fn seal_sync_bundle(
    payload: &SyncBundlePayload,
    master_key: &Zeroizing<[u8; WORKSPACE_KEY_BYTES]>,
    signer: &Ed25519EventSigner,
    bundle_id: String,
    created_at: String,
) -> Result<(SyncBundleHeader, Vec<u8>), ArlogError> {
    payload.validate_structure()?;
    Ed25519SignatureVerifier.verify_registry_keys(&payload.machines)?;

    let sender_machine_id = signer
        .machine_id()
        .ok_or(ArlogError::MachineNotInitialized)?
        .to_owned();
    let header = SyncBundleHeader {
        workspace_id: payload.workspace_id.clone(),
        sender_machine_id,
        sender_key_id: signer.key_id().to_owned(),
        bundle_id,
        created_at,
    };
    header.validate()?;

    let header_json = serde_json::to_vec(&header).map_err(|source| ArlogError::Serialization {
        context: "serialize sync bundle header",
        source,
    })?;
    if header_json.is_empty() || header_json.len() > MAX_SYNC_HEADER_BYTES {
        return Err(ArlogError::PayloadLimitExceeded {
            size_bytes: header_json.len(),
            max_bytes: MAX_SYNC_HEADER_BYTES,
        });
    }

    let plaintext = Zeroizing::new(serde_json::to_vec(payload).map_err(|source| {
        ArlogError::Serialization {
            context: "serialize sync bundle payload",
            source,
        }
    })?);
    let total_wire_len = FIXED_PREFIX_BYTES
        .checked_add(header_json.len())
        .and_then(|v| v.checked_add(SIG_AND_CT_LEN_BYTES))
        .and_then(|v| v.checked_add(plaintext.len()))
        .and_then(|v| v.checked_add(AEAD_TAG_BYTES))
        .ok_or(ArlogError::PayloadLimitExceeded {
            size_bytes: usize::MAX,
            max_bytes: MAX_SYNC_BUNDLE_BYTES,
        })?;
    if total_wire_len > MAX_SYNC_BUNDLE_BYTES {
        return Err(ArlogError::PayloadLimitExceeded {
            size_bytes: total_wire_len,
            max_bytes: MAX_SYNC_BUNDLE_BYTES,
        });
    }

    let mut kdf_salt = [0u8; SYNC_BUNDLE_KDF_SALT_BYTES];
    let mut nonce = [0u8; SYNC_BUNDLE_NONCE_BYTES];
    fill_random(&mut kdf_salt)?;
    fill_random(&mut nonce)?;

    let aad_len = FIXED_PREFIX_BYTES + header_json.len();
    let mut wire = Vec::with_capacity(total_wire_len);
    wire.extend_from_slice(SYNC_BUNDLE_MAGIC);
    wire.extend_from_slice(&SYNC_BUNDLE_FORMAT_V1.to_le_bytes());
    wire.extend_from_slice(&kdf_salt);
    wire.extend_from_slice(&nonce);
    let header_len_u32 =
        u32::try_from(header_json.len()).map_err(|_| ArlogError::PayloadLimitExceeded {
            size_bytes: header_json.len(),
            max_bytes: MAX_SYNC_HEADER_BYTES,
        })?;
    wire.extend_from_slice(&header_len_u32.to_le_bytes());
    wire.extend_from_slice(&header_json);
    debug_assert_eq!(wire.len(), aad_len);

    let subkey = derive_bundle_subkey(master_key, &kdf_salt);
    let cipher = XChaCha20Poly1305::new(subkey.as_slice().into());
    let xnonce = XNonce::from_slice(&nonce);
    let ciphertext = cipher
        .encrypt(
            xnonce,
            Payload {
                msg: plaintext.as_slice(),
                aad: &wire[..aad_len],
            },
        )
        .map_err(|_| ArlogError::SyncCryptoError {
            context: "XChaCha20-Poly1305 bundle encrypt",
            reason: "AEAD encryption failed".to_owned(),
        })?;

    let ct_len_u32 =
        u32::try_from(ciphertext.len()).map_err(|_| ArlogError::PayloadLimitExceeded {
            size_bytes: ciphertext.len(),
            max_bytes: MAX_SYNC_BUNDLE_BYTES,
        })?;
    let sig_msg = bundle_sig_message(&wire[..aad_len], &ciphertext);
    let signature = signer.sign_bytes(&sig_msg);

    wire.extend_from_slice(&signature);
    wire.extend_from_slice(&ct_len_u32.to_le_bytes());
    wire.extend_from_slice(&ciphertext);

    if wire.len() > MAX_SYNC_BUNDLE_BYTES {
        return Err(ArlogError::PayloadLimitExceeded {
            size_bytes: wire.len(),
            max_bytes: MAX_SYNC_BUNDLE_BYTES,
        });
    }

    Ok((header, wire))
}

pub fn parse_sync_bundle_envelope(wire: &[u8]) -> Result<ParsedSyncBundle<'_>, ArlogError> {
    if wire.len() > MAX_SYNC_BUNDLE_BYTES {
        return Err(ArlogError::PayloadLimitExceeded {
            size_bytes: wire.len(),
            max_bytes: MAX_SYNC_BUNDLE_BYTES,
        });
    }
    if wire.len() < MIN_BUNDLE_BYTES {
        return Err(ArlogError::SyncBundleInvalid {
            reason: format!(
                "bundle too short ({} bytes; minimum is {MIN_BUNDLE_BYTES})",
                wire.len()
            ),
        });
    }
    let magic =
        wire.get(..SYNC_BUNDLE_MAGIC.len())
            .ok_or_else(|| ArlogError::SyncBundleInvalid {
                reason: "missing bundle magic".to_owned(),
            })?;
    if magic != SYNC_BUNDLE_MAGIC {
        return Err(ArlogError::SyncBundleInvalid {
            reason: "unrecognized sync bundle magic header (expected ARLOGBN2)".to_owned(),
        });
    }
    let ver_bytes: [u8; 2] = wire
        .get(8..10)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| ArlogError::SyncBundleInvalid {
            reason: "missing bundle format version".to_owned(),
        })?;
    let version = u16::from_le_bytes(ver_bytes);
    if version != SYNC_BUNDLE_FORMAT_V1 {
        return Err(ArlogError::UnsupportedSchemaVersion {
            found: version,
            expected: SYNC_BUNDLE_FORMAT_V1,
        });
    }

    let kdf_salt: [u8; SYNC_BUNDLE_KDF_SALT_BYTES] = wire
        .get(10..26)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| ArlogError::SyncBundleInvalid {
            reason: "missing KDF salt".to_owned(),
        })?;
    let nonce: [u8; SYNC_BUNDLE_NONCE_BYTES] = wire
        .get(26..50)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| ArlogError::SyncBundleInvalid {
            reason: "missing XChaCha20 nonce".to_owned(),
        })?;
    let header_len_bytes: [u8; 4] = wire
        .get(50..54)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| ArlogError::SyncBundleInvalid {
            reason: "missing header length".to_owned(),
        })?;
    let header_len = u32::from_le_bytes(header_len_bytes) as usize;
    if header_len == 0 || header_len > MAX_SYNC_HEADER_BYTES {
        return Err(ArlogError::SyncBundleInvalid {
            reason: format!("header length {header_len} outside 1..={MAX_SYNC_HEADER_BYTES}"),
        });
    }

    let header_end = FIXED_PREFIX_BYTES.checked_add(header_len).ok_or_else(|| {
        ArlogError::SyncBundleInvalid {
            reason: "header length overflow".to_owned(),
        }
    })?;
    let sig_end =
        header_end
            .checked_add(ED25519_SIG_BYTES)
            .ok_or_else(|| ArlogError::SyncBundleInvalid {
                reason: "signature offset overflow".to_owned(),
            })?;
    let ct_len_end = sig_end
        .checked_add(4)
        .ok_or_else(|| ArlogError::SyncBundleInvalid {
            reason: "ciphertext length offset overflow".to_owned(),
        })?;

    if wire.len() < ct_len_end.saturating_add(AEAD_TAG_BYTES) {
        return Err(ArlogError::SyncBundleInvalid {
            reason: "truncated sync bundle header, signature, or ciphertext".to_owned(),
        });
    }

    let header_slice =
        wire.get(FIXED_PREFIX_BYTES..header_end)
            .ok_or_else(|| ArlogError::SyncBundleInvalid {
                reason: "header slice out of bounds".to_owned(),
            })?;
    let header: SyncBundleHeader =
        serde_json::from_slice(header_slice).map_err(|source| ArlogError::SyncBundleInvalid {
            reason: format!("malformed bundle header JSON: {source}"),
        })?;
    header.validate()?;

    let aad = wire
        .get(..header_end)
        .ok_or_else(|| ArlogError::SyncBundleInvalid {
            reason: "AAD slice out of bounds".to_owned(),
        })?;
    let signature: [u8; ED25519_SIG_BYTES] = wire
        .get(header_end..sig_end)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| ArlogError::SyncBundleInvalid {
            reason: "signature slice out of bounds".to_owned(),
        })?;
    let ct_len_bytes: [u8; 4] = wire
        .get(sig_end..ct_len_end)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| ArlogError::SyncBundleInvalid {
            reason: "ciphertext length slice out of bounds".to_owned(),
        })?;
    let ct_len = u32::from_le_bytes(ct_len_bytes) as usize;
    if ct_len < AEAD_TAG_BYTES {
        return Err(ArlogError::SyncBundleInvalid {
            reason: format!("ciphertext length {ct_len} smaller than AEAD tag ({AEAD_TAG_BYTES})"),
        });
    }
    let expected_total =
        ct_len_end
            .checked_add(ct_len)
            .ok_or_else(|| ArlogError::SyncBundleInvalid {
                reason: "ciphertext length overflow".to_owned(),
            })?;
    if expected_total != wire.len() {
        return Err(ArlogError::SyncBundleInvalid {
            reason: format!(
                "bundle byte length mismatch: expected {expected_total}, found {} (truncated or trailing garbage)",
                wire.len()
            ),
        });
    }
    let ciphertext =
        wire.get(ct_len_end..expected_total)
            .ok_or_else(|| ArlogError::SyncBundleInvalid {
                reason: "ciphertext slice out of bounds".to_owned(),
            })?;

    Ok(ParsedSyncBundle {
        header,
        kdf_salt,
        nonce,
        aad,
        signature,
        ciphertext,
    })
}

pub fn verify_bundle_signature(
    parsed: &ParsedSyncBundle<'_>,
    registry: &MachineRegistry,
) -> Result<(), ArlogError> {
    let sender_id = &parsed.header.sender_machine_id;
    let Some(record) = registry.machines.get(sender_id) else {
        return Err(ArlogError::SignatureVerificationFailed {
            seq: None,
            machine_id: sender_id.clone(),
            reason: "bundle sender machine is not trusted in .arlog/machines.json (run `arlog machine trust` first)".to_owned(),
        });
    };
    if record.is_revoked() {
        return Err(ArlogError::SignatureVerificationFailed {
            seq: None,
            machine_id: sender_id.clone(),
            reason: "bundle sender machine has been revoked in .arlog/machines.json".to_owned(),
        });
    }
    verify_bundle_signature_with_pubkey(parsed, &record.public_key, &record.key_id)
}

pub fn verify_bundle_signature_with_pubkey(
    parsed: &ParsedSyncBundle<'_>,
    public_key_b64: &str,
    expected_key_id: &str,
) -> Result<(), ArlogError> {
    let sender_id = &parsed.header.sender_machine_id;
    let vk = decode_ed25519_pubkey(public_key_b64).map_err(|err| {
        ArlogError::SignatureVerificationFailed {
            seq: None,
            machine_id: sender_id.clone(),
            reason: format!("invalid sender public key: {err}"),
        }
    })?;
    let derived_key_id = compute_key_id(&vk.to_bytes());
    if derived_key_id != expected_key_id {
        return Err(ArlogError::SignatureVerificationFailed {
            seq: None,
            machine_id: sender_id.clone(),
            reason: format!(
                "expected key_id `{expected_key_id}` does not match public_key fingerprint `{derived_key_id}`"
            ),
        });
    }
    if expected_key_id != parsed.header.sender_key_id {
        return Err(ArlogError::SignatureVerificationFailed {
            seq: None,
            machine_id: sender_id.clone(),
            reason: format!(
                "bundle sender_key_id `{}` does not match expected key_id `{expected_key_id}`",
                parsed.header.sender_key_id
            ),
        });
    }

    let sig_msg = bundle_sig_message(parsed.aad, parsed.ciphertext);
    verify_ed25519_bytes(public_key_b64, &sig_msg, &parsed.signature).map_err(|reason| {
        ArlogError::SignatureVerificationFailed {
            seq: None,
            machine_id: sender_id.clone(),
            reason,
        }
    })
}

pub fn decrypt_sync_bundle_payload(
    parsed: &ParsedSyncBundle<'_>,
    master_key: &Zeroizing<[u8; WORKSPACE_KEY_BYTES]>,
) -> Result<SyncBundlePayload, ArlogError> {
    let subkey = derive_bundle_subkey(master_key, &parsed.kdf_salt);
    let cipher = XChaCha20Poly1305::new(subkey.as_slice().into());
    let xnonce = XNonce::from_slice(&parsed.nonce);
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                xnonce,
                Payload {
                    msg: parsed.ciphertext,
                    aad: parsed.aad,
                },
            )
            .map_err(|_| ArlogError::SyncCryptoError {
                context: "XChaCha20-Poly1305 bundle decrypt",
                reason: "authentication failed (wrong workspace key or tampered bundle/header)"
                    .to_owned(),
            })?,
    );
    if plaintext.len() > MAX_SYNC_BUNDLE_BYTES {
        return Err(ArlogError::PayloadLimitExceeded {
            size_bytes: plaintext.len(),
            max_bytes: MAX_SYNC_BUNDLE_BYTES,
        });
    }
    let payload: SyncBundlePayload = serde_json::from_slice(plaintext.as_slice()).map_err(|e| {
        ArlogError::SyncBundleInvalid {
            reason: format!("malformed decrypted bundle payload JSON: {e}"),
        }
    })?;
    if payload.workspace_id != parsed.header.workspace_id {
        return Err(ArlogError::SyncBundleInvalid {
            reason: "decrypted payload workspace_id does not match bundle header workspace_id"
                .to_owned(),
        });
    }
    payload.validate_structure()?;
    Ok(payload)
}

/// Full fail-closed bundle open + verify:
/// - Enrolled workspace (`local_registry == Some(reg)`): verifies `workspace_id`, sender trust,
///   and Ed25519 signature BEFORE AEAD decryption, then decrypts and validates payload keys.
/// - Bootstrap workspace (`local_registry == None`): caller already authenticated via the 256-bit
///   workspace `master_key` imported from recovery token; decrypts AEAD first, validates all
///   keys in `payload.machines`, and verifies Ed25519 sender signature against `payload.machines`.
pub fn open_and_verify_sync_bundle(
    wire: &[u8],
    local_registry: Option<&MachineRegistry>,
    master_key: &Zeroizing<[u8; WORKSPACE_KEY_BYTES]>,
) -> Result<(SyncBundleHeader, SyncBundlePayload), ArlogError> {
    let parsed = parse_sync_bundle_envelope(wire)?;
    match local_registry {
        Some(local_reg) => {
            if parsed.header.workspace_id != local_reg.workspace_id {
                return Err(ArlogError::SyncBundleInvalid {
                    reason: format!(
                        "bundle workspace_id `{}` does not match local workspace `{}`",
                        parsed.header.workspace_id, local_reg.workspace_id
                    ),
                });
            }
            verify_bundle_signature(&parsed, local_reg)?;
            let payload = decrypt_sync_bundle_payload(&parsed, master_key)?;
            Ed25519SignatureVerifier.verify_registry_keys(&payload.machines)?;
            Ok((parsed.header, payload))
        }
        None => {
            let payload = decrypt_sync_bundle_payload(&parsed, master_key)?;
            Ed25519SignatureVerifier.verify_registry_keys(&payload.machines)?;
            verify_bundle_signature(&parsed, &payload.machines)?;
            Ok((parsed.header, payload))
        }
    }
}

fn derive_bundle_subkey(
    master_key: &Zeroizing<[u8; WORKSPACE_KEY_BYTES]>,
    kdf_salt: &[u8; SYNC_BUNDLE_KDF_SALT_BYTES],
) -> Zeroizing<[u8; WORKSPACE_KEY_BYTES]> {
    let mut ikm = Zeroizing::new([0u8; WORKSPACE_KEY_BYTES + SYNC_BUNDLE_KDF_SALT_BYTES]);
    ikm[..WORKSPACE_KEY_BYTES].copy_from_slice(master_key.as_slice());
    ikm[WORKSPACE_KEY_BYTES..].copy_from_slice(kdf_salt);
    Zeroizing::new(blake3::derive_key(SYNC_BUNDLE_KDF_CONTEXT, ikm.as_slice()))
}

fn bundle_sig_message(aad: &[u8], ciphertext: &[u8]) -> [u8; 16 + 32 + 32] {
    let aad_hash = blake3::hash(aad);
    let ct_hash = blake3::hash(ciphertext);
    let mut out = [0u8; 16 + 32 + 32];
    out[..16].copy_from_slice(SYNC_BUNDLE_SIG_DOMAIN);
    out[16..48].copy_from_slice(aad_hash.as_bytes());
    out[48..80].copy_from_slice(ct_hash.as_bytes());
    out
}
