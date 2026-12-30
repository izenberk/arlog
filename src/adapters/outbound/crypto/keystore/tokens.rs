use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use zeroize::Zeroizing;

use crate::core::domain::{
    ED25519_PUBKEY_BYTES, MAX_RECOVERY_TOKEN_BYTES, MAX_RELAY_TOKEN_BYTES,
    ROOT_TOKEN_PREFIX_PASSPHRASE, ROOT_TOKEN_PREFIX_RAW, WORKSPACE_KEY_BYTES,
    validate_workspace_id,
};
use crate::error::ArlogError;

use super::crypto_ops::{
    build_aad, derive_argon2id_key, fill_random, xchacha_decrypt, xchacha_encrypt,
};
use super::{
    KDF_SALT_BYTES, RAW_RECOVERY_PAYLOAD_BYTES, RECOVERY_CHECKSUM_BYTES, RECOVERY_CHECKSUM_DOMAIN,
    RECOVERY_PREFIX_PASSPHRASE, RECOVERY_PREFIX_RAW, RECOVERY_WRAPPED_AAD_PREFIX,
    ROOT_CHECKSUM_DOMAIN, ROOT_WRAPPED_AAD_PREFIX, WORKSPACE_ID_LEN,
    WRAPPED_RECOVERY_PAYLOAD_BYTES, XCHACHA_NONCE_BYTES,
};

pub fn encode_recovery_token(
    workspace_id: &str,
    master_key: &Zeroizing<[u8; WORKSPACE_KEY_BYTES]>,
    passphrase: Option<&Zeroizing<String>>,
) -> Result<Zeroizing<String>, ArlogError> {
    validate_workspace_id(workspace_id)?;
    match passphrase {
        None => {
            let mut raw = Zeroizing::new(Vec::with_capacity(RAW_RECOVERY_PAYLOAD_BYTES));
            raw.extend_from_slice(workspace_id.as_bytes());
            raw.extend_from_slice(master_key.as_slice());
            let chk = recovery_checksum(&raw);
            raw.extend_from_slice(&chk);
            let encoded = Zeroizing::new(URL_SAFE_NO_PAD.encode(raw.as_slice()));
            let mut out = Zeroizing::new(String::with_capacity(
                RECOVERY_PREFIX_RAW.len().saturating_add(encoded.len()),
            ));
            out.push_str(RECOVERY_PREFIX_RAW);
            out.push_str(encoded.as_str());
            Ok(out)
        }
        Some(pass) => {
            if pass.is_empty() {
                return Err(ArlogError::InvalidInput {
                    field: "passphrase",
                    reason: "passphrase must not be empty",
                });
            }
            let mut salt = [0u8; KDF_SALT_BYTES];
            let mut nonce = [0u8; XCHACHA_NONCE_BYTES];
            fill_random(&mut salt)?;
            fill_random(&mut nonce)?;
            let kek = derive_argon2id_key(pass.as_bytes(), &salt)?;
            let aad = build_aad(RECOVERY_WRAPPED_AAD_PREFIX, workspace_id);
            let ct = xchacha_encrypt(&kek, &nonce, master_key.as_slice(), &aad)?;
            let mut raw = Zeroizing::new(Vec::with_capacity(WRAPPED_RECOVERY_PAYLOAD_BYTES));
            raw.extend_from_slice(workspace_id.as_bytes());
            raw.extend_from_slice(&salt);
            raw.extend_from_slice(&nonce);
            raw.extend_from_slice(&ct);
            let chk = recovery_checksum(&raw);
            raw.extend_from_slice(&chk);
            let encoded = Zeroizing::new(URL_SAFE_NO_PAD.encode(raw.as_slice()));
            let mut out = Zeroizing::new(String::with_capacity(
                RECOVERY_PREFIX_PASSPHRASE
                    .len()
                    .saturating_add(encoded.len()),
            ));
            out.push_str(RECOVERY_PREFIX_PASSPHRASE);
            out.push_str(encoded.as_str());
            Ok(out)
        }
    }
}

pub fn decode_recovery_token(
    token: &str,
    passphrase: Option<&Zeroizing<String>>,
) -> Result<(String, Zeroizing<[u8; WORKSPACE_KEY_BYTES]>), ArlogError> {
    let trimmed = token.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_RECOVERY_TOKEN_BYTES {
        return Err(ArlogError::InvalidRecoveryToken {
            reason: "token is empty or exceeds 512 bytes",
        });
    }
    if let Some(b64) = trimmed.strip_prefix(RECOVERY_PREFIX_RAW) {
        let raw = Zeroizing::new(URL_SAFE_NO_PAD.decode(b64.as_bytes()).map_err(|_| {
            ArlogError::InvalidRecoveryToken {
                reason: "invalid base64url encoding",
            }
        })?);
        if raw.len() != RAW_RECOVERY_PAYLOAD_BYTES {
            return Err(ArlogError::InvalidRecoveryToken {
                reason: "unexpected raw recovery token length",
            });
        }
        let body = raw
            .get(..RAW_RECOVERY_PAYLOAD_BYTES - RECOVERY_CHECKSUM_BYTES)
            .ok_or(ArlogError::InvalidRecoveryToken {
                reason: "truncated recovery payload",
            })?;
        let expected_chk = raw
            .get(RAW_RECOVERY_PAYLOAD_BYTES - RECOVERY_CHECKSUM_BYTES..)
            .ok_or(ArlogError::InvalidRecoveryToken {
                reason: "missing recovery checksum",
            })?;
        if recovery_checksum(body).as_slice() != expected_chk {
            return Err(ArlogError::InvalidRecoveryToken {
                reason: "recovery token checksum mismatch (possible typo or corruption)",
            });
        }
        let ws_bytes = body
            .get(..WORKSPACE_ID_LEN)
            .ok_or(ArlogError::InvalidRecoveryToken {
                reason: "missing workspace_id",
            })?;
        let workspace_id = std::str::from_utf8(ws_bytes)
            .map_err(|_| ArlogError::InvalidRecoveryToken {
                reason: "workspace_id is not valid UTF-8",
            })?
            .to_owned();
        validate_workspace_id(&workspace_id).map_err(|_| ArlogError::InvalidRecoveryToken {
            reason: "embedded workspace_id is not a valid ULID",
        })?;
        let key_slice = body
            .get(WORKSPACE_ID_LEN..WORKSPACE_ID_LEN + WORKSPACE_KEY_BYTES)
            .ok_or(ArlogError::InvalidRecoveryToken {
                reason: "missing workspace key bytes",
            })?;
        let key: [u8; WORKSPACE_KEY_BYTES] =
            key_slice
                .try_into()
                .map_err(|_| ArlogError::InvalidRecoveryToken {
                    reason: "invalid workspace key byte length",
                })?;
        return Ok((workspace_id, Zeroizing::new(key)));
    }

    if let Some(b64) = trimmed.strip_prefix(RECOVERY_PREFIX_PASSPHRASE) {
        let raw = Zeroizing::new(URL_SAFE_NO_PAD.decode(b64.as_bytes()).map_err(|_| {
            ArlogError::InvalidRecoveryToken {
                reason: "invalid base64url encoding",
            }
        })?);
        if raw.len() != WRAPPED_RECOVERY_PAYLOAD_BYTES {
            return Err(ArlogError::InvalidRecoveryToken {
                reason: "unexpected passphrase-wrapped recovery token length",
            });
        }
        let body = raw
            .get(..WRAPPED_RECOVERY_PAYLOAD_BYTES - RECOVERY_CHECKSUM_BYTES)
            .ok_or(ArlogError::InvalidRecoveryToken {
                reason: "truncated recovery payload",
            })?;
        let expected_chk = raw
            .get(WRAPPED_RECOVERY_PAYLOAD_BYTES - RECOVERY_CHECKSUM_BYTES..)
            .ok_or(ArlogError::InvalidRecoveryToken {
                reason: "missing recovery checksum",
            })?;
        if recovery_checksum(body).as_slice() != expected_chk {
            return Err(ArlogError::InvalidRecoveryToken {
                reason: "recovery token checksum mismatch (possible typo or corruption)",
            });
        }
        let pass = passphrase.ok_or_else(|| ArlogError::KeystoreCryptoError {
            context: "decrypt recovery token",
            reason: "passphrase-protected recovery token requires --passphrase".to_owned(),
        })?;
        let ws_bytes = body
            .get(..WORKSPACE_ID_LEN)
            .ok_or(ArlogError::InvalidRecoveryToken {
                reason: "missing workspace_id",
            })?;
        let workspace_id = std::str::from_utf8(ws_bytes)
            .map_err(|_| ArlogError::InvalidRecoveryToken {
                reason: "workspace_id is not valid UTF-8",
            })?
            .to_owned();
        validate_workspace_id(&workspace_id).map_err(|_| ArlogError::InvalidRecoveryToken {
            reason: "embedded workspace_id is not a valid ULID",
        })?;
        let salt: [u8; KDF_SALT_BYTES] = body
            .get(WORKSPACE_ID_LEN..WORKSPACE_ID_LEN + KDF_SALT_BYTES)
            .and_then(|s| s.try_into().ok())
            .ok_or(ArlogError::InvalidRecoveryToken {
                reason: "missing KDF salt",
            })?;
        let nonce_start = WORKSPACE_ID_LEN + KDF_SALT_BYTES;
        let nonce: [u8; XCHACHA_NONCE_BYTES] = body
            .get(nonce_start..nonce_start + XCHACHA_NONCE_BYTES)
            .and_then(|s| s.try_into().ok())
            .ok_or(ArlogError::InvalidRecoveryToken {
                reason: "missing AEAD nonce",
            })?;
        let ct = body.get(nonce_start + XCHACHA_NONCE_BYTES..).ok_or(
            ArlogError::InvalidRecoveryToken {
                reason: "missing AEAD ciphertext",
            },
        )?;
        let kek = derive_argon2id_key(pass.as_bytes(), &salt)?;
        let aad = build_aad(RECOVERY_WRAPPED_AAD_PREFIX, &workspace_id);
        let pt = xchacha_decrypt(&kek, &nonce, ct, &aad)?;
        let key: [u8; WORKSPACE_KEY_BYTES] =
            pt.as_slice()
                .try_into()
                .map_err(|_| ArlogError::KeystoreCryptoError {
                    context: "decrypt recovery token",
                    reason: "decrypted key length mismatch".to_owned(),
                })?;
        return Ok((workspace_id, Zeroizing::new(key)));
    }

    Err(ArlogError::InvalidRecoveryToken {
        reason: "token must start with `arlog-rec-v2:` or `arlog-rec-v2p:`",
    })
}

fn recovery_checksum(body: &[u8]) -> [u8; RECOVERY_CHECKSUM_BYTES] {
    token_checksum(RECOVERY_CHECKSUM_DOMAIN, body)
}

fn token_checksum(domain: &[u8], body: &[u8]) -> [u8; RECOVERY_CHECKSUM_BYTES] {
    let mut h = blake3::Hasher::new();
    h.update(domain);
    h.update(body);
    let digest = h.finalize();
    let b = digest.as_bytes();
    [b[0], b[1], b[2], b[3]]
}

pub fn encode_root_token(
    workspace_id: &str,
    root_seed: &Zeroizing<[u8; ED25519_PUBKEY_BYTES]>,
    passphrase: Option<&Zeroizing<String>>,
) -> Result<Zeroizing<String>, ArlogError> {
    validate_workspace_id(workspace_id)?;
    match passphrase {
        None => {
            let mut raw = Zeroizing::new(Vec::with_capacity(RAW_RECOVERY_PAYLOAD_BYTES));
            raw.extend_from_slice(workspace_id.as_bytes());
            raw.extend_from_slice(root_seed.as_slice());
            let chk = token_checksum(ROOT_CHECKSUM_DOMAIN, &raw);
            raw.extend_from_slice(&chk);
            let encoded = Zeroizing::new(URL_SAFE_NO_PAD.encode(raw.as_slice()));
            let mut out = Zeroizing::new(String::with_capacity(
                ROOT_TOKEN_PREFIX_RAW.len().saturating_add(encoded.len()),
            ));
            out.push_str(ROOT_TOKEN_PREFIX_RAW);
            out.push_str(encoded.as_str());
            Ok(out)
        }
        Some(pass) => {
            if pass.is_empty() {
                return Err(ArlogError::InvalidInput {
                    field: "passphrase",
                    reason: "passphrase must not be empty",
                });
            }
            let mut salt = [0u8; KDF_SALT_BYTES];
            let mut nonce = [0u8; XCHACHA_NONCE_BYTES];
            fill_random(&mut salt)?;
            fill_random(&mut nonce)?;
            let kek = derive_argon2id_key(pass.as_bytes(), &salt)?;
            let aad = build_aad(ROOT_WRAPPED_AAD_PREFIX, workspace_id);
            let ct = xchacha_encrypt(&kek, &nonce, root_seed.as_slice(), &aad)?;
            let mut raw = Zeroizing::new(Vec::with_capacity(WRAPPED_RECOVERY_PAYLOAD_BYTES));
            raw.extend_from_slice(workspace_id.as_bytes());
            raw.extend_from_slice(&salt);
            raw.extend_from_slice(&nonce);
            raw.extend_from_slice(&ct);
            let chk = token_checksum(ROOT_CHECKSUM_DOMAIN, &raw);
            raw.extend_from_slice(&chk);
            let encoded = Zeroizing::new(URL_SAFE_NO_PAD.encode(raw.as_slice()));
            let mut out = Zeroizing::new(String::with_capacity(
                ROOT_TOKEN_PREFIX_PASSPHRASE
                    .len()
                    .saturating_add(encoded.len()),
            ));
            out.push_str(ROOT_TOKEN_PREFIX_PASSPHRASE);
            out.push_str(encoded.as_str());
            Ok(out)
        }
    }
}

pub fn decode_root_token(
    token: &str,
    passphrase: Option<&Zeroizing<String>>,
) -> Result<(String, Zeroizing<[u8; ED25519_PUBKEY_BYTES]>), ArlogError> {
    let trimmed = token.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_RELAY_TOKEN_BYTES {
        return Err(ArlogError::InvalidRecoveryToken {
            reason: "root token is empty or exceeds 512 bytes",
        });
    }
    if let Some(b64) = trimmed.strip_prefix(ROOT_TOKEN_PREFIX_RAW) {
        let raw = Zeroizing::new(URL_SAFE_NO_PAD.decode(b64.as_bytes()).map_err(|_| {
            ArlogError::InvalidRecoveryToken {
                reason: "invalid base64url encoding in root token",
            }
        })?);
        if raw.len() != RAW_RECOVERY_PAYLOAD_BYTES {
            return Err(ArlogError::InvalidRecoveryToken {
                reason: "unexpected raw root token length",
            });
        }
        let body = raw
            .get(..RAW_RECOVERY_PAYLOAD_BYTES - RECOVERY_CHECKSUM_BYTES)
            .ok_or(ArlogError::InvalidRecoveryToken {
                reason: "truncated root token payload",
            })?;
        let expected_chk = raw
            .get(RAW_RECOVERY_PAYLOAD_BYTES - RECOVERY_CHECKSUM_BYTES..)
            .ok_or(ArlogError::InvalidRecoveryToken {
                reason: "missing root token checksum",
            })?;
        if token_checksum(ROOT_CHECKSUM_DOMAIN, body).as_slice() != expected_chk {
            return Err(ArlogError::InvalidRecoveryToken {
                reason: "root token checksum mismatch (possible typo or corruption)",
            });
        }
        let ws_bytes = body
            .get(..WORKSPACE_ID_LEN)
            .ok_or(ArlogError::InvalidRecoveryToken {
                reason: "missing workspace_id in root token",
            })?;
        let workspace_id = std::str::from_utf8(ws_bytes)
            .map_err(|_| ArlogError::InvalidRecoveryToken {
                reason: "workspace_id in root token is not valid UTF-8",
            })?
            .to_owned();
        validate_workspace_id(&workspace_id).map_err(|_| ArlogError::InvalidRecoveryToken {
            reason: "embedded workspace_id is not a valid ULID",
        })?;
        let seed_slice = body
            .get(WORKSPACE_ID_LEN..WORKSPACE_ID_LEN + ED25519_PUBKEY_BYTES)
            .ok_or(ArlogError::InvalidRecoveryToken {
                reason: "missing root seed bytes",
            })?;
        let seed: [u8; ED25519_PUBKEY_BYTES] =
            seed_slice
                .try_into()
                .map_err(|_| ArlogError::InvalidRecoveryToken {
                    reason: "invalid root seed byte length",
                })?;
        return Ok((workspace_id, Zeroizing::new(seed)));
    }

    if let Some(b64) = trimmed.strip_prefix(ROOT_TOKEN_PREFIX_PASSPHRASE) {
        let raw = Zeroizing::new(URL_SAFE_NO_PAD.decode(b64.as_bytes()).map_err(|_| {
            ArlogError::InvalidRecoveryToken {
                reason: "invalid base64url encoding in root token",
            }
        })?);
        if raw.len() != WRAPPED_RECOVERY_PAYLOAD_BYTES {
            return Err(ArlogError::InvalidRecoveryToken {
                reason: "unexpected passphrase-wrapped root token length",
            });
        }
        let body = raw
            .get(..WRAPPED_RECOVERY_PAYLOAD_BYTES - RECOVERY_CHECKSUM_BYTES)
            .ok_or(ArlogError::InvalidRecoveryToken {
                reason: "truncated root token payload",
            })?;
        let expected_chk = raw
            .get(WRAPPED_RECOVERY_PAYLOAD_BYTES - RECOVERY_CHECKSUM_BYTES..)
            .ok_or(ArlogError::InvalidRecoveryToken {
                reason: "missing root token checksum",
            })?;
        if token_checksum(ROOT_CHECKSUM_DOMAIN, body).as_slice() != expected_chk {
            return Err(ArlogError::InvalidRecoveryToken {
                reason: "root token checksum mismatch (possible typo or corruption)",
            });
        }
        let pass = passphrase.ok_or_else(|| ArlogError::KeystoreCryptoError {
            context: "decrypt root token",
            reason: "passphrase-protected root token requires --passphrase".to_owned(),
        })?;
        let ws_bytes = body
            .get(..WORKSPACE_ID_LEN)
            .ok_or(ArlogError::InvalidRecoveryToken {
                reason: "missing workspace_id in root token",
            })?;
        let workspace_id = std::str::from_utf8(ws_bytes)
            .map_err(|_| ArlogError::InvalidRecoveryToken {
                reason: "workspace_id in root token is not valid UTF-8",
            })?
            .to_owned();
        validate_workspace_id(&workspace_id).map_err(|_| ArlogError::InvalidRecoveryToken {
            reason: "embedded workspace_id is not a valid ULID",
        })?;
        let salt: [u8; KDF_SALT_BYTES] = body
            .get(WORKSPACE_ID_LEN..WORKSPACE_ID_LEN + KDF_SALT_BYTES)
            .and_then(|s| s.try_into().ok())
            .ok_or(ArlogError::InvalidRecoveryToken {
                reason: "missing KDF salt in root token",
            })?;
        let nonce_start = WORKSPACE_ID_LEN + KDF_SALT_BYTES;
        let nonce: [u8; XCHACHA_NONCE_BYTES] = body
            .get(nonce_start..nonce_start + XCHACHA_NONCE_BYTES)
            .and_then(|s| s.try_into().ok())
            .ok_or(ArlogError::InvalidRecoveryToken {
                reason: "missing AEAD nonce in root token",
            })?;
        let ct = body.get(nonce_start + XCHACHA_NONCE_BYTES..).ok_or(
            ArlogError::InvalidRecoveryToken {
                reason: "missing AEAD ciphertext in root token",
            },
        )?;
        let kek = derive_argon2id_key(pass.as_bytes(), &salt)?;
        let aad = build_aad(ROOT_WRAPPED_AAD_PREFIX, &workspace_id);
        let pt = xchacha_decrypt(&kek, &nonce, ct, &aad)?;
        let seed: [u8; ED25519_PUBKEY_BYTES] =
            pt.as_slice()
                .try_into()
                .map_err(|_| ArlogError::KeystoreCryptoError {
                    context: "decrypt root token",
                    reason: "decrypted root seed length mismatch".to_owned(),
                })?;
        return Ok((workspace_id, Zeroizing::new(seed)));
    }

    Err(ArlogError::InvalidRecoveryToken {
        reason: "root token must start with `arlog-root-v2:` or `arlog-root-v2p:`",
    })
}
