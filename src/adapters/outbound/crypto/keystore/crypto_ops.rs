use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

use crate::core::domain::{WORKSPACE_KEY_BYTES, validate_machine_id};
use crate::error::ArlogError;

use super::{KDF_SALT_BYTES, XCHACHA_NONCE_BYTES};

pub(super) fn derive_argon2id_key(
    passphrase: &[u8],
    salt: &[u8; KDF_SALT_BYTES],
) -> Result<Zeroizing<[u8; WORKSPACE_KEY_BYTES]>, ArlogError> {
    // OWASP interactive Argon2id parameters (19 MiB RAM, 2 iterations, 1 lane).
    let params = Params::new(19_456, 2, 1, Some(WORKSPACE_KEY_BYTES)).map_err(|err| {
        ArlogError::KeystoreCryptoError {
            context: "configure Argon2id parameters",
            reason: err.to_string(),
        }
    })?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = Zeroizing::new([0u8; WORKSPACE_KEY_BYTES]);
    argon2
        .hash_password_into(passphrase, salt, out.as_mut())
        .map_err(|err| ArlogError::KeystoreCryptoError {
            context: "derive key with Argon2id",
            reason: err.to_string(),
        })?;
    Ok(out)
}

pub(super) fn xchacha_encrypt(
    key: &Zeroizing<[u8; WORKSPACE_KEY_BYTES]>,
    nonce: &[u8; XCHACHA_NONCE_BYTES],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, ArlogError> {
    let cipher = XChaCha20Poly1305::new(key.as_slice().into());
    let xnonce = XNonce::from_slice(nonce);
    cipher
        .encrypt(
            xnonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| ArlogError::KeystoreCryptoError {
            context: "XChaCha20-Poly1305 encrypt",
            reason: "AEAD encryption failed".to_owned(),
        })
}

pub(super) fn xchacha_decrypt(
    key: &Zeroizing<[u8; WORKSPACE_KEY_BYTES]>,
    nonce: &[u8; XCHACHA_NONCE_BYTES],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, ArlogError> {
    let cipher = XChaCha20Poly1305::new(key.as_slice().into());
    let xnonce = XNonce::from_slice(nonce);
    let pt = cipher
        .decrypt(
            xnonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| ArlogError::KeystoreCryptoError {
            context: "XChaCha20-Poly1305 decrypt",
            reason: "authentication failed (wrong passphrase or corrupted ciphertext)".to_owned(),
        })?;
    Ok(Zeroizing::new(pt))
}

pub(super) fn build_aad(prefix: &[u8], workspace_id: &str) -> Vec<u8> {
    let mut aad = Vec::with_capacity(prefix.len().saturating_add(workspace_id.len()));
    aad.extend_from_slice(prefix);
    aad.extend_from_slice(workspace_id.as_bytes());
    aad
}

pub(super) fn decode_fixed<const N: usize>(
    b64: &str,
    label: &'static str,
) -> Result<[u8; N], ArlogError> {
    let raw =
        URL_SAFE_NO_PAD
            .decode(b64.as_bytes())
            .map_err(|_| ArlogError::KeystoreCryptoError {
                context: label,
                reason: "invalid base64url encoding".to_owned(),
            })?;
    raw.as_slice()
        .try_into()
        .map_err(|_| ArlogError::KeystoreCryptoError {
            context: label,
            reason: format!("expected exactly {N} bytes"),
        })
}

pub fn fill_random(dest: &mut [u8]) -> Result<(), ArlogError> {
    getrandom::fill(dest).map_err(|err| ArlogError::KeystoreCryptoError {
        context: "OS CSPRNG entropy",
        reason: err.to_string(),
    })
}

pub(super) fn default_machine_id() -> Result<String, ArlogError> {
    let host_raw = std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("COMPUTERNAME"))
        .unwrap_or_else(|_| "machine".to_owned());
    let mut sanitized: String = host_raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    sanitized = sanitized
        .trim_matches(|c| matches!(c, '.' | '-'))
        .to_owned();
    while sanitized.contains("..") {
        sanitized = sanitized.replace("..", ".");
    }
    if sanitized.is_empty() {
        sanitized = "machine".to_owned();
    }
    if sanitized.len() > 48 {
        sanitized.truncate(48);
        sanitized = sanitized.trim_end_matches('.').to_owned();
    }
    let mut rand_suffix = [0u8; 4];
    fill_random(&mut rand_suffix)?;
    let suffix_hex = format!(
        "{:02x}{:02x}{:02x}{:02x}",
        rand_suffix[0], rand_suffix[1], rand_suffix[2], rand_suffix[3]
    );
    let candidate = format!("{sanitized}-{suffix_hex}");
    if validate_machine_id(&candidate).is_ok() {
        return Ok(candidate);
    }
    let fallback = format!("machine-{suffix_hex}");
    validate_machine_id(&fallback)?;
    Ok(fallback)
}
