use std::fmt;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};

use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;
use zeroize::{Zeroize, Zeroizing};

use crate::adapters::outbound::filestore::ARLOG_DIR_NAME;
use crate::adapters::outbound::filestore::io::sync_dir;
use crate::adapters::outbound::policy_seal::resolve_user_config_dir_with_legacy;
use crate::core::domain::{
    ED25519_PUBKEY_BYTES, MAX_KEYSTORE_FILE_BYTES, MAX_RECOVERY_TOKEN_BYTES, MAX_RELAY_TOKEN_BYTES,
    ROOT_TOKEN_PREFIX_PASSPHRASE, ROOT_TOKEN_PREFIX_RAW, WORKSPACE_KEY_BYTES, validate_key_id,
    validate_machine_id, validate_workspace_id,
};
use crate::core::ports::EventSigner;
use crate::error::ArlogError;

use super::attestation::{Ed25519EventSigner, compute_key_id};
use super::relay_auth::Ed25519RootSigner;

pub const KEYSTORE_ENV_VAR: &str = "ARLOG_KEYSTORE_DIR";
pub const RECOVERY_PREFIX_RAW: &str = "arlog-rec-v2:";
pub const RECOVERY_PREFIX_PASSPHRASE: &str = "arlog-rec-v2p:";

const DEVICE_KEY_FILE: &str = "device.json";
const WORKSPACES_DIR: &str = "workspaces";
const ROOTS_DIR: &str = "roots";
const KEYSTORE_FORMAT_V1: u16 = 1;
const KDF_SALT_BYTES: usize = 16;
const XCHACHA_NONCE_BYTES: usize = 24;
const AEAD_TAG_BYTES: usize = 16;
const RECOVERY_CHECKSUM_BYTES: usize = 4;
const WORKSPACE_ID_LEN: usize = 26;
const RAW_RECOVERY_PAYLOAD_BYTES: usize =
    WORKSPACE_ID_LEN + WORKSPACE_KEY_BYTES + RECOVERY_CHECKSUM_BYTES; // 62
const WRAPPED_RECOVERY_PAYLOAD_BYTES: usize = WORKSPACE_ID_LEN
    + KDF_SALT_BYTES
    + XCHACHA_NONCE_BYTES
    + WORKSPACE_KEY_BYTES
    + AEAD_TAG_BYTES
    + RECOVERY_CHECKSUM_BYTES; // 118

const WORKSPACE_KEY_AAD_PREFIX: &[u8] = b"arlog-wskey-v1\0";
const ROOT_KEY_AAD_PREFIX: &[u8] = b"arlog-rootkey-v1\0";
const RECOVERY_WRAPPED_AAD_PREFIX: &[u8] = b"arlog-rec-v2p\0";
const RECOVERY_CHECKSUM_DOMAIN: &[u8] = b"arlog-rec-chk-v2\0";
const ROOT_WRAPPED_AAD_PREFIX: &[u8] = b"arlog-root-v2p\0";
const ROOT_CHECKSUM_DOMAIN: &[u8] = b"arlog-root-chk-v2\0";

#[derive(Clone, Serialize, Deserialize)]
pub struct DeviceKeyFile {
    pub format_version: u16,
    pub machine_id: String,
    pub key_id: String,
    pub public_key_b64: String,
    pub signing_seed_b64: String,
}

impl fmt::Debug for DeviceKeyFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceKeyFile")
            .field("format_version", &self.format_version)
            .field("machine_id", &self.machine_id)
            .field("key_id", &self.key_id)
            .field("public_key_b64", &self.public_key_b64)
            .field("signing_seed_b64", &"[REDACTED_KEY]")
            .finish()
    }
}

impl Drop for DeviceKeyFile {
    fn drop(&mut self) {
        self.signing_seed_b64.zeroize();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkspaceKeyProtection {
    Raw,
    Argon2idXchacha20poly1305,
}

const KEY_KIND_WORKSPACE_E2EE: &str = "workspace_e2ee";
const KEY_KIND_ROOT_ED25519: &str = "root_ed25519";

#[derive(Clone, Serialize, Deserialize)]
struct WorkspaceKeyFile {
    format_version: u16,
    workspace_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    key_kind: Option<String>,
    protection: WorkspaceKeyProtection,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    salt_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    nonce_b64: Option<String>,
    key_b64: String,
}

impl fmt::Debug for WorkspaceKeyFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WorkspaceKeyFile")
            .field("format_version", &self.format_version)
            .field("workspace_id", &self.workspace_id)
            .field("protection", &self.protection)
            .field("key_b64", &"[REDACTED_KEY]")
            .finish()
    }
}

impl Drop for WorkspaceKeyFile {
    fn drop(&mut self) {
        self.key_b64.zeroize();
    }
}

#[derive(Debug, Clone)]
pub struct FileKeystore {
    root: PathBuf,
    workspace_root_canonical: PathBuf,
    legacy_root: Option<PathBuf>,
}

pub fn resolve_keystore_dir_with_legacy() -> Result<(PathBuf, Option<PathBuf>), ArlogError> {
    resolve_user_config_dir_with_legacy(
        KEYSTORE_ENV_VAR,
        "keystore",
        |k| std::env::var(k).ok(),
        cfg!(windows),
    )
    .map_err(|reason| ArlogError::KeystoreSecurityViolation { reason })
}

pub fn resolve_keystore_dir() -> Result<PathBuf, ArlogError> {
    resolve_keystore_dir_with_legacy().map(|(primary, _)| primary)
}

impl FileKeystore {
    pub fn open_for_workspace(
        keystore_root: PathBuf,
        workspace_root: &Path,
    ) -> Result<Self, ArlogError> {
        let legacy_root = resolve_keystore_dir_with_legacy()
            .ok()
            .and_then(|(primary, legacy)| (primary == keystore_root).then_some(legacy).flatten());
        let (canonical_ks, canonical_ws) =
            validate_keystore_outside_workspace(&keystore_root, workspace_root)?;
        // Also pre-validate `workspaces/` and `roots/` subdirs if they already exist (blocks symlinked subdirs).
        let ws_subdir = canonical_ks.join(WORKSPACES_DIR);
        let roots_subdir = canonical_ks.join(ROOTS_DIR);
        validate_existing_dir_safe(&canonical_ks, &canonical_ws)?;
        validate_existing_dir_safe(&ws_subdir, &canonical_ws)?;
        validate_existing_dir_safe(&roots_subdir, &canonical_ws)?;
        Ok(Self {
            root: canonical_ks,
            workspace_root_canonical: canonical_ws,
            legacy_root,
        })
    }

    pub fn with_legacy_root(mut self, legacy_root: Option<PathBuf>) -> Self {
        self.legacy_root = legacy_root;
        self
    }

    fn fail_if_legacy_exists(
        &self,
        rel_path: &Path,
        primary_path: &Path,
    ) -> Result<(), ArlogError> {
        if let Some(leg_root) = &self.legacy_root {
            let leg_path = leg_root.join(rel_path);
            if fs::symlink_metadata(&leg_path).is_ok() {
                return Err(ArlogError::KeystoreSecurityViolation {
                    reason: format!(
                        "legacy Windows keystore found at `{}` while primary keystore at `{}` is missing; move files to `{}` or set `{KEYSTORE_ENV_VAR}`",
                        leg_path.display(),
                        primary_path.display(),
                        self.root.display()
                    ),
                });
            }
        }
        Ok(())
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn device_path(&self) -> PathBuf {
        self.root.join(DEVICE_KEY_FILE)
    }

    fn workspaces_dir(&self) -> PathBuf {
        self.root.join(WORKSPACES_DIR)
    }

    fn roots_dir(&self) -> PathBuf {
        self.root.join(ROOTS_DIR)
    }

    fn workspace_key_path(&self, workspace_id: &str) -> PathBuf {
        self.workspaces_dir().join(format!("{workspace_id}.json"))
    }

    fn root_key_path(&self, workspace_id: &str) -> PathBuf {
        self.roots_dir().join(format!("{workspace_id}.json"))
    }

    fn ensure_root_dirs(&self) -> Result<(), ArlogError> {
        ensure_owner_only_dir_safe(&self.root, &self.workspace_root_canonical)?;
        ensure_owner_only_dir_safe(&self.workspaces_dir(), &self.workspace_root_canonical)?;
        Ok(())
    }

    fn ensure_root_authority_dirs(&self) -> Result<(), ArlogError> {
        ensure_owner_only_dir_safe(&self.root, &self.workspace_root_canonical)?;
        ensure_owner_only_dir_safe(&self.roots_dir(), &self.workspace_root_canonical)?;
        Ok(())
    }

    fn verify_dirs_before_read(&self) -> Result<(), ArlogError> {
        validate_existing_dir_safe(&self.root, &self.workspace_root_canonical)?;
        validate_existing_dir_safe(&self.workspaces_dir(), &self.workspace_root_canonical)?;
        validate_existing_dir_safe(&self.roots_dir(), &self.workspace_root_canonical)?;
        Ok(())
    }

    pub fn load_or_create_device(
        &self,
        requested_machine_id: Option<&str>,
    ) -> Result<(Ed25519EventSigner, bool), ArlogError> {
        if let Some(req_id) = requested_machine_id {
            validate_machine_id(req_id)?;
        }
        let dev_path = self.device_path();
        match fs::symlink_metadata(&dev_path) {
            Ok(_) => {
                let signer = self.load_device_signer()?;
                if let Some(req_id) = requested_machine_id
                    && signer.machine_id() != Some(req_id)
                {
                    return Err(ArlogError::InvalidInput {
                        field: "id",
                        reason: "existing local device identity has a different machine_id",
                    });
                }
                return Ok((signer, false));
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                self.fail_if_legacy_exists(Path::new(DEVICE_KEY_FILE), &dev_path)?;
            }
            Err(source) => {
                return Err(ArlogError::Io {
                    context: "stat device key file",
                    source,
                });
            }
        }
        let machine_id = match requested_machine_id {
            Some(id) => id.to_owned(),
            None => default_machine_id()?,
        };
        let mut seed = Zeroizing::new([0u8; ED25519_PUBKEY_BYTES]);
        fill_random(seed.as_mut())?;
        let signing_key = SigningKey::from_bytes(&seed);
        let pub_bytes = signing_key.verifying_key().to_bytes();
        let key_id = compute_key_id(&pub_bytes);
        let public_key_b64 = URL_SAFE_NO_PAD.encode(pub_bytes);
        let signing_seed_b64 = URL_SAFE_NO_PAD.encode(seed.as_slice());

        let file_obj = DeviceKeyFile {
            format_version: KEYSTORE_FORMAT_V1,
            machine_id: machine_id.clone(),
            key_id,
            public_key_b64,
            signing_seed_b64,
        };
        let serialized =
            Zeroizing::new(serde_json::to_vec_pretty(&file_obj).map_err(|source| {
                ArlogError::Serialization {
                    context: "serialize device key file",
                    source,
                }
            })?);
        drop(file_obj);
        self.ensure_root_dirs()?;
        atomic_write_owner_only(&self.root, &dev_path, &serialized, "write device key")?;
        let signer = Ed25519EventSigner::from_seed(machine_id, seed)?;
        Ok((signer, true))
    }

    pub fn load_device_signer(&self) -> Result<Ed25519EventSigner, ArlogError> {
        self.verify_dirs_before_read()?;
        let dev_path = self.device_path();
        match fs::symlink_metadata(&dev_path) {
            Ok(_) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                self.fail_if_legacy_exists(Path::new(DEVICE_KEY_FILE), &dev_path)?;
                return Err(ArlogError::MachineNotInitialized);
            }
            Err(source) => {
                return Err(ArlogError::Io {
                    context: "stat device key file",
                    source,
                });
            }
        }
        let raw = read_owner_only_bounded(&dev_path, MAX_KEYSTORE_FILE_BYTES, "read device key")?;
        let parsed: DeviceKeyFile =
            serde_json::from_slice(&raw).map_err(|source| ArlogError::Serialization {
                context: "parse device key file",
                source,
            })?;
        if parsed.format_version != KEYSTORE_FORMAT_V1 {
            return Err(ArlogError::UnsupportedSchemaVersion {
                found: parsed.format_version,
                expected: KEYSTORE_FORMAT_V1,
            });
        }
        validate_machine_id(&parsed.machine_id)?;
        validate_key_id(&parsed.key_id)?;
        let seed_vec = Zeroizing::new(
            URL_SAFE_NO_PAD
                .decode(parsed.signing_seed_b64.as_bytes())
                .map_err(|_| ArlogError::KeystoreCryptoError {
                    context: "decode device signing seed",
                    reason: "invalid base64url encoding".to_owned(),
                })?,
        );
        let seed_arr: [u8; ED25519_PUBKEY_BYTES] =
            seed_vec
                .as_slice()
                .try_into()
                .map_err(|_| ArlogError::KeystoreCryptoError {
                    context: "decode device signing seed",
                    reason: "expected exactly 32 seed bytes".to_owned(),
                })?;
        let signer =
            Ed25519EventSigner::from_seed(parsed.machine_id.clone(), Zeroizing::new(seed_arr))?;
        if signer.key_id() != parsed.key_id || signer.public_key_b64() != parsed.public_key_b64 {
            return Err(ArlogError::KeystoreCryptoError {
                context: "verify device key consistency",
                reason: "stored public key or key_id does not match signing seed".to_owned(),
            });
        }
        Ok(signer)
    }

    pub fn has_workspace_key(&self, workspace_id: &str) -> bool {
        if validate_workspace_id(workspace_id).is_err() {
            return false;
        }
        fs::symlink_metadata(self.workspace_key_path(workspace_id))
            .is_ok_and(|m| m.file_type().is_file())
    }

    pub fn create_workspace_key(
        &self,
        workspace_id: &str,
        passphrase: Option<&Zeroizing<String>>,
    ) -> Result<Zeroizing<[u8; WORKSPACE_KEY_BYTES]>, ArlogError> {
        validate_workspace_id(workspace_id)?;
        let mut key = Zeroizing::new([0u8; WORKSPACE_KEY_BYTES]);
        fill_random(key.as_mut())?;
        self.save_workspace_key(workspace_id, &key, passphrase)?;
        Ok(key)
    }

    pub fn save_workspace_key(
        &self,
        workspace_id: &str,
        master_key: &Zeroizing<[u8; WORKSPACE_KEY_BYTES]>,
        passphrase: Option<&Zeroizing<String>>,
    ) -> Result<(), ArlogError> {
        validate_workspace_id(workspace_id)?;
        let record = match passphrase {
            None => WorkspaceKeyFile {
                format_version: KEYSTORE_FORMAT_V1,
                workspace_id: workspace_id.to_owned(),
                key_kind: Some(KEY_KIND_WORKSPACE_E2EE.to_owned()),
                protection: WorkspaceKeyProtection::Raw,
                salt_b64: None,
                nonce_b64: None,
                key_b64: URL_SAFE_NO_PAD.encode(master_key.as_slice()),
            },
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
                let aad = build_aad(WORKSPACE_KEY_AAD_PREFIX, workspace_id);
                let ct = xchacha_encrypt(&kek, &nonce, master_key.as_slice(), &aad)?;
                WorkspaceKeyFile {
                    format_version: KEYSTORE_FORMAT_V1,
                    workspace_id: workspace_id.to_owned(),
                    key_kind: Some(KEY_KIND_WORKSPACE_E2EE.to_owned()),
                    protection: WorkspaceKeyProtection::Argon2idXchacha20poly1305,
                    salt_b64: Some(URL_SAFE_NO_PAD.encode(salt)),
                    nonce_b64: Some(URL_SAFE_NO_PAD.encode(nonce)),
                    key_b64: URL_SAFE_NO_PAD.encode(&ct),
                }
            }
        };
        let serialized = Zeroizing::new(serde_json::to_vec_pretty(&record).map_err(|source| {
            ArlogError::Serialization {
                context: "serialize workspace key file",
                source,
            }
        })?);
        drop(record);
        self.ensure_root_dirs()?;
        atomic_write_owner_only(
            &self.workspaces_dir(),
            &self.workspace_key_path(workspace_id),
            &serialized,
            "write workspace key",
        )
    }

    pub fn load_workspace_key(
        &self,
        workspace_id: &str,
        passphrase: Option<&Zeroizing<String>>,
    ) -> Result<Zeroizing<[u8; WORKSPACE_KEY_BYTES]>, ArlogError> {
        validate_workspace_id(workspace_id)?;
        self.verify_dirs_before_read()?;
        let path = self.workspace_key_path(workspace_id);
        match fs::symlink_metadata(&path) {
            Ok(_) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                let rel = Path::new(WORKSPACES_DIR).join(format!("{workspace_id}.json"));
                self.fail_if_legacy_exists(&rel, &path)?;
                return Err(ArlogError::KeystoreCryptoError {
                    context: "load workspace key",
                    reason: format!(
                        "no workspace E2EE key found for `{workspace_id}` (run `arlog key import-recovery` or `arlog machine init`)"
                    ),
                });
            }
            Err(source) => {
                return Err(ArlogError::Io {
                    context: "stat workspace key file",
                    source,
                });
            }
        }
        let raw = read_owner_only_bounded(&path, MAX_KEYSTORE_FILE_BYTES, "read workspace key")?;
        let parsed: WorkspaceKeyFile =
            serde_json::from_slice(&raw).map_err(|source| ArlogError::Serialization {
                context: "parse workspace key file",
                source,
            })?;
        if parsed.format_version != KEYSTORE_FORMAT_V1 {
            return Err(ArlogError::UnsupportedSchemaVersion {
                found: parsed.format_version,
                expected: KEYSTORE_FORMAT_V1,
            });
        }
        if parsed.workspace_id != workspace_id {
            return Err(ArlogError::KeystoreCryptoError {
                context: "verify workspace key metadata",
                reason: "workspace_id mismatch inside keystore file".to_owned(),
            });
        }
        if !matches!(
            parsed.key_kind.as_deref(),
            None | Some(KEY_KIND_WORKSPACE_E2EE)
        ) {
            return Err(ArlogError::KeystoreCryptoError {
                context: "verify workspace key kind",
                reason: "keystore file is not a workspace E2EE key".to_owned(),
            });
        }
        match parsed.protection {
            WorkspaceKeyProtection::Raw => {
                let decoded =
                    Zeroizing::new(URL_SAFE_NO_PAD.decode(parsed.key_b64.as_bytes()).map_err(
                        |_| ArlogError::KeystoreCryptoError {
                            context: "decode raw workspace key",
                            reason: "invalid base64url encoding".to_owned(),
                        },
                    )?);
                let arr: [u8; WORKSPACE_KEY_BYTES] =
                    decoded
                        .as_slice()
                        .try_into()
                        .map_err(|_| ArlogError::KeystoreCryptoError {
                            context: "decode raw workspace key",
                            reason: "expected exactly 32 key bytes".to_owned(),
                        })?;
                Ok(Zeroizing::new(arr))
            }
            WorkspaceKeyProtection::Argon2idXchacha20poly1305 => {
                let pass = passphrase.ok_or_else(|| ArlogError::KeystoreCryptoError {
                    context: "unlock passphrase-protected workspace key",
                    reason: "workspace key is passphrase-protected; provide passphrase".to_owned(),
                })?;
                let salt_b64 =
                    parsed
                        .salt_b64
                        .as_deref()
                        .ok_or_else(|| ArlogError::KeystoreCryptoError {
                            context: "parse workspace key salt",
                            reason: "missing salt_b64".to_owned(),
                        })?;
                let nonce_b64 =
                    parsed
                        .nonce_b64
                        .as_deref()
                        .ok_or_else(|| ArlogError::KeystoreCryptoError {
                            context: "parse workspace key nonce",
                            reason: "missing nonce_b64".to_owned(),
                        })?;
                let salt = decode_fixed::<KDF_SALT_BYTES>(salt_b64, "workspace key salt")?;
                let nonce = decode_fixed::<XCHACHA_NONCE_BYTES>(nonce_b64, "workspace key nonce")?;
                let ct = URL_SAFE_NO_PAD
                    .decode(parsed.key_b64.as_bytes())
                    .map_err(|_| ArlogError::KeystoreCryptoError {
                        context: "decode encrypted workspace key",
                        reason: "invalid base64url ciphertext".to_owned(),
                    })?;
                let kek = derive_argon2id_key(pass.as_bytes(), &salt)?;
                let aad = build_aad(WORKSPACE_KEY_AAD_PREFIX, workspace_id);
                let pt = xchacha_decrypt(&kek, &nonce, &ct, &aad)?;
                let arr: [u8; WORKSPACE_KEY_BYTES] =
                    pt.as_slice()
                        .try_into()
                        .map_err(|_| ArlogError::KeystoreCryptoError {
                            context: "decrypt workspace key",
                            reason: "decrypted key must be exactly 32 bytes".to_owned(),
                        })?;
                Ok(Zeroizing::new(arr))
            }
        }
    }

    pub fn has_root_key(&self, workspace_id: &str) -> bool {
        if validate_workspace_id(workspace_id).is_err() || self.verify_dirs_before_read().is_err() {
            return false;
        }
        fs::symlink_metadata(self.root_key_path(workspace_id))
            .is_ok_and(|m| m.file_type().is_file())
    }

    /// Initialize a dedicated workspace root Ed25519 keypair in `roots/<workspace_id>.json`
    /// if absent, or load the existing one. Returns `(Ed25519RootSigner, created_new)`.
    pub fn init_or_load_root_key(
        &self,
        workspace_id: &str,
        passphrase: Option<&Zeroizing<String>>,
    ) -> Result<(Ed25519RootSigner, bool), ArlogError> {
        validate_workspace_id(workspace_id)?;
        let path = self.root_key_path(workspace_id);
        match fs::symlink_metadata(&path) {
            Ok(_) => {
                let signer = self.load_root_signer(workspace_id, passphrase)?;
                return Ok((signer, false));
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                let rel = Path::new(ROOTS_DIR).join(format!("{workspace_id}.json"));
                self.fail_if_legacy_exists(&rel, &path)?;
            }
            Err(source) => {
                return Err(ArlogError::Io {
                    context: "stat workspace root key file",
                    source,
                });
            }
        }
        let mut seed = Zeroizing::new([0u8; ED25519_PUBKEY_BYTES]);
        fill_random(seed.as_mut())?;
        self.store_root_seed(workspace_id, &seed, passphrase)?;
        let signer = Ed25519RootSigner::from_seed(workspace_id.to_owned(), seed)?;
        Ok((signer, true))
    }

    pub fn store_root_seed(
        &self,
        workspace_id: &str,
        root_seed: &Zeroizing<[u8; ED25519_PUBKEY_BYTES]>,
        passphrase: Option<&Zeroizing<String>>,
    ) -> Result<(), ArlogError> {
        validate_workspace_id(workspace_id)?;
        let record = match passphrase {
            None => WorkspaceKeyFile {
                format_version: KEYSTORE_FORMAT_V1,
                workspace_id: workspace_id.to_owned(),
                key_kind: Some(KEY_KIND_ROOT_ED25519.to_owned()),
                protection: WorkspaceKeyProtection::Raw,
                salt_b64: None,
                nonce_b64: None,
                key_b64: URL_SAFE_NO_PAD.encode(root_seed.as_slice()),
            },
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
                let aad = build_aad(ROOT_KEY_AAD_PREFIX, workspace_id);
                let ct = xchacha_encrypt(&kek, &nonce, root_seed.as_slice(), &aad)?;
                WorkspaceKeyFile {
                    format_version: KEYSTORE_FORMAT_V1,
                    workspace_id: workspace_id.to_owned(),
                    key_kind: Some(KEY_KIND_ROOT_ED25519.to_owned()),
                    protection: WorkspaceKeyProtection::Argon2idXchacha20poly1305,
                    salt_b64: Some(URL_SAFE_NO_PAD.encode(salt)),
                    nonce_b64: Some(URL_SAFE_NO_PAD.encode(nonce)),
                    key_b64: URL_SAFE_NO_PAD.encode(&ct),
                }
            }
        };
        let serialized = Zeroizing::new(serde_json::to_vec_pretty(&record).map_err(|source| {
            ArlogError::Serialization {
                context: "serialize workspace root key file",
                source,
            }
        })?);
        drop(record);
        self.ensure_root_authority_dirs()?;
        atomic_write_owner_only(
            &self.roots_dir(),
            &self.root_key_path(workspace_id),
            &serialized,
            "write workspace root key",
        )
    }

    pub fn load_root_seed(
        &self,
        workspace_id: &str,
        passphrase: Option<&Zeroizing<String>>,
    ) -> Result<Zeroizing<[u8; ED25519_PUBKEY_BYTES]>, ArlogError> {
        validate_workspace_id(workspace_id)?;
        self.verify_dirs_before_read()?;
        let path = self.root_key_path(workspace_id);
        match fs::symlink_metadata(&path) {
            Ok(_) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                let rel = Path::new(ROOTS_DIR).join(format!("{workspace_id}.json"));
                self.fail_if_legacy_exists(&rel, &path)?;
                return Err(ArlogError::KeystoreCryptoError {
                    context: "load workspace root key",
                    reason: format!(
                        "no workspace root key found for `{workspace_id}` (run `arlog key init-root` or `arlog key import-root`)"
                    ),
                });
            }
            Err(source) => {
                return Err(ArlogError::Io {
                    context: "stat workspace root key file",
                    source,
                });
            }
        }
        let raw =
            read_owner_only_bounded(&path, MAX_KEYSTORE_FILE_BYTES, "read workspace root key")?;
        let parsed: WorkspaceKeyFile =
            serde_json::from_slice(&raw).map_err(|source| ArlogError::Serialization {
                context: "parse workspace root key file",
                source,
            })?;
        if parsed.format_version != KEYSTORE_FORMAT_V1 {
            return Err(ArlogError::UnsupportedSchemaVersion {
                found: parsed.format_version,
                expected: KEYSTORE_FORMAT_V1,
            });
        }
        if parsed.workspace_id != workspace_id {
            return Err(ArlogError::KeystoreCryptoError {
                context: "verify workspace root key metadata",
                reason: "workspace_id mismatch inside root keystore file".to_owned(),
            });
        }
        if parsed.key_kind.as_deref() != Some(KEY_KIND_ROOT_ED25519) {
            return Err(ArlogError::KeystoreCryptoError {
                context: "verify workspace root key kind",
                reason: "keystore file is not a workspace root Ed25519 key".to_owned(),
            });
        }
        match parsed.protection {
            WorkspaceKeyProtection::Raw => {
                let decoded =
                    Zeroizing::new(URL_SAFE_NO_PAD.decode(parsed.key_b64.as_bytes()).map_err(
                        |_| ArlogError::KeystoreCryptoError {
                            context: "decode raw workspace root key",
                            reason: "invalid base64url encoding".to_owned(),
                        },
                    )?);
                let arr: [u8; ED25519_PUBKEY_BYTES] =
                    decoded
                        .as_slice()
                        .try_into()
                        .map_err(|_| ArlogError::KeystoreCryptoError {
                            context: "decode raw workspace root key",
                            reason: "expected exactly 32 seed bytes".to_owned(),
                        })?;
                Ok(Zeroizing::new(arr))
            }
            WorkspaceKeyProtection::Argon2idXchacha20poly1305 => {
                let pass = passphrase.ok_or_else(|| ArlogError::KeystoreCryptoError {
                    context: "unlock passphrase-protected workspace root key",
                    reason: "workspace root key is passphrase-protected; provide passphrase"
                        .to_owned(),
                })?;
                let salt_b64 =
                    parsed
                        .salt_b64
                        .as_deref()
                        .ok_or_else(|| ArlogError::KeystoreCryptoError {
                            context: "parse workspace root key salt",
                            reason: "missing salt_b64".to_owned(),
                        })?;
                let nonce_b64 =
                    parsed
                        .nonce_b64
                        .as_deref()
                        .ok_or_else(|| ArlogError::KeystoreCryptoError {
                            context: "parse workspace root key nonce",
                            reason: "missing nonce_b64".to_owned(),
                        })?;
                let salt = decode_fixed::<KDF_SALT_BYTES>(salt_b64, "workspace root key salt")?;
                let nonce =
                    decode_fixed::<XCHACHA_NONCE_BYTES>(nonce_b64, "workspace root key nonce")?;
                let ct = URL_SAFE_NO_PAD
                    .decode(parsed.key_b64.as_bytes())
                    .map_err(|_| ArlogError::KeystoreCryptoError {
                        context: "decode encrypted workspace root key",
                        reason: "invalid base64url ciphertext".to_owned(),
                    })?;
                let kek = derive_argon2id_key(pass.as_bytes(), &salt)?;
                let aad = build_aad(ROOT_KEY_AAD_PREFIX, workspace_id);
                let pt = xchacha_decrypt(&kek, &nonce, &ct, &aad)?;
                let arr: [u8; ED25519_PUBKEY_BYTES] =
                    pt.as_slice()
                        .try_into()
                        .map_err(|_| ArlogError::KeystoreCryptoError {
                            context: "decrypt workspace root key",
                            reason: "decrypted root seed must be exactly 32 bytes".to_owned(),
                        })?;
                Ok(Zeroizing::new(arr))
            }
        }
    }

    pub fn load_root_signer(
        &self,
        workspace_id: &str,
        passphrase: Option<&Zeroizing<String>>,
    ) -> Result<Ed25519RootSigner, ArlogError> {
        let seed = self.load_root_seed(workspace_id, passphrase)?;
        Ed25519RootSigner::from_seed(workspace_id.to_owned(), seed)
    }
}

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

fn derive_argon2id_key(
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

fn xchacha_encrypt(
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

fn xchacha_decrypt(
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

fn build_aad(prefix: &[u8], workspace_id: &str) -> Vec<u8> {
    let mut aad = Vec::with_capacity(prefix.len().saturating_add(workspace_id.len()));
    aad.extend_from_slice(prefix);
    aad.extend_from_slice(workspace_id.as_bytes());
    aad
}

fn decode_fixed<const N: usize>(b64: &str, label: &'static str) -> Result<[u8; N], ArlogError> {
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

fn default_machine_id() -> Result<String, ArlogError> {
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

pub(crate) fn reject_leaf_symlink_or_non_dir(dir: &Path) -> Result<(), ArlogError> {
    let trimmed: PathBuf = dir.components().collect();
    match fs::symlink_metadata(&trimmed) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(ArlogError::KeystoreSecurityViolation {
                    reason: format!(
                        "keystore directory `{}` must be a real non-symlink directory",
                        dir.display()
                    ),
                });
            }
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(ArlogError::Io {
            context: "stat keystore directory",
            source,
        }),
    }
}

pub(crate) fn is_symlink_loop_io_err(err: &io::Error) -> bool {
    #[cfg(target_os = "linux")]
    {
        err.raw_os_error() == Some(40) // ELOOP
    }
    #[cfg(target_os = "macos")]
    {
        err.raw_os_error() == Some(62) // ELOOP
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = err;
        false
    }
}

pub(crate) fn validate_keystore_outside_workspace(
    keystore_root: &Path,
    workspace_root: &Path,
) -> Result<(PathBuf, PathBuf), ArlogError> {
    reject_leaf_symlink_or_non_dir(keystore_root)?;
    if keystore_root
        .components()
        .any(|c| matches!(c, Component::Normal(seg) if seg == ARLOG_DIR_NAME))
    {
        return Err(ArlogError::KeystoreSecurityViolation {
            reason: "keystore directory must never reside inside a `.arlog` directory".to_owned(),
        });
    }
    let canonical_ws = resolve_path_os_order(workspace_root)?;
    let canonical_ks = resolve_path_os_order(keystore_root)?;
    if canonical_ks
        .components()
        .any(|c| matches!(c, Component::Normal(seg) if seg == ARLOG_DIR_NAME))
    {
        return Err(ArlogError::KeystoreSecurityViolation {
            reason: "resolved keystore path must never reside inside a `.arlog` directory"
                .to_owned(),
        });
    }
    if canonical_ks.starts_with(&canonical_ws) {
        return Err(ArlogError::KeystoreSecurityViolation {
            reason: format!(
                "keystore path `{}` resolves inside the project workspace `{}`",
                keystore_root.display(),
                workspace_root.display()
            ),
        });
    }
    Ok((canonical_ks, canonical_ws))
}

/// Resolves a path strictly in OS kernel traversal order (left-to-right),
/// canonicalizing every existing prefix BEFORE applying `..` so symlinks followed by `..`
/// cannot escape containment checks.
fn resolve_path_os_order(path: &Path) -> Result<PathBuf, ArlogError> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|source| ArlogError::Io {
                context: "resolve current directory for keystore check",
                source,
            })?
            .join(path)
    };

    let mut cur = PathBuf::new();
    let mut existing_prefix = true;
    for comp in abs.components() {
        match comp {
            Component::Prefix(p) => cur.push(p.as_os_str()),
            Component::RootDir => cur.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                // Canonicalize before applying `..` if the current prefix exists so any symlink
                // is dereferenced first (matching OS pathname resolution).
                if existing_prefix && let Ok(canon) = fs::canonicalize(&cur) {
                    cur = canon;
                }
                cur.pop();
                if let Ok(canon) = fs::canonicalize(&cur) {
                    cur = canon;
                    existing_prefix = true;
                }
            }
            Component::Normal(seg) => {
                cur.push(seg);
                if existing_prefix {
                    match fs::symlink_metadata(&cur) {
                        Ok(_) => {
                            if let Ok(canon) = fs::canonicalize(&cur) {
                                cur = canon;
                            } else {
                                // Dangling symlink or unreadable target: fail closed.
                                return Err(ArlogError::KeystoreSecurityViolation {
                                    reason: format!(
                                        "keystore path component `{}` is an unresolvable or dangling symlink",
                                        cur.display()
                                    ),
                                });
                            }
                        }
                        Err(err) if err.kind() == io::ErrorKind::NotFound => {
                            existing_prefix = false;
                        }
                        Err(source) => {
                            return Err(ArlogError::Io {
                                context: "inspect keystore path component",
                                source,
                            });
                        }
                    }
                }
            }
        }
    }
    Ok(cur)
}

pub(crate) fn validate_existing_dir_safe(
    dir: &Path,
    workspace_root_canonical: &Path,
) -> Result<(), ArlogError> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(ArlogError::KeystoreSecurityViolation {
                    reason: format!(
                        "keystore directory `{}` must be a real non-symlink directory",
                        dir.display()
                    ),
                });
            }
            let canon = fs::canonicalize(dir).map_err(|source| ArlogError::Io {
                context: "canonicalize keystore directory",
                source,
            })?;
            if canon.starts_with(workspace_root_canonical)
                || canon
                    .components()
                    .any(|c| matches!(c, Component::Normal(seg) if seg == ARLOG_DIR_NAME))
            {
                return Err(ArlogError::KeystoreSecurityViolation {
                    reason: format!(
                        "keystore directory `{}` resolves inside workspace or `.arlog`",
                        dir.display()
                    ),
                });
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = meta.permissions().mode() & 0o777;
                if mode & 0o077 != 0 {
                    return Err(ArlogError::KeystoreSecurityViolation {
                        reason: format!(
                            "keystore directory `{}` has overly permissive mode {:04o} (expected 0700)",
                            dir.display(),
                            mode
                        ),
                    });
                }
            }
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(ArlogError::Io {
            context: "stat keystore directory",
            source,
        }),
    }
}

pub(crate) fn ensure_owner_only_dir_safe(
    dir: &Path,
    workspace_root_canonical: &Path,
) -> Result<(), ArlogError> {
    match fs::symlink_metadata(dir) {
        Ok(_) => validate_existing_dir_safe(dir, workspace_root_canonical),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            let mut builder = DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder.create(dir).map_err(|source| ArlogError::Io {
                context: "create keystore directory",
                source,
            })?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(|source| {
                    ArlogError::Io {
                        context: "set 0700 permissions on keystore directory",
                        source,
                    }
                })?;
            }
            validate_existing_dir_safe(dir, workspace_root_canonical)
        }
        Err(source) => Err(ArlogError::Io {
            context: "stat keystore directory",
            source,
        }),
    }
}

pub(crate) fn atomic_write_owner_only(
    parent: &Path,
    path: &Path,
    bytes: &[u8],
    context: &'static str,
) -> Result<(), ArlogError> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(ArlogError::KeystoreSecurityViolation {
            reason: format!(
                "keystore target `{}` must be a regular non-symlink file",
                path.display()
            ),
        });
    }
    let mut tmp =
        NamedTempFile::new_in(parent).map_err(|source| ArlogError::Io { context, source })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|source| ArlogError::Io {
                context: "set 0600 permissions on keystore file",
                source,
            })?;
    }
    tmp.write_all(bytes)
        .map_err(|source| ArlogError::Io { context, source })?;
    tmp.as_file()
        .sync_all()
        .map_err(|source| ArlogError::Io { context, source })?;
    tmp.persist(path).map_err(|err| ArlogError::Io {
        context,
        source: err.error,
    })?;
    sync_dir(parent)
}

pub(crate) fn read_owner_only_bounded(
    path: &Path,
    max_bytes: u64,
    context: &'static str,
) -> Result<Zeroizing<Vec<u8>>, ArlogError> {
    let lmeta = fs::symlink_metadata(path).map_err(|source| ArlogError::Io { context, source })?;
    if lmeta.file_type().is_symlink() || !lmeta.file_type().is_file() {
        return Err(ArlogError::KeystoreSecurityViolation {
            reason: format!(
                "keystore file `{}` must be a regular non-symlink file",
                path.display()
            ),
        });
    }
    let mut open_opts = OpenOptions::new();
    open_opts.read(true);
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // O_NONBLOCK | O_NOFOLLOW (blocks FIFO hang and symlink swap TOCTOU).
        open_opts.custom_flags(0x0800 | 0x20000);
    }
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // O_NONBLOCK | O_NOFOLLOW (0o100000) on Linux aarch64.
        open_opts.custom_flags(0x0800 | 0x8000);
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // O_NONBLOCK | O_NOFOLLOW on macOS.
        open_opts.custom_flags(0x0004 | 0x0100);
    }
    let file = open_opts.open(path).map_err(|source| {
        if is_symlink_loop_io_err(&source) {
            ArlogError::KeystoreSecurityViolation {
                reason: format!(
                    "keystore file `{}` must be a regular non-symlink file",
                    path.display()
                ),
            }
        } else {
            ArlogError::Io { context, source }
        }
    })?;
    let fmeta = file
        .metadata()
        .map_err(|source| ArlogError::Io { context, source })?;
    if !fmeta.is_file() {
        return Err(ArlogError::KeystoreSecurityViolation {
            reason: format!("keystore file `{}` must be a regular file", path.display()),
        });
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if lmeta.dev() != fmeta.dev() || lmeta.ino() != fmeta.ino() {
            return Err(ArlogError::KeystoreSecurityViolation {
                reason: format!(
                    "keystore file `{}` changed concurrently during open (possible symlink swap)",
                    path.display()
                ),
            });
        }
        let mode = fmeta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(ArlogError::KeystoreSecurityViolation {
                reason: format!(
                    "keystore file `{}` has overly permissive mode {:04o} (expected 0600)",
                    path.display(),
                    mode
                ),
            });
        }
    }
    if fmeta.len() > max_bytes {
        return Err(ArlogError::PayloadLimitExceeded {
            size_bytes: usize::try_from(fmeta.len()).unwrap_or(usize::MAX),
            max_bytes: usize::try_from(max_bytes).unwrap_or(usize::MAX),
        });
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(
        usize::try_from(fmeta.len()).unwrap_or(0),
    ));
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|source| ArlogError::Io { context, source })?;
    if (bytes.len() as u64) > max_bytes {
        return Err(ArlogError::PayloadLimitExceeded {
            size_bytes: bytes.len(),
            max_bytes: usize::try_from(max_bytes).unwrap_or(usize::MAX),
        });
    }
    Ok(bytes)
}
