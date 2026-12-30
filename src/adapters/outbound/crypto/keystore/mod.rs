mod crypto_ops;
mod fs_ops;
mod tokens;

pub use crypto_ops::fill_random;
pub(crate) use fs_ops::{
    atomic_write_owner_only, ensure_owner_only_dir_safe, read_owner_only_bounded,
    reject_leaf_symlink_or_non_dir, validate_existing_dir_safe,
    validate_keystore_outside_workspace,
};
pub use tokens::{
    decode_recovery_token, decode_root_token, encode_recovery_token, encode_root_token,
};

use crypto_ops::{
    build_aad, decode_fixed, default_machine_id, derive_argon2id_key, xchacha_decrypt,
    xchacha_encrypt,
};

use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::adapters::outbound::policy_seal::resolve_user_config_dir_with_legacy;
use crate::core::domain::{
    ED25519_PUBKEY_BYTES, MAX_KEYSTORE_FILE_BYTES, WORKSPACE_KEY_BYTES, validate_key_id,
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
pub(super) const KDF_SALT_BYTES: usize = 16;
pub(super) const XCHACHA_NONCE_BYTES: usize = 24;
pub(super) const AEAD_TAG_BYTES: usize = 16;
pub(super) const RECOVERY_CHECKSUM_BYTES: usize = 4;
pub(super) const WORKSPACE_ID_LEN: usize = 26;
pub(super) const RAW_RECOVERY_PAYLOAD_BYTES: usize =
    WORKSPACE_ID_LEN + WORKSPACE_KEY_BYTES + RECOVERY_CHECKSUM_BYTES; // 62
pub(super) const WRAPPED_RECOVERY_PAYLOAD_BYTES: usize = WORKSPACE_ID_LEN
    + KDF_SALT_BYTES
    + XCHACHA_NONCE_BYTES
    + WORKSPACE_KEY_BYTES
    + AEAD_TAG_BYTES
    + RECOVERY_CHECKSUM_BYTES; // 118

const WORKSPACE_KEY_AAD_PREFIX: &[u8] = b"arlog-wskey-v1\0";
const ROOT_KEY_AAD_PREFIX: &[u8] = b"arlog-rootkey-v1\0";
pub(super) const RECOVERY_WRAPPED_AAD_PREFIX: &[u8] = b"arlog-rec-v2p\0";
pub(super) const RECOVERY_CHECKSUM_DOMAIN: &[u8] = b"arlog-rec-chk-v2\0";
pub(super) const ROOT_WRAPPED_AAD_PREFIX: &[u8] = b"arlog-root-v2p\0";
pub(super) const ROOT_CHECKSUM_DOMAIN: &[u8] = b"arlog-root-chk-v2\0";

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
