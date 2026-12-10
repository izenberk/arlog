pub mod attestation;
pub mod bundle;
pub mod keystore;
pub mod relay_auth;

pub use attestation::{
    BlockedSignerReason, EVENT_SIG_DOMAIN_V2, Ed25519EventSigner, Ed25519SignatureVerifier,
    OptionalEventSigner, canonical_event_sig_message, compute_key_id, decode_ed25519_pubkey,
    verify_ed25519_bytes, verify_ed25519_raw,
};
pub use bundle::{
    ParsedSyncBundle, SYNC_BUNDLE_KDF_CONTEXT, SYNC_BUNDLE_MAGIC, SYNC_BUNDLE_SIG_DOMAIN,
    decrypt_sync_bundle_payload, open_and_verify_sync_bundle, parse_sync_bundle_envelope,
    seal_sync_bundle, verify_bundle_signature,
};
pub use keystore::{
    DeviceKeyFile, FileKeystore, KEYSTORE_ENV_VAR, RECOVERY_PREFIX_PASSPHRASE, RECOVERY_PREFIX_RAW,
    WorkspaceKeyProtection, decode_recovery_token, decode_root_token, encode_recovery_token,
    encode_root_token, resolve_keystore_dir,
};
pub use relay_auth::{
    Ed25519RelayAuthVerifier, Ed25519RootSigner, sign_relay_request_machine,
    sign_relay_request_root,
};
