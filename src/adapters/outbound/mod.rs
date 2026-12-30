pub mod clock;
pub mod crypto;
pub mod env;
pub mod filestore;
pub mod git;
pub mod hasher;
pub mod policy_seal;
pub(crate) mod process_guard;
pub mod projector;
pub mod redactor;
pub mod relay;
pub(crate) mod secure_fs;
pub mod sync_remote;
pub mod verifier;

pub use clock::SystemClock;
pub use crypto::{
    Ed25519EventSigner, Ed25519RelayAuthVerifier, Ed25519RootSigner, Ed25519SignatureVerifier,
    FileKeystore, OptionalEventSigner, decode_recovery_token, decode_root_token,
    encode_recovery_token, encode_root_token, resolve_keystore_dir, sign_relay_request_machine,
    sign_relay_request_root,
};
pub use env::OsEnvironmentProvider;
pub use filestore::{FileRelayStore, FileStore, HeadPointer};
pub use git::{
    GitRefSyncTransport, GitWorkspaceStateProvider, redact_credentials_in_text, redact_remote_url,
};
pub use hasher::Blake3Hasher;
pub use projector::{MarkdownProofMode, TextProjector};
pub use redactor::RegexRedactor;
pub use relay::{
    RelayClientStateStore, RelayEndpoint, RelayHttpClient, RelaySnapshotHeaderMeta, RelaySseEvent,
    RelaySseStream, RelaySyncTransport, SyncWatchConfig, SyncWatcher, WatchStats,
    WorkspaceFingerprint, compute_workspace_fingerprint, parse_relay_url, redact_relay_url,
};
pub use sync_remote::{
    SyncRemoteStore, compute_workspace_remote_key, normalize_sync_target, read_env_relay_normalized,
};
pub use verifier::OsProofVerifier;
