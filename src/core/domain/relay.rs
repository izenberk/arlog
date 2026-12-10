use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::core::domain::bounds::{
    MAX_RECLAIM_REASON_BYTES, MAX_RELAY_MACHINES_PER_WORKSPACE, MAX_RELAY_METHOD_BYTES,
    MAX_RELAY_PATH_BYTES, MAX_RELAY_SNAPSHOT_BYTES, MIN_RELAY_QUOTA_BYTES,
    RELAY_PROTOCOL_VERSION_V1, RELAY_REQ_SIG_DOMAIN, SCHEMA_VERSION_V1, contains_bidi_char,
    validate_identifier, validate_key_id, validate_machine_id, validate_machine_label,
};
use crate::core::domain::machine::{
    is_canonical_b64url_32, is_canonical_b64url_64, validate_workspace_id,
};
use crate::error::ArlogError;

/// Canonical lowercase hexadecimal length of a 32-byte BLAKE3 digest.
pub const BLAKE3_HEX_LEN: usize = 64;

pub const RELAY_HEADER_PROTOCOL: &str = "X-Arlog-Protocol";
pub const RELAY_HEADER_ACTOR: &str = "X-Arlog-Actor";
pub const RELAY_HEADER_WORKSPACE: &str = "X-Arlog-Workspace";
pub const RELAY_HEADER_MACHINE: &str = "X-Arlog-Machine";
pub const RELAY_HEADER_KEY_ID: &str = "X-Arlog-Key-Id";
pub const RELAY_HEADER_TIMESTAMP: &str = "X-Arlog-Timestamp";
pub const RELAY_HEADER_SEQ: &str = "X-Arlog-Seq";
pub const RELAY_HEADER_BODY_SHA: &str = "X-Arlog-Body-Sha";
pub const RELAY_HEADER_SIGNATURE: &str = "X-Arlog-Signature";
pub const RELAY_HEADER_SNAPSHOT_SEQ: &str = "X-Arlog-Snapshot-Seq";
pub const RELAY_HEADER_BUNDLE_ID: &str = "X-Arlog-Bundle-Id";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelayActorKind {
    Machine,
    Root,
}

impl RelayActorKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Machine => "machine",
            Self::Root => "root",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, ArlogError> {
        match raw {
            "machine" => Ok(Self::Machine),
            "root" => Ok(Self::Root),
            _ => Err(ArlogError::InvalidInput {
                field: "actor_kind",
                reason: "must be `machine` or `root`",
            }),
        }
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayAuthEnvelope {
    pub protocol_version: u16,
    pub method: String,
    pub path: String,
    pub actor_kind: RelayActorKind,
    pub workspace_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine_id: Option<String>,
    pub key_id: String,
    pub timestamp_unix: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seq: Option<u64>,
    pub body_blake3_hex: String,
    pub signature_b64: String,
}

impl fmt::Debug for RelayAuthEnvelope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayAuthEnvelope")
            .field("protocol_version", &self.protocol_version)
            .field("method", &self.method)
            .field("path", &self.path)
            .field("actor_kind", &self.actor_kind)
            .field("workspace_id", &self.workspace_id)
            .field("machine_id", &self.machine_id)
            .field("key_id", &self.key_id)
            .field("timestamp_unix", &self.timestamp_unix)
            .field("seq", &self.seq)
            .field("body_blake3_hex", &self.body_blake3_hex)
            .field("signature_b64", &"[REDACTED_SIGNATURE]")
            .finish()
    }
}

impl RelayAuthEnvelope {
    pub fn validate(&self) -> Result<(), ArlogError> {
        if self.protocol_version != RELAY_PROTOCOL_VERSION_V1 {
            return Err(ArlogError::UnsupportedSchemaVersion {
                found: self.protocol_version,
                expected: RELAY_PROTOCOL_VERSION_V1,
            });
        }
        if self.method.is_empty()
            || self.method.len() > MAX_RELAY_METHOD_BYTES
            || !self.method.bytes().all(|b| b.is_ascii_uppercase())
        {
            return Err(ArlogError::InvalidInput {
                field: "method",
                reason: "must be non-empty uppercase ASCII within 16 bytes",
            });
        }
        if self.path.is_empty()
            || self.path.len() > MAX_RELAY_PATH_BYTES
            || !self.path.starts_with('/')
            || self.path.bytes().any(|b| !b.is_ascii_graphic())
        {
            return Err(ArlogError::InvalidInput {
                field: "path",
                reason: "must be a valid printable ASCII path starting with `/` within 256 bytes",
            });
        }
        validate_workspace_id(&self.workspace_id)?;
        match (self.actor_kind, self.machine_id.as_deref()) {
            (RelayActorKind::Machine, Some(mid)) => validate_machine_id(mid)?,
            (RelayActorKind::Machine, None) => {
                return Err(ArlogError::InvalidInput {
                    field: "machine_id",
                    reason: "machine_id is required when actor_kind is `machine`",
                });
            }
            (RelayActorKind::Root, None) => {}
            (RelayActorKind::Root, Some(_)) => {
                return Err(ArlogError::InvalidInput {
                    field: "machine_id",
                    reason: "machine_id must be omitted when actor_kind is `root`",
                });
            }
        }
        validate_key_id(&self.key_id)?;
        validate_blake3_hex("body_blake3_hex", &self.body_blake3_hex)?;
        if !is_canonical_b64url_64(&self.signature_b64) {
            return Err(ArlogError::InvalidInput {
                field: "signature_b64",
                reason: "must be a canonical 86-character base64url (no-pad) 64-byte Ed25519 signature",
            });
        }
        Ok(())
    }

    pub fn canonical_signing_message(&self) -> Vec<u8> {
        canonical_relay_request_message(
            &self.method,
            &self.path,
            self.actor_kind,
            &self.workspace_id,
            self.machine_id.as_deref(),
            &self.key_id,
            self.timestamp_unix,
            self.seq,
            &self.body_blake3_hex,
        )
    }
}

#[allow(clippy::too_many_arguments)]
pub fn canonical_relay_request_message(
    method: &str,
    path: &str,
    actor_kind: RelayActorKind,
    workspace_id: &str,
    machine_id: Option<&str>,
    key_id: &str,
    timestamp_unix: u64,
    seq: Option<u64>,
    body_blake3_hex: &str,
) -> Vec<u8> {
    let ts_str = timestamp_unix.to_string();
    let seq_str = seq.map(|s| s.to_string()).unwrap_or_default();
    let mid = machine_id.unwrap_or("");
    let cap = RELAY_REQ_SIG_DOMAIN
        .len()
        .saturating_add(9 * 8)
        .saturating_add(method.len())
        .saturating_add(path.len())
        .saturating_add(actor_kind.as_str().len())
        .saturating_add(workspace_id.len())
        .saturating_add(mid.len())
        .saturating_add(key_id.len())
        .saturating_add(ts_str.len())
        .saturating_add(seq_str.len())
        .saturating_add(body_blake3_hex.len());
    let mut out = Vec::with_capacity(cap);
    out.extend_from_slice(RELAY_REQ_SIG_DOMAIN);
    push_lp(&mut out, method.as_bytes());
    push_lp(&mut out, path.as_bytes());
    push_lp(&mut out, actor_kind.as_str().as_bytes());
    push_lp(&mut out, workspace_id.as_bytes());
    push_lp(&mut out, mid.as_bytes());
    push_lp(&mut out, key_id.as_bytes());
    push_lp(&mut out, ts_str.as_bytes());
    push_lp(&mut out, seq_str.as_bytes());
    push_lp(&mut out, body_blake3_hex.as_bytes());
    out
}

fn push_lp(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
    buf.extend_from_slice(bytes);
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayMachineEntry {
    pub machine_id: String,
    pub key_id: String,
    pub public_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub enrolled_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoke_reason: Option<String>,
}

impl RelayMachineEntry {
    pub fn is_revoked(&self) -> bool {
        self.revoked_at.is_some()
    }

    pub fn validate(&self) -> Result<(), ArlogError> {
        validate_machine_id(&self.machine_id)?;
        validate_key_id(&self.key_id)?;
        if !is_canonical_b64url_32(&self.public_key) {
            return Err(ArlogError::InvalidInput {
                field: "public_key",
                reason: "must be a canonical 43-character base64url (no-pad) 32-byte Ed25519 public key",
            });
        }
        if let Some(label) = &self.label {
            validate_machine_label(label)?;
        }
        validate_identifier("enrolled_at", &self.enrolled_at)?;
        if let Some(revoked_at) = &self.revoked_at {
            validate_identifier("revoked_at", revoked_at)?;
        }
        if let Some(reason) = &self.revoke_reason {
            validate_revoke_reason(reason)?;
            if self.revoked_at.is_none() {
                return Err(ArlogError::InvalidInput {
                    field: "revoke_reason",
                    reason: "revoke_reason requires revoked_at timestamp",
                });
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelaySnapshotSlot {
    pub machine_id: String,
    pub snapshot_seq: u64,
    pub bundle_id: String,
    pub created_at: String,
    pub size_bytes: u64,
    pub blake3_hex: String,
    pub updated_at: String,
}

impl RelaySnapshotSlot {
    pub fn validate(&self) -> Result<(), ArlogError> {
        validate_machine_id(&self.machine_id)?;
        if self.snapshot_seq == 0 {
            return Err(ArlogError::InvalidInput {
                field: "snapshot_seq",
                reason: "snapshot_seq must be >= 1",
            });
        }
        validate_identifier("bundle_id", &self.bundle_id)?;
        validate_identifier("created_at", &self.created_at)?;
        if self.size_bytes == 0 || self.size_bytes > MAX_RELAY_SNAPSHOT_BYTES as u64 {
            return Err(ArlogError::InvalidInput {
                field: "size_bytes",
                reason: "snapshot size_bytes must be within 1..=64 MiB",
            });
        }
        validate_blake3_hex("blake3_hex", &self.blake3_hex)?;
        validate_identifier("updated_at", &self.updated_at)?;
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayWorkspaceMeta {
    pub schema_version: u16,
    pub workspace_id: String,
    pub root_key_id: String,
    pub root_public_key: String,
    pub admin_seq: u64,
    pub created_at: String,
    #[serde(default)]
    pub machines: BTreeMap<String, RelayMachineEntry>,
    #[serde(default)]
    pub slots: BTreeMap<String, RelaySnapshotSlot>,
}

impl RelayWorkspaceMeta {
    pub fn validate(&self) -> Result<(), ArlogError> {
        if self.schema_version != SCHEMA_VERSION_V1 {
            return Err(ArlogError::UnsupportedSchemaVersion {
                found: self.schema_version,
                expected: SCHEMA_VERSION_V1,
            });
        }
        validate_workspace_id(&self.workspace_id)?;
        validate_key_id(&self.root_key_id)?;
        if !is_canonical_b64url_32(&self.root_public_key) {
            return Err(ArlogError::InvalidInput {
                field: "root_public_key",
                reason: "must be a canonical 43-character base64url (no-pad) 32-byte Ed25519 public key",
            });
        }
        validate_identifier("created_at", &self.created_at)?;
        if self.machines.len() > MAX_RELAY_MACHINES_PER_WORKSPACE {
            return Err(ArlogError::MachineLimitExceeded {
                max: MAX_RELAY_MACHINES_PER_WORKSPACE,
            });
        }
        for (mid, entry) in &self.machines {
            if mid != &entry.machine_id {
                return Err(ArlogError::InvalidInput {
                    field: "machines",
                    reason: "machine map key must match entry.machine_id",
                });
            }
            entry.validate()?;
        }
        if self.slots.len() > MAX_RELAY_MACHINES_PER_WORKSPACE {
            return Err(ArlogError::MachineLimitExceeded {
                max: MAX_RELAY_MACHINES_PER_WORKSPACE,
            });
        }
        for (mid, slot) in &self.slots {
            if mid != &slot.machine_id {
                return Err(ArlogError::InvalidInput {
                    field: "slots",
                    reason: "slot map key must match slot.machine_id",
                });
            }
            if !self.machines.contains_key(mid) {
                return Err(ArlogError::InvalidInput {
                    field: "slots",
                    reason: "slot references an unknown machine_id not present in machines map",
                });
            }
            slot.validate()?;
        }
        Ok(())
    }

    pub fn total_slot_bytes(&self) -> u64 {
        self.slots
            .values()
            .fold(0u64, |acc, slot| acc.saturating_add(slot.size_bytes))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum RelayAdminMutation {
    EnrollMachine {
        machine_id: String,
        key_id: String,
        public_key: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        label: Option<String>,
    },
    RevokeMachine {
        machine_id: String,
        reason: String,
    },
}

impl RelayAdminMutation {
    pub fn validate(&self) -> Result<(), ArlogError> {
        match self {
            Self::EnrollMachine {
                machine_id,
                key_id,
                public_key,
                label,
            } => {
                validate_machine_id(machine_id)?;
                validate_key_id(key_id)?;
                if !is_canonical_b64url_32(public_key) {
                    return Err(ArlogError::InvalidInput {
                        field: "public_key",
                        reason: "must be a canonical 43-character base64url (no-pad) 32-byte Ed25519 public key",
                    });
                }
                if let Some(lbl) = label {
                    validate_machine_label(lbl)?;
                }
                Ok(())
            }
            Self::RevokeMachine { machine_id, reason } => {
                validate_machine_id(machine_id)?;
                validate_revoke_reason(reason)
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayNotification {
    pub workspace_id: String,
    pub machine_id: String,
    pub snapshot_seq: u64,
    pub bundle_id: String,
    pub size_bytes: u64,
    pub blake3_hex: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayStatusSnapshot {
    pub workspaces: usize,
    pub total_slots: usize,
    pub total_bytes: u64,
    pub quota_bytes: u64,
    pub workspace_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayHealthResponse {
    pub status: String,
    pub protocol_version: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayAdminResponse {
    pub workspace_id: String,
    pub admin_seq: u64,
    pub enrolled_machines: usize,
    pub revoked_machines: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelaySlotsResponse {
    pub workspace_id: String,
    pub slots: Vec<RelaySnapshotSlot>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayResyncEvent {
    pub workspace_id: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuarantineReason {
    PeerRevoked,
    PeerUntrusted,
    BundleInvalid,
    SignatureInvalid,
    DecryptFailed,
    ChainInvalid,
    SyncConflict,
}

impl QuarantineReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PeerRevoked => "peer_revoked",
            Self::PeerUntrusted => "peer_untrusted",
            Self::BundleInvalid => "bundle_invalid",
            Self::SignatureInvalid => "signature_invalid",
            Self::DecryptFailed => "decrypt_failed",
            Self::ChainInvalid => "chain_invalid",
            Self::SyncConflict => "sync_conflict",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantinedPeer {
    pub machine_id: String,
    pub blake3_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_seq: Option<u64>,
    pub reason: QuarantineReason,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum WatchEventRecord {
    Started {
        ts: String,
        remote: String,
        workspace_id: String,
        machine_id: String,
        fallback_poll_secs: u64,
    },
    SseConnected {
        ts: String,
        remote: String,
    },
    SseDisconnected {
        ts: String,
        remote: String,
        reason: String,
        retry_in_ms: u64,
    },
    Pushed {
        ts: String,
        remote: String,
        machine_id: String,
        bundle_id: String,
        commit_oid: String,
        bytes: usize,
        sessions: usize,
        branches: usize,
        events: usize,
    },
    Pulled {
        ts: String,
        remote: String,
        peer_machine_id: String,
        bundle_id: String,
        commit_oid: String,
        applied: bool,
        auto_forked: bool,
        machines_changed: usize,
    },
    PeerQuarantined {
        ts: String,
        peer: QuarantinedPeer,
    },
    PeerCleared {
        ts: String,
        machine_id: String,
        reason: String,
    },
    TransientError {
        ts: String,
        context: String,
        detail: String,
    },
    FatalRevoked {
        ts: String,
        remote: String,
        detail: String,
    },
    Stopped {
        ts: String,
        pushes: u64,
        pulls_applied: u64,
        peers_quarantined: u64,
        sse_reconnects: u64,
    },
}

/// Format flat `X-Arlog-*` HTTP headers for a signed `RelayAuthEnvelope`.
pub fn format_relay_auth_headers(auth: &RelayAuthEnvelope) -> Vec<(&'static str, String)> {
    let mut headers = Vec::with_capacity(9);
    headers.push((RELAY_HEADER_PROTOCOL, auth.protocol_version.to_string()));
    headers.push((RELAY_HEADER_ACTOR, auth.actor_kind.as_str().to_owned()));
    headers.push((RELAY_HEADER_WORKSPACE, auth.workspace_id.clone()));
    if let Some(mid) = &auth.machine_id {
        headers.push((RELAY_HEADER_MACHINE, mid.clone()));
    }
    headers.push((RELAY_HEADER_KEY_ID, auth.key_id.clone()));
    headers.push((RELAY_HEADER_TIMESTAMP, auth.timestamp_unix.to_string()));
    if let Some(seq) = auth.seq {
        headers.push((RELAY_HEADER_SEQ, seq.to_string()));
    }
    headers.push((RELAY_HEADER_BODY_SHA, auth.body_blake3_hex.clone()));
    headers.push((RELAY_HEADER_SIGNATURE, auth.signature_b64.clone()));
    headers
}

pub fn validate_relay_quota_bytes(quota_bytes: u64) -> Result<(), ArlogError> {
    if quota_bytes < MIN_RELAY_QUOTA_BYTES {
        return Err(ArlogError::InvalidInput {
            field: "quota_bytes",
            reason: "relay storage quota must be at least 1 MiB (1048576 bytes)",
        });
    }
    Ok(())
}

pub fn validate_blake3_hex(field: &'static str, value: &str) -> Result<(), ArlogError> {
    if value.len() != BLAKE3_HEX_LEN
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(ArlogError::InvalidInput {
            field,
            reason: "must be a 64-character lowercase hexadecimal BLAKE3 digest",
        });
    }
    Ok(())
}

pub fn validate_revoke_reason(reason: &str) -> Result<(), ArlogError> {
    if reason.trim().is_empty()
        || reason.len() > MAX_RECLAIM_REASON_BYTES
        || reason.chars().any(char::is_control)
        || contains_bidi_char(reason)
    {
        return Err(ArlogError::InvalidInput {
            field: "reason",
            reason: "must be non-empty, <= 1024 bytes, without control or BiDi characters",
        });
    }
    Ok(())
}
