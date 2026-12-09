use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::core::domain::bounds::{
    MAX_ENROLLED_MACHINES, MAX_RECLAIM_REASON_BYTES, SCHEMA_VERSION_V1, contains_bidi_char,
    validate_identifier, validate_key_id, validate_machine_id, validate_machine_label,
};
use crate::error::ArlogError;

/// Canonical base64url (no padding) length of a 32-byte Ed25519 public key.
pub const ED25519_PUBKEY_B64_LEN: usize = 43;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MachineRecord {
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

impl MachineRecord {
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
            if reason.trim().is_empty()
                || reason.len() > MAX_RECLAIM_REASON_BYTES
                || reason.chars().any(char::is_control)
                || contains_bidi_char(reason)
            {
                return Err(ArlogError::InvalidInput {
                    field: "revoke_reason",
                    reason: "must be non-empty, <= 1024 bytes, without control or BiDi characters",
                });
            }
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
pub struct MachineRegistry {
    pub schema_version: u16,
    pub workspace_id: String,
    #[serde(default)]
    pub machines: BTreeMap<String, MachineRecord>,
}

impl MachineRegistry {
    pub fn new(workspace_id: impl Into<String>) -> Self {
        Self {
            schema_version: SCHEMA_VERSION_V1,
            workspace_id: workspace_id.into(),
            machines: BTreeMap::new(),
        }
    }

    pub fn validate(&self) -> Result<(), ArlogError> {
        if self.schema_version != SCHEMA_VERSION_V1 {
            return Err(ArlogError::UnsupportedSchemaVersion {
                found: self.schema_version,
                expected: SCHEMA_VERSION_V1,
            });
        }
        validate_workspace_id(&self.workspace_id)?;
        if self.machines.len() > MAX_ENROLLED_MACHINES {
            return Err(ArlogError::MachineLimitExceeded {
                max: MAX_ENROLLED_MACHINES,
            });
        }
        for (map_key, record) in &self.machines {
            if map_key != &record.machine_id {
                return Err(ArlogError::InvalidInput {
                    field: "machines",
                    reason: "registry map key must match record.machine_id",
                });
            }
            record.validate()?;
        }
        Ok(())
    }

    pub fn enroll(&mut self, record: MachineRecord) -> Result<(), ArlogError> {
        record.validate()?;
        if let Some(existing) = self.machines.get(&record.machine_id) {
            if existing.is_revoked() {
                return Err(ArlogError::MachineAlreadyRevoked {
                    machine_id: record.machine_id,
                });
            }
            if existing.public_key != record.public_key || existing.key_id != record.key_id {
                return Err(ArlogError::InvalidInput {
                    field: "machine_id",
                    reason: "machine_id is already registered with a different public key",
                });
            }
            // Idempotent re-trust of identical active key; allow label update.
            self.machines.insert(record.machine_id.clone(), record);
            return Ok(());
        }
        if self.machines.len() >= MAX_ENROLLED_MACHINES {
            return Err(ArlogError::MachineLimitExceeded {
                max: MAX_ENROLLED_MACHINES,
            });
        }
        self.machines.insert(record.machine_id.clone(), record);
        Ok(())
    }

    pub fn revoke(
        &mut self,
        machine_id: &str,
        revoked_at: String,
        reason: String,
    ) -> Result<(), ArlogError> {
        validate_machine_id(machine_id)?;
        validate_identifier("revoked_at", &revoked_at)?;
        if reason.trim().is_empty()
            || reason.len() > MAX_RECLAIM_REASON_BYTES
            || reason.chars().any(char::is_control)
            || contains_bidi_char(&reason)
        {
            return Err(ArlogError::InvalidInput {
                field: "reason",
                reason: "must be non-empty, <= 1024 bytes, without control or BiDi characters",
            });
        }
        let Some(rec) = self.machines.get_mut(machine_id) else {
            return Err(ArlogError::MachineNotFound {
                machine_id: machine_id.to_owned(),
            });
        };
        if rec.is_revoked() {
            return Err(ArlogError::MachineAlreadyRevoked {
                machine_id: machine_id.to_owned(),
            });
        }
        rec.revoked_at = Some(revoked_at);
        rec.revoke_reason = Some(reason);
        Ok(())
    }

    pub fn get_active(&self, machine_id: &str) -> Option<&MachineRecord> {
        self.machines.get(machine_id).filter(|r| !r.is_revoked())
    }

    /// Monotonically merge a peer registry into `self`:
    /// - `workspace_id` must match.
    /// - New machines are added (up to `MAX_ENROLLED_MACHINES`).
    /// - Existing machines must match `public_key`/`key_id` (fail closed on key substitution).
    /// - Revocations are monotonic: once revoked on either side, stays revoked.
    pub fn merge_monotonic(&mut self, incoming: &Self) -> Result<usize, ArlogError> {
        incoming.validate()?;
        if self.workspace_id != incoming.workspace_id {
            return Err(ArlogError::InvalidInput {
                field: "workspace_id",
                reason: "incoming machine registry workspace_id does not match local workspace",
            });
        }
        let mut added_or_updated = 0usize;
        for (id, inc) in &incoming.machines {
            match self.machines.get_mut(id) {
                Some(local) => {
                    if local.public_key != inc.public_key || local.key_id != inc.key_id {
                        return Err(ArlogError::SignatureVerificationFailed {
                            seq: None,
                            machine_id: id.clone(),
                            reason:
                                "conflicting public key for existing machine_id in registry merge"
                                    .to_owned(),
                        });
                    }
                    if !local.is_revoked() && inc.is_revoked() {
                        local.revoked_at = inc.revoked_at.clone();
                        local.revoke_reason = inc.revoke_reason.clone();
                        added_or_updated = added_or_updated.saturating_add(1);
                    } else if local.label.is_none() && inc.label.is_some() {
                        local.label = inc.label.clone();
                        added_or_updated = added_or_updated.saturating_add(1);
                    }
                }
                None => {
                    if self.machines.len() >= MAX_ENROLLED_MACHINES {
                        return Err(ArlogError::MachineLimitExceeded {
                            max: MAX_ENROLLED_MACHINES,
                        });
                    }
                    self.machines.insert(id.clone(), inc.clone());
                    added_or_updated = added_or_updated.saturating_add(1);
                }
            }
        }
        Ok(added_or_updated)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttestationStatus {
    UnsignedLegacy,
    Verified { machine_id: String, key_id: String },
    Invalid { machine_id: String, reason: String },
    UntrustedMachine { machine_id: String },
    RevokedMachine { machine_id: String },
}

pub fn validate_workspace_id(workspace_id: &str) -> Result<(), ArlogError> {
    if workspace_id.len() != 26
        || !workspace_id
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
    {
        return Err(ArlogError::InvalidInput {
            field: "workspace_id",
            reason: "must be a valid 26-character uppercase Crockford ULID",
        });
    }
    Ok(())
}

pub fn is_base64url_nopad(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Validates canonical base64url (no-pad) encoding of 32 bytes (43 chars; final 2 bits must be 0).
pub fn is_canonical_b64url_32(value: &str) -> bool {
    value.len() == ED25519_PUBKEY_B64_LEN
        && is_base64url_nopad(value)
        && value
            .as_bytes()
            .last()
            .is_some_and(|b| b"AEIMQUYcgkosw048".contains(b))
}

/// Validates canonical base64url (no-pad) encoding of 64 bytes (86 chars; final 4 bits must be 0).
pub fn is_canonical_b64url_64(value: &str) -> bool {
    value.len() == 86
        && is_base64url_nopad(value)
        && value.as_bytes().last().is_some_and(|b| b"AQgw".contains(b))
}
