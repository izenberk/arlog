use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::core::domain::bounds::{
    MAX_SYNC_BRANCHES_PER_SESSION, MAX_SYNC_EVENTS_PER_BRANCH, MAX_SYNC_SESSIONS,
    SCHEMA_VERSION_V1, validate_branch_name, validate_identifier, validate_key_id,
    validate_machine_id, validate_session_id,
};
use crate::core::domain::event::Event;
use crate::core::domain::machine::{MachineRegistry, validate_workspace_id};
use crate::core::domain::state::{BranchMeta, SessionState};
use crate::error::ArlogError;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncHeadPointer {
    pub session_id: String,
    pub default_branch: String,
}

impl SyncHeadPointer {
    pub fn validate(&self) -> Result<(), ArlogError> {
        validate_session_id(&self.session_id)?;
        validate_branch_name(&self.default_branch)?;
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncBundleHeader {
    pub workspace_id: String,
    pub sender_machine_id: String,
    pub sender_key_id: String,
    pub bundle_id: String,
    pub created_at: String,
}

impl SyncBundleHeader {
    pub fn validate(&self) -> Result<(), ArlogError> {
        validate_workspace_id(&self.workspace_id)?;
        validate_machine_id(&self.sender_machine_id)?;
        validate_key_id(&self.sender_key_id)?;
        validate_identifier("bundle_id", &self.bundle_id)?;
        validate_identifier("created_at", &self.created_at)?;
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncBranchSnapshot {
    pub meta: BranchMeta,
    pub events: Vec<Event>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncSessionSnapshot {
    pub session_id: String,
    pub branches: BTreeMap<String, SyncBranchSnapshot>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncBundlePayload {
    pub schema_version: u16,
    pub workspace_id: String,
    pub head: SyncHeadPointer,
    pub machines: MachineRegistry,
    pub sessions: BTreeMap<String, SyncSessionSnapshot>,
}

impl SyncBundlePayload {
    pub fn validate_structure(&self) -> Result<(), ArlogError> {
        if self.schema_version != SCHEMA_VERSION_V1 {
            return Err(ArlogError::UnsupportedSchemaVersion {
                found: self.schema_version,
                expected: SCHEMA_VERSION_V1,
            });
        }
        validate_workspace_id(&self.workspace_id)?;
        self.head.validate()?;
        self.machines.validate()?;
        if self.machines.workspace_id != self.workspace_id {
            return Err(ArlogError::SyncBundleInvalid {
                reason: "bundle machines.workspace_id does not match payload workspace_id"
                    .to_owned(),
            });
        }
        if self.sessions.is_empty() {
            return Err(ArlogError::SyncBundleInvalid {
                reason: "sync bundle contains no sessions".to_owned(),
            });
        }
        if self.sessions.len() > MAX_SYNC_SESSIONS {
            return Err(ArlogError::SyncBundleInvalid {
                reason: format!("sync bundle exceeds maximum of {MAX_SYNC_SESSIONS} sessions"),
            });
        }
        let Some(head_session) = self.sessions.get(&self.head.session_id) else {
            return Err(ArlogError::SyncBundleInvalid {
                reason: format!(
                    "bundle head session `{}` is missing from sessions map",
                    self.head.session_id
                ),
            });
        };
        if !head_session
            .branches
            .contains_key(&self.head.default_branch)
        {
            return Err(ArlogError::SyncBundleInvalid {
                reason: format!(
                    "bundle head default_branch `{}` is missing from session `{}`",
                    self.head.default_branch, self.head.session_id
                ),
            });
        }

        for (sid, sess) in &self.sessions {
            validate_session_id(sid)?;
            if &sess.session_id != sid {
                return Err(ArlogError::SyncBundleInvalid {
                    reason: format!(
                        "session key `{sid}` does not match session_id `{}`",
                        sess.session_id
                    ),
                });
            }
            if sess.branches.is_empty() {
                return Err(ArlogError::SyncBundleInvalid {
                    reason: format!("session `{sid}` contains no branches"),
                });
            }
            if sess.branches.len() > MAX_SYNC_BRANCHES_PER_SESSION {
                return Err(ArlogError::SyncBundleInvalid {
                    reason: format!(
                        "session `{sid}` exceeds maximum of {MAX_SYNC_BRANCHES_PER_SESSION} branches"
                    ),
                });
            }
            let mut expected_parent_session: Option<Option<&str>> = None;
            for (bname, bsnap) in &sess.branches {
                validate_branch_name(bname)?;
                bsnap.meta.validate()?;
                if &bsnap.meta.session_id != sid || &bsnap.meta.branch != bname {
                    return Err(ArlogError::SyncBundleInvalid {
                        reason: format!(
                            "branch metadata mismatch for session `{sid}` branch `{bname}`"
                        ),
                    });
                }
                let ps = bsnap.meta.parent_session.as_deref();
                match expected_parent_session {
                    None => expected_parent_session = Some(ps),
                    Some(prev) if prev != ps => {
                        return Err(ArlogError::SyncBundleInvalid {
                            reason: format!(
                                "branches in session `{sid}` disagree on parent_session metadata"
                            ),
                        });
                    }
                    Some(_) => {}
                }
                if bsnap.events.len() > MAX_SYNC_EVENTS_PER_BRANCH {
                    return Err(ArlogError::SyncBundleInvalid {
                        reason: format!(
                            "branch `{bname}` in session `{sid}` exceeds maximum of {MAX_SYNC_EVENTS_PER_BRANCH} events"
                        ),
                    });
                }
            }
        }

        // Detect and reject cycles in `parent_session` lineage across bundle sessions.
        for sid in self.sessions.keys() {
            let mut cur = sid.as_str();
            let mut visited = std::collections::BTreeSet::new();
            while visited.insert(cur) {
                let next_parent = self.sessions.get(cur).and_then(|s| {
                    s.branches
                        .values()
                        .next()
                        .and_then(|b| b.meta.parent_session.as_deref())
                });
                match next_parent {
                    Some(p) if self.sessions.contains_key(p) => {
                        if visited.contains(p) {
                            return Err(ArlogError::SyncBundleInvalid {
                                reason: format!(
                                    "cyclic parent_session lineage detected involving session `{p}`"
                                ),
                            });
                        }
                        cur = p;
                    }
                    _ => break,
                }
            }
        }
        Ok(())
    }

    pub fn total_branches(&self) -> usize {
        self.sessions.values().map(|s| s.branches.len()).sum()
    }

    pub fn total_events(&self) -> usize {
        self.sessions
            .values()
            .flat_map(|s| s.branches.values())
            .map(|b| b.events.len())
            .sum()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalBranchState {
    pub meta: BranchMeta,
    pub events: Vec<Event>,
    pub halted: bool,
    pub halt_reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalWorkspaceSnapshot {
    pub head: SyncHeadPointer,
    pub machines: Option<MachineRegistry>,
    pub sessions: BTreeMap<String, BTreeMap<String, LocalBranchState>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedBranchWrite {
    pub session_id: String,
    pub branch: String,
    pub meta: BranchMeta,
    pub local_events: Vec<Event>,
    pub rebuilt_state: SessionState,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FastForwardWrite {
    pub session_id: String,
    pub branch: String,
    pub appended_events: Vec<Event>,
    pub rebuilt_state: SessionState,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BranchSyncOutcome {
    UpToDate,
    LocalAhead {
        local_seq: u64,
        remote_seq: u64,
    },
    FastForward {
        from_seq: u64,
        to_seq: u64,
    },
    CreatedRemote {
        tip_seq: u64,
    },
    AutoForked {
        fork_branch: String,
        divergence_seq: u64,
        local_tip_seq: u64,
        remote_tip_seq: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BranchSyncSummary {
    pub session_id: String,
    pub branch: String,
    pub outcome: BranchSyncOutcome,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReparentedBranchWrite {
    pub meta: BranchMeta,
    pub rebuilt_state: SessionState,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncPlan {
    pub merged_registry: MachineRegistry,
    pub registry_changed: bool,
    pub machines_changed: usize,
    pub new_head: Option<SyncHeadPointer>,
    pub new_branches: Vec<PlannedBranchWrite>,
    pub fast_forwards: Vec<FastForwardWrite>,
    pub replaced_branches: Vec<PlannedBranchWrite>,
    pub reparented_branches: Vec<ReparentedBranchWrite>,
    pub outcomes: Vec<BranchSyncSummary>,
}

impl SyncPlan {
    pub fn has_changes(&self) -> bool {
        self.registry_changed
            || self.new_head.is_some()
            || !self.new_branches.is_empty()
            || !self.fast_forwards.is_empty()
            || !self.replaced_branches.is_empty()
            || !self.reparented_branches.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteSyncRef {
    pub workspace_id: String,
    pub machine_id: String,
    pub ref_name: String,
    pub commit_oid: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemoteRefTrustStatus {
    Active,
    Revoked,
    Untrusted,
    Bootstrap,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemoteRefSyncState {
    Synced,
    RemoteUpdated,
    NotFetched,
    LocalOnly,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteMachineRefStatus {
    pub machine_id: String,
    pub ref_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_oid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_tracking_oid: Option<String>,
    pub trust_status: RemoteRefTrustStatus,
    pub ref_state: RemoteRefSyncState,
}
