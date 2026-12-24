use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionLocation {
    Live,
    Archived,
}

impl SessionLocation {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Live => "live",
            Self::Archived => "archived",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionHealth {
    Ok,
    Halted,
    Corrupt,
}

impl SessionHealth {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Halted => "halted",
            Self::Corrupt => "corrupt",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BranchSummary {
    pub branch: String,
    pub is_default: bool,
    pub parent_branch: Option<String>,
    pub fork_seq: Option<u64>,
    pub last_seq: u64,
    pub halted: bool,
    pub halt_reason: Option<String>,
    pub open_tasks: usize,
    pub pending_gates: usize,
    pub corrupt_reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SessionSummary {
    pub session_id: String,
    pub location: SessionLocation,
    pub is_active: bool,
    pub parent_session: Option<String>,
    pub default_branch: Option<String>,
    pub branch_count: usize,
    pub total_events: u64,
    pub open_tasks: usize,
    pub pending_gates: usize,
    pub health: SessionHealth,
    pub corrupt_reason: Option<String>,
    pub disk_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionSelector {
    Ids(Vec<String>),
    KeepLast(usize),
    BeforeDate(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionLifecycleOp {
    Archive,
    PruneLive,
    PruneArchived,
}

impl SessionLifecycleOp {
    pub fn verb(self) -> &'static str {
        match self {
            Self::Archive => "archive",
            Self::PruneLive | Self::PruneArchived => "prune",
        }
    }

    pub fn target_location(self) -> SessionLocation {
        match self {
            Self::Archive | Self::PruneLive => SessionLocation::Live,
            Self::PruneArchived => SessionLocation::Archived,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionLifecyclePlan {
    pub op: SessionLifecycleOp,
    pub targets: Vec<SessionSummary>,
    pub skipped_active: bool,
}
