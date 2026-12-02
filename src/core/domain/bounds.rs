use crate::error::ArlogError;

pub const SCHEMA_VERSION_V1: u16 = 1;
pub const GENESIS_HASH: &str = "GENESIS";
pub const VERIFIER_ACTOR: &str = "arlog-verifier";
pub const DEFAULT_BRANCH: &str = "main";

pub const MAX_EVENT_BYTES: usize = 65_536;
pub const MAX_PROOF_OUTPUT_BYTES: usize = 16_384;
pub const DEFAULT_PROOF_TIMEOUT_SECS: u64 = 60;
pub const MAX_PROOF_TIMEOUT_SECS: u64 = 3_600;
pub const LOCK_TIMEOUT_SECS: u64 = 5;
pub const LOG_ROTATION_BYTES: u64 = 5_242_880;
pub const MAX_LOG_ROTATION_BYTES: u64 = 104_857_600;
pub const SAE_MAX_EVENTS_PER_WINDOW: u64 = 10;
pub const SAE_WINDOW_SECS: u64 = 60;

pub const MAX_BRANCH_NAME_BYTES: usize = 64;
pub const MAX_ID_BYTES: usize = 128;
pub const MAX_HUMAN_OPTIONS: usize = 16;
pub const MAX_ALLOWLIST_RULES: usize = 128;
pub const MAX_ARG_PREFIXES_PER_RULE: usize = 32;
pub const MAX_REDACT_PATTERNS: usize = 64;
pub const MAX_PATTERN_BYTES: usize = 256;

const RESERVED_DEVICE_NAMES: &[&str] = &[
    "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8",
    "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
];

pub fn validate_branch_name(name: &str) -> Result<(), ArlogError> {
    validate_path_segment("branch", name)
}

pub fn validate_session_id(session_id: &str) -> Result<(), ArlogError> {
    validate_path_segment("session_id", session_id)
}

fn validate_path_segment(field: &'static str, name: &str) -> Result<(), ArlogError> {
    if name.is_empty() {
        return Err(ArlogError::InvalidInput {
            field,
            reason: "must not be empty",
        });
    }
    if name.len() > MAX_BRANCH_NAME_BYTES {
        return Err(ArlogError::InvalidInput {
            field,
            reason: "exceeds maximum length of 64 bytes",
        });
    }
    if name.starts_with('.') || name.starts_with('-') {
        return Err(ArlogError::InvalidInput {
            field,
            reason: "must not start with '.' or '-'",
        });
    }
    if name.ends_with('.') {
        return Err(ArlogError::InvalidInput {
            field,
            reason: "must not end with '.'",
        });
    }
    if name.contains("..") {
        return Err(ArlogError::InvalidInput {
            field,
            reason: "must not contain '..'",
        });
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(ArlogError::InvalidInput {
            field,
            reason: "contains disallowed characters",
        });
    }
    let stem = name.split('.').next().unwrap_or("").to_ascii_lowercase();
    if RESERVED_DEVICE_NAMES.contains(&stem.as_str()) {
        return Err(ArlogError::InvalidInput {
            field,
            reason: "uses a reserved filesystem device name",
        });
    }
    Ok(())
}

pub fn validate_identifier(field: &'static str, value: &str) -> Result<(), ArlogError> {
    if value.is_empty() {
        return Err(ArlogError::InvalidInput {
            field,
            reason: "must not be empty",
        });
    }
    if value.len() > MAX_ID_BYTES {
        return Err(ArlogError::InvalidInput {
            field,
            reason: "exceeds maximum identifier length of 128 bytes",
        });
    }
    if value.chars().any(char::is_control) {
        return Err(ArlogError::InvalidInput {
            field,
            reason: "must not contain control characters",
        });
    }
    Ok(())
}

pub fn validate_serialized_event_size(bytes: &[u8]) -> Result<(), ArlogError> {
    if bytes.len() > MAX_EVENT_BYTES {
        return Err(ArlogError::PayloadLimitExceeded {
            size_bytes: bytes.len(),
            max_bytes: MAX_EVENT_BYTES,
        });
    }
    Ok(())
}
