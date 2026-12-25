use crate::error::ArlogError;

pub const SCHEMA_VERSION_V1: u16 = 1;
pub const GENESIS_HASH: &str = "GENESIS";
pub const VERIFIER_ACTOR: &str = "arlog-verifier";
pub const DEFAULT_BRANCH: &str = "main";

pub const MAX_EVENT_BYTES: usize = 65_536;
pub const MAX_PROOF_OUTPUT_BYTES: usize = 16_384;
pub const MIN_GREEN_OUTPUT_MAX_BYTES: usize = 256;
pub const DEFAULT_PROOF_TIMEOUT_SECS: u64 = 60;
pub const MAX_PROOF_TIMEOUT_SECS: u64 = 3_600;
pub const MAX_WINDOWS_PATH_ENTRIES: usize = 256;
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
pub const MAX_PROOF_SET_SEQS: usize = 32;
pub const MAX_PROOF_SUITES: usize = 32;
pub const MAX_PROOF_SUITE_STEPS: usize = 32;
pub const MAX_PROOF_SUITE_STEP_ARGS: usize = 128;
pub const MAX_PROOF_SUITE_ARG_BYTES: usize = 4_096;
pub const MAX_PROOF_SUITE_TOTAL_ARGV_BYTES: usize = 32_768;
pub const MAX_REDACT_PATTERNS: usize = 64;
pub const MAX_PATTERN_BYTES: usize = 256;
pub const MAX_DECISION_SUMMARY_BYTES: usize = 256;
pub const MAX_ARTIFACT_PATH_BYTES: usize = 512;
pub const MAX_STATE_UPDATE_ARTIFACTS: usize = 32;
pub const MAX_FILE_DIFF_PATHS: usize = 32;
pub const MAX_TASK_MODIFIED_FILES: usize = 64;
pub const MIN_TZ_OFFSET_SECS: i32 = -43_200; // -12:00
pub const MAX_TZ_OFFSET_SECS: i32 = 50_400; // +14:00
pub const MAX_TZ_STRING_BYTES: usize = 6;

pub const GIT_PROBE_TIMEOUT_SECS: u64 = 5;
pub const MAX_GIT_STDOUT_BYTES: usize = 4 * 1024 * 1024; // 4 MiB
pub const MAX_GIT_STDERR_BYTES: usize = 65_536; // 64 KiB
pub const MAX_GIT_HASH_FILES: usize = 1_000;
pub const MAX_GIT_HASH_FILE_BYTES: usize = 1024 * 1024; // 1 MiB
pub const MAX_GIT_HASH_TOTAL_BYTES: usize = 16 * 1024 * 1024; // 16 MiB
pub const MAX_MCP_REMEDIATION_BYTES: usize = 256;
pub const MAX_SESSIONS_PER_UTC_DAY: u16 = 999;
pub const MAX_EMBEDDED_SKILL_BYTES: usize = 32_768;
pub const MAX_MCP_INSTRUCTIONS_BYTES: usize = 2_048;
pub const MAX_HANDOFF_BUDGET_BYTES: usize = 16_384;

pub const DEFAULT_AUDIT_DIGEST_MAX_CHARS: usize = 8_192;
pub const MIN_AUDIT_DIGEST_MAX_CHARS: usize = 512;
pub const MAX_AUDIT_DIGEST_MAX_CHARS: usize = 16_384;
pub const MAX_AUDIT_DIGEST_BYTES: usize = 32_768;

pub const DEFAULT_PROOF_DETAIL_MAX_BYTES: usize = 4_096;
pub const MIN_PROOF_DETAIL_MAX_BYTES: usize = 1;
pub const MAX_PROOF_DETAIL_MAX_BYTES: usize = MAX_PROOF_OUTPUT_BYTES;

pub const AUDIT_HIGH_RETRY_THRESHOLD: u32 = 3;
pub const AUDIT_STALE_TASK_EVENT_LAG: u64 = 10;
pub const MAX_TAIL_TYPE_FILTERS: usize = 9;

pub const DEFAULT_TASK_HANDOFF_BYTES: usize = 2_048;
pub const MIN_TASK_HANDOFF_BYTES: usize = 512;
pub const MAX_TASK_HANDOFF_BYTES: usize = 8_192;
pub const MAX_TASK_CONTEXT_FILES: usize = 16;
pub const MAX_TASK_DEPENDS_ON: usize = 8;
pub const MAX_RECLAIM_REASON_BYTES: usize = 1_024;
pub const MAX_ACTIVE_CLAIMS_PER_BRANCH: usize = 1;
pub const MAX_EMBEDDED_CORE_SKILL_BYTES: usize = 8_192;
pub const MAX_EMBEDDED_CLI_REF_BYTES: usize = 16_384;

pub const MAX_ENROLLED_MACHINES: usize = 32;
pub const MAX_MACHINE_ID_BYTES: usize = 64;
pub const MAX_MACHINE_LABEL_BYTES: usize = 128;
pub const KEY_ID_HEX_LEN: usize = 16;
pub const ED25519_PUBKEY_BYTES: usize = 32;
pub const ED25519_SIG_BYTES: usize = 64;
pub const WORKSPACE_KEY_BYTES: usize = 32;
pub const MAX_MACHINES_JSON_BYTES: u64 = 65_536;
pub const MAX_KEYSTORE_FILE_BYTES: u64 = 16_384;
pub const MAX_RECOVERY_TOKEN_BYTES: usize = 512;
pub const MAX_ENV_FINGERPRINT_BYTES: usize = 512;
pub const MAX_ENV_OS_BYTES: usize = 64;
pub const MAX_ENV_ARCH_BYTES: usize = 64;
pub const MAX_ENV_TOOLCHAIN_BYTES: usize = 256;
pub const ENV_PROBE_TIMEOUT_SECS: u64 = 2;
pub const MAX_ENV_PROBE_STDOUT_BYTES: usize = 4_096;
pub const MAX_SYNC_BUNDLE_BYTES: usize = 64 * 1024 * 1024;
pub const DEFAULT_SYNC_TIMEOUT_SECS: u64 = 60;
pub const MAX_SYNC_TIMEOUT_SECS: u64 = 60;
pub const MAX_SYNC_REMOTE_REFS: usize = 64;
pub const MAX_GIT_REMOTE_NAME_BYTES: usize = 64;
pub const MAX_SYNC_LIST_STDOUT_BYTES: usize = 1_048_576;
pub const SYNC_REF_PREFIX: &str = "refs/arlog";
pub const SYNC_BUNDLE_BLOB_NAME: &str = "bundle.arlog";
pub const SYNC_BUNDLE_FORMAT_V1: u16 = 1;
pub const MAX_SYNC_HEADER_BYTES: usize = 4_096;
pub const MAX_SYNC_SESSIONS: usize = 1_024;
pub const MAX_SYNC_BRANCHES_PER_SESSION: usize = 256;
pub const MAX_SCAN_SESSIONS: usize = 4_096;
pub const MAX_SCAN_BRANCHES_PER_SESSION: usize = MAX_SYNC_BRANCHES_PER_SESSION;
pub const MAX_SESSION_EXPLICIT_IDS: usize = 1_024;
pub const MAX_SESSION_KEEP_LAST: usize = MAX_SCAN_SESSIONS;
pub const MAX_PRUNE_WALK_DEPTH: usize = 16;
pub const MAX_PRUNE_WALK_ENTRIES: usize = 65_536;
pub const MAX_CORRUPT_REASON_BYTES: usize = 256;
pub const MAX_SYNC_EVENTS_PER_BRANCH: usize = 100_000;
pub const SYNC_BUNDLE_KDF_SALT_BYTES: usize = 16;
pub const SYNC_BUNDLE_NONCE_BYTES: usize = 24;
pub const ATTESTATION_ALG_ED25519: &str = "ed25519";

pub const RELAY_PROTOCOL_VERSION_V1: u16 = 1;
pub const MAX_RELAY_WORKSPACES: usize = 64;
pub const MAX_RELAY_MACHINES_PER_WORKSPACE: usize = MAX_ENROLLED_MACHINES;
pub const MAX_RELAY_CONNS: usize = 32;
pub const MAX_RELAY_SSE_CONNS: usize = 24;
pub const MAX_RELAY_SNAPSHOT_BYTES: usize = MAX_SYNC_BUNDLE_BYTES;
pub const DEFAULT_RELAY_QUOTA_BYTES: u64 = 2 * 1024 * 1024 * 1024;
pub const MIN_RELAY_QUOTA_BYTES: u64 = 1024 * 1024;
pub const MAX_RELAY_CLOCK_SKEW_SECS: u64 = 300;
pub const MAX_RELAY_META_JSON_BYTES: u64 = 262_144;
pub const MAX_RELAY_METHOD_BYTES: usize = 16;
pub const MAX_RELAY_PATH_BYTES: usize = 256;
pub const MAX_RELAY_TOKEN_BYTES: usize = 512;
pub const DEFAULT_RELAY_BIND_ADDR: &str = "127.0.0.1:8787";
pub const DEFAULT_RELAY_TIMEOUT_SECS: u64 = 60;
pub const MAX_RELAY_TIMEOUT_SECS: u64 = 60;
pub const MAX_RELAY_HTTP_HEADER_BYTES: usize = 8_192;
pub const MAX_RELAY_HTTP_HEADERS: usize = 32;
pub const MAX_RELAY_SSE_RING_EVENTS: usize = 64;
pub const DEFAULT_RELAY_SSE_HEARTBEAT_SECS: u64 = 15;
pub const RELAY_ACCEPT_POLL_MS: u64 = 25;
pub const MAX_RELAY_URL_BYTES: usize = 256;
pub const MAX_RELAY_CLIENT_STATE_BYTES: u64 = 262_144;
pub const MAX_RELAY_CLIENT_ENTRIES: usize = 256;
pub const MAX_RELAY_RPC_JSON_RESPONSE_BYTES: usize = 262_144;
pub const MAX_RELAY_SSE_EVENT_BYTES: usize = 16_384;
pub const DEFAULT_RELAY_CONNECT_TIMEOUT_SECS: u64 = 10;
pub const RELAY_CLIENT_IO_POLL_MS: u64 = 200;
pub const MAX_RELAY_CONNECT_ADDRS: usize = 8;
pub const DEFAULT_WATCH_SCAN_MS: u64 = 250;
pub const MIN_WATCH_SCAN_MS: u64 = 25;
pub const MAX_WATCH_SCAN_MS: u64 = 5_000;
pub const DEFAULT_WATCH_DEBOUNCE_QUIET_MS: u64 = 2_000;
pub const MIN_WATCH_DEBOUNCE_QUIET_MS: u64 = 50;
pub const MAX_WATCH_DEBOUNCE_QUIET_MS: u64 = 30_000;
pub const DEFAULT_WATCH_DEBOUNCE_MAX_MS: u64 = 10_000;
pub const MAX_WATCH_DEBOUNCE_MAX_MS: u64 = 60_000;
pub const DEFAULT_WATCH_FALLBACK_POLL_SECS: u64 = 30;
pub const MIN_WATCH_FALLBACK_POLL_SECS: u64 = 5;
pub const MAX_WATCH_FALLBACK_POLL_SECS: u64 = 300;
pub const MIN_WATCH_FALLBACK_POLL_MS: u64 = 100;
pub const DEFAULT_WATCH_RECONNECT_MIN_MS: u64 = 1_000;
pub const MIN_WATCH_RECONNECT_MIN_MS: u64 = 50;
pub const MAX_WATCH_RECONNECT_MIN_MS: u64 = 30_000;
pub const DEFAULT_WATCH_RECONNECT_MAX_MS: u64 = 30_000;
pub const MAX_WATCH_RECONNECT_MAX_MS: u64 = 300_000;
pub const MAX_WATCH_QUEUE_EVENTS: usize = 64;
pub const MAX_WATCH_QUARANTINED_PEERS: usize = MAX_RELAY_MACHINES_PER_WORKSPACE;
pub const RELAY_REQ_SIG_DOMAIN: &[u8] = b"arlog-relay-req-v2.1\0";
pub const ROOT_TOKEN_PREFIX_RAW: &str = "arlog-root-v2:";
pub const ROOT_TOKEN_PREFIX_PASSPHRASE: &str = "arlog-root-v2p:";

pub const MAX_PROOF_ENV_PASSTHROUGH: usize = 64;
pub const MAX_PROOF_ENV_EXTRA_DENY: usize = 64;
pub const MAX_PROOF_ENV_KEY_BYTES: usize = 128;
pub const MIN_PROOF_ENV_DENY_LITERAL_BYTES: usize = 2;
pub const MAX_PROOF_ENV_PASSED_KEYS: usize = 128;
pub const MAX_PROOF_ENV_PASSED_KEYS_BYTES: usize = 2_048;
pub const PROOF_ENV_SCRUB_RED_HINT: &str = "Env scrubbing active; add required variable names to .arlog/config.json -> proof_env.passthrough";
pub const PROOF_CMD_HASH_DOMAIN: &[u8] = b"arlog-proof-cmd-v2.2\0";
pub const MAX_REQUIRED_SUITE_MISSING_REPORTED: usize = 16;
pub const MAX_MISSING_STEP_DISPLAY_BYTES: usize = 256;

// v2.3 Policy Seal & Subprocess/Git-Probe Isolation
pub const MAX_POLICY_SEAL_FILE_BYTES: u64 = 16_384;
pub const MAX_PROOF_SANDBOX_ARGS: usize = 16;
pub const MAX_PROOF_SANDBOX_ARG_BYTES: usize = 256;
pub const POLICY_WORKSPACE_HASH_DOMAIN: &[u8] = b"arlog-policy-workspace-v1\0";
pub const POLICY_DIR_ENV_VAR: &str = "ARLOG_POLICY_DIR";

// v2.3 Proof Policy & Gate Integrity
pub const MAX_DENIED_ARG_PATTERNS: usize = 64;
pub const MAX_DENIED_ARG_PATTERN_BYTES: usize = 128;

// v2.3 Stale-Proof Guard & Drift Detection
pub const MAX_EXTRA_WATCHED_PATHS: usize = 64;
pub const MAX_EXTRA_WATCHED_PATH_BYTES: usize = 256;
pub const MAX_EXTRA_WATCHED_FILE_BYTES: usize = 1024 * 1024;
pub const MAX_EXTRA_WATCHED_TOTAL_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_SYMLINK_RESOLVE_DEPTH: usize = 4;
pub const MAX_GIT_SUBMODULES: usize = 64;

// v2.3 Ledger Prompt-Injection Defense
pub const UNTRUSTED_DATA_TRUST_LABEL: &str = "UNTRUSTED_DATA_NOT_INSTRUCTIONS";
pub const UNTRUSTED_DATA_YAML_COMMENT: &str = "data_trust: \"UNTRUSTED_DATA_NOT_INSTRUCTIONS\"\n";

// v2.3.1 Remembered Default Sync Remote
pub const SYNC_REMOTES_SCHEMA_VERSION_V1: u16 = 1;
pub const MAX_SYNC_REMOTE_WORKSPACES: usize = 256;
pub const MAX_SYNC_REMOTES_FILE_BYTES: u64 = 131_072;
pub const MAX_SYNC_REMOTE_PATH_BYTES: usize = 4_096;
pub const SYNC_REMOTE_WORKSPACE_HASH_DOMAIN: &[u8] = b"arlog-sync-remote-workspace-v1\0";
pub const SYNC_RELAY_ENV_VAR: &str = "ARLOG_RELAY";

// v2.4.0 Truncation Diagnostics & Cooperative Tail Shutdown
pub const MAX_DIGEST_TRUNCATED_PATHS: usize = 16;
pub const MAX_DIGEST_TRUNCATED_PATH_BYTES: usize = 256;
pub const MAX_DIGEST_TRUNCATION_REASONS: usize = 6;
pub const TAIL_FOLLOW_STOP_SLICE_MS: u64 = 100;

pub fn validate_relay_timeout_secs(secs: u64) -> Result<(), ArlogError> {
    if (1..=MAX_RELAY_TIMEOUT_SECS).contains(&secs) {
        Ok(())
    } else {
        Err(ArlogError::InvalidInput {
            field: "timeout",
            reason: "relay timeout must be between 1 and 60 seconds",
        })
    }
}

pub fn validate_watch_fallback_secs(secs: u64) -> Result<(), ArlogError> {
    if (MIN_WATCH_FALLBACK_POLL_SECS..=MAX_WATCH_FALLBACK_POLL_SECS).contains(&secs) {
        Ok(())
    } else {
        Err(ArlogError::InvalidInput {
            field: "fallback_secs",
            reason: "watch fallback poll interval must be between 5 and 300 seconds",
        })
    }
}

pub fn validate_env_token(
    field: &'static str,
    value: &str,
    max_bytes: usize,
) -> Result<(), ArlogError> {
    if value.is_empty()
        || value.len() > max_bytes
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(ArlogError::InvalidInput {
            field,
            reason: "must be non-empty ASCII [A-Za-z0-9._-] within maximum byte bound",
        });
    }
    Ok(())
}

pub fn validate_machine_id(name: &str) -> Result<(), ArlogError> {
    validate_path_segment("machine_id", name)
}

pub fn validate_git_remote_name(name: &str) -> Result<(), ArlogError> {
    validate_path_segment("remote", name)
}

pub fn validate_sync_timeout_secs(secs: u64) -> Result<(), ArlogError> {
    if (1..=MAX_SYNC_TIMEOUT_SECS).contains(&secs) {
        Ok(())
    } else {
        Err(ArlogError::InvalidInput {
            field: "timeout",
            reason: "must be between 1 and 60 seconds",
        })
    }
}

pub fn format_machine_sync_ref(workspace_id: &str, machine_id: &str) -> Result<String, ArlogError> {
    crate::core::domain::machine::validate_workspace_id(workspace_id)?;
    validate_machine_id(machine_id)?;
    Ok(format!(
        "{SYNC_REF_PREFIX}/{workspace_id}/machines/{machine_id}"
    ))
}

pub fn parse_machine_sync_ref(ref_name: &str) -> Option<(&str, &str)> {
    let rest = ref_name.strip_prefix("refs/arlog/")?;
    let mut parts = rest.split('/');
    let workspace_id = parts.next()?;
    let segment = parts.next()?;
    let machine_id = parts.next()?;
    if segment != "machines" || parts.next().is_some() {
        return None;
    }
    crate::core::domain::machine::validate_workspace_id(workspace_id).ok()?;
    validate_machine_id(machine_id).ok()?;
    Some((workspace_id, machine_id))
}

pub fn validate_key_id(key_id: &str) -> Result<(), ArlogError> {
    if key_id.len() != KEY_ID_HEX_LEN || !is_lowercase_hex(key_id) {
        return Err(ArlogError::InvalidInput {
            field: "key_id",
            reason: "must be a 16-character lowercase hexadecimal key fingerprint",
        });
    }
    Ok(())
}

pub fn validate_machine_label(label: &str) -> Result<(), ArlogError> {
    if label.trim().is_empty()
        || label.len() > MAX_MACHINE_LABEL_BYTES
        || label.chars().any(char::is_control)
        || contains_bidi_char(label)
    {
        return Err(ArlogError::InvalidInput {
            field: "label",
            reason: "must be non-blank, <= 128 bytes, without control or BiDi characters",
        });
    }
    Ok(())
}

pub fn validate_task_handoff_budget(max_bytes: usize) -> Result<(), ArlogError> {
    if (MIN_TASK_HANDOFF_BYTES..=MAX_TASK_HANDOFF_BYTES).contains(&max_bytes) {
        Ok(())
    } else {
        Err(ArlogError::InvalidInput {
            field: "max_bytes",
            reason: "must be between 512 and 8192 bytes",
        })
    }
}

pub fn is_bidi_char(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

/// Returns true for invisible formatting/spoofing characters commonly abused for
/// text smuggling or prompt-injection hiding: BiDi controls, BOM, soft hyphen,
/// zero-width spaces/joiners, invisible math operators, and Unicode Tag chars (`U+E0000..=U+E007F`).
#[inline]
pub fn is_invisible_spoof_char(ch: char) -> bool {
    is_bidi_char(ch)
        || matches!(
            ch,
            '\u{00AD}'
                | '\u{180E}'
                | '\u{200B}'..='\u{200D}'
                | '\u{2060}'..='\u{2064}'
                | '\u{FEFF}'
                | '\u{E0000}'..='\u{E007F}'
        )
}

pub fn strip_invisible_spoof_chars(input: &str) -> String {
    if !input.chars().any(is_invisible_spoof_char) {
        return input.to_owned();
    }
    input
        .chars()
        .filter(|&c| !is_invisible_spoof_char(c))
        .collect()
}

pub fn contains_bidi_char(value: &str) -> bool {
    value.chars().any(is_bidi_char)
}

pub fn validate_actor_input(actor: &str) -> Result<(), ArlogError> {
    validate_identifier("actor", actor)?;
    if actor.trim() == VERIFIER_ACTOR {
        if actor == VERIFIER_ACTOR {
            return Ok(());
        }
        return Err(ArlogError::VerifierImpersonation {
            actor: actor.to_owned(),
        });
    }
    if actor.trim().is_empty() || actor != actor.trim() || contains_bidi_char(actor) {
        return Err(ArlogError::InvalidInput {
            field: "actor",
            reason: "must not be blank, have leading/trailing whitespace, or contain BiDi control characters",
        });
    }
    Ok(())
}

pub fn validate_context_path(field: &'static str, path: &str) -> Result<(), ArlogError> {
    if path.trim().is_empty()
        || path.len() > MAX_ARTIFACT_PATH_BYTES
        || path.chars().any(char::is_control)
        || contains_bidi_char(path)
    {
        return Err(ArlogError::InvalidInput {
            field,
            reason: "must be non-blank, <= 512 bytes, without control or BiDi characters",
        });
    }
    Ok(())
}

pub fn validate_model_id(value: &str) -> Result<(), ArlogError> {
    if value.trim().is_empty() {
        return Err(ArlogError::InvalidInput {
            field: "model_id",
            reason: "must not be empty or whitespace-only",
        });
    }
    validate_identifier("model_id", value)?;
    if value.trim() == VERIFIER_ACTOR {
        return Err(ArlogError::InvalidInput {
            field: "model_id",
            reason: "must not impersonate arlog-verifier",
        });
    }
    Ok(())
}

pub fn is_lowercase_hex(value: &str) -> bool {
    value
        .bytes()
        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn validate_green_output_max_bytes(max_bytes: usize) -> Result<(), ArlogError> {
    if max_bytes == 0 || (MIN_GREEN_OUTPUT_MAX_BYTES..=MAX_PROOF_OUTPUT_BYTES).contains(&max_bytes)
    {
        Ok(())
    } else {
        Err(ArlogError::InvalidInput {
            field: "green_output_max_bytes",
            reason: "must be 0 (omit) or between 256 and 16384 bytes",
        })
    }
}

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

/// Validates an exact Gregorian calendar date in `YYYY-MM-DD` format (including leap years).
pub fn validate_iso_date(date: &str) -> Result<(), ArlogError> {
    let bytes = date.as_bytes();
    if bytes.len() != 10 || bytes.get(4) != Some(&b'-') || bytes.get(7) != Some(&b'-') {
        return Err(ArlogError::InvalidInput {
            field: "before",
            reason: "must be a valid calendar date in YYYY-MM-DD format",
        });
    }
    let year_str = date.get(0..4).unwrap_or("");
    let month_str = date.get(5..7).unwrap_or("");
    let day_str = date.get(8..10).unwrap_or("");
    if !year_str.bytes().all(|b| b.is_ascii_digit())
        || !month_str.bytes().all(|b| b.is_ascii_digit())
        || !day_str.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(ArlogError::InvalidInput {
            field: "before",
            reason: "must be a valid calendar date in YYYY-MM-DD format",
        });
    }
    let year: u16 = year_str.parse().map_err(|_| ArlogError::InvalidInput {
        field: "before",
        reason: "must be a valid calendar date in YYYY-MM-DD format",
    })?;
    let month: u8 = month_str.parse().map_err(|_| ArlogError::InvalidInput {
        field: "before",
        reason: "must be a valid calendar date in YYYY-MM-DD format",
    })?;
    let day: u8 = day_str.parse().map_err(|_| ArlogError::InvalidInput {
        field: "before",
        reason: "must be a valid calendar date in YYYY-MM-DD format",
    })?;
    if year == 0 || !(1..=12).contains(&month) {
        return Err(ArlogError::InvalidInput {
            field: "before",
            reason: "must be a valid calendar date in YYYY-MM-DD format",
        });
    }
    let is_leap = (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap => 29,
        2 => 28,
        _ => 0,
    };
    if day == 0 || day > max_day {
        return Err(ArlogError::InvalidInput {
            field: "before",
            reason: "must be a valid calendar date in YYYY-MM-DD format",
        });
    }
    Ok(())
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

/// Parses a strict fixed UTC display timezone offset (`UTC`, `Z`, or `±HH:MM` in `-12:00..=+14:00`)
/// into signed whole seconds. Pure ASCII validation with zero external dependencies.
pub fn parse_tz_offset_secs(spec: &str) -> Result<i32, ArlogError> {
    if spec.is_empty() || spec.len() > MAX_TZ_STRING_BYTES || spec.chars().any(char::is_control) {
        return Err(ArlogError::InvalidInput {
            field: "display_tz",
            reason: "must be `UTC`, `Z`, or `±HH:MM` within -12:00..=+14:00",
        });
    }
    if spec.eq_ignore_ascii_case("UTC") || spec.eq_ignore_ascii_case("Z") {
        return Ok(0);
    }

    let bytes = spec.as_bytes();
    if bytes.len() != 6 || bytes[3] != b':' {
        return Err(ArlogError::InvalidInput {
            field: "display_tz",
            reason: "must be `UTC`, `Z`, or `±HH:MM` within -12:00..=+14:00",
        });
    }
    let sign: i32 = match bytes[0] {
        b'+' => 1,
        b'-' => -1,
        _ => {
            return Err(ArlogError::InvalidInput {
                field: "display_tz",
                reason: "offset must start with `+` or `-` (expected `±HH:MM`)",
            });
        }
    };
    if !bytes[1].is_ascii_digit()
        || !bytes[2].is_ascii_digit()
        || !bytes[4].is_ascii_digit()
        || !bytes[5].is_ascii_digit()
    {
        return Err(ArlogError::InvalidInput {
            field: "display_tz",
            reason: "offset hours and minutes must be two ASCII digits each (`±HH:MM`)",
        });
    }
    let hours = i32::from(bytes[1] - b'0') * 10 + i32::from(bytes[2] - b'0');
    let mins = i32::from(bytes[4] - b'0') * 10 + i32::from(bytes[5] - b'0');
    if mins > 59 {
        return Err(ArlogError::InvalidInput {
            field: "display_tz",
            reason: "offset minutes must be between 00 and 59",
        });
    }
    let total = sign
        .checked_mul(hours * 3_600 + mins * 60)
        .ok_or(ArlogError::InvalidInput {
            field: "display_tz",
            reason: "offset arithmetic overflow",
        })?;
    if !(MIN_TZ_OFFSET_SECS..=MAX_TZ_OFFSET_SECS).contains(&total) {
        return Err(ArlogError::InvalidInput {
            field: "display_tz",
            reason: "offset must be within -12:00..=+14:00",
        });
    }
    Ok(if total == 0 { 0 } else { total })
}

/// Truncates a trimmed summary string cleanly on a UTF-8 character boundary to at most `max_bytes`.
/// Returns `None` when the trimmed input is empty or `max_bytes == 0`.
pub fn truncate_utf8_summary(input: &str, max_bytes: usize) -> Option<String> {
    let trimmed = input.trim();
    if trimmed.is_empty() || max_bytes == 0 {
        return None;
    }
    if trimmed.len() <= max_bytes {
        return Some(trimmed.to_owned());
    }
    if max_bytes <= 3 {
        let mut end = max_bytes;
        while end > 0 && !trimmed.is_char_boundary(end) {
            end -= 1;
        }
        return trimmed
            .get(..end)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
    }
    let mut end = max_bytes - 3;
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    let prefix = trimmed.get(..end).unwrap_or("");
    let mut out = String::with_capacity(prefix.len().saturating_add(3));
    out.push_str(prefix);
    out.push_str("...");
    Some(out)
}

/// Consumes CSI parameter (`0x30..=0x3F`), intermediate (`0x20..=0x2F`), and final (`0x40..=0x7E`) bytes.
/// Leaves `idx` on a valid UTF-8 boundary because every consumed byte is ASCII (`< 0x80`).
fn consume_ansi_csi_body(bytes: &[u8], mut idx: usize) -> usize {
    while let Some(&b) = bytes.get(idx) {
        if (0x30..=0x3F).contains(&b) {
            idx = idx.saturating_add(1);
        } else {
            break;
        }
    }
    while let Some(&b) = bytes.get(idx) {
        if (0x20..=0x2F).contains(&b) {
            idx = idx.saturating_add(1);
        } else {
            break;
        }
    }
    if let Some(&b) = bytes.get(idx)
        && (0x40..=0x7E).contains(&b)
    {
        idx = idx.saturating_add(1);
    }
    idx
}

/// Consumes a string-terminated ANSI/VT sequence body (OSC, DCS, SOS, PM, APC)
/// until BEL (`0x07`, when `allow_bel`), 7-bit ST (`ESC \`), 8-bit UTF-8 ST (`U+009C`), or EOF.
fn consume_ansi_string_sequence(bytes: &[u8], mut idx: usize, allow_bel: bool) -> usize {
    while let Some(&b) = bytes.get(idx) {
        if allow_bel && b == 0x07 {
            return idx.saturating_add(1);
        }
        if b == 0x1B && bytes.get(idx.saturating_add(1)) == Some(&b'\\') {
            return idx.saturating_add(2);
        }
        if b == 0xC2 && bytes.get(idx.saturating_add(1)) == Some(&0x9C) {
            return idx.saturating_add(2);
        }
        idx = idx.saturating_add(1);
    }
    idx
}

/// Consumes a 7-bit ESC-introduced sequence starting at `esc_idx` (`bytes[esc_idx] == 0x1B`).
fn consume_ansi_escape_sequence(bytes: &[u8], esc_idx: usize) -> usize {
    let next_idx = esc_idx.saturating_add(1);
    let Some(&intro) = bytes.get(next_idx) else {
        return next_idx;
    };

    match intro {
        b'[' => consume_ansi_csi_body(bytes, next_idx.saturating_add(1)),
        b']' => consume_ansi_string_sequence(bytes, next_idx.saturating_add(1), true),
        b'P' | b'X' | b'^' | b'_' => {
            consume_ansi_string_sequence(bytes, next_idx.saturating_add(1), false)
        }
        0x20..=0x2F => {
            let mut idx = next_idx.saturating_add(1);
            while let Some(&b) = bytes.get(idx) {
                if (0x20..=0x2F).contains(&b) {
                    idx = idx.saturating_add(1);
                } else {
                    break;
                }
            }
            if let Some(&b) = bytes.get(idx)
                && (0x30..=0x7E).contains(&b)
            {
                idx = idx.saturating_add(1);
            }
            idx
        }
        0x30..=0x7E => next_idx.saturating_add(1),
        _ => next_idx,
    }
}

/// Pure, single-pass `O(n)` ANSI/VT escape stripper for proof output and zero-test checks.
/// Strips 7-bit ESC sequences (CSI, OSC, DCS/SOS/PM/APC, nF, 2-byte ESC) and 8-bit C1
/// sequence introducers (`U+0090`, `U+0098`, `U+009B`, `U+009D`, `U+009E`, `U+009F`)
/// while preserving all other valid UTF-8 characters (including `\n`, `\r`, `\t`).
pub fn strip_ansi_escapes(input: &str) -> String {
    let bytes = input.as_bytes();
    if !bytes.iter().any(|&b| b == 0x1B || b == 0xC2) {
        return input.to_owned();
    }

    let mut out = String::with_capacity(input.len());
    let mut idx = 0usize;

    while let Some(&b) = bytes.get(idx) {
        if b == 0x1B {
            idx = consume_ansi_escape_sequence(bytes, idx);
            continue;
        }
        if b == 0xC2
            && let Some(&next) = bytes.get(idx.saturating_add(1))
        {
            match next {
                0x9B => {
                    idx = consume_ansi_csi_body(bytes, idx.saturating_add(2));
                    continue;
                }
                0x9D => {
                    idx = consume_ansi_string_sequence(bytes, idx.saturating_add(2), true);
                    continue;
                }
                0x90 | 0x98 | 0x9E | 0x9F => {
                    idx = consume_ansi_string_sequence(bytes, idx.saturating_add(2), false);
                    continue;
                }
                _ => {}
            }
        }

        let Some(rest) = input.get(idx..) else {
            break;
        };
        let Some(ch) = rest.chars().next() else {
            break;
        };
        out.push(ch);
        idx = idx.saturating_add(ch.len_utf8());
    }

    out
}
