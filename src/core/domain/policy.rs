use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::core::domain::bounds::{
    MAX_DENIED_ARG_PATTERN_BYTES, MAX_DENIED_ARG_PATTERNS, MAX_DIGEST_TRUNCATED_PATH_BYTES,
    MAX_EXTRA_WATCHED_PATH_BYTES, MAX_EXTRA_WATCHED_PATHS, MAX_MISSING_STEP_DISPLAY_BYTES,
    MAX_PROOF_ENV_EXTRA_DENY, MAX_PROOF_ENV_KEY_BYTES, MAX_PROOF_ENV_PASSED_KEYS,
    MAX_PROOF_ENV_PASSED_KEYS_BYTES, MAX_PROOF_ENV_PASSTHROUGH, MAX_PROOF_SANDBOX_ARG_BYTES,
    MAX_PROOF_SANDBOX_ARGS, MAX_REQUIRED_SUITE_MISSING_REPORTED, MIN_PROOF_ENV_DENY_LITERAL_BYTES,
    PROOF_CMD_HASH_DOMAIN, is_bidi_char, is_invisible_spoof_char, strip_ansi_escapes,
};
use crate::core::domain::event::DigestTruncationReason;
use crate::core::domain::state::{
    AllowlistRule, ProofSuiteStep, has_unsafe_windows_path_syntax, is_forbidden_shell_wrapper,
    validate_program_name,
};
use crate::core::ports::Hasher;
use crate::error::ArlogError;

/// Built-in Safe Baseline (25 vars: all 22 existing allowlist vars + 3 POSIX defaults).
pub const SAFE_ENV_BASELINE: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "TMPDIR",
    "TEMP",
    "TMP",
    "TERM",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TZ",
    "NO_COLOR",
    "CI",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "CARGO_HOME",
    "RUSTUP_HOME",
    "GOPATH",
    "GOMODCACHE",
    "VIRTUAL_ENV",
    "NODE_PATH",
    "XDG_CACHE_HOME",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
];

/// Additional system roots included in the Safe Baseline when running on Windows
/// (`case_insensitive == true`).
pub const WINDOWS_SAFE_ENV_BASELINE: &[&str] = &[
    "USERPROFILE",
    "SYSTEMROOT",
    "PATHEXT",
    "APPDATA",
    "LOCALAPPDATA",
    "SystemDrive",
];

/// Windows batch wrapper extensions whose execution routes through `cmd.exe`
/// and therefore requires fail-closed metacharacter rejection before spawning.
pub const WINDOWS_BATCH_EXTENSIONS: &[&str] = &[".cmd", ".bat"];

/// Non-bypassable Hard Deny List (always matched case-insensitively in both modes).
pub const HARD_DENY_ENV_KEYS: &[&str] = &[
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "BASH_ENV",
    "ENV",
    "CDPATH",
    "ARLOG_PASSPHRASE",
    "ARLOG_WRAP_PASSPHRASE",
    "ARLOG_LOCK_PASSPHRASE",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProofEnvMode {
    #[default]
    Scrub,
    Inherit,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProofEnvPolicy {
    #[serde(default)]
    pub mode: ProofEnvMode,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub passthrough: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_deny: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedEnv<V> {
    pub pairs: Vec<(String, V)>,
    pub env_scrubbed: bool,
    pub passed_keys: Vec<String>,
}

impl ProofEnvPolicy {
    pub fn is_default(&self) -> bool {
        self.mode == ProofEnvMode::Scrub
            && self.passthrough.is_empty()
            && self.extra_deny.is_empty()
    }

    pub fn validate(&self) -> Result<(), ArlogError> {
        if self.passthrough.len() > MAX_PROOF_ENV_PASSTHROUGH {
            return Err(ArlogError::InvalidInput {
                field: "proof_env.passthrough",
                reason: "exceeds maximum of 64 entries",
            });
        }
        if self.extra_deny.len() > MAX_PROOF_ENV_EXTRA_DENY {
            return Err(ArlogError::InvalidInput {
                field: "proof_env.extra_deny",
                reason: "exceeds maximum of 64 entries",
            });
        }
        for key in &self.passthrough {
            validate_env_key_name("proof_env.passthrough", key)?;
            if is_hard_denied_env_key(key) {
                return Err(ArlogError::InvalidInput {
                    field: "proof_env.passthrough",
                    reason: "hard-denied security-sensitive env var cannot be added to passthrough",
                });
            }
        }
        for pattern in &self.extra_deny {
            validate_extra_deny_pattern(pattern)?;
        }
        Ok(())
    }

    pub fn is_key_allowed(&self, key: &str, case_insensitive: bool) -> bool {
        if validate_env_key_name("env_key", key).is_err() {
            return false;
        }
        if is_hard_denied_env_key(key) {
            return false;
        }
        if self
            .extra_deny
            .iter()
            .any(|pattern| matches_extra_deny(pattern, key, case_insensitive))
        {
            return false;
        }
        match self.mode {
            ProofEnvMode::Inherit => true,
            ProofEnvMode::Scrub => {
                let in_baseline = SAFE_ENV_BASELINE
                    .iter()
                    .any(|base| keys_equal(base, key, case_insensitive))
                    || (case_insensitive
                        && WINDOWS_SAFE_ENV_BASELINE
                            .iter()
                            .any(|base| keys_equal(base, key, true)));
                in_baseline
                    || self
                        .passthrough
                        .iter()
                        .any(|allowed| keys_equal(allowed, key, case_insensitive))
            }
        }
    }

    pub fn resolve_allowed_env<V, I>(&self, host_vars: I, case_insensitive: bool) -> ResolvedEnv<V>
    where
        I: IntoIterator<Item = (String, V)>,
    {
        let mut selected: BTreeMap<String, (String, V)> = BTreeMap::new();
        for (key, value) in host_vars {
            if !self.is_key_allowed(&key, case_insensitive) {
                continue;
            }
            let canonical = if case_insensitive {
                key.to_ascii_uppercase()
            } else {
                key.clone()
            };
            selected.insert(canonical, (key, value));
        }

        let env_scrubbed = matches!(self.mode, ProofEnvMode::Scrub);
        let mut pairs = Vec::with_capacity(selected.len());
        let mut passed_keys = Vec::new();
        let mut passed_bytes: usize = 0;

        for (_canonical, (key, value)) in selected {
            if env_scrubbed && passed_keys.len() < MAX_PROOF_ENV_PASSED_KEYS {
                let next_bytes = passed_bytes.saturating_add(key.len());
                if next_bytes <= MAX_PROOF_ENV_PASSED_KEYS_BYTES {
                    passed_keys.push(key.clone());
                    passed_bytes = next_bytes;
                }
            }
            pairs.push((key, value));
        }

        if env_scrubbed {
            passed_keys.sort();
            passed_keys.dedup();
        }

        ResolvedEnv {
            pairs,
            env_scrubbed,
            passed_keys,
        }
    }

    /// Resolves allowed environment variables for proof execution, injecting
    /// `NO_COLOR=1` in `Scrub` mode when allowed (not blocked by `extra_deny`)
    /// and absent from host environment. `Inherit` mode leaves host env unmodified.
    pub fn resolve_allowed_env_for_proof<V, I>(
        &self,
        host_vars: I,
        case_insensitive: bool,
    ) -> ResolvedEnv<V>
    where
        I: IntoIterator<Item = (String, V)>,
        V: From<&'static str>,
    {
        let mut resolved = self.resolve_allowed_env(host_vars, case_insensitive);
        if resolved.env_scrubbed && self.is_key_allowed("NO_COLOR", case_insensitive) {
            let already_present = resolved
                .pairs
                .iter()
                .any(|(k, _)| keys_equal(k, "NO_COLOR", case_insensitive));
            if !already_present {
                resolved.pairs.push(("NO_COLOR".to_owned(), V::from("1")));
                let current_bytes: usize = resolved.passed_keys.iter().map(String::len).sum();
                if resolved.passed_keys.len() < MAX_PROOF_ENV_PASSED_KEYS
                    && current_bytes.saturating_add("NO_COLOR".len())
                        <= MAX_PROOF_ENV_PASSED_KEYS_BYTES
                {
                    resolved.passed_keys.push("NO_COLOR".to_owned());
                    resolved.passed_keys.sort();
                    resolved.passed_keys.dedup();
                }
            }
        }
        resolved
    }
}

/// Returns `true` when `program` ends with a Windows batch extension (`.cmd` or `.bat`,
/// ASCII case-insensitive, normalizing trailing dots/whitespace and NTFS ADS streams).
pub fn is_windows_batch_program(program: &str) -> bool {
    let basename = program.rsplit(['/', '\\']).next().unwrap_or("");
    let without_ads = basename.split(':').next().unwrap_or("");
    let cleaned = without_ads.trim_end_matches(['.', ' ', '\t']);
    let lower = cleaned.to_ascii_lowercase();
    WINDOWS_BATCH_EXTENSIONS
        .iter()
        .any(|ext| lower.ends_with(ext))
}

/// Returns `true` when `value` contains any `cmd.exe` metacharacter or line/NUL break
/// that can cause command injection or variable expansion in `.cmd`/`.bat` invocations.
pub fn contains_cmd_metachar(value: &str) -> bool {
    value.bytes().any(|b| {
        matches!(
            b,
            b'&' | b'|'
                | b'^'
                | b'%'
                | b'!'
                | b'<'
                | b'>'
                | b'"'
                | b'\r'
                | b'\n'
                | b'\0'
                | b'`'
                | b';'
                | b'('
                | b')'
        )
    })
}

/// Fail-closed validation for Windows `.cmd`/`.bat` proof invocations.
/// Native binaries (non-`.cmd`/`.bat`) return `Ok(())` without extra restrictions.
pub fn validate_windows_batch_invocation(
    resolved_program: &str,
    args: &[&str],
    cmd_display: &str,
) -> Result<(), ArlogError> {
    if !is_windows_batch_program(resolved_program) {
        return Ok(());
    }
    if has_unsafe_windows_path_syntax(resolved_program) {
        return Err(ArlogError::ProofExecutionFailed {
            cmd: cmd_display.to_owned(),
            reason: "Windows .cmd/.bat proof invocation rejected: unsafe path syntax (trailing dot, ADS colon, drive-relative, or UNC path)".to_owned(),
        });
    }
    let basename = resolved_program.rsplit(['/', '\\']).next().unwrap_or("");
    if is_forbidden_shell_wrapper(basename) {
        return Err(ArlogError::ProofExecutionFailed {
            cmd: cmd_display.to_owned(),
            reason: "Windows .cmd/.bat proof invocation rejected: forbidden shell wrapper target"
                .to_owned(),
        });
    }
    if contains_cmd_metachar(resolved_program) || args.iter().any(|arg| contains_cmd_metachar(arg))
    {
        return Err(ArlogError::ProofExecutionFailed {
            cmd: cmd_display.to_owned(),
            reason: "Windows .cmd/.bat proof invocation rejected: forbidden cmd.exe metacharacter in program path or arguments".to_owned(),
        });
    }
    Ok(())
}

pub fn is_hard_denied_env_key(key: &str) -> bool {
    HARD_DENY_ENV_KEYS
        .iter()
        .any(|denied| denied.eq_ignore_ascii_case(key))
}

pub fn validate_env_key_name(field: &'static str, key: &str) -> Result<(), ArlogError> {
    let bytes = key.as_bytes();
    let Some(&first) = bytes.first() else {
        return Err(ArlogError::InvalidInput {
            field,
            reason: "env variable name must be non-empty",
        });
    };
    if bytes.len() > MAX_PROOF_ENV_KEY_BYTES {
        return Err(ArlogError::InvalidInput {
            field,
            reason: "env variable name exceeds maximum of 128 bytes",
        });
    }
    if !(first.is_ascii_alphabetic() || first == b'_')
        || !bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Err(ArlogError::InvalidInput {
            field,
            reason: "env variable name must match ASCII [A-Za-z_][A-Za-z0-9_]*",
        });
    }
    Ok(())
}

pub fn validate_extra_deny_pattern(pattern: &str) -> Result<(), ArlogError> {
    if pattern.is_empty() || pattern.len() > MAX_PROOF_ENV_KEY_BYTES {
        return Err(ArlogError::InvalidInput {
            field: "proof_env.extra_deny",
            reason: "deny pattern must be 1..=128 bytes",
        });
    }
    let star_count = pattern.bytes().filter(|&b| b == b'*').count();
    if star_count == 0 {
        return validate_env_key_name("proof_env.extra_deny", pattern);
    }
    if star_count > 1 {
        return Err(ArlogError::InvalidInput {
            field: "proof_env.extra_deny",
            reason: "deny pattern supports at most one leading or trailing `*` wildcard",
        });
    }
    if let Some(prefix) = pattern.strip_suffix('*') {
        if prefix.len() < MIN_PROOF_ENV_DENY_LITERAL_BYTES {
            return Err(ArlogError::InvalidInput {
                field: "proof_env.extra_deny",
                reason: "wildcard deny pattern must have at least 2 literal characters",
            });
        }
        return validate_env_key_name("proof_env.extra_deny", prefix);
    }
    if let Some(suffix) = pattern.strip_prefix('*') {
        if suffix.len() < MIN_PROOF_ENV_DENY_LITERAL_BYTES {
            return Err(ArlogError::InvalidInput {
                field: "proof_env.extra_deny",
                reason: "wildcard deny pattern must have at least 2 literal characters",
            });
        }
        if !suffix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return Err(ArlogError::InvalidInput {
                field: "proof_env.extra_deny",
                reason: "wildcard deny suffix must contain only ASCII [A-Za-z0-9_]",
            });
        }
        return Ok(());
    }
    Err(ArlogError::InvalidInput {
        field: "proof_env.extra_deny",
        reason: "wildcard `*` is only allowed at the start or end of a deny pattern",
    })
}

pub fn validate_env_passed_keys(
    env_scrubbed: Option<bool>,
    keys: &[String],
) -> Result<(), ArlogError> {
    if env_scrubbed != Some(true) && !keys.is_empty() {
        return Err(ArlogError::InvalidInput {
            field: "env_passed_keys",
            reason: "env_passed_keys is only permitted when env_scrubbed is true",
        });
    }
    if keys.len() > MAX_PROOF_ENV_PASSED_KEYS {
        return Err(ArlogError::InvalidInput {
            field: "env_passed_keys",
            reason: "exceeds maximum of 128 env_passed_keys",
        });
    }
    let mut total_bytes: usize = 0;
    for key in keys {
        validate_env_key_name("env_passed_keys", key)?;
        if is_hard_denied_env_key(key) {
            return Err(ArlogError::InvalidInput {
                field: "env_passed_keys",
                reason: "hard-denied env var cannot appear in env_passed_keys",
            });
        }
        total_bytes = total_bytes
            .checked_add(key.len())
            .ok_or(ArlogError::InvalidInput {
                field: "env_passed_keys",
                reason: "env_passed_keys total byte length overflow",
            })?;
        if total_bytes > MAX_PROOF_ENV_PASSED_KEYS_BYTES {
            return Err(ArlogError::InvalidInput {
                field: "env_passed_keys",
                reason: "env_passed_keys exceeds maximum of 2048 total bytes",
            });
        }
    }
    for pair in keys.windows(2) {
        if let (Some(prev), Some(next)) = (pair.first(), pair.get(1))
            && prev >= next
        {
            return Err(ArlogError::InvalidInput {
                field: "env_passed_keys",
                reason: "env_passed_keys must be strictly sorted and unique",
            });
        }
    }
    Ok(())
}

fn keys_equal(a: &str, b: &str, case_insensitive: bool) -> bool {
    if case_insensitive {
        a.eq_ignore_ascii_case(b)
    } else {
        a == b
    }
}

fn matches_extra_deny(pattern: &str, key: &str, case_insensitive: bool) -> bool {
    if let Some(prefix) = pattern.strip_suffix('*') {
        return starts_with_key(key, prefix, case_insensitive);
    }
    if let Some(suffix) = pattern.strip_prefix('*') {
        return ends_with_key(key, suffix, case_insensitive);
    }
    keys_equal(pattern, key, case_insensitive)
}

fn starts_with_key(key: &str, prefix: &str, case_insensitive: bool) -> bool {
    if !case_insensitive {
        return key.starts_with(prefix);
    }
    key.len() >= prefix.len()
        && key
            .as_bytes()
            .get(..prefix.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(prefix.as_bytes()))
}

fn ends_with_key(key: &str, suffix: &str, case_insensitive: bool) -> bool {
    if !case_insensitive {
        return key.ends_with(suffix);
    }
    let Some(start) = key.len().checked_sub(suffix.len()) else {
        return false;
    };
    key.as_bytes()
        .get(start..)
        .is_some_and(|tail| tail.eq_ignore_ascii_case(suffix.as_bytes()))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequiredCompletionSuite {
    pub name: String,
    pub steps: Vec<ProofSuiteStep>,
}

/// Shared pure single-rule allowlist matcher used by both `Config::validate()` and `OsProofVerifier`.
pub fn allowlist_rule_permits_command(rule: &AllowlistRule, program: &str, args: &[&str]) -> bool {
    if rule.program != program {
        return false;
    }
    if rule.allowed_arg_prefixes.is_empty() {
        return args.is_empty();
    }
    rule.allowed_arg_prefixes
        .iter()
        .any(|prefix| allowlist_prefix_matches(prefix, args))
}

/// Shared pure allowlist matching rule used by both `Config::validate()` and `OsProofVerifier`.
pub fn allowlist_permits_command(
    allowlist: &[AllowlistRule],
    program: &str,
    args: &[&str],
) -> bool {
    allowlist
        .iter()
        .any(|rule| allowlist_rule_permits_command(rule, program, args))
}

fn allowlist_prefix_matches(prefix: &str, args: &[&str]) -> bool {
    let mut idx = 0usize;
    for token in prefix.split_whitespace() {
        if token == "*" {
            return false;
        }
        match args.get(idx) {
            Some(arg) if *arg == token => {
                idx = idx.saturating_add(1);
            }
            _ => return false,
        }
    }
    idx > 0
}

/// Canonical domain-separated length-prefixed encoding of `(program, args)`:
/// `PROOF_CMD_HASH_DOMAIN || u64_le(program.len()) || program || u64_le(args.len()) || (u64_le(arg.len()) || arg)*`.
pub fn canonical_proof_cmd_bytes(program: &str, args: &[&str]) -> Vec<u8> {
    let cap = PROOF_CMD_HASH_DOMAIN
        .len()
        .saturating_add(8)
        .saturating_add(program.len())
        .saturating_add(8)
        .saturating_add(args.iter().fold(0usize, |acc, a| {
            acc.saturating_add(8).saturating_add(a.len())
        }));
    let mut out = Vec::with_capacity(cap);
    out.extend_from_slice(PROOF_CMD_HASH_DOMAIN);
    out.extend_from_slice(&(program.len() as u64).to_le_bytes());
    out.extend_from_slice(program.as_bytes());
    out.extend_from_slice(&(args.len() as u64).to_le_bytes());
    for arg in args {
        out.extend_from_slice(&(arg.len() as u64).to_le_bytes());
        out.extend_from_slice(arg.as_bytes());
    }
    out
}

/// Formats a `ProofSuiteStep` as a single-line control/BiDi-sanitized string bounded to
/// `<= MAX_MISSING_STEP_DISPLAY_BYTES` (256 B) for error diagnostics.
pub fn format_suite_step_display(step: &ProofSuiteStep) -> String {
    let mut out = String::new();
    push_sanitized_bounded(&mut out, &step.program, MAX_MISSING_STEP_DISPLAY_BYTES);
    for arg in &step.args {
        if out.len() >= MAX_MISSING_STEP_DISPLAY_BYTES {
            break;
        }
        push_sanitized_bounded(&mut out, " ", MAX_MISSING_STEP_DISPLAY_BYTES);
        push_sanitized_bounded(&mut out, arg, MAX_MISSING_STEP_DISPLAY_BYTES);
    }
    out
}

fn push_sanitized_bounded(out: &mut String, piece: &str, max_bytes: usize) {
    for ch in piece.chars() {
        let mapped = if ch.is_control() || is_bidi_char(ch) || ch == '\u{FEFF}' {
            ' '
        } else {
            ch
        };
        if out.len().saturating_add(mapped.len_utf8()) > max_bytes {
            break;
        }
        out.push(mapped);
    }
}

/// Evaluates whether the cited proof `cmd_blake3` hashes cover every distinct step in `suite`
/// (order-independent). Proofs with `None` (legacy `v1.0–v2.1`) never match any step (fail closed).
/// Returns up to `MAX_REQUIRED_SUITE_MISSING_REPORTED` (16) missing step displays in suite order.
pub fn evaluate_required_suite_coverage<H: Hasher>(
    suite: &RequiredCompletionSuite,
    proof_cmd_hashes: &[Option<&str>],
    hasher: &H,
) -> Vec<String> {
    let covered: BTreeSet<&str> = proof_cmd_hashes.iter().copied().flatten().collect();
    let mut seen_missing_hashes: BTreeSet<String> = BTreeSet::new();
    let mut missing = Vec::new();

    for step in &suite.steps {
        let arg_refs: Vec<&str> = step.args.iter().map(String::as_str).collect();
        let canonical = canonical_proof_cmd_bytes(&step.program, &arg_refs);
        let expected_hash = hasher.compute_bytes_hash(&canonical);
        let is_covered = expected_hash
            .as_deref()
            .is_some_and(|h| covered.contains(h));
        if !is_covered {
            let dedup_key = expected_hash.unwrap_or_else(|| format_suite_step_display(step));
            if seen_missing_hashes.insert(dedup_key)
                && missing.len() < MAX_REQUIRED_SUITE_MISSING_REPORTED
            {
                missing.push(format_suite_step_display(step));
            }
        }
    }
    missing
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum PolicySealStatus {
    Sealed {
        config_blake3: String,
    },
    Unsealed,
    Mismatch {
        expected_blake3: String,
        actual_blake3: String,
    },
    InvalidSeal {
        reason: String,
    },
}

impl PolicySealStatus {
    pub fn is_tampered_or_invalid(&self) -> bool {
        matches!(self, Self::Mismatch { .. } | Self::InvalidSeal { .. })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProofSandboxConfig {
    pub program: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
}

impl ProofSandboxConfig {
    pub fn validate(&self) -> Result<(), ArlogError> {
        validate_program_name("proof_sandbox.program", &self.program)?;
        if self.args.len() > MAX_PROOF_SANDBOX_ARGS {
            return Err(ArlogError::InvalidInput {
                field: "proof_sandbox.args",
                reason: "exceeds maximum of 16 sandbox wrapper arguments",
            });
        }
        for arg in &self.args {
            if arg.is_empty()
                || arg.len() > MAX_PROOF_SANDBOX_ARG_BYTES
                || arg
                    .chars()
                    .any(|c| c.is_control() || is_invisible_spoof_char(c))
            {
                return Err(ArlogError::InvalidInput {
                    field: "proof_sandbox.args",
                    reason: "sandbox wrapper argument must be non-empty, <= 256 bytes, without control or bidi characters",
                });
            }
        }
        Ok(())
    }
}

pub fn validate_denied_arg_patterns(patterns: &[String]) -> Result<(), ArlogError> {
    if patterns.len() > MAX_DENIED_ARG_PATTERNS {
        return Err(ArlogError::InvalidInput {
            field: "denied_arg_patterns",
            reason: "exceeds maximum of 64 denied argument patterns",
        });
    }
    for pat in patterns {
        if pat.is_empty()
            || pat.len() > MAX_DENIED_ARG_PATTERN_BYTES
            || pat
                .chars()
                .any(|c| c.is_control() || is_invisible_spoof_char(c))
            || pat.trim() != pat
        {
            return Err(ArlogError::InvalidInput {
                field: "denied_arg_patterns",
                reason: "pattern must be non-empty, <= 128 bytes, trimmed, without control or bidi characters",
            });
        }
        if pat.split(' ').any(str::is_empty) {
            return Err(ArlogError::InvalidInput {
                field: "denied_arg_patterns",
                reason: "pattern must not contain consecutive spaces",
            });
        }
    }
    Ok(())
}

/// Returns the first denied argument pattern matching `args`.
/// Single-token patterns match any exact element of `args`; space-separated multi-token
/// patterns match any contiguous window in `args`.
pub fn command_matches_denied_arg_pattern<'a>(
    args: &[&str],
    patterns: &'a [String],
) -> Option<&'a str> {
    for pat in patterns {
        if !pat.contains(' ') {
            if args.contains(&pat.as_str()) {
                return Some(pat.as_str());
            }
        } else {
            let tokens: Vec<&str> = pat.split(' ').collect();
            if !tokens.is_empty()
                && args.len() >= tokens.len()
                && args.windows(tokens.len()).any(|w| w == tokens.as_slice())
            {
                return Some(pat.as_str());
            }
        }
    }
    None
}

/// Pure heuristic detector for test-runner outputs reporting zero executed tests.
/// Empty outputs (e.g., `cargo fmt --check`, `cargo clippy`) never trigger.
pub fn output_indicates_zero_tests(output: &str) -> bool {
    let stripped = strip_ansi_escapes(output);
    if stripped.trim().is_empty() {
        return false;
    }
    let lower = stripped.to_ascii_lowercase();

    // Rust `cargo test`: triggers only if at least one `running 0 tests` appears AND no
    // positive `running <N> test` count appears anywhere in the captured snippet.
    if lower.contains("running 0 tests") {
        let has_positive_rust_run = lower.lines().any(|line| {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("running ") {
                let count_str = rest.split_whitespace().next().unwrap_or("");
                count_str.parse::<u64>().is_ok_and(|n| n > 0) && rest.contains(" test")
            } else {
                false
            }
        });
        if !has_positive_rust_run {
            return true;
        }
    }

    // Python pytest, Go test, Jest/Vitest vacuous-pass indicators.
    lower.contains("collected 0 items")
        || lower.contains("no tests ran")
        || lower.contains("[no test files]")
        || lower.contains("no test files found")
        || lower.contains("no tests to run")
        || lower.contains("no tests found")
        || lower.contains("0 passed, 0 total")
}

fn is_test_runner_manifest(path: &str) -> bool {
    let norm = path.trim().replace('\\', "/");
    let lower = norm.to_ascii_lowercase();
    let basename = lower.rsplit('/').next().unwrap_or("").trim();

    matches!(
        basename,
        "package.json"
            | "cargo.toml"
            | "pyproject.toml"
            | "makefile"
            | "justfile"
            | "pytest.ini"
            | "tox.ini"
            | "setup.cfg"
    ) || basename.starts_with("vitest.config.")
        || basename.starts_with("jest.config.")
}

fn is_test_source_path(path: &str) -> bool {
    let norm = path.trim().replace('\\', "/");
    let lower = norm.to_ascii_lowercase();
    let basename = lower.rsplit('/').next().unwrap_or("").trim();

    lower.starts_with("tests/")
        || lower.contains("/tests/")
        || lower.starts_with("test/")
        || lower.contains("/test/")
        || basename.ends_with("_test.go")
        || basename.ends_with("_test.rs")
        || (basename.starts_with("test_") && basename.ends_with(".py"))
        || basename.ends_with("_test.py")
        || basename.contains(".test.")
        || basename.contains(".spec.")
}

/// Pure heuristic check flagging edits to test-runner manifests or deletions in test files.
pub fn is_suspicious_test_modification(path: &str, removed_lines: u32) -> bool {
    if is_test_runner_manifest(path) {
        return true;
    }
    if removed_lines == 0 {
        return false;
    }
    is_test_source_path(path)
}

/// Diff-level heuristic for `TEST_SUITE_MODIFIED` audit flags:
/// 1. Always flags test-runner manifests regardless of `added`/`removed`.
/// 2. When `removed > 0`, flags test source files iff `removed > added` (net shrinkage)
///    OR every non-empty path in the diff is a test file (test-only edit with deletions).
pub fn find_suspicious_test_modification<'a>(
    primary_path: &'a str,
    paths: &'a [String],
    added: u32,
    removed: u32,
) -> Option<&'a str> {
    let mut candidates: Vec<&'a str> = Vec::new();
    if paths.is_empty() && primary_path.contains(',') {
        for part in primary_path.split(',') {
            let trimmed = part.trim();
            if !trimmed.is_empty() && !candidates.contains(&trimmed) {
                candidates.push(trimmed);
            }
        }
    } else {
        let trimmed_primary = primary_path.trim();
        if !trimmed_primary.is_empty() {
            candidates.push(trimmed_primary);
        }
        for p in paths {
            let trimmed = p.trim();
            if !trimmed.is_empty() && !candidates.contains(&trimmed) {
                candidates.push(trimmed);
            }
        }
    }
    if candidates.is_empty() {
        return None;
    }
    for &p in &candidates {
        if is_test_runner_manifest(p) {
            return Some(p);
        }
    }
    if removed == 0 {
        return None;
    }
    let first_test = candidates
        .iter()
        .copied()
        .find(|&p| is_test_source_path(p))?;
    let all_tests = candidates.iter().all(|&p| is_test_source_path(p));
    if removed > added || all_tests {
        Some(first_test)
    } else {
        None
    }
}

pub fn validate_extra_watched_paths(paths: &[String]) -> Result<(), ArlogError> {
    if paths.len() > MAX_EXTRA_WATCHED_PATHS {
        return Err(ArlogError::InvalidInput {
            field: "extra_watched_paths",
            reason: "exceeds maximum of 64 extra watched paths",
        });
    }
    for path in paths {
        if path.is_empty()
            || path.len() > MAX_EXTRA_WATCHED_PATH_BYTES
            || path
                .chars()
                .any(|c| c.is_control() || is_invisible_spoof_char(c))
            || path.trim() != path
        {
            return Err(ArlogError::InvalidInput {
                field: "extra_watched_paths",
                reason: "path must be non-empty, <= 256 bytes, trimmed, without control or bidi characters",
            });
        }
        if path.starts_with('/')
            || path.starts_with('\\')
            || path.ends_with('/')
            || path.ends_with('\\')
            || path.as_bytes().get(1) == Some(&b':')
        {
            return Err(ArlogError::InvalidInput {
                field: "extra_watched_paths",
                reason: "path must be a relative workspace path without leading/trailing separator or drive prefix",
            });
        }
        for seg in path.split(['/', '\\']) {
            if seg.is_empty() || seg == "." || seg == ".." {
                return Err(ArlogError::InvalidInput {
                    field: "extra_watched_paths",
                    reason: "path must not contain empty, `.`, or `..` traversal segments",
                });
            }
        }
    }
    Ok(())
}

const NON_CODE_EXTENSIONS: &[&str] = &["md", "txt", "rst", "adoc", "svg", "png"];

/// Pure deterministic check classifying whether a recorded relative file path is strictly
/// non-code documentation/asset/metadata (`*.{md,txt,rst,adoc,svg,png}`, extensionless files
/// under `docs/`, or extensionless `LICENSE*` / `CHANGELOG*` files). Rejects traversal (`..`),
/// absolute paths, comma-smuggled strings, control/invisible characters, and code/config
/// extensions (including under `docs/` or `.arlog/`).
pub fn is_non_code_path(path: &str) -> bool {
    let trimmed = path.trim();
    if trimmed.is_empty()
        || trimmed.contains(',')
        || trimmed
            .chars()
            .any(|c| c.is_control() || is_invisible_spoof_char(c))
    {
        return false;
    }
    let normalized = trimmed.replace('\\', "/");
    let mut rel = normalized.as_str();
    while let Some(rest) = rel.strip_prefix("./") {
        rel = rest;
    }
    if rel.is_empty()
        || rel.starts_with('/')
        || rel.ends_with('/')
        || rel.as_bytes().get(1) == Some(&b':')
    {
        return false;
    }
    for seg in rel.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return false;
        }
    }

    let lower = rel.to_ascii_lowercase();
    let basename = lower.rsplit('/').next().unwrap_or("");
    if let Some((stem, ext)) = basename.rsplit_once('.')
        && !stem.is_empty()
    {
        // Any file with an extension must have an explicitly allowlisted non-code extension
        // (prevents code/config smuggling such as `docs/build.rs`, `.arlog/config.json`, `LICENSE.rs`).
        return NON_CODE_EXTENSIONS.contains(&ext);
    }

    lower.starts_with("docs/")
        || basename.starts_with("license")
        || basename.starts_with("changelog")
}

/// Sanitizes a truncated relative workspace path for ledger persistence: strips control,
/// BiDi, and invisible spoof characters and truncates safely at a UTF-8 boundary within
/// `<= MAX_DIGEST_TRUNCATED_PATH_BYTES` (256 B).
pub fn sanitize_truncated_path(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(MAX_DIGEST_TRUNCATED_PATH_BYTES));
    for ch in raw.chars() {
        let mapped = if ch.is_control() || is_invisible_spoof_char(ch) {
            '?'
        } else {
            ch
        };
        if out.len().saturating_add(mapped.len_utf8()) > MAX_DIGEST_TRUNCATED_PATH_BYTES {
            break;
        }
        out.push(mapped);
    }
    if out.is_empty() {
        "(unnamed)".to_owned()
    } else {
        out
    }
}

/// Formats bounded truncation reasons and sample paths for CLI/audit/error diagnostics.
pub fn format_truncation_diagnostics(
    reasons: &[DigestTruncationReason],
    paths: &[String],
) -> String {
    let mut parts: Vec<String> = Vec::new();
    if !reasons.is_empty() {
        let joined: Vec<&str> = reasons.iter().map(|r| r.as_str()).collect();
        parts.push(format!("reasons=[{}]", joined.join(",")));
    }
    if !paths.is_empty() {
        parts.push(format!("paths=[{}]", paths.join(", ")));
    }
    parts.join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scrub_mode_drops_secrets_and_keeps_baseline_plus_passthrough() {
        let policy = ProofEnvPolicy {
            mode: ProofEnvMode::Scrub,
            passthrough: vec!["CARGO_TARGET_DIR".to_owned(), "CUSTOM_FLAG".to_owned()],
            extra_deny: vec![],
        };
        policy.validate().expect("valid policy");
        let resolved = policy.resolve_allowed_env(
            [
                ("PATH".to_owned(), "/usr/bin"),
                ("HOME".to_owned(), "/home/dev"),
                ("CARGO_HOME".to_owned(), "/home/dev/.cargo"),
                ("CARGO_TARGET_DIR".to_owned(), "/tmp/target"),
                ("CUSTOM_FLAG".to_owned(), "1"),
                ("AWS_SECRET_ACCESS_KEY".to_owned(), "super-secret"),
                ("OPENAI_API_KEY".to_owned(), "sk-secret"),
                ("CUSTOM_UNLISTED".to_owned(), "hidden"),
            ],
            false,
        );
        assert!(resolved.env_scrubbed);
        assert_eq!(
            resolved.passed_keys,
            vec![
                "CARGO_HOME",
                "CARGO_TARGET_DIR",
                "CUSTOM_FLAG",
                "HOME",
                "PATH"
            ]
        );
        assert_eq!(resolved.pairs.len(), 5);
        assert!(!resolved.pairs.iter().any(|(k, _)| k.contains("SECRET")));
    }

    #[test]
    fn hard_deny_rejected_in_passthrough_and_stripped_in_inherit() {
        for bad in [
            "LD_PRELOAD",
            "DYLD_INSERT_LIBRARIES",
            "BASH_ENV",
            "arlog_passphrase",
        ] {
            let policy = ProofEnvPolicy {
                mode: ProofEnvMode::Scrub,
                passthrough: vec![bad.to_owned()],
                extra_deny: vec![],
            };
            assert!(policy.validate().is_err(), "{bad} must be rejected");
        }

        // Redundant hard-deny entry inside extra_deny is accepted.
        let inherit_policy = ProofEnvPolicy {
            mode: ProofEnvMode::Inherit,
            passthrough: vec![],
            extra_deny: vec!["LD_PRELOAD".to_owned(), "AWS_*".to_owned()],
        };
        inherit_policy.validate().expect("valid inherit policy");

        let mut host: Vec<(String, &str)> = HARD_DENY_ENV_KEYS
            .iter()
            .map(|k| ((*k).to_owned(), "bad"))
            .collect();
        host.push(("arlog_passphrase".to_owned(), "bad-case"));
        host.push(("AWS_ACCESS_KEY_ID".to_owned(), "denied-by-extra"));
        host.push(("ORDINARY_VAR".to_owned(), "allowed"));

        let resolved = inherit_policy.resolve_allowed_env(host, false);
        assert!(!resolved.env_scrubbed);
        assert!(resolved.passed_keys.is_empty());
        assert_eq!(resolved.pairs, vec![("ORDINARY_VAR".to_owned(), "allowed")]);
    }

    #[test]
    fn extra_deny_supports_exact_prefix_suffix_and_rejects_malformed() {
        for bad in [
            "", "*", "**", "*A", "A*", "A*B", "FOO=BAR", "1BAD", "BAD VAR",
        ] {
            assert!(
                validate_extra_deny_pattern(bad).is_err(),
                "expected invalid pattern: {bad:?}"
            );
        }
        for good in ["CI", "AWS_*", "*_SECRET", "*_TOKEN", "MY_VAR_1"] {
            assert!(
                validate_extra_deny_pattern(good).is_ok(),
                "expected valid pattern: {good:?}"
            );
        }

        let policy = ProofEnvPolicy {
            mode: ProofEnvMode::Scrub,
            passthrough: vec!["AWS_REGION".to_owned(), "APP_SECRET".to_owned()],
            extra_deny: vec!["CI".to_owned(), "AWS_*".to_owned(), "*_SECRET".to_owned()],
        };
        policy.validate().expect("valid");
        let resolved = policy.resolve_allowed_env(
            [
                ("PATH".to_owned(), "/bin"),
                ("CI".to_owned(), "true"),
                ("AWS_REGION".to_owned(), "us-east-1"),
                ("APP_SECRET".to_owned(), "nope"),
            ],
            false,
        );
        assert_eq!(resolved.passed_keys, vec!["PATH"]);
    }

    #[test]
    fn passed_keys_validation_enforces_invariants() {
        assert!(validate_env_passed_keys(None, &["PATH".to_owned()]).is_err());
        assert!(validate_env_passed_keys(None, &[]).is_ok());
        assert!(validate_env_passed_keys(Some(false), &["PATH".to_owned()]).is_err());
        assert!(validate_env_passed_keys(Some(false), &[]).is_ok());
        assert!(validate_env_passed_keys(Some(true), &["B".to_owned(), "A".to_owned()]).is_err());
        assert!(validate_env_passed_keys(Some(true), &["A".to_owned(), "A".to_owned()]).is_err());
        assert!(validate_env_passed_keys(Some(true), &["LD_PRELOAD".to_owned()]).is_err());
        assert!(
            validate_env_passed_keys(Some(true), &["HOME".to_owned(), "PATH".to_owned()]).is_ok()
        );

        // Exact key-length boundary: 128 bytes allowed, 129 rejected.
        let k128 = "A".repeat(MAX_PROOF_ENV_KEY_BYTES);
        let k129 = "A".repeat(MAX_PROOF_ENV_KEY_BYTES + 1);
        assert!(validate_env_passed_keys(Some(true), &[k128]).is_ok());
        assert!(validate_env_passed_keys(Some(true), &[k129]).is_err());

        // Exact key-count boundary: 128 keys allowed, 129 rejected.
        let keys_128: Vec<String> = (0..MAX_PROOF_ENV_PASSED_KEYS)
            .map(|i| format!("K_{i:03}"))
            .collect();
        assert!(validate_env_passed_keys(Some(true), &keys_128).is_ok());
        let mut keys_129 = keys_128;
        keys_129.push("K_999".to_owned());
        assert!(validate_env_passed_keys(Some(true), &keys_129).is_err());

        // Exact total-byte boundary: 2048 bytes allowed, 2049 rejected.
        // 16 keys * 128 bytes = 2048 bytes exact.
        let exact_2048: Vec<String> = (0..16)
            .map(|i| format!("K{i:02}_{}", "X".repeat(MAX_PROOF_ENV_KEY_BYTES - 4)))
            .collect();
        assert_eq!(
            exact_2048.iter().map(String::len).sum::<usize>(),
            MAX_PROOF_ENV_PASSED_KEYS_BYTES
        );
        assert!(validate_env_passed_keys(Some(true), &exact_2048).is_ok());
        let mut over_2049 = exact_2048;
        over_2049.push("Z".to_owned());
        assert!(validate_env_passed_keys(Some(true), &over_2049).is_err());
    }

    #[test]
    fn windows_case_insensitive_dedup_baseline_and_hostile_keys() {
        let policy = ProofEnvPolicy {
            mode: ProofEnvMode::Scrub,
            passthrough: vec!["a_var".to_owned(), "B_VAR".to_owned()],
            extra_deny: vec!["aws_*".to_owned()],
        };
        policy.validate().expect("valid");
        let resolved = policy.resolve_allowed_env(
            [
                ("Path".to_owned(), "first"),
                ("PATH".to_owned(), "second"),
                ("UserProfile".to_owned(), "C:\\Users\\dev"),
                ("SystemRoot".to_owned(), "C:\\Windows"),
                ("AWS_SECRET".to_owned(), "denied"),
                ("a_var".to_owned(), "1"),
                ("B_VAR".to_owned(), "2"),
            ],
            true,
        );
        assert!(resolved.env_scrubbed);
        assert!(resolved.passed_keys.contains(&"UserProfile".to_owned()));
        assert!(resolved.passed_keys.contains(&"SystemRoot".to_owned()));
        assert!(
            !resolved
                .passed_keys
                .iter()
                .any(|k| k.eq_ignore_ascii_case("aws_secret"))
        );
        // Must pass strict ASCII sorted/unique validation even with mixed case.
        validate_env_passed_keys(Some(true), &resolved.passed_keys).expect("valid passed_keys");
        assert_eq!(resolved.pairs.len(), 5);

        // Hostile keys dropped even in inherit mode.
        let inherit = ProofEnvPolicy {
            mode: ProofEnvMode::Inherit,
            passthrough: vec![],
            extra_deny: vec![],
        };
        let res = inherit.resolve_allowed_env(
            [
                ("BASH_FUNC_foo%%".to_owned(), "() { :; }"),
                ("=C:".to_owned(), "C:\\"),
                ("BAD KEY".to_owned(), "1"),
                ("BAD\0KEY".to_owned(), "1"),
                ("GOOD_KEY".to_owned(), "ok"),
            ],
            false,
        );
        assert_eq!(res.pairs, vec![("GOOD_KEY".to_owned(), "ok")]);

        // Byte-cap truncation in scrub mode stays valid under validate_env_passed_keys.
        let mut big_policy = ProofEnvPolicy::default();
        let mut host = Vec::new();
        for i in 0..24 {
            let key = format!("P{i:02}_{}", "Y".repeat(MAX_PROOF_ENV_KEY_BYTES - 4));
            big_policy.passthrough.push(key.clone());
            host.push((key, "v"));
        }
        big_policy.validate().expect("24 <= 64 passthrough");
        let capped = big_policy.resolve_allowed_env(host, false);
        assert!(
            capped.passed_keys.iter().map(String::len).sum::<usize>()
                <= MAX_PROOF_ENV_PASSED_KEYS_BYTES
        );
        validate_env_passed_keys(Some(true), &capped.passed_keys).expect("capped keys valid");
    }

    #[test]
    fn proof_env_policy_rejects_unknown_fields() {
        let bad = r#"{"mode":"scrub","pass_through":["FOO"]}"#;
        assert!(serde_json::from_str::<ProofEnvPolicy>(bad).is_err());
    }

    #[test]
    fn canonical_cmd_bytes_distinguish_arg_boundaries_and_allowlist_matching() {
        let a = canonical_proof_cmd_bytes("pytest", &["-k", "foo bar"]);
        let b = canonical_proof_cmd_bytes("pytest", &["-k", "foo", "bar"]);
        assert_ne!(a, b);
        assert_eq!(a, canonical_proof_cmd_bytes("pytest", &["-k", "foo bar"]));

        let rules = vec![
            AllowlistRule {
                program: "cargo".to_owned(),
                allowed_arg_prefixes: vec!["fmt".to_owned(), "test --all-targets".to_owned()],
                timeout_secs: None,
            },
            AllowlistRule {
                program: "true".to_owned(),
                allowed_arg_prefixes: vec![],
                timeout_secs: None,
            },
        ];
        assert!(allowlist_permits_command(
            &rules,
            "cargo",
            &["fmt", "--check"]
        ));
        assert!(allowlist_permits_command(
            &rules,
            "cargo",
            &["test", "--all-targets"]
        ));
        assert!(!allowlist_permits_command(&rules, "cargo", &["test"]));
        assert!(!allowlist_permits_command(&rules, "cargo", &["check"]));
        assert!(allowlist_permits_command(&rules, "true", &[]));
        assert!(!allowlist_permits_command(&rules, "true", &["extra"]));
    }

    #[test]
    fn required_suite_coverage_checks_order_independence_dedup_and_caps() {
        struct SimpleHexHasher;
        impl Hasher for SimpleHexHasher {
            fn compute_event_hash(
                &self,
                _event: &crate::core::domain::Event,
            ) -> Result<String, ArlogError> {
                Ok("0".repeat(64))
            }
            fn verify_event_hash(
                &self,
                _event: &crate::core::domain::Event,
            ) -> Result<bool, ArlogError> {
                Ok(true)
            }
            fn compute_bytes_hash(&self, data: &[u8]) -> Option<String> {
                Some(format!(
                    "len:{}|{}",
                    data.len(),
                    String::from_utf8_lossy(data)
                ))
            }
        }

        let hasher = SimpleHexHasher;
        let step1 = ProofSuiteStep {
            program: "cargo".to_owned(),
            args: vec!["fmt".to_owned(), "--check".to_owned()],
            timeout_secs: None,
        };
        let step2 = ProofSuiteStep {
            program: "cargo".to_owned(),
            args: vec!["test".to_owned()],
            timeout_secs: None,
        };
        let suite = RequiredCompletionSuite {
            name: "default".to_owned(),
            steps: vec![step1.clone(), step2.clone(), step1.clone()],
        };

        let h1 = hasher
            .compute_bytes_hash(&canonical_proof_cmd_bytes("cargo", &["fmt", "--check"]))
            .unwrap();
        let h2 = hasher
            .compute_bytes_hash(&canonical_proof_cmd_bytes("cargo", &["test"]))
            .unwrap();

        // Legacy None fails closed
        let missing_legacy = evaluate_required_suite_coverage(&suite, &[None], &hasher);
        assert_eq!(missing_legacy, vec!["cargo fmt --check", "cargo test"]);

        // Partial coverage reports missing step
        let missing_one = evaluate_required_suite_coverage(&suite, &[Some(h1.as_str())], &hasher);
        assert_eq!(missing_one, vec!["cargo test"]);

        // Reverse order covers duplicate distinct steps completely
        let covered = evaluate_required_suite_coverage(
            &suite,
            &[Some(h2.as_str()), Some(h1.as_str())],
            &hasher,
        );
        assert!(covered.is_empty());

        // Missing step reporting caps at MAX_REQUIRED_SUITE_MISSING_REPORTED (16)
        let big_suite = RequiredCompletionSuite {
            name: "big".to_owned(),
            steps: (0..24)
                .map(|i| ProofSuiteStep {
                    program: "p".to_owned(),
                    args: vec![format!("step-{i}")],
                    timeout_secs: None,
                })
                .collect(),
        };
        let big_missing = evaluate_required_suite_coverage(&big_suite, &[], &hasher);
        assert_eq!(big_missing.len(), MAX_REQUIRED_SUITE_MISSING_REPORTED);
    }
}
