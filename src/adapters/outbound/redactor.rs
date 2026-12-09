use std::borrow::Cow;
use std::sync::LazyLock;

use regex::{NoExpand, Regex, RegexBuilder};
use zeroize::Zeroizing;

use crate::core::domain::{EventDetail, MAX_PATTERN_BYTES, MAX_REDACT_PATTERNS};
use crate::core::ports::Redactor;
use crate::error::ArlogError;

pub const MAX_CUSTOM_REGEX_SIZE_BYTES: usize = 1_048_576;
pub const MAX_CUSTOM_DFA_SIZE_BYTES: usize = 1_048_576;

const CUSTOM_REDACTED_MARKER: &str = "[REDACTED:CUSTOM]";

struct BuiltinRule {
    regex: Regex,
    replacement: &'static str,
    expand_captures: bool,
}

static BUILTIN_RULES: LazyLock<Vec<BuiltinRule>> = LazyLock::new(|| {
    let specs: &[(&str, &str, bool)] = &[
        (
            r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            "[REDACTED:PRIVATE_KEY]",
            false,
        ),
        (
            r"(?m)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?:\r?\n[A-Za-z0-9+/=]{4,}\r?$)*",
            "[REDACTED:PRIVATE_KEY]",
            false,
        ),
        (
            r"(?P<scheme>[a-zA-Z][a-zA-Z0-9+.-]*://)[^\s/@:]*:[^\s/@]+@",
            "${scheme}[REDACTED:CREDENTIAL]@",
            true,
        ),
        (
            r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}",
            "Bearer [REDACTED:BEARER_TOKEN]",
            false,
        ),
        (
            r"\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{16,}\b",
            "[REDACTED:API_KEY]",
            false,
        ),
        (
            r"\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{16,}\b",
            "[REDACTED:GITHUB_TOKEN]",
            false,
        ),
        (
            r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
            "[REDACTED:AWS_KEY]",
            false,
        ),
    ];

    specs
        .iter()
        .filter_map(|(pattern, replacement, expand_captures)| {
            Regex::new(pattern).ok().map(|regex| BuiltinRule {
                regex,
                replacement,
                expand_captures: *expand_captures,
            })
        })
        .collect()
});

#[derive(Debug)]
pub struct RegexRedactor {
    custom_rules: Vec<Regex>,
}

impl RegexRedactor {
    pub fn new(custom_patterns: &[String]) -> Result<Self, ArlogError> {
        if custom_patterns.len() > MAX_REDACT_PATTERNS {
            return Err(ArlogError::InvalidInput {
                field: "custom_redact_patterns",
                reason: "exceeds maximum of 64 custom redaction patterns",
            });
        }

        let mut custom_rules = Vec::with_capacity(custom_patterns.len());
        for pattern in custom_patterns {
            if pattern.is_empty() || pattern.len() > MAX_PATTERN_BYTES {
                return Err(ArlogError::InvalidInput {
                    field: "custom_redact_patterns",
                    reason: "pattern must be non-empty and <= 256 bytes",
                });
            }
            let compiled = RegexBuilder::new(pattern)
                .size_limit(MAX_CUSTOM_REGEX_SIZE_BYTES)
                .dfa_size_limit(MAX_CUSTOM_DFA_SIZE_BYTES)
                .build()
                .map_err(|_| ArlogError::InvalidInput {
                    field: "custom_redact_patterns",
                    reason: "invalid regex syntax or compiled size exceeds 1 MB limit",
                })?;
            if compiled.is_match("") || compiled.is_match(CUSTOM_REDACTED_MARKER) {
                return Err(ArlogError::InvalidInput {
                    field: "custom_redact_patterns",
                    reason: "pattern must not match empty string or redaction marker",
                });
            }
            custom_rules.push(compiled);
        }

        Ok(Self { custom_rules })
    }

    pub fn default_rules() -> Self {
        Self {
            custom_rules: Vec::new(),
        }
    }

    pub fn contains_match(&self, text: &str) -> bool {
        BUILTIN_RULES.iter().any(|rule| rule.regex.is_match(text))
            || self.custom_rules.iter().any(|regex| regex.is_match(text))
    }

    fn redact_field_in_place(&self, field: &mut String) {
        if !self.contains_match(field) {
            return;
        }
        let raw = Zeroizing::new(std::mem::take(field));
        *field = self.sanitize_text(raw);
    }

    fn redact_opt_field_in_place(&self, field: &mut Option<String>) {
        if let Some(value) = field {
            self.redact_field_in_place(value);
        }
    }
}

impl Default for RegexRedactor {
    fn default() -> Self {
        Self::default_rules()
    }
}

impl Redactor for RegexRedactor {
    fn sanitize_text(&self, raw: Zeroizing<String>) -> String {
        let mut current = raw;

        for rule in BUILTIN_RULES.iter() {
            let replaced = if rule.expand_captures {
                rule.regex.replace_all(&current, rule.replacement)
            } else {
                rule.regex.replace_all(&current, NoExpand(rule.replacement))
            };
            if let Cow::Owned(next) = replaced {
                current = Zeroizing::new(next);
            }
        }

        for regex in &self.custom_rules {
            if let Cow::Owned(next) = regex.replace_all(&current, NoExpand(CUSTOM_REDACTED_MARKER))
            {
                current = Zeroizing::new(next);
            }
        }

        current.as_str().to_owned()
    }

    fn sanitize_payload(&self, payload: &mut EventDetail) {
        match payload {
            EventDetail::Intent { goal, .. } => {
                self.redact_field_in_place(goal);
            }
            EventDetail::Rationale {
                decision, reason, ..
            } => {
                self.redact_field_in_place(decision);
                self.redact_field_in_place(reason);
            }
            EventDetail::ToolCall {
                target,
                cmd,
                summary,
                err,
                ..
            } => {
                self.redact_opt_field_in_place(target);
                self.redact_opt_field_in_place(cmd);
                self.redact_field_in_place(summary);
                self.redact_opt_field_in_place(err);
            }
            EventDetail::FileDiff {
                path,
                paths,
                summary,
                ..
            } => {
                self.redact_field_in_place(path);
                for entry in paths {
                    self.redact_field_in_place(entry);
                }
                self.redact_field_in_place(summary);
            }
            EventDetail::Proof {
                cmd,
                output_snippet,
                env_fingerprint,
                ..
            } => {
                self.redact_field_in_place(cmd);
                self.redact_field_in_place(output_snippet);
                if let Some(fp) = env_fingerprint {
                    self.redact_opt_field_in_place(&mut fp.toolchain);
                    fp.clamp_toolchain_to_bounds();
                }
            }
            EventDetail::StateUpdate {
                note,
                artifacts,
                spec_path,
                context_files,
                claim,
                ..
            } => {
                self.redact_opt_field_in_place(note);
                for artifact in artifacts {
                    self.redact_field_in_place(artifact);
                }
                self.redact_opt_field_in_place(spec_path);
                for cf in context_files {
                    self.redact_field_in_place(cf);
                }
                if let Some(crate::core::domain::TaskClaimAction::Reclaim { reason }) = claim {
                    self.redact_field_in_place(reason);
                }
            }
            EventDetail::HumanRequest {
                question, options, ..
            } => {
                self.redact_field_in_place(question);
                for opt in options {
                    self.redact_field_in_place(opt);
                }
            }
            EventDetail::HumanDecision {
                decision,
                rationale,
                ..
            } => {
                self.redact_field_in_place(decision);
                self.redact_field_in_place(rationale);
            }
            EventDetail::SecurityAudit {
                attempted_action,
                reason,
                ..
            } => {
                self.redact_field_in_place(attempted_action);
                self.redact_field_in_place(reason);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXPECTED_BUILTIN_RULE_COUNT: usize = 7;

    #[test]
    fn rt_med3_all_builtin_rules_compile() {
        assert_eq!(BUILTIN_RULES.len(), EXPECTED_BUILTIN_RULE_COUNT);
    }
}
