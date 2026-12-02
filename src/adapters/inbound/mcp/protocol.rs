use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use zeroize::Zeroize;

use crate::core::domain::{MAX_ID_BYTES, VERIFIER_ACTOR, validate_identifier};
use crate::error::ArlogError;

use super::{
    DEFAULT_MCP_ACTOR, DEFAULT_PROTOCOL_VERSION, ERR_INVALID_REQUEST, ERR_PARSE,
    SUPPORTED_PROTOCOL_VERSIONS,
};

const MAX_TOOL_ERROR_MSG_BYTES: usize = 1_024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum JsonRpcId {
    Number(i64),
    String(String),
}

/// Wrapper around `serde_json::Value` that recursively wipes all string buffers
/// in memory when dropped so inbound secrets never linger on the heap.
#[derive(Debug)]
pub struct ZeroizingValue(pub Value);

impl ZeroizingValue {
    pub fn as_value(&self) -> &Value {
        &self.0
    }
}

impl Drop for ZeroizingValue {
    fn drop(&mut self) {
        zeroize_json_value(&mut self.0);
    }
}

pub fn zeroize_json_value(val: &mut Value) {
    match val {
        Value::String(s) => s.zeroize(),
        Value::Array(items) => {
            for item in items {
                zeroize_json_value(item);
            }
        }
        Value::Object(map) => {
            for (_k, v) in map.iter_mut() {
                zeroize_json_value(v);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

#[derive(Debug)]
pub enum InboundMessage {
    Request {
        id: JsonRpcId,
        method: String,
        params: Option<ZeroizingValue>,
    },
    Notification {
        method: String,
        params: Option<ZeroizingValue>,
    },
}

#[derive(Debug)]
pub struct ProtocolError {
    pub id: Option<JsonRpcId>,
    pub code: i32,
    pub message: String,
}

impl ProtocolError {
    pub fn new(id: Option<JsonRpcId>, code: i32, message: impl Into<String>) -> Self {
        Self {
            id,
            code,
            message: message.into(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum McpToolErrorCode {
    AlreadyInitialized,
    NotInitialized,
    InvalidInput,
    PayloadLimitExceeded,
    UnsupportedSchemaVersion,
    BranchNotFound,
    BranchAlreadyExists,
    BranchHalted,
    EventNotFound,
    MissingVerificationProof,
    InvalidCompletionEvidence,
    TaskBlockedByHumanGate,
    UnauthorizedAuthority,
    VerifierImpersonation,
    AllowlistDenied,
    ProofTimeout,
    ProofExecutionFailed,
    RateLimitExceeded,
    LockTimeout,
    CorruptLedger,
    HashChainMismatch,
    Serialization,
    Io,
}

impl McpToolErrorCode {
    pub fn from_arlog_error(err: &ArlogError) -> Self {
        match err {
            ArlogError::AlreadyInitialized => Self::AlreadyInitialized,
            ArlogError::NotInitialized => Self::NotInitialized,
            ArlogError::InvalidInput { .. } => Self::InvalidInput,
            ArlogError::PayloadLimitExceeded { .. } => Self::PayloadLimitExceeded,
            ArlogError::UnsupportedSchemaVersion { .. } => Self::UnsupportedSchemaVersion,
            ArlogError::BranchNotFound { .. } => Self::BranchNotFound,
            ArlogError::BranchAlreadyExists { .. } => Self::BranchAlreadyExists,
            ArlogError::BranchHalted { .. } => Self::BranchHalted,
            ArlogError::EventNotFound { .. } => Self::EventNotFound,
            ArlogError::MissingVerificationProof { .. } => Self::MissingVerificationProof,
            ArlogError::InvalidCompletionEvidence { .. } => Self::InvalidCompletionEvidence,
            ArlogError::TaskBlockedByHumanGate { .. } => Self::TaskBlockedByHumanGate,
            ArlogError::UnauthorizedAuthority { .. } => Self::UnauthorizedAuthority,
            ArlogError::VerifierImpersonation { .. } => Self::VerifierImpersonation,
            ArlogError::AllowlistDenied { .. } => Self::AllowlistDenied,
            ArlogError::ProofTimeout { .. } => Self::ProofTimeout,
            ArlogError::ProofExecutionFailed { .. } => Self::ProofExecutionFailed,
            ArlogError::RateLimitExceeded { .. } => Self::RateLimitExceeded,
            ArlogError::LockTimeout { .. } => Self::LockTimeout,
            ArlogError::CorruptLedger { .. } => Self::CorruptLedger,
            ArlogError::HashChainMismatch { .. } => Self::HashChainMismatch,
            ArlogError::Serialization { .. } => Self::Serialization,
            ArlogError::Io { .. } => Self::Io,
        }
    }
}

/// Parses a single NDJSON frame into a typed JSON-RPC 2.0 Request or Notification.
/// Rejects malformed JSON, non-object top-level values (including batch arrays),
/// invalid `jsonrpc` versions, invalid `id` types (including `null`, bool, float),
/// and missing or non-string `method` fields.
pub fn parse_json_rpc_message(raw_line: &str) -> Result<InboundMessage, ProtocolError> {
    let parsed: Value = serde_json::from_str(raw_line)
        .map_err(|err| ProtocolError::new(None, ERR_PARSE, format!("malformed JSON: {err}")))?;
    let mut guarded = ZeroizingValue(parsed);

    let obj = match &mut guarded.0 {
        Value::Object(map) => map,
        Value::Array(_) => {
            return Err(ProtocolError::new(
                None,
                ERR_INVALID_REQUEST,
                "JSON-RPC batch arrays are not supported in arlog v1.0",
            ));
        }
        _ => {
            return Err(ProtocolError::new(
                None,
                ERR_INVALID_REQUEST,
                "JSON-RPC message must be a JSON object",
            ));
        }
    };

    let id = parse_optional_id(obj)?;

    match obj.get("jsonrpc").and_then(Value::as_str) {
        Some("2.0") => {}
        _ => {
            return Err(ProtocolError::new(
                id,
                ERR_INVALID_REQUEST,
                "`jsonrpc` must be \"2.0\"",
            ));
        }
    }

    let method = match obj.remove("method") {
        Some(Value::String(m)) if !m.is_empty() => m,
        _ => {
            return Err(ProtocolError::new(
                id,
                ERR_INVALID_REQUEST,
                "`method` must be a non-empty string",
            ));
        }
    };

    let params = match obj.remove("params") {
        None | Some(Value::Null) => None,
        Some(val) => Some(ZeroizingValue(val)),
    };

    match id {
        Some(req_id) => Ok(InboundMessage::Request {
            id: req_id,
            method,
            params,
        }),
        None => Ok(InboundMessage::Notification { method, params }),
    }
}

fn parse_optional_id(obj: &mut Map<String, Value>) -> Result<Option<JsonRpcId>, ProtocolError> {
    let Some(raw_id) = obj.remove("id") else {
        return Ok(None);
    };
    match raw_id {
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Ok(Some(JsonRpcId::Number(i)))
            } else {
                Err(ProtocolError::new(
                    None,
                    ERR_INVALID_REQUEST,
                    "`id` number must be a signed 64-bit integer",
                ))
            }
        }
        Value::String(s) => Ok(Some(JsonRpcId::String(s))),
        other => {
            let mut tmp = other;
            zeroize_json_value(&mut tmp);
            Err(ProtocolError::new(
                None,
                ERR_INVALID_REQUEST,
                "`id` must be an integer or string when present",
            ))
        }
    }
}

pub fn negotiate_protocol_version(requested: Option<&str>) -> &'static str {
    if let Some(req) = requested {
        for &supported in SUPPORTED_PROTOCOL_VERSIONS {
            if supported == req {
                return supported;
            }
        }
    }
    DEFAULT_PROTOCOL_VERSION
}

/// Derives a safe default actor identifier from `initialize.params.clientInfo.name`.
/// Falls back to `DEFAULT_MCP_ACTOR` if empty, invalid, or equal to `arlog-verifier`.
pub fn derive_default_actor(client_name: Option<&str>) -> String {
    let Some(raw) = client_name else {
        return DEFAULT_MCP_ACTOR.to_owned();
    };

    let mut cleaned = String::with_capacity(raw.len().min(MAX_ID_BYTES));
    for ch in raw.chars() {
        if ch.is_control() {
            continue;
        }
        let next_len = cleaned.len().saturating_add(ch.len_utf8());
        if next_len > MAX_ID_BYTES {
            break;
        }
        cleaned.push(ch);
    }

    let trimmed = cleaned.trim();
    if trimmed.is_empty()
        || trimmed == VERIFIER_ACTOR
        || validate_identifier("actor", trimmed).is_err()
    {
        return DEFAULT_MCP_ACTOR.to_owned();
    }

    trimmed.to_owned()
}

pub fn ok_response(id: JsonRpcId, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
}

pub fn error_response(id: Option<JsonRpcId>, code: i32, message: &str) -> Value {
    let id_val = match id {
        Some(req_id) => serde_json::to_value(req_id).unwrap_or(Value::Null),
        None => Value::Null,
    };
    json!({
        "jsonrpc": "2.0",
        "id": id_val,
        "error": {
            "code": code,
            "message": sanitize_single_line(message, MAX_TOOL_ERROR_MSG_BYTES),
        },
    })
}

pub fn tool_ok_response(id: JsonRpcId, text: String) -> Value {
    ok_response(
        id,
        json!({
            "content": [
                {
                    "type": "text",
                    "text": text,
                }
            ],
            "isError": false,
        }),
    )
}

pub fn tool_err_response(id: JsonRpcId, err: &ArlogError) -> Value {
    let code = McpToolErrorCode::from_arlog_error(err);
    let clean_msg = sanitize_single_line(&err.to_string(), MAX_TOOL_ERROR_MSG_BYTES);
    let payload = json!({
        "code": code,
        "message": clean_msg,
    });
    let text = serde_json::to_string(&payload).unwrap_or_else(|_| {
        "{\"code\":\"SERIALIZATION\",\"message\":\"failed to serialize tool error\"}".to_owned()
    });
    ok_response(
        id,
        json!({
            "content": [
                {
                    "type": "text",
                    "text": text,
                }
            ],
            "isError": true,
        }),
    )
}

fn sanitize_single_line(raw: &str, max_bytes: usize) -> String {
    let mut out = String::with_capacity(raw.len().min(max_bytes));
    for ch in raw.chars() {
        let mapped = if ch == '\n' || ch == '\r' || ch == '\t' {
            ' '
        } else if ch.is_control() {
            continue;
        } else {
            ch
        };
        if out.len().saturating_add(mapped.len_utf8()) > max_bytes {
            break;
        }
        out.push(mapped);
    }
    out
}

#[cfg(test)]
mod tests {
    use serde::Deserialize;
    use serde_json::json;

    use super::{ZeroizingValue, derive_default_actor, zeroize_json_value};

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct StrictDummy {
        #[allow(dead_code)]
        allowed: String,
    }

    #[test]
    fn rt_high1_zeroizing_value_wipes_secrets_and_actor_sanitization() {
        let mut guarded = ZeroizingValue(json!({
            "allowed": "ok",
            "secret": "ghp_super_secret_token_1234567890",
            "nested": ["-----BEGIN PRIVATE KEY-----"]
        }));

        // Deserializing by borrow fails on unknown field while keeping ZeroizingValue intact
        let err = StrictDummy::deserialize(guarded.as_value()).unwrap_err();
        assert!(err.to_string().contains("unknown field"));

        // Explicitly invoke zeroize_json_value (same path as Drop) and verify all strings are wiped
        zeroize_json_value(&mut guarded.0);
        assert_eq!(guarded.0["allowed"].as_str(), Some(""));
        assert_eq!(guarded.0["secret"].as_str(), Some(""));
        assert_eq!(guarded.0["nested"][0].as_str(), Some(""));

        // Actor derivation rejects verifier impersonation even with control-char obfuscation
        assert_eq!(derive_default_actor(Some("arlog-verifier")), "agent-mcp");
        assert_eq!(
            derive_default_actor(Some("arlog-\x00verifier")),
            "agent-mcp"
        );
        assert_eq!(
            derive_default_actor(Some("  arlog-verifier  ")),
            "agent-mcp"
        );
        assert_eq!(derive_default_actor(Some("   ")), "agent-mcp");
        assert_eq!(derive_default_actor(Some("cursor")), "cursor");
    }
}
