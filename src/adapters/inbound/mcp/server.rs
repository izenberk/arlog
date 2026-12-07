use std::io::{self, BufRead, Read, Write};
use std::path::PathBuf;

use serde::Deserialize;
use serde::de::IgnoredAny;
use serde_json::{Value, json};
use zeroize::{Zeroize, Zeroizing};

use crate::adapters::inbound::cli::workspace::WorkspaceRuntime;
use crate::adapters::inbound::cli::{EXIT_ERROR, EXIT_OK, EXIT_USAGE};
use crate::core::domain::{AgentRole, validate_branch_name};

use super::McpServerConfig;
use super::protocol::{
    InboundMessage, JsonRpcId, MCP_AUDITOR_INSTRUCTIONS, MCP_INITIALIZE_INSTRUCTIONS,
    MCP_READ_ONLY_INSTRUCTIONS, ZeroizingValue, derive_default_actor, error_response,
    negotiate_protocol_version, ok_response, parse_json_rpc_message, tool_err_response,
    tool_ok_response, validate_configured_actor, validate_configured_model_id,
};
use super::tools::{ToolDispatchOutcome, dispatch_tool_call, tool_definitions};
use super::{
    ERR_INTERNAL, ERR_INVALID_PARAMS, ERR_INVALID_REQUEST, ERR_METHOD_NOT_FOUND,
    ERR_NOT_INITIALIZED, INITIAL_FRAME_BUF_CAPACITY, MAX_MCP_FRAME_BYTES,
};

struct ConfiguredDefaults<'a> {
    actor: Option<&'a str>,
    model_id: Option<&'a str>,
    read_only: bool,
    role: Option<AgentRole>,
}

enum LifecycleState {
    Uninitialized,
    Initialized { default_actor: String },
}

#[derive(Debug, Deserialize)]
struct InitializeParams {
    #[serde(rename = "protocolVersion")]
    protocol_version: Option<String>,
    #[serde(rename = "clientInfo")]
    client_info: Option<ClientInfo>,
}

#[derive(Debug, Deserialize)]
struct ClientInfo {
    name: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ToolCallParams {
    name: String,
    #[allow(dead_code)]
    arguments: Option<IgnoredAny>,
    #[serde(rename = "_meta")]
    #[allow(dead_code)]
    meta: Option<IgnoredAny>,
}

enum FrameReadOutcome {
    Eof,
    EmptyLine,
    Frame,
    Oversized,
    IoError(io::Error),
}

enum WriteOutcome {
    Ok,
    BrokenPipe,
    IoError(io::Error),
}

pub fn run_server_with_config<R, WOut, WErr>(
    workspace_root: PathBuf,
    initial_branch: Option<&str>,
    config: McpServerConfig,
    mut stdin: R,
    stdout: &mut WOut,
    stderr: &mut WErr,
) -> u8
where
    R: BufRead,
    WOut: Write,
    WErr: Write,
{
    if config.read_only
        && (config.default_actor.is_some()
            || config.default_model_id.is_some()
            || config.role.is_some())
    {
        let _ = writeln!(
            stderr,
            "error: `--read-only` cannot be combined with `--default-actor`, `--model-id`, or `--role`"
        );
        return EXIT_USAGE;
    }

    let configured_actor = match config.default_actor.as_deref() {
        Some(raw) => match validate_configured_actor(raw, "default_actor") {
            Ok(valid) => Some(valid),
            Err(err) => {
                let _ = writeln!(stderr, "error: invalid MCP default actor: {err}");
                return EXIT_USAGE;
            }
        },
        None => None,
    };
    let configured_model_id = match config.default_model_id.as_deref() {
        Some(raw) => match validate_configured_model_id(raw, "model_id") {
            Ok(valid) => Some(valid),
            Err(err) => {
                let _ = writeln!(stderr, "error: invalid MCP model_id: {err}");
                return EXIT_USAGE;
            }
        },
        None => None,
    };

    let mut rt = match WorkspaceRuntime::open_with_tz_override(workspace_root, config.tz_override) {
        Ok(rt) => rt,
        Err(err) => {
            let _ = writeln!(
                stderr,
                "error: failed to open arlog workspace for MCP: {err}"
            );
            return EXIT_ERROR;
        }
    };

    let mut active_branch = match rt.resolve_branch(initial_branch) {
        Ok(branch) => {
            if let Err(err) = validate_branch_name(&branch) {
                let _ = writeln!(stderr, "error: invalid initial branch `{branch}`: {err}");
                return EXIT_ERROR;
            }
            branch
        }
        Err(err) => {
            let _ = writeln!(stderr, "error: failed to resolve active branch: {err}");
            return EXIT_ERROR;
        }
    };

    let mut lifecycle = LifecycleState::Uninitialized;
    let mut line_buf = Zeroizing::new(Vec::with_capacity(INITIAL_FRAME_BUF_CAPACITY));

    loop {
        line_buf.as_mut_slice().zeroize();
        line_buf.clear();

        match read_bounded_frame(&mut stdin, &mut line_buf) {
            FrameReadOutcome::Eof => return EXIT_OK,
            FrameReadOutcome::EmptyLine => continue,
            FrameReadOutcome::Oversized => {
                let _ = writeln!(
                    stderr,
                    "error: inbound MCP JSON-RPC frame exceeded maximum size of {MAX_MCP_FRAME_BYTES} bytes"
                );
                let resp = error_response(
                    None,
                    ERR_INVALID_REQUEST,
                    "inbound JSON-RPC frame exceeds 262144 byte limit",
                );
                let _ = write_ndjson_frame(stdout, &resp);
                line_buf.as_mut_slice().zeroize();
                line_buf.clear();
                return EXIT_ERROR;
            }
            FrameReadOutcome::IoError(err) => {
                let _ = writeln!(stderr, "error: failed reading MCP stdin: {err}");
                return EXIT_ERROR;
            }
            FrameReadOutcome::Frame => {}
        }

        let response = match std::str::from_utf8(&line_buf) {
            Ok(raw_str) => match parse_json_rpc_message(raw_str) {
                Ok(msg) => handle_message(
                    msg,
                    &mut lifecycle,
                    ConfiguredDefaults {
                        actor: configured_actor.as_deref(),
                        model_id: configured_model_id.as_deref(),
                        read_only: config.read_only,
                        role: config.role,
                    },
                    &mut active_branch,
                    &mut rt,
                ),
                Err(proto_err) => Some(error_response(
                    proto_err.id,
                    proto_err.code,
                    &proto_err.message,
                )),
            },
            Err(utf8_err) => Some(error_response(
                None,
                super::ERR_PARSE,
                &format!("invalid UTF-8 in JSON-RPC frame: {utf8_err}"),
            )),
        };

        // Wipe raw inbound line bytes immediately after parsing/handling.
        line_buf.as_mut_slice().zeroize();
        line_buf.clear();

        if let Some(resp_val) = response {
            match write_ndjson_frame(stdout, &resp_val) {
                WriteOutcome::Ok => {}
                WriteOutcome::BrokenPipe => return EXIT_OK,
                WriteOutcome::IoError(err) => {
                    let _ = writeln!(stderr, "error: failed writing MCP stdout: {err}");
                    return EXIT_ERROR;
                }
            }
        }
    }
}

fn read_bounded_frame<R: BufRead>(stdin: &mut R, buf: &mut Vec<u8>) -> FrameReadOutcome {
    let cap_plus_one = (MAX_MCP_FRAME_BYTES as u64).saturating_add(1);
    let read_res = stdin.by_ref().take(cap_plus_one).read_until(b'\n', buf);
    let bytes_read = match read_res {
        Ok(n) => n,
        Err(err) => return FrameReadOutcome::IoError(err),
    };

    if bytes_read == 0 {
        return FrameReadOutcome::Eof;
    }

    if buf.len() > MAX_MCP_FRAME_BYTES
        || (buf.len() == MAX_MCP_FRAME_BYTES && buf.last() != Some(&b'\n'))
    {
        return FrameReadOutcome::Oversized;
    }

    // Trim trailing LF and optional CRLF.
    if buf.last() == Some(&b'\n') {
        buf.pop();
    }
    if buf.last() == Some(&b'\r') {
        buf.pop();
    }

    if buf.iter().all(|b| b.is_ascii_whitespace()) {
        return FrameReadOutcome::EmptyLine;
    }

    FrameReadOutcome::Frame
}

fn handle_message(
    msg: InboundMessage,
    lifecycle: &mut LifecycleState,
    defaults: ConfiguredDefaults<'_>,
    active_branch: &mut String,
    rt: &mut WorkspaceRuntime,
) -> Option<Value> {
    match msg {
        InboundMessage::Notification { method, params } => {
            drop(params);
            let _ = method;
            // Notifications (including `notifications/initialized` and unknown notifications)
            // never emit a JSON-RPC response and never execute side-effecting tool calls.
            None
        }
        InboundMessage::Request { id, method, params } => Some(handle_request(
            id,
            &method,
            params,
            lifecycle,
            defaults,
            active_branch,
            rt,
        )),
    }
}

fn handle_request(
    id: JsonRpcId,
    method: &str,
    params: Option<ZeroizingValue>,
    lifecycle: &mut LifecycleState,
    defaults: ConfiguredDefaults<'_>,
    active_branch: &mut String,
    rt: &mut WorkspaceRuntime,
) -> Value {
    match method {
        "initialize" => handle_initialize(
            id,
            params,
            defaults.actor,
            defaults.read_only,
            defaults.role,
            lifecycle,
        ),
        "ping" => {
            drop(params);
            ok_response(id, json!({}))
        }
        "tools/list" => {
            drop(params);
            match lifecycle {
                LifecycleState::Uninitialized => error_response(
                    Some(id),
                    ERR_NOT_INITIALIZED,
                    "server not initialized; call `initialize` first",
                ),
                LifecycleState::Initialized { .. } => {
                    ok_response(id, tool_definitions(defaults.read_only, defaults.role))
                }
            }
        }
        "tools/call" => {
            let default_actor = match lifecycle {
                LifecycleState::Uninitialized => {
                    drop(params);
                    return error_response(
                        Some(id),
                        ERR_NOT_INITIALIZED,
                        "server not initialized; call `initialize` first",
                    );
                }
                LifecycleState::Initialized { default_actor } => default_actor.clone(),
            };
            handle_tools_call(
                id,
                params,
                &default_actor,
                defaults.actor,
                defaults.model_id,
                defaults.read_only,
                defaults.role,
                active_branch,
                rt,
            )
        }
        _ => {
            drop(params);
            error_response(
                Some(id),
                ERR_METHOD_NOT_FOUND,
                &format!("method not found: `{method}`"),
            )
        }
    }
}

fn handle_initialize(
    id: JsonRpcId,
    params: Option<ZeroizingValue>,
    configured_actor: Option<&str>,
    read_only: bool,
    role: Option<AgentRole>,
    lifecycle: &mut LifecycleState,
) -> Value {
    let parsed_params: Option<InitializeParams> = match params {
        None => None,
        Some(val) => {
            if !val.as_value().is_object() {
                return error_response(
                    Some(id),
                    ERR_INVALID_PARAMS,
                    "`initialize` params must be a JSON object",
                );
            }
            match InitializeParams::deserialize(val.as_value()) {
                Ok(p) => Some(p),
                Err(err) => {
                    return error_response(
                        Some(id),
                        ERR_INVALID_PARAMS,
                        &format!("invalid `initialize` params: {err}"),
                    );
                }
            }
        }
    };

    let requested_version = parsed_params
        .as_ref()
        .and_then(|p| p.protocol_version.as_deref());
    let negotiated_version = negotiate_protocol_version(requested_version);

    let default_actor = match configured_actor {
        Some(configured) => configured.to_owned(),
        None => {
            let client_name = parsed_params
                .as_ref()
                .and_then(|p| p.client_info.as_ref())
                .and_then(|ci| ci.name.as_deref());
            derive_default_actor(client_name)
        }
    };

    *lifecycle = LifecycleState::Initialized { default_actor };

    ok_response(
        id,
        json!({
            "protocolVersion": negotiated_version,
            "capabilities": {
                "tools": {}
            },
            "serverInfo": {
                "name": "arlog",
                "version": env!("CARGO_PKG_VERSION")
            },
            "instructions": if read_only {
                MCP_READ_ONLY_INSTRUCTIONS
            } else if role == Some(AgentRole::Auditor) {
                MCP_AUDITOR_INSTRUCTIONS
            } else {
                MCP_INITIALIZE_INSTRUCTIONS
            }
        }),
    )
}

#[allow(clippy::too_many_arguments)]
fn handle_tools_call(
    id: JsonRpcId,
    params: Option<ZeroizingValue>,
    default_actor: &str,
    pinned_actor: Option<&str>,
    default_model_id: Option<&str>,
    read_only: bool,
    role: Option<AgentRole>,
    active_branch: &mut String,
    rt: &mut WorkspaceRuntime,
) -> Value {
    let Some(params_val) = params else {
        return error_response(
            Some(id),
            ERR_INVALID_PARAMS,
            "`tools/call` requires params with `name`",
        );
    };
    if !params_val.as_value().is_object() {
        return error_response(
            Some(id),
            ERR_INVALID_PARAMS,
            "`tools/call` params must be a JSON object",
        );
    }

    let call_params = match ToolCallParams::deserialize(params_val.as_value()) {
        Ok(p) => p,
        Err(err) => {
            return error_response(
                Some(id),
                ERR_INVALID_PARAMS,
                &format!("invalid `tools/call` params: {err}"),
            );
        }
    };

    let raw_arguments = match params_val.as_value().get("arguments") {
        None | Some(Value::Null) => None,
        Some(arg_val) => Some(arg_val),
    };

    // Reload `.arlog/config.json` on change before executing any tool call; fail closed.
    if let Err(err) = rt.reload_config_if_changed() {
        return tool_err_response(id, &err);
    }

    match dispatch_tool_call(
        &call_params.name,
        raw_arguments,
        default_actor,
        pinned_actor,
        default_model_id,
        read_only,
        role,
        active_branch,
        rt,
    ) {
        ToolDispatchOutcome::Ok(text) => tool_ok_response(id, text),
        ToolDispatchOutcome::ToolError(err) => tool_err_response(id, &err),
        ToolDispatchOutcome::ProtocolError(proto_err) => {
            error_response(Some(id), proto_err.code, &proto_err.message)
        }
    }
}

fn write_ndjson_frame<W: Write>(stdout: &mut W, value: &Value) -> WriteOutcome {
    let bytes = match serde_json::to_vec(value) {
        Ok(b) if !b.contains(&b'\n') && !b.contains(&b'\r') => b,
        _ => {
            let fallback = error_response(
                None,
                ERR_INTERNAL,
                "failed to encode single-line JSON-RPC response frame",
            );
            match serde_json::to_vec(&fallback) {
                Ok(b) => b,
                Err(_) => return WriteOutcome::IoError(io::Error::other("fallback encode failed")),
            }
        }
    };

    let mut frame = Vec::with_capacity(bytes.len().saturating_add(1));
    frame.extend_from_slice(&bytes);
    frame.push(b'\n');

    match stdout.write_all(&frame).and_then(|()| stdout.flush()) {
        Ok(()) => WriteOutcome::Ok,
        Err(err) if err.kind() == io::ErrorKind::BrokenPipe => WriteOutcome::BrokenPipe,
        Err(err) => WriteOutcome::IoError(err),
    }
}
