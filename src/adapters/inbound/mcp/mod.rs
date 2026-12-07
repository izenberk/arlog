pub mod protocol;
pub mod server;
pub mod tools;

use std::io::{BufRead, Write};
use std::path::PathBuf;

use crate::core::domain::AgentRole;

pub const MAX_MCP_FRAME_BYTES: usize = 262_144;
pub const INITIAL_FRAME_BUF_CAPACITY: usize = 8_192;
pub const DEFAULT_MCP_ACTOR: &str = "agent-mcp";
pub const DEFAULT_MCP_HANDOFF_TAIL: usize = 10;
pub const DEFAULT_MCP_RECENT_LIMIT: usize = 20;
pub const MAX_PROOF_ARGS: usize = 64;
pub const SUPPORTED_PROTOCOL_VERSIONS: &[&str] = &["2025-03-26", "2024-11-05"];
pub const DEFAULT_PROTOCOL_VERSION: &str = "2024-11-05";

// Standard JSON-RPC 2.0 & MCP lifecycle error codes
pub const ERR_PARSE: i32 = -32700;
pub const ERR_INVALID_REQUEST: i32 = -32600;
pub const ERR_METHOD_NOT_FOUND: i32 = -32601;
pub const ERR_INVALID_PARAMS: i32 = -32602;
pub const ERR_INTERNAL: i32 = -32603;
pub const ERR_NOT_INITIALIZED: i32 = -32002;

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct McpServerConfig {
    pub tz_override: Option<i32>,
    pub default_actor: Option<String>,
    pub default_model_id: Option<String>,
    pub read_only: bool,
    pub role: Option<AgentRole>,
}

pub fn serve_mcp<R, WOut, WErr>(
    workspace_root: PathBuf,
    initial_branch: Option<&str>,
    stdin: R,
    stdout: &mut WOut,
    stderr: &mut WErr,
) -> u8
where
    R: BufRead,
    WOut: Write,
    WErr: Write,
{
    serve_mcp_with_config(
        workspace_root,
        initial_branch,
        McpServerConfig::default(),
        stdin,
        stdout,
        stderr,
    )
}

pub fn serve_mcp_with_tz<R, WOut, WErr>(
    workspace_root: PathBuf,
    initial_branch: Option<&str>,
    tz_override: Option<i32>,
    stdin: R,
    stdout: &mut WOut,
    stderr: &mut WErr,
) -> u8
where
    R: BufRead,
    WOut: Write,
    WErr: Write,
{
    serve_mcp_with_config(
        workspace_root,
        initial_branch,
        McpServerConfig {
            tz_override,
            default_actor: None,
            default_model_id: None,
            read_only: false,
            role: None,
        },
        stdin,
        stdout,
        stderr,
    )
}

pub fn serve_mcp_with_config<R, WOut, WErr>(
    workspace_root: PathBuf,
    initial_branch: Option<&str>,
    config: McpServerConfig,
    stdin: R,
    stdout: &mut WOut,
    stderr: &mut WErr,
) -> u8
where
    R: BufRead,
    WOut: Write,
    WErr: Write,
{
    server::run_server_with_config(
        workspace_root,
        initial_branch,
        config,
        stdin,
        stdout,
        stderr,
    )
}
