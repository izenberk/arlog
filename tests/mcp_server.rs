use std::collections::HashSet;
use std::fs;
use std::io::{self, BufRead, BufReader, Cursor, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;

use serde_json::{Value, json};
use tempfile::TempDir;

use arlog::adapters::inbound::cli::workspace::WorkspaceRuntime;
use arlog::adapters::inbound::cli::{EXIT_ERROR, EXIT_OK, run_cli, run_cli_with_stdin};
use arlog::adapters::inbound::mcp::{
    ERR_INVALID_PARAMS, ERR_INVALID_REQUEST, ERR_METHOD_NOT_FOUND, ERR_NOT_INITIALIZED, ERR_PARSE,
    MAX_MCP_FRAME_BYTES, serve_mcp,
};
use arlog::adapters::outbound::projector::MAX_HANDOFF_BYTES;
use arlog::core::domain::{AllowlistRule, AuthorityTier, Event, SessionState};
use arlog::core::ports::{LedgerStore, QueryPort};

fn init_workspace(dir: &Path) {
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run_cli(["arlog", "init", "--no-mcp-json"], dir, &mut out, &mut err);
    assert_eq!(
        code,
        EXIT_OK,
        "init stderr: {}",
        String::from_utf8_lossy(&err)
    );
}

fn run_mcp_session(dir: &Path, branch: Option<&str>, frames: &[Value]) -> (u8, Vec<Value>, String) {
    let mut input = String::new();
    for f in frames {
        input.push_str(&serde_json::to_string(f).unwrap());
        input.push('\n');
    }
    run_mcp_raw(dir, branch, input.as_bytes())
}

fn run_mcp_raw(dir: &Path, branch: Option<&str>, raw_stdin: &[u8]) -> (u8, Vec<Value>, String) {
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = serve_mcp(
        dir.to_path_buf(),
        branch,
        Cursor::new(raw_stdin),
        &mut stdout,
        &mut stderr,
    );

    let stdout_str = String::from_utf8(stdout).expect("stdout must be valid UTF-8");
    let mut responses = Vec::new();
    for line in stdout_str.lines() {
        let parsed: Value = serde_json::from_str(line)
            .unwrap_or_else(|e| panic!("non-JSON-RPC line on stdout `{line}`: {e}"));
        assert_eq!(parsed["jsonrpc"], "2.0");
        responses.push(parsed);
    }
    let stderr_str = String::from_utf8(stderr).expect("stderr must be valid UTF-8");
    (code, responses, stderr_str)
}

fn init_frame(id: i64, protocol_version: &str, client_name: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "initialize",
        "params": {
            "protocolVersion": protocol_version,
            "clientInfo": { "name": client_name, "version": "1.0" }
        }
    })
}

fn initialized_notif() -> Value {
    json!({
        "jsonrpc": "2.0",
        "method": "notifications/initialized"
    })
}

fn tool_call_frame(id: i64, name: &str, arguments: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "tools/call",
        "params": {
            "name": name,
            "arguments": arguments
        }
    })
}

fn parse_tool_json(resp: &Value) -> Value {
    assert_eq!(
        resp["result"]["isError"], false,
        "unexpected tool error: {resp}"
    );
    let text = resp["result"]["content"][0]["text"]
        .as_str()
        .expect("tool content text must be string");
    serde_json::from_str(text).expect("tool text must be valid JSON")
}

fn parse_tool_err(resp: &Value) -> (String, String) {
    assert_eq!(
        resp["result"]["isError"], true,
        "expected tool error: {resp}"
    );
    let text = resp["result"]["content"][0]["text"]
        .as_str()
        .expect("tool error content text must be string");
    let val: Value = serde_json::from_str(text).expect("tool error text must be JSON");
    (
        val["code"].as_str().unwrap().to_owned(),
        val["message"].as_str().unwrap().to_owned(),
    )
}

/// O1: Handshake, lifecycle enforcement, version negotiation, notifications, ping, tools/list.
#[test]
fn o1_handshake_lifecycle_and_protocol_hygiene() {
    let dir = TempDir::new().unwrap();
    init_workspace(dir.path());

    let frames = vec![
        // Pre-init tools/list must fail with ERR_NOT_INITIALIZED
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
        // Pre-init tools/call must fail with ERR_NOT_INITIALIZED
        tool_call_frame(2, "arlog_verify_chain", json!({})),
        // ping works before init
        json!({"jsonrpc": "2.0", "id": 3, "method": "ping"}),
        // initialize with 2025-03-26 echoes 2025-03-26
        init_frame(4, "2025-03-26", "cursor-agent"),
        // notification emits ZERO responses
        initialized_notif(),
        // unknown notification emits ZERO responses
        json!({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 1}}),
        // tools/list succeeds after initialize
        json!({"jsonrpc": "2.0", "id": 5, "method": "tools/list"}),
        // unknown method returns ERR_METHOD_NOT_FOUND
        json!({"jsonrpc": "2.0", "id": 6, "method": "resources/list"}),
        // re-init with unknown version falls back to 2024-11-05
        init_frame(7, "2099-01-01", "future-client"),
    ];

    let (code, resps, stderr) = run_mcp_session(dir.path(), None, &frames);
    assert_eq!(code, EXIT_OK, "stderr: {stderr}");
    assert!(stderr.is_empty());
    // 7 requests -> 7 responses (2 notifications produce zero responses)
    assert_eq!(resps.len(), 7);

    assert_eq!(resps[0]["id"], 1);
    assert_eq!(resps[0]["error"]["code"], ERR_NOT_INITIALIZED);

    assert_eq!(resps[1]["id"], 2);
    assert_eq!(resps[1]["error"]["code"], ERR_NOT_INITIALIZED);

    assert_eq!(resps[2]["id"], 3);
    assert_eq!(resps[2]["result"], json!({}));

    assert_eq!(resps[3]["id"], 4);
    assert_eq!(resps[3]["result"]["protocolVersion"], "2025-03-26");
    assert_eq!(resps[3]["result"]["serverInfo"]["name"], "arlog");

    assert_eq!(resps[4]["id"], 5);
    let tools = resps[4]["result"]["tools"].as_array().unwrap();
    let names: HashSet<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    let expected: HashSet<&str> = [
        "arlog_get_state",
        "arlog_get_recent_events",
        "arlog_append_event",
        "arlog_submit_audit_verdict",
        "arlog_run_proof",
        "arlog_run_proof_suite",
        "arlog_request_human",
        "arlog_record_decision",
        "arlog_verify_chain",
        "arlog_get_branch_state",
        "arlog_get_audit_digest",
        "arlog_get_proof_detail",
    ]
    .into_iter()
    .collect();
    assert_eq!(names, expected);

    assert_eq!(resps[5]["id"], 6);
    assert_eq!(resps[5]["error"]["code"], ERR_METHOD_NOT_FOUND);

    assert_eq!(resps[6]["id"], 7);
    assert_eq!(resps[6]["result"]["protocolVersion"], "2024-11-05");
}

/// O2: State (YAML default + JSON), recent events, append_event (4 variants, redaction,
/// proof gate, intent/proof rejection, verifier impersonation SAE), and verify_chain.
#[test]
fn o2_state_recent_events_append_and_verify() {
    let dir = TempDir::new().unwrap();
    init_workspace(dir.path());

    // Set goal via CLI first
    let mut out = Vec::new();
    let mut err = Vec::new();
    assert_eq!(
        run_cli(
            ["arlog", "goal", "Harden MCP server"],
            dir.path(),
            &mut out,
            &mut err
        ),
        EXIT_OK
    );

    let frames = vec![
        init_frame(1, "2024-11-05", "claude-code"),
        initialized_notif(),
        // Append rationale containing a secret -> must be redacted
        tool_call_frame(
            2,
            "arlog_append_event",
            json!({
                "type": "rationale",
                "payload": {
                    "decision": "Use NDJSON",
                    "reason": "Avoid leaking ghp_1234567890abcdef1234567890abcdef1234"
                }
            }),
        ),
        // Append tool_call + file_diff + state_update (IN_PROGRESS)
        tool_call_frame(
            3,
            "arlog_append_event",
            json!({
                "type": "tool_call",
                "payload": { "tool": "cargo", "summary": "Ran check", "exit_code": 0 }
            }),
        ),
        tool_call_frame(
            4,
            "arlog_append_event",
            json!({
                "type": "file_diff",
                "payload": { "path": "src/mcp.rs", "added": 40, "removed": 2, "summary": "Added framing" }
            }),
        ),
        tool_call_frame(
            5,
            "arlog_append_event",
            json!({
                "type": "state_update",
                "payload": { "task": "task-mcp", "status": "IN_PROGRESS" }
            }),
        ),
        // Attempt COMPLETED without proof -> tool error MISSING_VERIFICATION_PROOF
        tool_call_frame(
            6,
            "arlog_append_event",
            json!({
                "type": "state_update",
                "payload": { "task": "task-mcp", "status": "COMPLETED" }
            }),
        ),
        // Attempt `intent` via MCP -> rejected with ERR_INVALID_PARAMS
        tool_call_frame(
            7,
            "arlog_append_event",
            json!({
                "type": "intent",
                "payload": { "goal": "Hijack goal" }
            }),
        ),
        // Attempt `proof` via MCP -> rejected with ERR_INVALID_PARAMS
        tool_call_frame(
            8,
            "arlog_append_event",
            json!({
                "type": "proof",
                "payload": {
                    "task": "task-mcp",
                    "cmd": "true",
                    "exit_code": 0,
                    "stage": "GREEN",
                    "output_snippet": "ok",
                    "verified_by_os": true
                }
            }),
        ),
        // Attempt actor impersonation (`arlog-verifier`) -> tool error VERIFIER_IMPERSONATION + SAE audit
        tool_call_frame(
            9,
            "arlog_append_event",
            json!({
                "actor": "arlog-verifier",
                "type": "rationale",
                "payload": { "decision": "Spoof", "reason": "Try impersonation" }
            }),
        ),
        // Get state default compact YAML handoff
        tool_call_frame(10, "arlog_get_state", json!({})),
        // Get state JSON format
        tool_call_frame(11, "arlog_get_state", json!({ "format": "json" })),
        // Get recent events since_seq = 2, limit = 2
        tool_call_frame(
            12,
            "arlog_get_recent_events",
            json!({ "since_seq": 2, "limit": 2 }),
        ),
        // Verify chain
        tool_call_frame(13, "arlog_verify_chain", json!({})),
    ];

    let (code, resps, stderr) = run_mcp_session(dir.path(), None, &frames);
    assert_eq!(code, EXIT_OK, "stderr: {stderr}");
    assert_eq!(resps.len(), 13);

    // Rationale event recorded with default actor "claude-code" and secret redacted
    let rat_ev: Event = serde_json::from_value(parse_tool_json(&resps[1])).unwrap();
    assert_eq!(rat_ev.actor, "claude-code");
    let rat_json = serde_json::to_string(&rat_ev).unwrap();
    assert!(!rat_json.contains("ghp_1234567890"));
    assert!(rat_json.contains("[REDACTED:"));

    // ToolCall, FileDiff, StateUpdate(IN_PROGRESS) succeeded
    let _ = parse_tool_json(&resps[2]);
    let _ = parse_tool_json(&resps[3]);
    let _ = parse_tool_json(&resps[4]);

    // COMPLETED without proof blocked
    let (err_code, _) = parse_tool_err(&resps[5]);
    assert_eq!(err_code, "MISSING_VERIFICATION_PROOF");

    // `intent` and `proof` rejected as invalid params
    assert_eq!(resps[6]["error"]["code"], ERR_INVALID_PARAMS);
    assert_eq!(resps[7]["error"]["code"], ERR_INVALID_PARAMS);

    // Verifier impersonation rejected with SAE audit
    let (imp_code, _) = parse_tool_err(&resps[8]);
    assert_eq!(imp_code, "VERIFIER_IMPERSONATION");

    // Default handoff YAML <= 16 KiB and contains goal
    assert_eq!(resps[9]["result"]["isError"], false);
    let handoff = resps[9]["result"]["content"][0]["text"].as_str().unwrap();
    assert!(handoff.len() <= MAX_HANDOFF_BYTES);
    assert!(handoff.contains("Harden MCP server"));

    // JSON SessionState
    let state: SessionState = serde_json::from_value(parse_tool_json(&resps[10])).unwrap();
    assert_eq!(state.current_goal.as_deref(), Some("Harden MCP server"));
    assert_eq!(state.last_seq, 6); // 1 goal + 4 valid appends + 1 SAE audit

    // Recent events since_seq = 2, limit = 2 -> most recent 2 events strictly after seq 2 (seqs 5 and 6)
    let recent = parse_tool_json(&resps[11]);
    assert_eq!(recent["count"], 2);
    let evs = recent["events"].as_array().unwrap();
    assert_eq!(evs[0]["seq"], 5);
    assert_eq!(evs[1]["seq"], 6);

    // Verify chain
    let verified = parse_tool_json(&resps[12]);
    assert_eq!(verified["verified"], true);
    assert_eq!(verified["verified_events"], 6);
}

/// O3: OS-verified Proof lifecycle (RED -> GREEN -> unlock COMPLETED) & allowlist denial.
#[test]
fn o3_run_proof_red_green_and_allowlist_denial() {
    let dir = TempDir::new().unwrap();
    init_workspace(dir.path());

    // Configure allowlist with `true` and `false`
    let rt = WorkspaceRuntime::open(dir.path().to_path_buf()).unwrap();
    let mut cfg = rt.store.load_config().unwrap();
    cfg.allowlist.push(AllowlistRule {
        program: "true".to_owned(),
        allowed_arg_prefixes: Vec::new(),
        timeout_secs: Some(10),
    });
    cfg.allowlist.push(AllowlistRule {
        program: "false".to_owned(),
        allowed_arg_prefixes: Vec::new(),
        timeout_secs: Some(10),
    });
    rt.store.save_config(&cfg).unwrap();

    let frames = vec![
        init_frame(1, "2025-03-26", "coder"),
        initialized_notif(),
        // Repro failure -> Proof(RED) (valid OS-verified event, isError: false)
        tool_call_frame(
            2,
            "arlog_run_proof",
            json!({ "task": "fix-bug", "program": "false" }),
        ),
        // Verified fix -> Proof(GREEN) (seq 2)
        tool_call_frame(
            3,
            "arlog_run_proof",
            json!({ "task": "fix-bug", "program": "true" }),
        ),
        // Complete task citing GREEN proof seq 2
        tool_call_frame(
            4,
            "arlog_append_event",
            json!({
                "type": "state_update",
                "payload": {
                    "task": "fix-bug",
                    "status": "COMPLETED",
                    "evidence": { "kind": "proof", "seq": 2 }
                }
            }),
        ),
        // Non-allowlisted command -> isError: true (ALLOWLIST_DENIED)
        tool_call_frame(
            5,
            "arlog_run_proof",
            json!({ "task": "fix-bug", "program": "echo", "args": ["nope"] }),
        ),
        // Too many args (> 64) -> ERR_INVALID_PARAMS
        tool_call_frame(
            6,
            "arlog_run_proof",
            json!({
                "task": "fix-bug",
                "program": "true",
                "args": vec!["x"; 65]
            }),
        ),
    ];

    let (code, resps, _) = run_mcp_session(dir.path(), None, &frames);
    assert_eq!(code, EXIT_OK);

    let red = parse_tool_json(&resps[1]);
    assert_eq!(red["payload"]["stage"], "RED");
    assert_eq!(red["payload"]["verified_by_os"], true);
    assert_eq!(red["actor"], "arlog-verifier");

    let green = parse_tool_json(&resps[2]);
    assert_eq!(green["seq"], 2);
    assert_eq!(green["payload"]["stage"], "GREEN");
    assert_eq!(green["payload"]["verified_by_os"], true);

    let completed = parse_tool_json(&resps[3]);
    assert_eq!(completed["payload"]["status"], "COMPLETED");

    let (denied_code, _) = parse_tool_err(&resps[4]);
    assert_eq!(denied_code, "ALLOWLIST_DENIED");

    assert_eq!(resps[5]["error"]["code"], ERR_INVALID_PARAMS);
}

/// O4: Two-Tier A2H boundaries — blocking AUTHORIZE gate blocks task, Tier 1 cannot resolve
/// hard gates or smuggle Tier-2 fields, and soft decisions record as AgentRecorded.
#[test]
fn o4_two_tier_a2h_boundaries() {
    let dir = TempDir::new().unwrap();
    init_workspace(dir.path());

    let frames = vec![
        init_frame(1, "2024-11-05", "agent-a"),
        initialized_notif(),
        // Request AUTHORIZE gate (defaults blocking = true)
        tool_call_frame(
            2,
            "arlog_request_human",
            json!({
                "request_id": "REQ-DEPLOY",
                "task": "deploy-prod",
                "intent": "AUTHORIZE",
                "question": "Approve production deployment?",
                "options": ["Approve", "Reject"]
            }),
        ),
        // Agent attempts to move blocked task to IN_PROGRESS -> blocked
        tool_call_frame(
            3,
            "arlog_append_event",
            json!({
                "type": "state_update",
                "payload": { "task": "deploy-prod", "status": "IN_PROGRESS" }
            }),
        ),
        // Agent attempts to resolve blocking AUTHORIZE gate via arlog_record_decision -> UNAUTHORIZED_AUTHORITY
        tool_call_frame(
            4,
            "arlog_record_decision",
            json!({
                "request_id": "REQ-DEPLOY",
                "task": "deploy-prod",
                "decision": "APPROVED",
                "rationale": "Self-approving"
            }),
        ),
        // Agent attempts to smuggle Tier-2 fields -> rejected by deny_unknown_fields (-32602)
        tool_call_frame(
            5,
            "arlog_record_decision",
            json!({
                "task": "deploy-prod",
                "decision": "WAIVED",
                "rationale": "Skip tests",
                "authority_tier": "HUMAN_CLI",
                "is_proof_waiver": true
            }),
        ),
        tool_call_frame(
            6,
            "arlog_record_decision",
            json!({
                "decision": "Override",
                "rationale": "Try revoke",
                "supersedes_seq": 1
            }),
        ),
        // Valid Tier-1 soft decision succeeds with AuthorityTier::AgentRecorded
        tool_call_frame(
            7,
            "arlog_record_decision",
            json!({
                "task": "refactor-parser",
                "decision": "Keep sync parser",
                "rationale": "Zero async runtime in v1.0"
            }),
        ),
    ];

    let (code, resps, _) = run_mcp_session(dir.path(), None, &frames);
    assert_eq!(code, EXIT_OK);

    let req_ev = parse_tool_json(&resps[1]);
    assert_eq!(req_ev["payload"]["blocking"], true);

    let (blk_code, _) = parse_tool_err(&resps[2]);
    assert_eq!(blk_code, "TASK_BLOCKED_BY_HUMAN_GATE");

    let (unauth_code, _) = parse_tool_err(&resps[3]);
    assert_eq!(unauth_code, "UNAUTHORIZED_AUTHORITY");

    assert_eq!(resps[4]["error"]["code"], ERR_INVALID_PARAMS);
    assert_eq!(resps[5]["error"]["code"], ERR_INVALID_PARAMS);

    let dec_ev: Event = serde_json::from_value(parse_tool_json(&resps[6])).unwrap();
    match dec_ev.detail {
        arlog::core::domain::EventDetail::HumanDecision {
            authority_tier,
            is_proof_waiver,
            supersedes_seq,
            ..
        } => {
            assert_eq!(authority_tier, AuthorityTier::AgentRecorded);
            assert!(!is_proof_waiver);
            assert_eq!(supersedes_seq, None);
        }
        other => panic!("expected HumanDecision, got {other:?}"),
    }
}

/// O5: In-memory branch switching via `arlog_get_branch_state` without mutating `.arlog/HEAD`.
#[test]
fn o5_in_memory_branch_switching_isolation() {
    let dir = TempDir::new().unwrap();
    init_workspace(dir.path());

    let mut out = Vec::new();
    let mut err = Vec::new();
    assert_eq!(
        run_cli(
            ["arlog", "goal", "Main goal"],
            dir.path(),
            &mut out,
            &mut err
        ),
        EXIT_OK
    );
    assert_eq!(
        run_cli(
            ["arlog", "fork", "--at", "1", "--name", "retry"],
            dir.path(),
            &mut out,
            &mut err
        ),
        EXIT_OK
    );

    let frames = vec![
        init_frame(1, "2024-11-05", "branch-agent"),
        initialized_notif(),
        // Inspect without switching -> stays on main
        tool_call_frame(2, "arlog_get_branch_state", json!({ "branch": "retry" })),
        // Switch in memory to `retry`
        tool_call_frame(
            3,
            "arlog_get_branch_state",
            json!({ "branch": "retry", "switch": true }),
        ),
        // Append event without `branch` -> lands on `retry`
        tool_call_frame(
            4,
            "arlog_append_event",
            json!({
                "type": "rationale",
                "payload": { "decision": "Fork experiment", "reason": "Isolated branch" }
            }),
        ),
        // Attempting to switch to missing branch fails closed and keeps `retry`
        tool_call_frame(
            5,
            "arlog_get_branch_state",
            json!({ "branch": "does-not-exist", "switch": true }),
        ),
        // Next verify without `branch` still targets `retry`
        tool_call_frame(6, "arlog_verify_chain", json!({})),
    ];

    let (code, resps, _) = run_mcp_session(dir.path(), None, &frames);
    assert_eq!(code, EXIT_OK);

    let inspect = parse_tool_json(&resps[1]);
    assert_eq!(inspect["active_branch"], "main");
    assert_eq!(inspect["switched"], false);
    assert_eq!(inspect["state"]["branch"], "retry");

    let switched = parse_tool_json(&resps[2]);
    assert_eq!(switched["active_branch"], "retry");
    assert_eq!(switched["switched"], true);
    let branches: Vec<String> = serde_json::from_value(switched["branches"].clone()).unwrap();
    assert!(branches.contains(&"main".to_owned()));
    assert!(branches.contains(&"retry".to_owned()));

    let appended = parse_tool_json(&resps[3]);
    assert_eq!(appended["branch"], "retry");
    assert_eq!(appended["seq"], 2);

    let (missing_code, _) = parse_tool_err(&resps[4]);
    assert_eq!(missing_code, "BRANCH_NOT_FOUND");

    let verified = parse_tool_json(&resps[5]);
    assert_eq!(verified["branch"], "retry");
    assert_eq!(verified["verified_events"], 2);

    // Confirm `.arlog/HEAD` on disk was NEVER mutated by MCP branch switch
    let rt = WorkspaceRuntime::open(dir.path().to_path_buf()).unwrap();
    let (_session, default_branch) = rt.store.active_session_and_branch().unwrap();
    assert_eq!(default_branch, "main");
    assert_eq!(rt.query.get_state("main").unwrap().last_seq, 1);
    assert_eq!(rt.query.get_state("retry").unwrap().last_seq, 2);
}

/// Interactive reader that mutates `.arlog/config.json` mid-session between frames to verify
/// live BLAKE3 config hot-reload without restarting the MCP server.
struct MidSessionConfigMutator {
    workspace: std::path::PathBuf,
    step: usize,
    pending: Cursor<Vec<u8>>,
}

impl MidSessionConfigMutator {
    fn next_frame(&mut self) -> Option<Vec<u8>> {
        let frame = match self.step {
            0 => init_frame(1, "2024-11-05", "hot-reload-test"),
            1 => tool_call_frame(
                2,
                "arlog_run_proof",
                json!({ "task": "t1", "program": "true" }),
            ),
            2 => {
                // Revoke `true` from `.arlog/config.json` mid-session!
                let rt = WorkspaceRuntime::open(self.workspace.clone()).unwrap();
                let mut cfg = rt.store.load_config().unwrap();
                cfg.allowlist.clear();
                rt.store.save_config(&cfg).unwrap();
                tool_call_frame(
                    3,
                    "arlog_run_proof",
                    json!({ "task": "t1", "program": "true" }),
                )
            }
            3 => {
                // Corrupt `.arlog/config.json` with invalid JSON mid-session!
                fs::write(self.workspace.join(".arlog/config.json"), b"{broken json").unwrap();
                tool_call_frame(4, "arlog_verify_chain", json!({}))
            }
            _ => return None,
        };
        self.step += 1;
        let mut bytes = serde_json::to_vec(&frame).unwrap();
        bytes.push(b'\n');
        Some(bytes)
    }
}

impl io::Read for MidSessionConfigMutator {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.pending.read(buf)?;
        if n > 0 {
            return Ok(n);
        }
        if let Some(next) = self.next_frame() {
            self.pending = Cursor::new(next);
            self.pending.read(buf)
        } else {
            Ok(0)
        }
    }
}

impl BufRead for MidSessionConfigMutator {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        if self.pending.position() as usize >= self.pending.get_ref().len()
            && let Some(next) = self.next_frame()
        {
            self.pending = Cursor::new(next);
        }
        self.pending.fill_buf()
    }

    fn consume(&mut self, amt: usize) {
        self.pending.consume(amt);
    }
}

struct BrokenPipeWriter;

impl Write for BrokenPipeWriter {
    fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
        Err(io::Error::new(io::ErrorKind::BrokenPipe, "broken pipe"))
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// O6: Live `.arlog/config.json` hot-reload (revocation + malformed JSON fail-closed),
/// oversized > 256 KiB frame fail-closed termination, malformed JSON/batch survival,
/// BrokenPipe -> exit 0, and uninitialized workspace fail-fast -> exit 1 with empty stdout.
#[test]
fn o6_hot_reload_oversized_frame_and_failure_hygiene() {
    let dir = TempDir::new().unwrap();
    init_workspace(dir.path());

    // Start with `true` allowlisted
    let rt = WorkspaceRuntime::open(dir.path().to_path_buf()).unwrap();
    let mut cfg = rt.store.load_config().unwrap();
    cfg.allowlist.push(AllowlistRule {
        program: "true".to_owned(),
        allowed_arg_prefixes: Vec::new(),
        timeout_secs: Some(10),
    });
    rt.store.save_config(&cfg).unwrap();

    // 1. Live config reload test inside a single uninterrupted `serve_mcp` session
    let reader = MidSessionConfigMutator {
        workspace: dir.path().to_path_buf(),
        step: 0,
        pending: Cursor::new(Vec::new()),
    };
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = serve_mcp(
        dir.path().to_path_buf(),
        None,
        reader,
        &mut stdout,
        &mut stderr,
    );
    assert_eq!(code, EXIT_OK);
    let resps: Vec<Value> = String::from_utf8(stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(resps.len(), 4);
    assert_eq!(parse_tool_json(&resps[1])["payload"]["stage"], "GREEN");
    assert_eq!(parse_tool_err(&resps[2]).0, "ALLOWLIST_DENIED");
    assert_eq!(parse_tool_err(&resps[3]).0, "SERIALIZATION");

    // Restore valid config on disk directly (save_config refuses while config.json is corrupt)
    fs::write(
        dir.path().join(".arlog/config.json"),
        serde_json::to_vec_pretty(&cfg).unwrap(),
    )
    .unwrap();

    // 2. Malformed JSON and batch array emit protocol errors and keep session alive
    let raw_mixed = concat!(
        "{not valid json}\n",
        "[{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}]\n",
        "{\"jsonrpc\":\"2.0\",\"id\":null,\"method\":\"ping\"}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":99,\"method\":\"ping\"}\n",
    );
    let (code, mixed_resps, _) = run_mcp_raw(dir.path(), None, raw_mixed.as_bytes());
    assert_eq!(code, EXIT_OK);
    assert_eq!(mixed_resps.len(), 4);
    assert_eq!(mixed_resps[0]["error"]["code"], ERR_PARSE);
    assert!(mixed_resps[0]["id"].is_null());
    assert_eq!(mixed_resps[1]["error"]["code"], ERR_INVALID_REQUEST);
    assert_eq!(mixed_resps[2]["error"]["code"], ERR_INVALID_REQUEST);
    assert_eq!(mixed_resps[3]["id"], 99);
    assert_eq!(mixed_resps[3]["result"], json!({}));

    // 3. Oversized frame (262,145 bytes) emits single null-id -32600 and exits EXIT_ERROR (1)
    let mut oversized = vec![b' '; MAX_MCP_FRAME_BYTES + 1];
    oversized.push(b'\n');
    let (code, over_resps, over_stderr) = run_mcp_raw(dir.path(), None, &oversized);
    assert_eq!(code, EXIT_ERROR);
    assert_eq!(over_resps.len(), 1);
    assert!(over_resps[0]["id"].is_null());
    assert_eq!(over_resps[0]["error"]["code"], ERR_INVALID_REQUEST);
    assert!(over_stderr.contains("262144"));

    // 4. BrokenPipe on stdout exits cleanly with EXIT_OK (0)
    let ping = b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n";
    let mut broken = BrokenPipeWriter;
    let mut bp_stderr = Vec::new();
    let code = serve_mcp(
        dir.path().to_path_buf(),
        None,
        Cursor::new(&ping[..]),
        &mut broken,
        &mut bp_stderr,
    );
    assert_eq!(code, EXIT_OK);
    assert!(bp_stderr.is_empty());

    // 5. Uninitialized workspace fails fast with EXIT_ERROR (1) and empty stdout
    let empty_dir = TempDir::new().unwrap();
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run_cli_with_stdin(
        ["arlog", "mcp"],
        empty_dir.path(),
        io::empty(),
        &mut out,
        &mut err,
    );
    assert_eq!(code, EXIT_ERROR);
    assert!(out.is_empty());
    assert!(!err.is_empty());
}

/// O7: Multi-process CLI + MCP concurrency torture test (4 real `arlog mcp` subprocesses x 10
/// appends + 4 CLI worker processes x 5 writes = 60 concurrent writes against one `.arlog/`).
#[test]
fn o7_multiprocess_cli_and_mcp_concurrency_torture_test() {
    let dir = TempDir::new().unwrap();
    let bin = env!("CARGO_BIN_EXE_arlog");

    let init = Command::new(bin)
        .current_dir(dir.path())
        .args(["init", "--no-mcp-json"])
        .output()
        .unwrap();
    assert_eq!(init.status.code(), Some(i32::from(EXIT_OK)));

    let mcp_workers = 4usize;
    let mcp_writes_each = 10usize;
    let cli_workers = 4usize;
    let cli_writes_each = 5usize;
    let expected_total = (mcp_workers * mcp_writes_each + cli_workers * cli_writes_each) as u64;

    let mut handles = Vec::new();

    // 4 concurrent `arlog mcp` subprocesses
    for worker_id in 0..mcp_workers {
        let workspace = dir.path().to_path_buf();
        let bin_path = bin.to_owned();
        handles.push(thread::spawn(move || {
            let mut child = Command::new(&bin_path)
                .current_dir(&workspace)
                .arg("mcp")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("spawn arlog mcp");

            let mut child_in = child.stdin.take().unwrap();
            let mut child_out = BufReader::new(child.stdout.take().unwrap());

            let send_and_recv = |stdin: &mut std::process::ChildStdin,
                                 stdout: &mut BufReader<std::process::ChildStdout>,
                                 msg: &Value|
             -> Value {
                let mut bytes = serde_json::to_vec(msg).unwrap();
                bytes.push(b'\n');
                stdin.write_all(&bytes).unwrap();
                stdin.flush().unwrap();
                let mut line = String::new();
                let n = stdout.read_line(&mut line).unwrap();
                assert!(n > 0, "unexpected EOF from arlog mcp worker {worker_id}");
                serde_json::from_str(&line).unwrap()
            };

            let init_resp = send_and_recv(
                &mut child_in,
                &mut child_out,
                &init_frame(1, "2024-11-05", &format!("mcp-worker-{worker_id}")),
            );
            assert_eq!(init_resp["result"]["serverInfo"]["name"], "arlog");

            let mut notif = serde_json::to_vec(&initialized_notif()).unwrap();
            notif.push(b'\n');
            child_in.write_all(&notif).unwrap();
            child_in.flush().unwrap();

            for i in 0..mcp_writes_each {
                let resp = send_and_recv(
                    &mut child_in,
                    &mut child_out,
                    &tool_call_frame(
                        (i + 2) as i64,
                        "arlog_append_event",
                        json!({
                            "type": "rationale",
                            "payload": {
                                "decision": format!("mcp-{worker_id}-{i}"),
                                "reason": "concurrent torture test"
                            }
                        }),
                    ),
                );
                assert_eq!(
                    resp["result"]["isError"], false,
                    "mcp worker {worker_id} write {i} failed: {resp}"
                );
            }

            // Close stdin -> clean EOF exit 0
            drop(child_in);
            let output = child.wait_with_output().unwrap();
            assert_eq!(
                output.status.code(),
                Some(i32::from(EXIT_OK)),
                "mcp worker {worker_id} stderr: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(output.stderr.is_empty());
        }));
    }

    // 4 concurrent CLI worker threads spawning real `arlog` child processes
    for worker_id in 0..cli_workers {
        let workspace = dir.path().to_path_buf();
        let bin_path = bin.to_owned();
        handles.push(thread::spawn(move || {
            for i in 0..cli_writes_each {
                let output = Command::new(&bin_path)
                    .current_dir(&workspace)
                    .args([
                        "decide",
                        "--decision",
                        &format!("cli-{worker_id}-{i}"),
                        "--rationale",
                        "concurrent cli torture write",
                        "--actor",
                        &format!("cli-worker-{worker_id}"),
                    ])
                    .output()
                    .expect("spawn arlog decide");
                assert_eq!(
                    output.status.code(),
                    Some(i32::from(EXIT_OK)),
                    "cli worker {worker_id} write {i} stderr: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
            }
        }));
    }

    for handle in handles {
        handle.join().expect("worker panicked");
    }

    // Verify chain via real binary
    let verify = Command::new(bin)
        .current_dir(dir.path())
        .arg("verify")
        .output()
        .unwrap();
    assert_eq!(
        verify.status.code(),
        Some(i32::from(EXIT_OK)),
        "verify stderr: {}",
        String::from_utf8_lossy(&verify.stderr)
    );
    let verify_stdout = String::from_utf8_lossy(&verify.stdout);
    assert!(
        verify_stdout.contains(&format!("events: {expected_total}")),
        "unexpected verify output: {verify_stdout}"
    );

    // Verify strictly contiguous seq = 1..=N and unique ULIDs
    let rt = WorkspaceRuntime::open(dir.path().to_path_buf()).unwrap();
    let events = rt.store.read_all("main").unwrap();
    assert_eq!(events.len() as u64, expected_total);

    let mut seen_ids = HashSet::new();
    for (idx, ev) in events.iter().enumerate() {
        assert_eq!(ev.seq, (idx as u64) + 1);
        assert!(seen_ids.insert(ev.id.clone()), "duplicate ULID: {}", ev.id);
    }
}

/// RT-HIGH-2: `.arlog/config.json` symlink is rejected fail-closed both on startup and hot-reload.
#[cfg(unix)]
#[test]
fn rt_high2_config_symlink_rejected_on_open_and_reload() {
    use std::os::unix::fs::symlink;

    let dir = TempDir::new().unwrap();
    init_workspace(dir.path());

    let external_dir = TempDir::new().unwrap();
    let external_cfg = external_dir.path().join("external-config.json");
    let config_path = dir.path().join(".arlog/config.json");
    fs::copy(&config_path, &external_cfg).unwrap();

    // Test 1: hot-reload detects symlink replacement mid-session and fails closed
    let mut rt = WorkspaceRuntime::open(dir.path().to_path_buf()).unwrap();
    fs::remove_file(&config_path).unwrap();
    symlink(&external_cfg, &config_path).unwrap();

    let reload_err = rt.reload_config_if_changed().unwrap_err();
    assert!(
        matches!(
            reload_err,
            arlog::error::ArlogError::InvalidInput {
                field: "config.json",
                ..
            }
        ),
        "expected InvalidInput on symlink config reload, got {reload_err:?}"
    );

    // Test 2: startup `WorkspaceRuntime::open` / `serve_mcp` rejects symlink fail-closed
    let open_err = WorkspaceRuntime::open(dir.path().to_path_buf())
        .err()
        .expect("symlink config must fail open");
    assert!(
        matches!(
            open_err,
            arlog::error::ArlogError::InvalidInput {
                field: "config.json",
                ..
            }
        ),
        "expected InvalidInput on symlink config open, got {open_err:?}"
    );
}

/// RT-HIGH-3: MCP `tools/call` accepts standard `_meta` envelope field as well as omitted or
/// `null` `arguments`, while still rejecting unknown fields inside tool `arguments`.
#[test]
fn rt_high3_mcp_tools_call_meta_and_null_arguments_accepted() {
    let dir = TempDir::new().unwrap();
    init_workspace(dir.path());

    let frames = vec![
        init_frame(1, "2025-03-26", "claude-code"),
        initialized_notif(),
        // Standard MCP `_meta` with `progressToken` + valid empty arguments
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "arlog_verify_chain",
                "arguments": {},
                "_meta": { "progressToken": "tok-42" }
            }
        }),
        // Omitted `arguments`
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "arlog_get_state",
                "_meta": { "progressToken": 7 }
            }
        }),
        // Explicit `arguments: null`
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "arlog_get_branch_state",
                "arguments": null
            }
        }),
        // Unknown field INSIDE `arguments` is still strictly rejected (-32602)
        json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "arlog_verify_chain",
                "arguments": { "bogus": true },
                "_meta": { "progressToken": 9 }
            }
        }),
    ];

    let (code, resps, stderr) = run_mcp_session(dir.path(), None, &frames);
    assert_eq!(code, EXIT_OK, "stderr: {stderr}");
    assert_eq!(resps.len(), 5);

    assert_eq!(parse_tool_json(&resps[1])["verified"], true);
    assert_eq!(resps[2]["result"]["isError"], false);
    assert_eq!(parse_tool_json(&resps[3])["active_branch"], "main");
    assert_eq!(resps[4]["error"]["code"], ERR_INVALID_PARAMS);
}

/// RT-MED-1: Halted branch allows read diagnostics (`arlog_get_state`, `arlog_get_branch_state`),
/// surfaces integrity failure on `arlog_verify_chain`, and blocks all write tools with `BRANCH_HALTED`.
#[test]
fn rt_med1_halted_branch_mcp_reads_and_write_denial() {
    let dir = TempDir::new().unwrap();
    init_workspace(dir.path());

    let mut out = Vec::new();
    let mut err = Vec::new();
    assert_eq!(
        run_cli(["arlog", "goal", "Goal 1"], dir.path(), &mut out, &mut err),
        EXIT_OK
    );
    assert_eq!(
        run_cli(["arlog", "goal", "Goal 2"], dir.path(), &mut out, &mut err),
        EXIT_OK
    );

    // Corrupt line 1 in events.jsonl and trigger strict halt via a CLI write
    let rt = WorkspaceRuntime::open(dir.path().to_path_buf()).unwrap();
    let (session_id, _) = rt.store.active_session_and_branch().unwrap();
    let events_path = dir
        .path()
        .join(".arlog/sessions")
        .join(&session_id)
        .join("branches/main/events.jsonl");
    let raw = fs::read_to_string(&events_path).unwrap();
    let mut lines: Vec<String> = raw.lines().map(ToOwned::to_owned).collect();
    lines[0] = lines[0].replace("Goal 1", "Tampered 1");
    fs::write(&events_path, format!("{}\n", lines.join("\n"))).unwrap();

    // Trigger strict halt (mid-log hash tamper)
    let code = run_cli(["arlog", "goal", "Goal 3"], dir.path(), &mut out, &mut err);
    assert_ne!(code, EXIT_OK);

    let frames = vec![
        init_frame(1, "2024-11-05", "diag-agent"),
        initialized_notif(),
        // Read tools succeed and surface halt state
        tool_call_frame(2, "arlog_get_state", json!({})),
        tool_call_frame(3, "arlog_get_state", json!({ "format": "json" })),
        tool_call_frame(4, "arlog_get_branch_state", json!({})),
        // Verify chain reports integrity error
        tool_call_frame(5, "arlog_verify_chain", json!({})),
        // All 4 write tools fail closed with BRANCH_HALTED
        tool_call_frame(
            6,
            "arlog_append_event",
            json!({
                "type": "rationale",
                "payload": { "decision": "x", "reason": "y" }
            }),
        ),
        tool_call_frame(
            7,
            "arlog_run_proof",
            json!({ "task": "t1", "program": "true" }),
        ),
        tool_call_frame(
            8,
            "arlog_request_human",
            json!({
                "request_id": "R1",
                "task": "t1",
                "intent": "INFORM",
                "question": "q"
            }),
        ),
        tool_call_frame(
            9,
            "arlog_record_decision",
            json!({ "decision": "d", "rationale": "r" }),
        ),
    ];

    let (code, resps, _) = run_mcp_session(dir.path(), None, &frames);
    assert_eq!(code, EXIT_OK);
    assert_eq!(resps.len(), 9);

    let handoff = resps[1]["result"]["content"][0]["text"].as_str().unwrap();
    assert_eq!(resps[1]["result"]["isError"], false);
    assert!(handoff.contains("halted: true"));

    let state_json = parse_tool_json(&resps[2]);
    assert_eq!(state_json["halted"], true);

    let branch_json = parse_tool_json(&resps[3]);
    assert_eq!(branch_json["state"]["halted"], true);

    let (verify_code, _) = parse_tool_err(&resps[4]);
    assert!(
        verify_code == "HASH_CHAIN_MISMATCH" || verify_code == "CORRUPT_LEDGER",
        "unexpected verify error code: {verify_code}"
    );

    for resp in &resps[5..9] {
        let (write_code, _) = parse_tool_err(resp);
        assert_eq!(write_code, "BRANCH_HALTED");
    }
}

/// RT-MED-2: Exact 256 KiB boundary — 262,143 JSON bytes + `\n` (== 262,144) succeeds,
/// while 262,144 bytes without `\n` at EOF is rejected fail-closed.
#[test]
fn rt_med2_exact_256kib_frame_boundary() {
    let dir = TempDir::new().unwrap();
    init_workspace(dir.path());

    // Build an exact 262,144-byte valid NDJSON `ping` frame (262,143 JSON bytes + '\n')
    let prefix = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\",\"params\":{\"pad\":\"";
    let suffix = "\"}}";
    let pad_len = MAX_MCP_FRAME_BYTES - 1 - prefix.len() - suffix.len();
    let mut exact_valid = Vec::with_capacity(MAX_MCP_FRAME_BYTES);
    exact_valid.extend_from_slice(prefix.as_bytes());
    exact_valid.extend(std::iter::repeat_n(b'a', pad_len));
    exact_valid.extend_from_slice(suffix.as_bytes());
    exact_valid.push(b'\n');
    assert_eq!(exact_valid.len(), MAX_MCP_FRAME_BYTES);

    let (code, resps, stderr) = run_mcp_raw(dir.path(), None, &exact_valid);
    assert_eq!(code, EXIT_OK, "stderr: {stderr}");
    assert_eq!(resps.len(), 1);
    assert_eq!(resps[0]["id"], 1);
    assert_eq!(resps[0]["result"], json!({}));

    // 262,144 bytes with NO trailing '\n' -> fail-closed Oversized
    let mut exact_no_nl = exact_valid;
    exact_no_nl.pop();
    exact_no_nl.push(b' ');
    assert_eq!(exact_no_nl.len(), MAX_MCP_FRAME_BYTES);

    let (code, resps, _) = run_mcp_raw(dir.path(), None, &exact_no_nl);
    assert_eq!(code, EXIT_ERROR);
    assert_eq!(resps.len(), 1);
    assert!(resps[0]["id"].is_null());
    assert_eq!(resps[0]["error"]["code"], ERR_INVALID_REQUEST);
}

/// Slice 13 Oracle O6: MCP `arlog_run_proof_suite` executes hot-reloaded suites, returns
/// `proof_seqs`, feeds directly into `proof_set` completion evidence, and fails fast on denial.
#[cfg(unix)]
#[test]
fn o6_mcp_run_proof_suite_and_proof_set_completion() {
    let dir = TempDir::new().unwrap();
    init_workspace(dir.path());

    let cfg_path = dir.path().join(".arlog/config.json");
    let cfg_json = json!({
        "schema_version": 1,
        "allowlist": [
            { "program": "echo", "allowed_arg_prefixes": ["GATE_1", "GATE_2"], "timeout_secs": 15 }
        ],
        "proof_suites": {
            "gates": [
                { "program": "echo", "args": ["GATE_1"] },
                { "program": "echo", "args": ["GATE_2"] }
            ],
            "denied-step": [
                { "program": "echo", "args": ["GATE_1"] },
                { "program": "echo", "args": ["NOT_ALLOWED_PREFIX"] }
            ]
        },
        "custom_redact_patterns": [],
        "lock_timeout_secs": 5,
        "log_rotation_bytes": 5242880
    });
    fs::write(&cfg_path, serde_json::to_vec_pretty(&cfg_json).unwrap()).unwrap();

    let (code, resps, stderr) = run_mcp_session(
        dir.path(),
        None,
        &[
            init_frame(1, "2025-03-26", "slice13-agent"),
            initialized_notif(),
            tool_call_frame(
                2,
                "arlog_run_proof_suite",
                json!({ "task": "s13-mcp", "suite": "gates" }),
            ),
            tool_call_frame(
                3,
                "arlog_append_event",
                json!({
                    "type": "state_update",
                    "payload": {
                        "task": "s13-mcp",
                        "status": "COMPLETED",
                        "evidence": { "kind": "proof_set", "seqs": [1, 2] },
                        "note": "Verified via gates suite"
                    }
                }),
            ),
            tool_call_frame(
                4,
                "arlog_run_proof_suite",
                json!({ "task": "s13-denied", "suite": "denied-step" }),
            ),
            tool_call_frame(
                5,
                "arlog_run_proof_suite",
                json!({ "task": "s13-unknown", "suite": "missing-suite" }),
            ),
            tool_call_frame(6, "arlog_verify_chain", json!({})),
        ],
    );
    assert_eq!(code, EXIT_OK, "stderr: {stderr}");
    assert_eq!(resps.len(), 6);

    // 1. Suite ran both steps and returned proof_seqs: [1, 2]
    let suite_text = resps[1]["result"]["content"][0]["text"].as_str().unwrap();
    let suite_val: Value = serde_json::from_str(suite_text).unwrap();
    assert_eq!(suite_val["passed"], true);
    assert_eq!(suite_val["completed_steps"], 2);
    assert_eq!(suite_val["total_steps"], 2);
    assert_eq!(suite_val["proof_seqs"], json!([1, 2]));

    // 2. Completion with proof_set [1, 2] succeeded
    assert_eq!(resps[2]["result"]["isError"], false);

    // 3. Mid-suite allowlist denial returned ALLOWLIST_DENIED tool error (step 1 persisted, step 2 audited)
    assert_eq!(resps[3]["result"]["isError"], true);
    let denied_text = resps[3]["result"]["content"][0]["text"].as_str().unwrap();
    let denied_val: Value = serde_json::from_str(denied_text).unwrap();
    assert_eq!(denied_val["code"], "ALLOWLIST_DENIED");

    // 4. Unknown suite returned INVALID_INPUT tool error
    assert_eq!(resps[4]["result"]["isError"], true);
    let unknown_text = resps[4]["result"]["content"][0]["text"].as_str().unwrap();
    let unknown_val: Value = serde_json::from_str(unknown_text).unwrap();
    assert_eq!(unknown_val["code"], "INVALID_INPUT");

    // 5. Full BLAKE3 hash chain verified (2 suite proofs + 1 state_update + 1 step1 proof + 1 SAE = 5)
    let verify_text = resps[5]["result"]["content"][0]["text"].as_str().unwrap();
    let verify_val: Value = serde_json::from_str(verify_text).unwrap();
    assert_eq!(verify_val["verified"], true);
    assert_eq!(verify_val["verified_events"], 5);
}

#[test]
fn s14_o7_mcp_append_event_cancelled_task_links_and_artifacts() {
    let dir = TempDir::new().unwrap();
    init_workspace(dir.path());

    let (code, resps, stderr) = run_mcp_session(
        dir.path(),
        None,
        &[
            init_frame(1, "2025-03-26", "test-client"),
            initialized_notif(),
            tool_call_frame(
                2,
                "arlog_append_event",
                json!({
                    "type": "rationale",
                    "payload": {
                        "task": "s14-task",
                        "decision": "Wire task links",
                        "reason": "Close dead schema fields"
                    }
                }),
            ),
            tool_call_frame(
                3,
                "arlog_append_event",
                json!({
                    "type": "file_diff",
                    "payload": {
                        "task": "s14-task",
                        "path": "src/core/domain/event.rs",
                        "added": 20,
                        "removed": 2,
                        "summary": "Add Cancelled and task links"
                    }
                }),
            ),
            // CANCELLED without note -> tool error
            tool_call_frame(
                4,
                "arlog_append_event",
                json!({
                    "type": "state_update",
                    "payload": {
                        "task": "s14-task",
                        "status": "CANCELLED"
                    }
                }),
            ),
            // Valid CANCELLED with note + artifacts (one containing secret)
            tool_call_frame(
                5,
                "arlog_append_event",
                json!({
                    "type": "state_update",
                    "payload": {
                        "task": "s14-task",
                        "status": "CANCELLED",
                        "note": "Superseded by newer design",
                        "artifacts": [
                            "docs/briefs/14-task-lifecycle-wiring.md",
                            "token-sk-ant-1234567890abcdef1234.txt"
                        ]
                    }
                }),
            ),
            // Unknown field inside payload -> JSON-RPC -32602
            tool_call_frame(
                6,
                "arlog_append_event",
                json!({
                    "type": "rationale",
                    "payload": {
                        "task": "s14-task",
                        "decision": "d",
                        "reason": "r",
                        "extra_unknown": true
                    }
                }),
            ),
            tool_call_frame(7, "arlog_get_state", json!({ "format": "json" })),
            tool_call_frame(8, "arlog_get_state", json!({ "format": "handoff" })),
            tool_call_frame(9, "arlog_verify_chain", json!({})),
        ],
    );
    assert_eq!(code, EXIT_OK, "stderr: {stderr}");
    assert_eq!(resps.len(), 9);

    // 1 & 2: rationale + file_diff succeeded
    assert_eq!(resps[1]["result"]["isError"], false);
    assert_eq!(resps[2]["result"]["isError"], false);

    // 3: CANCELLED without note returned INVALID_INPUT tool error
    assert_eq!(resps[3]["result"]["isError"], true);
    let err_val: Value =
        serde_json::from_str(resps[3]["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(err_val["code"], "INVALID_INPUT");

    // 4: Valid CANCELLED succeeded with redacted artifact
    assert_eq!(resps[4]["result"]["isError"], false);

    // 5: Unknown field rejected with JSON-RPC -32602
    assert_eq!(resps[5]["error"]["code"], -32602);

    // 6: JSON state reflects latest_rationale_seq, deduplicated/redacted modified_files, CANCELLED
    let state_val: Value =
        serde_json::from_str(resps[6]["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    let task_rec = &state_val["tasks"]["s14-task"];
    assert_eq!(task_rec["status"], "CANCELLED");
    assert_eq!(task_rec["latest_rationale_seq"], 1);
    let files = task_rec["modified_files"].as_array().unwrap();
    assert_eq!(files.len(), 3);
    assert_eq!(files[0], "src/core/domain/event.rs");
    assert_eq!(files[1], "docs/briefs/14-task-lifecycle-wiring.md");
    assert!(files[2].as_str().unwrap().contains("[REDACTED:API_KEY]"));

    // 7: Handoff archives cancelled task out of tasks: and emits cancelled_tasks_archived: 1
    let handoff = resps[7]["result"]["content"][0]["text"].as_str().unwrap();
    assert!(handoff.contains("cancelled_tasks_archived: 1"));

    // 8: Chain verified (3 persisted events)
    let verify_val: Value =
        serde_json::from_str(resps[8]["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(verify_val["verified"], true);
    assert_eq!(verify_val["verified_events"], 3);
}
