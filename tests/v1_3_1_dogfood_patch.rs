use std::fs;
use std::io::Cursor;
use std::path::Path;
use std::process::Command;

use serde_json::{Value, json};
use tempfile::TempDir;

use arlog::adapters::inbound::cli::skill::{EMBEDDED_ARLOG_CLI_REF, EMBEDDED_ARLOG_OPS_SKILL};
use arlog::adapters::inbound::cli::{EXIT_OK, EXIT_USAGE, run_cli, run_cli_with_stdin};
use arlog::adapters::inbound::mcp::protocol::{
    MCP_AUDITOR_INSTRUCTIONS, MCP_INITIALIZE_INSTRUCTIONS, MCP_READ_ONLY_INSTRUCTIONS,
};
use arlog::adapters::outbound::Blake3Hasher;
use arlog::core::domain::{
    Event, EventDetail, GitStateBinding, MAX_EMBEDDED_CLI_REF_BYTES, MAX_EMBEDDED_CORE_SKILL_BYTES,
    MAX_FILE_DIFF_PATHS, MAX_MCP_INSTRUCTIONS_BYTES, ProofStage, SessionState, TaskStatus,
    UntrackedPolicy,
};
use arlog::core::ports::Hasher;
use arlog::core::services::{AuditDigestRequest, RiskFlagCode, RiskSeverity, build_audit_digest};

fn cli(cwd: &Path, args: &[&str]) -> (u8, String, String) {
    let mut out = Vec::new();
    let mut err = Vec::new();
    let mut argv = vec!["arlog"];
    argv.extend_from_slice(args);
    let code = run_cli(argv, cwd, &mut out, &mut err);
    (
        code,
        String::from_utf8(out).expect("utf8 stdout"),
        String::from_utf8(err).expect("utf8 stderr"),
    )
}

fn run_mcp_session(
    cwd: &Path,
    extra_args: &[&str],
    requests: &[Value],
) -> (u8, Vec<Value>, String) {
    let mut input = String::new();
    let init = json!({
        "jsonrpc": "2.0",
        "id": 0,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": { "name": "test-client", "version": "1.0" }
        }
    });
    input.push_str(&init.to_string());
    input.push('\n');
    for req in requests {
        input.push_str(&req.to_string());
        input.push('\n');
    }

    let mut argv = vec!["arlog", "mcp"];
    argv.extend_from_slice(extra_args);

    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run_cli_with_stdin(
        argv,
        cwd,
        Cursor::new(input.into_bytes()),
        &mut out,
        &mut err,
    );
    let stdout = String::from_utf8(out).expect("utf8 stdout");
    let stderr = String::from_utf8(err).expect("utf8 stderr");
    let frames: Vec<Value> = stdout
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("valid json-rpc frame"))
        .collect();
    (code, frames, stderr)
}

fn mcp_call(id: i64, name: &str, arguments: Value) -> Value {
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

fn tool_text(frame: &Value) -> &str {
    frame["result"]["content"][0]["text"]
        .as_str()
        .expect("tool content text")
}

fn tool_json(frame: &Value) -> Value {
    serde_json::from_str(tool_text(frame)).expect("tool text json")
}

fn is_tool_error(frame: &Value) -> bool {
    frame["result"]["isError"].as_bool().unwrap_or(false)
}

fn init_workspace_with_true_allowlist() -> TempDir {
    let dir = TempDir::new().expect("tempdir");
    let (code, _, err) = cli(dir.path(), &["init", "--no-mcp-json"]);
    assert_eq!(code, EXIT_OK, "init failed: {err}");
    let (code, _, err) = cli(
        dir.path(),
        &["allowlist", "add", "true", "--allow-any-args"],
    );
    assert_eq!(code, EXIT_OK, "allowlist add failed: {err}");
    dir
}

fn list_tool_names(cwd: &Path, extra_args: &[&str]) -> Vec<String> {
    let (code, frames, err) = run_mcp_session(
        cwd,
        extra_args,
        &[json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})],
    );
    assert_eq!(code, EXIT_OK, "mcp tools/list failed: {err}");
    frames[1]["result"]["tools"]
        .as_array()
        .expect("tools array")
        .iter()
        .map(|t| t["name"].as_str().expect("tool name").to_owned())
        .collect()
}

/// O1: Dedicated `arlog_submit_audit_verdict` MCP tool & role isolation matrix.
#[test]
fn o1_dedicated_submit_audit_verdict_and_role_isolation() {
    let dir = init_workspace_with_true_allowlist();
    let (code, _, err) = cli(
        dir.path(),
        &[
            "mode",
            "set",
            "master_autonomous",
            "--max-audit-rounds",
            "1",
        ],
    );
    assert_eq!(code, EXIT_OK, "mode set failed: {err}");
    let (code, _, err) = cli(dir.path(), &["mode", "grant", "--tasks", "3"]);
    assert_eq!(code, EXIT_OK, "grant failed: {err}");

    // 1. Verify exact tools/list matrix across all server modes.
    let ro_tools = list_tool_names(dir.path(), &["--read-only"]);
    assert_eq!(ro_tools.len(), 6);
    assert!(!ro_tools.contains(&"arlog_submit_audit_verdict".to_owned()));

    let auditor_tools = list_tool_names(dir.path(), &["--role", "auditor"]);
    assert_eq!(auditor_tools.len(), 7);
    assert!(auditor_tools.contains(&"arlog_submit_audit_verdict".to_owned()));
    assert!(!auditor_tools.contains(&"arlog_append_event".to_owned()));

    for role in ["orchestrator", "architect", "implementer"] {
        let role_tools = list_tool_names(dir.path(), &["--role", role]);
        assert_eq!(role_tools.len(), 11, "role {role} tool count");
        assert!(!role_tools.contains(&"arlog_submit_audit_verdict".to_owned()));
    }

    let unroled_tools = list_tool_names(dir.path(), &[]);
    assert_eq!(unroled_tools.len(), 12);
    assert!(unroled_tools.contains(&"arlog_submit_audit_verdict".to_owned()));
    assert!(unroled_tools.contains(&"arlog_append_event".to_owned()));

    // 2. Prepare task-a through SPEC_LOCKED -> Proof(GREEN) -> IMPLEMENTED.
    let (_, frames, _) = run_mcp_session(
        dir.path(),
        &["--role", "architect", "--default-actor", "arch-1"],
        &[mcp_call(
            1,
            "arlog_append_event",
            json!({
                "type": "state_update",
                "payload": {
                    "task": "task-a",
                    "status": "IN_PROGRESS",
                    "spec_path": "docs/specs/a.md",
                    "phase": "SPEC_LOCKED"
                }
            }),
        )],
    );
    assert!(
        !is_tool_error(&frames[1]),
        "spec lock failed: {:?}",
        frames[1]
    );

    let (_, frames, _) = run_mcp_session(
        dir.path(),
        &["--role", "implementer", "--default-actor", "impl-1"],
        &[
            mcp_call(
                1,
                "arlog_run_proof",
                json!({"task": "task-a", "program": "true"}),
            ),
            mcp_call(
                2,
                "arlog_append_event",
                json!({
                    "type": "state_update",
                    "payload": {
                        "task": "task-a",
                        "status": "IN_PROGRESS",
                        "phase": "IMPLEMENTED"
                    }
                }),
            ),
            // Implementer calling arlog_submit_audit_verdict (even with bad args) -> ROLE_UNAUTHORIZED + SAE.
            mcp_call(
                3,
                "arlog_submit_audit_verdict",
                json!({"task": "task-a", "outcome": "BOGUS", "summary": "nope"}),
            ),
        ],
    );
    assert!(!is_tool_error(&frames[1]));
    assert!(!is_tool_error(&frames[2]));
    assert!(is_tool_error(&frames[3]));
    assert_eq!(tool_json(&frames[3])["code"], "ROLE_UNAUTHORIZED");

    // 3. --read-only rejects arlog_submit_audit_verdict with READ_ONLY_MODE.
    let (_, frames, _) = run_mcp_session(
        dir.path(),
        &["--read-only"],
        &[mcp_call(
            1,
            "arlog_submit_audit_verdict",
            json!({"task": "task-a", "outcome": "PASS", "summary": "ro"}),
        )],
    );
    assert!(is_tool_error(&frames[1]));
    assert_eq!(tool_json(&frames[1])["code"], "READ_ONLY_MODE");

    // 4. Self-audit via arlog_submit_audit_verdict fails closed with SELF_AUDIT_FORBIDDEN.
    let (_, frames, _) = run_mcp_session(
        dir.path(),
        &["--role", "auditor", "--default-actor", "impl-1"],
        &[mcp_call(
            1,
            "arlog_submit_audit_verdict",
            json!({"task": "task-a", "outcome": "PASS", "summary": "self pass"}),
        )],
    );
    assert!(is_tool_error(&frames[1]));
    assert_eq!(tool_json(&frames[1])["code"], "SELF_AUDIT_FORBIDDEN");

    // 5. Distinct auditor submits PASS via arlog_submit_audit_verdict -> succeeds & advances to AUDITED.
    let (_, frames, _) = run_mcp_session(
        dir.path(),
        &["--role", "auditor", "--default-actor", "aud-1"],
        &[mcp_call(
            1,
            "arlog_submit_audit_verdict",
            json!({"task": "task-a", "outcome": "PASS", "summary": "Verified all oracles."}),
        )],
    );
    assert!(
        !is_tool_error(&frames[1]),
        "auditor PASS failed: {:?}",
        frames[1]
    );
    let pass_ev = tool_json(&frames[1]);
    assert_eq!(pass_ev["payload"]["phase"], "AUDITED");
    assert_eq!(pass_ev["payload"]["audit_verdict"]["outcome"], "PASS");

    // 6. Task-b: verify legacy verdict-only arlog_append_event still works on --role auditor (Decision 1B),
    //    and NEEDS_REMEDIATION via arlog_submit_audit_verdict trips circuit breaker at max_audit_rounds=1.
    let (_, frames, _) = run_mcp_session(
        dir.path(),
        &[],
        &[
            mcp_call(
                1,
                "arlog_append_event",
                json!({
                    "actor": "impl-2",
                    "type": "state_update",
                    "payload": {
                        "task": "task-b",
                        "status": "IN_PROGRESS",
                        "spec_path": "docs/specs/b.md",
                        "phase": "SPEC_LOCKED"
                    }
                }),
            ),
            mcp_call(
                2,
                "arlog_run_proof",
                json!({"task": "task-b", "program": "true"}),
            ),
            mcp_call(
                3,
                "arlog_append_event",
                json!({
                    "actor": "impl-2",
                    "type": "state_update",
                    "payload": {
                        "task": "task-b",
                        "status": "IN_PROGRESS",
                        "phase": "IMPLEMENTED"
                    }
                }),
            ),
        ],
    );
    assert!(!is_tool_error(&frames[3]));

    let (_, frames, _) = run_mcp_session(
        dir.path(),
        &["--role", "auditor", "--default-actor", "aud-2"],
        &[
            // Legacy verdict-only arlog_append_event still accepted on --role auditor.
            mcp_call(
                1,
                "arlog_append_event",
                json!({
                    "type": "state_update",
                    "payload": {
                        "task": "task-b",
                        "status": "IN_PROGRESS",
                        "phase": "AUDITED",
                        "audit_verdict": {
                            "outcome": "PASS",
                            "summary": "Legacy verdict call still works"
                        }
                    }
                }),
            ),
            // Non-verdict arlog_append_event still rejected on --role auditor.
            mcp_call(
                2,
                "arlog_append_event",
                json!({
                    "type": "rationale",
                    "payload": {"decision": "x", "reason": "y"}
                }),
            ),
        ],
    );
    assert!(
        !is_tool_error(&frames[1]),
        "legacy verdict failed: {:?}",
        frames[1]
    );
    assert!(is_tool_error(&frames[2]));
    assert_eq!(tool_json(&frames[2])["code"], "ROLE_UNAUTHORIZED");

    // 7. Task-c: NEEDS_REMEDIATION via arlog_submit_audit_verdict trips circuit breaker at round 1/1.
    let (_, frames, _) = run_mcp_session(
        dir.path(),
        &[],
        &[
            mcp_call(
                1,
                "arlog_append_event",
                json!({
                    "actor": "impl-3",
                    "type": "state_update",
                    "payload": {
                        "task": "task-c",
                        "status": "IN_PROGRESS",
                        "spec_path": "docs/specs/c.md",
                        "phase": "SPEC_LOCKED"
                    }
                }),
            ),
            mcp_call(
                2,
                "arlog_run_proof",
                json!({"task": "task-c", "program": "true"}),
            ),
            mcp_call(
                3,
                "arlog_append_event",
                json!({
                    "actor": "impl-3",
                    "type": "state_update",
                    "payload": {
                        "task": "task-c",
                        "status": "IN_PROGRESS",
                        "phase": "IMPLEMENTED"
                    }
                }),
            ),
        ],
    );
    assert!(!is_tool_error(&frames[3]));

    let (_, frames, _) = run_mcp_session(
        dir.path(),
        &["--role", "auditor", "--default-actor", "aud-3"],
        &[mcp_call(
            1,
            "arlog_submit_audit_verdict",
            json!({
                "task": "task-c",
                "outcome": "NEEDS_REMEDIATION",
                "summary": "Found critical boundary flaw"
            }),
        )],
    );
    assert!(!is_tool_error(&frames[1]));

    let (code, status_json, err) = cli(dir.path(), &["status", "--task", "task-c", "--json"]);
    assert_eq!(code, EXIT_OK, "status failed: {err}");
    let pkt: Value = serde_json::from_str(&status_json).expect("packet json");
    assert_eq!(pkt["record"]["status"], "BLOCKED");
    assert!(!pkt["pending_gates"].as_array().expect("gates").is_empty());
}

/// O2: `arlog mode mcp-config` prints deterministic multi-role JSON without touching disk.
#[test]
fn o2_mode_mcp_config_stdout_only_and_flags() {
    // Works even in an uninitialized directory with zero files written.
    let empty_dir = TempDir::new().expect("tempdir");
    let (code, stdout, err) = cli(
        empty_dir.path(),
        &[
            "mode",
            "mcp-config",
            "--binary",
            "/usr/local/bin/arlog",
            "--auditor-model",
            "claude-opus-4",
            "--implementer-model",
            "gpt-5",
        ],
    );
    assert_eq!(code, EXIT_OK, "mode mcp-config failed: {err}");
    assert_eq!(
        fs::read_dir(empty_dir.path()).expect("read_dir").count(),
        0,
        "mode mcp-config must not write any files to disk"
    );

    let cfg: Value = serde_json::from_str(&stdout).expect("valid mcp-config json");
    let servers = cfg["mcpServers"].as_object().expect("mcpServers object");
    assert_eq!(servers.len(), 4);
    assert_eq!(servers["arlog-auditor"]["command"], "/usr/local/bin/arlog");
    assert_eq!(
        servers["arlog-auditor"]["args"],
        json!([
            "mcp",
            "--role",
            "auditor",
            "--default-actor",
            "redteam-auditor",
            "--model-id",
            "claude-opus-4"
        ])
    );
    assert_eq!(
        servers["arlog-implementer"]["args"],
        json!([
            "mcp",
            "--role",
            "implementer",
            "--default-actor",
            "spec-implementer",
            "--model-id",
            "gpt-5"
        ])
    );
    assert_eq!(
        servers["arlog-orchestrator"]["args"],
        json!([
            "mcp",
            "--role",
            "orchestrator",
            "--default-actor",
            "master-orchestrator"
        ])
    );
    assert_eq!(
        servers["arlog-architect"]["args"],
        json!([
            "mcp",
            "--role",
            "architect",
            "--default-actor",
            "spec-architect"
        ])
    );

    // Rejects --branch.
    let (code, _, _) = cli(
        empty_dir.path(),
        &["--branch", "main", "mode", "mcp-config"],
    );
    assert_eq!(code, EXIT_USAGE);
}

/// O3: `chore` tasks consume and respect `master_autonomous` run grant budgets.
#[test]
fn o3_chore_autonomous_grant_accounting() {
    let dir = init_workspace_with_true_allowlist();
    let (code, _, err) = cli(dir.path(), &["mode", "set", "master_autonomous"]);
    assert_eq!(code, EXIT_OK, "mode set failed: {err}");

    // Without a grant, starting a Tier-1 chore fails closed with AUTONOMOUS_GRANT_REQUIRED.
    let (_, frames, _) = run_mcp_session(
        dir.path(),
        &[],
        &[mcp_call(
            1,
            "arlog_append_event",
            json!({
                "actor": "orch",
                "type": "state_update",
                "payload": {
                    "task": "chore-no-grant",
                    "status": "IN_PROGRESS",
                    "task_class": "chore"
                }
            }),
        )],
    );
    assert!(is_tool_error(&frames[1]));
    assert_eq!(tool_json(&frames[1])["code"], "AUTONOMOUS_GRANT_REQUIRED");

    // Issue grant for 2 tasks.
    let (code, _, err) = cli(dir.path(), &["mode", "grant", "--tasks", "2"]);
    assert_eq!(code, EXIT_OK, "grant failed: {err}");

    // Task 1: feature consumes 1/2.
    let (_, frames, _) = run_mcp_session(
        dir.path(),
        &[],
        &[mcp_call(
            1,
            "arlog_append_event",
            json!({
                "actor": "orch",
                "type": "state_update",
                "payload": {
                    "task": "feat-1",
                    "status": "IN_PROGRESS",
                    "spec_path": "docs/specs/f1.md",
                    "phase": "SPEC_LOCKED"
                }
            }),
        )],
    );
    assert!(!is_tool_error(&frames[1]));

    // Task 2: chore consumes 2/2 on first StateUpdate, then completes proof-only without double-consuming.
    let (_, frames, _) = run_mcp_session(
        dir.path(),
        &[],
        &[
            mcp_call(
                1,
                "arlog_append_event",
                json!({
                    "actor": "orch",
                    "type": "state_update",
                    "payload": {
                        "task": "release-chore",
                        "status": "IN_PROGRESS",
                        "task_class": "chore"
                    }
                }),
            ),
            mcp_call(
                2,
                "arlog_run_proof",
                json!({"task": "release-chore", "program": "true"}),
            ),
        ],
    );
    assert!(!is_tool_error(&frames[1]));
    assert!(!is_tool_error(&frames[2]));
    let proof_seq = tool_json(&frames[2])["seq"].as_u64().expect("proof seq");

    let (_, frames, _) = run_mcp_session(
        dir.path(),
        &[],
        &[
            mcp_call(
                1,
                "arlog_append_event",
                json!({
                    "actor": "orch",
                    "type": "state_update",
                    "payload": {
                        "task": "release-chore",
                        "status": "IN_PROGRESS",
                        "phase": "IMPLEMENTED"
                    }
                }),
            ),
            mcp_call(
                2,
                "arlog_append_event",
                json!({
                    "actor": "orch",
                    "type": "state_update",
                    "payload": {
                        "task": "release-chore",
                        "status": "COMPLETED",
                        "evidence": {"kind": "proof", "seq": proof_seq}
                    }
                }),
            ),
            // Task 3 (chore): fails closed with AUTONOMOUS_BUDGET_EXHAUSTED!
            mcp_call(
                3,
                "arlog_append_event",
                json!({
                    "actor": "orch",
                    "type": "state_update",
                    "payload": {
                        "task": "sneaky-extra-chore",
                        "status": "IN_PROGRESS",
                        "task_class": "chore"
                    }
                }),
            ),
            // CANCELLED chore does not require a budget slot.
            mcp_call(
                4,
                "arlog_append_event",
                json!({
                    "actor": "orch",
                    "type": "state_update",
                    "payload": {
                        "task": "cancelled-chore",
                        "status": "CANCELLED",
                        "task_class": "chore",
                        "note": "Dropped"
                    }
                }),
            ),
        ],
    );
    assert!(!is_tool_error(&frames[1]));
    assert!(!is_tool_error(&frames[2]));
    assert!(is_tool_error(&frames[3]));
    assert_eq!(tool_json(&frames[3])["code"], "AUTONOMOUS_BUDGET_EXHAUSTED");
    assert!(!is_tool_error(&frames[4]));

    let (code, mode_json, err) = cli(dir.path(), &["mode", "show", "--json"]);
    assert_eq!(code, EXIT_OK, "mode show failed: {err}");
    let parsed: Value = serde_json::from_str(&mode_json).expect("mode json");
    let consumed = parsed["autonomous_grant"]["consumed_tasks"]
        .as_array()
        .expect("consumed_tasks");
    assert_eq!(consumed, &vec![json!("feat-1"), json!("release-chore")]);
}

/// O4: `arlog mode set` typed anchor, halted-branch guard, spec-approval isolation, and accurate unroled cutoff.
#[test]
fn o4_mode_set_anchor_halted_guard_and_unroled_cutoff() {
    let dir = init_workspace_with_true_allowlist();

    // 1. Record 4 pre-orchestration unroled Tier-1 events while in human_manual mode.
    let (_, frames, _) = run_mcp_session(
        dir.path(),
        &[],
        &[
            mcp_call(
                1,
                "arlog_append_event",
                json!({"actor": "old", "type": "rationale", "payload": {"decision": "d1", "reason": "r1"}}),
            ),
            mcp_call(
                2,
                "arlog_append_event",
                json!({"actor": "old", "type": "rationale", "payload": {"decision": "d2", "reason": "r2"}}),
            ),
            mcp_call(
                3,
                "arlog_append_event",
                json!({"actor": "old", "type": "rationale", "payload": {"decision": "d3", "reason": "r3"}}),
            ),
            mcp_call(
                4,
                "arlog_append_event",
                json!({"actor": "old", "type": "rationale", "payload": {"decision": "d4", "reason": "r4"}}),
            ),
        ],
    );
    assert!(!is_tool_error(&frames[4]));

    // 2. Switch to master_supervised -> records Tier-2 HumanDecision with orchestration_mode.
    let (code, out, err) = cli(dir.path(), &["mode", "set", "master_supervised"]);
    assert_eq!(code, EXIT_OK, "mode set failed: {err}");
    assert!(
        out.contains("decision seq #5"),
        "expected decision seq #5: {out}"
    );

    // 3. Attempting to use mode-change decision #5 as spec_approval_seq fails closed!
    let (_, frames, _) = run_mcp_session(
        dir.path(),
        &[],
        &[
            mcp_call(
                1,
                "arlog_append_event",
                json!({
                    "actor": "agent-new",
                    "type": "state_update",
                    "payload": {
                        "task": "t-sup",
                        "status": "IN_PROGRESS",
                        "spec_path": "docs/specs/t.md",
                        "phase": "SPEC_LOCKED",
                        "spec_approval_seq": 5
                    }
                }),
            ),
            // Record 2 legitimate unroled Tier-1 events AFTER mode transition (#5).
            mcp_call(
                2,
                "arlog_append_event",
                json!({"actor": "agent-new", "type": "rationale", "payload": {"decision": "after1", "reason": "r"}}),
            ),
            mcp_call(
                3,
                "arlog_append_event",
                json!({"actor": "agent-new", "type": "rationale", "payload": {"decision": "after2", "reason": "r"}}),
            ),
            mcp_call(4, "arlog_get_audit_digest", json!({})),
        ],
    );
    assert!(is_tool_error(&frames[1]));
    assert_eq!(tool_json(&frames[1])["code"], "STEP_CONTRACT_VIOLATION");
    assert!(!is_tool_error(&frames[2]));
    assert!(!is_tool_error(&frames[3]));

    let digest = tool_json(&frames[4]);
    let unroled_flag = digest["risk_flags"]
        .as_array()
        .expect("flags")
        .iter()
        .find(|f| f["code"] == "UNROLED_ORCHESTRATED_MUTATION")
        .expect("UNROLED_ORCHESTRATED_MUTATION flag");
    assert!(
        unroled_flag["detail"]
            .as_str()
            .expect("detail")
            .starts_with("2 Tier-1 mutation(s)"),
        "expected exactly 2 post-transition mutations (not 6!), got: {unroled_flag}"
    );

    // 4. Halted branch rejects `arlog mode set` before modifying `.arlog/config.json`.
    let head_path = dir.path().join(".arlog/HEAD");
    let head: Value = serde_json::from_str(&fs::read_to_string(&head_path).unwrap()).unwrap();
    let session_id = head["session_id"].as_str().unwrap();
    let state_path = dir.path().join(format!(
        ".arlog/sessions/{session_id}/branches/main/state.json"
    ));
    let mut state: SessionState =
        serde_json::from_str(&fs::read_to_string(&state_path).unwrap()).unwrap();
    state.halted = true;
    state.halt_reason = Some("simulated halt".to_owned());
    fs::write(&state_path, serde_json::to_string_pretty(&state).unwrap()).unwrap();

    let (code, _, err) = cli(dir.path(), &["mode", "set", "master_autonomous"]);
    assert_ne!(code, EXIT_OK, "mode set must fail on halted branch");
    assert!(
        err.to_ascii_lowercase().contains("halted"),
        "expected halted error: {err}"
    );
    let cfg: Value =
        serde_json::from_str(&fs::read_to_string(dir.path().join(".arlog/config.json")).unwrap())
            .unwrap();
    assert_eq!(
        cfg["orchestration_mode"], "master_supervised",
        "config must stay untouched when halted"
    );

    // 5. Verify legacy fallback cutoff (no typed orchestration_mode decision, only grant at #K).
    let dir2 = init_workspace_with_true_allowlist();
    let (_, _, _) = run_mcp_session(
        dir2.path(),
        &[],
        &[
            mcp_call(
                1,
                "arlog_append_event",
                json!({"actor": "legacy", "type": "rationale", "payload": {"decision": "old1", "reason": "r"}}),
            ),
            mcp_call(
                2,
                "arlog_append_event",
                json!({"actor": "legacy", "type": "rationale", "payload": {"decision": "old2", "reason": "r"}}),
            ),
        ],
    );
    // Simulate pre-v1.3.1 config edit directly to master_autonomous + Tier-2 grant.
    let cfg_path = dir2.path().join(".arlog/config.json");
    let mut cfg_val: Value = serde_json::from_str(&fs::read_to_string(&cfg_path).unwrap()).unwrap();
    cfg_val["orchestration_mode"] = json!("master_autonomous");
    fs::write(&cfg_path, serde_json::to_string_pretty(&cfg_val).unwrap()).unwrap();
    let (code, _, err) = cli(dir2.path(), &["mode", "grant", "--tasks", "2"]);
    assert_eq!(code, EXIT_OK, "grant failed: {err}");

    let (_, frames, _) = run_mcp_session(
        dir2.path(),
        &[],
        &[
            mcp_call(
                1,
                "arlog_append_event",
                json!({"actor": "orch", "type": "rationale", "payload": {"decision": "new1", "reason": "r"}}),
            ),
            mcp_call(2, "arlog_get_audit_digest", json!({})),
        ],
    );
    let d2 = tool_json(&frames[2]);
    let flag2 = d2["risk_flags"]
        .as_array()
        .expect("flags")
        .iter()
        .find(|f| f["code"] == "UNROLED_ORCHESTRATED_MUTATION")
        .expect("flag");
    assert!(
        flag2["detail"]
            .as_str()
            .expect("detail")
            .starts_with("1 Tier-1 mutation(s)"),
        "legacy fallback should count only 1 post-grant mutation, got: {flag2}"
    );
}

/// O5: Superseded dirty/truncated proofs downgrade to `LOW: SUPERSEDED_PROOF_RISK`, while active/cited & mutated proofs stay HIGH/MEDIUM.
#[test]
fn o5_superseded_proof_risk_downgrade() {
    let dir = init_workspace_with_true_allowlist();
    // Initialize a real git repo in temp dir.
    let run_git = |args: &[&str]| {
        let out = Command::new("git")
            .current_dir(dir.path())
            .args(args)
            .output()
            .expect("git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run_git(&["init", "-b", "main"]);
    run_git(&["config", "user.email", "test@example.com"]);
    run_git(&["config", "user.name", "Test"]);
    fs::write(dir.path().join(".gitignore"), ".arlog/\n").unwrap();
    fs::write(dir.path().join("README.md"), "hello\n").unwrap();
    run_git(&["add", ".gitignore", "README.md"]);
    run_git(&["commit", "-m", "init"]);

    // 1. Create a >1 MiB untracked file so proof #1 is dirty AND digest_truncated.
    fs::write(dir.path().join("big.bin"), vec![b'A'; 1_200_000]).unwrap();
    let (_, frames, _) = run_mcp_session(
        dir.path(),
        &[],
        &[
            mcp_call(
                1,
                "arlog_run_proof",
                json!({"task": "t-bundle", "program": "true"}),
            ),
            mcp_call(2, "arlog_get_audit_digest", json!({})),
        ],
    );
    assert!(!is_tool_error(&frames[1]));
    let dirty_seq = tool_json(&frames[1])["seq"].as_u64().expect("dirty seq");
    let before_flags = tool_json(&frames[2])["risk_flags"]
        .as_array()
        .unwrap()
        .clone();
    assert!(
        before_flags
            .iter()
            .any(|f| f["code"] == "PROOF_DIGEST_TRUNCATED" && f["severity"] == "HIGH")
    );
    assert!(
        before_flags
            .iter()
            .any(|f| f["code"] == "PROOF_DIRTY_TREE" && f["severity"] == "MEDIUM")
    );

    // 2. Commit cleanly, run clean OS-verified GREEN proof, and complete task citing clean proof.
    run_git(&["add", "big.bin"]);
    run_git(&["commit", "-m", "add bundle"]);
    let (_, frames, _) = run_mcp_session(
        dir.path(),
        &[],
        &[mcp_call(
            1,
            "arlog_run_proof",
            json!({"task": "t-bundle", "program": "true"}),
        )],
    );
    let clean_seq = tool_json(&frames[1])["seq"].as_u64().expect("clean seq");
    assert!(clean_seq > dirty_seq);

    let (_, frames, _) = run_mcp_session(
        dir.path(),
        &[],
        &[
            mcp_call(
                1,
                "arlog_append_event",
                json!({
                    "actor": "orch",
                    "type": "state_update",
                    "payload": {
                        "task": "t-bundle",
                        "status": "COMPLETED",
                        "evidence": {"kind": "proof", "seq": clean_seq}
                    }
                }),
            ),
            mcp_call(2, "arlog_get_audit_digest", json!({})),
        ],
    );
    assert!(!is_tool_error(&frames[1]));
    let after_flags = tool_json(&frames[2])["risk_flags"]
        .as_array()
        .unwrap()
        .clone();
    assert!(
        !after_flags
            .iter()
            .any(|f| f["code"] == "PROOF_DIGEST_TRUNCATED"),
        "superseded truncated proof must not stay HIGH: {after_flags:?}"
    );
    assert!(
        !after_flags.iter().any(|f| f["code"] == "PROOF_DIRTY_TREE"),
        "superseded dirty proof must not stay MEDIUM: {after_flags:?}"
    );
    assert!(
        after_flags
            .iter()
            .any(|f| f["code"] == "SUPERSEDED_PROOF_RISK" && f["severity"] == "LOW"),
        "expected LOW SUPERSEDED_PROOF_RISK flag: {after_flags:?}"
    );

    // 3. Pure domain unit check: ProofMutatedWorkspace and UnverifiedProof NEVER downgrade,
    //    and a cited dirty proof NEVER downgrades.
    let hasher = Blake3Hasher;
    let make_ev = |seq: u64, prev: &str, detail: EventDetail| -> Event {
        let mut ev = Event {
            schema_version: 1,
            id: format!("01TEST000000000000000000{seq:02}"),
            seq,
            ts: "2026-12-08T00:00:00Z".to_owned(),
            session: "2026-12-08-001".to_owned(),
            branch: "main".to_owned(),
            actor: "arlog-verifier".to_owned(),
            model_id: None,
            role: None,
            prev_hash: prev.to_owned(),
            hash: String::new(),
            detail,
        };
        ev.hash = hasher.compute_event_hash(&ev).unwrap();
        ev
    };

    let clean_git = Some(GitStateBinding::Git {
        head_sha: Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned()),
        is_dirty: false,
        working_tree_digest: "0".repeat(64),
        untracked_policy: UntrackedPolicy::IncludeContent,
        digest_truncated: false,
        mutated_during_proof: false,
    });
    let mutated_git = Some(GitStateBinding::Git {
        head_sha: Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned()),
        is_dirty: true,
        working_tree_digest: "1".repeat(64),
        untracked_policy: UntrackedPolicy::IncludeContent,
        digest_truncated: false,
        mutated_during_proof: true,
    });

    let e1 = make_ev(
        1,
        "GENESIS",
        EventDetail::Proof {
            task: "t-mut".to_owned(),
            cmd: "true".to_owned(),
            exit_code: 0,
            stage: ProofStage::Green,
            output_snippet: String::new(),
            verified_by_os: false,
            duration_ms: Some(1),
            output_bytes: None,
            output_blake3: None,
            git_state: mutated_git,
        },
    );
    let e2 = make_ev(
        2,
        &e1.hash,
        EventDetail::Proof {
            task: "t-mut".to_owned(),
            cmd: "true".to_owned(),
            exit_code: 0,
            stage: ProofStage::Green,
            output_snippet: String::new(),
            verified_by_os: true,
            duration_ms: Some(1),
            output_bytes: None,
            output_blake3: None,
            git_state: clean_git,
        },
    );
    let mut st = SessionState::new_root("2026-12-08-001", "main");
    st.apply_event(&e1);
    st.apply_event(&e2);
    let out = build_audit_digest(&st, &[e1, e2], &hasher, &AuditDigestRequest::default()).unwrap();
    assert!(
        out.digest.risk_flags.iter().any(
            |f| f.code == RiskFlagCode::UnverifiedProof && f.severity == RiskSeverity::Critical
        )
    );
    assert!(
        out.digest
            .risk_flags
            .iter()
            .any(|f| f.code == RiskFlagCode::ProofMutatedWorkspace
                && f.severity == RiskSeverity::High)
    );
}

/// O6: Multi-path `file_diff`, secret redaction inside `paths`, validation caps, and legacy comma-split normalization.
#[test]
fn o6_file_diff_multi_path_redaction_and_legacy_normalization() {
    let dir = init_workspace_with_true_allowlist();

    let (_, frames, _) = run_mcp_session(
        dir.path(),
        &[],
        &[
            // 1. Multi-path file_diff without `path`, including a secret token to test redaction.
            mcp_call(
                1,
                "arlog_append_event",
                json!({
                    "actor": "impl",
                    "type": "file_diff",
                    "payload": {
                        "task": "t-diff",
                        "paths": ["src/a.rs", "src/b.rs", "notes/token=ghp_abcdefghijklmnopqrstuvwxyz1234567890.txt"],
                        "added": 20,
                        "removed": 5,
                        "summary": "Updated a and b"
                    }
                }),
            ),
            // 2. Legacy comma-packed path on another task + matching artifacts -> zero duplicates!
            mcp_call(
                2,
                "arlog_append_event",
                json!({
                    "actor": "impl",
                    "type": "file_diff",
                    "payload": {
                        "task": "t-legacy",
                        "path": "Cargo.toml,Cargo.lock",
                        "added": 7,
                        "removed": 7,
                        "summary": "Bump version"
                    }
                }),
            ),
            mcp_call(
                3,
                "arlog_run_proof",
                json!({"task": "t-legacy", "program": "true"}),
            ),
            // 3. Reject missing both path and paths.
            mcp_call(
                4,
                "arlog_append_event",
                json!({
                    "actor": "impl",
                    "type": "file_diff",
                    "payload": {
                        "task": "t-bad",
                        "added": 1,
                        "removed": 0,
                        "summary": "Missing paths"
                    }
                }),
            ),
            // 4. Reject > MAX_FILE_DIFF_PATHS entries.
            mcp_call(
                5,
                "arlog_append_event",
                json!({
                    "actor": "impl",
                    "type": "file_diff",
                    "payload": {
                        "task": "t-bad",
                        "paths": (0..=MAX_FILE_DIFF_PATHS).map(|i| format!("f{i}.rs")).collect::<Vec<_>>(),
                        "added": 1,
                        "removed": 0,
                        "summary": "Too many paths"
                    }
                }),
            ),
        ],
    );
    assert!(
        !is_tool_error(&frames[1]),
        "multi-path diff failed: {:?}",
        frames[1]
    );
    let diff_ev = tool_json(&frames[1]);
    assert_eq!(diff_ev["payload"]["path"], "src/a.rs");
    let redacted_paths = diff_ev["payload"]["paths"].as_array().expect("paths");
    assert_eq!(redacted_paths.len(), 3);
    assert!(
        !redacted_paths[2]
            .as_str()
            .unwrap()
            .contains("ghp_abcdefghijklmnopqrstuvwxyz"),
        "secret in paths must be redacted: {:?}",
        redacted_paths[2]
    );
    assert!(!is_tool_error(&frames[2]));
    let proof_seq = tool_json(&frames[3])["seq"].as_u64().unwrap();
    assert!(
        frames[4]["error"].is_object(),
        "missing path/paths must fail"
    );
    assert!(is_tool_error(&frames[5]), ">32 paths must fail");

    let (_, frames, _) = run_mcp_session(
        dir.path(),
        &[],
        &[mcp_call(
            1,
            "arlog_append_event",
            json!({
                "actor": "impl",
                "type": "state_update",
                "payload": {
                    "task": "t-legacy",
                    "status": "COMPLETED",
                    "evidence": {"kind": "proof", "seq": proof_seq},
                    "artifacts": ["Cargo.toml", "Cargo.lock"]
                }
            }),
        )],
    );
    assert!(!is_tool_error(&frames[1]));

    let (code, pkt_json, err) = cli(dir.path(), &["status", "--task", "t-legacy", "--json"]);
    assert_eq!(code, EXIT_OK, "status failed: {err}");
    let pkt: Value = serde_json::from_str(&pkt_json).unwrap();
    assert_eq!(
        pkt["record"]["modified_files"],
        json!(["Cargo.toml", "Cargo.lock"]),
        "comma-joined legacy path must normalize and dedupe with artifacts"
    );

    let (code, _, err) = cli(dir.path(), &["verify"]);
    assert_eq!(code, EXIT_OK, "verify failed: {err}");
}

/// O7: Projection completeness, clean truncation (never `... [truncate`), remediations label, chore omission, and no `seq: 0`.
#[test]
fn o7_projections_truncation_remediations_and_seq0_fix() {
    let dir = init_workspace_with_true_allowlist();
    let (code, _, err) = cli(dir.path(), &["mode", "set", "master_autonomous"]);
    assert_eq!(code, EXIT_OK, "mode set failed: {err}");
    let (code, _, err) = cli(dir.path(), &["mode", "grant", "--tasks", "3"]);
    assert_eq!(code, EXIT_OK, "grant failed: {err}");

    // Feature task with a long, quote/backslash/UTF-8 heavy audit verdict summary.
    let long_summary = format!(
        "Audit PASS with \"quotes\" and \\slashes\\ and 🔥é symbols: {}",
        "very-detailed-verification-clause ".repeat(20)
    );
    let (_, frames, _) = run_mcp_session(
        dir.path(),
        &[],
        &[
            mcp_call(
                1,
                "arlog_append_event",
                json!({
                    "actor": "orch",
                    "type": "state_update",
                    "payload": {
                        "task": "t-proj",
                        "status": "IN_PROGRESS",
                        "spec_path": "docs/specs/p.md",
                        "phase": "SPEC_LOCKED"
                    }
                }),
            ),
            mcp_call(
                2,
                "arlog_append_event",
                json!({
                    "actor": "impl",
                    "type": "state_update",
                    "payload": {
                        "task": "t-proj",
                        "status": "IN_PROGRESS",
                        "claim": {"action": "claim"}
                    }
                }),
            ),
            mcp_call(
                3,
                "arlog_run_proof",
                json!({"task": "t-proj", "program": "true"}),
            ),
            mcp_call(
                4,
                "arlog_append_event",
                json!({
                    "actor": "impl",
                    "type": "state_update",
                    "payload": {
                        "task": "t-proj",
                        "status": "IN_PROGRESS",
                        "phase": "IMPLEMENTED"
                    }
                }),
            ),
            mcp_call(
                5,
                "arlog_submit_audit_verdict",
                json!({
                    "actor": "auditor-x",
                    "task": "t-proj",
                    "outcome": "PASS",
                    "summary": long_summary
                }),
            ),
            // Also create a chore task to verify report omits audit rounds on chores.
            mcp_call(
                6,
                "arlog_append_event",
                json!({
                    "actor": "orch",
                    "type": "state_update",
                    "payload": {
                        "task": "t-chore",
                        "status": "IN_PROGRESS",
                        "task_class": "chore"
                    }
                }),
            ),
        ],
    );
    for (idx, frame) in frames.iter().enumerate().take(7).skip(1) {
        assert!(!is_tool_error(frame), "step {idx} failed: {frame:?}");
    }

    // 1. status --task at 512 B and 2048 B never chops `[truncated]` mid-suffix.
    for budget in ["512", "2048"] {
        let (code, handoff, err) = cli(
            dir.path(),
            &["status", "--task", "t-proj", "--max-bytes", budget],
        );
        assert_eq!(code, EXIT_OK, "status --task {budget} failed: {err}");
        let limit: usize = budget.parse().unwrap();
        assert!(handoff.len() <= limit, "handoff exceeded {limit} B");
        assert!(
            !handoff.contains("... [truncate\""),
            "chopping mid-suffix found at {budget} B:\n{handoff}"
        );
        if handoff.contains("summary:") {
            assert!(
                handoff.contains("... [truncated]\""),
                "expected clean truncation suffix at {budget} B:\n{handoff}"
            );
        }
    }

    // 2. Dashboard displays `remediations 0/3 (total 0)` instead of `rounds 0/3`.
    let (code, dash, err) = cli(dir.path(), &["status"]);
    assert_eq!(code, EXIT_OK, "status failed: {err}");
    assert!(
        dash.contains("Audit    : remediations 0/3 (total 0)"),
        "dash:\n{dash}"
    );

    // 3. Report displays Phase/Audit Verdict/Class in timeline, uses remediations on feature, omits on chore.
    let (code, report, err) = cli(dir.path(), &["report"]);
    assert_eq!(code, EXIT_OK, "report failed: {err}");
    assert!(
        report.contains("remediations=`0/3` (total `0`)"),
        "report:\n{report}"
    );
    assert!(
        report.contains("- **Audit Verdict:** `PASS`"),
        "report timeline missing verdict:\n{report}"
    );
    assert!(
        report.contains("| **Phase:** `AUDITED`"),
        "report timeline missing phase:\n{report}"
    );
    assert!(
        report.contains("| **Class:** `chore`"),
        "report timeline missing class:\n{report}"
    );
    assert!(
        report.contains("  - Governance: class=`chore`, phase=`NONE`\n"),
        "report should omit audit rounds on chore:\n{report}"
    );

    // 4. Handoff delta_events, tail, tail --csv, and audit_digest recent_events all surface phase/verdict/claim.
    let (code, handoff, err) = cli(dir.path(), &["status", "--handoff"]);
    assert_eq!(code, EXIT_OK, "handoff failed: {err}");
    assert!(
        handoff.contains("phase: \"AUDITED\""),
        "handoff delta missing phase:\n{handoff}"
    );
    assert!(
        handoff.contains("audit_verdict: \"PASS:"),
        "handoff delta missing verdict:\n{handoff}"
    );
    assert!(
        handoff.contains("task_class: \"chore\""),
        "handoff delta missing task_class:\n{handoff}"
    );

    let (code, tail_out, err) = cli(dir.path(), &["tail", "-n", "10"]);
    assert_eq!(code, EXIT_OK, "tail failed: {err}");
    assert!(
        tail_out.contains("claim=claim"),
        "tail missing claim:\n{tail_out}"
    );
    assert!(
        tail_out.contains("class=chore"),
        "tail missing class:\n{tail_out}"
    );

    let (code, csv_out, err) = cli(dir.path(), &["tail", "-n", "10", "--csv"]);
    assert_eq!(code, EXIT_OK, "tail --csv failed: {err}");
    assert!(
        csv_out.contains("[AUDITED] [PASS]:"),
        "tail --csv missing verdict summary:\n{csv_out}"
    );

    let (_, frames, _) = run_mcp_session(
        dir.path(),
        &[],
        &[mcp_call(1, "arlog_get_audit_digest", json!({}))],
    );
    let digest = tool_json(&frames[1]);
    let recent = digest["recent_events"].as_array().expect("recent_events");
    assert!(
        recent.iter().any(|e| {
            e["summary"]
                .as_str()
                .is_some_and(|s| s.contains("[AUDITED] [PASS]:"))
        }),
        "audit_digest recent_events missing verdict summary: {recent:?}"
    );

    // 5. Pre-v1.2 task with last_updated_seq = 0 in state.json never emits seq: 0 in MISSING_TASK_RATIONALE.
    let hasher = Blake3Hasher;
    let mut e1 = Event {
        schema_version: 1,
        id: "01OLD000000000000000000001".to_owned(),
        seq: 1,
        ts: "2026-12-01T00:00:00Z".to_owned(),
        session: "2026-12-01-001".to_owned(),
        branch: "main".to_owned(),
        actor: "old-agent".to_owned(),
        model_id: None,
        role: None,
        prev_hash: "GENESIS".to_owned(),
        hash: String::new(),
        detail: EventDetail::StateUpdate {
            task: "old-task".to_owned(),
            status: TaskStatus::Completed,
            evidence: None,
            note: Some("done".to_owned()),
            artifacts: Vec::new(),
            spec_path: None,
            context_files: Vec::new(),
            depends_on: Vec::new(),
            claim: None,
            task_class: None,
            step_contract: None,
            phase: None,
            audit_verdict: None,
            spec_approval_seq: None,
        },
    };
    e1.hash = hasher.compute_event_hash(&e1).unwrap();
    let mut st = SessionState::new_root("2026-12-01-001", "main");
    st.apply_event(&e1);
    // Simulate legacy state.json where last_updated_seq defaulted to 0.
    st.tasks.get_mut("old-task").unwrap().last_updated_seq = 0;
    let d_out = build_audit_digest(&st, &[e1], &hasher, &AuditDigestRequest::default()).unwrap();
    let missing_flag = d_out
        .digest
        .risk_flags
        .iter()
        .find(|f| f.code == RiskFlagCode::MissingTaskRationale)
        .expect("MissingTaskRationale");
    assert_eq!(
        missing_flag.seq,
        Some(1),
        "must resolve last_act seq instead of 0"
    );
}

/// O8: v1.3.0 BLAKE3 backward compatibility & bundled skill / MCP instruction caps.
#[test]
fn o8_v1_3_0_blake3_backward_compat_and_skill_caps() {
    assert!(EMBEDDED_ARLOG_OPS_SKILL.len() <= MAX_EMBEDDED_CORE_SKILL_BYTES);
    assert!(EMBEDDED_ARLOG_CLI_REF.len() <= MAX_EMBEDDED_CLI_REF_BYTES);
    assert!(MCP_INITIALIZE_INSTRUCTIONS.len() <= MAX_MCP_INSTRUCTIONS_BYTES);
    assert!(MCP_READ_ONLY_INSTRUCTIONS.len() <= MAX_MCP_INSTRUCTIONS_BYTES);
    assert!(MCP_AUDITOR_INSTRUCTIONS.len() <= MAX_MCP_INSTRUCTIONS_BYTES);
    assert!(EMBEDDED_ARLOG_OPS_SKILL.contains("arlog_submit_audit_verdict"));
    assert!(EMBEDDED_ARLOG_OPS_SKILL.contains("arlog mode mcp-config"));
    assert!(EMBEDDED_ARLOG_CLI_REF.contains("arlog mode mcp-config"));

    // Verify frozen v1.3.0 FileDiff (no `paths`) and HumanDecision (no `orchestration_mode`)
    // deserialize cleanly and verify identically under Blake3Hasher.
    let hasher = Blake3Hasher;
    let raw_v130_diff = r#"{"schema_version":1,"id":"01M99QHEAHTP2TC8H6BG0MZX76","seq":131,"ts":"2026-12-08T02:25:50Z","session":"2026-12-02-001","branch":"main","actor":"master-orchestrator","prev_hash":"764eadce9a1e3d3f609d8b58e44617ad8e9ba19365ab215b8c5188525aadedc9","hash":"bee4f35e1bd740208e9e910c83295115f99b9d5cb47a908c25973718ea52ead8","type":"file_diff","payload":{"task":"release-v0-2-4","path":"Cargo.toml,Cargo.lock","added":7,"removed":7,"summary":"Bumped workspace package version from 0.2.3 to 0.2.4 across Cargo.toml and Cargo.lock."}}"#;
    let diff_ev: Event = serde_json::from_str(raw_v130_diff).expect("parse v1.3.0 FileDiff");
    assert!(
        hasher.verify_event_hash(&diff_ev).expect("verify"),
        "v1.3.0 FileDiff BLAKE3 hash must remain 100% identical"
    );

    let raw_v130_grant = r#"{"schema_version":1,"id":"01M99NQWMVT5WZQJNCJR1PR9QS","seq":110,"ts":"2026-12-08T01:54:24Z","session":"2026-12-02-001","branch":"main","actor":"dev","prev_hash":"6197ad1c53a4cdfd98332605adc991340c2c8dea71102d2e507ed38aae5e5b49","hash":"f403cdd43022e5e88021a2a83b3bdc1fc6eb05fa64d38b29d8b85d92cc402bb4","type":"human_decision","payload":{"request_id":null,"task":null,"decision":"GRANT_AUTONOMOUS_RUN (max_tasks: 2)","rationale":"Dogfood master_autonomous on arlog v1.3.0 website update","authority_tier":"HUMAN_CLI","session_id":"2026-12-02-001","supersedes_seq":null,"is_proof_waiver":false,"autonomous_grant_tasks":2}}"#;
    let grant_ev: Event = serde_json::from_str(raw_v130_grant).expect("parse v1.3.0 HumanDecision");
    assert!(
        hasher.verify_event_hash(&grant_ev).expect("verify"),
        "v1.3.0 HumanDecision BLAKE3 hash must remain 100% identical"
    );
}

/// RT-HIGH-1 & RT-HIGH-3: Single-path `FileDiff.path` redacts secrets AND redaction-expansion near 512 B clamps cleanly.
#[test]
fn rt_high1_and_high3_file_diff_single_path_redaction_and_expansion_clamp() {
    let dir = init_workspace_with_true_allowlist();
    let long_prefix = "dir/".repeat(124); // 496 bytes
    let expanding_path = format!("{long_prefix}http://a:b@h"); // 509 B <= 512 B, expands >512 B after redaction!

    let (_, frames, _) = run_mcp_session(
        dir.path(),
        &[],
        &[
            mcp_call(
                1,
                "arlog_append_event",
                json!({
                    "actor": "impl",
                    "type": "file_diff",
                    "payload": {
                        "task": "t-redact",
                        "path": "notes/ghp_abcdefghijklmnopqrstuvwxyz1234567890.txt",
                        "added": 1,
                        "removed": 0,
                        "summary": "single path secret"
                    }
                }),
            ),
            mcp_call(
                2,
                "arlog_append_event",
                json!({
                    "actor": "impl",
                    "type": "file_diff",
                    "payload": {
                        "task": "t-redact",
                        "path": expanding_path,
                        "added": 1,
                        "removed": 0,
                        "summary": "near-512B expansion"
                    }
                }),
            ),
            mcp_call(
                3,
                "arlog_append_event",
                json!({
                    "actor": "impl",
                    "type": "file_diff",
                    "payload": {
                        "task": "t-redact",
                        "paths": [expanding_path],
                        "added": 1,
                        "removed": 0,
                        "summary": "paths near-512B expansion"
                    }
                }),
            ),
            // MEDIUM-1: conflicting path vs paths[0] rejected!
            mcp_call(
                4,
                "arlog_append_event",
                json!({
                    "actor": "impl",
                    "type": "file_diff",
                    "payload": {
                        "task": "t-redact",
                        "path": "hidden/smuggled.rs",
                        "paths": ["src/a.rs"],
                        "added": 1,
                        "removed": 0,
                        "summary": "smuggle attempt"
                    }
                }),
            ),
        ],
    );
    assert!(
        !is_tool_error(&frames[1]),
        "single path diff failed: {:?}",
        frames[1]
    );
    let ev1 = tool_json(&frames[1]);
    assert!(
        !ev1["payload"]["path"]
            .as_str()
            .unwrap()
            .contains("ghp_abcdefghijklmnopqrstuvwxyz"),
        "single path secret must be redacted: {ev1}"
    );
    assert!(
        !is_tool_error(&frames[2]),
        "expanding path failed: {:?}",
        frames[2]
    );
    assert!(
        tool_json(&frames[2])["payload"]["path"]
            .as_str()
            .unwrap()
            .len()
            <= 512
    );
    assert!(
        !is_tool_error(&frames[3]),
        "expanding paths[0] failed: {:?}",
        frames[3]
    );
    assert!(
        tool_json(&frames[3])["payload"]["paths"][0]
            .as_str()
            .unwrap()
            .len()
            <= 512
    );
    assert!(
        frames[4]["error"].is_object(),
        "conflicting path + paths[0] must fail"
    );

    let (code, _, err) = cli(dir.path(), &["verify"]);
    assert_eq!(
        code, EXIT_OK,
        "verify failed after clamped redaction: {err}"
    );
}

/// RT-HIGH-2: Post-completion dirty/truncated proof is NEVER downgraded to LOW by older clean completion evidence.
#[test]
fn rt_high2_post_completion_dirty_truncated_proof_not_downgraded() {
    let hasher = Blake3Hasher;
    let make_ev = |seq: u64, prev: &str, actor: &str, detail: EventDetail| -> Event {
        let mut ev = Event {
            schema_version: 1,
            id: format!("01RT20000000000000000000{seq:02}"),
            seq,
            ts: "2026-12-08T00:00:00Z".to_owned(),
            session: "2026-12-08-001".to_owned(),
            branch: "main".to_owned(),
            actor: actor.to_owned(),
            model_id: None,
            role: None,
            prev_hash: prev.to_owned(),
            hash: String::new(),
            detail,
        };
        ev.hash = hasher.compute_event_hash(&ev).unwrap();
        ev
    };

    let clean_git = Some(GitStateBinding::Git {
        head_sha: Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned()),
        is_dirty: false,
        working_tree_digest: "0".repeat(64),
        untracked_policy: UntrackedPolicy::IncludeContent,
        digest_truncated: false,
        mutated_during_proof: false,
    });
    let dirty_trunc_git = Some(GitStateBinding::Git {
        head_sha: Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned()),
        is_dirty: true,
        working_tree_digest: "1".repeat(64),
        untracked_policy: UntrackedPolicy::IncludeContent,
        digest_truncated: true,
        mutated_during_proof: false,
    });

    let e1 = make_ev(
        1,
        "GENESIS",
        "arlog-verifier",
        EventDetail::Proof {
            task: "t1".to_owned(),
            cmd: "true".to_owned(),
            exit_code: 0,
            stage: ProofStage::Green,
            output_snippet: String::new(),
            verified_by_os: true,
            duration_ms: Some(1),
            output_bytes: None,
            output_blake3: None,
            git_state: clean_git,
        },
    );
    let e2 = make_ev(
        2,
        &e1.hash,
        "orch",
        EventDetail::StateUpdate {
            task: "t1".to_owned(),
            status: TaskStatus::Completed,
            evidence: Some(arlog::core::domain::CompletionEvidence::Proof { seq: 1 }),
            note: Some("done".to_owned()),
            artifacts: Vec::new(),
            spec_path: None,
            context_files: Vec::new(),
            depends_on: Vec::new(),
            claim: None,
            task_class: None,
            step_contract: None,
            phase: None,
            audit_verdict: None,
            spec_approval_seq: None,
        },
    );
    // Post-completion dirty+truncated proof #3 (newer than clean proof #1!)
    let e3 = make_ev(
        3,
        &e2.hash,
        "arlog-verifier",
        EventDetail::Proof {
            task: "t1".to_owned(),
            cmd: "true".to_owned(),
            exit_code: 0,
            stage: ProofStage::Green,
            output_snippet: String::new(),
            verified_by_os: true,
            duration_ms: Some(1),
            output_bytes: None,
            output_blake3: None,
            git_state: dirty_trunc_git,
        },
    );

    let mut st = SessionState::new_root("2026-12-08-001", "main");
    st.apply_event(&e1);
    st.apply_event(&e2);
    st.apply_event(&e3);

    let out =
        build_audit_digest(&st, &[e1, e2, e3], &hasher, &AuditDigestRequest::default()).unwrap();
    assert!(
        out.digest
            .risk_flags
            .iter()
            .any(|f| f.code == RiskFlagCode::ProofDigestTruncated
                && f.severity == RiskSeverity::High),
        "post-completion truncated proof must remain HIGH: {:?}",
        out.digest.risk_flags
    );
    assert!(
        out.digest
            .risk_flags
            .iter()
            .any(|f| f.code == RiskFlagCode::ProofDirtyTree && f.severity == RiskSeverity::Medium),
        "post-completion dirty proof must remain MEDIUM: {:?}",
        out.digest.risk_flags
    );
    assert!(
        !out.digest
            .risk_flags
            .iter()
            .any(|f| f.code == RiskFlagCode::SupersededProofRisk),
        "post-completion dirty proof must NOT be falsely downgraded: {:?}",
        out.digest.risk_flags
    );
}

/// RT-HIGH-4: Repeated `arlog mode set` calls preserve earlier orchestrated unroled mutations and exclude human_manual windows.
#[test]
fn rt_high4_multi_transition_mode_set_preserves_unroled_windows() {
    let dir = init_workspace_with_true_allowlist();
    let (code, _, _) = cli(dir.path(), &["mode", "set", "master_autonomous"]);
    assert_eq!(code, EXIT_OK);

    // 2 unroled mutations in first orchestrated window.
    let (_, _, _) = run_mcp_session(
        dir.path(),
        &[],
        &[
            mcp_call(
                1,
                "arlog_append_event",
                json!({"actor": "a", "type": "rationale", "payload": {"decision": "w1-1", "reason": "r"}}),
            ),
            mcp_call(
                2,
                "arlog_append_event",
                json!({"actor": "a", "type": "rationale", "payload": {"decision": "w1-2", "reason": "r"}}),
            ),
        ],
    );

    // Adjust bound via second `mode set master_autonomous` -> must NOT erase w1-1, w1-2!
    let (code, _, _) = cli(
        dir.path(),
        &[
            "mode",
            "set",
            "master_autonomous",
            "--max-audit-rounds",
            "4",
        ],
    );
    assert_eq!(code, EXIT_OK);

    // Switch to human_manual -> 1 unroled mutation in human_manual (must NOT be counted!).
    let (code, _, _) = cli(dir.path(), &["mode", "set", "human_manual"]);
    assert_eq!(code, EXIT_OK);
    let (_, _, _) = run_mcp_session(
        dir.path(),
        &[],
        &[mcp_call(
            1,
            "arlog_append_event",
            json!({"actor": "a", "type": "rationale", "payload": {"decision": "manual", "reason": "r"}}),
        )],
    );

    // Switch back to master_autonomous -> 1 more unroled mutation in second orchestrated window.
    let (code, _, _) = cli(dir.path(), &["mode", "set", "master_autonomous"]);
    assert_eq!(code, EXIT_OK);
    let (_, frames, _) = run_mcp_session(
        dir.path(),
        &[],
        &[
            mcp_call(
                1,
                "arlog_append_event",
                json!({"actor": "a", "type": "rationale", "payload": {"decision": "w2-1", "reason": "r"}}),
            ),
            mcp_call(2, "arlog_get_audit_digest", json!({})),
        ],
    );
    let digest = tool_json(&frames[2]);
    let flag = digest["risk_flags"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["code"] == "UNROLED_ORCHESTRATED_MUTATION")
        .expect("UNROLED_ORCHESTRATED_MUTATION");
    assert!(
        flag["detail"]
            .as_str()
            .unwrap()
            .starts_with("3 Tier-1 mutation(s)"),
        "expected exactly 3 orchestrated unroled mutations (2 in w1 + 1 in w2, 0 in manual), got: {flag}"
    );
}

/// RT-MED-3 & RT-MED-4: Non-object arguments on forbidden role still emit SAE; auditor pinned identity enforced; mcp-config rejects BiDi/tz/bad-model.
#[test]
fn rt_med3_med4_non_object_args_pinned_identity_and_mcp_config_hardening() {
    let dir = init_workspace_with_true_allowlist();

    // 1. Non-object `arguments: []` on `--role implementer` calling `arlog_submit_audit_verdict` -> ROLE_UNAUTHORIZED + SAE!
    let (_, frames, _) = run_mcp_session(
        dir.path(),
        &["--role", "implementer", "--default-actor", "imp-1"],
        &[json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "arlog_submit_audit_verdict",
                "arguments": []
            }
        })],
    );
    assert!(
        is_tool_error(&frames[1]),
        "expected tool error: {:?}",
        frames[1]
    );
    assert_eq!(tool_json(&frames[1])["code"], "ROLE_UNAUTHORIZED");

    // 2. `--role auditor` with pinned --default-actor & --model-id rejects overrides on arlog_submit_audit_verdict.
    let (_, frames, _) = run_mcp_session(
        dir.path(),
        &[
            "--role",
            "auditor",
            "--default-actor",
            "redteam-auditor",
            "--model-id",
            "claude-opus-4",
        ],
        &[
            mcp_call(
                1,
                "arlog_submit_audit_verdict",
                json!({
                    "actor": "spoofed-actor",
                    "task": "t1",
                    "outcome": "PASS",
                    "summary": "spoof"
                }),
            ),
            mcp_call(
                2,
                "arlog_submit_audit_verdict",
                json!({
                    "model_id": "spoofed-model",
                    "task": "t1",
                    "outcome": "PASS",
                    "summary": "spoof"
                }),
            ),
        ],
    );
    assert!(is_tool_error(&frames[1]));
    assert_eq!(tool_json(&frames[1])["code"], "ROLE_UNAUTHORIZED");
    assert!(is_tool_error(&frames[2]));
    assert_eq!(tool_json(&frames[2])["code"], "ROLE_UNAUTHORIZED");

    // 3. `mode mcp-config` rejects BiDi binary, oversized binary, invalid model, and --tz; trims whitespace model.
    let bidi_bin = "arlog\u{202E}evil";
    let (code, _, _) = cli(dir.path(), &["mode", "mcp-config", "--binary", bidi_bin]);
    assert_eq!(code, EXIT_USAGE);
    let huge_bin = "a".repeat(600);
    let (code, _, _) = cli(dir.path(), &["mode", "mcp-config", "--binary", &huge_bin]);
    assert_eq!(code, EXIT_USAGE);
    let (code, _, _) = cli(dir.path(), &["--tz", "UTC", "mode", "mcp-config"]);
    assert_eq!(code, EXIT_USAGE);
    let (code, out, err) = cli(
        dir.path(),
        &["mode", "mcp-config", "--auditor-model", "  claude-opus-4  "],
    );
    assert_eq!(code, EXIT_OK, "trimmed model failed: {err}");
    let cfg: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(
        cfg["mcpServers"]["arlog-auditor"]["args"][6],
        "claude-opus-4"
    );
}
