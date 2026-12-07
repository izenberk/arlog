use std::io::Cursor;
use std::path::Path;

use serde_json::{Value, json};
use tempfile::TempDir;

use arlog::adapters::inbound::cli::skill::{EMBEDDED_ARLOG_CLI_REF, EMBEDDED_ARLOG_OPS_SKILL};
use arlog::adapters::inbound::cli::{EXIT_OK, EXIT_USAGE, run_cli, run_cli_with_stdin};
use arlog::adapters::outbound::Blake3Hasher;
use arlog::core::domain::{
    Event, MAX_ARTIFACT_PATH_BYTES, MAX_EMBEDDED_CLI_REF_BYTES, MAX_EMBEDDED_CORE_SKILL_BYTES,
    MAX_RECLAIM_REASON_BYTES, MAX_TASK_CONTEXT_FILES, MAX_TASK_DEPENDS_ON, SessionState,
    TaskStatus,
};
use arlog::core::ports::Hasher;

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

fn is_tool_error(frame: &Value) -> bool {
    frame["result"]["isError"].as_bool().unwrap_or(false)
}

fn init_workspace_with_echo_allowlist() -> TempDir {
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

/// O1: Task-scoped handoff strictly respects byte budget (2048 B and 512 B), valid UTF-8,
/// prioritizes safety-critical gates/alerts, and excludes unrelated tasks.
#[test]
fn o1_task_scoped_handoff_budget_and_priority() {
    let dir = init_workspace_with_echo_allowlist();
    let long_goal = format!("เป้าหมายสำคัญ-{}", "x".repeat(300));
    let (code, _, err) = cli(dir.path(), &["goal", &long_goal]);
    assert_eq!(code, EXIT_OK, "goal failed: {err}");

    // Seed 10 unrelated tasks + 1 target task with 16 context files, 8 deps, rationale, gate, claim
    let mut reqs = Vec::new();
    let mut id = 1i64;
    for i in 0..10 {
        reqs.push(mcp_call(
            id,
            "arlog_append_event",
            json!({
                "actor": "setup-agent",
                "type": "state_update",
                "payload": {
                    "task": format!("unrelated-task-{i}"),
                    "status": "CANCELLED",
                    "note": format!("archived task {i}")
                }
            }),
        ));
        id += 1;
    }

    let context_files: Vec<String> = (0..MAX_TASK_CONTEXT_FILES)
        .map(|i| format!("src/module_{i}/handler_impl_{i}.rs"))
        .collect();
    let depends_on: Vec<String> = (0..MAX_TASK_DEPENDS_ON)
        .map(|i| {
            if i == 0 {
                "unrelated-task-0".to_owned()
            } else {
                format!("planned-dep-{i}")
            }
        })
        .collect();

    reqs.push(mcp_call(
        id,
        "arlog_append_event",
        json!({
            "actor": "worker-alpha",
            "type": "state_update",
            "payload": {
                "task": "slice-18-target",
                "status": "IN_PROGRESS",
                "spec_path": "docs/specs/18-cross-session-context-bus.md",
                "context_files": context_files,
                "depends_on": depends_on,
                "claim": { "action": "claim" }
            }
        }),
    ));
    id += 1;

    reqs.push(mcp_call(
        id,
        "arlog_append_event",
        json!({
            "actor": "worker-alpha",
            "type": "rationale",
            "payload": {
                "task": "slice-18-target",
                "decision": "ใช้ task-scoped YAML packer ที่รองรับภาษาไทยได้อย่างปลอดภัย",
                "reason": "Cuts cold-start context size by >80%"
            }
        }),
    ));
    id += 1;

    // Trigger a TaskClaimViolation security alert so it appears in Tier 1
    reqs.push(mcp_call(
        id,
        "arlog_append_event",
        json!({
            "actor": "rogue-worker",
            "type": "file_diff",
            "payload": {
                "task": "slice-18-target",
                "path": "src/lib.rs",
                "added": 1,
                "removed": 0,
                "summary": "unauthorized edit"
            }
        }),
    ));
    id += 1;

    // Add a blocking human gate on the target task
    reqs.push(mcp_call(
        id,
        "arlog_request_human",
        json!({
            "actor": "worker-alpha",
            "request_id": "req-gate-18",
            "task": "slice-18-target",
            "intent": "AUTHORIZE",
            "question": "Approve production rollout?",
            "blocking": true
        }),
    ));
    id += 1;

    // Request default 2048 B and tight 512 B task handoffs
    reqs.push(mcp_call(
        id,
        "arlog_get_state",
        json!({ "task": "slice-18-target" }),
    ));
    id += 1;
    reqs.push(mcp_call(
        id,
        "arlog_get_state",
        json!({ "task": "slice-18-target", "max_bytes": 512 }),
    ));

    let (code, frames, stderr) = run_mcp_session(dir.path(), &[], &reqs);
    assert_eq!(code, EXIT_OK, "mcp stderr: {stderr}");

    let handoff_2k = tool_text(&frames[frames.len() - 2]);
    assert!(
        handoff_2k.len() <= 2_048,
        "2k handoff exceeded 2048 B: {} B",
        handoff_2k.len()
    );
    assert!(handoff_2k.contains("task: \"slice-18-target\""));
    assert!(handoff_2k.contains("actor: \"worker-alpha\""));
    assert!(handoff_2k.contains("req-gate-18"));
    assert!(handoff_2k.contains("TASK_CLAIM_VIOLATION"));
    assert!(handoff_2k.contains("spec_path: \"docs/specs/18-cross-session-context-bus.md\""));
    assert!(handoff_2k.contains("UNRESOLVED"));
    assert!(handoff_2k.contains("latest_rationale:"));
    // Unrelated tasks (not in depends_on) must be excluded
    assert!(!handoff_2k.contains("unrelated-task-9"));

    let handoff_512 = tool_text(&frames[frames.len() - 1]);
    assert!(
        handoff_512.len() <= 512,
        "512 B handoff exceeded 512 B: {} B\n{}",
        handoff_512.len(),
        handoff_512
    );
    assert!(handoff_512.contains("task: \"slice-18-target\""));
    assert!(handoff_512.contains("worker-alpha"));
    assert!(
        handoff_512.contains("req-gate-18") || handoff_512.contains("pending_gates"),
        "tight budget must preserve gate signal: {handoff_512}"
    );
    assert!(
        handoff_512.contains("TASK_CLAIM_VIOLATION") || handoff_512.contains("security_alerts"),
        "tight budget must preserve security alert signal: {handoff_512}"
    );

    // Also verify CLI `arlog status --task ... --max-bytes 512`
    let (code, cli_out, cli_err) = cli(
        dir.path(),
        &["status", "--task", "slice-18-target", "--max-bytes", "512"],
    );
    assert_eq!(code, EXIT_OK, "cli status --task failed: {cli_err}");
    assert_eq!(cli_out, handoff_512);
}

/// O2: Unknown task fails closed (TASK_NOT_FOUND), invalid max_bytes/flags fail closed,
/// JSON TaskContextPacket resolves dependencies, and `--read-only` permits reads while blocking writes.
#[test]
fn o2_task_scoped_json_fail_closed_and_readonly_mcp() {
    let dir = init_workspace_with_echo_allowlist();
    let (code, _, err) = cli(dir.path(), &["prove", "--task", "dep-done", "--", "true"]);
    assert_eq!(code, EXIT_OK, "prove failed: {err}");

    let setup = vec![
        mcp_call(
            1,
            "arlog_append_event",
            json!({
                "actor": "master",
                "type": "state_update",
                "payload": {
                    "task": "dep-done",
                    "status": "COMPLETED",
                    "evidence": { "kind": "proof", "seq": 1 }
                }
            }),
        ),
        mcp_call(
            2,
            "arlog_append_event",
            json!({
                "actor": "master",
                "type": "state_update",
                "payload": {
                    "task": "dep-wip",
                    "status": "IN_PROGRESS"
                }
            }),
        ),
        mcp_call(
            3,
            "arlog_append_event",
            json!({
                "actor": "master",
                "type": "state_update",
                "payload": {
                    "task": "main-task",
                    "status": "IN_PROGRESS",
                    "spec_path": "docs/specs/18-cross-session-context-bus.md",
                    "context_files": ["src/core/domain/state.rs"],
                    "depends_on": ["dep-done", "dep-wip", "dep-future"]
                }
            }),
        ),
    ];
    let (code, frames, stderr) = run_mcp_session(dir.path(), &[], &setup);
    assert_eq!(code, EXIT_OK, "setup mcp stderr: {stderr}");
    for f in &frames[1..] {
        assert!(!is_tool_error(f), "setup error: {f}");
    }

    // Run all read-only & validation checks under `arlog mcp --read-only`
    let ro_reqs = vec![
        mcp_call(1, "arlog_get_state", json!({ "task": "missing-task" })),
        mcp_call(
            2,
            "arlog_get_state",
            json!({ "task": "main-task", "max_bytes": 511 }),
        ),
        mcp_call(
            3,
            "arlog_get_state",
            json!({ "task": "main-task", "max_bytes": 8193 }),
        ),
        mcp_call(4, "arlog_get_state", json!({ "max_bytes": 2048 })),
        mcp_call(
            5,
            "arlog_get_state",
            json!({ "task": "main-task", "format": "json", "max_bytes": 2048 }),
        ),
        mcp_call(
            6,
            "arlog_get_state",
            json!({ "task": "main-task", "tail_limit": 5 }),
        ),
        mcp_call(
            7,
            "arlog_get_state",
            json!({ "task": "main-task", "format": "json" }),
        ),
        mcp_call(8, "arlog_get_state", json!({ "task": "main-task" })),
        mcp_call(
            9,
            "arlog_append_event",
            json!({
                "type": "state_update",
                "payload": {
                    "task": "main-task",
                    "status": "IN_PROGRESS",
                    "claim": { "action": "claim" }
                }
            }),
        ),
    ];
    let (code, frames, stderr) = run_mcp_session(dir.path(), &["--read-only"], &ro_reqs);
    assert_eq!(code, EXIT_OK, "ro mcp stderr: {stderr}");

    // 1: missing task -> TASK_NOT_FOUND
    assert!(is_tool_error(&frames[1]));
    let err1: Value = serde_json::from_str(tool_text(&frames[1])).unwrap();
    assert_eq!(err1["code"], "TASK_NOT_FOUND");

    // 2..=6: invalid bounds/combinations -> INVALID_INPUT
    for (idx, frame) in frames.iter().enumerate().take(7).skip(2) {
        assert!(is_tool_error(frame), "expected error at idx {idx}");
        let err: Value = serde_json::from_str(tool_text(frame)).unwrap();
        assert_eq!(err["code"], "INVALID_INPUT", "at idx {idx}: {err}");
    }

    // 7: JSON TaskContextPacket
    assert!(!is_tool_error(&frames[7]));
    let pkt: Value = serde_json::from_str(tool_text(&frames[7])).unwrap();
    assert_eq!(pkt["task"], "main-task");
    assert_eq!(
        pkt["record"]["spec_path"],
        "docs/specs/18-cross-session-context-bus.md"
    );
    let deps = pkt["dependencies"].as_array().unwrap();
    assert_eq!(deps.len(), 3);
    assert_eq!(deps[0]["status"], "COMPLETED");
    assert_eq!(deps[1]["status"], "IN_PROGRESS");
    assert!(deps[2]["status"].is_null());

    // 8: YAML task handoff works in read-only mode
    assert!(!is_tool_error(&frames[8]));
    assert!(tool_text(&frames[8]).contains("task: \"main-task\""));

    // 9: Claim write blocked in read-only mode
    assert!(is_tool_error(&frames[9]));
    let err9: Value = serde_json::from_str(tool_text(&frames[9])).unwrap();
    assert_eq!(err9["code"], "READ_ONLY_MODE");

    // CLI `--max-bytes` without `--task` exits with usage error
    let (code, _, _) = cli(dir.path(), &["status", "--max-bytes", "1024"]);
    assert_eq!(code, EXIT_USAGE);
}

/// O3: Structured context pointers validation, deduplication, and session rollover carryover.
#[test]
fn o3_structured_context_pointers_bounds_and_rollover() {
    let dir = init_workspace_with_echo_allowlist();
    let too_many_files: Vec<String> = (0..=MAX_TASK_CONTEXT_FILES)
        .map(|i| format!("src/f{i}.rs"))
        .collect();
    let too_many_deps: Vec<String> = (0..=MAX_TASK_DEPENDS_ON)
        .map(|i| format!("dep-{i}"))
        .collect();
    let long_path = "a".repeat(MAX_ARTIFACT_PATH_BYTES + 1);

    let reqs = vec![
        // Self dependency rejected
        mcp_call(
            1,
            "arlog_append_event",
            json!({
                "type": "state_update",
                "payload": {
                    "task": "t-self",
                    "status": "IN_PROGRESS",
                    "depends_on": ["t-self"]
                }
            }),
        ),
        // >16 context files rejected
        mcp_call(
            2,
            "arlog_append_event",
            json!({
                "type": "state_update",
                "payload": {
                    "task": "t-bounds",
                    "status": "IN_PROGRESS",
                    "context_files": too_many_files
                }
            }),
        ),
        // >8 deps rejected
        mcp_call(
            3,
            "arlog_append_event",
            json!({
                "type": "state_update",
                "payload": {
                    "task": "t-bounds",
                    "status": "IN_PROGRESS",
                    "depends_on": too_many_deps
                }
            }),
        ),
        // >512 B spec_path rejected
        mcp_call(
            4,
            "arlog_append_event",
            json!({
                "type": "state_update",
                "payload": {
                    "task": "t-bounds",
                    "status": "IN_PROGRESS",
                    "spec_path": long_path
                }
            }),
        ),
        // Control char in context_files rejected
        mcp_call(
            5,
            "arlog_append_event",
            json!({
                "type": "state_update",
                "payload": {
                    "task": "t-bounds",
                    "status": "IN_PROGRESS",
                    "context_files": ["src/bad\npath.rs"]
                }
            }),
        ),
        // Valid pointers with duplicates (deduplicated) + claim
        mcp_call(
            6,
            "arlog_append_event",
            json!({
                "actor": "worker-1",
                "type": "state_update",
                "payload": {
                    "task": "carry-task",
                    "status": "IN_PROGRESS",
                    "spec_path": "docs/specs/18-cross-session-context-bus.md",
                    "context_files": ["src/a.rs", "src/b.rs", "src/a.rs"],
                    "depends_on": ["dep-1", "dep-2", "dep-1"],
                    "claim": { "action": "claim" }
                }
            }),
        ),
    ];

    let (code, frames, stderr) = run_mcp_session(dir.path(), &[], &reqs);
    assert_eq!(code, EXIT_OK, "mcp stderr: {stderr}");
    for (idx, frame) in frames.iter().enumerate().take(6).skip(1) {
        assert!(is_tool_error(frame), "expected invalid input at {idx}");
        let err: Value = serde_json::from_str(tool_text(frame)).unwrap();
        assert_eq!(err["code"], "INVALID_INPUT");
    }
    assert!(!is_tool_error(&frames[6]));

    // Roll over session with --carry-open: pointers carry over, stale claim does NOT carry over
    let (code, _, err) = cli(dir.path(), &["session", "new", "--carry-open"]);
    assert_eq!(code, EXIT_OK, "session rollover failed: {err}");

    let (code, json_out, err) = cli(dir.path(), &["status", "--task", "carry-task", "--json"]);
    assert_eq!(code, EXIT_OK, "status --task --json failed: {err}");
    let pkt: Value = serde_json::from_str(&json_out).unwrap();
    assert_eq!(
        pkt["record"]["spec_path"],
        "docs/specs/18-cross-session-context-bus.md"
    );
    assert_eq!(
        pkt["record"]["context_files"],
        json!(["src/a.rs", "src/b.rs"])
    );
    assert_eq!(pkt["record"]["depends_on"], json!(["dep-1", "dep-2"]));
    assert!(
        pkt["record"]["claim"].is_null(),
        "stale claim must not carry over across session rollover"
    );
}

/// O4 & O5: Single-writer claim, idempotent re-claim, anti-swarm cap (1 active claim/branch),
/// unauthorized mutation guard across StateUpdate/FileDiff/Rationale/Release, SecurityAudit
/// propagation to Master handoff + Human dashboard + AuditDigest, and auto-release on completion.
#[test]
fn o4_o5_single_writer_claim_anti_swarm_guard_and_auto_release() {
    let dir = init_workspace_with_echo_allowlist();

    let reqs = vec![
        // worker-a claims task-1
        mcp_call(
            1,
            "arlog_append_event",
            json!({
                "actor": "worker-a",
                "type": "state_update",
                "payload": {
                    "task": "task-1",
                    "status": "IN_PROGRESS",
                    "claim": { "action": "claim" }
                }
            }),
        ),
        // worker-a idempotent re-claim on task-1 succeeds
        mcp_call(
            2,
            "arlog_append_event",
            json!({
                "actor": "worker-a",
                "type": "state_update",
                "payload": {
                    "task": "task-1",
                    "status": "IN_PROGRESS",
                    "claim": { "action": "claim" }
                }
            }),
        ),
        // worker-b claiming task-1 -> TASK_CLAIM_CONFLICT
        mcp_call(
            3,
            "arlog_append_event",
            json!({
                "actor": "worker-b",
                "type": "state_update",
                "payload": {
                    "task": "task-1",
                    "status": "IN_PROGRESS",
                    "claim": { "action": "claim" }
                }
            }),
        ),
        // Anti-swarm: worker-a attempting second concurrent claim on task-2 -> ACTIVE_CLAIM_LIMIT_EXCEEDED
        mcp_call(
            4,
            "arlog_append_event",
            json!({
                "actor": "worker-a",
                "type": "state_update",
                "payload": {
                    "task": "task-2",
                    "status": "IN_PROGRESS",
                    "claim": { "action": "claim" }
                }
            }),
        ),
        // worker-b unauthorized StateUpdate, FileDiff, Rationale, Release on task-1
        mcp_call(
            5,
            "arlog_append_event",
            json!({
                "actor": "worker-b",
                "type": "state_update",
                "payload": { "task": "task-1", "status": "IN_PROGRESS", "note": "hijack" }
            }),
        ),
        mcp_call(
            6,
            "arlog_append_event",
            json!({
                "actor": "worker-b",
                "type": "file_diff",
                "payload": { "task": "task-1", "path": "src/a.rs", "added": 1, "removed": 0, "summary": "hijack" }
            }),
        ),
        mcp_call(
            7,
            "arlog_append_event",
            json!({
                "actor": "worker-b",
                "type": "rationale",
                "payload": { "task": "task-1", "decision": "hijack", "reason": "nope" }
            }),
        ),
        mcp_call(
            8,
            "arlog_append_event",
            json!({
                "actor": "worker-b",
                "type": "state_update",
                "payload": {
                    "task": "task-1",
                    "status": "IN_PROGRESS",
                    "claim": { "action": "release" }
                }
            }),
        ),
        // Audit digest shows TASK_CLAIM_VIOLATION
        mcp_call(9, "arlog_get_audit_digest", json!({})),
        // worker-a runs proof and completes task-1 -> auto-releases claim
        mcp_call(
            10,
            "arlog_run_proof",
            json!({ "task": "task-1", "program": "true", "args": [] }),
        ),
    ];

    let (code, frames, stderr) = run_mcp_session(dir.path(), &[], &reqs);
    assert_eq!(code, EXIT_OK, "mcp stderr: {stderr}");
    assert!(!is_tool_error(&frames[1]));
    assert!(!is_tool_error(&frames[2]));

    let err3: Value = serde_json::from_str(tool_text(&frames[3])).unwrap();
    assert_eq!(err3["code"], "TASK_CLAIM_CONFLICT");

    let err4: Value = serde_json::from_str(tool_text(&frames[4])).unwrap();
    assert_eq!(err4["code"], "ACTIVE_CLAIM_LIMIT_EXCEEDED");

    for (idx, frame) in frames.iter().enumerate().take(9).skip(5) {
        assert!(is_tool_error(frame));
        let err: Value = serde_json::from_str(tool_text(frame)).unwrap();
        assert_eq!(err["code"], "UNAUTHORIZED_TASK_MUTATION", "idx {idx}");
    }

    let digest: Value = serde_json::from_str(tool_text(&frames[9])).unwrap();
    assert!(
        digest["risk_flags"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["code"] == "TASK_CLAIM_VIOLATION" && f["severity"] == "HIGH"),
        "expected TASK_CLAIM_VIOLATION in audit digest: {digest}"
    );

    let proof_ev: Value = serde_json::from_str(tool_text(&frames[10])).unwrap();
    let proof_seq = proof_ev["seq"].as_u64().unwrap();

    // Human dashboard shows both claim holder and TASK_CLAIM_VIOLATION alert
    let (code, dash, err) = cli(dir.path(), &["status"]);
    assert_eq!(code, EXIT_OK, "status failed: {err}");
    assert!(dash.contains("Claim    : worker-a"));
    assert!(dash.contains("TASK_CLAIM_VIOLATION"));

    // Complete task-1 -> auto-release -> terminal claim rejected -> task-2 now claimable!
    let reqs2 = vec![
        mcp_call(
            1,
            "arlog_append_event",
            json!({
                "actor": "worker-a",
                "type": "state_update",
                "payload": {
                    "task": "task-1",
                    "status": "COMPLETED",
                    "evidence": { "kind": "proof", "seq": proof_seq }
                }
            }),
        ),
        mcp_call(
            2,
            "arlog_append_event",
            json!({
                "actor": "worker-b",
                "type": "state_update",
                "payload": {
                    "task": "task-1",
                    "status": "IN_PROGRESS",
                    "claim": { "action": "claim" }
                }
            }),
        ),
        mcp_call(
            3,
            "arlog_append_event",
            json!({
                "actor": "worker-b",
                "type": "state_update",
                "payload": {
                    "task": "task-2",
                    "status": "IN_PROGRESS",
                    "claim": { "action": "claim" }
                }
            }),
        ),
    ];
    let (code, frames2, stderr) = run_mcp_session(dir.path(), &[], &reqs2);
    assert_eq!(code, EXIT_OK, "mcp2 stderr: {stderr}");
    assert!(!is_tool_error(&frames2[1]));
    // Re-claiming completed task-1 fails closed
    assert!(is_tool_error(&frames2[2]));
    let err2: Value = serde_json::from_str(tool_text(&frames2[2])).unwrap();
    assert_eq!(err2["code"], "INVALID_INPUT");
    // task-2 is now claimable by worker-b
    assert!(!is_tool_error(&frames2[3]));
}

/// O6: Audited forced reclaim requires non-empty bounded reason, redacts secrets,
/// surfaces in handoff/dashboard/audit digest, and works via CLI `arlog claim`.
#[test]
fn o6_audited_forced_reclaim_secret_redaction_and_cli_claim() {
    let dir = init_workspace_with_echo_allowlist();
    let oversized_reason = "r".repeat(MAX_RECLAIM_REASON_BYTES + 1);

    let reqs = vec![
        mcp_call(
            1,
            "arlog_append_event",
            json!({
                "actor": "worker-crashed",
                "type": "state_update",
                "payload": {
                    "task": "task-reclaim",
                    "status": "IN_PROGRESS",
                    "claim": { "action": "claim" }
                }
            }),
        ),
        // Empty reason rejected
        mcp_call(
            2,
            "arlog_append_event",
            json!({
                "actor": "master-agent",
                "type": "state_update",
                "payload": {
                    "task": "task-reclaim",
                    "status": "IN_PROGRESS",
                    "claim": { "action": "reclaim", "reason": "   " }
                }
            }),
        ),
        // Oversized reason rejected
        mcp_call(
            3,
            "arlog_append_event",
            json!({
                "actor": "master-agent",
                "type": "state_update",
                "payload": {
                    "task": "task-reclaim",
                    "status": "IN_PROGRESS",
                    "claim": { "action": "reclaim", "reason": oversized_reason }
                }
            }),
        ),
        // Reclaiming a DIFFERENT task while task-reclaim is claimed fails anti-swarm check
        mcp_call(
            4,
            "arlog_append_event",
            json!({
                "actor": "master-agent",
                "type": "state_update",
                "payload": {
                    "task": "other-task",
                    "status": "IN_PROGRESS",
                    "claim": { "action": "reclaim", "reason": "trying to bypass anti-swarm" }
                }
            }),
        ),
        // Valid forced reclaim with secret in reason (must be redacted!)
        mcp_call(
            5,
            "arlog_append_event",
            json!({
                "actor": "master-agent",
                "type": "state_update",
                "payload": {
                    "task": "task-reclaim",
                    "status": "IN_PROGRESS",
                    "claim": {
                        "action": "reclaim",
                        "reason": "worker-crashed died holding ghp_1234567890abcdef1234567890abcdef1234"
                    }
                }
            }),
        ),
        mcp_call(6, "arlog_get_state", json!({ "task": "task-reclaim" })),
        mcp_call(7, "arlog_get_audit_digest", json!({})),
    ];

    let (code, frames, stderr) = run_mcp_session(dir.path(), &[], &reqs);
    assert_eq!(code, EXIT_OK, "mcp stderr: {stderr}");
    assert!(!is_tool_error(&frames[1]));
    assert!(is_tool_error(&frames[2]));
    assert!(is_tool_error(&frames[3]));
    let err4: Value = serde_json::from_str(tool_text(&frames[4])).unwrap();
    assert_eq!(err4["code"], "ACTIVE_CLAIM_LIMIT_EXCEEDED");
    assert!(!is_tool_error(&frames[5]));

    let task_handoff = tool_text(&frames[6]);
    assert!(task_handoff.contains("actor: \"master-agent\""));
    assert!(task_handoff.contains("last_reclaim:"));
    assert!(task_handoff.contains("from: \"worker-crashed\""));
    assert!(
        !task_handoff.contains("ghp_1234567890abcdef1234567890abcdef1234"),
        "secret leaked in task handoff: {task_handoff}"
    );
    assert!(task_handoff.contains("[REDACTED:"));

    let digest: Value = serde_json::from_str(tool_text(&frames[7])).unwrap();
    assert!(
        digest["risk_flags"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["code"] == "FORCED_CLAIM_RECLAIM" && f["severity"] == "MEDIUM"),
        "expected FORCED_CLAIM_RECLAIM in digest: {digest}"
    );

    // Dashboard surfaces reclaim
    let (code, dash, err) = cli(dir.path(), &["status"]);
    assert_eq!(code, EXIT_OK, "status failed: {err}");
    assert!(dash.contains("Reclaim  :"));
    assert!(!dash.contains("ghp_1234567890abcdef1234567890abcdef1234"));

    // Tier-2 CLI `arlog claim` release & reclaim
    let (code, _, err) = cli(dir.path(), &["claim", "task-reclaim", "--release"]);
    assert_eq!(code, EXIT_OK, "cli claim --release failed: {err}");

    let (code, _, err) = cli(
        dir.path(),
        &[
            "claim",
            "task-reclaim",
            "--reclaim",
            "--reason",
            "human operator taking over",
            "--actor",
            "human-ops",
        ],
    );
    assert_eq!(code, EXIT_OK, "cli claim --reclaim failed: {err}");

    let (code, json_out, err) = cli(dir.path(), &["status", "--task", "task-reclaim", "--json"]);
    assert_eq!(code, EXIT_OK, "status json failed: {err}");
    let pkt: Value = serde_json::from_str(&json_out).unwrap();
    assert_eq!(pkt["record"]["claim"]["actor"], "human-ops");
    assert_eq!(pkt["record"]["last_reclaim"]["to_actor"], "human-ops");
}

/// O7: Slim bundled skill (`<= 8 KiB`), companion CLI ref (`<= 16 KiB`),
/// `arlog skill print [--cli-ref]`, and symlink-safe atomic install of both files.
#[test]
fn o7_slim_skill_and_symlink_safe_install() {
    assert!(EMBEDDED_ARLOG_OPS_SKILL.len() <= MAX_EMBEDDED_CORE_SKILL_BYTES);
    assert!(EMBEDDED_ARLOG_CLI_REF.len() <= MAX_EMBEDDED_CLI_REF_BYTES);

    let dir = TempDir::new().expect("tempdir");

    let (code, core_out, err) = cli(dir.path(), &["skill", "print"]);
    assert_eq!(code, EXIT_OK, "skill print failed: {err}");
    assert_eq!(core_out, EMBEDDED_ARLOG_OPS_SKILL);

    let (code, cli_ref_out, err) = cli(dir.path(), &["skill", "print", "--cli-ref"]);
    assert_eq!(code, EXIT_OK, "skill print --cli-ref failed: {err}");
    assert_eq!(cli_ref_out, EMBEDDED_ARLOG_CLI_REF);

    let install_root = dir.path().join("installed");
    let (code, _, err) = cli(
        dir.path(),
        &["skill", "install", "--dir", install_root.to_str().unwrap()],
    );
    assert_eq!(code, EXIT_OK, "skill install failed: {err}");

    let installed_skill = install_root.join("arlog-ops").join("SKILL.md");
    let installed_ref = install_root
        .join("arlog-ops")
        .join("references")
        .join("cli.md");
    assert_eq!(
        std::fs::read_to_string(&installed_skill).unwrap(),
        EMBEDDED_ARLOG_OPS_SKILL
    );
    assert_eq!(
        std::fs::read_to_string(&installed_ref).unwrap(),
        EMBEDDED_ARLOG_CLI_REF
    );

    // Re-install without --force fails closed; with --force succeeds
    let (code, _, _) = cli(
        dir.path(),
        &["skill", "install", "--dir", install_root.to_str().unwrap()],
    );
    assert_ne!(code, EXIT_OK);
    let (code, _, err) = cli(
        dir.path(),
        &[
            "skill",
            "install",
            "--dir",
            install_root.to_str().unwrap(),
            "--force",
        ],
    );
    assert_eq!(code, EXIT_OK, "skill install --force failed: {err}");

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        // Symlink at references/ rejected even with --force
        let sym_root = dir.path().join("sym_refs");
        let outside = dir.path().join("outside_dir");
        std::fs::create_dir_all(sym_root.join("arlog-ops")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        symlink(&outside, sym_root.join("arlog-ops").join("references")).unwrap();
        let (code, _, _) = cli(
            dir.path(),
            &[
                "skill",
                "install",
                "--dir",
                sym_root.to_str().unwrap(),
                "--force",
            ],
        );
        assert_eq!(code, EXIT_USAGE);
        assert!(!outside.join("cli.md").exists());

        // Symlink at references/cli.md rejected even with --force
        let sym_file_root = dir.path().join("sym_cli_file");
        let victim = dir.path().join("victim.txt");
        std::fs::write(&victim, "untouched").unwrap();
        std::fs::create_dir_all(sym_file_root.join("arlog-ops").join("references")).unwrap();
        symlink(
            &victim,
            sym_file_root
                .join("arlog-ops")
                .join("references")
                .join("cli.md"),
        )
        .unwrap();
        let (code, _, _) = cli(
            dir.path(),
            &[
                "skill",
                "install",
                "--dir",
                sym_file_root.to_str().unwrap(),
                "--force",
            ],
        );
        assert_eq!(code, EXIT_USAGE);
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "untouched");
    }
}

/// O8: Legacy v1.2 JSONL event & SessionState JSON deserialize cleanly with identical BLAKE3 hashes.
#[test]
fn o8_legacy_v1_2_compat_and_hash_chain_stability() {
    let hasher = Blake3Hasher;
    let legacy_event_json = json!({
        "schema_version": 1,
        "id": "01JLEGACY00000000000000001",
        "seq": 1,
        "ts": "2026-12-06T10:00:00Z",
        "session": "2026-12-06-001",
        "branch": "main",
        "actor": "agent-mcp",
        "prev_hash": "GENESIS",
        "hash": "",
        "type": "state_update",
        "payload": {
            "task": "legacy-task",
            "status": "IN_PROGRESS",
            "evidence": null,
            "note": "started in v1.2"
        }
    });

    let mut ev: Event = serde_json::from_value(legacy_event_json).expect("legacy event parses");
    ev.hash = hasher.compute_event_hash(&ev).expect("compute hash");
    assert!(hasher.verify_event_hash(&ev).expect("verify hash"));

    // Serialized payload must omit all new optional fields so canonical JSON matches v1.2
    let reserialized: Value = serde_json::to_value(&ev).unwrap();
    let payload = reserialized["payload"].as_object().unwrap();
    assert!(!payload.contains_key("spec_path"));
    assert!(!payload.contains_key("context_files"));
    assert!(!payload.contains_key("depends_on"));
    assert!(!payload.contains_key("claim"));

    let legacy_state_json = json!({
        "schema_version": 1,
        "session_id": "2026-12-06-001",
        "branch": "main",
        "parent_branch": null,
        "fork_seq": null,
        "anchor_hash": "GENESIS",
        "last_seq": 1,
        "last_hash": ev.hash,
        "current_goal": "Legacy goal",
        "tasks": {
            "legacy-task": {
                "status": "IN_PROGRESS",
                "latest_proof_seq": null,
                "latest_proof_stage": null,
                "latest_proof_verified": false,
                "latest_rationale_seq": null,
                "modified_files": [],
                "attempts": 0,
                "last_error": null,
                "completion_evidence": null
            }
        },
        "pending_gates": {},
        "decisions": {},
        "sae_windows": {},
        "halted": false,
        "halt_reason": null
    });

    let state: SessionState =
        serde_json::from_value(legacy_state_json).expect("legacy state parses");
    let rec = state.tasks.get("legacy-task").unwrap();
    assert_eq!(rec.status, TaskStatus::InProgress);
    assert!(rec.spec_path.is_none());
    assert!(rec.context_files.is_empty());
    assert!(rec.depends_on.is_empty());
    assert!(rec.claim.is_none());
    assert!(rec.last_reclaim.is_none());
    assert!(rec.latest_rationale_summary.is_none());
}

/// RT-HIGH-1: Worst-case 512 B budget with quote-filled identifiers, halted banner,
/// blocking gate, and security alerts never starves Tier-0/Tier-1 or emits invalid YAML.
#[test]
fn rt_high1_tight_512b_quote_starvation_and_valid_yaml_gate_fallback() {
    use arlog::adapters::outbound::TextProjector;
    use arlog::core::domain::{
        A2HIntent, PendingHumanGate, SaeRateWindow, SecurityViolation, TaskClaim, TaskRecord,
    };
    use arlog::core::ports::Projector;

    let mut state = SessionState::new_root("2026-12-07-001", "main");
    state.halted = true;
    state.halt_reason = Some("\"".repeat(80));
    state.last_seq = 42;
    let evil_task = "\"".repeat(48);
    let evil_actor = "\\".repeat(48);
    state.tasks.insert(
        evil_task.clone(),
        TaskRecord {
            status: TaskStatus::Blocked,
            latest_proof_seq: None,
            latest_proof_stage: None,
            latest_proof_verified: false,
            latest_proof_git: None,
            latest_rationale_seq: None,
            latest_rationale_summary: None,
            modified_files: Vec::new(),
            spec_path: Some("docs/specs/18-cross-session-context-bus.md".to_owned()),
            context_files: Vec::new(),
            depends_on: Vec::new(),
            claim: Some(TaskClaim {
                actor: evil_actor,
                session_id: "2026-12-07-001".to_owned(),
                claimed_seq: 10,
            }),
            last_reclaim: None,
            attempts: 0,
            failed_proofs: 0,
            last_failed_proof_seq: None,
            last_updated_seq: 42,
            last_error: None,
            completion_evidence: None,
            task_class: arlog::core::domain::TaskClass::Feature,
            step_contract_enabled: false,
            phase: None,
            implemented_seq: None,
            implemented_proof_seq: None,
            implemented_actor: None,
            implemented_model: None,
            last_remediation_seq: None,
            implementer_actors: Vec::new(),
            implementer_actors_overflow: false,
            implementer_models: Vec::new(),
            implementer_models_overflow: false,
            audit_round_in_window: 0,
            total_audit_rounds: 0,
            latest_audit_verdict: None,
            circuit_breaker_gate_id: None,
            lineage: Vec::new(),
            lineage_omitted: 0,
        },
    );
    state.pending_gates.insert(
        "req-tight-1".to_owned(),
        PendingHumanGate {
            request_id: "req-tight-1".to_owned(),
            task: evil_task.clone(),
            intent: A2HIntent::Authorize,
            question: "Approve?".repeat(40),
            options: Vec::new(),
            blocking: true,
            requested_seq: 41,
        },
    );
    state.sae_windows.insert(
        SecurityViolation::TaskClaimViolation,
        SaeRateWindow {
            window_start_secs: 100,
            count: 2,
            suppressed_count: 0,
        },
    );

    let projector = TextProjector::new();
    let out = projector
        .to_task_handoff(&state, &evil_task, 512)
        .expect("512 B handoff succeeds");
    assert!(out.len() <= 512, "exceeded 512 B: {} B\n{out}", out.len());
    assert!(out.contains("task: "), "missing task header:\n{out}");
    assert!(
        out.contains("status: \"BLOCKED\""),
        "missing status:\n{out}"
    );
    assert!(out.contains("claim"), "missing claim:\n{out}");
    assert!(
        out.contains("pending_gates"),
        "Tier-1 pending_gates starved:\n{out}"
    );
    assert!(
        out.contains("security_alerts"),
        "Tier-1 security_alerts starved:\n{out}"
    );
    // If summary fallback was emitted, value MUST be a quoted YAML scalar (starts with `"`)
    for line in out.lines() {
        if let Some(val) = line.strip_prefix("pending_gates_summary: ") {
            assert!(
                val.starts_with('"') && val.ends_with('"'),
                "pending_gates_summary must be a quoted YAML scalar: {line}"
            );
        }
    }
}

/// RT-HIGH-2: MCP `state_update.claim` enforces strict `deny_unknown_fields`.
#[test]
fn rt_high2_mcp_claim_rejects_unknown_fields() {
    let dir = init_workspace_with_echo_allowlist();
    let reqs = vec![
        mcp_call(
            1,
            "arlog_append_event",
            json!({
                "type": "state_update",
                "payload": {
                    "task": "t1",
                    "status": "IN_PROGRESS",
                    "claim": { "action": "claim", "unknown_injected": true }
                }
            }),
        ),
        mcp_call(
            2,
            "arlog_append_event",
            json!({
                "type": "state_update",
                "payload": {
                    "task": "t1",
                    "status": "IN_PROGRESS",
                    "claim": { "action": "claim", "reason": "not allowed on claim" }
                }
            }),
        ),
        mcp_call(
            3,
            "arlog_append_event",
            json!({
                "type": "state_update",
                "payload": {
                    "task": "t1",
                    "status": "IN_PROGRESS",
                    "claim": { "action": "release", "extra": 1 }
                }
            }),
        ),
        mcp_call(
            4,
            "arlog_append_event",
            json!({
                "type": "state_update",
                "payload": {
                    "task": "t1",
                    "status": "IN_PROGRESS",
                    "claim": { "action": "reclaim", "reason": "ok", "extra": 1 }
                }
            }),
        ),
    ];
    let (code, frames, stderr) = run_mcp_session(dir.path(), &[], &reqs);
    assert_eq!(code, EXIT_OK, "mcp stderr: {stderr}");
    for (idx, frame) in frames.iter().enumerate().take(5).skip(1) {
        assert_eq!(
            frame["error"]["code"], -32602,
            "expected JSON-RPC invalid params (-32602) at idx {idx}: {frame}"
        );
    }
}

/// RT-HIGH-3: Rejects whitespace/BiDi spoofing on actor (` arlog-verifier `, blank, BiDi)
/// and whitespace-only / BiDi context pointers.
#[test]
fn rt_high3_actor_and_pointer_whitespace_bidi_spoofing_rejected() {
    let dir = init_workspace_with_echo_allowlist();
    let reqs = vec![
        mcp_call(
            1,
            "arlog_append_event",
            json!({
                "actor": " arlog-verifier ",
                "type": "state_update",
                "payload": { "task": "t1", "status": "IN_PROGRESS" }
            }),
        ),
        mcp_call(
            2,
            "arlog_append_event",
            json!({
                "actor": "   ",
                "type": "state_update",
                "payload": { "task": "t1", "status": "IN_PROGRESS" }
            }),
        ),
        mcp_call(
            3,
            "arlog_append_event",
            json!({
                "actor": "worker-a\u{202E}",
                "type": "state_update",
                "payload": { "task": "t1", "status": "IN_PROGRESS", "claim": { "action": "claim" } }
            }),
        ),
        mcp_call(
            4,
            "arlog_append_event",
            json!({
                "actor": "worker-a",
                "type": "state_update",
                "payload": { "task": "t1", "status": "IN_PROGRESS", "spec_path": "   " }
            }),
        ),
        mcp_call(
            5,
            "arlog_append_event",
            json!({
                "actor": "worker-a",
                "type": "state_update",
                "payload": { "task": "t1", "status": "IN_PROGRESS", "context_files": ["   "] }
            }),
        ),
        mcp_call(
            6,
            "arlog_append_event",
            json!({
                "actor": "worker-a",
                "type": "state_update",
                "payload": { "task": "t1", "status": "IN_PROGRESS", "depends_on": ["   "] }
            }),
        ),
    ];
    let (code, frames, stderr) = run_mcp_session(dir.path(), &[], &reqs);
    assert_eq!(code, EXIT_OK, "mcp stderr: {stderr}");

    let err1: Value = serde_json::from_str(tool_text(&frames[1])).unwrap();
    assert_eq!(err1["code"], "VERIFIER_IMPERSONATION");
    for (idx, frame) in frames.iter().enumerate().take(7).skip(2) {
        assert!(is_tool_error(frame), "expected error at idx {idx}");
        let err: Value = serde_json::from_str(tool_text(frame)).unwrap();
        assert_eq!(err["code"], "INVALID_INPUT", "idx {idx}: {err}");
    }
}

/// RT-HIGH-4: Claim isolation guards `arlog_request_human` and Tier-1 `arlog_record_decision`
/// against rogue worker DoS/injection while preserving Tier-2 human CLI authority.
#[test]
fn rt_high4_claim_blocks_rogue_request_human_and_record_decision() {
    let dir = init_workspace_with_echo_allowlist();
    let reqs = vec![
        mcp_call(
            1,
            "arlog_append_event",
            json!({
                "actor": "worker-a",
                "type": "state_update",
                "payload": { "task": "t-iso", "status": "IN_PROGRESS", "claim": { "action": "claim" } }
            }),
        ),
        mcp_call(
            2,
            "arlog_request_human",
            json!({
                "actor": "worker-b",
                "request_id": "req-dos",
                "task": "t-iso",
                "intent": "AUTHORIZE",
                "question": "Rogue stall attempt",
                "blocking": true
            }),
        ),
        mcp_call(
            3,
            "arlog_record_decision",
            json!({
                "actor": "worker-b",
                "task": "t-iso",
                "decision": "Rogue override",
                "rationale": "Should be rejected"
            }),
        ),
        mcp_call(
            4,
            "arlog_get_state",
            json!({ "task": "t-iso", "format": "json" }),
        ),
    ];
    let (code, frames, stderr) = run_mcp_session(dir.path(), &[], &reqs);
    assert_eq!(code, EXIT_OK, "mcp stderr: {stderr}");
    assert!(!is_tool_error(&frames[1]));

    let err2: Value = serde_json::from_str(tool_text(&frames[2])).unwrap();
    assert_eq!(err2["code"], "UNAUTHORIZED_TASK_MUTATION");
    let err3: Value = serde_json::from_str(tool_text(&frames[3])).unwrap();
    assert_eq!(err3["code"], "UNAUTHORIZED_TASK_MUTATION");

    let pkt: Value = serde_json::from_str(tool_text(&frames[4])).unwrap();
    assert_eq!(pkt["record"]["status"], "IN_PROGRESS");
    assert!(pkt["pending_gates"].as_array().unwrap().is_empty());

    // Tier-2 human CLI `decide` remains authorized even while worker-a holds claim
    let (code, _, err) = cli(
        dir.path(),
        &[
            "decide",
            "--task",
            "t-iso",
            "--decision",
            "Human guidance",
            "--rationale",
            "Tier-2 operator authority",
        ],
    );
    assert_eq!(code, EXIT_OK, "Tier-2 decide should succeed: {err}");
}

/// RT-HIGH-5: `arlog skill install` rejects symlinked `base_dir` and symlinked `.agents/skills`.
#[cfg(unix)]
#[test]
fn rt_high5_skill_install_rejects_base_dir_and_agents_symlinks() {
    use std::os::unix::fs::symlink;

    let dir = TempDir::new().expect("tempdir");
    let outside = dir.path().join("outside");
    std::fs::create_dir_all(&outside).unwrap();

    // Symlink at --dir base_dir
    let sym_base = dir.path().join("sym_base");
    symlink(&outside, &sym_base).unwrap();
    let (code, _, _) = cli(
        dir.path(),
        &[
            "skill",
            "install",
            "--dir",
            sym_base.to_str().unwrap(),
            "--force",
        ],
    );
    assert_eq!(code, EXIT_USAGE);
    assert!(!outside.join("arlog-ops").exists());

    // Symlink at .agents under --project
    let proj = dir.path().join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    symlink(&outside, proj.join(".agents")).unwrap();
    let (code, _, _) = cli(&proj, &["skill", "install", "--project", "--force"]);
    assert_eq!(code, EXIT_USAGE);
    assert!(!outside.join("skills").exists());
}

/// RT-MED-1, RT-MED-2, RT-MED-3: Clean release errors, FAILED `last_error` preservation,
/// post-redaction length clamping on near-cap inputs, and `--write-session-md` flag hygiene.
#[test]
fn rt_med1_med2_med3_claim_release_redaction_expansion_and_status_flags() {
    let dir = init_workspace_with_echo_allowlist();
    let (code, _, err) = cli(dir.path(), &["prove", "--task", "t-done", "--", "true"]);
    assert_eq!(code, EXIT_OK, "prove failed: {err}");

    let near_cap_spec = format!("docs/{}http://u:p@host", "a".repeat(485));
    assert!(near_cap_spec.len() <= MAX_ARTIFACT_PATH_BYTES);
    let near_cap_reason = format!("{} Bearer 12345678", "r".repeat(1_000));
    assert!(near_cap_reason.len() <= MAX_RECLAIM_REASON_BYTES);

    let reqs = vec![
        mcp_call(
            1,
            "arlog_append_event",
            json!({
                "actor": "worker-a",
                "type": "state_update",
                "payload": {
                    "task": "t-done",
                    "status": "COMPLETED",
                    "evidence": { "kind": "proof", "seq": 1 }
                }
            }),
        ),
        mcp_call(
            2,
            "arlog_append_event",
            json!({
                "actor": "worker-a",
                "type": "state_update",
                "payload": {
                    "task": "t-failed",
                    "status": "FAILED",
                    "note": "original crash error",
                    "spec_path": near_cap_spec,
                    "claim": { "action": "claim" }
                }
            }),
        ),
        // Post-redaction expansion on near-cap reclaim reason succeeds cleanly
        mcp_call(
            3,
            "arlog_append_event",
            json!({
                "actor": "master",
                "type": "state_update",
                "payload": {
                    "task": "t-failed",
                    "status": "FAILED",
                    "claim": { "action": "reclaim", "reason": near_cap_reason }
                }
            }),
        ),
    ];
    let (code, frames, stderr) = run_mcp_session(dir.path(), &[], &reqs);
    assert_eq!(code, EXIT_OK, "mcp stderr: {stderr}");
    for (idx, frame) in frames.iter().enumerate().take(4).skip(1) {
        assert!(
            !is_tool_error(frame),
            "unexpected error at idx {idx}: {frame}"
        );
    }

    // Releasing terminal task via CLI returns clean EXIT_USAGE (InvalidInput), NOT MissingVerificationProof
    let (code, _, err) = cli(dir.path(), &["claim", "t-done", "--release"]);
    assert_eq!(code, EXIT_USAGE, "expected usage error: {err}");
    assert!(err.contains("cannot release a terminal"), "stderr: {err}");

    // Releasing FAILED task preserves original last_error
    let (code, _, err) = cli(dir.path(), &["claim", "t-failed", "--release"]);
    assert_eq!(code, EXIT_OK, "release failed task failed: {err}");
    let (code, json_out, err) = cli(dir.path(), &["status", "--task", "t-failed", "--json"]);
    assert_eq!(code, EXIT_OK, "status json failed: {err}");
    let pkt: Value = serde_json::from_str(&json_out).unwrap();
    assert_eq!(pkt["record"]["last_error"], "original crash error");
    assert!(pkt["record"]["claim"].is_null());

    // Releasing already-unclaimed task returns clean EXIT_USAGE
    let (code, _, err) = cli(dir.path(), &["claim", "t-failed", "--release"]);
    assert_eq!(code, EXIT_USAGE, "expected usage error: {err}");
    assert!(err.contains("no active claim"), "stderr: {err}");

    // RT-MED-3: --write-session-md cannot bypass --max-bytes validation or swallow --task
    let (code, _, _) = cli(
        dir.path(),
        &["status", "--write-session-md", "--max-bytes", "10"],
    );
    assert_eq!(code, EXIT_USAGE);

    let (code, task_out, err) = cli(
        dir.path(),
        &["status", "--write-session-md", "--task", "t-failed"],
    );
    assert_eq!(
        code, EXIT_OK,
        "status --write-session-md --task failed: {err}"
    );
    assert!(
        task_out.contains("task: \"t-failed\""),
        "stdout: {task_out}"
    );
}
