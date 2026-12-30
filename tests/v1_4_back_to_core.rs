use std::fs;
use std::io::Cursor;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;

use serde_json::{Value, json};
use tempfile::TempDir;

use arlog::adapters::inbound::cli::skill::{EMBEDDED_ARLOG_CLI_REF, EMBEDDED_ARLOG_OPS_SKILL};
use arlog::adapters::inbound::cli::{
    EXIT_INTEGRITY, EXIT_OK, EXIT_USAGE, run_cli, run_cli_with_stdin,
};
use arlog::adapters::inbound::mcp::protocol::{
    MCP_INITIALIZE_INSTRUCTIONS, MCP_READ_ONLY_INSTRUCTIONS,
};
use arlog::adapters::outbound::{Blake3Hasher, FileStore, SystemClock};
use arlog::core::domain::{
    CompletionEvidence, Event, EventDetail, GitStateBinding, MAX_EMBEDDED_CLI_REF_BYTES,
    MAX_EMBEDDED_CORE_SKILL_BYTES, MAX_FILE_DIFF_PATHS, MAX_MCP_INSTRUCTIONS_BYTES, ProofStage,
    SessionState, TaskStatus, UntrackedPolicy,
};
use arlog::core::ports::{Hasher, LedgerStore};
use arlog::core::services::{
    AuditContext, AuditDigestRequest, RiskFlagCode, RiskSeverity, build_audit_digest,
};
use arlog::error::ArlogError;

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

/// O1 & O2: Removed CLI surfaces (`arlog mode`, `arlog mcp --role`) fail closed via clap,
/// and `ARLOG_ROLE` env is ignored by the binary.
#[test]
fn o1_o2_removed_cli_surfaces_fail_closed_and_arlog_role_ignored() {
    let dir = init_workspace_with_true_allowlist();

    let (code, stdout, stderr) = cli(dir.path(), &["mode", "show"]);
    assert_eq!(code, EXIT_USAGE);
    assert!(stdout.is_empty());
    assert!(!stderr.is_empty());

    let (code, stdout, stderr) = cli(dir.path(), &["mcp", "--role", "auditor"]);
    assert_eq!(code, EXIT_USAGE);
    assert!(stdout.is_empty());
    assert!(!stderr.is_empty());

    // O1: Rejected CLI invocations wrote zero ledger events.
    let (code, verify_out, err) = cli(dir.path(), &["verify"]);
    assert_eq!(code, EXIT_OK, "verify failed: {err}");
    assert!(verify_out.contains("events: 0"), "verify_out: {verify_out}");

    // O2: Run actual compiled binary with both valid-looking (`auditor`) and invalid (`not-a-valid-role`)
    // ARLOG_ROLE values to prove the env var is completely ignored and never blocks startup.
    let bin = env!("CARGO_BIN_EXE_arlog");
    for (idx, env_role) in ["auditor", "not-a-valid-role"].into_iter().enumerate() {
        let mut stdin_payload = String::new();
        stdin_payload.push_str(
            &json!({
                "jsonrpc": "2.0",
                "id": 0,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": { "name": "env-test", "version": "1.0" }
                }
            })
            .to_string(),
        );
        stdin_payload.push('\n');
        stdin_payload.push_str(
            &json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}).to_string(),
        );
        stdin_payload.push('\n');
        stdin_payload.push_str(
            &mcp_call(
                2,
                "arlog_append_event",
                json!({
                    "type": "rationale",
                    "payload": {
                        "decision": format!("env check {idx}"),
                        "reason": "ARLOG_ROLE must be ignored"
                    }
                }),
            )
            .to_string(),
        );
        stdin_payload.push('\n');

        let mut child = Command::new(bin)
            .current_dir(dir.path())
            .env("ARLOG_ROLE", env_role)
            .args(["mcp"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("spawn arlog mcp");
        {
            use std::io::Write as _;
            let stdin = child.stdin.as_mut().expect("stdin");
            stdin
                .write_all(stdin_payload.as_bytes())
                .expect("write stdin");
        }
        let output = child.wait_with_output().expect("wait output");
        assert!(
            output.status.success(),
            "arlog mcp with ARLOG_ROLE={env_role} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
        let frames: Vec<Value> = stdout
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).expect("json frame"))
            .collect();
        assert_eq!(frames.len(), 3);
        assert_eq!(
            frames[1]["result"]["tools"].as_array().unwrap().len(),
            11,
            "ARLOG_ROLE={env_role} must not restrict tool list"
        );
        assert!(!is_tool_error(&frames[2]));
        let ev = tool_json(&frames[2]);
        assert!(
            ev.get("role").is_none(),
            "persisted event must not carry role"
        );
    }
}

/// O3 & O4: MCP exposes 11 default / 6 read-only tools; removed tool & governance fields fail closed.
#[test]
fn o3_o4_mcp_tool_counts_and_removed_fields_fail_closed() {
    let dir = init_workspace_with_true_allowlist();

    let default_tools = list_tool_names(dir.path(), &[]);
    assert_eq!(default_tools.len(), 11);
    assert!(!default_tools.contains(&"arlog_submit_audit_verdict".to_owned()));

    let ro_tools = list_tool_names(dir.path(), &["--read-only"]);
    assert_eq!(ro_tools.len(), 6);
    assert!(!ro_tools.contains(&"arlog_submit_audit_verdict".to_owned()));

    let (_, frames, _) = run_mcp_session(
        dir.path(),
        &[],
        &[
            mcp_call(
                1,
                "arlog_submit_audit_verdict",
                json!({"task": "t1", "outcome": "PASS", "summary": "removed"}),
            ),
            mcp_call(
                2,
                "arlog_append_event",
                json!({
                    "type": "state_update",
                    "payload": {"task": "t1", "status": "IN_PROGRESS", "phase": "SPEC_LOCKED"}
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
                        "audit_verdict": {"outcome": "PASS", "summary": "ok"}
                    }
                }),
            ),
            mcp_call(
                4,
                "arlog_append_event",
                json!({
                    "type": "state_update",
                    "payload": {"task": "t1", "status": "IN_PROGRESS", "task_class": "chore"}
                }),
            ),
            mcp_call(
                5,
                "arlog_append_event",
                json!({
                    "type": "state_update",
                    "payload": {"task": "t1", "status": "IN_PROGRESS", "step_contract": true}
                }),
            ),
            mcp_call(
                6,
                "arlog_append_event",
                json!({
                    "type": "state_update",
                    "payload": {"task": "t1", "status": "IN_PROGRESS", "spec_approval_seq": 1}
                }),
            ),
        ],
    );
    assert!(
        frames[1]["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("unknown tool")),
        "expected unknown tool error, got: {:?}",
        frames[1]
    );
    for (idx, frame) in frames.iter().enumerate().take(7).skip(2) {
        assert!(
            frame["error"]["message"]
                .as_str()
                .is_some_and(|m| m.contains("unknown field")),
            "call #{idx} must fail closed with unknown field error, got: {frame:?}"
        );
    }

    // --read-only also rejects arlog_submit_audit_verdict as unknown tool.
    let (_, ro_frames, _) = run_mcp_session(
        dir.path(),
        &["--read-only"],
        &[mcp_call(
            1,
            "arlog_submit_audit_verdict",
            json!({"task": "t1", "outcome": "PASS", "summary": "removed"}),
        )],
    );
    assert!(
        ro_frames[1]["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("unknown tool")),
        "expected unknown tool in --read-only, got: {:?}",
        ro_frames[1]
    );

    // Zero events persisted on disk.
    let (code, verify_out, err) = cli(dir.path(), &["verify"]);
    assert_eq!(code, EXIT_OK, "verify failed: {err}");
    assert!(verify_out.contains("events: 0"), "verify_out: {verify_out}");
}

/// O5: Legacy v1.3.x `.arlog/config.json` with orchestration keys loads cleanly and drops them on write.
#[test]
fn o5_legacy_v1_3_config_json_upgrade_tolerance() {
    let dir = TempDir::new().unwrap();
    let store = arlog::adapters::outbound::FileStore::new(
        dir.path(),
        arlog::adapters::outbound::Blake3Hasher,
        arlog::adapters::outbound::SystemClock::new(),
    );
    store.init().unwrap();
    let cfg_path = dir.path().join(".arlog/config.json");
    let mut cfg: Value = serde_json::from_str(&fs::read_to_string(&cfg_path).unwrap()).unwrap();
    cfg["orchestration_mode"] = json!("master_autonomous");
    cfg["max_audit_rounds"] = json!(4);
    cfg["autonomous_max_tasks"] = json!(7);
    fs::write(&cfg_path, serde_json::to_string_pretty(&cfg).unwrap()).unwrap();

    let (code, _, err) = cli(dir.path(), &["status"]);
    assert_eq!(code, EXIT_OK, "status failed on legacy v1.3 config: {err}");
    let (code, _, err) = cli(dir.path(), &["verify"]);
    assert_eq!(code, EXIT_OK, "verify failed on legacy v1.3 config: {err}");

    let (code, _, err) = cli(
        dir.path(),
        &["allowlist", "add", "echo", "--allow-any-args"],
    );
    assert_eq!(code, EXIT_OK, "allowlist add failed: {err}");

    let rewritten: Value = serde_json::from_str(&fs::read_to_string(&cfg_path).unwrap()).unwrap();
    assert!(rewritten.get("orchestration_mode").is_none());
    assert!(rewritten.get("max_audit_rounds").is_none());
    assert!(rewritten.get("autonomous_max_tasks").is_none());
}

/// Helper matching the archived `v1.3` BLAKE3 canonical event digest format (including optional `role`).
#[allow(clippy::too_many_arguments)]
fn compute_v1_3_event_hash(
    seq: u64,
    id: &str,
    ts: &str,
    session: &str,
    branch: &str,
    actor: &str,
    prev_hash: &str,
    detail_json: &Value,
    role: Option<&str>,
) -> String {
    fn feed(h: &mut blake3::Hasher, bytes: &[u8]) {
        h.update(&(bytes.len() as u64).to_le_bytes());
        h.update(bytes);
    }
    let mut h = blake3::Hasher::new();
    h.update(b"arlog-event-v1\0");
    h.update(&1u16.to_le_bytes());
    h.update(&seq.to_le_bytes());
    feed(&mut h, id.as_bytes());
    feed(&mut h, ts.as_bytes());
    feed(&mut h, session.as_bytes());
    feed(&mut h, branch.as_bytes());
    feed(&mut h, actor.as_bytes());
    feed(&mut h, prev_hash.as_bytes());
    let detail_bytes = serde_json::to_vec(detail_json).expect("detail json");
    feed(&mut h, &detail_bytes);
    if let Some(r) = role {
        h.update(b"role\0");
        feed(&mut h, r.as_bytes());
    }
    h.finalize().to_hex().as_str().to_owned()
}

/// O6: Legacy v1.3 orchestration events (`role`, `phase`, `orchestration_mode`, `autonomous_grant_tasks`,
/// `STEP_CONTRACT_VIOLATION`, `ROLE_VIOLATION`) fail verification cleanly with exact error variants.
#[test]
fn o6_legacy_v1_3_orchestration_events_fail_verification() {
    let hasher = Blake3Hasher;

    // 1. Frozen v1.3.0 HumanDecision containing `autonomous_grant_tasks: 2` fails BLAKE3 hash check.
    let raw_v130_grant = r#"{"schema_version":1,"id":"01M99NQWMVT5WZQJNCJR1PR9QS","seq":110,"ts":"2026-12-08T01:54:24Z","session":"2026-12-02-001","branch":"main","actor":"dev","prev_hash":"6197ad1c53a4cdfd98332605adc991340c2c8dea71102d2e507ed38aae5e5b49","hash":"f403cdd43022e5e88021a2a83b3bdc1fc6eb05fa64d38b29d8b85d92cc402bb4","type":"human_decision","payload":{"request_id":null,"task":null,"decision":"GRANT_AUTONOMOUS_RUN (max_tasks: 2)","rationale":"Dogfood master_autonomous on arlog v1.3.0 website update","authority_tier":"HUMAN_CLI","session_id":"2026-12-02-001","supersedes_seq":null,"is_proof_waiver":false,"autonomous_grant_tasks":2}}"#;
    let grant_ev: Event = serde_json::from_str(raw_v130_grant).expect("parse ignoring unknown");
    assert!(
        !hasher.verify_event_hash(&grant_ev).expect("verify"),
        "v1.3 grant event with removed field must fail BLAKE3 verification"
    );

    let dir = init_workspace_with_true_allowlist();
    let head: Value =
        serde_json::from_str(&fs::read_to_string(dir.path().join(".arlog/HEAD")).unwrap()).unwrap();
    let sid = head["session_id"].as_str().unwrap();
    let events_path = dir
        .path()
        .join(format!(".arlog/sessions/{sid}/branches/main/events.jsonl"));
    let store = FileStore::new(
        dir.path(),
        Arc::new(Blake3Hasher),
        Arc::new(SystemClock::new()),
    );

    // 2. Genuine v1.3-hashed events with `role: "auditor"`, `phase: "SPEC_LOCKED"`, and
    //    `orchestration_mode: "master_autonomous"` each fail with exact ArlogError::HashChainMismatch.
    let role_detail = json!({"type": "rationale", "payload": {"decision": "d", "reason": "r"}});
    let role_hash = compute_v1_3_event_hash(
        1,
        "01TEST00000000000000000001",
        "2026-12-08T00:00:00Z",
        sid,
        "main",
        "aud-1",
        "GENESIS",
        &role_detail,
        Some("auditor"),
    );
    let roled_line = json!({
        "schema_version": 1,
        "id": "01TEST00000000000000000001",
        "seq": 1,
        "ts": "2026-12-08T00:00:00Z",
        "session": sid,
        "branch": "main",
        "actor": "aud-1",
        "role": "auditor",
        "prev_hash": "GENESIS",
        "hash": role_hash,
        "type": "rationale",
        "payload": {"decision": "d", "reason": "r"}
    });

    let phase_detail = json!({
        "type": "state_update",
        "payload": {
            "task": "t1",
            "status": "IN_PROGRESS",
            "evidence": null,
            "note": null,
            "phase": "SPEC_LOCKED"
        }
    });
    let phase_hash = compute_v1_3_event_hash(
        1,
        "01TEST00000000000000000002",
        "2026-12-08T00:00:00Z",
        sid,
        "main",
        "arch-1",
        "GENESIS",
        &phase_detail,
        None,
    );
    let phase_line = json!({
        "schema_version": 1,
        "id": "01TEST00000000000000000002",
        "seq": 1,
        "ts": "2026-12-08T00:00:00Z",
        "session": sid,
        "branch": "main",
        "actor": "arch-1",
        "prev_hash": "GENESIS",
        "hash": phase_hash,
        "type": "state_update",
        "payload": {
            "task": "t1",
            "status": "IN_PROGRESS",
            "evidence": null,
            "note": null,
            "phase": "SPEC_LOCKED"
        }
    });

    let mode_detail = json!({
        "type": "human_decision",
        "payload": {
            "request_id": null,
            "task": null,
            "decision": "SET_ORCHESTRATION_MODE (master_autonomous)",
            "rationale": "enable autonomous",
            "authority_tier": "HUMAN_CLI",
            "session_id": sid,
            "supersedes_seq": null,
            "is_proof_waiver": false,
            "orchestration_mode": "master_autonomous"
        }
    });
    let mode_hash = compute_v1_3_event_hash(
        1,
        "01TEST00000000000000000003",
        "2026-12-08T00:00:00Z",
        sid,
        "main",
        "dev",
        "GENESIS",
        &mode_detail,
        None,
    );
    let mode_line = json!({
        "schema_version": 1,
        "id": "01TEST00000000000000000003",
        "seq": 1,
        "ts": "2026-12-08T00:00:00Z",
        "session": sid,
        "branch": "main",
        "actor": "dev",
        "prev_hash": "GENESIS",
        "hash": mode_hash,
        "type": "human_decision",
        "payload": {
            "request_id": null,
            "task": null,
            "decision": "SET_ORCHESTRATION_MODE (master_autonomous)",
            "rationale": "enable autonomous",
            "authority_tier": "HUMAN_CLI",
            "session_id": sid,
            "supersedes_seq": null,
            "is_proof_waiver": false,
            "orchestration_mode": "master_autonomous"
        }
    });

    for (label, ev_json) in [
        ("role", roled_line),
        ("phase", phase_line),
        ("orchestration_mode", mode_line),
    ] {
        fs::write(&events_path, format!("{ev_json}\n")).unwrap();
        let err = store.read_all("main").unwrap_err();
        assert!(
            matches!(err, ArlogError::HashChainMismatch { seq: 1, .. }),
            "expected HashChainMismatch for legacy v1.3 {label} event, got: {err:?}"
        );
        let (code, _, stderr) = cli(dir.path(), &["verify"]);
        assert_eq!(code, EXIT_INTEGRITY, "verify for {label}: {stderr}");
    }

    // 3. Removed SecurityViolation variants (`STEP_CONTRACT_VIOLATION` / `ROLE_VIOLATION`) fail serde decode
    //    AND fail both tail-line (single-line) and mid-log verification with exact ArlogError::CorruptLedger.
    let trailing_line = format!(
        r#"{{"schema_version":1,"id":"01TEST00000000000000000005","seq":2,"ts":"2026-12-08T00:00:01Z","session":"{sid}","branch":"main","actor":"agent-1","prev_hash":"{}","hash":"{}","type":"rationale","payload":{{"decision":"d2","reason":"r2"}}}}"#,
        "b".repeat(64),
        "c".repeat(64)
    );
    for variant in ["STEP_CONTRACT_VIOLATION", "ROLE_VIOLATION"] {
        let bad_sae = format!(
            r#"{{"schema_version":1,"id":"01TEST00000000000000000004","seq":1,"ts":"2026-12-08T00:00:00Z","session":"{sid}","branch":"main","actor":"arlog-verifier","prev_hash":"GENESIS","hash":"{}","type":"security_audit","payload":{{"violation_type":"{variant}","attempted_action":"x","reason":"y","suppressed_count":null}}}}"#,
            "b".repeat(64)
        );
        assert!(
            serde_json::from_str::<Event>(&bad_sae).is_err(),
            "{variant} must fail deserialization"
        );

        // Tail-line (sole line) must NOT be misclassified as TornTail!
        fs::write(&events_path, format!("{bad_sae}\n")).unwrap();
        let err = store.read_all("main").unwrap_err();
        assert!(
            matches!(err, ArlogError::CorruptLedger { .. }),
            "tail-line {variant} must fail with CorruptLedger, got: {err:?}"
        );
        let (code, _, _) = cli(dir.path(), &["verify"]);
        assert_eq!(code, EXIT_INTEGRITY, "tail-line verify for {variant}");

        // Mid-log (followed by another event) also fails with CorruptLedger.
        fs::write(&events_path, format!("{bad_sae}\n{trailing_line}\n")).unwrap();
        let err = store.read_all("main").unwrap_err();
        assert!(
            matches!(err, ArlogError::CorruptLedger { .. }),
            "mid-log {variant} must fail with CorruptLedger, got: {err:?}"
        );
        let (code, _, _) = cli(dir.path(), &["verify"]);
        assert_eq!(code, EXIT_INTEGRITY, "mid-log verify for {variant}");
    }
}

/// O7: v1.0–v1.2 + Slice 18 Context Bus + multi-path `file_diff` BLAKE3 compatibility & O9 skill caps.
#[test]
fn o7_o9_blake3_continuity_and_slim_skill_caps() {
    assert!(EMBEDDED_ARLOG_OPS_SKILL.len() <= MAX_EMBEDDED_CORE_SKILL_BYTES);
    assert!(
        EMBEDDED_ARLOG_OPS_SKILL.len() <= 5_500,
        "expected slim core SKILL.md <= 5500 B, got {} B",
        EMBEDDED_ARLOG_OPS_SKILL.len()
    );
    assert!(EMBEDDED_ARLOG_CLI_REF.len() <= MAX_EMBEDDED_CLI_REF_BYTES);
    assert!(MCP_INITIALIZE_INSTRUCTIONS.len() <= MAX_MCP_INSTRUCTIONS_BYTES);
    assert!(MCP_READ_ONLY_INSTRUCTIONS.len() <= MAX_MCP_INSTRUCTIONS_BYTES);

    for forbidden in [
        "arlog mode",
        "--role",
        "master_autonomous",
        "master_supervised",
        "step_contract",
        "arlog_submit_audit_verdict",
    ] {
        assert!(
            !EMBEDDED_ARLOG_OPS_SKILL.contains(forbidden),
            "SKILL.md must not mention `{forbidden}`"
        );
        assert!(
            !EMBEDDED_ARLOG_CLI_REF.contains(forbidden),
            "references/cli.md must not mention `{forbidden}`"
        );
        assert!(
            !MCP_INITIALIZE_INSTRUCTIONS.contains(forbidden),
            "MCP_INITIALIZE_INSTRUCTIONS must not mention `{forbidden}`"
        );
    }

    // Frozen v1.3.0 FileDiff (no `paths`, no `role`) verifies identically under v1.4 Blake3Hasher.
    let hasher = Blake3Hasher;
    let raw_diff = r#"{"schema_version":1,"id":"01M99QHEAHTP2TC8H6BG0MZX76","seq":131,"ts":"2026-12-08T02:25:50Z","session":"2026-12-02-001","branch":"main","actor":"master-orchestrator","prev_hash":"764eadce9a1e3d3f609d8b58e44617ad8e9ba19365ab215b8c5188525aadedc9","hash":"bee4f35e1bd740208e9e910c83295115f99b9d5cb47a908c25973718ea52ead8","type":"file_diff","payload":{"task":"release-v0-2-4","path":"Cargo.toml,Cargo.lock","added":7,"removed":7,"summary":"Bumped workspace package version from 0.2.3 to 0.2.4 across Cargo.toml and Cargo.lock."}}"#;
    let diff_ev: Event = serde_json::from_str(raw_diff).expect("parse FileDiff");
    assert!(
        hasher.verify_event_hash(&diff_ev).expect("verify"),
        "existing FileDiff BLAKE3 hash must remain 100% identical"
    );
}

/// O8a: Superseded dirty/truncated proofs downgrade to `LOW: SUPERSEDED_PROOF_RISK`,
/// while `ProofMutatedWorkspace`, `UnverifiedProof`, and post-completion dirty proofs never downgrade.
#[test]
fn o8a_superseded_proof_risk_downgrade_and_guards() {
    let dir = init_workspace_with_true_allowlist();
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
                    "actor": "agent-1",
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
            .any(|f| f["code"] == "PROOF_DIGEST_TRUNCATED")
    );
    assert!(!after_flags.iter().any(|f| f["code"] == "PROOF_DIRTY_TREE"));
    assert!(
        after_flags
            .iter()
            .any(|f| f["code"] == "SUPERSEDED_PROOF_RISK" && f["severity"] == "LOW")
    );

    // Pure domain check: ProofMutatedWorkspace, UnverifiedProof, and post-completion dirty proof never downgrade.
    let hasher = Blake3Hasher;
    let make_ev = |seq: u64, prev: &str, actor: &str, detail: EventDetail| -> Event {
        let mut ev = Event {
            schema_version: 1,
            id: format!("01V140000000000000000000{seq:02}"),
            seq,
            ts: "2026-12-08T00:00:00Z".to_owned(),
            session: "2026-12-08-001".to_owned(),
            branch: "main".to_owned(),
            actor: actor.to_owned(),
            model_id: None,
            machine_id: None,
            attestation: None,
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
        truncation_reasons: Vec::new(),
        truncated_paths: Vec::new(),
    });
    let mutated_git = Some(GitStateBinding::Git {
        head_sha: Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned()),
        is_dirty: true,
        working_tree_digest: "1".repeat(64),
        untracked_policy: UntrackedPolicy::IncludeContent,
        digest_truncated: false,
        mutated_during_proof: true,
        truncation_reasons: Vec::new(),
        truncated_paths: Vec::new(),
    });
    let dirty_trunc_git = Some(GitStateBinding::Git {
        head_sha: Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned()),
        is_dirty: true,
        working_tree_digest: "2".repeat(64),
        untracked_policy: UntrackedPolicy::IncludeContent,
        digest_truncated: true,
        mutated_during_proof: false,
        truncation_reasons: Vec::new(),
        truncated_paths: Vec::new(),
    });

    let e1 = make_ev(
        1,
        "GENESIS",
        "arlog-verifier",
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
            env_fingerprint: None,
            env_scrubbed: None,
            env_passed_keys: Vec::new(),
            cmd_blake3: None,
        },
    );
    let e2 = make_ev(
        2,
        &e1.hash,
        "arlog-verifier",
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
            git_state: clean_git.clone(),
            env_fingerprint: None,
            env_scrubbed: None,
            env_passed_keys: Vec::new(),
            cmd_blake3: None,
        },
    );
    let mut st = SessionState::new_root("2026-12-08-001", "main");
    st.apply_event(&e1);
    st.apply_event(&e2);
    let out = build_audit_digest(
        &st,
        &[e1, e2],
        &hasher,
        &AuditContext::minimal(),
        &AuditDigestRequest::default(),
    )
    .unwrap();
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

    // Post-completion dirty+truncated proof is NOT downgraded by older clean proof.
    let c1 = make_ev(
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
            env_fingerprint: None,
            env_scrubbed: None,
            env_passed_keys: Vec::new(),
            cmd_blake3: None,
        },
    );
    let c2 = make_ev(
        2,
        &c1.hash,
        "agent-1",
        EventDetail::StateUpdate {
            task: "t1".to_owned(),
            status: TaskStatus::Completed,
            evidence: Some(CompletionEvidence::Proof { seq: 1 }),
            note: Some("done".to_owned()),
            artifacts: Vec::new(),
            spec_path: None,
            context_files: Vec::new(),
            depends_on: Vec::new(),
            claim: None,
        },
    );
    let c3 = make_ev(
        3,
        &c2.hash,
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
            env_fingerprint: None,
            env_scrubbed: None,
            env_passed_keys: Vec::new(),
            cmd_blake3: None,
        },
    );
    let mut st2 = SessionState::new_root("2026-12-08-001", "main");
    st2.apply_event(&c1);
    st2.apply_event(&c2);
    st2.apply_event(&c3);
    let out2 = build_audit_digest(
        &st2,
        &[c1, c2, c3],
        &hasher,
        &AuditContext::minimal(),
        &AuditDigestRequest::default(),
    )
    .unwrap();
    assert!(
        out2.digest
            .risk_flags
            .iter()
            .any(|f| f.code == RiskFlagCode::ProofDigestTruncated
                && f.severity == RiskSeverity::High)
    );
    assert!(
        out2.digest
            .risk_flags
            .iter()
            .any(|f| f.code == RiskFlagCode::ProofDirtyTree && f.severity == RiskSeverity::Medium)
    );
    assert!(
        !out2
            .digest
            .risk_flags
            .iter()
            .any(|f| f.code == RiskFlagCode::SupersededProofRisk)
    );
}

/// O8b: Multi-path `file_diff`, redaction + post-redaction clamp, conflict rejection, and legacy comma-split dedup.
#[test]
fn o8b_file_diff_multi_path_redaction_clamp_and_legacy_dedup() {
    let dir = init_workspace_with_true_allowlist();
    let long_prefix = "dir/".repeat(124); // 496 bytes
    let expanding_path = format!("{long_prefix}http://a:b@h"); // 509 B <= 512 B, expands >512 B after redaction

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
                        "task": "t-diff",
                        "paths": ["src/a.rs", "src/b.rs", "notes/token=ghp_abcdefghijklmnopqrstuvwxyz1234567890.txt"],
                        "added": 20,
                        "removed": 5,
                        "summary": "Updated a and b"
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
            mcp_call(
                6,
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
                7,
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
                8,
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
            mcp_call(
                9,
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
    assert!(!is_tool_error(&frames[1]));
    let diff_ev = tool_json(&frames[1]);
    assert_eq!(diff_ev["payload"]["path"], "src/a.rs");
    let redacted_paths = diff_ev["payload"]["paths"].as_array().expect("paths");
    assert_eq!(redacted_paths.len(), 3);
    assert!(
        !redacted_paths[2]
            .as_str()
            .unwrap()
            .contains("ghp_abcdefghijklmnopqrstuvwxyz")
    );
    assert!(!is_tool_error(&frames[2]));
    let proof_seq = tool_json(&frames[3])["seq"].as_u64().unwrap();
    assert!(frames[4]["error"].is_object());
    assert!(is_tool_error(&frames[5]));
    assert!(!is_tool_error(&frames[6]));
    assert!(
        !tool_json(&frames[6])["payload"]["path"]
            .as_str()
            .unwrap()
            .contains("ghp_abcdefghijklmnopqrstuvwxyz")
    );
    assert!(!is_tool_error(&frames[7]));
    assert!(
        tool_json(&frames[7])["payload"]["path"]
            .as_str()
            .unwrap()
            .len()
            <= 512
    );
    assert!(!is_tool_error(&frames[8]));
    assert!(
        tool_json(&frames[8])["payload"]["paths"][0]
            .as_str()
            .unwrap()
            .len()
            <= 512
    );
    assert!(frames[9]["error"].is_object());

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
        json!(["Cargo.toml", "Cargo.lock"])
    );

    let (code, _, err) = cli(dir.path(), &["verify"]);
    assert_eq!(code, EXIT_OK, "verify failed: {err}");
}

/// O8c: Clean `yaml_quote_bounded` truncation (never `... [truncate`), `claim` rendering across
/// `report`/`handoff`/`audit_digest`/`tail`/`tail --csv`, and `MISSING_TASK_RATIONALE` non-zero `seq`.
#[test]
fn o8c_projections_truncation_claim_rendering_and_seq0_fix() {
    let dir = init_workspace_with_true_allowlist();
    let long_decision = format!(
        "Decision with \"quotes\" and \\slashes\\ and 🔥é symbols: {}",
        "very-detailed-rationale-clause ".repeat(20)
    );

    let (_, frames, _) = run_mcp_session(
        dir.path(),
        &[],
        &[
            mcp_call(
                1,
                "arlog_append_event",
                json!({
                    "actor": "agent-1",
                    "type": "state_update",
                    "payload": {
                        "task": "t-proj",
                        "status": "IN_PROGRESS",
                        "spec_path": "docs/specs/p.md",
                        "claim": {"action": "claim"}
                    }
                }),
            ),
            mcp_call(
                2,
                "arlog_append_event",
                json!({
                    "actor": "agent-1",
                    "type": "rationale",
                    "payload": {
                        "task": "t-proj",
                        "decision": long_decision,
                        "reason": "Testing bounded quote truncation"
                    }
                }),
            ),
            mcp_call(3, "arlog_get_audit_digest", json!({})),
        ],
    );
    assert!(!is_tool_error(&frames[1]));
    assert!(!is_tool_error(&frames[2]));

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
        if handoff.contains("latest_rationale:") {
            assert!(
                handoff.contains("... [truncated]\""),
                "expected clean truncation suffix at {budget} B:\n{handoff}"
            );
        }
    }

    // 2. Claim rendered consistently in report, handoff, tail, tail --csv, and audit_digest.
    let (code, report, err) = cli(dir.path(), &["report"]);
    assert_eq!(code, EXIT_OK, "report failed: {err}");
    assert!(report.contains("- **Claim:** claimed"), "report:\n{report}");
    assert!(report.contains("  - Claim: `agent-1`"), "report:\n{report}");

    let (code, handoff, err) = cli(dir.path(), &["status", "--handoff"]);
    assert_eq!(code, EXIT_OK, "handoff failed: {err}");
    assert!(handoff.contains("claim: \"claim\""), "handoff:\n{handoff}");

    let (code, tail_out, err) = cli(dir.path(), &["tail", "-n", "10"]);
    assert_eq!(code, EXIT_OK, "tail failed: {err}");
    assert!(tail_out.contains("claim=claim"), "tail:\n{tail_out}");

    let (code, csv_out, err) = cli(dir.path(), &["tail", "-n", "10", "--csv"]);
    assert_eq!(code, EXIT_OK, "tail --csv failed: {err}");
    assert!(csv_out.contains("[claim=claim]"), "csv:\n{csv_out}");

    let digest = tool_json(&frames[3]);
    let recent = digest["recent_events"].as_array().expect("recent_events");
    assert!(
        recent.iter().any(|e| {
            e["summary"]
                .as_str()
                .is_some_and(|s| s.contains("[claim=claim]"))
        }),
        "audit_digest recent_events missing claim: {recent:?}"
    );

    // 3. Pre-v1.2 task with last_updated_seq = 0 in state.json never emits seq: 0 in MISSING_TASK_RATIONALE.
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
        machine_id: None,
        attestation: None,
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
        },
    };
    e1.hash = hasher.compute_event_hash(&e1).unwrap();
    let mut st = SessionState::new_root("2026-12-01-001", "main");
    st.apply_event(&e1);
    st.tasks.get_mut("old-task").unwrap().last_updated_seq = 0;
    let d_out = build_audit_digest(
        &st,
        &[e1],
        &hasher,
        &AuditContext::minimal(),
        &AuditDigestRequest::default(),
    )
    .unwrap();
    let missing_flag = d_out
        .digest
        .risk_flags
        .iter()
        .find(|f| f.code == RiskFlagCode::MissingTaskRationale)
        .expect("MissingTaskRationale");
    assert_eq!(missing_flag.seq, Some(1));
}
