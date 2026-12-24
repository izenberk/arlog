#![forbid(unsafe_code)]

use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use arlog::adapters::inbound::cli::workspace::WorkspaceRuntime;
use arlog::adapters::outbound::policy_seal::compute_workspace_policy_key;
use arlog::core::domain::{AllowlistRule, AuthorityTier, Config, EventDetail, ProofStage};
use arlog::core::ports::{CommandPort, LedgerStore, QueryPort};
use arlog::core::services::{EventFilter, EventKind};
use serde_json::{Value, json};
use tempfile::TempDir;

fn arlog_bin() -> &'static str {
    env!("CARGO_BIN_EXE_arlog")
}

fn new_policy_dir() -> TempDir {
    let dir = TempDir::new().expect("policy tempdir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))
            .expect("chmod 0700 policy tempdir");
    }
    dir
}

fn run_arlog(ws: &Path, policy_dir: &Path, args: &[&str]) -> std::process::Output {
    Command::new(arlog_bin())
        .env("ARLOG_POLICY_DIR", policy_dir)
        .arg("--workspace")
        .arg(ws)
        .args(args)
        .output()
        .expect("run arlog binary")
}

fn assert_arlog_ok(ws: &Path, policy_dir: &Path, args: &[&str]) -> String {
    let out = run_arlog(ws, policy_dir, args);
    assert!(
        out.status.success(),
        "arlog {:?} failed (exit {:?}):\nstdout: {}\nstderr: {}",
        args,
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    String::from_utf8(out.stdout).expect("utf8 stdout")
}

struct LiveMcp {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next_id: i64,
}

impl LiveMcp {
    fn spawn(ws: &Path, policy_dir: &Path, read_only: bool) -> Self {
        let mut cmd = Command::new(arlog_bin());
        cmd.env("ARLOG_POLICY_DIR", policy_dir)
            .arg("--workspace")
            .arg(ws)
            .arg("mcp");
        if read_only {
            cmd.arg("--read-only");
        }
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn live arlog mcp");
        let stdin = child.stdin.take().expect("mcp stdin");
        let stdout = BufReader::new(child.stdout.take().expect("mcp stdout"));
        let mut mcp = Self {
            child,
            stdin,
            stdout,
            next_id: 1,
        };
        let init_id = mcp.alloc_id();
        let init = mcp.send(json!({
            "jsonrpc": "2.0",
            "id": init_id,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "clientInfo": { "name": "slice38-test" }
            }
        }));
        assert!(init.get("result").is_some(), "initialize failed: {init}");
        mcp
    }

    fn alloc_id(&mut self) -> i64 {
        let id = self.next_id;
        self.next_id += 1;
        id
    }

    fn send(&mut self, frame: Value) -> Value {
        writeln!(self.stdin, "{frame}").expect("write mcp frame");
        self.stdin.flush().expect("flush mcp stdin");
        let mut line = String::new();
        let n = self.stdout.read_line(&mut line).expect("read mcp response");
        assert!(n > 0, "unexpected EOF from arlog mcp");
        serde_json::from_str(&line).expect("parse mcp json response")
    }

    fn call_tool(&mut self, name: &str, arguments: Value) -> (bool, String) {
        let id = self.alloc_id();
        let resp = self.send(json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": {
                "name": name,
                "arguments": arguments
            }
        }));
        assert!(
            resp.get("result").is_some(),
            "expected tool result for {name}, got: {resp}"
        );
        let result = &resp["result"];
        let is_err = result["isError"].as_bool().unwrap_or(false);
        let text = result["content"][0]["text"]
            .as_str()
            .expect("tool content text")
            .to_owned();
        (is_err, text)
    }

    fn call_tool_json(&mut self, name: &str, arguments: Value) -> (bool, Value) {
        let (is_err, text) = self.call_tool(name, arguments);
        let parsed = serde_json::from_str(&text)
            .unwrap_or_else(|e| panic!("failed to parse JSON for {name}: {e}\ntext: {text}"));
        (is_err, parsed)
    }

    fn shutdown(mut self) {
        drop(self.stdin);
        let status = self.child.wait().expect("wait live mcp");
        assert!(status.success(), "live mcp exited with {status:?}");
    }
}

fn write_config(ws: &Path, cfg: &Config) {
    let bytes = serde_json::to_vec_pretty(cfg).expect("serialize config");
    fs::write(ws.join(".arlog").join("config.json"), bytes).expect("write config.json");
}

fn active_branch_events_path(ws: &Path, branch: &str) -> std::path::PathBuf {
    let head_bytes = fs::read(ws.join(".arlog").join("HEAD")).expect("read HEAD");
    let head: Value = serde_json::from_slice(&head_bytes).expect("parse HEAD");
    let session = head["session_id"].as_str().expect("session_id in HEAD");
    ws.join(".arlog")
        .join("sessions")
        .join(session)
        .join("branches")
        .join(branch)
        .join("events.jsonl")
}

#[test]
fn o1_mcp_startup_mismatch_then_policy_seal_applies_config_without_restart() {
    let ws = TempDir::new().expect("ws tempdir");
    let policy_dir = new_policy_dir();

    assert_arlog_ok(ws.path(), policy_dir.path(), &["init", "--no-mcp-json"]);

    // Tamper config.json AFTER init (creating a startup seal mismatch) with a custom allowlist
    // and custom redaction pattern.
    let mut cfg = Config::default();
    cfg.allowlist.push(AllowlistRule {
        program: "echo".to_owned(),
        allowed_arg_prefixes: vec!["slice38-ok".to_owned()],
        timeout_secs: Some(15),
    });
    cfg.custom_redact_patterns
        .push("SLICE38_SECRET_[0-9]+".to_owned());
    write_config(ws.path(), &cfg);

    // Start long-lived MCP while policy seal is MISMATCHED.
    let mut mcp = LiveMcp::spawn(ws.path(), policy_dir.path(), false);

    // 1. Mutation/proof must fail closed with CONFIG_SEAL_MISMATCH.
    let (is_err, payload) = mcp.call_tool_json(
        "arlog_run_proof",
        json!({
            "task": "t-seal",
            "program": "echo",
            "args": ["slice38-ok"]
        }),
    );
    assert!(is_err, "expected seal mismatch error: {payload}");
    assert_eq!(payload["code"], "CONFIG_SEAL_MISMATCH");

    // 2. Read-only audit stays operational and flags CONFIG_SEAL_MISMATCH.
    let (is_err, digest) = mcp.call_tool_json("arlog_get_audit_digest", json!({}));
    assert!(!is_err, "audit digest should succeed under mismatch");
    assert!(
        digest["risk_flags"]
            .as_array()
            .expect("risk_flags")
            .iter()
            .any(|f| f["code"] == "CONFIG_SEAL_MISMATCH"),
        "expected CONFIG_SEAL_MISMATCH flag: {digest}"
    );

    // 3. Human seals `.arlog/config.json` WITHOUT modifying the file bytes.
    assert_arlog_ok(ws.path(), policy_dir.path(), &["policy", "seal"]);

    // 4. Same long-lived MCP process must now parse and apply the newly sealed config
    //    (allowlist + redactor) without restart.
    let (is_err, proof) = mcp.call_tool_json(
        "arlog_run_proof",
        json!({
            "task": "t-seal",
            "program": "echo",
            "args": ["slice38-ok"]
        }),
    );
    assert!(
        !is_err,
        "proof should succeed after policy seal without restarting MCP: {proof}"
    );
    assert_eq!(proof["payload"]["stage"], "GREEN");

    // 5. Verify custom_redact_patterns from the newly applied config are active.
    let (is_err, ev) = mcp.call_tool_json(
        "arlog_append_event",
        json!({
            "type": "rationale",
            "payload": {
                "task": "t-seal",
                "decision": "verify redaction",
                "reason": "token SLICE38_SECRET_987654 must be scrubbed"
            }
        }),
    );
    assert!(!is_err, "append rationale failed: {ev}");
    let reason = ev["payload"]["reason"].as_str().expect("reason");
    assert!(
        !reason.contains("SLICE38_SECRET_987654"),
        "custom redaction pattern was not applied after reload: {reason}"
    );

    mcp.shutdown();
}

#[test]
fn o2_mid_session_tamper_then_seal_and_invalid_sealed_json_fails_closed() {
    let ws = TempDir::new().expect("ws tempdir");
    let policy_dir = new_policy_dir();

    assert_arlog_ok(ws.path(), policy_dir.path(), &["init", "--no-mcp-json"]);

    let mut mcp = LiveMcp::spawn(ws.path(), policy_dir.path(), false);

    // Initially `echo` is not allowlisted.
    let (is_err, denied) = mcp.call_tool_json(
        "arlog_run_proof",
        json!({
            "task": "t-mid",
            "program": "echo",
            "args": ["mid-ok"]
        }),
    );
    assert!(is_err);
    assert_eq!(denied["code"], "ALLOWLIST_DENIED");

    // Mid-session edit without sealing -> CONFIG_SEAL_MISMATCH.
    let mut cfg = Config::default();
    cfg.allowlist.push(AllowlistRule {
        program: "echo".to_owned(),
        allowed_arg_prefixes: vec!["mid-ok".to_owned()],
        timeout_secs: Some(15),
    });
    write_config(ws.path(), &cfg);

    let (is_err, mismatch) = mcp.call_tool_json(
        "arlog_run_proof",
        json!({
            "task": "t-mid",
            "program": "echo",
            "args": ["mid-ok"]
        }),
    );
    assert!(is_err);
    assert_eq!(mismatch["code"], "CONFIG_SEAL_MISMATCH");

    // Seal the edited bytes -> next call applies new allowlist cleanly.
    assert_arlog_ok(ws.path(), policy_dir.path(), &["policy", "seal"]);
    let (is_err, ok_proof) = mcp.call_tool_json(
        "arlog_run_proof",
        json!({
            "task": "t-mid",
            "program": "echo",
            "args": ["mid-ok"]
        }),
    );
    assert!(!is_err, "proof failed after mid-session seal: {ok_proof}");
    assert_eq!(ok_proof["payload"]["stage"], "GREEN");

    // Now write syntactically invalid JSON to config.json AND update the isolated seal file
    // in `policy_dir` to match its BLAKE3 hash: reload must fail closed with SERIALIZATION
    // without crashing the live MCP server.
    let corrupt_bytes = b"{ not valid json";
    fs::write(ws.path().join(".arlog").join("config.json"), corrupt_bytes)
        .expect("write corrupt config.json");
    let (_canon_ws, seal_key) = compute_workspace_policy_key(ws.path()).expect("compute seal key");
    let seal_path = policy_dir.path().join(format!("{seal_key}.json"));
    let mut seal_json: Value =
        serde_json::from_slice(&fs::read(&seal_path).expect("read seal")).expect("parse seal");
    seal_json["config_blake3"] = Value::String(blake3::hash(corrupt_bytes).to_hex().to_string());
    fs::write(
        &seal_path,
        serde_json::to_vec_pretty(&seal_json).expect("serialize seal"),
    )
    .expect("write matching seal for corrupt json");

    let (is_err, parse_err) = mcp.call_tool_json("arlog_get_state", json!({}));
    assert!(
        is_err,
        "sealed invalid JSON must fail closed on reload: {parse_err}"
    );
    assert_eq!(parse_err["code"], "SERIALIZATION");

    mcp.shutdown();
}

#[test]
fn o3_o4_torn_tail_fails_verify_and_flags_audit_on_target_and_ancestor_without_path_leak() {
    let ws = TempDir::new().expect("ws tempdir");
    let policy_dir = new_policy_dir();

    assert_arlog_ok(ws.path(), policy_dir.path(), &["init", "--no-mcp-json"]);
    assert_arlog_ok(ws.path(), policy_dir.path(), &["goal", "Test torn tail"]);
    assert_arlog_ok(
        ws.path(),
        policy_dir.path(),
        &["fork", "--at", "1", "--name", "child"],
    );
    assert_arlog_ok(
        ws.path(),
        policy_dir.path(),
        &["--branch", "child", "goal", "Child branch work"],
    );

    // Append an unrecovered truncated JSON fragment to `main`'s events.jsonl.
    let main_log = active_branch_events_path(ws.path(), "main");
    let mut f = OpenOptions::new()
        .append(true)
        .open(&main_log)
        .expect("open main events.jsonl");
    f.write_all(b"{\"schema_version\":1,\"seq\":99,\"truncated")
        .expect("append torn tail");
    f.flush().expect("flush torn tail");
    drop(f);

    // O3: `arlog verify` MUST fail closed (exit 3) on both `main` and `child`.
    for branch in ["main", "child"] {
        let out = run_arlog(
            ws.path(),
            policy_dir.path(),
            &["--branch", branch, "verify"],
        );
        assert_eq!(
            out.status.code(),
            Some(3),
            "verify on `{branch}` must fail with EXIT_INTEGRITY (3), stdout={}, stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("torn tail"),
            "verify error on `{branch}` must mention torn tail: {stderr}"
        );
    }

    // Routine `arlog status` remains tolerant (Brief 38 Option 1A).
    let status_out = run_arlog(ws.path(), policy_dir.path(), &["status"]);
    assert!(
        status_out.status.success(),
        "routine status should remain tolerant: {}",
        String::from_utf8_lossy(&status_out.stderr)
    );

    // O3 & O4 via read-only MCP: `arlog_verify_chain` fails closed with CORRUPT_LEDGER,
    // while `arlog_get_audit_digest` stays operational and emits CRITICAL CHAIN_INTEGRITY_FAILED
    // with zero host path leakage.
    let mut ro_mcp = LiveMcp::spawn(ws.path(), policy_dir.path(), true);
    let ws_root_str = ws.path().to_string_lossy().into_owned();

    for branch in ["main", "child"] {
        let (is_err, verify_resp) =
            ro_mcp.call_tool_json("arlog_verify_chain", json!({ "branch": branch }));
        assert!(
            is_err,
            "arlog_verify_chain on `{branch}` must fail: {verify_resp}"
        );
        assert_eq!(verify_resp["code"], "CORRUPT_LEDGER");
        assert!(
            !verify_resp["message"]
                .as_str()
                .unwrap_or("")
                .contains(&ws_root_str),
            "verify error leaked host path: {verify_resp}"
        );

        let (is_err, digest) =
            ro_mcp.call_tool_json("arlog_get_audit_digest", json!({ "branch": branch }));
        assert!(
            !is_err,
            "read-only audit digest must not be blinded on `{branch}`: {digest}"
        );
        assert_eq!(digest["chain_verified"], false);
        assert_eq!(digest["integrity_ok"], false);
        let chain_err = digest["chain_error"].as_str().expect("chain_error");
        assert!(
            chain_err.contains("torn tail"),
            "chain_error must describe torn tail on `{branch}`: {chain_err}"
        );
        assert!(
            !chain_err.contains(&ws_root_str),
            "chain_error leaked host path: {chain_err}"
        );

        let flags = digest["risk_flags"].as_array().expect("risk_flags");
        let tt_flag = flags
            .iter()
            .find(|fl| {
                fl["code"] == "CHAIN_INTEGRITY_FAILED"
                    && fl["severity"] == "CRITICAL"
                    && fl["detail"].as_str().is_some_and(|d| d.contains("torn tail"))
            })
            .unwrap_or_else(|| {
                panic!("missing CRITICAL CHAIN_INTEGRITY_FAILED torn-tail flag on `{branch}`: {flags:?}")
            });
        assert!(
            !tt_flag["detail"]
                .as_str()
                .unwrap_or("")
                .contains(&ws_root_str),
            "flag detail leaked host path: {tt_flag}"
        );
    }

    ro_mcp.shutdown();
}

#[test]
fn o5_filtered_tail_snapshot_tip_prevents_concurrent_event_skip() {
    let ws = TempDir::new().expect("ws tempdir");
    let policy_dir = new_policy_dir();

    assert_arlog_ok(ws.path(), policy_dir.path(), &["init", "--no-mcp-json"]);
    assert_arlog_ok(ws.path(), policy_dir.path(), &["goal", "Snapshot test"]);

    let rt = WorkspaceRuntime::open(ws.path().to_path_buf()).expect("open runtime");
    rt.command
        .append_event(
            "main",
            "agent",
            AuthorityTier::AgentRecorded,
            EventDetail::Rationale {
                task: Some("alpha".to_owned()),
                decision: "d1".to_owned(),
                reason: "r1".to_owned(),
            },
        )
        .expect("append seq 2");
    rt.command
        .append_event(
            "main",
            "agent",
            AuthorityTier::AgentRecorded,
            EventDetail::Rationale {
                task: Some("beta".to_owned()),
                decision: "d2".to_owned(),
                reason: "r2".to_owned(),
            },
        )
        .expect("append seq 3");

    // Filter matching only seq 2 (`alpha`), while ledger tip is seq 3.
    let alpha_filter = EventFilter {
        task: Some("alpha".to_owned()),
        ..EventFilter::default()
    };
    let (matched, scanned_tip) = rt
        .query
        .get_filtered_events_with_tip("main", &alpha_filter, 20, None)
        .expect("filtered snapshot");
    assert_eq!(matched.len(), 1);
    assert_eq!(matched[0].seq, 2);
    assert_eq!(
        scanned_tip, 3,
        "scanned_tip_seq must equal exact snapshot tip (3), not last matched seq (2)"
    );

    // Filter matching 0 events still reports exact snapshot tip (3).
    let none_filter = EventFilter {
        task: Some("nonexistent".to_owned()),
        ..EventFilter::default()
    };
    let (empty_matched, empty_tip) = rt
        .query
        .get_filtered_events_with_tip("main", &none_filter, 20, None)
        .expect("empty filtered snapshot");
    assert!(empty_matched.is_empty());
    assert_eq!(empty_tip, 3);

    // Append seq 4 after snapshot; follow poll using `since_seq = Some(scanned_tip)` gets seq 4
    // cleanly without skipping or duplicating.
    let ev4 = rt
        .command
        .append_event(
            "main",
            "agent",
            AuthorityTier::AgentRecorded,
            EventDetail::Rationale {
                task: Some("alpha".to_owned()),
                decision: "d3".to_owned(),
                reason: "r3".to_owned(),
            },
        )
        .expect("append seq 4");
    assert_eq!(ev4.seq, 4);

    let follow_batch = rt
        .query
        .get_recent_events("main", 1_000, Some(scanned_tip))
        .expect("follow poll");
    assert_eq!(follow_batch.len(), 1);
    assert_eq!(follow_batch[0].seq, 4);

    // Unfiltered query with limit=1 also returns exact tip (4).
    let (unfiltered, tip) = rt
        .query
        .get_filtered_events_with_tip("main", &EventFilter::default(), 1, None)
        .expect("unfiltered snapshot");
    assert_eq!(unfiltered.len(), 1);
    assert_eq!(unfiltered[0].seq, 4);
    assert_eq!(tip, 4);

    // Ensure event_type/stage filters stay valid and return exact tip too.
    let proof_filter = EventFilter {
        types: vec![EventKind::Proof],
        stage: Some(ProofStage::Green),
        ..EventFilter::default()
    };
    let (no_proofs, tip2) = rt
        .query
        .get_filtered_events_with_tip("main", &proof_filter, 10, None)
        .expect("proof filter snapshot");
    assert!(no_proofs.is_empty());
    assert_eq!(tip2, 4);
}

#[test]
fn o6_session_rollover_preserves_pre_task_non_blocking_gates_and_drops_closed_task_gates() {
    let ws = TempDir::new().expect("ws tempdir");
    let policy_dir = new_policy_dir();

    assert_arlog_ok(ws.path(), policy_dir.path(), &["init", "--no-mcp-json"]);

    let mut mcp = LiveMcp::spawn(ws.path(), policy_dir.path(), false);

    // 1. Open task `t-open` + blocking AUTHORIZE gate.
    let (is_err, _) = mcp.call_tool_json(
        "arlog_append_event",
        json!({
            "type": "state_update",
            "payload": { "task": "t-open", "status": "IN_PROGRESS" }
        }),
    );
    assert!(!is_err);
    let (is_err, g_open) = mcp.call_tool_json(
        "arlog_request_human",
        json!({
            "request_id": "req-open",
            "task": "t-open",
            "intent": "AUTHORIZE",
            "question": "Approve migration?",
            "blocking": true
        }),
    );
    assert!(!is_err);
    let g_open_id = g_open["payload"]["request_id"]
        .as_str()
        .expect("g_open id")
        .to_owned();

    // 2. Pre-task non-blocking CLARIFY & COLLECT gates with NO TaskRecord.
    let (is_err, g_pre) = mcp.call_tool_json(
        "arlog_request_human",
        json!({
            "request_id": "req-pre",
            "task": "t-unstarted",
            "intent": "COLLECT",
            "question": "Which API endpoint version?",
            "options": ["v1", "v2"],
            "blocking": false
        }),
    );
    assert!(!is_err);
    let g_pre_id = g_pre["payload"]["request_id"]
        .as_str()
        .expect("g_pre id")
        .to_owned();

    // 3. Non-blocking INFORM request (must NOT enter pending_gates or carry).
    let (is_err, _) = mcp.call_tool_json(
        "arlog_request_human",
        json!({
            "request_id": "req-info",
            "task": "t-info",
            "intent": "INFORM",
            "question": "FYI checkpoint",
            "blocking": false
        }),
    );
    assert!(!is_err);

    // 4. Closed tasks (`t-done` COMPLETED via waiver, `t-cancelled` CANCELLED) with lingering
    //    non-blocking pending gates that must be DROPPED on rollover.
    let (is_err, _) = mcp.call_tool_json(
        "arlog_append_event",
        json!({
            "type": "state_update",
            "payload": { "task": "t-done", "status": "IN_PROGRESS" }
        }),
    );
    assert!(!is_err);
    let (is_err, g_done) = mcp.call_tool_json(
        "arlog_request_human",
        json!({
            "request_id": "req-done",
            "task": "t-done",
            "intent": "COLLECT",
            "question": "Optional done-task note?",
            "blocking": false
        }),
    );
    assert!(!is_err);
    let g_done_id = g_done["payload"]["request_id"]
        .as_str()
        .expect("g_done id")
        .to_owned();

    // Issue Tier-2 proof waiver for `t-done` so we can close it cleanly.
    assert_arlog_ok(
        ws.path(),
        policy_dir.path(),
        &[
            "decide",
            "--task",
            "t-done",
            "--decision",
            "waive docs task",
            "--rationale",
            "test waiver",
            "--waive-proof",
        ],
    );
    let rt_mid = WorkspaceRuntime::open(ws.path().to_path_buf()).expect("open mid runtime");
    let state_mid = rt_mid.query.get_state("main").expect("mid state");
    let waiver_seq = state_mid
        .decisions
        .values()
        .find(|d| d.is_proof_waiver && d.task.as_deref() == Some("t-done"))
        .expect("waiver decision")
        .seq;

    let (is_err, _) = mcp.call_tool_json(
        "arlog_append_event",
        json!({
            "type": "state_update",
            "payload": {
                "task": "t-done",
                "status": "COMPLETED",
                "evidence": { "kind": "human_waiver", "decision_seq": waiver_seq }
            }
        }),
    );
    assert!(!is_err);

    // Cancelled task with lingering non-blocking gate.
    let (is_err, _) = mcp.call_tool_json(
        "arlog_append_event",
        json!({
            "type": "state_update",
            "payload": { "task": "t-cancelled", "status": "IN_PROGRESS" }
        }),
    );
    assert!(!is_err);
    let (is_err, g_cancelled) = mcp.call_tool_json(
        "arlog_request_human",
        json!({
            "request_id": "req-cancelled",
            "task": "t-cancelled",
            "intent": "COLLECT",
            "question": "Cancelled task question?",
            "blocking": false
        }),
    );
    assert!(!is_err);
    let g_cancelled_id = g_cancelled["payload"]["request_id"]
        .as_str()
        .expect("g_cancelled id")
        .to_owned();
    let (is_err, _) = mcp.call_tool_json(
        "arlog_append_event",
        json!({
            "type": "state_update",
            "payload": { "task": "t-cancelled", "status": "CANCELLED", "note": "dropped" }
        }),
    );
    assert!(!is_err);

    mcp.shutdown();

    // Roll over with `--carry-open`.
    assert_arlog_ok(
        ws.path(),
        policy_dir.path(),
        &["session", "new", "--carry-open"],
    );

    let rt_after = WorkspaceRuntime::open(ws.path().to_path_buf()).expect("open rolled runtime");
    let state_after = rt_after.query.get_state("main").expect("rolled state");

    assert!(
        state_after.pending_gates.contains_key(&g_open_id),
        "open-task blocking gate must be carried"
    );
    assert!(
        state_after.pending_gates.contains_key(&g_pre_id),
        "pre-task non-blocking gate must be carried: {:?}",
        state_after.pending_gates
    );
    assert!(
        !state_after.pending_gates.contains_key(&g_done_id),
        "COMPLETED-task gate must be dropped"
    );
    assert!(
        !state_after.pending_gates.contains_key(&g_cancelled_id),
        "CANCELLED-task gate must be dropped"
    );
    assert_eq!(
        state_after.pending_gates.len(),
        2,
        "unexpected extra gates carried (e.g. non-blocking INFORM): {:?}",
        state_after.pending_gates
    );
}

#[test]
fn o7_mcp_session_rollover_read_resync_and_mutate_fail_closed() {
    let ws = TempDir::new().expect("ws tempdir");
    let policy_dir = new_policy_dir();

    assert_arlog_ok(ws.path(), policy_dir.path(), &["init", "--no-mcp-json"]);
    assert_arlog_ok(ws.path(), policy_dir.path(), &["goal", "Session 1"]);
    assert_arlog_ok(
        ws.path(),
        policy_dir.path(),
        &["fork", "--at", "1", "--name", "exp-1"],
    );

    let mut mcp = LiveMcp::spawn(ws.path(), policy_dir.path(), false);

    // Switch long-lived MCP to forked branch `exp-1`.
    let (is_err, sw) = mcp.call_tool_json(
        "arlog_get_branch_state",
        json!({ "branch": "exp-1", "switch": true }),
    );
    assert!(!is_err, "switch to exp-1 failed: {sw}");
    assert_eq!(sw["active_branch"], "exp-1");

    // External `arlog session new` rolls over to Session 2 (only `main` exists).
    assert_arlog_ok(ws.path(), policy_dir.path(), &["session", "new"]);
    let rt_s2 = WorkspaceRuntime::open(ws.path().to_path_buf()).expect("open s2");
    let (s2_id, _) = rt_s2.store.active_session_and_branch().expect("s2 head");

    // 1. Blind mutating call omitting `branch` MUST fail closed with SESSION_BRANCH_STALE.
    let (is_err, stale) = mcp.call_tool_json(
        "arlog_append_event",
        json!({
            "type": "rationale",
            "payload": {
                "decision": "blind write",
                "reason": "must fail closed after rollover"
            }
        }),
    );
    assert!(is_err, "expected SESSION_BRANCH_STALE: {stale}");
    assert_eq!(stale["code"], "SESSION_BRANCH_STALE");
    assert!(
        stale["remediation"]
            .as_str()
            .unwrap_or("")
            .contains("arlog_get_state"),
        "remediation should guide resync: {stale}"
    );

    // 2. Explicit `branch: "exp-1"` MUST still fail with BRANCH_NOT_FOUND (no silent redirect).
    let (is_err, not_found) = mcp.call_tool_json(
        "arlog_get_state",
        json!({ "branch": "exp-1", "format": "json" }),
    );
    assert!(is_err, "explicit missing branch must fail: {not_found}");
    assert_eq!(not_found["code"], "BRANCH_NOT_FOUND");

    // 3. Read-only `arlog_get_state` omitting `branch` MUST auto-resync to S2's `main`.
    let (is_err, s2_state) = mcp.call_tool_json("arlog_get_state", json!({ "format": "json" }));
    assert!(
        !is_err,
        "read-only get_state should resync after rollover: {s2_state}"
    );
    assert_eq!(s2_state["session_id"], s2_id);
    assert_eq!(s2_state["branch"], "main");

    // 4. Subsequent mutating call omitting `branch` now succeeds on S2's `main`.
    let (is_err, ev_s2) = mcp.call_tool_json(
        "arlog_append_event",
        json!({
            "type": "rationale",
            "payload": {
                "decision": "post-resync write",
                "reason": "lands on S2 main"
            }
        }),
    );
    assert!(!is_err, "mutation after resync should succeed: {ev_s2}");
    assert_eq!(ev_s2["session"], s2_id);
    assert_eq!(ev_s2["branch"], "main");

    // 5. External rollover while MCP is ALREADY on `main` -> omitted-branch write succeeds
    //    seamlessly on Session 3's `main`.
    assert_arlog_ok(ws.path(), policy_dir.path(), &["session", "new"]);
    let (s3_id, _) = rt_s2.store.active_session_and_branch().expect("s3 head");
    let (is_err, ev_s3) = mcp.call_tool_json(
        "arlog_append_event",
        json!({
            "type": "rationale",
            "payload": {
                "decision": "seamless main rollover",
                "reason": "main exists in S3"
            }
        }),
    );
    assert!(!is_err, "main->main rollover should be seamless: {ev_s3}");
    assert_eq!(ev_s3["session"], s3_id);
    assert_eq!(ev_s3["branch"], "main");

    // 6. Fork `exp-2` in S3, switch MCP to `exp-2`, roll over to S4, then explicitly call
    //    `arlog_get_branch_state(branch: "main", switch: true)` -> resyncs both branch & session.
    assert_arlog_ok(
        ws.path(),
        policy_dir.path(),
        &["fork", "--at", "1", "--name", "exp-2"],
    );
    let (is_err, _) = mcp.call_tool_json(
        "arlog_get_branch_state",
        json!({ "branch": "exp-2", "switch": true }),
    );
    assert!(!is_err);
    assert_arlog_ok(ws.path(), policy_dir.path(), &["session", "new"]);
    let (s4_id, _) = rt_s2.store.active_session_and_branch().expect("s4 head");

    let (is_err, sw_s4) = mcp.call_tool_json(
        "arlog_get_branch_state",
        json!({ "branch": "main", "switch": true }),
    );
    assert!(!is_err, "explicit switch to S4 main failed: {sw_s4}");
    assert_eq!(sw_s4["active_branch"], "main");

    let (is_err, ev_s4) = mcp.call_tool_json(
        "arlog_append_event",
        json!({
            "type": "rationale",
            "payload": {
                "decision": "post-switch write",
                "reason": "lands on S4 main"
            }
        }),
    );
    assert!(!is_err, "write after explicit switch failed: {ev_s4}");
    assert_eq!(ev_s4["session"], s4_id);
    assert_eq!(ev_s4["branch"], "main");

    mcp.shutdown();
}

#[test]
fn rt_high1_failed_readonly_calls_do_not_silently_resync_mcp_branch_state() {
    let ws = TempDir::new().expect("ws tempdir");
    let policy_dir = new_policy_dir();

    assert_arlog_ok(ws.path(), policy_dir.path(), &["init", "--no-mcp-json"]);
    assert_arlog_ok(ws.path(), policy_dir.path(), &["goal", "RT HIGH-1"]);
    assert_arlog_ok(
        ws.path(),
        policy_dir.path(),
        &["fork", "--at", "1", "--name", "exp-1"],
    );

    let mut mcp = LiveMcp::spawn(ws.path(), policy_dir.path(), false);
    let (is_err, _) = mcp.call_tool_json(
        "arlog_get_branch_state",
        json!({ "branch": "exp-1", "switch": true }),
    );
    assert!(!is_err);

    // Double rollover S1 -> S2 -> S3 (only `main` exists).
    assert_arlog_ok(ws.path(), policy_dir.path(), &["session", "new"]);
    assert_arlog_ok(ws.path(), policy_dir.path(), &["session", "new"]);

    // 1. Failing read-only protocol errors (-32602) MUST NOT mutate McpBranchState.
    let bad_fmt_id = mcp.alloc_id();
    let bad_fmt = mcp.send(json!({
        "jsonrpc": "2.0",
        "id": bad_fmt_id,
        "method": "tools/call",
        "params": {
            "name": "arlog_get_state",
            "arguments": { "format": "bogus" }
        }
    }));
    assert_eq!(bad_fmt["error"]["code"], -32602);

    let missing_seq_id = mcp.alloc_id();
    let missing_seq = mcp.send(json!({
        "jsonrpc": "2.0",
        "id": missing_seq_id,
        "method": "tools/call",
        "params": {
            "name": "arlog_get_proof_detail",
            "arguments": {}
        }
    }));
    assert_eq!(missing_seq["error"]["code"], -32602);

    // 2. Failing read-only tool errors (TASK_NOT_FOUND / INVALID_INPUT) MUST NOT mutate McpBranchState.
    let (is_err, task_nf) =
        mcp.call_tool_json("arlog_get_state", json!({ "task": "t-only-on-exp1" }));
    assert!(is_err);
    assert_eq!(task_nf["code"], "TASK_NOT_FOUND");

    let (is_err, bad_limit) = mcp.call_tool_json("arlog_get_recent_events", json!({ "limit": 0 }));
    assert!(is_err);
    assert_eq!(bad_limit["code"], "INVALID_INPUT");

    // 3. Blind mutating call omitting `branch` (and explicit `branch: null`) MUST STILL fail
    //    closed with SESSION_BRANCH_STALE.
    for args in [
        json!({
            "type": "rationale",
            "payload": { "decision": "blind", "reason": "must still fail" }
        }),
        json!({
            "branch": null,
            "type": "rationale",
            "payload": { "decision": "blind-null", "reason": "must still fail" }
        }),
    ] {
        let (is_err, stale) = mcp.call_tool_json("arlog_append_event", args);
        assert!(is_err, "expected SESSION_BRANCH_STALE: {stale}");
        assert_eq!(stale["code"], "SESSION_BRANCH_STALE");
        assert!(
            stale["remediation"]
                .as_str()
                .unwrap_or("")
                .contains("switch: true"),
            "remediation should give exact resync args: {stale}"
        );
    }

    // 4. Non-string `branch: 123` returns JSON-RPC -32602 Invalid params (not SESSION_BRANCH_STALE).
    let bad_branch_id = mcp.alloc_id();
    let bad_branch = mcp.send(json!({
        "jsonrpc": "2.0",
        "id": bad_branch_id,
        "method": "tools/call",
        "params": {
            "name": "arlog_append_event",
            "arguments": {
                "branch": 123,
                "type": "rationale",
                "payload": { "decision": "x", "reason": "y" }
            }
        }
    }));
    assert_eq!(bad_branch["error"]["code"], -32602);

    // 5. Explicit `arlog_get_branch_state(branch: "main", switch: false)` does NOT resync.
    let (is_err, peek) = mcp.call_tool_json(
        "arlog_get_branch_state",
        json!({ "branch": "main", "switch": false }),
    );
    assert!(!is_err);
    assert_eq!(peek["switched"], false);
    let (is_err, still_stale) = mcp.call_tool_json(
        "arlog_append_event",
        json!({
            "type": "rationale",
            "payload": { "decision": "still stale", "reason": "peek did not switch" }
        }),
    );
    assert!(is_err);
    assert_eq!(still_stale["code"], "SESSION_BRANCH_STALE");

    mcp.shutdown();

    // 6. Read-only MCP switched to a fork before rollover resyncs seamlessly on audit/verify.
    assert_arlog_ok(ws.path(), policy_dir.path(), &["goal", "S3 goal"]);
    assert_arlog_ok(
        ws.path(),
        policy_dir.path(),
        &["fork", "--at", "1", "--name", "ro-exp"],
    );
    let mut ro_mcp = LiveMcp::spawn(ws.path(), policy_dir.path(), true);
    let (is_err, _) = ro_mcp.call_tool_json(
        "arlog_get_branch_state",
        json!({ "branch": "ro-exp", "switch": true }),
    );
    assert!(!is_err);
    assert_arlog_ok(ws.path(), policy_dir.path(), &["session", "new"]);

    let (is_err, digest) = ro_mcp.call_tool_json("arlog_get_audit_digest", json!({}));
    assert!(!is_err, "read-only audit should resync: {digest}");
    assert_eq!(digest["branch"], "main");
    let (is_err, verified) = ro_mcp.call_tool_json("arlog_verify_chain", json!({}));
    assert!(
        !is_err,
        "read-only verify should succeed on resynced main: {verified}"
    );
    assert_eq!(verified["branch"], "main");
    ro_mcp.shutdown();
}

#[test]
fn rt_med2_schema_invalid_sealed_config_fails_closed_without_flipping_seal_status() {
    let ws = TempDir::new().expect("ws tempdir");
    let policy_dir = new_policy_dir();

    assert_arlog_ok(ws.path(), policy_dir.path(), &["init", "--no-mcp-json"]);

    let mut mcp = LiveMcp::spawn(ws.path(), policy_dir.path(), false);

    // Replace config.json with a schema-invalid config (forbidden shell wrapper `sh`) and
    // write a matching seal digest in `policy_dir`.
    let mut bad_cfg = Config::default();
    bad_cfg.allowlist.push(AllowlistRule {
        program: "sh".to_owned(),
        allowed_arg_prefixes: vec!["-c".to_owned()],
        timeout_secs: Some(10),
    });
    let bad_bytes = serde_json::to_vec_pretty(&bad_cfg).expect("serialize bad cfg");
    fs::write(ws.path().join(".arlog").join("config.json"), &bad_bytes).expect("write bad cfg");
    let (_canon_ws, seal_key) = compute_workspace_policy_key(ws.path()).expect("compute seal key");
    let seal_path = policy_dir.path().join(format!("{seal_key}.json"));
    let mut seal_json: Value =
        serde_json::from_slice(&fs::read(&seal_path).expect("read seal")).expect("parse seal");
    seal_json["config_blake3"] = Value::String(blake3::hash(&bad_bytes).to_hex().to_string());
    fs::write(
        &seal_path,
        serde_json::to_vec_pretty(&seal_json).expect("serialize seal"),
    )
    .expect("write seal for schema-invalid config");

    // Reload MUST fail closed with INVALID_INPUT (forbidden shell wrapper) and never apply `sh`.
    let (is_err, err_resp) = mcp.call_tool_json("arlog_get_state", json!({}));
    assert!(
        is_err,
        "schema-invalid sealed config must fail closed: {err_resp}"
    );
    assert_eq!(err_resp["code"], "INVALID_INPUT");

    // Restoring valid config and sealing recovers cleanly in the same live MCP process.
    let mut good_cfg = Config::default();
    good_cfg.allowlist.push(AllowlistRule {
        program: "echo".to_owned(),
        allowed_arg_prefixes: vec!["recovered".to_owned()],
        timeout_secs: Some(10),
    });
    write_config(ws.path(), &good_cfg);
    assert_arlog_ok(ws.path(), policy_dir.path(), &["policy", "seal"]);

    let (is_err, ok_proof) = mcp.call_tool_json(
        "arlog_run_proof",
        json!({ "task": "t-rec", "program": "echo", "args": ["recovered"] }),
    );
    assert!(!is_err, "recovery after valid seal failed: {ok_proof}");
    assert_eq!(ok_proof["payload"]["stage"], "GREEN");

    mcp.shutdown();
}

#[test]
fn rt_low2_grandparent_torn_tail_fails_verify_attestations_and_tight_audit_budget() {
    let ws = TempDir::new().expect("ws tempdir");
    let policy_dir = new_policy_dir();

    assert_arlog_ok(ws.path(), policy_dir.path(), &["init", "--no-mcp-json"]);
    assert_arlog_ok(ws.path(), policy_dir.path(), &["goal", "Root"]);
    assert_arlog_ok(
        ws.path(),
        policy_dir.path(),
        &["fork", "--at", "1", "--name", "mid"],
    );
    assert_arlog_ok(
        ws.path(),
        policy_dir.path(),
        &["--branch", "mid", "goal", "Mid"],
    );
    assert_arlog_ok(
        ws.path(),
        policy_dir.path(),
        &["--branch", "mid", "fork", "--at", "2", "--name", "leaf"],
    );

    // Corrupt EOF of grandparent `main`.
    let main_log = active_branch_events_path(ws.path(), "main");
    let mut f = OpenOptions::new()
        .append(true)
        .open(&main_log)
        .expect("open main events.jsonl");
    f.write_all(b"{\"broken\":true").expect("append torn tail");
    f.flush().expect("flush");
    drop(f);

    let rt = WorkspaceRuntime::open(ws.path().to_path_buf()).expect("open runtime");
    assert!(
        rt.query.verify_chain("leaf").is_err(),
        "grandparent torn tail must fail verify_chain"
    );
    assert!(
        rt.query
            .verify_attestations(
                "leaf",
                None,
                &arlog::adapters::outbound::Ed25519SignatureVerifier,
            )
            .is_err(),
        "grandparent torn tail must fail verify_attestations"
    );

    // Audit digest under tightest allowed budget (512 chars) stays valid JSON and flags torn tail.
    let mut ro_mcp = LiveMcp::spawn(ws.path(), policy_dir.path(), true);
    let (is_err, digest) = ro_mcp.call_tool_json(
        "arlog_get_audit_digest",
        json!({ "branch": "leaf", "max_chars": 512 }),
    );
    assert!(!is_err, "tight-budget audit failed: {digest}");
    assert_eq!(digest["chain_verified"], false);
    assert_eq!(digest["integrity_ok"], false);
    ro_mcp.shutdown();
}

#[test]
fn rt_edge_filtered_tail_bounds_and_rollover_without_carry_open() {
    let ws = TempDir::new().expect("ws tempdir");
    let policy_dir = new_policy_dir();

    assert_arlog_ok(ws.path(), policy_dir.path(), &["init", "--no-mcp-json"]);
    let rt = WorkspaceRuntime::open(ws.path().to_path_buf()).expect("open runtime");

    // Empty branch returns scanned_tip_seq == 0.
    let (empty, tip0) = rt
        .query
        .get_filtered_events_with_tip("main", &EventFilter::default(), 10, None)
        .expect("empty branch snapshot");
    assert!(empty.is_empty());
    assert_eq!(tip0, 0);

    // Invalid limit bounds fail closed.
    assert!(
        rt.query
            .get_filtered_events_with_tip("main", &EventFilter::default(), 0, None)
            .is_err()
    );
    assert!(
        rt.query
            .get_filtered_events_with_tip("main", &EventFilter::default(), 1_001, None)
            .is_err()
    );

    // `since_seq` beyond tip returns empty events and exact tip.
    assert_arlog_ok(ws.path(), policy_dir.path(), &["goal", "One event"]);
    let (beyond, tip1) = rt
        .query
        .get_filtered_events_with_tip("main", &EventFilter::default(), 10, Some(99))
        .expect("since_seq > tip");
    assert!(beyond.is_empty());
    assert_eq!(tip1, 1);

    // Pre-task non-blocking gate is NOT carried when `--carry-open` is omitted.
    let mut mcp = LiveMcp::spawn(ws.path(), policy_dir.path(), false);
    let (is_err, _) = mcp.call_tool_json(
        "arlog_request_human",
        json!({
            "request_id": "req-nocopy",
            "task": "t-pre",
            "intent": "COLLECT",
            "question": "Should not carry without --carry-open",
            "blocking": false
        }),
    );
    assert!(!is_err);
    mcp.shutdown();

    assert_arlog_ok(ws.path(), policy_dir.path(), &["session", "new"]);
    let state_clean = rt.query.get_state("main").expect("clean rollover state");
    assert!(
        state_clean.pending_gates.is_empty(),
        "session new without --carry-open must not carry pending gates"
    );
}
