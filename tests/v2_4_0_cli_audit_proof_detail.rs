#![forbid(unsafe_code)]

use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use arlog::adapters::inbound::cli::skill::{EMBEDDED_ARLOG_CLI_REF, EMBEDDED_ARLOG_OPS_SKILL};
use arlog::adapters::inbound::cli::workspace::WorkspaceRuntime;
use arlog::adapters::inbound::cli::{EXIT_ERROR, EXIT_INTEGRITY, EXIT_OK, EXIT_USAGE, run_cli};
use arlog::adapters::outbound::{Blake3Hasher, SystemClock};
use arlog::core::domain::{
    A2HIntent, AuthorityTier, CompletionEvidence, Event, EventDetail, GitStateBinding,
    HumanRequestInput, MAX_EMBEDDED_CLI_REF_BYTES, ProofStage, SCHEMA_VERSION_V1, TaskStatus,
    UNTRUSTED_DATA_TRUST_LABEL, VERIFIER_ACTOR,
};
use arlog::core::ports::{Clock, CommandPort, Hasher, LedgerStore, LedgerWriteTx};
use serde_json::{Value, json};
use tempfile::TempDir;
use zeroize::Zeroizing;

fn arlog_bin() -> &'static str {
    env!("CARGO_BIN_EXE_arlog")
}

fn new_temp_dir() -> TempDir {
    let dir = TempDir::new().expect("tempdir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))
            .expect("chmod 0700 tempdir");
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

fn run_arlog_raw(ws: &Path, policy_dir: &Path, args: &[&str]) -> (i32, Vec<u8>, String) {
    let out = run_arlog(ws, policy_dir, args);
    (
        out.status.code().unwrap_or(-1),
        out.stdout,
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn init_ws(ws: &Path, policy_dir: &Path) -> String {
    let out = run_arlog(ws, policy_dir, &["init", "--no-mcp-json"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "init failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let rt = WorkspaceRuntime::open(ws.to_path_buf()).expect("open runtime");
    let (sid, _) = rt.store.active_session_and_branch().expect("head");
    sid
}

fn git_cmd(ws: &Path, args: &[&str]) {
    let out = Command::new("git")
        .current_dir(ws)
        .args(args)
        .output()
        .expect("run git");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
}

fn init_git_repo(ws: &Path) -> String {
    git_cmd(ws, &["init", "-q"]);
    git_cmd(ws, &["config", "user.email", "test@example.com"]);
    git_cmd(ws, &["config", "user.name", "Test User"]);
    fs::write(ws.join(".gitignore"), ".arlog/\n").expect("write .gitignore");
    fs::write(ws.join("src.txt"), "v1\n").expect("write src.txt");
    git_cmd(ws, &["add", ".gitignore", "src.txt"]);
    git_cmd(ws, &["commit", "-q", "-m", "initial"]);
    let out = Command::new("git")
        .current_dir(ws)
        .args(["rev-parse", "HEAD"])
        .output()
        .expect("rev-parse HEAD");
    assert!(out.status.success());
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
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
            .expect("spawn arlog mcp");
        let stdin = child.stdin.take().expect("mcp stdin");
        let stdout = BufReader::new(child.stdout.take().expect("mcp stdout"));
        let mut mcp = Self {
            child,
            stdin,
            stdout,
            next_id: 1,
        };
        let id = mcp.alloc_id();
        let init = mcp.send(json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "clientInfo": { "name": "slice41-test" }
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

    fn call_tool_raw(&mut self, name: &str, arguments: Value) -> Value {
        let id = self.alloc_id();
        self.send(json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": {
                "name": name,
                "arguments": arguments
            }
        }))
    }

    fn call_tool(&mut self, name: &str, arguments: Value) -> (bool, String) {
        let resp = self.call_tool_raw(name, arguments);
        let result = resp.get("result").expect("tools/call result");
        let is_error = result
            .get("isError")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let text = result["content"][0]["text"]
            .as_str()
            .expect("tool content text")
            .to_owned();
        (is_error, text)
    }
}

impl Drop for LiveMcp {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct ProofFixture<'a> {
    task: &'a str,
    cmd: &'a str,
    exit_code: i32,
    stage: ProofStage,
    output_snippet: &'a str,
    env_scrubbed: Option<bool>,
    env_passed_keys: Vec<String>,
    git_state: Option<GitStateBinding>,
}

fn append_proof_event(ws: &Path, fixture: ProofFixture<'_>) -> u64 {
    let rt = WorkspaceRuntime::open(ws.to_path_buf()).expect("open runtime");
    let b3 = blake3::hash(fixture.output_snippet.as_bytes())
        .to_hex()
        .to_string();
    let clock = SystemClock::new();
    let hasher = Blake3Hasher;
    rt.store
        .with_write_tx("main", |tx| {
            let mut state = tx.load_state()?;
            let mut ev = Event {
                schema_version: SCHEMA_VERSION_V1,
                id: clock.new_ulid(),
                seq: state.last_seq.saturating_add(1),
                ts: clock.utc_rfc3339(),
                session: tx.session_id().to_owned(),
                branch: tx.branch().to_owned(),
                actor: VERIFIER_ACTOR.to_owned(),
                model_id: None,
                machine_id: None,
                attestation: None,
                prev_hash: state.last_hash.clone(),
                hash: String::new(),
                detail: EventDetail::Proof {
                    task: fixture.task.to_owned(),
                    cmd: fixture.cmd.to_owned(),
                    exit_code: fixture.exit_code,
                    stage: fixture.stage,
                    output_snippet: fixture.output_snippet.to_owned(),
                    verified_by_os: true,
                    duration_ms: Some(42),
                    output_bytes: Some(fixture.output_snippet.len() as u64),
                    output_blake3: Some(b3),
                    git_state: fixture.git_state,
                    env_fingerprint: None,
                    env_scrubbed: fixture.env_scrubbed,
                    env_passed_keys: fixture.env_passed_keys,
                    cmd_blake3: None,
                },
            };
            ev.hash = hasher.compute_event_hash(&ev)?;
            let line = serde_json::to_vec(&ev).expect("serialize proof event");
            tx.append_event(&ev, &line)?;
            state.apply_event(&ev);
            tx.save_state(&state)?;
            Ok(ev.seq)
        })
        .expect("append proof via write_tx")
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

#[test]
fn oracle_1_audit_healthy_json_text_and_mcp_parity() {
    let ws = new_temp_dir();
    let pol = new_temp_dir();
    let _ = init_git_repo(ws.path());
    init_ws(ws.path(), pol.path());

    let out = run_arlog(ws.path(), pol.path(), &["goal", "Ship Slice 41"]);
    assert_eq!(out.status.code(), Some(0));

    // Compare CLI `audit --json`, `audit --format json`, and MCP `arlog_get_audit_digest`.
    let (c1, b1, e1) = run_arlog_raw(ws.path(), pol.path(), &["audit", "--json"]);
    assert_eq!(c1, i32::from(EXIT_OK), "audit --json stderr: {e1}");
    let (c2, b2, e2) = run_arlog_raw(ws.path(), pol.path(), &["audit", "--format", "json"]);
    assert_eq!(c2, i32::from(EXIT_OK), "audit --format json stderr: {e2}");
    assert_eq!(b1, b2, "--json and --format json must be byte-identical");

    let mut mcp = LiveMcp::spawn(ws.path(), pol.path(), true);
    let (is_err, mcp_text) = mcp.call_tool("arlog_get_audit_digest", json!({}));
    assert!(!is_err, "mcp audit error: {mcp_text}");
    let cli_json_str = String::from_utf8(b1).expect("utf8");
    assert_eq!(
        cli_json_str.trim_end_matches('\n'),
        mcp_text,
        "CLI audit JSON must match MCP arlog_get_audit_digest verbatim"
    );

    let parsed: Value = serde_json::from_str(&cli_json_str).expect("parse audit json");
    assert_eq!(parsed["data_trust"], UNTRUSTED_DATA_TRUST_LABEL);
    assert_eq!(parsed["integrity_ok"], true);
    assert_eq!(parsed["chain_verified"], true);

    // Text mode renders summary cleanly and exits 0.
    let (ct, bt, et) = run_arlog_raw(ws.path(), pol.path(), &["audit"]);
    assert_eq!(ct, i32::from(EXIT_OK), "audit text stderr: {et}");
    let text = String::from_utf8(bt).expect("utf8");
    assert!(text.contains("=== arlog Audit Digest ==="));
    assert!(text.contains("Integrity: OK (chain: verified, halted: no)"));
    assert!(text.contains("[Risk Flags]"));
    assert!(text.contains("[Tasks]"));
    assert!(text.contains("[Recent Events]"));

    // Conflicting `--format json --json` exits 2 (usage error).
    let (cc, _, _) = run_arlog_raw(
        ws.path(),
        pol.path(),
        &["audit", "--format", "json", "--json"],
    );
    assert_eq!(cc, i32::from(EXIT_USAGE));
}

#[test]
fn oracle_2_audit_fail_on_thresholds_and_pre_truncation_safety() {
    let ws = new_temp_dir();
    let pol = new_temp_dir();
    init_ws(ws.path(), pol.path());

    // Create a HIGH flag (unresolved blocking gate) plus multiple MEDIUM flags
    // (`FAILED_PROOF_UNRECOVERED`) while `integrity_ok == true`, and enough entries so
    // `--max-chars 512` truncates `risk_flags`.
    {
        let rt = WorkspaceRuntime::open(ws.path().to_path_buf()).expect("open");
        rt.command
            .request_human(
                "main",
                "agent",
                HumanRequestInput {
                    request_id: "gate-high-1".to_owned(),
                    task: "task-gate".to_owned(),
                    intent: A2HIntent::Authorize,
                    question: Zeroizing::new("Approve prod deploy?".to_owned()),
                    options: vec![Zeroizing::new("yes".to_owned())],
                    blocking: true,
                },
            )
            .expect("request human gate");
    }
    for i in 0..8 {
        let task = format!("task-fail-{i:02}");
        append_proof_event(
            ws.path(),
            ProofFixture {
                task: &task,
                cmd: "cargo test",
                exit_code: 101,
                stage: ProofStage::Red,
                output_snippet: "test failed",
                env_scrubbed: Some(true),
                env_passed_keys: vec!["PATH".to_owned()],
                git_state: Some(GitStateBinding::NotAGitRepo),
            },
        );
    }

    // Default (no --fail-on): advisory flags exit 0 because integrity_ok is true.
    let (c0, b0, e0) = run_arlog_raw(ws.path(), pol.path(), &["audit", "--json"]);
    assert_eq!(c0, i32::from(EXIT_OK), "default audit stderr: {e0}");
    let digest: Value = serde_json::from_slice(&b0).expect("parse json");
    assert_eq!(digest["integrity_ok"], true);
    assert!(
        digest["risk_flags"]
            .as_array()
            .expect("flags")
            .iter()
            .any(|f| f["severity"] == "HIGH" && f["code"] == "UNRESOLVED_BLOCKING_GATE")
    );
    assert!(
        digest["risk_flags"]
            .as_array()
            .expect("flags")
            .iter()
            .any(|f| f["severity"] == "MEDIUM" && f["code"] == "FAILED_PROOF_UNRECOVERED")
    );

    // --fail-on critical: only HIGH/MEDIUM/LOW flags exist -> exit 0.
    let (c_crit, _, _) = run_arlog_raw(ws.path(), pol.path(), &["audit", "--fail-on", "critical"]);
    assert_eq!(c_crit, i32::from(EXIT_OK));

    // --fail-on high / medium / low -> exit 1 (after printing digest).
    for level in ["high", "medium", "low"] {
        let (code, out, err) = run_arlog_raw(ws.path(), pol.path(), &["audit", "--fail-on", level]);
        assert_eq!(
            code,
            i32::from(EXIT_ERROR),
            "--fail-on {level} should exit 1 (stderr: {err})"
        );
        let text = String::from_utf8(out).expect("utf8");
        assert!(text.contains("=== arlog Audit Digest ==="));
    }

    // Pre-truncation safety: tight `--max-chars 512` omits risk_flags, yet `--fail-on high`
    // STILL exits 1 because `highest_severity` was captured before budget truncation!
    let (c_trunc, b_trunc, e_trunc) = run_arlog_raw(
        ws.path(),
        pol.path(),
        &["audit", "--json", "--max-chars", "512", "--fail-on", "high"],
    );
    assert_eq!(
        c_trunc,
        i32::from(EXIT_ERROR),
        "tight max-chars must not hide --fail-on trigger (stderr: {e_trunc})"
    );
    let trunc_json: Value = serde_json::from_slice(&b_trunc).expect("parse truncated json");
    assert_eq!(trunc_json["truncated"], true);
    assert!(
        trunc_json["omitted_flags"].as_u64().unwrap_or(0) > 0,
        "expected omitted_flags > 0 under 512-char budget: {trunc_json}"
    );
}

#[test]
fn oracle_3_audit_integrity_exit_3_precedence() {
    // Case A: Tampered hash chain + --fail-on low -> MUST exit 3 (not 1).
    {
        let ws = new_temp_dir();
        let pol = new_temp_dir();
        let sid = init_ws(ws.path(), pol.path());
        let out = run_arlog(ws.path(), pol.path(), &["goal", "valid goal"]);
        assert_eq!(out.status.code(), Some(0));

        let events_path = ws
            .path()
            .join(".arlog/sessions")
            .join(&sid)
            .join("branches/main/events.jsonl");
        let content = fs::read_to_string(&events_path).expect("read events");
        fs::write(&events_path, content.replace("valid goal", "tampered!!")).expect("tamper");

        let (code, body, _) = run_arlog_raw(
            ws.path(),
            pol.path(),
            &["audit", "--json", "--fail-on", "low"],
        );
        assert_eq!(code, i32::from(EXIT_INTEGRITY));
        let v: Value = serde_json::from_slice(&body).expect("parse json");
        assert_eq!(v["integrity_ok"], false);
        assert_eq!(v["chain_verified"], false);
    }

    // Case B: Unrecovered torn tail -> prints digest with integrity_ok: false and exits 3.
    {
        let ws = new_temp_dir();
        let pol = new_temp_dir();
        let sid = init_ws(ws.path(), pol.path());
        let out = run_arlog(ws.path(), pol.path(), &["goal", "clean goal"]);
        assert_eq!(out.status.code(), Some(0));

        let events_path = ws
            .path()
            .join(".arlog/sessions")
            .join(&sid)
            .join("branches/main/events.jsonl");
        let mut f = OpenOptions::new()
            .append(true)
            .open(&events_path)
            .expect("open events");
        f.write_all(b"{\"partial_torn_tail\": true")
            .expect("append torn tail");

        let (code, body, _) = run_arlog_raw(ws.path(), pol.path(), &["audit", "--json"]);
        assert_eq!(code, i32::from(EXIT_INTEGRITY));
        let v: Value = serde_json::from_slice(&body).expect("parse json");
        assert_eq!(v["integrity_ok"], false);
        assert_eq!(v["chain_verified"], false);
    }

    // Case C: CONFIG_SEAL_MISMATCH -> prints digest with integrity_ok: false and exits 3.
    {
        let ws = new_temp_dir();
        let pol = new_temp_dir();
        init_ws(ws.path(), pol.path());
        let cfg_path = ws.path().join(".arlog/config.json");
        let raw = fs::read_to_string(&cfg_path).expect("read config");
        fs::write(&cfg_path, format!("{raw}\n")).expect("tamper config");

        let (code, body, _) = run_arlog_raw(ws.path(), pol.path(), &["audit", "--json"]);
        assert_eq!(code, i32::from(EXIT_INTEGRITY));
        let v: Value = serde_json::from_slice(&body).expect("parse json");
        assert_eq!(v["integrity_ok"], false);
        assert!(
            v["risk_flags"]
                .as_array()
                .expect("flags")
                .iter()
                .any(|f| f["code"] == "CONFIG_SEAL_MISMATCH")
        );
    }
}

#[test]
fn oracle_4_audit_historical_session_ledger_only_no_false_drift() {
    let ws = new_temp_dir();
    let pol = new_temp_dir();
    let _head_sha = init_git_repo(ws.path());
    let s1 = init_ws(ws.path(), pol.path());

    // Capture the real clean Git state binding and complete task `t1` in s1.
    let live_git = {
        let rt = WorkspaceRuntime::open(ws.path().to_path_buf()).expect("open");
        rt.capture_live_audit_workspace()
            .expect("capture live git")
            .git_state
    };
    let proof_seq = append_proof_event(
        ws.path(),
        ProofFixture {
            task: "t1",
            cmd: "cargo test",
            exit_code: 0,
            stage: ProofStage::Green,
            output_snippet: "test result: ok. 1 passed",
            env_scrubbed: Some(true),
            env_passed_keys: vec!["PATH".to_owned()],
            git_state: Some(live_git),
        },
    );
    {
        let rt = WorkspaceRuntime::open(ws.path().to_path_buf()).expect("open");
        rt.command
            .append_event(
                "main",
                "agent",
                AuthorityTier::AgentRecorded,
                EventDetail::StateUpdate {
                    task: "t1".to_owned(),
                    status: TaskStatus::Completed,
                    evidence: Some(CompletionEvidence::Proof { seq: proof_seq }),
                    note: None,
                    artifacts: Vec::new(),
                    spec_path: None,
                    context_files: Vec::new(),
                    depends_on: Vec::new(),
                    claim: None,
                },
            )
            .expect("complete t1");
    }

    // Roll over to s2 and archive s1.
    let out = run_arlog(ws.path(), pol.path(), &["session", "new"]);
    assert_eq!(out.status.code(), Some(0));
    let out = run_arlog(ws.path(), pol.path(), &["session", "archive", &s1]);
    assert_eq!(out.status.code(), Some(0));

    // Mutate working tree so today's Git HEAD/tree differs from s1's proof!
    fs::write(ws.path().join("src.txt"), "v2 drifted after archive\n").expect("mutate src.txt");

    // Auditing archived s1 via `--session` skips live Git probes -> zero POST_COMPLETION_DRIFT.
    let (code, body, err) = run_arlog_raw(
        ws.path(),
        pol.path(),
        &["--session", &s1, "audit", "--json"],
    );
    assert_eq!(code, i32::from(EXIT_OK), "historical audit stderr: {err}");
    let v: Value = serde_json::from_slice(&body).expect("parse json");
    assert_eq!(v["session"], s1);
    assert_eq!(v["integrity_ok"], true);
    let flags = v["risk_flags"].as_array().expect("flags");
    assert!(
        !flags.iter().any(|f| {
            matches!(
                f["code"].as_str(),
                Some(
                    "POST_COMPLETION_DRIFT"
                        | "LIVE_WORKSPACE_PROBE_FAILED"
                        | "EXTERNAL_SYMLINK_IN_TREE"
                )
            )
        }),
        "historical audit must not emit live workspace drift flags: {flags:?}"
    );

    // Now tamper the archived session's hash chain -> MUST fail with exit 3!
    let archived_events = ws
        .path()
        .join(".arlog/archive")
        .join(&s1)
        .join("branches/main/events.jsonl");
    let raw = fs::read_to_string(&archived_events).expect("read archived events");
    fs::write(&archived_events, raw.replace("cargo test", "cargo fake")).expect("tamper archive");
    let (c_tamper, b_tamper, _) = run_arlog_raw(
        ws.path(),
        pol.path(),
        &["--session", &s1, "audit", "--json"],
    );
    assert_eq!(c_tamper, i32::from(EXIT_INTEGRITY));
    let vt: Value = serde_json::from_slice(&b_tamper).expect("parse tampered json");
    assert_eq!(vt["integrity_ok"], false);
    assert!(
        vt["risk_flags"]
            .as_array()
            .expect("flags")
            .iter()
            .any(|f| f["code"] == "CHAIN_INTEGRITY_FAILED")
    );
}

#[test]
fn oracle_5_and_6_show_and_proof_detail_parity_slicing_and_bounds() {
    let ws = new_temp_dir();
    let pol = new_temp_dir();
    init_ws(ws.path(), pol.path());

    // seq 1: Rationale (non-proof)
    let rt = WorkspaceRuntime::open(ws.path().to_path_buf()).expect("open");
    let rat_ev = rt
        .command
        .append_event(
            "main",
            "dev",
            AuthorityTier::AgentRecorded,
            EventDetail::Rationale {
                task: Some("t-show".to_owned()),
                decision: "Use bounded slicing".to_owned(),
                reason: "Prevent unbounded stdout dumps".to_owned(),
            },
        )
        .expect("append rationale");
    drop(rt);

    // seq 2: Proof with multi-byte UTF-8 and env_scrubbed RED (triggers hint)
    let snippet = "line1: ok\n🚀 rocket output\nline3: end";
    let proof_seq = append_proof_event(
        ws.path(),
        ProofFixture {
            task: "t-show",
            cmd: "cargo test --lib",
            exit_code: 1,
            stage: ProofStage::Red,
            output_snippet: snippet,
            env_scrubbed: Some(true),
            env_passed_keys: vec!["HOME".to_owned(), "PATH".to_owned()],
            git_state: Some(GitStateBinding::NotAGitRepo),
        },
    );

    // Oracle 5a: `show <rat_seq>` text & JSON (no proof_detail)
    let (c, out, e) = run_arlog_raw(ws.path(), pol.path(), &["show", &rat_ev.seq.to_string()]);
    assert_eq!(c, i32::from(EXIT_OK), "show rationale stderr: {e}");
    let txt = String::from_utf8(out).expect("utf8");
    assert!(txt.contains("=== arlog Event #1 ==="));
    assert!(txt.contains("Type:      rationale"));
    assert!(txt.contains("Use bounded slicing"));

    let (c, out, _) = run_arlog_raw(
        ws.path(),
        pol.path(),
        &["show", &rat_ev.seq.to_string(), "--json"],
    );
    assert_eq!(c, i32::from(EXIT_OK));
    let v: Value = serde_json::from_slice(&out).expect("parse show json");
    assert_eq!(v["data_trust"], UNTRUSTED_DATA_TRUST_LABEL);
    assert_eq!(v["branch"], "main");
    assert_eq!(v["event"]["seq"], rat_ev.seq);
    assert!(v.get("proof_detail").is_none());

    // Proof-slicing flags on non-proof event fail closed with exit 2.
    for extra in [
        &["--offset", "0"][..],
        &["--max-bytes", "10"][..],
        &["--raw"][..],
    ] {
        let mut args = vec!["show", "1"];
        args.extend_from_slice(extra);
        let (code, _, _) = run_arlog_raw(ws.path(), pol.path(), &args);
        assert_eq!(code, i32::from(EXIT_USAGE), "expected exit 2 for {args:?}");
    }

    // Oracle 5b: `show <proof_seq>` text, JSON (both event + proof_detail), and `--raw`
    let p_str = proof_seq.to_string();
    let (c, out, e) = run_arlog_raw(ws.path(), pol.path(), &["show", &p_str]);
    assert_eq!(c, i32::from(EXIT_OK), "show proof stderr: {e}");
    let txt = String::from_utf8(out).expect("utf8");
    assert!(txt.contains("Type:      proof"));
    assert!(txt.contains("Env Scrubbed:   true"));
    assert!(txt.contains("Env Passed (2): HOME, PATH"));
    assert!(txt.contains("Hint:"));
    assert!(txt.contains("🚀 rocket output"));

    let (c, out, _) = run_arlog_raw(ws.path(), pol.path(), &["show", &p_str, "--json"]);
    assert_eq!(c, i32::from(EXIT_OK));
    let v: Value = serde_json::from_slice(&out).expect("parse show proof json");
    assert_eq!(v["event"]["seq"], proof_seq);
    assert_eq!(v["proof_detail"]["seq"], proof_seq);
    assert_eq!(
        v["proof_detail"]["env_passed_keys"],
        json!(["HOME", "PATH"])
    );
    assert!(v["proof_detail"]["hint"].as_str().is_some());

    let (c, raw_bytes, _) = run_arlog_raw(ws.path(), pol.path(), &["show", &p_str, "--raw"]);
    assert_eq!(c, i32::from(EXIT_OK));
    assert_eq!(
        raw_bytes,
        snippet.as_bytes(),
        "--raw must emit exact slice with no extra newline"
    );

    // Oracle 6a: `proof-detail` JSON parity with MCP `arlog_get_proof_detail`
    let (c, pd_out, e) = run_arlog_raw(
        ws.path(),
        pol.path(),
        &[
            "proof-detail",
            &p_str,
            "--offset",
            "0",
            "--max-bytes",
            "16",
            "--json",
        ],
    );
    assert_eq!(c, i32::from(EXIT_OK), "proof-detail json stderr: {e}");
    let pd_cli: Value = serde_json::from_slice(&pd_out).expect("parse proof-detail json");

    let mut mcp = LiveMcp::spawn(ws.path(), pol.path(), true);
    let (is_err, mcp_text) = mcp.call_tool(
        "arlog_get_proof_detail",
        json!({ "seq": proof_seq, "offset": 0, "max_bytes": 16 }),
    );
    assert!(!is_err, "mcp proof detail error: {mcp_text}");
    let pd_mcp: Value = serde_json::from_str(&mcp_text).expect("parse mcp proof detail");
    assert_eq!(pd_cli, pd_mcp, "CLI proof-detail JSON must match MCP 1:1");

    // Paginated `--raw` round-trip reconstructs exact snippet.
    let mut reconstructed = Vec::new();
    let mut offset = 0usize;
    loop {
        let off_s = offset.to_string();
        let (c, jbytes, _) = run_arlog_raw(
            ws.path(),
            pol.path(),
            &[
                "proof-detail",
                &p_str,
                "--offset",
                &off_s,
                "--max-bytes",
                "12",
                "--json",
            ],
        );
        assert_eq!(c, i32::from(EXIT_OK));
        let page: Value = serde_json::from_slice(&jbytes).expect("page json");
        let (cr, rbytes, _) = run_arlog_raw(
            ws.path(),
            pol.path(),
            &[
                "proof-detail",
                &p_str,
                "--offset",
                &off_s,
                "--max-bytes",
                "12",
                "--raw",
            ],
        );
        assert_eq!(cr, i32::from(EXIT_OK));
        assert_eq!(rbytes, page["content"].as_str().unwrap().as_bytes());
        reconstructed.extend_from_slice(&rbytes);
        if !page["has_more"].as_bool().unwrap() {
            break;
        }
        offset = page["next_offset"].as_u64().unwrap() as usize;
    }
    assert_eq!(reconstructed, snippet.as_bytes());

    // Offset past end returns empty slice with exit 0.
    let (c, out, _) = run_arlog_raw(
        ws.path(),
        pol.path(),
        &["proof-detail", &p_str, "--offset", "9999", "--json"],
    );
    assert_eq!(c, i32::from(EXIT_OK));
    let past: Value = serde_json::from_slice(&out).expect("past json");
    assert_eq!(past["returned_bytes"], 0);
    assert_eq!(past["has_more"], false);
    assert_eq!(past["next_offset"], snippet.len());

    // Mid-codepoint `--max-bytes 1` at '🚀' (4-byte char starting at byte 10) fails with exit 2.
    let (c, _, _) = run_arlog_raw(
        ws.path(),
        pol.path(),
        &["proof-detail", &p_str, "--offset", "10", "--max-bytes", "1"],
    );
    assert_eq!(c, i32::from(EXIT_USAGE));

    // Error codes: non-proof -> 2, seq 0 -> 2, missing seq -> 1, out-of-range bounds -> 2.
    assert_eq!(
        run_arlog_raw(ws.path(), pol.path(), &["proof-detail", "1"]).0,
        i32::from(EXIT_USAGE)
    );
    assert_eq!(
        run_arlog_raw(ws.path(), pol.path(), &["proof-detail", "0"]).0,
        i32::from(EXIT_USAGE)
    );
    assert_eq!(
        run_arlog_raw(ws.path(), pol.path(), &["show", "0"]).0,
        i32::from(EXIT_USAGE)
    );
    assert_eq!(
        run_arlog_raw(ws.path(), pol.path(), &["show", "999"]).0,
        i32::from(EXIT_ERROR)
    );
    assert_eq!(
        run_arlog_raw(ws.path(), pol.path(), &["proof-detail", "999"]).0,
        i32::from(EXIT_ERROR)
    );
    assert_eq!(
        run_arlog_raw(
            ws.path(),
            pol.path(),
            &["proof-detail", &p_str, "--max-bytes", "0"]
        )
        .0,
        i32::from(EXIT_USAGE)
    );
    assert_eq!(
        run_arlog_raw(
            ws.path(),
            pol.path(),
            &["proof-detail", &p_str, "--max-bytes", "16385"]
        )
        .0,
        i32::from(EXIT_USAGE)
    );
    assert_eq!(
        run_arlog_raw(ws.path(), pol.path(), &["audit", "--max-chars", "511"]).0,
        i32::from(EXIT_USAGE)
    );
    assert_eq!(
        run_arlog_raw(ws.path(), pol.path(), &["audit", "--max-chars", "16385"]).0,
        i32::from(EXIT_USAGE)
    );
    assert_eq!(
        run_arlog_raw(ws.path(), pol.path(), &["show", &p_str, "--json", "--raw"]).0,
        i32::from(EXIT_USAGE)
    );
    assert_eq!(
        run_arlog_raw(
            ws.path(),
            pol.path(),
            &["proof-detail", &p_str, "--json", "--raw"]
        )
        .0,
        i32::from(EXIT_USAGE)
    );
}

#[test]
fn oracle_7_historical_archived_session_show_and_proof_detail() {
    let ws = new_temp_dir();
    let pol = new_temp_dir();
    let s1 = init_ws(ws.path(), pol.path());

    let proof_seq = append_proof_event(
        ws.path(),
        ProofFixture {
            task: "t-arch",
            cmd: "cargo check",
            exit_code: 0,
            stage: ProofStage::Green,
            output_snippet: "archived-proof-payload",
            env_scrubbed: Some(true),
            env_passed_keys: vec!["PATH".to_owned()],
            git_state: Some(GitStateBinding::NotAGitRepo),
        },
    );
    {
        let rt = WorkspaceRuntime::open(ws.path().to_path_buf()).expect("open");
        rt.command
            .append_event(
                "main",
                "agent",
                AuthorityTier::AgentRecorded,
                EventDetail::StateUpdate {
                    task: "t-arch".to_owned(),
                    status: TaskStatus::Completed,
                    evidence: Some(CompletionEvidence::Proof { seq: proof_seq }),
                    note: None,
                    artifacts: Vec::new(),
                    spec_path: None,
                    context_files: Vec::new(),
                    depends_on: Vec::new(),
                    claim: None,
                },
            )
            .expect("complete t-arch");
    }

    assert_eq!(
        run_arlog(ws.path(), pol.path(), &["session", "new"])
            .status
            .code(),
        Some(0)
    );
    assert_eq!(
        run_arlog(ws.path(), pol.path(), &["session", "archive", &s1])
            .status
            .code(),
        Some(0)
    );

    let head_before = fs::read_to_string(ws.path().join(".arlog/HEAD")).expect("read HEAD");

    let (c, out, e) = run_arlog_raw(
        ws.path(),
        pol.path(),
        &["--session", &s1, "show", &proof_seq.to_string()],
    );
    assert_eq!(c, i32::from(EXIT_OK), "archived show stderr: {e}");
    let txt = String::from_utf8(out).expect("utf8");
    assert!(txt.contains("archived-proof-payload"));

    let (c, raw, e) = run_arlog_raw(
        ws.path(),
        pol.path(),
        &[
            "--session",
            &s1,
            "proof-detail",
            &proof_seq.to_string(),
            "--raw",
        ],
    );
    assert_eq!(c, i32::from(EXIT_OK), "archived proof-detail stderr: {e}");
    assert_eq!(raw, b"archived-proof-payload");

    let head_after = fs::read_to_string(ws.path().join(".arlog/HEAD")).expect("read HEAD");
    assert_eq!(
        head_before, head_after,
        "read-only --session must never touch HEAD"
    );
}

#[test]
fn oracle_8_terminal_text_sanitization_strips_ansi_bidi_tags_and_bel() {
    let ws = new_temp_dir();
    let pol = new_temp_dir();
    init_ws(ws.path(), pol.path());

    let hostile = "ok \x1b[31mRED\x1b[0m \u{202E}spoof \u{E0041}tag \x07bell";
    let rt = WorkspaceRuntime::open(ws.path().to_path_buf()).expect("open");
    let ev = rt
        .command
        .append_event(
            "main",
            "dev",
            AuthorityTier::AgentRecorded,
            EventDetail::Rationale {
                task: Some("t-san".to_owned()),
                decision: hostile.to_owned(),
                reason: hostile.to_owned(),
            },
        )
        .expect("append hostile rationale");
    drop(rt);

    let (c, out, _) = run_arlog_raw(ws.path(), pol.path(), &["show", &ev.seq.to_string()]);
    assert_eq!(c, i32::from(EXIT_OK));
    let txt = String::from_utf8(out).expect("utf8");
    assert!(
        !txt.contains('\x1b'),
        "ANSI ESC leaked into show text: {txt:?}"
    );
    assert!(
        !txt.contains('\u{202E}'),
        "BiDi RLO leaked into show text: {txt:?}"
    );
    assert!(
        !txt.contains('\u{E0041}'),
        "Unicode Tag leaked into show text: {txt:?}"
    );
    assert!(
        !txt.contains('\x07'),
        "BEL control leaked into show text: {txt:?}"
    );
    assert!(txt.contains("RED"));

    let (ca, out_a, _) = run_arlog_raw(ws.path(), pol.path(), &["audit"]);
    assert_eq!(ca, i32::from(EXIT_OK));
    let txt_a = String::from_utf8(out_a).expect("utf8");
    assert!(!txt_a.contains('\x1b'));
    assert!(!txt_a.contains('\u{202E}'));
    assert!(!txt_a.contains('\u{E0041}'));
    assert!(!txt_a.contains('\x07'));

    // JSON keeps data_trust framing.
    let (cj, out_j, _) = run_arlog_raw(
        ws.path(),
        pol.path(),
        &["show", &ev.seq.to_string(), "--json"],
    );
    assert_eq!(cj, i32::from(EXIT_OK));
    let vj: Value = serde_json::from_slice(&out_j).expect("parse json");
    assert_eq!(vj["data_trust"], UNTRUSTED_DATA_TRUST_LABEL);
}

#[test]
fn oracle_9_mcp_get_recent_events_filters_and_scanned_tip_seq() {
    let ws = new_temp_dir();
    let pol = new_temp_dir();
    init_ws(ws.path(), pol.path());

    // Build a mixed event history:
    // seq 1: intent (dev)
    // seq 2: rationale task=t1 (alice)
    // seq 3: proof task=t1 RED (arlog-verifier)
    // seq 4: proof task=t1 GREEN (arlog-verifier)
    // seq 5: rationale task=t2 (bob)
    assert_eq!(
        run_arlog(ws.path(), pol.path(), &["goal", "filter test"])
            .status
            .code(),
        Some(0)
    );
    {
        let rt = WorkspaceRuntime::open(ws.path().to_path_buf()).expect("open");
        rt.command
            .append_event(
                "main",
                "alice",
                AuthorityTier::AgentRecorded,
                EventDetail::Rationale {
                    task: Some("t1".to_owned()),
                    decision: "d1".to_owned(),
                    reason: "r1".to_owned(),
                },
            )
            .expect("rat t1");
    }
    append_proof_event(
        ws.path(),
        ProofFixture {
            task: "t1",
            cmd: "cargo test",
            exit_code: 1,
            stage: ProofStage::Red,
            output_snippet: "fail",
            env_scrubbed: Some(true),
            env_passed_keys: vec!["PATH".to_owned()],
            git_state: None,
        },
    );
    append_proof_event(
        ws.path(),
        ProofFixture {
            task: "t1",
            cmd: "cargo test",
            exit_code: 0,
            stage: ProofStage::Green,
            output_snippet: "pass",
            env_scrubbed: Some(true),
            env_passed_keys: vec!["PATH".to_owned()],
            git_state: None,
        },
    );
    {
        let rt = WorkspaceRuntime::open(ws.path().to_path_buf()).expect("open");
        rt.command
            .append_event(
                "main",
                "bob",
                AuthorityTier::AgentRecorded,
                EventDetail::Rationale {
                    task: Some("t2".to_owned()),
                    decision: "d2".to_owned(),
                    reason: "r2".to_owned(),
                },
            )
            .expect("rat t2");
    }

    let mut mcp = LiveMcp::spawn(ws.path(), pol.path(), true);

    // Schema advertises EventFilter properties.
    let list_id = mcp.alloc_id();
    let list_resp = mcp.send(json!({
        "jsonrpc": "2.0",
        "id": list_id,
        "method": "tools/list",
        "params": {}
    }));
    let tools = list_resp["result"]["tools"].as_array().expect("tools");
    let recent_tool = tools
        .iter()
        .find(|t| t["name"] == "arlog_get_recent_events")
        .expect("arlog_get_recent_events schema");
    let props = recent_tool["inputSchema"]["properties"]
        .as_object()
        .expect("properties");
    assert!(props.contains_key("types"));
    assert!(props.contains_key("task"));
    assert!(props.contains_key("actor"));
    assert!(props.contains_key("stage"));

    // Unfiltered call returns existing keys + scanned_tip_seq == 5.
    let (is_err, text) = mcp.call_tool("arlog_get_recent_events", json!({}));
    assert!(!is_err, "{text}");
    let v: Value = serde_json::from_str(&text).expect("parse json");
    assert_eq!(v["data_trust"], UNTRUSTED_DATA_TRUST_LABEL);
    assert_eq!(v["branch"], "main");
    assert_eq!(v["count"], 5);
    assert_eq!(v["scanned_tip_seq"], 5);

    // Filter by types + stage (case-insensitive) + task.
    let (is_err, text) = mcp.call_tool(
        "arlog_get_recent_events",
        json!({ "types": ["proof"], "task": "t1", "stage": "green" }),
    );
    assert!(!is_err, "{text}");
    let v: Value = serde_json::from_str(&text).expect("parse json");
    assert_eq!(v["count"], 1);
    assert_eq!(v["scanned_tip_seq"], 5);
    assert_eq!(v["events"][0]["seq"], 4);

    // Filter by actor.
    let (is_err, text) = mcp.call_tool("arlog_get_recent_events", json!({ "actor": "alice" }));
    assert!(!is_err, "{text}");
    let v: Value = serde_json::from_str(&text).expect("parse json");
    assert_eq!(v["count"], 1);
    assert_eq!(v["events"][0]["seq"], 2);

    // Cursor advancement: since_seq=4 with types=["proof"] -> 0 matches (seq 5 is rationale),
    // yet scanned_tip_seq == 5 so caller can safely advance cursor to 5!
    let (is_err, text) = mcp.call_tool(
        "arlog_get_recent_events",
        json!({ "since_seq": 4, "types": ["proof"] }),
    );
    assert!(!is_err, "{text}");
    let v: Value = serde_json::from_str(&text).expect("parse json");
    assert_eq!(v["count"], 0);
    assert_eq!(v["events"].as_array().unwrap().len(), 0);
    assert_eq!(v["scanned_tip_seq"], 5);

    // Validation errors -> structured INVALID_INPUT tool errors.
    let overlong_id = "x".repeat(129);
    for bad_args in [
        json!({ "types": [] }),
        json!({ "types": ["intent","rationale","tool_call","file_diff","proof","state_update","human_request","human_decision","security_audit","intent"] }),
        json!({ "types": ["not_a_type"] }),
        json!({ "stage": "YELLOW" }),
        json!({ "task": "" }),
        json!({ "task": "bad\ntask" }),
        json!({ "actor": "" }),
        json!({ "actor": overlong_id }),
    ] {
        let (is_err, text) = mcp.call_tool("arlog_get_recent_events", bad_args.clone());
        assert!(is_err, "expected tool error for {bad_args}");
        let err_obj: Value = serde_json::from_str(&text).expect("parse error json");
        assert_eq!(
            err_obj["code"], "INVALID_INPUT",
            "bad_args={bad_args} got {err_obj}"
        );
    }

    // Unknown field -> JSON-RPC -32602 (deny_unknown_fields).
    let raw_resp = mcp.call_tool_raw("arlog_get_recent_events", json!({ "unknown_field": 1 }));
    assert_eq!(raw_resp["error"]["code"], -32602);
}

#[test]
fn oracle_10_embedded_docs_caps_and_broken_pipe_exit_propagation() {
    assert!(
        EMBEDDED_ARLOG_CLI_REF.len() <= MAX_EMBEDDED_CLI_REF_BYTES,
        "references/cli.md ({} B) exceeds {MAX_EMBEDDED_CLI_REF_BYTES} B cap",
        EMBEDDED_ARLOG_CLI_REF.len()
    );
    assert!(
        EMBEDDED_ARLOG_OPS_SKILL.len() <= 5_500,
        "SKILL.md ({} B) exceeds 5,500 B slim target",
        EMBEDDED_ARLOG_OPS_SKILL.len()
    );
    assert!(EMBEDDED_ARLOG_CLI_REF.contains("arlog audit"));
    assert!(EMBEDDED_ARLOG_CLI_REF.contains("arlog show <SEQ>"));
    assert!(EMBEDDED_ARLOG_CLI_REF.contains("arlog proof-detail <SEQ>"));

    // BrokenPipe during `arlog audit` must not turn into an I/O error (exit 1) when healthy,
    // and must preserve exit 3 on integrity failure!
    let ws = new_temp_dir();
    let pol = new_temp_dir();
    let sid = init_ws(ws.path(), pol.path());
    assert_eq!(
        run_arlog(ws.path(), pol.path(), &["goal", "pipe test"])
            .status
            .code(),
        Some(0)
    );

    // Tamper events to force integrity_ok = false -> BrokenPipe still yields EXIT_INTEGRITY (3).
    let events_path = ws
        .path()
        .join(".arlog/sessions")
        .join(&sid)
        .join("branches/main/events.jsonl");
    let raw = fs::read_to_string(&events_path).expect("read events");
    fs::write(&events_path, raw.replace("pipe test", "pipe Xest")).expect("tamper");

    let mut out = BrokenPipeWriter;
    let mut err = Vec::new();
    let ws_str = ws.path().to_string_lossy().into_owned();
    let code = run_cli(
        ["arlog", "--workspace", &ws_str, "audit", "--json"],
        ws.path(),
        &mut out,
        &mut err,
    );
    assert_eq!(
        code,
        EXIT_INTEGRITY,
        "BrokenPipe must preserve EXIT_INTEGRITY (3); stderr: {}",
        String::from_utf8_lossy(&err)
    );
}

#[test]
fn redteam_f1_fail_fast_validation_precedence_over_missing_or_corrupt_branch() {
    let ws = new_temp_dir();
    let pol = new_temp_dir();
    let sid = init_ws(ws.path(), pol.path());
    assert_eq!(
        run_arlog(ws.path(), pol.path(), &["goal", "seed"])
            .status
            .code(),
        Some(0)
    );

    // Invalid inputs on missing branch MUST return EXIT_USAGE (2), not BranchNotFound (1).
    for args in [
        &["--branch", "nonexistent", "proof-detail", "0"][..],
        &[
            "--branch",
            "nonexistent",
            "proof-detail",
            "1",
            "--max-bytes",
            "0",
        ][..],
        &[
            "--branch",
            "nonexistent",
            "proof-detail",
            "1",
            "--max-bytes",
            "16385",
        ][..],
        &["--branch", "nonexistent", "audit", "--max-chars", "10"][..],
        &["--branch", "../evil", "audit"][..],
        &["--branch", "nonexistent", "audit", "--task", ""][..],
    ] {
        let (code, _, _) = run_arlog_raw(ws.path(), pol.path(), args);
        assert_eq!(
            code,
            i32::from(EXIT_USAGE),
            "expected EXIT_USAGE (2) for {args:?}"
        );
    }

    // Valid args on missing branch return EXIT_ERROR (1) (BranchNotFound).
    let (c_nf, _, _) = run_arlog_raw(ws.path(), pol.path(), &["--branch", "nonexistent", "audit"]);
    assert_eq!(c_nf, i32::from(EXIT_ERROR));

    // Tamper main branch hash chain -> invalid proof-detail args still fail with EXIT_USAGE (2),
    // not HashChainMismatch (3).
    let events_path = ws
        .path()
        .join(".arlog/sessions")
        .join(&sid)
        .join("branches/main/events.jsonl");
    let raw = fs::read_to_string(&events_path).expect("read events");
    fs::write(&events_path, raw.replace("seed", "Xeed")).expect("tamper");

    let (c_tamper_0, _, _) = run_arlog_raw(ws.path(), pol.path(), &["proof-detail", "0"]);
    assert_eq!(c_tamper_0, i32::from(EXIT_USAGE));
    let (c_tamper_mb, _, _) = run_arlog_raw(
        ws.path(),
        pol.path(),
        &["proof-detail", "1", "--max-bytes", "0"],
    );
    assert_eq!(c_tamper_mb, i32::from(EXIT_USAGE));
}

#[test]
fn redteam_f2_historical_session_runtime_skips_local_env_probe() {
    let ws = new_temp_dir();
    let pol = new_temp_dir();
    // Put a Cargo.toml manifest in workspace so active open probes rustc,
    // while pinned historical open skips toolchain probing completely.
    fs::write(
        ws.path().join("Cargo.toml"),
        "[package]\nname = \"dummy\"\nversion = \"0.1.0\"\n",
    )
    .expect("write Cargo.toml");
    let s1 = init_ws(ws.path(), pol.path());
    assert_eq!(
        run_arlog(ws.path(), pol.path(), &["session", "new"])
            .status
            .code(),
        Some(0)
    );

    let pinned_rt = WorkspaceRuntime::open_with_options(ws.path().to_path_buf(), None, Some(&s1))
        .expect("open pinned runtime");
    assert!(
        pinned_rt.projector.local_env().is_none(),
        "pinned historical open must skip local_env toolchain probing"
    );
    assert!(
        pinned_rt.local_env().is_none(),
        "pinned historical runtime local_env() must skip toolchain probing"
    );

    // Missing historical session -> EXIT_ERROR (1); traversal -> EXIT_USAGE (2).
    assert_eq!(
        run_arlog_raw(
            ws.path(),
            pol.path(),
            &["--session", "2099-01-01-999", "audit"]
        )
        .0,
        i32::from(EXIT_ERROR)
    );
    assert_eq!(
        run_arlog_raw(ws.path(), pol.path(), &["--session", "../evil", "audit"]).0,
        i32::from(EXIT_USAGE)
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let outside = new_temp_dir();
        let sym_sid = "2026-01-01-001";
        symlink(
            outside.path(),
            ws.path().join(".arlog/sessions").join(sym_sid),
        )
        .expect("create symlinked session");
        let (code, _, _) = run_arlog_raw(ws.path(), pol.path(), &["--session", sym_sid, "audit"]);
        assert_eq!(code, i32::from(EXIT_INTEGRITY));
    }
}

#[test]
fn redteam_f3_falsifiable_pre_truncation_fail_on_when_all_matching_flags_evicted() {
    let ws = new_temp_dir();
    let pol = new_temp_dir();
    init_ws(ws.path(), pol.path());

    // Populate ONLY MEDIUM/LOW flags with 120-byte task names (no CRITICAL or HIGH flags)
    // so tight `--max-chars 512` evicts ALL risk flags (`risk_flags == []`, `omitted_flags > 0`).
    for i in 0..5 {
        let task = format!("task-med-{i:02}-{}", "a".repeat(108));
        append_proof_event(
            ws.path(),
            ProofFixture {
                task: &task,
                cmd: "cargo test",
                exit_code: 101,
                stage: ProofStage::Red,
                output_snippet: "failed",
                env_scrubbed: Some(true),
                env_passed_keys: vec!["PATH".to_owned()],
                git_state: Some(GitStateBinding::NotAGitRepo),
            },
        );
    }

    let (code_json, body_json, err_json) = run_arlog_raw(
        ws.path(),
        pol.path(),
        &[
            "audit",
            "--json",
            "--max-chars",
            "512",
            "--fail-on",
            "medium",
        ],
    );
    assert_eq!(
        code_json,
        i32::from(EXIT_ERROR),
        "must still exit 1 when all MEDIUM flags are evicted from truncated JSON: {err_json}"
    );
    let v: Value = serde_json::from_slice(&body_json).expect("parse truncated json");
    assert_eq!(v["integrity_ok"], true);
    assert_eq!(v["truncated"], true);
    assert!(
        v["risk_flags"].as_array().expect("risk_flags").is_empty(),
        "expected ALL risk_flags evicted at 512 chars to falsify post-truncation checks: {v}"
    );
    assert!(v["omitted_flags"].as_u64().unwrap_or(0) > 0);

    // Same in text mode.
    let (code_txt, _, _) = run_arlog_raw(
        ws.path(),
        pol.path(),
        &["audit", "--max-chars", "512", "--fail-on", "medium"],
    );
    assert_eq!(code_txt, i32::from(EXIT_ERROR));

    // `--fail-on high` must still exit 0 because highest pre-truncation severity is MEDIUM.
    let (code_high, _, _) = run_arlog_raw(
        ws.path(),
        pol.path(),
        &["audit", "--max-chars", "512", "--fail-on", "high"],
    );
    assert_eq!(code_high, i32::from(EXIT_OK));
}

#[test]
fn redteam_halted_branch_fork_tz_hostile_proof_and_mcp_edge_cases() {
    let ws = new_temp_dir();
    let pol = new_temp_dir();
    let sid = init_ws(ws.path(), pol.path());

    // Empty branch MCP `arlog_get_recent_events` -> count 0, scanned_tip_seq 0.
    {
        let mut mcp = LiveMcp::spawn(ws.path(), pol.path(), true);
        let (is_err, text) = mcp.call_tool("arlog_get_recent_events", json!({}));
        assert!(!is_err, "{text}");
        let v: Value = serde_json::from_str(&text).expect("parse empty json");
        assert_eq!(v["count"], 0);
        assert_eq!(v["scanned_tip_seq"], 0);
        assert_eq!(v["events"].as_array().unwrap().len(), 0);
    }

    // seq 1: empty proof snippet
    let empty_seq = append_proof_event(
        ws.path(),
        ProofFixture {
            task: "t-empty",
            cmd: "true",
            exit_code: 0,
            stage: ProofStage::Green,
            output_snippet: "",
            env_scrubbed: Some(true),
            env_passed_keys: vec![],
            git_state: None,
        },
    );
    let (c, out, _) = run_arlog_raw(
        ws.path(),
        pol.path(),
        &["proof-detail", &empty_seq.to_string(), "--raw"],
    );
    assert_eq!(c, i32::from(EXIT_OK));
    assert!(out.is_empty());
    let (c, out, _) = run_arlog_raw(
        ws.path(),
        pol.path(),
        &["proof-detail", &empty_seq.to_string()],
    );
    assert_eq!(c, i32::from(EXIT_OK));
    assert!(String::from_utf8(out).unwrap().contains("(empty)"));

    // seq 2: hostile proof snippet with ANSI CSI/OSC, C1 CSI, BiDi, Tag, BEL, CR, and multi-byte UTF-8.
    let hostile_proof =
        "a\x1b[31mred\x1b]0;title\x07\u{009B}2J\u{202E}rlo\u{E0041}tag\x07\r\n🚀end";
    let hostile_seq = append_proof_event(
        ws.path(),
        ProofFixture {
            task: "t-hostile",
            cmd: "cargo test",
            exit_code: 0,
            stage: ProofStage::Green,
            output_snippet: hostile_proof,
            env_scrubbed: Some(true),
            env_passed_keys: vec!["PATH".to_owned()],
            git_state: None,
        },
    );
    let h_str = hostile_seq.to_string();

    // Text view strips all hostile escapes/controls; `--raw` preserves exact bytes verbatim.
    for cmd_name in ["show", "proof-detail"] {
        let (c, out, _) = run_arlog_raw(ws.path(), pol.path(), &[cmd_name, &h_str]);
        assert_eq!(c, i32::from(EXIT_OK));
        let txt = String::from_utf8(out).unwrap();
        assert!(!txt.contains('\x1b'));
        assert!(!txt.contains('\u{009B}'));
        assert!(!txt.contains('\u{202E}'));
        assert!(!txt.contains('\u{E0041}'));
        assert!(!txt.contains('\x07'));
        assert!(!txt.contains('\r'));
        assert!(txt.contains("🚀end"));

        let (cr, raw, _) = run_arlog_raw(ws.path(), pol.path(), &[cmd_name, &h_str, "--raw"]);
        assert_eq!(cr, i32::from(EXIT_OK));
        assert_eq!(raw, hostile_proof.as_bytes());
    }

    // Mid-codepoint offset & huge offset (no overflow/panic).
    let rocket_pos = hostile_proof.find('🚀').expect("rocket byte index");
    let mid_off = (rocket_pos + 1).to_string();
    let (c, out, _) = run_arlog_raw(
        ws.path(),
        pol.path(),
        &["show", &h_str, "--offset", &mid_off, "--raw"],
    );
    assert_eq!(c, i32::from(EXIT_OK));
    assert_eq!(out, b"end");
    let huge_off = usize::MAX.to_string();
    let (c, out, _) = run_arlog_raw(
        ws.path(),
        pol.path(),
        &["proof-detail", &h_str, "--offset", &huge_off, "--raw"],
    );
    assert_eq!(c, i32::from(EXIT_OK));
    assert!(out.is_empty());

    // `--tz +09:00 show` formats display timestamp while `--json` preserves UTC `Z`.
    let (c, out_tz, _) = run_arlog_raw(ws.path(), pol.path(), &["--tz", "+09:00", "show", "1"]);
    assert_eq!(c, i32::from(EXIT_OK));
    assert!(String::from_utf8(out_tz).unwrap().contains("+09:00"));
    let (c, out_tz_j, _) = run_arlog_raw(
        ws.path(),
        pol.path(),
        &["--tz", "+09:00", "show", "1", "--json"],
    );
    assert_eq!(c, i32::from(EXIT_OK));
    let vj: Value = serde_json::from_slice(&out_tz_j).unwrap();
    assert!(vj["event"]["ts"].as_str().unwrap().ends_with('Z'));

    // Fork branch inspection (`--branch`).
    assert_eq!(
        run_arlog(
            ws.path(),
            pol.path(),
            &["fork", "--at", "1", "--name", "alt"]
        )
        .status
        .code(),
        Some(0)
    );
    let (c, out_alt, _) = run_arlog_raw(ws.path(), pol.path(), &["--branch", "alt", "show", "1"]);
    assert_eq!(c, i32::from(EXIT_OK));
    assert!(
        String::from_utf8(out_alt)
            .unwrap()
            .contains("=== arlog Event #1 ===")
    );

    // MCP edge cases: conflicting filter, duplicate valid types, limit bounds, since_seq beyond tip.
    {
        let mut mcp = LiveMcp::spawn(ws.path(), pol.path(), true);
        let (is_err, text) = mcp.call_tool(
            "arlog_get_recent_events",
            json!({ "types": ["intent"], "stage": "GREEN" }),
        );
        assert!(!is_err, "{text}");
        let v: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["count"], 0);
        assert_eq!(v["scanned_tip_seq"], 2);

        let (is_err, text) = mcp.call_tool(
            "arlog_get_recent_events",
            json!({ "types": ["proof", "proof"], "since_seq": 99 }),
        );
        assert!(!is_err, "{text}");
        let v: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["count"], 0);
        assert_eq!(v["scanned_tip_seq"], 2);

        for bad_limit in [0usize, 1001usize] {
            let (is_err, text) =
                mcp.call_tool("arlog_get_recent_events", json!({ "limit": bad_limit }));
            assert!(is_err);
            let err_v: Value = serde_json::from_str(&text).unwrap();
            assert_eq!(err_v["code"], "INVALID_INPUT");
        }
    }

    // Halted branch -> `audit` prints digest with integrity_ok: false and exits 3 (even with --task).
    let state_path = ws
        .path()
        .join(".arlog/sessions")
        .join(&sid)
        .join("branches/main/state.json");
    let mut state_v: Value =
        serde_json::from_str(&fs::read_to_string(&state_path).unwrap()).unwrap();
    state_v["halted"] = json!(true);
    state_v["halt_reason"] = json!("simulated halt");
    fs::write(&state_path, serde_json::to_vec_pretty(&state_v).unwrap()).unwrap();

    let (c_halt, b_halt, _) = run_arlog_raw(
        ws.path(),
        pol.path(),
        &["audit", "--task", "t-empty", "--json", "--fail-on", "low"],
    );
    assert_eq!(c_halt, i32::from(EXIT_INTEGRITY));
    let vh: Value = serde_json::from_slice(&b_halt).unwrap();
    assert_eq!(vh["integrity_ok"], false);
    assert_eq!(vh["halted"], true);
}

#[test]
fn redteam_property_proof_detail_utf8_slicing_roundtrip_and_bounds() {
    use arlog::core::services::{ProofDetailRequest, extract_proof_detail_from_event};

    let samples = [
        "",
        "ascii only 12345",
        "héllo wörld — café",
        "日本語テスト文字列と絵文字🚀🔥✨🎉",
        "mix\n🚀a\tβ\n€¥£¢\nend",
    ];

    for sample in samples {
        let ev = Event {
            schema_version: SCHEMA_VERSION_V1,
            id: "01TESTID000000000000000000".to_owned(),
            seq: 1,
            ts: "2026-12-25T00:00:00Z".to_owned(),
            session: "2026-12-25-001".to_owned(),
            branch: "main".to_owned(),
            actor: VERIFIER_ACTOR.to_owned(),
            model_id: None,
            machine_id: None,
            attestation: None,
            prev_hash: "GENESIS".to_owned(),
            hash: "a".repeat(64),
            detail: EventDetail::Proof {
                task: "prop".to_owned(),
                cmd: "test".to_owned(),
                exit_code: 0,
                stage: ProofStage::Green,
                output_snippet: sample.to_owned(),
                verified_by_os: true,
                duration_ms: None,
                output_bytes: Some(sample.len() as u64),
                output_blake3: None,
                git_state: None,
                env_fingerprint: None,
                env_scrubbed: Some(true),
                env_passed_keys: vec![],
                cmd_blake3: None,
            },
        };

        // Any max_bytes >= 4 must reconstruct the exact UTF-8 string across pagination.
        for step in [4usize, 5, 7, 16, 4096] {
            let mut acc = String::new();
            let mut off = 0usize;
            for _ in 0..1024 {
                let d = extract_proof_detail_from_event(
                    "main",
                    &ev,
                    &ProofDetailRequest {
                        seq: 1,
                        offset: off,
                        max_bytes: step,
                    },
                )
                .expect("step >= 4 must always succeed");
                assert_eq!(d.returned_bytes, d.content.len());
                assert!(d.returned_bytes <= step);
                assert_eq!(d.next_offset, d.offset + d.returned_bytes);
                assert!(d.next_offset <= d.captured_bytes);
                acc.push_str(&d.content);
                if !d.has_more {
                    break;
                }
                assert!(d.next_offset > off, "pagination must strictly advance");
                off = d.next_offset;
            }
            assert_eq!(acc, sample);
        }

        // Arbitrary offsets (including mid-UTF-8 and past-end) never panic.
        for off in 0..=sample.len().saturating_add(3) {
            for max_b in [1usize, 2, 3, 4] {
                let res = extract_proof_detail_from_event(
                    "main",
                    &ev,
                    &ProofDetailRequest {
                        seq: 1,
                        offset: off,
                        max_bytes: max_b,
                    },
                );
                if let Ok(d) = res {
                    assert_eq!(d.returned_bytes, d.content.len());
                    assert!(d.returned_bytes <= max_b);
                    assert_eq!(d.next_offset, d.offset + d.returned_bytes);
                    assert!(d.next_offset <= d.captured_bytes);
                }
            }
        }
    }
}
