use std::fs;
use std::io::{self, Write};
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use arlog::adapters::inbound::cli::workspace::{MCP_JSON_FILE_NAME, WorkspaceRuntime};
use arlog::adapters::inbound::cli::{
    EXIT_ERROR, EXIT_INTEGRITY, EXIT_OK, EXIT_USAGE, MAX_MCP_JSON_BYTES, run_cli,
};
use arlog::core::domain::{
    A2HIntent, AllowlistRule, Event, HumanRequestInput, SecurityViolation, SessionState,
};
use arlog::core::ports::{CommandPort, LedgerStore, QueryPort};
use serde_json::Value;
use tempfile::TempDir;
use zeroize::Zeroizing;

fn reseal_if_sealed(ws: &Path) {
    let raw = fs::read(ws.join(".arlog").join("config.json")).expect("read config.json");
    let _ = arlog::adapters::outbound::policy_seal::try_auto_seal_workspace_policy(ws, &raw);
}

fn exec_cli(cwd: &Path, args: &[&str]) -> (u8, String, String) {
    let mut full_args = Vec::with_capacity(args.len() + 1);
    full_args.push("arlog");
    full_args.extend_from_slice(args);
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run_cli(full_args, cwd, &mut out, &mut err);
    (
        code,
        String::from_utf8_lossy(&out).into_owned(),
        String::from_utf8_lossy(&err).into_owned(),
    )
}

/// O1: `init` & safe atomic `.mcp.json` creation, merging, malformed rejection, oversized cap, and `--no-mcp-json`.
#[test]
fn o1_init_and_safe_mcp_json_merge() {
    // 1. Fresh init creates .arlog/ and .mcp.json
    let dir1 = TempDir::new().unwrap();
    let (code, stdout, stderr) = exec_cli(dir1.path(), &["init"]);
    assert_eq!(code, EXIT_OK, "stderr: {stderr}");
    assert!(stdout.contains("Initialized arlog workspace"));
    assert!(dir1.path().join(".arlog/HEAD").is_file());
    let mcp1: Value =
        serde_json::from_str(&fs::read_to_string(dir1.path().join(MCP_JSON_FILE_NAME)).unwrap())
            .unwrap();
    assert_eq!(mcp1["mcpServers"]["arlog"]["command"], "arlog");
    assert_eq!(mcp1["mcpServers"]["arlog"]["args"][0], "mcp");

    // 2. Existing valid .mcp.json preserves sibling server entries
    let dir2 = TempDir::new().unwrap();
    let existing = r#"{"customRoot": 42, "mcpServers": {"other-tool": {"command": "other", "args": ["--stdio"]}}}"#;
    fs::write(dir2.path().join(MCP_JSON_FILE_NAME), existing).unwrap();
    let (code, _, stderr) = exec_cli(dir2.path(), &["init", "--mcp-bin", "/usr/local/bin/arlog"]);
    assert_eq!(code, EXIT_OK, "stderr: {stderr}");
    let mcp2: Value =
        serde_json::from_str(&fs::read_to_string(dir2.path().join(MCP_JSON_FILE_NAME)).unwrap())
            .unwrap();
    assert_eq!(mcp2["customRoot"], 42);
    assert_eq!(mcp2["mcpServers"]["other-tool"]["command"], "other");
    assert_eq!(
        mcp2["mcpServers"]["arlog"]["command"],
        "/usr/local/bin/arlog"
    );

    // 3. Malformed .mcp.json fails closed without overwriting .mcp.json or creating .arlog/HEAD
    let dir3 = TempDir::new().unwrap();
    let broken = "{not-valid-json";
    fs::write(dir3.path().join(MCP_JSON_FILE_NAME), broken).unwrap();
    let (code, _, stderr) = exec_cli(dir3.path(), &["init"]);
    assert_eq!(code, EXIT_ERROR);
    assert!(!stderr.is_empty());
    assert_eq!(
        fs::read_to_string(dir3.path().join(MCP_JSON_FILE_NAME)).unwrap(),
        broken
    );
    assert!(!dir3.path().join(".arlog/HEAD").exists());

    // 4. --no-mcp-json skips broken .mcp.json cleanly
    let (code, _, stderr) = exec_cli(dir3.path(), &["init", "--no-mcp-json"]);
    assert_eq!(code, EXIT_OK, "stderr: {stderr}");
    assert!(dir3.path().join(".arlog/HEAD").is_file());
    assert_eq!(
        fs::read_to_string(dir3.path().join(MCP_JSON_FILE_NAME)).unwrap(),
        broken
    );

    // 5. Oversized .mcp.json (> 1 MB) fails closed without modifying file
    let dir4 = TempDir::new().unwrap();
    let huge = " ".repeat(MAX_MCP_JSON_BYTES + 16);
    fs::write(dir4.path().join(MCP_JSON_FILE_NAME), &huge).unwrap();
    let (code, _, _) = exec_cli(dir4.path(), &["init"]);
    assert_eq!(code, EXIT_ERROR);
    assert_eq!(
        fs::metadata(dir4.path().join(MCP_JSON_FILE_NAME))
            .unwrap()
            .len() as usize,
        MAX_MCP_JSON_BYTES + 16
    );
}

/// O2: Upward workspace discovery from nested subdir, secret redaction in `goal`,
/// and all `status` views (dashboard, `--handoff`, `--markdown`, `--write-session-md`, `--json`).
#[test]
fn o2_upward_discovery_goal_redaction_and_status_views() {
    let dir = TempDir::new().unwrap();
    let (code, _, stderr) = exec_cli(dir.path(), &["init"]);
    assert_eq!(code, EXIT_OK, "stderr: {stderr}");

    let nested = dir.path().join("crates/core/src");
    fs::create_dir_all(&nested).unwrap();

    // Run goal from deep nested subdir with an embedded secret
    let (code, stdout, stderr) = exec_cli(
        &nested,
        &[
            "goal",
            "Rotate key sk-proj-1234567890abcdef1234567890 cleanly",
        ],
    );
    assert_eq!(code, EXIT_OK, "stderr: {stderr}");
    assert!(stdout.contains("seq #1"));

    // Dashboard view
    let (code, dash, _) = exec_cli(&nested, &["status"]);
    assert_eq!(code, EXIT_OK);
    assert!(dash.contains("=== ARLOG HUMAN CONTROL DASHBOARD ==="));
    assert!(dash.contains("[REDACTED:API_KEY]"));
    assert!(!dash.contains("sk-proj-1234567890abcdef1234567890"));

    // Compact handoff view
    let (code, handoff, _) = exec_cli(&nested, &["status", "--handoff", "--tail", "5"]);
    assert_eq!(code, EXIT_OK);
    assert!(handoff.contains("schema_version: 1"));
    assert!(handoff.contains("[REDACTED:API_KEY]"));
    assert!(handoff.contains("type: \"intent\""));

    // Markdown + write session.md atomically
    let (code, md, _) = exec_cli(&nested, &["status", "--markdown", "--write-session-md"]);
    assert_eq!(code, EXIT_OK);
    assert!(md.contains("# arlog Session Log"));
    assert!(md.contains("### #1 - INTENT"));

    let rt = WorkspaceRuntime::open(dir.path().to_path_buf()).unwrap();
    let (session_id, branch) = rt.store.active_session_and_branch().unwrap();
    let session_md_path = dir
        .path()
        .join(".arlog/sessions")
        .join(&session_id)
        .join("branches")
        .join(&branch)
        .join("session.md");
    assert!(session_md_path.is_file());
    assert_eq!(fs::read_to_string(&session_md_path).unwrap(), md);

    // JSON view
    let (code, json_out, _) = exec_cli(&nested, &["status", "--json"]);
    assert_eq!(code, EXIT_OK);
    let state: SessionState = serde_json::from_str(&json_out).unwrap();
    assert_eq!(state.last_seq, 1);
    assert!(
        state
            .current_goal
            .as_deref()
            .unwrap()
            .contains("[REDACTED:API_KEY]")
    );
}

/// O3: `prove` honors workspace allowlist; exits 0 on GREEN, 3 on RED, 0 on RED with `--allow-red`,
/// and 1 on allowlist denial.
#[test]
fn o3_prove_allowlist_green_red_and_allow_red_exit_codes() {
    let dir = TempDir::new().unwrap();
    let (code, _, _) = exec_cli(dir.path(), &["init"]);
    assert_eq!(code, EXIT_OK);

    // Configure allowlist for `true` and `false`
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
    reseal_if_sealed(dir.path());

    // 1. Passing proof -> GREEN -> exit 0
    let (code, stdout, stderr) = exec_cli(dir.path(), &["prove", "--task", "t1", "--", "true"]);
    assert_eq!(code, EXIT_OK, "stderr: {stderr}");
    assert!(stdout.contains("PROOF:"));
    assert!(stdout.contains("stage=GREEN"));
    assert!(stdout.contains("verified=true"));

    // 2. Failing proof -> RED -> exit 3
    let (code, stdout, _) = exec_cli(dir.path(), &["prove", "--task", "t1", "--", "false"]);
    assert_eq!(code, EXIT_INTEGRITY);
    assert!(stdout.contains("stage=RED"));

    // 3. Failing proof with --allow-red -> RED recorded, exit 0
    let (code, stdout, _) = exec_cli(
        dir.path(),
        &["prove", "--task", "t1", "--allow-red", "--", "false"],
    );
    assert_eq!(code, EXIT_OK);
    assert!(stdout.contains("stage=RED"));

    // 4. Denied command -> exit 1 + stderr error
    let (code, stdout, stderr) =
        exec_cli(dir.path(), &["prove", "--task", "t1", "--", "echo", "hi"]);
    assert_eq!(code, EXIT_ERROR);
    assert!(stdout.is_empty());
    assert!(stderr.contains("allowlist"));
}

/// O4: Tier 2 governance (`approve` ambiguity fail-closed, `decide --waive-proof`, `revoke`).
#[test]
fn o4_tier2_governance_decide_approve_and_revoke() {
    let dir = TempDir::new().unwrap();
    let (code, _, _) = exec_cli(dir.path(), &["init"]);
    assert_eq!(code, EXIT_OK);

    // Create two blocking gates for the same task
    let rt = WorkspaceRuntime::open(dir.path().to_path_buf()).unwrap();
    for req_id in ["REQ-A", "REQ-B"] {
        rt.command
            .request_human(
                "main",
                "agent-coder",
                HumanRequestInput {
                    request_id: req_id.to_owned(),
                    task: "deploy-prod".to_owned(),
                    intent: A2HIntent::Authorize,
                    question: Zeroizing::new(format!("Approve {req_id}?")),
                    options: vec![Zeroizing::new("yes".to_owned())],
                    blocking: true,
                },
            )
            .unwrap();
    }

    // Ambiguous `approve --task` fails closed (exit 2) listing both IDs
    let (code, _, stderr) = exec_cli(dir.path(), &["approve", "--task", "deploy-prod"]);
    assert_eq!(code, EXIT_USAGE);
    assert!(stderr.contains("REQ-A") && stderr.contains("REQ-B"));

    // Explicit `approve --req REQ-A` succeeds
    let (code, stdout, stderr) = exec_cli(dir.path(), &["approve", "--req", "REQ-A"]);
    assert_eq!(code, EXIT_OK, "stderr: {stderr}");
    assert!(stdout.contains("Approved gate `REQ-A`"));

    // Now only 1 blocking gate remains -> `approve --task deploy-prod` succeeds
    let (code, stdout, stderr) = exec_cli(dir.path(), &["approve", "--task", "deploy-prod"]);
    assert_eq!(code, EXIT_OK, "stderr: {stderr}");
    assert!(stdout.contains("Approved gate `REQ-B`"));

    // `decide --waive-proof` records Tier 2 waiver
    let (code, stdout, stderr) = exec_cli(
        dir.path(),
        &[
            "decide",
            "--task",
            "doc-task",
            "--decision",
            "Manual sign-off",
            "--rationale",
            "Documentation only",
            "--waive-proof",
        ],
    );
    assert_eq!(code, EXIT_OK, "stderr: {stderr}");
    assert!(stdout.contains("seq #5"));

    // `revoke --seq 5` supersedes the waiver
    let (code, stdout, stderr) = exec_cli(
        dir.path(),
        &[
            "revoke",
            "--seq",
            "5",
            "--reason",
            "Require automated link check",
        ],
    );
    assert_eq!(code, EXIT_OK, "stderr: {stderr}");
    assert!(stdout.contains("Revoked decision #5"));

    let state = rt.query.get_state("main").unwrap();
    assert!(state.pending_gates.is_empty());
    assert_eq!(state.decisions[&5].superseded_by, Some(6));
}

/// Custom writer that triggers `BrokenPipe` after receiving `max_lines` newlines,
/// allowing deterministic testing of `tail -f` and BrokenPipe exit-0 hygiene.
struct BrokenPipeAfterLines {
    max_lines: usize,
    seen_lines: usize,
    buf: Vec<u8>,
    ready_signal: Option<Arc<AtomicBool>>,
}

impl Write for BrokenPipeAfterLines {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.buf.extend_from_slice(data);
        self.seen_lines += data.iter().filter(|&&b| b == b'\n').count();
        if let Some(sig) = &self.ready_signal {
            sig.store(true, Ordering::Release);
        }
        if self.seen_lines >= self.max_lines {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "pipe closed"));
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// O5: `verify`, `replay`, `fork`, `tail --json`, live `tail -f`, and `BrokenPipe` -> exit 0.
#[test]
fn o5_verify_replay_fork_tail_and_broken_pipe() {
    let dir = TempDir::new().unwrap();
    let (code, _, _) = exec_cli(dir.path(), &["init"]);
    assert_eq!(code, EXIT_OK);

    let (code, _, _) = exec_cli(dir.path(), &["goal", "Goal one"]);
    assert_eq!(code, EXIT_OK);
    let (code, _, _) = exec_cli(dir.path(), &["goal", "Goal two"]);
    assert_eq!(code, EXIT_OK);

    // verify
    let (code, stdout, _) = exec_cli(dir.path(), &["verify"]);
    assert_eq!(code, EXIT_OK);
    assert!(stdout.contains("VERIFIED branch `main` (events: 2)"));

    // replay at seq 1
    let (code, json_out, _) = exec_cli(dir.path(), &["replay", "--at", "1", "--json"]);
    assert_eq!(code, EXIT_OK);
    let replayed: SessionState = serde_json::from_str(&json_out).unwrap();
    assert_eq!(replayed.last_seq, 1);
    assert_eq!(replayed.current_goal.as_deref(), Some("Goal one"));

    // fork at seq 1
    let (code, stdout, stderr) =
        exec_cli(dir.path(), &["fork", "--at", "1", "--name", "clean-retry"]);
    assert_eq!(code, EXIT_OK, "stderr: {stderr}");
    assert!(stdout.contains("Forked branch `clean-retry` from `main`@#1"));

    let (code, fork_dash, _) = exec_cli(dir.path(), &["--branch", "clean-retry", "status"]);
    assert_eq!(code, EXIT_OK);
    assert!(fork_dash.contains("Forked  : main@#1"));
    assert!(fork_dash.contains("Goal    : Goal one"));

    // tail --json emits valid JSONL
    let (code, tail_json, _) = exec_cli(dir.path(), &["tail", "-n", "5", "--json"]);
    assert_eq!(code, EXIT_OK);
    let parsed_events: Vec<Event> = tail_json
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(parsed_events.len(), 2);
    assert_eq!(parsed_events[0].seq, 1);
    assert_eq!(parsed_events[1].seq, 2);

    // tail -f live polling picks up event #3 appended by another thread and exits 0 on BrokenPipe
    let ready = Arc::new(AtomicBool::new(false));
    let ready_bg = Arc::clone(&ready);
    let root_bg = dir.path().to_path_buf();
    let appender = thread::spawn(move || {
        while !ready_bg.load(Ordering::Acquire) {
            thread::sleep(Duration::from_millis(10));
        }
        let (c, _, _) = exec_cli(&root_bg, &["goal", "Live event three"]);
        assert_eq!(c, EXIT_OK);
    });

    let mut sink = BrokenPipeAfterLines {
        max_lines: 3, // 2 initial + 1 live event -> BrokenPipe
        seen_lines: 0,
        buf: Vec::new(),
        ready_signal: Some(ready),
    };
    let mut err_buf = Vec::new();
    let code = run_cli(
        ["arlog", "tail", "-n", "10", "-f", "--poll-ms", "50"],
        dir.path(),
        &mut sink,
        &mut err_buf,
    );
    appender.join().unwrap();

    assert_eq!(code, EXIT_OK);
    assert!(err_buf.is_empty());
    let captured = String::from_utf8_lossy(&sink.buf);
    assert!(captured.contains("Live event three"));
}

/// O6: Fail-closed `unhalt` remediation — refuses while ledger is still corrupt,
/// succeeds after valid ledger restoration, preserves `sae_windows`, and appends Tier-2 audit event.
#[test]
fn o6_fail_closed_unhalt_remediation_and_sae_preservation() {
    let dir = TempDir::new().unwrap();
    let (code, _, _) = exec_cli(dir.path(), &["init"]);
    assert_eq!(code, EXIT_OK);
    let (code, _, _) = exec_cli(dir.path(), &["goal", "First goal"]);
    assert_eq!(code, EXIT_OK);
    let (code, _, _) = exec_cli(dir.path(), &["goal", "Second goal"]);
    assert_eq!(code, EXIT_OK);

    // Trigger an SAE violation so sae_windows is populated before halting
    let (code, _, _) = exec_cli(dir.path(), &["prove", "--task", "t1", "--", "echo", "x"]);
    assert_eq!(code, EXIT_ERROR);

    let rt = WorkspaceRuntime::open(dir.path().to_path_buf()).unwrap();
    let (session_id, _) = rt.store.active_session_and_branch().unwrap();
    let seg_path = dir
        .path()
        .join(".arlog/sessions")
        .join(&session_id)
        .join("branches/main/events.jsonl");

    // Save clean backup, then corrupt line 2 mid-log
    let clean_backup = fs::read_to_string(&seg_path).unwrap();
    let tampered = clean_backup.replacen("Second goal", "TAMPERED_GOAL", 1);
    fs::write(&seg_path, &tampered).unwrap();

    // Write attempt detects tamper and halts branch (exit 3)
    let (code, _, _) = exec_cli(dir.path(), &["goal", "Third goal"]);
    assert_eq!(code, EXIT_INTEGRITY);

    // Read-only `status` STILL succeeds and renders [HALTED] banner
    let (code, dash, stderr) = exec_cli(dir.path(), &["status"]);
    assert_eq!(code, EXIT_OK, "stderr: {stderr}");
    assert!(dash.contains("Status  : [HALTED]"));

    // `verify` reports integrity failure (exit 3)
    let (code, _, _) = exec_cli(dir.path(), &["verify"]);
    assert_eq!(code, EXIT_INTEGRITY);

    // `unhalt` while still tampered MUST fail closed (exit 3) and keep branch halted
    let (code, _, _) = exec_cli(dir.path(), &["unhalt", "--reason", "premature attempt"]);
    assert_eq!(code, EXIT_INTEGRITY);
    assert!(rt.query.get_state("main").unwrap().halted);

    // Restore clean verified ledger backup, then run `unhalt` -> succeeds (exit 0)
    fs::write(&seg_path, &clean_backup).unwrap();
    let (code, stdout, stderr) = exec_cli(
        dir.path(),
        &["unhalt", "--reason", "Restored verified backup segment"],
    );
    assert_eq!(code, EXIT_OK, "stderr: {stderr}");
    assert!(stdout.contains("Unhalted branch `main`"));

    let restored_state = rt.query.get_state("main").unwrap();
    assert!(!restored_state.halted);
    assert!(restored_state.halt_reason.is_none());
    // SAE windows preserved across unhalt (no quota reset!)
    assert!(
        restored_state
            .sae_windows
            .get(&SecurityViolation::AllowlistDenied)
            .is_some_and(|w| w.count >= 1)
    );

    // Subsequent write + verify succeed cleanly
    let (code, _, stderr) = exec_cli(dir.path(), &["goal", "Post-recovery goal"]);
    assert_eq!(code, EXIT_OK, "stderr: {stderr}");
    let (code, _, stderr) = exec_cli(dir.path(), &["verify"]);
    assert_eq!(code, EXIT_OK, "stderr: {stderr}");

    // Unhalting a non-halted branch returns EXIT_USAGE (2)
    let (code, _, _) = exec_cli(dir.path(), &["unhalt", "--reason", "already healthy"]);
    assert_eq!(code, EXIT_USAGE);
}

/// O7: Real compiled `arlog` binary subprocess verification + `arlog mcp` stdout purity.
#[test]
fn o7_real_binary_subprocess_and_mcp_stdout_purity() {
    let bin = env!("CARGO_BIN_EXE_arlog");
    let dir = TempDir::new().unwrap();

    // --help -> exit 0
    let help = Command::new(bin).arg("--help").output().unwrap();
    assert_eq!(help.status.code(), Some(i32::from(EXIT_OK)));
    assert!(String::from_utf8_lossy(&help.stdout).contains("arlog"));

    // Invalid flag -> exit 2
    let bad = Command::new(bin).arg("--no-such-flag").output().unwrap();
    assert_eq!(bad.status.code(), Some(i32::from(EXIT_USAGE)));
    assert!(!bad.stderr.is_empty());

    // init -> goal -> status -> verify via real binary
    let init = Command::new(bin)
        .current_dir(dir.path())
        .arg("init")
        .output()
        .unwrap();
    assert_eq!(init.status.code(), Some(i32::from(EXIT_OK)));

    let goal = Command::new(bin)
        .current_dir(dir.path())
        .args(["goal", "Subprocess goal"])
        .output()
        .unwrap();
    assert_eq!(goal.status.code(), Some(i32::from(EXIT_OK)));

    let status = Command::new(bin)
        .current_dir(dir.path())
        .arg("status")
        .output()
        .unwrap();
    assert_eq!(status.status.code(), Some(i32::from(EXIT_OK)));
    assert!(String::from_utf8_lossy(&status.stdout).contains("Goal    : Subprocess goal"));

    let verify = Command::new(bin)
        .current_dir(dir.path())
        .arg("verify")
        .output()
        .unwrap();
    assert_eq!(verify.status.code(), Some(i32::from(EXIT_OK)));

    // `arlog mcp` on initialized workspace with immediate EOF: stdout empty, exit 0
    let mcp = Command::new(bin)
        .current_dir(dir.path())
        .arg("mcp")
        .output()
        .unwrap();
    assert_eq!(mcp.status.code(), Some(i32::from(EXIT_OK)));
    assert!(
        mcp.stdout.is_empty(),
        "arlog mcp must not write stray stdout on EOF"
    );
    assert!(mcp.stderr.is_empty());

    // `arlog mcp` on uninitialized workspace: stdout strictly empty, diagnostic on stderr, exit 1
    let empty_dir = TempDir::new().unwrap();
    let mcp_uninit = Command::new(bin)
        .current_dir(empty_dir.path())
        .arg("mcp")
        .output()
        .unwrap();
    assert_eq!(mcp_uninit.status.code(), Some(i32::from(EXIT_ERROR)));
    assert!(
        mcp_uninit.stdout.is_empty(),
        "arlog mcp must not write to stdout on startup error"
    );
    assert!(!mcp_uninit.stderr.is_empty());
}

/// RT-HIGH-1: Failing proof (`Proof(RED)`) piped into a closed `BrokenPipe` stdout MUST still exit 3
/// (and exit 0 only when `--allow-red` is explicitly passed).
#[test]
fn rt_high1_prove_red_with_broken_pipe_still_exits_3() {
    let dir = TempDir::new().unwrap();
    let (code, _, _) = exec_cli(dir.path(), &["init"]);
    assert_eq!(code, EXIT_OK);

    let rt = WorkspaceRuntime::open(dir.path().to_path_buf()).unwrap();
    let mut cfg = rt.store.load_config().unwrap();
    cfg.allowlist.push(AllowlistRule {
        program: "false".to_owned(),
        allowed_arg_prefixes: Vec::new(),
        timeout_secs: Some(10),
    });
    rt.store.save_config(&cfg).unwrap();
    reseal_if_sealed(dir.path());

    // Closed stdout sink on first write
    let mut sink = BrokenPipeAfterLines {
        max_lines: 1,
        seen_lines: 0,
        buf: Vec::new(),
        ready_signal: None,
    };
    let mut err_buf = Vec::new();
    let code = run_cli(
        ["arlog", "prove", "--task", "t1", "--", "false"],
        dir.path(),
        &mut sink,
        &mut err_buf,
    );
    assert_eq!(code, EXIT_INTEGRITY);
    let err_str = String::from_utf8_lossy(&err_buf);
    assert!(
        !err_str.contains("Broken pipe") && !err_str.contains("error:"),
        "BrokenPipe must not emit an error on stderr: {err_str}"
    );
    assert!(err_str.starts_with("hint: "));

    // With --allow-red + BrokenPipe -> exit 0
    let mut sink2 = BrokenPipeAfterLines {
        max_lines: 1,
        seen_lines: 0,
        buf: Vec::new(),
        ready_signal: None,
    };
    let mut err_buf2 = Vec::new();
    let code2 = run_cli(
        [
            "arlog",
            "prove",
            "--task",
            "t1",
            "--allow-red",
            "--",
            "false",
        ],
        dir.path(),
        &mut sink2,
        &mut err_buf2,
    );
    assert_eq!(code2, EXIT_OK);
    let err_str2 = String::from_utf8_lossy(&err_buf2);
    assert!(
        !err_str2.contains("Broken pipe") && !err_str2.contains("error:"),
        "BrokenPipe must not emit an error on stderr: {err_str2}"
    );
    assert!(err_str2.starts_with("hint: "));
}

/// RT-HIGH-2: `status --handoff` (default `--tail 10`) on a halted, mid-log-corrupted branch
/// succeeds with `halted: true`, `halt_reason`, and `delta_events: []` instead of crashing.
#[test]
fn rt_high2_status_handoff_on_halted_corrupt_branch_renders_halted_yaml() {
    let dir = TempDir::new().unwrap();
    let (code, _, _) = exec_cli(dir.path(), &["init"]);
    assert_eq!(code, EXIT_OK);
    let (code, _, _) = exec_cli(dir.path(), &["goal", "Goal A"]);
    assert_eq!(code, EXIT_OK);
    let (code, _, _) = exec_cli(dir.path(), &["goal", "Goal B"]);
    assert_eq!(code, EXIT_OK);

    let rt = WorkspaceRuntime::open(dir.path().to_path_buf()).unwrap();
    let (session_id, _) = rt.store.active_session_and_branch().unwrap();
    let seg_path = dir
        .path()
        .join(".arlog/sessions")
        .join(&session_id)
        .join("branches/main/events.jsonl");
    let raw = fs::read_to_string(&seg_path).unwrap();
    fs::write(&seg_path, raw.replacen("Goal B", "CORRUPT_B", 1)).unwrap();

    // Trigger halt
    let (code, _, _) = exec_cli(dir.path(), &["goal", "Goal C"]);
    assert_eq!(code, EXIT_INTEGRITY);

    // `status --handoff` with default tail=10 must succeed and surface halt state cleanly
    let (code, handoff, stderr) = exec_cli(dir.path(), &["status", "--handoff"]);
    assert_eq!(code, EXIT_OK, "stderr: {stderr}");
    assert!(handoff.contains("halted: true\n"));
    assert!(handoff.contains("halt_reason: "));
    assert!(handoff.contains("delta_events: []\n"));
}

/// RT-HIGH-3: `init` checks `AlreadyInitialized` before `.mcp.json` and rejects non-regular `.mcp.json`.
#[test]
fn rt_high3_init_already_initialized_precedence_and_nonfile_mcp_json_rejected() {
    // 1. Already initialized with corrupt .mcp.json -> AlreadyInitialized (not JSON parse error)
    let dir1 = TempDir::new().unwrap();
    let (code, _, _) = exec_cli(dir1.path(), &["init"]);
    assert_eq!(code, EXIT_OK);
    fs::write(dir1.path().join(MCP_JSON_FILE_NAME), "{broken").unwrap();
    let (code, _, stderr) = exec_cli(dir1.path(), &["init"]);
    assert_eq!(code, EXIT_ERROR);
    assert!(
        stderr.contains("already initialized"),
        "expected AlreadyInitialized, got: {stderr}"
    );

    // 2. .mcp.json is a directory (non-regular file) -> fails closed with EXIT_USAGE (2)
    let dir2 = TempDir::new().unwrap();
    fs::create_dir(dir2.path().join(MCP_JSON_FILE_NAME)).unwrap();
    let (code, _, stderr) = exec_cli(dir2.path(), &["init"]);
    assert_eq!(code, EXIT_USAGE, "stderr: {stderr}");
    assert!(stderr.contains("regular file"));
    assert!(dir2.path().join(MCP_JSON_FILE_NAME).is_dir());
    assert!(!dir2.path().join(".arlog/HEAD").exists());
}

/// RT-MED-1: Reject `--branch` on `init`, out-of-range `--poll-ms`, and mismatched `state.json` on `unhalt`.
#[test]
fn rt_med1_unhalt_rejects_mismatched_state_metadata_and_cli_bound_checks() {
    let dir = TempDir::new().unwrap();

    // Global --branch rejected on init
    let (code, _, stderr) = exec_cli(dir.path(), &["--branch", "feat", "init"]);
    assert_eq!(code, EXIT_USAGE);
    assert!(stderr.contains("--branch"));
    assert!(!dir.path().join(".arlog/HEAD").exists());

    // Initialize properly
    let (code, _, _) = exec_cli(dir.path(), &["init"]);
    assert_eq!(code, EXIT_OK);

    // Out-of-range tail --poll-ms rejected with EXIT_USAGE (2)
    let (code, _, _) = exec_cli(dir.path(), &["tail", "--poll-ms", "10"]);
    assert_eq!(code, EXIT_USAGE);
    let (code, _, _) = exec_cli(dir.path(), &["tail", "--poll-ms", "6000"]);
    assert_eq!(code, EXIT_USAGE);

    // Tamper state.json with halted=true AND mismatched branch name -> unhalt rejects with EXIT_INTEGRITY (3)
    let rt = WorkspaceRuntime::open(dir.path().to_path_buf()).unwrap();
    let (session_id, _) = rt.store.active_session_and_branch().unwrap();
    let state_path = dir
        .path()
        .join(".arlog/sessions")
        .join(&session_id)
        .join("branches/main/state.json");
    let mut state: SessionState =
        serde_json::from_str(&fs::read_to_string(&state_path).unwrap()).unwrap();
    state.halted = true;
    state.branch = "other-branch".to_owned();
    fs::write(&state_path, serde_json::to_vec_pretty(&state).unwrap()).unwrap();

    let (code, _, stderr) = exec_cli(dir.path(), &["unhalt", "--reason", "try unhalt"]);
    assert_eq!(code, EXIT_INTEGRITY, "stderr: {stderr}");
    assert!(stderr.contains("corrupt ledger"));
}

/// O8.1: `arlog report`, `arlog md`, and `arlog report --stdout` render identical sanitized Markdown
/// without creating `session.md` or advancing `last_seq`.
#[test]
fn o8_report_and_md_alias_stdout_and_read_only() {
    let dir = TempDir::new().unwrap();
    let (code, _, stderr) = exec_cli(dir.path(), &["init"]);
    assert_eq!(code, EXIT_OK, "stderr: {stderr}");

    let (code, _, stderr) = exec_cli(dir.path(), &["goal", "Ship report command"]);
    assert_eq!(code, EXIT_OK, "stderr: {stderr}");

    let rt = WorkspaceRuntime::open(dir.path().to_path_buf()).unwrap();
    let (session_id, _) = rt.store.active_session_and_branch().unwrap();
    let session_md = dir
        .path()
        .join(".arlog/sessions")
        .join(&session_id)
        .join("branches/main/session.md");
    let seq_before = rt.query.get_state("main").unwrap().last_seq;

    let (code_rep, out_rep, err_rep) = exec_cli(dir.path(), &["report"]);
    assert_eq!(code_rep, EXIT_OK, "stderr: {err_rep}");
    assert!(err_rep.is_empty());
    assert!(out_rep.contains("Ship report command"));

    let (code_md, out_md, err_md) = exec_cli(dir.path(), &["md"]);
    assert_eq!(code_md, EXIT_OK, "stderr: {err_md}");
    assert!(err_md.is_empty());
    assert_eq!(out_rep, out_md);

    let (code_std, out_std, err_std) = exec_cli(dir.path(), &["report", "--stdout"]);
    assert_eq!(code_std, EXIT_OK, "stderr: {err_std}");
    assert!(err_std.is_empty());
    assert_eq!(out_rep, out_std);

    assert!(
        !session_md.exists(),
        "read-only report must not create session.md"
    );
    assert_eq!(rt.query.get_state("main").unwrap().last_seq, seq_before);
}

/// O8.2: `arlog report -w` / `arlog md --write` atomically writes `session.md` quietly (`Wrote <path>`),
/// `--write --stdout` writes first then streams Markdown, and BrokenPipe still persists `session.md` with exit 0.
#[test]
fn o8_report_write_and_write_stdout_ordering() {
    let dir = TempDir::new().unwrap();
    let (code, _, _) = exec_cli(dir.path(), &["init"]);
    assert_eq!(code, EXIT_OK);
    let (code, _, _) = exec_cli(dir.path(), &["goal", "Write session report"]);
    assert_eq!(code, EXIT_OK);

    let rt = WorkspaceRuntime::open(dir.path().to_path_buf()).unwrap();
    let (session_id, _) = rt.store.active_session_and_branch().unwrap();
    let session_md = dir
        .path()
        .join(".arlog/sessions")
        .join(&session_id)
        .join("branches/main/session.md");

    let (code_plain, expected_md, _) = exec_cli(dir.path(), &["report"]);
    assert_eq!(code_plain, EXIT_OK);

    // `-w` writes session.md quietly and prints only `Wrote <path>`
    let (code_w, out_w, err_w) = exec_cli(dir.path(), &["report", "-w"]);
    assert_eq!(code_w, EXIT_OK, "stderr: {err_w}");
    assert!(err_w.is_empty());
    assert!(out_w.starts_with("Wrote "));
    assert!(out_w.contains("session.md"));
    assert_eq!(fs::read_to_string(&session_md).unwrap(), expected_md);

    // Remove session.md, verify `md --write --stdout` writes file AND streams full Markdown
    fs::remove_file(&session_md).unwrap();
    let (code_ws, out_ws, err_ws) = exec_cli(dir.path(), &["md", "--write", "--stdout"]);
    assert_eq!(code_ws, EXIT_OK, "stderr: {err_ws}");
    assert!(err_ws.is_empty());
    assert_eq!(out_ws, expected_md);
    assert_eq!(fs::read_to_string(&session_md).unwrap(), expected_md);

    // Remove session.md, verify BrokenPipe on `--write --stdout` still persists session.md atomically and exits 0
    fs::remove_file(&session_md).unwrap();
    let mut sink = BrokenPipeAfterLines {
        max_lines: 0,
        seen_lines: 0,
        buf: Vec::new(),
        ready_signal: None,
    };
    let mut err_buf = Vec::new();
    let code_bp = run_cli(
        ["arlog", "report", "--write", "--stdout"],
        dir.path(),
        &mut sink,
        &mut err_buf,
    );
    assert_eq!(code_bp, EXIT_OK);
    assert!(err_buf.is_empty());
    assert_eq!(fs::read_to_string(&session_md).unwrap(), expected_md);
}

/// O8.3: `--branch <fork>` targets only the fork branch; invalid branch and unsupported `--out` exit 2.
#[test]
fn o8_report_branch_override_and_invalid_branch() {
    let dir = TempDir::new().unwrap();
    let (code, _, _) = exec_cli(dir.path(), &["init"]);
    assert_eq!(code, EXIT_OK);
    let (code, _, _) = exec_cli(dir.path(), &["goal", "Main goal"]);
    assert_eq!(code, EXIT_OK);
    let (code, _, _) = exec_cli(dir.path(), &["fork", "--at", "1", "--name", "exp"]);
    assert_eq!(code, EXIT_OK);
    let (code, _, _) = exec_cli(dir.path(), &["--branch", "exp", "goal", "Fork goal"]);
    assert_eq!(code, EXIT_OK);

    let rt = WorkspaceRuntime::open(dir.path().to_path_buf()).unwrap();
    let (session_id, _) = rt.store.active_session_and_branch().unwrap();
    let main_md = dir
        .path()
        .join(".arlog/sessions")
        .join(&session_id)
        .join("branches/main/session.md");
    let exp_md = dir
        .path()
        .join(".arlog/sessions")
        .join(&session_id)
        .join("branches/exp/session.md");

    let (code, out, err) = exec_cli(dir.path(), &["--branch", "exp", "md", "--write"]);
    assert_eq!(code, EXIT_OK, "stderr: {err}");
    let expected_rel = Path::new("branches")
        .join("exp")
        .join("session.md")
        .to_string_lossy()
        .into_owned();
    assert!(
        out.contains(&expected_rel),
        "expected stdout to contain `{expected_rel}`, got: {out}"
    );
    assert!(!main_md.exists());
    let exp_content = fs::read_to_string(&exp_md).unwrap();
    assert!(exp_content.contains("Fork goal"));

    // Path traversal branch rejected before store I/O with EXIT_USAGE (2)
    let (code, _, err) = exec_cli(dir.path(), &["--branch", "../escape", "report"]);
    assert_eq!(code, EXIT_USAGE, "stderr: {err}");

    // Unsupported --out flag rejected at parse time with EXIT_USAGE (2)
    let (code, _, err) = exec_cli(dir.path(), &["report", "--out", "/tmp/nope.md"]);
    assert_eq!(code, EXIT_USAGE, "stderr: {err}");
}

/// O8.4: Halted branch renders Markdown header + `[HALTED]` banner with empty event list (exit 0).
#[test]
fn o8_report_halted_branch_diagnostics() {
    let dir = TempDir::new().unwrap();
    let (code, _, _) = exec_cli(dir.path(), &["init"]);
    assert_eq!(code, EXIT_OK);
    let (code, _, _) = exec_cli(dir.path(), &["goal", "Goal 1"]);
    assert_eq!(code, EXIT_OK);
    let (code, _, _) = exec_cli(dir.path(), &["goal", "Goal 2"]);
    assert_eq!(code, EXIT_OK);

    let rt = WorkspaceRuntime::open(dir.path().to_path_buf()).unwrap();
    let (session_id, _) = rt.store.active_session_and_branch().unwrap();
    let seg_path = dir
        .path()
        .join(".arlog/sessions")
        .join(&session_id)
        .join("branches/main/events.jsonl");
    let raw = fs::read_to_string(&seg_path).unwrap();
    fs::write(&seg_path, raw.replacen("Goal 2", "TAMPERED_2", 1)).unwrap();

    // Trigger halt
    let (code, _, _) = exec_cli(dir.path(), &["goal", "Goal 3"]);
    assert_eq!(code, EXIT_INTEGRITY);

    let (code, md_out, err) = exec_cli(dir.path(), &["report"]);
    assert_eq!(code, EXIT_OK, "stderr: {err}");
    assert!(md_out.contains("HALTED"));

    let (code, _, err) = exec_cli(dir.path(), &["md", "-w"]);
    assert_eq!(code, EXIT_OK, "stderr: {err}");
    let session_md = dir
        .path()
        .join(".arlog/sessions")
        .join(&session_id)
        .join("branches/main/session.md");
    assert_eq!(fs::read_to_string(&session_md).unwrap(), md_out);
}

/// O8.5: `--help` lists `report` (alias `md`), `status --help` hides legacy flags,
/// while legacy `status --markdown` / `--write-session-md` still match `arlog report` silently.
#[test]
fn o8_status_help_hides_legacy_markdown_flags_while_preserving_behavior() {
    let dir = TempDir::new().unwrap();
    let (code, _, _) = exec_cli(dir.path(), &["init"]);
    assert_eq!(code, EXIT_OK);
    let (code, _, _) = exec_cli(dir.path(), &["goal", "Parity check"]);
    assert_eq!(code, EXIT_OK);

    let (code, top_help, _) = exec_cli(dir.path(), &["--help"]);
    assert_eq!(code, EXIT_OK);
    assert!(top_help.contains("report"));
    assert!(top_help.contains("md"));

    let (code, status_help, _) = exec_cli(dir.path(), &["status", "--help"]);
    assert_eq!(code, EXIT_OK);
    assert!(!status_help.contains("--markdown"));
    assert!(!status_help.contains("--write-session-md"));

    let (code_rep, rep_md, err_rep) = exec_cli(dir.path(), &["report"]);
    assert_eq!(code_rep, EXIT_OK, "stderr: {err_rep}");

    let (code_leg, leg_md, err_leg) = exec_cli(dir.path(), &["status", "--markdown"]);
    assert_eq!(code_leg, EXIT_OK, "stderr: {err_leg}");
    assert!(err_leg.is_empty());
    assert_eq!(leg_md, rep_md);

    let (code_leg_w, out_leg_w, err_leg_w) =
        exec_cli(dir.path(), &["status", "--write-session-md"]);
    assert_eq!(code_leg_w, EXIT_OK, "stderr: {err_leg_w}");
    assert!(err_leg_w.is_empty());
    assert!(out_leg_w.starts_with("Wrote "));
}

/// RT-O8: Uninitialized workspace exits `EXIT_ERROR` (1) and corrupt non-halted ledger exits `EXIT_INTEGRITY` (3).
#[test]
fn rt_o8_report_uninitialized_and_corrupt_non_halted() {
    // 1. Uninitialized workspace fails closed with EXIT_ERROR (1) and writes nothing
    let empty_dir = TempDir::new().unwrap();
    let (code, stdout, stderr) = exec_cli(empty_dir.path(), &["report"]);
    assert_eq!(code, EXIT_ERROR, "stderr: {stderr}");
    assert!(stdout.is_empty());
    assert!(!stderr.is_empty());
    assert!(!empty_dir.path().join(".arlog").exists());

    // 2. Corrupt events.jsonl on non-halted branch fails closed with EXIT_INTEGRITY (3)
    let dir = TempDir::new().unwrap();
    let (code, _, _) = exec_cli(dir.path(), &["init"]);
    assert_eq!(code, EXIT_OK);
    let (code, _, _) = exec_cli(dir.path(), &["goal", "Integrity check"]);
    assert_eq!(code, EXIT_OK);

    let rt = WorkspaceRuntime::open(dir.path().to_path_buf()).unwrap();
    let (session_id, _) = rt.store.active_session_and_branch().unwrap();
    let seg_path = dir
        .path()
        .join(".arlog/sessions")
        .join(&session_id)
        .join("branches/main/events.jsonl");
    fs::write(&seg_path, "{corrupt-not-json\n").unwrap();

    let (code, _, stderr) = exec_cli(dir.path(), &["report"]);
    assert_eq!(code, EXIT_INTEGRITY, "stderr: {stderr}");
    assert!(!stderr.is_empty());
}

/// Slice 11 O3 & O4: `display_tz` in `config.json`, `--tz` override precedence, UTC storage
/// integrity, invalid offset rejection, and `WorkspaceRuntime::reload_config_if_changed()` hot-reload.
#[test]
fn o9_display_tz_config_flag_hot_reload_and_utc_storage() {
    let dir = TempDir::new().unwrap();

    // `--tz` rejected on `init` and `update` with EXIT_USAGE (2)
    let (code, _, err) = exec_cli(dir.path(), &["--tz", "+07:00", "init"]);
    assert_eq!(code, EXIT_USAGE, "stderr: {err}");
    let (code, _, err) = exec_cli(dir.path(), &["--tz", "+07:00", "update", "--check"]);
    assert_eq!(code, EXIT_USAGE, "stderr: {err}");

    let (code, _, err) = exec_cli(dir.path(), &["init"]);
    assert_eq!(code, EXIT_OK, "stderr: {err}");
    let (code, _, err) = exec_cli(dir.path(), &["goal", "Timezone display check"]);
    assert_eq!(code, EXIT_OK, "stderr: {err}");

    // Configure `"display_tz": "+07:00"` in `.arlog/config.json`
    let config_path = dir.path().join(".arlog/config.json");
    let mut cfg: Value = serde_json::from_str(&fs::read_to_string(&config_path).unwrap()).unwrap();
    cfg["display_tz"] = Value::String("+07:00".to_owned());
    fs::write(&config_path, serde_json::to_vec_pretty(&cfg).unwrap()).unwrap();
    reseal_if_sealed(dir.path());

    // Text views show +07:00
    let (code, tail_out, err) = exec_cli(dir.path(), &["tail", "-n", "5"]);
    assert_eq!(code, EXIT_OK, "stderr: {err}");
    assert!(tail_out.contains("+07:00]"), "tail: {tail_out}");

    let (code, rep_out, err) = exec_cli(dir.path(), &["report"]);
    assert_eq!(code, EXIT_OK, "stderr: {err}");
    assert!(rep_out.contains("+07:00)"), "report: {rep_out}");

    let (code, ho_out, err) = exec_cli(dir.path(), &["status", "--handoff"]);
    assert_eq!(code, EXIT_OK, "stderr: {err}");
    assert!(ho_out.contains("+07:00\""), "handoff: {ho_out}");

    // Machine JSON output keeps raw stored UTC (`Z`) and hash chain stays verified
    let (code, tail_json, err) = exec_cli(dir.path(), &["tail", "-n", "5", "--json"]);
    assert_eq!(code, EXIT_OK, "stderr: {err}");
    let ev: Event = serde_json::from_str(tail_json.trim()).unwrap();
    assert!(
        ev.ts.ends_with('Z'),
        "stored event ts must stay UTC: {}",
        ev.ts
    );
    let (code, _, err) = exec_cli(dir.path(), &["verify"]);
    assert_eq!(code, EXIT_OK, "stderr: {err}");

    // `--tz -05:00` overrides config.json `+07:00`
    let (code, override_out, err) = exec_cli(dir.path(), &["--tz", "-05:00", "tail", "-n", "5"]);
    assert_eq!(code, EXIT_OK, "stderr: {err}");
    assert!(override_out.contains("-05:00]"), "override: {override_out}");

    // Invalid `--tz` rejected with EXIT_USAGE (2)
    let (code, _, _) = exec_cli(dir.path(), &["--tz", "+99:00", "tail"]);
    assert_eq!(code, EXIT_USAGE);

    // Hot-reload picks up new `display_tz` in `WorkspaceRuntime` without reopening
    let mut rt = WorkspaceRuntime::open(dir.path().to_path_buf()).unwrap();
    assert_eq!(rt.projector.tz_offset_secs(), 7 * 3_600);
    cfg["display_tz"] = Value::String("+09:00".to_owned());
    fs::write(&config_path, serde_json::to_vec_pretty(&cfg).unwrap()).unwrap();
    reseal_if_sealed(dir.path());
    assert!(rt.reload_config_if_changed().unwrap());
    assert_eq!(rt.projector.tz_offset_secs(), 9 * 3_600);
    let ho_reloaded = rt.query.get_handoff("main", 5).unwrap();
    assert!(
        ho_reloaded.contains("+09:00\""),
        "reloaded handoff: {ho_reloaded}"
    );

    // Invalid `display_tz` in config.json fails closed on reload
    cfg["display_tz"] = Value::String("Asia/Bangkok".to_owned());
    fs::write(&config_path, serde_json::to_vec_pretty(&cfg).unwrap()).unwrap();
    reseal_if_sealed(dir.path());
    assert!(rt.reload_config_if_changed().is_err());
}

/// Slice 12 O4: `arlog status --all` disables completed-task windowing, rejects conflicting flags
/// with `EXIT_USAGE`, and CLI `arlog status` warns on stale `session.md` without polluting JSON/handoff.
#[test]
fn o10_cli_status_all_flag_and_stale_session_md_notice() {
    use arlog::core::domain::{AuthorityTier, CompletionEvidence, EventDetail, TaskStatus};

    let dir = TempDir::new().unwrap();
    let (code, _, err) = exec_cli(dir.path(), &["init"]);
    assert_eq!(code, EXIT_OK, "stderr: {err}");

    // Reject `--all` combined with `--handoff` or `--json`
    let (code, _, _) = exec_cli(dir.path(), &["status", "--all", "--handoff"]);
    assert_eq!(code, EXIT_USAGE);
    let (code, _, _) = exec_cli(dir.path(), &["status", "--all", "--json"]);
    assert_eq!(code, EXIT_USAGE);

    // Record a Tier-2 governance decision whose summary must appear in dashboard & handoff
    let (code, _, err) = exec_cli(
        dir.path(),
        &[
            "decide",
            "--decision",
            "Waive test tasks",
            "--rationale",
            "Deterministic status windowing test",
        ],
    );
    assert_eq!(code, EXIT_OK, "stderr: {err}");

    let rt = WorkspaceRuntime::open(dir.path().to_path_buf()).unwrap();
    for i in 1..=7u32 {
        let task = format!("completed-task-{i:02}");
        let waiver_ev = rt
            .command
            .record_human_decision(
                "main",
                "dev",
                arlog::core::domain::HumanDecisionInput {
                    request_id: None,
                    task: Some(task.clone()),
                    decision: zeroize::Zeroizing::new(format!("Waive {task}")),
                    rationale: zeroize::Zeroizing::new("Test fixture".to_owned()),
                    authority_tier: AuthorityTier::HumanCli,
                    supersedes_seq: None,
                    is_proof_waiver: true,
                    waiver_kind: None,
                },
            )
            .unwrap();
        rt.command
            .append_event(
                "main",
                "agent-test",
                AuthorityTier::AgentRecorded,
                EventDetail::StateUpdate {
                    task,
                    status: TaskStatus::Completed,
                    evidence: Some(CompletionEvidence::HumanWaiver {
                        decision_seq: waiver_ev.seq,
                    }),
                    note: Some(format!("Finished task {i}")),
                    artifacts: Vec::new(),
                    spec_path: None,
                    context_files: Vec::new(),
                    depends_on: Vec::new(),
                    claim: None,
                },
            )
            .unwrap();
    }

    // Default `arlog status` shows newest 5 completed tasks + archived count (2) + decision summary
    let (code, dash_default, err) = exec_cli(dir.path(), &["status"]);
    assert_eq!(code, EXIT_OK, "stderr: {err}");
    assert!(dash_default.contains("- completed-task-07 [COMPLETED]"));
    assert!(dash_default.contains("- completed-task-03 [COMPLETED]"));
    assert!(!dash_default.contains("- completed-task-01 [COMPLETED]"));
    assert!(dash_default.contains("2 older completed tasks archived"));
    assert!(dash_default.contains("Summary  : Waive test tasks"));
    assert!(!dash_default.contains("[Report Notice]"));

    // `arlog status --all` shows all 7 completed tasks and no archived footer
    let (code, dash_all, err) = exec_cli(dir.path(), &["status", "--all"]);
    assert_eq!(code, EXIT_OK, "stderr: {err}");
    assert!(dash_all.contains("- completed-task-01 [COMPLETED]"));
    assert!(dash_all.contains("- completed-task-07 [COMPLETED]"));
    assert!(!dash_all.contains("older completed tasks archived"));

    // Write session.md at current seq (#15) -> fresh, no stale notice
    let (code, _, err) = exec_cli(dir.path(), &["report", "--write"]);
    assert_eq!(code, EXIT_OK, "stderr: {err}");
    let (code, dash_fresh, err) = exec_cli(dir.path(), &["status"]);
    assert_eq!(code, EXIT_OK, "stderr: {err}");
    assert!(!dash_fresh.contains("[Report Notice]"));

    // Advance ledger to seq #16 -> `arlog status` warns stale session.md, while `--json` and `--handoff` stay clean
    let (code, _, err) = exec_cli(dir.path(), &["goal", "Advance past session.md"]);
    assert_eq!(code, EXIT_OK, "stderr: {err}");

    let (code, dash_stale, err) = exec_cli(dir.path(), &["status"]);
    assert_eq!(code, EXIT_OK, "stderr: {err}");
    assert!(
        dash_stale.contains("[Report Notice]"),
        "expected stale notice: {dash_stale}"
    );
    assert!(dash_stale.contains("at seq #15, ledger at #16"));

    let (code, status_json, err) = exec_cli(dir.path(), &["status", "--json"]);
    assert_eq!(code, EXIT_OK, "stderr: {err}");
    assert!(!status_json.contains("[Report Notice]"));
    assert!(serde_json::from_str::<Value>(&status_json).is_ok());

    let (code, status_ho, err) = exec_cli(dir.path(), &["status", "--handoff"]);
    assert_eq!(code, EXIT_OK, "stderr: {err}");
    assert!(!status_ho.contains("[Report Notice]"));
    assert!(status_ho.contains("completed_tasks_archived: 2\n"));
    assert!(status_ho.contains("summary: \"Waive test tasks\""));

    // Refresh via `arlog report --write` -> stale notice clears
    let (code, _, err) = exec_cli(dir.path(), &["report", "--write"]);
    assert_eq!(code, EXIT_OK, "stderr: {err}");
    let (code, dash_refreshed, err) = exec_cli(dir.path(), &["status"]);
    assert_eq!(code, EXIT_OK, "stderr: {err}");
    assert!(!dash_refreshed.contains("[Report Notice]"));

    // Symlinked session.md is safely ignored without failing `arlog status`
    #[cfg(unix)]
    {
        let (session_id, _) = rt.store.active_session_and_branch().unwrap();
        let md_path = dir
            .path()
            .join(".arlog/sessions")
            .join(&session_id)
            .join("branches/main/session.md");
        let outside = dir.path().join("outside-target.md");
        fs::write(&outside, "- **Last Seq:** `1`\n").unwrap();
        fs::remove_file(&md_path).unwrap();
        std::os::unix::fs::symlink(&outside, &md_path).unwrap();

        let (code, dash_sym, err) = exec_cli(dir.path(), &["status"]);
        assert_eq!(code, EXIT_OK, "stderr: {err}");
        assert!(
            !dash_sym.contains("[Report Notice]"),
            "symlinked session.md must be ignored"
        );
    }
}

/// Slice 13 Oracle O5: CLI `arlog prove --suite <NAME>` (pass, mid-suite fail-fast RED,
/// `--allow-red`, unknown suite, `--suite`+`-- cmd` conflict) and `arlog report`
/// folding / `--summary` (`--no-proof-output`) / `--expand-proofs`.
#[test]
fn o5_cli_prove_suite_and_report_flags() {
    let dir = TempDir::new().unwrap();
    let (code, _, err) = exec_cli(dir.path(), &["init", "--no-mcp-json"]);
    assert_eq!(code, EXIT_OK, "stderr: {err}");

    #[cfg(unix)]
    {
        let (ok_prog, ok_args, fail_prog, fail_args): (&str, Vec<&str>, &str, Vec<&str>) =
            ("echo", vec!["SUITE_STEP_OK_OUTPUT"], "false", vec![]);
        fs::write(
            dir.path().join("suite_output.txt"),
            "SUITE_STDOUT_BODY_LINE_1\nSUITE_STDOUT_BODY_LINE_2\n",
        )
        .unwrap();
        let cfg_path = dir.path().join(".arlog/config.json");
        let cfg_json = serde_json::json!({
            "schema_version": 1,
            "allowlist": [
                { "program": "cat", "allowed_arg_prefixes": ["suite_output.txt"], "timeout_secs": 15 },
                { "program": ok_prog, "allowed_arg_prefixes": ["STEP_TWO_OK"], "timeout_secs": 15 },
                { "program": fail_prog, "allowed_arg_prefixes": [], "timeout_secs": 15 }
            ],
            "proof_suites": {
                "all-green": [
                    { "program": "cat", "args": ["suite_output.txt"] },
                    { "program": ok_prog, "args": ["STEP_TWO_OK"] }
                ],
                "mid-fail": [
                    { "program": "cat", "args": ["suite_output.txt"] },
                    { "program": fail_prog, "args": fail_args },
                    { "program": ok_prog, "args": ["STEP_TWO_OK"] }
                ]
            },
            "custom_redact_patterns": [],
            "lock_timeout_secs": 5,
            "log_rotation_bytes": 5242880
        });
        let _ = ok_args;
        fs::write(&cfg_path, serde_json::to_vec_pretty(&cfg_json).unwrap()).unwrap();
        reseal_if_sealed(dir.path());

        // 1. Passing suite exits 0 and records 2 OS-verified Proof events
        let (code, out, err) = exec_cli(
            dir.path(),
            &["prove", "--task", "s13-cli", "--suite", "all-green"],
        );
        assert_eq!(code, EXIT_OK, "stderr: {err}");
        assert!(
            out.contains("Suite `all-green` PASSED (2/2 steps, seqs: #1, #2)"),
            "out: {out}"
        );
        assert!(out.contains("duration="), "out: {out}");

        // 2. Mid-suite RED fails fast (2 steps run, 3rd skipped) and exits 3 without --allow-red
        let (code, out, err) = exec_cli(
            dir.path(),
            &["prove", "--task", "s13-cli", "--suite", "mid-fail"],
        );
        assert_eq!(code, EXIT_INTEGRITY, "stderr: {err}");
        assert!(
            out.contains("Suite `mid-fail` FAILED at step 2/3 (seqs: #3, #4)"),
            "out: {out}"
        );

        // 3. Same mid-fail suite with --allow-red exits 0
        let (code, out, err) = exec_cli(
            dir.path(),
            &[
                "prove",
                "--task",
                "s13-cli",
                "--suite",
                "mid-fail",
                "--allow-red",
            ],
        );
        assert_eq!(code, EXIT_OK, "stderr: {err}");
        assert!(
            out.contains("Suite `mid-fail` FAILED at step 2/3"),
            "out: {out}"
        );

        // 4. Unknown suite exits 2 (usage/validation error)
        let (code, _, err) = exec_cli(
            dir.path(),
            &["prove", "--task", "s13-cli", "--suite", "does-not-exist"],
        );
        assert_eq!(code, EXIT_USAGE, "stderr: {err}");

        // 5. Conflicting --suite and -- <cmd> exits 2
        let (code, _, _) = exec_cli(
            dir.path(),
            &[
                "prove",
                "--task",
                "s13-cli",
                "--suite",
                "all-green",
                "--",
                "echo",
                "hi",
            ],
        );
        assert_eq!(code, EXIT_USAGE);

        // 6. Report modes: default folds GREEN in <details>, --summary / --no-proof-output omits,
        //    --expand-proofs expands inline, and --summary --expand-proofs conflicts (exit 2)
        let (code, rep_default, err) = exec_cli(dir.path(), &["report"]);
        assert_eq!(code, EXIT_OK, "stderr: {err}");
        assert!(
            rep_default.contains("<details>"),
            "default report: {rep_default}"
        );
        assert!(rep_default.contains("SUITE_STDOUT_BODY_LINE_1"));

        let (code, rep_summary, err) = exec_cli(dir.path(), &["report", "--summary"]);
        assert_eq!(code, EXIT_OK, "stderr: {err}");
        assert!(!rep_summary.contains("SUITE_STDOUT_BODY_LINE_1"));
        assert!(!rep_summary.contains("<details>"));
        assert!(!rep_summary.contains("```text"));
        assert!(rep_summary.contains("`cat suite_output.txt`"));
        assert!(rep_summary.contains("**Duration:**"));

        let (code, rep_alias, err) = exec_cli(dir.path(), &["report", "--no-proof-output"]);
        assert_eq!(code, EXIT_OK, "stderr: {err}");
        assert_eq!(rep_alias, rep_summary);

        let (code, rep_expand, err) = exec_cli(dir.path(), &["report", "--expand-proofs"]);
        assert_eq!(code, EXIT_OK, "stderr: {err}");
        assert!(!rep_expand.contains("<details>"));
        assert!(rep_expand.contains("SUITE_STDOUT_BODY_LINE_1"));

        let (code, _, _) = exec_cli(dir.path(), &["report", "--summary", "--expand-proofs"]);
        assert_eq!(code, EXIT_USAGE);

        // Hash chain stays verified across all suite runs
        let (code, _, err) = exec_cli(dir.path(), &["verify"]);
        assert_eq!(code, EXIT_OK, "stderr: {err}");
    }
}

#[test]
fn s14_o6_cli_goal_clear_flags_idempotency_and_halted_branch() {
    let dir = TempDir::new().unwrap();
    let (code, _, err) = exec_cli(dir.path(), &["init", "--no-mcp-json"]);
    assert_eq!(code, EXIT_OK, "stderr: {err}");

    // 1. Set goal -> verify present
    let (code, out, err) = exec_cli(dir.path(), &["goal", "Ship Slice 14"]);
    assert_eq!(code, EXIT_OK, "stderr: {err}");
    assert!(out.contains("Recorded goal on branch `main` (seq #1)"));

    let (code, status_json, err) = exec_cli(dir.path(), &["status", "--json"]);
    assert_eq!(code, EXIT_OK, "stderr: {err}");
    let v: Value = serde_json::from_str(&status_json).unwrap();
    assert_eq!(v["current_goal"], "Ship Slice 14");

    // 2. Clear goal -> verify null in JSON, (none) in dashboard, goal: null in handoff
    let (code, out, err) = exec_cli(dir.path(), &["goal", "--clear"]);
    assert_eq!(code, EXIT_OK, "stderr: {err}");
    assert!(out.contains("Cleared goal on branch `main` (seq #2)"));

    let (code, status_json, err) = exec_cli(dir.path(), &["status", "--json"]);
    assert_eq!(code, EXIT_OK, "stderr: {err}");
    let v: Value = serde_json::from_str(&status_json).unwrap();
    assert!(v["current_goal"].is_null());

    let (code, dash, err) = exec_cli(dir.path(), &["status"]);
    assert_eq!(code, EXIT_OK, "stderr: {err}");
    assert!(dash.contains("Goal    : (none)"));

    let (code, handoff, err) = exec_cli(dir.path(), &["status", "--handoff"]);
    assert_eq!(code, EXIT_OK, "stderr: {err}");
    assert!(handoff.contains("goal: null"));
    assert!(handoff.contains("cleared: true"));

    // 3. Idempotent second clear succeeds
    let (code, out, err) = exec_cli(dir.path(), &["goal", "--clear"]);
    assert_eq!(code, EXIT_OK, "stderr: {err}");
    assert!(out.contains("Cleared goal on branch `main` (seq #3)"));

    // 4. Invalid CLI combinations exit 2
    let (code, _, _) = exec_cli(dir.path(), &["goal"]);
    assert_eq!(code, EXIT_USAGE);
    let (code, _, _) = exec_cli(dir.path(), &["goal", "--clear", "conflict"]);
    assert_eq!(code, EXIT_USAGE);

    // 5. Chain verifies cleanly
    let (code, _, err) = exec_cli(dir.path(), &["verify"]);
    assert_eq!(code, EXIT_OK, "stderr: {err}");

    // 6. Halted branch rejects `arlog goal --clear` with EXIT_INTEGRITY (3)
    let rt = WorkspaceRuntime::open(dir.path().to_path_buf()).unwrap();
    let (session_id, _) = rt.store.active_session_and_branch().unwrap();
    let state_path = dir
        .path()
        .join(".arlog/sessions")
        .join(&session_id)
        .join("branches/main/state.json");
    let mut state: Value = serde_json::from_str(&fs::read_to_string(&state_path).unwrap()).unwrap();
    state["halted"] = Value::Bool(true);
    state["halt_reason"] = Value::String("tamper detected".to_owned());
    fs::write(&state_path, serde_json::to_vec_pretty(&state).unwrap()).unwrap();

    let (code, _, err) = exec_cli(dir.path(), &["goal", "--clear"]);
    assert_eq!(code, EXIT_INTEGRITY, "stderr: {err}");
}
