use std::fs;
use std::io::Cursor;
use std::path::Path;
use std::process::Command;

use arlog::adapters::inbound::cli::{
    EXIT_ERROR, EXIT_INTEGRITY, EXIT_OK, EXIT_USAGE, run_cli, skill::EMBEDDED_ARLOG_OPS_SKILL,
};
use arlog::adapters::inbound::mcp::{McpServerConfig, serve_mcp_with_config};
use arlog::adapters::outbound::{Blake3Hasher, FileStore, SystemClock};
use arlog::core::domain::{
    AuthorityTier, Config, DEFAULT_BRANCH, Event, EventDetail, GENESIS_HASH,
    MAX_EMBEDDED_SKILL_BYTES, MAX_MCP_INSTRUCTIONS_BYTES, SCHEMA_VERSION_V1, TaskStatus,
};
use arlog::core::ports::{Hasher, LedgerStore};
use serde_json::{Value, json};
use tempfile::TempDir;

fn run_cli_capture(args: &[&str], cwd: &Path) -> (u8, String, String) {
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = run_cli(args, cwd, &mut stdout, &mut stderr);
    (
        code,
        String::from_utf8(stdout).expect("utf8 stdout"),
        String::from_utf8(stderr).expect("utf8 stderr"),
    )
}

fn mcp_roundtrip(
    workspace: &Path,
    config: McpServerConfig,
    frames: &[Value],
) -> (u8, Vec<Value>, String) {
    let mut input = String::new();
    for frame in frames {
        input.push_str(&serde_json::to_string(frame).expect("encode frame"));
        input.push('\n');
    }
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = serve_mcp_with_config(
        workspace.to_path_buf(),
        None,
        config,
        Cursor::new(input.into_bytes()),
        &mut stdout,
        &mut stderr,
    );
    let out_str = String::from_utf8(stdout).expect("utf8 stdout");
    let responses = out_str
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str::<Value>(l).expect("valid ndjson frame"))
        .collect();
    (
        code,
        responses,
        String::from_utf8(stderr).expect("utf8 stderr"),
    )
}

fn parse_tool_text_json(resp: &Value) -> Value {
    let text = resp["result"]["content"][0]["text"]
        .as_str()
        .expect("tool content text");
    serde_json::from_str(text).expect("tool JSON text")
}

#[test]
fn o1_allowlist_crud_validation_replace_and_shell_wrapper_rejection() {
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();

    let (code, _, err) = run_cli_capture(&["arlog", "init", "--no-mcp-json"], root);
    assert_eq!(code, EXIT_OK, "init stderr: {err}");

    // Empty allowlist list (text & json)
    let (code, out, _) = run_cli_capture(&["arlog", "allowlist", "list"], root);
    assert_eq!(code, EXIT_OK);
    assert!(out.contains("empty"));
    let (code, out, _) = run_cli_capture(&["arlog", "allowlist", "list", "--json"], root);
    assert_eq!(code, EXIT_OK);
    assert_eq!(out.trim(), "[]");

    // Reject --branch on allowlist
    let (code, _, err) = run_cli_capture(&["arlog", "--branch", "main", "allowlist", "list"], root);
    assert_eq!(code, EXIT_USAGE);
    assert!(err.contains("--branch"));

    // Require --prefix unless --allow-any-args
    let (code, _, err) = run_cli_capture(&["arlog", "allowlist", "add", "cargo"], root);
    assert_eq!(code, EXIT_USAGE);
    assert!(err.contains("--prefix"));

    // Add with deduplicated prefixes & timeout
    let (code, out, err) = run_cli_capture(
        &[
            "arlog",
            "allowlist",
            "add",
            "cargo",
            "--prefix",
            "test",
            "--prefix",
            "clippy",
            "--prefix",
            "test",
            "--timeout",
            "120",
        ],
        root,
    );
    assert_eq!(code, EXIT_OK, "stderr: {err}");
    assert!(out.contains("Added allowlist rule for `cargo`"));

    let (code, out, _) = run_cli_capture(&["arlog", "allowlist", "list", "--json"], root);
    assert_eq!(code, EXIT_OK);
    let rules: Value = serde_json::from_str(&out).expect("parse allowlist json");
    assert_eq!(rules.as_array().expect("arr").len(), 1);
    assert_eq!(rules[0]["program"], "cargo");
    assert_eq!(rules[0]["allowed_arg_prefixes"], json!(["test", "clippy"]));
    assert_eq!(rules[0]["timeout_secs"], 120);

    // Duplicate program fails closed without --replace
    let (code, _, err) = run_cli_capture(
        &["arlog", "allowlist", "add", "cargo", "--prefix", "fmt"],
        root,
    );
    assert_eq!(code, EXIT_USAGE);
    assert!(err.contains("--replace"));

    // Duplicate with --replace overwrites cleanly
    let (code, out, _) = run_cli_capture(
        &[
            "arlog",
            "allowlist",
            "add",
            "cargo",
            "--prefix",
            "fmt",
            "--prefix",
            "check",
            "--replace",
        ],
        root,
    );
    assert_eq!(code, EXIT_OK);
    assert!(out.contains("Updated allowlist rule for `cargo`"));

    // Explicit --allow-any-args registers empty prefix list; hyphenated prefixes (e.g. `-q`) work cleanly
    let (code, _, err) = run_cli_capture(
        &[
            "arlog",
            "allowlist",
            "add",
            "pytest",
            "--prefix",
            "-q",
            "--prefix",
            "-k",
        ],
        root,
    );
    assert_eq!(code, EXIT_OK, "hyphenated prefix stderr: {err}");
    let (code, _, err) = run_cli_capture(
        &["arlog", "allowlist", "add", "mytool", "--allow-any-args"],
        root,
    );
    assert_eq!(code, EXIT_OK, "stderr: {err}");

    let (code, out, _) = run_cli_capture(&["arlog", "allowlist", "list"], root);
    assert_eq!(code, EXIT_OK);
    assert!(out.contains("cargo"));
    assert!(out.contains("(any args)"));

    // Shell wrapper rejection
    let (code, _, err) = run_cli_capture(
        &["arlog", "allowlist", "add", "bash", "--prefix", "-c"],
        root,
    );
    assert_eq!(code, EXIT_USAGE);
    assert!(err.contains("shell"));

    let (code, _, _) = run_cli_capture(
        &["arlog", "allowlist", "add", "sh", "--allow-any-args"],
        root,
    );
    assert_eq!(code, EXIT_USAGE);

    // Remove existing & fail closed on second remove
    let (code, out, _) = run_cli_capture(&["arlog", "allowlist", "remove", "cargo"], root);
    assert_eq!(code, EXIT_OK);
    assert!(out.contains("Removed allowlist rule for `cargo`"));

    let (code, _, err) = run_cli_capture(&["arlog", "allowlist", "remove", "cargo"], root);
    assert_eq!(code, EXIT_USAGE);
    assert!(err.contains("not found"));
}

#[test]
fn o2_init_preset_and_plain_init_manifest_hint() {
    for (preset, expected_prog) in [
        ("rust", "cargo"),
        ("node", "npm"),
        ("go", "go"),
        ("python", "pytest"),
    ] {
        let tmp = TempDir::new().expect("tempdir");
        let (code, out, err) = run_cli_capture(
            &["arlog", "init", "--no-mcp-json", "--preset", preset],
            tmp.path(),
        );
        assert_eq!(code, EXIT_OK, "preset {preset} stderr: {err}");
        assert!(out.contains(&format!("preset: {preset}")));
        assert!(!out.contains("Hint:"));

        let raw = fs::read_to_string(tmp.path().join(".arlog/config.json")).expect("read config");
        let cfg: Config = serde_json::from_str(&raw).expect("parse config");
        cfg.validate().expect("valid preset config");
        assert!(cfg.allowlist.iter().any(|r| r.program == expected_prog));
        assert!(cfg.proof_suites.contains_key("default"));
    }

    // Plain init with Cargo.toml keeps allowlist empty & prints read-only hint
    let rust_dir = TempDir::new().expect("tempdir");
    fs::write(
        rust_dir.path().join("Cargo.toml"),
        "[package]\nname=\"x\"\n",
    )
    .expect("write");
    let (code, out, err) = run_cli_capture(&["arlog", "init", "--no-mcp-json"], rust_dir.path());
    assert_eq!(code, EXIT_OK, "stderr: {err}");
    assert!(out.contains("Hint: detected Cargo.toml"));
    assert!(out.contains("arlog allowlist add cargo"));

    let raw = fs::read_to_string(rust_dir.path().join(".arlog/config.json")).expect("read config");
    let cfg: Config = serde_json::from_str(&raw).expect("parse config");
    assert!(cfg.allowlist.is_empty());
    assert!(cfg.proof_suites.is_empty());

    // Plain init without manifests emits no hint
    let empty_dir = TempDir::new().expect("tempdir");
    let (code, out, _) = run_cli_capture(&["arlog", "init", "--no-mcp-json"], empty_dir.path());
    assert_eq!(code, EXIT_OK);
    assert!(!out.contains("Hint:"));
}

#[test]
fn o3_clean_session_rollover_and_parent_lineage_projections() {
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();

    assert_eq!(
        run_cli_capture(&["arlog", "init", "--no-mcp-json"], root).0,
        EXIT_OK
    );
    assert_eq!(
        run_cli_capture(&["arlog", "goal", "First session goal"], root).0,
        EXIT_OK
    );

    let store = FileStore::new(root, Blake3Hasher, SystemClock::new());
    let (old_session, _) = store.active_session_and_branch().expect("old session");

    let (code, out, err) = run_cli_capture(&["arlog", "session", "new"], root);
    assert_eq!(code, EXIT_OK, "stderr: {err}");
    let (new_session, branch) = store.active_session_and_branch().expect("new session");
    assert_ne!(new_session, old_session);
    assert_eq!(branch, DEFAULT_BRANCH);
    assert!(out.contains(&new_session));
    assert!(out.contains(&old_session));

    // Old session directory preserved untouched
    assert!(
        root.join(".arlog/sessions")
            .join(&old_session)
            .join("branches/main/state.json")
            .is_file()
    );

    // State, handoff, dashboard, and report surface parent_session cleanly
    let state = store.load_state(DEFAULT_BRANCH).expect("load state");
    assert_eq!(state.parent_session.as_deref(), Some(old_session.as_str()));
    assert_eq!(state.last_seq, 0);
    assert!(state.current_goal.is_none());
    assert!(state.tasks.is_empty());

    let (code, handoff, _) = run_cli_capture(&["arlog", "status", "--handoff"], root);
    assert_eq!(code, EXIT_OK);
    assert!(handoff.contains(&format!("parent_session: \"{old_session}\"")));

    let (code, dash, _) = run_cli_capture(&["arlog", "status"], root);
    assert_eq!(code, EXIT_OK);
    assert!(dash.contains(&format!("Parent  : {old_session}")));

    let (code, report, _) = run_cli_capture(&["arlog", "report", "--stdout"], root);
    assert_eq!(code, EXIT_OK);
    assert!(report.contains(&format!("- **Parent Session:** `{old_session}`")));

    // Forking inside rolled session preserves parent_session
    assert_eq!(
        run_cli_capture(&["arlog", "goal", "Second session goal"], root).0,
        EXIT_OK
    );
    assert_eq!(
        run_cli_capture(
            &["arlog", "fork", "--at", "1", "--name", "exp-branch"],
            root
        )
        .0,
        EXIT_OK
    );
    let forked_state = store.load_state("exp-branch").expect("forked state");
    assert_eq!(
        forked_state.parent_session.as_deref(),
        Some(old_session.as_str())
    );

    assert_eq!(run_cli_capture(&["arlog", "verify"], root).0, EXIT_OK);
}

#[test]
fn o4_carry_open_session_rollover_event_seeded_determinism() {
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();

    assert_eq!(
        run_cli_capture(&["arlog", "init", "--no-mcp-json"], root).0,
        EXIT_OK
    );
    assert_eq!(
        run_cli_capture(&["arlog", "goal", "Ship v1.2 reliably"], root).0,
        EXIT_OK
    );

    // Populate diverse state via MCP (Tier-1) and CLI (Tier-2)
    let (code, resps, err) = mcp_roundtrip(
        root,
        McpServerConfig::default(),
        &[
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","clientInfo":{"name":"agent-1"}}}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"arlog_append_event","arguments":{"type":"state_update","payload":{"task":"task-pending","status":"PENDING"}}}}),
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"arlog_append_event","arguments":{"type":"state_update","payload":{"task":"task-inprog","status":"IN_PROGRESS"}}}}),
            json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"arlog_append_event","arguments":{"type":"state_update","payload":{"task":"task-failed","status":"FAILED","note":"flaky"}}}}),
            json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"arlog_append_event","arguments":{"type":"state_update","payload":{"task":"task-cancelled","status":"CANCELLED","note":"pivoted away"}}}}),
            json!({"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"arlog_request_human","arguments":{"request_id":"req-block-1","task":"task-blocked","intent":"AUTHORIZE","question":"Approve schema change?","options":["yes","no"]}}}),
            json!({"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"arlog_record_decision","arguments":{"decision":"Use local cache","rationale":"Tier-1 session-bound soft choice"}}}),
        ],
    );
    assert_eq!(code, EXIT_OK, "mcp stderr: {err}");
    assert_eq!(resps.len(), 7);
    for r in &resps[1..] {
        assert_eq!(r["result"]["isError"], false, "unexpected tool err: {r}");
    }

    // Add Tier-2 decisions: one active, one superseded, one proof waiver + completed task
    assert_eq!(
        run_cli_capture(
            &[
                "arlog",
                "decide",
                "--decision",
                "Keep hexagonal core pure",
                "--rationale",
                "Non-negotiable ADR boundary"
            ],
            root
        )
        .0,
        EXIT_OK
    );
    assert_eq!(
        run_cli_capture(
            &[
                "arlog",
                "decide",
                "--decision",
                "Temporary choice to revoke",
                "--rationale",
                "Will be superseded"
            ],
            root
        )
        .0,
        EXIT_OK
    );
    // That temporary decision is seq #9 (1=goal, 2..7=mcp, 8=active dec, 9=temp dec)
    assert_eq!(
        run_cli_capture(
            &[
                "arlog",
                "revoke",
                "--seq",
                "9",
                "--reason",
                "Superseded before rollover"
            ],
            root
        )
        .0,
        EXIT_OK
    );
    // Issue a proof waiver for task-done (seq #11) and complete it (seq #12)
    assert_eq!(
        run_cli_capture(
            &[
                "arlog",
                "decide",
                "--task",
                "task-done",
                "--decision",
                "Waive proof for docs task",
                "--rationale",
                "Docs only",
                "--waive-proof"
            ],
            root
        )
        .0,
        EXIT_OK
    );
    let (code, resps, _) = mcp_roundtrip(
        root,
        McpServerConfig::default(),
        &[
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"arlog_append_event","arguments":{"type":"state_update","payload":{"task":"task-done","status":"COMPLETED","evidence":{"kind":"human_waiver","decision_seq":11}}}}}),
        ],
    );
    assert_eq!(code, EXIT_OK);
    assert_eq!(resps[1]["result"]["isError"], false);

    // Perform --carry-open rollover!
    let (code, out, err) = run_cli_capture(&["arlog", "session", "new", "--carry-open"], root);
    assert_eq!(code, EXIT_OK, "rollover stderr: {err}");
    assert!(out.contains("carried goal=true, tasks=4, gates=1, decisions=2"));
    // Note: Tier-2 active decisions = #8 ("Keep hexagonal core pure") + #10 ("REVOKED #9")
    // Excluded: #7 (Tier-1), #9 (superseded), #11 (proof waiver)

    let store = FileStore::new(root, Blake3Hasher, SystemClock::new());
    let state = store.load_state(DEFAULT_BRANCH).expect("rolled state");
    assert_eq!(state.current_goal.as_deref(), Some("Ship v1.2 reliably"));
    assert_eq!(state.tasks.len(), 4);
    assert_eq!(state.tasks["task-pending"].status, TaskStatus::Pending);
    assert_eq!(state.tasks["task-inprog"].status, TaskStatus::InProgress);
    assert_eq!(state.tasks["task-blocked"].status, TaskStatus::Blocked);
    assert_eq!(state.tasks["task-failed"].status, TaskStatus::Failed);
    assert!(!state.tasks.contains_key("task-done"));
    assert!(!state.tasks.contains_key("task-cancelled"));

    // Carried open tasks have zero proofs and no prior git binding
    for rec in state.tasks.values() {
        assert_eq!(rec.attempts, 0);
        assert!(rec.latest_proof_seq.is_none());
        assert!(rec.latest_proof_git.is_none());
    }

    // Blocking gate carried -> task-blocked stays genuinely blocked!
    assert!(state.pending_gates.contains_key("req-block-1"));
    assert!(state.pending_gates["req-block-1"].blocking);

    // No Tier-1 decisions and no proof waivers carried
    for dec in state.decisions.values() {
        assert_eq!(dec.authority_tier, AuthorityTier::HumanCli);
        assert!(!dec.is_proof_waiver);
    }

    // Attempt to unblock task-blocked via MCP fails with TASK_BLOCKED_BY_HUMAN_GATE
    let (code, resps, _) = mcp_roundtrip(
        root,
        McpServerConfig::default(),
        &[
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"arlog_append_event","arguments":{"type":"state_update","payload":{"task":"task-blocked","status":"IN_PROGRESS"}}}}),
        ],
    );
    assert_eq!(code, EXIT_OK);
    assert_eq!(resps[1]["result"]["isError"], true);
    assert_eq!(
        parse_tool_text_json(&resps[1])["code"],
        "TASK_BLOCKED_BY_HUMAN_GATE"
    );

    // Pure genesis verify & replay both succeed
    let (code, out, err) = run_cli_capture(&["arlog", "verify"], root);
    assert_eq!(code, EXIT_OK, "verify stderr: {err}");
    assert!(out.contains("VERIFIED"));

    let (code, replay_json, err) =
        run_cli_capture(&["arlog", "replay", "--at", "1", "--json"], root);
    assert_eq!(code, EXIT_OK, "replay stderr: {err}");
    let replayed: Value = serde_json::from_str(&replay_json).expect("replay json");
    assert_eq!(replayed["current_goal"], "Ship v1.2 reliably");
    assert!(replayed["parent_session"].as_str().is_some());
}

#[test]
fn o5_rollover_halt_safety_and_daily_session_exhaustion() {
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();

    assert_eq!(
        run_cli_capture(&["arlog", "init", "--no-mcp-json"], root).0,
        EXIT_OK
    );
    assert_eq!(
        run_cli_capture(&["arlog", "goal", "Initial"], root).0,
        EXIT_OK
    );

    let store = FileStore::new(root, Blake3Hasher, SystemClock::new());
    let (orig_session, _) = store.active_session_and_branch().expect("orig session");

    // Non-existent source branch fails closed without mutating HEAD
    let (code, _, _) = run_cli_capture(&["arlog", "--branch", "missing", "session", "new"], root);
    assert_eq!(code, EXIT_ERROR);
    assert_eq!(
        store.active_session_and_branch().expect("head").0,
        orig_session
    );

    // Exhaustion: pre-create <date>-999 directory -> fail closed without mutating HEAD
    let date_prefix = &orig_session[..10];
    let dir_999 = root
        .join(".arlog/sessions")
        .join(format!("{date_prefix}-999"));
    fs::create_dir_all(&dir_999).expect("create 999 dir");
    let (code, _, err) = run_cli_capture(&["arlog", "session", "new"], root);
    assert_eq!(code, EXIT_USAGE);
    assert!(err.contains("999"));
    assert_eq!(
        store.active_session_and_branch().expect("head").0,
        orig_session
    );
    fs::remove_dir_all(&dir_999).expect("remove 999 dir");

    // Halted source branch -> fail closed with EXIT_INTEGRITY (3)
    let state_path = root
        .join(".arlog/sessions")
        .join(&orig_session)
        .join("branches/main/state.json");
    let mut state_val: Value =
        serde_json::from_str(&fs::read_to_string(&state_path).expect("read state")).expect("json");
    state_val["halted"] = Value::Bool(true);
    state_val["halt_reason"] = Value::String("injected corruption".to_owned());
    fs::write(
        &state_path,
        serde_json::to_vec_pretty(&state_val).expect("ser"),
    )
    .expect("write halted state");

    let (code, _, err) = run_cli_capture(&["arlog", "session", "new", "--carry-open"], root);
    assert_eq!(code, EXIT_INTEGRITY);
    assert!(err.contains("halted") || err.contains("injected corruption"));
    assert_eq!(
        store.active_session_and_branch().expect("head").0,
        orig_session
    );
}

#[test]
fn o6_mcp_actor_and_model_id_precedence_startup_validation_and_cli_isolation() {
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();
    assert_eq!(
        run_cli_capture(&["arlog", "init", "--no-mcp-json"], root).0,
        EXIT_OK
    );

    // 1. Startup fail-fast on invalid default_actor or model_id (0 bytes stdout!)
    for bad_cfg in [
        McpServerConfig {
            tz_override: None,
            default_actor: Some("   ".to_owned()),
            default_model_id: None,
            read_only: false,
            role: None,
        },
        McpServerConfig {
            tz_override: None,
            default_actor: Some("arlog-verifier".to_owned()),
            default_model_id: None,
            read_only: false,
            role: None,
        },
        McpServerConfig {
            tz_override: None,
            default_actor: Some("a".repeat(129)),
            default_model_id: None,
            read_only: false,
            role: None,
        },
        McpServerConfig {
            tz_override: None,
            default_actor: Some("bad\x00actor".to_owned()),
            default_model_id: None,
            read_only: false,
            role: None,
        },
        McpServerConfig {
            tz_override: None,
            default_actor: None,
            default_model_id: Some("".to_owned()),
            read_only: false,
            role: None,
        },
        McpServerConfig {
            tz_override: None,
            default_actor: None,
            default_model_id: Some("arlog-verifier".to_owned()),
            read_only: false,
            role: None,
        },
    ] {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = serve_mcp_with_config(
            root.to_path_buf(),
            None,
            bad_cfg,
            Cursor::new(Vec::new()),
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(code, EXIT_USAGE);
        assert!(
            stdout.is_empty(),
            "MCP stdout must stay pure on startup err"
        );
        assert!(!stderr.is_empty());
    }

    // 2. Configured default_actor overrides clientInfo.name; per-call actor & model_id override defaults
    let (code, resps, err) = mcp_roundtrip(
        root,
        McpServerConfig {
            tz_override: None,
            default_actor: Some("configured-agent".to_owned()),
            default_model_id: Some("gemini-pro".to_owned()),
            read_only: false,
            role: None,
        },
        &[
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"clientInfo":{"name":"drifting-client"}}}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"arlog_append_event","arguments":{"type":"rationale","payload":{"decision":"D1","reason":"Uses configured defaults"}}}}),
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"arlog_append_event","arguments":{"actor":"override-agent","model_id":"claude-opus","type":"rationale","payload":{"decision":"D2","reason":"Uses per-call overrides"}}}}),
            json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"arlog_request_human","arguments":{"request_id":"req-m1","task":"t1","intent":"INFORM","question":"FYI?"}}}),
            json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"arlog_record_decision","arguments":{"decision":"Soft","rationale":"Checking model_id propagation"}}}),
        ],
    );
    assert_eq!(code, EXIT_OK, "stderr: {err}");
    let ev1 = parse_tool_text_json(&resps[1]);
    assert_eq!(ev1["actor"], "configured-agent");
    assert_eq!(ev1["model_id"], "gemini-pro");

    let ev2 = parse_tool_text_json(&resps[2]);
    assert_eq!(ev2["actor"], "override-agent");
    assert_eq!(ev2["model_id"], "claude-opus");

    let ev3 = parse_tool_text_json(&resps[3]);
    assert_eq!(ev3["actor"], "configured-agent");
    assert_eq!(ev3["model_id"], "gemini-pro");

    let ev4 = parse_tool_text_json(&resps[4]);
    assert_eq!(ev4["actor"], "configured-agent");
    assert_eq!(ev4["model_id"], "gemini-pro");

    // 3. Real binary subprocess: ARLOG_ACTOR + ARLOG_MODEL_ID apply to `arlog mcp` but NOT to `arlog decide`
    let bin = env!("CARGO_BIN_EXE_arlog");
    let decide_out = Command::new(bin)
        .current_dir(root)
        .env("ARLOG_ACTOR", "env-agent-should-not-leak")
        .env("ARLOG_MODEL_ID", "env-model-should-not-leak")
        .args([
            "decide",
            "--decision",
            "Human decision",
            "--rationale",
            "Verify CLI actor isolation",
        ])
        .output()
        .expect("run arlog decide");
    assert!(
        decide_out.status.success(),
        "decide stderr: {}",
        String::from_utf8_lossy(&decide_out.stderr)
    );
    let store = FileStore::new(root, Blake3Hasher, SystemClock::new());
    let events = store.read_all(DEFAULT_BRANCH).expect("read all");
    let last_ev = events.last().expect("last event");
    assert_eq!(last_ev.actor, "dev");
    assert_eq!(last_ev.model_id, None);

    // Subprocess `arlog mcp` picks up ARLOG_ACTOR & ARLOG_MODEL_ID
    let mut child = Command::new(bin)
        .current_dir(root)
        .env("ARLOG_ACTOR", "env-mcp-agent")
        .env("ARLOG_MODEL_ID", "env-model-x")
        .arg("mcp")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn arlog mcp");
    {
        use std::io::Write;
        let stdin = child.stdin.as_mut().expect("stdin");
        writeln!(
            stdin,
            "{}",
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"clientInfo":{"name":"ignored-client"}}})
        )
        .expect("write init");
        writeln!(
            stdin,
            "{}",
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"arlog_append_event","arguments":{"type":"rationale","payload":{"decision":"EnvTest","reason":"From env"}}}})
        )
        .expect("write append");
    }
    let mcp_out = child.wait_with_output().expect("wait mcp");
    assert!(
        mcp_out.status.success(),
        "mcp stderr: {}",
        String::from_utf8_lossy(&mcp_out.stderr)
    );
    let mcp_lines: Vec<Value> = String::from_utf8(mcp_out.stdout)
        .expect("utf8")
        .lines()
        .map(|l| serde_json::from_str(l).expect("json"))
        .collect();
    assert_eq!(mcp_lines.len(), 2);
    let env_ev = parse_tool_text_json(&mcp_lines[1]);
    assert_eq!(env_ev["actor"], "env-mcp-agent");
    assert_eq!(env_ev["model_id"], "env-model-x");
}

#[test]
fn o7_model_id_cryptographic_binding_v1_compat_and_projections() {
    let hasher = Blake3Hasher;

    // Legacy v1 event JSON without `model_id` deserializes cleanly & omits `model_id` on serialize
    let v1_json = r#"{"schema_version":1,"id":"01ARZ3NDEKTSV4RRFFQ69G5FAV","seq":1,"ts":"2026-10-21T14:20:15Z","session":"2026-10-21-001","branch":"main","actor":"dev","prev_hash":"GENESIS","hash":"","type":"intent","payload":{"goal":"Legacy v1"}}"#;
    let legacy_ev: Event = serde_json::from_str(v1_json).expect("deserialize legacy v1");
    assert_eq!(legacy_ev.model_id, None);
    let reser = serde_json::to_string(&legacy_ev).expect("reserialize");
    assert!(!reser.contains("model_id"));

    let h_without = hasher
        .compute_event_hash(&legacy_ev)
        .expect("hash without model");
    let mut with_model = legacy_ev.clone();
    with_model.model_id = Some("gemini-pro".to_owned());
    let h_with = hasher
        .compute_event_hash(&with_model)
        .expect("hash with model");
    assert_ne!(
        h_without, h_with,
        "model_id must be cryptographically bound into BLAKE3 event hash"
    );

    // End-to-end projection & tamper detection
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();
    assert_eq!(
        run_cli_capture(&["arlog", "init", "--no-mcp-json"], root).0,
        EXIT_OK
    );

    let (code, _, _) = mcp_roundtrip(
        root,
        McpServerConfig {
            tz_override: None,
            default_actor: Some("antigravity".to_owned()),
            default_model_id: Some("gemini-4-neon".to_owned()),
            read_only: false,
            role: None,
        },
        &[
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"arlog_append_event","arguments":{"type":"rationale","payload":{"decision":"Provenance","reason":"Check rendering"}}}}),
        ],
    );
    assert_eq!(code, EXIT_OK);

    // Verify model_id renders in handoff, tail, and report
    let (code, handoff, _) = run_cli_capture(&["arlog", "status", "--handoff"], root);
    assert_eq!(code, EXIT_OK);
    assert!(handoff.contains("model_id: \"gemini-4-neon\""));

    let (code, tail_out, _) = run_cli_capture(&["arlog", "tail"], root);
    assert_eq!(code, EXIT_OK);
    assert!(tail_out.contains("model=gemini-4-neon"));

    let (code, report_out, _) = run_cli_capture(&["arlog", "report", "--stdout"], root);
    assert_eq!(code, EXIT_OK);
    assert!(report_out.contains("**Model:** `gemini-4-neon`"));

    assert_eq!(run_cli_capture(&["arlog", "verify"], root).0, EXIT_OK);

    // Tamper `model_id` in events.jsonl -> arlog verify MUST fail with EXIT_INTEGRITY (3)
    let store = FileStore::new(root, Blake3Hasher, SystemClock::new());
    let (sid, _) = store.active_session_and_branch().expect("sid");
    let seg_path = root
        .join(".arlog/sessions")
        .join(&sid)
        .join("branches/main/events.jsonl");
    let orig = fs::read_to_string(&seg_path).expect("read seg");
    let tampered = orig.replace("gemini-4-neon", "forged-model");
    assert_ne!(orig, tampered);
    fs::write(&seg_path, tampered).expect("write tampered");

    let (code, _, err) = run_cli_capture(&["arlog", "verify"], root);
    assert_eq!(code, EXIT_INTEGRITY);
    assert!(err.contains("hash chain mismatch"));
}

#[test]
fn o8_skill_print_install_presets_overwrite_and_symlink_safety() {
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();

    // `skill print` works outside any .arlog workspace and matches embedded constant
    let (code, printed, err) = run_cli_capture(&["arlog", "skill", "print"], root);
    assert_eq!(code, EXIT_OK, "stderr: {err}");
    assert_eq!(printed, EMBEDDED_ARLOG_OPS_SKILL);
    assert!(printed.len() <= MAX_EMBEDDED_SKILL_BYTES);

    // Rejects --workspace / --branch / --tz on skill print
    assert_eq!(
        run_cli_capture(
            &[
                "arlog",
                "--workspace",
                root.to_str().unwrap(),
                "skill",
                "print"
            ],
            root
        )
        .0,
        EXIT_USAGE
    );
    assert_eq!(
        run_cli_capture(&["arlog", "--branch", "main", "skill", "print"], root).0,
        EXIT_USAGE
    );
    assert_eq!(
        run_cli_capture(&["arlog", "--tz", "UTC", "skill", "print"], root).0,
        EXIT_USAGE
    );

    // Install to explicit --dir
    let target_base = root.join("custom-skills");
    let (code, out, err) = run_cli_capture(
        &[
            "arlog",
            "skill",
            "install",
            "--dir",
            target_base.to_str().unwrap(),
        ],
        root,
    );
    assert_eq!(code, EXIT_OK, "stderr: {err}");
    let installed_file = target_base.join("arlog-ops/SKILL.md");
    assert!(installed_file.is_file());
    assert!(out.contains("Installed arlog-ops skill"));
    assert_eq!(
        fs::read_to_string(&installed_file).expect("read"),
        EMBEDDED_ARLOG_OPS_SKILL
    );

    // Customize file, then repeat without --force -> fail closed (EXIT_ERROR = 1)
    fs::write(&installed_file, "CUSTOM LOCAL EDIT").expect("customize");
    let (code, _, err) = run_cli_capture(
        &[
            "arlog",
            "skill",
            "install",
            "--dir",
            target_base.to_str().unwrap(),
        ],
        root,
    );
    assert_eq!(code, EXIT_ERROR);
    assert!(err.contains("--force"));
    assert_eq!(
        fs::read_to_string(&installed_file).expect("unchanged"),
        "CUSTOM LOCAL EDIT"
    );

    // Repeat WITH --force -> overwrites cleanly
    let (code, _, err) = run_cli_capture(
        &[
            "arlog",
            "skill",
            "install",
            "--dir",
            target_base.to_str().unwrap(),
            "--force",
        ],
        root,
    );
    assert_eq!(code, EXIT_OK, "stderr: {err}");
    assert_eq!(
        fs::read_to_string(&installed_file).expect("overwritten"),
        EMBEDDED_ARLOG_OPS_SKILL
    );

    // --project preset installs into <workspace>/.agents/skills/arlog-ops/SKILL.md
    let proj_dir = root.join("my-proj");
    fs::create_dir_all(&proj_dir).expect("mkdir proj");
    let (code, _, err) = run_cli_capture(
        &[
            "arlog",
            "--workspace",
            proj_dir.to_str().unwrap(),
            "skill",
            "install",
            "--project",
        ],
        root,
    );
    assert_eq!(code, EXIT_OK, "stderr: {err}");
    assert!(proj_dir.join(".agents/skills/arlog-ops/SKILL.md").is_file());

    // Home-based presets (--claude, --codex, --gemini) via isolated HOME subprocess
    let fake_home = root.join("fake-home");
    fs::create_dir_all(&fake_home).expect("mkdir home");
    let bin = env!("CARGO_BIN_EXE_arlog");
    for (flag, rel_path) in [
        ("--claude", ".claude/skills/arlog-ops/SKILL.md"),
        ("--codex", ".codex/skills/arlog-ops/SKILL.md"),
        ("--gemini", ".gemini/config/skills/arlog-ops/SKILL.md"),
    ] {
        let out = Command::new(bin)
            .current_dir(root)
            .env("HOME", &fake_home)
            .args(["skill", "install", flag])
            .output()
            .expect("run skill install preset");
        assert!(
            out.status.success(),
            "preset {flag} stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(fake_home.join(rel_path).is_file());
    }

    // Unix symlink safety: reject symlinked SKILL.md AND symlinked arlog-ops dir even with --force
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let victim = root.join("victim.txt");
        fs::write(&victim, "DO NOT TOUCH").expect("write victim");

        // Case 1: SKILL.md is a symlink
        let sym_file_base = root.join("sym-file-base");
        fs::create_dir_all(sym_file_base.join("arlog-ops")).expect("mkdir");
        symlink(&victim, sym_file_base.join("arlog-ops/SKILL.md")).expect("symlink file");

        let (code, _, err) = run_cli_capture(
            &[
                "arlog",
                "skill",
                "install",
                "--dir",
                sym_file_base.to_str().unwrap(),
                "--force",
            ],
            root,
        );
        assert_eq!(code, EXIT_USAGE);
        assert!(err.contains("symlink"));
        assert_eq!(
            fs::read_to_string(&victim).expect("victim intact"),
            "DO NOT TOUCH"
        );

        // Case 2: arlog-ops directory is a symlink
        let victim_dir = root.join("victim-dir");
        fs::create_dir_all(&victim_dir).expect("mkdir victim dir");
        let sym_dir_base = root.join("sym-dir-base");
        fs::create_dir_all(&sym_dir_base).expect("mkdir");
        symlink(&victim_dir, sym_dir_base.join("arlog-ops")).expect("symlink dir");

        let (code, _, err) = run_cli_capture(
            &[
                "arlog",
                "skill",
                "install",
                "--dir",
                sym_dir_base.to_str().unwrap(),
                "--force",
            ],
            root,
        );
        assert_eq!(code, EXIT_USAGE);
        assert!(err.contains("symlink"));
        assert!(!victim_dir.join("SKILL.md").exists());
    }
}

#[test]
fn o9_mcp_initialize_instructions_and_stdio_purity() {
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();
    assert_eq!(
        run_cli_capture(&["arlog", "init", "--no-mcp-json"], root).0,
        EXIT_OK
    );

    let (code, resps, err) = mcp_roundtrip(
        root,
        McpServerConfig::default(),
        &[
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}),
        ],
    );
    assert_eq!(code, EXIT_OK, "stderr: {err}");
    assert_eq!(resps.len(), 2);

    let instructions = resps[0]["result"]["instructions"]
        .as_str()
        .expect("initialize result.instructions");
    assert!(!instructions.is_empty());
    assert!(instructions.len() <= MAX_MCP_INSTRUCTIONS_BYTES);
    for required_token in [
        "arlog_get_state",
        "arlog_verify_chain",
        "Tier-1",
        "Tier-2",
        "COMPLETED",
        "proof_set",
        "STALE_PROOF",
        "halted",
        "arlog skill print",
    ] {
        assert!(
            instructions.contains(required_token),
            "missing required onboarding token `{required_token}` in MCP instructions"
        );
    }

    // tools/list advertises optional model_id on mutating tools
    let tools = resps[1]["result"]["tools"].as_array().expect("tools array");
    for tool_name in [
        "arlog_append_event",
        "arlog_request_human",
        "arlog_record_decision",
    ] {
        let def = tools
            .iter()
            .find(|t| t["name"] == tool_name)
            .expect("tool def");
        assert!(
            def["inputSchema"]["properties"].get("model_id").is_some(),
            "{tool_name} schema must expose optional model_id"
        );
    }

    // Double-check Event::validate_envelope rejects verifier impersonation in model_id
    let bad_ev = Event {
        schema_version: SCHEMA_VERSION_V1,
        id: "01ARZ3NDEKTSV4RRFFQ69G5FAV".to_owned(),
        seq: 1,
        ts: "2026-12-07T00:00:00Z".to_owned(),
        session: "2026-12-07-001".to_owned(),
        branch: DEFAULT_BRANCH.to_owned(),
        actor: "agent".to_owned(),
        model_id: Some("arlog-verifier".to_owned()),
        role: None,
        prev_hash: GENESIS_HASH.to_owned(),
        hash: String::new(),
        detail: EventDetail::Rationale {
            task: None,
            decision: "d".to_owned(),
            reason: "r".to_owned(),
        },
    };
    assert!(bad_ev.validate_envelope().is_err());
}

#[test]
fn rt_carry_open_near_64k_tier2_decision_clamps_rationale_within_event_limit() {
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();
    assert_eq!(
        run_cli_capture(&["arlog", "init", "--no-mcp-json"], root).0,
        EXIT_OK
    );

    // Record a large valid Tier-2 decision near MAX_EVENT_BYTES (65,536 B)
    let large_decision = "D".repeat(32_000);
    let large_rationale = "R\"".repeat(10_000); // heavy JSON quote escaping (~30 KiB JSON)
    let (code, _, err) = run_cli_capture(
        &[
            "arlog",
            "decide",
            "--decision",
            &large_decision,
            "--rationale",
            &large_rationale,
        ],
        root,
    );
    assert_eq!(code, EXIT_OK, "decide stderr: {err}");

    // Rollover with --carry-open must clamp rationale cleanly without overflowing 65,536 B
    let (code, out, err) = run_cli_capture(&["arlog", "session", "new", "--carry-open"], root);
    assert_eq!(code, EXIT_OK, "rollover stderr: {err}");
    assert!(out.contains("decisions=1"));
    assert_eq!(run_cli_capture(&["arlog", "verify"], root).0, EXIT_OK);
}

#[test]
fn rt_rollover_rejects_whitespace_and_verifier_impersonation_actor() {
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();
    assert_eq!(
        run_cli_capture(&["arlog", "init", "--no-mcp-json"], root).0,
        EXIT_OK
    );

    let (code, _, _) = run_cli_capture(&["arlog", "session", "new", "--actor", "   "], root);
    assert_eq!(code, EXIT_USAGE);

    let (code, _, _) = run_cli_capture(
        &["arlog", "session", "new", "--actor", " arlog-verifier "],
        root,
    );
    assert_eq!(code, EXIT_ERROR);
}

#[cfg(unix)]
#[test]
fn rt_mcp_rejects_non_utf8_env_actor_and_model_id_with_pure_stdout() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();
    assert_eq!(
        run_cli_capture(&["arlog", "init", "--no-mcp-json"], root).0,
        EXIT_OK
    );

    let bin = env!("CARGO_BIN_EXE_arlog");
    let bad_os = OsStr::from_bytes(&[0xff, 0xfe]);

    for env_key in ["ARLOG_ACTOR", "ARLOG_MODEL_ID"] {
        let out = Command::new(bin)
            .current_dir(root)
            .env(env_key, bad_os)
            .arg("mcp")
            .output()
            .expect("spawn arlog mcp");
        assert_eq!(out.status.code(), Some(i32::from(EXIT_USAGE)));
        assert!(out.stdout.is_empty(), "MCP stdout must be 0 bytes on error");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains(env_key), "stderr: {stderr}");
    }
}
