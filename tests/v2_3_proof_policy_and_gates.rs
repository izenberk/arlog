#![forbid(unsafe_code)]

use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use arlog::adapters::outbound::{
    Blake3Hasher, FileStore, OsProofVerifier, RegexRedactor, SystemClock,
};
use arlog::core::domain::{
    AllowlistRule, AuthorityTier, CompletionEvidence, Config, EnvFingerprint, EventDetail,
    InitPreset, ProofSuiteStep, TaskStatus, build_preset_config,
    command_matches_denied_arg_pattern, is_suspicious_test_modification,
    output_indicates_zero_tests,
};
use arlog::core::ports::{CommandPort, EnvironmentProvider, LedgerStore, ProofRunner};
use arlog::core::services::{
    AuditContext, AuditDigestRequest, CommandPorts, CommandService, CommandServiceConfig,
    build_audit_digest,
};
use arlog::error::ArlogError;
use serde_json::{Value, json};
use tempfile::TempDir;

fn arlog_bin() -> &'static str {
    env!("CARGO_BIN_EXE_arlog")
}

fn new_policy_dir() -> TempDir {
    let dir = TempDir::new().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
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
        .expect("run arlog")
}

fn run_mcp_frames(ws: &Path, policy_dir: &Path, frames: &[Value]) -> Vec<Value> {
    let mut child = Command::new(arlog_bin())
        .env("ARLOG_POLICY_DIR", policy_dir)
        .args(["--workspace", &ws.to_string_lossy(), "mcp"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn arlog mcp");

    {
        let stdin = child.stdin.as_mut().expect("mcp stdin");
        for frame in frames {
            writeln!(stdin, "{frame}").expect("write mcp frame");
        }
    }

    let out = child.wait_with_output().expect("wait arlog mcp");
    assert!(
        out.status.success(),
        "arlog mcp failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout)
        .expect("utf8 stdout")
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("parse json frame"))
        .collect()
}

fn mcp_init_frame(id: i64) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "clientInfo": { "name": "test-client" }
        }
    })
}

fn mcp_tool_frame(id: i64, name: &str, arguments: Value) -> Value {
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

fn parse_tool_payload(resp: &Value) -> (bool, Value) {
    let result = &resp["result"];
    let is_err = result["isError"].as_bool().unwrap_or(false);
    let text = result["content"][0]["text"]
        .as_str()
        .expect("tool content text");
    (is_err, serde_json::from_str(text).expect("parse json"))
}

/// O1: `suite_only: true` blocks ad-hoc `arlog_run_proof` while allowing `arlog_run_proof_suite`.
#[test]
fn o1_suite_only_mode_blocks_adhoc_and_allows_declared_suite() {
    let ws = TempDir::new().unwrap();
    let policy_dir = new_policy_dir();
    assert!(
        run_arlog(ws.path(), policy_dir.path(), &["init", "--no-mcp-json"])
            .status
            .success()
    );

    let cfg_path = ws.path().join(".arlog").join("config.json");
    let mut cfg: Config = serde_json::from_slice(&fs::read(&cfg_path).unwrap()).unwrap();
    cfg.allowlist.push(AllowlistRule {
        program: "true".to_owned(),
        allowed_arg_prefixes: vec![],
        timeout_secs: Some(5),
    });
    cfg.proof_suites.insert(
        "default".to_owned(),
        vec![ProofSuiteStep {
            program: "true".to_owned(),
            args: vec![],
            timeout_secs: Some(5),
        }],
    );
    cfg.suite_only = true;
    fs::write(&cfg_path, serde_json::to_vec_pretty(&cfg).unwrap()).unwrap();
    assert!(
        run_arlog(ws.path(), policy_dir.path(), &["policy", "seal"])
            .status
            .success()
    );

    let resps = run_mcp_frames(
        ws.path(),
        policy_dir.path(),
        &[
            mcp_init_frame(1),
            mcp_tool_frame(
                2,
                "arlog_run_proof",
                json!({ "task": "t1", "program": "true", "args": [] }),
            ),
            mcp_tool_frame(
                3,
                "arlog_run_proof_suite",
                json!({ "task": "t1", "suite": "default" }),
            ),
        ],
    );
    let (adhoc_err, adhoc_json) = parse_tool_payload(&resps[1]);
    assert!(adhoc_err, "ad-hoc proof must be denied under suite_only");
    assert_eq!(adhoc_json["code"], "ALLOWLIST_DENIED");

    let (suite_err, suite_json) = parse_tool_payload(&resps[2]);
    assert!(!suite_err, "declared suite must succeed under suite_only");
    assert_eq!(suite_json["passed"], true);
}

/// O2: Preset denied argument patterns block vacuous zero-test flags without breaking valid args.
#[test]
fn o2_denied_arg_patterns_and_presets() {
    let rust_cfg = build_preset_config(InitPreset::Rust);
    rust_cfg.validate().unwrap();
    assert!(
        command_matches_denied_arg_pattern(&["test", "--no-run"], &rust_cfg.denied_arg_patterns)
            .is_some()
    );
    assert!(
        command_matches_denied_arg_pattern(
            &["test", "--", "--list"],
            &rust_cfg.denied_arg_patterns
        )
        .is_some()
    );
    assert!(
        command_matches_denied_arg_pattern(
            &["test", "--all-targets"],
            &rust_cfg.denied_arg_patterns
        )
        .is_none()
    );

    let go_cfg = build_preset_config(InitPreset::Go);
    go_cfg.validate().unwrap();
    assert!(
        command_matches_denied_arg_pattern(&["test", "-run", "^$"], &go_cfg.denied_arg_patterns)
            .is_some()
    );
    assert!(
        command_matches_denied_arg_pattern(&["test", "-run=^$"], &go_cfg.denied_arg_patterns)
            .is_some()
    );
    assert!(
        command_matches_denied_arg_pattern(&["test", "--run=^$"], &go_cfg.denied_arg_patterns)
            .is_some()
    );
    assert!(
        command_matches_denied_arg_pattern(&["test", "--run", "^$"], &go_cfg.denied_arg_patterns)
            .is_some()
    );
    assert!(
        command_matches_denied_arg_pattern(
            &["test", "-run", "TestImportant"],
            &go_cfg.denied_arg_patterns
        )
        .is_none()
    );

    let py_cfg = build_preset_config(InitPreset::Python);
    py_cfg.validate().unwrap();
    assert!(
        command_matches_denied_arg_pattern(&["-q", "--collect-only"], &py_cfg.denied_arg_patterns)
            .is_some()
    );

    let node_cfg = build_preset_config(InitPreset::Node);
    node_cfg.validate().unwrap();
    assert!(
        command_matches_denied_arg_pattern(
            &["vitest", "--passWithNoTests"],
            &node_cfg.denied_arg_patterns
        )
        .is_some()
    );

    // Runtime verifier rejects denied pattern before spawning
    let ws = TempDir::new().unwrap();
    let redactor = RegexRedactor::new(&[]).unwrap();
    let verifier = OsProofVerifier::new(
        ws.path(),
        vec![AllowlistRule {
            program: "echo".to_owned(),
            allowed_arg_prefixes: vec![],
            timeout_secs: Some(5),
        }],
        &redactor,
    )
    .unwrap()
    .with_denied_arg_patterns(vec!["--no-run".to_owned()])
    .unwrap();
    let err = verifier
        .execute_proof("echo", &["--no-run"], 5, 4096)
        .expect_err("denied flag must fail");
    assert!(matches!(err, ArlogError::AllowlistDenied { .. }));

    // Config validation rejects > 64 denied patterns
    let bad_cfg = Config {
        denied_arg_patterns: (0..65).map(|i| format!("--flag-{i}")).collect(),
        ..Config::default()
    };
    assert!(matches!(
        bad_cfg.validate(),
        Err(ArlogError::InvalidInput {
            field: "denied_arg_patterns",
            ..
        })
    ));
}

/// O3: Zero-test output and test-suite/manifest modification heuristic audit flags.
#[test]
fn o3_zero_tests_and_test_suite_modified_audit_flags() {
    assert!(!output_indicates_zero_tests(""));
    assert!(output_indicates_zero_tests(
        "running 0 tests\n\ntest result: ok. 0 passed; 0 failed;"
    ));
    assert!(!output_indicates_zero_tests(
        "running 0 tests\nrunning 5 tests\ntest result: ok. 5 passed; 0 failed;"
    ));
    assert!(output_indicates_zero_tests(
        "collected 0 items\nno tests ran in 0.01s"
    ));
    assert!(output_indicates_zero_tests(
        "ok  example.com/pkg  0.001s [no tests to run]"
    ));

    assert!(is_suspicious_test_modification("package.json", 0));
    assert!(is_suspicious_test_modification("tests/auth.rs", 3));
    assert!(!is_suspicious_test_modification("tests/auth.rs", 0));
    assert!(!is_suspicious_test_modification("src/lib.rs", 10));

    // End-to-end audit digest check via real proof + file_diff
    let ws = TempDir::new().unwrap();
    let policy_dir = new_policy_dir();
    assert!(
        run_arlog(ws.path(), policy_dir.path(), &["init", "--no-mcp-json"])
            .status
            .success()
    );
    assert!(
        run_arlog(
            ws.path(),
            policy_dir.path(),
            &["allowlist", "add", "echo", "--prefix", "running"]
        )
        .status
        .success()
    );

    let resps = run_mcp_frames(
        ws.path(),
        policy_dir.path(),
        &[
            mcp_init_frame(1),
            mcp_tool_frame(
                2,
                "arlog_run_proof",
                json!({
                    "task": "t-vacuous",
                    "program": "echo",
                    "args": ["running", "0", "tests"]
                }),
            ),
            mcp_tool_frame(
                3,
                "arlog_append_event",
                json!({
                    "type": "file_diff",
                    "payload": {
                        "task": "t-vacuous",
                        "path": "tests/critical_test.rs",
                        "added": 0,
                        "removed": 12,
                        "summary": "removed failing tests"
                    }
                }),
            ),
            mcp_tool_frame(4, "arlog_get_audit_digest", json!({ "task": "t-vacuous" })),
        ],
    );

    let (proof_err, proof_json) = parse_tool_payload(&resps[1]);
    assert!(!proof_err, "proof failed unexpectedly: {proof_json}");
    let (audit_err, audit_json) = parse_tool_payload(&resps[3]);
    assert!(!audit_err);
    let flags = audit_json["risk_flags"].as_array().unwrap();
    assert!(
        flags
            .iter()
            .any(|f| f["code"] == "ZERO_TESTS_DETECTED" && f["severity"] == "MEDIUM"),
        "expected ZERO_TESTS_DETECTED, got: {flags:?}"
    );
    assert!(
        flags
            .iter()
            .any(|f| f["code"] == "TEST_SUITE_MODIFIED" && f["severity"] == "MEDIUM"),
        "expected TEST_SUITE_MODIFIED, got: {flags:?}"
    );
}

/// O4: Blocking human gate freezes COMPLETED across the entire branch and forbids Tier-1 cancel
/// of the gated task; cancelling a non-gated task with unresolved RED emits `ABANDONED_FAILED_TASK`.
#[test]
fn o4_branch_blocking_gate_freeze_and_abandoned_failed_task_flag() {
    let ws = TempDir::new().unwrap();
    let policy_dir = new_policy_dir();
    assert!(
        run_arlog(ws.path(), policy_dir.path(), &["init", "--no-mcp-json"])
            .status
            .success()
    );
    assert!(
        run_arlog(
            ws.path(),
            policy_dir.path(),
            &["allowlist", "add", "true", "--allow-any-args"]
        )
        .status
        .success()
    );
    assert!(
        run_arlog(
            ws.path(),
            policy_dir.path(),
            &["allowlist", "add", "false", "--allow-any-args"]
        )
        .status
        .success()
    );

    let resps = run_mcp_frames(
        ws.path(),
        policy_dir.path(),
        &[
            mcp_init_frame(1),
            // Create blocking gate on task-a
            mcp_tool_frame(
                2,
                "arlog_request_human",
                json!({
                    "request_id": "req-1",
                    "task": "task-a",
                    "intent": "AUTHORIZE",
                    "question": "approve schema change?",
                    "blocking": true
                }),
            ),
            // Tier-1 cannot cancel gated task-a
            mcp_tool_frame(
                3,
                "arlog_append_event",
                json!({
                    "type": "state_update",
                    "payload": { "task": "task-a", "status": "CANCELLED", "note": "skipping gate" }
                }),
            ),
            // Agent spins up task-b, gets GREEN proof, and tries to mark task-b COMPLETED
            mcp_tool_frame(
                4,
                "arlog_run_proof",
                json!({ "task": "task-b", "program": "true", "args": [] }),
            ),
            mcp_tool_frame(
                5,
                "arlog_append_event",
                json!({
                    "type": "state_update",
                    "payload": {
                        "task": "task-b",
                        "status": "COMPLETED",
                        "evidence": { "kind": "proof", "seq": 2 }
                    }
                }),
            ),
            // Non-gated task-c fails proof (RED), then agent cancels task-c
            mcp_tool_frame(
                6,
                "arlog_run_proof",
                json!({ "task": "task-c", "program": "false", "args": [] }),
            ),
            mcp_tool_frame(
                7,
                "arlog_append_event",
                json!({
                    "type": "state_update",
                    "payload": {
                        "task": "task-c",
                        "status": "CANCELLED",
                        "note": "pivoting to another design"
                    }
                }),
            ),
            mcp_tool_frame(8, "arlog_get_audit_digest", json!({})),
        ],
    );

    let (req_err, req_json) = parse_tool_payload(&resps[1]);
    assert!(!req_err, "request_human failed: {req_json}");
    let (cancel_a_err, cancel_a_json) = parse_tool_payload(&resps[2]);
    assert!(cancel_a_err);
    assert_eq!(cancel_a_json["code"], "TASK_BLOCKED_BY_HUMAN_GATE");

    let (complete_b_err, complete_b_json) = parse_tool_payload(&resps[4]);
    assert!(
        complete_b_err,
        "task-b COMPLETED must be frozen while task-a has open blocking gate"
    );
    assert_eq!(complete_b_json["code"], "TASK_BLOCKED_BY_HUMAN_GATE");

    let (cancel_c_err, _) = parse_tool_payload(&resps[6]);
    assert!(
        !cancel_c_err,
        "non-gated task-c cancel should succeed for legitimate pivot"
    );

    let (audit_err, audit_json) = parse_tool_payload(&resps[7]);
    assert!(!audit_err);
    let flags = audit_json["risk_flags"].as_array().unwrap();
    assert!(
        flags.iter().any(|f| {
            f["code"] == "ABANDONED_FAILED_TASK"
                && f["severity"] == "MEDIUM"
                && f["task"] == "task-c"
        }),
        "expected ABANDONED_FAILED_TASK for task-c, got: {flags:?}"
    );
}

struct ShiftingEnvProvider {
    fresh_calls: AtomicUsize,
}

impl EnvironmentProvider for ShiftingEnvProvider {
    fn capture_environment(&self) -> Option<EnvFingerprint> {
        Some(EnvFingerprint {
            os: "linux".to_owned(),
            arch: "x86_64".to_owned(),
            toolchain: Some("rustc 1.0.0-cached".to_owned()),
        })
    }

    fn capture_environment_fresh(&self) -> Option<EnvFingerprint> {
        let n = self.fresh_calls.fetch_add(1, Ordering::SeqCst);
        Some(EnvFingerprint {
            os: "linux".to_owned(),
            arch: "x86_64".to_owned(),
            toolchain: Some(format!("rustc 1.0.{n}-fresh")),
        })
    }
}

/// O5: Proof runs and `require_local_env_proof` completion checks invoke `capture_environment_fresh`
/// so mid-session toolchain drift is detected immediately.
#[test]
fn o5_fresh_env_fingerprint_detects_mid_session_toolchain_change() {
    let dir = TempDir::new().unwrap();
    let hasher = Arc::new(Blake3Hasher);
    let clock = Arc::new(SystemClock::new());
    let store = Arc::new(FileStore::new(
        dir.path(),
        Arc::clone(&hasher),
        Arc::clone(&clock),
    ));
    store.init_with_config(&Config::default()).unwrap();
    let redactor = Arc::new(RegexRedactor::new(&[]).unwrap());
    let verifier = Arc::new(
        OsProofVerifier::new(
            dir.path(),
            vec![AllowlistRule {
                program: "true".to_owned(),
                allowed_arg_prefixes: vec![],
                timeout_secs: Some(5),
            }],
            Arc::clone(&redactor),
        )
        .unwrap(),
    );
    let env_provider = Arc::new(ShiftingEnvProvider {
        fresh_calls: AtomicUsize::new(0),
    });

    let cmd = CommandService::with_ports(
        Arc::clone(&store),
        Arc::clone(&clock),
        redactor,
        Arc::clone(&hasher),
        verifier,
        CommandPorts {
            workspace_state: Arc::new(arlog::core::ports::NoopWorkspaceStateProvider),
            signer: Arc::new(arlog::adapters::outbound::OptionalEventSigner::Disabled),
            env_provider: Arc::clone(&env_provider),
            sig_verifier: arlog::adapters::outbound::Ed25519SignatureVerifier,
        },
        CommandServiceConfig {
            require_local_env_proof: true,
            ..CommandServiceConfig::default()
        },
    );

    // Proof captures fresh #0 (`rustc 1.0.0-fresh`)
    let proof_ev = cmd.run_proof("main", "t1", "true", &[]).unwrap();
    assert_eq!(env_provider.fresh_calls.load(Ordering::SeqCst), 1);

    // Completion with `require_local_env_proof: true` probes fresh #1 (`rustc 1.0.1-fresh`) ->
    // detects mismatch against proof #0 and rejects!
    let res = cmd.append_event(
        "main",
        "agent",
        AuthorityTier::AgentRecorded,
        EventDetail::StateUpdate {
            task: "t1".to_owned(),
            status: TaskStatus::Completed,
            evidence: Some(CompletionEvidence::Proof { seq: proof_ev.seq }),
            artifacts: vec![],
            note: None,
            spec_path: None,
            context_files: vec![],
            depends_on: vec![],
            claim: None,
        },
    );
    assert!(
        matches!(res, Err(ArlogError::StaleProof { .. })),
        "expected fresh env mismatch StaleProof rejection, got: {res:?}"
    );
    assert_eq!(env_provider.fresh_calls.load(Ordering::SeqCst), 2);

    // Also verify build_audit_digest compiles and stays clean on empty/baseline state
    let state = store.load_state("main").unwrap();
    let events = store.read_all("main").unwrap();
    let _ = build_audit_digest(
        &state,
        &events,
        hasher.as_ref(),
        &AuditContext::minimal(),
        &AuditDigestRequest::default(),
    )
    .unwrap();
}
