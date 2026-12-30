#![forbid(unsafe_code)]

use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use arlog::adapters::inbound::cli::workspace::WorkspaceRuntime;
use arlog::adapters::outbound::Blake3Hasher;
use arlog::adapters::outbound::crypto::Ed25519SignatureVerifier;
use arlog::core::domain::{
    AllowlistRule, CompletionEvidence, Config, Event, EventDetail, GENESIS_HASH, GitStateBinding,
    InitPreset, MAX_EMBEDDED_CLI_REF_BYTES, MAX_EMBEDDED_CORE_SKILL_BYTES,
    MAX_MCP_INSTRUCTIONS_BYTES, MachineRecord, MachineRegistry, ProofStage, ProofSuiteStep,
    RequiredCompletionSuite, SCHEMA_VERSION_V1, SessionState, TaskRecord, TaskStatus,
    UntrackedPolicy, VERIFIER_ACTOR, build_preset_config, canonical_proof_cmd_bytes,
};
use arlog::core::ports::{Hasher, QueryPort};
use arlog::core::services::{AuditContext, AuditDigestRequest, RiskFlagCode, build_audit_digest};
use serde_json::{Value, json};
use tempfile::TempDir;

fn arlog_bin() -> &'static str {
    env!("CARGO_BIN_EXE_arlog")
}

fn current_exe_str() -> String {
    std::env::current_exe()
        .expect("current test executable path")
        .to_string_lossy()
        .into_owned()
}

fn write_config(ws: &Path, cfg: &Config) {
    let bytes = serde_json::to_vec_pretty(cfg).expect("serialize config");
    fs::write(ws.join(".arlog").join("config.json"), &bytes).expect("write config.json");
    let _ = arlog::adapters::outbound::policy_seal::try_auto_seal_workspace_policy(ws, &bytes);
}

fn init_workspace(ws: &Path) {
    let out = Command::new(arlog_bin())
        .args([
            "--workspace",
            &ws.to_string_lossy(),
            "init",
            "--no-mcp-json",
        ])
        .output()
        .expect("run arlog init");
    assert!(
        out.status.success(),
        "arlog init failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn run_mcp_session(ws: &Path, requests: &[Value]) -> Vec<Value> {
    let mut child = Command::new(arlog_bin())
        .args(["--workspace", &ws.to_string_lossy(), "mcp"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn arlog mcp");
    {
        let stdin = child.stdin.as_mut().expect("mcp stdin");
        for req in requests {
            let line = serde_json::to_string(req).expect("serialize mcp request");
            writeln!(stdin, "{line}").expect("write mcp line");
        }
    }
    let output = child.wait_with_output().expect("wait mcp");
    assert!(
        output.status.success(),
        "arlog mcp failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|line| serde_json::from_str::<Value>(line).expect("parse mcp json-rpc frame"))
        .collect()
}

fn mcp_tool_text(resp: &Value) -> &str {
    resp["result"]["content"][0]["text"]
        .as_str()
        .expect("tool content text")
}

fn mcp_tool_json(resp: &Value) -> Value {
    serde_json::from_str::<Value>(mcp_tool_text(resp)).expect("tool JSON payload")
}

fn step(exe: &str, helper: &str) -> ProofSuiteStep {
    ProofSuiteStep {
        program: exe.to_owned(),
        args: vec![
            "--exact".to_owned(),
            helper.to_owned(),
            "--nocapture".to_owned(),
            "--ignored".to_owned(),
        ],
        timeout_secs: Some(30),
    }
}

#[test]
#[ignore]
fn helper_suite_step_a_green() {
    println!("step A ok");
}

#[test]
#[ignore]
fn helper_suite_step_b_green() {
    println!("step B ok");
}

#[test]
#[ignore]
fn helper_suite_step_c_green() {
    println!("step C ok");
}

#[test]
#[ignore]
fn helper_suite_step_light_green() {
    println!("light check ok");
}

#[test]
#[ignore]
fn helper_suite_step_fail_red() {
    println!("step fail red");
    std::process::exit(1);
}

fn three_step_config(exe: &str) -> Config {
    let mut cfg = Config {
        allowlist: vec![AllowlistRule {
            program: exe.to_owned(),
            allowed_arg_prefixes: vec![
                "--exact helper_suite_step_a_green".to_owned(),
                "--exact helper_suite_step_b_green".to_owned(),
                "--exact helper_suite_step_c_green".to_owned(),
                "--exact helper_suite_step_light_green".to_owned(),
                "--exact helper_suite_step_fail_red".to_owned(),
            ],
            timeout_secs: Some(30),
        }],
        ..Config::default()
    };
    cfg.proof_suites.insert(
        "ci".to_owned(),
        vec![
            step(exe, "helper_suite_step_a_green"),
            step(exe, "helper_suite_step_b_green"),
            step(exe, "helper_suite_step_c_green"),
        ],
    );
    cfg.proof_suites.insert(
        "partial_fail".to_owned(),
        vec![
            step(exe, "helper_suite_step_a_green"),
            step(exe, "helper_suite_step_fail_red"),
            step(exe, "helper_suite_step_c_green"),
        ],
    );
    cfg.required_completion_suite = Some("ci".to_owned());
    cfg
}

#[test]
fn oracle_1_config_fail_fast_validation_and_presets() {
    let tmp = TempDir::new().expect("tempdir");
    let ws = tmp.path();
    init_workspace(ws);

    // 1) Unknown required_completion_suite fails Config::validate() and CLI exits 2
    let ghost = Config {
        required_completion_suite: Some("ghost".to_owned()),
        ..Config::default()
    };
    assert!(ghost.validate().is_err());
    write_config(ws, &ghost);
    let out = Command::new(arlog_bin())
        .args(["--workspace", &ws.to_string_lossy(), "status"])
        .output()
        .expect("run status on ghost suite");
    assert_eq!(out.status.code(), Some(2));

    // 2) Suite containing a step NOT permitted by allowlist fails Config::validate()
    let mut unallowed = Config::default();
    unallowed.proof_suites.insert(
        "ci".to_owned(),
        vec![ProofSuiteStep {
            program: "cargo".to_owned(),
            args: vec!["audit".to_owned()],
            timeout_secs: Some(60),
        }],
    );
    unallowed.required_completion_suite = Some("ci".to_owned());
    assert!(unallowed.validate().is_err());

    // 3) All 4 presets set required_completion_suite = Some("default") and validate
    for preset in [
        InitPreset::Rust,
        InitPreset::Node,
        InitPreset::Go,
        InitPreset::Python,
    ] {
        let cfg = build_preset_config(preset);
        cfg.validate().expect("preset config valid");
        assert_eq!(cfg.required_completion_suite.as_deref(), Some("default"));
    }
}

#[test]
fn oracle_2_and_3_cherry_pick_partial_rejection_and_full_order_independent_coverage() {
    let tmp = TempDir::new().expect("tempdir");
    let ws = tmp.path();
    init_workspace(ws);
    let exe = current_exe_str();
    write_config(ws, &three_step_config(&exe));

    // A) Cherry-pick single light command -> REQUIRED_SUITE_INCOMPLETE listing all 3 missing steps
    let resp = run_mcp_session(
        ws,
        &[
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"arlog_run_proof","arguments":{"task":"t-cherry","program":exe,"args":["--exact","helper_suite_step_light_green","--nocapture","--ignored"]}}}),
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"arlog_append_event","arguments":{"type":"state_update","payload":{"task":"t-cherry","status":"COMPLETED","evidence":{"kind":"proof","seq":1}}}}}),
        ],
    );
    assert_eq!(resp[2]["result"]["isError"], true);
    let err = mcp_tool_json(&resp[2]);
    assert_eq!(err["code"], "REQUIRED_SUITE_INCOMPLETE");
    assert_eq!(err["required_suite"], "ci");
    assert_eq!(err["missing_steps"].as_array().unwrap().len(), 3);
    assert!(
        err["remediation"]
            .as_str()
            .unwrap_or("")
            .contains("arlog_run_proof_suite")
    );

    // B) Partial fail-fast suite (only step A passes before step 2 fails) -> rejected
    let partial_resp = run_mcp_session(
        ws,
        &[
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"arlog_run_proof_suite","arguments":{"task":"t-partial","suite":"partial_fail"}}}),
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"arlog_append_event","arguments":{"type":"state_update","payload":{"task":"t-partial","status":"COMPLETED","evidence":{"kind":"proof_set","seqs":[2]}}}}}),
        ],
    );
    assert_eq!(mcp_tool_json(&partial_resp[1])["passed"], false);
    assert_eq!(partial_resp[2]["result"]["isError"], true);

    // C) Individual step runs in reverse order (C -> B -> A) -> passes!
    let rev_resp = run_mcp_session(
        ws,
        &[
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"arlog_run_proof","arguments":{"task":"t-rev","program":exe,"args":["--exact","helper_suite_step_c_green","--nocapture","--ignored"]}}}),
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"arlog_run_proof","arguments":{"task":"t-rev","program":exe,"args":["--exact","helper_suite_step_b_green","--nocapture","--ignored"]}}}),
            json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"arlog_run_proof","arguments":{"task":"t-rev","program":exe,"args":["--exact","helper_suite_step_a_green","--nocapture","--ignored"]}}}),
            json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"arlog_append_event","arguments":{"type":"state_update","payload":{"task":"t-rev","status":"COMPLETED","evidence":{"kind":"proof_set","seqs":[4,5,6]}}}}}),
        ],
    );
    assert_ne!(rev_resp[4]["result"]["isError"], true);
    assert_eq!(
        mcp_tool_json(&rev_resp[4])["payload"]["status"],
        "COMPLETED"
    );

    // D) Full suite run via arlog_run_proof_suite -> passes!
    let suite_resp = run_mcp_session(
        ws,
        &[
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"arlog_run_proof_suite","arguments":{"task":"t-suite","suite":"ci"}}}),
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"arlog_append_event","arguments":{"type":"state_update","payload":{"task":"t-suite","status":"COMPLETED","evidence":{"kind":"proof_set","seqs":[8,9,10]}}}}}),
        ],
    );
    assert_eq!(mcp_tool_json(&suite_resp[1])["passed"], true);
    assert_ne!(suite_resp[2]["result"]["isError"], true);
    assert_eq!(
        mcp_tool_json(&suite_resp[2])["payload"]["status"],
        "COMPLETED"
    );

    // E) Single-step required suite accepts single CompletionEvidence::Proof
    let mut one_step_cfg = Config {
        allowlist: vec![AllowlistRule {
            program: exe.clone(),
            allowed_arg_prefixes: vec!["--exact helper_suite_step_a_green".to_owned()],
            timeout_secs: Some(30),
        }],
        ..Config::default()
    };
    one_step_cfg.proof_suites.insert(
        "single".to_owned(),
        vec![step(&exe, "helper_suite_step_a_green")],
    );
    one_step_cfg.required_completion_suite = Some("single".to_owned());
    write_config(ws, &one_step_cfg);

    let single_resp = run_mcp_session(
        ws,
        &[
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"arlog_run_proof","arguments":{"task":"t-one","program":exe,"args":["--exact","helper_suite_step_a_green","--nocapture","--ignored"]}}}),
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"arlog_append_event","arguments":{"type":"state_update","payload":{"task":"t-one","status":"COMPLETED","evidence":{"kind":"proof","seq":12}}}}}),
        ],
    );
    assert_ne!(single_resp[2]["result"]["isError"], true);
    assert_eq!(
        mcp_tool_json(&single_resp[2])["payload"]["status"],
        "COMPLETED"
    );
}

#[test]
fn oracle_4_5_6_arg_soundness_waiver_precedence_and_legacy_replay_audit() {
    // Oracle 4a: Arg boundary soundness
    assert_ne!(
        canonical_proof_cmd_bytes("pytest", &["-k", "a b"]),
        canonical_proof_cmd_bytes("pytest", &["-k", "a", "b"])
    );

    // Oracle 4b: Legacy v2.1 proof without cmd_blake3 preserves BLAKE3 hash & invalid cmd_blake3 fails validation
    let legacy_proof = Event {
        schema_version: SCHEMA_VERSION_V1,
        id: "01ARZ3NDEKTSV4RRFFQ69G5FAV".to_owned(),
        seq: 1,
        ts: "2026-12-09T12:00:00Z".to_owned(),
        session: "2026-12-09-001".to_owned(),
        branch: "main".to_owned(),
        actor: VERIFIER_ACTOR.to_owned(),
        model_id: None,
        machine_id: None,
        attestation: None,
        prev_hash: GENESIS_HASH.to_owned(),
        hash: String::new(),
        detail: EventDetail::Proof {
            task: "t-leg".to_owned(),
            cmd: "cargo test".to_owned(),
            exit_code: 0,
            stage: ProofStage::Green,
            output_snippet: "ok".to_owned(),
            verified_by_os: true,
            duration_ms: None,
            output_bytes: None,
            output_blake3: None,
            git_state: None,
            env_fingerprint: None,
            env_scrubbed: None,
            env_passed_keys: Vec::new(),
            cmd_blake3: None,
        },
    };
    let hasher = Blake3Hasher;
    let h = hasher.compute_event_hash(&legacy_proof).expect("hash");
    let detail_json = serde_json::to_value(&legacy_proof.detail).expect("json");
    assert!(detail_json["payload"].get("cmd_blake3").is_none());
    assert_eq!(h.len(), 64);

    let mut bad_cmd_hash = legacy_proof.clone();
    if let EventDetail::Proof { cmd_blake3, .. } = &mut bad_cmd_hash.detail {
        *cmd_blake3 = Some("NOT-VALID-HEX".to_owned());
    }
    assert!(bad_cmd_hash.validate_envelope().is_err());

    // Oracle 5 & 6: Complete task A without required_completion_suite, then enable required_completion_suite
    // -> verify & replay MUST succeed, audit digest MUST flag MISSING_REQUIRED_SUITE_PROOF for task A,
    //    and task B closed via Tier-2 HumanWaiver MUST pass completion and NOT emit MISSING_REQUIRED_SUITE_PROOF!
    let tmp = TempDir::new().expect("tempdir");
    let ws = tmp.path();
    init_workspace(ws);
    let exe = current_exe_str();

    // First run with NO required_completion_suite so task-legacy completes with a single light proof
    let mut open_cfg = three_step_config(&exe);
    open_cfg.required_completion_suite = None;
    write_config(ws, &open_cfg);

    let first_resp = run_mcp_session(
        ws,
        &[
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"arlog_run_proof","arguments":{"task":"task-legacy","program":exe,"args":["--exact","helper_suite_step_light_green","--nocapture","--ignored"]}}}),
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"arlog_append_event","arguments":{"type":"state_update","payload":{"task":"task-legacy","status":"COMPLETED","evidence":{"kind":"proof","seq":1}}}}}),
        ],
    );
    assert_ne!(first_resp[2]["result"]["isError"], true);

    // Now enable required_completion_suite = "ci"
    write_config(ws, &three_step_config(&exe));

    // Verify & replay still pass 100% deterministically
    let ver_out = Command::new(arlog_bin())
        .args(["--workspace", &ws.to_string_lossy(), "verify"])
        .output()
        .expect("run arlog verify");
    assert!(ver_out.status.success(), "verify must pass");

    let rep_out = Command::new(arlog_bin())
        .args(["--workspace", &ws.to_string_lossy(), "replay", "--at", "2"])
        .output()
        .expect("run arlog replay");
    assert!(rep_out.status.success(), "replay must pass");

    // Issue Tier-2 human waiver for task-waived (zero proofs)
    let waiver_out = Command::new(arlog_bin())
        .args([
            "--workspace",
            &ws.to_string_lossy(),
            "decide",
            "--task",
            "task-waived",
            "--decision",
            "Waive CI suite for docs-only task",
            "--rationale",
            "No code changes",
            "--waive-proof",
        ])
        .output()
        .expect("run arlog decide --waive-proof");
    assert!(
        waiver_out.status.success(),
        "waiver failed: {}",
        String::from_utf8_lossy(&waiver_out.stderr)
    );

    // Complete task-waived using waiver (seq 3) and inspect audit digest
    let audit_resp = run_mcp_session(
        ws,
        &[
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"arlog_append_event","arguments":{"type":"state_update","payload":{"task":"task-waived","status":"COMPLETED","evidence":{"kind":"human_waiver","decision_seq":3}}}}}),
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"arlog_get_audit_digest","arguments":{}}}),
        ],
    );
    assert_ne!(audit_resp[1]["result"]["isError"], true);
    assert_eq!(
        mcp_tool_json(&audit_resp[1])["payload"]["status"],
        "COMPLETED"
    );

    let digest = mcp_tool_json(&audit_resp[2]);
    let flags = digest["risk_flags"].as_array().expect("risk_flags");
    assert!(
        flags.iter().any(|f| {
            f["code"] == "MISSING_REQUIRED_SUITE_PROOF"
                && f["severity"] == "MEDIUM"
                && f["task"] == "task-legacy"
        }),
        "expected MISSING_REQUIRED_SUITE_PROOF for task-legacy, got: {flags:?}"
    );
    assert!(
        !flags
            .iter()
            .any(|f| f["code"] == "MISSING_REQUIRED_SUITE_PROOF" && f["task"] == "task-waived"),
        "waived task must not emit MISSING_REQUIRED_SUITE_PROOF"
    );
}

#[test]
fn oracle_7_agent_visibility_budgets_and_hot_reload() {
    let tmp = TempDir::new().expect("tempdir");
    let ws = tmp.path();
    init_workspace(ws);
    let exe = current_exe_str();
    write_config(ws, &three_step_config(&exe));

    let resp = run_mcp_session(
        ws,
        &[
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"arlog_append_event","arguments":{"type":"state_update","payload":{"task":"t-vis","status":"IN_PROGRESS"}}}}),
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"arlog_get_state","arguments":{"tail_limit":5}}}),
            json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"arlog_get_state","arguments":{"task":"t-vis","max_bytes":2048}}}),
            json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"arlog_get_state","arguments":{"task":"t-vis","max_bytes":512}}}),
            json!({"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"arlog_get_state","arguments":{"task":"t-vis","format":"json"}}}),
        ],
    );
    let branch_yaml = mcp_tool_text(&resp[2]);
    assert!(
        branch_yaml.contains("completion_gate:\n  required_suite: \"ci\""),
        "branch handoff missing completion_gate:\n{branch_yaml}"
    );

    let task_2k = mcp_tool_text(&resp[3]);
    assert!(task_2k.len() <= 2048);
    assert!(
        task_2k.contains("completion_gate:\n  required_suite: \"ci\""),
        "task 2k handoff missing completion_gate:\n{task_2k}"
    );

    let task_512 = mcp_tool_text(&resp[4]);
    assert!(
        task_512.len() <= 512,
        "task 512 handoff exceeded cap: {} B",
        task_512.len()
    );

    let task_json = mcp_tool_json(&resp[5]);
    assert_eq!(task_json["completion_gate"]["required_suite"], "ci");

    // Disable required_completion_suite -> completion_gate omitted cleanly
    let mut no_gate = three_step_config(&exe);
    no_gate.required_completion_suite = None;
    write_config(ws, &no_gate);

    let resp_off = run_mcp_session(
        ws,
        &[
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"arlog_get_state","arguments":{"tail_limit":5}}}),
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"arlog_get_state","arguments":{"task":"t-vis","format":"json"}}}),
        ],
    );
    assert!(!mcp_tool_text(&resp_off[1]).contains("completion_gate"));
    assert!(mcp_tool_json(&resp_off[2]).get("completion_gate").is_none());
}

#[test]
fn oracle_8_v2_2_release_version_skill_caps_and_mcp_instructions() {
    let ver_out = Command::new(arlog_bin())
        .arg("--version")
        .output()
        .expect("run --version");
    assert!(ver_out.status.success());
    let ver = String::from_utf8_lossy(&ver_out.stdout);
    assert!(
        ver.contains(env!("CARGO_PKG_VERSION")),
        "expected arlog {}, got: {ver}",
        env!("CARGO_PKG_VERSION")
    );

    let skill_out = Command::new(arlog_bin())
        .args(["skill", "print"])
        .output()
        .expect("skill print");
    assert!(skill_out.status.success());
    let skill_text = String::from_utf8_lossy(&skill_out.stdout);
    assert!(skill_text.len() <= MAX_EMBEDDED_CORE_SKILL_BYTES);
    assert!(skill_text.contains("v2."));
    assert!(skill_text.contains("completion_gate.required_suite"));
    assert!(skill_text.contains("REQUIRED_SUITE_INCOMPLETE"));

    let ref_out = Command::new(arlog_bin())
        .args(["skill", "print", "--cli-ref"])
        .output()
        .expect("skill print --cli-ref");
    assert!(ref_out.status.success());
    let ref_text = String::from_utf8_lossy(&ref_out.stdout);
    assert!(ref_text.len() <= MAX_EMBEDDED_CLI_REF_BYTES);
    assert!(ref_text.contains("REQUIRED_SUITE_INCOMPLETE"));

    let tmp = TempDir::new().expect("tempdir");
    init_workspace(tmp.path());
    let init_resp = run_mcp_session(
        tmp.path(),
        &[
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}),
        ],
    );
    let instructions = init_resp[0]["result"]["instructions"]
        .as_str()
        .expect("mcp instructions");
    assert!(instructions.len() <= MAX_MCP_INSTRUCTIONS_BYTES);
}

#[test]
fn redteam_h1_h2_m2_audit_attestation_revoked_waiver_mutated_proof_and_since_seq() {
    let tmp = TempDir::new().expect("tempdir");
    let ws = tmp.path();
    init_workspace(ws);
    let exe = current_exe_str();
    write_config(ws, &three_step_config(&exe));

    // Issue waiver (#1), complete task-w (#2), then revoke waiver (#3) -> audit MUST flag MISSING_REQUIRED_SUITE_PROOF
    let w_out = Command::new(arlog_bin())
        .args([
            "--workspace",
            &ws.to_string_lossy(),
            "decide",
            "--task",
            "task-w",
            "--decision",
            "Temporary waiver",
            "--rationale",
            "Testing revocation",
            "--waive-proof",
        ])
        .output()
        .expect("decide waive");
    assert!(w_out.status.success());

    let comp = run_mcp_session(
        ws,
        &[
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"arlog_append_event","arguments":{"type":"state_update","payload":{"task":"task-w","status":"COMPLETED","evidence":{"kind":"human_waiver","decision_seq":1}}}}}),
        ],
    );
    assert_ne!(comp[1]["result"]["isError"], true);

    let rev_out = Command::new(arlog_bin())
        .args([
            "--workspace",
            &ws.to_string_lossy(),
            "revoke",
            "--seq",
            "1",
            "--reason",
            "Require full CI suite now",
        ])
        .output()
        .expect("revoke waiver");
    assert!(rev_out.status.success());

    // Audit without since_seq MUST flag task-w; audit with since_seq >= 2 MUST omit historical task-w (MEDIUM-2)
    let audit = run_mcp_session(
        ws,
        &[
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"arlog_get_audit_digest","arguments":{}}}),
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"arlog_get_audit_digest","arguments":{"since_seq":2}}}),
        ],
    );
    let flags_all = mcp_tool_json(&audit[1])["risk_flags"]
        .as_array()
        .expect("flags")
        .clone();
    assert!(
        flags_all
            .iter()
            .any(|f| f["code"] == "MISSING_REQUIRED_SUITE_PROOF" && f["task"] == "task-w"),
        "revoked waiver must trigger MISSING_REQUIRED_SUITE_PROOF, got: {flags_all:?}"
    );
    let flags_after = mcp_tool_json(&audit[2])["risk_flags"]
        .as_array()
        .expect("flags_after")
        .clone();
    assert!(
        !flags_after
            .iter()
            .any(|f| f["code"] == "MISSING_REQUIRED_SUITE_PROOF" && f["task"] == "task-w"),
        "since_seq=2 must exclude task-w completed at seq 2: {flags_after:?}"
    );

    // Direct core audit tests (HIGH-1 & HIGH-2):
    // 1) Unsigned proof with matching cmd_blake3 in an enrolled workspace MUST NOT suppress flag
    // 2) Mutated-during-proof event with matching cmd_blake3 MUST NOT suppress flag
    // 3) COMPLETED task with completion_evidence: None MUST emit flag
    let hasher = Blake3Hasher;
    let step_cmd = ProofSuiteStep {
        program: "cargo".to_owned(),
        args: vec!["test".to_owned()],
        timeout_secs: None,
    };
    let req_suite = RequiredCompletionSuite {
        name: "ci".to_owned(),
        steps: vec![step_cmd],
    };
    let matching_hash = hasher
        .compute_bytes_hash(&canonical_proof_cmd_bytes("cargo", &["test"]))
        .expect("hash");

    let mut unsigned_ev = Event {
        schema_version: SCHEMA_VERSION_V1,
        id: "01ARZ3NDEKTSV4RRFFQ69G5FA1".to_owned(),
        seq: 1,
        ts: "2026-12-11T00:00:00Z".to_owned(),
        session: "2026-12-11-001".to_owned(),
        branch: "main".to_owned(),
        actor: VERIFIER_ACTOR.to_owned(),
        model_id: None,
        machine_id: None,
        attestation: None,
        prev_hash: GENESIS_HASH.to_owned(),
        hash: String::new(),
        detail: EventDetail::Proof {
            task: "t-unsigned".to_owned(),
            cmd: "cargo test".to_owned(),
            exit_code: 0,
            stage: ProofStage::Green,
            output_snippet: "ok".to_owned(),
            verified_by_os: true,
            duration_ms: Some(1),
            output_bytes: None,
            output_blake3: None,
            git_state: None,
            env_fingerprint: None,
            env_scrubbed: Some(true),
            env_passed_keys: vec!["PATH".to_owned()],
            cmd_blake3: Some(matching_hash.clone()),
        },
    };
    unsigned_ev.hash = hasher.compute_event_hash(&unsigned_ev).expect("h1");

    let mut mutated_ev = Event {
        schema_version: SCHEMA_VERSION_V1,
        id: "01ARZ3NDEKTSV4RRFFQ69G5FA2".to_owned(),
        seq: 2,
        ts: "2026-12-11T00:00:01Z".to_owned(),
        session: "2026-12-11-001".to_owned(),
        branch: "main".to_owned(),
        actor: VERIFIER_ACTOR.to_owned(),
        model_id: None,
        machine_id: None,
        attestation: None,
        prev_hash: unsigned_ev.hash.clone(),
        hash: String::new(),
        detail: EventDetail::Proof {
            task: "t-mutated".to_owned(),
            cmd: "cargo test".to_owned(),
            exit_code: 0,
            stage: ProofStage::Green,
            output_snippet: "ok".to_owned(),
            verified_by_os: true,
            duration_ms: Some(1),
            output_bytes: None,
            output_blake3: None,
            git_state: Some(GitStateBinding::Git {
                head_sha: Some("a".repeat(40)),
                is_dirty: false,
                working_tree_digest: "b".repeat(64),
                untracked_policy: UntrackedPolicy::IncludeContent,
                digest_truncated: false,
                mutated_during_proof: true,
                truncation_reasons: Vec::new(),
                truncated_paths: Vec::new(),
            }),
            env_fingerprint: None,
            env_scrubbed: Some(true),
            env_passed_keys: vec!["PATH".to_owned()],
            cmd_blake3: Some(matching_hash),
        },
    };
    mutated_ev.hash = hasher.compute_event_hash(&mutated_ev).expect("h2");

    let make_completed = |ev: Option<CompletionEvidence>, seq: u64| TaskRecord {
        status: TaskStatus::Completed,
        latest_proof_seq: None,
        latest_proof_stage: None,
        latest_proof_verified: false,
        latest_proof_git: None,
        latest_proof_env: None,
        latest_proof_machine_id: None,
        latest_rationale_seq: None,
        latest_rationale_summary: None,
        modified_files: Vec::new(),
        spec_path: None,
        context_files: Vec::new(),
        depends_on: Vec::new(),
        claim: None,
        last_reclaim: None,
        attempts: 1,
        failed_proofs: 0,
        last_failed_proof_seq: None,
        last_updated_seq: seq,
        last_error: None,
        completion_evidence: ev,
    };

    let mut state = SessionState::new_root("2026-12-11-001", "main");
    state.last_seq = 2;
    state.last_hash = mutated_ev.hash.clone();
    state.tasks.insert(
        "t-unsigned".to_owned(),
        make_completed(Some(CompletionEvidence::Proof { seq: 1 }), 1),
    );
    state.tasks.insert(
        "t-mutated".to_owned(),
        make_completed(Some(CompletionEvidence::Proof { seq: 2 }), 2),
    );
    state
        .tasks
        .insert("t-no-evidence".to_owned(), make_completed(None, 2));

    let mut reg = MachineRegistry::new("01ARZ3NDEKTSV4RRFFQ69G5FAV");
    reg.machines.insert(
        "box-a".to_owned(),
        MachineRecord {
            machine_id: "box-a".to_owned(),
            label: Some("Box A".to_owned()),
            key_id: "0123456789abcdef".to_owned(),
            public_key: "A".repeat(43),
            enrolled_at: "2026-12-11T00:00:00Z".to_owned(),
            revoked_at: None,
            revoke_reason: None,
        },
    );

    let ctx = AuditContext::new(&Ed25519SignatureVerifier)
        .with_registry(Some(&reg))
        .with_required_suite(Some(&req_suite));
    let out = build_audit_digest(
        &state,
        &[unsigned_ev, mutated_ev],
        &hasher,
        &ctx,
        &AuditDigestRequest::default(),
    )
    .expect("audit digest");

    for task in ["t-unsigned", "t-mutated", "t-no-evidence"] {
        assert!(
            out.digest.risk_flags.iter().any(|f| {
                f.code == RiskFlagCode::MissingRequiredSuiteProof && f.task.as_deref() == Some(task)
            }),
            "expected MISSING_REQUIRED_SUITE_PROOF for {task}, got: {:?}",
            out.digest.risk_flags
        );
    }
}

#[test]
fn redteam_m1_allowlist_cli_in_process_hot_reload_and_tight_512b_handoff() {
    let tmp = TempDir::new().expect("tempdir");
    let ws = tmp.path();
    init_workspace(ws);
    let exe = current_exe_str();
    write_config(ws, &three_step_config(&exe));

    // 1) MEDIUM-1: wildcard `*` and blank prefix rejected by `arlog allowlist add` before disk write
    let wild_out = Command::new(arlog_bin())
        .args([
            "--workspace",
            &ws.to_string_lossy(),
            "allowlist",
            "add",
            "cargo",
            "--prefix",
            "*",
        ])
        .output()
        .expect("allowlist add wildcard");
    assert!(!wild_out.status.success());

    let blank_out = Command::new(arlog_bin())
        .args([
            "--workspace",
            &ws.to_string_lossy(),
            "allowlist",
            "add",
            "cargo",
            "--prefix",
            "   ",
        ])
        .output()
        .expect("allowlist add blank");
    assert!(!blank_out.status.success());

    // 2) Removing allowlist program required by `required_completion_suite` is rejected atomically
    let rem_out = Command::new(arlog_bin())
        .args([
            "--workspace",
            &ws.to_string_lossy(),
            "allowlist",
            "remove",
            &exe,
        ])
        .output()
        .expect("allowlist remove required program");
    assert!(!rem_out.status.success());

    // 3) Empty proof suite referenced by required_completion_suite fails Config::validate()
    let mut empty_suite_cfg = Config::default();
    empty_suite_cfg
        .proof_suites
        .insert("empty".to_owned(), Vec::new());
    empty_suite_cfg.required_completion_suite = Some("empty".to_owned());
    assert!(empty_suite_cfg.validate().is_err());

    // 4) Live in-process hot-reload via WorkspaceRuntime::reload_config_if_changed()
    let mut rt = WorkspaceRuntime::open(ws.to_path_buf()).expect("open runtime");
    assert_eq!(
        rt.required_completion_suite().map(|s| s.name.as_str()),
        Some("ci")
    );
    assert!(
        rt.query
            .get_handoff("main", 5)
            .expect("handoff")
            .contains("required_suite: \"ci\"")
    );

    // Disable required_completion_suite on disk and hot-reload
    let mut no_gate = three_step_config(&exe);
    no_gate.required_completion_suite = None;
    write_config(ws, &no_gate);
    assert!(rt.reload_config_if_changed().expect("hot reload"));
    assert!(rt.required_completion_suite().is_none());
    assert!(
        !rt.query
            .get_handoff("main", 5)
            .expect("handoff after disable")
            .contains("completion_gate")
    );

    // Write invalid required_completion_suite and confirm hot-reload fails closed
    let invalid_cfg = Config {
        required_completion_suite: Some("nonexistent".to_owned()),
        ..Config::default()
    };
    write_config(ws, &invalid_cfg);
    assert!(rt.reload_config_if_changed().is_err());

    // 5) Tight 512 B task handoff with active blocking gate + long suite name never overflows 512 B
    let long_suite_name = "s".repeat(64);
    let mut tight_cfg = three_step_config(&exe);
    let steps = tight_cfg.proof_suites.remove("ci").expect("ci steps");
    tight_cfg
        .proof_suites
        .insert(long_suite_name.clone(), steps);
    tight_cfg.required_completion_suite = Some(long_suite_name);
    write_config(ws, &tight_cfg);
    assert!(rt.reload_config_if_changed().expect("reload tight suite"));

    let _ = run_mcp_session(
        ws,
        &[
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"arlog_append_event","arguments":{"type":"state_update","payload":{"task":"t-tight","status":"IN_PROGRESS"}}}}),
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"arlog_request_human","arguments":{"request_id":"req-tight","task":"t-tight","intent":"AUTHORIZE","question":"Approve tight budget test?","blocking":true}}}),
        ],
    );
    let tight_handoff = rt
        .query
        .get_task_handoff("main", "t-tight", 512)
        .expect("512 B task handoff");
    assert!(
        tight_handoff.len() <= 512,
        "exceeded 512 B: {}",
        tight_handoff.len()
    );
    assert!(
        tight_handoff.contains("pending_gates"),
        "safety Tier 1 gate must not be starved: {tight_handoff}"
    );
}

#[test]
fn redteam_write_time_bypasses_duplicate_seq_tier1_waiver_and_git_drift() {
    let tmp = TempDir::new().expect("tempdir");
    let ws = tmp.path();

    // Initialize a real git repo to test cross-step GitStateBinding drift
    let git_init = Command::new("git")
        .args(["init", "-q"])
        .current_dir(ws)
        .status()
        .expect("git init");
    assert!(git_init.success());
    let _ = Command::new("git")
        .args(["config", "user.email", "test@example.com"])
        .current_dir(ws)
        .status();
    let _ = Command::new("git")
        .args(["config", "user.name", "Test"])
        .current_dir(ws)
        .status();
    fs::write(ws.join(".gitignore"), ".arlog/\n").expect("write .gitignore");
    fs::write(ws.join("app.txt"), "v1\n").expect("write app.txt");
    assert!(
        Command::new("git")
            .args(["add", ".gitignore", "app.txt"])
            .current_dir(ws)
            .status()
            .expect("git add")
            .success()
    );
    assert!(
        Command::new("git")
            .args(["commit", "-q", "-m", "init"])
            .current_dir(ws)
            .status()
            .expect("git commit")
            .success()
    );

    init_workspace(ws);
    let exe = current_exe_str();
    let mut two_step = three_step_config(&exe);
    two_step.proof_suites.insert(
        "ci".to_owned(),
        vec![
            step(&exe, "helper_suite_step_a_green"),
            step(&exe, "helper_suite_step_b_green"),
        ],
    );
    write_config(ws, &two_step);

    // 1) Run step A on clean commit, mutate app.txt, run step B on dirty tree -> ProofSet([1, 2]) MUST reject STALE_PROOF!
    let r1 = run_mcp_session(
        ws,
        &[
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"arlog_run_proof","arguments":{"task":"t-drift","program":exe,"args":["--exact","helper_suite_step_a_green","--nocapture","--ignored"]}}}),
        ],
    );
    assert_eq!(mcp_tool_json(&r1[1])["payload"]["stage"], "GREEN");

    // Mutate tracked file between steps
    fs::write(ws.join("app.txt"), "v2-mutated\n").expect("mutate app.txt");

    let r2 = run_mcp_session(
        ws,
        &[
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"arlog_run_proof","arguments":{"task":"t-drift","program":exe,"args":["--exact","helper_suite_step_b_green","--nocapture","--ignored"]}}}),
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"arlog_append_event","arguments":{"type":"state_update","payload":{"task":"t-drift","status":"COMPLETED","evidence":{"kind":"proof_set","seqs":[1,2]}}}}}),
            // 2) Duplicate seq [2, 2] rejected
            json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"arlog_append_event","arguments":{"type":"state_update","payload":{"task":"t-drift","status":"COMPLETED","evidence":{"kind":"proof_set","seqs":[2,2]}}}}}),
            // 3) Tier-1 soft decision cannot act as HumanWaiver
            json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"arlog_record_decision","arguments":{"task":"t-drift","decision":"Self waive","rationale":"Trying to bypass"}}}),
            json!({"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"arlog_append_event","arguments":{"type":"state_update","payload":{"task":"t-drift","status":"COMPLETED","evidence":{"kind":"human_waiver","decision_seq":3}}}}}),
        ],
    );
    assert_eq!(r2[2]["result"]["isError"], true);
    assert_eq!(mcp_tool_json(&r2[2])["code"], "STALE_PROOF");
    assert_eq!(r2[3]["result"]["isError"], true);
    assert_eq!(r2[5]["result"]["isError"], true);
    assert_eq!(mcp_tool_json(&r2[5])["code"], "INVALID_COMPLETION_EVIDENCE");
}
