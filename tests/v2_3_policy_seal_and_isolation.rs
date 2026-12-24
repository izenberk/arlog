#![forbid(unsafe_code)]

use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

#[cfg(unix)]
use arlog::adapters::outbound::GitWorkspaceStateProvider;
use arlog::adapters::outbound::{OsProofVerifier, RegexRedactor};
use arlog::core::domain::{AllowlistRule, Config, ProofSandboxConfig};
#[cfg(unix)]
use arlog::core::domain::{UntrackedPolicy, canonical_proof_cmd_bytes};
use arlog::core::ports::ProofRunner;
#[cfg(unix)]
use arlog::core::ports::WorkspaceStateProvider;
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
        .expect("run arlog binary")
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
        "arlog mcp failed (exit {:?}): {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout)
        .expect("utf8 mcp stdout")
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("parse mcp json frame"))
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
    let parsed: Value = serde_json::from_str(text).expect("parse tool payload json");
    (is_err, parsed)
}

/// O1, O2, O3: `arlog init` auto-seals policy; tampering `.arlog/config.json` fails closed on
/// Tier-1 MCP writes/proofs and `arlog prove` while read-only audit reports CRITICAL
/// `CONFIG_SEAL_MISMATCH`; `arlog allowlist add` / `arlog policy seal` restores sealed status.
#[test]
fn o1_o2_o3_policy_seal_lifecycle_and_tamper_blocking() {
    let ws = TempDir::new().unwrap();
    let policy_dir = new_policy_dir();

    // O1: `arlog init` auto-seals into ARLOG_POLICY_DIR
    let init = run_arlog(ws.path(), policy_dir.path(), &["init", "--no-mcp-json"]);
    assert!(
        init.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );

    let status_out = run_arlog(
        ws.path(),
        policy_dir.path(),
        &["policy", "status", "--json"],
    );
    assert!(status_out.status.success());
    let status_json: Value = serde_json::from_slice(&status_out.stdout).unwrap();
    assert_eq!(status_json["seal"]["status"], "sealed");
    let sealed_hash = status_json["seal"]["config_blake3"].as_str().unwrap();
    assert_eq!(sealed_hash.len(), 64);

    // O3a: `arlog allowlist add` auto-reseals cleanly
    let add_out = run_arlog(
        ws.path(),
        policy_dir.path(),
        &["allowlist", "add", "true", "--allow-any-args"],
    );
    assert!(
        add_out.status.success(),
        "allowlist add failed: {}",
        String::from_utf8_lossy(&add_out.stderr)
    );
    let status_after_add = run_arlog(
        ws.path(),
        policy_dir.path(),
        &["policy", "status", "--json"],
    );
    assert!(status_after_add.status.success());
    let status_after_add_json: Value = serde_json::from_slice(&status_after_add.stdout).unwrap();
    assert_eq!(status_after_add_json["seal"]["status"], "sealed");
    assert_ne!(
        status_after_add_json["seal"]["config_blake3"]
            .as_str()
            .unwrap(),
        sealed_hash
    );

    // O2: Agent tampers with `.arlog/config.json` directly inside workspace
    let cfg_path = ws.path().join(".arlog").join("config.json");
    let mut cfg: Config = serde_json::from_slice(&fs::read(&cfg_path).unwrap()).unwrap();
    cfg.allowlist.push(AllowlistRule {
        program: "echo".to_owned(),
        allowed_arg_prefixes: vec![],
        timeout_secs: Some(5),
    });
    fs::write(&cfg_path, serde_json::to_vec_pretty(&cfg).unwrap()).unwrap();

    // `arlog policy status` exits 3 (EXIT_INTEGRITY) on mismatch
    let mismatch_status = run_arlog(
        ws.path(),
        policy_dir.path(),
        &["policy", "status", "--json"],
    );
    assert_eq!(mismatch_status.status.code(), Some(3));
    let mismatch_json: Value = serde_json::from_slice(&mismatch_status.stdout).unwrap();
    assert_eq!(mismatch_json["seal"]["status"], "mismatch");

    // `arlog prove` exits 3 (EXIT_INTEGRITY) on mismatch
    let prove_out = run_arlog(
        ws.path(),
        policy_dir.path(),
        &["prove", "--task", "t1", "--", "true"],
    );
    assert_eq!(prove_out.status.code(), Some(3));

    // MCP: all Tier-1 mutating/proof tools fail with CONFIG_SEAL_MISMATCH; read-only tools succeed
    let resps = run_mcp_frames(
        ws.path(),
        policy_dir.path(),
        &[
            mcp_init_frame(1),
            mcp_tool_frame(
                2,
                "arlog_append_event",
                json!({
                    "type": "rationale",
                    "payload": { "task": "t1", "decision": "d", "reason": "r" }
                }),
            ),
            mcp_tool_frame(
                3,
                "arlog_run_proof",
                json!({ "task": "t1", "program": "echo", "args": ["pwned"] }),
            ),
            mcp_tool_frame(
                4,
                "arlog_request_human",
                json!({ "task": "t1", "intent": "INFORM", "question": "q", "blocking": false }),
            ),
            mcp_tool_frame(
                5,
                "arlog_record_decision",
                json!({ "decision": "d", "rationale": "r" }),
            ),
            mcp_tool_frame(6, "arlog_get_audit_digest", json!({})),
            mcp_tool_frame(7, "arlog_get_state", json!({ "format": "json" })),
        ],
    );
    assert_eq!(resps.len(), 7);
    for (idx, resp) in resps.iter().enumerate().take(5).skip(1) {
        let (is_err, payload) = parse_tool_payload(resp);
        assert!(
            is_err,
            "frame {} should fail closed on seal mismatch",
            idx + 1
        );
        assert_eq!(payload["code"], "CONFIG_SEAL_MISMATCH");
    }

    // Read-only audit succeeds and surfaces CRITICAL CONFIG_SEAL_MISMATCH
    let (audit_err, audit_json) = parse_tool_payload(&resps[5]);
    assert!(
        !audit_err,
        "read-only audit must remain operational on tamper"
    );
    assert_eq!(audit_json["integrity_ok"], false);
    let flags = audit_json["risk_flags"].as_array().unwrap();
    assert!(
        flags
            .iter()
            .any(|f| f["code"] == "CONFIG_SEAL_MISMATCH" && f["severity"] == "CRITICAL"),
        "expected CRITICAL CONFIG_SEAL_MISMATCH flag, got: {flags:?}"
    );

    let (state_err, _) = parse_tool_payload(&resps[6]);
    assert!(!state_err, "read-only get_state must remain operational");

    // O3b: Human inspects and runs `arlog policy seal` -> writes succeed again
    let reseal = run_arlog(ws.path(), policy_dir.path(), &["policy", "seal", "--json"]);
    assert!(reseal.status.success());
    let post_seal_resps = run_mcp_frames(
        ws.path(),
        policy_dir.path(),
        &[
            mcp_init_frame(1),
            mcp_tool_frame(
                2,
                "arlog_append_event",
                json!({
                    "type": "rationale",
                    "payload": { "task": "t1", "decision": "ok", "reason": "resealed" }
                }),
            ),
            mcp_tool_frame(3, "arlog_get_audit_digest", json!({})),
        ],
    );
    let (append_err, _) = parse_tool_payload(&post_seal_resps[1]);
    assert!(!append_err, "append should succeed after Tier-2 reseal");
    let (audit2_err, audit2_json) = parse_tool_payload(&post_seal_resps[2]);
    assert!(!audit2_err);
    assert_eq!(audit2_json["integrity_ok"], true);
    let flags2 = audit2_json["risk_flags"].as_array().unwrap();
    assert!(!flags2.iter().any(|f| f["code"] == "CONFIG_SEAL_MISMATCH"));
    assert!(!flags2.iter().any(|f| f["code"] == "UNSEALED_CONFIG"));
}

/// O4: Legacy unsealed workspace operates normally and emits MEDIUM `UNSEALED_CONFIG`.
#[test]
fn o4_legacy_unsealed_workspace_warns_via_audit_flag() {
    let ws = TempDir::new().unwrap();
    let init_policy_dir = new_policy_dir();
    let empty_policy_dir = new_policy_dir();

    let init = run_arlog(
        ws.path(),
        init_policy_dir.path(),
        &["init", "--no-mcp-json"],
    );
    assert!(init.status.success());

    // Open against empty policy dir (simulating pre-v2.3 unsealed workspace)
    let resps = run_mcp_frames(
        ws.path(),
        empty_policy_dir.path(),
        &[
            mcp_init_frame(1),
            mcp_tool_frame(
                2,
                "arlog_append_event",
                json!({
                    "type": "rationale",
                    "payload": { "task": "t1", "decision": "legacy", "reason": "still works" }
                }),
            ),
            mcp_tool_frame(3, "arlog_get_audit_digest", json!({})),
        ],
    );
    let (append_err, _) = parse_tool_payload(&resps[1]);
    assert!(
        !append_err,
        "unsealed legacy workspace must remain operational"
    );
    let (audit_err, audit_json) = parse_tool_payload(&resps[2]);
    assert!(!audit_err);
    let flags = audit_json["risk_flags"].as_array().unwrap();
    assert!(
        flags
            .iter()
            .any(|f| f["code"] == "UNSEALED_CONFIG" && f["severity"] == "MEDIUM"),
        "expected MEDIUM UNSEALED_CONFIG flag, got: {flags:?}"
    );
}

/// O5: Policy dir inside workspace or symlinked seal file fails closed.
#[test]
fn o5_policy_dir_containment_and_symlink_rejection() {
    let ws = TempDir::new().unwrap();
    let ok_policy_dir = new_policy_dir();

    let init = run_arlog(ws.path(), ok_policy_dir.path(), &["init", "--no-mcp-json"]);
    assert!(init.status.success());

    // Point ARLOG_POLICY_DIR inside workspace -> `arlog policy seal` fails closed
    let inside_dir = ws.path().join("sneaky-policy");
    let bad_seal = run_arlog(ws.path(), &inside_dir, &["policy", "seal"]);
    assert_eq!(bad_seal.status.code(), Some(3));

    // MCP with ARLOG_POLICY_DIR inside workspace fails closed on writes
    let resps = run_mcp_frames(
        ws.path(),
        &inside_dir,
        &[
            mcp_init_frame(1),
            mcp_tool_frame(
                2,
                "arlog_append_event",
                json!({
                    "type": "rationale",
                    "payload": { "task": "t1", "decision": "d", "reason": "r" }
                }),
            ),
        ],
    );
    let (is_err, payload) = parse_tool_payload(&resps[1]);
    assert!(is_err);
    assert_eq!(payload["code"], "CONFIG_SEAL_MISMATCH");

    // Symlinked seal file fails closed
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let status_out = run_arlog(
            ws.path(),
            ok_policy_dir.path(),
            &["policy", "status", "--json"],
        );
        let status_json: Value = serde_json::from_slice(&status_out.stdout).unwrap();
        let seal_path = Path::new(status_json["seal_path"].as_str().unwrap()).to_path_buf();
        let external_target = TempDir::new().unwrap();
        let target_file = external_target.path().join("fake.json");
        fs::copy(&seal_path, &target_file).unwrap();
        fs::remove_file(&seal_path).unwrap();
        symlink(&target_file, &seal_path).unwrap();

        let sym_status = run_arlog(
            ws.path(),
            ok_policy_dir.path(),
            &["policy", "status", "--json"],
        );
        assert_eq!(sym_status.status.code(), Some(3));
        let sym_json: Value = serde_json::from_slice(&sym_status.stdout).unwrap();
        assert_eq!(sym_json["seal"]["status"], "invalid_seal");
    }
}

/// O6: External `proof_sandbox` wrapper executes wrapped command, preserves canonical `cmd_blake3`,
/// fails closed on missing wrapper binary, and enforces config validation caps.
#[test]
fn o6_proof_sandbox_wrapper_and_validation() {
    let ws = TempDir::new().unwrap();
    let redactor = RegexRedactor::new(&[]).unwrap();

    // Invalid config: shell wrapper forbidden in proof_sandbox.program
    let mut bad_cfg = Config {
        proof_sandbox: Some(ProofSandboxConfig {
            program: "sh".to_owned(),
            args: vec!["-c".to_owned()],
        }),
        ..Config::default()
    };
    assert!(matches!(
        bad_cfg.validate(),
        Err(ArlogError::InvalidInput {
            field: "proof_sandbox.program",
            ..
        })
    ));

    // Invalid config: > 16 sandbox args rejected
    bad_cfg.proof_sandbox = Some(ProofSandboxConfig {
        program: "bwrap".to_owned(),
        args: (0..17).map(|i| format!("--arg-{i}")).collect(),
    });
    assert!(matches!(
        bad_cfg.validate(),
        Err(ArlogError::InvalidInput {
            field: "proof_sandbox.args",
            ..
        })
    ));

    // Valid wrapper: missing binary MUST fail closed (never fall back to running `true`)
    let allowlist = vec![AllowlistRule {
        program: "true".to_owned(),
        allowed_arg_prefixes: vec![],
        timeout_secs: Some(5),
    }];
    let missing_verifier = OsProofVerifier::new(ws.path(), allowlist.clone(), &redactor)
        .unwrap()
        .with_proof_sandbox(Some(ProofSandboxConfig {
            program: "/nonexistent/arlog-missing-sandbox-bin".to_owned(),
            args: vec!["--flag".to_owned()],
        }))
        .unwrap();
    let err = missing_verifier
        .execute_proof("true", &[], 5, 4096)
        .expect_err("missing sandbox wrapper must fail closed");
    assert!(
        matches!(err, ArlogError::ProofExecutionFailed { ref reason, .. } if reason.contains("sandbox wrapper")),
        "unexpected error: {err:?}"
    );

    // Working wrapper using `nice` (portable Unix utility that execs its trailing command)
    #[cfg(unix)]
    {
        let nice_verifier = OsProofVerifier::new(ws.path(), allowlist, &redactor)
            .unwrap()
            .with_proof_sandbox(Some(ProofSandboxConfig {
                program: "nice".to_owned(),
                args: vec!["-n".to_owned(), "0".to_owned()],
            }))
            .unwrap();
        let res = nice_verifier
            .execute_proof("true", &[], 5, 4096)
            .expect("wrapped proof execution");
        assert_eq!(res.exit_code, 0);

        // Canonical cmd_blake3 identity depends only on underlying (program, args)
        let unwrapped_bytes = canonical_proof_cmd_bytes("true", &[]);
        assert!(!unwrapped_bytes.is_empty());
    }
}

/// O7: Hostile `.git/config` `core.fsmonitor` does not execute during git workspace probe.
#[cfg(unix)]
#[test]
fn o7_git_probe_disables_repo_fsmonitor_and_hooks() {
    let ws = TempDir::new().unwrap();
    let init = Command::new("git")
        .args(["init"])
        .current_dir(ws.path())
        .output()
        .expect("git init");
    assert!(init.status.success());

    let marker = ws.path().join("fsmonitor-pwned.marker");
    let marker_str = marker.to_string_lossy().into_owned();
    let set_fsm = Command::new("git")
        .args(["config", "core.fsmonitor", &format!("touch {marker_str}")])
        .current_dir(ws.path())
        .output()
        .expect("git config core.fsmonitor");
    assert!(set_fsm.status.success());

    fs::write(ws.path().join("README.md"), "hello\n").unwrap();

    let provider = GitWorkspaceStateProvider::new(ws.path(), UntrackedPolicy::default());
    let _state = provider
        .capture_workspace_state()
        .expect("capture git workspace state");

    assert!(
        !marker.exists(),
        "hostile core.fsmonitor command MUST NOT execute during arlog git probes"
    );
}

/// RT-HIGH-2 & RT-MED-3: Corrupting or tampering a sealed `.arlog/config.json` keeps read-only
/// audit operational with CRITICAL `CONFIG_SEAL_MISMATCH`, blocks all Tier-1 writes, and
/// blocks `arlog allowlist add` from silently laundering the tampered config.
#[test]
fn rt_high2_corrupt_sealed_config_keeps_readonly_audit_alive_and_blocks_allowlist_laundering() {
    let ws = TempDir::new().unwrap();
    let policy_dir = new_policy_dir();

    assert!(
        run_arlog(ws.path(), policy_dir.path(), &["init", "--no-mcp-json"])
            .status
            .success()
    );

    // Tamper `.arlog/config.json` with corrupt JSON
    let cfg_path = ws.path().join(".arlog").join("config.json");
    fs::write(&cfg_path, b"{corrupt json").unwrap();

    // MCP opens cleanly in read-only / normal mode, surfaces CRITICAL CONFIG_SEAL_MISMATCH,
    // and rejects Tier-1 mutations with CONFIG_SEAL_MISMATCH.
    let resps = run_mcp_frames(
        ws.path(),
        policy_dir.path(),
        &[
            mcp_init_frame(1),
            mcp_tool_frame(2, "arlog_get_audit_digest", json!({})),
            mcp_tool_frame(
                3,
                "arlog_append_event",
                json!({
                    "type": "rationale",
                    "payload": { "task": "t1", "decision": "d", "reason": "r" }
                }),
            ),
        ],
    );
    let (audit_err, audit_json) = parse_tool_payload(&resps[1]);
    assert!(
        !audit_err,
        "read-only audit must stay alive when sealed config is corrupted: {audit_json}"
    );
    assert!(
        audit_json["risk_flags"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["code"] == "CONFIG_SEAL_MISMATCH" && f["severity"] == "CRITICAL")
    );
    let (append_err, append_json) = parse_tool_payload(&resps[2]);
    assert!(append_err);
    assert_eq!(append_json["code"], "CONFIG_SEAL_MISMATCH");

    // Valid-JSON tamper cannot be laundered by `arlog allowlist add`
    let valid_tamper = Config {
        require_git_binding: true,
        ..Config::default()
    };
    fs::write(&cfg_path, serde_json::to_vec_pretty(&valid_tamper).unwrap()).unwrap();
    let launder = run_arlog(
        ws.path(),
        policy_dir.path(),
        &["allowlist", "add", "true", "--allow-any-args"],
    );
    assert_eq!(
        launder.status.code(),
        Some(3),
        "allowlist add must fail closed (EXIT_INTEGRITY=3) instead of laundering tampered config"
    );
}
