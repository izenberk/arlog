#![forbid(unsafe_code)]

use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use arlog::adapters::outbound::Blake3Hasher;
use arlog::adapters::outbound::env::{OsEnvironmentProvider, probe_command_first_line_with_env};
use arlog::core::domain::{
    AllowlistRule, Config, Event, EventDetail, GENESIS_HASH, HARD_DENY_ENV_KEYS, InitPreset,
    MAX_PROOF_ENV_EXTRA_DENY, MAX_PROOF_ENV_PASSTHROUGH, PROOF_ENV_SCRUB_RED_HINT, ProofEnvMode,
    ProofEnvPolicy, ProofStage, ProofSuiteStep, SCHEMA_VERSION_V1, VERIFIER_ACTOR,
    build_preset_config, validate_env_passed_keys, validate_extra_deny_pattern,
};
use arlog::core::ports::Hasher;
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

fn run_mcp_session(ws: &Path, envs: &[(&str, &str)], requests: &[Value]) -> Vec<Value> {
    let mut cmd = Command::new(arlog_bin());
    cmd.args(["--workspace", &ws.to_string_lossy(), "mcp"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for &(k, v) in envs {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().expect("spawn arlog mcp");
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

fn mcp_tool_payload(resp: &Value) -> Value {
    let text = resp["result"]["content"][0]["text"]
        .as_str()
        .expect("tool content text");
    serde_json::from_str::<Value>(text).expect("tool JSON payload")
}

/// Helper invoked as child proof command: prints selected env vars (keys + values) and exits 0.
#[test]
#[ignore]
fn helper_dump_probe_env_green() {
    for key in [
        "AWS_SECRET_ACCESS_KEY",
        "OPENAI_API_KEY",
        "ARLOG_PASSPHRASE",
        "CUSTOM_PASSTHROUGH_VAR",
        "DUMMY_DENIED_VAR",
        "ORDINARY_INHERIT_VAR",
        "PATH",
    ] {
        let status = std::env::var(key).unwrap_or_else(|_| "<UNSET>".to_owned());
        println!("ENV_CHECK:{key}={status}");
    }
}

/// Helper invoked as child proof command: prints message and fails (RED).
#[test]
#[ignore]
fn helper_dump_probe_env_red() {
    println!("simulated test failure: missing env var");
    std::process::exit(1);
}

#[test]
fn oracle_1_legacy_config_compat_and_unknown_field_rejection() {
    let legacy_json = r#"{
        "schema_version": 1,
        "allowlist": [],
        "custom_redact_patterns": [],
        "lock_timeout_secs": 5,
        "log_rotation_bytes": 5242880
    }"#;
    let cfg: Config = serde_json::from_str(legacy_json).expect("deserialize legacy v2.1 config");
    cfg.validate().expect("legacy config valid");
    assert_eq!(cfg.proof_env.mode, ProofEnvMode::Scrub);
    assert!(cfg.proof_env.passthrough.is_empty());
    assert!(cfg.proof_env.extra_deny.is_empty());

    let reserialized: Value = serde_json::to_value(&cfg).expect("reserialize default config");
    assert!(
        reserialized.get("proof_env").is_none(),
        "default proof_env must be omitted from serialized config.json"
    );

    let typo_json = r#"{
        "schema_version": 1,
        "allowlist": [],
        "custom_redact_patterns": [],
        "lock_timeout_secs": 5,
        "log_rotation_bytes": 5242880,
        "proof_env": {
            "mode": "scrub",
            "pass_through": ["FOO"]
        }
    }"#;
    assert!(
        serde_json::from_str::<Config>(typo_json).is_err(),
        "unknown field inside proof_env must fail fast"
    );
}

#[test]
fn oracle_2_and_3_and_4_policy_bounds_hard_deny_and_patterns() {
    // Hard deny rejected in passthrough (case-insensitive)
    for key in HARD_DENY_ENV_KEYS {
        let mut cfg = Config::default();
        cfg.proof_env.passthrough.push((*key).to_owned());
        assert!(cfg.validate().is_err(), "passthrough must reject {key}");

        let mut cfg_lower = Config::default();
        cfg_lower
            .proof_env
            .passthrough
            .push(key.to_ascii_lowercase());
        assert!(
            cfg_lower.validate().is_err(),
            "passthrough must reject lowercase {key}"
        );
    }

    // Over-cap passthrough (> 64) and extra_deny (> 64)
    let mut over_pt = Config::default();
    for i in 0..=MAX_PROOF_ENV_PASSTHROUGH {
        over_pt.proof_env.passthrough.push(format!("VAR_{i}"));
    }
    assert!(over_pt.validate().is_err());

    let mut over_deny = Config::default();
    for i in 0..=MAX_PROOF_ENV_EXTRA_DENY {
        over_deny.proof_env.extra_deny.push(format!("DENY_{i}"));
    }
    assert!(over_deny.validate().is_err());

    // Pattern validation edge cases
    for bad in ["*", "**", "*X", "X*", "A*B", "FOO=BAR", "9BAD", "A B"] {
        assert!(
            validate_extra_deny_pattern(bad).is_err(),
            "must reject {bad}"
        );
    }
    for good in ["CI", "AWS_*", "*_SECRET", "*_TOKEN", "LD_PRELOAD"] {
        assert!(
            validate_extra_deny_pattern(good).is_ok(),
            "must accept {good}"
        );
    }

    // Forged env_passed_keys invariants
    assert!(validate_env_passed_keys(Some(false), &["PATH".to_owned()]).is_err());
    assert!(validate_env_passed_keys(Some(true), &["Z".to_owned(), "A".to_owned()]).is_err());
    assert!(validate_env_passed_keys(Some(true), &["ARLOG_PASSPHRASE".to_owned()]).is_err());
}

#[test]
fn oracle_5_presets_populate_proof_env_passthrough() {
    let rust = build_preset_config(InitPreset::Rust);
    rust.validate().expect("rust preset valid");
    assert_eq!(
        rust.proof_env.passthrough,
        vec!["CARGO_TARGET_DIR", "RUSTUP_TOOLCHAIN", "SCCACHE_DIR"]
    );

    let go = build_preset_config(InitPreset::Go);
    go.validate().expect("go preset valid");
    assert_eq!(
        go.proof_env.passthrough,
        vec!["GOCACHE", "GONOSUMDB", "GOPROXY", "GOROOT"]
    );

    let node = build_preset_config(InitPreset::Node);
    node.validate().expect("node preset valid");
    assert_eq!(
        node.proof_env.passthrough,
        vec!["NODE_ENV", "NPM_CONFIG_CACHE", "NVM_DIR", "PNPM_HOME"]
    );

    let py = build_preset_config(InitPreset::Python);
    py.validate().expect("python preset valid");
    assert_eq!(
        py.proof_env.passthrough,
        vec!["PIP_CACHE_DIR", "PYTHONPATH", "UV_CACHE_DIR"]
    );
}

#[test]
fn oracle_6_live_process_scrub_passthrough_and_inherit_via_cli_and_mcp() {
    let tmp = TempDir::new().expect("tempdir");
    let ws = tmp.path();
    init_workspace(ws);

    let helper_exe = current_exe_str();
    let allowlist = vec![AllowlistRule {
        program: helper_exe.clone(),
        allowed_arg_prefixes: vec![
            "--exact helper_dump_probe_env_green".to_owned(),
            "--exact helper_dump_probe_env_red".to_owned(),
        ],
        timeout_secs: Some(30),
    }];

    // Phase A: Scrub mode with CUSTOM_PASSTHROUGH_VAR allowed
    let mut cfg = Config {
        allowlist: allowlist.clone(),
        ..Config::default()
    };
    cfg.proof_env = ProofEnvPolicy {
        mode: ProofEnvMode::Scrub,
        passthrough: vec!["CUSTOM_PASSTHROUGH_VAR".to_owned()],
        extra_deny: vec!["DUMMY_*".to_owned()],
    };
    write_config(ws, &cfg);

    let host_envs = [
        ("AWS_SECRET_ACCESS_KEY", "aws-secret-value-never-leak"),
        ("OPENAI_API_KEY", "sk-openai-secret-never-leak"),
        ("ARLOG_PASSPHRASE", "arlog-passphrase-never-leak"),
        ("CUSTOM_PASSTHROUGH_VAR", "pt-visible-42"),
        ("DUMMY_DENIED_VAR", "dummy-denied-77"),
        ("ORDINARY_INHERIT_VAR", "ordinary-inherit-99"),
    ];

    let responses = run_mcp_session(
        ws,
        &host_envs,
        &[
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"arlog_run_proof","arguments":{"task":"t-scrub","program":helper_exe,"args":["--exact","helper_dump_probe_env_green","--nocapture","--ignored"]}}}),
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"arlog_get_proof_detail","arguments":{"seq":1}}}),
        ],
    );
    let proof_ev = mcp_tool_payload(&responses[1]);
    assert_eq!(proof_ev["payload"]["stage"], "GREEN");
    assert_eq!(proof_ev["payload"]["env_scrubbed"], true);
    let passed_keys: Vec<&str> = proof_ev["payload"]["env_passed_keys"]
        .as_array()
        .expect("env_passed_keys array")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(passed_keys.contains(&"CUSTOM_PASSTHROUGH_VAR"));
    assert!(
        passed_keys.iter().any(|k| if cfg!(windows) {
            k.eq_ignore_ascii_case("PATH")
        } else {
            *k == "PATH"
        }),
        "expected PATH in env_passed_keys, got: {passed_keys:?}"
    );
    assert!(!passed_keys.contains(&"AWS_SECRET_ACCESS_KEY"));
    assert!(!passed_keys.contains(&"OPENAI_API_KEY"));
    assert!(!passed_keys.contains(&"ARLOG_PASSPHRASE"));
    assert!(!passed_keys.contains(&"ORDINARY_INHERIT_VAR"));
    assert!(
        proof_ev.get("hint").is_none(),
        "GREEN proof must not emit hint"
    );

    let output = proof_ev["payload"]["output_snippet"].as_str().unwrap_or("");
    assert!(output.contains("ENV_CHECK:AWS_SECRET_ACCESS_KEY=<UNSET>"));
    assert!(output.contains("ENV_CHECK:OPENAI_API_KEY=<UNSET>"));
    assert!(output.contains("ENV_CHECK:ARLOG_PASSPHRASE=<UNSET>"));
    assert!(output.contains("ENV_CHECK:DUMMY_DENIED_VAR=<UNSET>"));
    assert!(output.contains("ENV_CHECK:ORDINARY_INHERIT_VAR=<UNSET>"));
    assert!(output.contains("ENV_CHECK:CUSTOM_PASSTHROUGH_VAR=pt-visible-42"));

    // Verify arlog_get_proof_detail exposes env_scrubbed and env_passed_keys
    let detail = mcp_tool_payload(&responses[2]);
    assert_eq!(detail["env_scrubbed"], true);
    assert!(
        detail["env_passed_keys"]
            .as_array()
            .expect("detail keys")
            .iter()
            .any(|v| v == "CUSTOM_PASSTHROUGH_VAR")
    );
    assert!(detail.get("hint").is_none());

    // Confirm raw events.jsonl never contains any secret values
    let sessions_dir = ws.join(".arlog").join("sessions");
    let session_entry = fs::read_dir(&sessions_dir)
        .expect("read sessions dir")
        .next()
        .expect("session dir")
        .expect("entry");
    let raw_events = fs::read_to_string(
        session_entry
            .path()
            .join("branches")
            .join("main")
            .join("events.jsonl"),
    )
    .expect("read events.jsonl");
    assert!(!raw_events.contains("aws-secret-value-never-leak"));
    assert!(!raw_events.contains("sk-openai-secret-never-leak"));
    assert!(!raw_events.contains("arlog-passphrase-never-leak"));

    // Phase B: Inherit mode — exposes ORDINARY_INHERIT_VAR, still strips ARLOG_PASSPHRASE & DUMMY_*
    cfg.proof_env = ProofEnvPolicy {
        mode: ProofEnvMode::Inherit,
        passthrough: vec![],
        extra_deny: vec!["DUMMY_*".to_owned(), "*_KEY".to_owned()],
    };
    write_config(ws, &cfg);

    let inherit_responses = run_mcp_session(
        ws,
        &host_envs,
        &[
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"arlog_run_proof","arguments":{"task":"t-inherit","program":helper_exe,"args":["--exact","helper_dump_probe_env_green","--nocapture","--ignored"]}}}),
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"arlog_get_audit_digest","arguments":{}}}),
        ],
    );
    let inherit_ev = mcp_tool_payload(&inherit_responses[1]);
    assert_eq!(inherit_ev["payload"]["env_scrubbed"], false);
    assert!(
        inherit_ev["payload"].get("env_passed_keys").is_none(),
        "inherit mode must omit env_passed_keys"
    );
    let inherit_out = inherit_ev["payload"]["output_snippet"]
        .as_str()
        .unwrap_or("");
    assert!(inherit_out.contains("ENV_CHECK:ORDINARY_INHERIT_VAR=ordinary-inherit-99"));
    assert!(inherit_out.contains("ENV_CHECK:ARLOG_PASSPHRASE=<UNSET>"));
    assert!(inherit_out.contains("ENV_CHECK:DUMMY_DENIED_VAR=<UNSET>"));
    assert!(inherit_out.contains("ENV_CHECK:AWS_SECRET_ACCESS_KEY=<UNSET>"));
    assert!(inherit_out.contains("ENV_CHECK:OPENAI_API_KEY=<UNSET>"));

    // Audit digest reports PROOF_ENV_UNSCRUBBED (MEDIUM) for t-inherit
    let digest = mcp_tool_payload(&inherit_responses[2]);
    let flags = digest["risk_flags"].as_array().expect("risk_flags array");
    assert!(
        flags.iter().any(|f| {
            f["code"] == "PROOF_ENV_UNSCRUBBED"
                && f["severity"] == "MEDIUM"
                && f["task"] == "t-inherit"
        }),
        "expected PROOF_ENV_UNSCRUBBED flag, got: {flags:?}"
    );
}

#[test]
fn oracle_7_red_proof_hint_in_cli_mcp_and_proof_detail_without_mutating_snippet() {
    let tmp = TempDir::new().expect("tempdir");
    let ws = tmp.path();
    init_workspace(ws);

    let helper_exe = current_exe_str();
    let mut cfg = Config {
        allowlist: vec![AllowlistRule {
            program: helper_exe.clone(),
            allowed_arg_prefixes: vec!["--exact helper_dump_probe_env_red".to_owned()],
            timeout_secs: Some(30),
        }],
        ..Config::default()
    };
    cfg.proof_suites.insert(
        "failing".to_owned(),
        vec![ProofSuiteStep {
            program: helper_exe.clone(),
            args: vec![
                "--exact".to_owned(),
                "helper_dump_probe_env_red".to_owned(),
                "--nocapture".to_owned(),
                "--ignored".to_owned(),
            ],
            timeout_secs: Some(30),
        }],
    );
    write_config(ws, &cfg);

    // 1) CLI `arlog prove` under scrub emits hint on stderr
    let cli_out = Command::new(arlog_bin())
        .args([
            "--workspace",
            &ws.to_string_lossy(),
            "prove",
            "--task",
            "t-red",
            "--allow-red",
            "--",
            &helper_exe,
            "--exact",
            "helper_dump_probe_env_red",
            "--nocapture",
            "--ignored",
        ])
        .output()
        .expect("run arlog prove");
    assert!(cli_out.status.success());
    let stderr_str = String::from_utf8_lossy(&cli_out.stderr);
    assert!(
        stderr_str.contains(PROOF_ENV_SCRUB_RED_HINT),
        "expected CLI stderr hint, got: {stderr_str}"
    );

    // 2) MCP arlog_run_proof, arlog_run_proof_suite, and arlog_get_proof_detail emit hint
    //    without mutating persisted output_snippet
    let responses = run_mcp_session(
        ws,
        &[],
        &[
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"arlog_run_proof","arguments":{"task":"t-red","program":helper_exe,"args":["--exact","helper_dump_probe_env_red","--nocapture","--ignored"]}}}),
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"arlog_run_proof_suite","arguments":{"task":"t-red","suite":"failing"}}}),
            json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"arlog_get_proof_detail","arguments":{"seq":2}}}),
        ],
    );
    let run_proof_res = mcp_tool_payload(&responses[1]);
    assert_eq!(run_proof_res["hint"], PROOF_ENV_SCRUB_RED_HINT);
    assert!(
        !run_proof_res["payload"]["output_snippet"]
            .as_str()
            .unwrap_or("")
            .contains(PROOF_ENV_SCRUB_RED_HINT),
        "persisted output_snippet must not contain ephemeral hint"
    );

    let suite_res = mcp_tool_payload(&responses[2]);
    assert_eq!(suite_res["passed"], false);
    assert_eq!(suite_res["hint"], PROOF_ENV_SCRUB_RED_HINT);

    let detail_res = mcp_tool_payload(&responses[3]);
    assert_eq!(detail_res["hint"], PROOF_ENV_SCRUB_RED_HINT);
    assert!(
        !detail_res["content"]
            .as_str()
            .unwrap_or("")
            .contains(PROOF_ENV_SCRUB_RED_HINT)
    );

    // 3) Under inherit mode, RED proof omits hint
    cfg.proof_env.mode = ProofEnvMode::Inherit;
    write_config(ws, &cfg);
    let inherit_red = run_mcp_session(
        ws,
        &[],
        &[
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"arlog_run_proof","arguments":{"task":"t-red","program":helper_exe,"args":["--exact","helper_dump_probe_env_red","--nocapture","--ignored"]}}}),
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"arlog_get_proof_detail","arguments":{"seq":4}}}),
        ],
    );
    assert!(mcp_tool_payload(&inherit_red[1]).get("hint").is_none());
    assert!(mcp_tool_payload(&inherit_red[2]).get("hint").is_none());
}

#[test]
fn oracle_8_toolchain_probe_env_parity_and_v1_v2_blake3_chain_compat() {
    let tmp = TempDir::new().expect("tempdir");
    // OsEnvironmentProvider and probe_command_first_line_with_env reject invalid policies fail-closed
    let bad_policy = ProofEnvPolicy {
        mode: ProofEnvMode::Scrub,
        passthrough: vec!["LD_PRELOAD".to_owned()],
        extra_deny: vec![],
    };
    assert!(
        OsEnvironmentProvider::new(tmp.path())
            .with_proof_env(bad_policy.clone())
            .is_err()
    );
    assert!(
        probe_command_first_line_with_env(
            tmp.path(),
            &current_exe_str(),
            &[
                "--exact",
                "helper_dump_probe_env_green",
                "--nocapture",
                "--ignored",
            ],
            5,
            &bad_policy,
        )
        .is_none(),
        "invalid passthrough policy must fail closed in probe_command_first_line_with_env"
    );

    let bad_multi_star = ProofEnvPolicy {
        mode: ProofEnvMode::Inherit,
        passthrough: vec![],
        extra_deny: vec!["*SECRET*".to_owned()],
    };
    assert!(
        probe_command_first_line_with_env(
            tmp.path(),
            &current_exe_str(),
            &[
                "--exact",
                "helper_dump_probe_env_green",
                "--nocapture",
                "--ignored",
            ],
            5,
            &bad_multi_star,
        )
        .is_none(),
        "malformed multi-wildcard extra_deny must fail closed in probe_command_first_line_with_env"
    );

    // Real env-parity probe test via isolated subprocess (Unix `printenv` checks exact forwarded/stripped vars)
    #[cfg(unix)]
    {
        let status = Command::new(current_exe_str())
            .args([
                "--exact",
                "helper_verify_probe_env_isolation",
                "--nocapture",
                "--ignored",
            ])
            .env("CUSTOM_PASSTHROUGH_VAR", "probe-pt-ok")
            .env("ARLOG_PASSPHRASE", "probe-secret-passphrase")
            .env("AWS_SECRET_ACCESS_KEY", "probe-aws-secret")
            .env("LC_ALL", "fr_FR.UTF-8")
            .status()
            .expect("run probe env isolation helper");
        assert!(status.success(), "probe env isolation helper failed");
    }

    // Pre-v2.2 legacy Proof JSON without env_scrubbed/env_passed_keys verifies identically
    let legacy_proof_json = json!({
        "schema_version": SCHEMA_VERSION_V1,
        "id": "01ARZ3NDEKTSV4RRFFQ69G5FAV",
        "seq": 1,
        "ts": "2026-12-09T12:00:00Z",
        "session": "2026-12-09-001",
        "branch": "main",
        "actor": VERIFIER_ACTOR,
        "prev_hash": GENESIS_HASH,
        "hash": "",
        "type": "proof",
        "payload": {
            "task": "legacy-task",
            "cmd": "cargo test",
            "exit_code": 0,
            "stage": "GREEN",
            "output_snippet": "ok",
            "verified_by_os": true
        }
    });
    let mut ev: Event =
        serde_json::from_value(legacy_proof_json).expect("deserialize legacy proof");
    let hasher = Blake3Hasher;
    ev.hash = hasher.compute_event_hash(&ev).expect("compute hash");
    assert!(hasher.verify_event_hash(&ev).expect("verify hash"));

    // Serialized detail omits env_scrubbed & env_passed_keys for legacy proof
    let detail_json = serde_json::to_value(&ev.detail).expect("serialize legacy detail");
    assert!(detail_json["payload"].get("env_scrubbed").is_none());
    assert!(detail_json["payload"].get("env_passed_keys").is_none());

    // Equivalent manually constructed struct produces identical hash
    let manual = Event {
        detail: EventDetail::Proof {
            task: "legacy-task".to_owned(),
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
        ..ev.clone()
    };
    assert_eq!(
        hasher.compute_event_hash(&manual).expect("manual hash"),
        ev.hash
    );

    // Forged event with env_scrubbed=None + non-empty env_passed_keys is rejected by envelope validation
    let mut forged = manual;
    if let EventDetail::Proof {
        env_passed_keys, ..
    } = &mut forged.detail
    {
        env_passed_keys.push("PATH".to_owned());
    }
    assert!(forged.validate_envelope().is_err());
}

#[cfg(unix)]
#[test]
#[ignore]
fn helper_verify_probe_env_isolation() {
    let tmp = TempDir::new().expect("tempdir");
    let scrub_policy = ProofEnvPolicy {
        mode: ProofEnvMode::Scrub,
        passthrough: vec!["CUSTOM_PASSTHROUGH_VAR".to_owned()],
        extra_deny: vec![],
    };
    assert_eq!(
        probe_command_first_line_with_env(
            tmp.path(),
            "printenv",
            &["CUSTOM_PASSTHROUGH_VAR"],
            5,
            &scrub_policy,
        )
        .as_deref(),
        Some("probe-pt-ok")
    );
    assert_eq!(
        probe_command_first_line_with_env(
            tmp.path(),
            "printenv",
            &["AWS_SECRET_ACCESS_KEY"],
            5,
            &scrub_policy,
        ),
        None
    );
    assert_eq!(
        probe_command_first_line_with_env(
            tmp.path(),
            "printenv",
            &["ARLOG_PASSPHRASE"],
            5,
            &scrub_policy,
        ),
        None
    );
    assert_eq!(
        probe_command_first_line_with_env(tmp.path(), "printenv", &["LC_ALL"], 5, &scrub_policy)
            .as_deref(),
        Some("C")
    );
    // Inherit mode still strips ARLOG_PASSPHRASE
    let inherit_policy = ProofEnvPolicy {
        mode: ProofEnvMode::Inherit,
        passthrough: vec![],
        extra_deny: vec![],
    };
    assert_eq!(
        probe_command_first_line_with_env(
            tmp.path(),
            "printenv",
            &["ARLOG_PASSPHRASE"],
            5,
            &inherit_policy,
        ),
        None
    );
    assert_eq!(
        probe_command_first_line_with_env(
            tmp.path(),
            "printenv",
            &["AWS_SECRET_ACCESS_KEY"],
            5,
            &inherit_policy,
        )
        .as_deref(),
        Some("probe-aws-secret")
    );
}

#[test]
fn redteam_cli_exit_codes_suite_hint_and_audit_grouping() {
    let tmp = TempDir::new().expect("tempdir");
    let ws = tmp.path();
    init_workspace(ws);

    // 1) Invalid Hard Deny in config.json exits with EXIT_USAGE (2)
    let mut bad_cfg = Config::default();
    bad_cfg.proof_env.passthrough.push("LD_PRELOAD".to_owned());
    write_config(ws, &bad_cfg);
    let bad_out = Command::new(arlog_bin())
        .args(["--workspace", &ws.to_string_lossy(), "status"])
        .output()
        .expect("run arlog status on invalid config");
    assert_eq!(bad_out.status.code(), Some(2));

    // 2) CLI `arlog prove --suite failing` without `--allow-red` exits 3 and prints hint to stderr
    let helper_exe = current_exe_str();
    let mut cfg = Config {
        allowlist: vec![AllowlistRule {
            program: helper_exe.clone(),
            allowed_arg_prefixes: vec![
                "--exact helper_dump_probe_env_green".to_owned(),
                "--exact helper_dump_probe_env_red".to_owned(),
            ],
            timeout_secs: Some(30),
        }],
        ..Config::default()
    };
    cfg.proof_suites.insert(
        "failing".to_owned(),
        vec![ProofSuiteStep {
            program: helper_exe.clone(),
            args: vec![
                "--exact".to_owned(),
                "helper_dump_probe_env_red".to_owned(),
                "--nocapture".to_owned(),
                "--ignored".to_owned(),
            ],
            timeout_secs: Some(30),
        }],
    );
    write_config(ws, &cfg);

    let suite_out = Command::new(arlog_bin())
        .args([
            "--workspace",
            &ws.to_string_lossy(),
            "prove",
            "--task",
            "t-suite",
            "--suite",
            "failing",
        ])
        .output()
        .expect("run arlog prove --suite");
    assert_eq!(suite_out.status.code(), Some(3));
    assert!(
        String::from_utf8_lossy(&suite_out.stderr).contains(PROOF_ENV_SCRUB_RED_HINT),
        "CLI suite RED under scrub must emit hint"
    );

    // 3) Under inherit mode, CLI RED omits hint and 2x inherit proofs group in audit digest
    cfg.proof_env.mode = ProofEnvMode::Inherit;
    write_config(ws, &cfg);

    let inherit_cli = Command::new(arlog_bin())
        .args([
            "--workspace",
            &ws.to_string_lossy(),
            "prove",
            "--task",
            "t-group",
            "--allow-red",
            "--",
            &helper_exe,
            "--exact",
            "helper_dump_probe_env_red",
            "--nocapture",
            "--ignored",
        ])
        .output()
        .expect("run inherit prove 1");
    assert!(inherit_cli.status.success());
    assert!(
        !String::from_utf8_lossy(&inherit_cli.stderr).contains(PROOF_ENV_SCRUB_RED_HINT),
        "CLI RED under inherit must omit scrub hint"
    );

    let resp = run_mcp_session(
        ws,
        &[],
        &[
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"arlog_run_proof","arguments":{"task":"t-group","program":helper_exe,"args":["--exact","helper_dump_probe_env_green","--nocapture","--ignored"]}}}),
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"arlog_get_audit_digest","arguments":{"task":"t-group"}}}),
        ],
    );
    let digest = mcp_tool_payload(&resp[2]);
    let flags = digest["risk_flags"].as_array().expect("risk_flags");
    let flag = flags
        .iter()
        .find(|f| f["code"] == "PROOF_ENV_UNSCRUBBED" && f["task"] == "t-group")
        .expect("grouped PROOF_ENV_UNSCRUBBED flag");
    assert!(
        flag["detail"].as_str().unwrap_or("").starts_with("2x "),
        "expected grouped 2x detail, got: {flag}"
    );
}
