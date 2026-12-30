use std::fs;
use std::io::{self, Cursor, Write};
use std::path::Path;

use arlog::adapters::inbound::cli::{
    EXIT_INTEGRITY, EXIT_OK, EXIT_USAGE, run_cli, skill::EMBEDDED_ARLOG_OPS_SKILL,
};
use arlog::adapters::inbound::mcp::{McpServerConfig, serve_mcp_with_config};
use arlog::adapters::outbound::{Blake3Hasher, FileStore, SystemClock};
use arlog::core::domain::{
    AuthorityTier, DEFAULT_BRANCH, Event, EventDetail, GitStateBinding, MAX_EMBEDDED_SKILL_BYTES,
    MAX_HANDOFF_BUDGET_BYTES, MAX_MCP_INSTRUCTIONS_BYTES, ProofStage, SCHEMA_VERSION_V1,
    SecurityViolation, TaskStatus, UntrackedPolicy, VERIFIER_ACTOR,
};
use arlog::core::ports::{Hasher, LedgerStore, LedgerWriteTx};
use arlog::core::services::{
    AuditContext, AuditDigestRequest, TAIL_CSV_HEADER, build_audit_digest,
};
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

fn append_direct_event(
    store: &FileStore<Blake3Hasher, SystemClock>,
    branch: &str,
    actor: &str,
    model_id: Option<&str>,
    detail: EventDetail,
) -> Event {
    let hasher = Blake3Hasher;
    store
        .with_write_tx(branch, |tx| {
            let mut state = tx.load_state()?;
            let mut ev = Event {
                schema_version: SCHEMA_VERSION_V1,
                id: format!("01TESTSEQ{:017}", state.last_seq + 1),
                seq: state.last_seq + 1,
                ts: format!("2026-12-07T04:00:{:02}Z", (state.last_seq + 1) % 60),
                session: tx.session_id().to_owned(),
                branch: tx.branch().to_owned(),
                actor: actor.to_owned(),
                model_id: model_id.map(str::to_owned),
                machine_id: None,
                attestation: None,
                prev_hash: state.last_hash.clone(),
                hash: String::new(),
                detail,
            };
            ev.hash = hasher.compute_event_hash(&ev)?;
            let line = serde_json::to_vec(&ev).expect("serialize ev");
            tx.append_event(&ev, &line)?;
            state.apply_event(&ev);
            tx.save_state(&state)?;
            Ok(ev)
        })
        .expect("append direct event")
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
fn o1_filtered_tail_post_filter_limit_and_validation() {
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();
    assert_eq!(
        run_cli_capture(&["arlog", "init", "--no-mcp-json"], root).0,
        EXIT_OK
    );

    let store = FileStore::new(root, Blake3Hasher, SystemClock::new());
    // Seed events for t1 early, then flood with t2 events so raw tail(-n 2) would miss t1.
    append_direct_event(
        &store,
        DEFAULT_BRANCH,
        "agent-a",
        Some("model-1"),
        EventDetail::Rationale {
            task: Some("t1".to_owned()),
            decision: "D1".to_owned(),
            reason: "First t1 rationale".to_owned(),
        },
    );
    append_direct_event(
        &store,
        DEFAULT_BRANCH,
        VERIFIER_ACTOR,
        None,
        EventDetail::Proof {
            task: "t1".to_owned(),
            cmd: "cargo test".to_owned(),
            exit_code: 1,
            stage: ProofStage::Red,
            output_snippet: "failed".to_owned(),
            verified_by_os: true,
            duration_ms: Some(120),
            output_bytes: Some(6),
            output_blake3: None,
            git_state: Some(GitStateBinding::NotAGitRepo),
            env_fingerprint: None,
            env_scrubbed: None,
            env_passed_keys: Vec::new(),
            cmd_blake3: None,
        },
    );
    append_direct_event(
        &store,
        DEFAULT_BRANCH,
        VERIFIER_ACTOR,
        None,
        EventDetail::Proof {
            task: "t1".to_owned(),
            cmd: "cargo test".to_owned(),
            exit_code: 0,
            stage: ProofStage::Green,
            output_snippet: "ok".to_owned(),
            verified_by_os: true,
            duration_ms: Some(100),
            output_bytes: Some(2),
            output_blake3: None,
            git_state: Some(GitStateBinding::NotAGitRepo),
            env_fingerprint: None,
            env_scrubbed: None,
            env_passed_keys: Vec::new(),
            cmd_blake3: None,
        },
    );
    for idx in 0..5 {
        append_direct_event(
            &store,
            DEFAULT_BRANCH,
            "agent-b",
            Some("model-2"),
            EventDetail::FileDiff {
                task: Some("t2".to_owned()),
                path: format!("src/f{idx}.rs"),
                paths: Vec::new(),
                added: 10,
                removed: 1,
                summary: format!("change {idx}"),
            },
        );
    }

    // Post-filter limit: last 2 matching events for task t1 (seqs #2 and #3) despite 5 newer t2 events
    let (code, out, err) = run_cli_capture(
        &[
            "arlog",
            "tail",
            "--type",
            "rationale,proof",
            "--task",
            "t1",
            "-n",
            "2",
            "--json",
        ],
        root,
    );
    assert_eq!(code, EXIT_OK, "stderr: {err}");
    let lines: Vec<Value> = out
        .lines()
        .map(|l| serde_json::from_str(l).expect("jsonl"))
        .collect();
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0]["seq"], 2);
    assert_eq!(lines[1]["seq"], 3);

    // --stage filters strictly Proof events of that stage
    let (code, out, _) = run_cli_capture(&["arlog", "tail", "--stage", "red", "--json"], root);
    assert_eq!(code, EXIT_OK);
    let red_lines: Vec<Value> = out
        .lines()
        .map(|l| serde_json::from_str(l).expect("jsonl"))
        .collect();
    assert_eq!(red_lines.len(), 1);
    assert_eq!(red_lines[0]["seq"], 2);

    // --actor filter
    let (code, out, _) = run_cli_capture(&["arlog", "tail", "--actor", "agent-a", "--json"], root);
    assert_eq!(code, EXIT_OK);
    assert_eq!(out.lines().count(), 1);

    // Zero matches exits 0 with empty output (and header-only under --csv)
    let (code, out, _) = run_cli_capture(&["arlog", "tail", "--task", "nonexistent"], root);
    assert_eq!(code, EXIT_OK);
    assert!(out.is_empty());

    let (code, out, _) =
        run_cli_capture(&["arlog", "tail", "--task", "nonexistent", "--csv"], root);
    assert_eq!(code, EXIT_OK);
    assert_eq!(out.trim(), TAIL_CSV_HEADER);

    // Invalid filter flags fail fast with EXIT_USAGE (2)
    assert_eq!(
        run_cli_capture(&["arlog", "tail", "--type", "bogus"], root).0,
        EXIT_USAGE
    );
    assert_eq!(
        run_cli_capture(&["arlog", "tail", "--stage", "yellow"], root).0,
        EXIT_USAGE
    );
    assert_eq!(
        run_cli_capture(&["arlog", "tail", "--json", "--csv"], root).0,
        EXIT_USAGE
    );
}

#[test]
fn o2_tail_csv_rfc4180_and_formula_injection_hygiene() {
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();
    assert_eq!(
        run_cli_capture(&["arlog", "init", "--no-mcp-json"], root).0,
        EXIT_OK
    );

    let store = FileStore::new(root, Blake3Hasher, SystemClock::new());
    let payloads = [
        "=CMD|'/C calc'!A0",
        "+1+1",
        "-2+3",
        "@SUM(A1:A2)",
        "\t=1+1",
        "\u{FEFF}=HYPERLINK(\"http://evil\",\"click\")",
        "\x1b[31m=CMD|'/C calc'!A0",
        "plain, \"quoted\" text",
    ];
    for (idx, text) in payloads.iter().enumerate() {
        append_direct_event(
            &store,
            DEFAULT_BRANCH,
            "agent-csv",
            None,
            EventDetail::Rationale {
                task: Some(format!("task-{idx}")),
                decision: (*text).to_owned(),
                reason: "formula test".to_owned(),
            },
        );
    }

    let (code, out, err) =
        run_cli_capture(&["arlog", "--tz", "UTC", "tail", "--csv", "-n", "20"], root);
    assert_eq!(code, EXIT_OK, "stderr: {err}");
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines[0], TAIL_CSV_HEADER);
    assert_eq!(lines.len(), 1 + payloads.len());

    assert!(lines[1].ends_with(",'=CMD|'/C calc'!A0"));
    assert!(lines[2].ends_with(",'+1+1"));
    assert!(lines[3].ends_with(",'-2+3"));
    assert!(lines[4].ends_with(",'@SUM(A1:A2)"));
    assert!(lines[5].ends_with(",'=1+1"));
    assert!(lines[6].contains("\"'=HYPERLINK(\"\"http://evil\"\",\"\"click\"\")\""));
    assert!(!lines[6].contains('\u{FEFF}'));
    assert!(lines[7].ends_with(",'=CMD|'/C calc'!A0"));
    assert!(!lines[7].contains("[31m"));
    assert!(lines[8].ends_with(",\"plain, \"\"quoted\"\" text\""));
    // ISO timestamp starts with digit so it is not formula-prefixed
    assert!(lines[1].contains(",2026-12-07T04:00:"));
}

#[test]
fn o3_stats_text_and_json_telemetry_and_stale_checks() {
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();
    assert_eq!(
        run_cli_capture(&["arlog", "init", "--no-mcp-json"], root).0,
        EXIT_OK
    );

    let store = FileStore::new(root, Blake3Hasher, SystemClock::new());
    // Create an open task at seq #1 that will become stale after >= 10 subsequent events.
    append_direct_event(
        &store,
        DEFAULT_BRANCH,
        "agent-1",
        Some("gemini-4"),
        EventDetail::StateUpdate {
            task: "stale-task".to_owned(),
            status: TaskStatus::Pending,
            evidence: None,
            note: Some("opened early".to_owned()),
            artifacts: Vec::new(),
            spec_path: None,
            context_files: Vec::new(),
            depends_on: Vec::new(),
            claim: None,
        },
    );
    // Write session.md at seq #1 so subsequent events make it stale
    let (code, _, err) = run_cli_capture(&["arlog", "report", "--write"], root);
    assert_eq!(code, EXIT_OK, "report write stderr: {err}");

    // Add 10+ more events including a RED proof, GREEN proof, and COMPLETED task
    for i in 0..8 {
        append_direct_event(
            &store,
            DEFAULT_BRANCH,
            "agent-1",
            Some("gemini-4"),
            EventDetail::Rationale {
                task: Some("active-task".to_owned()),
                decision: format!("Decision {i}"),
                reason: "Progress note".to_owned(),
            },
        );
    }
    append_direct_event(
        &store,
        DEFAULT_BRANCH,
        VERIFIER_ACTOR,
        None,
        EventDetail::Proof {
            task: "active-task".to_owned(),
            cmd: "cargo test".to_owned(),
            exit_code: 1,
            stage: ProofStage::Red,
            output_snippet: "err".to_owned(),
            verified_by_os: true,
            duration_ms: Some(200),
            output_bytes: Some(3),
            output_blake3: None,
            git_state: Some(GitStateBinding::NotAGitRepo),
            env_fingerprint: None,
            env_scrubbed: None,
            env_passed_keys: Vec::new(),
            cmd_blake3: None,
        },
    );
    let green = append_direct_event(
        &store,
        DEFAULT_BRANCH,
        VERIFIER_ACTOR,
        None,
        EventDetail::Proof {
            task: "active-task".to_owned(),
            cmd: "cargo test".to_owned(),
            exit_code: 0,
            stage: ProofStage::Green,
            output_snippet: "ok".to_owned(),
            verified_by_os: true,
            duration_ms: Some(400),
            output_bytes: Some(2),
            output_blake3: None,
            git_state: Some(GitStateBinding::NotAGitRepo),
            env_fingerprint: None,
            env_scrubbed: None,
            env_passed_keys: Vec::new(),
            cmd_blake3: None,
        },
    );
    append_direct_event(
        &store,
        DEFAULT_BRANCH,
        "agent-1",
        Some("gemini-4"),
        EventDetail::StateUpdate {
            task: "active-task".to_owned(),
            status: TaskStatus::Completed,
            evidence: Some(arlog::core::domain::CompletionEvidence::Proof { seq: green.seq }),
            note: Some("done".to_owned()),
            artifacts: Vec::new(),
            spec_path: None,
            context_files: Vec::new(),
            depends_on: Vec::new(),
            claim: None,
        },
    );

    let (code, json_out, err) = run_cli_capture(&["arlog", "stats", "--json"], root);
    assert_eq!(code, EXIT_OK, "stats json stderr: {err}");
    let stats: Value = serde_json::from_str(&json_out).expect("parse stats json");
    assert_eq!(stats["halted"], false);
    assert_eq!(stats["total_events"], 12);
    let sum_bytes: u64 = stats["by_type"]
        .as_array()
        .expect("by_type array")
        .iter()
        .map(|entry| entry["bytes"].as_u64().expect("bytes"))
        .sum();
    assert_eq!(
        sum_bytes,
        stats["total_serialized_bytes"]
            .as_u64()
            .expect("total bytes")
    );
    assert_eq!(stats["tasks"]["total"], 2);
    assert_eq!(stats["tasks"]["completed"], 1);
    assert_eq!(stats["tasks"]["pending"], 1);
    assert_eq!(stats["tasks"]["stale_open"], json!(["stale-task"]));
    assert_eq!(stats["proofs"]["total"], 2);
    assert_eq!(stats["proofs"]["green"], 1);
    assert_eq!(stats["proofs"]["red"], 1);
    assert_eq!(stats["proofs"]["avg_duration_ms"], 300);
    assert_eq!(stats["handoff"]["max_bytes"], MAX_HANDOFF_BUDGET_BYTES);
    assert!(stats["handoff"]["bytes"].as_u64().unwrap_or(0) > 0);
    assert_eq!(stats["session_md"]["exists"], true);
    assert_eq!(stats["session_md"]["last_seq"], 1);
    assert_eq!(stats["session_md"]["stale"], true);
    assert_eq!(stats["actors"], json!(["agent-1"]));
    assert_eq!(stats["models"], json!(["gemini-4"]));

    // Human-readable text mode
    let (code, text_out, err) = run_cli_capture(&["arlog", "stats"], root);
    assert_eq!(code, EXIT_OK, "stats text stderr: {err}");
    assert!(text_out.contains("=== arlog Ledger Stats ==="));
    assert!(text_out.contains("stale_open: stale-task"));
    assert!(text_out.contains("STALE (at #1, tip #12)"));
}

#[test]
fn o4_mcp_read_only_isolation_and_in_memory_branch_switch() {
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();
    assert_eq!(
        run_cli_capture(&["arlog", "init", "--no-mcp-json"], root).0,
        EXIT_OK
    );
    assert_eq!(
        run_cli_capture(&["arlog", "goal", "Ship Slice 17"], root).0,
        EXIT_OK
    );
    assert_eq!(
        run_cli_capture(
            &["arlog", "fork", "--at", "1", "--name", "audit-branch"],
            root
        )
        .0,
        EXIT_OK
    );

    // 1. CLI startup fails fast on --read-only combined with --default-actor or --model-id (0 stdout bytes)
    let (code, out, err) = run_cli_capture(
        &["arlog", "mcp", "--read-only", "--default-actor", "bot"],
        root,
    );
    assert_eq!(code, EXIT_USAGE);
    assert!(out.is_empty());
    assert!(!err.is_empty());

    let mut bad_stdout = Vec::new();
    let mut bad_stderr = Vec::new();
    let bad_code = serve_mcp_with_config(
        root.to_path_buf(),
        None,
        McpServerConfig {
            tz_override: None,
            default_actor: None,
            default_model_id: Some("model-x".to_owned()),
            read_only: true,
        },
        Cursor::new(Vec::new()),
        &mut bad_stdout,
        &mut bad_stderr,
    );
    assert_eq!(bad_code, EXIT_USAGE);
    assert!(bad_stdout.is_empty());
    assert!(!bad_stderr.is_empty());

    let head_before = fs::read_to_string(root.join(".arlog/HEAD")).expect("read HEAD");

    // 2. Read-only MCP session: inspect tools/list, reject all 5 mutating tools, allow in-memory switch
    let (code, resps, err) = mcp_roundtrip(
        root,
        McpServerConfig {
            read_only: true,
            ..McpServerConfig::default()
        },
        &[
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"arlog_append_event","arguments":{"type":"rationale","payload":{"decision":"X","reason":"Y"}}}}),
            json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"arlog_run_proof","arguments":{"task":"t","program":"cargo","args":["test"]}}}),
            json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"arlog_run_proof_suite","arguments":{"task":"t","suite":"default"}}}),
            json!({"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"arlog_request_human","arguments":{"request_id":"r1","task":"t","intent":"INFORM","question":"q"}}}),
            json!({"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"arlog_record_decision","arguments":{"decision":"d","rationale":"r"}}}),
            json!({"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"arlog_get_branch_state","arguments":{"branch":"audit-branch","switch":true}}}),
            json!({"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"arlog_get_audit_digest","arguments":{}}}),
        ],
    );
    assert_eq!(code, EXIT_OK, "mcp stderr: {err}");

    let instructions = resps[0]["result"]["instructions"]
        .as_str()
        .expect("instructions");
    assert!(instructions.contains("READ-ONLY"));
    assert!(instructions.len() <= MAX_MCP_INSTRUCTIONS_BYTES);

    let tool_names: Vec<&str> = resps[1]["result"]["tools"]
        .as_array()
        .expect("tools array")
        .iter()
        .map(|t| t["name"].as_str().expect("tool name"))
        .collect();
    assert_eq!(
        tool_names,
        vec![
            "arlog_get_state",
            "arlog_get_recent_events",
            "arlog_verify_chain",
            "arlog_get_branch_state",
            "arlog_get_audit_digest",
            "arlog_get_proof_detail",
        ]
    );

    // Every mutating tool is hard-rejected with READ_ONLY_MODE
    for resp in &resps[2..=6] {
        assert_eq!(resp["result"]["isError"], true);
        let payload = parse_tool_text_json(resp);
        assert_eq!(payload["code"], "READ_ONLY_MODE");
        assert!(
            payload["remediation"]
                .as_str()
                .is_some_and(|r| !r.is_empty() && r.len() <= 256)
        );
    }

    // In-memory branch switch succeeds without modifying .arlog/HEAD
    assert_eq!(resps[7]["result"]["isError"], false);
    let switched = parse_tool_text_json(&resps[7]);
    assert_eq!(switched["active_branch"], "audit-branch");
    assert_eq!(switched["switched"], true);
    let head_after = fs::read_to_string(root.join(".arlog/HEAD")).expect("read HEAD");
    assert_eq!(head_before, head_after);

    // Subsequent digest uses the switched in-memory branch
    assert_eq!(resps[8]["result"]["isError"], false);
    let digest = parse_tool_text_json(&resps[8]);
    assert_eq!(digest["branch"], "audit-branch");
    assert_eq!(digest["integrity_ok"], true);
}

#[test]
fn o5_audit_digest_risk_flags_and_strict_char_budget() {
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();
    assert_eq!(
        run_cli_capture(&["arlog", "init", "--no-mcp-json"], root).0,
        EXIT_OK
    );

    let store = FileStore::new(root, Blake3Hasher, SystemClock::new());
    // 1. Stale open task
    append_direct_event(
        &store,
        DEFAULT_BRANCH,
        "solo-agent",
        Some("model-a"),
        EventDetail::StateUpdate {
            task: "stale-t".to_owned(),
            status: TaskStatus::Pending,
            evidence: None,
            note: Some("stuck".to_owned()),
            artifacts: Vec::new(),
            spec_path: None,
            context_files: Vec::new(),
            depends_on: Vec::new(),
            claim: None,
        },
    );
    // 2. Unverified proof + mutated + truncated + dirty git state
    append_direct_event(
        &store,
        DEFAULT_BRANCH,
        VERIFIER_ACTOR,
        None,
        EventDetail::Proof {
            task: "risky-t".to_owned(),
            cmd: "cargo test".to_owned(),
            exit_code: 1,
            stage: ProofStage::Red,
            output_snippet: "boom 1".to_owned(),
            verified_by_os: false,
            duration_ms: Some(10),
            output_bytes: Some(6),
            output_blake3: None,
            git_state: Some(GitStateBinding::Git {
                head_sha: Some("a".repeat(40)),
                is_dirty: true,
                working_tree_digest: "0".repeat(64),
                untracked_policy: UntrackedPolicy::IncludeContent,
                digest_truncated: true,
                mutated_during_proof: true,
                truncation_reasons: Vec::new(),
                truncated_paths: Vec::new(),
            }),
            env_fingerprint: None,
            env_scrubbed: None,
            env_passed_keys: Vec::new(),
            cmd_blake3: None,
        },
    );
    // 3. Two more RED proofs (total 3 -> HIGH_RETRY_LOOP + FAILED_PROOF_UNRECOVERED) + non-git
    for i in 2..=3 {
        append_direct_event(
            &store,
            DEFAULT_BRANCH,
            VERIFIER_ACTOR,
            None,
            EventDetail::Proof {
                task: "risky-t".to_owned(),
                cmd: "cargo test".to_owned(),
                exit_code: 1,
                stage: ProofStage::Red,
                output_snippet: format!("boom {i}"),
                verified_by_os: true,
                duration_ms: Some(10),
                output_bytes: Some(6),
                output_blake3: None,
                git_state: Some(GitStateBinding::NotAGitRepo),
                env_fingerprint: None,
                env_scrubbed: None,
                env_passed_keys: Vec::new(),
                cmd_blake3: None,
            },
        );
    }
    // 4. Blocking human gate
    append_direct_event(
        &store,
        DEFAULT_BRANCH,
        "solo-agent",
        Some("model-a"),
        EventDetail::HumanRequest {
            request_id: "req-block-1".to_owned(),
            task: "risky-t".to_owned(),
            intent: arlog::core::domain::A2HIntent::Authorize,
            question: "Proceed with risky change?".to_owned(),
            options: vec!["yes".to_owned(), "no".to_owned()],
            blocking: true,
        },
    );
    // 5. Security audit alert
    append_direct_event(
        &store,
        DEFAULT_BRANCH,
        VERIFIER_ACTOR,
        None,
        EventDetail::SecurityAudit {
            violation_type: SecurityViolation::AllowlistDenied,
            attempted_action: "bash -c evil".to_owned(),
            reason: "shell wrapper forbidden".to_owned(),
            suppressed_count: None,
        },
    );
    // 6. Waiver completion with no rationale -> WAIVER_COMPLETION + MISSING_TASK_RATIONALE
    let waiver = append_direct_event(
        &store,
        DEFAULT_BRANCH,
        "solo-agent",
        Some("model-a"),
        EventDetail::HumanDecision {
            request_id: None,
            task: Some("waived-t".to_owned()),
            decision: "Waive".to_owned(),
            rationale: "Emergency".to_owned(),
            authority_tier: AuthorityTier::HumanCli,
            session_id: store.active_session_and_branch().expect("head").0,
            supersedes_seq: None,
            is_proof_waiver: true,
            waiver_kind: None,
        },
    );
    append_direct_event(
        &store,
        DEFAULT_BRANCH,
        "solo-agent",
        Some("model-a"),
        EventDetail::StateUpdate {
            task: "waived-t".to_owned(),
            status: TaskStatus::Completed,
            evidence: Some(arlog::core::domain::CompletionEvidence::HumanWaiver {
                decision_seq: waiver.seq,
            }),
            note: Some("waived".to_owned()),
            artifacts: Vec::new(),
            spec_path: None,
            context_files: Vec::new(),
            depends_on: Vec::new(),
            claim: None,
        },
    );
    // Push tip >= 11 so stale-t has lag >= 10
    for i in 0..4 {
        append_direct_event(
            &store,
            DEFAULT_BRANCH,
            "solo-agent",
            Some("model-a"),
            EventDetail::ToolCall {
                tool: "rg".to_owned(),
                target: None,
                cmd: None,
                exit_code: Some(0),
                summary: format!("scan {i}"),
                err: None,
            },
        );
    }
    // Seed sae_window on state so SECURITY_ALERT fires from state as well
    store
        .with_write_tx(DEFAULT_BRANCH, |tx| {
            let mut st = tx.load_state()?;
            st.sae_windows.insert(
                SecurityViolation::AllowlistDenied,
                arlog::core::domain::SaeRateWindow {
                    window_start_secs: 1,
                    count: 1,
                    suppressed_count: 0,
                },
            );
            tx.save_state(&st)
        })
        .expect("seed sae");

    let (code, resps, err) = mcp_roundtrip(
        root,
        McpServerConfig {
            read_only: true,
            ..McpServerConfig::default()
        },
        &[
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"arlog_get_audit_digest","arguments":{}}}),
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"arlog_get_audit_digest","arguments":{"max_chars":512}}}),
            json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"arlog_get_audit_digest","arguments":{"max_chars":511}}}),
            json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"arlog_get_audit_digest","arguments":{"max_chars":16385}}}),
            json!({"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"arlog_get_audit_digest","arguments":{"task":"risky-t"}}}),
        ],
    );
    assert_eq!(code, EXIT_OK, "mcp stderr: {err}");

    let digest = parse_tool_text_json(&resps[1]);
    assert_eq!(digest["integrity_ok"], true);
    assert_eq!(digest["chain_verified"], true);
    let codes: Vec<&str> = digest["risk_flags"]
        .as_array()
        .expect("flags")
        .iter()
        .map(|f| f["code"].as_str().expect("code"))
        .collect();
    for expected in [
        "UNVERIFIED_PROOF",
        "WAIVER_COMPLETION",
        "PROOF_MUTATED_WORKSPACE",
        "PROOF_DIGEST_TRUNCATED",
        "UNRESOLVED_BLOCKING_GATE",
        "SECURITY_ALERT",
        "FAILED_PROOF_UNRECOVERED",
        "HIGH_RETRY_LOOP",
        "PROOF_DIRTY_TREE",
        "PROOF_NON_GIT",
        "STALE_OPEN_TASK",
        "MISSING_TASK_RATIONALE",
        "SINGLE_IDENTITY_EXECUTION",
    ] {
        assert!(
            codes.contains(&expected),
            "expected flag {expected} in {codes:?}"
        );
    }

    // Verify strict severity ordering: CRITICAL <= HIGH <= MEDIUM <= LOW
    let severities: Vec<u8> = digest["risk_flags"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| match f["severity"].as_str().unwrap() {
            "CRITICAL" => 0,
            "HIGH" => 1,
            "MEDIUM" => 2,
            "LOW" => 3,
            other => panic!("unexpected severity {other}"),
        })
        .collect();
    assert!(severities.windows(2).all(|w| w[0] <= w[1]));

    // Tight 512-char budget strictly enforced while retaining CRITICAL flag
    let tight_text = resps[2]["result"]["content"][0]["text"]
        .as_str()
        .expect("tight text");
    assert!(
        tight_text.chars().count() <= 512,
        "got {} chars: {tight_text}",
        tight_text.chars().count()
    );
    assert!(tight_text.len() <= 32_768);
    let tight: Value = serde_json::from_str(tight_text).expect("valid json");
    assert_eq!(tight["truncated"], true);
    assert!(
        tight["risk_flags"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["code"] == "UNVERIFIED_PROOF")
    );

    // Out-of-bounds max_chars fail with INVALID_INPUT
    assert_eq!(resps[3]["result"]["isError"], true);
    assert_eq!(parse_tool_text_json(&resps[3])["code"], "INVALID_INPUT");
    assert_eq!(resps[4]["result"]["isError"], true);
    assert_eq!(parse_tool_text_json(&resps[4])["code"], "INVALID_INPUT");

    // Task-scoped digest only includes risky-t
    let scoped = parse_tool_text_json(&resps[5]);
    assert_eq!(scoped["tasks"].as_array().unwrap().len(), 1);
    assert_eq!(scoped["tasks"][0]["name"], "risky-t");
}

#[test]
fn o6_audit_digest_halted_tampered_hash_and_corrupt_jsonl_fail_closed() {
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();
    assert_eq!(
        run_cli_capture(&["arlog", "init", "--no-mcp-json"], root).0,
        EXIT_OK
    );

    let store = FileStore::new(root, Blake3Hasher, SystemClock::new());
    let ev = append_direct_event(
        &store,
        DEFAULT_BRANCH,
        VERIFIER_ACTOR,
        None,
        EventDetail::Proof {
            task: "t1".to_owned(),
            cmd: "cargo test".to_owned(),
            exit_code: 0,
            stage: ProofStage::Green,
            output_snippet: "ok".to_owned(),
            verified_by_os: true,
            duration_ms: Some(50),
            output_bytes: Some(2),
            output_blake3: None,
            git_state: Some(GitStateBinding::NotAGitRepo),
            env_fingerprint: None,
            env_scrubbed: None,
            env_passed_keys: Vec::new(),
            cmd_blake3: None,
        },
    );
    let (session_id, _) = store.active_session_and_branch().expect("head");
    let branch_dir = root
        .join(".arlog/sessions")
        .join(&session_id)
        .join("branches/main");

    // 1. Halted branch: audit_digest surfaces BRANCH_HALTED, stats reports halted=true
    let state_path = branch_dir.join("state.json");
    let mut state: Value = serde_json::from_str(&fs::read_to_string(&state_path).unwrap()).unwrap();
    state["halted"] = json!(true);
    state["halt_reason"] = json!("operator integrity hold");
    fs::write(&state_path, serde_json::to_vec_pretty(&state).unwrap()).unwrap();

    let (code, resps, _) = mcp_roundtrip(
        root,
        McpServerConfig {
            read_only: true,
            ..McpServerConfig::default()
        },
        &[
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"arlog_get_audit_digest","arguments":{}}}),
        ],
    );
    assert_eq!(code, EXIT_OK);
    let digest = parse_tool_text_json(&resps[1]);
    assert_eq!(digest["integrity_ok"], false);
    assert_eq!(digest["halted"], true);
    assert!(
        digest["risk_flags"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["code"] == "BRANCH_HALTED" && f["severity"] == "CRITICAL")
    );

    let (code, stats_out, _) = run_cli_capture(&["arlog", "stats", "--json"], root);
    assert_eq!(code, EXIT_OK);
    let stats_json: Value = serde_json::from_str(&stats_out).unwrap();
    assert_eq!(stats_json["halted"], true);

    // 2. Valid JSONL with tampered BLAKE3 hash -> audit_digest reports CHAIN_INTEGRITY_FAILED; proof_detail fails closed
    state["halted"] = json!(false);
    state["halt_reason"] = Value::Null;
    fs::write(&state_path, serde_json::to_vec_pretty(&state).unwrap()).unwrap();

    let events_path = branch_dir.join("events.jsonl");
    let raw_line = fs::read_to_string(&events_path).unwrap();
    let tampered = raw_line.replace(&ev.hash, &"f".repeat(64));
    fs::write(&events_path, tampered).unwrap();

    let (code, resps, _) = mcp_roundtrip(
        root,
        McpServerConfig {
            read_only: true,
            ..McpServerConfig::default()
        },
        &[
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"arlog_get_audit_digest","arguments":{}}}),
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"arlog_get_proof_detail","arguments":{"seq":1}}}),
        ],
    );
    assert_eq!(code, EXIT_OK);
    let digest = parse_tool_text_json(&resps[1]);
    assert_eq!(digest["integrity_ok"], false);
    assert_eq!(digest["chain_verified"], false);
    assert!(
        digest["risk_flags"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["code"] == "CHAIN_INTEGRITY_FAILED" && f["severity"] == "CRITICAL")
    );
    assert_eq!(resps[2]["result"]["isError"], true);
    assert_eq!(
        parse_tool_text_json(&resps[2])["code"],
        "HASH_CHAIN_MISMATCH"
    );
    // Unhalted branch with tampered hash must fail closed in `arlog stats` (never print HEALTHY)
    assert_eq!(run_cli_capture(&["arlog", "stats"], root).0, EXIT_INTEGRITY);

    // 3. Mid-log corrupt JSONL fails closed everywhere (CORRUPT_LEDGER / EXIT_INTEGRITY)
    fs::write(&events_path, "{not valid json\n{\"still\":\"bad\"}\n").unwrap();
    let (code, resps, _) = mcp_roundtrip(
        root,
        McpServerConfig {
            read_only: true,
            ..McpServerConfig::default()
        },
        &[
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"arlog_get_audit_digest","arguments":{}}}),
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"arlog_get_proof_detail","arguments":{"seq":1}}}),
        ],
    );
    assert_eq!(code, EXIT_OK);
    assert_eq!(resps[1]["result"]["isError"], true);
    assert_eq!(parse_tool_text_json(&resps[1])["code"], "CORRUPT_LEDGER");
    assert_eq!(resps[2]["result"]["isError"], true);
    assert_eq!(parse_tool_text_json(&resps[2])["code"], "CORRUPT_LEDGER");
    assert_eq!(run_cli_capture(&["arlog", "stats"], root).0, EXIT_INTEGRITY);
    assert_eq!(run_cli_capture(&["arlog", "tail"], root).0, EXIT_INTEGRITY);
}

#[test]
fn o7_proof_detail_utf8_pagination_and_edge_cases() {
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();
    assert_eq!(
        run_cli_capture(&["arlog", "init", "--no-mcp-json"], root).0,
        EXIT_OK
    );

    let store = FileStore::new(root, Blake3Hasher, SystemClock::new());
    append_direct_event(
        &store,
        DEFAULT_BRANCH,
        "agent-1",
        None,
        EventDetail::Rationale {
            task: Some("t-utf8".to_owned()),
            decision: "Not a proof".to_owned(),
            reason: "seq 1".to_owned(),
        },
    );

    let full_snippet = "🚀日本語テスト: line1\n🚀日本語テスト: line2\n🚀日本語テスト: line3\n";
    let proof_ev = append_direct_event(
        &store,
        DEFAULT_BRANCH,
        VERIFIER_ACTOR,
        None,
        EventDetail::Proof {
            task: "t-utf8".to_owned(),
            cmd: "cargo test".to_owned(),
            exit_code: 0,
            stage: ProofStage::Green,
            output_snippet: full_snippet.to_owned(),
            verified_by_os: true,
            duration_ms: Some(42),
            output_bytes: Some(50_000),
            output_blake3: Some("a".repeat(64)),
            git_state: Some(GitStateBinding::NotAGitRepo),
            env_fingerprint: None,
            env_scrubbed: None,
            env_passed_keys: Vec::new(),
            cmd_blake3: None,
        },
    );

    // Paginate with max_bytes=16 until !has_more and reconstruct exact snippet
    let mut reconstructed = String::new();
    let mut offset = 0usize;
    let mut pages = 0usize;
    loop {
        pages += 1;
        assert!(pages < 64, "pagination must terminate");
        let (code, resps, err) = mcp_roundtrip(
            root,
            McpServerConfig {
                read_only: true,
                ..McpServerConfig::default()
            },
            &[
                json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}),
                json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"arlog_get_proof_detail","arguments":{"seq":proof_ev.seq,"offset":offset,"max_bytes":16}}}),
            ],
        );
        assert_eq!(code, EXIT_OK, "stderr: {err}");
        assert_eq!(resps[1]["result"]["isError"], false);
        let detail = parse_tool_text_json(&resps[1]);
        assert_eq!(detail["captured_bytes"], full_snippet.len());
        assert_eq!(detail["original_output_bytes"], 50_000);
        assert_eq!(detail["truncated_at_capture"], true);
        let chunk = detail["content"].as_str().expect("content");
        assert!(chunk.len() <= 16);
        reconstructed.push_str(chunk);
        offset = detail["next_offset"].as_u64().expect("next_offset") as usize;
        if !detail["has_more"].as_bool().expect("has_more") {
            break;
        }
    }
    assert_eq!(reconstructed, full_snippet);

    // Edge cases: past-EOF offset, mid-codepoint offset (1 inside 4-byte '🚀'), max_bytes=1 on 4-byte emoji, non-proof seq, missing seq, oversized max_bytes
    let (code, resps, _) = mcp_roundtrip(
        root,
        McpServerConfig {
            read_only: true,
            ..McpServerConfig::default()
        },
        &[
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"arlog_get_proof_detail","arguments":{"seq":2,"offset":99999}}}),
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"arlog_get_proof_detail","arguments":{"seq":2,"offset":1,"max_bytes":16}}}),
            json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"arlog_get_proof_detail","arguments":{"seq":2,"offset":0,"max_bytes":1}}}),
            json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"arlog_get_proof_detail","arguments":{"seq":1}}}),
            json!({"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"arlog_get_proof_detail","arguments":{"seq":99}}}),
            json!({"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"arlog_get_proof_detail","arguments":{"seq":2,"max_bytes":16385}}}),
        ],
    );
    assert_eq!(code, EXIT_OK);

    let eof = parse_tool_text_json(&resps[1]);
    assert_eq!(eof["content"], "");
    assert_eq!(eof["returned_bytes"], 0);
    assert_eq!(eof["has_more"], false);

    // Mid-codepoint offset=1 snapped forward to byte 4 (right after 4-byte '🚀')
    let snapped = parse_tool_text_json(&resps[2]);
    assert_eq!(snapped["offset"], 4);
    assert!(snapped["content"].as_str().unwrap().starts_with('日'));

    // max_bytes=1 cannot fit 4-byte '🚀' -> clean INVALID_INPUT
    assert_eq!(resps[3]["result"]["isError"], true);
    assert_eq!(parse_tool_text_json(&resps[3])["code"], "INVALID_INPUT");

    // Non-proof seq 1 -> INVALID_INPUT
    assert_eq!(resps[4]["result"]["isError"], true);
    assert_eq!(parse_tool_text_json(&resps[4])["code"], "INVALID_INPUT");

    // Missing seq 99 -> EVENT_NOT_FOUND
    assert_eq!(resps[5]["result"]["isError"], true);
    assert_eq!(parse_tool_text_json(&resps[5])["code"], "EVENT_NOT_FOUND");

    // Oversized max_bytes -> INVALID_INPUT
    assert_eq!(resps[6]["result"]["isError"], true);
    assert_eq!(parse_tool_text_json(&resps[6])["code"], "INVALID_INPUT");
}

#[test]
fn o8_broken_pipe_clean_exit_and_skill_bounds() {
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();
    assert_eq!(
        run_cli_capture(&["arlog", "init", "--no-mcp-json"], root).0,
        EXIT_OK
    );
    assert_eq!(
        run_cli_capture(&["arlog", "goal", "Broken pipe test"], root).0,
        EXIT_OK
    );

    let mut stderr = Vec::new();
    let code_tail = run_cli(["arlog", "tail"], root, &mut BrokenPipeWriter, &mut stderr);
    assert_eq!(code_tail, EXIT_OK);
    let code_csv = run_cli(
        ["arlog", "tail", "--csv"],
        root,
        &mut BrokenPipeWriter,
        &mut stderr,
    );
    assert_eq!(code_csv, EXIT_OK);
    let code_stats = run_cli(["arlog", "stats"], root, &mut BrokenPipeWriter, &mut stderr);
    assert_eq!(code_stats, EXIT_OK);

    // Embedded skill size and Slice 17 documentation check
    assert!(EMBEDDED_ARLOG_OPS_SKILL.len() <= MAX_EMBEDDED_SKILL_BYTES);
    assert!(EMBEDDED_ARLOG_OPS_SKILL.contains("arlog_get_audit_digest"));
    assert!(EMBEDDED_ARLOG_OPS_SKILL.contains("arlog_get_proof_detail"));
    assert!(EMBEDDED_ARLOG_OPS_SKILL.contains("arlog stats"));
    assert!(EMBEDDED_ARLOG_OPS_SKILL.contains("--read-only"));
    assert!(EMBEDDED_ARLOG_OPS_SKILL.contains("--csv"));

    // Pure core audit digest determinism sanity check
    let store = FileStore::new(root, Blake3Hasher, SystemClock::new());
    let (state, events) = store.read_branch_for_audit(DEFAULT_BRANCH).expect("audit");
    let d1 = build_audit_digest(
        &state,
        &events,
        &Blake3Hasher,
        &AuditContext::minimal(),
        &AuditDigestRequest::default(),
    )
    .expect("digest 1");
    let d2 = build_audit_digest(
        &state,
        &events,
        &Blake3Hasher,
        &AuditContext::minimal(),
        &AuditDigestRequest::default(),
    )
    .expect("digest 2");
    assert_eq!(d1.serialized_json, d2.serialized_json);
}
