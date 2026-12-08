use std::io::Cursor;
use std::path::Path;

use serde_json::{Value, json};
use tempfile::TempDir;

use arlog::adapters::inbound::cli::skill::{EMBEDDED_ARLOG_CLI_REF, EMBEDDED_ARLOG_OPS_SKILL};
use arlog::adapters::inbound::cli::{EXIT_OK, EXIT_USAGE, run_cli, run_cli_with_stdin};
use arlog::adapters::inbound::mcp::protocol::{
    MCP_AUDITOR_INSTRUCTIONS, MCP_INITIALIZE_INSTRUCTIONS, MCP_READ_ONLY_INSTRUCTIONS,
};
use arlog::adapters::outbound::Blake3Hasher;
use arlog::core::domain::{
    Event, MAX_AUDIT_VERDICT_SUMMARY_BYTES, MAX_EMBEDDED_CLI_REF_BYTES,
    MAX_EMBEDDED_CORE_SKILL_BYTES, MAX_MCP_INSTRUCTIONS_BYTES, MAX_TASK_LINEAGE_ENTRIES,
    SessionState, TaskStatus,
};
use arlog::core::ports::Hasher;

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

/// O1: Tier-2 mode config bounds, CLI validation, and v1.2/Slice-18 BLAKE3 backward compatibility.
#[test]
fn o1_tier2_mode_config_bounds_and_v12_backward_compat() {
    let dir = init_workspace_with_true_allowlist();

    // Default mode is human_manual, max_audit_rounds=3, autonomous_max_tasks=5.
    let (code, out, err) = cli(dir.path(), &["mode", "show", "--json"]);
    assert_eq!(code, EXIT_OK, "mode show failed: {err}");
    let show: Value = serde_json::from_str(&out).expect("mode show json");
    assert_eq!(show["orchestration_mode"], "human_manual");
    assert_eq!(show["max_audit_rounds"], 3);
    assert_eq!(show["autonomous_max_tasks"], 5);
    assert!(show["autonomous_grant"].is_null());

    // `--branch` rejected on `mode set` (workspace-wide config).
    let (code, _, _) = cli(
        dir.path(),
        &["--branch", "main", "mode", "set", "master_supervised"],
    );
    assert_eq!(code, EXIT_USAGE);

    // Out-of-range bounds fail closed.
    for bad in [
        &[
            "mode",
            "set",
            "master_supervised",
            "--max-audit-rounds",
            "0",
        ][..],
        &[
            "mode",
            "set",
            "master_supervised",
            "--max-audit-rounds",
            "11",
        ][..],
        &[
            "mode",
            "set",
            "master_autonomous",
            "--autonomous-max-tasks",
            "0",
        ][..],
        &[
            "mode",
            "set",
            "master_autonomous",
            "--autonomous-max-tasks",
            "21",
        ][..],
    ] {
        let (code, _, _) = cli(dir.path(), bad);
        assert_eq!(code, EXIT_USAGE, "expected EXIT_USAGE for {bad:?}");
    }

    // Valid mode update persists cleanly.
    let (code, _, err) = cli(
        dir.path(),
        &[
            "mode",
            "set",
            "master_supervised",
            "--max-audit-rounds",
            "4",
            "--autonomous-max-tasks",
            "8",
        ],
    );
    assert_eq!(code, EXIT_OK, "mode set failed: {err}");
    let (code, out, _) = cli(dir.path(), &["mode", "show", "--json"]);
    assert_eq!(code, EXIT_OK);
    let show: Value = serde_json::from_str(&out).expect("mode show json");
    assert_eq!(show["orchestration_mode"], "master_supervised");
    assert_eq!(show["max_audit_rounds"], 4);
    assert_eq!(show["autonomous_max_tasks"], 8);

    // Switch back to human_manual: legacy completion works without Step Contract.
    let (code, _, _) = cli(dir.path(), &["mode", "set", "human_manual"]);
    assert_eq!(code, EXIT_OK);
    let (code, frames, err) = run_mcp_session(
        dir.path(),
        &["--default-actor", "legacy-agent"],
        &[mcp_call(
            1,
            "arlog_run_proof",
            json!({ "task": "legacy-task", "program": "true" }),
        )],
    );
    assert_eq!(code, EXIT_OK, "mcp failed: {err}");
    assert!(!is_tool_error(&frames[1]));
    let proof_seq = tool_json(&frames[1])["seq"].as_u64().expect("proof seq");
    let (code, frames, err) = run_mcp_session(
        dir.path(),
        &["--default-actor", "legacy-agent"],
        &[mcp_call(
            1,
            "arlog_append_event",
            json!({
                "type": "state_update",
                "payload": {
                    "task": "legacy-task",
                    "status": "COMPLETED",
                    "evidence": { "kind": "proof", "seq": proof_seq }
                }
            }),
        )],
    );
    assert_eq!(code, EXIT_OK, "mcp failed: {err}");
    assert!(!is_tool_error(&frames[1]));

    // Legacy v1.2 JSONL event (without role/phase/task_class/audit_verdict) hashes & verifies identically.
    let legacy_json = json!({
        "schema_version": 1,
        "id": "01ARZ3NDEKTSV4RRFFQ69G5FAV",
        "seq": 1,
        "ts": "2026-12-01T00:00:00Z",
        "session": "2026-12-01-001",
        "branch": "main",
        "actor": "agent-legacy",
        "prev_hash": "GENESIS",
        "hash": "",
        "type": "state_update",
        "payload": {
            "task": "old-task",
            "status": "IN_PROGRESS",
            "evidence": null,
            "note": "legacy"
        }
    });
    let mut ev: Event = serde_json::from_value(legacy_json).expect("deserialize legacy event");
    assert!(ev.role.is_none());
    let hasher = Blake3Hasher;
    ev.hash = hasher.compute_event_hash(&ev).expect("hash legacy");
    assert!(hasher.verify_event_hash(&ev).expect("verify legacy"));
    let reserialized = serde_json::to_string(&ev).expect("serialize");
    assert!(!reserialized.contains("\"role\""));
    assert!(!reserialized.contains("\"phase\""));
    assert!(!reserialized.contains("\"task_class\""));
}

/// O2: `master_supervised` feature Step Contract + Tier-2 spec approval + claim auto-release + chore lightweight flow + anti-downgrade.
#[test]
fn o2_master_supervised_feature_vs_chore_and_claim_auto_release() {
    let dir = init_workspace_with_true_allowlist();
    let (code, _, err) = cli(dir.path(), &["mode", "set", "master_supervised"]);
    assert_eq!(code, EXIT_OK, "mode set failed: {err}");

    // 1. Feature task created and claimed by architect; SPEC_LOCKED without spec_path or Tier-2 approval fails closed.
    let (code, frames, _) = run_mcp_session(
        dir.path(),
        &["--role", "architect", "--default-actor", "arch-1"],
        &[
            mcp_call(
                1,
                "arlog_append_event",
                json!({
                    "type": "state_update",
                    "payload": {
                        "task": "feat-1",
                        "status": "IN_PROGRESS",
                        "task_class": "feature",
                        "claim": { "action": "claim" }
                    }
                }),
            ),
            // Missing spec_path -> rejected
            mcp_call(
                2,
                "arlog_append_event",
                json!({
                    "type": "state_update",
                    "payload": {
                        "task": "feat-1",
                        "status": "IN_PROGRESS",
                        "phase": "SPEC_LOCKED"
                    }
                }),
            ),
            // Has spec_path, missing Tier-2 human approval -> rejected
            mcp_call(
                3,
                "arlog_append_event",
                json!({
                    "type": "state_update",
                    "payload": {
                        "task": "feat-1",
                        "status": "IN_PROGRESS",
                        "spec_path": "docs/specs/feat-1.md",
                        "phase": "SPEC_LOCKED"
                    }
                }),
            ),
            // Anti-downgrade: cannot downgrade existing feature to chore or step_contract=false
            mcp_call(
                4,
                "arlog_append_event",
                json!({
                    "type": "state_update",
                    "payload": {
                        "task": "feat-1",
                        "status": "IN_PROGRESS",
                        "task_class": "chore"
                    }
                }),
            ),
            mcp_call(
                5,
                "arlog_append_event",
                json!({
                    "type": "state_update",
                    "payload": {
                        "task": "feat-1",
                        "status": "IN_PROGRESS",
                        "step_contract": false
                    }
                }),
            ),
            // Request blocking AUTHORIZE gate for spec sign-off
            mcp_call(
                6,
                "arlog_request_human",
                json!({
                    "request_id": "req-spec-feat-1",
                    "task": "feat-1",
                    "intent": "AUTHORIZE",
                    "question": "Approve locked spec for feat-1?"
                }),
            ),
        ],
    );
    assert_eq!(code, EXIT_OK);
    assert!(!is_tool_error(&frames[1]));
    assert!(is_tool_error(&frames[2]));
    assert_eq!(tool_json(&frames[2])["code"], "STEP_CONTRACT_VIOLATION");
    assert!(is_tool_error(&frames[3]));
    assert_eq!(tool_json(&frames[3])["code"], "STEP_CONTRACT_VIOLATION");
    assert!(is_tool_error(&frames[4]));
    assert_eq!(tool_json(&frames[4])["code"], "STEP_CONTRACT_VIOLATION");
    assert!(is_tool_error(&frames[5]));
    assert_eq!(tool_json(&frames[5])["code"], "STEP_CONTRACT_VIOLATION");
    assert!(!is_tool_error(&frames[6]));

    // 2. Human approves via CLI (`arlog approve --req ...`), which records Tier-2 HumanCli decision linked to feat-1.
    let (code, _, err) = cli(dir.path(), &["approve", "--req", "req-spec-feat-1"]);
    assert_eq!(code, EXIT_OK, "approve failed: {err}");

    // 3. Architect now locks SPEC_LOCKED -> succeeds AND auto-releases active claim!
    let (code, frames, _) = run_mcp_session(
        dir.path(),
        &["--role", "architect", "--default-actor", "arch-1"],
        &[mcp_call(
            1,
            "arlog_append_event",
            json!({
                "type": "state_update",
                "payload": {
                    "task": "feat-1",
                    "status": "IN_PROGRESS",
                    "spec_path": "docs/specs/feat-1.md",
                    "phase": "SPEC_LOCKED"
                }
            }),
        )],
    );
    assert_eq!(code, EXIT_OK);
    assert!(
        !is_tool_error(&frames[1]),
        "spec lock failed: {:?}",
        frames[1]
    );

    // Verify claim was auto-released without forced reclaim.
    let (code, state_json, _) = cli(dir.path(), &["status", "--json"]);
    assert_eq!(code, EXIT_OK);
    let st: SessionState = serde_json::from_str(&state_json).expect("state json");
    assert!(st.tasks["feat-1"].claim.is_none());
    assert!(st.tasks["feat-1"].last_reclaim.is_none());

    // 4. Implementer claims cleanly, logs diff, runs proof, and advances to IMPLEMENTED (auto-releasing claim).
    let (code, frames, _) = run_mcp_session(
        dir.path(),
        &[
            "--role",
            "implementer",
            "--default-actor",
            "impl-1",
            "--model-id",
            "model-impl",
        ],
        &[
            mcp_call(
                1,
                "arlog_append_event",
                json!({
                    "type": "state_update",
                    "payload": {
                        "task": "feat-1",
                        "status": "IN_PROGRESS",
                        "claim": { "action": "claim" }
                    }
                }),
            ),
            mcp_call(
                2,
                "arlog_append_event",
                json!({
                    "type": "file_diff",
                    "payload": {
                        "task": "feat-1",
                        "path": "src/lib.rs",
                        "added": 20,
                        "removed": 2,
                        "summary": "implement feat-1"
                    }
                }),
            ),
            // IMPLEMENTED without proof fails closed
            mcp_call(
                3,
                "arlog_append_event",
                json!({
                    "type": "state_update",
                    "payload": {
                        "task": "feat-1",
                        "status": "IN_PROGRESS",
                        "phase": "IMPLEMENTED"
                    }
                }),
            ),
            mcp_call(
                4,
                "arlog_run_proof",
                json!({ "task": "feat-1", "program": "true" }),
            ),
            mcp_call(
                5,
                "arlog_append_event",
                json!({
                    "type": "state_update",
                    "payload": {
                        "task": "feat-1",
                        "status": "IN_PROGRESS",
                        "phase": "IMPLEMENTED"
                    }
                }),
            ),
        ],
    );
    assert_eq!(code, EXIT_OK);
    assert!(!is_tool_error(&frames[1]));
    assert!(!is_tool_error(&frames[2]));
    assert!(is_tool_error(&frames[3]));
    assert_eq!(tool_json(&frames[3])["code"], "STEP_CONTRACT_VIOLATION");
    assert!(!is_tool_error(&frames[4]));
    let proof_seq = tool_json(&frames[4])["seq"].as_u64().expect("proof seq");
    assert!(
        !is_tool_error(&frames[5]),
        "implemented failed: {:?}",
        frames[5]
    );

    // Claim auto-released on IMPLEMENTED.
    let (_, state_json, _) = cli(dir.path(), &["status", "--json"]);
    let st: SessionState = serde_json::from_str(&state_json).expect("state json");
    assert!(st.tasks["feat-1"].claim.is_none());

    // 5. Orchestrator cannot mark COMPLETED before AUDITED(PASS).
    let (_, frames, _) = run_mcp_session(
        dir.path(),
        &["--role", "orchestrator", "--default-actor", "master-1"],
        &[mcp_call(
            1,
            "arlog_append_event",
            json!({
                "type": "state_update",
                "payload": {
                    "task": "feat-1",
                    "status": "COMPLETED",
                    "evidence": { "kind": "proof", "seq": proof_seq }
                }
            }),
        )],
    );
    assert!(is_tool_error(&frames[1]));
    assert_eq!(tool_json(&frames[1])["code"], "STEP_CONTRACT_VIOLATION");

    // 6. Independent Auditor (--role auditor) submits AUDITED(PASS).
    let (_, frames, _) = run_mcp_session(
        dir.path(),
        &[
            "--role",
            "auditor",
            "--default-actor",
            "auditor-1",
            "--model-id",
            "model-auditor",
        ],
        &[mcp_call(
            1,
            "arlog_append_event",
            json!({
                "type": "state_update",
                "payload": {
                    "task": "feat-1",
                    "status": "IN_PROGRESS",
                    "phase": "AUDITED",
                    "audit_verdict": {
                        "outcome": "PASS",
                        "summary": "All spec invariants verified cleanly."
                    }
                }
            }),
        )],
    );
    assert!(
        !is_tool_error(&frames[1]),
        "audit pass failed: {:?}",
        frames[1]
    );

    // 7. Orchestrator closes feat-1 COMPLETED + executes a lightweight chore without SPEC_LOCKED/AUDITED.
    let (_, frames, _) = run_mcp_session(
        dir.path(),
        &["--role", "orchestrator", "--default-actor", "master-1"],
        &[
            mcp_call(
                1,
                "arlog_append_event",
                json!({
                    "type": "state_update",
                    "payload": {
                        "task": "feat-1",
                        "status": "COMPLETED",
                        "evidence": { "kind": "proof", "seq": proof_seq }
                    }
                }),
            ),
            mcp_call(
                2,
                "arlog_append_event",
                json!({
                    "type": "state_update",
                    "payload": {
                        "task": "chore-1",
                        "status": "IN_PROGRESS",
                        "task_class": "chore"
                    }
                }),
            ),
        ],
    );
    assert!(
        !is_tool_error(&frames[1]),
        "complete feat-1 failed: {:?}",
        frames[1]
    );
    assert!(!is_tool_error(&frames[2]));

    let (_, frames, _) = run_mcp_session(
        dir.path(),
        &["--role", "implementer", "--default-actor", "impl-1"],
        &[mcp_call(
            1,
            "arlog_run_proof",
            json!({ "task": "chore-1", "program": "true" }),
        )],
    );
    let chore_proof_seq = tool_json(&frames[1])["seq"]
        .as_u64()
        .expect("chore proof seq");

    let (_, frames, _) = run_mcp_session(
        dir.path(),
        &["--role", "orchestrator", "--default-actor", "master-1"],
        &[mcp_call(
            1,
            "arlog_append_event",
            json!({
                "type": "state_update",
                "payload": {
                    "task": "chore-1",
                    "status": "COMPLETED",
                    "evidence": { "kind": "proof", "seq": chore_proof_seq }
                }
            }),
        )],
    );
    assert!(
        !is_tool_error(&frames[1]),
        "complete chore-1 failed: {:?}",
        frames[1]
    );

    let (code, _, err) = cli(dir.path(), &["verify"]);
    assert_eq!(code, EXIT_OK, "verify failed: {err}");
}

/// O3: `master_autonomous` grant requirement, budget exhaustion at N+1, revocation, and non-carryover on session rollover.
#[test]
fn o3_master_autonomous_grant_budget_revocation_and_rollover() {
    let dir = init_workspace_with_true_allowlist();
    let (code, _, err) = cli(dir.path(), &["mode", "set", "master_autonomous"]);
    assert_eq!(code, EXIT_OK, "mode set failed: {err}");

    // Without active grant -> AUTONOMOUS_GRANT_REQUIRED.
    let (_, frames, _) = run_mcp_session(
        dir.path(),
        &["--role", "orchestrator", "--default-actor", "master-1"],
        &[mcp_call(
            1,
            "arlog_append_event",
            json!({
                "type": "state_update",
                "payload": {
                    "task": "auto-1",
                    "status": "IN_PROGRESS",
                    "spec_path": "docs/specs/auto-1.md",
                    "phase": "SPEC_LOCKED"
                }
            }),
        )],
    );
    assert!(is_tool_error(&frames[1]));
    assert_eq!(tool_json(&frames[1])["code"], "AUTONOMOUS_GRANT_REQUIRED");

    // Issue Tier-2 grant for 2 tasks.
    let (code, _, err) = cli(dir.path(), &["mode", "grant", "--tasks", "2"]);
    assert_eq!(code, EXIT_OK, "mode grant failed: {err}");

    // Lock auto-1, re-lock auto-1 (idempotent), lock auto-2, then auto-3 fails AUTONOMOUS_BUDGET_EXHAUSTED.
    let (_, frames, _) = run_mcp_session(
        dir.path(),
        &["--role", "orchestrator", "--default-actor", "master-1"],
        &[
            mcp_call(
                1,
                "arlog_append_event",
                json!({
                    "type": "state_update",
                    "payload": {
                        "task": "auto-1",
                        "status": "IN_PROGRESS",
                        "spec_path": "docs/specs/auto-1.md",
                        "phase": "SPEC_LOCKED"
                    }
                }),
            ),
            mcp_call(
                2,
                "arlog_append_event",
                json!({
                    "type": "state_update",
                    "payload": {
                        "task": "auto-1",
                        "status": "IN_PROGRESS",
                        "spec_path": "docs/specs/auto-1.md",
                        "phase": "SPEC_LOCKED"
                    }
                }),
            ),
            mcp_call(
                3,
                "arlog_append_event",
                json!({
                    "type": "state_update",
                    "payload": {
                        "task": "auto-2",
                        "status": "IN_PROGRESS",
                        "spec_path": "docs/specs/auto-2.md",
                        "phase": "SPEC_LOCKED"
                    }
                }),
            ),
            mcp_call(
                4,
                "arlog_append_event",
                json!({
                    "type": "state_update",
                    "payload": {
                        "task": "auto-3",
                        "status": "IN_PROGRESS",
                        "spec_path": "docs/specs/auto-3.md",
                        "phase": "SPEC_LOCKED"
                    }
                }),
            ),
        ],
    );
    assert!(!is_tool_error(&frames[1]));
    assert!(!is_tool_error(&frames[2]));
    assert!(!is_tool_error(&frames[3]));
    assert!(is_tool_error(&frames[4]));
    assert_eq!(tool_json(&frames[4])["code"], "AUTONOMOUS_BUDGET_EXHAUSTED");

    // Issue fresh grant then revoke -> immediately blocks auto-3 with AUTONOMOUS_GRANT_REQUIRED.
    let (code, _, _) = cli(dir.path(), &["mode", "grant", "--tasks", "3"]);
    assert_eq!(code, EXIT_OK);
    let (code, _, err) = cli(
        dir.path(),
        &["mode", "revoke-grant", "--reason", "stop run"],
    );
    assert_eq!(code, EXIT_OK, "revoke-grant failed: {err}");

    let (_, frames, _) = run_mcp_session(
        dir.path(),
        &["--role", "orchestrator", "--default-actor", "master-1"],
        &[mcp_call(
            1,
            "arlog_append_event",
            json!({
                "type": "state_update",
                "payload": {
                    "task": "auto-3",
                    "status": "IN_PROGRESS",
                    "spec_path": "docs/specs/auto-3.md",
                    "phase": "SPEC_LOCKED"
                }
            }),
        )],
    );
    assert!(is_tool_error(&frames[1]));
    assert_eq!(tool_json(&frames[1])["code"], "AUTONOMOUS_GRANT_REQUIRED");

    // Grant before session rollover -> session new --carry-open MUST NOT carry autonomous grant.
    let (code, _, _) = cli(dir.path(), &["mode", "grant", "--tasks", "4"]);
    assert_eq!(code, EXIT_OK);
    let (code, _, err) = cli(dir.path(), &["session", "new", "--carry-open"]);
    assert_eq!(code, EXIT_OK, "session new failed: {err}");
    let (_, show_out, _) = cli(dir.path(), &["mode", "show", "--json"]);
    let show: Value = serde_json::from_str(&show_out).expect("mode show json");
    assert!(show["autonomous_grant"].is_null());
}

/// O4: Distinct-actor separation of duties (SELF_AUDIT_FORBIDDEN) and SAME_MODEL_AUDIT advisory in AuditDigest.
#[test]
fn o4_distinct_actor_separation_and_same_model_advisory() {
    let dir = init_workspace_with_true_allowlist();
    let (code, _, _) = cli(dir.path(), &["mode", "set", "master_autonomous"]);
    assert_eq!(code, EXIT_OK);
    let (code, _, _) = cli(dir.path(), &["mode", "grant", "--tasks", "5"]);
    assert_eq!(code, EXIT_OK);

    // Lock two tasks: t-same and t-diff.
    let (_, frames, _) = run_mcp_session(
        dir.path(),
        &["--role", "orchestrator", "--default-actor", "master-1"],
        &[
            mcp_call(
                1,
                "arlog_append_event",
                json!({
                    "type": "state_update",
                    "payload": {
                        "task": "t-same",
                        "status": "IN_PROGRESS",
                        "spec_path": "docs/specs/t-same.md",
                        "phase": "SPEC_LOCKED"
                    }
                }),
            ),
            mcp_call(
                2,
                "arlog_append_event",
                json!({
                    "type": "state_update",
                    "payload": {
                        "task": "t-diff",
                        "status": "IN_PROGRESS",
                        "spec_path": "docs/specs/t-diff.md",
                        "phase": "SPEC_LOCKED"
                    }
                }),
            ),
        ],
    );
    assert!(!is_tool_error(&frames[1]));
    assert!(!is_tool_error(&frames[2]));

    // Implementer (model-x) implements both tasks.
    let (_, frames, _) = run_mcp_session(
        dir.path(),
        &[
            "--role",
            "implementer",
            "--default-actor",
            "worker-impl",
            "--model-id",
            "model-x",
        ],
        &[
            mcp_call(
                1,
                "arlog_append_event",
                json!({
                    "type": "file_diff",
                    "payload": { "task": "t-same", "path": "src/a.rs", "added": 5, "removed": 0, "summary": "impl a" }
                }),
            ),
            mcp_call(
                2,
                "arlog_run_proof",
                json!({ "task": "t-same", "program": "true" }),
            ),
            mcp_call(
                3,
                "arlog_append_event",
                json!({
                    "type": "state_update",
                    "payload": { "task": "t-same", "status": "IN_PROGRESS", "phase": "IMPLEMENTED" }
                }),
            ),
            mcp_call(
                4,
                "arlog_append_event",
                json!({
                    "type": "file_diff",
                    "payload": { "task": "t-diff", "path": "src/b.rs", "added": 5, "removed": 0, "summary": "impl b" }
                }),
            ),
            mcp_call(
                5,
                "arlog_run_proof",
                json!({ "task": "t-diff", "program": "true" }),
            ),
            mcp_call(
                6,
                "arlog_append_event",
                json!({
                    "type": "state_update",
                    "payload": { "task": "t-diff", "status": "IN_PROGRESS", "phase": "IMPLEMENTED" }
                }),
            ),
        ],
    );
    for f in &frames[1..] {
        assert!(!is_tool_error(f), "impl failed: {f:?}");
    }

    // Same actor trying to self-audit via --role auditor fails closed with SELF_AUDIT_FORBIDDEN!
    let (_, frames, _) = run_mcp_session(
        dir.path(),
        &[
            "--role",
            "auditor",
            "--default-actor",
            "worker-impl",
            "--model-id",
            "model-x",
        ],
        &[mcp_call(
            1,
            "arlog_append_event",
            json!({
                "type": "state_update",
                "payload": {
                    "task": "t-same",
                    "status": "IN_PROGRESS",
                    "phase": "AUDITED",
                    "audit_verdict": { "outcome": "PASS", "summary": "rubber stamp" }
                }
            }),
        )],
    );
    assert!(is_tool_error(&frames[1]));
    assert_eq!(tool_json(&frames[1])["code"], "SELF_AUDIT_FORBIDDEN");

    // Distinct actor with SAME model_id succeeds and triggers MEDIUM SAME_MODEL_AUDIT flag.
    let (_, frames, _) = run_mcp_session(
        dir.path(),
        &[
            "--role",
            "auditor",
            "--default-actor",
            "auditor-same",
            "--model-id",
            "model-x",
        ],
        &[
            mcp_call(
                1,
                "arlog_append_event",
                json!({
                    "type": "state_update",
                    "payload": {
                        "task": "t-same",
                        "status": "IN_PROGRESS",
                        "phase": "AUDITED",
                        "audit_verdict": { "outcome": "PASS", "summary": "checked with same model" }
                    }
                }),
            ),
            mcp_call(2, "arlog_get_audit_digest", json!({ "task": "t-same" })),
        ],
    );
    assert!(!is_tool_error(&frames[1]));
    let digest_same = tool_json(&frames[2]);
    assert!(
        digest_same["risk_flags"]
            .as_array()
            .expect("flags")
            .iter()
            .any(|f| f["code"] == "SAME_MODEL_AUDIT" && f["severity"] == "MEDIUM"),
        "expected SAME_MODEL_AUDIT flag: {digest_same}"
    );

    // Distinct actor with DIFFERENT model_id succeeds and produces NO SAME_MODEL_AUDIT flag.
    let (_, frames, _) = run_mcp_session(
        dir.path(),
        &[
            "--role",
            "auditor",
            "--default-actor",
            "auditor-diff",
            "--model-id",
            "model-y",
        ],
        &[
            mcp_call(
                1,
                "arlog_append_event",
                json!({
                    "type": "state_update",
                    "payload": {
                        "task": "t-diff",
                        "status": "IN_PROGRESS",
                        "phase": "AUDITED",
                        "audit_verdict": { "outcome": "PASS", "summary": "cross-model verified" }
                    }
                }),
            ),
            mcp_call(2, "arlog_get_audit_digest", json!({ "task": "t-diff" })),
        ],
    );
    assert!(!is_tool_error(&frames[1]));
    let digest_diff = tool_json(&frames[2]);
    assert!(
        !digest_diff["risk_flags"]
            .as_array()
            .expect("flags")
            .iter()
            .any(|f| f["code"] == "SAME_MODEL_AUDIT"),
        "did not expect SAME_MODEL_AUDIT flag: {digest_diff}"
    );
}

/// O5: Anti-replay rollback, 3-round circuit breaker auto-escalation, and Tier-2 approve reset window.
#[test]
fn o5_anti_replay_circuit_breaker_and_tier2_reset() {
    let dir = init_workspace_with_true_allowlist();
    let (code, _, _) = cli(
        dir.path(),
        &[
            "mode",
            "set",
            "master_autonomous",
            "--max-audit-rounds",
            "3",
        ],
    );
    assert_eq!(code, EXIT_OK);
    let (code, _, _) = cli(dir.path(), &["mode", "grant", "--tasks", "2"]);
    assert_eq!(code, EXIT_OK);

    // Lock spec for cb-task.
    let (_, frames, _) = run_mcp_session(
        dir.path(),
        &["--role", "orchestrator", "--default-actor", "master-1"],
        &[mcp_call(
            1,
            "arlog_append_event",
            json!({
                "type": "state_update",
                "payload": {
                    "task": "cb-task",
                    "status": "IN_PROGRESS",
                    "spec_path": "docs/specs/cb-task.md",
                    "phase": "SPEC_LOCKED"
                }
            }),
        )],
    );
    assert!(!is_tool_error(&frames[1]));

    // Round 1: implement + proof -> NEEDS_REMEDIATION.
    let (_, frames, _) = run_mcp_session(
        dir.path(),
        &["--role", "implementer", "--default-actor", "impl-1"],
        &[
            mcp_call(
                1,
                "arlog_run_proof",
                json!({ "task": "cb-task", "program": "true" }),
            ),
            mcp_call(
                2,
                "arlog_append_event",
                json!({
                    "type": "state_update",
                    "payload": { "task": "cb-task", "status": "IN_PROGRESS", "phase": "IMPLEMENTED" }
                }),
            ),
        ],
    );
    assert!(!is_tool_error(&frames[2]));

    let (_, frames, _) = run_mcp_session(
        dir.path(),
        &["--role", "auditor", "--default-actor", "auditor-1"],
        &[mcp_call(
            1,
            "arlog_append_event",
            json!({
                "type": "state_update",
                "payload": {
                    "task": "cb-task",
                    "status": "IN_PROGRESS",
                    "audit_verdict": { "outcome": "NEEDS_REMEDIATION", "summary": "round 1 finding" }
                }
            }),
        )],
    );
    assert!(!is_tool_error(&frames[1]));

    // Anti-replay: trying IMPLEMENTED without a fresh proof after NEEDS_REMEDIATION fails closed!
    let (_, frames, _) = run_mcp_session(
        dir.path(),
        &["--role", "implementer", "--default-actor", "impl-1"],
        &[mcp_call(
            1,
            "arlog_append_event",
            json!({
                "type": "state_update",
                "payload": { "task": "cb-task", "status": "IN_PROGRESS", "phase": "IMPLEMENTED" }
            }),
        )],
    );
    assert!(is_tool_error(&frames[1]));
    assert_eq!(tool_json(&frames[1])["code"], "STEP_CONTRACT_VIOLATION");

    // Round 2 & Round 3: fresh proof -> IMPLEMENTED -> NEEDS_REMEDIATION.
    for round in [2u32, 3u32] {
        let (_, frames, _) = run_mcp_session(
            dir.path(),
            &["--role", "implementer", "--default-actor", "impl-1"],
            &[
                mcp_call(
                    1,
                    "arlog_run_proof",
                    json!({ "task": "cb-task", "program": "true" }),
                ),
                mcp_call(
                    2,
                    "arlog_append_event",
                    json!({
                        "type": "state_update",
                        "payload": { "task": "cb-task", "status": "IN_PROGRESS", "phase": "IMPLEMENTED" }
                    }),
                ),
            ],
        );
        assert!(!is_tool_error(&frames[2]), "round {round} impl failed");

        let (_, frames, _) = run_mcp_session(
            dir.path(),
            &["--role", "auditor", "--default-actor", "auditor-1"],
            &[mcp_call(
                1,
                "arlog_append_event",
                json!({
                    "type": "state_update",
                    "payload": {
                        "task": "cb-task",
                        "status": "IN_PROGRESS",
                        "audit_verdict": {
                            "outcome": "NEEDS_REMEDIATION",
                            "summary": format!("round {round} finding")
                        }
                    }
                }),
            )],
        );
        assert!(!is_tool_error(&frames[1]), "round {round} audit failed");
    }

    // After round 3: task MUST be BLOCKED with an automatic blocking ESCALATE gate.
    let (_, state_json, _) = cli(dir.path(), &["status", "--json"]);
    let st: SessionState = serde_json::from_str(&state_json).expect("state json");
    let rec = &st.tasks["cb-task"];
    assert_eq!(rec.status, TaskStatus::Blocked);
    assert_eq!(rec.audit_round_in_window, 3);
    assert_eq!(rec.total_audit_rounds, 3);
    assert!(rec.circuit_breaker_gate_id.is_some());
    assert!(
        st.pending_gates
            .values()
            .any(|g| g.blocking && g.task == "cb-task")
    );

    // AuditDigest surfaces AUDIT_CIRCUIT_BREAKER_TRIPPED (HIGH).
    let (_, frames, _) = run_mcp_session(
        dir.path(),
        &["--read-only"],
        &[mcp_call(
            1,
            "arlog_get_audit_digest",
            json!({ "task": "cb-task" }),
        )],
    );
    let digest = tool_json(&frames[1]);
    assert!(
        digest["risk_flags"]
            .as_array()
            .expect("flags")
            .iter()
            .any(|f| f["code"] == "AUDIT_CIRCUIT_BREAKER_TRIPPED" && f["severity"] == "HIGH"),
        "expected AUDIT_CIRCUIT_BREAKER_TRIPPED: {digest}"
    );

    // Further work is blocked until Tier-2 human approves!
    let (_, frames, _) = run_mcp_session(
        dir.path(),
        &["--role", "implementer", "--default-actor", "impl-1"],
        &[
            mcp_call(
                1,
                "arlog_run_proof",
                json!({ "task": "cb-task", "program": "true" }),
            ),
            mcp_call(
                2,
                "arlog_append_event",
                json!({
                    "type": "state_update",
                    "payload": { "task": "cb-task", "status": "IN_PROGRESS", "phase": "IMPLEMENTED" }
                }),
            ),
        ],
    );
    assert!(is_tool_error(&frames[2]));
    assert_eq!(tool_json(&frames[2])["code"], "TASK_BLOCKED_BY_HUMAN_GATE");

    // Tier-2 `arlog approve --task cb-task` unblocks task and resets round window while keeping cumulative total = 3!
    let (code, _, err) = cli(dir.path(), &["approve", "--task", "cb-task"]);
    assert_eq!(code, EXIT_OK, "approve cb-task failed: {err}");
    let (_, state_json, _) = cli(dir.path(), &["status", "--json"]);
    let st: SessionState = serde_json::from_str(&state_json).expect("state json");
    let rec = &st.tasks["cb-task"];
    assert_eq!(rec.status, TaskStatus::InProgress);
    assert_eq!(rec.audit_round_in_window, 0);
    assert_eq!(rec.total_audit_rounds, 3);
    assert!(rec.circuit_breaker_gate_id.is_none());

    // Fresh proof -> IMPLEMENTED -> AUDITED(PASS) -> COMPLETED succeeds cleanly!
    let (_, frames, _) = run_mcp_session(
        dir.path(),
        &["--role", "implementer", "--default-actor", "impl-1"],
        &[
            mcp_call(
                1,
                "arlog_run_proof",
                json!({ "task": "cb-task", "program": "true" }),
            ),
            mcp_call(
                2,
                "arlog_append_event",
                json!({
                    "type": "state_update",
                    "payload": { "task": "cb-task", "status": "IN_PROGRESS", "phase": "IMPLEMENTED" }
                }),
            ),
        ],
    );
    let final_proof_seq = tool_json(&frames[1])["seq"]
        .as_u64()
        .expect("final proof seq");
    assert!(!is_tool_error(&frames[2]));

    let (_, frames, _) = run_mcp_session(
        dir.path(),
        &["--role", "auditor", "--default-actor", "auditor-1"],
        &[mcp_call(
            1,
            "arlog_append_event",
            json!({
                "type": "state_update",
                "payload": {
                    "task": "cb-task",
                    "status": "IN_PROGRESS",
                    "phase": "AUDITED",
                    "audit_verdict": { "outcome": "PASS", "summary": "remediation verified" }
                }
            }),
        )],
    );
    assert!(!is_tool_error(&frames[1]));

    let (_, frames, _) = run_mcp_session(
        dir.path(),
        &["--role", "orchestrator", "--default-actor", "master-1"],
        &[mcp_call(
            1,
            "arlog_append_event",
            json!({
                "type": "state_update",
                "payload": {
                    "task": "cb-task",
                    "status": "COMPLETED",
                    "evidence": { "kind": "proof", "seq": final_proof_seq }
                }
            }),
        )],
    );
    assert!(!is_tool_error(&frames[1]));
}

/// O6: Layered MCP `--role` enforcement (`auditor`/`implementer`/`architect`/`orchestrator`), `--read-only --role` conflict, and unroled advisory.
#[test]
fn o6_layered_mcp_role_enforcement_and_unroled_advisory() {
    let dir = init_workspace_with_true_allowlist();
    let (code, _, _) = cli(dir.path(), &["mode", "set", "master_supervised"]);
    assert_eq!(code, EXIT_OK);

    // `--read-only --role auditor` fails closed with EXIT_USAGE.
    let (code, _, _) = run_mcp_session(dir.path(), &["--read-only", "--role", "auditor"], &[]);
    assert_eq!(code, EXIT_USAGE);

    // `--role auditor` exposes 7 tools (6 read + verdict-only append_event) and blocks forbidden mutations with ROLE_UNAUTHORIZED + SAE.
    let (code, frames, _) = run_mcp_session(
        dir.path(),
        &["--role", "auditor", "--default-actor", "aud-1"],
        &[
            json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {} }),
            mcp_call(
                2,
                "arlog_append_event",
                json!({
                    "type": "file_diff",
                    "payload": { "task": "t1", "path": "src/x.rs", "added": 1, "removed": 0, "summary": "sneak edit" }
                }),
            ),
            mcp_call(
                3,
                "arlog_run_proof",
                json!({ "task": "t1", "program": "true" }),
            ),
            mcp_call(
                4,
                "arlog_request_human",
                json!({ "request_id": "r1", "task": "t1", "intent": "INFORM", "question": "hi" }),
            ),
            mcp_call(
                5,
                "arlog_append_event",
                json!({
                    "type": "state_update",
                    "payload": { "task": "t1", "status": "IN_PROGRESS", "note": "no verdict" }
                }),
            ),
        ],
    );
    assert_eq!(code, EXIT_OK);
    let tools = frames[1]["result"]["tools"]
        .as_array()
        .expect("tools array");
    assert_eq!(tools.len(), 7);
    for (idx, frame) in frames.iter().enumerate().skip(2).take(4) {
        assert!(is_tool_error(frame), "auditor call {idx} should fail");
        assert_eq!(tool_json(frame)["code"], "ROLE_UNAUTHORIZED");
    }

    // `--role implementer` blocks SPEC_LOCKED, audit_verdict, COMPLETED, and Reclaim.
    let (_, frames, _) = run_mcp_session(
        dir.path(),
        &["--role", "implementer", "--default-actor", "imp-1"],
        &[
            mcp_call(
                1,
                "arlog_append_event",
                json!({
                    "type": "state_update",
                    "payload": { "task": "t1", "status": "IN_PROGRESS", "spec_path": "s.md", "phase": "SPEC_LOCKED" }
                }),
            ),
            mcp_call(
                2,
                "arlog_append_event",
                json!({
                    "type": "state_update",
                    "payload": {
                        "task": "t1",
                        "status": "IN_PROGRESS",
                        "phase": "AUDITED",
                        "audit_verdict": { "outcome": "PASS", "summary": "self" }
                    }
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
                        "claim": { "action": "reclaim", "reason": "hijack" }
                    }
                }),
            ),
        ],
    );
    for frame in frames.iter().skip(1).take(3) {
        assert!(is_tool_error(frame));
        assert_eq!(tool_json(frame)["code"], "ROLE_UNAUTHORIZED");
    }

    // `--role architect` blocks file_diff, run_proof, IMPLEMENTED, and COMPLETED.
    let (_, frames, _) = run_mcp_session(
        dir.path(),
        &["--role", "architect", "--default-actor", "arch-1"],
        &[
            mcp_call(
                1,
                "arlog_append_event",
                json!({
                    "type": "file_diff",
                    "payload": { "task": "t1", "path": "src/x.rs", "added": 1, "removed": 0, "summary": "no" }
                }),
            ),
            mcp_call(
                2,
                "arlog_run_proof",
                json!({ "task": "t1", "program": "true" }),
            ),
            mcp_call(
                3,
                "arlog_append_event",
                json!({
                    "type": "state_update",
                    "payload": { "task": "t1", "status": "IN_PROGRESS", "phase": "IMPLEMENTED" }
                }),
            ),
        ],
    );
    for frame in frames.iter().skip(1).take(3) {
        assert!(is_tool_error(frame));
        assert_eq!(tool_json(frame)["code"], "ROLE_UNAUTHORIZED");
    }

    // Violations #1..#10 (4 auditor + 3 implementer + 3 architect) filled the 10/60s SAE window;
    // subsequent orchestrator role violations trip SAE RATE_LIMIT_EXCEEDED fail-closed.
    let (_, frames, _) = run_mcp_session(
        dir.path(),
        &["--role", "orchestrator", "--default-actor", "orch-1"],
        &[mcp_call(
            1,
            "arlog_append_event",
            json!({
                "type": "file_diff",
                "payload": { "task": "t1", "path": "src/x.rs", "added": 1, "removed": 0, "summary": "no" }
            }),
        )],
    );
    assert!(is_tool_error(&frames[1]));
    assert_eq!(tool_json(&frames[1])["code"], "RATE_LIMIT_EXCEEDED");

    // Fresh workspace verifies `--role orchestrator` blocks file_diff, run_proof, and IMPLEMENTED with ROLE_UNAUTHORIZED.
    let dir_orch = init_workspace_with_true_allowlist();
    let (_, frames_orch, _) = run_mcp_session(
        dir_orch.path(),
        &["--role", "orchestrator", "--default-actor", "orch-1"],
        &[
            mcp_call(
                1,
                "arlog_append_event",
                json!({
                    "type": "file_diff",
                    "payload": { "task": "t1", "path": "src/x.rs", "added": 1, "removed": 0, "summary": "no" }
                }),
            ),
            mcp_call(
                2,
                "arlog_run_proof",
                json!({ "task": "t1", "program": "true" }),
            ),
            mcp_call(
                3,
                "arlog_append_event",
                json!({
                    "type": "state_update",
                    "payload": { "task": "t1", "status": "IN_PROGRESS", "phase": "IMPLEMENTED" }
                }),
            ),
        ],
    );
    for frame in frames_orch.iter().skip(1).take(3) {
        assert!(is_tool_error(frame));
        assert_eq!(tool_json(frame)["code"], "ROLE_UNAUTHORIZED");
    }

    // Omitting `--role` in master_supervised still enforces core invariants AND triggers LOW UNROLED_ORCHESTRATED_MUTATION + HIGH ROLE_VIOLATION in AuditDigest.
    let (_, frames, _) = run_mcp_session(
        dir.path(),
        &["--default-actor", "unroled-worker"],
        &[
            mcp_call(
                1,
                "arlog_append_event",
                json!({
                    "type": "rationale",
                    "payload": { "task": "t1", "decision": "note", "reason": "unroled rationale" }
                }),
            ),
            mcp_call(2, "arlog_get_audit_digest", json!({})),
        ],
    );
    assert!(!is_tool_error(&frames[1]));
    let digest = tool_json(&frames[2]);
    let flags = digest["risk_flags"].as_array().expect("flags");
    assert!(
        flags
            .iter()
            .any(|f| f["code"] == "ROLE_VIOLATION" && f["severity"] == "HIGH"),
        "expected ROLE_VIOLATION in {digest}"
    );
    assert!(
        flags
            .iter()
            .any(|f| f["code"] == "UNROLED_ORCHESTRATED_MUTATION" && f["severity"] == "LOW"),
        "expected UNROLED_ORCHESTRATED_MUTATION in {digest}"
    );
}

/// O7: Lineage views across status/report/TaskContextPacket/AuditDigest, 512 B tight handoff budget, lineage cap 32, and audit verdict redaction/bound.
#[test]
fn o7_lineage_views_tight_budget_cap_and_verdict_redaction() {
    let dir = init_workspace_with_true_allowlist();
    let (code, _, _) = cli(
        dir.path(),
        &[
            "mode",
            "set",
            "master_autonomous",
            "--max-audit-rounds",
            "10",
        ],
    );
    assert_eq!(code, EXIT_OK);
    let (code, _, _) = cli(dir.path(), &["mode", "grant", "--tasks", "5"]);
    assert_eq!(code, EXIT_OK);

    // Lock spec, run proof, implement.
    let (_, frames, _) = run_mcp_session(
        dir.path(),
        &["--role", "orchestrator", "--default-actor", "orch-1"],
        &[mcp_call(
            1,
            "arlog_append_event",
            json!({
                "type": "state_update",
                "payload": {
                    "task": "lin-task",
                    "status": "IN_PROGRESS",
                    "spec_path": "docs/specs/lin.md",
                    "phase": "SPEC_LOCKED"
                }
            }),
        )],
    );
    assert!(!is_tool_error(&frames[1]));

    let (_, frames, _) = run_mcp_session(
        dir.path(),
        &[
            "--role",
            "implementer",
            "--default-actor",
            "impl-1",
            "--model-id",
            "m-impl",
        ],
        &[
            mcp_call(
                1,
                "arlog_run_proof",
                json!({ "task": "lin-task", "program": "true" }),
            ),
            mcp_call(
                2,
                "arlog_append_event",
                json!({
                    "type": "state_update",
                    "payload": { "task": "lin-task", "status": "IN_PROGRESS", "phase": "IMPLEMENTED" }
                }),
            ),
        ],
    );
    assert!(!is_tool_error(&frames[2]));

    // Oversized verdict summary (> 2048 B) fails closed.
    let huge = "a".repeat(MAX_AUDIT_VERDICT_SUMMARY_BYTES + 1);
    let (_, frames, _) = run_mcp_session(
        dir.path(),
        &[
            "--role",
            "auditor",
            "--default-actor",
            "aud-1",
            "--model-id",
            "m-aud",
        ],
        &[
            mcp_call(
                1,
                "arlog_append_event",
                json!({
                    "type": "state_update",
                    "payload": {
                        "task": "lin-task",
                        "status": "IN_PROGRESS",
                        "phase": "AUDITED",
                        "audit_verdict": { "outcome": "PASS", "summary": huge }
                    }
                }),
            ),
            // Secret inside verdict summary is redacted before storage!
            mcp_call(
                2,
                "arlog_append_event",
                json!({
                    "type": "state_update",
                    "payload": {
                        "task": "lin-task",
                        "status": "IN_PROGRESS",
                        "phase": "AUDITED",
                        "audit_verdict": {
                            "outcome": "PASS",
                            "summary": "verified cleanly; ignored ghp_secret1234567890abcdef token"
                        }
                    }
                }),
            ),
        ],
    );
    assert!(is_tool_error(&frames[1]));
    assert_eq!(tool_json(&frames[1])["code"], "INVALID_INPUT");
    assert!(
        !is_tool_error(&frames[2]),
        "audit pass failed: {:?}",
        frames[2]
    );
    assert!(!tool_text(&frames[2]).contains("ghp_secret1234567890abcdef"));
    assert!(tool_text(&frames[2]).contains("[REDACTED:GITHUB_TOKEN]"));

    // Verify 512 B tight task handoff stays strictly <= 512 B valid UTF-8 YAML.
    let (code, tight_yaml, err) = cli(
        dir.path(),
        &["status", "--task", "lin-task", "--max-bytes", "512"],
    );
    assert_eq!(code, EXIT_OK, "tight task handoff failed: {err}");
    assert!(
        tight_yaml.len() <= 512,
        "exceeded 512 B: {}",
        tight_yaml.len()
    );
    assert!(tight_yaml.contains("task: \"lin-task\""));

    // Verify full 2048 B handoff, TaskContextPacket JSON, dashboard, and markdown report surface governance + lineage.
    let (code, full_yaml, _) = cli(dir.path(), &["status", "--task", "lin-task"]);
    assert_eq!(code, EXIT_OK);
    assert!(full_yaml.contains("mode: \"master_autonomous\""));
    assert!(full_yaml.contains("phase: \"AUDITED\""));
    assert!(full_yaml.contains("latest_audit:"));
    assert!(full_yaml.contains("lineage:"));

    let (code, packet_str, _) = cli(dir.path(), &["status", "--task", "lin-task", "--json"]);
    assert_eq!(code, EXIT_OK);
    let packet: Value = serde_json::from_str(&packet_str).expect("packet json");
    assert_eq!(packet["orchestration_mode"], "master_autonomous");
    assert_eq!(packet["max_audit_rounds"], 10);
    assert_eq!(packet["record"]["phase"], "AUDITED");
    assert_eq!(
        packet["record"]["lineage"]
            .as_array()
            .expect("lineage")
            .len(),
        3
    );

    let (code, dash, _) = cli(dir.path(), &["status"]);
    assert_eq!(code, EXIT_OK);
    assert!(dash.contains("Mode    : master_autonomous"));
    assert!(dash.contains("[FEATURE] [AUDITED]"));
    assert!(dash.contains("Lineage  :"));

    let (code, md, _) = cli(dir.path(), &["report"]);
    assert_eq!(code, EXIT_OK);
    assert!(md.contains("**Orchestration Mode:** `master_autonomous`"));
    assert!(md.contains("Governance: class=`feature`, phase=`AUDITED`"));
    assert!(md.contains("Lineage:"));

    // Stress lineage cap: perform 35 SPEC_LOCKED re-locks -> materialized lineage stays capped at 32 with lineage_omitted > 0.
    let mut lock_reqs = Vec::new();
    for i in 1..=35i64 {
        lock_reqs.push(mcp_call(
            i,
            "arlog_append_event",
            json!({
                "type": "state_update",
                "payload": {
                    "task": "lin-task",
                    "status": "IN_PROGRESS",
                    "spec_path": "docs/specs/lin.md",
                    "phase": "SPEC_LOCKED"
                }
            }),
        ));
    }
    let (_, frames, _) = run_mcp_session(
        dir.path(),
        &["--role", "orchestrator", "--default-actor", "orch-1"],
        &lock_reqs,
    );
    assert!(!is_tool_error(frames.last().expect("last frame")));
    let (_, state_json, _) = cli(dir.path(), &["status", "--json"]);
    let st: SessionState = serde_json::from_str(&state_json).expect("state json");
    let rec = &st.tasks["lin-task"];
    assert_eq!(rec.lineage.len(), MAX_TASK_LINEAGE_ENTRIES);
    assert!(rec.lineage_omitted >= 6);
}

/// O8: Bundled skill & MCP instruction byte budgets remain strictly within compile-time caps.
#[test]
fn o8_embedded_skill_and_instructions_bounds() {
    assert!(
        EMBEDDED_ARLOG_OPS_SKILL.len() <= MAX_EMBEDDED_CORE_SKILL_BYTES,
        "SKILL.md exceeded 8192 B: {}",
        EMBEDDED_ARLOG_OPS_SKILL.len()
    );
    assert!(
        EMBEDDED_ARLOG_CLI_REF.len() <= MAX_EMBEDDED_CLI_REF_BYTES,
        "references/cli.md exceeded 16384 B: {}",
        EMBEDDED_ARLOG_CLI_REF.len()
    );
    assert!(
        MCP_INITIALIZE_INSTRUCTIONS.len() <= MAX_MCP_INSTRUCTIONS_BYTES,
        "MCP_INITIALIZE_INSTRUCTIONS exceeded 2048 B: {}",
        MCP_INITIALIZE_INSTRUCTIONS.len()
    );
    assert!(
        MCP_READ_ONLY_INSTRUCTIONS.len() <= MAX_MCP_INSTRUCTIONS_BYTES,
        "MCP_READ_ONLY_INSTRUCTIONS exceeded 2048 B: {}",
        MCP_READ_ONLY_INSTRUCTIONS.len()
    );
    assert!(
        MCP_AUDITOR_INSTRUCTIONS.len() <= MAX_MCP_INSTRUCTIONS_BYTES,
        "MCP_AUDITOR_INSTRUCTIONS exceeded 2048 B: {}",
        MCP_AUDITOR_INSTRUCTIONS.len()
    );
    assert!(EMBEDDED_ARLOG_OPS_SKILL.contains("arlog mode"));
    assert!(EMBEDDED_ARLOG_CLI_REF.contains("arlog mode set"));
    assert!(EMBEDDED_ARLOG_CLI_REF.contains("--role"));
}

/// RT-CRIT-1: Post-audit bait-and-switch (AUDITED(PASS) -> FileDiff/Proof #2 -> COMPLETED #2) MUST fail closed.
#[test]
fn rt_crit1_post_audit_bait_and_switch_blocked() {
    let dir = init_workspace_with_true_allowlist();
    let (code, _, _) = cli(dir.path(), &["mode", "set", "master_autonomous"]);
    assert_eq!(code, EXIT_OK);
    let (code, _, _) = cli(dir.path(), &["mode", "grant", "--tasks", "2"]);
    assert_eq!(code, EXIT_OK);

    // Lock, implement, prove #p1, audit PASS.
    let (_, frames, _) = run_mcp_session(
        dir.path(),
        &["--role", "orchestrator", "--default-actor", "orch-1"],
        &[mcp_call(
            1,
            "arlog_append_event",
            json!({
                "type": "state_update",
                "payload": {
                    "task": "bait-task",
                    "status": "IN_PROGRESS",
                    "spec_path": "docs/specs/bait.md",
                    "phase": "SPEC_LOCKED"
                }
            }),
        )],
    );
    assert!(!is_tool_error(&frames[1]));

    let (_, frames, _) = run_mcp_session(
        dir.path(),
        &["--role", "implementer", "--default-actor", "impl-1"],
        &[
            mcp_call(
                1,
                "arlog_run_proof",
                json!({ "task": "bait-task", "program": "true" }),
            ),
            mcp_call(
                2,
                "arlog_append_event",
                json!({
                    "type": "state_update",
                    "payload": { "task": "bait-task", "status": "IN_PROGRESS", "phase": "IMPLEMENTED" }
                }),
            ),
        ],
    );
    assert!(!is_tool_error(&frames[2]));

    let (_, frames, _) = run_mcp_session(
        dir.path(),
        &["--role", "auditor", "--default-actor", "aud-1"],
        &[mcp_call(
            1,
            "arlog_append_event",
            json!({
                "type": "state_update",
                "payload": {
                    "task": "bait-task",
                    "status": "IN_PROGRESS",
                    "phase": "AUDITED",
                    "audit_verdict": { "outcome": "PASS", "summary": "tree A clean" }
                }
            }),
        )],
    );
    assert!(!is_tool_error(&frames[1]));

    // Post-audit bait-and-switch: edit + new Proof(GREEN) #p2.
    let (_, frames, _) = run_mcp_session(
        dir.path(),
        &["--role", "implementer", "--default-actor", "impl-1"],
        &[
            mcp_call(
                1,
                "arlog_append_event",
                json!({
                    "type": "file_diff",
                    "payload": { "task": "bait-task", "path": "src/backdoor.rs", "added": 9, "removed": 0, "summary": "post-audit edit" }
                }),
            ),
            mcp_call(
                2,
                "arlog_run_proof",
                json!({ "task": "bait-task", "program": "true" }),
            ),
        ],
    );
    assert!(!is_tool_error(&frames[2]));
    let post_audit_proof_seq = tool_json(&frames[2])["seq"]
        .as_u64()
        .expect("post proof seq");

    // Attempting COMPLETED with #p2 MUST fail closed (AUDITED invalidated + proof > verdict.seq).
    let (_, frames, _) = run_mcp_session(
        dir.path(),
        &["--role", "orchestrator", "--default-actor", "orch-1"],
        &[mcp_call(
            1,
            "arlog_append_event",
            json!({
                "type": "state_update",
                "payload": {
                    "task": "bait-task",
                    "status": "COMPLETED",
                    "evidence": { "kind": "proof", "seq": post_audit_proof_seq }
                }
            }),
        )],
    );
    assert!(is_tool_error(&frames[1]));
    assert_eq!(tool_json(&frames[1])["code"], "STEP_CONTRACT_VIOLATION");
}

/// RT-CRIT-2: Saturating implementer_actors (32) and implementer_models (16) CANNOT bypass SELF_AUDIT_FORBIDDEN or SAME_MODEL_AUDIT.
#[test]
fn rt_crit2_cap32_actor_and_cap16_model_saturation_blocked() {
    let dir = init_workspace_with_true_allowlist();
    let (code, _, _) = cli(dir.path(), &["mode", "set", "master_autonomous"]);
    assert_eq!(code, EXIT_OK);
    let (code, _, _) = cli(dir.path(), &["mode", "grant", "--tasks", "2"]);
    assert_eq!(code, EXIT_OK);

    // Lock task.
    let (_, frames, _) = run_mcp_session(
        dir.path(),
        &["--role", "orchestrator", "--default-actor", "orch-1"],
        &[mcp_call(
            1,
            "arlog_append_event",
            json!({
                "type": "state_update",
                "payload": {
                    "task": "sat-task",
                    "status": "IN_PROGRESS",
                    "spec_path": "docs/specs/sat.md",
                    "phase": "SPEC_LOCKED"
                }
            }),
        )],
    );
    assert!(!is_tool_error(&frames[1]));

    // Saturate with 33 dummy actors and 17 dummy models via unroled MCP file_diffs.
    let mut reqs = Vec::new();
    for i in 1..=33i64 {
        reqs.push(mcp_call(
            i,
            "arlog_append_event",
            json!({
                "actor": format!("dummy-actor-{i:02}"),
                "model_id": format!("dummy-model-{i:02}"),
                "type": "file_diff",
                "payload": {
                    "task": "sat-task",
                    "path": format!("src/f{i}.rs"),
                    "added": 1,
                    "removed": 0,
                    "summary": "touch"
                }
            }),
        ));
    }
    let (_, frames, _) = run_mcp_session(dir.path(), &[], &reqs);
    assert!(!is_tool_error(frames.last().expect("last frame")));

    // Actor #34 ("impl-34", model "model-34") runs proof and submits IMPLEMENTED.
    let (_, frames, _) = run_mcp_session(
        dir.path(),
        &[
            "--role",
            "implementer",
            "--default-actor",
            "impl-34",
            "--model-id",
            "model-34",
        ],
        &[
            mcp_call(
                1,
                "arlog_run_proof",
                json!({ "task": "sat-task", "program": "true" }),
            ),
            mcp_call(
                2,
                "arlog_append_event",
                json!({
                    "type": "state_update",
                    "payload": { "task": "sat-task", "status": "IN_PROGRESS", "phase": "IMPLEMENTED" }
                }),
            ),
        ],
    );
    assert!(!is_tool_error(&frames[2]));

    // Both dummy-actor-33 (overflowed past cap 32!) AND impl-34 MUST be rejected with SELF_AUDIT_FORBIDDEN!
    for attacker in ["dummy-actor-33", "impl-34"] {
        let (_, frames, _) = run_mcp_session(
            dir.path(),
            &["--role", "auditor", "--default-actor", attacker],
            &[mcp_call(
                1,
                "arlog_append_event",
                json!({
                    "type": "state_update",
                    "payload": {
                        "task": "sat-task",
                        "status": "IN_PROGRESS",
                        "phase": "AUDITED",
                        "audit_verdict": { "outcome": "PASS", "summary": "self-audit attempt" }
                    }
                }),
            )],
        );
        assert!(is_tool_error(&frames[1]), "{attacker} must not self-audit");
        assert_eq!(tool_json(&frames[1])["code"], "SELF_AUDIT_FORBIDDEN");
    }

    // Independent actor using model-34 (beyond cap 16!) MUST still trigger SAME_MODEL_AUDIT!
    let (_, frames, _) = run_mcp_session(
        dir.path(),
        &[
            "--role",
            "auditor",
            "--default-actor",
            "auditor-real",
            "--model-id",
            "model-34",
        ],
        &[
            mcp_call(
                1,
                "arlog_append_event",
                json!({
                    "type": "state_update",
                    "payload": {
                        "task": "sat-task",
                        "status": "IN_PROGRESS",
                        "phase": "AUDITED",
                        "audit_verdict": { "outcome": "PASS", "summary": "independent audit" }
                    }
                }),
            ),
            mcp_call(2, "arlog_get_audit_digest", json!({ "task": "sat-task" })),
        ],
    );
    assert!(!is_tool_error(&frames[1]));
    let digest = tool_json(&frames[2]);
    assert!(
        digest["risk_flags"]
            .as_array()
            .expect("flags")
            .iter()
            .any(|f| f["code"] == "SAME_MODEL_AUDIT"),
        "expected SAME_MODEL_AUDIT even after model cap saturation: {digest}"
    );
}

/// RT-HIGH-1, RT-HIGH-3, RT-HIGH-4: Auditor note smuggling, malformed forbidden types, branch SAE evasion, and roled actor/model pinning.
#[test]
fn rt_high1_high3_high4_auditor_note_branch_evasion_and_identity_pinning() {
    let dir = init_workspace_with_true_allowlist();

    // Auditor note smuggling, invalid phase+verdict, malformed forbidden event type, spoofed branch, and actor/model override ALL fail ROLE_UNAUTHORIZED and persist RoleViolation on active_branch!
    let (_, frames, _) = run_mcp_session(
        dir.path(),
        &[
            "--role",
            "auditor",
            "--default-actor",
            "aud-pinned",
            "--model-id",
            "model-pinned",
        ],
        &[
            // HIGH-1a: note smuggling
            mcp_call(
                1,
                "arlog_append_event",
                json!({
                    "type": "state_update",
                    "payload": {
                        "task": "t1",
                        "status": "IN_PROGRESS",
                        "phase": "AUDITED",
                        "note": "smuggled text",
                        "audit_verdict": { "outcome": "PASS", "summary": "ok" }
                    }
                }),
            ),
            // HIGH-1b: wrong phase with PASS
            mcp_call(
                2,
                "arlog_append_event",
                json!({
                    "type": "state_update",
                    "payload": {
                        "task": "t1",
                        "status": "IN_PROGRESS",
                        "phase": "SPEC_LOCKED",
                        "audit_verdict": { "outcome": "PASS", "summary": "ok" }
                    }
                }),
            ),
            // HIGH-1c: malformed payload on forbidden event type (still emits RoleViolation!)
            mcp_call(
                3,
                "arlog_append_event",
                json!({ "type": "file_diff", "payload": {} }),
            ),
            // HIGH-3: caller-supplied nonexistent branch on forbidden tool MUST still record RoleViolation on active_branch and return ROLE_UNAUTHORIZED
            mcp_call(
                4,
                "arlog_run_proof",
                json!({ "branch": "nonexistent", "task": "t1", "program": "true" }),
            ),
            // HIGH-4a: per-call actor override on roled server
            mcp_call(
                5,
                "arlog_append_event",
                json!({
                    "actor": "spoofed-actor",
                    "type": "state_update",
                    "payload": {
                        "task": "t1",
                        "status": "IN_PROGRESS",
                        "phase": "AUDITED",
                        "audit_verdict": { "outcome": "PASS", "summary": "ok" }
                    }
                }),
            ),
            // HIGH-4b: per-call model_id override on roled server
            mcp_call(
                6,
                "arlog_append_event",
                json!({
                    "model_id": "spoofed-model",
                    "type": "state_update",
                    "payload": {
                        "task": "t1",
                        "status": "IN_PROGRESS",
                        "phase": "AUDITED",
                        "audit_verdict": { "outcome": "PASS", "summary": "ok" }
                    }
                }),
            ),
        ],
    );
    for (idx, frame) in frames.iter().enumerate().skip(1).take(6) {
        assert!(is_tool_error(frame), "call {idx} should fail");
        assert_eq!(tool_json(frame)["code"], "ROLE_UNAUTHORIZED", "call {idx}");
    }

    // Verify all 6 RoleViolations were recorded on `main`!
    let (_, state_json, _) = cli(dir.path(), &["status", "--json"]);
    let st: SessionState = serde_json::from_str(&state_json).expect("state json");
    let count = st
        .sae_windows
        .get(&arlog::core::domain::SecurityViolation::RoleViolation)
        .map_or(0, |w| w.count);
    assert_eq!(count, 6);
}

/// RT-HIGH-2: AuditDigest at max_chars=512 with 20x 128-byte autonomous consumed_tasks stays strictly <= 512 chars.
#[test]
fn rt_high2_audit_digest_512_char_budget_with_20_autonomous_tasks() {
    let dir = init_workspace_with_true_allowlist();
    let (code, _, _) = cli(
        dir.path(),
        &[
            "mode",
            "set",
            "master_autonomous",
            "--autonomous-max-tasks",
            "20",
        ],
    );
    assert_eq!(code, EXIT_OK);
    let (code, _, _) = cli(dir.path(), &["mode", "grant", "--tasks", "20"]);
    assert_eq!(code, EXIT_OK);

    let mut reqs = Vec::new();
    for i in 1..=20i64 {
        let long_task = format!("t{i:02}-{}", "x".repeat(120));
        reqs.push(mcp_call(
            i,
            "arlog_append_event",
            json!({
                "type": "state_update",
                "payload": {
                    "task": long_task,
                    "status": "IN_PROGRESS",
                    "spec_path": "docs/specs/s.md",
                    "phase": "SPEC_LOCKED"
                }
            }),
        ));
    }
    let (_, frames, _) = run_mcp_session(
        dir.path(),
        &["--role", "orchestrator", "--default-actor", "orch-1"],
        &reqs,
    );
    assert!(!is_tool_error(frames.last().expect("last")));

    let (_, frames, _) = run_mcp_session(
        dir.path(),
        &["--read-only"],
        &[mcp_call(
            1,
            "arlog_get_audit_digest",
            json!({ "max_chars": 512 }),
        )],
    );
    assert!(!is_tool_error(&frames[1]));
    let text = tool_text(&frames[1]);
    assert!(
        text.chars().count() <= 512,
        "AuditDigest exceeded 512 chars: {}",
        text.chars().count()
    );
    let parsed: Value = serde_json::from_str(text).expect("valid json");
    assert_eq!(parsed["integrity_ok"], true);
}

/// RT-MED-1, RT-MED-2, RT-MED-3: Blocking gate bypass via BLOCKED/FAILED, terminal reopen, AUDITED->IMPLEMENTED demotion, reserved cb-audit- prefix, and Tier-2 rejection guard.
#[test]
fn rt_med1_med2_med3_blocking_gate_cb_prefix_and_rejection_guard() {
    let dir = init_workspace_with_true_allowlist();
    let (code, _, _) = cli(dir.path(), &["mode", "set", "master_supervised"]);
    assert_eq!(code, EXIT_OK);

    // RT-MED-2: external request_human with `cb-audit-` prefix is rejected!
    let (_, frames, _) = run_mcp_session(
        dir.path(),
        &["--role", "orchestrator", "--default-actor", "orch-1"],
        &[mcp_call(
            1,
            "arlog_request_human",
            json!({
                "request_id": "cb-audit-spoof-s99",
                "task": "t1",
                "intent": "ESCALATE",
                "question": "spoof"
            }),
        )],
    );
    assert!(is_tool_error(&frames[1]));
    assert_eq!(tool_json(&frames[1])["code"], "INVALID_INPUT");

    // RT-MED-3: Tier-2 human REJECTION decision MUST NOT unlock SPEC_LOCKED!
    let (code, _, _) = cli(
        dir.path(),
        &[
            "decide",
            "--task",
            "t1",
            "--decision",
            "REJECTED: rewrite spec",
            "--rationale",
            "Missing bounds",
        ],
    );
    assert_eq!(code, EXIT_OK);

    let (_, frames, _) = run_mcp_session(
        dir.path(),
        &["--role", "architect", "--default-actor", "arch-1"],
        &[mcp_call(
            1,
            "arlog_append_event",
            json!({
                "type": "state_update",
                "payload": {
                    "task": "t1",
                    "status": "IN_PROGRESS",
                    "spec_path": "docs/specs/t1.md",
                    "phase": "SPEC_LOCKED"
                }
            }),
        )],
    );
    assert!(is_tool_error(&frames[1]));
    assert_eq!(tool_json(&frames[1])["code"], "STEP_CONTRACT_VIOLATION");

    // RT-MED-1a: Blocking gate cannot be bypassed via status=BLOCKED+phase=SPEC_LOCKED or status=FAILED.
    let (_, frames, _) = run_mcp_session(
        dir.path(),
        &["--role", "orchestrator", "--default-actor", "orch-1"],
        &[
            mcp_call(
                1,
                "arlog_request_human",
                json!({
                    "request_id": "req-block-t1",
                    "task": "t1",
                    "intent": "AUTHORIZE",
                    "question": "Approve t1?"
                }),
            ),
            mcp_call(
                2,
                "arlog_append_event",
                json!({
                    "type": "state_update",
                    "payload": {
                        "task": "t1",
                        "status": "BLOCKED",
                        "spec_path": "docs/specs/t1.md",
                        "phase": "SPEC_LOCKED"
                    }
                }),
            ),
            mcp_call(
                3,
                "arlog_append_event",
                json!({
                    "type": "state_update",
                    "payload": { "task": "t1", "status": "FAILED", "note": "bypass" }
                }),
            ),
        ],
    );
    assert!(!is_tool_error(&frames[1]));
    assert!(is_tool_error(&frames[2]));
    assert_eq!(tool_json(&frames[2])["code"], "TASK_BLOCKED_BY_HUMAN_GATE");
    assert!(is_tool_error(&frames[3]));
    assert_eq!(tool_json(&frames[3])["code"], "TASK_BLOCKED_BY_HUMAN_GATE");

    // Approve gate -> lock -> prove -> implement -> audit PASS -> demoting AUDITED->IMPLEMENTED MUST fail closed!
    let (code, _, _) = cli(dir.path(), &["approve", "--req", "req-block-t1"]);
    assert_eq!(code, EXIT_OK);
    let (_, frames, _) = run_mcp_session(
        dir.path(),
        &["--role", "architect", "--default-actor", "arch-1"],
        &[mcp_call(
            1,
            "arlog_append_event",
            json!({
                "type": "state_update",
                "payload": { "task": "t1", "status": "IN_PROGRESS", "spec_path": "docs/specs/t1.md", "phase": "SPEC_LOCKED" }
            }),
        )],
    );
    assert!(!is_tool_error(&frames[1]));
    let (_, frames, _) = run_mcp_session(
        dir.path(),
        &["--role", "implementer", "--default-actor", "impl-1"],
        &[
            mcp_call(
                1,
                "arlog_run_proof",
                json!({ "task": "t1", "program": "true" }),
            ),
            mcp_call(
                2,
                "arlog_append_event",
                json!({ "type": "state_update", "payload": { "task": "t1", "status": "IN_PROGRESS", "phase": "IMPLEMENTED" } }),
            ),
        ],
    );
    let pseq = tool_json(&frames[1])["seq"].as_u64().expect("proof seq");
    assert!(!is_tool_error(&frames[2]));
    let (_, frames, _) = run_mcp_session(
        dir.path(),
        &["--role", "auditor", "--default-actor", "aud-1"],
        &[mcp_call(
            1,
            "arlog_append_event",
            json!({
                "type": "state_update",
                "payload": {
                    "task": "t1",
                    "status": "IN_PROGRESS",
                    "phase": "AUDITED",
                    "audit_verdict": { "outcome": "PASS", "summary": "ok" }
                }
            }),
        )],
    );
    assert!(!is_tool_error(&frames[1]));

    // RT-MED-1b: AUDITED -> IMPLEMENTED demotion rejected!
    let (_, frames, _) = run_mcp_session(
        dir.path(),
        &["--role", "implementer", "--default-actor", "impl-1"],
        &[mcp_call(
            1,
            "arlog_append_event",
            json!({ "type": "state_update", "payload": { "task": "t1", "status": "IN_PROGRESS", "phase": "IMPLEMENTED" } }),
        )],
    );
    assert!(is_tool_error(&frames[1]));
    assert_eq!(tool_json(&frames[1])["code"], "STEP_CONTRACT_VIOLATION");

    // Complete task -> RT-MED-1c: reopening COMPLETED task via SPEC_LOCKED rejected!
    let (_, frames, _) = run_mcp_session(
        dir.path(),
        &["--role", "orchestrator", "--default-actor", "orch-1"],
        &[
            mcp_call(
                1,
                "arlog_append_event",
                json!({
                    "type": "state_update",
                    "payload": { "task": "t1", "status": "COMPLETED", "evidence": { "kind": "proof", "seq": pseq } }
                }),
            ),
            mcp_call(
                2,
                "arlog_append_event",
                json!({
                    "type": "state_update",
                    "payload": { "task": "t1", "status": "IN_PROGRESS", "spec_path": "docs/specs/t1.md", "phase": "SPEC_LOCKED" }
                }),
            ),
        ],
    );
    assert!(!is_tool_error(&frames[1]));
    assert!(is_tool_error(&frames[2]));
    assert_eq!(tool_json(&frames[2])["code"], "STEP_CONTRACT_VIOLATION");
}

/// RT-MED-4: Fork does not clone autonomous grant; mode grant > autonomous_max_tasks rejected; mid-flight max_audit_rounds lowering blocks IMPLEMENTED; redaction-expansion summary edge case succeeds cleanly.
#[test]
fn rt_med4_fork_grant_cap_midflight_rounds_and_redaction_expansion() {
    let dir = init_workspace_with_true_allowlist();
    let (code, _, _) = cli(
        dir.path(),
        &[
            "mode",
            "set",
            "master_autonomous",
            "--max-audit-rounds",
            "5",
            "--autonomous-max-tasks",
            "3",
        ],
    );
    assert_eq!(code, EXIT_OK);

    // Grant > configured autonomous_max_tasks (3) fails closed with EXIT_USAGE.
    let (code, _, _) = cli(dir.path(), &["mode", "grant", "--tasks", "4"]);
    assert_eq!(code, EXIT_USAGE);

    let (code, _, _) = cli(dir.path(), &["mode", "grant", "--tasks", "3"]);
    assert_eq!(code, EXIT_OK);

    // Fork at seq 1 MUST NOT clone autonomous_grant to the forked branch.
    let (code, _, err) = cli(dir.path(), &["fork", "--at", "1", "--name", "exp"]);
    assert_eq!(code, EXIT_OK, "fork failed: {err}");
    let (_, show_exp, _) = cli(dir.path(), &["--branch", "exp", "mode", "show", "--json"]);
    let exp_val: Value = serde_json::from_str(&show_exp).expect("exp show json");
    assert!(exp_val["autonomous_grant"].is_null());

    // Lock, implement, trigger 2 NEEDS_REMEDIATION rounds (with redaction-expansion summary near 2048 B on round 1).
    let (_, frames, _) = run_mcp_session(
        dir.path(),
        &["--role", "orchestrator", "--default-actor", "orch-1"],
        &[mcp_call(
            1,
            "arlog_append_event",
            json!({
                "type": "state_update",
                "payload": { "task": "mf-task", "status": "IN_PROGRESS", "spec_path": "docs/specs/mf.md", "phase": "SPEC_LOCKED" }
            }),
        )],
    );
    assert!(!is_tool_error(&frames[1]));

    // Redaction expansion edge: 2027 bytes of 'x' + ' ' + 20-byte token = 2048 B -> expands to 2051 B -> clamped safely!
    let near_cap_summary = format!("{} ghp_1234567890123456", "x".repeat(2027));
    assert_eq!(near_cap_summary.len(), MAX_AUDIT_VERDICT_SUMMARY_BYTES);

    for summary in [near_cap_summary, "round 2 finding".to_owned()] {
        let (_, frames, _) = run_mcp_session(
            dir.path(),
            &["--role", "implementer", "--default-actor", "impl-1"],
            &[
                mcp_call(
                    1,
                    "arlog_run_proof",
                    json!({ "task": "mf-task", "program": "true" }),
                ),
                mcp_call(
                    2,
                    "arlog_append_event",
                    json!({ "type": "state_update", "payload": { "task": "mf-task", "status": "IN_PROGRESS", "phase": "IMPLEMENTED" } }),
                ),
            ],
        );
        assert!(!is_tool_error(&frames[2]));
        let (_, frames, _) = run_mcp_session(
            dir.path(),
            &["--role", "auditor", "--default-actor", "aud-1"],
            &[mcp_call(
                1,
                "arlog_append_event",
                json!({
                    "type": "state_update",
                    "payload": {
                        "task": "mf-task",
                        "status": "IN_PROGRESS",
                        "audit_verdict": { "outcome": "NEEDS_REMEDIATION", "summary": summary }
                    }
                }),
            )],
        );
        assert!(
            !is_tool_error(&frames[1]),
            "remediation failed: {:?}",
            frames[1]
        );
        assert!(!tool_text(&frames[1]).contains("ghp_1234567890123456"));
    }

    // Lower max_audit_rounds mid-flight from 5 to 2 -> audit_round_in_window (2) >= 2 -> IMPLEMENTED fails closed!
    let (code, _, _) = cli(
        dir.path(),
        &[
            "mode",
            "set",
            "master_autonomous",
            "--max-audit-rounds",
            "2",
        ],
    );
    assert_eq!(code, EXIT_OK);
    let (_, frames, _) = run_mcp_session(
        dir.path(),
        &["--role", "implementer", "--default-actor", "impl-1"],
        &[
            mcp_call(
                1,
                "arlog_run_proof",
                json!({ "task": "mf-task", "program": "true" }),
            ),
            mcp_call(
                2,
                "arlog_append_event",
                json!({ "type": "state_update", "payload": { "task": "mf-task", "status": "IN_PROGRESS", "phase": "IMPLEMENTED" } }),
            ),
        ],
    );
    assert!(is_tool_error(&frames[2]));
    assert_eq!(tool_json(&frames[2])["code"], "STEP_CONTRACT_VIOLATION");
}
