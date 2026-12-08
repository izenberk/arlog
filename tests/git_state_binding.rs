use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use serde_json::{Value, json};
use tempfile::TempDir;
use zeroize::Zeroizing;

use arlog::adapters::inbound::cli::workspace::WorkspaceRuntime;
use arlog::adapters::inbound::mcp::protocol::{
    JsonRpcId, remediation_for_error, tool_err_response,
};
use arlog::adapters::inbound::mcp::serve_mcp;
use arlog::adapters::outbound::{
    Blake3Hasher, FileStore, GitWorkspaceStateProvider, MarkdownProofMode, OsProofVerifier,
    RegexRedactor, SystemClock, TextProjector,
};
use arlog::core::domain::{
    AllowlistRule, AuthorityTier, CompletionEvidence, Config, Event, EventDetail, GitStateBinding,
    HumanDecisionInput, MAX_MCP_REMEDIATION_BYTES, ProofStage, SecurityViolation, SessionState,
    TaskStatus, UntrackedPolicy,
};
use arlog::core::ports::{
    Clock, CommandPort, Hasher, LedgerStore, LedgerWriteTx, Projector, QueryPort,
    WorkspaceStateProvider,
};
use arlog::core::services::CommandService;
use arlog::error::ArlogError;

fn run_git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .args(args)
        .current_dir(dir)
        .env("GIT_AUTHOR_NAME", "arlog-test")
        .env("GIT_AUTHOR_EMAIL", "test@arlog.local")
        .env("GIT_COMMITTER_NAME", "arlog-test")
        .env("GIT_COMMITTER_EMAIL", "test@arlog.local")
        .output()
        .expect("run git");
    assert!(
        out.status.success(),
        "git {:?} failed: stdout={} stderr={}",
        args,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn init_git_repo_with_commit(dir: &Path) {
    run_git(dir, &["init", "-q"]);
    fs::write(dir.join(".gitignore"), ".arlog/\nignored.log\n").expect("write gitignore");
    fs::write(dir.join("src.txt"), "v1\n").expect("write src.txt");
    run_git(dir, &["add", ".gitignore", "src.txt"]);
    run_git(dir, &["commit", "-q", "-m", "initial"]);
}

fn init_arlog_workspace(
    root: &Path,
    allowlist: Vec<AllowlistRule>,
    policy: Option<UntrackedPolicy>,
) {
    let clock = Arc::new(SystemClock::new());
    let hasher = Arc::new(Blake3Hasher);
    let store = FileStore::new(root, hasher, clock);
    store.init().expect("init arlog store");

    let cfg = Config {
        allowlist,
        git_untracked_policy: policy,
        ..Config::default()
    };
    cfg.validate().expect("valid config");
    let cfg_path = root.join(".arlog").join("config.json");
    fs::write(cfg_path, serde_json::to_vec_pretty(&cfg).expect("ser cfg")).expect("write cfg");
}

fn echo_rule() -> AllowlistRule {
    AllowlistRule {
        program: "echo".to_owned(),
        allowed_arg_prefixes: vec!["ok".to_owned()],
        timeout_secs: Some(10),
    }
}

fn send_mcp(root: &Path, requests: &[Value]) -> Vec<Value> {
    let mut input = String::new();
    for req in requests {
        input.push_str(&serde_json::to_string(req).expect("ser req"));
        input.push('\n');
    }
    let mut out = Vec::new();
    let mut err = Vec::new();
    let exit_code = serve_mcp(
        root.to_path_buf(),
        None,
        input.as_bytes(),
        &mut out,
        &mut err,
    );
    assert_eq!(
        exit_code,
        0,
        "serve_mcp failed: {}",
        String::from_utf8_lossy(&err)
    );
    String::from_utf8(out)
        .expect("utf8 mcp stdout")
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str::<Value>(l).expect("parse mcp resp"))
        .collect()
}

fn mcp_init_msgs() -> Vec<Value> {
    vec![
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "clientInfo": { "name": "test-agent", "version": "1.0" },
                "capabilities": {}
            }
        }),
        json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        }),
    ]
}

#[test]
fn s15_o1_clean_git_proof_and_completion() {
    let tmp = TempDir::new().expect("tempdir");
    init_git_repo_with_commit(tmp.path());
    init_arlog_workspace(tmp.path(), vec![echo_rule()], None);

    let rt = WorkspaceRuntime::open(tmp.path().to_path_buf()).expect("open runtime");
    let proof_ev = rt
        .command
        .run_proof("main", "task-1", "echo", &["ok"])
        .expect("run proof");

    match &proof_ev.detail {
        EventDetail::Proof {
            stage: ProofStage::Green,
            git_state:
                Some(GitStateBinding::Git {
                    head_sha: Some(sha),
                    is_dirty,
                    working_tree_digest,
                    untracked_policy,
                    digest_truncated,
                    mutated_during_proof,
                }),
            ..
        } => {
            assert_eq!(sha.len(), 40);
            assert!(!is_dirty);
            assert_eq!(working_tree_digest.len(), 64);
            assert_eq!(*untracked_policy, UntrackedPolicy::IncludeContent);
            assert!(!digest_truncated);
            assert!(!mutated_during_proof);
        }
        other => panic!("expected clean GitStateBinding::Git on Proof, got {other:?}"),
    }

    rt.command
        .append_event(
            "main",
            "agent-1",
            AuthorityTier::AgentRecorded,
            EventDetail::StateUpdate {
                task: "task-1".to_owned(),
                status: TaskStatus::Completed,
                evidence: Some(CompletionEvidence::Proof { seq: proof_ev.seq }),
                note: Some("done".to_owned()),
                artifacts: Vec::new(),
                spec_path: None,
                context_files: Vec::new(),
                depends_on: Vec::new(),
                claim: None,
                task_class: None,
                step_contract: None,
                phase: None,
                audit_verdict: None,
                spec_approval_seq: None,
            },
        )
        .expect("complete task on clean tree");

    assert_eq!(rt.query.verify_chain("main").expect("verify chain"), 2);
}

#[test]
fn s15_o2_dirty_tracked_edit_invalidates_proof_and_mcp_remediation() {
    let tmp = TempDir::new().expect("tempdir");
    init_git_repo_with_commit(tmp.path());
    init_arlog_workspace(tmp.path(), vec![echo_rule()], None);

    let rt = WorkspaceRuntime::open(tmp.path().to_path_buf()).expect("open runtime");
    let proof1 = rt
        .command
        .run_proof("main", "task-2", "echo", &["ok"])
        .expect("proof 1");

    // Mutate tracked file after proof ran.
    fs::write(tmp.path().join("src.txt"), "v2-modified\n").expect("modify tracked file");

    let err = rt
        .command
        .append_event(
            "main",
            "agent-1",
            AuthorityTier::AgentRecorded,
            EventDetail::StateUpdate {
                task: "task-2".to_owned(),
                status: TaskStatus::Completed,
                evidence: Some(CompletionEvidence::Proof { seq: proof1.seq }),
                note: None,
                artifacts: Vec::new(),
                spec_path: None,
                context_files: Vec::new(),
                depends_on: Vec::new(),
                claim: None,
                task_class: None,
                step_contract: None,
                phase: None,
                audit_verdict: None,
                spec_approval_seq: None,
            },
        )
        .expect_err("stale proof must be rejected");
    assert!(matches!(
        err,
        ArlogError::StaleProof {
            ref task,
            proof_seq,
            ..
        } if task == "task-2" && proof_seq == proof1.seq
    ));

    // Verify MCP server returns STALE_PROOF + bounded remediation.
    let mut msgs = mcp_init_msgs();
    msgs.push(json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "arlog_append_event",
            "arguments": {
                "type": "state_update",
                "payload": {
                    "task": "task-2",
                    "status": "COMPLETED",
                    "evidence": { "kind": "proof", "seq": proof1.seq }
                }
            }
        }
    }));
    let resps = send_mcp(tmp.path(), &msgs);
    let err_resp = &resps[1];
    assert_eq!(err_resp["result"]["isError"], true);
    let body: Value = serde_json::from_str(
        err_resp["result"]["content"][0]["text"]
            .as_str()
            .expect("text"),
    )
    .expect("json body");
    assert_eq!(body["code"], "STALE_PROOF");
    let rem = body["remediation"].as_str().expect("remediation present");
    assert!(!rem.is_empty() && rem.len() <= MAX_MCP_REMEDIATION_BYTES);
    assert!(!rem.contains('\n'));

    // Re-running proof on current dirty tree binds new digest and allows COMPLETED.
    let proof2 = rt
        .command
        .run_proof("main", "task-2", "echo", &["ok"])
        .expect("proof 2");
    rt.command
        .append_event(
            "main",
            "agent-1",
            AuthorityTier::AgentRecorded,
            EventDetail::StateUpdate {
                task: "task-2".to_owned(),
                status: TaskStatus::Completed,
                evidence: Some(CompletionEvidence::Proof { seq: proof2.seq }),
                note: None,
                artifacts: Vec::new(),
                spec_path: None,
                context_files: Vec::new(),
                depends_on: Vec::new(),
                claim: None,
                task_class: None,
                step_contract: None,
                phase: None,
                audit_verdict: None,
                spec_approval_seq: None,
            },
        )
        .expect("fresh proof completes");
}

#[test]
fn s15_o3_untracked_policies_and_gitignore() {
    // 1. Default IncludeContent: gitignored ignored; untracked creation & content edit invalidate.
    let tmp = TempDir::new().expect("tempdir");
    init_git_repo_with_commit(tmp.path());
    init_arlog_workspace(tmp.path(), vec![echo_rule()], None);

    let rt = WorkspaceRuntime::open(tmp.path().to_path_buf()).expect("open");
    let p1 = rt
        .command
        .run_proof("main", "t-inc", "echo", &["ok"])
        .expect("p1");

    // Gitignored file must NOT invalidate proof.
    fs::write(tmp.path().join("ignored.log"), "build noise\n").expect("write ignored");
    rt.command
        .append_event(
            "main",
            "agent-1",
            AuthorityTier::AgentRecorded,
            EventDetail::StateUpdate {
                task: "t-inc".to_owned(),
                status: TaskStatus::Completed,
                evidence: Some(CompletionEvidence::Proof { seq: p1.seq }),
                note: None,
                artifacts: Vec::new(),
                spec_path: None,
                context_files: Vec::new(),
                depends_on: Vec::new(),
                claim: None,
                task_class: None,
                step_contract: None,
                phase: None,
                audit_verdict: None,
                spec_approval_seq: None,
            },
        )
        .expect("gitignored file should not invalidate proof");

    // Non-ignored untracked file DOES invalidate proof.
    let p2 = rt
        .command
        .run_proof("main", "t-inc-2", "echo", &["ok"])
        .expect("p2");
    fs::write(tmp.path().join("new_file.rs"), "fn a() {}\n").expect("create untracked");
    assert!(matches!(
        rt.command.append_event(
            "main",
            "agent-1",
            AuthorityTier::AgentRecorded,
            EventDetail::StateUpdate {
                task: "t-inc-2".to_owned(),
                status: TaskStatus::Completed,
                evidence: Some(CompletionEvidence::Proof { seq: p2.seq }),
                note: None,
                artifacts: Vec::new(),
                spec_path: None,
                context_files: Vec::new(),
                depends_on: Vec::new(),
                claim: None,
                task_class: None,
                step_contract: None,
                phase: None,
                audit_verdict: None,
                spec_approval_seq: None,
            },
        ),
        Err(ArlogError::StaleProof { .. })
    ));

    // Editing content of existing untracked file invalidates under IncludeContent.
    let p3 = rt
        .command
        .run_proof("main", "t-inc-2", "echo", &["ok"])
        .expect("p3");
    fs::write(tmp.path().join("new_file.rs"), "fn b() {}\n").expect("edit untracked");
    assert!(matches!(
        rt.command.append_event(
            "main",
            "agent-1",
            AuthorityTier::AgentRecorded,
            EventDetail::StateUpdate {
                task: "t-inc-2".to_owned(),
                status: TaskStatus::Completed,
                evidence: Some(CompletionEvidence::Proof { seq: p3.seq }),
                note: None,
                artifacts: Vec::new(),
                spec_path: None,
                context_files: Vec::new(),
                depends_on: Vec::new(),
                claim: None,
                task_class: None,
                step_contract: None,
                phase: None,
                audit_verdict: None,
                spec_approval_seq: None,
            },
        ),
        Err(ArlogError::StaleProof { .. })
    ));

    // 2. NamesOnly: content edit on existing untracked file allowed; new untracked file invalidates.
    let tmp_names = TempDir::new().expect("tempdir");
    init_git_repo_with_commit(tmp_names.path());
    fs::write(tmp_names.path().join("scratch.txt"), "v1").expect("write scratch");
    init_arlog_workspace(
        tmp_names.path(),
        vec![echo_rule()],
        Some(UntrackedPolicy::NamesOnly),
    );
    let rt_names = WorkspaceRuntime::open(tmp_names.path().to_path_buf()).expect("open names");
    let pn1 = rt_names
        .command
        .run_proof("main", "t-names", "echo", &["ok"])
        .expect("pn1");
    fs::write(tmp_names.path().join("scratch.txt"), "v2-different-content").expect("edit scratch");
    rt_names
        .command
        .append_event(
            "main",
            "agent-1",
            AuthorityTier::AgentRecorded,
            EventDetail::StateUpdate {
                task: "t-names".to_owned(),
                status: TaskStatus::Completed,
                evidence: Some(CompletionEvidence::Proof { seq: pn1.seq }),
                note: None,
                artifacts: Vec::new(),
                spec_path: None,
                context_files: Vec::new(),
                depends_on: Vec::new(),
                claim: None,
                task_class: None,
                step_contract: None,
                phase: None,
                audit_verdict: None,
                spec_approval_seq: None,
            },
        )
        .expect("names_only ignores content edits on existing untracked file");

    let pn2 = rt_names
        .command
        .run_proof("main", "t-names-2", "echo", &["ok"])
        .expect("pn2");
    fs::write(tmp_names.path().join("another_new.txt"), "x").expect("new untracked");
    assert!(matches!(
        rt_names.command.append_event(
            "main",
            "agent-1",
            AuthorityTier::AgentRecorded,
            EventDetail::StateUpdate {
                task: "t-names-2".to_owned(),
                status: TaskStatus::Completed,
                evidence: Some(CompletionEvidence::Proof { seq: pn2.seq }),
                note: None,
                artifacts: Vec::new(),
                spec_path: None,
                context_files: Vec::new(),
                depends_on: Vec::new(),
                claim: None,
                task_class: None,
                step_contract: None,
                phase: None,
                audit_verdict: None,
                spec_approval_seq: None,
            },
        ),
        Err(ArlogError::StaleProof { .. })
    ));

    // 3. Ignore: adding untracked files does NOT invalidate.
    let tmp_ign = TempDir::new().expect("tempdir");
    init_git_repo_with_commit(tmp_ign.path());
    init_arlog_workspace(
        tmp_ign.path(),
        vec![echo_rule()],
        Some(UntrackedPolicy::Ignore),
    );
    let rt_ign = WorkspaceRuntime::open(tmp_ign.path().to_path_buf()).expect("open ign");
    let pi1 = rt_ign
        .command
        .run_proof("main", "t-ign", "echo", &["ok"])
        .expect("pi1");
    fs::write(tmp_ign.path().join("untracked_ok.txt"), "hello").expect("untracked");
    rt_ign
        .command
        .append_event(
            "main",
            "agent-1",
            AuthorityTier::AgentRecorded,
            EventDetail::StateUpdate {
                task: "t-ign".to_owned(),
                status: TaskStatus::Completed,
                evidence: Some(CompletionEvidence::Proof { seq: pi1.seq }),
                note: None,
                artifacts: Vec::new(),
                spec_path: None,
                context_files: Vec::new(),
                depends_on: Vec::new(),
                claim: None,
                task_class: None,
                step_contract: None,
                phase: None,
                audit_verdict: None,
                spec_approval_seq: None,
            },
        )
        .expect("ignore policy ignores untracked files");
}

#[test]
fn s15_o4_staged_mm_index_change_caught() {
    let tmp = TempDir::new().expect("tempdir");
    init_git_repo_with_commit(tmp.path());
    init_arlog_workspace(tmp.path(), vec![echo_rule()], None);

    // Stage v2 in index, write v3 in worktree (status = MM).
    fs::write(tmp.path().join("src.txt"), "v2-staged\n").expect("write v2");
    run_git(tmp.path(), &["add", "src.txt"]);
    fs::write(tmp.path().join("src.txt"), "v3-worktree\n").expect("write v3");

    let rt = WorkspaceRuntime::open(tmp.path().to_path_buf()).expect("open");
    let proof = rt
        .command
        .run_proof("main", "task-mm", "echo", &["ok"])
        .expect("proof on MM");

    // Re-stage v2.5 while keeping exact same v3-worktree on disk (status remains MM!).
    fs::write(tmp.path().join("src.txt"), "v2.5-staged\n").expect("write v2.5");
    run_git(tmp.path(), &["add", "src.txt"]);
    fs::write(tmp.path().join("src.txt"), "v3-worktree\n").expect("restore v3");

    let err = rt
        .command
        .append_event(
            "main",
            "agent-1",
            AuthorityTier::AgentRecorded,
            EventDetail::StateUpdate {
                task: "task-mm".to_owned(),
                status: TaskStatus::Completed,
                evidence: Some(CompletionEvidence::Proof { seq: proof.seq }),
                note: None,
                artifacts: Vec::new(),
                spec_path: None,
                context_files: Vec::new(),
                depends_on: Vec::new(),
                claim: None,
                task_class: None,
                step_contract: None,
                phase: None,
                audit_verdict: None,
                spec_approval_seq: None,
            },
        )
        .expect_err("staged index blob change under identical MM worktree must fail");
    assert!(matches!(err, ArlogError::StaleProof { .. }));
}

#[test]
fn s15_o5_mid_proof_mutation_recorded_and_blocked() {
    let tmp = TempDir::new().expect("tempdir");
    init_git_repo_with_commit(tmp.path());
    let touch_rule = AllowlistRule {
        program: "touch".to_owned(),
        allowed_arg_prefixes: vec!["mutated.txt".to_owned()],
        timeout_secs: Some(10),
    };
    init_arlog_workspace(tmp.path(), vec![touch_rule], None);

    let rt = WorkspaceRuntime::open(tmp.path().to_path_buf()).expect("open");
    let proof = rt
        .command
        .run_proof("main", "task-mut", "touch", &["mutated.txt"])
        .expect("proof still durably appended");

    match &proof.detail {
        EventDetail::Proof {
            git_state:
                Some(GitStateBinding::Git {
                    mutated_during_proof: true,
                    is_dirty: true,
                    ..
                }),
            ..
        } => {}
        other => panic!("expected mutated_during_proof=true, got {other:?}"),
    }

    let err = rt
        .command
        .append_event(
            "main",
            "agent-1",
            AuthorityTier::AgentRecorded,
            EventDetail::StateUpdate {
                task: "task-mut".to_owned(),
                status: TaskStatus::Completed,
                evidence: Some(CompletionEvidence::Proof { seq: proof.seq }),
                note: None,
                artifacts: Vec::new(),
                spec_path: None,
                context_files: Vec::new(),
                depends_on: Vec::new(),
                claim: None,
                task_class: None,
                step_contract: None,
                phase: None,
                audit_verdict: None,
                spec_approval_seq: None,
            },
        )
        .expect_err("mutated proof cannot satisfy COMPLETED");
    assert!(matches!(
        err,
        ArlogError::StaleProof {
            proof_seq,
            ref reason,
            ..
        } if proof_seq == proof.seq && reason.contains("mutated")
    ));
}

#[test]
fn s15_o6_proof_set_partial_staleness() {
    let tmp = TempDir::new().expect("tempdir");
    init_git_repo_with_commit(tmp.path());
    init_arlog_workspace(tmp.path(), vec![echo_rule()], None);

    let rt = WorkspaceRuntime::open(tmp.path().to_path_buf()).expect("open");
    let p1 = rt
        .command
        .run_proof("main", "task-set", "echo", &["ok"])
        .expect("p1");
    fs::write(tmp.path().join("src.txt"), "edited-between-proofs\n").expect("edit");
    let p2 = rt
        .command
        .run_proof("main", "task-set", "echo", &["ok"])
        .expect("p2");

    let err = rt
        .command
        .append_event(
            "main",
            "agent-1",
            AuthorityTier::AgentRecorded,
            EventDetail::StateUpdate {
                task: "task-set".to_owned(),
                status: TaskStatus::Completed,
                evidence: Some(CompletionEvidence::ProofSet {
                    seqs: vec![p1.seq, p2.seq],
                }),
                note: None,
                artifacts: Vec::new(),
                spec_path: None,
                context_files: Vec::new(),
                depends_on: Vec::new(),
                claim: None,
                task_class: None,
                step_contract: None,
                phase: None,
                audit_verdict: None,
                spec_approval_seq: None,
            },
        )
        .expect_err("proof_set with stale earlier proof must fail");
    assert!(matches!(
        err,
        ArlogError::StaleProof { proof_seq, .. } if proof_seq == p1.seq
    ));
}

#[test]
fn s15_o7_tier2_waiver_escape_hatch() {
    let tmp = TempDir::new().expect("tempdir");
    init_git_repo_with_commit(tmp.path());
    init_arlog_workspace(tmp.path(), vec![echo_rule()], None);

    let rt = WorkspaceRuntime::open(tmp.path().to_path_buf()).expect("open");
    let p1 = rt
        .command
        .run_proof("main", "task-waive", "echo", &["ok"])
        .expect("p1");
    fs::write(tmp.path().join("src.txt"), "post-proof-doc-tweak\n").expect("edit");

    // Stale proof fails...
    assert!(matches!(
        rt.command.append_event(
            "main",
            "agent-1",
            AuthorityTier::AgentRecorded,
            EventDetail::StateUpdate {
                task: "task-waive".to_owned(),
                status: TaskStatus::Completed,
                evidence: Some(CompletionEvidence::Proof { seq: p1.seq }),
                note: None,
                artifacts: Vec::new(),
                spec_path: None,
                context_files: Vec::new(),
                depends_on: Vec::new(),
                claim: None,
                task_class: None,
                step_contract: None,
                phase: None,
                audit_verdict: None,
                spec_approval_seq: None,
            },
        ),
        Err(ArlogError::StaleProof { .. })
    ));

    // ...but Tier-2 HumanCli waiver succeeds!
    let waiver = rt
        .command
        .record_human_decision(
            "main",
            "human-op",
            HumanDecisionInput {
                request_id: None,
                task: Some("task-waive".to_owned()),
                decision: Zeroizing::new("Waive stale proof for doc tweak".to_owned()),
                rationale: Zeroizing::new("Only docs touched after green tests".to_owned()),
                authority_tier: AuthorityTier::HumanCli,
                supersedes_seq: None,
                is_proof_waiver: true,
                autonomous_grant_tasks: None,
                orchestration_mode: None,
            },
        )
        .expect("record waiver");

    rt.command
        .append_event(
            "main",
            "agent-1",
            AuthorityTier::AgentRecorded,
            EventDetail::StateUpdate {
                task: "task-waive".to_owned(),
                status: TaskStatus::Completed,
                evidence: Some(CompletionEvidence::HumanWaiver {
                    decision_seq: waiver.seq,
                }),
                note: Some("waived by operator".to_owned()),
                artifacts: Vec::new(),
                spec_path: None,
                context_files: Vec::new(),
                depends_on: Vec::new(),
                claim: None,
                task_class: None,
                step_contract: None,
                phase: None,
                audit_verdict: None,
                spec_approval_seq: None,
            },
        )
        .expect("human waiver succeeds");
}

#[test]
fn s15_o8_unborn_head_renames_and_special_filenames() {
    // Unborn HEAD (fresh `git init` before first commit).
    let tmp = TempDir::new().expect("tempdir");
    run_git(tmp.path(), &["init", "-q"]);
    fs::write(tmp.path().join(".gitignore"), ".arlog/\n").expect("gitignore");
    fs::write(tmp.path().join("alpha.txt"), "staged-on-unborn\n").expect("alpha");
    run_git(tmp.path(), &["add", ".gitignore", "alpha.txt"]);
    init_arlog_workspace(tmp.path(), vec![echo_rule()], None);

    let rt = WorkspaceRuntime::open(tmp.path().to_path_buf()).expect("open unborn");
    let p_unborn = rt
        .command
        .run_proof("main", "t-unborn", "echo", &["ok"])
        .expect("proof unborn");
    assert!(matches!(
        p_unborn.detail,
        EventDetail::Proof {
            git_state: Some(GitStateBinding::Git {
                head_sha: None,
                is_dirty: true,
                digest_truncated: false,
                mutated_during_proof: false,
                ..
            }),
            ..
        }
    ));

    // Commit changes HEAD from None -> Some(sha), invalidating unborn proof.
    run_git(tmp.path(), &["commit", "-q", "-m", "first commit"]);
    assert!(matches!(
        rt.command.append_event(
            "main",
            "agent-1",
            AuthorityTier::AgentRecorded,
            EventDetail::StateUpdate {
                task: "t-unborn".to_owned(),
                status: TaskStatus::Completed,
                evidence: Some(CompletionEvidence::Proof { seq: p_unborn.seq }),
                note: None,
                artifacts: Vec::new(),
                spec_path: None,
                context_files: Vec::new(),
                depends_on: Vec::new(),
                claim: None,
                task_class: None,
                step_contract: None,
                phase: None,
                audit_verdict: None,
                spec_approval_seq: None,
            },
        ),
        Err(ArlogError::StaleProof { .. })
    ));

    // Staged rename + special filename with spaces (and newline on Unix).
    run_git(tmp.path(), &["mv", "alpha.txt", "beta with spaces.txt"]);
    #[cfg(unix)]
    fs::write(tmp.path().join("line1\nline2.txt"), "special\n").expect("newline filename");

    let p_rename = rt
        .command
        .run_proof("main", "t-rename", "echo", &["ok"])
        .expect("proof rename");
    rt.command
        .append_event(
            "main",
            "agent-1",
            AuthorityTier::AgentRecorded,
            EventDetail::StateUpdate {
                task: "t-rename".to_owned(),
                status: TaskStatus::Completed,
                evidence: Some(CompletionEvidence::Proof { seq: p_rename.seq }),
                note: None,
                artifacts: Vec::new(),
                spec_path: None,
                context_files: Vec::new(),
                depends_on: Vec::new(),
                claim: None,
                task_class: None,
                step_contract: None,
                phase: None,
                audit_verdict: None,
                spec_approval_seq: None,
            },
        )
        .expect("rename + special filenames complete cleanly");
}

#[test]
fn s15_o9_digest_truncation_fails_closed() {
    // 1. Single file > 1 MiB triggers digest_truncated = true and blocks COMPLETED.
    let tmp = TempDir::new().expect("tempdir");
    init_git_repo_with_commit(tmp.path());
    init_arlog_workspace(tmp.path(), vec![echo_rule()], None);

    fs::write(tmp.path().join("huge.bin"), vec![b'A'; 1024 * 1024 + 17]).expect("write >1MiB");
    let rt = WorkspaceRuntime::open(tmp.path().to_path_buf()).expect("open");
    let proof = rt
        .command
        .run_proof("main", "task-trunc", "echo", &["ok"])
        .expect("proof still recorded with truncation flag");
    assert!(matches!(
        proof.detail,
        EventDetail::Proof {
            git_state: Some(GitStateBinding::Git {
                digest_truncated: true,
                ..
            }),
            ..
        }
    ));
    let err = rt
        .command
        .append_event(
            "main",
            "agent-1",
            AuthorityTier::AgentRecorded,
            EventDetail::StateUpdate {
                task: "task-trunc".to_owned(),
                status: TaskStatus::Completed,
                evidence: Some(CompletionEvidence::Proof { seq: proof.seq }),
                note: None,
                artifacts: Vec::new(),
                spec_path: None,
                context_files: Vec::new(),
                depends_on: Vec::new(),
                claim: None,
                task_class: None,
                step_contract: None,
                phase: None,
                audit_verdict: None,
                spec_approval_seq: None,
            },
        )
        .expect_err("truncated digest must fail closed on COMPLETED");
    assert!(matches!(
        err,
        ArlogError::StaleProof { ref reason, .. } if reason.contains("truncated")
    ));

    // 2. > 1,000 untracked files triggers digest_truncated = true.
    let tmp_many = TempDir::new().expect("tempdir");
    init_git_repo_with_commit(tmp_many.path());
    let lot_dir = tmp_many.path().join("lot");
    fs::create_dir(&lot_dir).expect("mkdir lot");
    for i in 0..1_005 {
        fs::write(lot_dir.join(format!("f_{i:04}.txt")), b"x").expect("write small file");
    }
    let provider = GitWorkspaceStateProvider::new(tmp_many.path(), UntrackedPolicy::IncludeContent);
    let binding = provider.capture_workspace_state().expect("capture many");
    assert!(matches!(
        binding,
        GitStateBinding::Git {
            digest_truncated: true,
            ..
        }
    ));
}

#[test]
fn s15_o10_symlink_safety_non_git_fallback_and_git_transition() {
    // 1. Symlink hashes link target without dereferencing external file.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let ext = TempDir::new().expect("ext dir");
        let ext_file = ext.path().join("secret.txt");
        fs::write(&ext_file, "secret-v1").expect("write ext");

        let repo = TempDir::new().expect("repo dir");
        init_git_repo_with_commit(repo.path());
        symlink(&ext_file, repo.path().join("link_out")).expect("create symlink");

        let provider = GitWorkspaceStateProvider::new(repo.path(), UntrackedPolicy::IncludeContent);
        let b1 = provider.capture_workspace_state().expect("b1");

        // Changing external target file content must NOT change repo digest (never dereferenced).
        fs::write(&ext_file, "secret-v2-changed").expect("edit ext");
        let b2 = provider.capture_workspace_state().expect("b2");
        assert_eq!(b1, b2);

        // Retargeting the symlink itself DOES change digest.
        fs::remove_file(repo.path().join("link_out")).expect("rm link");
        symlink(ext.path().join("other.txt"), repo.path().join("link_out")).expect("re-symlink");
        let b3 = provider.capture_workspace_state().expect("b3");
        assert_ne!(b1, b3);
    }

    // 2. Clean non-git directory records NotAGitRepo and completes cleanly.
    let non_git = TempDir::new().expect("non-git tmp");
    init_arlog_workspace(non_git.path(), vec![echo_rule()], None);
    let rt_ng = WorkspaceRuntime::open(non_git.path().to_path_buf()).expect("open non-git");
    let p_ng = rt_ng
        .command
        .run_proof("main", "t-nongit", "echo", &["ok"])
        .expect("proof non-git");
    assert!(matches!(
        p_ng.detail,
        EventDetail::Proof {
            git_state: Some(GitStateBinding::NotAGitRepo),
            ..
        }
    ));
    rt_ng
        .command
        .append_event(
            "main",
            "agent-1",
            AuthorityTier::AgentRecorded,
            EventDetail::StateUpdate {
                task: "t-nongit".to_owned(),
                status: TaskStatus::Completed,
                evidence: Some(CompletionEvidence::Proof { seq: p_ng.seq }),
                note: None,
                artifacts: Vec::new(),
                spec_path: None,
                context_files: Vec::new(),
                depends_on: Vec::new(),
                claim: None,
                task_class: None,
                step_contract: None,
                phase: None,
                audit_verdict: None,
                spec_approval_seq: None,
            },
        )
        .expect("non-git -> non-git completes cleanly");

    // 3. Initializing git after a NotAGitRepo proof fails closed with StaleProof.
    let p_ng2 = rt_ng
        .command
        .run_proof("main", "t-trans-1", "echo", &["ok"])
        .expect("p_ng2");
    run_git(non_git.path(), &["init", "-q"]);
    assert!(matches!(
        rt_ng.command.append_event(
            "main",
            "agent-1",
            AuthorityTier::AgentRecorded,
            EventDetail::StateUpdate {
                task: "t-trans-1".to_owned(),
                status: TaskStatus::Completed,
                evidence: Some(CompletionEvidence::Proof { seq: p_ng2.seq }),
                note: None,
                artifacts: Vec::new(),
                spec_path: None,
                context_files: Vec::new(),
                depends_on: Vec::new(),
                claim: None,
                task_class: None,
                step_contract: None,
                phase: None,
                audit_verdict: None,
                spec_approval_seq: None,
            },
        ),
        Err(ArlogError::StaleProof { .. })
    ));

    // 4. Deleting .git after a bound git proof fails closed with StaleProof.
    let repo2 = TempDir::new().expect("repo2");
    init_git_repo_with_commit(repo2.path());
    init_arlog_workspace(repo2.path(), vec![echo_rule()], None);
    let rt2 = WorkspaceRuntime::open(repo2.path().to_path_buf()).expect("open repo2");
    let p_git = rt2
        .command
        .run_proof("main", "t-trans-2", "echo", &["ok"])
        .expect("p_git");
    fs::remove_dir_all(repo2.path().join(".git")).expect("delete .git");
    assert!(matches!(
        rt2.command.append_event(
            "main",
            "agent-1",
            AuthorityTier::AgentRecorded,
            EventDetail::StateUpdate {
                task: "t-trans-2".to_owned(),
                status: TaskStatus::Completed,
                evidence: Some(CompletionEvidence::Proof { seq: p_git.seq }),
                note: None,
                artifacts: Vec::new(),
                spec_path: None,
                context_files: Vec::new(),
                depends_on: Vec::new(),
                claim: None,
                task_class: None,
                step_contract: None,
                phase: None,
                audit_verdict: None,
                spec_approval_seq: None,
            },
        ),
        Err(ArlogError::StaleProof { .. })
    ));
}

#[test]
fn s15_o11_git_failure_inside_git_repo_and_missing_binary_policy() {
    // 1. Corrupt .git/HEAD fails closed with WorkspaceStateUnavailable (never NotAGitRepo).
    let tmp = TempDir::new().expect("corrupt repo");
    init_git_repo_with_commit(tmp.path());
    fs::write(tmp.path().join(".git").join("HEAD"), "corrupt-garbage\n").expect("corrupt HEAD");

    let provider = GitWorkspaceStateProvider::new(tmp.path(), UntrackedPolicy::IncludeContent);
    assert!(matches!(
        provider.capture_workspace_state(),
        Err(ArlogError::WorkspaceStateUnavailable { .. })
    ));

    // 2. Missing git binary: fails closed when .git exists, returns NotAGitRepo when no .git.
    let git_dir = TempDir::new().expect("git dir");
    init_git_repo_with_commit(git_dir.path());
    let missing_in_git =
        GitWorkspaceStateProvider::new(git_dir.path(), UntrackedPolicy::IncludeContent)
            .with_git_bin("arlog-nonexistent-git-binary-xyz");
    assert!(matches!(
        missing_in_git.capture_workspace_state(),
        Err(ArlogError::WorkspaceStateUnavailable { .. })
    ));

    let plain_dir = TempDir::new().expect("plain dir");
    let missing_no_git =
        GitWorkspaceStateProvider::new(plain_dir.path(), UntrackedPolicy::IncludeContent)
            .with_git_bin("arlog-nonexistent-git-binary-xyz");
    assert_eq!(
        missing_no_git.capture_workspace_state().expect("non-git"),
        GitStateBinding::NotAGitRepo
    );
}

#[test]
fn s15_o12_legacy_v1_hash_compat_and_completion() {
    let legacy_json = concat!(
        r#"{"schema_version":1,"id":"01ARZ3NDEKTSV4RRFFQ69G5FAV","seq":1,"#,
        r#""ts":"2026-12-03T12:00:00Z","session":"2026-12-03-001","branch":"main","#,
        r#""actor":"arlog-verifier","prev_hash":"GENESIS","hash":"","type":"proof","#,
        r#""payload":{"task":"legacy-t","cmd":"cargo test","exit_code":0,"stage":"GREEN","#,
        r#""output_snippet":"ok","verified_by_os":true}}"#
    );
    let mut ev: Event = serde_json::from_str(legacy_json).expect("deser legacy v1 proof");
    assert!(matches!(
        ev.detail,
        EventDetail::Proof {
            git_state: None,
            ..
        }
    ));
    let reser = serde_json::to_string(&ev).expect("reser");
    assert_eq!(reser, legacy_json);
    assert!(!reser.contains("git_state"));

    let hasher = Blake3Hasher;
    ev.hash = hasher.compute_event_hash(&ev).expect("hash");
    assert!(hasher.verify_event_hash(&ev).expect("verify"));

    // Completing against a legacy Proof (git_state: None) in a real git repo succeeds.
    let tmp = TempDir::new().expect("legacy completion repo");
    init_git_repo_with_commit(tmp.path());
    init_arlog_workspace(tmp.path(), vec![echo_rule()], None);

    let clock = Arc::new(SystemClock::new());
    let hasher = Arc::new(Blake3Hasher);
    let store = Arc::new(FileStore::new(
        tmp.path(),
        Arc::clone(&hasher),
        Arc::clone(&clock),
    ));
    store
        .with_write_tx("main", |tx| {
            let mut state = tx.load_state()?;
            let mut legacy_ev = Event {
                schema_version: 1,
                id: clock.new_ulid(),
                seq: 1,
                ts: clock.utc_rfc3339(),
                session: tx.session_id().to_owned(),
                branch: "main".to_owned(),
                actor: "arlog-verifier".to_owned(),
                model_id: None,
                role: None,
                prev_hash: state.last_hash.clone(),
                hash: String::new(),
                detail: EventDetail::Proof {
                    task: "legacy-t".to_owned(),
                    cmd: "cargo test".to_owned(),
                    exit_code: 0,
                    stage: ProofStage::Green,
                    output_snippet: "ok".to_owned(),
                    verified_by_os: true,
                    duration_ms: None,
                    output_bytes: None,
                    output_blake3: None,
                    git_state: None,
                },
            };
            legacy_ev.hash = hasher.compute_event_hash(&legacy_ev)?;
            let bytes = serde_json::to_vec(&legacy_ev).expect("ser");
            tx.append_event(&legacy_ev, &bytes)?;
            state.apply_event(&legacy_ev);
            tx.save_state(&state)?;
            Ok(())
        })
        .expect("seed legacy proof");

    // Mutate repo after legacy proof -> still completes cleanly because legacy proof has git_state: None.
    fs::write(tmp.path().join("src.txt"), "dirty-after-legacy\n").expect("dirty");
    let redactor = Arc::new(RegexRedactor::new(&[]).expect("redactor"));
    let verifier = Arc::new(
        OsProofVerifier::new(tmp.path(), vec![echo_rule()], Arc::clone(&redactor))
            .expect("verifier"),
    );
    let git_provider = Arc::new(GitWorkspaceStateProvider::new(
        tmp.path(),
        UntrackedPolicy::IncludeContent,
    ));
    let cmd = CommandService::with_workspace_state(
        store,
        clock,
        redactor,
        hasher,
        verifier,
        git_provider,
    );
    cmd.append_event(
        "main",
        "agent-1",
        AuthorityTier::AgentRecorded,
        EventDetail::StateUpdate {
            task: "legacy-t".to_owned(),
            status: TaskStatus::Completed,
            evidence: Some(CompletionEvidence::Proof { seq: 1 }),
            note: None,
            artifacts: Vec::new(),
            spec_path: None,
            context_files: Vec::new(),
            depends_on: Vec::new(),
            claim: None,
            task_class: None,
            step_contract: None,
            phase: None,
            audit_verdict: None,
            spec_approval_seq: None,
        },
    )
    .expect("legacy proof completes even on dirty repo");
}

#[test]
fn s15_o13_mcp_structured_remediation_validation_and_projections() {
    // 1. Every actionable ArlogError produces a bounded single-line remediation in MCP envelope.
    let sample_errors: Vec<ArlogError> = vec![
        ArlogError::AlreadyInitialized,
        ArlogError::NotInitialized,
        ArlogError::InvalidInput {
            field: "task",
            reason: "empty",
        },
        ArlogError::PayloadLimitExceeded {
            size_bytes: 70_000,
            max_bytes: 65_536,
        },
        ArlogError::UnsupportedSchemaVersion {
            found: 2,
            expected: 1,
        },
        ArlogError::BranchNotFound {
            branch: "missing".to_owned(),
        },
        ArlogError::BranchAlreadyExists {
            branch: "dup".to_owned(),
        },
        ArlogError::BranchHalted {
            branch: "main".to_owned(),
            reason: "corrupt".to_owned(),
        },
        ArlogError::EventNotFound {
            branch: "main".to_owned(),
            seq: 99,
        },
        ArlogError::MissingVerificationProof {
            task: "t".to_owned(),
        },
        ArlogError::InvalidCompletionEvidence {
            task: "t".to_owned(),
            reason: "bad seq",
        },
        ArlogError::StaleProof {
            task: "t".to_owned(),
            proof_seq: 5,
            reason: "working tree changed".to_owned(),
        },
        ArlogError::WorkspaceStateUnavailable {
            reason: "git failed".to_owned(),
        },
        ArlogError::TaskBlockedByHumanGate {
            task: "t".to_owned(),
            request_id: "r1".to_owned(),
        },
        ArlogError::UnauthorizedAuthority {
            required: AuthorityTier::HumanCli,
            actual: AuthorityTier::AgentRecorded,
        },
        ArlogError::VerifierImpersonation {
            actor: "arlog-verifier".to_owned(),
        },
        ArlogError::AllowlistDenied {
            cmd: "rm -rf /".to_owned(),
        },
        ArlogError::ProofTimeout {
            cmd: "cargo test".to_owned(),
            timeout_secs: 60,
        },
        ArlogError::ProofExecutionFailed {
            cmd: "bad".to_owned(),
            reason: "enoent".to_owned(),
        },
        ArlogError::RateLimitExceeded {
            violation: SecurityViolation::AllowlistDenied,
            suppressed_count: 3,
        },
        ArlogError::LockTimeout { timeout_secs: 5 },
        ArlogError::CorruptLedger {
            branch: "main".to_owned(),
            seq: Some(1),
            reason: "bad".to_owned(),
        },
        ArlogError::HashChainMismatch {
            branch: "main".to_owned(),
            seq: 2,
            expected: "aaa".to_owned(),
            found: "bbb".to_owned(),
        },
    ];

    for err in &sample_errors {
        let hint = remediation_for_error(err);
        assert!(!hint.is_empty());
        assert!(
            hint.len() <= MAX_MCP_REMEDIATION_BYTES,
            "remediation exceeds 256 B: {hint}"
        );
        let resp = tool_err_response(JsonRpcId::Number(1), err);
        assert_eq!(resp["result"]["isError"], true);
        let text = resp["result"]["content"][0]["text"].as_str().expect("text");
        let parsed: Value = serde_json::from_str(text).expect("valid json");
        assert!(parsed["code"].as_str().is_some());
        assert!(parsed["message"].as_str().is_some());
        let rem = parsed["remediation"].as_str().expect("remediation string");
        assert!(!rem.is_empty() && rem.len() <= MAX_MCP_REMEDIATION_BYTES);
        assert!(!rem.chars().any(char::is_control));
    }

    // 2. GitStateBinding validation rejects malformed SHAs and digests.
    let bad_sha = GitStateBinding::Git {
        head_sha: Some("NOT_HEX".to_owned()),
        is_dirty: false,
        working_tree_digest: "a".repeat(64),
        untracked_policy: UntrackedPolicy::IncludeContent,
        digest_truncated: false,
        mutated_during_proof: false,
    };
    assert!(matches!(
        bad_sha.validate(),
        Err(ArlogError::InvalidInput {
            field: "git_state.head_sha",
            ..
        })
    ));

    let bad_digest = GitStateBinding::Git {
        head_sha: Some("a".repeat(40)),
        is_dirty: false,
        working_tree_digest: "short".to_owned(),
        untracked_policy: UntrackedPolicy::IncludeContent,
        digest_truncated: false,
        mutated_during_proof: false,
    };
    assert!(matches!(
        bad_digest.validate(),
        Err(ArlogError::InvalidInput {
            field: "git_state.working_tree_digest",
            ..
        })
    ));

    // 3. Projection rendering (dashboard, handoff, markdown, tail) with git provenance.
    let binding = GitStateBinding::Git {
        head_sha: Some("764be41deadbeef0123456789abcdef012345678".to_owned()),
        is_dirty: true,
        working_tree_digest: "b".repeat(64),
        untracked_policy: UntrackedPolicy::IncludeContent,
        digest_truncated: true,
        mutated_during_proof: true,
    };
    let proof_ev = Event {
        schema_version: 1,
        id: "01ARZ3NDEKTSV4RRFFQ69G5FAV".to_owned(),
        seq: 1,
        ts: "2026-12-07T02:00:00Z".to_owned(),
        session: "2026-12-07-001".to_owned(),
        branch: "main".to_owned(),
        actor: "arlog-verifier".to_owned(),
        model_id: None,
        role: None,
        prev_hash: "GENESIS".to_owned(),
        hash: "c".repeat(64),
        detail: EventDetail::Proof {
            task: "slice-15".to_owned(),
            cmd: "cargo test".to_owned(),
            exit_code: 0,
            stage: ProofStage::Green,
            output_snippet: "ok".to_owned(),
            verified_by_os: true,
            duration_ms: Some(120),
            output_bytes: None,
            output_blake3: None,
            git_state: Some(binding),
        },
    };
    let mut state = SessionState::new_root("2026-12-07-001", "main");
    state.apply_event(&proof_ev);

    let proj = TextProjector::new();
    let expected_token = "764be41+dirty!mutated!truncated";

    let dash = proj.to_dashboard(&state);
    assert!(dash.contains(&format!("[{expected_token}]")), "dash={dash}");

    let handoff = proj.to_compact_handoff(&state, std::slice::from_ref(&proof_ev));
    assert!(handoff.len() <= 16_384);
    assert!(
        handoff.contains(&format!("    git: \"{expected_token}\"")),
        "handoff={handoff}"
    );

    let md = proj.to_markdown_with_mode(
        &state,
        std::slice::from_ref(&proof_ev),
        MarkdownProofMode::FoldGreen,
    );
    assert!(
        md.contains(&format!("| **Git:** `{expected_token}`")),
        "md={md}"
    );

    let tail_line = proj.format_event_line(&proof_ev);
    assert!(
        tail_line.contains(&format!("git={expected_token}")),
        "tail={tail_line}"
    );
}

#[test]
fn s15_git_timeout_fails_closed() {
    let tmp = TempDir::new().expect("timeout repo");
    init_git_repo_with_commit(tmp.path());

    // Non-zero exit from failing git binary fails closed.
    let fake_fail = GitWorkspaceStateProvider::new(tmp.path(), UntrackedPolicy::IncludeContent)
        .with_git_bin("false")
        .with_timeout_secs(1);
    assert!(matches!(
        fake_fail.capture_workspace_state(),
        Err(ArlogError::WorkspaceStateUnavailable { .. })
    ));

    // Real hanging subprocess hits timeout guard, gets killed & reaped, and fails closed.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let script_dir = TempDir::new().expect("script dir");
        let slow_git = script_dir.path().join("slow-git");
        fs::write(&slow_git, "#!/bin/sh\nsleep 15\n").expect("write slow-git");
        fs::set_permissions(&slow_git, fs::Permissions::from_mode(0o755)).expect("chmod");

        let slow_provider =
            GitWorkspaceStateProvider::new(tmp.path(), UntrackedPolicy::IncludeContent)
                .with_git_bin(slow_git.to_string_lossy().into_owned())
                .with_timeout_secs(1);
        let started = std::time::Instant::now();
        let err = slow_provider
            .capture_workspace_state()
            .expect_err("hanging git must time out");
        assert!(
            started.elapsed().as_secs() < 5,
            "timeout must abort promptly"
        );
        assert!(matches!(
            err,
            ArlogError::WorkspaceStateUnavailable { ref reason } if reason.contains("timeout")
        ));
    }
}

#[cfg(unix)]
#[test]
fn s15_rt_fifo_exec_bit_and_trailing_space_toplevel_hardening() {
    use std::os::unix::fs::PermissionsExt;

    // 1. Executable mode bit toggle on an already-dirty tracked file invalidates digest.
    let tmp = TempDir::new().expect("exec bit repo");
    init_git_repo_with_commit(tmp.path());
    fs::write(tmp.path().join("src.txt"), "dirty-content\n").expect("dirty");
    let provider = GitWorkspaceStateProvider::new(tmp.path(), UntrackedPolicy::IncludeContent);
    let b1 = provider.capture_workspace_state().expect("b1");
    fs::set_permissions(
        tmp.path().join("src.txt"),
        fs::Permissions::from_mode(0o755),
    )
    .expect("chmod +x");
    let b2 = provider.capture_workspace_state().expect("b2");
    assert_ne!(b1, b2, "chmod +x on dirty tracked file must change digest");

    // 2. Named pipe (FIFO) in untracked workspace must not block hashing.
    let fifo_path = tmp.path().join("evil.fifo");
    let mkfifo_status = Command::new("mkfifo")
        .arg(&fifo_path)
        .status()
        .expect("mkfifo");
    assert!(mkfifo_status.success());
    let b_fifo = provider
        .capture_workspace_state()
        .expect("FIFO must hash as SPECIAL without blocking");
    assert!(matches!(
        b_fifo,
        GitStateBinding::Git { is_dirty: true, .. }
    ));

    // 3. Repository directory name with trailing space resolves toplevel accurately.
    let parent = TempDir::new().expect("space parent");
    let spaced_repo = parent.path().join("repo with trailing space ");
    fs::create_dir(&spaced_repo).expect("mkdir spaced");
    init_git_repo_with_commit(&spaced_repo);
    fs::write(spaced_repo.join("src.txt"), "modified-in-spaced-repo\n").expect("edit");
    let spaced_provider =
        GitWorkspaceStateProvider::new(&spaced_repo, UntrackedPolicy::IncludeContent);
    let bs1 = spaced_provider.capture_workspace_state().expect("bs1");
    fs::write(
        spaced_repo.join("src.txt"),
        "modified-again-in-spaced-repo\n",
    )
    .expect("edit2");
    let bs2 = spaced_provider.capture_workspace_state().expect("bs2");
    assert_ne!(
        bs1, bs2,
        "toplevel trailing space must not break file hashing"
    );
}

#[test]
fn s15_subdir_workspace_inside_git_repo_resolves_toplevel() {
    let tmp = TempDir::new().expect("subdir repo");
    init_git_repo_with_commit(tmp.path());
    let sub: PathBuf = tmp.path().join("packages").join("app");
    fs::create_dir_all(&sub).expect("mkdir sub");
    fs::write(sub.join("mod.rs"), "pub fn x() {}\n").expect("write mod.rs");
    init_arlog_workspace(&sub, vec![echo_rule()], None);

    let rt = WorkspaceRuntime::open(sub.clone()).expect("open sub");
    let p1 = rt
        .command
        .run_proof("main", "sub-task", "echo", &["ok"])
        .expect("proof in subdir");

    // Edit file at repo root (outside subdir) -> still invalidates proof!
    fs::write(tmp.path().join("src.txt"), "root-changed\n").expect("edit root");
    assert!(matches!(
        rt.command.append_event(
            "main",
            "agent-1",
            AuthorityTier::AgentRecorded,
            EventDetail::StateUpdate {
                task: "sub-task".to_owned(),
                status: TaskStatus::Completed,
                evidence: Some(CompletionEvidence::Proof { seq: p1.seq }),
                note: None,
                artifacts: Vec::new(),
                spec_path: None,
                context_files: Vec::new(),
                depends_on: Vec::new(),
                claim: None,
                task_class: None,
                step_contract: None,
                phase: None,
                audit_verdict: None,
                spec_approval_seq: None,
            },
        ),
        Err(ArlogError::StaleProof { .. })
    ));
}
