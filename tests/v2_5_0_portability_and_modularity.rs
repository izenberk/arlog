use std::fs;
use std::path::Path;
use std::sync::Arc;

use arlog::adapters::inbound::cli::skill::{EMBEDDED_ARLOG_CLI_REF, EMBEDDED_ARLOG_OPS_SKILL};
use arlog::adapters::inbound::mcp::protocol::MCP_INITIALIZE_INSTRUCTIONS;
use arlog::adapters::outbound::{
    Blake3Hasher, Ed25519SignatureVerifier, FileStore, RegexRedactor, SystemClock, TextProjector,
};
use arlog::core::domain::{
    A2HIntent, AuthorityTier, CompletionEvidence, EventDetail, HumanDecisionInput,
    HumanRequestInput, MAX_EMBEDDED_CLI_REF_BYTES, MAX_EMBEDDED_SKILL_BYTES, ProofExecutionResult,
    ProofSuiteStep, TaskClaimAction, TaskStatus,
};
use arlog::core::ports::{ActorContext, CommandPort, ProofRunner, QueryPort};
use arlog::core::services::{
    AuditContext, AuditDigestRequest, CommandPorts, CommandService, CommandServiceConfig,
    EventFilter, ProofDetailRequest, QueryService,
};
use arlog::error::ArlogError;
use tempfile::TempDir;
use zeroize::Zeroizing;

#[derive(Clone)]
struct AlwaysGreenRunner;

impl ProofRunner for AlwaysGreenRunner {
    fn execute_proof(
        &self,
        _program: &str,
        _args: &[&str],
        _timeout_secs: u64,
        _max_output_bytes: usize,
    ) -> Result<ProofExecutionResult, ArlogError> {
        Ok(ProofExecutionResult {
            exit_code: 0,
            output_snippet: "ok: 1 passed\n".to_owned(),
            timed_out: false,
            truncated: false,
            duration_ms: 5,
            output_bytes: 13,
            output_blake3: Some("a".repeat(64)),
            env_scrubbed: Some(true),
            env_passed_keys: vec!["PATH".to_owned()],
        })
    }
}

fn collect_rs_files(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    for entry in fs::read_dir(dir).expect("read_dir") {
        let path = entry.expect("entry").path();
        if path.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

/// Spec 45 Oracle O1 & O5: Zero hardcoded Unix O_NONBLOCK/O_NOFOLLOW/ELOOP numbers
/// anywhere in `src/`, and hexagonal purity preserved in `src/core/`.
#[test]
fn o1_zero_hardcoded_unix_flags_and_hexagonal_core_purity() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let src_dir = manifest_dir.join("src");
    let mut files = Vec::new();
    collect_rs_files(&src_dir, &mut files);
    assert!(!files.is_empty());

    for file in &files {
        let content = fs::read_to_string(file).expect("read src file");
        assert!(
            !content.contains("custom_flags(0x"),
            "hardcoded Unix custom_flags found in {}",
            file.display()
        );
        assert!(
            !content.contains("raw_os_error() == Some(40)")
                && !content.contains("raw_os_error() == Some(62)"),
            "hardcoded Unix ELOOP errno found in {}",
            file.display()
        );
    }

    // Verify src/core/ maintains strict hexagonal purity (no adapters/fs/process/net imports).
    let core_dir = src_dir.join("core");
    let mut core_files = Vec::new();
    collect_rs_files(&core_dir, &mut core_files);
    for file in &core_files {
        let content = fs::read_to_string(file).expect("read core file");
        for forbidden in [
            "crate::adapters",
            "std::fs",
            "std::process",
            "std::net",
            "rustix",
            "win32job",
        ] {
            assert!(
                !content.contains(forbidden),
                "forbidden import `{forbidden}` in core file {}",
                file.display()
            );
        }
    }
}

/// Spec 45 Oracle O2: `relay/state.rs` lock file rejects symlinks and FIFOs without hanging.
#[cfg(unix)]
#[test]
fn o2_relay_state_lock_rejects_symlink_and_fifo_without_blocking() {
    use arlog::adapters::outbound::RelayClientStateStore;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::time::{Duration, Instant};

    let tmp = TempDir::new().expect("tempdir");
    let ks_root = tmp.path().join("ks");
    let ws_root = tmp.path().join("ws");
    fs::create_dir_all(&ks_root).expect("ks dir");
    fs::create_dir_all(&ws_root).expect("ws dir");
    fs::set_permissions(&ks_root, fs::Permissions::from_mode(0o700)).expect("chmod ks");

    let store = RelayClientStateStore::open(&ks_root, &ws_root).expect("open relay state");
    let lock_path = ks_root.join("relay_state.lock");

    // 1. Symlink lock file fails closed.
    let target = tmp.path().join("decoy");
    fs::write(&target, b"decoy").expect("decoy");
    symlink(&target, &lock_path).expect("symlink lock");
    let err = store.record_pushed_logical_digest(
        "http://127.0.0.1:8787",
        "01ARZ3NDEKTSV4RRFFQ69G5FAV",
        "dev-a",
        &"a".repeat(64),
    );
    assert!(
        matches!(err, Err(ArlogError::KeystoreSecurityViolation { .. })),
        "expected KeystoreSecurityViolation for symlink lock, got: {err:?}"
    );
    fs::remove_file(&lock_path).expect("rm symlink");

    // 2. FIFO lock file fails closed immediately without hanging.
    let mkfifo_ok = std::process::Command::new("mkfifo")
        .arg(&lock_path)
        .status()
        .is_ok_and(|s| s.success());
    if mkfifo_ok {
        let started = Instant::now();
        let err = store.record_pushed_logical_digest(
            "http://127.0.0.1:8787",
            "01ARZ3NDEKTSV4RRFFQ69G5FAV",
            "dev-a",
            &"b".repeat(64),
        );
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "FIFO lock must not hang"
        );
        assert!(
            matches!(err, Err(ArlogError::KeystoreSecurityViolation { .. })),
            "expected KeystoreSecurityViolation for FIFO lock, got: {err:?}"
        );
        fs::remove_file(&lock_path).expect("rm fifo");
    }

    // 3. Permissive 0644 relay_state.lock fails closed WITHOUT silently chmodding to 0600 (RT HIGH-3).
    fs::write(&lock_path, b"").expect("create lock");
    fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o644)).expect("chmod 0644");
    let perm_err = store.record_pushed_logical_digest(
        "http://127.0.0.1:8787",
        "01ARZ3NDEKTSV4RRFFQ69G5FAV",
        "dev-a",
        &"c".repeat(64),
    );
    assert!(
        matches!(perm_err, Err(ArlogError::KeystoreSecurityViolation { .. })),
        "expected KeystoreSecurityViolation for 0644 relay_state.lock, got: {perm_err:?}"
    );
    let mode_after = fs::symlink_metadata(&lock_path)
        .expect("stat lock after")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(
        mode_after, 0o644,
        "relay_state.lock mode must not be silently mutated on rejection"
    );
}

/// Red-Team HIGH-2: `.arlog/lock` rejects symlinks and FIFOs immediately via `open_lock_file_secure`.
#[cfg(unix)]
#[test]
fn rt_high2_workspace_lock_rejects_symlink_and_fifo_without_blocking() {
    use arlog::core::ports::LedgerStore;
    use std::os::unix::fs::symlink;
    use std::time::{Duration, Instant};

    let tmp = TempDir::new().expect("tempdir");
    let store = FileStore::new(tmp.path(), Blake3Hasher, SystemClock::new());
    store.init().expect("init");
    let lock_path = tmp.path().join(".arlog").join("lock");
    fs::remove_file(&lock_path).expect("rm original lock");

    // 1. Symlink `.arlog/lock` fails closed with CorruptLedger.
    let target = tmp.path().join("outside.txt");
    fs::write(&target, b"untouched").expect("write target");
    symlink(&target, &lock_path).expect("symlink lock");
    let err = store.load_state("main");
    assert!(
        matches!(err, Err(ArlogError::CorruptLedger { .. })),
        "expected CorruptLedger for symlink .arlog/lock, got: {err:?}"
    );
    fs::remove_file(&lock_path).expect("rm symlink");

    // 2. FIFO `.arlog/lock` fails closed immediately (< 500ms) without hanging.
    let mkfifo_ok = std::process::Command::new("mkfifo")
        .arg(&lock_path)
        .status()
        .is_ok_and(|s| s.success());
    if mkfifo_ok {
        let started = Instant::now();
        let err = store.load_state("main");
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "FIFO .arlog/lock must not hang"
        );
        assert!(
            matches!(err, Err(ArlogError::CorruptLedger { .. })),
            "expected CorruptLedger for FIFO .arlog/lock, got: {err:?}"
        );
    }
}

fn exercise_reconciled_ports<C: CommandPort, Q: QueryPort>(cmd: &C, query: &Q) {
    cmd.init_workspace().expect("init");
    let g1 = cmd
        .set_goal("main", Zeroizing::new("Ship v2.5.0".to_owned()))
        .expect("set_goal");
    assert_eq!(g1.seq, 1);

    let g2 = cmd.clear_goal("main").expect("clear_goal");
    assert_eq!(g2.seq, 2);

    let rat = cmd
        .append_event(
            "main",
            ActorContext::new("agent-a").with_model_id(Some("gemini-3")),
            AuthorityTier::AgentRecorded,
            EventDetail::Rationale {
                task: Some("t-ports".to_owned()),
                decision: "Use canonical ports".to_owned(),
                reason: "Align CommandPort and QueryPort".to_owned(),
            },
        )
        .expect("append_event with ActorContext");
    assert_eq!(rat.model_id.as_deref(), Some("gemini-3"));

    let claim_ev = cmd
        .manage_task_claim(
            "main",
            "agent-a",
            AuthorityTier::AgentRecorded,
            "t-ports",
            TaskClaimAction::Claim,
        )
        .expect("manage_task_claim");
    assert_eq!(claim_ev.seq, 4);

    let req_ev = cmd
        .request_human(
            "main",
            ActorContext::new("agent-a").with_model_id(Some("gemini-3")),
            HumanRequestInput {
                request_id: "req-1".to_owned(),
                task: "t-ports".to_owned(),
                intent: A2HIntent::Collect,
                question: Zeroizing::new("Proceed?".to_owned()),
                options: vec![Zeroizing::new("Yes".to_owned())],
                blocking: false,
            },
        )
        .expect("request_human");
    assert_eq!(req_ev.seq, 5);

    let dec_ev = cmd
        .record_human_decision(
            "main",
            "human-dev",
            HumanDecisionInput {
                request_id: Some("req-1".to_owned()),
                task: Some("t-ports".to_owned()),
                decision: Zeroizing::new("Approved".to_owned()),
                rationale: Zeroizing::new("Looks clean".to_owned()),
                authority_tier: AuthorityTier::HumanCli,
                supersedes_seq: None,
                is_proof_waiver: false,
                waiver_kind: None,
            },
        )
        .expect("record_human_decision");
    assert_eq!(dec_ev.seq, 6);

    let suite = vec![ProofSuiteStep {
        program: "cargo".to_owned(),
        args: vec!["test".to_owned()],
        timeout_secs: Some(30),
    }];
    let suite_res = cmd
        .run_proof_suite("main", "t-ports", &suite)
        .expect("run_proof_suite");
    assert!(suite_res.passed);
    let proof_seq = suite_res.events[0].seq;

    let _done = cmd
        .append_event(
            "main",
            "agent-a",
            AuthorityTier::AgentRecorded,
            EventDetail::StateUpdate {
                task: "t-ports".to_owned(),
                status: TaskStatus::Completed,
                evidence: Some(CompletionEvidence::Proof { seq: proof_seq }),
                note: Some("verified".to_owned()),
                artifacts: vec![],
                spec_path: None,
                context_files: vec![],
                depends_on: vec![],
                claim: None,
            },
        )
        .expect("complete task");

    // Exercise every QueryPort method through the trait bound.
    let state = query.get_state("main").expect("get_state");
    assert_eq!(state.last_seq, 8);
    assert_eq!(query.get_recent_events("main", 10, None).unwrap().len(), 8);
    let (filtered, tip) = query
        .get_filtered_events_with_tip("main", &EventFilter::default(), 5, None)
        .expect("get_filtered_events_with_tip");
    assert_eq!(filtered.len(), 5);
    assert_eq!(tip, 8);
    assert!(query.get_handoff("main", 5).unwrap().contains("t-ports"));
    assert!(
        query
            .get_task_handoff("main", "t-ports", 2048)
            .unwrap()
            .contains("t-ports")
    );
    let pkt = query
        .get_task_context("main", "t-ports")
        .expect("get_task_context");
    assert_eq!(pkt.task, "t-ports");
    assert_eq!(query.get_event("main", proof_seq).unwrap().seq, proof_seq);
    let insp = query
        .get_event_inspection("main", proof_seq, 0, 1024, false)
        .expect("get_event_inspection");
    assert!(insp.proof_detail.is_some());
    let detail = query
        .get_proof_detail(
            "main",
            &ProofDetailRequest {
                seq: proof_seq,
                offset: 0,
                max_bytes: 1024,
            },
        )
        .expect("get_proof_detail");
    assert_eq!(detail.seq, proof_seq);
    let stats = query
        .get_ledger_stats("main", None)
        .expect("get_ledger_stats");
    assert_eq!(stats.total_events, 8);
    let audit = query
        .get_audit_digest(
            "main",
            &AuditContext::minimal(),
            &AuditDigestRequest::default(),
        )
        .expect("get_audit_digest");
    assert!(audit.digest.integrity_ok);
    assert_eq!(query.verify_chain("main").expect("verify_chain"), 8);
    let full = query
        .verify_branch_full("main", &Ed25519SignatureVerifier)
        .expect("verify_branch_full");
    assert_eq!(full.verified_events, 8);
    let att = query
        .verify_attestations("main", None, &Ed25519SignatureVerifier)
        .expect("verify_attestations");
    assert_eq!(att.unsigned_legacy, 8);
    assert_eq!(query.replay_at("main", 3).expect("replay_at").last_seq, 3);
    assert_eq!(query.list_branches().expect("list_branches"), vec!["main"]);
}

/// Spec 45 Oracle O4: All driving operations work cleanly via `CommandPort` & `QueryPort`.
#[test]
fn o4_reconciled_command_and_query_ports_roundtrip() {
    let tmp = TempDir::new().expect("tempdir");
    let store = Arc::new(FileStore::new(tmp.path(), Blake3Hasher, SystemClock::new()));
    let clock = Arc::new(SystemClock::new());
    let redactor = Arc::new(RegexRedactor::default_rules());
    let hasher = Arc::new(Blake3Hasher);

    let cmd = CommandService::with_ports(
        Arc::clone(&store),
        clock,
        redactor,
        Arc::clone(&hasher),
        AlwaysGreenRunner,
        CommandPorts::default(),
        CommandServiceConfig::default(),
    );
    let query = QueryService::new(store, hasher, TextProjector::default());

    exercise_reconciled_ports(&cmd, &query);
}

/// Spec 45 Oracle O6: v2.5.0 version bump and embedded doc/MCP size caps.
#[test]
fn o6_v2_5_0_release_metadata_and_embedded_caps() {
    assert_eq!(env!("CARGO_PKG_VERSION"), "2.5.0");
    assert!(
        EMBEDDED_ARLOG_OPS_SKILL.len() <= MAX_EMBEDDED_SKILL_BYTES,
        "SKILL.md ({} B) exceeds {} B cap",
        EMBEDDED_ARLOG_OPS_SKILL.len(),
        MAX_EMBEDDED_SKILL_BYTES
    );
    assert!(
        EMBEDDED_ARLOG_CLI_REF.len() <= MAX_EMBEDDED_CLI_REF_BYTES,
        "references/cli.md ({} B) exceeds {} B cap",
        EMBEDDED_ARLOG_CLI_REF.len(),
        MAX_EMBEDDED_CLI_REF_BYTES
    );
    assert!(
        MCP_INITIALIZE_INSTRUCTIONS.len() <= 2_048,
        "MCP instructions ({} B) exceeds 2048 B cap",
        MCP_INITIALIZE_INSTRUCTIONS.len()
    );
    let changelog = fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("CHANGELOG.md"))
        .expect("read CHANGELOG.md");
    assert!(
        changelog.contains("## `v2.5.0`"),
        "CHANGELOG.md must contain a v2.5.0 section"
    );
}
