#![forbid(unsafe_code)]

use std::fs;
use std::io::Cursor;
use std::path::Path;
use std::sync::Arc;
#[cfg(unix)]
use std::time::Instant;

use arlog::adapters::inbound::cli::workspace::WorkspaceRuntime;
use arlog::adapters::inbound::mcp::{McpServerConfig, serve_mcp_with_config};
use arlog::adapters::outbound::crypto::{Ed25519EventSigner, Ed25519SignatureVerifier};
#[cfg(unix)]
use arlog::adapters::outbound::env::probe_command_first_line;
use arlog::adapters::outbound::env::{OsEnvironmentProvider, sanitize_toolchain_line};
use arlog::adapters::outbound::{
    Blake3Hasher, FileStore, OsProofVerifier, RegexRedactor, SystemClock, TextProjector,
};
use arlog::core::domain::{
    AllowlistRule, AuthorityTier, CompletionEvidence, Config, EnvFingerprint, Event, EventDetail,
    GENESIS_HASH, GitStateBinding, MAX_ENV_FINGERPRINT_BYTES, MAX_HANDOFF_BUDGET_BYTES,
    MachineRecord, MachineRegistry, ProofExecutionResult, ProofStage, SCHEMA_VERSION_V1,
    SessionState, TaskStatus, UntrackedPolicy, VERIFIER_ACTOR,
};
use arlog::core::ports::{
    CommandPort, EnvironmentProvider, Hasher, LedgerStore, LedgerWriteTx, Projector, ProofRunner,
    WorkspaceStateProvider,
};
use arlog::core::services::{
    AuditContext, AuditDigestRequest, CommandPorts, CommandService, CommandServiceConfig,
    ProofDetailRequest, RiskFlagCode, RiskSeverity, build_audit_digest, extract_proof_detail,
};
use arlog::error::ArlogError;
use serde_json::Value;
use tempfile::TempDir;
use zeroize::Zeroizing;

#[derive(Clone)]
struct StaticWorkspaceState(GitStateBinding);

impl WorkspaceStateProvider for StaticWorkspaceState {
    fn capture_workspace_state(&self) -> Result<GitStateBinding, ArlogError> {
        Ok(self.0.clone())
    }
}

#[derive(Clone)]
struct StaticEnvProvider(Option<EnvFingerprint>);

impl EnvironmentProvider for StaticEnvProvider {
    fn capture_environment(&self) -> Option<EnvFingerprint> {
        self.0.clone()
    }
}

#[derive(Clone, Copy)]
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
            output_snippet: "test result: ok. 1 passed; 0 failed".to_owned(),
            timed_out: false,
            truncated: false,
            duration_ms: 12,
            output_bytes: 34,
            output_blake3: None,
            env_scrubbed: None,
            env_passed_keys: Vec::new(),
        })
    }
}

fn clean_git(sha: &str) -> GitStateBinding {
    GitStateBinding::Git {
        head_sha: Some(sha.to_owned()),
        is_dirty: false,
        working_tree_digest: "a".repeat(64),
        untracked_policy: UntrackedPolicy::IncludeContent,
        digest_truncated: false,
        mutated_during_proof: false,
        truncation_reasons: Vec::new(),
        truncated_paths: Vec::new(),
    }
}

fn dirty_git(sha: &str) -> GitStateBinding {
    GitStateBinding::Git {
        head_sha: Some(sha.to_owned()),
        is_dirty: true,
        working_tree_digest: "b".repeat(64),
        untracked_policy: UntrackedPolicy::IncludeContent,
        digest_truncated: false,
        mutated_during_proof: false,
        truncation_reasons: Vec::new(),
        truncated_paths: Vec::new(),
    }
}

fn enroll_two_machines(
    store: &FileStore<Blake3Hasher, SystemClock>,
) -> (Ed25519EventSigner, Ed25519EventSigner) {
    let signer_a =
        Ed25519EventSigner::from_seed("desktop-mac".to_owned(), Zeroizing::new([11u8; 32]))
            .expect("signer a");
    let signer_b =
        Ed25519EventSigner::from_seed("laptop-linux".to_owned(), Zeroizing::new([22u8; 32]))
            .expect("signer b");

    let mut reg = MachineRegistry::new("01ARZ3NDEKTSV4RRFFQ69G5FAV");
    reg.enroll(MachineRecord {
        machine_id: "desktop-mac".to_owned(),
        key_id: signer_a.key_id().to_owned(),
        public_key: signer_a.public_key_b64(),
        label: Some("Mac Studio".to_owned()),
        enrolled_at: "2026-12-09T00:00:00Z".to_owned(),
        revoked_at: None,
        revoke_reason: None,
    })
    .expect("enroll a");
    reg.enroll(MachineRecord {
        machine_id: "laptop-linux".to_owned(),
        key_id: signer_b.key_id().to_owned(),
        public_key: signer_b.public_key_b64(),
        label: Some("Linux Laptop".to_owned()),
        enrolled_at: "2026-12-09T00:00:00Z".to_owned(),
        revoked_at: None,
        revoke_reason: None,
    })
    .expect("enroll b");
    store.save_machine_registry(&reg).expect("save registry");
    (signer_a, signer_b)
}

#[allow(clippy::too_many_arguments)]
fn make_v2_cmd(
    ws: &Path,
    git: GitStateBinding,
    signer: Ed25519EventSigner,
    env_fp: Option<EnvFingerprint>,
    require_local_env_proof: bool,
) -> CommandService<
    FileStore<Blake3Hasher, SystemClock>,
    SystemClock,
    RegexRedactor,
    Blake3Hasher,
    AlwaysGreenRunner,
    StaticWorkspaceState,
    Ed25519EventSigner,
    StaticEnvProvider,
    Ed25519SignatureVerifier,
> {
    CommandService::with_ports(
        FileStore::new(ws, Blake3Hasher, SystemClock::new()),
        SystemClock::new(),
        RegexRedactor::default_rules(),
        Blake3Hasher,
        AlwaysGreenRunner,
        CommandPorts {
            workspace_state: StaticWorkspaceState(git),
            signer,
            env_provider: StaticEnvProvider(env_fp),
            sig_verifier: Ed25519SignatureVerifier,
        },
        CommandServiceConfig {
            require_local_env_proof,
            ..CommandServiceConfig::default()
        },
    )
}

#[test]
fn o1_v1_proof_hash_continuity_and_env_fingerprint_bounds() {
    let hasher = Blake3Hasher;
    let mut legacy_proof = Event {
        schema_version: SCHEMA_VERSION_V1,
        id: "01ARZ3NDEKTSV4RRFFQ69G5FAV".to_owned(),
        seq: 1,
        ts: "2026-12-08T10:00:00Z".to_owned(),
        session: "2026-12-08-001".to_owned(),
        branch: "main".to_owned(),
        actor: VERIFIER_ACTOR.to_owned(),
        model_id: None,
        machine_id: None,
        attestation: None,
        prev_hash: GENESIS_HASH.to_owned(),
        hash: String::new(),
        detail: EventDetail::Proof {
            task: "legacy-task".to_owned(),
            cmd: "cargo test".to_owned(),
            exit_code: 0,
            stage: ProofStage::Green,
            output_snippet: "ok".to_owned(),
            verified_by_os: true,
            duration_ms: Some(42),
            output_bytes: None,
            output_blake3: None,
            git_state: None,
            env_fingerprint: None,
            env_scrubbed: None,
            env_passed_keys: Vec::new(),
            cmd_blake3: None,
        },
    };
    legacy_proof.hash = hasher.compute_event_hash(&legacy_proof).unwrap();
    let json = serde_json::to_string(&legacy_proof).unwrap();
    assert!(!json.contains("env_fingerprint"));
    let decoded: Event = serde_json::from_str(&json).unwrap();
    assert!(hasher.verify_event_hash(&decoded).unwrap());

    // Valid EnvFingerprint passes validation and fits <= 512 B.
    let valid = EnvFingerprint {
        os: "linux".to_owned(),
        arch: "x86_64".to_owned(),
        toolchain: Some("rustc 1.85.0 (4d91de4e4 2025-02-17)".to_owned()),
    };
    assert!(valid.validate().is_ok());
    assert!(serde_json::to_vec(&valid).unwrap().len() <= MAX_ENV_FINGERPRINT_BYTES);

    // Invalid os/arch tokens rejected.
    for bad_os in ["", "linux/gnu", "linux\n", &"a".repeat(65)] {
        let fp = EnvFingerprint {
            os: bad_os.to_owned(),
            arch: "x86_64".to_owned(),
            toolchain: None,
        };
        assert!(matches!(
            fp.validate(),
            Err(ArlogError::InvalidInput {
                field: "env_fingerprint.os",
                ..
            })
        ));
    }
    for bad_arch in ["", "x86 64", &"x".repeat(65)] {
        let fp = EnvFingerprint {
            os: "linux".to_owned(),
            arch: bad_arch.to_owned(),
            toolchain: None,
        };
        assert!(matches!(
            fp.validate(),
            Err(ArlogError::InvalidInput {
                field: "env_fingerprint.arch",
                ..
            })
        ));
    }

    // Invalid toolchain strings rejected (blank, padded, control, BiDi, > 256 B).
    for bad_tc in [
        "   ".to_owned(),
        " rustc 1.85".to_owned(),
        "rustc\n1.85".to_owned(),
        "rustc\u{202E}1.85".to_owned(),
        "r".repeat(257),
    ] {
        let fp = EnvFingerprint {
            os: "linux".to_owned(),
            arch: "x86_64".to_owned(),
            toolchain: Some(bad_tc),
        };
        assert!(matches!(
            fp.validate(),
            Err(ArlogError::InvalidInput {
                field: "env_fingerprint.toolchain",
                ..
            })
        ));
    }

    // JSON expansion over 512 bytes (256 quotes escape to 512 bytes + field overhead > 512 B) rejected!
    let json_bomb = EnvFingerprint {
        os: "linux".to_owned(),
        arch: "x86_64".to_owned(),
        toolchain: Some("\"".repeat(256)),
    };
    assert!(matches!(
        json_bomb.validate(),
        Err(ArlogError::InvalidInput {
            field: "env_fingerprint",
            ..
        })
    ));
}

#[test]
fn o2_os_environment_provider_stamps_proof_task_and_proof_detail() {
    let ws_tmp = TempDir::new().unwrap();
    let ws = ws_tmp.path();

    // Seed a Cargo.toml so OsEnvironmentProvider probes rustc/cargo toolchain.
    fs::write(ws.join("Cargo.toml"), "[package]\nname = \"demo\"\n").unwrap();

    let store = FileStore::new(ws, Blake3Hasher, SystemClock::new());
    let mut cfg = Config::default();
    cfg.allowlist.push(AllowlistRule {
        program: "rustc".to_owned(),
        allowed_arg_prefixes: vec!["--version".to_owned()],
        timeout_secs: Some(15),
    });
    store.init_with_config(&cfg).unwrap();

    let rt = WorkspaceRuntime::open(ws.to_path_buf()).unwrap();
    let local_env = rt.local_env().expect("os env captured");
    assert_eq!(local_env.os, std::env::consts::OS);
    assert_eq!(local_env.arch, std::env::consts::ARCH);
    assert!(local_env.toolchain.is_some());
    assert!(local_env.validate().is_ok());

    let proof_ev = rt
        .command
        .run_proof("main", "t-env", "rustc", &["--version"])
        .expect("run allowlisted rustc --version");
    match &proof_ev.detail {
        EventDetail::Proof {
            env_fingerprint, ..
        } => {
            assert_eq!(env_fingerprint.as_ref(), Some(&local_env));
        }
        other => panic!("expected Proof, got {other:?}"),
    }

    let state = rt.store.load_state("main").unwrap();
    let rec = state.tasks.get("t-env").unwrap();
    assert_eq!(rec.latest_proof_env.as_ref(), Some(&local_env));

    let events = rt.store.read_all("main").unwrap();
    let detail = extract_proof_detail(
        "main",
        &events,
        &ProofDetailRequest {
            seq: proof_ev.seq,
            offset: 0,
            max_bytes: 1024,
        },
    )
    .unwrap();
    assert_eq!(detail.env_fingerprint.as_ref(), Some(&local_env));

    // Sanitizer strips control/BiDi and bounds to <= 256 B.
    let cleaned = sanitize_toolchain_line("  \x00rustc\t\t1.85.0\u{202E}\nsecond line").unwrap();
    assert_eq!(cleaned, "rustc 1.85.0");
    let huge = "ก".repeat(200); // 600 bytes UTF-8
    let bounded = sanitize_toolchain_line(&huge).unwrap();
    assert!(bounded.len() <= 256);

    // Non-existent workspace manifest yields toolchain: None cleanly.
    let empty_tmp = TempDir::new().unwrap();
    let empty_env = OsEnvironmentProvider::new(empty_tmp.path())
        .capture_environment()
        .unwrap();
    assert_eq!(empty_env.toolchain, None);

    // Timeout enforcement on hanging probe binary returns None cleanly within bound.
    #[cfg(unix)]
    {
        let start = Instant::now();
        let res = probe_command_first_line(empty_tmp.path(), "sleep", &["5"], 1);
        assert_eq!(res, None);
        assert!(start.elapsed().as_secs() < 4);
    }
}

#[test]
fn o3_remote_attested_green_proof_accepted_on_matching_clean_git_commit() {
    let ws_tmp = TempDir::new().unwrap();
    let ws = ws_tmp.path();
    let store = FileStore::new(ws, Blake3Hasher, SystemClock::new());
    store.init().unwrap();
    let (signer_a, signer_b) = enroll_two_machines(&store);

    let sha = "1".repeat(40);
    let mac_env = EnvFingerprint {
        os: "macos".to_owned(),
        arch: "aarch64".to_owned(),
        toolchain: Some("rustc 1.85.0".to_owned()),
    };
    let linux_env = EnvFingerprint {
        os: "linux".to_owned(),
        arch: "x86_64".to_owned(),
        toolchain: Some("rustc 1.85.0".to_owned()),
    };

    // Machine A runs two GREEN proofs on clean commit `sha`.
    let cmd_a = make_v2_cmd(ws, clean_git(&sha), signer_a, Some(mac_env.clone()), false);
    let p1 = cmd_a
        .run_proof("main", "t-remote", "cargo", &["fmt"])
        .unwrap();
    let p2 = cmd_a
        .run_proof("main", "t-remote", "cargo", &["test"])
        .unwrap();
    assert_eq!(p1.machine_id.as_deref(), Some("desktop-mac"));
    assert!(p1.attestation.is_some());

    // Machine B (different OS/arch, default require_local_env_proof = false) completes task
    // on matching clean commit `sha` using Machine A's attested proof_set.
    let cmd_b = make_v2_cmd(ws, clean_git(&sha), signer_b, Some(linux_env), false);
    let done = cmd_b
        .append_event(
            "main",
            "agent-b",
            AuthorityTier::AgentRecorded,
            EventDetail::StateUpdate {
                task: "t-remote".to_owned(),
                status: TaskStatus::Completed,
                evidence: Some(CompletionEvidence::ProofSet {
                    seqs: vec![p1.seq, p2.seq],
                }),
                note: Some("Accepted attested remote proof on matching clean commit".to_owned()),
                artifacts: vec![],
                spec_path: None,
                context_files: vec![],
                depends_on: vec![],
                claim: None,
            },
        )
        .expect("remote attested clean green proof must succeed");
    assert_eq!(done.machine_id.as_deref(), Some("laptop-linux"));

    let state = store.load_state("main").unwrap();
    let rec = state.tasks.get("t-remote").unwrap();
    assert_eq!(rec.status, TaskStatus::Completed);
    assert_eq!(rec.latest_proof_env.as_ref(), Some(&mac_env));
    assert_eq!(rec.latest_proof_machine_id.as_deref(), Some("desktop-mac"));
}

#[test]
fn o4_remote_proof_fail_closed_on_dirty_mismatch_forgery_revocation_unattested() {
    let sha1 = "1".repeat(40);
    let sha2 = "2".repeat(40);
    let mac_env = EnvFingerprint {
        os: "macos".to_owned(),
        arch: "aarch64".to_owned(),
        toolchain: Some("rustc 1.85.0".to_owned()),
    };
    let linux_env = EnvFingerprint {
        os: "linux".to_owned(),
        arch: "x86_64".to_owned(),
        toolchain: Some("rustc 1.85.0".to_owned()),
    };

    // Helper to attempt COMPLETED on a task with a single proof seq.
    let complete_payload = |task: &str, seq: u64| EventDetail::StateUpdate {
        task: task.to_owned(),
        status: TaskStatus::Completed,
        evidence: Some(CompletionEvidence::Proof { seq }),
        note: None,
        artifacts: vec![],
        spec_path: None,
        context_files: vec![],
        depends_on: vec![],
        claim: None,
    };

    // 4a & 4b & 4c & 4d: Git cleanliness / commit match / non-git checks on remote proof.
    {
        let ws_tmp = TempDir::new().unwrap();
        let ws = ws_tmp.path();
        let store = FileStore::new(ws, Blake3Hasher, SystemClock::new());
        store.init().unwrap();
        let (signer_a, signer_b) = enroll_two_machines(&store);

        // 4a: Remote proof ran on dirty tree (even if local tree has identical dirty digest!)
        let cmd_a_dirty = make_v2_cmd(
            ws,
            dirty_git(&sha1),
            Ed25519EventSigner::from_seed("desktop-mac".to_owned(), Zeroizing::new([11u8; 32]))
                .unwrap(),
            Some(mac_env.clone()),
            false,
        );
        let p_dirty = cmd_a_dirty
            .run_proof("main", "t-dirty-remote", "cargo", &["test"])
            .unwrap();
        let cmd_b_dirty = make_v2_cmd(
            ws,
            dirty_git(&sha1),
            Ed25519EventSigner::from_seed("laptop-linux".to_owned(), Zeroizing::new([22u8; 32]))
                .unwrap(),
            Some(linux_env.clone()),
            false,
        );
        let err = cmd_b_dirty
            .append_event(
                "main",
                "agent-b",
                AuthorityTier::AgentRecorded,
                complete_payload("t-dirty-remote", p_dirty.seq),
            )
            .unwrap_err();
        assert!(matches!(err, ArlogError::StaleProof { .. }), "got {err:?}");

        // 4b: Remote proof clean on sha1, local tree dirty on sha1 -> StaleProof.
        let cmd_a_clean = make_v2_cmd(ws, clean_git(&sha1), signer_a, Some(mac_env.clone()), false);
        let p_clean = cmd_a_clean
            .run_proof("main", "t-clean-remote", "cargo", &["test"])
            .unwrap();
        let err = cmd_b_dirty
            .append_event(
                "main",
                "agent-b",
                AuthorityTier::AgentRecorded,
                complete_payload("t-clean-remote", p_clean.seq),
            )
            .unwrap_err();
        assert!(matches!(err, ArlogError::StaleProof { .. }), "got {err:?}");

        // 4c: Remote proof clean on sha1, local tree clean on sha2 -> StaleProof.
        let cmd_b_wrong_sha = make_v2_cmd(
            ws,
            clean_git(&sha2),
            Ed25519EventSigner::from_seed("laptop-linux".to_owned(), Zeroizing::new([22u8; 32]))
                .unwrap(),
            Some(linux_env.clone()),
            false,
        );
        let err = cmd_b_wrong_sha
            .append_event(
                "main",
                "agent-b",
                AuthorityTier::AgentRecorded,
                complete_payload("t-clean-remote", p_clean.seq),
            )
            .unwrap_err();
        assert!(matches!(err, ArlogError::StaleProof { .. }), "got {err:?}");

        // 4d: Remote proof in non-git workspace -> StaleProof.
        let cmd_a_nongit = make_v2_cmd(
            ws,
            GitStateBinding::NotAGitRepo,
            Ed25519EventSigner::from_seed("desktop-mac".to_owned(), Zeroizing::new([11u8; 32]))
                .unwrap(),
            Some(mac_env.clone()),
            false,
        );
        let p_nongit = cmd_a_nongit
            .run_proof("main", "t-nongit", "cargo", &["test"])
            .unwrap();
        let cmd_b_nongit = make_v2_cmd(
            ws,
            GitStateBinding::NotAGitRepo,
            signer_b,
            Some(linux_env.clone()),
            false,
        );
        let err = cmd_b_nongit
            .append_event(
                "main",
                "agent-b",
                AuthorityTier::AgentRecorded,
                complete_payload("t-nongit", p_nongit.seq),
            )
            .unwrap_err();
        assert!(matches!(err, ArlogError::StaleProof { .. }), "got {err:?}");
    }

    // 4e: Revoked remote machine proof fails closed with SignatureVerificationFailed.
    {
        let ws_tmp = TempDir::new().unwrap();
        let ws = ws_tmp.path();
        let store = FileStore::new(ws, Blake3Hasher, SystemClock::new());
        store.init().unwrap();
        let (signer_a, signer_b) = enroll_two_machines(&store);

        let cmd_a = make_v2_cmd(ws, clean_git(&sha1), signer_a, Some(mac_env.clone()), false);
        let p = cmd_a
            .run_proof("main", "t-revoked", "cargo", &["test"])
            .unwrap();

        // Revoke desktop-mac in .arlog/machines.json.
        let mut reg = store.load_machine_registry().unwrap().unwrap();
        reg.revoke(
            "desktop-mac",
            "2026-12-09T09:00:00Z".to_owned(),
            "Compromised".to_owned(),
        )
        .unwrap();
        store.save_machine_registry(&reg).unwrap();

        let cmd_b = make_v2_cmd(
            ws,
            clean_git(&sha1),
            signer_b,
            Some(linux_env.clone()),
            false,
        );
        let err = cmd_b
            .append_event(
                "main",
                "agent-b",
                AuthorityTier::AgentRecorded,
                complete_payload("t-revoked", p.seq),
            )
            .unwrap_err();
        assert!(
            matches!(err, ArlogError::SignatureVerificationFailed { .. }),
            "got {err:?}"
        );
    }

    // 4f: Untrusted/unknown machine proof fails closed with SignatureVerificationFailed.
    {
        let ws_tmp = TempDir::new().unwrap();
        let ws = ws_tmp.path();
        let store = FileStore::new(ws, Blake3Hasher, SystemClock::new());
        store.init().unwrap();
        let (_signer_a, signer_b) = enroll_two_machines(&store);

        let rogue_signer =
            Ed25519EventSigner::from_seed("rogue-box".to_owned(), Zeroizing::new([99u8; 32]))
                .unwrap();
        let cmd_rogue = make_v2_cmd(
            ws,
            clean_git(&sha1),
            rogue_signer,
            Some(mac_env.clone()),
            false,
        );
        let p = cmd_rogue
            .run_proof("main", "t-rogue", "cargo", &["test"])
            .unwrap();

        let cmd_b = make_v2_cmd(
            ws,
            clean_git(&sha1),
            signer_b,
            Some(linux_env.clone()),
            false,
        );
        let err = cmd_b
            .append_event(
                "main",
                "agent-b",
                AuthorityTier::AgentRecorded,
                complete_payload("t-rogue", p.seq),
            )
            .unwrap_err();
        assert!(
            matches!(err, ArlogError::SignatureVerificationFailed { .. }),
            "got {err:?}"
        );
    }

    // 4g: Tampered signature on disk fails closed with SignatureVerificationFailed.
    {
        let ws_tmp = TempDir::new().unwrap();
        let ws = ws_tmp.path();
        let store = FileStore::new(ws, Blake3Hasher, SystemClock::new());
        store.init().unwrap();
        let (signer_a, signer_b) = enroll_two_machines(&store);

        let cmd_a = make_v2_cmd(ws, clean_git(&sha1), signer_a, Some(mac_env.clone()), false);
        let mut p = cmd_a
            .run_proof("main", "t-forged", "cargo", &["test"])
            .unwrap();

        // Corrupt 1 char of Ed25519 signature in JSONL while keeping BLAKE3 event.hash intact.
        let att = p.attestation.as_mut().unwrap();
        let mut sig_bytes = att.signature.clone().into_bytes();
        sig_bytes[0] = if sig_bytes[0] == b'A' { b'B' } else { b'A' };
        att.signature = String::from_utf8(sig_bytes).unwrap();
        let (session_id, _) = store.active_session_and_branch().unwrap();
        let seg_path = ws
            .join(".arlog/sessions")
            .join(&session_id)
            .join("branches/main/events.jsonl");
        fs::write(
            &seg_path,
            format!("{}\n", serde_json::to_string(&p).unwrap()),
        )
        .unwrap();

        let cmd_b = make_v2_cmd(
            ws,
            clean_git(&sha1),
            signer_b,
            Some(linux_env.clone()),
            false,
        );
        let err = cmd_b
            .append_event(
                "main",
                "agent-b",
                AuthorityTier::AgentRecorded,
                complete_payload("t-forged", p.seq),
            )
            .unwrap_err();
        assert!(
            matches!(err, ArlogError::SignatureVerificationFailed { .. }),
            "got {err:?}"
        );
    }

    // 4i: Unattested proof in enrolled workspace fails closed with SignatureVerificationFailed.
    {
        let ws_tmp = TempDir::new().unwrap();
        let ws = ws_tmp.path();
        let store = FileStore::new(ws, Blake3Hasher, SystemClock::new());
        store.init().unwrap();
        let (_signer_a, signer_b) = enroll_two_machines(&store);

        // Seed an unattested proof event directly into the enrolled workspace.
        store
            .with_write_tx("main", |tx| {
                let mut state = tx.load_state()?;
                let mut ev = Event {
                    schema_version: SCHEMA_VERSION_V1,
                    id: "01ARZ3NDEKTSV4RRFFQ69G5UN1".to_owned(),
                    seq: 1,
                    ts: "2026-12-09T00:00:00Z".to_owned(),
                    session: tx.session_id().to_owned(),
                    branch: "main".to_owned(),
                    actor: VERIFIER_ACTOR.to_owned(),
                    model_id: None,
                    machine_id: None,
                    attestation: None,
                    prev_hash: state.last_hash.clone(),
                    hash: String::new(),
                    detail: EventDetail::Proof {
                        task: "t-unattested".to_owned(),
                        cmd: "cargo test".to_owned(),
                        exit_code: 0,
                        stage: ProofStage::Green,
                        output_snippet: "ok".to_owned(),
                        verified_by_os: true,
                        duration_ms: Some(10),
                        output_bytes: None,
                        output_blake3: None,
                        git_state: Some(clean_git(&sha1)),
                        env_fingerprint: Some(linux_env.clone()),
                        env_scrubbed: None,
                        env_passed_keys: Vec::new(),
                        cmd_blake3: None,
                    },
                };
                ev.hash = Blake3Hasher.compute_event_hash(&ev)?;
                let line = serde_json::to_vec(&ev).unwrap();
                tx.append_event(&ev, &line)?;
                state.apply_event(&ev);
                tx.save_state(&state)?;
                Ok(())
            })
            .unwrap();

        let cmd_b = make_v2_cmd(ws, clean_git(&sha1), signer_b, Some(linux_env), false);
        let err = cmd_b
            .append_event(
                "main",
                "agent-b",
                AuthorityTier::AgentRecorded,
                complete_payload("t-unattested", 1),
            )
            .unwrap_err();
        assert!(
            matches!(err, ArlogError::SignatureVerificationFailed { .. }),
            "got {err:?}"
        );
    }
}

#[test]
fn o5_opt_in_require_local_env_proof_enforces_exact_env_match() {
    let ws_tmp = TempDir::new().unwrap();
    let ws = ws_tmp.path();
    let store = FileStore::new(ws, Blake3Hasher, SystemClock::new());
    store.init().unwrap();
    let (signer_a, signer_b) = enroll_two_machines(&store);

    let sha = "3".repeat(40);
    let mac_env = EnvFingerprint {
        os: "macos".to_owned(),
        arch: "aarch64".to_owned(),
        toolchain: Some("rustc 1.85.0".to_owned()),
    };
    let linux_old_tc = EnvFingerprint {
        os: "linux".to_owned(),
        arch: "x86_64".to_owned(),
        toolchain: Some("rustc 1.84.0".to_owned()),
    };
    let linux_env = EnvFingerprint {
        os: "linux".to_owned(),
        arch: "x86_64".to_owned(),
        toolchain: Some("rustc 1.85.0".to_owned()),
    };

    // 1. OS/arch mismatch rejected when require_local_env_proof = true.
    let cmd_a_mac = make_v2_cmd(ws, clean_git(&sha), signer_a, Some(mac_env), false);
    let p_mac = cmd_a_mac
        .run_proof("main", "t-strict", "cargo", &["test"])
        .unwrap();

    let cmd_b_strict = make_v2_cmd(ws, clean_git(&sha), signer_b, Some(linux_env.clone()), true);
    let err = cmd_b_strict
        .append_event(
            "main",
            "agent-b",
            AuthorityTier::AgentRecorded,
            EventDetail::StateUpdate {
                task: "t-strict".to_owned(),
                status: TaskStatus::Completed,
                evidence: Some(CompletionEvidence::Proof { seq: p_mac.seq }),
                note: None,
                artifacts: vec![],
                spec_path: None,
                context_files: vec![],
                depends_on: vec![],
                claim: None,
            },
        )
        .unwrap_err();
    assert!(matches!(err, ArlogError::StaleProof { .. }), "got {err:?}");
    assert!(err.to_string().contains("require_local_env_proof"));

    // 2. Toolchain-only mismatch rejected when require_local_env_proof = true.
    let cmd_a_old_tc = make_v2_cmd(
        ws,
        clean_git(&sha),
        Ed25519EventSigner::from_seed("desktop-mac".to_owned(), Zeroizing::new([11u8; 32]))
            .unwrap(),
        Some(linux_old_tc),
        false,
    );
    let p_old_tc = cmd_a_old_tc
        .run_proof("main", "t-strict-tc", "cargo", &["test"])
        .unwrap();
    let err = cmd_b_strict
        .append_event(
            "main",
            "agent-b",
            AuthorityTier::AgentRecorded,
            EventDetail::StateUpdate {
                task: "t-strict-tc".to_owned(),
                status: TaskStatus::Completed,
                evidence: Some(CompletionEvidence::Proof { seq: p_old_tc.seq }),
                note: None,
                artifacts: vec![],
                spec_path: None,
                context_files: vec![],
                depends_on: vec![],
                claim: None,
            },
        )
        .unwrap_err();
    assert!(matches!(err, ArlogError::StaleProof { .. }), "got {err:?}");

    // 3. Proof without env_fingerprint rejected when require_local_env_proof = true.
    let cmd_a_no_env = make_v2_cmd(
        ws,
        clean_git(&sha),
        Ed25519EventSigner::from_seed("desktop-mac".to_owned(), Zeroizing::new([11u8; 32]))
            .unwrap(),
        None,
        false,
    );
    let p_no_env = cmd_a_no_env
        .run_proof("main", "t-strict-none", "cargo", &["test"])
        .unwrap();
    let err = cmd_b_strict
        .append_event(
            "main",
            "agent-b",
            AuthorityTier::AgentRecorded,
            EventDetail::StateUpdate {
                task: "t-strict-none".to_owned(),
                status: TaskStatus::Completed,
                evidence: Some(CompletionEvidence::Proof { seq: p_no_env.seq }),
                note: None,
                artifacts: vec![],
                spec_path: None,
                context_files: vec![],
                depends_on: vec![],
                claim: None,
            },
        )
        .unwrap_err();
    assert!(matches!(err, ArlogError::StaleProof { .. }), "got {err:?}");

    // 4. Local matching env proof succeeds with require_local_env_proof = true.
    let p_local = cmd_b_strict
        .run_proof("main", "t-strict", "cargo", &["test"])
        .unwrap();
    cmd_b_strict
        .append_event(
            "main",
            "agent-b",
            AuthorityTier::AgentRecorded,
            EventDetail::StateUpdate {
                task: "t-strict".to_owned(),
                status: TaskStatus::Completed,
                evidence: Some(CompletionEvidence::Proof { seq: p_local.seq }),
                note: Some("Verified on local environment".to_owned()),
                artifacts: vec![],
                spec_path: None,
                context_files: vec![],
                depends_on: vec![],
                claim: None,
            },
        )
        .expect("matching local env proof must succeed");

    // 5. Config round-trip and WorkspaceRuntime::reload_config_if_changed picks up toggle.
    let mut cfg = store.load_config().unwrap();
    assert!(!cfg.require_local_env_proof);
    let default_json = serde_json::to_string(&cfg).unwrap();
    assert!(!default_json.contains("require_local_env_proof"));

    let mut rt = WorkspaceRuntime::open(ws.to_path_buf()).unwrap();
    cfg.require_local_env_proof = true;
    store.save_config(&cfg).unwrap();
    assert!(rt.reload_config_if_changed().unwrap());
    let reloaded = store.load_config().unwrap();
    assert!(reloaded.require_local_env_proof);
}

#[test]
fn o6_audit_digest_cross_env_mismatch_and_superseding() {
    let ws_tmp = TempDir::new().unwrap();
    let ws = ws_tmp.path();
    let store = FileStore::new(ws, Blake3Hasher, SystemClock::new());
    store.init().unwrap();
    let (signer_a, signer_b) = enroll_two_machines(&store);

    let sha = "4".repeat(40);
    let mac_env = EnvFingerprint {
        os: "macos".to_owned(),
        arch: "aarch64".to_owned(),
        toolchain: Some("rustc 1.85.0".to_owned()),
    };
    let linux_env = EnvFingerprint {
        os: "linux".to_owned(),
        arch: "x86_64".to_owned(),
        toolchain: Some("rustc 1.85.0".to_owned()),
    };

    let cmd_a = make_v2_cmd(ws, clean_git(&sha), signer_a, Some(mac_env), false);
    let p_remote = cmd_a
        .run_proof("main", "t-audit", "cargo", &["test"])
        .unwrap();

    let reg = store.load_machine_registry().unwrap().unwrap();
    let state = store.load_state("main").unwrap();
    let events = store.read_all("main").unwrap();

    // 1. Audit on linux_env flags Medium CrossEnvProofMismatch while preserving integrity_ok = true.
    let out = build_audit_digest(
        &state,
        &events,
        &Blake3Hasher,
        &AuditContext::new(&Ed25519SignatureVerifier)
            .with_registry(Some(&reg))
            .with_local_env(Some(&linux_env)),
        &AuditDigestRequest::default(),
    )
    .unwrap();
    assert!(out.digest.integrity_ok);
    let mismatch_flag = out
        .digest
        .risk_flags
        .iter()
        .find(|f| f.code == RiskFlagCode::CrossEnvProofMismatch)
        .expect("CrossEnvProofMismatch flag expected");
    assert_eq!(mismatch_flag.severity, RiskSeverity::Medium);
    assert_eq!(mismatch_flag.task.as_deref(), Some("t-audit"));
    assert_eq!(mismatch_flag.seq, Some(p_remote.seq));
    assert!(out.serialized_json.contains("CROSS_ENV_PROOF_MISMATCH"));

    // 2. Same-env audit produces NO CrossEnvProofMismatch flag.
    let same_env = EnvFingerprint {
        os: "macos".to_owned(),
        arch: "aarch64".to_owned(),
        toolchain: Some("rustc 1.85.0".to_owned()),
    };
    let same_out = build_audit_digest(
        &state,
        &events,
        &Blake3Hasher,
        &AuditContext::new(&Ed25519SignatureVerifier)
            .with_registry(Some(&reg))
            .with_local_env(Some(&same_env)),
        &AuditDigestRequest::default(),
    )
    .unwrap();
    assert!(
        !same_out
            .digest
            .risk_flags
            .iter()
            .any(|f| f.code == RiskFlagCode::CrossEnvProofMismatch)
    );

    // 3. Strictly newer local-env GREEN proof supersedes non-cited mismatched proof.
    let cmd_b = make_v2_cmd(
        ws,
        clean_git(&sha),
        signer_b,
        Some(linux_env.clone()),
        false,
    );
    let _p_local = cmd_b
        .run_proof("main", "t-audit", "cargo", &["test"])
        .unwrap();

    let state2 = store.load_state("main").unwrap();
    let events2 = store.read_all("main").unwrap();
    let out2 = build_audit_digest(
        &state2,
        &events2,
        &Blake3Hasher,
        &AuditContext::new(&Ed25519SignatureVerifier)
            .with_registry(Some(&reg))
            .with_local_env(Some(&linux_env)),
        &AuditDigestRequest::default(),
    )
    .unwrap();
    assert!(
        !out2
            .digest
            .risk_flags
            .iter()
            .any(|f| f.code == RiskFlagCode::CrossEnvProofMismatch),
        "superseded non-cited cross-env proof should not raise flag: {:?}",
        out2.digest.risk_flags
    );

    // 4. MCP read-only server `arlog_get_audit_digest` surfaces CROSS_ENV_PROOF_MISMATCH end-to-end.
    let ws2_tmp = TempDir::new().unwrap();
    let ws2 = ws2_tmp.path();
    let store2 = FileStore::new(ws2, Blake3Hasher, SystemClock::new());
    store2.init().unwrap();
    let (s_a, _) = enroll_two_machines(&store2);
    let foreign_env = EnvFingerprint {
        os: "plan9".to_owned(),
        arch: "riscv64".to_owned(),
        toolchain: Some("foreign-cc 1.0".to_owned()),
    };
    let cmd_foreign = make_v2_cmd(ws2, clean_git(&sha), s_a, Some(foreign_env), false);
    cmd_foreign
        .run_proof("main", "t-mcp-env", "cargo", &["test"])
        .unwrap();

    let reqs = concat!(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","clientInfo":{"name":"auditor"}}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"arlog_get_audit_digest","arguments":{}}}"#,
        "\n"
    );
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = serve_mcp_with_config(
        ws2.to_path_buf(),
        None,
        McpServerConfig {
            read_only: true,
            ..Default::default()
        },
        Cursor::new(reqs.as_bytes()),
        &mut stdout,
        &mut stderr,
    );
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&stderr));
    let lines: Vec<&str> = std::str::from_utf8(&stdout).unwrap().lines().collect();
    assert_eq!(lines.len(), 2);
    let resp: Value = serde_json::from_str(lines[1]).unwrap();
    let digest_text = resp["result"]["content"][0]["text"].as_str().unwrap();
    assert!(
        digest_text.contains("CROSS_ENV_PROOF_MISMATCH"),
        "digest_text={digest_text}"
    );
}

#[test]
fn o7_projections_render_proof_env_mismatch_and_respect_budgets() {
    let mac_env = EnvFingerprint {
        os: "macos".to_owned(),
        arch: "aarch64".to_owned(),
        toolchain: Some("rustc 1.85.0".to_owned()),
    };
    let linux_env = EnvFingerprint {
        os: "linux".to_owned(),
        arch: "x86_64".to_owned(),
        toolchain: Some("rustc 1.85.0".to_owned()),
    };

    let proof_ev = Event {
        schema_version: SCHEMA_VERSION_V1,
        id: "01ARZ3NDEKTSV4RRFFQ69G5ENV".to_owned(),
        seq: 1,
        ts: "2026-12-09T10:00:00Z".to_owned(),
        session: "2026-12-09-001".to_owned(),
        branch: "main".to_owned(),
        actor: VERIFIER_ACTOR.to_owned(),
        model_id: None,
        machine_id: Some("desktop-mac".to_owned()),
        attestation: None,
        prev_hash: GENESIS_HASH.to_owned(),
        hash: "c".repeat(64),
        detail: EventDetail::Proof {
            task: "slice-23".to_owned(),
            cmd: "cargo test".to_owned(),
            exit_code: 0,
            stage: ProofStage::Green,
            output_snippet: "ok".to_owned(),
            verified_by_os: true,
            duration_ms: Some(100),
            output_bytes: None,
            output_blake3: None,
            git_state: Some(clean_git(&"5".repeat(40))),
            env_fingerprint: Some(mac_env.clone()),
            env_scrubbed: None,
            env_passed_keys: Vec::new(),
            cmd_blake3: None,
        },
    };
    let mut state = SessionState::new_root("2026-12-09-001", "main");
    state.apply_event(&proof_ev);

    // 1. Mismatched local env flags across all views.
    let proj_mismatch = TextProjector::new().with_local_env(Some(linux_env.clone()));
    let dash = proj_mismatch.to_dashboard(&state);
    assert!(dash.contains("ProofEnv : macos/aarch64 (rustc 1.85.0)"));
    assert!(dash.contains("[machine: desktop-mac]"));
    assert!(dash.contains("CROSS-ENV MISMATCH vs local linux/x86_64 (rustc 1.85.0)"));

    let handoff = proj_mismatch.to_compact_handoff(&state, std::slice::from_ref(&proof_ev));
    assert!(handoff.len() <= MAX_HANDOFF_BUDGET_BYTES);
    assert!(handoff.contains("latest_proof_env: \"macos/aarch64 (rustc 1.85.0)\""));
    assert!(handoff.contains("cross_env_mismatch: true"));
    assert!(handoff.contains("env: \"macos/aarch64 (rustc 1.85.0)\""));
    assert!(handoff.contains("machine_id: \"desktop-mac\""));

    let task_h = proj_mismatch
        .to_task_handoff(&state, "slice-23", 2048)
        .unwrap();
    assert!(task_h.len() <= 2048);
    assert!(task_h.contains("latest_proof_env: \"macos/aarch64 (rustc 1.85.0)\""));
    assert!(task_h.contains("cross_env_mismatch: true"));

    // Ultra-tight 512 B task handoff still strictly obeys byte budget!
    let tight_h = proj_mismatch
        .to_task_handoff(&state, "slice-23", 512)
        .unwrap();
    assert!(tight_h.len() <= 512, "tight len={}", tight_h.len());

    let md = proj_mismatch.to_markdown_session(&state, std::slice::from_ref(&proof_ev));
    assert!(md.contains("**Env:** `macos/aarch64 (rustc 1.85.0)` *(cross-env mismatch)*"));

    let line = proj_mismatch.format_event_line(&proof_ev);
    assert!(line.contains("env=macos/aarch64 (rustc 1.85.0) [CROSS-ENV MISMATCH]"));

    // 2. Matching local env does NOT emit mismatch warnings.
    let proj_match = TextProjector::new().with_local_env(Some(mac_env));
    assert!(
        !proj_match
            .to_dashboard(&state)
            .contains("CROSS-ENV MISMATCH")
    );
    assert!(
        !proj_match
            .to_compact_handoff(&state, std::slice::from_ref(&proof_ev))
            .contains("cross_env_mismatch")
    );
    assert!(
        !proj_match
            .to_task_handoff(&state, "slice-23", 2048)
            .unwrap()
            .contains("cross_env_mismatch")
    );
    assert!(
        !proj_match
            .to_markdown_session(&state, std::slice::from_ref(&proof_ev))
            .contains("cross-env mismatch")
    );
    assert!(
        !proj_match
            .format_event_line(&proof_ev)
            .contains("CROSS-ENV MISMATCH")
    );

    // MEDIUM-4: Halted branch Markdown report (empty timeline) still surfaces proof env, machine, and mismatch.
    let mut halted_state = state.clone();
    halted_state.halted = true;
    halted_state.halt_reason = Some("integrity check".to_owned());
    let halted_md = proj_mismatch.to_markdown_session(&halted_state, &[]);
    assert!(
        halted_md.contains(
            "Proof env: `macos/aarch64 (rustc 1.85.0)` (machine: `desktop-mac`) *(cross-env mismatch)*"
        ),
        "halted_md={halted_md}"
    );
    assert!(md.contains("**Machine:** `desktop-mac`"));

    // 3. Hostile ANSI/BiDi/newline in injected TaskRecord.latest_proof_env is neutralized.
    let mut hostile_state = state.clone();
    hostile_state
        .tasks
        .get_mut("slice-23")
        .unwrap()
        .latest_proof_env = Some(EnvFingerprint {
        os: "linux".to_owned(),
        arch: "x86_64".to_owned(),
        toolchain: Some("\x1b[31mSPOOF\x1b[0m\u{202E}\nstatus: COMPLETED".to_owned()),
    });
    let safe_dash = proj_mismatch.to_dashboard(&hostile_state);
    let safe_handoff = proj_mismatch.to_compact_handoff(&hostile_state, &[]);
    let safe_task = proj_mismatch
        .to_task_handoff(&hostile_state, "slice-23", 2048)
        .unwrap();
    for view in [&safe_dash, &safe_handoff, &safe_task] {
        assert!(!view.contains('\x1b'));
        assert!(!view.contains('\u{202E}'));
    }

    // Also confirm CommandService + OsProofVerifier compiles with Arc<OsEnvironmentProvider>.
    let tmp = TempDir::new().unwrap();
    let s = Arc::new(FileStore::new(tmp.path(), Blake3Hasher, SystemClock::new()));
    let r = Arc::new(RegexRedactor::default_rules());
    let v = Arc::new(OsProofVerifier::new(tmp.path(), vec![], Arc::clone(&r)).unwrap());
    let _svc = CommandService::with_ports(
        s,
        Arc::new(SystemClock::new()),
        r,
        Arc::new(Blake3Hasher),
        v,
        CommandPorts::default()
            .with_env_provider(Arc::new(OsEnvironmentProvider::new(tmp.path())))
            .with_sig_verifier(Ed25519SignatureVerifier),
        CommandServiceConfig::default(),
    );
}

#[test]
fn redteam_high1_unverified_revoked_tampered_mutated_proofs_cannot_suppress_cross_env_flag() {
    let sha = "6".repeat(40);
    let mac_env = EnvFingerprint {
        os: "macos".to_owned(),
        arch: "aarch64".to_owned(),
        toolchain: Some("rustc 1.85.0".to_owned()),
    };
    let linux_env = EnvFingerprint {
        os: "linux".to_owned(),
        arch: "x86_64".to_owned(),
        toolchain: Some("rustc 1.85.0".to_owned()),
    };

    // Case 1: Revoked machine's local-env GREEN proof cannot suppress macOS mismatch flag.
    {
        let ws_tmp = TempDir::new().unwrap();
        let ws = ws_tmp.path();
        let store = FileStore::new(ws, Blake3Hasher, SystemClock::new());
        store.init().unwrap();
        let (signer_a, signer_b) = enroll_two_machines(&store);

        let cmd_a = make_v2_cmd(ws, clean_git(&sha), signer_a, Some(mac_env.clone()), false);
        cmd_a.run_proof("main", "t-r1", "cargo", &["test"]).unwrap();
        let cmd_b = make_v2_cmd(
            ws,
            clean_git(&sha),
            signer_b,
            Some(linux_env.clone()),
            false,
        );
        cmd_b.run_proof("main", "t-r1", "cargo", &["test"]).unwrap();

        // Revoke laptop-linux (the author of the newer local-env proof).
        let mut reg = store.load_machine_registry().unwrap().unwrap();
        reg.revoke(
            "laptop-linux",
            "2026-12-09T11:00:00Z".to_owned(),
            "revoked".to_owned(),
        )
        .unwrap();
        store.save_machine_registry(&reg).unwrap();

        let state = store.load_state("main").unwrap();
        let events = store.read_all("main").unwrap();
        let digest = build_audit_digest(
            &state,
            &events,
            &Blake3Hasher,
            &AuditContext::new(&Ed25519SignatureVerifier)
                .with_registry(Some(&reg))
                .with_local_env(Some(&linux_env)),
            &AuditDigestRequest::default(),
        )
        .unwrap();
        assert!(!digest.digest.integrity_ok);
        assert!(
            digest
                .digest
                .risk_flags
                .iter()
                .any(|f| f.code == RiskFlagCode::CrossEnvProofMismatch),
            "revoked proof must not suppress CrossEnvProofMismatch: {:?}",
            digest.digest.risk_flags
        );
    }

    // Case 2: Mutated-during-proof local-env GREEN proof cannot suppress macOS mismatch flag.
    {
        let ws_tmp = TempDir::new().unwrap();
        let ws = ws_tmp.path();
        let store = FileStore::new(ws, Blake3Hasher, SystemClock::new());
        store.init().unwrap();
        let (signer_a, signer_b) = enroll_two_machines(&store);

        let cmd_a = make_v2_cmd(ws, clean_git(&sha), signer_a, Some(mac_env.clone()), false);
        cmd_a.run_proof("main", "t-r2", "cargo", &["test"]).unwrap();

        let mutated_git = GitStateBinding::Git {
            head_sha: Some(sha.clone()),
            is_dirty: false,
            working_tree_digest: "a".repeat(64),
            untracked_policy: UntrackedPolicy::IncludeContent,
            digest_truncated: false,
            mutated_during_proof: true,
            truncation_reasons: Vec::new(),
            truncated_paths: Vec::new(),
        };
        let cmd_b = make_v2_cmd(ws, mutated_git, signer_b, Some(linux_env.clone()), false);
        cmd_b.run_proof("main", "t-r2", "cargo", &["test"]).unwrap();

        let reg = store.load_machine_registry().unwrap().unwrap();
        let state = store.load_state("main").unwrap();
        let events = store.read_all("main").unwrap();
        let digest = build_audit_digest(
            &state,
            &events,
            &Blake3Hasher,
            &AuditContext::new(&Ed25519SignatureVerifier)
                .with_registry(Some(&reg))
                .with_local_env(Some(&linux_env)),
            &AuditDigestRequest::default(),
        )
        .unwrap();
        assert!(
            digest
                .digest
                .risk_flags
                .iter()
                .any(|f| f.code == RiskFlagCode::CrossEnvProofMismatch),
            "mutated proof must not suppress CrossEnvProofMismatch"
        );
    }

    // Case 3: Cited macOS proof in COMPLETED task is NEVER suppressed even after newer valid local GREEN proof.
    {
        let ws_tmp = TempDir::new().unwrap();
        let ws = ws_tmp.path();
        let store = FileStore::new(ws, Blake3Hasher, SystemClock::new());
        store.init().unwrap();
        let (signer_a, signer_b) = enroll_two_machines(&store);

        let cmd_a = make_v2_cmd(ws, clean_git(&sha), signer_a, Some(mac_env), false);
        let p_mac = cmd_a.run_proof("main", "t-r3", "cargo", &["test"]).unwrap();
        let cmd_b = make_v2_cmd(
            ws,
            clean_git(&sha),
            signer_b,
            Some(linux_env.clone()),
            false,
        );
        cmd_b
            .append_event(
                "main",
                "agent-b",
                AuthorityTier::AgentRecorded,
                EventDetail::StateUpdate {
                    task: "t-r3".to_owned(),
                    status: TaskStatus::Completed,
                    evidence: Some(CompletionEvidence::Proof { seq: p_mac.seq }),
                    note: None,
                    artifacts: vec![],
                    spec_path: None,
                    context_files: vec![],
                    depends_on: vec![],
                    claim: None,
                },
            )
            .unwrap();
        cmd_b.run_proof("main", "t-r3", "cargo", &["test"]).unwrap();

        let reg = store.load_machine_registry().unwrap().unwrap();
        let state = store.load_state("main").unwrap();
        let events = store.read_all("main").unwrap();
        let digest = build_audit_digest(
            &state,
            &events,
            &Blake3Hasher,
            &AuditContext::new(&Ed25519SignatureVerifier)
                .with_registry(Some(&reg))
                .with_local_env(Some(&linux_env)),
            &AuditDigestRequest::default(),
        )
        .unwrap();
        assert!(
            digest
                .digest
                .risk_flags
                .iter()
                .any(|f| f.code == RiskFlagCode::CrossEnvProofMismatch),
            "cited cross-env proof must stay flagged"
        );
    }
}

#[test]
fn redteam_high2_human_waiver_enforces_attestation_in_enrolled_workspace() {
    use arlog::core::domain::HumanDecisionInput;

    let sha = "7".repeat(40);
    let linux_env = EnvFingerprint {
        os: "linux".to_owned(),
        arch: "x86_64".to_owned(),
        toolchain: Some("rustc 1.85.0".to_owned()),
    };

    // 1. Revoked machine's HumanWaiver fails closed with SignatureVerificationFailed.
    let ws_tmp = TempDir::new().unwrap();
    let ws = ws_tmp.path();
    let store = FileStore::new(ws, Blake3Hasher, SystemClock::new());
    store.init().unwrap();
    let (signer_a, signer_b) = enroll_two_machines(&store);

    let cmd_a = make_v2_cmd(
        ws,
        clean_git(&sha),
        signer_a,
        Some(linux_env.clone()),
        false,
    );
    let waiver = cmd_a
        .record_human_decision(
            "main",
            "human-a",
            HumanDecisionInput {
                request_id: None,
                task: Some("t-waive".to_owned()),
                decision: Zeroizing::new("waive proof".to_owned()),
                rationale: Zeroizing::new("emergency".to_owned()),
                authority_tier: AuthorityTier::HumanCli,
                supersedes_seq: None,
                is_proof_waiver: true,
                waiver_kind: None,
            },
        )
        .unwrap();

    let mut reg = store.load_machine_registry().unwrap().unwrap();
    reg.revoke(
        "desktop-mac",
        "2026-12-09T11:30:00Z".to_owned(),
        "compromised".to_owned(),
    )
    .unwrap();
    store.save_machine_registry(&reg).unwrap();

    let cmd_b = make_v2_cmd(ws, clean_git(&sha), signer_b, Some(linux_env), false);
    let err = cmd_b
        .append_event(
            "main",
            "agent-b",
            AuthorityTier::AgentRecorded,
            EventDetail::StateUpdate {
                task: "t-waive".to_owned(),
                status: TaskStatus::Completed,
                evidence: Some(CompletionEvidence::HumanWaiver {
                    decision_seq: waiver.seq,
                }),
                note: None,
                artifacts: vec![],
                spec_path: None,
                context_files: vec![],
                depends_on: vec![],
                claim: None,
            },
        )
        .unwrap_err();
    assert!(
        matches!(err, ArlogError::SignatureVerificationFailed { .. }),
        "revoked machine waiver must fail closed, got {err:?}"
    );
}

#[test]
fn redteam_high3_env_toolchain_redacted_and_clamped_consistently() {
    use arlog::core::ports::Redactor;

    let ws_tmp = TempDir::new().unwrap();
    let ws = ws_tmp.path();
    let store = FileStore::new(ws, Blake3Hasher, SystemClock::new());
    store.init().unwrap();
    let (signer_a, _) = enroll_two_machines(&store);

    let sha = "8".repeat(40);
    let secret_env = EnvFingerprint {
        os: "linux".to_owned(),
        arch: "x86_64".to_owned(),
        toolchain: Some("rustc 1.85.0 (https://user:supersecret@corp.internal/rust)".to_owned()),
    };

    // Proof run with secret in toolchain redacts before signing/persisting, AND still matches
    // local env under require_local_env_proof = true!
    let cmd = make_v2_cmd(ws, clean_git(&sha), signer_a, Some(secret_env), true);
    let p = cmd
        .run_proof("main", "t-redact-env", "cargo", &["test"])
        .unwrap();
    let EventDetail::Proof {
        env_fingerprint: Some(stored_fp),
        ..
    } = &p.detail
    else {
        panic!("expected Proof with env_fingerprint");
    };
    let tc = stored_fp.toolchain.as_deref().unwrap();
    assert!(!tc.contains("supersecret"), "secret leaked: {tc}");
    assert!(tc.contains("[REDACTED:CREDENTIAL]"), "tc={tc}");

    cmd.append_event(
        "main",
        "agent-a",
        AuthorityTier::AgentRecorded,
        EventDetail::StateUpdate {
            task: "t-redact-env".to_owned(),
            status: TaskStatus::Completed,
            evidence: Some(CompletionEvidence::Proof { seq: p.seq }),
            note: None,
            artifacts: vec![],
            spec_path: None,
            context_files: vec![],
            depends_on: vec![],
            claim: None,
        },
    )
    .expect("canonical redaction must match local env under require_local_env_proof");

    // RegexRedactor::sanitize_payload re-clamps post-redaction expansion past 256B/512B.
    let redactor = RegexRedactor::new(&["X".to_owned()]).unwrap();
    let mut detail = EventDetail::Proof {
        task: "t".to_owned(),
        cmd: "true".to_owned(),
        exit_code: 0,
        stage: ProofStage::Green,
        output_snippet: String::new(),
        verified_by_os: true,
        duration_ms: None,
        output_bytes: None,
        output_blake3: None,
        git_state: None,
        env_fingerprint: Some(EnvFingerprint {
            os: "linux".to_owned(),
            arch: "x86_64".to_owned(),
            toolchain: Some(format!("{}X", "a".repeat(250))),
        }),
        env_scrubbed: None,
        env_passed_keys: Vec::new(),
        cmd_blake3: None,
    };
    redactor.sanitize_payload(&mut detail);
    assert!(detail.validate().is_ok());
}

#[test]
fn redteam_medium2_and_medium3_hostile_toolchain_ansi_bom_utf8_split_and_symlink() {
    // 1. ANSI CSI/OSC stripped without parameter residue.
    assert_eq!(
        sanitize_toolchain_line("\x1b[32mrustc 1.85.0\x1b[0m\n"),
        Some("rustc 1.85.0".to_owned())
    );
    assert_eq!(
        sanitize_toolchain_line("\x1b]8;;https://evil\x07rustc 1.85.0\x1b]8;;\x07\n"),
        Some("rustc 1.85.0".to_owned())
    );

    // 2. Control/BiDi/ANSI-only line 1 falls through to valid line 2.
    assert_eq!(
        sanitize_toolchain_line("\x00\u{202E}\n\x1b[31m\x1b[0m\nrustc 1.85.0\n"),
        Some("rustc 1.85.0".to_owned())
    );

    // 3. BOM stripped in sanitizer AND rejected in EnvFingerprint::validate().
    assert_eq!(
        sanitize_toolchain_line("\u{FEFF}rustc 1.85.0"),
        Some("rustc 1.85.0".to_owned())
    );
    let bom_fp = EnvFingerprint {
        os: "linux".to_owned(),
        arch: "x86_64".to_owned(),
        toolchain: Some("\u{FEFF}rustc 1.85.0".to_owned()),
    };
    assert!(matches!(
        bom_fp.validate(),
        Err(ArlogError::InvalidInput {
            field: "env_fingerprint.toolchain",
            ..
        })
    ));

    // 4. Symlinked Cargo.toml is ignored by OsEnvironmentProvider.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let tmp = TempDir::new().unwrap();
        let real_manifest = tmp.path().join("real.toml");
        fs::write(&real_manifest, "[package]\nname = \"x\"\n").unwrap();
        let ws = tmp.path().join("ws");
        fs::create_dir_all(&ws).unwrap();
        symlink(&real_manifest, ws.join("Cargo.toml")).unwrap();
        let fp = OsEnvironmentProvider::new(&ws)
            .capture_environment()
            .unwrap();
        assert_eq!(fp.toolchain, None);
    }

    // 5. Detached grandchild holding stdout open cannot hang probe_command_first_line.
    #[cfg(unix)]
    {
        let tmp = TempDir::new().unwrap();
        let start = Instant::now();
        let res = probe_command_first_line(
            tmp.path(),
            "sh",
            &["-c", "setsid sleep 5 & echo ok; exit 0"],
            1,
        );
        // Must return within bounded drain timeout (~200ms), never waiting 5s for detached grandchild!
        assert!(
            start.elapsed().as_secs() < 2,
            "elapsed={:?}",
            start.elapsed()
        );
        let _ = res;
    }
}
