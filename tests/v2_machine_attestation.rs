#![forbid(unsafe_code)]

use std::fs;
use std::path::Path;
use std::process::Command;

use arlog::adapters::outbound::crypto::{
    Ed25519EventSigner, Ed25519SignatureVerifier, FileKeystore, KEYSTORE_ENV_VAR,
    RECOVERY_PREFIX_PASSPHRASE, RECOVERY_PREFIX_RAW, decode_recovery_token, encode_recovery_token,
};
use arlog::adapters::outbound::{
    Blake3Hasher, FileStore, OsProofVerifier, RegexRedactor, SystemClock,
};
use arlog::core::domain::{
    ATTESTATION_ALG_ED25519, AttestationStatus, AuthorityTier, Event, EventAttestation,
    EventDetail, GENESIS_HASH, MAX_ENROLLED_MACHINES, MachineRecord, MachineRegistry,
    SCHEMA_VERSION_V1, TaskClaimAction, TaskStatus,
};
use arlog::core::ports::{CommandPort, Hasher, LedgerStore, SignatureVerifier};
use arlog::core::services::{
    AuditContext, AuditDigestRequest, CommandPorts, CommandService, CommandServiceConfig,
    RiskFlagCode, RiskSeverity, build_audit_digest,
};
use arlog::error::ArlogError;
use tempfile::TempDir;
use zeroize::Zeroizing;

fn arlog_bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_arlog"))
}

fn run_arlog(ws: &Path, ks: &Path, args: &[&str]) -> std::process::Output {
    arlog_bin()
        .current_dir(ws)
        .env(KEYSTORE_ENV_VAR, ks)
        .args(args)
        .output()
        .expect("spawn arlog binary")
}

#[test]
fn o1_v1_unsigned_event_hash_backward_compatible() {
    let hasher = Blake3Hasher;
    let mut ev = Event {
        schema_version: SCHEMA_VERSION_V1,
        id: "01ARZ3NDEKTSV4RRFFQ69G5FAV".to_owned(),
        seq: 1,
        ts: "2026-12-08T10:00:00Z".to_owned(),
        session: "2026-12-08-001".to_owned(),
        branch: "main".to_owned(),
        actor: "dev".to_owned(),
        model_id: None,
        machine_id: None,
        attestation: None,
        prev_hash: GENESIS_HASH.to_owned(),
        hash: String::new(),
        detail: EventDetail::Intent {
            goal: "Legacy v1.4 goal".to_owned(),
            cleared: false,
        },
    };
    ev.hash = hasher.compute_event_hash(&ev).unwrap();
    let json = serde_json::to_string(&ev).unwrap();
    // Additive fields must be completely omitted when None.
    assert!(!json.contains("machine_id"));
    assert!(!json.contains("attestation"));

    // Deserializing legacy v1.4 JSON without machine_id/attestation verifies identically.
    let decoded: Event = serde_json::from_str(&json).unwrap();
    assert!(hasher.verify_event_hash(&decoded).unwrap());
    assert_eq!(decoded.machine_id, None);
    assert_eq!(decoded.attestation, None);
}

#[test]
fn o2_machine_init_signs_events_and_verifies_end_to_end() {
    let ws_tmp = TempDir::new().unwrap();
    let ks_tmp = TempDir::new().unwrap();
    let ws = ws_tmp.path();
    let ks = ks_tmp.path().join("ks");

    let out = run_arlog(ws, &ks, &["init", "--no-mcp-json"]);
    assert!(
        out.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Pre-enrollment write emits unsigned legacy event.
    let out = run_arlog(ws, &ks, &["goal", "Legacy pre-enrollment goal"]);
    assert!(out.status.success());

    // Enroll local machine.
    let out = run_arlog(
        ws,
        &ks,
        &[
            "machine",
            "init",
            "--id",
            "desktop-main",
            "--name",
            "Main Desktop",
        ],
    );
    assert!(
        out.status.success(),
        "machine init failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout_str = String::from_utf8_lossy(&out.stdout);
    assert!(stdout_str.contains("INITIALIZED machine `desktop-main`"));

    // Verify .arlog/machines.json contains zero private seed fields.
    let machines_raw = fs::read_to_string(ws.join(".arlog/machines.json")).unwrap();
    assert!(machines_raw.contains("desktop-main"));
    assert!(!machines_raw.contains("signing_seed"));
    assert!(!machines_raw.contains("master_key"));

    // Verify Unix 0600 permissions on keystore files.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dev_mode = fs::metadata(ks.join("device.json"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dev_mode, 0o600);
    }

    // Post-enrollment write emits signed event with machine_id + attestation.
    let out = run_arlog(ws, &ks, &["goal", "Signed v2.0 goal"]);
    assert!(
        out.status.success(),
        "signed goal failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Verify checks both BLAKE3 chain AND Ed25519 signatures (1 legacy + 1 signed).
    let out = run_arlog(ws, &ks, &["verify"]);
    assert!(
        out.status.success(),
        "verify failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let verify_out = String::from_utf8_lossy(&out.stdout);
    assert!(verify_out.contains("VERIFIED branch `main`"));
    assert!(verify_out.contains("signed: 1, legacy: 1"));

    // Verify stored events directly.
    let store = FileStore::new(ws, Blake3Hasher, SystemClock::new());
    let events = store.read_all("main").unwrap();
    assert_eq!(events.len(), 2);
    assert!(events[0].machine_id.is_none());
    assert!(events[0].attestation.is_none());
    assert_eq!(events[1].machine_id.as_deref(), Some("desktop-main"));
    assert!(events[1].attestation.is_some());
}

#[test]
fn o3_keystore_inside_workspace_or_arlog_fails_closed() {
    let ws_tmp = TempDir::new().unwrap();
    let ws = ws_tmp.path();

    // Initialize workspace first using an external dummy keystore env.
    let ext_ks = TempDir::new().unwrap();
    let out = run_arlog(ws, ext_ks.path(), &["init", "--no-mcp-json"]);
    assert!(out.status.success());

    // Attempt 1: keystore directly inside workspace root.
    let inside_ws = ws.join("my-keys");
    let err = FileKeystore::open_for_workspace(inside_ws.clone(), ws).unwrap_err();
    assert!(matches!(err, ArlogError::KeystoreSecurityViolation { .. }));
    assert!(!inside_ws.exists());

    // Attempt 2: keystore inside .arlog directory via CLI.
    let inside_arlog = ws.join(".arlog").join("keys");
    let out = run_arlog(ws, &inside_arlog, &["machine", "init", "--id", "bad-loc"]);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("keystore security violation"));
    assert!(!inside_arlog.exists());
}

#[test]
fn o4_tampered_signature_or_forged_event_fails_verify_and_flags_audit() {
    let ws_tmp = TempDir::new().unwrap();
    let ks_tmp = TempDir::new().unwrap();
    let ws = ws_tmp.path();
    let ks = ks_tmp.path().join("ks");

    assert!(
        run_arlog(ws, &ks, &["init", "--no-mcp-json"])
            .status
            .success()
    );
    assert!(
        run_arlog(ws, &ks, &["machine", "init", "--id", "laptop-1"])
            .status
            .success()
    );
    assert!(
        run_arlog(ws, &ks, &["goal", "Attested goal"])
            .status
            .success()
    );

    let store = FileStore::new(ws, Blake3Hasher, SystemClock::new());
    let reg = store.load_machine_registry().unwrap().unwrap();
    let mut events = store.read_all("main").unwrap();
    let state = store.load_state("main").unwrap();

    // Corrupt 1 char in signature while keeping event.hash valid.
    let att = events[0].attestation.as_mut().unwrap();
    let mut sig_bytes = att.signature.clone().into_bytes();
    sig_bytes[0] = if sig_bytes[0] == b'A' { b'B' } else { b'A' };
    att.signature = String::from_utf8(sig_bytes).unwrap();

    // Direct signature verifier must reject.
    let verifier = Ed25519SignatureVerifier;
    let status = verifier.verify_event_attestation(&events[0], &reg).unwrap();
    assert!(matches!(status, AttestationStatus::Invalid { .. }));

    // Audit digest must flag Critical UntrustedMachineSignature and integrity_ok = false.
    let digest = build_audit_digest(
        &state,
        &events,
        &Blake3Hasher,
        &AuditContext::new(&verifier).with_registry(Some(&reg)),
        &AuditDigestRequest::default(),
    )
    .unwrap();
    assert!(!digest.digest.integrity_ok);
    assert!(digest.digest.risk_flags.iter().any(|f| {
        f.code == RiskFlagCode::UntrustedMachineSignature && f.severity == RiskSeverity::Critical
    }));

    // Envelope validation rejects attestation without machine_id.
    let mut orphan = events[0].clone();
    orphan.machine_id = None;
    assert!(matches!(
        orphan.validate_envelope(),
        Err(ArlogError::InvalidInput {
            field: "machine_id",
            ..
        })
    ));

    // Envelope validation rejects unknown alg.
    let mut bad_alg = events[0].clone();
    bad_alg.attestation = Some(EventAttestation {
        alg: "rsa".to_owned(),
        key_id: "0123456789abcdef".to_owned(),
        signature: "A".repeat(86),
    });
    assert!(matches!(
        bad_alg.validate_envelope(),
        Err(ArlogError::InvalidInput {
            field: "attestation.alg",
            ..
        })
    ));
}

#[test]
fn o5_machine_trust_revoke_and_32_machine_cap() {
    let ws_tmp = TempDir::new().unwrap();
    let ks_a_tmp = TempDir::new().unwrap();
    let ks_b_tmp = TempDir::new().unwrap();
    let ws = ws_tmp.path();
    let ks_a = ks_a_tmp.path().join("ks-a");
    let ks_b = ks_b_tmp.path().join("ks-b");

    assert!(
        run_arlog(ws, &ks_a, &["init", "--no-mcp-json"])
            .status
            .success()
    );
    assert!(
        run_arlog(ws, &ks_a, &["machine", "init", "--id", "desktop-a"])
            .status
            .success()
    );

    // Create a second device identity in ks_b and trust it in workspace.
    let keystore_b = FileKeystore::open_for_workspace(ks_b.clone(), ws).unwrap();
    let (signer_b, _) = keystore_b.load_or_create_device(Some("laptop-b")).unwrap();
    let pub_b = signer_b.public_key_b64();

    let out = run_arlog(
        ws,
        &ks_a,
        &[
            "machine",
            "trust",
            "--id",
            "laptop-b",
            "--pubkey",
            &pub_b,
            "--name",
            "Travel Laptop",
        ],
    );
    assert!(
        out.status.success(),
        "trust failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Machine B can now sign a write cleanly.
    let out = run_arlog(ws, &ks_b, &["goal", "Written from laptop-b"]);
    assert!(
        out.status.success(),
        "laptop-b write failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Revoke laptop-b.
    let out = run_arlog(
        ws,
        &ks_a,
        &[
            "machine",
            "revoke",
            "--id",
            "laptop-b",
            "--reason",
            "Lost device",
        ],
    );
    assert!(out.status.success());

    // Subsequent write from revoked laptop-b fails closed with zero ledger mutation.
    let out = run_arlog(ws, &ks_b, &["goal", "Should fail after revoke"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("already revoked"));

    // Verify fails with EXIT_INTEGRITY (3) because event #1 was signed by a now-revoked machine.
    let out = run_arlog(ws, &ks_a, &["verify"]);
    assert_eq!(out.status.code(), Some(3));

    // Registry 32-machine cap check.
    let mut reg = MachineRegistry::new("01ARZ3NDEKTSV4RRFFQ69G5FAV");
    for i in 0..MAX_ENROLLED_MACHINES {
        let mut seed = [0u8; 32];
        seed[0] = i as u8;
        let signer = Ed25519EventSigner::from_seed(format!("m-{i}"), Zeroizing::new(seed)).unwrap();
        reg.enroll(MachineRecord {
            machine_id: format!("m-{i}"),
            key_id: signer.key_id().to_owned(),
            public_key: signer.public_key_b64(),
            label: None,
            enrolled_at: "2026-12-09T00:00:00Z".to_owned(),
            revoked_at: None,
            revoke_reason: None,
        })
        .unwrap();
    }
    let extra_signer =
        Ed25519EventSigner::from_seed("m-overflow".to_owned(), Zeroizing::new([99u8; 32])).unwrap();
    let err = reg
        .enroll(MachineRecord {
            machine_id: "m-overflow".to_owned(),
            key_id: extra_signer.key_id().to_owned(),
            public_key: extra_signer.public_key_b64(),
            label: None,
            enrolled_at: "2026-12-09T00:00:00Z".to_owned(),
            revoked_at: None,
            revoke_reason: None,
        })
        .unwrap_err();
    assert!(matches!(err, ArlogError::MachineLimitExceeded { max: 32 }));
}

#[test]
fn o6_recovery_token_roundtrip_checksum_and_passphrase_protection() {
    let ws_id = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
    let key = Zeroizing::new([42u8; 32]);

    // 1. Unwrapped round-trip.
    let raw_token = encode_recovery_token(ws_id, &key, None).unwrap();
    assert!(raw_token.starts_with(RECOVERY_PREFIX_RAW));
    let (dec_ws, dec_key) = decode_recovery_token(&raw_token, None).unwrap();
    assert_eq!(dec_ws, ws_id);
    assert_eq!(*dec_key, *key);

    // 1-char typo fails checksum.
    let mut bad = raw_token.as_str().to_owned().into_bytes();
    let last = bad.len() - 1;
    bad[last] = if bad[last] == b'A' { b'B' } else { b'A' };
    let bad_str = String::from_utf8(bad).unwrap();
    assert!(matches!(
        decode_recovery_token(&bad_str, None),
        Err(ArlogError::InvalidRecoveryToken { .. })
    ));

    // 2. Passphrase-wrapped round-trip.
    let pass = Zeroizing::new("correct-horse-battery-staple".to_owned());
    let wrong_pass = Zeroizing::new("wrong-passphrase".to_owned());
    let wrapped = encode_recovery_token(ws_id, &key, Some(&pass)).unwrap();
    assert!(wrapped.starts_with(RECOVERY_PREFIX_PASSPHRASE));

    let (dec_ws2, dec_key2) = decode_recovery_token(&wrapped, Some(&pass)).unwrap();
    assert_eq!(dec_ws2, ws_id);
    assert_eq!(*dec_key2, *key);

    // Wrong passphrase fails AEAD.
    assert!(matches!(
        decode_recovery_token(&wrapped, Some(&wrong_pass)),
        Err(ArlogError::KeystoreCryptoError { .. })
    ));

    // 3. CLI export-recovery -> import-recovery across two keystores.
    let ws_tmp = TempDir::new().unwrap();
    let ks_a_tmp = TempDir::new().unwrap();
    let ks_b_tmp = TempDir::new().unwrap();
    let ws = ws_tmp.path();
    let ks_a = ks_a_tmp.path().join("ks-a");
    let ks_b = ks_b_tmp.path().join("ks-b");

    assert!(
        run_arlog(ws, &ks_a, &["init", "--no-mcp-json"])
            .status
            .success()
    );
    assert!(
        run_arlog(
            ws,
            &ks_a,
            &[
                "machine",
                "init",
                "--id",
                "desk",
                "--passphrase",
                "vault-pass"
            ]
        )
        .status
        .success()
    );

    let export_out = run_arlog(
        ws,
        &ks_a,
        &[
            "key",
            "export-recovery",
            "--passphrase",
            "vault-pass",
            "--wrap-passphrase",
            "transit-pass",
        ],
    );
    assert!(
        export_out.status.success(),
        "export failed: {}",
        String::from_utf8_lossy(&export_out.stderr)
    );
    let token_str = String::from_utf8_lossy(&export_out.stdout)
        .trim()
        .to_owned();
    assert!(token_str.starts_with(RECOVERY_PREFIX_PASSPHRASE));

    let import_out = run_arlog(
        ws,
        &ks_b,
        &[
            "key",
            "import-recovery",
            "--token",
            &token_str,
            "--passphrase",
            "transit-pass",
            "--lock-passphrase",
            "local-b-pass",
        ],
    );
    assert!(
        import_out.status.success(),
        "import failed: {}",
        String::from_utf8_lossy(&import_out.stderr)
    );

    // Confirm both keystores decrypt the identical 32-byte workspace master key.
    let store = FileStore::new(ws, Blake3Hasher, SystemClock::new());
    let reg = store.load_machine_registry().unwrap().unwrap();
    let ks_a_obj = FileKeystore::open_for_workspace(ks_a, ws).unwrap();
    let ks_b_obj = FileKeystore::open_for_workspace(ks_b, ws).unwrap();
    let k_a = ks_a_obj
        .load_workspace_key(
            &reg.workspace_id,
            Some(&Zeroizing::new("vault-pass".to_owned())),
        )
        .unwrap();
    let k_b = ks_b_obj
        .load_workspace_key(
            &reg.workspace_id,
            Some(&Zeroizing::new("local-b-pass".to_owned())),
        )
        .unwrap();
    assert_eq!(*k_a, *k_b);
}

#[test]
fn o7_cross_machine_claim_provenance_and_same_actor_isolation() {
    let ws_tmp = TempDir::new().unwrap();
    let ws = ws_tmp.path();
    let store = FileStore::new(ws, Blake3Hasher, SystemClock::new());
    store.init().unwrap();

    let signer_a =
        Ed25519EventSigner::from_seed("desktop-a".to_owned(), Zeroizing::new([1u8; 32])).unwrap();
    let signer_b =
        Ed25519EventSigner::from_seed("laptop-b".to_owned(), Zeroizing::new([2u8; 32])).unwrap();

    let redactor_a = RegexRedactor::new(&[]).unwrap();
    let verifier_a = OsProofVerifier::new(ws, vec![], RegexRedactor::new(&[]).unwrap()).unwrap();
    let cmd_a = CommandService::with_ports(
        FileStore::new(ws, Blake3Hasher, SystemClock::new()),
        SystemClock::new(),
        redactor_a,
        Blake3Hasher,
        verifier_a,
        CommandPorts::default().with_signer(signer_a),
        CommandServiceConfig::default(),
    );

    let redactor_b = RegexRedactor::new(&[]).unwrap();
    let verifier_b = OsProofVerifier::new(ws, vec![], RegexRedactor::new(&[]).unwrap()).unwrap();
    let cmd_b = CommandService::with_ports(
        FileStore::new(ws, Blake3Hasher, SystemClock::new()),
        SystemClock::new(),
        redactor_b,
        Blake3Hasher,
        verifier_b,
        CommandPorts::default().with_signer(signer_b),
        CommandServiceConfig::default(),
    );

    // Same actor string (`agent-1`) claims task on Machine A.
    let ev = cmd_a
        .append_event(
            "main",
            "agent-1",
            AuthorityTier::AgentRecorded,
            EventDetail::StateUpdate {
                task: "t-cross".to_owned(),
                status: TaskStatus::InProgress,
                evidence: None,
                note: None,
                artifacts: vec![],
                spec_path: None,
                context_files: vec![],
                depends_on: vec![],
                claim: Some(TaskClaimAction::Claim),
            },
        )
        .unwrap();
    assert_eq!(ev.machine_id.as_deref(), Some("desktop-a"));
    assert_eq!(
        ev.attestation.as_ref().map(|a| a.alg.as_str()),
        Some(ATTESTATION_ALG_ED25519)
    );

    // Same actor string (`agent-1`) on Machine B is blocked from mutating Machine A's claim!
    let err = cmd_b
        .append_event(
            "main",
            "agent-1",
            AuthorityTier::AgentRecorded,
            EventDetail::Rationale {
                task: Some("t-cross".to_owned()),
                decision: "Hijack attempt".to_owned(),
                reason: "Same actor name from different machine".to_owned(),
            },
        )
        .unwrap_err();
    match err {
        ArlogError::UnauthorizedTaskMutation { holder, .. } => {
            assert_eq!(holder, "agent-1@desktop-a");
        }
        other => panic!("expected UnauthorizedTaskMutation, got {other:?}"),
    }

    // Reclaim with explicit reason succeeds and records desktop-a -> laptop-b provenance.
    cmd_b
        .append_event(
            "main",
            "agent-1",
            AuthorityTier::AgentRecorded,
            EventDetail::StateUpdate {
                task: "t-cross".to_owned(),
                status: TaskStatus::InProgress,
                evidence: None,
                note: None,
                artifacts: vec![],
                spec_path: None,
                context_files: vec![],
                depends_on: vec![],
                claim: Some(TaskClaimAction::Reclaim {
                    reason: "Switched to laptop-b".to_owned(),
                }),
            },
        )
        .unwrap();

    let state = store.load_state("main").unwrap();
    let rec = state.tasks.get("t-cross").unwrap();
    let claim = rec.claim.as_ref().unwrap();
    assert_eq!(claim.display_holder(), "agent-1@laptop-b");
    let reclaim = rec.last_reclaim.as_ref().unwrap();
    assert_eq!(reclaim.from_actor, "agent-1@desktop-a");
    assert_eq!(reclaim.to_actor, "agent-1@laptop-b");
}

#[test]
fn redteam_critical1_signature_stripping_fails_everywhere() {
    let ws_tmp = TempDir::new().unwrap();
    let ks_tmp = TempDir::new().unwrap();
    let ws = ws_tmp.path();
    let ks = ks_tmp.path().join("ks");

    assert!(
        run_arlog(ws, &ks, &["init", "--no-mcp-json"])
            .status
            .success()
    );
    assert!(
        run_arlog(ws, &ks, &["machine", "init", "--id", "desk-strip"])
            .status
            .success()
    );
    assert!(
        run_arlog(ws, &ks, &["goal", "Signed goal"])
            .status
            .success()
    );

    let store = FileStore::new(ws, Blake3Hasher, SystemClock::new());
    let reg = store.load_machine_registry().unwrap().unwrap();
    let mut events = store.read_all("main").unwrap();
    let state = store.load_state("main").unwrap();

    // Strip attestation while leaving machine_id and hash untouched.
    events[0].attestation = None;
    assert!(Blake3Hasher.verify_event_hash(&events[0]).unwrap());

    // 1. Envelope validator must reject machine_id without attestation.
    assert!(matches!(
        events[0].validate_envelope(),
        Err(ArlogError::InvalidInput {
            field: "attestation",
            ..
        })
    ));

    // 2. SignatureVerifier must reject stripped signature.
    let verifier = Ed25519SignatureVerifier;
    let status = verifier.verify_event_attestation(&events[0], &reg).unwrap();
    assert!(matches!(status, AttestationStatus::Invalid { .. }));

    // 3. AuditDigest must flag Critical UntrustedMachineSignature and integrity_ok = false.
    let digest = build_audit_digest(
        &state,
        &events,
        &Blake3Hasher,
        &AuditContext::new(&verifier).with_registry(Some(&reg)),
        &AuditDigestRequest::default(),
    )
    .unwrap();
    assert!(!digest.digest.integrity_ok);
    assert!(digest.digest.risk_flags.iter().any(|f| {
        f.code == RiskFlagCode::UntrustedMachineSignature && f.severity == RiskSeverity::Critical
    }));

    // 4. Write stripped JSONL directly to disk and verify CLI `arlog verify` rejects it.
    let (session_id, _) = store.active_session_and_branch().unwrap();
    let seg_path = ws
        .join(".arlog/sessions")
        .join(&session_id)
        .join("branches/main/events.jsonl");
    let stripped_line = serde_json::to_string(&events[0]).unwrap();
    fs::write(&seg_path, format!("{stripped_line}\n")).unwrap();

    let out = run_arlog(ws, &ks, &["verify"]);
    assert_eq!(out.status.code(), Some(3));
}

#[cfg(unix)]
#[test]
fn redteam_critical2_and_medium1_symlink_escape_and_perm_hardening() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let ws_tmp = TempDir::new().unwrap();
    let ext_tmp = TempDir::new().unwrap();
    let ws = ws_tmp.path();
    let ext = ext_tmp.path();

    let init_ks = ext.join("init-ks");
    assert!(
        run_arlog(ws, &init_ks, &["init", "--no-mcp-json"])
            .status
            .success()
    );

    // Attack 1: symlink to ws/sub/deep + `/..` must resolve into ws/sub and fail closed.
    let deep = ws.join("sub").join("deep");
    fs::create_dir_all(&deep).unwrap();
    let escape_link = ext.join("escape-link");
    symlink(&deep, &escape_link).unwrap();
    let attack_ks = escape_link.join("..");
    let err = FileKeystore::open_for_workspace(attack_ks, ws).unwrap_err();
    assert!(matches!(err, ArlogError::KeystoreSecurityViolation { .. }));

    // Attack 2: symlinked `workspaces/` inside an external keystore pointing into workspace.
    let ks_sym_ws = ext.join("ks-sym-ws");
    fs::create_dir_all(&ks_sym_ws).unwrap();
    fs::set_permissions(&ks_sym_ws, fs::Permissions::from_mode(0o700)).unwrap();
    let leaked_dir = ws.join("leaked");
    fs::create_dir_all(&leaked_dir).unwrap();
    symlink(&leaked_dir, ks_sym_ws.join("workspaces")).unwrap();
    let err = FileKeystore::open_for_workspace(ks_sym_ws, ws).unwrap_err();
    assert!(matches!(err, ArlogError::KeystoreSecurityViolation { .. }));

    // Attack 3: overly permissive keystore dir (0755) fails closed.
    let perm_ks = ext.join("ks-0755");
    fs::create_dir_all(&perm_ks).unwrap();
    fs::set_permissions(&perm_ks, fs::Permissions::from_mode(0o755)).unwrap();
    let err = FileKeystore::open_for_workspace(perm_ks, ws).unwrap_err();
    assert!(matches!(err, ArlogError::KeystoreSecurityViolation { .. }));

    // Attack 4: overly permissive device.json (0644) fails closed on read.
    let ks_good = ext.join("ks-good");
    assert!(
        run_arlog(ws, &ks_good, &["machine", "init", "--id", "perm-box"])
            .status
            .success()
    );
    fs::set_permissions(
        ks_good.join("device.json"),
        fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    let ks_obj = FileKeystore::open_for_workspace(ks_good.clone(), ws).unwrap();
    let err = ks_obj.load_device_signer().unwrap_err();
    assert!(matches!(err, ArlogError::KeystoreSecurityViolation { .. }));

    // Attack 5: dangling symlink at .arlog/machines.json must fail closed, never downgrade to v1.x.
    let ws2_tmp = TempDir::new().unwrap();
    let ws2 = ws2_tmp.path();
    assert!(
        run_arlog(ws2, &init_ks, &["init", "--no-mcp-json"])
            .status
            .success()
    );
    symlink(
        ext.join("nonexistent-target"),
        ws2.join(".arlog/machines.json"),
    )
    .unwrap();
    let out = run_arlog(
        ws2,
        &init_ks,
        &["goal", "Should fail on dangling machines.json"],
    );
    assert!(!out.status.success());
}

#[test]
fn redteam_high2_revoked_machine_blocked_on_session_fork_and_prove() {
    let ws_tmp = TempDir::new().unwrap();
    let ks_a_tmp = TempDir::new().unwrap();
    let ks_b_tmp = TempDir::new().unwrap();
    let ws = ws_tmp.path();
    let ks_a = ks_a_tmp.path().join("ks-a");
    let ks_b = ks_b_tmp.path().join("ks-b");

    assert!(
        run_arlog(ws, &ks_a, &["init", "--no-mcp-json"])
            .status
            .success()
    );
    assert!(
        run_arlog(ws, &ks_a, &["machine", "init", "--id", "desk-owner"])
            .status
            .success()
    );
    assert!(
        run_arlog(ws, &ks_a, &["goal", "Initial signed goal"])
            .status
            .success()
    );

    // Trust and then revoke machine B.
    let keystore_b = FileKeystore::open_for_workspace(ks_b.clone(), ws).unwrap();
    let (signer_b, _) = keystore_b.load_or_create_device(Some("revoked-b")).unwrap();
    let pub_b = signer_b.public_key_b64();
    assert!(
        run_arlog(
            ws,
            &ks_a,
            &["machine", "trust", "--id", "revoked-b", "--pubkey", &pub_b]
        )
        .status
        .success()
    );
    assert!(
        run_arlog(
            ws,
            &ks_a,
            &[
                "machine",
                "revoke",
                "--id",
                "revoked-b",
                "--reason",
                "Compromised"
            ]
        )
        .status
        .success()
    );

    // 1. Revoked machine cannot roll over session.
    let out = run_arlog(ws, &ks_b, &["session", "new", "--carry-open"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("already revoked"));

    // 2. Revoked machine cannot fork branch.
    let out = run_arlog(ws, &ks_b, &["fork", "--at", "1", "--name", "evil-fork"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("already revoked"));

    // 3. Revoked machine cannot run prove (blocked before command execution / allowlist).
    let out = run_arlog(ws, &ks_b, &["prove", "--task", "t1", "--", "echo", "hi"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("already revoked"));

    // 4. Enrolled active machine A CAN roll over session and signs carryover events!
    let out = run_arlog(ws, &ks_a, &["session", "new", "--carry-open"]);
    assert!(
        out.status.success(),
        "active session rollover failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = run_arlog(ws, &ks_a, &["verify"]);
    assert!(out.status.success());
    let verify_stdout = String::from_utf8_lossy(&out.stdout);
    assert!(verify_stdout.contains("signed: 1, legacy: 0"));
}

#[test]
fn redteam_high3_and_medium4_scoped_audit_and_grouped_flags_and_mcp_verify() {
    use std::io::Write as _;
    use std::process::Stdio;

    let ws_tmp = TempDir::new().unwrap();
    let ks_a_tmp = TempDir::new().unwrap();
    let ks_b_tmp = TempDir::new().unwrap();
    let ws = ws_tmp.path();
    let ks_a = ks_a_tmp.path().join("ks-a");
    let ks_b = ks_b_tmp.path().join("ks-b");

    assert!(
        run_arlog(ws, &ks_a, &["init", "--no-mcp-json"])
            .status
            .success()
    );
    assert!(
        run_arlog(ws, &ks_a, &["machine", "init", "--id", "desk-a"])
            .status
            .success()
    );
    let keystore_b = FileKeystore::open_for_workspace(ks_b.clone(), ws).unwrap();
    let (signer_b, _) = keystore_b.load_or_create_device(Some("lap-b")).unwrap();
    assert!(
        run_arlog(
            ws,
            &ks_a,
            &[
                "machine",
                "trust",
                "--id",
                "lap-b",
                "--pubkey",
                &signer_b.public_key_b64()
            ]
        )
        .status
        .success()
    );

    // Emit 5 signed events from lap-b, then 1 signed event from desk-a, then revoke lap-b.
    for i in 0..5 {
        assert!(
            run_arlog(ws, &ks_b, &["goal", &format!("lap goal {i}")])
                .status
                .success()
        );
    }
    assert!(
        run_arlog(ws, &ks_a, &["goal", "desk goal"])
            .status
            .success()
    );
    assert!(
        run_arlog(
            ws,
            &ks_a,
            &["machine", "revoke", "--id", "lap-b", "--reason", "Retired"]
        )
        .status
        .success()
    );

    let store = FileStore::new(ws, Blake3Hasher, SystemClock::new());
    let reg = store.load_machine_registry().unwrap().unwrap();
    let state = store.load_state("main").unwrap();
    let events = store.read_all("main").unwrap();

    // Scoped AuditDigest (since_seq: 5 excludes lap-b's events) MUST still detect lap-b revocation
    // and group all 5 revoked events into 1 compact Critical flag!
    let digest = build_audit_digest(
        &state,
        &events,
        &Blake3Hasher,
        &AuditContext::new(&Ed25519SignatureVerifier).with_registry(Some(&reg)),
        &AuditDigestRequest {
            task: None,
            since_seq: Some(5),
            max_chars: 8_192,
        },
    )
    .unwrap();
    assert!(!digest.digest.integrity_ok);
    let sig_flags: Vec<_> = digest
        .digest
        .risk_flags
        .iter()
        .filter(|f| f.code == RiskFlagCode::UntrustedMachineSignature)
        .collect();
    assert_eq!(sig_flags.len(), 1);
    assert!(sig_flags[0].detail.contains("5 occurrences"));

    // MCP `arlog_verify_chain` MUST also reject the revoked signature!
    let mut child = arlog_bin()
        .current_dir(ws)
        .env(KEYSTORE_ENV_VAR, &ks_a)
        .args(["mcp", "--read-only"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let stdin = child.stdin.as_mut().unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{"protocolVersion":"2024-11-05","capabilities":{{}},"clientInfo":{{"name":"test","version":"1.0"}}}}}}"#
        )
        .unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"arlog_verify_chain","arguments":{{}}}}}}"#
        )
        .unwrap();
    }
    let output = child.wait_with_output().unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("SIGNATURE_VERIFICATION_FAILED"));
}

#[test]
fn redteam_high4_and_medium2_weak_pubkey_canonical_b64_and_key_id_binding() {
    use arlog::adapters::outbound::crypto::decode_ed25519_pubkey;

    // 1. Small-order identity point [1, 0, ..., 0] rejected.
    let weak_identity = "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    assert!(decode_ed25519_pubkey(weak_identity).is_err());

    // 2. Non-canonical trailing bits in 43-char pubkey (ends in 'B') rejected by domain validator.
    let non_canon_pub = format!("{}B", "A".repeat(42));
    let bad_rec = MachineRecord {
        machine_id: "m1".to_owned(),
        key_id: "0123456789abcdef".to_owned(),
        public_key: non_canon_pub,
        label: None,
        enrolled_at: "2026-12-09T00:00:00Z".to_owned(),
        revoked_at: None,
        revoke_reason: None,
    };
    assert!(bad_rec.validate().is_err());

    // 3. Non-canonical trailing bits in 86-char signature (ends in 'B') rejected by domain validator.
    let bad_att = EventAttestation {
        alg: ATTESTATION_ALG_ED25519.to_owned(),
        key_id: "0123456789abcdef".to_owned(),
        signature: format!("{}B", "A".repeat(85)),
    };
    assert!(bad_att.validate().is_err());

    // 4. Mismatched record.key_id != BLAKE3(public_key)[..8] rejected during verification.
    let signer = Ed25519EventSigner::from_seed("m1".to_owned(), Zeroizing::new([7u8; 32])).unwrap();
    let mut ev = Event {
        schema_version: SCHEMA_VERSION_V1,
        id: "01ARZ3NDEKTSV4RRFFQ69G5FAV".to_owned(),
        seq: 1,
        ts: "2026-12-09T00:00:00Z".to_owned(),
        session: "2026-12-09-001".to_owned(),
        branch: "main".to_owned(),
        actor: "dev".to_owned(),
        model_id: None,
        machine_id: Some("m1".to_owned()),
        attestation: None,
        prev_hash: GENESIS_HASH.to_owned(),
        hash: String::new(),
        detail: EventDetail::Intent {
            goal: "g".to_owned(),
            cleared: false,
        },
    };
    ev.hash = Blake3Hasher.compute_event_hash(&ev).unwrap();
    ev.attestation = arlog::core::ports::EventSigner::sign_event(&signer, &ev).unwrap();

    // Tamper both event.attestation.key_id and registry record.key_id to a fake value.
    let fake_kid = "ffffffffffffffff".to_owned();
    ev.attestation.as_mut().unwrap().key_id = fake_kid.clone();
    let mut reg = MachineRegistry::new("01ARZ3NDEKTSV4RRFFQ69G5FAV");
    reg.enroll(MachineRecord {
        machine_id: "m1".to_owned(),
        key_id: fake_kid,
        public_key: signer.public_key_b64(),
        label: None,
        enrolled_at: "2026-12-09T00:00:00Z".to_owned(),
        revoked_at: None,
        revoke_reason: None,
    })
    .unwrap();
    let status = Ed25519SignatureVerifier
        .verify_event_attestation(&ev, &reg)
        .unwrap();
    assert!(matches!(status, AttestationStatus::Invalid { .. }));
}

#[test]
fn redteam_medium3_conflicting_id_token_file_and_cli_claim_rendering() {
    let ws_tmp = TempDir::new().unwrap();
    let ks_tmp = TempDir::new().unwrap();
    let ws = ws_tmp.path();
    let ks = ks_tmp.path().join("ks");

    assert!(
        run_arlog(ws, &ks, &["init", "--no-mcp-json"])
            .status
            .success()
    );
    assert!(
        run_arlog(ws, &ks, &["machine", "init", "--id", "first-id"])
            .status
            .success()
    );

    // Passing a different --id against an existing device.json must fail closed.
    let out = run_arlog(ws, &ks, &["machine", "init", "--id", "second-id"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("different machine_id"));

    // CLI claim rendering in status, status --task, and report includes `actor@machine_id`.
    assert!(
        run_arlog(ws, &ks, &["claim", "task-1", "--actor", "dev"])
            .status
            .success()
    );
    let status_out = run_arlog(ws, &ks, &["status"]);
    assert!(String::from_utf8_lossy(&status_out.stdout).contains("dev@first-id"));
    let task_out = run_arlog(ws, &ks, &["status", "--task", "task-1"]);
    assert!(String::from_utf8_lossy(&task_out.stdout).contains("dev@first-id"));
    let report_out = run_arlog(ws, &ks, &["report"]);
    assert!(String::from_utf8_lossy(&report_out.stdout).contains("dev@first-id"));

    // `--token-file` happy path + >512B rejection.
    let exp = run_arlog(ws, &ks, &["key", "export-recovery"]);
    assert!(exp.status.success());
    let token_path = ks_tmp.path().join("recovery.tok");
    fs::write(&token_path, &exp.stdout).unwrap();
    let ks2 = ks_tmp.path().join("ks-import");
    let imp = run_arlog(
        ws,
        &ks2,
        &[
            "key",
            "import-recovery",
            "--token-file",
            token_path.to_str().unwrap(),
        ],
    );
    assert!(imp.status.success());

    let big_path = ks_tmp.path().join("oversize.tok");
    fs::write(&big_path, "A".repeat(600)).unwrap();
    let big_imp = run_arlog(
        ws,
        &ks2,
        &[
            "key",
            "import-recovery",
            "--token-file",
            big_path.to_str().unwrap(),
        ],
    );
    assert!(!big_imp.status.success());

    // `MachineRegistry::merge_monotonic` monotonicity and key-conflict rejection.
    let s1 = Ed25519EventSigner::from_seed("m1".to_owned(), Zeroizing::new([11u8; 32])).unwrap();
    let s2 = Ed25519EventSigner::from_seed("m1".to_owned(), Zeroizing::new([22u8; 32])).unwrap();
    let mut reg_a = MachineRegistry::new("01ARZ3NDEKTSV4RRFFQ69G5FAV");
    reg_a
        .enroll(MachineRecord {
            machine_id: "m1".to_owned(),
            key_id: s1.key_id().to_owned(),
            public_key: s1.public_key_b64(),
            label: None,
            enrolled_at: "2026-12-09T00:00:00Z".to_owned(),
            revoked_at: None,
            revoke_reason: None,
        })
        .unwrap();
    let mut reg_b = reg_a.clone();
    reg_a
        .revoke("m1", "2026-12-09T01:00:00Z".to_owned(), "Lost".to_owned())
        .unwrap();
    // Merging unrevoked reg_b into revoked reg_a MUST NOT un-revoke m1.
    reg_a.merge_monotonic(&reg_b).unwrap();
    assert!(reg_a.machines.get("m1").unwrap().is_revoked());
    // Merging revoked reg_a into unrevoked reg_b MUST propagate revocation.
    reg_b.merge_monotonic(&reg_a).unwrap();
    assert!(reg_b.machines.get("m1").unwrap().is_revoked());

    // Conflicting public key for same machine_id must fail closed.
    let mut reg_evil = MachineRegistry::new("01ARZ3NDEKTSV4RRFFQ69G5FAV");
    reg_evil
        .enroll(MachineRecord {
            machine_id: "m1".to_owned(),
            key_id: s2.key_id().to_owned(),
            public_key: s2.public_key_b64(),
            label: None,
            enrolled_at: "2026-12-09T00:00:00Z".to_owned(),
            revoked_at: None,
            revoke_reason: None,
        })
        .unwrap();
    assert!(matches!(
        reg_a.merge_monotonic(&reg_evil),
        Err(ArlogError::SignatureVerificationFailed { .. })
    ));
}
