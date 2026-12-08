use std::collections::HashSet;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use arlog::ArlogError;
use arlog::adapters::outbound::{Blake3Hasher, RegexRedactor, SystemClock};
use arlog::core::domain::{
    A2HIntent, AuthorityTier, DEFAULT_BRANCH, Event, EventDetail, GENESIS_HASH, MAX_EVENT_BYTES,
    MAX_PATTERN_BYTES, MAX_REDACT_PATTERNS, ProofStage, SCHEMA_VERSION_V1, SecurityViolation,
    TaskStatus,
};
use arlog::core::ports::{Clock, Hasher, Redactor};
use zeroize::Zeroizing;

fn sample_event() -> Event {
    Event {
        schema_version: SCHEMA_VERSION_V1,
        id: "01ARZ3NDEKTSV4RRFFQ69G5FAV".to_owned(),
        seq: 1,
        ts: "2026-10-21T14:20:15Z".to_owned(),
        session: "2026-10-21-001".to_owned(),
        branch: DEFAULT_BRANCH.to_owned(),
        actor: "dev".to_owned(),
        model_id: None,
        role: None,
        prev_hash: GENESIS_HASH.to_owned(),
        hash: String::new(),
        detail: EventDetail::Intent {
            goal: "Ship deterministic hasher".to_owned(),
            cleared: false,
        },
    }
}

#[test]
fn o1_deterministic_canonical_hash_and_tamper_sensitivity() {
    let hasher = Blake3Hasher;
    let mut event = sample_event();

    let h1 = hasher.compute_event_hash(&event).expect("compute hash 1");
    assert_eq!(h1.len(), 64);
    assert!(h1.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));

    // Output must be independent of event.hash field itself.
    event.hash = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff".to_owned();
    let h2 = hasher.compute_event_hash(&event).expect("compute hash 2");
    assert_eq!(h1, h2);

    event.hash = h1;
    assert!(hasher.verify_event_hash(&event).expect("verify valid"));

    // Mutating any envelope or payload field must invalidate verification.
    let mut tampered_id = event.clone();
    tampered_id.id = "01ARZ3NDEKTSV4RRFFQ69G5FAW".to_owned();
    assert!(!hasher.verify_event_hash(&tampered_id).expect("verify id"));

    let mut tampered_seq = event.clone();
    tampered_seq.seq = 2;
    assert!(!hasher.verify_event_hash(&tampered_seq).expect("verify seq"));

    let mut tampered_ts = event.clone();
    tampered_ts.ts = "2026-10-21T14:20:16Z".to_owned();
    assert!(!hasher.verify_event_hash(&tampered_ts).expect("verify ts"));

    let mut tampered_session = event.clone();
    tampered_session.session = "2026-10-21-002".to_owned();
    assert!(
        !hasher
            .verify_event_hash(&tampered_session)
            .expect("verify session")
    );

    let mut tampered_branch = event.clone();
    tampered_branch.branch = "fix-retry".to_owned();
    assert!(
        !hasher
            .verify_event_hash(&tampered_branch)
            .expect("verify branch")
    );

    let mut tampered_actor = event.clone();
    tampered_actor.actor = "agent".to_owned();
    assert!(
        !hasher
            .verify_event_hash(&tampered_actor)
            .expect("verify actor")
    );

    let mut tampered_prev = event.clone();
    tampered_prev.prev_hash = "OTHER".to_owned();
    assert!(
        !hasher
            .verify_event_hash(&tampered_prev)
            .expect("verify prev_hash")
    );

    let mut tampered_detail = event.clone();
    tampered_detail.detail = EventDetail::Intent {
        goal: "Ship deterministic hasher!".to_owned(),
        cleared: false,
    };
    assert!(
        !hasher
            .verify_event_hash(&tampered_detail)
            .expect("verify detail")
    );
}

#[test]
fn o2_length_prefix_collision_resistance_and_malformed_hash_safety() {
    let hasher = Blake3Hasher;

    let mut ev_a = sample_event();
    ev_a.id = "ab".to_owned();
    ev_a.ts = "c".to_owned();

    let mut ev_b = sample_event();
    ev_b.id = "a".to_owned();
    ev_b.ts = "bc".to_owned();

    let hash_a = hasher.compute_event_hash(&ev_a).expect("hash a");
    let hash_b = hasher.compute_event_hash(&ev_b).expect("hash b");
    assert_ne!(hash_a, hash_b);

    let valid_upper = hash_a.to_ascii_uppercase();
    let short_63 = &hash_a[..63];
    let long_65 = format!("{hash_a}0");

    for bad_hash in [
        "",
        "not-hex",
        valid_upper.as_str(),
        short_63,
        long_65.as_str(),
    ] {
        let mut ev = ev_a.clone();
        ev.hash = bad_hash.to_owned();
        assert!(
            !hasher
                .verify_event_hash(&ev)
                .expect("malformed hash must return Ok(false)"),
            "malformed hash `{bad_hash}` must fail verification"
        );
    }

    let mut bad_schema = sample_event();
    bad_schema.schema_version = 2;
    assert!(matches!(
        hasher.compute_event_hash(&bad_schema),
        Err(ArlogError::UnsupportedSchemaVersion {
            found: 2,
            expected: 1
        })
    ));
    assert!(matches!(
        hasher.verify_event_hash(&bad_schema),
        Err(ArlogError::UnsupportedSchemaVersion {
            found: 2,
            expected: 1
        })
    ));
}

#[test]
fn o3_strict_ulid_monotonicity_under_regression_and_concurrency() {
    let clock = SystemClock::new();
    let base_time = UNIX_EPOCH + Duration::from_secs(1_761_056_415);

    let u1 = clock.new_ulid_at(base_time);
    let u2 = clock.new_ulid_at(base_time);
    let u3 = clock.new_ulid_at(base_time - Duration::from_secs(10));
    let u4 = clock.new_ulid_at(base_time - Duration::from_secs(60));

    assert_eq!(u1.len(), 26);
    assert!(u1 < u2, "same-ms ULIDs must strictly increase: {u1} < {u2}");
    assert!(
        u2 < u3,
        "10s clock regression must remain monotonic: {u2} < {u3}"
    );
    assert!(
        u3 < u4,
        "60s clock regression must remain monotonic: {u3} < {u4}"
    );

    let shared_clock = Arc::new(SystemClock::new());
    let mut handles = Vec::new();
    for _ in 0..8 {
        let clk = Arc::clone(&shared_clock);
        handles.push(thread::spawn(move || {
            (0..1_000).map(|_| clk.new_ulid()).collect::<Vec<_>>()
        }));
    }

    let mut all_ids = HashSet::with_capacity(8_000);
    for handle in handles {
        let batch = handle.join().expect("thread should not panic");
        for id in batch {
            assert_eq!(id.len(), 26);
            assert!(
                all_ids.insert(id),
                "duplicate ULID generated across threads"
            );
        }
    }
    assert_eq!(all_ids.len(), 8_000);

    let ts = shared_clock.utc_rfc3339();
    assert!(
        ts.ends_with('Z'),
        "RFC3339 UTC timestamp must end in Z: {ts}"
    );
    assert_eq!(ts.len(), 20, "expected YYYY-MM-DDTHH:MM:SSZ, got {ts}");
    assert!(shared_clock.unix_secs() > 1_700_000_000);

    // Pre-epoch SystemTime must not panic.
    let pre_epoch_check = SystemTime::UNIX_EPOCH;
    let _ = clock.new_ulid_at(pre_epoch_check);
}

#[test]
fn o4_builtin_secret_redaction_and_multiline_pem() {
    let redactor = RegexRedactor::default_rules();

    let pem = "prefix\n-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAt\nline2secret\n-----END RSA PRIVATE KEY-----\nsuffix";
    let redacted_pem = redactor.sanitize_text(Zeroizing::new(pem.to_owned()));
    assert_eq!(redacted_pem, "prefix\n[REDACTED:PRIVATE_KEY]\nsuffix");

    let conn = "connect postgres://alice:s3cr3tPass@db.local:5432/app";
    let redacted_conn = redactor.sanitize_text(Zeroizing::new(conn.to_owned()));
    assert_eq!(
        redacted_conn,
        "connect postgres://[REDACTED:CREDENTIAL]@db.local:5432/app"
    );

    let combined = concat!(
        "auth Bearer eyJhbGciOiJIUzI1NiJ9.payload ",
        "openai sk-proj-1234567890abcdef1234 ",
        "gh ghp_1234567890abcdef1234567890 ",
        "aws AKIA1234567890ABCDEF"
    );
    let redacted = redactor.sanitize_text(Zeroizing::new(combined.to_owned()));
    assert_eq!(
        redacted,
        "auth Bearer [REDACTED:BEARER_TOKEN] openai [REDACTED:API_KEY] gh [REDACTED:GITHUB_TOKEN] aws [REDACTED:AWS_KEY]"
    );
}

#[test]
fn o5_fail_closed_custom_redact_rules() {
    let redactor = RegexRedactor::new(&["CORP-[0-9]{6}".to_owned()]).expect("valid custom pattern");
    let out = redactor.sanitize_text(Zeroizing::new("ticket CORP-123456 ok".to_owned()));
    assert_eq!(out, "ticket [REDACTED:CUSTOM] ok");

    // Invalid regex syntax
    assert!(matches!(
        RegexRedactor::new(&["[unclosed".to_owned()]),
        Err(ArlogError::InvalidInput {
            field: "custom_redact_patterns",
            ..
        })
    ));

    // Empty pattern
    assert!(matches!(
        RegexRedactor::new(&[String::new()]),
        Err(ArlogError::InvalidInput {
            field: "custom_redact_patterns",
            ..
        })
    ));

    // Over MAX_PATTERN_BYTES
    assert!(matches!(
        RegexRedactor::new(&["a".repeat(MAX_PATTERN_BYTES + 1)]),
        Err(ArlogError::InvalidInput {
            field: "custom_redact_patterns",
            ..
        })
    ));

    // Over MAX_REDACT_PATTERNS
    let too_many = vec!["SECRET".to_owned(); MAX_REDACT_PATTERNS + 1];
    assert!(matches!(
        RegexRedactor::new(&too_many),
        Err(ArlogError::InvalidInput {
            field: "custom_redact_patterns",
            ..
        })
    ));

    // Compiled size / DFA memory bomb
    assert!(matches!(
        RegexRedactor::new(&["a{1000000}".to_owned()]),
        Err(ArlogError::InvalidInput {
            field: "custom_redact_patterns",
            ..
        })
    ));
}

#[test]
fn o6_payload_redaction_scope_and_structural_key_preservation() {
    let redactor = RegexRedactor::new(&["INTERNAL_TOKEN".to_owned()]).expect("custom rule");

    // Proof: redact cmd & output_snippet, preserve task
    let mut proof = EventDetail::Proof {
        task: "task-INTERNAL_TOKEN".to_owned(),
        cmd: "curl -H 'Bearer tok_1234567890' https://api".to_owned(),
        exit_code: 0,
        stage: ProofStage::Green,
        output_snippet: "ok sk-live-1234567890abcdef1234".to_owned(),
        verified_by_os: true,
        duration_ms: None,
        output_bytes: None,
        output_blake3: None,
        git_state: None,
    };
    redactor.sanitize_payload(&mut proof);
    assert_eq!(
        proof,
        EventDetail::Proof {
            task: "task-INTERNAL_TOKEN".to_owned(),
            cmd: "curl -H 'Bearer [REDACTED:BEARER_TOKEN]' https://api".to_owned(),
            exit_code: 0,
            stage: ProofStage::Green,
            output_snippet: "ok [REDACTED:API_KEY]".to_owned(),
            verified_by_os: true,
            duration_ms: None,
            output_bytes: None,
            output_blake3: None,
            git_state: None,
        }
    );

    // HumanRequest: redact question & options, preserve request_id & task
    let mut req = EventDetail::HumanRequest {
        request_id: "REQ-INTERNAL_TOKEN".to_owned(),
        task: "task-INTERNAL_TOKEN".to_owned(),
        intent: A2HIntent::Authorize,
        question: "Rotate AKIA1234567890ABCDEF?".to_owned(),
        options: vec!["yes".to_owned(), "use postgres://u:p@host/db".to_owned()],
        blocking: true,
    };
    redactor.sanitize_payload(&mut req);
    assert_eq!(
        req,
        EventDetail::HumanRequest {
            request_id: "REQ-INTERNAL_TOKEN".to_owned(),
            task: "task-INTERNAL_TOKEN".to_owned(),
            intent: A2HIntent::Authorize,
            question: "Rotate [REDACTED:AWS_KEY]?".to_owned(),
            options: vec![
                "yes".to_owned(),
                "use postgres://[REDACTED:CREDENTIAL]@host/db".to_owned(),
            ],
            blocking: true,
        }
    );

    // HumanDecision: redact decision & rationale, preserve request_id/task/session_id
    let mut dec = EventDetail::HumanDecision {
        request_id: Some("REQ-INTERNAL_TOKEN".to_owned()),
        task: Some("task-INTERNAL_TOKEN".to_owned()),
        decision: "Approve INTERNAL_TOKEN".to_owned(),
        rationale: "Key ghp_1234567890abcdef1234567890 rotated".to_owned(),
        authority_tier: AuthorityTier::HumanCli,
        session_id: "sess-INTERNAL_TOKEN".to_owned(),
        supersedes_seq: None,
        is_proof_waiver: false,
        autonomous_grant_tasks: None,
        orchestration_mode: None,
    };
    redactor.sanitize_payload(&mut dec);
    assert_eq!(
        dec,
        EventDetail::HumanDecision {
            request_id: Some("REQ-INTERNAL_TOKEN".to_owned()),
            task: Some("task-INTERNAL_TOKEN".to_owned()),
            decision: "Approve [REDACTED:CUSTOM]".to_owned(),
            rationale: "Key [REDACTED:GITHUB_TOKEN] rotated".to_owned(),
            authority_tier: AuthorityTier::HumanCli,
            session_id: "sess-INTERNAL_TOKEN".to_owned(),
            supersedes_seq: None,
            is_proof_waiver: false,
            autonomous_grant_tasks: None,
            orchestration_mode: None,
        }
    );

    // FileDiff: redact path, paths, and summary (Slice 20 §4.6)
    let mut diff = EventDetail::FileDiff {
        task: None,
        path: "src/INTERNAL_TOKEN.rs".to_owned(),
        paths: vec!["notes/INTERNAL_TOKEN.txt".to_owned()],
        added: 5,
        removed: 1,
        summary: "removed INTERNAL_TOKEN".to_owned(),
    };
    redactor.sanitize_payload(&mut diff);
    assert_eq!(
        diff,
        EventDetail::FileDiff {
            task: None,
            path: "src/[REDACTED:CUSTOM].rs".to_owned(),
            paths: vec!["notes/[REDACTED:CUSTOM].txt".to_owned()],
            added: 5,
            removed: 1,
            summary: "removed [REDACTED:CUSTOM]".to_owned(),
        }
    );

    // ToolCall, StateUpdate, SecurityAudit clean fast-path + secret redaction
    let mut tool = EventDetail::ToolCall {
        tool: "tool-INTERNAL_TOKEN".to_owned(),
        target: Some("clean-target".to_owned()),
        cmd: Some("cmd INTERNAL_TOKEN".to_owned()),
        exit_code: Some(1),
        summary: "clean summary".to_owned(),
        err: Some("err sk-ant-1234567890abcdef1234".to_owned()),
    };
    redactor.sanitize_payload(&mut tool);
    assert_eq!(
        tool,
        EventDetail::ToolCall {
            tool: "tool-INTERNAL_TOKEN".to_owned(),
            target: Some("clean-target".to_owned()),
            cmd: Some("cmd [REDACTED:CUSTOM]".to_owned()),
            exit_code: Some(1),
            summary: "clean summary".to_owned(),
            err: Some("err [REDACTED:API_KEY]".to_owned()),
        }
    );

    let mut state_upd = EventDetail::StateUpdate {
        task: "task-INTERNAL_TOKEN".to_owned(),
        status: TaskStatus::InProgress,
        evidence: None,
        note: Some("note INTERNAL_TOKEN".to_owned()),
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
    };
    redactor.sanitize_payload(&mut state_upd);
    assert_eq!(
        state_upd,
        EventDetail::StateUpdate {
            task: "task-INTERNAL_TOKEN".to_owned(),
            status: TaskStatus::InProgress,
            evidence: None,
            note: Some("note [REDACTED:CUSTOM]".to_owned()),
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
        }
    );

    let mut audit = EventDetail::SecurityAudit {
        violation_type: SecurityViolation::AllowlistDenied,
        attempted_action: "sh -c INTERNAL_TOKEN".to_owned(),
        reason: "denied".to_owned(),
        suppressed_count: None,
    };
    redactor.sanitize_payload(&mut audit);
    assert_eq!(
        audit,
        EventDetail::SecurityAudit {
            violation_type: SecurityViolation::AllowlistDenied,
            attempted_action: "sh -c [REDACTED:CUSTOM]".to_owned(),
            reason: "denied".to_owned(),
            suppressed_count: None,
        }
    );
}

#[test]
fn o7_redos_linear_time_bound() {
    let redactor =
        RegexRedactor::new(&[r"(?:a+)+b".to_owned()]).expect("linear DFA compiles pathological RE");

    let payloads = [
        "a".repeat(MAX_EVENT_BYTES),
        format!("Bearer {}", "a".repeat(MAX_EVENT_BYTES - 16)),
        format!(
            "-----BEGIN PRIVATE KEY-----\n{}",
            "A".repeat(MAX_EVENT_BYTES - 64)
        ),
    ];

    let start = Instant::now();
    for payload in payloads {
        let _ = redactor.sanitize_text(Zeroizing::new(payload));
    }
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_secs(1),
        "linear-time redaction took unexpectedly long: {elapsed:?}"
    );
}

#[test]
fn rt_high1_zero_width_and_recursive_custom_patterns_rejected() {
    for dangerous in ["a*", "\\b", "^", "$", "(?:)", "REDACTED", "CUSTOM"] {
        assert!(
            matches!(
                RegexRedactor::new(&[dangerous.to_owned()]),
                Err(ArlogError::InvalidInput {
                    field: "custom_redact_patterns",
                    ..
                })
            ),
            "pattern `{dangerous}` must be rejected to prevent amplification DoS"
        );
    }
}

#[test]
fn rt_high2_truncated_pem_private_key_redacted() {
    let redactor = RegexRedactor::default_rules();

    let truncated_eof = concat!(
        "prefix\n",
        "-----BEGIN OPENSSH PRIVATE KEY-----\n",
        "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQ\n",
        "AAAAE2V"
    );
    let out_eof = redactor.sanitize_text(Zeroizing::new(truncated_eof.to_owned()));
    assert_eq!(out_eof, "prefix\n[REDACTED:PRIVATE_KEY]");

    let truncated_mid_log = concat!(
        "prefix\n",
        "-----BEGIN PRIVATE KEY-----\n",
        "MIIEowIBAAKCAQEAt\n",
        "error: exit code 1"
    );
    let out_mid = redactor.sanitize_text(Zeroizing::new(truncated_mid_log.to_owned()));
    assert_eq!(
        out_mid,
        "prefix\n[REDACTED:PRIVATE_KEY]\nerror: exit code 1"
    );
}

#[test]
fn rt_high3_password_only_connection_strings_redacted() {
    let redactor = RegexRedactor::default_rules();

    let redis = "dial redis://:s3cr3tPass@127.0.0.1:6379/0 failed";
    let out_redis = redactor.sanitize_text(Zeroizing::new(redis.to_owned()));
    assert_eq!(
        out_redis,
        "dial redis://[REDACTED:CREDENTIAL]@127.0.0.1:6379/0 failed"
    );

    let amqp = "connect amqp://:topSecret@broker.local:5672";
    let out_amqp = redactor.sanitize_text(Zeroizing::new(amqp.to_owned()));
    assert_eq!(
        out_amqp,
        "connect amqp://[REDACTED:CREDENTIAL]@broker.local:5672"
    );

    // Non-credential URIs must remain untouched.
    let benign = "docs https://example.com/path and mailto:user@example.com";
    let out_benign = redactor.sanitize_text(Zeroizing::new(benign.to_owned()));
    assert_eq!(out_benign, benign);
}
