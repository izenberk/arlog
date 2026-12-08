use std::sync::Arc;

use arlog::adapters::outbound::projector::{MAX_HANDOFF_BYTES, TRUNCATION_SUFFIX};
use arlog::adapters::outbound::{
    Blake3Hasher, FileStore, OsProofVerifier, RegexRedactor, SystemClock, TextProjector,
};
use arlog::core::domain::{
    A2HIntent, AuthorityTier, CompletionEvidence, Event, EventDetail, PendingHumanGate, ProofStage,
    RecordedDecision, SCHEMA_VERSION_V1, SaeRateWindow, SecurityViolation, SessionState,
    TaskRecord, TaskStatus,
};
use arlog::core::ports::{CommandPort, Projector, QueryPort};
use arlog::core::services::{CommandService, QueryService};
use tempfile::TempDir;
use zeroize::Zeroizing;

fn make_event(seq: u64, branch: &str, actor: &str, detail: EventDetail) -> Event {
    Event {
        schema_version: SCHEMA_VERSION_V1,
        id: format!("01ARZ3NDEKTSV4RRFFQ69G{:04}", seq % 10_000),
        seq,
        ts: "2026-12-02T15:00:00Z".to_owned(),
        session: "2026-12-02-001".to_owned(),
        branch: branch.to_owned(),
        actor: actor.to_owned(),
        model_id: None,
        role: None,
        prev_hash: if seq <= 1 {
            "GENESIS".to_owned()
        } else {
            format!("{:064x}", seq - 1)
        },
        hash: format!("{:064x}", seq),
        detail,
    }
}

fn task_record(status: TaskStatus) -> TaskRecord {
    TaskRecord {
        status,
        latest_proof_seq: None,
        latest_proof_stage: None,
        latest_proof_verified: false,
        latest_proof_git: None,
        latest_rationale_seq: None,
        latest_rationale_summary: None,
        modified_files: Vec::new(),
        spec_path: None,
        context_files: Vec::new(),
        depends_on: Vec::new(),
        claim: None,
        last_reclaim: None,
        attempts: 0,
        failed_proofs: 0,
        last_failed_proof_seq: None,
        last_updated_seq: 0,
        last_error: None,
        completion_evidence: None,
        task_class: arlog::core::domain::TaskClass::Feature,
        step_contract_enabled: false,
        phase: None,
        implemented_seq: None,
        implemented_proof_seq: None,
        implemented_actor: None,
        implemented_model: None,
        last_remediation_seq: None,
        implementer_actors: Vec::new(),
        implementer_actors_overflow: false,
        implementer_models: Vec::new(),
        implementer_models_overflow: false,
        audit_round_in_window: 0,
        total_audit_rounds: 0,
        latest_audit_verdict: None,
        circuit_breaker_gate_id: None,
        lineage: Vec::new(),
        lineage_omitted: 0,
    }
}

/// O1: Empty state & deterministic rendering across all three views.
#[test]
fn o1_empty_state_and_determinism() {
    let projector = TextProjector::new();
    let state = SessionState::new_root("2026-12-02-001", "main");

    let md1 = projector.to_markdown_session(&state, &[]);
    let md2 = projector.to_markdown_session(&state, &[]);
    assert_eq!(md1, md2);
    assert!(md1.contains("# arlog Session Log"));
    assert!(md1.contains("- **Goal:** (none)"));
    assert!(md1.contains("_No events recorded._"));

    let ho1 = projector.to_compact_handoff(&state, &[]);
    let ho2 = projector.to_compact_handoff(&state, &[]);
    assert_eq!(ho1, ho2);
    assert!(ho1.len() <= MAX_HANDOFF_BYTES);
    assert!(ho1.contains("goal: null"));
    assert!(ho1.contains("pending_gates: []"));
    assert!(ho1.contains("security_alerts: []"));
    assert!(ho1.contains("tasks: []"));
    assert!(ho1.contains("decisions: []"));
    assert!(ho1.contains("delta_events: []"));

    let db1 = projector.to_dashboard(&state);
    let db2 = projector.to_dashboard(&state);
    assert_eq!(db1, db2);
    assert!(db1.contains("=== ARLOG HUMAN CONTROL DASHBOARD ==="));
    assert!(db1.contains("Goal    : (none)"));
    assert!(db1.contains("[Tasks]\n  (none)"));
    assert!(db1.contains("[Pending Human Gates]\n  (none)"));
    assert!(db1.contains("[Decisions]\n  (none)"));
    assert!(db1.contains("[Security Audit Alerts]\n  (none)"));
    assert!(db1.is_ascii());
}

/// O2: Dashboard verification badges ([PROVEN], [WAIVED], [UNVERIFIED]), revoked waiver downgrade,
/// stale red proof downgrade, pending gates, decisions, SAE alerts, and strict ASCII purity.
#[test]
fn o2_dashboard_badges_gates_alerts_and_ascii_purity() {
    let projector = TextProjector::new();
    let mut state = SessionState::new_root("2026-12-02-001", "fix-retry");
    state.parent_branch = Some("main".to_owned());
    state.fork_seq = Some(10);
    state.anchor_hash =
        "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789".to_owned();
    state.last_seq = 25;
    state.last_hash = "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef".to_owned();
    state.current_goal = Some("Stabilize worker retries".to_owned());

    // 1. OS-verified completed task -> [PROVEN]
    let mut proven = task_record(TaskStatus::Completed);
    proven.latest_proof_seq = Some(12);
    proven.latest_proof_stage = Some(ProofStage::Green);
    proven.latest_proof_verified = true;
    proven.attempts = 2;
    proven.completion_evidence = Some(CompletionEvidence::Proof { seq: 12 });
    state.tasks.insert("fix-redis".to_owned(), proven);

    // 2. Active human waiver completed task -> [WAIVED]
    state.decisions.insert(
        15,
        RecordedDecision {
            seq: 15,
            request_id: None,
            task: Some("doc-update".to_owned()),
            authority_tier: AuthorityTier::HumanCli,
            session_id: "2026-12-02-001".to_owned(),
            is_proof_waiver: true,
            superseded_by: None,
            summary: None,
            autonomous_grant_tasks: None,
            orchestration_mode: None,
        },
    );
    let mut waived = task_record(TaskStatus::Completed);
    waived.completion_evidence = Some(CompletionEvidence::HumanWaiver { decision_seq: 15 });
    state.tasks.insert("doc-update".to_owned(), waived);

    // 3. Revoked waiver completed task -> [UNVERIFIED]
    state.decisions.insert(
        16,
        RecordedDecision {
            seq: 16,
            request_id: None,
            task: Some("revoked-task".to_owned()),
            authority_tier: AuthorityTier::HumanCli,
            session_id: "2026-12-02-001".to_owned(),
            is_proof_waiver: true,
            superseded_by: Some(17),
            summary: None,
            autonomous_grant_tasks: None,
            orchestration_mode: None,
        },
    );
    state.decisions.insert(
        17,
        RecordedDecision {
            seq: 17,
            request_id: None,
            task: Some("revoked-task".to_owned()),
            authority_tier: AuthorityTier::HumanCli,
            session_id: "2026-12-02-001".to_owned(),
            is_proof_waiver: false,
            superseded_by: None,
            summary: None,
            autonomous_grant_tasks: None,
            orchestration_mode: None,
        },
    );
    let mut revoked = task_record(TaskStatus::Completed);
    revoked.completion_evidence = Some(CompletionEvidence::HumanWaiver { decision_seq: 16 });
    state.tasks.insert("revoked-task".to_owned(), revoked);

    // 4. Stale completed task invalidated by newer RED proof -> [UNVERIFIED]
    let mut stale = task_record(TaskStatus::Completed);
    stale.latest_proof_seq = Some(20);
    stale.latest_proof_stage = Some(ProofStage::Red);
    stale.latest_proof_verified = false;
    stale.completion_evidence = Some(CompletionEvidence::Proof { seq: 18 });
    stale.last_error = Some("proof `cargo test` failed (exit 101)".to_owned());
    state.tasks.insert("stale-task".to_owned(), stale);

    // 5. Blocked task with pending human gate
    let blocked = task_record(TaskStatus::Blocked);
    state.tasks.insert("deploy-prod".to_owned(), blocked);
    state.pending_gates.insert(
        "REQ-01".to_owned(),
        PendingHumanGate {
            request_id: "REQ-01".to_owned(),
            task: "deploy-prod".to_owned(),
            intent: A2HIntent::Authorize,
            question: "Approve production migration?".to_owned(),
            options: vec!["approve".to_owned(), "reject".to_owned()],
            blocking: true,
            requested_seq: 22,
        },
    );

    // 6. Security Audit Alerts
    state.sae_windows.insert(
        SecurityViolation::AllowlistDenied,
        SaeRateWindow {
            window_start_secs: 1_700_000_000,
            count: 3,
            suppressed_count: 2,
        },
    );

    let dashboard = projector.to_dashboard(&state);
    assert!(dashboard.is_ascii());
    assert!(!dashboard.contains('\x1b'));
    assert!(dashboard.contains("Forked  : main@#10 (anchor: abcdef012345)"));
    assert!(dashboard.contains("- fix-redis [COMPLETED] [PROVEN]"));
    assert!(dashboard.contains("- doc-update [COMPLETED] [WAIVED]"));
    assert!(dashboard.contains("- revoked-task [COMPLETED] [UNVERIFIED]"));
    assert!(dashboard.contains("- stale-task [COMPLETED] [UNVERIFIED]"));
    assert!(dashboard.contains("- deploy-prod [BLOCKED] [UNVERIFIED]"));
    assert!(dashboard.contains("- [REQ-01] deploy-prod | AUTHORIZE | BLOCKING | seq #22"));
    assert!(dashboard.contains("Active: 2 | Superseded: 1 | Waivers: 1"));
    assert!(dashboard.contains("- ALLOWLIST_DENIED: 3 recorded (2 suppressed)"));

    // Blocking task appears before completed tasks.
    let blocked_pos = dashboard.find("deploy-prod [BLOCKED]").unwrap();
    let proven_pos = dashboard.find("fix-redis [COMPLETED]").unwrap();
    assert!(blocked_pos < proven_pos);
}

/// O3: Halted branch prominence across all 3 views, even under extreme saturation.
#[test]
fn o3_halted_branch_banner_survives_saturation() {
    let projector = TextProjector::new();
    let mut state = SessionState::new_root("2026-12-02-001", "main");
    state.halted = true;
    state.halt_reason = Some("mid-log hash mismatch at seq 42\x1b[31m\nfake: ok".to_owned());

    for i in 0..500 {
        state
            .tasks
            .insert(format!("task-{i:04}"), task_record(TaskStatus::Completed));
    }

    let events: Vec<Event> = (1..=100)
        .map(|seq| {
            make_event(
                seq,
                "main",
                "arlog-verifier",
                EventDetail::Proof {
                    task: format!("task-{seq:04}"),
                    cmd: "cargo test --all".to_owned(),
                    exit_code: 0,
                    stage: ProofStage::Green,
                    output_snippet: "X".repeat(16_384),
                    verified_by_os: true,
                    duration_ms: None,
                    output_bytes: None,
                    output_blake3: None,
                    git_state: None,
                },
            )
        })
        .collect();

    let dash = projector.to_dashboard(&state);
    assert!(dash.contains("Status  : [HALTED] mid-log hash mismatch at seq 42 fake: ok"));
    assert!(!dash.contains('\x1b'));

    let md = projector.to_markdown_session(&state, &events[..1]);
    assert!(md.contains("> **BRANCH HALTED:** mid-log hash mismatch at seq 42 fake: ok"));

    let handoff = projector.to_compact_handoff(&state, &events);
    assert!(handoff.len() <= MAX_HANDOFF_BYTES);
    assert!(handoff.contains("halted: true\n"));
    assert!(handoff.contains("halt_reason: \"mid-log hash mismatch at seq 42 fake: ok\"\n"));
}

/// O4: Anti-spoofing sanitization across all three views.
#[test]
fn o4_anti_spoofing_sanitization_all_views() {
    let projector = TextProjector::new();
    let mut state = SessionState::new_root("2026-12-02-001", "main");
    state.current_goal = Some(
        "\x1b[32m[PROVEN]\x1b[0m \x1b]8;;https://evil.example\x07click\x1b]8;;\x07\rFAKE [PROVEN]\u{202E}\0\nstatus: COMPLETED\n"
            .to_owned(),
    );

    let mut task = task_record(TaskStatus::Failed);
    task.last_error =
        Some("\x1b[31merr\x1b[0m\r\n- fake-task [COMPLETED] [PROVEN]\u{2066}\0".to_owned());
    state.tasks.insert("real-task".to_owned(), task);

    state.pending_gates.insert(
        "REQ-99".to_owned(),
        PendingHumanGate {
            request_id: "REQ-99".to_owned(),
            task: "real-task".to_owned(),
            intent: A2HIntent::Escalate,
            question: "Allow?\n  - request_id: \"SPOOF\"\r\x1b[2J".to_owned(),
            options: vec!["yes\nno".to_owned()],
            blocking: true,
            requested_seq: 5,
        },
    );

    let event = make_event(
        6,
        "main",
        "arlog-verifier",
        EventDetail::Proof {
            task: "real-task".to_owned(),
            cmd: "cargo test\nstatus: COMPLETED".to_owned(),
            exit_code: 1,
            stage: ProofStage::Red,
            output_snippet: "\x1b[32mPASS\x1b[0m\rFAKE\u{202E}\0\nreal failure".to_owned(),
            verified_by_os: true,
            duration_ms: None,
            output_bytes: None,
            output_blake3: None,
            git_state: None,
        },
    );

    let dash = projector.to_dashboard(&state);
    let handoff = projector.to_compact_handoff(&state, std::slice::from_ref(&event));
    let md = projector.to_markdown_session(&state, std::slice::from_ref(&event));

    for (label, view) in [
        ("dashboard", &dash),
        ("handoff", &handoff),
        ("markdown", &md),
    ] {
        assert!(!view.contains('\x1b'), "{label} leaked ESC");
        assert!(!view.contains('\r'), "{label} leaked CR");
        assert!(!view.contains('\0'), "{label} leaked NUL");
        assert!(!view.contains('\u{202E}'), "{label} leaked BiDi RLO");
        assert!(!view.contains('\u{2066}'), "{label} leaked BiDi LRI");
        // Ensure no forged top-level YAML/dashboard line was injected
        assert!(
            !view
                .lines()
                .any(|l| l.trim_start().starts_with("status: COMPLETED")),
            "{label} allowed forged status line"
        );
        assert!(
            !view
                .lines()
                .any(|l| l.trim_start().starts_with("- fake-task [COMPLETED]")),
            "{label} allowed forged dashboard task line"
        );
    }
}

/// O5: Dynamic Markdown fencing + full rendering of all 9 EventDetail variants.
#[test]
fn o5_dynamic_markdown_fencing_and_all_nine_variants() {
    let projector = TextProjector::new();
    let state = SessionState::new_root("2026-12-02-001", "main");

    let events = vec![
        make_event(
            1,
            "main",
            "dev",
            EventDetail::Intent {
                goal: "Ship projector".to_owned(),
                cleared: false,
            },
        ),
        make_event(
            2,
            "main",
            "agent-coder",
            EventDetail::Rationale {
                task: None,
                decision: "Use pure std sanitizer".to_owned(),
                reason: "O(n) linear scan without regex allocations".to_owned(),
            },
        ),
        make_event(
            3,
            "main",
            "agent-coder",
            EventDetail::ToolCall {
                tool: "rg".to_owned(),
                target: Some("src/".to_owned()),
                cmd: Some("rg `Projector` src/".to_owned()),
                exit_code: Some(0),
                summary: "Located trait".to_owned(),
                err: None,
            },
        ),
        make_event(
            4,
            "main",
            "agent-coder",
            EventDetail::FileDiff {
                task: None,
                path: "src/adapters/outbound/projector/mod.rs".to_owned(),
                paths: Vec::new(),
                added: 120,
                removed: 0,
                summary: "Implemented TextProjector".to_owned(),
            },
        ),
        make_event(
            5,
            "main",
            "arlog-verifier",
            EventDetail::Proof {
                task: "projector".to_owned(),
                cmd: "cargo test `projector`".to_owned(),
                exit_code: 0,
                stage: ProofStage::Green,
                output_snippet: "header\n```rust\nfn x() {}\n```\n`````\nfooter".to_owned(),
                verified_by_os: true,
                duration_ms: None,
                output_bytes: None,
                output_blake3: None,
                git_state: None,
            },
        ),
        make_event(
            6,
            "main",
            "agent-coder",
            EventDetail::StateUpdate {
                task: "projector".to_owned(),
                status: TaskStatus::Completed,
                evidence: Some(CompletionEvidence::Proof { seq: 5 }),
                note: Some("All unit tests green".to_owned()),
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
        make_event(
            7,
            "main",
            "agent-coder",
            EventDetail::HumanRequest {
                request_id: "REQ-07".to_owned(),
                task: "release".to_owned(),
                intent: A2HIntent::Authorize,
                question: "Tag v1.0?".to_owned(),
                options: vec!["yes".to_owned(), "no".to_owned()],
                blocking: true,
            },
        ),
        make_event(
            8,
            "main",
            "dev",
            EventDetail::HumanDecision {
                request_id: Some("REQ-07".to_owned()),
                task: Some("release".to_owned()),
                decision: "yes".to_owned(),
                rationale: "Gates green".to_owned(),
                authority_tier: AuthorityTier::HumanCli,
                session_id: "2026-12-02-001".to_owned(),
                supersedes_seq: None,
                is_proof_waiver: false,
                autonomous_grant_tasks: None,
                orchestration_mode: None,
            },
        ),
        make_event(
            9,
            "main",
            "arlog-core",
            EventDetail::SecurityAudit {
                violation_type: SecurityViolation::AllowlistDenied,
                attempted_action: "rm -rf /".to_owned(),
                reason: "not in allowlist".to_owned(),
                suppressed_count: Some(4),
            },
        ),
    ];

    let md = projector.to_markdown_session(&state, &events);
    assert!(md.contains("### #1 - INTENT"));
    assert!(md.contains("### #2 - RATIONALE"));
    assert!(md.contains("### #3 - TOOL_CALL"));
    assert!(md.contains("### #4 - FILE_DIFF"));
    assert!(md.contains("### #5 - PROOF"));
    assert!(md.contains("### #6 - STATE_UPDATE"));
    assert!(md.contains("### #7 - HUMAN_REQUEST"));
    assert!(md.contains("### #8 - HUMAN_DECISION"));
    assert!(md.contains("### #9 - SECURITY_AUDIT"));

    // Payload had 5 consecutive backticks -> fence must be at least 6 backticks.
    assert!(md.contains("``````text\nheader\n```rust\nfn x() {}\n```\n`````\nfooter\n``````"));
    // Inline code with embedded backticks uses double backticks.
    assert!(
        md.contains("``cargo test `projector` ``")
            || md.contains("``cargo test `projector```")
            || md.contains("`` cargo test `projector` ``")
    );
}

/// O6: Compact handoff strict 16 KB ceiling, priority shedding, proof snippet omission,
/// superseded decision omission, newest-delta survival in caller order, and UTF-8 truncation.
#[test]
fn o6_compact_handoff_hard_budget_priority_and_utf8_truncation() {
    let projector = TextProjector::new();
    let mut state = SessionState::new_root("2026-12-02-001", "main");
    // Multi-byte Thai goal > 256 bytes
    state.current_goal = Some("ก".repeat(120));

    // Mix of Blocked, Failed, InProgress, and 400 Completed tasks
    state.tasks.insert(
        "z-blocked-urgent".to_owned(),
        task_record(TaskStatus::Blocked),
    );
    state.tasks.insert(
        "y-failed-urgent".to_owned(),
        task_record(TaskStatus::Failed),
    );
    state.tasks.insert(
        "x-in-progress".to_owned(),
        task_record(TaskStatus::InProgress),
    );
    for i in 0..400 {
        let mut rec = task_record(TaskStatus::Completed);
        rec.latest_proof_seq = Some(i as u64 + 1);
        rec.latest_proof_stage = Some(ProofStage::Green);
        rec.latest_proof_verified = true;
        rec.completion_evidence = Some(CompletionEvidence::Proof { seq: i as u64 + 1 });
        state.tasks.insert(format!("completed-{i:04}"), rec);
    }

    // 50 superseded + 20 active decisions
    for seq in 1..=50u64 {
        state.decisions.insert(
            seq,
            RecordedDecision {
                seq,
                request_id: None,
                task: Some(format!("old-{seq}")),
                authority_tier: AuthorityTier::AgentRecorded,
                session_id: "2026-12-02-001".to_owned(),
                is_proof_waiver: false,
                superseded_by: Some(seq + 100),
                summary: None,
                autonomous_grant_tasks: None,
                orchestration_mode: None,
            },
        );
    }
    for seq in 101..=120u64 {
        state.decisions.insert(
            seq,
            RecordedDecision {
                seq,
                request_id: None,
                task: Some(format!("active-{seq}")),
                authority_tier: AuthorityTier::HumanCli,
                session_id: "2026-12-02-001".to_owned(),
                is_proof_waiver: false,
                superseded_by: None,
                summary: None,
                autonomous_grant_tasks: None,
                orchestration_mode: None,
            },
        );
    }

    // 100 delta events each with 16 KB proof output snippet
    let secret_marker = "RAW_PROOF_SNIPPET_MUST_NOT_APPEAR_IN_HANDOFF";
    let mut big_snippet = secret_marker.to_owned();
    big_snippet.push_str(&"Z".repeat(16_300));
    let delta: Vec<Event> = (1..=100u64)
        .map(|seq| {
            make_event(
                seq,
                "main",
                "arlog-verifier",
                EventDetail::Proof {
                    task: format!("task-{seq:03}"),
                    cmd: "cargo test".to_owned(),
                    exit_code: 0,
                    stage: ProofStage::Green,
                    output_snippet: big_snippet.clone(),
                    verified_by_os: true,
                    duration_ms: None,
                    output_bytes: None,
                    output_blake3: None,
                    git_state: None,
                },
            )
        })
        .collect();

    let handoff = projector.to_compact_handoff(&state, &delta);
    assert!(
        handoff.len() <= MAX_HANDOFF_BYTES,
        "handoff len {} exceeded {}",
        handoff.len(),
        MAX_HANDOFF_BYTES
    );
    // Raw proof snippet omitted completely
    assert!(!handoff.contains(secret_marker));
    // UTF-8 multi-byte goal truncated cleanly with suffix
    assert!(handoff.contains(TRUNCATION_SUFFIX));
    // Urgent tasks come first before newest completed tasks (windowed to K=5)
    let blocked_pos = handoff.find("z-blocked-urgent").unwrap();
    let failed_pos = handoff.find("y-failed-urgent").unwrap();
    let in_prog_pos = handoff.find("x-in-progress").unwrap();
    let completed_pos = handoff.find("completed-0399").unwrap();
    assert!(blocked_pos < failed_pos);
    assert!(failed_pos < in_prog_pos);
    assert!(in_prog_pos < completed_pos);
    assert!(!handoff.contains("completed-0000"));
    // Archived completed & superseded decision counters emitted
    assert!(handoff.contains("completed_tasks_archived: 395\n"));
    assert!(handoff.contains("decisions_superseded_omitted: 50\n"));

    // Separate check when tasks fit but delta events overflow: newest delta survive in caller order.
    let mut small_state = SessionState::new_root("2026-12-02-001", "main");
    small_state.current_goal = Some("Delta shedding test".to_owned());
    let delta_200: Vec<Event> = (1..=200u64)
        .map(|seq| {
            make_event(
                seq,
                "main",
                "agent-coder",
                EventDetail::Rationale {
                    task: None,
                    decision: format!("decision-{seq:03}"),
                    reason: "R".repeat(200),
                },
            )
        })
        .collect();
    let ho_delta = projector.to_compact_handoff(&small_state, &delta_200);
    assert!(ho_delta.len() <= MAX_HANDOFF_BYTES);
    assert!(ho_delta.contains("delta_events_omitted: "));
    assert!(ho_delta.contains("decision-200"));
    assert!(!ho_delta.contains("decision-001"));
    // Kept events remain in ascending caller order
    let pos_199 = ho_delta.find("decision-199").unwrap();
    let pos_200 = ho_delta.find("decision-200").unwrap();
    assert!(pos_199 < pos_200);
}

/// O7: Unsorted & cross-branch events + end-to-end QueryService::get_handoff wiring.
#[test]
fn o7_unsorted_cross_branch_and_query_service_integration() {
    let projector = TextProjector::new();
    let state = SessionState::new_root("2026-12-02-001", "main");

    let e_late = make_event(
        10,
        "feature-x",
        "agent-coder",
        EventDetail::Intent {
            goal: "Later seq from other branch".to_owned(),
            cleared: false,
        },
    );
    let e_early = make_event(
        2,
        "main",
        "dev",
        EventDetail::Intent {
            goal: "Earlier seq on main".to_owned(),
            cleared: false,
        },
    );

    let md = projector.to_markdown_session(&state, &[e_late.clone(), e_early.clone()]);
    let p_late = md.find("### #10 - INTENT").unwrap();
    let p_early = md.find("### #2 - INTENT").unwrap();
    assert!(p_late < p_early, "caller order must be preserved");
    assert!(md.contains(
        "**Branch Mismatch:** event branch `feature-x` differs from state branch `main`"
    ));

    let ho = projector.to_compact_handoff(&state, &[e_late, e_early]);
    let ho_late = ho.find("seq: 10").unwrap();
    let ho_early = ho.find("seq: 2").unwrap();
    assert!(ho_late < ho_early, "caller order must be preserved");
    assert!(ho.contains("branch_mismatch: \"feature-x\""));

    // End-to-end wiring with FileStore + CommandService + QueryService + TextProjector
    let dir = TempDir::new().unwrap();
    let clock = Arc::new(SystemClock::new());
    let redactor = Arc::new(RegexRedactor::default_rules());
    let hasher = Arc::new(Blake3Hasher);
    let store = Arc::new(FileStore::new(
        dir.path(),
        Arc::clone(&hasher),
        Arc::clone(&clock),
    ));
    let verifier =
        Arc::new(OsProofVerifier::new(dir.path(), Vec::new(), Arc::clone(&redactor)).unwrap());

    let cmd = CommandService::new(
        Arc::clone(&store),
        clock,
        redactor,
        Arc::clone(&hasher),
        verifier,
    );
    let query = QueryService::new(Arc::clone(&store), hasher, TextProjector::new());

    cmd.init_workspace().unwrap();
    cmd.set_goal("main", Zeroizing::new("Verify projector wiring".to_owned()))
        .unwrap();

    let handoff = query.get_handoff("main", 10).unwrap();
    assert!(handoff.len() <= MAX_HANDOFF_BYTES);
    assert!(handoff.contains("goal: \"Verify projector wiring\""));
    assert!(handoff.contains("type: \"intent\""));

    let loaded_state = query.get_state("main").unwrap();
    let dashboard = projector.to_dashboard(&loaded_state);
    assert!(dashboard.contains("Goal    : Verify projector wiring"));
}

/// RT-HIGH-1: Lazy handoff formatting under extreme state size (5,000 tasks + 500 gates + 500 decisions)
/// enforces <= 16 KB strictly and preserves exact kept + omitted == total accounting per section.
#[test]
fn rt_high1_lazy_handoff_extreme_state_and_exact_omission_math() {
    let projector = TextProjector::new();
    let mut state = SessionState::new_root("2026-12-02-001", "main");
    state.current_goal = Some("Extreme saturation audit".to_owned());

    for i in 0..500u64 {
        state.pending_gates.insert(
            format!("REQ-{i:04}"),
            PendingHumanGate {
                request_id: format!("REQ-{i:04}"),
                task: format!("gate-task-{i:04}"),
                intent: A2HIntent::Authorize,
                question: "Approve?".to_owned(),
                options: vec!["yes".to_owned()],
                blocking: true,
                requested_seq: i + 1,
            },
        );
    }
    for i in 0..5_000usize {
        state
            .tasks
            .insert(format!("task-{i:05}"), task_record(TaskStatus::Completed));
    }
    for seq in 1..=500u64 {
        state.decisions.insert(
            seq,
            RecordedDecision {
                seq,
                request_id: None,
                task: Some(format!("dec-task-{seq:04}")),
                authority_tier: AuthorityTier::HumanCli,
                session_id: "2026-12-02-001".to_owned(),
                is_proof_waiver: false,
                superseded_by: None,
                summary: None,
                autonomous_grant_tasks: None,
                orchestration_mode: None,
            },
        );
    }
    let delta: Vec<Event> = (1..=100u64)
        .map(|seq| {
            make_event(
                seq,
                "main",
                "agent-coder",
                EventDetail::Rationale {
                    task: None,
                    decision: format!("d-{seq}"),
                    reason: "reason".to_owned(),
                },
            )
        })
        .collect();

    let handoff = projector.to_compact_handoff(&state, &delta);
    assert!(handoff.len() <= MAX_HANDOFF_BYTES);

    // Count emitted list items per section and verify exact kept + omitted == total
    let count_section = |section: &str, omitted_key: &str| -> (usize, usize) {
        let mut in_section = false;
        let mut kept = 0usize;
        let mut omitted = 0usize;
        for line in handoff.lines() {
            if line == format!("{section}:") {
                in_section = true;
                continue;
            }
            if line == format!("{section}: []") {
                in_section = false;
                continue;
            }
            if let Some(val) = line.strip_prefix(&format!("{omitted_key}: ")) {
                omitted = val.parse::<usize>().expect("valid omitted integer");
                in_section = false;
                continue;
            }
            if !line.starts_with(' ') {
                in_section = false;
                continue;
            }
            if in_section && line.starts_with("  - ") {
                kept += 1;
            }
        }
        (kept, omitted)
    };

    let (gates_kept, gates_omitted) = count_section("pending_gates", "pending_gates_omitted");
    assert_eq!(gates_kept + gates_omitted, 500);
    assert!(gates_kept > 0);
    assert!(gates_omitted > 0);

    let (tasks_kept, tasks_omitted) = count_section("tasks", "tasks_omitted");
    let tasks_archived = handoff
        .lines()
        .find_map(|line| line.strip_prefix("completed_tasks_archived: "))
        .map(|val| val.parse::<usize>().expect("valid archived integer"))
        .unwrap_or(0);
    assert_eq!(tasks_kept + tasks_omitted + tasks_archived, 5_000);
    assert_eq!(tasks_archived, 4_995);

    let (dec_kept, dec_omitted) = count_section("decisions", "decisions_omitted");
    assert_eq!(dec_kept + dec_omitted, 500);

    let (ev_kept, ev_omitted) = count_section("delta_events", "delta_events_omitted");
    assert_eq!(ev_kept + ev_omitted, 100);
}

/// RT-HIGH-2: 8-bit C1 string controls (OSC/DCS/SOS/PM/APC) and 8-bit ST (U+009C)
/// must neither blind/swallow subsequent legitimate text nor leak sequence payloads.
#[test]
fn rt_high2_c1_string_controls_and_8bit_st_do_not_blind_or_leak() {
    let projector = TextProjector::new();
    let mut state = SessionState::new_root("2026-12-02-001", "main");
    state.current_goal = Some(
        "\x1b]0;title\u{009C}VISIBLE_GOAL \u{009D}8;;https://evil.example\x07CLICK\u{009D}8;;\x07 \u{0090}dcs_payload\u{009C}AFTER_DCS"
            .to_owned(),
    );

    let event = make_event(
        1,
        "main",
        "arlog-verifier",
        EventDetail::Proof {
            task: "c1-check".to_owned(),
            cmd: "cargo test".to_owned(),
            exit_code: 1,
            stage: ProofStage::Red,
            output_snippet: "\x1b]0;blind\u{009C}VISIBLE_ERROR\n\u{009F}apc_secret\u{009C}LINE2"
                .to_owned(),
            verified_by_os: true,
            duration_ms: None,
            output_bytes: None,
            output_blake3: None,
            git_state: None,
        },
    );

    let dash = projector.to_dashboard(&state);
    let handoff = projector.to_compact_handoff(&state, std::slice::from_ref(&event));
    let md = projector.to_markdown_session(&state, std::slice::from_ref(&event));

    for (label, view) in [
        ("dashboard", &dash),
        ("handoff", &handoff),
        ("markdown", &md),
    ] {
        assert!(
            view.contains("VISIBLE_GOAL"),
            "{label} blinded VISIBLE_GOAL"
        );
        assert!(
            view.contains("CLICK"),
            "{label} lost visible hyperlink label"
        );
        assert!(view.contains("AFTER_DCS"), "{label} blinded AFTER_DCS");
        assert!(
            !view.contains("evil.example"),
            "{label} leaked 8-bit OSC payload"
        );
        assert!(
            !view.contains("dcs_payload"),
            "{label} leaked 8-bit DCS payload"
        );
        assert!(!view.contains('\u{009C}'), "{label} leaked 8-bit ST");
        assert!(!view.contains('\u{009D}'), "{label} leaked 8-bit OSC");
    }

    assert!(md.contains("VISIBLE_ERROR\nLINE2"));
    assert!(!md.contains("apc_secret"));
}

/// RT-MED-1: Fail-closed verification badge on tampered state (unverified/failed proof
/// paired with Completed + Proof evidence, or Tier-1 AgentRecorded waiver).
#[test]
fn rt_med1_tampered_unverified_proof_and_tier1_waiver_render_unverified() {
    let projector = TextProjector::new();
    let mut state = SessionState::new_root("2026-12-02-001", "main");

    // Tampered 1: Completed with Proof { seq: 10 }, but latest_proof_seq == Some(10) is unverified/RED
    let mut tampered_red = task_record(TaskStatus::Completed);
    tampered_red.latest_proof_seq = Some(10);
    tampered_red.latest_proof_stage = Some(ProofStage::Red);
    tampered_red.latest_proof_verified = false;
    tampered_red.completion_evidence = Some(CompletionEvidence::Proof { seq: 10 });
    state.tasks.insert("tampered-red".to_owned(), tampered_red);

    // Tampered 2: Completed with Proof { seq: 11 }, but latest_proof_seq is None
    let mut tampered_none = task_record(TaskStatus::Completed);
    tampered_none.completion_evidence = Some(CompletionEvidence::Proof { seq: 11 });
    state
        .tasks
        .insert("tampered-none".to_owned(), tampered_none);

    // Tampered 3: Completed with HumanWaiver pointing to Tier-1 AgentRecorded decision
    state.decisions.insert(
        20,
        RecordedDecision {
            seq: 20,
            request_id: None,
            task: Some("tampered-tier1-waiver".to_owned()),
            authority_tier: AuthorityTier::AgentRecorded,
            session_id: "2026-12-02-001".to_owned(),
            is_proof_waiver: true,
            superseded_by: None,
            summary: None,
            autonomous_grant_tasks: None,
            orchestration_mode: None,
        },
    );
    let mut tampered_waiver = task_record(TaskStatus::Completed);
    tampered_waiver.completion_evidence =
        Some(CompletionEvidence::HumanWaiver { decision_seq: 20 });
    state
        .tasks
        .insert("tampered-tier1-waiver".to_owned(), tampered_waiver);

    let dash = projector.to_dashboard(&state);
    assert!(dash.contains("- tampered-red [COMPLETED] [UNVERIFIED]"));
    assert!(dash.contains("- tampered-none [COMPLETED] [UNVERIFIED]"));
    assert!(dash.contains("- tampered-tier1-waiver [COMPLETED] [UNVERIFIED]"));
    assert!(!dash.contains("[PROVEN]"));
    assert!(!dash.contains("[WAIVED]"));

    let handoff = projector.to_compact_handoff(&state, &[]);
    assert!(!handoff.contains("verification: \"PROVEN\""));
    assert!(!handoff.contains("verification: \"WAIVED\""));

    let md = projector.to_markdown_session(&state, &[]);
    assert!(!md.contains("`[PROVEN]`"));
    assert!(!md.contains("`[WAIVED]`"));
}

/// RT-MED-2: Markdown State Summary includes ### Decisions counts (and _None._ when empty).
#[test]
fn rt_med2_markdown_state_summary_includes_decision_counts() {
    let projector = TextProjector::new();
    let empty_state = SessionState::new_root("2026-12-02-001", "main");
    let empty_md = projector.to_markdown_session(&empty_state, &[]);
    assert!(empty_md.contains("### Decisions\n_None._"));

    let mut state = SessionState::new_root("2026-12-02-001", "main");
    state.decisions.insert(
        1,
        RecordedDecision {
            seq: 1,
            request_id: None,
            task: Some("t1".to_owned()),
            authority_tier: AuthorityTier::HumanCli,
            session_id: "2026-12-02-001".to_owned(),
            is_proof_waiver: true,
            superseded_by: None,
            summary: None,
            autonomous_grant_tasks: None,
            orchestration_mode: None,
        },
    );
    state.decisions.insert(
        2,
        RecordedDecision {
            seq: 2,
            request_id: None,
            task: Some("t2".to_owned()),
            authority_tier: AuthorityTier::AgentRecorded,
            session_id: "2026-12-02-001".to_owned(),
            is_proof_waiver: false,
            superseded_by: Some(3),
            summary: None,
            autonomous_grant_tasks: None,
            orchestration_mode: None,
        },
    );
    state.decisions.insert(
        3,
        RecordedDecision {
            seq: 3,
            request_id: None,
            task: Some("t2".to_owned()),
            authority_tier: AuthorityTier::HumanCli,
            session_id: "2026-12-02-001".to_owned(),
            is_proof_waiver: false,
            superseded_by: None,
            summary: None,
            autonomous_grant_tasks: None,
            orchestration_mode: None,
        },
    );

    let md = projector.to_markdown_session(&state, &[]);
    assert!(md.contains("### Decisions\n- Active: `2` | Superseded: `1` | Waivers: `1`"));
}

/// RT-MED-3: Every emitted line of to_compact_handoff across adversarial quotes, backslashes,
/// forks, halts, and saturation obeys strict YAML 1.2 scalar & structural invariants.
#[test]
fn rt_med3_handoff_structural_yaml_invariants() {
    let projector = TextProjector::new();
    let mut state = SessionState::new_root("2026-12-02-001", "main");
    state.parent_branch = Some("parent\"\\branch".to_owned());
    state.fork_seq = Some(4);
    state.anchor_hash = "deadbeef".repeat(8);
    state.halted = true;
    state.halt_reason = Some("bad \"quote\" \\ path: /tmp/x\x7f\u{0085}".to_owned());
    state.current_goal = Some("key: \"val\" &anchor *alias #comment".to_owned());

    let mut rec = task_record(TaskStatus::InProgress);
    rec.modified_files = (0..12).map(|i| format!("src/file\"{i}\\path.rs")).collect();
    state.tasks.insert("t\"1".to_owned(), rec);

    let ev = make_event(
        5,
        "other\"branch",
        "dev",
        EventDetail::ToolCall {
            tool: "rg".to_owned(),
            target: Some("a\"b\\c".to_owned()),
            cmd: Some("rg \"foo\"".to_owned()),
            exit_code: Some(0),
            summary: "ok: true".to_owned(),
            err: Some("err: \"boom\"".to_owned()),
        },
    );

    let handoff = projector.to_compact_handoff(&state, &[ev]);
    assert!(handoff.len() <= MAX_HANDOFF_BYTES);
    assert!(handoff.ends_with('\n'));

    for (line_no, line) in handoff.lines().enumerate() {
        assert!(!line.is_empty(), "unexpected blank line at {line_no}");
        assert!(
            !line.chars().any(char::is_control),
            "control char leaked on line {line_no}: {line:?}"
        );

        let trimmed = line.trim_start_matches(' ');
        let indent = line.len() - trimmed.len();
        assert!(
            matches!(indent, 0 | 2 | 4),
            "unexpected indentation {indent} on line {line_no}: {line:?}"
        );
        let body = trimmed.strip_prefix("- ").unwrap_or(trimmed);
        let (key, rest) = body
            .split_once(':')
            .unwrap_or_else(|| panic!("missing YAML colon on line {line_no}: {line:?}"));
        assert!(
            !key.is_empty() && key.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'),
            "invalid YAML key {key:?} on line {line_no}"
        );
        let val = rest.trim_start();
        if val.starts_with('"') {
            // Every double-quoted YAML 1.2 scalar emitted by yaml_quote must be valid JSON string syntax.
            let parsed: Result<String, _> = serde_json::from_str(val);
            assert!(
                parsed.is_ok(),
                "invalid quoted YAML scalar on line {line_no}: {val:?}"
            );
        } else if val.starts_with('[') && val != "[]" {
            let parsed: Result<Vec<String>, _> = serde_json::from_str(val);
            assert!(
                parsed.is_ok(),
                "invalid YAML string array on line {line_no}: {val:?}"
            );
        }
    }
}

/// Slice 11 O1: `parse_tz_offset_secs` accepts strict valid offsets and rejects invalid strings.
#[test]
fn o1_parse_tz_offset_valid_and_invalid_matrix() {
    use arlog::core::domain::parse_tz_offset_secs;

    assert_eq!(parse_tz_offset_secs("UTC").unwrap(), 0);
    assert_eq!(parse_tz_offset_secs("utc").unwrap(), 0);
    assert_eq!(parse_tz_offset_secs("Z").unwrap(), 0);
    assert_eq!(parse_tz_offset_secs("z").unwrap(), 0);
    assert_eq!(parse_tz_offset_secs("+00:00").unwrap(), 0);
    assert_eq!(parse_tz_offset_secs("-00:00").unwrap(), 0);
    assert_eq!(parse_tz_offset_secs("+07:00").unwrap(), 7 * 3_600);
    assert_eq!(parse_tz_offset_secs("+05:30").unwrap(), 5 * 3_600 + 1_800);
    assert_eq!(parse_tz_offset_secs("+05:45").unwrap(), 5 * 3_600 + 2_700);
    assert_eq!(parse_tz_offset_secs("+14:00").unwrap(), 14 * 3_600);
    assert_eq!(parse_tz_offset_secs("-12:00").unwrap(), -12 * 3_600);
    assert_eq!(
        parse_tz_offset_secs("-03:30").unwrap(),
        -(3 * 3_600 + 1_800)
    );

    for bad in [
        "",
        "07:00",
        "+7:00",
        "+0700",
        "+07:60",
        "+14:01",
        "-12:01",
        "+99:00",
        "Asia/Bangkok",
        "+07:00\n",
        "+07:0a",
    ] {
        assert!(
            parse_tz_offset_secs(bad).is_err(),
            "expected error for invalid tz `{bad}`"
        );
    }
}

/// Slice 11 O2: `TextProjector::with_tz_offset_secs` converts UTC timestamps across tail,
/// Markdown, and compact handoff (including year rollover) and sanitizes malformed timestamps safely.
#[test]
fn o2_projector_converts_tail_markdown_and_handoff_with_rollover() {
    let projector = TextProjector::with_tz_offset_secs(7 * 3_600);
    let state = SessionState::new_root("2026-12-31-001", "main");

    let mut ev = make_event(
        1,
        "main",
        "dev",
        EventDetail::Intent {
            goal: "New Year rollover".to_owned(),
            cleared: false,
        },
    );
    ev.ts = "2026-12-31T20:30:00Z".to_owned();

    let mut bad_ev = make_event(
        2,
        "main",
        "dev",
        EventDetail::Rationale {
            task: None,
            decision: "Fallback".to_owned(),
            reason: "Malformed ts".to_owned(),
        },
    );
    bad_ev.ts = "not-a-date\x1b[31m-ts".to_owned();

    let line = projector.format_event_line(&ev);
    assert!(line.contains("[2027-01-01T03:30:00+07:00]"), "line: {line}");

    let md = projector.to_markdown_session(&state, &[ev.clone(), bad_ev.clone()]);
    assert!(md.contains("(2027-01-01T03:30:00+07:00)"), "md: {md}");
    assert!(md.contains("not-a-date-ts"), "md fallback sanitized: {md}");
    assert!(!md.contains('\x1b'));

    let handoff = projector.to_compact_handoff(&state, &[ev, bad_ev]);
    assert!(
        handoff.contains("ts: \"2027-01-01T03:30:00+07:00\""),
        "handoff: {handoff}"
    );
    assert!(handoff.contains("not-a-date-ts"));
    assert!(!handoff.contains('\x1b'));
}

/// Slice 12 O2: Completed-task windowing orders completed tasks newest-first, preserves all active
/// tasks, reports archived count, and `to_dashboard_with_options(..., true)` disables windowing.
#[test]
fn o2_windowing_orders_completed_newest_first_and_preserves_active() {
    let projector = TextProjector::new();
    let mut state = SessionState::new_root("2026-12-04-001", "main");

    state.tasks.insert(
        "active-pending".to_owned(),
        task_record(TaskStatus::Pending),
    );
    state.tasks.insert(
        "active-inprog".to_owned(),
        task_record(TaskStatus::InProgress),
    );

    for i in 1..=8u64 {
        let mut rec = task_record(TaskStatus::Completed);
        rec.attempts = 3;
        rec.failed_proofs = if i == 8 { 1 } else { 0 };
        rec.last_updated_seq = i * 10;
        rec.latest_proof_seq = Some(i * 10 - 1);
        rec.latest_proof_stage = Some(ProofStage::Green);
        rec.latest_proof_verified = true;
        rec.completion_evidence = Some(CompletionEvidence::Proof { seq: i * 10 - 1 });
        state.tasks.insert(format!("done-{i:02}"), rec);
    }

    let handoff = projector.to_compact_handoff(&state, &[]);
    assert!(handoff.contains("active-inprog"));
    assert!(handoff.contains("active-pending"));
    // 5 newest completed tasks (08..=04) present in newest-first order; 01..=03 archived
    for n in 4..=8 {
        assert!(handoff.contains(&format!("done-{n:02}")));
    }
    for n in 1..=3 {
        assert!(!handoff.contains(&format!("done-{n:02}")));
    }
    assert!(handoff.find("done-08").unwrap() < handoff.find("done-04").unwrap());
    assert!(handoff.contains("completed_tasks_archived: 3\n"));
    assert!(handoff.contains("proofs: 3\n"));
    assert!(handoff.contains("failed_proofs: 1\n"));
    assert!(handoff.contains("failed_proofs: 0\n"));

    let dash_default = projector.to_dashboard(&state);
    assert!(dash_default.contains("active-inprog"));
    assert!(dash_default.contains("active-pending"));
    assert!(dash_default.contains("done-08"));
    assert!(dash_default.contains("Proofs   : 3 (1 failed)"));
    assert!(!dash_default.contains("done-01"));
    assert!(dash_default.contains("3 older completed tasks archived"));

    let dash_all = projector.to_dashboard_with_options(&state, true);
    for n in 1..=8 {
        assert!(dash_all.contains(&format!("done-{n:02}")));
    }
    assert!(!dash_all.contains("older completed tasks archived"));
}

/// Slice 12 O3: Decision summaries render sanitized in handoff & dashboard, and handoff delta
/// prose fields allow up to 512 bytes before truncating cleanly.
#[test]
fn o3_decision_summary_and_512b_delta_prose_in_handoff() {
    let projector = TextProjector::new();
    let mut state = SessionState::new_root("2026-12-04-001", "main");
    state.decisions.insert(
        4,
        RecordedDecision {
            seq: 4,
            request_id: None,
            task: Some("arch".to_owned()),
            authority_tier: AuthorityTier::HumanCli,
            session_id: "2026-12-04-001".to_owned(),
            is_proof_waiver: false,
            superseded_by: None,
            summary: Some("Lock hexagonal\x1b[31m\nboundary".to_owned()),
            autonomous_grant_tasks: None,
            orchestration_mode: None,
        },
    );

    let note_400 = "N".repeat(400);
    let reason_400 = "R".repeat(400);
    let reason_700 = "X".repeat(700);
    let delta = vec![
        make_event(
            5,
            "main",
            "antigravity",
            EventDetail::Rationale {
                task: None,
                decision: "Medium rationale".to_owned(),
                reason: reason_400.clone(),
            },
        ),
        make_event(
            6,
            "main",
            "antigravity",
            EventDetail::StateUpdate {
                task: "t1".to_owned(),
                status: TaskStatus::InProgress,
                evidence: None,
                note: Some(note_400.clone()),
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
        make_event(
            7,
            "main",
            "antigravity",
            EventDetail::Rationale {
                task: None,
                decision: "Very long rationale".to_owned(),
                reason: reason_700,
            },
        ),
    ];

    let handoff = projector.to_compact_handoff(&state, &delta);
    assert!(handoff.len() <= MAX_HANDOFF_BYTES);
    assert!(handoff.contains("summary: \"Lock hexagonal boundary\""));
    assert!(!handoff.contains('\x1b'));
    assert!(
        handoff.contains(&reason_400),
        "400B reason must survive untruncated"
    );
    assert!(
        handoff.contains(&note_400),
        "400B note must survive untruncated"
    );
    assert!(
        handoff.contains(TRUNCATION_SUFFIX),
        "700B reason must truncate cleanly"
    );

    let dash = projector.to_dashboard(&state);
    assert!(dash.contains("Summary  : Lock hexagonal boundary"));
    assert!(!dash.contains('\x1b'));
}

/// Slice 13 Oracle O4: Markdown report proof modes (FoldGreen, Inline, Omit),
/// duration_ms + truncation provenance rendering, and CompletionEvidence::ProofSet across all views.
#[test]
fn o4_projector_report_modes_and_proof_set_views() {
    use arlog::adapters::outbound::MarkdownProofMode;

    let projector = TextProjector::new();
    let mut state = SessionState::new_root("2026-12-06-001", "main");
    state.last_seq = 4;

    let mut rec = task_record(TaskStatus::Completed);
    rec.attempts = 3;
    rec.failed_proofs = 1;
    rec.latest_proof_seq = Some(3);
    rec.latest_proof_stage = Some(ProofStage::Green);
    rec.latest_proof_verified = true;
    rec.last_updated_seq = 4;
    rec.completion_evidence = Some(CompletionEvidence::ProofSet { seqs: vec![2, 3] });
    state.tasks.insert("slice-13".to_owned(), rec);

    let fake_digest = "a".repeat(64);
    let events = vec![
        make_event(
            1,
            "main",
            "arlog-verifier",
            EventDetail::Proof {
                task: "slice-13".to_owned(),
                cmd: "cargo test".to_owned(),
                exit_code: 101,
                stage: ProofStage::Red,
                output_snippet: "RED_FAILURE_TRACE_LINE".to_owned(),
                verified_by_os: true,
                duration_ms: Some(420),
                output_bytes: None,
                output_blake3: None,
                git_state: None,
            },
        ),
        make_event(
            2,
            "main",
            "arlog-verifier",
            EventDetail::Proof {
                task: "slice-13".to_owned(),
                cmd: "cargo clippy".to_owned(),
                exit_code: 0,
                stage: ProofStage::Green,
                output_snippet: "GREEN_CLIPPY_LINE_1\nGREEN_CLIPPY_LINE_2".to_owned(),
                verified_by_os: true,
                duration_ms: Some(850),
                output_bytes: Some(10_240),
                output_blake3: Some(fake_digest.clone()),
                git_state: None,
            },
        ),
        make_event(
            4,
            "main",
            "agent-mcp",
            EventDetail::StateUpdate {
                task: "slice-13".to_owned(),
                status: TaskStatus::Completed,
                evidence: Some(CompletionEvidence::ProofSet { seqs: vec![2, 3] }),
                note: Some("Suite verified".to_owned()),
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
    ];

    // 1. Default FoldGreen: GREEN folded in <details>, RED expanded inline
    let folded = projector.to_markdown_session(&state, &events);
    assert!(folded.contains("evidence: proof set #2, #3"));
    assert!(folded.contains("- **Evidence:** OS-verified proof set `#2`, `#3`"));
    assert!(folded.contains("| **Duration:** `420ms`"));
    assert!(folded.contains("| **Duration:** `850ms`"));
    assert!(folded.contains(&format!(
        "- **Output Provenance:** `10240 B` (blake3: `{fake_digest}`)"
    )));
    assert!(folded.contains("<details>\n<summary>Output (2 lines, 10240 B)</summary>"));
    assert!(folded.contains("GREEN_CLIPPY_LINE_1"));
    assert!(folded.contains("RED_FAILURE_TRACE_LINE"));
    // Exactly one <details> block (only the GREEN proof, not the RED proof)
    assert_eq!(folded.matches("<details>").count(), 1);

    // 2. Inline mode: zero <details> wrappers, both outputs present
    let inline = projector.to_markdown_with_mode(&state, &events, MarkdownProofMode::Inline);
    assert_eq!(inline.matches("<details>").count(), 0);
    assert!(inline.contains("GREEN_CLIPPY_LINE_1"));
    assert!(inline.contains("RED_FAILURE_TRACE_LINE"));

    // 3. Omit mode (--summary): snippets omitted, duration & provenance retained
    let summary = projector.to_markdown_with_mode(&state, &events, MarkdownProofMode::Omit);
    assert!(!summary.contains("GREEN_CLIPPY_LINE_1"));
    assert!(!summary.contains("RED_FAILURE_TRACE_LINE"));
    assert!(summary.contains("| **Duration:** `850ms`"));
    assert!(summary.contains(&fake_digest));

    // 4. Dashboard, Handoff, and Tail formatting for ProofSet & duration_ms
    let dash = projector.to_dashboard(&state);
    assert!(dash.contains("OS-VERIFIED GREEN (proof_set: #2, #3)"));

    let handoff = projector.to_compact_handoff(&state, &events);
    assert!(handoff.len() <= MAX_HANDOFF_BYTES);
    assert!(handoff.contains("evidence: \"proof_set:#2,#3\""));
    assert!(handoff.contains("duration_ms: 850"));
    assert!(handoff.contains("output_bytes: 10240"));

    let tail_line = projector.format_event_line(&events[1]);
    assert!(tail_line.contains("duration=850ms"));
}

#[test]
fn s14_o3_cancelled_windowing_handoff_ceiling_and_new_fields_rendering() {
    let projector = TextProjector::new();
    let mut state = SessionState::new_root("2026-12-06-001", "main");
    state.current_goal = None;
    state.last_seq = 30;
    state.last_hash = "b".repeat(64);

    // 1 active task with rationale + modified_files
    let mut active = task_record(TaskStatus::InProgress);
    active.latest_rationale_seq = Some(12);
    active.modified_files = vec!["src/core/domain/event.rs".to_owned()];
    state.tasks.insert("active-slice".to_owned(), active);

    // 7 completed tasks
    for i in 1..=7u64 {
        let mut rec = task_record(TaskStatus::Completed);
        rec.last_updated_seq = i;
        state.tasks.insert(format!("done-{i:02}"), rec);
    }

    // 10 cancelled tasks
    for i in 1..=10u64 {
        let mut rec = task_record(TaskStatus::Cancelled);
        rec.last_updated_seq = 10 + i;
        state.tasks.insert(format!("drop-{i:02}"), rec);
    }

    let delta = vec![
        make_event(
            21,
            "main",
            "human-cli",
            EventDetail::Intent {
                goal: String::new(),
                cleared: true,
            },
        ),
        make_event(
            22,
            "main",
            "agent-mcp",
            EventDetail::Rationale {
                task: Some("active-slice".to_owned()),
                decision: "Keep Slice 14 lean".to_owned(),
                reason: "Defer GitStateBinding to Slice 15".to_owned(),
            },
        ),
        make_event(
            23,
            "main",
            "agent-mcp",
            EventDetail::FileDiff {
                task: Some("active-slice".to_owned()),
                path: "src/core/domain/event.rs".to_owned(),
                paths: Vec::new(),
                added: 40,
                removed: 5,
                summary: "Add Cancelled & task links".to_owned(),
            },
        ),
        make_event(
            24,
            "main",
            "agent-mcp",
            EventDetail::StateUpdate {
                task: "drop-10".to_owned(),
                status: TaskStatus::Cancelled,
                evidence: None,
                note: Some("Superseded by Slice 15".to_owned()),
                artifacts: vec!["docs/specs/14-task-lifecycle-wiring.md".to_owned()],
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
    ];

    // 1. Default dashboard omits all 10 cancelled tasks, shows archived footer + Rationale seq
    let dash = projector.to_dashboard(&state);
    assert!(dash.contains("Goal    : (none)"));
    assert!(dash.contains("active-slice [IN_PROGRESS]"));
    assert!(dash.contains("Rationale: #12"));
    assert!(!dash.contains("drop-01"));
    assert!(!dash.contains("drop-10"));
    assert!(dash.contains("2 older completed tasks archived"));
    assert!(dash.contains("10 cancelled tasks archived"));

    // 2. Dashboard --all shows all completed + all cancelled sorted after completed (newest first)
    let dash_all = projector.to_dashboard_with_options(&state, true);
    assert!(dash_all.contains("drop-10 [CANCELLED]"));
    assert!(dash_all.contains("drop-01 [CANCELLED]"));
    assert!(!dash_all.contains("cancelled tasks archived"));
    let pos_done_01 = dash_all.find("done-01 [COMPLETED]").unwrap();
    let pos_drop_10 = dash_all.find("drop-10 [CANCELLED]").unwrap();
    let pos_drop_01 = dash_all.find("drop-01 [CANCELLED]").unwrap();
    assert!(pos_done_01 < pos_drop_10);
    assert!(pos_drop_10 < pos_drop_01);

    // 3. Compact handoff omits cancelled tasks from tasks:, emits cancelled_tasks_archived, renders delta
    let handoff = projector.to_compact_handoff(&state, &delta);
    assert!(handoff.len() <= MAX_HANDOFF_BYTES);
    assert!(handoff.contains("goal: null"));
    assert!(handoff.contains("latest_rationale_seq: 12"));
    assert!(handoff.contains("completed_tasks_archived: 2"));
    assert!(handoff.contains("cancelled_tasks_archived: 10"));
    assert!(handoff.contains("cleared: true"));
    assert!(handoff.contains("artifacts: [\"docs/specs/14-task-lifecycle-wiring.md\"]"));
    let tasks_section = handoff.split("delta_events:").next().unwrap();
    assert!(!tasks_section.contains("drop-10"));

    // 4. Markdown report renders all cancelled tasks, latest rationale, modified files, cleared intent
    let md = projector.to_markdown_session(&state, &delta);
    assert!(md.contains("latest rationale: #12"));
    assert!(md.contains("Modified files: `src/core/domain/event.rs`"));
    assert!(md.contains("`drop-10` `[CANCELLED]`"));
    assert!(md.contains("- **Goal:** _(cleared)_"));
    assert!(md.contains("- **Task:** `active-slice`"));
    assert!(md.contains("- **Artifacts:** `docs/specs/14-task-lifecycle-wiring.md`"));

    // 5. Tail event formatting
    assert!(
        projector
            .format_event_line(&delta[0])
            .contains("INTENT: cleared=true")
    );
    assert!(
        projector
            .format_event_line(&delta[1])
            .contains("RATIONALE: task=active-slice decision=Keep Slice 14 lean")
    );
    assert!(
        projector
            .format_event_line(&delta[2])
            .contains("FILE_DIFF: task=active-slice src/core/domain/event.rs (+40/-5)")
    );

    // 6. Stress test: 10,000 cancelled tasks still stay strictly under MAX_HANDOFF_BYTES
    let mut huge = SessionState::new_root("2026-12-06-001", "main");
    for i in 0..10_000u64 {
        let mut rec = task_record(TaskStatus::Cancelled);
        rec.last_updated_seq = i + 1;
        huge.tasks.insert(format!("cancelled-{i:05}"), rec);
    }
    let huge_handoff = projector.to_compact_handoff(&huge, &[]);
    assert!(huge_handoff.len() <= MAX_HANDOFF_BYTES);
    assert!(huge_handoff.contains("cancelled_tasks_archived: 10000"));
}
