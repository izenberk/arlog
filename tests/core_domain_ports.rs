use std::cell::RefCell;
use std::collections::BTreeMap;
use std::path::Path;

use arlog::ArlogError;
use arlog::core::domain::{
    A2HIntent, AllowlistRule, AuthorityTier, BranchMeta, CompletionEvidence, Config,
    DEFAULT_BRANCH, Event, EventDetail, GENESIS_HASH, HumanDecisionInput, HumanRequestInput,
    MAX_ALLOWLIST_RULES, MAX_ARG_PREFIXES_PER_RULE, MAX_BRANCH_NAME_BYTES, MAX_EVENT_BYTES,
    MAX_HUMAN_OPTIONS, MAX_ID_BYTES, MAX_LOG_ROTATION_BYTES, MAX_PATTERN_BYTES,
    MAX_PROOF_OUTPUT_BYTES, MAX_PROOF_TIMEOUT_SECS, MAX_REDACT_PATTERNS, PendingHumanGate,
    ProofExecutionResult, ProofStage, RecordedDecision, SCHEMA_VERSION_V1, SaeDecision,
    SaeRateWindow, SecurityViolation, SessionState, TaskRecord, TaskStatus, validate_branch_name,
    validate_serialized_event_size,
};
use arlog::core::ports::{
    Clock, Hasher, LedgerStore, LedgerWriteTx, Projector, ProofRunner, Redactor,
};
use zeroize::Zeroizing;

fn make_event(seq: u64, detail: EventDetail) -> Event {
    Event {
        schema_version: SCHEMA_VERSION_V1,
        id: "01ARZ3NDEKTSV4RRFFQ69G5FAV".to_owned(),
        seq,
        ts: "2026-10-21T14:20:15Z".to_owned(),
        session: "2026-10-21-001".to_owned(),
        branch: DEFAULT_BRANCH.to_owned(),
        actor: "dev".to_owned(),
        model_id: None,
        role: None,
        prev_hash: GENESIS_HASH.to_owned(),
        hash: "deadbeef".to_owned(),
        detail,
    }
}

#[test]
fn o1_event_jsonl_round_trip_all_variants() {
    let details = vec![
        EventDetail::Intent {
            goal: "Refactor auth module".to_owned(),
            cleared: false,
        },
        EventDetail::Rationale {
            task: None,
            decision: "Use mock fallback".to_owned(),
            reason: "Avoid flaky external redis".to_owned(),
        },
        EventDetail::ToolCall {
            tool: "cargo".to_owned(),
            target: Some("src/worker.rs".to_owned()),
            cmd: Some("cargo check".to_owned()),
            exit_code: Some(0),
            summary: "Compiled cleanly".to_owned(),
            err: None,
        },
        EventDetail::FileDiff {
            task: None,
            path: "src/worker.rs".to_owned(),
            paths: Vec::new(),
            added: 12,
            removed: 3,
            summary: "Added retry backoff".to_owned(),
        },
        EventDetail::Proof {
            task: "Fix Redis Timeout".to_owned(),
            cmd: "cargo test worker_retry".to_owned(),
            exit_code: 0,
            stage: ProofStage::Green,
            output_snippet: "test result: ok. 4 passed; 0 failed".to_owned(),
            verified_by_os: true,
            duration_ms: None,
            output_bytes: None,
            output_blake3: None,
            git_state: None,
        },
        EventDetail::StateUpdate {
            task: "Fix Redis Timeout".to_owned(),
            status: TaskStatus::Completed,
            evidence: Some(CompletionEvidence::Proof { seq: 104 }),
            note: Some("Verified fix".to_owned()),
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
        EventDetail::StateUpdate {
            task: "Write Architecture Doc".to_owned(),
            status: TaskStatus::Completed,
            evidence: Some(CompletionEvidence::HumanWaiver { decision_seq: 108 }),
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
        EventDetail::HumanRequest {
            request_id: "REQ-01".to_owned(),
            task: "Deploy Prod".to_owned(),
            intent: A2HIntent::Authorize,
            question: "Proceed with migration?".to_owned(),
            options: vec!["Approve".to_owned(), "Reject".to_owned()],
            blocking: true,
        },
        EventDetail::HumanDecision {
            request_id: Some("REQ-01".to_owned()),
            task: Some("Deploy Prod".to_owned()),
            decision: "Approve".to_owned(),
            rationale: "Reviewed backup plan".to_owned(),
            authority_tier: AuthorityTier::HumanCli,
            session_id: "2026-10-21-001".to_owned(),
            supersedes_seq: None,
            is_proof_waiver: true,
            autonomous_grant_tasks: None,
            orchestration_mode: None,
        },
        EventDetail::SecurityAudit {
            violation_type: SecurityViolation::AllowlistDenied,
            attempted_action: "sh -c whoami".to_owned(),
            reason: "shell wrapper forbidden".to_owned(),
            suppressed_count: Some(2),
        },
    ];

    for (idx, detail) in details.into_iter().enumerate() {
        let event = make_event((idx + 200) as u64, detail);
        event
            .validate_envelope()
            .expect("valid event should pass envelope check");

        let json_str = serde_json::to_string(&event).expect("serialize event");
        let value: serde_json::Value = serde_json::from_str(&json_str).expect("parse json value");
        assert_eq!(value["schema_version"], 1);
        assert!(value.get("type").is_some());
        assert!(value.get("payload").is_some());

        let decoded: Event = serde_json::from_str(&json_str).expect("deserialize event");
        assert_eq!(decoded, event);
    }

    // Verify `is_proof_waiver` defaults to false when omitted in JSON.
    let decision_json = r#"{"schema_version":1,"id":"01ARZ3NDEKTSV4RRFFQ69G5FAV","seq":2,"ts":"2026-10-21T14:20:15Z","session":"s1","branch":"main","actor":"dev","prev_hash":"GENESIS","hash":"abc","type":"human_decision","payload":{"request_id":null,"task":"doc","decision":"ok","rationale":"fine","authority_tier":"HUMAN_CLI","session_id":"s1","supersedes_seq":null}}"#;
    let decoded: Event = serde_json::from_str(decision_json).expect("deserialize default waiver");
    assert!(matches!(
        decoded.detail,
        EventDetail::HumanDecision {
            is_proof_waiver: false,
            ..
        }
    ));
}

#[test]
fn o2_branch_name_path_traversal_rejection() {
    assert!(validate_branch_name("main").is_ok());
    assert!(validate_branch_name("fix-retry_1.2").is_ok());
    let exact_max = "a".repeat(MAX_BRANCH_NAME_BYTES);
    assert!(validate_branch_name(&exact_max).is_ok());

    let over_max = "a".repeat(MAX_BRANCH_NAME_BYTES + 1);
    let invalid_names = [
        "",
        "../evil",
        "a/b",
        "a\\b",
        ".dot",
        "-dash",
        "main.",
        "CON",
        "nul.txt",
        "com1",
        "foo..bar",
        "a\0b",
        "has space",
        over_max.as_str(),
    ];

    for bad in invalid_names {
        let err = validate_branch_name(bad).expect_err("invalid branch name must fail");
        assert!(
            matches!(
                err,
                ArlogError::InvalidInput {
                    field: "branch",
                    ..
                }
            ),
            "unexpected error for `{bad}`: {err:?}"
        );
    }
}

#[test]
fn o3_state_update_completion_evidence_invariant() {
    let valid_proof = EventDetail::StateUpdate {
        task: "Fix bug".to_owned(),
        status: TaskStatus::Completed,
        evidence: Some(CompletionEvidence::Proof { seq: 10 }),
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
    };
    assert!(valid_proof.validate().is_ok());

    let valid_waiver = EventDetail::StateUpdate {
        task: "Update README".to_owned(),
        status: TaskStatus::Completed,
        evidence: Some(CompletionEvidence::HumanWaiver { decision_seq: 11 }),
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
    };
    assert!(valid_waiver.validate().is_ok());

    let missing_proof = EventDetail::StateUpdate {
        task: "Fix bug".to_owned(),
        status: TaskStatus::Completed,
        evidence: None,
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
    };
    assert!(matches!(
        missing_proof.validate(),
        Err(ArlogError::MissingVerificationProof { .. })
    ));

    for status in [
        TaskStatus::Pending,
        TaskStatus::InProgress,
        TaskStatus::Blocked,
        TaskStatus::Failed,
    ] {
        let valid_non_completed = EventDetail::StateUpdate {
            task: "Fix bug".to_owned(),
            status,
            evidence: None,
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
        };
        assert!(valid_non_completed.validate().is_ok());

        let illegal_evidence = EventDetail::StateUpdate {
            task: "Fix bug".to_owned(),
            status,
            evidence: Some(CompletionEvidence::Proof { seq: 10 }),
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
        };
        assert!(matches!(
            illegal_evidence.validate(),
            Err(ArlogError::InvalidCompletionEvidence { .. })
        ));
    }
}

#[test]
fn o4_bounds_and_schema_version_enforcement() {
    let mut bad_schema = make_event(
        1,
        EventDetail::Intent {
            goal: "Test".to_owned(),
            cleared: false,
        },
    );
    bad_schema.schema_version = 2;
    assert!(matches!(
        bad_schema.validate_envelope(),
        Err(ArlogError::UnsupportedSchemaVersion {
            found: 2,
            expected: 1
        })
    ));

    let zero_seq = make_event(
        0,
        EventDetail::Intent {
            goal: "Test".to_owned(),
            cleared: false,
        },
    );
    assert!(matches!(
        zero_seq.validate_envelope(),
        Err(ArlogError::InvalidInput { field: "seq", .. })
    ));

    let exact_snippet = EventDetail::Proof {
        task: "t1".to_owned(),
        cmd: "cargo test".to_owned(),
        exit_code: 0,
        stage: ProofStage::Green,
        output_snippet: "x".repeat(MAX_PROOF_OUTPUT_BYTES),
        verified_by_os: true,
        duration_ms: None,
        output_bytes: None,
        output_blake3: None,
        git_state: None,
    };
    assert!(exact_snippet.validate().is_ok());

    let oversize_snippet = EventDetail::Proof {
        task: "t1".to_owned(),
        cmd: "cargo test".to_owned(),
        exit_code: 0,
        stage: ProofStage::Green,
        output_snippet: "x".repeat(MAX_PROOF_OUTPUT_BYTES + 1),
        verified_by_os: true,
        duration_ms: None,
        output_bytes: None,
        output_blake3: None,
        git_state: None,
    };
    assert!(matches!(
        oversize_snippet.validate(),
        Err(ArlogError::InvalidInput {
            field: "output_snippet",
            ..
        })
    ));

    let exact_options = EventDetail::HumanRequest {
        request_id: "REQ-1".to_owned(),
        task: "t1".to_owned(),
        intent: A2HIntent::Collect,
        question: "Pick one".to_owned(),
        options: vec!["opt".to_owned(); MAX_HUMAN_OPTIONS],
        blocking: false,
    };
    assert!(exact_options.validate().is_ok());

    let too_many_options = EventDetail::HumanRequest {
        request_id: "REQ-1".to_owned(),
        task: "t1".to_owned(),
        intent: A2HIntent::Collect,
        question: "Pick one".to_owned(),
        options: vec!["opt".to_owned(); MAX_HUMAN_OPTIONS + 1],
        blocking: false,
    };
    assert!(matches!(
        too_many_options.validate(),
        Err(ArlogError::InvalidInput {
            field: "options",
            ..
        })
    ));

    let exact_bytes = vec![b'a'; MAX_EVENT_BYTES];
    assert!(validate_serialized_event_size(&exact_bytes).is_ok());

    let oversize_bytes = vec![b'a'; MAX_EVENT_BYTES + 1];
    assert!(matches!(
        validate_serialized_event_size(&oversize_bytes),
        Err(ArlogError::PayloadLimitExceeded {
            size_bytes: 65_537,
            max_bytes: 65_536
        })
    ));
}

#[test]
fn o5_config_validation_rejects_shells_and_bounds() {
    let mut valid = Config::default();
    valid.allowlist.push(AllowlistRule {
        program: "cargo".to_owned(),
        allowed_arg_prefixes: vec!["test".to_owned()],
        timeout_secs: Some(300),
    });
    assert!(valid.validate().is_ok());

    for forbidden_shell in ["sh", "/bin/sh", "/bin/bash", "cmd", "CMD.EXE", "pwsh"] {
        let mut cfg = Config::default();
        cfg.allowlist.push(AllowlistRule {
            program: forbidden_shell.to_owned(),
            allowed_arg_prefixes: vec![],
            timeout_secs: None,
        });
        assert!(
            matches!(
                cfg.validate(),
                Err(ArlogError::InvalidInput {
                    field: "allowlist",
                    ..
                })
            ),
            "shell `{forbidden_shell}` must be rejected"
        );
    }

    let mut bad_timeout = Config::default();
    bad_timeout.allowlist.push(AllowlistRule {
        program: "cargo".to_owned(),
        allowed_arg_prefixes: vec![],
        timeout_secs: Some(MAX_PROOF_TIMEOUT_SECS + 1),
    });
    assert!(matches!(
        bad_timeout.validate(),
        Err(ArlogError::InvalidInput {
            field: "allowlist",
            ..
        })
    ));

    let too_many_rules = Config {
        allowlist: vec![
            AllowlistRule {
                program: "cargo".to_owned(),
                allowed_arg_prefixes: vec![],
                timeout_secs: None,
            };
            MAX_ALLOWLIST_RULES + 1
        ],
        ..Default::default()
    };
    assert!(matches!(
        too_many_rules.validate(),
        Err(ArlogError::InvalidInput {
            field: "allowlist",
            ..
        })
    ));

    let too_many_patterns = Config {
        custom_redact_patterns: vec!["secret".to_owned(); MAX_REDACT_PATTERNS + 1],
        ..Default::default()
    };
    assert!(matches!(
        too_many_patterns.validate(),
        Err(ArlogError::InvalidInput {
            field: "custom_redact_patterns",
            ..
        })
    ));
}

#[test]
fn o6_sae_rate_guard_window_suppression_and_clock_regression() {
    let mut win = SaeRateWindow::default();
    let t0 = 1_000;

    for i in 0..10 {
        let decision = win.record_violation(t0 + i * 5);
        assert_eq!(
            decision,
            SaeDecision::Allow {
                flushed_suppressed: 0
            }
        );
    }

    for expected_suppressed in 1..=3 {
        let decision = win.record_violation(t0 + 55);
        assert_eq!(
            decision,
            SaeDecision::Suppress {
                suppressed_count: expected_suppressed
            }
        );
    }

    // Regressed clock must never panic and stays safely suppressed inside active window.
    assert_eq!(
        win.record_violation(t0 - 100),
        SaeDecision::Suppress {
            suppressed_count: 4
        }
    );

    // At t0 + 60s the window resets and flushes the suppressed count.
    assert_eq!(
        win.record_violation(t0 + 60),
        SaeDecision::Allow {
            flushed_suppressed: 4
        }
    );
    assert_eq!(win.window_start_secs, t0 + 60);
    assert_eq!(win.count, 1);
    assert_eq!(win.suppressed_count, 0);

    // Saturation check near u64::MAX must never overflow.
    let mut max_win = SaeRateWindow {
        window_start_secs: u64::MAX,
        count: u64::MAX,
        suppressed_count: u64::MAX,
    };
    assert_eq!(
        max_win.record_violation(u64::MAX),
        SaeDecision::Suppress {
            suppressed_count: u64::MAX
        }
    );
}

#[test]
fn o7_root_and_fork_state_initialization() {
    let mut root = SessionState::new_root("2026-10-21-001", DEFAULT_BRANCH);
    assert_eq!(root.schema_version, SCHEMA_VERSION_V1);
    assert_eq!(root.last_seq, 0);
    assert_eq!(root.last_hash, GENESIS_HASH);
    assert_eq!(root.anchor_hash, GENESIS_HASH);
    assert!(!root.halted);

    root.current_goal = Some("Fix Redis".to_owned());
    root.tasks.insert(
        "Fix Redis".to_owned(),
        TaskRecord {
            status: TaskStatus::InProgress,
            latest_proof_seq: Some(10),
            latest_proof_stage: Some(ProofStage::Red),
            latest_proof_verified: true,
            latest_proof_git: None,
            latest_rationale_seq: Some(9),
            latest_rationale_summary: None,
            modified_files: vec!["src/worker.rs".to_owned()],
            spec_path: None,
            context_files: Vec::new(),
            depends_on: Vec::new(),
            claim: None,
            last_reclaim: None,
            attempts: 1,
            failed_proofs: 1,
            last_failed_proof_seq: Some(10),
            last_updated_seq: 10,
            last_error: Some("timeout".to_owned()),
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
        },
    );
    root.pending_gates.insert(
        "REQ-1".to_owned(),
        PendingHumanGate {
            request_id: "REQ-1".to_owned(),
            task: "Deploy".to_owned(),
            intent: A2HIntent::Authorize,
            question: "OK?".to_owned(),
            options: vec!["yes".to_owned()],
            blocking: true,
            requested_seq: 12,
        },
    );
    root.decisions.insert(
        13,
        RecordedDecision {
            seq: 13,
            request_id: None,
            task: Some("Docs".to_owned()),
            authority_tier: AuthorityTier::HumanCli,
            session_id: "2026-10-21-001".to_owned(),
            is_proof_waiver: true,
            superseded_by: None,
            summary: Some("Waived docs proof".to_owned()),
            autonomous_grant_tasks: None,
            orchestration_mode: None,
        },
    );
    root.sae_windows.insert(
        SecurityViolation::AllowlistDenied,
        SaeRateWindow {
            window_start_secs: 500,
            count: 5,
            suppressed_count: 1,
        },
    );
    root.last_seq = 13;
    root.halted = true;
    root.halt_reason = Some("corrupt".to_owned());

    let meta = BranchMeta {
        session_id: "2026-10-21-001".to_owned(),
        parent_session: None,
        branch: "fix-retry".to_owned(),
        parent_branch: Some(DEFAULT_BRANCH.to_owned()),
        fork_seq: Some(13),
        anchor_hash: "hash-at-13".to_owned(),
    };
    let forked = SessionState::from_fork(&meta, &root).expect("valid fork metadata");

    assert_eq!(forked.branch, "fix-retry");
    assert_eq!(forked.parent_branch.as_deref(), Some(DEFAULT_BRANCH));
    assert_eq!(forked.fork_seq, Some(13));
    assert_eq!(forked.anchor_hash, "hash-at-13");
    assert_eq!(forked.last_seq, 13);
    assert_eq!(forked.last_hash, "hash-at-13");
    assert_eq!(forked.current_goal, root.current_goal);
    assert_eq!(forked.tasks, root.tasks);
    assert_eq!(forked.pending_gates, root.pending_gates);
    assert_eq!(forked.decisions, root.decisions);
    assert!(forked.sae_windows.is_empty());
    assert!(!forked.halted);
    assert!(forked.halt_reason.is_none());
}

struct MockTx<'a> {
    store: &'a MockStore,
    branch: String,
}

impl LedgerWriteTx for MockTx<'_> {
    fn session_id(&self) -> &str {
        "2026-10-21-001"
    }

    fn branch(&self) -> &str {
        &self.branch
    }

    fn load_state(&mut self) -> Result<SessionState, ArlogError> {
        self.store.load_state(&self.branch)
    }

    fn read_event(&mut self, seq: u64) -> Result<Option<Event>, ArlogError> {
        let events = self.store.events.borrow();
        Ok(events
            .get(&self.branch)
            .and_then(|list| list.iter().find(|e| e.seq == seq).cloned()))
    }

    fn append_event(&mut self, event: &Event, _serialized_line: &[u8]) -> Result<(), ArlogError> {
        self.store
            .events
            .borrow_mut()
            .entry(self.branch.clone())
            .or_default()
            .push(event.clone());
        Ok(())
    }

    fn save_state(&mut self, state: &SessionState) -> Result<(), ArlogError> {
        self.store
            .states
            .borrow_mut()
            .insert(self.branch.clone(), state.clone());
        Ok(())
    }

    fn create_fork(
        &mut self,
        meta: &BranchMeta,
        initial_state: &SessionState,
    ) -> Result<(), ArlogError> {
        self.store
            .states
            .borrow_mut()
            .insert(meta.branch.clone(), initial_state.clone());
        Ok(())
    }
}

struct MockStore {
    states: RefCell<BTreeMap<String, SessionState>>,
    events: RefCell<BTreeMap<String, Vec<Event>>>,
}

impl LedgerStore for MockStore {
    type WriteTx<'a> = MockTx<'a>;

    fn init(&self) -> Result<(), ArlogError> {
        self.states.borrow_mut().insert(
            DEFAULT_BRANCH.to_owned(),
            SessionState::new_root("2026-10-21-001", DEFAULT_BRANCH),
        );
        Ok(())
    }

    fn with_write_tx<F, R>(&self, branch: &str, f: F) -> Result<R, ArlogError>
    where
        F: FnOnce(&mut Self::WriteTx<'_>) -> Result<R, ArlogError>,
    {
        let mut tx = MockTx {
            store: self,
            branch: branch.to_owned(),
        };
        f(&mut tx)
    }

    fn with_unhalt_tx<F, R>(&self, branch: &str, f: F) -> Result<R, ArlogError>
    where
        F: FnOnce(&mut Self::WriteTx<'_>, SessionState) -> Result<R, ArlogError>,
    {
        let mut state = self.load_state(branch)?;
        if !state.halted {
            return Err(ArlogError::InvalidInput {
                field: "branch",
                reason: "branch is not halted",
            });
        }
        state.halted = false;
        state.halt_reason = None;
        let mut tx = MockTx {
            store: self,
            branch: branch.to_owned(),
        };
        f(&mut tx, state)
    }

    fn read_recent(
        &self,
        branch: &str,
        limit: usize,
        since_seq: Option<u64>,
    ) -> Result<Vec<Event>, ArlogError> {
        let events = self.events.borrow();
        let list = events.get(branch).cloned().unwrap_or_default();
        Ok(list
            .into_iter()
            .filter(|e| since_seq.is_none_or(|min_seq| e.seq > min_seq))
            .rev()
            .take(limit)
            .collect())
    }

    fn read_all(&self, branch: &str) -> Result<Vec<Event>, ArlogError> {
        Ok(self
            .events
            .borrow()
            .get(branch)
            .cloned()
            .unwrap_or_default())
    }

    fn load_state(&self, branch: &str) -> Result<SessionState, ArlogError> {
        self.states
            .borrow()
            .get(branch)
            .cloned()
            .ok_or_else(|| ArlogError::BranchNotFound {
                branch: branch.to_owned(),
            })
    }

    fn list_branches(&self) -> Result<Vec<String>, ArlogError> {
        Ok(self.states.borrow().keys().cloned().collect())
    }

    fn active_session_and_branch(&self) -> Result<(String, String), ArlogError> {
        Ok(("2026-10-21-001".to_owned(), DEFAULT_BRANCH.to_owned()))
    }
}

struct MockClock;
impl Clock for MockClock {
    fn new_ulid(&self) -> String {
        "01ARZ3NDEKTSV4RRFFQ69G5FAV".to_owned()
    }
    fn utc_rfc3339(&self) -> String {
        "2026-10-21T14:20:15Z".to_owned()
    }
    fn unix_secs(&self) -> u64 {
        1_761_056_415
    }
}

struct MockRedactor;
impl Redactor for MockRedactor {
    fn sanitize_text(&self, raw: Zeroizing<String>) -> String {
        raw.replace("sk-secret", "[REDACTED:API_KEY]")
    }
    fn sanitize_payload(&self, _payload: &mut EventDetail) {}
}

struct MockHasher;
impl Hasher for MockHasher {
    fn compute_event_hash(&self, _event: &Event) -> Result<String, ArlogError> {
        Ok("blake3-mock-hash".to_owned())
    }
    fn verify_event_hash(&self, event: &Event) -> Result<bool, ArlogError> {
        Ok(event.hash == "blake3-mock-hash")
    }
}

struct MockProjector;
impl Projector for MockProjector {
    fn to_markdown_session(&self, state: &SessionState, _events: &[Event]) -> String {
        format!("# Session {}", state.session_id)
    }
    fn to_compact_handoff(&self, state: &SessionState, _delta: &[Event]) -> String {
        format!("branch: {}", state.branch)
    }
    fn to_task_handoff(
        &self,
        state: &SessionState,
        task: &str,
        _max_bytes: usize,
    ) -> Result<String, ArlogError> {
        if !state.tasks.contains_key(task) {
            return Err(ArlogError::TaskNotFound {
                task: task.to_owned(),
            });
        }
        Ok(format!("task: {task}"))
    }
    fn to_dashboard(&self, state: &SessionState) -> String {
        format!("dashboard: {}", state.branch)
    }
}

struct MockRunner;
impl ProofRunner for MockRunner {
    fn execute_proof(
        &self,
        _program: &str,
        _args: &[&str],
        _timeout_secs: u64,
        _max_output_bytes: usize,
    ) -> Result<ProofExecutionResult, ArlogError> {
        Ok(ProofExecutionResult {
            exit_code: 0,
            output_snippet: "ok".to_owned(),
            timed_out: false,
            truncated: false,
            duration_ms: 1,
            output_bytes: 2,
            output_blake3: None,
        })
    }
}

fn static_dispatch_smoke<S, C, R, H, P, V>(
    store: &S,
    clock: &C,
    redactor: &R,
    hasher: &H,
    projector: &P,
    runner: &V,
) -> Result<String, ArlogError>
where
    S: LedgerStore,
    C: Clock,
    R: Redactor,
    H: Hasher,
    P: Projector,
    V: ProofRunner,
{
    store.init()?;
    let goal = redactor.sanitize_text(Zeroizing::new("use sk-secret".to_owned()));
    assert_eq!(goal, "use [REDACTED:API_KEY]");

    let proof = runner.execute_proof("cargo", &["test"], 60, MAX_PROOF_OUTPUT_BYTES)?;
    assert_eq!(proof.exit_code, 0);

    store.with_write_tx(DEFAULT_BRANCH, |tx| {
        let mut state = tx.load_state()?;
        let mut ev = Event {
            schema_version: SCHEMA_VERSION_V1,
            id: clock.new_ulid(),
            seq: state.last_seq + 1,
            ts: clock.utc_rfc3339(),
            session: tx.session_id().to_owned(),
            branch: tx.branch().to_owned(),
            actor: "dev".to_owned(),
            model_id: None,
            role: None,
            prev_hash: state.last_hash.clone(),
            hash: String::new(),
            detail: EventDetail::Intent {
                goal,
                cleared: false,
            },
        };
        ev.hash = hasher.compute_event_hash(&ev)?;
        assert!(hasher.verify_event_hash(&ev)?);
        let bytes = serde_json::to_vec(&ev).map_err(|source| ArlogError::Serialization {
            context: "mock append",
            source,
        })?;
        validate_serialized_event_size(&bytes)?;
        tx.append_event(&ev, &bytes)?;
        state.last_seq = ev.seq;
        state.last_hash = ev.hash;
        tx.save_state(&state)?;
        Ok(())
    })?;

    let state = store.load_state(DEFAULT_BRANCH)?;
    let events = store.read_all(DEFAULT_BRANCH)?;
    assert_eq!(events.len(), 1);
    Ok(projector.to_compact_handoff(&state, &events))
}

#[test]
fn o8_hexagonal_purity_and_port_mock_compilation() {
    let store = MockStore {
        states: RefCell::new(BTreeMap::new()),
        events: RefCell::new(BTreeMap::new()),
    };
    let handoff = static_dispatch_smoke(
        &store,
        &MockClock,
        &MockRedactor,
        &MockHasher,
        &MockProjector,
        &MockRunner,
    )
    .expect("static dispatch over port mocks must succeed");
    assert_eq!(handoff, "branch: main");

    // Verify src/core/ has zero forbidden OS/IO/adapter imports.
    fn scan_core_dir(dir: &Path) {
        let forbidden = [
            "std::fs",
            "std::{fs",
            "fs::",
            "std::process",
            "std::{process",
            "process::",
            "std::net",
            "std::{net",
            "net::",
            "adapters",
        ];
        for entry in std::fs::read_dir(dir).expect("read src/core dir") {
            let path = entry.expect("dir entry").path();
            if path.is_dir() {
                scan_core_dir(&path);
            } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
                let content = std::fs::read_to_string(&path).expect("read core source");
                for banned in forbidden {
                    assert!(
                        !content.contains(banned),
                        "hexagonal purity violation in {}: found `{banned}`",
                        path.display()
                    );
                }
            }
        }
    }

    scan_core_dir(Path::new("src/core"));
}

#[test]
fn rt_high1_allowlist_trailing_separator_wrappers_and_config_bounds() {
    for bypass in [
        "/bin/sh/",
        "bash\\",
        "env",
        "/usr/bin/env",
        "xargs",
        "../cargo",
    ] {
        let cfg = Config {
            allowlist: vec![AllowlistRule {
                program: bypass.to_owned(),
                allowed_arg_prefixes: vec![],
                timeout_secs: None,
            }],
            ..Default::default()
        };
        assert!(
            matches!(
                cfg.validate(),
                Err(ArlogError::InvalidInput {
                    field: "allowlist",
                    ..
                })
            ),
            "bypass `{bypass}` must be rejected"
        );
    }

    let too_many_prefixes = Config {
        allowlist: vec![AllowlistRule {
            program: "cargo".to_owned(),
            allowed_arg_prefixes: vec!["test".to_owned(); MAX_ARG_PREFIXES_PER_RULE + 1],
            timeout_secs: None,
        }],
        ..Default::default()
    };
    assert!(matches!(
        too_many_prefixes.validate(),
        Err(ArlogError::InvalidInput {
            field: "allowlist",
            ..
        })
    ));

    let oversize_pattern = Config {
        custom_redact_patterns: vec!["a".repeat(MAX_PATTERN_BYTES + 1)],
        ..Default::default()
    };
    assert!(matches!(
        oversize_pattern.validate(),
        Err(ArlogError::InvalidInput {
            field: "custom_redact_patterns",
            ..
        })
    ));

    let bad_rotation = Config {
        log_rotation_bytes: MAX_LOG_ROTATION_BYTES + 1,
        ..Default::default()
    };
    assert!(matches!(
        bad_rotation.validate(),
        Err(ArlogError::InvalidInput {
            field: "log_rotation_bytes",
            ..
        })
    ));

    let bad_lock = Config {
        lock_timeout_secs: 0,
        ..Default::default()
    };
    assert!(matches!(
        bad_lock.validate(),
        Err(ArlogError::InvalidInput {
            field: "lock_timeout_secs",
            ..
        })
    ));

    let bad_schema = Config {
        schema_version: 2,
        ..Default::default()
    };
    assert!(matches!(
        bad_schema.validate(),
        Err(ArlogError::UnsupportedSchemaVersion {
            found: 2,
            expected: 1
        })
    ));
}

#[test]
fn rt_high2_secret_debug_redaction_and_event_zeroize() {
    let req = HumanRequestInput {
        request_id: "REQ-9".to_owned(),
        task: "Deploy".to_owned(),
        intent: A2HIntent::Authorize,
        question: Zeroizing::new("secret-token-sk-live-12345".to_owned()),
        options: vec![Zeroizing::new("super-secret-opt".to_owned())],
        blocking: true,
    };
    let req_dbg = format!("{req:?}");
    assert!(!req_dbg.contains("sk-live-12345"));
    assert!(!req_dbg.contains("super-secret-opt"));
    assert!(req_dbg.contains("[REDACTED_INPUT]"));

    let dec = HumanDecisionInput {
        request_id: Some("REQ-9".to_owned()),
        task: Some("Deploy".to_owned()),
        decision: Zeroizing::new("approve-with-key-999".to_owned()),
        rationale: Zeroizing::new("private-reason-888".to_owned()),
        authority_tier: AuthorityTier::HumanCli,
        supersedes_seq: None,
        is_proof_waiver: false,
        autonomous_grant_tasks: None,
        orchestration_mode: None,
    };
    let dec_dbg = format!("{dec:?}");
    assert!(!dec_dbg.contains("approve-with-key-999"));
    assert!(!dec_dbg.contains("private-reason-888"));
    assert!(dec_dbg.contains("[REDACTED_INPUT]"));

    let mut detail = EventDetail::Rationale {
        task: None,
        decision: "use fallback".to_owned(),
        reason: "postgres://user:pass@db".to_owned(),
    };
    detail.zeroize_sensitive();
    assert_eq!(
        detail,
        EventDetail::Rationale {
            task: None,
            decision: String::new(),
            reason: String::new(),
        }
    );
}

#[test]
fn rt_high3_envelope_hash_and_identifier_bounds() {
    let mut huge_prev = make_event(
        1,
        EventDetail::Intent {
            goal: "ok".to_owned(),
            cleared: false,
        },
    );
    huge_prev.prev_hash = "a".repeat(MAX_ID_BYTES + 1);
    assert!(matches!(
        huge_prev.validate_envelope(),
        Err(ArlogError::InvalidInput {
            field: "prev_hash",
            ..
        })
    ));

    let mut bad_hash = make_event(
        1,
        EventDetail::Intent {
            goal: "ok".to_owned(),
            cleared: false,
        },
    );
    bad_hash.hash = "abc\ndef".to_owned();
    assert!(matches!(
        bad_hash.validate_envelope(),
        Err(ArlogError::InvalidInput { field: "hash", .. })
    ));

    let mut ctrl_actor = make_event(
        1,
        EventDetail::Intent {
            goal: "ok".to_owned(),
            cleared: false,
        },
    );
    ctrl_actor.actor = "agent\0evil".to_owned();
    assert!(matches!(
        ctrl_actor.validate_envelope(),
        Err(ArlogError::InvalidInput { field: "actor", .. })
    ));
}

#[test]
fn rt_med1_illegal_domain_states_rejected() {
    // Zero seq completion evidence
    let zero_ev = EventDetail::StateUpdate {
        task: "Fix".to_owned(),
        status: TaskStatus::Completed,
        evidence: Some(CompletionEvidence::Proof { seq: 0 }),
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
    };
    assert!(matches!(
        zero_ev.validate(),
        Err(ArlogError::InvalidCompletionEvidence { .. })
    ));

    // Self-referential or future completion evidence
    let self_ref = make_event(
        10,
        EventDetail::StateUpdate {
            task: "Fix".to_owned(),
            status: TaskStatus::Completed,
            evidence: Some(CompletionEvidence::Proof { seq: 10 }),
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
    );
    assert!(matches!(
        self_ref.validate_envelope(),
        Err(ArlogError::InvalidCompletionEvidence { .. })
    ));

    // AgentRecorded cannot issue proof waiver
    let agent_waiver = EventDetail::HumanDecision {
        request_id: None,
        task: Some("Docs".to_owned()),
        decision: "waive".to_owned(),
        rationale: "no test".to_owned(),
        authority_tier: AuthorityTier::AgentRecorded,
        session_id: "s1".to_owned(),
        supersedes_seq: None,
        is_proof_waiver: true,
        autonomous_grant_tasks: None,
        orchestration_mode: None,
    };
    assert!(matches!(
        agent_waiver.validate(),
        Err(ArlogError::UnauthorizedAuthority {
            required: AuthorityTier::HumanCli,
            actual: AuthorityTier::AgentRecorded
        })
    ));

    // Waiver without target task rejected
    let taskless_waiver = EventDetail::HumanDecision {
        request_id: None,
        task: None,
        decision: "waive".to_owned(),
        rationale: "no test".to_owned(),
        authority_tier: AuthorityTier::HumanCli,
        session_id: "s1".to_owned(),
        supersedes_seq: None,
        is_proof_waiver: true,
        autonomous_grant_tasks: None,
        orchestration_mode: None,
    };
    assert!(matches!(
        taskless_waiver.validate(),
        Err(ArlogError::InvalidInput { field: "task", .. })
    ));

    // Non-blocking AUTHORIZE / ESCALATE rejected
    for intent in [A2HIntent::Authorize, A2HIntent::Escalate] {
        let non_blocking = EventDetail::HumanRequest {
            request_id: "REQ-1".to_owned(),
            task: "Deploy".to_owned(),
            intent,
            question: "Proceed?".to_owned(),
            options: vec![],
            blocking: false,
        };
        assert!(matches!(
            non_blocking.validate(),
            Err(ArlogError::InvalidInput {
                field: "blocking",
                ..
            })
        ));
    }

    // Empty ToolCall.tool and FileDiff.path rejected
    let empty_tool = EventDetail::ToolCall {
        tool: String::new(),
        target: None,
        cmd: None,
        exit_code: None,
        summary: "ran".to_owned(),
        err: None,
    };
    assert!(matches!(
        empty_tool.validate(),
        Err(ArlogError::InvalidInput { field: "tool", .. })
    ));

    let empty_path = EventDetail::FileDiff {
        task: None,
        path: String::new(),
        paths: Vec::new(),
        added: 1,
        removed: 0,
        summary: "edit".to_owned(),
    };
    assert!(matches!(
        empty_path.validate(),
        Err(ArlogError::InvalidInput { field: "path", .. })
    ));
}

#[test]
fn rt_med2_fork_validation_rejects_missing_or_mismatched_seq() {
    let mut base = SessionState::new_root("s1", DEFAULT_BRANCH);
    base.last_seq = 10;

    let missing_seq = BranchMeta {
        session_id: "s1".to_owned(),
        parent_session: None,
        branch: "fork-a".to_owned(),
        parent_branch: Some(DEFAULT_BRANCH.to_owned()),
        fork_seq: None,
        anchor_hash: "abc".to_owned(),
    };
    assert!(matches!(
        SessionState::from_fork(&missing_seq, &base),
        Err(ArlogError::InvalidInput {
            field: "fork_seq",
            ..
        })
    ));

    let mismatched_seq = BranchMeta {
        session_id: "s1".to_owned(),
        parent_session: None,
        branch: "fork-a".to_owned(),
        parent_branch: Some(DEFAULT_BRANCH.to_owned()),
        fork_seq: Some(5),
        anchor_hash: "abc".to_owned(),
    };
    assert!(matches!(
        SessionState::from_fork(&mismatched_seq, &base),
        Err(ArlogError::InvalidInput {
            field: "fork_seq",
            ..
        })
    ));
}

/// Slice 12 O1: Reducer tracks `failed_proofs`, `last_updated_seq`, UTF-8 bounded decision `summary`,
/// and legacy v1 `state.json` lacking the new fields deserializes cleanly via defaults.
#[test]
fn o1_reducer_tracks_failed_proofs_recency_and_decision_summary() {
    use arlog::core::domain::MAX_DECISION_SUMMARY_BYTES;

    let mut state = SessionState::new_root("2026-12-04-001", "main");

    let red_ev = Event {
        schema_version: SCHEMA_VERSION_V1,
        id: "01ARZ3NDEKTSV4RRFFQ69G0001".to_owned(),
        seq: 1,
        ts: "2026-12-04T10:00:00Z".to_owned(),
        session: "2026-12-04-001".to_owned(),
        branch: "main".to_owned(),
        actor: "arlog-verifier".to_owned(),
        model_id: None,
        role: None,
        prev_hash: GENESIS_HASH.to_owned(),
        hash: "1".repeat(64),
        detail: EventDetail::Proof {
            task: "slice-12".to_owned(),
            cmd: "cargo test".to_owned(),
            exit_code: 101,
            stage: ProofStage::Red,
            output_snippet: "failed".to_owned(),
            verified_by_os: true,
            duration_ms: None,
            output_bytes: None,
            output_blake3: None,
            git_state: None,
        },
    };
    state.apply_event(&red_ev);

    let green_ev = Event {
        schema_version: SCHEMA_VERSION_V1,
        id: "01ARZ3NDEKTSV4RRFFQ69G0002".to_owned(),
        seq: 2,
        ts: "2026-12-04T10:01:00Z".to_owned(),
        session: "2026-12-04-001".to_owned(),
        branch: "main".to_owned(),
        actor: "arlog-verifier".to_owned(),
        model_id: None,
        role: None,
        prev_hash: "1".repeat(64),
        hash: "2".repeat(64),
        detail: EventDetail::Proof {
            task: "slice-12".to_owned(),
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
    state.apply_event(&green_ev);

    let rec = state.tasks.get("slice-12").expect("task present");
    assert_eq!(rec.attempts, 2);
    assert_eq!(rec.failed_proofs, 1);
    assert_eq!(rec.last_updated_seq, 2);

    // Multi-byte UTF-8 decision > 256 bytes truncates cleanly on char boundary
    let long_thai_decision = "ก".repeat(120); // 360 bytes
    let dec_ev = Event {
        schema_version: SCHEMA_VERSION_V1,
        id: "01ARZ3NDEKTSV4RRFFQ69G0003".to_owned(),
        seq: 3,
        ts: "2026-12-04T10:02:00Z".to_owned(),
        session: "2026-12-04-001".to_owned(),
        branch: "main".to_owned(),
        actor: "dev".to_owned(),
        model_id: None,
        role: None,
        prev_hash: "2".repeat(64),
        hash: "3".repeat(64),
        detail: EventDetail::HumanDecision {
            request_id: None,
            task: Some("slice-12".to_owned()),
            decision: long_thai_decision,
            rationale: "Keep UTF-8 safe".to_owned(),
            authority_tier: AuthorityTier::HumanCli,
            session_id: "2026-12-04-001".to_owned(),
            supersedes_seq: None,
            is_proof_waiver: false,
            autonomous_grant_tasks: None,
            orchestration_mode: None,
        },
    };
    state.apply_event(&dec_ev);

    let dec = state.decisions.get(&3).expect("decision present");
    let summary = dec.summary.as_deref().expect("summary stored");
    assert!(summary.len() <= MAX_DECISION_SUMMARY_BYTES);
    assert!(summary.ends_with("..."));

    // Legacy v1 state.json missing `failed_proofs`, `last_updated_seq`, and `summary`
    let legacy_json = r#"{
        "schema_version": 1,
        "session_id": "2026-12-02-001",
        "branch": "main",
        "parent_branch": null,
        "fork_seq": null,
        "anchor_hash": "GENESIS",
        "last_seq": 10,
        "last_hash": "abc",
        "current_goal": "Legacy check",
        "tasks": {
            "legacy-task": {
                "status": "COMPLETED",
                "latest_proof_seq": 9,
                "latest_proof_stage": "GREEN",
                "latest_proof_verified": true,
                "latest_rationale_seq": null,
                "modified_files": [],
                "attempts": 5,
                "last_error": null,
                "completion_evidence": { "kind": "proof", "seq": 9 }
            }
        },
        "pending_gates": {},
        "decisions": {
            "3": {
                "seq": 3,
                "request_id": null,
                "task": null,
                "authority_tier": "AGENT_RECORDED",
                "session_id": "2026-12-02-001",
                "is_proof_waiver": false,
                "superseded_by": null
            }
        },
        "sae_windows": {},
        "halted": false,
        "halt_reason": null
    }"#;
    let parsed: SessionState =
        serde_json::from_str(legacy_json).expect("legacy v1 state.json must deserialize");
    let legacy_task = parsed.tasks.get("legacy-task").unwrap();
    assert_eq!(legacy_task.attempts, 5);
    assert_eq!(legacy_task.failed_proofs, 0);
    assert_eq!(legacy_task.last_failed_proof_seq, None);
    assert_eq!(legacy_task.last_updated_seq, 0);
    assert_eq!(parsed.decisions.get(&3).unwrap().summary, None);
}

/// Slice 13 Oracle O1: Legacy v1 Proof BLAKE3 hash compatibility, Config proof_suites &
/// green_output_max_bytes bounds, CompletionEvidence::ProofSet bounds, and output_blake3 format.
#[test]
fn o1_v1_proof_hash_compat_and_proof_set_validation() {
    use arlog::adapters::outbound::Blake3Hasher;
    use arlog::core::domain::{
        MAX_PROOF_SET_SEQS, MAX_PROOF_SUITE_STEPS, MAX_PROOF_SUITES, ProofSuiteStep, VERIFIER_ACTOR,
    };

    // 1. Legacy v1 Proof JSON (lacking duration_ms / output_bytes / output_blake3)
    //    must deserialize cleanly and preserve canonical BLAKE3 hash parity.
    let v1_detail_json = r#"{"type":"proof","payload":{"task":"legacy-t","cmd":"cargo test","exit_code":0,"stage":"GREEN","output_snippet":"ok","verified_by_os":true}}"#;
    let detail: EventDetail = serde_json::from_str(v1_detail_json).expect("v1 proof detail");
    // Re-serialization must NOT inject null/zero duration_ms/output_bytes/output_blake3
    let reserialized = serde_json::to_string(&detail).expect("reserialize v1 proof");
    assert_eq!(reserialized, v1_detail_json);

    let mut legacy_ev = Event {
        schema_version: SCHEMA_VERSION_V1,
        id: "01ARZ3NDEKTSV4RRFFQ69G0010".to_owned(),
        seq: 1,
        ts: "2026-12-02T10:00:00Z".to_owned(),
        session: "2026-12-02-001".to_owned(),
        branch: "main".to_owned(),
        actor: VERIFIER_ACTOR.to_owned(),
        model_id: None,
        role: None,
        prev_hash: GENESIS_HASH.to_owned(),
        hash: String::new(),
        detail,
    };
    let hasher = Blake3Hasher;
    legacy_ev.hash = hasher.compute_event_hash(&legacy_ev).expect("compute hash");
    let raw_event_json = serde_json::to_string(&legacy_ev).expect("serialize legacy event");
    assert!(!raw_event_json.contains("duration_ms"));
    assert!(!raw_event_json.contains("output_bytes"));
    assert!(!raw_event_json.contains("output_blake3"));
    let parsed_ev: Event = serde_json::from_str(&raw_event_json).expect("parse legacy event");
    assert!(
        hasher.verify_event_hash(&parsed_ev).expect("verify"),
        "v1 Proof event hash must verify identically"
    );

    // 2. Config validation for proof_suites and green_output_max_bytes
    let mut cfg = Config::default();
    cfg.proof_suites.insert(
        "quality-gates".to_owned(),
        vec![ProofSuiteStep {
            program: "cargo".to_owned(),
            args: vec!["test".to_owned(), "--all-targets".to_owned()],
            timeout_secs: Some(300),
        }],
    );
    cfg.green_output_max_bytes = Some(2048);
    assert!(cfg.validate().is_ok());

    // green_output_max_bytes == 0 (omit) and 16384 (max) are valid; 1..=255 and >16384 rejected
    cfg.green_output_max_bytes = Some(0);
    assert!(cfg.validate().is_ok());
    cfg.green_output_max_bytes = Some(MAX_PROOF_OUTPUT_BYTES);
    assert!(cfg.validate().is_ok());
    for bad_cap in [1usize, 128, 255, MAX_PROOF_OUTPUT_BYTES + 1] {
        cfg.green_output_max_bytes = Some(bad_cap);
        assert!(matches!(
            cfg.validate(),
            Err(ArlogError::InvalidInput {
                field: "green_output_max_bytes",
                ..
            })
        ));
    }
    cfg.green_output_max_bytes = None;

    // Shell wrappers forbidden in proof_suites
    for shell in ["sh", "/bin/bash", "env", "xargs", "powershell.exe"] {
        let mut bad_cfg = Config::default();
        bad_cfg.proof_suites.insert(
            "bad".to_owned(),
            vec![ProofSuiteStep {
                program: shell.to_owned(),
                args: vec!["-c".to_owned(), "echo hi".to_owned()],
                timeout_secs: None,
            }],
        );
        assert!(matches!(
            bad_cfg.validate(),
            Err(ArlogError::InvalidInput {
                field: "proof_suites",
                ..
            })
        ));
    }

    // Empty suite, >32 steps, >32 suites, whitespace in suite name rejected
    let mut empty_suite = Config::default();
    empty_suite.proof_suites.insert("empty".to_owned(), vec![]);
    assert!(empty_suite.validate().is_err());

    let mut ws_suite = Config::default();
    ws_suite.proof_suites.insert(
        "bad name".to_owned(),
        vec![ProofSuiteStep {
            program: "cargo".to_owned(),
            args: vec![],
            timeout_secs: None,
        }],
    );
    assert!(ws_suite.validate().is_err());

    let mut too_many_steps = Config::default();
    too_many_steps.proof_suites.insert(
        "many".to_owned(),
        vec![
            ProofSuiteStep {
                program: "cargo".to_owned(),
                args: vec![],
                timeout_secs: None,
            };
            MAX_PROOF_SUITE_STEPS + 1
        ],
    );
    assert!(too_many_steps.validate().is_err());

    let mut too_many_suites = Config::default();
    for i in 0..=MAX_PROOF_SUITES {
        too_many_suites.proof_suites.insert(
            format!("suite-{i}"),
            vec![ProofSuiteStep {
                program: "cargo".to_owned(),
                args: vec![],
                timeout_secs: None,
            }],
        );
    }
    assert!(too_many_suites.validate().is_err());

    // 3. ProofSet validation bounds (empty, zero, duplicate, >32, forward seq)
    for bad_seqs in [
        vec![],
        vec![0],
        vec![1, 2, 1],
        (1..=(MAX_PROOF_SET_SEQS as u64 + 1)).collect(),
    ] {
        let su = EventDetail::StateUpdate {
            task: "t".to_owned(),
            status: TaskStatus::Completed,
            evidence: Some(CompletionEvidence::ProofSet { seqs: bad_seqs }),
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
        };
        assert!(matches!(
            su.validate(),
            Err(ArlogError::InvalidCompletionEvidence { .. })
        ));
    }

    let valid_set = EventDetail::StateUpdate {
        task: "t".to_owned(),
        status: TaskStatus::Completed,
        evidence: Some(CompletionEvidence::ProofSet {
            seqs: vec![2, 3, 4],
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
    };
    assert!(valid_set.validate().is_ok());

    // Forward seq in ProofSet rejected by validate_envelope
    let forward_ev = Event {
        schema_version: SCHEMA_VERSION_V1,
        id: "01ARZ3NDEKTSV4RRFFQ69G0011".to_owned(),
        seq: 4,
        ts: "2026-12-06T10:00:00Z".to_owned(),
        session: "2026-12-06-001".to_owned(),
        branch: "main".to_owned(),
        actor: "agent-1".to_owned(),
        model_id: None,
        role: None,
        prev_hash: GENESIS_HASH.to_owned(),
        hash: "a".repeat(64),
        detail: valid_set,
    };
    assert!(matches!(
        forward_ev.validate_envelope(),
        Err(ArlogError::InvalidCompletionEvidence { .. })
    ));

    // Malformed output_blake3 rejected
    for bad_hex in ["abc", &"Z".repeat(64), &"A".repeat(64)] {
        let bad_proof = EventDetail::Proof {
            task: "t".to_owned(),
            cmd: "cargo test".to_owned(),
            exit_code: 0,
            stage: ProofStage::Green,
            output_snippet: String::new(),
            verified_by_os: true,
            duration_ms: Some(10),
            output_bytes: Some(100),
            output_blake3: Some(bad_hex.to_owned()),
            git_state: None,
        };
        assert!(matches!(
            bad_proof.validate(),
            Err(ArlogError::InvalidInput {
                field: "output_blake3",
                ..
            })
        ));
    }
}

#[test]
fn s14_o1_cancelled_validation_and_intent_clear_bounds() {
    // Missing note on CANCELLED rejected
    let missing_note = EventDetail::StateUpdate {
        task: "old-task".to_owned(),
        status: TaskStatus::Cancelled,
        evidence: None,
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
    };
    assert!(matches!(
        missing_note.validate(),
        Err(ArlogError::InvalidInput { field: "note", .. })
    ));

    // Whitespace-only note on CANCELLED rejected
    let blank_note = EventDetail::StateUpdate {
        task: "old-task".to_owned(),
        status: TaskStatus::Cancelled,
        evidence: None,
        note: Some("  \t\n ".to_owned()),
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
    assert!(matches!(
        blank_note.validate(),
        Err(ArlogError::InvalidInput { field: "note", .. })
    ));

    // Evidence on CANCELLED rejected
    let with_ev = EventDetail::StateUpdate {
        task: "old-task".to_owned(),
        status: TaskStatus::Cancelled,
        evidence: Some(CompletionEvidence::Proof { seq: 1 }),
        note: Some("Pivoted away".to_owned()),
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
    assert!(matches!(
        with_ev.validate(),
        Err(ArlogError::InvalidCompletionEvidence { .. })
    ));

    // Valid CANCELLED passes
    let valid_cancelled = EventDetail::StateUpdate {
        task: "old-task".to_owned(),
        status: TaskStatus::Cancelled,
        evidence: None,
        note: Some("Superseded by v1.2 roadmap".to_owned()),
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
    assert!(valid_cancelled.validate().is_ok());

    // Cleared intent with non-empty goal rejected; empty goal accepted
    let bad_clear = EventDetail::Intent {
        goal: "still here".to_owned(),
        cleared: true,
    };
    assert!(matches!(
        bad_clear.validate(),
        Err(ArlogError::InvalidInput { field: "goal", .. })
    ));
    let good_clear = EventDetail::Intent {
        goal: String::new(),
        cleared: true,
    };
    assert!(good_clear.validate().is_ok());
}

#[test]
fn s14_o4_o5_rationale_filediff_artifacts_validation_and_reducer_wiring() {
    use arlog::core::domain::{
        MAX_ARTIFACT_PATH_BYTES, MAX_STATE_UPDATE_ARTIFACTS, MAX_TASK_MODIFIED_FILES,
    };

    // Invalid task identifiers on Rationale & FileDiff rejected
    let bad_rat = EventDetail::Rationale {
        task: Some("bad\x00task".to_owned()),
        decision: "d".to_owned(),
        reason: "r".to_owned(),
    };
    assert!(matches!(
        bad_rat.validate(),
        Err(ArlogError::InvalidInput { field: "task", .. })
    ));

    let bad_diff = EventDetail::FileDiff {
        task: Some(String::new()),
        path: "src/lib.rs".to_owned(),
        paths: Vec::new(),
        added: 1,
        removed: 0,
        summary: "edit".to_owned(),
    };
    assert!(matches!(
        bad_diff.validate(),
        Err(ArlogError::InvalidInput { field: "task", .. })
    ));

    // RT-HIGH-1: Oversized FileDiff.path (>512 B) rejected to prevent state.json amplification
    let huge_diff_path = EventDetail::FileDiff {
        task: Some("t1".to_owned()),
        path: "a".repeat(MAX_ARTIFACT_PATH_BYTES + 1),
        paths: Vec::new(),
        added: 1,
        removed: 0,
        summary: "edit".to_owned(),
    };
    assert!(matches!(
        huge_diff_path.validate(),
        Err(ArlogError::InvalidInput { field: "path", .. })
    ));

    // StateUpdate.artifacts bounds (>32 items, empty, >512 bytes, control char)
    let too_many_artifacts = EventDetail::StateUpdate {
        task: "t1".to_owned(),
        status: TaskStatus::InProgress,
        evidence: None,
        note: None,
        artifacts: (0..=MAX_STATE_UPDATE_ARTIFACTS)
            .map(|i| format!("src/f{i}.rs"))
            .collect(),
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
    assert!(matches!(
        too_many_artifacts.validate(),
        Err(ArlogError::InvalidInput {
            field: "artifacts",
            ..
        })
    ));

    for bad_art in [
        String::new(),
        "a".repeat(MAX_ARTIFACT_PATH_BYTES + 1),
        "src/\nfoo.rs".to_owned(),
    ] {
        let su = EventDetail::StateUpdate {
            task: "t1".to_owned(),
            status: TaskStatus::InProgress,
            evidence: None,
            note: None,
            artifacts: vec![bad_art],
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
        assert!(matches!(
            su.validate(),
            Err(ArlogError::InvalidInput {
                field: "artifacts",
                ..
            })
        ));
    }

    // Reducer wiring: Rationale.task preserves existing Pending status, sets latest_rationale_seq
    let mut state = SessionState::new_root("2026-12-06-001", "main");
    let mk = |seq: u64, detail: EventDetail| Event {
        schema_version: SCHEMA_VERSION_V1,
        id: format!("01ARZ3NDEKTSV4RRFFQ69G{seq:04}"),
        seq,
        ts: "2026-12-06T10:00:00Z".to_owned(),
        session: "2026-12-06-001".to_owned(),
        branch: "main".to_owned(),
        actor: "agent-1".to_owned(),
        model_id: None,
        role: None,
        prev_hash: GENESIS_HASH.to_owned(),
        hash: "a".repeat(64),
        detail,
    };

    state.apply_event(&mk(
        1,
        EventDetail::StateUpdate {
            task: "t1".to_owned(),
            status: TaskStatus::Pending,
            evidence: None,
            note: None,
            artifacts: vec!["docs/briefs/14.md".to_owned()],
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
    ));
    state.apply_event(&mk(
        2,
        EventDetail::Rationale {
            task: Some("t1".to_owned()),
            decision: "Freeze brief".to_owned(),
            reason: "All axes settled".to_owned(),
        },
    ));
    // Duplicate FileDiff path and StateUpdate artifact deduplicate cleanly
    state.apply_event(&mk(
        3,
        EventDetail::FileDiff {
            task: Some("t1".to_owned()),
            path: "src/a.rs".to_owned(),
            paths: Vec::new(),
            added: 10,
            removed: 2,
            summary: "init".to_owned(),
        },
    ));
    state.apply_event(&mk(
        4,
        EventDetail::FileDiff {
            task: Some("t1".to_owned()),
            path: "src/a.rs".to_owned(),
            paths: Vec::new(),
            added: 1,
            removed: 0,
            summary: "dup".to_owned(),
        },
    ));

    let rec = state.tasks.get("t1").expect("t1");
    assert_eq!(rec.status, TaskStatus::Pending);
    assert_eq!(rec.latest_rationale_seq, Some(2));
    assert_eq!(rec.last_updated_seq, 4);
    assert_eq!(
        rec.modified_files,
        vec!["docs/briefs/14.md".to_owned(), "src/a.rs".to_owned()]
    );

    // Cap modified_files at MAX_TASK_MODIFIED_FILES (64) across 80 distinct paths
    for i in 0..80u64 {
        state.apply_event(&mk(
            10 + i,
            EventDetail::FileDiff {
                task: Some("t-cap".to_owned()),
                path: format!("src/mod_{i}.rs"),
                paths: Vec::new(),
                added: 1,
                removed: 0,
                summary: "touch".to_owned(),
            },
        ));
    }
    let cap_rec = state.tasks.get("t-cap").expect("t-cap");
    assert_eq!(cap_rec.modified_files.len(), MAX_TASK_MODIFIED_FILES);
    assert_eq!(cap_rec.modified_files[0], "src/mod_0.rs");
    assert_eq!(cap_rec.modified_files[63], "src/mod_63.rs");

    // Cancelled clears prior completion_evidence and stays Cancelled on blocking HumanRequest
    state.apply_event(&mk(
        100,
        EventDetail::StateUpdate {
            task: "t-done".to_owned(),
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
    ));
    assert!(
        state
            .tasks
            .get("t-done")
            .unwrap()
            .completion_evidence
            .is_some()
    );
    state.apply_event(&mk(
        101,
        EventDetail::StateUpdate {
            task: "t-done".to_owned(),
            status: TaskStatus::Cancelled,
            evidence: None,
            note: Some("Reverted feature".to_owned()),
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
    ));
    assert_eq!(
        state.tasks.get("t-done").unwrap().status,
        TaskStatus::Cancelled
    );
    assert_eq!(state.tasks.get("t-done").unwrap().completion_evidence, None);

    state.apply_event(&mk(
        102,
        EventDetail::HumanRequest {
            request_id: "REQ-AFTER-CANCEL".to_owned(),
            task: "t-done".to_owned(),
            intent: A2HIntent::Authorize,
            question: "Still cancelled?".to_owned(),
            options: vec!["Yes".to_owned()],
            blocking: true,
        },
    ));
    assert_eq!(
        state.tasks.get("t-done").unwrap().status,
        TaskStatus::Cancelled
    );
}

#[test]
fn s14_o8_v1_blake3_hash_backward_compatibility() {
    use arlog::adapters::outbound::Blake3Hasher;
    use arlog::core::ports::Hasher;

    let hasher = Blake3Hasher;

    let legacy_jsons = [
        r#"{"schema_version":1,"id":"01ARZ3NDEKTSV4RRFFQ69G5FAV","seq":1,"ts":"2026-12-06T00:00:00Z","session":"2026-12-06-001","branch":"main","actor":"human-cli","prev_hash":"GENESIS","hash":"","type":"intent","payload":{"goal":"Ship v1"}}"#,
        r#"{"schema_version":1,"id":"01ARZ3NDEKTSV4RRFFQ69G5FAW","seq":2,"ts":"2026-12-06T00:00:01Z","session":"2026-12-06-001","branch":"main","actor":"agent-1","prev_hash":"abc","hash":"","type":"rationale","payload":{"decision":"D","reason":"R"}}"#,
        r#"{"schema_version":1,"id":"01ARZ3NDEKTSV4RRFFQ69G5FAX","seq":3,"ts":"2026-12-06T00:00:02Z","session":"2026-12-06-001","branch":"main","actor":"agent-1","prev_hash":"def","hash":"","type":"file_diff","payload":{"path":"src/lib.rs","added":5,"removed":1,"summary":"update"}}"#,
        r#"{"schema_version":1,"id":"01ARZ3NDEKTSV4RRFFQ69G5FAY","seq":4,"ts":"2026-12-06T00:00:03Z","session":"2026-12-06-001","branch":"main","actor":"agent-1","prev_hash":"ghi","hash":"","type":"state_update","payload":{"task":"t1","status":"IN_PROGRESS","evidence":null,"note":null}}"#,
    ];

    for raw in legacy_jsons {
        let ev: Event = serde_json::from_str(raw).expect("deserialize legacy v1 event");
        let reserialized = serde_json::to_string(&ev).expect("reserialize");
        assert_eq!(reserialized, raw, "must not emit absent Slice 14 fields");
        assert!(!reserialized.contains("\"cleared\""));
        assert!(!reserialized.contains("\"artifacts\""));

        let h1 = hasher.compute_event_hash(&ev).expect("hash");
        let ev_again: Event = serde_json::from_str(&reserialized).unwrap();
        let h2 = hasher.compute_event_hash(&ev_again).expect("hash2");
        assert_eq!(h1, h2);
    }
}
