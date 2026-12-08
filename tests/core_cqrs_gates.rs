use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use arlog::ArlogError;
use arlog::adapters::outbound::{
    Blake3Hasher, FileStore, OsProofVerifier, RegexRedactor, SystemClock,
};
use arlog::core::domain::{
    A2HIntent, AllowlistRule, AuthorityTier, BranchMeta, CompletionEvidence, Event, EventDetail,
    HumanDecisionInput, HumanRequestInput, MAX_EVENT_BYTES, ProofExecutionResult, ProofStage,
    SecurityViolation, SessionState, TaskStatus, VERIFIER_ACTOR,
};
use arlog::core::ports::{
    Clock, CommandPort, Hasher, LedgerStore, LedgerWriteTx, Projector, ProofRunner, QueryPort,
    Redactor,
};
use arlog::core::services::{
    CommandService, MAX_HANDOFF_TAIL_LIMIT, MAX_RAW_INPUT_BYTES, MAX_RECENT_EVENTS_LIMIT,
    QueryService, verify_event_chain,
};
use tempfile::TempDir;
use zeroize::Zeroizing;

// ============================================================================
// Deterministic In-Memory Test Doubles (for O1–O7)
// ============================================================================

struct FakeClock {
    unix_secs: AtomicU64,
    counter: AtomicU64,
}

impl FakeClock {
    fn new(start_secs: u64) -> Self {
        Self {
            unix_secs: AtomicU64::new(start_secs),
            counter: AtomicU64::new(1),
        }
    }

    fn advance(&self, delta_secs: u64) {
        self.unix_secs.fetch_add(delta_secs, Ordering::SeqCst);
    }
}

impl Clock for FakeClock {
    fn new_ulid(&self) -> String {
        let n = self.counter.fetch_add(1, Ordering::SeqCst);
        format!("01ARZ3NDEKTSV4RRFF{:08}", n)
    }

    fn utc_rfc3339(&self) -> String {
        "2026-10-21T14:20:15Z".to_owned()
    }

    fn unix_secs(&self) -> u64 {
        self.unix_secs.load(Ordering::SeqCst)
    }
}

struct FakeProjector;

impl Projector for FakeProjector {
    fn to_markdown_session(&self, state: &SessionState, events: &[Event]) -> String {
        format!("md:{}:{}", state.branch, events.len())
    }

    fn to_compact_handoff(&self, state: &SessionState, delta: &[Event]) -> String {
        format!(
            "handoff:branch={}:seq={}:delta={}",
            state.branch,
            state.last_seq,
            delta.len()
        )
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
        Ok(format!("task_handoff:{}:{task}", state.branch))
    }

    fn to_dashboard(&self, state: &SessionState) -> String {
        format!("dash:{}", state.branch)
    }
}

#[derive(Clone)]
enum MockProofOutcome {
    Result(ProofExecutionResult),
    AllowlistDenied(String),
    ExecutionFailed(String, String),
}

struct FakeProofRunner {
    outcome: Mutex<MockProofOutcome>,
    queue: Mutex<std::collections::VecDeque<MockProofOutcome>>,
    calls: AtomicUsize,
}

impl FakeProofRunner {
    fn new(outcome: MockProofOutcome) -> Self {
        Self {
            outcome: Mutex::new(outcome),
            queue: Mutex::new(std::collections::VecDeque::new()),
            calls: AtomicUsize::new(0),
        }
    }

    fn set_outcome(&self, outcome: MockProofOutcome) {
        *self.outcome.lock().expect("lock") = outcome;
    }

    fn push_outcomes(&self, outcomes: impl IntoIterator<Item = MockProofOutcome>) {
        let mut q = self.queue.lock().expect("lock");
        q.extend(outcomes);
    }

    fn call_count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl ProofRunner for FakeProofRunner {
    fn execute_proof(
        &self,
        _program: &str,
        _args: &[&str],
        _timeout_secs: u64,
        _max_output_bytes: usize,
    ) -> Result<ProofExecutionResult, ArlogError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let next = self
            .queue
            .lock()
            .expect("lock")
            .pop_front()
            .unwrap_or_else(|| self.outcome.lock().expect("lock").clone());
        match next {
            MockProofOutcome::Result(res) => Ok(res),
            MockProofOutcome::AllowlistDenied(cmd) => Err(ArlogError::AllowlistDenied { cmd }),
            MockProofOutcome::ExecutionFailed(cmd, reason) => {
                Err(ArlogError::ProofExecutionFailed { cmd, reason })
            }
        }
    }
}

#[derive(Clone)]
struct MemBranch {
    meta: BranchMeta,
    state: SessionState,
    events: Vec<Event>,
}

struct MemStoreInner {
    initialized: bool,
    session_id: String,
    branches: BTreeMap<String, MemBranch>,
}

struct MemStore {
    inner: Mutex<MemStoreInner>,
}

impl MemStore {
    fn new() -> Self {
        Self {
            inner: Mutex::new(MemStoreInner {
                initialized: false,
                session_id: "2026-10-21-001".to_owned(),
                branches: BTreeMap::new(),
            }),
        }
    }

    fn halt_branch(&self, branch: &str, reason: &str) {
        let mut inner = self.inner.lock().expect("lock");
        let b = inner.branches.get_mut(branch).expect("branch exists");
        b.state.halted = true;
        b.state.halt_reason = Some(reason.to_owned());
    }

    fn tamper_event_goal(&self, branch: &str, seq: u64, new_goal: &str) {
        let mut inner = self.inner.lock().expect("lock");
        let b = inner.branches.get_mut(branch).expect("branch exists");
        let ev = b
            .events
            .iter_mut()
            .find(|e| e.seq == seq)
            .expect("event exists");
        ev.detail = EventDetail::Intent {
            goal: new_goal.to_owned(),
            cleared: false,
        };
    }

    fn resolve_chain(inner: &MemStoreInner, branch: &str) -> Result<Vec<Event>, ArlogError> {
        let b = inner
            .branches
            .get(branch)
            .ok_or_else(|| ArlogError::BranchNotFound {
                branch: branch.to_owned(),
            })?;
        let mut chain =
            if let (Some(parent), Some(fork_seq)) = (&b.meta.parent_branch, b.meta.fork_seq) {
                Self::resolve_chain(inner, parent)?
                    .into_iter()
                    .filter(|e| e.seq <= fork_seq)
                    .collect::<Vec<_>>()
            } else {
                Vec::new()
            };
        chain.extend(b.events.iter().cloned());
        Ok(chain)
    }
}

struct MemWriteTx<'a> {
    store: &'a MemStore,
    session_id: String,
    branch: String,
}

impl LedgerWriteTx for MemWriteTx<'_> {
    fn session_id(&self) -> &str {
        &self.session_id
    }

    fn branch(&self) -> &str {
        &self.branch
    }

    fn load_state(&mut self) -> Result<SessionState, ArlogError> {
        let inner = self.store.inner.lock().expect("lock");
        inner
            .branches
            .get(&self.branch)
            .map(|b| b.state.clone())
            .ok_or_else(|| ArlogError::BranchNotFound {
                branch: self.branch.clone(),
            })
    }

    fn read_event(&mut self, seq: u64) -> Result<Option<Event>, ArlogError> {
        let inner = self.store.inner.lock().expect("lock");
        let chain = MemStore::resolve_chain(&inner, &self.branch)?;
        Ok(chain.into_iter().find(|e| e.seq == seq))
    }

    fn append_event(&mut self, event: &Event, serialized_line: &[u8]) -> Result<(), ArlogError> {
        assert!(serialized_line.len() <= MAX_EVENT_BYTES);
        let mut inner = self.store.inner.lock().expect("lock");
        let b = inner
            .branches
            .get_mut(&self.branch)
            .ok_or_else(|| ArlogError::BranchNotFound {
                branch: self.branch.clone(),
            })?;
        b.events.push(event.clone());
        Ok(())
    }

    fn save_state(&mut self, state: &SessionState) -> Result<(), ArlogError> {
        let mut inner = self.store.inner.lock().expect("lock");
        let b = inner
            .branches
            .get_mut(&self.branch)
            .ok_or_else(|| ArlogError::BranchNotFound {
                branch: self.branch.clone(),
            })?;
        b.state = state.clone();
        Ok(())
    }

    fn create_fork(
        &mut self,
        meta: &BranchMeta,
        initial_state: &SessionState,
    ) -> Result<(), ArlogError> {
        let mut inner = self.store.inner.lock().expect("lock");
        if inner.branches.contains_key(&meta.branch) {
            return Err(ArlogError::BranchAlreadyExists {
                branch: meta.branch.clone(),
            });
        }
        inner.branches.insert(
            meta.branch.clone(),
            MemBranch {
                meta: meta.clone(),
                state: initial_state.clone(),
                events: Vec::new(),
            },
        );
        Ok(())
    }
}

impl LedgerStore for MemStore {
    type WriteTx<'a>
        = MemWriteTx<'a>
    where
        Self: 'a;

    fn init(&self) -> Result<(), ArlogError> {
        let mut inner = self.inner.lock().expect("lock");
        if inner.initialized {
            return Err(ArlogError::AlreadyInitialized);
        }
        inner.initialized = true;
        let sid = inner.session_id.clone();
        inner.branches.insert(
            "main".to_owned(),
            MemBranch {
                meta: BranchMeta {
                    session_id: sid.clone(),
                    parent_session: None,
                    branch: "main".to_owned(),
                    parent_branch: None,
                    fork_seq: None,
                    anchor_hash: "GENESIS".to_owned(),
                },
                state: SessionState::new_root(sid, "main"),
                events: Vec::new(),
            },
        );
        Ok(())
    }

    fn with_write_tx<F, R>(&self, branch: &str, f: F) -> Result<R, ArlogError>
    where
        F: FnOnce(&mut Self::WriteTx<'_>) -> Result<R, ArlogError>,
    {
        let session_id = {
            let inner = self.inner.lock().expect("lock");
            if !inner.initialized {
                return Err(ArlogError::NotInitialized);
            }
            if !inner.branches.contains_key(branch) {
                return Err(ArlogError::BranchNotFound {
                    branch: branch.to_owned(),
                });
            }
            inner.session_id.clone()
        };
        let mut tx = MemWriteTx {
            store: self,
            session_id,
            branch: branch.to_owned(),
        };
        f(&mut tx)
    }

    fn with_unhalt_tx<F, R>(&self, branch: &str, f: F) -> Result<R, ArlogError>
    where
        F: FnOnce(&mut Self::WriteTx<'_>, SessionState) -> Result<R, ArlogError>,
    {
        let (session_id, mut state) = {
            let inner = self.inner.lock().expect("lock");
            if !inner.initialized {
                return Err(ArlogError::NotInitialized);
            }
            let b = inner
                .branches
                .get(branch)
                .ok_or_else(|| ArlogError::BranchNotFound {
                    branch: branch.to_owned(),
                })?;
            if !b.state.halted {
                return Err(ArlogError::InvalidInput {
                    field: "branch",
                    reason: "branch is not halted",
                });
            }
            (inner.session_id.clone(), b.state.clone())
        };
        state.halted = false;
        state.halt_reason = None;
        let mut tx = MemWriteTx {
            store: self,
            session_id,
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
        let all = self.read_all(branch)?;
        let filtered: Vec<Event> = match since_seq {
            Some(since) => all.into_iter().filter(|e| e.seq > since).collect(),
            None => all,
        };
        let start = filtered.len().saturating_sub(limit);
        Ok(filtered[start..].to_vec())
    }

    fn read_all(&self, branch: &str) -> Result<Vec<Event>, ArlogError> {
        let inner = self.inner.lock().expect("lock");
        if !inner.initialized {
            return Err(ArlogError::NotInitialized);
        }
        MemStore::resolve_chain(&inner, branch)
    }

    fn load_state(&self, branch: &str) -> Result<SessionState, ArlogError> {
        let inner = self.inner.lock().expect("lock");
        if !inner.initialized {
            return Err(ArlogError::NotInitialized);
        }
        inner
            .branches
            .get(branch)
            .map(|b| b.state.clone())
            .ok_or_else(|| ArlogError::BranchNotFound {
                branch: branch.to_owned(),
            })
    }

    fn list_branches(&self) -> Result<Vec<String>, ArlogError> {
        let inner = self.inner.lock().expect("lock");
        if !inner.initialized {
            return Err(ArlogError::NotInitialized);
        }
        Ok(inner.branches.keys().cloned().collect())
    }

    fn active_session_and_branch(&self) -> Result<(String, String), ArlogError> {
        let inner = self.inner.lock().expect("lock");
        if !inner.initialized {
            return Err(ArlogError::NotInitialized);
        }
        Ok((inner.session_id.clone(), "main".to_owned()))
    }
}

type TestCommandService = CommandService<
    Arc<MemStore>,
    Arc<FakeClock>,
    Arc<RegexRedactor>,
    Arc<Blake3Hasher>,
    Arc<FakeProofRunner>,
>;

struct TestRig {
    store: Arc<MemStore>,
    clock: Arc<FakeClock>,
    runner: Arc<FakeProofRunner>,
    cmd: TestCommandService,
    query: QueryService<Arc<MemStore>, Arc<Blake3Hasher>, FakeProjector>,
}

fn new_rig() -> TestRig {
    let store = Arc::new(MemStore::new());
    let clock = Arc::new(FakeClock::new(1_700_000_000));
    let redactor = Arc::new(RegexRedactor::new(&[]).expect("redactor"));
    let hasher = Arc::new(Blake3Hasher);
    let runner = Arc::new(FakeProofRunner::new(MockProofOutcome::Result(
        ProofExecutionResult {
            exit_code: 0,
            output_snippet: "ok".to_owned(),
            timed_out: false,
            truncated: false,
            duration_ms: 5,
            output_bytes: 2,
            output_blake3: None,
        },
    )));

    let cmd = CommandService::new(
        Arc::clone(&store),
        Arc::clone(&clock),
        Arc::clone(&redactor),
        Arc::clone(&hasher),
        Arc::clone(&runner),
    );
    let query = QueryService::new(Arc::clone(&store), Arc::clone(&hasher), FakeProjector);
    cmd.init_workspace().expect("init");

    TestRig {
        store,
        clock,
        runner,
        cmd,
        query,
    }
}

// ============================================================================
// Acceptance Oracles O1–O8
// ============================================================================

#[test]
fn o1_proof_gated_completion_toolcall_staleness_and_blocking_gate() {
    let rig = new_rig();

    // Self-reported ToolCall (seq 1)
    let tc = rig
        .cmd
        .append_event(
            "main",
            "agent-1",
            AuthorityTier::AgentRecorded,
            EventDetail::ToolCall {
                tool: "cargo".to_owned(),
                target: None,
                cmd: Some("cargo test".to_owned()),
                exit_code: Some(0),
                summary: "tests passed".to_owned(),
                err: None,
            },
        )
        .expect("tool call recorded");

    // 1. No evidence -> MissingVerificationProof
    assert!(matches!(
        rig.cmd.append_event(
            "main",
            "agent-1",
            AuthorityTier::AgentRecorded,
            EventDetail::StateUpdate {
                task: "task-a".to_owned(),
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
            },
        ),
        Err(ArlogError::MissingVerificationProof { .. })
    ));

    // 2. Citing self-reported ToolCall -> InvalidCompletionEvidence
    assert!(matches!(
        rig.cmd.append_event(
            "main",
            "agent-1",
            AuthorityTier::AgentRecorded,
            EventDetail::StateUpdate {
                task: "task-a".to_owned(),
                status: TaskStatus::Completed,
                evidence: Some(CompletionEvidence::Proof { seq: tc.seq }),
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
        Err(ArlogError::InvalidCompletionEvidence { .. })
    ));

    // 3. Citing a RED proof -> InvalidCompletionEvidence
    rig.runner
        .set_outcome(MockProofOutcome::Result(ProofExecutionResult {
            exit_code: 101,
            output_snippet: "failed".to_owned(),
            timed_out: false,
            truncated: false,
            duration_ms: 10,
            output_bytes: 6,
            output_blake3: None,
        }));
    let red_ev = rig
        .cmd
        .run_proof("main", "task-a", "cargo", &["test"])
        .expect("red proof");
    assert!(matches!(
        rig.cmd.append_event(
            "main",
            "agent-1",
            AuthorityTier::AgentRecorded,
            EventDetail::StateUpdate {
                task: "task-a".to_owned(),
                status: TaskStatus::Completed,
                evidence: Some(CompletionEvidence::Proof { seq: red_ev.seq }),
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
        Err(ArlogError::InvalidCompletionEvidence { .. })
    ));

    // 4. Run GREEN proof for task-a -> then cite it for task-b (wrong task) -> rejected
    rig.runner
        .set_outcome(MockProofOutcome::Result(ProofExecutionResult {
            exit_code: 0,
            output_snippet: "ok".to_owned(),
            timed_out: false,
            truncated: false,
            duration_ms: 12,
            output_bytes: 2,
            output_blake3: None,
        }));
    let green_ev = rig
        .cmd
        .run_proof("main", "task-a", "cargo", &["test"])
        .expect("green proof");
    assert!(matches!(
        rig.cmd.append_event(
            "main",
            "agent-1",
            AuthorityTier::AgentRecorded,
            EventDetail::StateUpdate {
                task: "task-b".to_owned(),
                status: TaskStatus::Completed,
                evidence: Some(CompletionEvidence::Proof { seq: green_ev.seq }),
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
        Err(ArlogError::InvalidCompletionEvidence { .. })
    ));

    // 5. Run a newer RED proof for task-a -> old GREEN proof becomes stale -> rejected
    rig.runner
        .set_outcome(MockProofOutcome::Result(ProofExecutionResult {
            exit_code: 1,
            output_snippet: "regression".to_owned(),
            timed_out: false,
            truncated: false,
            duration_ms: 8,
            output_bytes: 10,
            output_blake3: None,
        }));
    let _newer_red = rig
        .cmd
        .run_proof("main", "task-a", "cargo", &["test"])
        .expect("newer red");
    assert!(matches!(
        rig.cmd.append_event(
            "main",
            "agent-1",
            AuthorityTier::AgentRecorded,
            EventDetail::StateUpdate {
                task: "task-a".to_owned(),
                status: TaskStatus::Completed,
                evidence: Some(CompletionEvidence::Proof { seq: green_ev.seq }),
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
        Err(ArlogError::InvalidCompletionEvidence { .. })
    ));

    // 6. Fresh GREEN proof + pending blocking gate -> TaskBlockedByHumanGate
    rig.runner
        .set_outcome(MockProofOutcome::Result(ProofExecutionResult {
            exit_code: 0,
            output_snippet: "fixed".to_owned(),
            timed_out: false,
            truncated: false,
            duration_ms: 9,
            output_bytes: 5,
            output_blake3: None,
        }));
    let fresh_green = rig
        .cmd
        .run_proof("main", "task-a", "cargo", &["test"])
        .expect("fresh green");
    rig.cmd
        .request_human(
            "main",
            "agent-1",
            HumanRequestInput {
                request_id: "REQ-01".to_owned(),
                task: "task-a".to_owned(),
                intent: A2HIntent::Authorize,
                question: Zeroizing::new("Approve deploy?".to_owned()),
                options: vec![Zeroizing::new("yes".to_owned())],
                blocking: true,
            },
        )
        .expect("blocking gate");

    assert!(matches!(
        rig.cmd.append_event(
            "main",
            "agent-1",
            AuthorityTier::AgentRecorded,
            EventDetail::StateUpdate {
                task: "task-a".to_owned(),
                status: TaskStatus::Completed,
                evidence: Some(CompletionEvidence::Proof {
                    seq: fresh_green.seq
                }),
                note: None, artifacts: Vec::new(),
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
        Err(ArlogError::TaskBlockedByHumanGate { ref request_id, .. }) if request_id == "REQ-01"
    ));

    // 7. Tier 2 HumanCli clears gate -> completion succeeds
    rig.cmd
        .record_human_decision(
            "main",
            "dev",
            HumanDecisionInput {
                request_id: Some("REQ-01".to_owned()),
                task: Some("task-a".to_owned()),
                decision: Zeroizing::new("approved".to_owned()),
                rationale: Zeroizing::new("reviewed diff".to_owned()),
                authority_tier: AuthorityTier::HumanCli,
                supersedes_seq: None,
                is_proof_waiver: false,
                autonomous_grant_tasks: None,
                orchestration_mode: None,
            },
        )
        .expect("human approval");

    let completed = rig
        .cmd
        .append_event(
            "main",
            "agent-1",
            AuthorityTier::AgentRecorded,
            EventDetail::StateUpdate {
                task: "task-a".to_owned(),
                status: TaskStatus::Completed,
                evidence: Some(CompletionEvidence::Proof {
                    seq: fresh_green.seq,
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
        .expect("completion succeeds after proof & gate clearance");
    assert_eq!(completed.seq, 8);
}

#[test]
fn o2_human_waiver_and_revocation_lifecycle() {
    let rig = new_rig();

    // Tier 1 attempting proof waiver -> UnauthorizedAuthority + SecurityAudit(UnauthorizedHardGate)
    assert!(matches!(
        rig.cmd.record_human_decision(
            "main",
            "agent-1",
            HumanDecisionInput {
                request_id: None,
                task: Some("docs-update".to_owned()),
                decision: Zeroizing::new("waive".to_owned()),
                rationale: Zeroizing::new("docs only".to_owned()),
                authority_tier: AuthorityTier::AgentRecorded,
                supersedes_seq: None,
                is_proof_waiver: true,
                autonomous_grant_tasks: None,
                orchestration_mode: None,
            },
        ),
        Err(ArlogError::UnauthorizedAuthority {
            required: AuthorityTier::HumanCli,
            actual: AuthorityTier::AgentRecorded,
        })
    ));
    let events_after_attempt = rig.query.get_recent_events("main", 10, None).expect("read");
    assert!(matches!(
        events_after_attempt.last().map(|e| &e.detail),
        Some(EventDetail::SecurityAudit {
            violation_type: SecurityViolation::UnauthorizedHardGate,
            ..
        })
    ));

    // Tier 2 HumanCli issues proof waiver
    let waiver = rig
        .cmd
        .record_human_decision(
            "main",
            "dev",
            HumanDecisionInput {
                request_id: None,
                task: Some("docs-update".to_owned()),
                decision: Zeroizing::new("waived".to_owned()),
                rationale: Zeroizing::new("manual review complete".to_owned()),
                authority_tier: AuthorityTier::HumanCli,
                supersedes_seq: None,
                is_proof_waiver: true,
                autonomous_grant_tasks: None,
                orchestration_mode: None,
            },
        )
        .expect("tier 2 waiver");

    // Completion with active waiver succeeds
    rig.cmd
        .append_event(
            "main",
            "agent-1",
            AuthorityTier::AgentRecorded,
            EventDetail::StateUpdate {
                task: "docs-update".to_owned(),
                status: TaskStatus::Completed,
                evidence: Some(CompletionEvidence::HumanWaiver {
                    decision_seq: waiver.seq,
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
        .expect("completion with waiver");

    // Tier 2 revokes (supersedes) the waiver -> citing it afterwards must fail
    rig.cmd
        .record_human_decision(
            "main",
            "dev",
            HumanDecisionInput {
                request_id: None,
                task: Some("docs-update".to_owned()),
                decision: Zeroizing::new("revoked".to_owned()),
                rationale: Zeroizing::new("needs automated check".to_owned()),
                authority_tier: AuthorityTier::HumanCli,
                supersedes_seq: Some(waiver.seq),
                is_proof_waiver: false,
                autonomous_grant_tasks: None,
                orchestration_mode: None,
            },
        )
        .expect("revoke waiver");

    assert!(matches!(
        rig.cmd.append_event(
            "main",
            "agent-1",
            AuthorityTier::AgentRecorded,
            EventDetail::StateUpdate {
                task: "docs-update".to_owned(),
                status: TaskStatus::Completed,
                evidence: Some(CompletionEvidence::HumanWaiver {
                    decision_seq: waiver.seq,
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
        ),
        Err(ArlogError::InvalidCompletionEvidence { .. })
    ));
}

#[test]
fn o3_two_tier_a2h_authority_and_gate_downgrade_prevention() {
    let rig = new_rig();

    // Create blocking gate REQ-HARD
    rig.cmd
        .request_human(
            "main",
            "agent-1",
            HumanRequestInput {
                request_id: "REQ-HARD".to_owned(),
                task: "deploy".to_owned(),
                intent: A2HIntent::Authorize,
                question: Zeroizing::new("Allow prod deploy?".to_owned()),
                options: vec![],
                blocking: true,
            },
        )
        .expect("blocking request");

    // Duplicate active request_id trying to downgrade to INFORM -> InvalidInput
    assert!(matches!(
        rig.cmd.request_human(
            "main",
            "agent-1",
            HumanRequestInput {
                request_id: "REQ-HARD".to_owned(),
                task: "deploy".to_owned(),
                intent: A2HIntent::Inform,
                question: Zeroizing::new("Downgrade attempt".to_owned()),
                options: vec![],
                blocking: false,
            },
        ),
        Err(ArlogError::InvalidInput {
            field: "request_id",
            ..
        })
    ));

    // Tier 1 attempting to resolve blocking gate -> UnauthorizedAuthority + UnauthorizedHardGate audit
    assert!(matches!(
        rig.cmd.record_human_decision(
            "main",
            "agent-1",
            HumanDecisionInput {
                request_id: Some("REQ-HARD".to_owned()),
                task: Some("deploy".to_owned()),
                decision: Zeroizing::new("self-approve".to_owned()),
                rationale: Zeroizing::new("trust me".to_owned()),
                authority_tier: AuthorityTier::AgentRecorded,
                supersedes_seq: None,
                is_proof_waiver: false,
                autonomous_grant_tasks: None,
                orchestration_mode: None,
            },
        ),
        Err(ArlogError::UnauthorizedAuthority { .. })
    ));

    // Non-blocking Collect request can be resolved by Tier 1
    rig.cmd
        .request_human(
            "main",
            "agent-1",
            HumanRequestInput {
                request_id: "REQ-SOFT".to_owned(),
                task: "style".to_owned(),
                intent: A2HIntent::Collect,
                question: Zeroizing::new("Prefer snake_case?".to_owned()),
                options: vec![],
                blocking: false,
            },
        )
        .expect("soft request");

    let soft_dec = rig
        .cmd
        .record_human_decision(
            "main",
            "agent-1",
            HumanDecisionInput {
                request_id: Some("REQ-SOFT".to_owned()),
                task: Some("style".to_owned()),
                decision: Zeroizing::new("yes".to_owned()),
                rationale: Zeroizing::new("consistent with repo".to_owned()),
                authority_tier: AuthorityTier::AgentRecorded,
                supersedes_seq: None,
                is_proof_waiver: false,
                autonomous_grant_tasks: None,
                orchestration_mode: None,
            },
        )
        .expect("tier 1 resolves non-blocking gate");
    assert!(
        !rig.query
            .get_state("main")
            .expect("state")
            .pending_gates
            .contains_key("REQ-SOFT")
    );

    // Tier 1 attempting supersedes_seq (even on its own Tier 1 decision) -> HumanDecisionOverrideAttempt
    assert!(matches!(
        rig.cmd.record_human_decision(
            "main",
            "agent-1",
            HumanDecisionInput {
                request_id: None,
                task: None,
                decision: Zeroizing::new("retract".to_owned()),
                rationale: Zeroizing::new("changed mind".to_owned()),
                authority_tier: AuthorityTier::AgentRecorded,
                supersedes_seq: Some(soft_dec.seq),
                is_proof_waiver: false,
                autonomous_grant_tasks: None,
                orchestration_mode: None,
            },
        ),
        Err(ArlogError::UnauthorizedAuthority { .. })
    ));
    let recent = rig.query.get_recent_events("main", 1, None).expect("tail");
    assert!(matches!(
        recent.first().map(|e| &e.detail),
        Some(EventDetail::SecurityAudit {
            violation_type: SecurityViolation::HumanDecisionOverrideAttempt,
            ..
        })
    ));
}

#[test]
fn o4_anti_spoofing_append_boundary_and_redaction() {
    let rig = new_rig();

    // Impersonating arlog-verifier -> VerifierImpersonation + audit
    assert!(matches!(
        rig.cmd.append_event(
            "main",
            VERIFIER_ACTOR,
            AuthorityTier::HumanCli,
            EventDetail::Rationale {
                task: None,
                decision: "d".to_owned(),
                reason: "r".to_owned(),
            },
        ),
        Err(ArlogError::VerifierImpersonation { .. })
    ));

    // Privileged EventDetail variants rejected through append_event
    for privileged in [
        EventDetail::Proof {
            task: "t".to_owned(),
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
        EventDetail::SecurityAudit {
            violation_type: SecurityViolation::ProofFailed,
            attempted_action: "x".to_owned(),
            reason: "y".to_owned(),
            suppressed_count: None,
        },
        EventDetail::HumanRequest {
            request_id: "R1".to_owned(),
            task: "t".to_owned(),
            intent: A2HIntent::Inform,
            question: "q".to_owned(),
            options: vec![],
            blocking: false,
        },
        EventDetail::HumanDecision {
            request_id: None,
            task: None,
            decision: "d".to_owned(),
            rationale: "r".to_owned(),
            authority_tier: AuthorityTier::HumanCli,
            session_id: "s".to_owned(),
            supersedes_seq: None,
            is_proof_waiver: false,
            autonomous_grant_tasks: None,
            orchestration_mode: None,
        },
    ] {
        assert!(matches!(
            rig.cmd
                .append_event("main", "agent-1", AuthorityTier::HumanCli, privileged),
            Err(ArlogError::InvalidInput {
                field: "payload",
                ..
            })
        ));
    }

    // Secrets in set_goal and append_event are redacted before persistence
    let secret = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let goal_ev = rig
        .cmd
        .set_goal("main", Zeroizing::new(format!("Rotate {secret}")))
        .expect("goal");
    assert_eq!(goal_ev.actor, "dev");
    match &goal_ev.detail {
        EventDetail::Intent { goal, .. } => {
            assert!(!goal.contains(secret));
            assert!(goal.contains("[REDACTED:GITHUB_TOKEN]"));
        }
        other => panic!("expected Intent, got {other:?}"),
    }
}

#[test]
fn o5_lock_free_run_proof_red_green_and_sandbox_failure_auditing() {
    let rig = new_rig();

    // Red proof (non-zero exit, not timed out) -> Ok(Proof(Red))
    rig.runner
        .set_outcome(MockProofOutcome::Result(ProofExecutionResult {
            exit_code: 101,
            output_snippet: "test failed".to_owned(),
            timed_out: false,
            truncated: false,
            duration_ms: 15,
            output_bytes: 11,
            output_blake3: None,
        }));
    let red = rig
        .cmd
        .run_proof("main", "bug-1", "cargo", &["test"])
        .expect("red proof returns Ok");
    assert_eq!(red.actor, VERIFIER_ACTOR);
    assert!(matches!(
        red.detail,
        EventDetail::Proof {
            stage: ProofStage::Red,
            exit_code: 101,
            verified_by_os: true,
            ..
        }
    ));

    // Green proof -> Ok(Proof(Green))
    rig.runner
        .set_outcome(MockProofOutcome::Result(ProofExecutionResult {
            exit_code: 0,
            output_snippet: "4 passed".to_owned(),
            timed_out: false,
            truncated: false,
            duration_ms: 20,
            output_bytes: 8,
            output_blake3: None,
        }));
    let green = rig
        .cmd
        .run_proof("main", "bug-1", "cargo", &["test"])
        .expect("green proof");
    assert!(matches!(
        green.detail,
        EventDetail::Proof {
            stage: ProofStage::Green,
            exit_code: 0,
            verified_by_os: true,
            ..
        }
    ));

    // Timeout -> SecurityAudit(ProofTimeout) + Err(ProofTimeout)
    rig.runner
        .set_outcome(MockProofOutcome::Result(ProofExecutionResult {
            exit_code: 124,
            output_snippet: "hung on test_deadlock".to_owned(),
            timed_out: true,
            truncated: false,
            duration_ms: 60_000,
            output_bytes: 21,
            output_blake3: None,
        }));
    assert!(matches!(
        rig.cmd.run_proof("main", "bug-1", "cargo", &["test"]),
        Err(ArlogError::ProofTimeout { .. })
    ));

    // AllowlistDenied -> SecurityAudit(AllowlistDenied) + Err(AllowlistDenied)
    rig.runner
        .set_outcome(MockProofOutcome::AllowlistDenied("rm -rf /".to_owned()));
    assert!(matches!(
        rig.cmd.run_proof("main", "bug-1", "rm", &["-rf", "/"]),
        Err(ArlogError::AllowlistDenied { .. })
    ));

    // ProofExecutionFailed -> SecurityAudit(ProofFailed) + Err(ProofExecutionFailed)
    rig.runner.set_outcome(MockProofOutcome::ExecutionFailed(
        "cargo test".to_owned(),
        "64 MiB flood".to_owned(),
    ));
    assert!(matches!(
        rig.cmd.run_proof("main", "bug-1", "cargo", &["test"]),
        Err(ArlogError::ProofExecutionFailed { .. })
    ));

    // Halted branch fails fast in pre-flight WITHOUT invoking ProofRunner
    let calls_before = rig.runner.call_count();
    rig.store.halt_branch("main", "corrupt mid-log");
    assert!(matches!(
        rig.cmd.run_proof("main", "bug-1", "cargo", &["test"]),
        Err(ArlogError::BranchHalted { .. })
    ));
    assert_eq!(
        rig.runner.call_count(),
        calls_before,
        "pre-flight must prevent spawning proof on halted branch"
    );
}

#[test]
fn o6_persistent_sae_rate_guard_and_oversized_payload_audit() {
    let rig = new_rig();
    rig.runner
        .set_outcome(MockProofOutcome::AllowlistDenied("bad-cmd".to_owned()));

    // Violations 1..=10 allowed -> persisted as SecurityAudit + Err(AllowlistDenied)
    for _ in 0..10 {
        assert!(matches!(
            rig.cmd.run_proof("main", "t", "bad-cmd", &[]),
            Err(ArlogError::AllowlistDenied { .. })
        ));
    }
    let count_at_10 = rig.query.verify_chain("main").expect("valid chain");
    assert_eq!(count_at_10, 10);

    // Violations 11..=15 suppressed -> Err(RateLimitExceeded { suppressed_count: 1..=5 }), zero new log lines
    for expected_suppressed in 1..=5 {
        assert!(matches!(
            rig.cmd.run_proof("main", "t", "bad-cmd", &[]),
            Err(ArlogError::RateLimitExceeded {
                violation: SecurityViolation::AllowlistDenied,
                suppressed_count,
            }) if suppressed_count == expected_suppressed
        ));
    }
    assert_eq!(
        rig.query.verify_chain("main").expect("still 10 events"),
        10,
        "suppressed violations must not write extra log lines"
    );

    // Advance clock >= 60s -> 16th violation persists with suppressed_count: Some(5)
    rig.clock.advance(60);
    assert!(matches!(
        rig.cmd.run_proof("main", "t", "bad-cmd", &[]),
        Err(ArlogError::AllowlistDenied { .. })
    ));
    let tail = rig.query.get_recent_events("main", 1, None).expect("tail");
    assert!(matches!(
        tail.first().map(|e| &e.detail),
        Some(EventDetail::SecurityAudit {
            violation_type: SecurityViolation::AllowlistDenied,
            suppressed_count: Some(5),
            ..
        })
    ));

    // Oversized > 64 KB payload triggers SAE PayloadLimitExceeded
    let huge_goal = "X".repeat(MAX_EVENT_BYTES + 100);
    assert!(matches!(
        rig.cmd.set_goal("main", Zeroizing::new(huge_goal)),
        Err(ArlogError::PayloadLimitExceeded { .. })
    ));
    let latest = rig.query.get_recent_events("main", 1, None).expect("tail");
    assert!(matches!(
        latest.first().map(|e| &e.detail),
        Some(EventDetail::SecurityAudit {
            violation_type: SecurityViolation::PayloadLimitExceeded,
            ..
        })
    ));
}

#[test]
fn o7_deterministic_replay_verify_chain_and_fork_ancestry_completion() {
    let rig = new_rig();

    // Empty branch verify_chain == 0; replay_at(0) == InvalidInput
    assert_eq!(rig.query.verify_chain("main").expect("empty ok"), 0);
    assert!(matches!(
        rig.query.replay_at("main", 0),
        Err(ArlogError::InvalidInput {
            field: "target_seq",
            ..
        })
    ));
    // Query limit bounds
    assert!(matches!(
        rig.query.get_recent_events("main", 0, None),
        Err(ArlogError::InvalidInput { field: "limit", .. })
    ));
    assert!(matches!(
        rig.query
            .get_recent_events("main", MAX_RECENT_EVENTS_LIMIT + 1, None),
        Err(ArlogError::InvalidInput { field: "limit", .. })
    ));
    assert!(matches!(
        rig.query.get_handoff("main", MAX_HANDOFF_TAIL_LIMIT + 1),
        Err(ArlogError::InvalidInput {
            field: "tail_limit",
            ..
        })
    ));

    // Populate main: seq 1 goal, seq 2 GREEN proof for task-1, seq 3 goal 2
    rig.cmd
        .set_goal("main", Zeroizing::new("Goal v1".to_owned()))
        .expect("seq 1");
    let proof_ev = rig
        .cmd
        .run_proof("main", "task-1", "cargo", &["test"])
        .expect("seq 2");
    rig.cmd
        .set_goal("main", Zeroizing::new("Goal v2".to_owned()))
        .expect("seq 3");
    assert_eq!(rig.query.verify_chain("main").expect("3 events"), 3);

    // Replay at seq 1 reproduces Goal v1 (not Goal v2)
    let state_at_1 = rig.query.replay_at("main", 1).expect("replay at 1");
    assert_eq!(state_at_1.last_seq, 1);
    assert_eq!(state_at_1.current_goal.as_deref(), Some("Goal v1"));

    // Fork at seq 2 -> inherits proof at seq 2, does NOT inherit seq 3
    let meta = rig
        .cmd
        .fork_branch("main", proof_ev.seq, "fix-retry")
        .expect("fork");
    assert_eq!(meta.fork_seq, Some(2));
    assert_eq!(meta.parent_branch.as_deref(), Some("main"));

    // Run a post-fork proof on main (seq 4) that fix-retry must NOT be allowed to cite
    let post_fork_main_proof = rig
        .cmd
        .run_proof("main", "task-post", "cargo", &["test"])
        .expect("main seq 4");
    assert!(matches!(
        rig.cmd.append_event(
            "fix-retry",
            "agent-1",
            AuthorityTier::AgentRecorded,
            EventDetail::StateUpdate {
                task: "task-post".to_owned(),
                status: TaskStatus::Completed,
                evidence: Some(CompletionEvidence::Proof {
                    seq: post_fork_main_proof.seq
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
        ),
        Err(ArlogError::InvalidCompletionEvidence { .. })
    ));

    // Inherited ancestor proof (seq 2 <= fork_seq 2) IS accepted for completion on fix-retry
    rig.cmd
        .append_event(
            "fix-retry",
            "agent-1",
            AuthorityTier::AgentRecorded,
            EventDetail::StateUpdate {
                task: "task-1".to_owned(),
                status: TaskStatus::Completed,
                evidence: Some(CompletionEvidence::Proof { seq: proof_ev.seq }),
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
        .expect("ancestor proof accepted on fork");
    assert_eq!(rig.query.verify_chain("fix-retry").expect("fork chain"), 3);

    // Forking a halted branch is rejected
    rig.store.halt_branch("fix-retry", "manual halt");
    assert!(matches!(
        rig.cmd.fork_branch("fix-retry", 2, "cannot-fork"),
        Err(ArlogError::BranchHalted { .. })
    ));
    // Read-only get_state on halted branch still succeeds for operator diagnosis
    assert!(
        rig.query
            .get_state("fix-retry")
            .expect("halted read")
            .halted
    );

    // Tampering seq 1 on main fails verify_chain with HashChainMismatch
    rig.store.tamper_event_goal("main", 1, "TAMPERED");
    assert!(matches!(
        rig.query.verify_chain("main"),
        Err(ArlogError::HashChainMismatch { seq: 1, .. })
    ));
}

#[test]
fn o8_end_to_end_integration_with_real_outbound_adapters() {
    let dir = TempDir::new().expect("tempdir");
    let hasher = Arc::new(Blake3Hasher);
    let clock = Arc::new(SystemClock::new());
    let redactor = Arc::new(RegexRedactor::new(&[]).expect("redactor"));
    let store = Arc::new(FileStore::new(
        dir.path(),
        Arc::clone(&hasher),
        Arc::clone(&clock),
    ));

    let verifier = Arc::new(
        OsProofVerifier::new(
            dir.path(),
            vec![
                AllowlistRule {
                    program: "false".to_owned(),
                    allowed_arg_prefixes: vec![],
                    timeout_secs: Some(5),
                },
                AllowlistRule {
                    program: "echo".to_owned(),
                    allowed_arg_prefixes: vec!["proof-green".to_owned()],
                    timeout_secs: Some(5),
                },
            ],
            Arc::clone(&redactor),
        )
        .expect("real verifier"),
    );

    let cmd = CommandService::new(
        Arc::clone(&store),
        Arc::clone(&clock),
        Arc::clone(&redactor),
        Arc::clone(&hasher),
        Arc::clone(&verifier),
    );
    let query = QueryService::new(Arc::clone(&store), Arc::clone(&hasher), FakeProjector);

    cmd.init_workspace().expect("init on disk");
    cmd.set_goal("main", Zeroizing::new("Ship arlog core".to_owned()))
        .expect("set goal");

    // Real Red proof (`false` exits 1)
    let red_ev = cmd
        .run_proof("main", "core-task", "false", &[])
        .expect("real red proof");
    assert!(matches!(
        red_ev.detail,
        EventDetail::Proof {
            stage: ProofStage::Red,
            exit_code: 1,
            verified_by_os: true,
            ..
        }
    ));

    // Real Green proof (`echo proof-green` exits 0)
    let green_ev = cmd
        .run_proof("main", "core-task", "echo", &["proof-green"])
        .expect("real green proof");
    assert!(matches!(
        green_ev.detail,
        EventDetail::Proof {
            stage: ProofStage::Green,
            exit_code: 0,
            verified_by_os: true,
            ..
        }
    ));

    // Complete task with real OS-verified green proof
    cmd.append_event(
        "main",
        "agent-coder",
        AuthorityTier::AgentRecorded,
        EventDetail::StateUpdate {
            task: "core-task".to_owned(),
            status: TaskStatus::Completed,
            evidence: Some(CompletionEvidence::Proof { seq: green_ev.seq }),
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
    .expect("complete task");

    // Fork at seq 3 (right after green proof), verify both branches, replay, and handoff
    cmd.fork_branch("main", green_ev.seq, "exp-branch")
        .expect("real disk fork");
    assert_eq!(query.verify_chain("main").expect("verify main"), 4);
    assert_eq!(query.verify_chain("exp-branch").expect("verify fork"), 3);

    let replayed = query.replay_at("main", 3).expect("replay main@3");
    assert_eq!(replayed.last_seq, 3);
    assert_eq!(
        replayed
            .tasks
            .get("core-task")
            .and_then(|t| t.latest_proof_seq),
        Some(green_ev.seq)
    );

    let handoff = query.get_handoff("main", 2).expect("handoff");
    assert_eq!(handoff, "handoff:branch=main:seq=4:delta=2");
    assert_eq!(
        query.get_handoff("main", 0).expect("snap only"),
        "handoff:branch=main:seq=4:delta=0"
    );

    let branches = query.list_branches().expect("list branches");
    assert!(branches.contains(&"main".to_owned()));
    assert!(branches.contains(&"exp-branch".to_owned()));
}

// ============================================================================
// Red-Team Hardening Regression Tests
// ============================================================================

struct SpyRedactor {
    max_seen_len: AtomicUsize,
}

impl SpyRedactor {
    fn new() -> Self {
        Self {
            max_seen_len: AtomicUsize::new(0),
        }
    }

    fn max_seen_len(&self) -> usize {
        self.max_seen_len.load(Ordering::SeqCst)
    }
}

impl Redactor for SpyRedactor {
    fn sanitize_text(&self, raw: Zeroizing<String>) -> String {
        self.max_seen_len.fetch_max(raw.len(), Ordering::SeqCst);
        raw.as_str().to_owned()
    }

    fn sanitize_payload(&self, payload: &mut EventDetail) {
        if let EventDetail::Rationale {
            decision, reason, ..
        } = payload
        {
            self.max_seen_len
                .fetch_max(decision.len() + reason.len(), Ordering::SeqCst);
        }
    }
}

struct PermissiveHasher;

impl Hasher for PermissiveHasher {
    fn compute_event_hash(&self, _event: &Event) -> Result<String, ArlogError> {
        Ok("computed-hash".to_owned())
    }

    fn verify_event_hash(&self, _event: &Event) -> Result<bool, ArlogError> {
        Ok(true)
    }
}

#[test]
fn rt_high1_oversized_raw_input_rejected_before_redaction() {
    let store = Arc::new(MemStore::new());
    let clock = Arc::new(FakeClock::new(1_700_000_000));
    let spy = Arc::new(SpyRedactor::new());
    let hasher = Arc::new(Blake3Hasher);
    let runner = Arc::new(FakeProofRunner::new(MockProofOutcome::Result(
        ProofExecutionResult {
            exit_code: 0,
            output_snippet: "ok".to_owned(),
            timed_out: false,
            truncated: false,
            duration_ms: 5,
            output_bytes: 2,
            output_blake3: None,
        },
    )));
    let cmd = CommandService::new(
        Arc::clone(&store),
        Arc::clone(&clock),
        Arc::clone(&spy),
        Arc::clone(&hasher),
        Arc::clone(&runner),
    );
    cmd.init_workspace().expect("init");

    let huge = "A".repeat(MAX_RAW_INPUT_BYTES + 1_024);

    assert!(matches!(
        cmd.set_goal("main", Zeroizing::new(huge.clone())),
        Err(ArlogError::PayloadLimitExceeded { .. })
    ));
    assert!(matches!(
        cmd.append_event(
            "main",
            "agent-1",
            AuthorityTier::AgentRecorded,
            EventDetail::Rationale {
                task: None,
                decision: "d".to_owned(),
                reason: huge.clone(),
            },
        ),
        Err(ArlogError::PayloadLimitExceeded { .. })
    ));
    assert!(matches!(
        cmd.request_human(
            "main",
            "agent-1",
            HumanRequestInput {
                request_id: "REQ-HUGE".to_owned(),
                task: "t".to_owned(),
                intent: A2HIntent::Inform,
                question: Zeroizing::new(huge.clone()),
                options: vec![],
                blocking: false,
            },
        ),
        Err(ArlogError::PayloadLimitExceeded { .. })
    ));
    assert!(matches!(
        cmd.record_human_decision(
            "main",
            "dev",
            HumanDecisionInput {
                request_id: None,
                task: None,
                decision: Zeroizing::new("ok".to_owned()),
                rationale: Zeroizing::new(huge),
                authority_tier: AuthorityTier::HumanCli,
                supersedes_seq: None,
                is_proof_waiver: false,
                autonomous_grant_tasks: None,
                orchestration_mode: None,
            },
        ),
        Err(ArlogError::PayloadLimitExceeded { .. })
    ));

    // Redactor only saw short internal audit strings (< 256 bytes), NEVER the 263 KB raw payload!
    assert!(
        spy.max_seen_len() < 256,
        "redactor must never scan oversized raw input; max_seen={}",
        spy.max_seen_len()
    );
}

#[test]
fn rt_high2_blocked_task_rejects_in_progress_and_pending_updates() {
    let rig = new_rig();
    rig.cmd
        .request_human(
            "main",
            "agent-1",
            HumanRequestInput {
                request_id: "REQ-BLOCK".to_owned(),
                task: "deploy".to_owned(),
                intent: A2HIntent::Authorize,
                question: Zeroizing::new("Approve deploy?".to_owned()),
                options: vec![],
                blocking: true,
            },
        )
        .expect("blocking gate");

    for disallowed in [TaskStatus::InProgress, TaskStatus::Pending] {
        assert!(matches!(
            rig.cmd.append_event(
                "main",
                "agent-1",
                AuthorityTier::AgentRecorded,
                EventDetail::StateUpdate {
                    task: "deploy".to_owned(),
                    status: disallowed,
                    evidence: None,
                    note: None, artifacts: Vec::new(),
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
            Err(ArlogError::TaskBlockedByHumanGate { ref request_id, .. })
                if request_id == "REQ-BLOCK"
        ));
    }

    // Blocked and Failed annotations remain permitted
    rig.cmd
        .append_event(
            "main",
            "agent-1",
            AuthorityTier::AgentRecorded,
            EventDetail::StateUpdate {
                task: "deploy".to_owned(),
                status: TaskStatus::Blocked,
                evidence: None,
                note: Some("waiting for human".to_owned()),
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
        .expect("blocked annotation permitted");
}

#[test]
fn rt_med1_decision_task_mismatch_against_pending_gate_rejected() {
    let rig = new_rig();
    rig.cmd
        .request_human(
            "main",
            "agent-1",
            HumanRequestInput {
                request_id: "REQ-TARGET".to_owned(),
                task: "deploy-prod".to_owned(),
                intent: A2HIntent::Authorize,
                question: Zeroizing::new("Approve?".to_owned()),
                options: vec![],
                blocking: true,
            },
        )
        .expect("blocking gate");

    assert!(matches!(
        rig.cmd.record_human_decision(
            "main",
            "dev",
            HumanDecisionInput {
                request_id: Some("REQ-TARGET".to_owned()),
                task: Some("other-task".to_owned()),
                decision: Zeroizing::new("approved".to_owned()),
                rationale: Zeroizing::new("wrong task".to_owned()),
                authority_tier: AuthorityTier::HumanCli,
                supersedes_seq: None,
                is_proof_waiver: true,
                autonomous_grant_tasks: None,
                orchestration_mode: None,
            },
        ),
        Err(ArlogError::InvalidInput { field: "task", .. })
    ));

    // Gate must remain intact
    assert!(
        rig.query
            .get_state("main")
            .expect("state")
            .pending_gates
            .contains_key("REQ-TARGET")
    );
}

#[test]
fn rt_med2_empty_hash_and_blank_request_option_rejected() {
    let rig = new_rig();

    // Blank option in HumanRequest rejected
    assert!(matches!(
        rig.cmd.request_human(
            "main",
            "agent-1",
            HumanRequestInput {
                request_id: "REQ-OPT".to_owned(),
                task: "t".to_owned(),
                intent: A2HIntent::Collect,
                question: Zeroizing::new("Pick one".to_owned()),
                options: vec![
                    Zeroizing::new("valid".to_owned()),
                    Zeroizing::new("   ".to_owned())
                ],
                blocking: false,
            },
        ),
        Err(ArlogError::InvalidInput {
            field: "options",
            ..
        })
    ));

    // Empty hash rejected in verify_event_chain even under a permissive Hasher
    let mut ev = rig
        .cmd
        .set_goal("main", Zeroizing::new("Goal".to_owned()))
        .expect("goal");
    ev.hash.clear();
    assert!(matches!(
        verify_event_chain("main", &[ev], &PermissiveHasher),
        Err(ArlogError::HashChainMismatch { seq: 1, .. })
    ));
}

/// Slice 13 Oracle O2: Multi-proof CompletionEvidence::ProofSet (including anti-stale guard
/// against pre-failure proofs) and sequential fail-fast run_proof_suite.
#[test]
fn o2_proof_set_cqrs_anti_stale_and_suite_fail_fast() {
    use arlog::core::domain::ProofSuiteStep;

    let rig = new_rig();
    let green_res = |ms: u64| {
        MockProofOutcome::Result(ProofExecutionResult {
            exit_code: 0,
            output_snippet: "ok".to_owned(),
            timed_out: false,
            truncated: false,
            duration_ms: ms,
            output_bytes: 2,
            output_blake3: None,
        })
    };
    let red_res = |ms: u64| {
        MockProofOutcome::Result(ProofExecutionResult {
            exit_code: 1,
            output_snippet: "failed".to_owned(),
            timed_out: false,
            truncated: false,
            duration_ms: ms,
            output_bytes: 6,
            output_blake3: None,
        })
    };

    let steps = vec![
        ProofSuiteStep {
            program: "cargo".to_owned(),
            args: vec!["fmt".to_owned()],
            timeout_secs: Some(30),
        },
        ProofSuiteStep {
            program: "cargo".to_owned(),
            args: vec!["clippy".to_owned()],
            timeout_secs: Some(60),
        },
        ProofSuiteStep {
            program: "cargo".to_owned(),
            args: vec!["test".to_owned()],
            timeout_secs: None,
        },
    ];

    // 1. Mid-suite RED stops before step 3 (fail-fast)
    rig.runner
        .push_outcomes([green_res(11), red_res(22), green_res(33)]);
    let fail_run = rig
        .cmd
        .run_proof_suite("main", "slice-13", &steps)
        .expect("suite returns Ok with passed=false on RED");
    assert!(!fail_run.passed);
    assert_eq!(fail_run.total_steps, 3);
    assert_eq!(fail_run.failed_step, Some(2));
    assert_eq!(fail_run.events.len(), 2);
    assert_eq!(rig.runner.call_count(), 2);
    // Drain the unused 3rd queued outcome
    rig.runner.queue.lock().expect("lock").clear();

    let pre_fail_green_seq = fail_run.events[0].seq;
    let red_seq = fail_run.events[1].seq;

    // 2. Run a fresh single GREEN proof after the RED failure -> citing [pre_fail_green_seq, post_green]
    //    must be REJECTED because pre_fail_green_seq predates the RED failure!
    rig.runner.push_outcomes([green_res(15)]);
    let post_green = rig
        .cmd
        .run_proof("main", "slice-13", "cargo", &["test"])
        .expect("post green");
    assert!(matches!(
        rig.cmd.append_event(
            "main",
            "agent-1",
            AuthorityTier::AgentRecorded,
            EventDetail::StateUpdate {
                task: "slice-13".to_owned(),
                status: TaskStatus::Completed,
                evidence: Some(CompletionEvidence::ProofSet {
                    seqs: vec![pre_fail_green_seq, post_green.seq],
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
        ),
        Err(ArlogError::InvalidCompletionEvidence { .. })
    ));

    // Citing a RED seq inside ProofSet -> rejected
    assert!(matches!(
        rig.cmd.append_event(
            "main",
            "agent-1",
            AuthorityTier::AgentRecorded,
            EventDetail::StateUpdate {
                task: "slice-13".to_owned(),
                status: TaskStatus::Completed,
                evidence: Some(CompletionEvidence::ProofSet {
                    seqs: vec![red_seq, post_green.seq],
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
        ),
        Err(ArlogError::InvalidCompletionEvidence { .. })
    ));

    // 3. Re-run full 3-step suite all GREEN -> all 3 seqs > red_seq -> ProofSet completes cleanly
    rig.runner
        .push_outcomes([green_res(10), green_res(20), green_res(30)]);
    let ok_run = rig
        .cmd
        .run_proof_suite("main", "slice-13", &steps)
        .expect("all green suite");
    assert!(ok_run.passed);
    assert_eq!(ok_run.failed_step, None);
    assert_eq!(ok_run.events.len(), 3);
    let seqs: Vec<u64> = ok_run.events.iter().map(|e| e.seq).collect();
    assert!(matches!(
        ok_run.events[2].detail,
        EventDetail::Proof {
            duration_ms: Some(30),
            ..
        }
    ));

    // Missing latest proof in ProofSet -> rejected
    assert!(matches!(
        rig.cmd.append_event(
            "main",
            "agent-1",
            AuthorityTier::AgentRecorded,
            EventDetail::StateUpdate {
                task: "slice-13".to_owned(),
                status: TaskStatus::Completed,
                evidence: Some(CompletionEvidence::ProofSet {
                    seqs: vec![seqs[0], seqs[1]],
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
        ),
        Err(ArlogError::InvalidCompletionEvidence { .. })
    ));

    // Cross-task ProofSet -> rejected
    assert!(matches!(
        rig.cmd.append_event(
            "main",
            "agent-1",
            AuthorityTier::AgentRecorded,
            EventDetail::StateUpdate {
                task: "other-task".to_owned(),
                status: TaskStatus::Completed,
                evidence: Some(CompletionEvidence::ProofSet { seqs: seqs.clone() }),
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
        Err(ArlogError::InvalidCompletionEvidence { .. })
    ));

    // Valid ProofSet completes cleanly
    let done = rig
        .cmd
        .append_event(
            "main",
            "agent-1",
            AuthorityTier::AgentRecorded,
            EventDetail::StateUpdate {
                task: "slice-13".to_owned(),
                status: TaskStatus::Completed,
                evidence: Some(CompletionEvidence::ProofSet { seqs: seqs.clone() }),
                note: Some("All 3 gates verified".to_owned()),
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
        .expect("proof_set completion");
    let state = rig.query.get_state("main").expect("state");
    let rec = state.tasks.get("slice-13").expect("task");
    assert_eq!(rec.status, TaskStatus::Completed);
    assert_eq!(
        rec.completion_evidence,
        Some(CompletionEvidence::ProofSet { seqs })
    );
    assert_eq!(rec.last_updated_seq, done.seq);

    // 4. Halted branch pre-flight check prevents spawning any suite step
    let calls_before_halt = rig.runner.call_count();
    rig.store.halt_branch("main", "simulated tamper");
    assert!(matches!(
        rig.cmd.run_proof_suite("main", "slice-13", &steps),
        Err(ArlogError::BranchHalted { .. })
    ));
    assert_eq!(rig.runner.call_count(), calls_before_halt);
}

#[test]
fn s14_o2_cancelled_blocking_gate_guard_artifacts_redaction_and_clear_goal() {
    let rig = new_rig();

    // 1. Set goal, verify active, then clear goal and verify idempotency + replay
    let set_ev = rig
        .cmd
        .set_goal("main", Zeroizing::new("Ship Slice 14".to_owned()))
        .expect("set goal");
    assert_eq!(
        rig.query.get_state("main").unwrap().current_goal.as_deref(),
        Some("Ship Slice 14")
    );

    let clear_ev = rig.cmd.clear_goal("main").expect("clear goal");
    assert!(matches!(
        clear_ev.detail,
        EventDetail::Intent {
            ref goal,
            cleared: true
        } if goal.is_empty()
    ));
    assert_eq!(rig.query.get_state("main").unwrap().current_goal, None);
    // Idempotent second clear
    let clear_ev2 = rig.cmd.clear_goal("main").expect("idempotent clear");
    assert_eq!(rig.query.get_state("main").unwrap().current_goal, None);

    // Deterministic replay at set_ev restores goal, at clear_ev clears it
    assert_eq!(
        rig.query
            .replay_at("main", set_ev.seq)
            .unwrap()
            .current_goal
            .as_deref(),
        Some("Ship Slice 14")
    );
    assert_eq!(
        rig.query
            .replay_at("main", clear_ev.seq)
            .unwrap()
            .current_goal,
        None
    );
    assert_eq!(clear_ev2.seq, clear_ev.seq + 1);

    // 2. Open blocking AUTHORIZE gate -> CANCELLED must be rejected with TaskBlockedByHumanGate
    rig.cmd
        .request_human(
            "main",
            "agent-1",
            HumanRequestInput {
                request_id: "REQ-S14-BLOCK".to_owned(),
                task: "gated-task".to_owned(),
                intent: A2HIntent::Authorize,
                question: Zeroizing::new("Proceed with pivot?".to_owned()),
                options: vec![
                    Zeroizing::new("Approve".to_owned()),
                    Zeroizing::new("Reject".to_owned()),
                ],
                blocking: true,
            },
        )
        .expect("request human");

    let blocked_cancel = rig.cmd.append_event(
        "main",
        "agent-1",
        AuthorityTier::AgentRecorded,
        EventDetail::StateUpdate {
            task: "gated-task".to_owned(),
            status: TaskStatus::Cancelled,
            evidence: None,
            note: Some("Trying to evade blocking gate".to_owned()),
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
        blocked_cancel,
        Err(ArlogError::TaskBlockedByHumanGate { .. })
    ));

    // Resolve blocking gate at Tier 2 -> CANCELLED now succeeds and redacts secrets in artifacts
    rig.cmd
        .record_human_decision(
            "main",
            "human-cli",
            HumanDecisionInput {
                request_id: Some("REQ-S14-BLOCK".to_owned()),
                task: Some("gated-task".to_owned()),
                decision: Zeroizing::new("Approve cancellation".to_owned()),
                rationale: Zeroizing::new("Pivoting roadmap".to_owned()),
                authority_tier: AuthorityTier::HumanCli,
                supersedes_seq: None,
                is_proof_waiver: false,
                autonomous_grant_tasks: None,
                orchestration_mode: None,
            },
        )
        .expect("tier2 approve");

    let cancel_ev = rig
        .cmd
        .append_event(
            "main",
            "agent-1",
            AuthorityTier::AgentRecorded,
            EventDetail::StateUpdate {
                task: "gated-task".to_owned(),
                status: TaskStatus::Cancelled,
                evidence: None,
                note: Some("Cancelled after pivot".to_owned()),
                artifacts: vec![
                    "docs/briefs/14-task-lifecycle-wiring.md".to_owned(),
                    "leak-sk-ant-1234567890abcdef1234.txt".to_owned(),
                ],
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
        .expect("cancel succeeds after gate resolved");

    match &cancel_ev.detail {
        EventDetail::StateUpdate { artifacts, .. } => {
            assert_eq!(artifacts[0], "docs/briefs/14-task-lifecycle-wiring.md");
            assert!(
                !artifacts[1].contains("sk-ant-1234567890abcdef1234"),
                "secret must be redacted in artifacts: {:?}",
                artifacts
            );
            assert!(artifacts[1].contains("[REDACTED:API_KEY]"));
        }
        other => panic!("expected StateUpdate, got {other:?}"),
    }

    let state = rig.query.get_state("main").unwrap();
    let rec = state.tasks.get("gated-task").unwrap();
    assert_eq!(rec.status, TaskStatus::Cancelled);
    assert_eq!(rec.modified_files.len(), 2);
    assert!(rec.modified_files[1].contains("[REDACTED:API_KEY]"));

    // 3. Chain verifies cleanly and halted branch rejects clear_goal
    let verified = rig.query.verify_chain("main").expect("verify");
    assert_eq!(verified, cancel_ev.seq);

    // RT-MED-2: Tier-1 append_event cannot mutate or clear branch goal (UnauthorizedAuthority + SAE)
    let tier1_clear = rig.cmd.append_event(
        "main",
        "agent-1",
        AuthorityTier::AgentRecorded,
        EventDetail::Intent {
            goal: String::new(),
            cleared: true,
        },
    );
    assert!(matches!(
        tier1_clear,
        Err(ArlogError::UnauthorizedAuthority {
            required: AuthorityTier::HumanCli,
            actual: AuthorityTier::AgentRecorded,
        })
    ));

    // RT-HIGH-1: Artifact that expands past 512 B after secret redaction fails closed without persisting
    let seq_before = rig.query.get_state("main").unwrap().last_seq;
    let expanding_artifact = format!("{}/Bearer 12345678", "a".repeat(492)); // 508 B -> 524 B post-redaction
    assert!(expanding_artifact.len() <= 512);
    let expand_err = rig.cmd.append_event(
        "main",
        "agent-1",
        AuthorityTier::AgentRecorded,
        EventDetail::StateUpdate {
            task: "gated-task".to_owned(),
            status: TaskStatus::InProgress,
            evidence: None,
            note: None,
            artifacts: vec![expanding_artifact],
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
        expand_err,
        Err(ArlogError::InvalidInput {
            field: "artifacts",
            ..
        })
    ));
    assert_eq!(rig.query.get_state("main").unwrap().last_seq, seq_before);

    rig.store.halt_branch("main", "simulated tamper");
    assert!(matches!(
        rig.cmd.clear_goal("main"),
        Err(ArlogError::BranchHalted { .. })
    ));
}
