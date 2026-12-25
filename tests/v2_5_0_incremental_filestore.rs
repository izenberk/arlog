use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use arlog::adapters::inbound::cli::run_cli;
use arlog::adapters::inbound::mcp::{McpServerConfig, serve_mcp_with_config};
use arlog::adapters::outbound::crypto::{Ed25519EventSigner, Ed25519SignatureVerifier};
use arlog::adapters::outbound::filestore::io::{atomic_write_json, read_json_file_bounded};
use arlog::adapters::outbound::filestore::recovery::{META_FILE_NAME, STATE_FILE_NAME};
use arlog::adapters::outbound::filestore::segments::list_segments;
use arlog::adapters::outbound::filestore::{FileStore, HeadPointer};
use arlog::adapters::outbound::{Blake3Hasher, SystemClock, TextProjector};
use arlog::core::domain::{
    BranchMeta, Config, DEFAULT_BRANCH, Event, EventDetail, MachineRecord, MachineRegistry,
    ProofStage, SCHEMA_VERSION_V1, SessionState, TipCheckpoint,
};
use arlog::core::ports::{Clock, EventSigner, Hasher, LedgerStore, LedgerWriteTx, QueryPort};
use arlog::core::services::{EventFilter, ProofDetailRequest, QueryService};
use arlog::error::ArlogError;
use serde_json::{Value, json};
use tempfile::TempDir;
use zeroize::Zeroizing;

#[derive(Clone)]
struct CountingHasher {
    inner: Blake3Hasher,
    compute_calls: Arc<AtomicUsize>,
    verify_calls: Arc<AtomicUsize>,
}

impl CountingHasher {
    fn new() -> Self {
        Self {
            inner: Blake3Hasher,
            compute_calls: Arc::new(AtomicUsize::new(0)),
            verify_calls: Arc::new(AtomicUsize::new(0)),
        }
    }

    fn reset(&self) {
        self.compute_calls.store(0, Ordering::SeqCst);
        self.verify_calls.store(0, Ordering::SeqCst);
    }

    fn verify_count(&self) -> usize {
        self.verify_calls.load(Ordering::SeqCst)
    }
}

impl Hasher for CountingHasher {
    fn compute_event_hash(&self, event: &Event) -> Result<String, ArlogError> {
        self.compute_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.compute_event_hash(event)
    }

    fn verify_event_hash(&self, event: &Event) -> Result<bool, ArlogError> {
        self.verify_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.verify_event_hash(event)
    }

    fn compute_bytes_hash(&self, data: &[u8]) -> Option<String> {
        self.inner.compute_bytes_hash(data)
    }
}

fn make_counting_store(
    root: &Path,
    hasher: CountingHasher,
) -> FileStore<CountingHasher, SystemClock> {
    FileStore::new(root, hasher, SystemClock::new())
}

fn active_branch_dir<H: Hasher, C: Clock>(store: &FileStore<H, C>, branch: &str) -> PathBuf {
    let head: HeadPointer =
        read_json_file_bounded(&store.arlog_dir().join("HEAD"), 65_536, "read HEAD").expect("HEAD");
    store
        .arlog_dir()
        .join("sessions")
        .join(head.session_id)
        .join("branches")
        .join(branch)
}

fn append_event_detail<H: Hasher + 'static, C: Clock + 'static>(
    store: &FileStore<H, C>,
    branch: &str,
    detail: EventDetail,
    signer: Option<&Ed25519EventSigner>,
) -> Result<Event, ArlogError> {
    let clock = SystemClock::new();
    let hasher = Blake3Hasher;
    store.with_write_tx(branch, |tx| {
        let mut state = tx.load_state()?;
        let mut ev = Event {
            schema_version: SCHEMA_VERSION_V1,
            id: clock.new_ulid(),
            seq: state.last_seq.saturating_add(1),
            ts: clock.utc_rfc3339(),
            session: tx.session_id().to_owned(),
            branch: tx.branch().to_owned(),
            actor: "dev".to_owned(),
            model_id: None,
            machine_id: signer.and_then(|s| s.machine_id().map(str::to_owned)),
            attestation: None,
            prev_hash: state.last_hash.clone(),
            hash: String::new(),
            detail,
        };
        ev.hash = hasher.compute_event_hash(&ev)?;
        if let Some(s) = signer {
            ev.attestation = s.sign_event(&ev)?;
        }
        let line = serde_json::to_vec(&ev).expect("serialize event");
        tx.append_event(&ev, &line)?;
        state.apply_event(&ev);
        tx.save_state(&state)?;
        Ok(ev)
    })
}

fn append_padded_intent<H: Hasher + 'static, C: Clock + 'static>(
    store: &FileStore<H, C>,
    branch: &str,
    label: &str,
    pad_len: usize,
) -> Result<Event, ArlogError> {
    let goal = format!("{label}:{}", "x".repeat(pad_len));
    append_event_detail(
        store,
        branch,
        EventDetail::Intent {
            goal,
            cleared: false,
        },
        None,
    )
}

fn create_fork_branch<H: Hasher + 'static, C: Clock + 'static>(
    store: &FileStore<H, C>,
    parent_branch: &str,
    new_branch: &str,
    fork_seq: u64,
) -> Result<(), ArlogError> {
    let parent_events = store.read_all(parent_branch)?;
    let anchor_ev = parent_events
        .iter()
        .find(|ev| ev.seq == fork_seq)
        .cloned()
        .expect("anchor event must exist");
    let mut base_state = SessionState::new_root(anchor_ev.session.clone(), parent_branch);
    for ev in parent_events.iter().filter(|e| e.seq <= fork_seq) {
        base_state.apply_event(ev);
    }
    let meta = BranchMeta {
        session_id: anchor_ev.session,
        parent_session: None,
        branch: new_branch.to_owned(),
        parent_branch: Some(parent_branch.to_owned()),
        fork_seq: Some(fork_seq),
        anchor_hash: anchor_ev.hash,
        relocated_from_branch: None,
        relocated_through_seq: None,
    };
    let initial_state = SessionState::from_fork(&meta, &base_state)?;
    store.with_write_tx(parent_branch, |tx| tx.create_fork(&meta, &initial_state))
}

#[test]
fn o1_incremental_checkpoint_o_delta_write_and_read_scaling() {
    let tmp = TempDir::new().expect("tempdir");
    let hasher = CountingHasher::new();
    let store = Arc::new(make_counting_store(tmp.path(), hasher.clone()));
    let cfg = Config {
        log_rotation_bytes: 2_048,
        ..Config::default()
    };
    store.init_with_config(&cfg).expect("init");

    // Append 32 events across >= 5 rotated segments and confirm steady-state O(1) verification.
    for i in 1..=32u64 {
        hasher.reset();
        let ev = append_padded_intent(&store, DEFAULT_BRANCH, &format!("g-{i}"), 350)
            .expect("append event");
        assert_eq!(ev.seq, i);
        // Steady-state write verifies ONLY the single newly appended event in append_event
        // (zero historical events re-hashed in recover_and_reconcile_write).
        assert_eq!(
            hasher.verify_count(),
            1,
            "steady-state append #{i} must not re-hash historical events"
        );
    }

    let bdir = active_branch_dir(&store, DEFAULT_BRANCH);
    let segments = list_segments(&bdir).expect("segments");
    assert!(
        segments.len() >= 5,
        "expected >= 5 rotated segments, got {}",
        segments.len()
    );

    // Caught-up load_state does ZERO event hash verifications.
    hasher.reset();
    let state_at_32 = store.load_state(DEFAULT_BRANCH).expect("load state 32");
    assert_eq!(state_at_32.last_seq, 32);
    assert!(state_at_32.tip_checkpoint.is_some());
    assert_eq!(hasher.verify_count(), 0);

    // Append 3 more events, then revert state.json back to seq 32 to simulate K=3 delta events.
    for i in 33..=35u64 {
        append_padded_intent(&store, DEFAULT_BRANCH, &format!("g-{i}"), 350).expect("append delta");
    }
    let state_path = bdir.join(STATE_FILE_NAME);
    atomic_write_json(&state_path, &state_at_32, "simulate 3-event drift").expect("write stale");
    let raw_before = fs::read(&state_path).expect("read stale state");

    // Shared load_state verifies ONLY the 3 delta events and never mutates state.json.
    hasher.reset();
    let reconciled = store.load_state(DEFAULT_BRANCH).expect("reconcile read");
    assert_eq!(reconciled.last_seq, 35);
    assert_eq!(hasher.verify_count(), 3);
    assert_eq!(fs::read(&state_path).expect("read after load"), raw_before);

    // Next write_tx verifies ONLY those 3 delta events + 1 newly appended event = 4 total.
    hasher.reset();
    let ev36 = append_padded_intent(&store, DEFAULT_BRANCH, "g-36", 350).expect("append 36");
    assert_eq!(ev36.seq, 36);
    assert_eq!(hasher.verify_count(), 4);

    // Subsequent load_state is caught up again (0 hashes).
    hasher.reset();
    let state_at_36 = store.load_state(DEFAULT_BRANCH).expect("load state 36");
    assert_eq!(state_at_36.last_seq, 36);
    assert_eq!(hasher.verify_count(), 0);
}

#[test]
fn o2_checkpoint_fallback_upgrade_misaligned_truncation_and_torn_tail() {
    let tmp = TempDir::new().expect("tempdir");
    let hasher = CountingHasher::new();
    let store = Arc::new(make_counting_store(tmp.path(), hasher.clone()));
    let cfg = Config {
        log_rotation_bytes: 2_048,
        ..Config::default()
    };
    store.init_with_config(&cfg).expect("init");
    for i in 1..=10 {
        append_padded_intent(&store, DEFAULT_BRANCH, &format!("e-{i}"), 300).expect("append");
    }

    let bdir = active_branch_dir(&store, DEFAULT_BRANCH);
    let state_path = bdir.join(STATE_FILE_NAME);

    // 1. v1.0-v2.4 upgrade: strip tip_checkpoint from state.json.
    let mut legacy_state: SessionState =
        read_json_file_bounded(&state_path, 16_777_216, "read state").expect("state");
    legacy_state.tip_checkpoint = None;
    atomic_write_json(&state_path, &legacy_state, "write legacy state").expect("legacy state");
    let legacy_bytes = fs::read(&state_path).expect("legacy bytes");

    // Read-only load_state falls back cleanly without mutating state.json.
    hasher.reset();
    let loaded = store.load_state(DEFAULT_BRANCH).expect("legacy load");
    assert_eq!(loaded.last_seq, 10);
    assert!(loaded.tip_checkpoint.is_some());
    assert_eq!(hasher.verify_count(), 10);
    assert_eq!(fs::read(&state_path).expect("unchanged"), legacy_bytes);

    // Pinned read-only session also loads legacy state without mutating disk.
    let head: HeadPointer =
        read_json_file_bounded(&store.arlog_dir().join("HEAD"), 65_536, "HEAD").expect("head");
    let pinned = FileStore::with_pinned_session(
        tmp.path(),
        hasher.clone(),
        SystemClock::new(),
        head.session_id,
    )
    .expect("pinned");
    let pinned_state = pinned.load_state(DEFAULT_BRANCH).expect("pinned load");
    assert_eq!(pinned_state.last_seq, 10);
    assert_eq!(
        fs::read(&state_path).expect("still unchanged"),
        legacy_bytes
    );

    // Next write_tx falls back once and upgrades state.json with TipCheckpoint.
    append_padded_intent(&store, DEFAULT_BRANCH, "e-11", 300).expect("upgrade write");
    let upgraded: SessionState =
        read_json_file_bounded(&state_path, 16_777_216, "read upgraded").expect("upgraded");
    assert!(upgraded.tip_checkpoint.is_some());
    hasher.reset();
    assert_eq!(
        store
            .load_state(DEFAULT_BRANCH)
            .expect("fast load")
            .last_seq,
        11
    );
    assert_eq!(hasher.verify_count(), 0);

    // 2. Misaligned byte_offset (not on '\n' boundary) falls back without false halt.
    let mut misaligned = upgraded.clone();
    if let Some(ref mut cp) = misaligned.tip_checkpoint {
        cp.byte_offset = cp.byte_offset.saturating_sub(3);
    }
    atomic_write_json(&state_path, &misaligned, "write misaligned").expect("misaligned");
    hasher.reset();
    assert_eq!(
        store
            .load_state(DEFAULT_BRANCH)
            .expect("misaligned load")
            .last_seq,
        11
    );
    assert_eq!(hasher.verify_count(), 11);
    append_padded_intent(&store, DEFAULT_BRANCH, "e-12", 300).expect("recover misaligned");
    hasher.reset();
    assert_eq!(
        store.load_state(DEFAULT_BRANCH).expect("repaired").last_seq,
        12
    );
    assert_eq!(hasher.verify_count(), 0);

    // 3. Trailing torn tail after valid checkpoint: read tolerates, write quarantines & recovers.
    let segs = list_segments(&bdir).expect("segs");
    let last_seg = &segs.last().expect("last seg").1;
    {
        let mut f = OpenOptions::new()
            .append(true)
            .open(last_seg)
            .expect("open");
        f.write_all(b"{\"schema_version\":1,\"partial\":true")
            .expect("write torn tail");
        f.sync_all().expect("sync");
    }
    hasher.reset();
    assert_eq!(
        store
            .load_state(DEFAULT_BRANCH)
            .expect("tolerates tail")
            .last_seq,
        12
    );
    assert_eq!(hasher.verify_count(), 0);

    let after_torn = append_padded_intent(&store, DEFAULT_BRANCH, "e-14", 300).expect("recover");
    // seq 13 = TornTailRecovered audit event, seq 14 = e-14
    assert_eq!(after_torn.seq, 14);
    hasher.reset();
    assert_eq!(
        store
            .load_state(DEFAULT_BRANCH)
            .expect("post torn")
            .last_seq,
        14
    );
    assert_eq!(hasher.verify_count(), 0);

    // 4. Truncated active segment (< cp.byte_offset): falls back, fails closed & halts branch.
    let segs2 = list_segments(&bdir).expect("segs2");
    let last_seg2 = &segs2.last().expect("last seg2").1;
    let cur_len = fs::metadata(last_seg2).expect("meta").len();
    {
        let f = OpenOptions::new()
            .write(true)
            .open(last_seg2)
            .expect("open");
        f.set_len(cur_len.saturating_sub(25)).expect("truncate");
        f.sync_all().expect("sync");
    }
    let err = append_padded_intent(&store, DEFAULT_BRANCH, "e-15", 300)
        .expect_err("truncated segment must fail closed");
    assert!(matches!(err, ArlogError::CorruptLedger { .. }));
    let halted_state: SessionState =
        read_json_file_bounded(&state_path, 16_777_216, "halted").expect("halted");
    assert!(halted_state.halted);
    assert!(halted_state.tip_checkpoint.is_none());
}

#[test]
fn o3_backward_segment_scanning_recent_event_and_fork_parity() {
    let tmp = TempDir::new().expect("tempdir");
    let hasher = CountingHasher::new();
    let store = Arc::new(make_counting_store(tmp.path(), hasher.clone()));
    let cfg = Config {
        log_rotation_bytes: 2_048,
        ..Config::default()
    };
    store.init_with_config(&cfg).expect("init");

    for i in 1..=25u64 {
        if i == 24 {
            append_event_detail(
                &store,
                DEFAULT_BRANCH,
                EventDetail::Proof {
                    task: "t-scale".to_owned(),
                    cmd: "cargo test".to_owned(),
                    exit_code: 0,
                    stage: ProofStage::Green,
                    output_snippet: "ok 24".to_owned(),
                    verified_by_os: true,
                    duration_ms: Some(12),
                    output_bytes: Some(5),
                    output_blake3: None,
                    git_state: None,
                    env_fingerprint: None,
                    env_scrubbed: None,
                    env_passed_keys: Vec::new(),
                    cmd_blake3: None,
                },
                None,
            )
            .expect("proof 24");
        } else {
            append_padded_intent(&store, DEFAULT_BRANCH, &format!("main-{i}"), 350)
                .expect("append main");
        }
    }

    let full_main = store.read_all(DEFAULT_BRANCH).expect("full main");
    assert_eq!(full_main.len(), 25);
    let main_segs = list_segments(&active_branch_dir(&store, DEFAULT_BRANCH)).expect("main segs");
    assert!(main_segs.len() >= 4);

    let query = QueryService::new(Arc::clone(&store), hasher.clone(), TextProjector::default());

    // 1. read_recent(limit=3) skips older segments and matches read_all tail.
    hasher.reset();
    let recent = store
        .read_recent(DEFAULT_BRANCH, 3, None)
        .expect("read_recent");
    let recent_hashes = hasher.verify_count();
    assert_eq!(recent, full_main[22..25]);
    assert!(
        recent_hashes < full_main.len(),
        "backward read_recent must skip older segments (verified {recent_hashes} vs {})",
        full_main.len()
    );

    // 2. read_recent_with_tip and empty-filter get_filtered_events_with_tip with since_seq stop early.
    hasher.reset();
    let (delta, tip) = query
        .get_filtered_events_with_tip(DEFAULT_BRANCH, &EventFilter::default(), 50, Some(23))
        .expect("filtered empty");
    let delta_hashes = hasher.verify_count();
    assert_eq!(tip, 25);
    assert_eq!(delta, full_main[23..25]);
    assert!(delta_hashes < full_main.len());

    // 3. read_event / get_event / get_proof_detail skip older segments.
    hasher.reset();
    let ev25 = query.get_event(DEFAULT_BRANCH, 25).expect("get_event 25");
    assert_eq!(ev25, full_main[24]);
    assert!(hasher.verify_count() < full_main.len());

    hasher.reset();
    let proof_detail = query
        .get_proof_detail(
            DEFAULT_BRANCH,
            &ProofDetailRequest {
                seq: 24,
                offset: 0,
                max_bytes: 512,
            },
        )
        .expect("proof detail 24");
    assert_eq!(proof_detail.seq, 24);
    assert_eq!(proof_detail.content, "ok 24");
    assert!(hasher.verify_count() < full_main.len());

    // 4. Forked ancestry: main (1..=25) -> child (fork at 20, local 21..=28) -> grandchild (fork at 12 < 20, local 13..=14)
    create_fork_branch(&store, DEFAULT_BRANCH, "child", 20).expect("fork child");
    for i in 21..=28 {
        append_padded_intent(&store, "child", &format!("child-{i}"), 350).expect("child ev");
    }
    create_fork_branch(&store, "child", "grandchild", 12).expect("fork grandchild");
    for i in 13..=14 {
        append_padded_intent(&store, "grandchild", &format!("gc-{i}"), 350).expect("gc ev");
    }

    let full_child = store.read_all("child").expect("full child");
    assert_eq!(full_child.len(), 28);
    let full_gc = store.read_all("grandchild").expect("full grandchild");
    assert_eq!(full_gc.len(), 14);
    assert_eq!(full_gc.last().expect("last").seq, 14);

    // Recent on child staying inside child's newest segment never scans parent.
    hasher.reset();
    let child_tail = store.read_recent("child", 2, None).expect("child tail");
    assert_eq!(child_tail, full_child[26..28]);
    assert!(hasher.verify_count() < 10);

    // Recent on child crossing fork boundary into parent matches full_child identically.
    let child_cross = store.read_recent("child", 12, None).expect("child cross");
    assert_eq!(child_cross, full_child[16..28]);

    // read_event across fork boundary (child -> parent, grandchild -> main skipping child).
    assert_eq!(
        store.read_event("child", 18).expect("child read parent"),
        Some(full_child[17].clone())
    );
    assert_eq!(
        store.read_event("grandchild", 10).expect("gc read main"),
        Some(full_gc[9].clone())
    );
    assert_eq!(
        store.read_event("grandchild", 15).expect("gc out of range"),
        None
    );

    // Tampered fork anchor_hash fails closed on backward scans crossing into parent.
    let child_meta_path = active_branch_dir(&store, "child").join(META_FILE_NAME);
    let mut child_meta: BranchMeta =
        read_json_file_bounded(&child_meta_path, 65_536, "child meta").expect("child meta");
    child_meta.anchor_hash = "0".repeat(64);
    atomic_write_json(&child_meta_path, &child_meta, "corrupt anchor").expect("write bad anchor");

    let cross_err = store
        .read_recent("child", 12, None)
        .expect_err("tampered fork anchor must fail closed on read_recent");
    assert!(matches!(cross_err, ArlogError::HashChainMismatch { .. }));

    let ev_err = store
        .read_event("child", 18)
        .expect_err("tampered fork anchor must fail closed on read_event");
    assert!(matches!(ev_err, ArlogError::HashChainMismatch { .. }));
}

#[test]
fn o4_single_pass_verify_branch_full_and_cli_mcp_parity() {
    let tmp = TempDir::new().expect("tempdir");
    let hasher = CountingHasher::new();
    let store = Arc::new(make_counting_store(tmp.path(), hasher.clone()));
    store.init().expect("init");

    let signer = Ed25519EventSigner::from_seed("dev-box".to_owned(), Zeroizing::new([44u8; 32]))
        .expect("signer");
    let mut machines = BTreeMap::new();
    machines.insert(
        "dev-box".to_owned(),
        MachineRecord {
            machine_id: "dev-box".to_owned(),
            key_id: signer.key_id().to_owned(),
            public_key: signer.public_key_b64(),
            label: Some("Slice 44 Box".to_owned()),
            enrolled_at: "2026-12-25T00:00:00Z".to_owned(),
            revoked_at: None,
            revoke_reason: None,
        },
    );
    let registry = MachineRegistry {
        schema_version: SCHEMA_VERSION_V1,
        workspace_id: SystemClock::new().new_ulid(),
        machines,
    };
    store
        .save_machine_registry(&registry)
        .expect("save machines");

    // 2 legacy unsigned events + 10 signed events = 12 total.
    for i in 1..=2 {
        append_padded_intent(&store, DEFAULT_BRANCH, &format!("legacy-{i}"), 20).expect("legacy");
    }
    for i in 3..=12 {
        append_event_detail(
            &store,
            DEFAULT_BRANCH,
            EventDetail::Intent {
                goal: format!("signed-{i}"),
                cleared: false,
            },
            Some(&signer),
        )
        .expect("signed");
    }

    let query = QueryService::new(Arc::clone(&store), hasher.clone(), TextProjector::default());

    // Single-pass verify_branch_full: EXACTLY 12 BLAKE3 hash verifications (1x, not 2x or 3x).
    hasher.reset();
    let report = query
        .verify_branch_full(DEFAULT_BRANCH, &Ed25519SignatureVerifier)
        .expect("verify_branch_full");
    assert_eq!(report.verified_events, 12);
    assert_eq!(report.attestations.verified_signed, 10);
    assert_eq!(report.attestations.unsigned_legacy, 2);
    assert_eq!(
        hasher.verify_count(),
        12,
        "verify_branch_full must hash each event strictly once"
    );

    // Single-pass QueryPort::verify_chain: EXACTLY 12 BLAKE3 hash verifications.
    hasher.reset();
    let tip = query.verify_chain(DEFAULT_BRANCH).expect("verify_chain");
    assert_eq!(tip, 12);
    assert_eq!(
        hasher.verify_count(),
        12,
        "verify_chain must hash each event strictly once"
    );

    // CLI `arlog verify` output parity.
    let mut cli_out = Vec::new();
    let mut cli_err = Vec::new();
    let code = run_cli(
        [
            "arlog",
            "--workspace",
            tmp.path().to_str().unwrap(),
            "verify",
        ],
        tmp.path(),
        &mut cli_out,
        &mut cli_err,
    );
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&cli_err));
    let cli_stdout = String::from_utf8_lossy(&cli_out);
    assert!(cli_stdout.contains("VERIFIED branch `main` (events: 12, signed: 10, legacy: 2)"));

    // MCP `arlog_verify_chain` JSON parity (initialize + tools/call).
    let init_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": { "name": "test", "version": "1.0" }
        }
    });
    let init_notif = json!({
        "jsonrpc": "2.0",
        "method": "notifications/initialized"
    });
    let call_req = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": { "name": "arlog_verify_chain", "arguments": {} }
    });
    let input = format!("{init_req}\n{init_notif}\n{call_req}\n");
    let mut mcp_out = Vec::new();
    let mut mcp_err = Vec::new();
    let mcp_code = serve_mcp_with_config(
        tmp.path().to_path_buf(),
        None,
        McpServerConfig {
            read_only: true,
            ..McpServerConfig::default()
        },
        input.as_bytes(),
        &mut mcp_out,
        &mut mcp_err,
    );
    assert_eq!(
        mcp_code,
        0,
        "mcp stderr: {}",
        String::from_utf8_lossy(&mcp_err)
    );
    let mcp_lines: Vec<&str> = std::str::from_utf8(&mcp_out)
        .expect("utf8")
        .lines()
        .collect();
    let resp: Value = serde_json::from_str(mcp_lines.last().expect("call resp")).expect("mcp json");
    let text = resp["result"]["content"][0]["text"]
        .as_str()
        .expect("content text");
    let parsed: Value = serde_json::from_str(text).expect("tool payload");
    assert_eq!(parsed["verified"], true);
    assert_eq!(parsed["verified_events"], 12);
    assert_eq!(parsed["signed_events"], 10);
    assert_eq!(parsed["legacy_events"], 2);

    // Chain-error-before-signature-error precedence:
    // Corrupt event #5's payload (HashChainMismatch) AND corrupt event #3's Ed25519 signature
    // (syntactically valid base64url that fails Ed25519 verification).
    let seg_path = active_branch_dir(&store, DEFAULT_BRANCH).join("events.jsonl");
    let raw = fs::read_to_string(&seg_path).expect("read seg");
    let mut lines: Vec<String> = raw.lines().map(ToOwned::to_owned).collect();
    let mut ev3: Value = serde_json::from_str(&lines[2]).expect("ev3");
    let orig_sig = ev3["attestation"]["signature"]
        .as_str()
        .expect("sig")
        .to_owned();
    let mut bad_sig = orig_sig.into_bytes();
    bad_sig[0] = if bad_sig[0] == b'A' { b'B' } else { b'A' };
    ev3["attestation"]["signature"] = Value::String(String::from_utf8(bad_sig).expect("utf8"));
    lines[2] = serde_json::to_string(&ev3).expect("ser ev3");
    lines[4] = lines[4].replacen("signed-5", "SIGNED-5", 1);
    fs::write(&seg_path, format!("{}\n", lines.join("\n"))).expect("write tampered");

    let err = query
        .verify_branch_full(DEFAULT_BRANCH, &Ed25519SignatureVerifier)
        .expect_err("must report hash error before signature error");
    assert!(
        matches!(err, ArlogError::HashChainMismatch { seq: 5, .. }),
        "unexpected error: {err:?}"
    );
}

#[test]
fn o5_zero_clone_full_chain_single_lock_report_rollover_and_config_dedup() {
    let tmp = TempDir::new().expect("tempdir");
    let hasher = CountingHasher::new();
    let store = Arc::new(make_counting_store(tmp.path(), hasher.clone()));
    let cfg = Config {
        log_rotation_bytes: 2_048,
        lock_timeout_secs: 7,
        ..Config::default()
    };
    store.init_with_config(&cfg).expect("init");

    for i in 1..=20 {
        append_padded_intent(&store, DEFAULT_BRANCH, &format!("root-{i}"), 350).expect("root ev");
    }
    create_fork_branch(&store, DEFAULT_BRANCH, "feat", 18).expect("fork feat");
    append_padded_intent(&store, "feat", "feat-19", 50).expect("feat 19");

    // 1. Single-lock read_branch_snapshot returns consistent (state, events).
    let (snap_state, snap_events) = store.read_branch_snapshot("feat").expect("snapshot");
    assert_eq!(snap_state.last_seq, 19);
    assert_eq!(snap_events.len(), 19);
    assert_eq!(snap_events.last().expect("last").hash, snap_state.last_hash);

    // 2. rollover_session with carry_open = false skips ancestor full-chain reads (0 hashes when caught up).
    hasher.reset();
    let rolled = store
        .rollover_session("feat", false, "dev")
        .expect("clean rollover");
    assert_eq!(rolled.events_written, 0);
    assert_eq!(
        hasher.verify_count(),
        0,
        "clean rollover without --carry-open must skip parent full-chain verification"
    );
    // New rolled session starts with a valid TipCheckpoint so load_state is 0-hash.
    let new_state = store.load_state(DEFAULT_BRANCH).expect("new session state");
    assert_eq!(new_state.session_id, rolled.new_session_id);
    assert_eq!(
        new_state.tip_checkpoint,
        Some(TipCheckpoint {
            segment_index: 1,
            byte_offset: 0,
            tip_seq: 0,
            tip_hash: "GENESIS".to_owned(),
        })
    );

    // 3. Rollover without --carry-open still rejects a halted source branch.
    let bdir = active_branch_dir(&store, DEFAULT_BRANCH);
    let mut halted = new_state;
    halted.halted = true;
    halted.halt_reason = Some("test halt".to_owned());
    atomic_write_json(&bdir.join(STATE_FILE_NAME), &halted, "write halted").expect("write halted");

    let (halted_snap, halted_events) = store
        .read_branch_snapshot(DEFAULT_BRANCH)
        .expect("halted snapshot");
    assert!(halted_snap.halted);
    assert!(halted_events.is_empty());

    let roll_err = store
        .rollover_session(DEFAULT_BRANCH, false, "dev")
        .expect_err("halted branch must block rollover");
    assert!(matches!(roll_err, ArlogError::BranchHalted { .. }));

    // 4. Config deduplication preserves custom lock_timeout_secs and observes concurrent mutations.
    assert_eq!(store.load_config().expect("load cfg").lock_timeout_secs, 7);
    let updated_cfg = Config {
        log_rotation_bytes: 4_096,
        lock_timeout_secs: 11,
        ..Config::default()
    };
    store.save_config(&updated_cfg).expect("save cfg");
    let reloaded = store.load_config().expect("reload cfg");
    assert_eq!(reloaded.lock_timeout_secs, 11);
    assert_eq!(reloaded.log_rotation_bytes, 4_096);
}

#[test]
fn rt_h1_empty_base_segment_fails_closed_on_backward_reads() {
    let tmp = TempDir::new().expect("tempdir");
    let hasher = CountingHasher::new();
    let store = Arc::new(make_counting_store(tmp.path(), hasher));
    let cfg = Config {
        log_rotation_bytes: 1_024,
        ..Config::default()
    };
    store.init_with_config(&cfg).expect("init");
    for i in 1..=8 {
        append_padded_intent(&store, DEFAULT_BRANCH, &format!("h1-{i}"), 300).expect("append");
    }

    let bdir = active_branch_dir(&store, DEFAULT_BRANCH);
    let segs = list_segments(&bdir).expect("segs");
    assert!(segs.len() >= 2, "need at least 2 segments");

    // Truncate segment 1 (events.jsonl) to 0 bytes while segment 2+ still has events.
    fs::write(&segs[0].1, b"").expect("wipe seg 1");

    let recent_err = store
        .read_recent(DEFAULT_BRANCH, 100, None)
        .expect_err("empty seg 1 before seg 2 must fail closed on read_recent");
    assert!(matches!(recent_err, ArlogError::CorruptLedger { .. }));

    let ev_err = store
        .read_event(DEFAULT_BRANCH, 1)
        .expect_err("empty seg 1 before seg 2 must fail closed on read_event");
    assert!(matches!(ev_err, ArlogError::CorruptLedger { .. }));
}

#[test]
fn rt_h2_checkpoint_seg_gt_1_byte_offset_zero_triggers_fallback_and_halt() {
    let tmp = TempDir::new().expect("tempdir");
    let hasher = CountingHasher::new();
    let store = Arc::new(make_counting_store(tmp.path(), hasher));
    let cfg = Config {
        log_rotation_bytes: 1_024,
        ..Config::default()
    };
    store.init_with_config(&cfg).expect("init");
    for i in 1..=6 {
        append_padded_intent(&store, DEFAULT_BRANCH, &format!("h2-{i}"), 300).expect("append");
    }

    let bdir = active_branch_dir(&store, DEFAULT_BRANCH);
    let segs = list_segments(&bdir).expect("segs");
    assert!(segs.len() >= 2);
    // Wipe all segments to 0 bytes and forge tip_checkpoint { segment_index: 2, byte_offset: 0 }.
    for (_, path) in &segs {
        fs::write(path, b"").expect("wipe seg");
    }
    let state_path = bdir.join(STATE_FILE_NAME);
    let mut state: SessionState =
        read_json_file_bounded(&state_path, 16_777_216, "read state").expect("state");
    state.tip_checkpoint = Some(TipCheckpoint {
        segment_index: 2,
        byte_offset: 0,
        tip_seq: state.last_seq,
        tip_hash: state.last_hash.clone(),
    });
    atomic_write_json(&state_path, &state, "write forged checkpoint").expect("write state");

    assert!(matches!(
        store.load_state(DEFAULT_BRANCH),
        Err(ArlogError::CorruptLedger { .. })
    ));
    assert!(matches!(
        append_padded_intent(&store, DEFAULT_BRANCH, "h2-7", 50),
        Err(ArlogError::CorruptLedger { .. })
    ));
    let halted: SessionState =
        read_json_file_bounded(&state_path, 16_777_216, "halted").expect("halted");
    assert!(halted.halted);
}

#[test]
fn rt_h3_symlink_branch_dir_and_non_regular_segment_fail_closed() {
    let tmp = TempDir::new().expect("tempdir");
    let hasher = CountingHasher::new();
    let store = Arc::new(make_counting_store(tmp.path(), hasher));
    let cfg = Config {
        log_rotation_bytes: 1_024,
        ..Config::default()
    };
    store.init_with_config(&cfg).expect("init");
    for i in 1..=8 {
        append_padded_intent(&store, DEFAULT_BRANCH, &format!("h3-{i}"), 300).expect("append");
    }

    // Replace unvisited segment 1 (events.jsonl) with a directory while checkpoint points to seg >= 2.
    let bdir = active_branch_dir(&store, DEFAULT_BRANCH);
    let seg1 = bdir.join("events.jsonl");
    fs::remove_file(&seg1).expect("rm seg1");
    fs::create_dir(&seg1).expect("dir seg1");

    assert!(matches!(
        store.load_state(DEFAULT_BRANCH),
        Err(ArlogError::CorruptLedger { .. })
    ));
    assert!(matches!(
        store.read_recent(DEFAULT_BRANCH, 1, None),
        Err(ArlogError::CorruptLedger { .. })
    ));
    assert!(matches!(
        append_padded_intent(&store, DEFAULT_BRANCH, "h3-9", 50),
        Err(ArlogError::CorruptLedger { .. })
    ));

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let tmp2 = TempDir::new().expect("tempdir2");
        let store2 = Arc::new(make_counting_store(tmp2.path(), CountingHasher::new()));
        store2.init().expect("init2");
        append_padded_intent(&store2, DEFAULT_BRANCH, "ok", 20).expect("ev1");

        let real_dir = active_branch_dir(&store2, DEFAULT_BRANCH);
        let moved_dir = tmp2.path().join("outside-branch");
        fs::rename(&real_dir, &moved_dir).expect("move outside");
        symlink(&moved_dir, &real_dir).expect("symlink branch dir");

        assert!(matches!(
            store2.rollover_session(DEFAULT_BRANCH, false, "dev"),
            Err(ArlogError::CorruptLedger { .. })
        ));
        assert!(matches!(
            append_padded_intent(&store2, DEFAULT_BRANCH, "blocked", 20),
            Err(ArlogError::CorruptLedger { .. })
        ));
    }
}

#[test]
fn rt_h4_empty_fork_verifies_parent_anchor_on_zero_limit_and_since_seq() {
    let tmp = TempDir::new().expect("tempdir");
    let store = Arc::new(make_counting_store(tmp.path(), CountingHasher::new()));
    store.init().expect("init");
    for i in 1..=5 {
        append_padded_intent(&store, DEFAULT_BRANCH, &format!("h4-{i}"), 40).expect("ev");
    }
    create_fork_branch(&store, DEFAULT_BRANCH, "empty-fork", 5).expect("fork");

    // Corrupt empty-fork's anchor_hash while leaving its local events.jsonl empty.
    let meta_path = active_branch_dir(&store, "empty-fork").join(META_FILE_NAME);
    let mut meta: BranchMeta =
        read_json_file_bounded(&meta_path, 65_536, "read meta").expect("meta");
    meta.anchor_hash = "f".repeat(64);
    atomic_write_json(&meta_path, &meta, "corrupt anchor").expect("write bad anchor");

    assert!(matches!(
        store.read_recent_with_tip("empty-fork", 0, None),
        Err(ArlogError::HashChainMismatch { seq: 5, .. })
    ));
    assert!(matches!(
        store.read_recent_with_tip("empty-fork", 10, Some(5)),
        Err(ArlogError::HashChainMismatch { seq: 5, .. })
    ));
}

#[test]
fn rt_h5_relocated_branch_truncation_fails_closed_on_read_event_and_descendant_recent() {
    let tmp = TempDir::new().expect("tempdir");
    let store = Arc::new(make_counting_store(tmp.path(), CountingHasher::new()));
    store.init().expect("init");
    for i in 1..=5 {
        append_padded_intent(&store, DEFAULT_BRANCH, &format!("h5-{i}"), 30).expect("ev");
    }
    create_fork_branch(&store, DEFAULT_BRANCH, "child", 5).expect("fork");

    // Mark main as relocated_through_seq = 10 while its log tip is only 5.
    let main_meta_path = active_branch_dir(&store, DEFAULT_BRANCH).join(META_FILE_NAME);
    let mut main_meta: BranchMeta =
        read_json_file_bounded(&main_meta_path, 65_536, "main meta").expect("meta");
    main_meta.relocated_from_branch = Some("other".to_owned());
    main_meta.relocated_through_seq = Some(10);
    atomic_write_json(&main_meta_path, &main_meta, "relocate main").expect("write meta");

    assert!(matches!(
        store.read_event(DEFAULT_BRANCH, 3),
        Err(ArlogError::CorruptLedger { .. })
    ));
    assert!(matches!(
        store.read_recent("child", 5, None),
        Err(ArlogError::CorruptLedger { .. })
    ));
}

#[test]
fn rt_m1_m2_m3_unhalt_ancestor_torn_tail_overflow_and_snapshot_checkpoint() {
    let tmp = TempDir::new().expect("tempdir");
    let store = Arc::new(make_counting_store(tmp.path(), CountingHasher::new()));
    store.init().expect("init");
    for i in 1..=4 {
        append_padded_intent(&store, DEFAULT_BRANCH, &format!("m-{i}"), 30).expect("ev");
    }
    create_fork_branch(&store, DEFAULT_BRANCH, "child", 4).expect("fork");
    append_padded_intent(&store, "child", "child-5", 30).expect("ev5");

    // M2: BranchMeta::validate rejects fork_seq == u64::MAX.
    let overflow_meta = BranchMeta {
        session_id: "2026-12-25-001".to_owned(),
        parent_session: None,
        branch: "child".to_owned(),
        parent_branch: Some(DEFAULT_BRANCH.to_owned()),
        fork_seq: Some(u64::MAX),
        anchor_hash: "a".repeat(64),
        relocated_from_branch: None,
        relocated_through_seq: None,
    };
    assert!(matches!(
        overflow_meta.validate(),
        Err(ArlogError::InvalidInput {
            field: "fork_seq",
            ..
        })
    ));

    // M3: read_branch_snapshot clears stale tip_checkpoint when reconciling drifted state.json.
    let child_dir = active_branch_dir(&store, "child");
    let state_at_5 = store.load_state("child").expect("state 5");
    append_padded_intent(&store, "child", "child-6", 30).expect("ev6");
    atomic_write_json(
        &child_dir.join(STATE_FILE_NAME),
        &state_at_5,
        "revert child state",
    )
    .expect("write stale");
    let (snap_state, snap_events) = store.read_branch_snapshot("child").expect("snapshot");
    assert_eq!(snap_state.last_seq, 6);
    assert_eq!(snap_events.len(), 6);
    assert!(snap_state.tip_checkpoint.is_none());

    // M1: unhalt on a halted child fails closed when parent has an unrecovered torn tail.
    let mut halted_child = store.load_state("child").expect("child state");
    halted_child.halted = true;
    halted_child.halt_reason = Some("test".to_owned());
    atomic_write_json(
        &child_dir.join(STATE_FILE_NAME),
        &halted_child,
        "halt child",
    )
    .expect("write halted");

    let parent_seg = active_branch_dir(&store, DEFAULT_BRANCH).join("events.jsonl");
    {
        let mut f = OpenOptions::new()
            .append(true)
            .open(&parent_seg)
            .expect("open");
        f.write_all(b"{\"partial_parent_tail\":true")
            .expect("write");
        f.sync_all().expect("sync");
    }

    let unhalt_err = store
        .with_unhalt_tx("child", |_tx, _rebuilt| Ok(()))
        .expect_err("unhalt must fail closed when ancestor has unrecovered torn tail");
    assert!(matches!(unhalt_err, ArlogError::CorruptLedger { .. }));
}

#[test]
fn rt_concurrent_config_mutation_during_lock_wait_reparses_fresh() {
    use std::sync::Barrier;
    use std::thread;
    use std::time::Duration;

    let tmp = TempDir::new().expect("tempdir");
    let store = Arc::new(make_counting_store(tmp.path(), CountingHasher::new()));
    let initial = Config {
        log_rotation_bytes: 4_096,
        lock_timeout_secs: 5,
        ..Config::default()
    };
    store.init_with_config(&initial).expect("init");

    let lock_acquired = Arc::new(Barrier::new(2));
    let store_reader = Arc::clone(&store);
    let barrier_reader = Arc::clone(&lock_acquired);

    let guard = store.acquire_workspace_lock(true).expect("exclusive lock");

    let handle = thread::spawn(move || {
        barrier_reader.wait();
        // Reads pre-lock hint (4_096) while writer holds exclusive lock, then blocks on lock.
        store_reader.load_config()
    });

    lock_acquired.wait();
    // Give the reader thread a moment to finish its pre-lock hint read and enter lock wait.
    thread::sleep(Duration::from_millis(40));

    let mutated = Config {
        log_rotation_bytes: 8_192,
        lock_timeout_secs: 9,
        ..Config::default()
    };
    atomic_write_json(&store.arlog_dir().join("config.json"), &mutated, "mutate").expect("mutate");
    drop(guard);

    let observed = handle
        .join()
        .expect("join reader")
        .expect("load_config after concurrent mutation");
    assert_eq!(observed.log_rotation_bytes, 8_192);
    assert_eq!(observed.lock_timeout_secs, 9);
}

#[test]
fn rt_mid_log_corruption_after_checkpoint_and_torn_tail_on_new_rotated_segment() {
    let tmp = TempDir::new().expect("tempdir");
    let store = Arc::new(make_counting_store(tmp.path(), CountingHasher::new()));
    store.init().expect("init");
    append_padded_intent(&store, DEFAULT_BRANCH, "e1", 30).expect("e1");
    append_padded_intent(&store, DEFAULT_BRANCH, "e2", 30).expect("e2");

    // 1. Crash leaving 0 valid events + torn tail on a newly rotated events.part2.jsonl.
    let bdir = active_branch_dir(&store, DEFAULT_BRANCH);
    let part2 = bdir.join("events.part2.jsonl");
    fs::write(&part2, b"{\"schema_version\":1,\"truncated\":").expect("write part2 torn");

    assert_eq!(
        store
            .load_state(DEFAULT_BRANCH)
            .expect("load tolerates")
            .last_seq,
        2
    );
    let recovered = append_padded_intent(&store, DEFAULT_BRANCH, "e4", 30).expect("recover part2");
    assert_eq!(recovered.seq, 4);

    // 2. Mid-log corruption appended after valid checkpoint halts branch on write.
    let segs = list_segments(&bdir).expect("segs");
    let active_seg = &segs.last().expect("last").1;
    {
        let mut f = OpenOptions::new()
            .append(true)
            .open(active_seg)
            .expect("open");
        f.write_all(b"{corrupt-line-1\n{corrupt-line-2\n")
            .expect("write mid-log");
        f.sync_all().expect("sync");
    }
    let err = append_padded_intent(&store, DEFAULT_BRANCH, "e5", 30)
        .expect_err("mid-log corruption after checkpoint must fail closed");
    assert!(matches!(err, ArlogError::CorruptLedger { .. }));
    let halted: SessionState =
        read_json_file_bounded(&bdir.join(STATE_FILE_NAME), 16_777_216, "state").expect("state");
    assert!(halted.halted);
}

#[test]
fn rt_verify_branch_full_fails_on_torn_tail_and_revoked_machine() {
    let tmp = TempDir::new().expect("tempdir");
    let hasher = CountingHasher::new();
    let store = Arc::new(make_counting_store(tmp.path(), hasher.clone()));
    store.init().expect("init");

    let signer = Ed25519EventSigner::from_seed("rev-box".to_owned(), Zeroizing::new([99u8; 32]))
        .expect("signer");
    let mut machines = BTreeMap::new();
    machines.insert(
        "rev-box".to_owned(),
        MachineRecord {
            machine_id: "rev-box".to_owned(),
            key_id: signer.key_id().to_owned(),
            public_key: signer.public_key_b64(),
            label: None,
            enrolled_at: "2026-12-25T00:00:00Z".to_owned(),
            revoked_at: Some("2026-12-25T01:00:00Z".to_owned()),
            revoke_reason: Some("rotated".to_owned()),
        },
    );
    let registry = MachineRegistry {
        schema_version: SCHEMA_VERSION_V1,
        workspace_id: SystemClock::new().new_ulid(),
        machines,
    };
    store.save_machine_registry(&registry).expect("save reg");
    append_event_detail(
        &store,
        DEFAULT_BRANCH,
        EventDetail::Intent {
            goal: "signed-by-revoked".to_owned(),
            cleared: false,
        },
        Some(&signer),
    )
    .expect("append signed");

    let query = QueryService::new(Arc::clone(&store), hasher, TextProjector::default());
    let rev_err = query
        .verify_branch_full(DEFAULT_BRANCH, &Ed25519SignatureVerifier)
        .expect_err("revoked machine must fail verify_branch_full");
    assert!(matches!(
        rev_err,
        ArlogError::SignatureVerificationFailed { .. }
    ));

    // Torn tail takes precedence as CorruptLedger.
    let seg = active_branch_dir(&store, DEFAULT_BRANCH).join("events.jsonl");
    {
        let mut f = OpenOptions::new().append(true).open(&seg).expect("open");
        f.write_all(b"{\"torn\":true").expect("write torn");
        f.sync_all().expect("sync");
    }
    let torn_err = query
        .verify_branch_full(DEFAULT_BRANCH, &Ed25519SignatureVerifier)
        .expect_err("torn tail must fail verify_branch_full");
    assert!(matches!(torn_err, ArlogError::CorruptLedger { .. }));
}
