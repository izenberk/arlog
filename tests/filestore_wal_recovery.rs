use std::fs::{self, OpenOptions};
use std::io::Write;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, mpsc};
use std::thread;

use arlog::ArlogError;
use arlog::adapters::outbound::filestore::io::{
    MAX_METADATA_JSON_BYTES, MAX_STATE_JSON_BYTES, atomic_write_json, read_json_file_bounded,
};
use arlog::adapters::outbound::filestore::lock::FileLockGuard;
use arlog::adapters::outbound::filestore::recovery::{META_FILE_NAME, STATE_FILE_NAME};
use arlog::adapters::outbound::filestore::segments::{MAX_QUARANTINE_BYTES, list_segments};
use arlog::adapters::outbound::{Blake3Hasher, FileStore, HeadPointer, SystemClock};
use arlog::core::domain::{
    BranchMeta, DEFAULT_BRANCH, Event, EventDetail, GENESIS_HASH, SCHEMA_VERSION_V1,
    SecurityViolation, SessionState,
};
use arlog::core::ports::{Clock, Hasher, LedgerStore, LedgerWriteTx};
use tempfile::TempDir;

fn read_json_file<T: serde::de::DeserializeOwned>(
    path: &Path,
    context: &'static str,
) -> Result<T, ArlogError> {
    read_json_file_bounded(path, MAX_STATE_JSON_BYTES, context)
}

fn make_store(root: &Path) -> FileStore<Blake3Hasher, SystemClock> {
    FileStore::new(root, Blake3Hasher, SystemClock::new())
}

fn append_intent(
    store: &FileStore<Blake3Hasher, SystemClock>,
    branch: &str,
    goal: &str,
) -> Result<Event, ArlogError> {
    let clock = SystemClock::new();
    let hasher = Blake3Hasher;
    store.with_write_tx(branch, |tx| {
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
            machine_id: None,
            attestation: None,
            prev_hash: state.last_hash.clone(),
            hash: String::new(),
            detail: EventDetail::Intent {
                goal: goal.to_owned(),
                cleared: false,
            },
        };
        ev.hash = hasher.compute_event_hash(&ev)?;
        let line = serde_json::to_vec(&ev).expect("serialize event");
        tx.append_event(&ev, &line)?;
        state.apply_event(&ev);
        tx.save_state(&state)?;
        Ok(ev)
    })
}

fn branch_dir(store: &FileStore<Blake3Hasher, SystemClock>, branch: &str) -> PathBuf {
    let (session_id, _) = store.active_session_and_branch().expect("active session");
    store
        .arlog_dir()
        .join("sessions")
        .join(session_id)
        .join("branches")
        .join(branch)
}

#[test]
fn o1_init_idempotency_and_config_round_trip() {
    let tmp = TempDir::new().expect("tempdir");
    let store = make_store(tmp.path());

    assert!(matches!(
        store.load_state(DEFAULT_BRANCH),
        Err(ArlogError::NotInitialized)
    ));
    assert!(matches!(
        store.read_all(DEFAULT_BRANCH),
        Err(ArlogError::NotInitialized)
    ));
    assert!(matches!(
        store.list_branches(),
        Err(ArlogError::NotInitialized)
    ));

    store.init().expect("init workspace");
    assert!(matches!(store.init(), Err(ArlogError::AlreadyInitialized)));

    let state = store.load_state(DEFAULT_BRANCH).expect("load main state");
    assert_eq!(state.last_seq, 0);
    assert_eq!(state.last_hash, GENESIS_HASH);
    assert_eq!(state.anchor_hash, GENESIS_HASH);
    assert!(!state.halted);

    let mut cfg = store.load_config().expect("load config");
    cfg.lock_timeout_secs = 3;
    cfg.log_rotation_bytes = 2_048;
    store.save_config(&cfg).expect("save config");
    assert_eq!(store.load_config().expect("reload config"), cfg);
}

#[test]
fn o2_atomic_transactional_write_and_numeric_rotation_past_part10() {
    let tmp = TempDir::new().expect("tempdir");
    let store = make_store(tmp.path());
    store.init().expect("init");

    let mut cfg = store.load_config().expect("load config");
    cfg.log_rotation_bytes = 350;
    store.save_config(&cfg).expect("save rotation config");

    for i in 1..=25 {
        let ev =
            append_intent(&store, DEFAULT_BRANCH, &format!("goal-{i:02}")).expect("append event");
        assert_eq!(ev.seq, i);
    }

    let bdir = branch_dir(&store, DEFAULT_BRANCH);
    let segments = list_segments(&bdir).expect("list segments");
    assert!(
        segments.len() >= 11,
        "expected >= 11 segments to verify numeric part10+ ordering, got {}",
        segments.len()
    );
    for window in segments.windows(2) {
        assert_eq!(window[0].0 + 1, window[1].0);
    }

    let all = store.read_all(DEFAULT_BRANCH).expect("read all");
    assert_eq!(all.len(), 25);
    for (idx, ev) in all.iter().enumerate() {
        assert_eq!(ev.seq, (idx + 1) as u64);
    }

    let recent = store
        .read_recent(DEFAULT_BRANCH, 5, Some(18))
        .expect("read recent");
    let seqs: Vec<u64> = recent.iter().map(|e| e.seq).collect();
    assert_eq!(seqs, vec![21, 22, 23, 24, 25]);
}

#[test]
fn o3_raii_lock_timeout_and_panic_unwind_release() {
    let tmp = TempDir::new().expect("tempdir");
    let store = make_store(tmp.path());
    store.init().expect("init");

    let mut cfg = store.load_config().expect("load config");
    cfg.lock_timeout_secs = 1;
    store.save_config(&cfg).expect("save 1s timeout");

    let lock_path = store.arlog_dir().join("lock");
    let (locked_tx, locked_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();

    let holder = thread::spawn(move || {
        let _guard = FileLockGuard::acquire_exclusive(&lock_path, 5).expect("hold lock");
        locked_tx.send(()).expect("signal locked");
        release_rx.recv().expect("wait release");
    });

    locked_rx.recv().expect("wait lock acquired");
    let err = append_intent(&store, DEFAULT_BRANCH, "blocked").expect_err("must time out");
    assert!(matches!(err, ArlogError::LockTimeout { timeout_secs: 1 }));

    release_tx.send(()).expect("signal release");
    holder.join().expect("join holder");

    // Panic inside with_write_tx must release LOCK_EX via RAII Drop under panic = "unwind".
    let panicked = catch_unwind(AssertUnwindSafe(|| {
        let _ = store.with_write_tx(DEFAULT_BRANCH, |_tx| -> Result<(), ArlogError> {
            panic!("simulated crash while holding LOCK_EX");
        });
    }));
    assert!(panicked.is_err());

    // Next write must succeed immediately without hanging.
    let ev = append_intent(&store, DEFAULT_BRANCH, "after-panic").expect("lock released on unwind");
    assert_eq!(ev.seq, 1);
}

#[test]
fn o4_split_crash_recovery_torn_tail_and_1mb_cap() {
    // Subcase A: partial truncated JSON tail
    let tmp_a = TempDir::new().expect("tempdir a");
    let store_a = make_store(tmp_a.path());
    store_a.init().expect("init a");
    append_intent(&store_a, DEFAULT_BRANCH, "first").expect("ev 1");
    append_intent(&store_a, DEFAULT_BRANCH, "second").expect("ev 2");

    let seg_a = branch_dir(&store_a, DEFAULT_BRANCH).join("events.jsonl");
    let mut f = OpenOptions::new()
        .append(true)
        .open(&seg_a)
        .expect("open a");
    f.write_all(br#"{"schema_version":1,"id":"partial-crash"#)
        .expect("write torn tail");
    f.sync_all().expect("sync a");

    let ev4 = append_intent(&store_a, DEFAULT_BRANCH, "after-recovery")
        .expect("recover torn tail and append");
    assert_eq!(ev4.seq, 4);

    let all_a = store_a.read_all(DEFAULT_BRANCH).expect("read all a");
    assert_eq!(all_a.len(), 4);
    assert!(matches!(
        all_a[2].detail,
        EventDetail::SecurityAudit {
            violation_type: SecurityViolation::TornTailRecovered,
            ..
        }
    ));

    let q_files: Vec<_> = fs::read_dir(store_a.arlog_dir().join("quarantine"))
        .expect("read quarantine a")
        .map(|e| e.expect("entry").path())
        .collect();
    assert_eq!(q_files.len(), 1);
    assert_eq!(
        fs::read(&q_files[0]).expect("read frag"),
        br#"{"schema_version":1,"id":"partial-crash"#
    );

    // Subcase B: 1.5 MB newline-less garbage tail must quarantine <= 1 MB without OOM.
    let tmp_b = TempDir::new().expect("tempdir b");
    let store_b = make_store(tmp_b.path());
    store_b.init().expect("init b");
    append_intent(&store_b, DEFAULT_BRANCH, "clean-1").expect("ev 1");

    let seg_b = branch_dir(&store_b, DEFAULT_BRANCH).join("events.jsonl");
    let mut fb = OpenOptions::new()
        .append(true)
        .open(&seg_b)
        .expect("open b");
    let garbage = vec![b'X'; 1_572_864]; // 1.5 MB without any newline
    fb.write_all(&garbage).expect("write 1.5 MB garbage");
    fb.sync_all().expect("sync b");

    let ev3 = append_intent(&store_b, DEFAULT_BRANCH, "after-giant-tail")
        .expect("recover giant tail and append");
    assert_eq!(ev3.seq, 3);

    let q_files_b: Vec<_> = fs::read_dir(store_b.arlog_dir().join("quarantine"))
        .expect("read quarantine b")
        .map(|e| e.expect("entry").path())
        .collect();
    assert_eq!(q_files_b.len(), 1);
    assert_eq!(
        fs::metadata(&q_files_b[0]).expect("stat frag").len(),
        MAX_QUARANTINE_BYTES as u64
    );
}

#[test]
fn o5_strict_halt_on_mid_log_corruption_and_hash_tamper() {
    // Subcase A: corrupt JSON line in the middle of the log
    let tmp_a = TempDir::new().expect("tempdir a");
    let store_a = make_store(tmp_a.path());
    store_a.init().expect("init a");
    append_intent(&store_a, DEFAULT_BRANCH, "one").expect("ev 1");
    append_intent(&store_a, DEFAULT_BRANCH, "two").expect("ev 2");
    append_intent(&store_a, DEFAULT_BRANCH, "three").expect("ev 3");

    let seg_a = branch_dir(&store_a, DEFAULT_BRANCH).join("events.jsonl");
    let raw = fs::read_to_string(&seg_a).expect("read seg a");
    let mut lines: Vec<String> = raw.lines().map(ToOwned::to_owned).collect();
    lines[1] = "{not-valid-json".to_owned();
    fs::write(&seg_a, format!("{}\n", lines.join("\n"))).expect("corrupt line 2");

    let err = append_intent(&store_a, DEFAULT_BRANCH, "four").expect_err("must halt on mid-log");
    assert!(matches!(err, ArlogError::CorruptLedger { .. }));

    let state_a: SessionState = read_json_file(
        &branch_dir(&store_a, DEFAULT_BRANCH).join(STATE_FILE_NAME),
        "state",
    )
    .expect("read halted state");
    assert!(state_a.halted);

    let next_err = append_intent(&store_a, DEFAULT_BRANCH, "five").expect_err("must stay halted");
    assert!(matches!(next_err, ArlogError::BranchHalted { .. }));

    // Subcase B: 1-byte payload tamper triggers HashChainMismatch.
    // - Already-checkpointed in-place same-length tampering is caught by strict full-chain verify.
    // - Delta / uncheckpointed tampering (or fallback scan) triggers HashChainMismatch + strict halt on write.
    let tmp_b = TempDir::new().expect("tempdir b");
    let store_b = make_store(tmp_b.path());
    store_b.init().expect("init b");
    append_intent(&store_b, DEFAULT_BRANCH, "alpha").expect("ev 1");
    let state_at_1 = store_b.load_state(DEFAULT_BRANCH).expect("state at 1");
    append_intent(&store_b, DEFAULT_BRANCH, "bravo").expect("ev 2");
    append_intent(&store_b, DEFAULT_BRANCH, "charlie").expect("ev 3");

    let seg_b = branch_dir(&store_b, DEFAULT_BRANCH).join("events.jsonl");
    let tampered = fs::read_to_string(&seg_b)
        .expect("read seg b")
        .replacen("bravo", "BRAVO", 1);
    fs::write(&seg_b, tampered).expect("write tampered seg b");

    // Full-chain verification always catches historical in-place same-length tamper.
    let verify_err = store_b
        .read_all_strict(DEFAULT_BRANCH)
        .expect_err("strict verify must catch in-place tamper");
    assert!(matches!(
        verify_err,
        ArlogError::HashChainMismatch { seq: 2, .. }
    ));

    // When seq 2 is in the uncheckpointed delta tail (or state checkpoint is absent/older),
    // write reconciliation catches HashChainMismatch and halts the branch immediately.
    atomic_write_json(
        &branch_dir(&store_b, DEFAULT_BRANCH).join(STATE_FILE_NAME),
        &state_at_1,
        "revert state before tampered delta",
    )
    .expect("revert state");

    let hash_err = append_intent(&store_b, DEFAULT_BRANCH, "delta").expect_err("hash mismatch");
    assert!(matches!(
        hash_err,
        ArlogError::HashChainMismatch { seq: 2, .. }
    ));

    let next_b = append_intent(&store_b, DEFAULT_BRANCH, "echo").expect_err("branch halted");
    assert!(matches!(next_b, ArlogError::BranchHalted { .. }));
}

#[test]
fn o6_dual_write_drift_and_non_mutating_shared_reads() {
    let tmp = TempDir::new().expect("tempdir");
    let store = make_store(tmp.path());
    store.init().expect("init");

    append_intent(&store, DEFAULT_BRANCH, "goal-1").expect("ev 1");
    let state_at_1 = store.load_state(DEFAULT_BRANCH).expect("state at 1");
    append_intent(&store, DEFAULT_BRANCH, "goal-2").expect("ev 2");
    append_intent(&store, DEFAULT_BRANCH, "goal-3").expect("ev 3");

    // Simulate crash: revert state.json back to seq 1 and append a torn tail fragment.
    let bdir = branch_dir(&store, DEFAULT_BRANCH);
    let state_path = bdir.join(STATE_FILE_NAME);
    atomic_write_json(&state_path, &state_at_1, "simulate stale state").expect("stale state");

    let seg_path = bdir.join("events.jsonl");
    let mut f = OpenOptions::new()
        .append(true)
        .open(&seg_path)
        .expect("open seg");
    f.write_all(br#"{"incomplete":true"#)
        .expect("write torn tail");
    f.sync_all().expect("sync seg");
    let seg_len_before = fs::metadata(&seg_path).expect("stat before").len();

    // Shared read must overlay clean events (seq 2, 3) in memory without mutating disk!
    let overlaid = store.load_state(DEFAULT_BRANCH).expect("overlay read");
    assert_eq!(overlaid.last_seq, 3);
    assert_eq!(overlaid.current_goal.as_deref(), Some("goal-3"));

    // Verify disk remained 100% untouched.
    let disk_state: SessionState = read_json_file(&state_path, "disk state").expect("disk state");
    assert_eq!(disk_state.last_seq, 1);
    assert_eq!(
        fs::metadata(&seg_path).expect("stat after read").len(),
        seg_len_before
    );
    assert_eq!(
        fs::read_dir(store.arlog_dir().join("quarantine"))
            .expect("quarantine dir")
            .count(),
        0
    );

    // Next write transaction reconciles drift, quarantines torn tail, emits audit (seq 4), and writes seq 5.
    let ev5 = append_intent(&store, DEFAULT_BRANCH, "goal-5").expect("write reconciles");
    assert_eq!(ev5.seq, 5);
    let persisted: SessionState = read_json_file(&state_path, "persisted").expect("persisted");
    assert_eq!(persisted.last_seq, 5);
    assert_eq!(
        fs::read_dir(store.arlog_dir().join("quarantine"))
            .expect("quarantine dir")
            .count(),
        1
    );
}

#[test]
fn o7_cow_fork_ancestry_isolation_and_cycle_guard() {
    let tmp = TempDir::new().expect("tempdir");
    let store = make_store(tmp.path());
    store.init().expect("init");

    append_intent(&store, DEFAULT_BRANCH, "m1").expect("m1");
    append_intent(&store, DEFAULT_BRANCH, "m2").expect("m2");
    let ev3 = append_intent(&store, DEFAULT_BRANCH, "m3").expect("m3");
    let base_at_3 = store.load_state(DEFAULT_BRANCH).expect("state at 3");

    // Fork `fix-retry` at seq = 3.
    let (session_id, _) = store.active_session_and_branch().expect("active");
    let fork_meta = BranchMeta {
        session_id,
        parent_session: None,
        branch: "fix-retry".to_owned(),
        parent_branch: Some(DEFAULT_BRANCH.to_owned()),
        fork_seq: Some(3),
        anchor_hash: ev3.hash,
        relocated_from_branch: None,
        relocated_through_seq: None,
    };
    let fork_state = SessionState::from_fork(&fork_meta, &base_at_3).expect("fork state");
    store
        .with_write_tx(DEFAULT_BRANCH, |tx| tx.create_fork(&fork_meta, &fork_state))
        .expect("create fork");

    // Advance main and fix-retry independently.
    append_intent(&store, DEFAULT_BRANCH, "m4").expect("m4");
    append_intent(&store, DEFAULT_BRANCH, "m5").expect("m5");
    append_intent(&store, DEFAULT_BRANCH, "m6").expect("m6");

    let f4 = append_intent(&store, "fix-retry", "f4").expect("f4");
    let f5 = append_intent(&store, "fix-retry", "f5").expect("f5");
    assert_eq!(f4.seq, 4);
    assert_eq!(f5.seq, 5);

    let main_chain = store.read_all(DEFAULT_BRANCH).expect("main chain");
    assert_eq!(main_chain.len(), 6);
    let fork_chain = store.read_all("fix-retry").expect("fork chain");
    assert_eq!(fork_chain.len(), 5);
    assert_eq!(
        fork_chain[3].detail,
        EventDetail::Intent {
            goal: "f4".to_owned(),
            cleared: false
        }
    );
    assert_eq!(
        fork_chain[4].detail,
        EventDetail::Intent {
            goal: "f5".to_owned(),
            cleared: false
        }
    );

    assert_eq!(
        store.list_branches().expect("list branches"),
        vec!["fix-retry".to_owned(), "main".to_owned()]
    );

    // Path traversal branch rejected before filesystem I/O.
    assert!(matches!(
        store.load_state("../escape"),
        Err(ArlogError::InvalidInput {
            field: "branch",
            ..
        })
    ));

    // Inject cyclic ancestry: main -> fix-retry -> main.
    let main_meta_path = branch_dir(&store, DEFAULT_BRANCH).join(META_FILE_NAME);
    let mut main_meta: BranchMeta = read_json_file(&main_meta_path, "main meta").expect("meta");
    main_meta.parent_branch = Some("fix-retry".to_owned());
    main_meta.fork_seq = Some(4);
    atomic_write_json(&main_meta_path, &main_meta, "inject cycle").expect("write cycle");

    let cycle_err = store
        .read_all("fix-retry")
        .expect_err("cycle must fail closed");
    assert!(matches!(cycle_err, ArlogError::CorruptLedger { .. }));
}

#[test]
fn o8_concurrent_multithread_and_multiprocess_torture_test() {
    // Subcase A: 8 concurrent threads x 15 appends = 120 events
    let tmp_threads = TempDir::new().expect("tempdir threads");
    let store = Arc::new(make_store(tmp_threads.path()));
    store.init().expect("init threads");
    let mut thread_cfg = store.load_config().expect("load thread cfg");
    // Slow/virtualized CI disks (notably Windows NTFS FlushFileBuffers under parallel test runs)
    // can serialize 120 durable transactions beyond the 5s default; short-timeout enforcement is
    // covered separately by o3_raii_lock_timeout_and_panic_unwind_release.
    thread_cfg.lock_timeout_secs = 30;
    store.save_config(&thread_cfg).expect("save thread cfg");

    let mut handles = Vec::new();
    for t in 0..8 {
        let s = Arc::clone(&store);
        handles.push(thread::spawn(move || {
            for i in 0..15 {
                append_intent(&s, DEFAULT_BRANCH, &format!("t{t}-{i}")).expect("thread append");
            }
        }));
    }
    let results: Vec<_> = handles.into_iter().map(thread::JoinHandle::join).collect();
    for res in results {
        res.expect("thread join");
    }

    let all_t = store.read_all(DEFAULT_BRANCH).expect("read all threads");
    assert_eq!(all_t.len(), 120);
    for (idx, ev) in all_t.iter().enumerate() {
        assert_eq!(ev.seq, (idx + 1) as u64);
    }
    assert_eq!(
        store
            .load_state(DEFAULT_BRANCH)
            .expect("final state")
            .last_seq,
        120
    );

    // Subcase B: 8 real OS child processes x 10 appends = 80 cross-process POSIX-locked events
    let tmp_procs = TempDir::new().expect("tempdir procs");
    let proc_store = make_store(tmp_procs.path());
    proc_store.init().expect("init procs");
    let mut proc_cfg = proc_store.load_config().expect("load proc cfg");
    proc_cfg.lock_timeout_secs = 30;
    proc_store.save_config(&proc_cfg).expect("save proc cfg");

    let exe = std::env::current_exe().expect("current test binary");
    let mut children = Vec::new();
    for p in 0..8 {
        let child = Command::new(&exe)
            .args([
                "o8_multiprocess_worker",
                "--exact",
                "--ignored",
                "--nocapture",
            ])
            .env("ARLOG_TORTURE_DIR", tmp_procs.path())
            .env("ARLOG_WORKER_ID", p.to_string())
            .spawn()
            .expect("spawn child process");
        children.push(child);
    }

    for mut child in children {
        let status = child.wait().expect("wait child");
        assert!(status.success(), "child process failed with {status}");
    }

    let all_p = proc_store.read_all(DEFAULT_BRANCH).expect("read all procs");
    assert_eq!(all_p.len(), 80);
    for (idx, ev) in all_p.iter().enumerate() {
        assert_eq!(ev.seq, (idx + 1) as u64);
    }
    assert_eq!(
        proc_store
            .load_state(DEFAULT_BRANCH)
            .expect("proc final state")
            .last_seq,
        80
    );
}

#[test]
#[ignore = "worker entrypoint invoked by o8_concurrent_multithread_and_multiprocess_torture_test"]
fn o8_multiprocess_worker() {
    let dir = std::env::var_os("ARLOG_TORTURE_DIR").expect("ARLOG_TORTURE_DIR set");
    let worker_id = std::env::var("ARLOG_WORKER_ID").unwrap_or_else(|_| "0".to_owned());
    let store = make_store(Path::new(&dir));
    for i in 0..10 {
        append_intent(&store, DEFAULT_BRANCH, &format!("proc-{worker_id}-{i}"))
            .expect("process append");
    }
}

#[test]
fn rt_crit1_append_event_rejects_mismatched_line_seq_or_hash() {
    let tmp = TempDir::new().expect("tempdir");
    let store = make_store(tmp.path());
    store.init().expect("init");
    let ev1 = append_intent(&store, DEFAULT_BRANCH, "ok-1").expect("ev1");

    let clock = SystemClock::new();
    let hasher = Blake3Hasher;

    // Wrong seq (skipping seq 2 -> seq 5)
    let err_seq = store.with_write_tx(DEFAULT_BRANCH, |tx| {
        let mut ev = Event {
            schema_version: SCHEMA_VERSION_V1,
            id: clock.new_ulid(),
            seq: 5,
            ts: clock.utc_rfc3339(),
            session: tx.session_id().to_owned(),
            branch: DEFAULT_BRANCH.to_owned(),
            actor: "dev".to_owned(),
            model_id: None,
            machine_id: None,
            attestation: None,
            prev_hash: ev1.hash.clone(),
            hash: String::new(),
            detail: EventDetail::Intent {
                goal: "bad-seq".to_owned(),
                cleared: false,
            },
        };
        ev.hash = hasher.compute_event_hash(&ev)?;
        let line = serde_json::to_vec(&ev).expect("serialize");
        tx.append_event(&ev, &line)
    });
    assert!(matches!(
        err_seq,
        Err(ArlogError::InvalidInput { field: "seq", .. })
    ));

    // Wrong prev_hash
    let err_prev = store.with_write_tx(DEFAULT_BRANCH, |tx| {
        let mut ev = Event {
            schema_version: SCHEMA_VERSION_V1,
            id: clock.new_ulid(),
            seq: 2,
            ts: clock.utc_rfc3339(),
            session: tx.session_id().to_owned(),
            branch: DEFAULT_BRANCH.to_owned(),
            actor: "dev".to_owned(),
            model_id: None,
            machine_id: None,
            attestation: None,
            prev_hash: "wrong-prev-hash".to_owned(),
            hash: String::new(),
            detail: EventDetail::Intent {
                goal: "bad-prev".to_owned(),
                cleared: false,
            },
        };
        ev.hash = hasher.compute_event_hash(&ev)?;
        let line = serde_json::to_vec(&ev).expect("serialize");
        tx.append_event(&ev, &line)
    });
    assert!(matches!(
        err_prev,
        Err(ArlogError::HashChainMismatch { seq: 2, .. })
    ));

    // Serialized line does not match event struct
    let err_line = store.with_write_tx(DEFAULT_BRANCH, |tx| {
        let mut ev = Event {
            schema_version: SCHEMA_VERSION_V1,
            id: clock.new_ulid(),
            seq: 2,
            ts: clock.utc_rfc3339(),
            session: tx.session_id().to_owned(),
            branch: DEFAULT_BRANCH.to_owned(),
            actor: "dev".to_owned(),
            model_id: None,
            machine_id: None,
            attestation: None,
            prev_hash: ev1.hash.clone(),
            hash: String::new(),
            detail: EventDetail::Intent {
                goal: "good".to_owned(),
                cleared: false,
            },
        };
        ev.hash = hasher.compute_event_hash(&ev)?;
        let mut different = ev.clone();
        different.detail = EventDetail::Intent {
            goal: "tampered".to_owned(),
            cleared: false,
        };
        let mismatched_line = serde_json::to_vec(&different).expect("serialize");
        tx.append_event(&ev, &mismatched_line)
    });
    assert!(matches!(
        err_line,
        Err(ArlogError::InvalidInput {
            field: "serialized_line",
            ..
        })
    ));

    // Ledger must remain cleanly at seq 1 with zero corruption.
    assert_eq!(store.read_all(DEFAULT_BRANCH).expect("read all").len(), 1);
}

#[test]
fn rt_high1_truncated_ssot_behind_state_triggers_strict_halt() {
    let tmp = TempDir::new().expect("tempdir");
    let store = make_store(tmp.path());
    store.init().expect("init");
    append_intent(&store, DEFAULT_BRANCH, "e1").expect("e1");
    append_intent(&store, DEFAULT_BRANCH, "e2").expect("e2");
    append_intent(&store, DEFAULT_BRANCH, "e3").expect("e3");

    // Truncate events.jsonl back to only event 1 while state.json still holds last_seq = 3.
    let seg_path = branch_dir(&store, DEFAULT_BRANCH).join("events.jsonl");
    let first_line = fs::read_to_string(&seg_path)
        .expect("read seg")
        .lines()
        .next()
        .expect("first line")
        .to_owned();
    fs::write(&seg_path, format!("{first_line}\n")).expect("truncate seg to seq 1");

    // Shared read must fail closed with CorruptLedger (not silently return stale state!).
    assert!(matches!(
        store.load_state(DEFAULT_BRANCH),
        Err(ArlogError::CorruptLedger { .. })
    ));

    // Write transaction must fail with CorruptLedger and persist strict halt.
    assert!(matches!(
        append_intent(&store, DEFAULT_BRANCH, "e4"),
        Err(ArlogError::CorruptLedger { .. })
    ));
    assert!(matches!(
        append_intent(&store, DEFAULT_BRANCH, "e5"),
        Err(ArlogError::BranchHalted { .. })
    ));
}

#[test]
fn rt_high2_path_traversal_session_id_in_head_rejected() {
    let tmp = TempDir::new().expect("tempdir");
    let store = make_store(tmp.path());
    store.init().expect("init");

    let evil_head = HeadPointer {
        schema_version: SCHEMA_VERSION_V1,
        session_id: "../../escape".to_owned(),
        default_branch: DEFAULT_BRANCH.to_owned(),
    };
    atomic_write_json(&store.arlog_dir().join("HEAD"), &evil_head, "tamper HEAD")
        .expect("write tampered HEAD");

    assert!(matches!(
        store.load_state(DEFAULT_BRANCH),
        Err(ArlogError::InvalidInput {
            field: "session_id",
            ..
        })
    ));
    assert!(matches!(
        append_intent(&store, DEFAULT_BRANCH, "blocked"),
        Err(ArlogError::InvalidInput {
            field: "session_id",
            ..
        })
    ));
}

#[test]
fn rt_high3_oversized_json_metadata_rejected() {
    let tmp = TempDir::new().expect("tempdir");
    let store = make_store(tmp.path());
    store.init().expect("init");

    // Overwrite config.json with > MAX_METADATA_JSON_BYTES
    let bloated = vec![b' '; (MAX_METADATA_JSON_BYTES as usize) + 128];
    fs::write(store.arlog_dir().join("config.json"), bloated).expect("write oversized config");

    assert!(matches!(
        store.load_config(),
        Err(ArlogError::PayloadLimitExceeded { .. })
    ));
}

#[test]
fn rt_high4_create_fork_validates_parent_anchor_and_leaves_no_orphan() {
    let tmp = TempDir::new().expect("tempdir");
    let store = make_store(tmp.path());
    store.init().expect("init");
    append_intent(&store, DEFAULT_BRANCH, "m1").expect("m1");
    let state1 = store.load_state(DEFAULT_BRANCH).expect("state1");
    let (session_id, _) = store.active_session_and_branch().expect("active");

    // Bogus anchor_hash must fail before creating the branch directory.
    let bad_meta = BranchMeta {
        session_id,
        parent_session: None,
        branch: "bad-fork".to_owned(),
        parent_branch: Some(DEFAULT_BRANCH.to_owned()),
        fork_seq: Some(1),
        anchor_hash: "0000000000000000000000000000000000000000000000000000000000000000".to_owned(),
        relocated_from_branch: None,
        relocated_through_seq: None,
    };
    let bad_state = SessionState::from_fork(&bad_meta, &state1).expect("from_fork");
    let err = store
        .with_write_tx(DEFAULT_BRANCH, |tx| tx.create_fork(&bad_meta, &bad_state))
        .expect_err("bogus anchor must fail");
    assert!(matches!(err, ArlogError::HashChainMismatch { seq: 1, .. }));

    // Verify no orphan directory was created.
    assert!(!branch_dir(&store, "bad-fork").exists());
}

#[test]
fn rt_med1_missing_intermediate_segment_index_detected() {
    let tmp = TempDir::new().expect("tempdir");
    let store = make_store(tmp.path());
    store.init().expect("init");

    let mut cfg = store.load_config().expect("load config");
    cfg.log_rotation_bytes = 250;
    store.save_config(&cfg).expect("save rotation");

    for i in 1..=5 {
        append_intent(&store, DEFAULT_BRANCH, &format!("g-{i}")).expect("append");
    }

    let bdir = branch_dir(&store, DEFAULT_BRANCH);
    let part2 = bdir.join("events.part2.jsonl");
    assert!(part2.is_file(), "expected events.part2.jsonl to exist");
    fs::remove_file(&part2).expect("delete intermediate segment");

    assert!(matches!(
        store.read_all(DEFAULT_BRANCH),
        Err(ArlogError::CorruptLedger { .. })
    ));
}
