#![forbid(unsafe_code)]

use std::fs;
use std::path::Path;
use std::sync::Arc;

#[cfg(unix)]
use arlog::adapters::inbound::cli::EXIT_INTEGRITY;
use arlog::adapters::inbound::cli::skill::{EMBEDDED_ARLOG_CLI_REF, EMBEDDED_ARLOG_OPS_SKILL};
use arlog::adapters::inbound::cli::workspace::WorkspaceRuntime;
use arlog::adapters::inbound::cli::{EXIT_ERROR, EXIT_OK, EXIT_USAGE, run_cli};
use arlog::adapters::outbound::{Blake3Hasher, FileStore, SystemClock};
use arlog::core::domain::{
    A2HIntent, AuthorityTier, EventDetail, HumanRequestInput, MAX_EMBEDDED_CLI_REF_BYTES,
    MAX_EMBEDDED_CORE_SKILL_BYTES, MAX_SCAN_BRANCHES_PER_SESSION, MAX_SYNC_SESSIONS,
    SessionLifecycleOp, SessionLocation, SessionSelector, TaskStatus,
};
use arlog::core::ports::{CommandPort, LedgerStore};
use arlog::error::ArlogError;
use serde_json::Value;
use tempfile::TempDir;
use zeroize::Zeroizing;

fn new_temp_ws() -> TempDir {
    let dir = TempDir::new().expect("tempdir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))
            .expect("chmod 0700 tempdir");
    }
    dir
}

fn cli(ws: &Path, args: &[&str]) -> (u8, String, String) {
    let ws_str = ws.to_string_lossy().into_owned();
    let mut argv: Vec<String> = vec!["arlog".to_owned(), "--workspace".to_owned(), ws_str];
    argv.extend(args.iter().map(|s| (*s).to_owned()));
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run_cli(argv, ws, &mut out, &mut err);
    (
        code,
        String::from_utf8_lossy(&out).into_owned(),
        String::from_utf8_lossy(&err).into_owned(),
    )
}

fn init_ws(ws: &Path) -> String {
    let (code, _out, err) = cli(ws, &["init", "--no-mcp-json"]);
    assert_eq!(code, EXIT_OK, "init failed: {err}");
    let rt = WorkspaceRuntime::open(ws.to_path_buf()).expect("open runtime");
    let (sid, _) = rt.store.active_session_and_branch().expect("head");
    sid
}

fn rollover(ws: &Path) -> String {
    let (code, _out, err) = cli(ws, &["session", "new"]);
    assert_eq!(code, EXIT_OK, "session new failed: {err}");
    let rt = WorkspaceRuntime::open(ws.to_path_buf()).expect("open runtime");
    let (sid, _) = rt.store.active_session_and_branch().expect("head");
    sid
}

fn rename_session_dir(ws: &Path, old_id: &str, new_id: &str) {
    let sessions_root = ws.join(".arlog/sessions");
    let old_dir = sessions_root.join(old_id);
    let new_dir = sessions_root.join(new_id);
    fs::rename(&old_dir, &new_dir).expect("rename session dir");

    // Rewrite session_id inside meta.json, state.json, and events.jsonl (empty) for deterministic dates.
    let branches_dir = new_dir.join("branches");
    for entry in fs::read_dir(&branches_dir).expect("read branches") {
        let bdir = entry.expect("entry").path();
        for fname in ["meta.json", "state.json"] {
            let p = bdir.join(fname);
            let raw = fs::read_to_string(&p).expect("read json");
            let updated = raw.replace(old_id, new_id);
            fs::write(&p, updated).expect("write json");
        }
    }
}

#[test]
fn oracle_1_session_list_live_archived_all_and_json() {
    let tmp = new_temp_ws();
    let ws = tmp.path();

    let s1 = init_ws(ws);
    let (c, _, e) = cli(ws, &["goal", "goal-s1"]);
    assert_eq!(c, EXIT_OK, "{e}");
    let s2 = rollover(ws);
    let (c, _, e) = cli(ws, &["goal", "goal-s2"]);
    assert_eq!(c, EXIT_OK, "{e}");
    let s3 = rollover(ws);
    let s4 = rollover(ws);

    // Archive s1
    let (c, out, e) = cli(ws, &["session", "archive", &s1]);
    assert_eq!(c, EXIT_OK, "archive s1 failed: {e}");
    assert!(out.contains("Archived 1 session(s)"));

    // Default `session list` shows 3 live sessions with HEAD marker & 3 / 1024
    let (c, out, e) = cli(ws, &["session", "list"]);
    assert_eq!(c, EXIT_OK, "session list failed: {e}");
    assert!(out.contains(&format!("Live sessions: 3 / {MAX_SYNC_SESSIONS}")));
    assert!(out.contains(&s4));
    assert!(out.contains("[HEAD]"));
    assert!(out.contains(&s2));
    assert!(out.contains(&s3));
    assert!(!out.contains(&format!("  {s1}")));

    // `--archived` shows only s1
    let (c, out, e) = cli(ws, &["session", "list", "--archived", "--json"]);
    assert_eq!(c, EXIT_OK, "session list --archived failed: {e}");
    let v: Value = serde_json::from_str(&out).expect("parse archived json");
    assert_eq!(v["head_session"], s4);
    assert_eq!(v["live_count"], 3);
    assert_eq!(v["max_sync_sessions"], MAX_SYNC_SESSIONS);
    let arr = v["sessions"].as_array().expect("sessions array");
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["session_id"], s1);
    assert_eq!(arr[0]["location"], "archived");
    assert_eq!(arr[0]["is_active"], false);
    assert_eq!(arr[0]["total_events"], 1);
    assert_eq!(arr[0]["health"], "ok");

    // `--all --json` parses to 4 sorted entries
    let (c, out, e) = cli(ws, &["session", "list", "--all", "--json"]);
    assert_eq!(c, EXIT_OK, "session list --all failed: {e}");
    let v: Value = serde_json::from_str(&out).expect("parse all json");
    let arr = v["sessions"].as_array().expect("all sessions array");
    assert_eq!(arr.len(), 4);
    let ids: Vec<&str> = arr
        .iter()
        .map(|item| item["session_id"].as_str().expect("sid"))
        .collect();
    assert_eq!(
        ids,
        vec![s1.as_str(), s2.as_str(), s3.as_str(), s4.as_str()]
    );
    assert_eq!(arr[0]["location"], "archived");
    assert_eq!(arr[1]["parent_session"], s1);
    assert_eq!(arr[3]["is_active"], true);

    // Rejects --branch on session list
    let (c, _, _) = cli(ws, &["--branch", "main", "session", "list"]);
    assert_eq!(c, EXIT_USAGE);
}

#[test]
fn oracle_2_branch_list_cli_parity_and_historical_session() {
    let tmp = new_temp_ws();
    let ws = tmp.path();

    let s1 = init_ws(ws);
    let (c, _, e) = cli(ws, &["goal", "root-goal"]);
    assert_eq!(c, EXIT_OK, "{e}");
    let (c, _, e) = cli(ws, &["goal", "second-goal"]);
    assert_eq!(c, EXIT_OK, "{e}");
    let (c, _, e) = cli(ws, &["fork", "--at", "2", "--name", "exp"]);
    assert_eq!(c, EXIT_OK, "{e}");

    // Add an open task and pending gate on `exp`
    {
        let rt = WorkspaceRuntime::open(ws.to_path_buf()).expect("open");
        rt.command
            .append_event(
                "exp",
                "dev",
                AuthorityTier::AgentRecorded,
                EventDetail::StateUpdate {
                    task: "t1".to_owned(),
                    status: TaskStatus::InProgress,
                    evidence: None,
                    note: None,
                    artifacts: Vec::new(),
                    spec_path: None,
                    context_files: Vec::new(),
                    depends_on: Vec::new(),
                    claim: None,
                },
            )
            .expect("task update");
        rt.command
            .request_human(
                "exp",
                "dev",
                HumanRequestInput {
                    request_id: "req-1".to_owned(),
                    task: "t1".to_owned(),
                    intent: A2HIntent::Authorize,
                    question: Zeroizing::new("approve?".to_owned()),
                    options: vec![Zeroizing::new("yes".to_owned())],
                    blocking: true,
                },
            )
            .expect("human request");
    }

    // Active HEAD `branch list --json`
    let (c, out, e) = cli(ws, &["branch", "list", "--json"]);
    assert_eq!(c, EXIT_OK, "branch list failed: {e}");
    let v: Value = serde_json::from_str(&out).expect("parse branch list json");
    assert_eq!(v["session_id"], s1);
    assert_eq!(v["location"], "live");
    assert_eq!(v["default_branch"], "main");
    let branches = v["branches"].as_array().expect("branches");
    assert_eq!(branches.len(), 2);
    assert_eq!(branches[0]["branch"], "exp");
    assert_eq!(branches[0]["is_default"], false);
    assert_eq!(branches[0]["parent_branch"], "main");
    assert_eq!(branches[0]["fork_seq"], 2);
    assert_eq!(branches[0]["last_seq"], 4);
    assert_eq!(branches[0]["open_tasks"], 1);
    assert_eq!(branches[0]["pending_gates"], 1);
    assert_eq!(branches[1]["branch"], "main");
    assert_eq!(branches[1]["is_default"], true);
    assert_eq!(branches[1]["last_seq"], 2);

    // Rollover to s2 and inspect historical s1 via --session (live then archived)
    let _s2 = rollover(ws);
    let (c, out_live, e) = cli(ws, &["--session", &s1, "branch", "list", "--json"]);
    assert_eq!(c, EXIT_OK, "historical live branch list failed: {e}");
    let vl: Value = serde_json::from_str(&out_live).expect("json");
    assert_eq!(vl["session_id"], s1);
    assert_eq!(vl["location"], "live");
    assert_eq!(vl["branches"].as_array().expect("arr").len(), 2);

    // Archive s1 with --force (since it has an open task & pending gate)
    let (c, _, e) = cli(ws, &["session", "archive", "--force", &s1]);
    assert_eq!(c, EXIT_OK, "force archive s1 failed: {e}");

    let (c, out_arch, e) = cli(ws, &["--session", &s1, "branch", "list"]);
    assert_eq!(c, EXIT_OK, "archived branch list text failed: {e}");
    assert!(out_arch.contains("[archived]"));
    assert!(out_arch.contains("fork(main#2)"));

    let (c, out_arch_json, e) = cli(ws, &["--session", &s1, "branch", "list", "--json"]);
    assert_eq!(c, EXIT_OK, "archived branch list json failed: {e}");
    let va: Value = serde_json::from_str(&out_arch_json).expect("json");
    assert_eq!(va["location"], "archived");
    assert_eq!(va["branches"].as_array().expect("arr").len(), 2);

    // Rejects --branch on branch list
    let (c, _, _) = cli(ws, &["--branch", "main", "branch", "list"]);
    assert_eq!(c, EXIT_USAGE);
}

#[test]
fn oracle_3_historical_session_readonly_commands_and_archive_fallback() {
    let tmp = new_temp_ws();
    let ws = tmp.path();

    let s1 = init_ws(ws);
    let (c, _, e) = cli(ws, &["goal", "historical-goal-alpha"]);
    assert_eq!(c, EXIT_OK, "{e}");
    let (c, _, e) = cli(ws, &["goal", "historical-goal-beta"]);
    assert_eq!(c, EXIT_OK, "{e}");

    let s2 = rollover(ws);
    let (c, _, e) = cli(ws, &["goal", "active-session-goal"]);
    assert_eq!(c, EXIT_OK, "{e}");

    let head_before = fs::read(ws.join(".arlog/HEAD")).expect("read HEAD");

    let run_all_readonly = |expected_loc: &str| {
        let (c, out, e) = cli(ws, &["--session", &s1, "status"]);
        assert_eq!(c, EXIT_OK, "status ({expected_loc}): {e}");
        assert!(out.contains("historical-goal-beta"));

        let (c, out, e) = cli(ws, &["--session", &s1, "status", "--handoff"]);
        assert_eq!(c, EXIT_OK, "handoff ({expected_loc}): {e}");
        assert!(out.contains(&s1));

        let (c, out, e) = cli(ws, &["--session", &s1, "status", "--json"]);
        assert_eq!(c, EXIT_OK, "status --json ({expected_loc}): {e}");
        let v: Value = serde_json::from_str(&out).expect("status json");
        assert_eq!(v["session_id"], s1);
        assert_eq!(v["current_goal"], "historical-goal-beta");

        let (c, out, e) = cli(ws, &["--session", &s1, "report"]);
        assert_eq!(c, EXIT_OK, "report ({expected_loc}): {e}");
        assert!(out.contains("historical-goal-alpha"));

        let (c, out, e) = cli(ws, &["--session", &s1, "tail", "--json"]);
        assert_eq!(c, EXIT_OK, "tail ({expected_loc}): {e}");
        assert_eq!(out.lines().count(), 2);

        let (c, out, e) = cli(ws, &["--session", &s1, "stats", "--json"]);
        assert_eq!(c, EXIT_OK, "stats ({expected_loc}): {e}");
        let sv: Value = serde_json::from_str(&out).expect("stats json");
        assert_eq!(sv["session_id"], s1);
        assert_eq!(sv["total_events"], 2);

        let (c, out, e) = cli(ws, &["--session", &s1, "verify"]);
        assert_eq!(c, EXIT_OK, "verify ({expected_loc}): {e}");
        assert!(out.contains("VERIFIED"));

        let (c, out, e) = cli(ws, &["--session", &s1, "replay", "--at", "1", "--json"]);
        assert_eq!(c, EXIT_OK, "replay ({expected_loc}): {e}");
        let rv: Value = serde_json::from_str(&out).expect("replay json");
        assert_eq!(rv["current_goal"], "historical-goal-alpha");
    };

    // Works while s1 is live
    run_all_readonly("live");

    // Archive s1 and verify every read-only command still succeeds identically via transparent fallback
    let (c, _, e) = cli(ws, &["session", "archive", &s1]);
    assert_eq!(c, EXIT_OK, "archive failed: {e}");
    assert!(!ws.join(".arlog/sessions").join(&s1).exists());
    assert!(ws.join(".arlog/archive").join(&s1).is_dir());

    run_all_readonly("archived");

    // Active HEAD untouched and no session.md created in archived s1
    assert_eq!(fs::read(ws.join(".arlog/HEAD")).expect("HEAD"), head_before);
    assert!(
        !ws.join(".arlog/archive")
            .join(&s1)
            .join("branches/main/session.md")
            .exists()
    );
    let (c, out, _) = cli(ws, &["status", "--json"]);
    assert_eq!(c, EXIT_OK);
    let v: Value = serde_json::from_str(&out).expect("json");
    assert_eq!(v["session_id"], s2);
}

#[test]
fn oracle_4_historical_session_rejects_mutations_and_write_flags() {
    let tmp = new_temp_ws();
    let ws = tmp.path();

    let s1 = init_ws(ws);
    let (c, _, _) = cli(ws, &["goal", "seed"]);
    assert_eq!(c, EXIT_OK);
    let _s2 = rollover(ws);

    let forbidden: &[&[&str]] = &[
        &["--session", &s1, "goal", "mutate"],
        &["--session", &s1, "prove", "--task", "t1", "--", "true"],
        &["--session", &s1, "fork", "--at", "1", "--name", "f1"],
        &[
            "--session",
            &s1,
            "decide",
            "--decision",
            "ok",
            "--rationale",
            "r",
        ],
        &["--session", &s1, "approve", "--task", "t1"],
        &["--session", &s1, "revoke", "--seq", "1", "--reason", "r"],
        &["--session", &s1, "unhalt", "--reason", "r"],
        &["--session", &s1, "claim", "t1"],
        &["--session", &s1, "session", "new"],
        &["--session", &s1, "session", "list"],
        &["--session", &s1, "session", "archive", &s1],
        &["--session", &s1, "session", "prune", &s1],
        &["--session", &s1, "report", "--write"],
        &["--session", &s1, "status", "--write-session-md"],
        &["--session", &s1, "tail", "--follow"],
    ];

    for args in forbidden {
        let (code, _out, err) = cli(ws, args);
        assert_eq!(
            code, EXIT_USAGE,
            "expected EXIT_USAGE (2) for {args:?}, got {code}, stderr={err}"
        );
    }

    // Defense-in-depth: pinned FileStore directly rejects every write method with ReadOnlyMode.
    let store = FileStore::with_pinned_session(
        ws,
        Arc::new(Blake3Hasher),
        Arc::new(SystemClock::new()),
        s1.clone(),
    )
    .expect("pinned store");
    assert_eq!(
        store.pinned_session_location().expect("loc"),
        Some(SessionLocation::Live)
    );
    assert!(matches!(
        store.with_write_tx("main", |_| Ok(())),
        Err(ArlogError::ReadOnlyMode { .. })
    ));
    assert!(matches!(
        store.with_unhalt_tx("main", |_, _| Ok(())),
        Err(ArlogError::ReadOnlyMode { .. })
    ));
    assert!(matches!(
        store.write_session_markdown("main", "# x"),
        Err(ArlogError::ReadOnlyMode { .. })
    ));
    assert!(matches!(
        store.rollover_session("main", false, "dev"),
        Err(ArlogError::ReadOnlyMode { .. })
    ));
    assert!(matches!(
        store.execute_session_lifecycle(
            SessionLifecycleOp::Archive,
            &SessionSelector::Ids(vec![s1]),
            false,
            true,
        ),
        Err(ArlogError::ReadOnlyMode { .. })
    ));
}

#[test]
fn oracle_5_session_archive_excludes_from_sync_and_prevents_id_collision() {
    let tmp = new_temp_ws();
    let ws = tmp.path();

    let s1 = init_ws(ws);
    let s2 = rollover(ws);
    let s3 = rollover(ws);

    // Initialize machine identity so export_sync_payload works (with isolated keystore dir).
    let ks_dir = tmp.path().join("ks");
    let store = FileStore::new(ws, Arc::new(Blake3Hasher), Arc::new(SystemClock::new()));
    let _ = ks_dir; // use direct machine registry helper via CLI with ARLOG_KEYSTORE_DIR? No, set up via store!
    // Archive s2 (today's highest non-HEAD) and s1
    let (c, _, e) = cli(ws, &["session", "archive", &s1, &s2]);
    assert_eq!(c, EXIT_OK, "archive failed: {e}");
    assert!(!ws.join(".arlog/sessions").join(&s1).exists());
    assert!(!ws.join(".arlog/sessions").join(&s2).exists());
    assert!(ws.join(".arlog/archive").join(&s1).is_dir());
    assert!(ws.join(".arlog/archive").join(&s2).is_dir());

    // Archive an even higher same-day suffix into .arlog/archive/ (simulate synced future-seq archived)
    let date_prefix = s3.get(..10).expect("date prefix");
    let high_archived = format!("{date_prefix}-050");
    let src_copy = ws.join(".arlog/archive").join(&s1);
    let dst_high = ws.join(".arlog/archive").join(&high_archived);
    copy_dir_all(&src_copy, &dst_high);

    // Now `session new` MUST allocate > 050 (i.e. -051), scanning both sessions/ and archive/!
    let s4 = rollover(ws);
    assert_eq!(s4, format!("{date_prefix}-051"));

    // Verify sync export strictly excludes `.arlog/archive/` sessions
    let reg = arlog::core::domain::MachineRegistry {
        schema_version: 1,
        workspace_id: "01J00000000000000000000000".to_owned(),
        machines: std::collections::BTreeMap::new(),
    };
    store.save_machine_registry(&reg).expect("save registry");
    let payload = store.export_sync_payload().expect("export sync payload");
    assert!(!payload.sessions.contains_key(&s1));
    assert!(!payload.sessions.contains_key(&s2));
    assert!(!payload.sessions.contains_key(&high_archived));
    assert!(payload.sessions.contains_key(&s3));
    assert!(payload.sessions.contains_key(&s4));

    // Simulate peer sync resurrecting s1 into .arlog/sessions/<s1> while archive/<s1> already exists
    copy_dir_all(&src_copy, &ws.join(".arlog/sessions").join(&s1));
    let (c, _, err) = cli(ws, &["session", "archive", "--force", &s1]);
    assert_eq!(
        c, EXIT_ERROR,
        "re-archiving colliding ID must fail closed: {err}"
    );
    assert!(err.contains("already archived"));
}

#[test]
fn oracle_6_session_prune_selectors_dry_run_and_archived() {
    let tmp = new_temp_ws();
    let ws = tmp.path();

    let s1 = init_ws(ws);
    let s2 = rollover(ws);
    let s3 = rollover(ws);
    let s4 = rollover(ws);
    let head = rollover(ws);

    // Rename historical empty sessions to controlled dates + a non-dated custom ID
    rename_session_dir(ws, &s1, "2025-01-10-001");
    rename_session_dir(ws, &s2, "2025-06-15-001");
    rename_session_dir(ws, &s3, "2026-01-05-001");
    rename_session_dir(ws, &s4, "custom-legacy");

    // Dry-run `--before 2026-01-01` matches 2025-01-10-001 & 2025-06-15-001, ignores custom-legacy & HEAD
    let (c, out, e) = cli(
        ws,
        &[
            "session",
            "prune",
            "--before",
            "2026-01-01",
            "--dry-run",
            "--json",
        ],
    );
    assert_eq!(c, EXIT_OK, "dry-run failed: {e}");
    let v: Value = serde_json::from_str(&out).expect("json");
    assert_eq!(v["dry_run"], true);
    assert_eq!(v["count"], 2);
    // Nothing deleted on dry-run
    assert!(ws.join(".arlog/sessions/2025-01-10-001").is_dir());
    assert!(ws.join(".arlog/sessions/2025-06-15-001").is_dir());

    // Archive 2025-01-10-001 and 2025-06-15-001 via `--before 2026-01-01`
    let (c, _, e) = cli(ws, &["session", "archive", "--before", "2026-01-01"]);
    assert_eq!(c, EXIT_OK, "archive --before failed: {e}");
    assert!(ws.join(".arlog/archive/2025-01-10-001").is_dir());
    assert!(ws.join(".arlog/archive/2025-06-15-001").is_dir());
    assert!(ws.join(".arlog/sessions/custom-legacy").is_dir());

    // Prune archived with `--keep-last 1` deletes 2025-01-10-001, keeps 2025-06-15-001
    let (c, _, e) = cli(ws, &["session", "prune", "--archived", "--keep-last", "1"]);
    assert_eq!(c, EXIT_OK, "prune archived keep-last 1 failed: {e}");
    assert!(!ws.join(".arlog/archive/2025-01-10-001").exists());
    assert!(ws.join(".arlog/archive/2025-06-15-001").is_dir());

    // Prune archived with `--keep-last 0` deletes remaining archive
    let (c, _, e) = cli(ws, &["session", "prune", "--archived", "--keep-last", "0"]);
    assert_eq!(c, EXIT_OK, "prune archived keep-last 0 failed: {e}");
    assert!(!ws.join(".arlog/archive/2025-06-15-001").exists());

    // Prune live with `--keep-last 1` retains only HEAD (deleting 2026-01-05-001 and custom-legacy)
    let (c, _, e) = cli(ws, &["session", "prune", "--keep-last", "1"]);
    assert_eq!(c, EXIT_OK, "prune live keep-last 1 failed: {e}");
    assert!(!ws.join(".arlog/sessions/2026-01-05-001").exists());
    assert!(!ws.join(".arlog/sessions/custom-legacy").exists());
    assert!(ws.join(".arlog/sessions").join(&head).is_dir());

    // Missing selector -> EXIT_USAGE (2)
    let (c, _, _) = cli(ws, &["session", "prune"]);
    assert_eq!(c, EXIT_USAGE);
}

#[test]
fn oracle_7_lifecycle_safety_blocks_head_halted_open_corrupt_atomically() {
    let tmp = new_temp_ws();
    let ws = tmp.path();

    let s_clean = init_ws(ws);
    let s_open = rollover(ws);
    {
        let rt = WorkspaceRuntime::open(ws.to_path_buf()).expect("open");
        rt.command
            .append_event(
                "main",
                "dev",
                AuthorityTier::AgentRecorded,
                EventDetail::StateUpdate {
                    task: "open-t".to_owned(),
                    status: TaskStatus::InProgress,
                    evidence: None,
                    note: None,
                    artifacts: Vec::new(),
                    spec_path: None,
                    context_files: Vec::new(),
                    depends_on: Vec::new(),
                    claim: None,
                },
            )
            .expect("open task");
    }
    let s_corrupt = rollover(ws);
    let s_head = rollover(ws);

    // Corrupt s_corrupt's state.json
    fs::write(
        ws.join(".arlog/sessions")
            .join(&s_corrupt)
            .join("branches/main/state.json"),
        "{not valid json",
    )
    .expect("corrupt state");

    // Batch containing clean + open fails atomically without moving clean!
    let (c, _, err) = cli(ws, &["session", "archive", &s_clean, &s_open]);
    assert_eq!(c, EXIT_ERROR, "expected block: {err}");
    assert!(err.contains("open task"));
    assert!(ws.join(".arlog/sessions").join(&s_clean).is_dir());
    assert!(!ws.join(".arlog/archive").join(&s_clean).exists());

    // Batch containing clean + corrupt fails atomically without deleting clean!
    let (c, _, err) = cli(ws, &["session", "prune", &s_clean, &s_corrupt]);
    assert_eq!(c, EXIT_ERROR, "expected block: {err}");
    assert!(err.contains("corrupt"));
    assert!(ws.join(".arlog/sessions").join(&s_clean).is_dir());

    // `--force` allows pruning open + corrupt historical sessions
    let (c, _, e) = cli(ws, &["session", "prune", "--force", &s_open, &s_corrupt]);
    assert_eq!(c, EXIT_OK, "force prune failed: {e}");
    assert!(!ws.join(".arlog/sessions").join(&s_open).exists());
    assert!(!ws.join(".arlog/sessions").join(&s_corrupt).exists());

    // `--force` STILL refuses active HEAD session
    let (c, _, err) = cli(ws, &["session", "prune", "--force", &s_head]);
    assert_eq!(c, EXIT_ERROR);
    assert!(err.contains("active HEAD"));
    assert!(ws.join(".arlog/sessions").join(&s_head).is_dir());
}

#[test]
fn oracle_8_symlink_and_path_traversal_fail_closed() {
    let tmp = new_temp_ws();
    let ws = tmp.path();

    let _s1 = init_ws(ws);
    let _s2 = rollover(ws);

    // Path traversal rejected with EXIT_USAGE (2)
    let (c, _, _) = cli(ws, &["--session", "../escape", "status"]);
    assert_eq!(c, EXIT_USAGE);
    let (c, _, _) = cli(ws, &["session", "archive", "../escape"]);
    assert_eq!(c, EXIT_USAGE);

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let s1 = _s1;
        let outside_dir = tmp.path().join("outside-secret");
        fs::create_dir(&outside_dir).expect("mkdir outside");
        let secret_file = outside_dir.join("keep.txt");
        fs::write(&secret_file, b"do-not-delete").expect("write secret");

        // Plant a symlink inside historical session s1
        let nested_link = ws.join(".arlog/sessions").join(&s1).join("evil-link");
        symlink(&outside_dir, &nested_link).expect("symlink");

        // `session list` fails closed with EXIT_INTEGRITY (3)
        let (c, _, _) = cli(ws, &["session", "list"]);
        assert_eq!(c, EXIT_INTEGRITY);

        // `session prune --force` STILL fails closed with EXIT_INTEGRITY (3) and never touches target
        let (c, _, _) = cli(ws, &["session", "prune", "--force", &s1]);
        assert_eq!(c, EXIT_INTEGRITY);
        assert!(secret_file.is_file());
        assert_eq!(fs::read(&secret_file).expect("read"), b"do-not-delete");

        // Clean up nested symlink and plant top-level symlink in .arlog/archive/
        fs::remove_file(&nested_link).expect("rm link");
        let archive_dir = ws.join(".arlog/archive");
        fs::create_dir(&archive_dir).expect("mkdir archive");
        symlink(&outside_dir, archive_dir.join("2025-01-01-001")).expect("archive symlink");

        let (c, _, _) = cli(ws, &["session", "list", "--archived"]);
        assert_eq!(c, EXIT_INTEGRITY);
        let (c, _, _) = cli(ws, &["--session", "2025-01-01-001", "status"]);
        assert_eq!(c, EXIT_INTEGRITY);
    }
}

#[test]
fn oracle_9_corrupt_session_list_and_bounds_enforcement() {
    let tmp = new_temp_ws();
    let ws = tmp.path();

    let s1 = init_ws(ws);
    let s2 = rollover(ws);

    // Corrupt s1 state.json
    fs::write(
        ws.join(".arlog/sessions")
            .join(&s1)
            .join("branches/main/state.json"),
        "corrupted",
    )
    .expect("corrupt state");

    // `session list --json` still succeeds, reporting s1 as corrupt and s2 as ok
    let (c, out, e) = cli(ws, &["session", "list", "--json"]);
    assert_eq!(
        c, EXIT_OK,
        "list with corrupt historical session failed: {e}"
    );
    let v: Value = serde_json::from_str(&out).expect("json");
    let arr = v["sessions"].as_array().expect("arr");
    assert_eq!(arr.len(), 2);
    assert_eq!(arr[0]["session_id"], s1);
    assert_eq!(arr[0]["health"], "corrupt");
    assert!(arr[0]["corrupt_reason"].as_str().is_some());
    assert_eq!(arr[1]["session_id"], s2);
    assert_eq!(arr[1]["health"], "ok");

    // Invalid calendar dates rejected with EXIT_USAGE (2)
    for bad_date in ["2026-02-29", "2026-13-01", "not-a-date"] {
        let (c, _, _) = cli(ws, &["session", "archive", "--before", bad_date]);
        assert_eq!(c, EXIT_USAGE, "bad date {bad_date} should fail EXIT_USAGE");
    }

    // Branch scan limit enforced (> MAX_SCAN_BRANCHES_PER_SESSION = 256)
    let branches_dir = ws.join(".arlog/sessions").join(&s2).join("branches");
    for i in 0..=MAX_SCAN_BRANCHES_PER_SESSION {
        fs::create_dir(branches_dir.join(format!("b{i:03}"))).expect("mkdir branch");
    }
    let (c, _, err) = cli(ws, &["branch", "list"]);
    assert_eq!(c, EXIT_ERROR, "exceeding 256 branches must fail: {err}");
    assert!(err.contains("scan limit exceeded"));
}

#[test]
fn oracle_10_embedded_cli_ref_cap() {
    assert!(
        EMBEDDED_ARLOG_OPS_SKILL.len() <= MAX_EMBEDDED_CORE_SKILL_BYTES,
        "SKILL.md exceeded cap"
    );
    assert!(
        EMBEDDED_ARLOG_CLI_REF.len() <= MAX_EMBEDDED_CLI_REF_BYTES,
        "references/cli.md exceeded cap ({} > {})",
        EMBEDDED_ARLOG_CLI_REF.len(),
        MAX_EMBEDDED_CLI_REF_BYTES
    );
    assert!(EMBEDDED_ARLOG_CLI_REF.contains("arlog session list"));
    assert!(EMBEDDED_ARLOG_CLI_REF.contains("arlog session archive"));
    assert!(EMBEDDED_ARLOG_CLI_REF.contains("arlog session prune"));
    assert!(EMBEDDED_ARLOG_CLI_REF.contains("arlog branch list"));
    assert!(EMBEDDED_ARLOG_CLI_REF.contains("--session <ID>"));
}

#[test]
fn rt_high1_symlinked_branch_dir_and_ledger_files_fail_closed_under_session() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let tmp = new_temp_ws();
        let ws = tmp.path();
        let s1 = init_ws(ws);
        let (c, _, e) = cli(ws, &["goal", "seed-s1"]);
        assert_eq!(c, EXIT_OK, "{e}");
        let _s2 = rollover(ws);

        // Create an external forged branch dir outside .arlog/
        let ext_branch = tmp.path().join("external-branch");
        let s1_main = ws.join(".arlog/sessions").join(&s1).join("branches/main");
        copy_dir_all(&s1_main, &ext_branch);
        for fname in ["meta.json", "state.json"] {
            let p = ext_branch.join(fname);
            let raw = fs::read_to_string(&p).expect("read");
            fs::write(&p, raw.replace("\"main\"", "\"evil\"")).expect("write");
        }

        // Plant symlinked branch dir `.arlog/sessions/<s1>/branches/evil -> external-branch`
        let evil_link = ws.join(".arlog/sessions").join(&s1).join("branches/evil");
        symlink(&ext_branch, &evil_link).expect("symlink branch dir");

        for args in [
            &["--session", s1.as_str(), "--branch", "evil", "status"][..],
            &["--session", s1.as_str(), "--branch", "evil", "verify"][..],
            &["--session", s1.as_str(), "--branch", "evil", "tail"][..],
            &["--session", s1.as_str(), "--branch", "evil", "stats"][..],
            &[
                "--session",
                s1.as_str(),
                "--branch",
                "evil",
                "replay",
                "--at",
                "1",
            ][..],
            &["--session", s1.as_str(), "branch", "list"][..],
        ] {
            let (code, _, err) = cli(ws, args);
            assert_eq!(
                code, EXIT_INTEGRITY,
                "symlinked branch dir must fail EXIT_INTEGRITY for {args:?}: {err}"
            );
        }

        // Also verify LedgerStore::list_branches rejects symlinked branches
        let pinned = FileStore::with_pinned_session(
            ws,
            Arc::new(Blake3Hasher),
            Arc::new(SystemClock::new()),
            s1.clone(),
        )
        .expect("pinned");
        assert!(matches!(
            pinned.list_branches(),
            Err(ArlogError::CorruptLedger { .. })
        ));

        fs::remove_file(&evil_link).expect("rm branch symlink");

        // Now replace events.jsonl inside main with a symlink to external file
        let ext_events = tmp.path().join("ext_events.jsonl");
        let real_events = s1_main.join("events.jsonl");
        fs::copy(&real_events, &ext_events).expect("copy events");
        fs::remove_file(&real_events).expect("rm real events");
        symlink(&ext_events, &real_events).expect("symlink events.jsonl");

        for args in [
            &["--session", s1.as_str(), "status"][..],
            &["--session", s1.as_str(), "verify"][..],
            &["--session", s1.as_str(), "tail"][..],
            &["--session", s1.as_str(), "stats"][..],
            &["--session", s1.as_str(), "report"][..],
        ] {
            let (code, _, err) = cli(ws, args);
            assert_eq!(
                code, EXIT_INTEGRITY,
                "symlinked events.jsonl must fail EXIT_INTEGRITY for {args:?}: {err}"
            );
        }
    }
}

#[test]
fn rt_high2_non_dir_entry_flood_and_cross_scope_isolation() {
    let tmp = new_temp_ws();
    let ws = tmp.path();
    let s1 = init_ws(ws);
    let s2 = rollover(ws);
    let _s3 = rollover(ws);

    // Archive s1, then make archived s1 exceed MAX_PRUNE_WALK_DEPTH (depth 20)
    let (c, _, e) = cli(ws, &["session", "archive", &s1]);
    assert_eq!(c, EXIT_OK, "{e}");
    let mut deep = ws.join(".arlog/archive").join(&s1);
    for i in 0..20 {
        deep = deep.join(format!("d{i}"));
    }
    fs::create_dir_all(&deep).expect("mkdir deep archive dir");

    // Pruning live s2 MUST succeed without walking `.arlog/archive/`!
    let (c, _, e) = cli(ws, &["session", "prune", &s2]);
    assert_eq!(
        c, EXIT_OK,
        "live prune must not be blocked by deep archived session: {e}"
    );
    assert!(!ws.join(".arlog/sessions").join(&s2).exists());

    // Flood branches/ with > 256 non-dir files -> must hit SessionLimitExceeded
    let branches_dir = ws.join(".arlog/sessions").join(&_s3).join("branches");
    for i in 0..=MAX_SCAN_BRANCHES_PER_SESSION {
        fs::write(branches_dir.join(format!("junk-{i:03}.tmp")), b"").expect("write junk");
    }
    let (c, _, err) = cli(ws, &["branch", "list"]);
    assert_eq!(
        c, EXIT_ERROR,
        "non-dir flood in branches/ must fail with SessionLimitExceeded: {err}"
    );
    assert!(err.contains("scan limit exceeded"));
}

#[test]
fn rt_med1_invalid_branch_dir_does_not_hijack_default_branch() {
    let tmp = new_temp_ws();
    let ws = tmp.path();
    let s1 = init_ws(ws);
    let (c, _, e) = cli(ws, &["goal", "feature-goal"]);
    assert_eq!(c, EXIT_OK, "{e}");
    let (c, _, e) = cli(ws, &["fork", "--at", "1", "--name", "feature"]);
    assert_eq!(c, EXIT_OK, "{e}");
    let _s2 = rollover(ws);

    // Remove `main` in historical s1 and place a stray `.tmp` dir that sorts before `feature`
    let s1_branches = ws.join(".arlog/sessions").join(&s1).join("branches");
    fs::remove_dir_all(s1_branches.join("main")).expect("rm main");
    fs::create_dir(s1_branches.join(".tmp")).expect("mkdir .tmp");

    // `branch list --json` MUST select `feature` as default_branch, NOT `.tmp`!
    let (c, out, e) = cli(ws, &["--session", &s1, "branch", "list", "--json"]);
    assert_eq!(c, EXIT_OK, "branch list failed: {e}");
    let v: Value = serde_json::from_str(&out).expect("json");
    assert_eq!(v["default_branch"], "feature");

    // `status` without `--branch` must succeed on `feature` (not fail EXIT_USAGE on `.tmp`)
    let (c, out, e) = cli(ws, &["--session", &s1, "status", "--json"]);
    assert_eq!(c, EXIT_OK, "status should resolve valid branch: {e}");
    let sv: Value = serde_json::from_str(&out).expect("json");
    assert_eq!(sv["branch"], "feature");
}

#[test]
fn rt_med2_ansi_bidi_control_sanitized_in_session_and_branch_list() {
    let tmp = new_temp_ws();
    let ws = tmp.path();
    let s1 = init_ws(ws);
    let _s2 = rollover(ws);

    // Inject a halted state with ANSI OSC/CSI + BiDi override + newline in halt_reason
    let state_path = ws
        .join(".arlog/sessions")
        .join(&s1)
        .join("branches/main/state.json");
    let mut state_val: Value =
        serde_json::from_str(&fs::read_to_string(&state_path).expect("read")).expect("json");
    state_val["halted"] = Value::Bool(true);
    state_val["halt_reason"] = Value::String(
        "bad \x1b]52;c;ZXZpbA==\x07\x1b[31mred\x1b[0m \u{202E}spoof\ninjected-line".to_owned(),
    );
    fs::write(
        &state_path,
        serde_json::to_vec_pretty(&state_val).expect("ser"),
    )
    .expect("write");

    let (c, out, e) = cli(ws, &["--session", &s1, "branch", "list"]);
    assert_eq!(c, EXIT_OK, "{e}");
    assert!(!out.contains('\x1b'), "ANSI ESC leaked: {out:?}");
    assert!(!out.contains('\u{202E}'), "BiDi override leaked: {out:?}");
    assert!(!out.contains('\x07'), "BEL control char leaked: {out:?}");
    assert!(out.contains("red spoof injected-line"));
}

#[test]
fn rt_med3_pinned_exclusive_lock_and_stale_session_md_notice_suppressed() {
    let tmp = new_temp_ws();
    let ws = tmp.path();
    let s1 = init_ws(ws);
    let (c, _, e) = cli(ws, &["goal", "g1"]);
    assert_eq!(c, EXIT_OK, "{e}");
    let (c, _, e) = cli(ws, &["report", "--write"]);
    assert_eq!(c, EXIT_OK, "{e}");
    // Append one more event so session.md in s1 becomes stale
    let (c, _, e) = cli(ws, &["goal", "g2"]);
    assert_eq!(c, EXIT_OK, "{e}");
    let _s2 = rollover(ws);

    // `--session <s1> status` must NOT suggest `arlog report --write`
    let (c, out, e) = cli(ws, &["--session", &s1, "status"]);
    assert_eq!(c, EXIT_OK, "{e}");
    assert!(!out.contains("arlog report --write"));

    // Pinned FileStore must reject exclusive lock acquisition and dry_run sync import
    let pinned = FileStore::with_pinned_session(
        ws,
        Arc::new(Blake3Hasher),
        Arc::new(SystemClock::new()),
        s1,
    )
    .expect("pinned");
    assert!(matches!(
        pinned.acquire_workspace_lock(true),
        Err(ArlogError::ReadOnlyMode { .. })
    ));
    assert!(matches!(
        pinned.execute_sync_import::<_, ()>(true, |_| unreachable!()),
        Err(ArlogError::ReadOnlyMode { .. })
    ));
}

#[test]
fn rt_med4_failed_archive_preflight_does_not_create_archive_dir() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let tmp = new_temp_ws();
        let ws = tmp.path();
        let s1 = init_ws(ws);
        let s2 = rollover(ws);
        let _s3 = rollover(ws);

        // Plant a symlink in s2 so archive pre-flight fails
        let outside = tmp.path().join("outside.txt");
        fs::write(&outside, b"x").expect("write");
        symlink(&outside, ws.join(".arlog/sessions").join(&s2).join("link")).expect("symlink");

        assert!(!ws.join(".arlog/archive").exists());
        let (c, _, _) = cli(ws, &["session", "archive", &s1, &s2]);
        assert_eq!(c, EXIT_INTEGRITY);
        // Pre-flight failure MUST NOT have created `.arlog/archive/`
        assert!(!ws.join(".arlog/archive").exists());
    }
}

#[test]
fn rt_extra_duplicate_live_archived_halted_gate_and_empty_selector_edges() {
    let tmp = new_temp_ws();
    let ws = tmp.path();
    let s1 = init_ws(ws);
    let (c, _, e) = cli(ws, &["goal", "archive-version"]);
    assert_eq!(c, EXIT_OK, "{e}");
    let s_halted = rollover(ws);
    let _s_head = rollover(ws);

    // Halt s_halted manually
    let h_state_path = ws
        .join(".arlog/sessions")
        .join(&s_halted)
        .join("branches/main/state.json");
    let mut hv: Value =
        serde_json::from_str(&fs::read_to_string(&h_state_path).expect("read")).expect("json");
    hv["halted"] = Value::Bool(true);
    hv["halt_reason"] = Value::String("tampered".to_owned());
    fs::write(&h_state_path, serde_json::to_vec_pretty(&hv).expect("ser")).expect("write");

    // Unforced archive of halted session fails; forced succeeds
    let (c, _, err) = cli(ws, &["session", "archive", &s_halted]);
    assert_eq!(c, EXIT_ERROR);
    assert!(err.contains("halted"));
    let (c, _, e) = cli(ws, &["session", "archive", "--force", &s_halted]);
    assert_eq!(c, EXIT_OK, "{e}");

    // Empty selector match (`--before 2000-01-01`) exits 0 with count == 0
    let (c, out, e) = cli(
        ws,
        &["session", "prune", "--before", "2000-01-01", "--json"],
    );
    assert_eq!(c, EXIT_OK, "{e}");
    let ev: Value = serde_json::from_str(&out).expect("json");
    assert_eq!(ev["count"], 0);

    // Conflicting selectors fail with EXIT_USAGE (2)
    let (c, _, _) = cli(
        ws,
        &[
            "session",
            "archive",
            "--before",
            "2026-01-01",
            "--keep-last",
            "1",
        ],
    );
    assert_eq!(c, EXIT_USAGE);

    // Duplicate live + archived ID: archive s1, then copy back to live with a distinct goal
    let (c, _, e) = cli(ws, &["session", "archive", &s1]);
    assert_eq!(c, EXIT_OK, "{e}");
    let arch_s1 = ws.join(".arlog/archive").join(&s1);
    let live_s1 = ws.join(".arlog/sessions").join(&s1);
    copy_dir_all(&arch_s1, &live_s1);
    let live_state_path = live_s1.join("branches/main/state.json");
    let mut lv: Value =
        serde_json::from_str(&fs::read_to_string(&live_state_path).expect("read")).expect("json");
    lv["current_goal"] = Value::String("live-version".to_owned());
    fs::write(
        &live_state_path,
        serde_json::to_vec_pretty(&lv).expect("ser"),
    )
    .expect("write");

    // `--session <s1>` resolves the live copy first!
    let (c, out, e) = cli(ws, &["--session", &s1, "status", "--json"]);
    assert_eq!(c, EXIT_OK, "{e}");
    let sv: Value = serde_json::from_str(&out).expect("json");
    assert_eq!(sv["current_goal"], "live-version");

    // `session list --all --json` shows BOTH live and archived entries for s1 (live first)
    let (c, out, e) = cli(ws, &["session", "list", "--all", "--json"]);
    assert_eq!(c, EXIT_OK, "{e}");
    let all_v: Value = serde_json::from_str(&out).expect("json");
    let s1_entries: Vec<&str> = all_v["sessions"]
        .as_array()
        .expect("arr")
        .iter()
        .filter(|x| x["session_id"] == s1)
        .map(|x| x["location"].as_str().expect("loc"))
        .collect();
    assert_eq!(s1_entries, vec!["live", "archived"]);
}

fn copy_dir_all(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).expect("mkdir dst");
    for entry in fs::read_dir(src).expect("read src") {
        let entry = entry.expect("entry");
        let dst_path = dst.join(entry.file_name());
        if entry.file_type().expect("ftype").is_dir() {
            copy_dir_all(&entry.path(), &dst_path);
        } else {
            fs::copy(entry.path(), dst_path).expect("copy file");
        }
    }
}
