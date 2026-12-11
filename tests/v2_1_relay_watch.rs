use std::fs;
use std::io::{self, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use arlog::adapters::inbound::relay::{RelayServer, RelayServerConfig};
use arlog::adapters::outbound::crypto::{
    Ed25519EventSigner, Ed25519RelayAuthVerifier, FileKeystore, seal_sync_bundle,
};
use arlog::adapters::outbound::{
    Blake3Hasher, FileRelayStore, FileStore, RelayClientStateStore, RelaySyncTransport,
    SyncWatchConfig, SyncWatcher, SystemClock, compute_workspace_fingerprint, parse_relay_url,
};
use arlog::core::domain::{
    DEFAULT_RELAY_QUOTA_BYTES, MAX_EMBEDDED_CLI_REF_BYTES, MAX_EMBEDDED_CORE_SKILL_BYTES,
    WORKSPACE_KEY_BYTES,
};
use arlog::core::ports::{Clock, SyncTransport};
use arlog::core::services::RelayService;
use arlog::error::ArlogError;
use serde_json::Value;
use tempfile::TempDir;
use zeroize::Zeroizing;

fn arlog_bin() -> &'static str {
    env!("CARGO_BIN_EXE_arlog")
}

fn run_arlog(cwd: &Path, keystore: &Path, args: &[&str]) -> Output {
    Command::new(arlog_bin())
        .current_dir(cwd)
        .env("ARLOG_KEYSTORE_DIR", keystore)
        .env_remove("ARLOG_PASSPHRASE")
        .args(args)
        .output()
        .expect("spawn arlog binary")
}

fn assert_ok(out: &Output, label: &str) -> String {
    assert!(
        out.status.success(),
        "{label} failed (code={:?}):\nstdout:\n{}\nstderr:\n{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

struct RunningRelay {
    addr: SocketAddr,
    url: String,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl RunningRelay {
    fn start(data_dir: &Path, bind_addr: SocketAddr) -> Self {
        let store = FileRelayStore::open(data_dir, DEFAULT_RELAY_QUOTA_BYTES).unwrap();
        let svc = RelayService::new(store, Ed25519RelayAuthVerifier, SystemClock::new());
        let mut cfg = RelayServerConfig::new(bind_addr, Duration::from_secs(10));
        cfg.sse_heartbeat = Duration::from_millis(250);
        let server = RelayServer::bind(svc, cfg).unwrap();
        let addr = server.local_addr();
        let url = format!("http://{addr}");
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            server.run(stop_bg).unwrap();
        });
        Self {
            addr,
            url,
            stop,
            handle: Some(handle),
        }
    }

    fn shutdown(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for RunningRelay {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn fast_watch_config(relay_url: &str) -> SyncWatchConfig {
    let endpoint = parse_relay_url(relay_url).unwrap();
    let mut cfg = SyncWatchConfig::default_for_endpoint(endpoint);
    cfg.request_timeout = Duration::from_secs(5);
    cfg.scan_interval = Duration::from_millis(50);
    cfg.debounce_quiet = Duration::from_millis(150);
    cfg.debounce_max = Duration::from_millis(500);
    cfg.fallback_poll = Duration::from_millis(400);
    cfg.reconnect_min = Duration::from_millis(100);
    cfg.reconnect_max = Duration::from_millis(400);
    cfg
}

fn wait_until(timeout: Duration, mut pred: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if pred() {
            return true;
        }
        thread::sleep(Duration::from_millis(40));
    }
    pred()
}

fn status_goal(ws: &Path, ks: &Path) -> Option<String> {
    let out = run_arlog(ws, ks, &["status", "--json"]);
    if !out.status.success() {
        return None;
    }
    let val: Value = serde_json::from_slice(&out.stdout).ok()?;
    val["current_goal"].as_str().map(str::to_owned)
}

fn setup_two_machines_with_relay(
    tmp: &TempDir,
    passphrase: Option<&str>,
) -> (
    PathBuf,
    PathBuf,
    PathBuf,
    PathBuf,
    PathBuf,
    String,
    RunningRelay,
) {
    let ws_a = tmp.path().join("ws-a");
    let ws_b = tmp.path().join("ws-b");
    let ks_a = tmp.path().join("ks-a");
    let ks_b = tmp.path().join("ks-b");
    let relay_dir = tmp.path().join("relay");
    fs::create_dir_all(&ws_a).unwrap();
    fs::create_dir_all(&ws_b).unwrap();

    // Init A + machine + root authority
    assert_ok(
        &run_arlog(&ws_a, &ks_a, &["init", "--no-mcp-json"]),
        "init A",
    );
    if let Some(pass) = passphrase {
        assert_ok(
            &run_arlog(
                &ws_a,
                &ks_a,
                &["machine", "init", "--id", "machine-a", "--passphrase", pass],
            ),
            "machine init A",
        );
    } else {
        assert_ok(
            &run_arlog(&ws_a, &ks_a, &["machine", "init", "--id", "machine-a"]),
            "machine init A",
        );
    }
    assert_ok(
        &run_arlog(&ws_a, &ks_a, &["goal", "Initial baseline goal"]),
        "goal A baseline",
    );

    let list_a: Value = serde_json::from_str(&assert_ok(
        &run_arlog(&ws_a, &ks_a, &["machine", "list", "--json"]),
        "machine list A",
    ))
    .unwrap();
    let ws_id = list_a["workspace_id"].as_str().unwrap().to_owned();

    let root_meta: Value = serde_json::from_str(&assert_ok(
        &run_arlog(&ws_a, &ks_a, &["key", "init-root", "--json"]),
        "key init-root",
    ))
    .unwrap();
    let root_pubkey = root_meta["root_public_key"].as_str().unwrap().to_owned();

    // Export recovery token from A -> import on B
    let rec_token = if let Some(pass) = passphrase {
        assert_ok(
            &run_arlog(
                &ws_a,
                &ks_a,
                &["key", "export-recovery", "--passphrase", pass],
            ),
            "export recovery A",
        )
    } else {
        assert_ok(
            &run_arlog(&ws_a, &ks_a, &["key", "export-recovery"]),
            "export recovery A",
        )
    }
    .trim()
    .to_owned();

    assert_ok(
        &run_arlog(&ws_b, &ks_b, &["init", "--no-mcp-json"]),
        "init B",
    );
    if let Some(pass) = passphrase {
        assert_ok(
            &run_arlog(
                &ws_b,
                &ks_b,
                &[
                    "key",
                    "import-recovery",
                    "--token",
                    &rec_token,
                    "--lock-passphrase",
                    pass,
                ],
            ),
            "import recovery B",
        );
    } else {
        assert_ok(
            &run_arlog(
                &ws_b,
                &ks_b,
                &["key", "import-recovery", "--token", &rec_token],
            ),
            "import recovery B",
        );
    }

    // Bootstrap relay and start server
    assert_ok(
        &run_arlog(
            tmp.path(),
            &ks_a,
            &[
                "serve",
                "bootstrap",
                "--data-dir",
                relay_dir.to_str().unwrap(),
                "--workspace-id",
                &ws_id,
                "--root-pubkey",
                &root_pubkey,
            ],
        ),
        "serve bootstrap",
    );
    let relay = RunningRelay::start(&relay_dir, "127.0.0.1:0".parse().unwrap());

    // Enroll A on relay and push baseline
    assert_ok(
        &run_arlog(
            &ws_a,
            &ks_a,
            &[
                "machine",
                "enroll",
                "--relay",
                &relay.url,
                "--id",
                "machine-a",
            ],
        ),
        "enroll A on relay",
    );
    if let Some(pass) = passphrase {
        assert_ok(
            &run_arlog(
                &ws_a,
                &ks_a,
                &["sync", "push", "--relay", &relay.url, "--passphrase", pass],
            ),
            "push baseline A",
        );
    } else {
        assert_ok(
            &run_arlog(&ws_a, &ks_a, &["sync", "push", "--relay", &relay.url]),
            "push baseline A",
        );
    }

    // Initialize B device identity via tmp dir so B gets a pubkey, enroll B on relay,
    // pull A's baseline onto B, then enroll B locally and trust B on A.
    let tmp_b_init = tmp.path().join("tmp-b-init");
    fs::create_dir_all(&tmp_b_init).unwrap();
    assert_ok(
        &run_arlog(&tmp_b_init, &ks_b, &["init", "--no-mcp-json"]),
        "tmp init B",
    );
    assert_ok(
        &run_arlog(
            &tmp_b_init,
            &ks_b,
            &["machine", "init", "--id", "machine-b"],
        ),
        "tmp device B",
    );
    let list_b_tmp: Value = serde_json::from_str(&assert_ok(
        &run_arlog(&tmp_b_init, &ks_b, &["machine", "list", "--json"]),
        "list tmp B",
    ))
    .unwrap();
    let pubkey_b = list_b_tmp["machines"]["machine-b"]["public_key"]
        .as_str()
        .unwrap()
        .to_owned();

    assert_ok(
        &run_arlog(
            &ws_a,
            &ks_a,
            &[
                "machine",
                "enroll",
                "--relay",
                &relay.url,
                "--id",
                "machine-b",
                "--pubkey",
                &pubkey_b,
            ],
        ),
        "enroll B on relay",
    );
    assert_ok(
        &run_arlog(
            &ws_a,
            &ks_a,
            &[
                "machine",
                "trust",
                "--id",
                "machine-b",
                "--pubkey",
                &pubkey_b,
            ],
        ),
        "trust B on A",
    );

    // Pull baseline onto B and initialize B locally
    if let Some(pass) = passphrase {
        assert_ok(
            &run_arlog(
                &ws_b,
                &ks_b,
                &[
                    "sync",
                    "pull",
                    "--relay",
                    &relay.url,
                    "--workspace-id",
                    &ws_id,
                    "--passphrase",
                    pass,
                ],
            ),
            "pull baseline B",
        );
        assert_ok(
            &run_arlog(
                &ws_b,
                &ks_b,
                &["machine", "init", "--id", "machine-b", "--passphrase", pass],
            ),
            "machine init B",
        );
        assert_ok(
            &run_arlog(
                &ws_b,
                &ks_b,
                &["sync", "push", "--relay", &relay.url, "--passphrase", pass],
            ),
            "push baseline B",
        );
    } else {
        assert_ok(
            &run_arlog(
                &ws_b,
                &ks_b,
                &[
                    "sync",
                    "pull",
                    "--relay",
                    &relay.url,
                    "--workspace-id",
                    &ws_id,
                ],
            ),
            "pull baseline B",
        );
        assert_ok(
            &run_arlog(&ws_b, &ks_b, &["machine", "init", "--id", "machine-b"]),
            "machine init B",
        );
        assert_ok(
            &run_arlog(&ws_b, &ks_b, &["sync", "push", "--relay", &relay.url]),
            "push baseline B",
        );
    }

    // Sync A once, push A's updated registry (with B trusted), and pull onto B so both start 100% converged.
    if let Some(pass) = passphrase {
        assert_ok(
            &run_arlog(
                &ws_a,
                &ks_a,
                &["sync", "pull", "--relay", &relay.url, "--passphrase", pass],
            ),
            "pull B onto A",
        );
        assert_ok(
            &run_arlog(
                &ws_a,
                &ks_a,
                &["sync", "push", "--relay", &relay.url, "--passphrase", pass],
            ),
            "push converged A",
        );
        assert_ok(
            &run_arlog(
                &ws_b,
                &ks_b,
                &["sync", "pull", "--relay", &relay.url, "--passphrase", pass],
            ),
            "pull converged A onto B",
        );
    } else {
        assert_ok(
            &run_arlog(&ws_a, &ks_a, &["sync", "pull", "--relay", &relay.url]),
            "pull B onto A",
        );
        assert_ok(
            &run_arlog(&ws_a, &ks_a, &["sync", "push", "--relay", &relay.url]),
            "push converged A",
        );
        assert_ok(
            &run_arlog(&ws_b, &ks_b, &["sync", "pull", "--relay", &relay.url]),
            "pull converged A onto B",
        );
    }

    (ws_a, ws_b, ks_a, ks_b, relay_dir, ws_id, relay)
}

#[test]
fn o2_stat_fingerprinter_scope_and_symlink_rejection() {
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws");
    let ks = tmp.path().join("ks");
    fs::create_dir_all(&ws).unwrap();

    assert_ok(&run_arlog(&ws, &ks, &["init", "--no-mcp-json"]), "init");
    assert_ok(
        &run_arlog(&ws, &ks, &["machine", "init", "--id", "dev-1"]),
        "machine init",
    );

    let arlog_dir = ws.join(".arlog");
    let fp0 = compute_workspace_fingerprint(&arlog_dir).unwrap();

    // Local-only config.json, session.md, lock, quarantine/, and .sync-stage-* churn
    // MUST NOT change fingerprint.
    assert_ok(
        &run_arlog(&ws, &ks, &["allowlist", "add", "cargo", "--prefix", "test"]),
        "allowlist add",
    );
    assert_ok(&run_arlog(&ws, &ks, &["report", "--write"]), "report write");
    fs::create_dir_all(arlog_dir.join("quarantine")).unwrap();
    fs::write(arlog_dir.join("quarantine").join("torn.jsonl"), b"junk\n").unwrap();
    fs::create_dir_all(arlog_dir.join(".sync-stage-test")).unwrap();
    fs::write(arlog_dir.join(".sync-stage-test").join("tmp"), b"staging").unwrap();
    let fp_after_local_only = compute_workspace_fingerprint(&arlog_dir).unwrap();
    assert_eq!(fp0, fp_after_local_only);

    // Appending a ledger event changes full_blake3 but leaves machines_blake3 unchanged.
    assert_ok(&run_arlog(&ws, &ks, &["goal", "Fingerprint test"]), "goal");
    let fp_after_goal = compute_workspace_fingerprint(&arlog_dir).unwrap();
    assert_ne!(fp0.full_blake3, fp_after_goal.full_blake3);
    assert_eq!(fp0.machines_blake3, fp_after_goal.machines_blake3);

    // Updating .arlog/machines.json changes BOTH full_blake3 and machines_blake3.
    let valid_peer =
        Ed25519EventSigner::from_seed("peer-2".to_owned(), Zeroizing::new([0x42u8; 32])).unwrap();
    let valid_pub = valid_peer.public_key_b64();
    assert_ok(
        &run_arlog(
            &ws,
            &ks,
            &["machine", "trust", "--id", "peer-2", "--pubkey", &valid_pub],
        ),
        "machine trust",
    );
    let fp_after_machines = compute_workspace_fingerprint(&arlog_dir).unwrap();
    assert_ne!(fp_after_goal.full_blake3, fp_after_machines.full_blake3);
    assert_ne!(
        fp_after_goal.machines_blake3,
        fp_after_machines.machines_blake3
    );

    // Symlink inside .arlog/sessions/ fails closed with CorruptLedger.
    #[cfg(unix)]
    {
        let evil_link = arlog_dir.join("sessions").join("2026-12-10-999");
        std::os::unix::fs::symlink(tmp.path(), &evil_link).unwrap();
        let err = compute_workspace_fingerprint(&arlog_dir).unwrap_err();
        assert!(
            matches!(err, ArlogError::CorruptLedger { .. }),
            "expected CorruptLedger on symlink, got: {err:?}"
        );
    }
}

#[test]
fn o3_live_two_workstation_convergence_and_zero_echo_storm() {
    let tmp = TempDir::new().unwrap();
    let pass = "watch-strong-pass-42";
    let (ws_a, ws_b, ks_a, ks_b, _relay_dir, _ws_id, _relay) =
        setup_two_machines_with_relay(&tmp, Some(pass));

    let pass_z = Zeroizing::new(pass.to_owned());
    let mut cfg_a = fast_watch_config(&_relay.url);
    cfg_a.debounce_quiet = Duration::from_millis(600);
    cfg_a.debounce_max = Duration::from_secs(3);
    let watcher_a = SyncWatcher::open(&ws_a, ks_a.clone(), cfg_a, Some(&pass_z)).unwrap();
    let watcher_b = SyncWatcher::open(
        &ws_b,
        ks_b.clone(),
        fast_watch_config(&_relay.url),
        Some(&pass_z),
    )
    .unwrap();
    drop(pass_z);

    let stop_a = Arc::new(AtomicBool::new(false));
    let stop_b = Arc::new(AtomicBool::new(false));
    let stop_a_bg = Arc::clone(&stop_a);
    let stop_b_bg = Arc::clone(&stop_b);

    let handle_a = thread::spawn(move || {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let res = watcher_a.run(stop_a_bg, true, &mut out, &mut err);
        (res, out, err)
    });
    let handle_b = thread::spawn(move || {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let res = watcher_b.run(stop_b_bg, true, &mut out, &mut err);
        (res, out, err)
    });

    // Give both SSE streams a brief moment to connect.
    thread::sleep(Duration::from_millis(250));

    // Machine A makes 3 rapid edits within 100ms (should coalesce into 1 push after 150ms quiet).
    assert_ok(&run_arlog(&ws_a, &ks_a, &["goal", "Draft 1"]), "goal 1");
    thread::sleep(Duration::from_millis(30));
    assert_ok(&run_arlog(&ws_a, &ks_a, &["goal", "Draft 2"]), "goal 2");
    thread::sleep(Duration::from_millis(30));
    assert_ok(
        &run_arlog(&ws_a, &ks_a, &["goal", "Final live converged goal"]),
        "goal 3",
    );

    let converged = wait_until(Duration::from_secs(4), || {
        status_goal(&ws_b, &ks_b).as_deref() == Some("Final live converged goal")
    });
    assert!(
        converged,
        "Machine B did not converge via live SSE within 4s; goal={:?}",
        status_goal(&ws_b, &ks_b)
    );

    // Wait > 2x debounce window to prove Machine B does NOT echo-push after fast-forward pull.
    thread::sleep(Duration::from_millis(400));

    // Cooperative shutdown must complete in < 500ms.
    let t_stop = Instant::now();
    stop_a.store(true, Ordering::Release);
    stop_b.store(true, Ordering::Release);
    let (res_a, out_a, err_a) = handle_a.join().unwrap();
    let (res_b, out_b, err_b) = handle_b.join().unwrap();
    assert!(
        t_stop.elapsed() < Duration::from_millis(500),
        "cooperative stop took {:?}",
        t_stop.elapsed()
    );

    let stats_a = res_a.unwrap_or_else(|e| {
        panic!(
            "watcher A failed: {e}\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&out_a),
            String::from_utf8_lossy(&err_a)
        )
    });
    let stats_b = res_b.unwrap_or_else(|e| {
        panic!(
            "watcher B failed: {e}\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&out_b),
            String::from_utf8_lossy(&err_b)
        )
    });

    assert_eq!(
        stats_a.pushes, 1,
        "rapid edits should coalesce into 1 push on A, got {stats_a:?}"
    );
    assert_eq!(
        stats_b.pulls_applied, 1,
        "B should apply A's live snapshot once, got {stats_b:?}"
    );
    assert_eq!(
        stats_b.pushes, 0,
        "B must trigger ZERO echo pushes after pure fast-forward pull, got {stats_b:?}"
    );

    // Verify full chain & Ed25519 attestations on B and NDJSON formatting.
    assert_ok(&run_arlog(&ws_b, &ks_b, &["verify"]), "verify B");
    let b_lines: Vec<Value> = String::from_utf8_lossy(&out_b)
        .lines()
        .map(|l| serde_json::from_str(l).expect("valid NDJSON line"))
        .collect();
    assert!(b_lines.iter().any(|v| v["event"] == "started"));
    assert!(b_lines.iter().any(|v| v["event"] == "sse_connected"));
    assert!(b_lines.iter().any(|v| v["event"] == "pulled"));
    assert!(b_lines.iter().any(|v| v["event"] == "stopped"));
}

#[test]
fn o4_offline_partition_reconnect_backoff_and_convergence() {
    let tmp = TempDir::new().unwrap();
    let (ws_a, ws_b, ks_a, ks_b, relay_dir, _ws_id, mut relay) =
        setup_two_machines_with_relay(&tmp, None);
    let relay_addr = relay.addr;
    let relay_url = relay.url.clone();

    let watcher_a =
        SyncWatcher::open(&ws_a, ks_a.clone(), fast_watch_config(&relay_url), None).unwrap();
    let stop_a = Arc::new(AtomicBool::new(false));
    let stop_a_bg = Arc::clone(&stop_a);

    let handle_a = thread::spawn(move || {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let res = watcher_a.run(stop_a_bg, true, &mut out, &mut err);
        (res, out, err)
    });

    thread::sleep(Duration::from_millis(250));

    // Take relay completely offline!
    relay.shutdown();
    thread::sleep(Duration::from_millis(200));

    // Local writes succeed 100% offline while relay is down.
    assert_ok(
        &run_arlog(&ws_a, &ks_a, &["goal", "Buffered offline during partition"]),
        "offline goal A",
    );
    // Wait long enough for A's debounce to fire and encounter offline transient push error.
    thread::sleep(Duration::from_millis(400));

    // Bring relay back up on the exact same address & data_dir.
    let _relay_restarted = RunningRelay::start(&relay_dir, relay_addr);

    // Wait for A to reconnect, push its buffered edit, and B to pull it cleanly.
    let synced = wait_until(Duration::from_secs(5), || {
        let out = run_arlog(&ws_b, &ks_b, &["sync", "pull", "--relay", &relay_url]);
        out.status.success()
            && status_goal(&ws_b, &ks_b).as_deref() == Some("Buffered offline during partition")
    });
    assert!(synced, "A did not push buffered edit after relay restart");

    stop_a.store(true, Ordering::Release);
    let (res_a, out_a, _err_a) = handle_a.join().unwrap();
    let stats_a = res_a.unwrap();
    assert!(
        stats_a.sse_reconnects >= 1,
        "expected >= 1 SSE reconnect, got {stats_a:?}\nstdout={}",
        String::from_utf8_lossy(&out_a)
    );
    assert!(
        stats_a.pushes >= 1,
        "expected buffered edit to push after reconnect, got {stats_a:?}"
    );
    assert_ok(
        &run_arlog(&ws_b, &ks_b, &["verify"]),
        "verify B after partition",
    );
}

#[test]
fn o5_per_peer_quarantine_isolation_and_auto_healing() {
    let tmp = TempDir::new().unwrap();
    let (ws_a, ws_b, ks_a, ks_b, _relay_dir, ws_id, relay) =
        setup_two_machines_with_relay(&tmp, None);

    // Create Machine C enrolled on the relay, holding the valid workspace key,
    // but NOT yet trusted in Machine B's local .arlog/machines.json!
    let ws_c = tmp.path().join("ws-c");
    let ks_c = tmp.path().join("ks-c");
    fs::create_dir_all(&ws_c).unwrap();
    let rec_token = assert_ok(
        &run_arlog(&ws_a, &ks_a, &["key", "export-recovery"]),
        "export rec for C",
    )
    .trim()
    .to_owned();
    assert_ok(
        &run_arlog(&ws_c, &ks_c, &["init", "--no-mcp-json"]),
        "init C",
    );
    assert_ok(
        &run_arlog(
            &ws_c,
            &ks_c,
            &["key", "import-recovery", "--token", &rec_token],
        ),
        "import rec C",
    );
    assert_ok(
        &run_arlog(&ws_c, &ks_c, &["machine", "init", "--id", "machine-c"]),
        "machine init C",
    );
    let list_c: Value = serde_json::from_str(&assert_ok(
        &run_arlog(&ws_c, &ks_c, &["machine", "list", "--json"]),
        "list C",
    ))
    .unwrap();
    let pubkey_c = list_c["machines"]["machine-c"]["public_key"]
        .as_str()
        .unwrap()
        .to_owned();

    // Enroll C on relay ONLY (neither A nor B trusts C locally yet), pull A's baseline onto C,
    // re-enroll C into C's own pulled ledger, and push C's snapshot to relay.
    assert_ok(
        &run_arlog(
            &ws_a,
            &ks_a,
            &[
                "machine",
                "enroll",
                "--relay",
                &relay.url,
                "--id",
                "machine-c",
                "--pubkey",
                &pubkey_c,
            ],
        ),
        "enroll C on relay",
    );
    let ws_c2 = tmp.path().join("ws-c2");
    fs::create_dir_all(&ws_c2).unwrap();
    assert_ok(
        &run_arlog(&ws_c2, &ks_c, &["init", "--no-mcp-json"]),
        "init C2",
    );
    assert_ok(
        &run_arlog(
            &ws_c2,
            &ks_c,
            &[
                "sync",
                "pull",
                "--relay",
                &relay.url,
                "--workspace-id",
                &ws_id,
                "--machine",
                "machine-a",
            ],
        ),
        "pull baseline C2",
    );
    assert_ok(
        &run_arlog(&ws_c2, &ks_c, &["machine", "init", "--id", "machine-c"]),
        "machine init C2",
    );
    assert_ok(
        &run_arlog(&ws_c2, &ks_c, &["fork", "--at", "1", "--name", "c-branch"]),
        "fork on C2",
    );
    assert_ok(
        &run_arlog(&ws_c2, &ks_c, &["sync", "push", "--relay", &relay.url]),
        "push untrusted C2",
    );

    // Also create Machine D trusted locally on B and enrolled on relay, but pushing a bundle
    // encrypted with a WRONG workspace E2EE key (relay accepts zero-knowledge; B fails AEAD decrypt).
    let ws_d = tmp.path().join("ws-d");
    let ks_d = tmp.path().join("ks-d");
    fs::create_dir_all(&ws_d).unwrap();
    assert_ok(
        &run_arlog(&ws_d, &ks_d, &["init", "--no-mcp-json"]),
        "init D",
    );
    assert_ok(
        &run_arlog(&ws_d, &ks_d, &["machine", "init", "--id", "machine-d"]),
        "machine init D",
    );
    let list_d: Value = serde_json::from_str(&assert_ok(
        &run_arlog(&ws_d, &ks_d, &["machine", "list", "--json"]),
        "list D",
    ))
    .unwrap();
    let pubkey_d = list_d["machines"]["machine-d"]["public_key"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_ok(
        &run_arlog(
            &ws_a,
            &ks_a,
            &[
                "machine",
                "enroll",
                "--relay",
                &relay.url,
                "--id",
                "machine-d",
                "--pubkey",
                &pubkey_d,
            ],
        ),
        "enroll D on relay",
    );
    assert_ok(
        &run_arlog(
            &ws_b,
            &ks_b,
            &[
                "machine",
                "trust",
                "--id",
                "machine-d",
                "--pubkey",
                &pubkey_d,
            ],
        ),
        "trust D on B",
    );

    // Push a corrupted-key (valid outer Ed25519 sig, wrong AEAD key) snapshot as Machine D.
    {
        let ks_d_store = FileKeystore::open_for_workspace(ks_d.clone(), &ws_d).unwrap();
        let signer_d = Arc::new(ks_d_store.load_device_signer().unwrap());
        let state_d = RelayClientStateStore::open(ks_d_store.root(), &ws_d).unwrap();
        let transport_d = RelaySyncTransport::new(
            parse_relay_url(&relay.url).unwrap(),
            5,
            Arc::clone(&signer_d),
            state_d,
            SystemClock::new(),
        )
        .unwrap();
        let store_a = FileStore::new(&ws_a, Blake3Hasher, SystemClock::new());
        let payload = store_a.export_sync_payload().unwrap();
        let wrong_key = Zeroizing::new([0x5Au8; WORKSPACE_KEY_BYTES]);
        let clock = SystemClock::new();
        let (_hdr, bad_wire) = seal_sync_bundle(
            &payload,
            &wrong_key,
            &signer_d,
            clock.new_ulid(),
            clock.utc_rfc3339(),
        )
        .unwrap();
        transport_d
            .push_bundle(&ws_id, "machine-d", &bad_wire)
            .unwrap();
    }

    // Start watcher on Machine B.
    let watcher_b =
        SyncWatcher::open(&ws_b, ks_b.clone(), fast_watch_config(&relay.url), None).unwrap();
    let stop_b = Arc::new(AtomicBool::new(false));
    let stop_b_bg = Arc::clone(&stop_b);
    let handle_b = thread::spawn(move || {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let res = watcher_b.run(stop_b_bg, true, &mut out, &mut err);
        (res, out, err)
    });

    // Wait > 2 fallback poll intervals so B sees C (untrusted) & D (decrypt_failed) multiple times.
    thread::sleep(Duration::from_millis(950));

    // Meanwhile, healthy Machine A pushes a new goal -> B MUST still sync A despite C & D quarantined!
    assert_ok(
        &run_arlog(
            &ws_a,
            &ks_a,
            &["goal", "Healthy A update despite bad peers"],
        ),
        "goal A healthy",
    );
    assert_ok(
        &run_arlog(&ws_a, &ks_a, &["sync", "push", "--relay", &relay.url]),
        "push A healthy",
    );
    assert!(
        wait_until(Duration::from_secs(4), || {
            status_goal(&ws_b, &ks_b).as_deref() == Some("Healthy A update despite bad peers")
        }),
        "B must keep syncing healthy peer A while C and D are quarantined"
    );

    // Now human trusts C on B -> B detects machines.json change, clears C's PeerUntrusted quarantine,
    // pulls C, and imports `c-branch`!
    assert_ok(
        &run_arlog(
            &ws_b,
            &ks_b,
            &[
                "machine",
                "trust",
                "--id",
                "machine-c",
                "--pubkey",
                &pubkey_c,
            ],
        ),
        "trust C on B",
    );
    let c_healed = wait_until(Duration::from_secs(4), || {
        let out = run_arlog(&ws_b, &ks_b, &["--branch", "c-branch", "status", "--json"]);
        out.status.success()
    });
    assert!(
        c_healed,
        "B did not auto-clear and import C after `machine trust`"
    );

    stop_b.store(true, Ordering::Release);
    let (res_b, out_b, err_b) = handle_b.join().unwrap();
    let stats_b = res_b.unwrap();

    // C and D each quarantined exactly ONCE (dedup across fallback polls!).
    assert_eq!(
        stats_b.peers_quarantined,
        2,
        "expected exactly 2 deduplicated quarantine alerts (C untrusted + D decrypt_failed), got {stats_b:?}\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out_b),
        String::from_utf8_lossy(&err_b)
    );
    let stderr_text = String::from_utf8_lossy(&err_b);
    assert!(
        stderr_text.contains("SECURITY ALERT [QUARANTINED peer=machine-c reason=peer_untrusted")
    );
    assert!(
        stderr_text.contains("SECURITY ALERT [QUARANTINED peer=machine-d reason=decrypt_failed")
    );

    let b_lines: Vec<Value> = String::from_utf8_lossy(&out_b)
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert!(
        b_lines
            .iter()
            .any(|v| v["event"] == "peer_cleared" && v["machine_id"] == "machine-c")
    );
    assert_ok(&run_arlog(&ws_b, &ks_b, &["verify"]), "verify B intact");
}

#[test]
fn o6_remote_revocation_eviction_and_cli_exit_integrity() {
    let tmp = TempDir::new().unwrap();
    let (ws_a, ws_b, ks_a, ks_b, _relay_dir, _ws_id, relay) =
        setup_two_machines_with_relay(&tmp, None);

    let watcher_b =
        SyncWatcher::open(&ws_b, ks_b.clone(), fast_watch_config(&relay.url), None).unwrap();
    let stop_b = Arc::new(AtomicBool::new(false));
    let stop_b_bg = Arc::clone(&stop_b);
    let handle_b = thread::spawn(move || {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let res = watcher_b.run(stop_b_bg, true, &mut out, &mut err);
        (res, out, err)
    });

    thread::sleep(Duration::from_millis(250));

    // Root revokes Machine B remotely on relay -> B's live watcher MUST exit with RelayForbidden within < 1s.
    let t_revoke = Instant::now();
    assert_ok(
        &run_arlog(
            &ws_a,
            &ks_a,
            &[
                "machine",
                "revoke",
                "--id",
                "machine-b",
                "--reason",
                "laptop stolen",
                "--relay",
                &relay.url,
            ],
        ),
        "revoke B on relay",
    );

    let (res_b, out_b, err_b) = handle_b.join().unwrap();
    let elapsed = t_revoke.elapsed();
    assert!(
        elapsed < Duration::from_secs(1),
        "expected fast revocation eviction (< 1s), took {elapsed:?}"
    );
    assert!(
        matches!(res_b, Err(ArlogError::RelayForbidden { .. })),
        "expected RelayForbidden on revoked watcher, got {res_b:?}"
    );
    assert!(
        String::from_utf8_lossy(&err_b).contains("SECURITY ALERT [LOCAL MACHINE REVOKED"),
        "stderr={}",
        String::from_utf8_lossy(&err_b)
    );
    let b_lines: Vec<Value> = String::from_utf8_lossy(&out_b)
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert!(b_lines.iter().any(|v| v["event"] == "fatal_revoked"));

    // Launching `arlog sync watch` via CLI as already-revoked Machine B exits with EXIT_INTEGRITY (3).
    let cli_out = run_arlog(
        &ws_b,
        &ks_b,
        &["sync", "watch", "--relay", &relay.url, "--timeout", "5"],
    );
    assert_eq!(
        cli_out.status.code(),
        Some(3),
        "expected EXIT_INTEGRITY (3), got {:?}\nstderr={}",
        cli_out.status.code(),
        String::from_utf8_lossy(&cli_out.stderr)
    );
}

#[test]
fn o7_v2_1_version_caps_cli_validation_and_zero_new_crates() {
    let tmp = TempDir::new().unwrap();
    let ks = tmp.path().join("ks");

    // 1. Version matches Cargo.toml package version
    let ver = assert_ok(&run_arlog(tmp.path(), &ks, &["--version"]), "version");
    assert!(
        ver.contains(env!("CARGO_PKG_VERSION")),
        "expected {}, got: {ver}",
        env!("CARGO_PKG_VERSION")
    );

    // 2. Embedded skill & CLI reference strictly within byte caps and mention v2.1 relay/watch
    let skill_text = assert_ok(
        &run_arlog(tmp.path(), &ks, &["skill", "print"]),
        "skill print",
    );
    assert!(
        skill_text.len() <= MAX_EMBEDDED_CORE_SKILL_BYTES,
        "SKILL.md {} B > {} B",
        skill_text.len(),
        MAX_EMBEDDED_CORE_SKILL_BYTES
    );
    assert!(skill_text.contains("v2."));
    assert!(skill_text.contains("serve"));

    let cli_ref = assert_ok(
        &run_arlog(tmp.path(), &ks, &["skill", "print", "--cli-ref"]),
        "skill cli-ref",
    );
    assert!(
        cli_ref.len() <= MAX_EMBEDDED_CLI_REF_BYTES,
        "references/cli.md {} B > {} B",
        cli_ref.len(),
        MAX_EMBEDDED_CLI_REF_BYTES
    );
    assert!(cli_ref.contains("arlog sync watch"));
    assert!(cli_ref.contains("arlog serve run"));

    // 3. CLI help & validation on `arlog sync watch`
    let help = assert_ok(
        &run_arlog(tmp.path(), &ks, &["sync", "watch", "--help"]),
        "sync watch help",
    );
    assert!(help.contains("--relay"));
    assert!(help.contains("--fallback-secs"));
    assert!(help.contains("--json"));

    let ws = tmp.path().join("ws");
    fs::create_dir_all(&ws).unwrap();
    assert_ok(&run_arlog(&ws, &ks, &["init", "--no-mcp-json"]), "init");

    let bad_https = run_arlog(
        &ws,
        &ks,
        &["sync", "watch", "--relay", "https://relay.example.com"],
    );
    assert_eq!(bad_https.status.code(), Some(2));

    let bad_fallback = run_arlog(
        &ws,
        &ks,
        &[
            "sync",
            "watch",
            "--relay",
            "http://127.0.0.1:8787",
            "--fallback-secs",
            "1",
        ],
    );
    assert_eq!(bad_fallback.status.code(), Some(2));

    let bad_branch = run_arlog(
        &ws,
        &ks,
        &[
            "--branch",
            "main",
            "sync",
            "watch",
            "--relay",
            "http://127.0.0.1:8787",
        ],
    );
    assert_eq!(bad_branch.status.code(), Some(2));

    // 4. Zero unapproved crates in Cargo.toml (ADR-0009)
    let cargo_toml = fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml"))
        .expect("read Cargo.toml");
    for forbidden in [
        "tokio",
        "reqwest",
        "hyper",
        "axum",
        "notify",
        "ctrlc",
        "signal-hook",
    ] {
        assert!(
            !cargo_toml.contains(forbidden),
            "Cargo.toml must not add `{forbidden}` per ADR-0009"
        );
    }
}

#[cfg(unix)]
#[test]
fn r1_live_symlink_corruption_fails_closed_promptly() {
    let tmp = TempDir::new().unwrap();
    let (ws_a, _ws_b, ks_a, _ks_b, _relay_dir, _ws_id, relay) =
        setup_two_machines_with_relay(&tmp, None);

    let watcher_a =
        SyncWatcher::open(&ws_a, ks_a.clone(), fast_watch_config(&relay.url), None).unwrap();
    let stop_a = Arc::new(AtomicBool::new(false));
    let stop_a_bg = Arc::clone(&stop_a);
    let handle_a = thread::spawn(move || {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let res = watcher_a.run(stop_a_bg, true, &mut out, &mut err);
        (res, out, err)
    });

    thread::sleep(Duration::from_millis(200));

    // Plant a symlink inside .arlog/sessions/ while watcher is live -> MUST fail closed with CorruptLedger.
    let evil = ws_a.join(".arlog").join("sessions").join("2026-12-10-888");
    std::os::unix::fs::symlink(tmp.path(), &evil).unwrap();

    let (res_a, _out_a, _err_a) = handle_a.join().unwrap();
    assert!(
        matches!(res_a, Err(ArlogError::CorruptLedger { .. })),
        "expected fatal CorruptLedger on live symlink, got {res_a:?}"
    );
}

#[test]
fn r2_malformed_decrypted_peer_payload_quarantines_and_heals_on_new_digest() {
    let tmp = TempDir::new().unwrap();
    let (ws_a, ws_b, ks_a, ks_b, _relay_dir, ws_id, relay) =
        setup_two_machines_with_relay(&tmp, None);

    // Push a syntactically valid, validly signed & encrypted bundle from Machine A whose
    // decrypted payload contains an invalid branch referencing a missing parent_branch (BranchNotFound).
    let ks_a_store = FileKeystore::open_for_workspace(ks_a.clone(), &ws_a).unwrap();
    let signer_a = Arc::new(ks_a_store.load_device_signer().unwrap());
    let master_key = ks_a_store.load_workspace_key(&ws_id, None).unwrap();
    let state_a = RelayClientStateStore::open(ks_a_store.root(), &ws_a).unwrap();
    let transport_a = RelaySyncTransport::new(
        parse_relay_url(&relay.url).unwrap(),
        5,
        Arc::clone(&signer_a),
        state_a,
        SystemClock::new(),
    )
    .unwrap();
    let store_a = FileStore::new(&ws_a, Blake3Hasher, SystemClock::new());
    let mut bad_payload = store_a.export_sync_payload().unwrap();
    let first_sid = bad_payload.head.session_id.clone();
    let main_branch = bad_payload
        .sessions
        .get(&first_sid)
        .unwrap()
        .branches
        .get("main")
        .unwrap()
        .clone();
    let mut orphan_branch = main_branch;
    orphan_branch.meta.branch = "orphan-child".to_owned();
    orphan_branch.meta.parent_branch = Some("missing-parent".to_owned());
    orphan_branch.meta.fork_seq = Some(1);
    bad_payload
        .sessions
        .get_mut(&first_sid)
        .unwrap()
        .branches
        .insert("orphan-child".to_owned(), orphan_branch);

    let clock = SystemClock::new();
    let (_hdr, bad_wire) = seal_sync_bundle(
        &bad_payload,
        &master_key,
        &signer_a,
        clock.new_ulid(),
        clock.utc_rfc3339(),
    )
    .unwrap();
    transport_a
        .push_bundle(&ws_id, "machine-a", &bad_wire)
        .unwrap();

    // Start watcher on B -> B must quarantine A once (ChainInvalid), not re-fetch on repeated polls.
    let watcher_b =
        SyncWatcher::open(&ws_b, ks_b.clone(), fast_watch_config(&relay.url), None).unwrap();
    let stop_b = Arc::new(AtomicBool::new(false));
    let stop_b_bg = Arc::clone(&stop_b);
    let handle_b = thread::spawn(move || {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let res = watcher_b.run(stop_b_bg, true, &mut out, &mut err);
        (res, out, err)
    });

    thread::sleep(Duration::from_millis(900));

    // Now Machine A pushes a VALID new snapshot (new digest) -> B must auto-clear quarantine and converge!
    assert_ok(
        &run_arlog(&ws_a, &ks_a, &["goal", "Repaired valid snapshot from A"]),
        "goal A repaired",
    );
    assert_ok(
        &run_arlog(&ws_a, &ks_a, &["sync", "push", "--relay", &relay.url]),
        "push A repaired",
    );

    let healed = wait_until(Duration::from_secs(4), || {
        status_goal(&ws_b, &ks_b).as_deref() == Some("Repaired valid snapshot from A")
    });
    assert!(
        healed,
        "B did not heal quarantine on new valid digest from A"
    );

    stop_b.store(true, Ordering::Release);
    let (res_b, out_b, err_b) = handle_b.join().unwrap();
    let stats_b = res_b.unwrap();
    assert_eq!(
        stats_b.peers_quarantined, 1,
        "bad payload should quarantine exactly once, got {stats_b:?}"
    );
    assert!(
        String::from_utf8_lossy(&err_b)
            .contains("SECURITY ALERT [QUARANTINED peer=machine-a reason=chain_invalid")
    );
    let b_lines: Vec<Value> = String::from_utf8_lossy(&out_b)
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert!(
        b_lines
            .iter()
            .any(|v| v["event"] == "peer_cleared" && v["machine_id"] == "machine-a")
    );
    assert_ok(&run_arlog(&ws_b, &ks_b, &["verify"]), "verify B after heal");
}

#[test]
fn r3_pre_watch_local_edits_and_offline_startup_converge() {
    let tmp = TempDir::new().unwrap();
    let (ws_a, ws_b, ks_a, ks_b, relay_dir, _ws_id, mut relay) =
        setup_two_machines_with_relay(&tmp, None);
    let relay_addr = relay.addr;
    let relay_url = relay.url.clone();

    // Part 1: Relay is ALREADY offline before watcher starts, AND Machine A has a pre-watch local edit!
    relay.shutdown();
    assert_ok(
        &run_arlog(&ws_a, &ks_a, &["goal", "Pre-watch offline edit"]),
        "pre-watch goal A",
    );

    let watcher_a =
        SyncWatcher::open(&ws_a, ks_a.clone(), fast_watch_config(&relay_url), None).unwrap();
    let stop_a = Arc::new(AtomicBool::new(false));
    let stop_a_bg = Arc::clone(&stop_a);
    let handle_a = thread::spawn(move || {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let res = watcher_a.run(stop_a_bg, true, &mut out, &mut err);
        (res, out, err)
    });

    // Wait briefly while relay is still down (watcher must stay alive).
    thread::sleep(Duration::from_millis(300));

    // Bring relay online -> watcher A must connect AND push its pre-watch edit automatically!
    let _relay_back = RunningRelay::start(&relay_dir, relay_addr);

    let synced = wait_until(Duration::from_secs(5), || {
        let out = run_arlog(&ws_b, &ks_b, &["sync", "pull", "--relay", &relay_url]);
        out.status.success()
            && status_goal(&ws_b, &ks_b).as_deref() == Some("Pre-watch offline edit")
    });
    assert!(
        synced,
        "pre-watch local edit did not push automatically once relay came online"
    );

    stop_a.store(true, Ordering::Release);
    let (res_a, _out_a, _err_a) = handle_a.join().unwrap();
    let stats_a = res_a.unwrap();
    assert!(stats_a.pushes >= 1);
}

struct BrokenPipeWriter;

impl Write for BrokenPipeWriter {
    fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
        Err(io::Error::new(io::ErrorKind::BrokenPipe, "pipe closed"))
    }
    fn flush(&mut self) -> io::Result<()> {
        Err(io::Error::new(io::ErrorKind::BrokenPipe, "pipe closed"))
    }
}

#[test]
fn r4_autofork_arms_push_and_broken_pipe_exits_cleanly() {
    let tmp = TempDir::new().unwrap();
    let (ws_a, ws_b, ks_a, ks_b, _relay_dir, _ws_id, relay) =
        setup_two_machines_with_relay(&tmp, None);

    // Create concurrent divergent commits on `main` on A and B while watchers are stopped.
    assert_ok(&run_arlog(&ws_a, &ks_a, &["goal", "Divergent A"]), "goal A");
    assert_ok(
        &run_arlog(&ws_a, &ks_a, &["sync", "push", "--relay", &relay.url]),
        "push divergent A",
    );
    assert_ok(&run_arlog(&ws_b, &ks_b, &["goal", "Divergent B"]), "goal B");

    // Start watcher on B -> B pulls A, auto-forks B's local divergent tail, and pushes the result!
    let watcher_b =
        SyncWatcher::open(&ws_b, ks_b.clone(), fast_watch_config(&relay.url), None).unwrap();
    let stop_b = Arc::new(AtomicBool::new(false));
    let stop_b_bg = Arc::clone(&stop_b);
    let handle_b = thread::spawn(move || {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let res = watcher_b.run(stop_b_bg, true, &mut out, &mut err);
        (res, out, err)
    });

    // Wait for B to pull A (auto-forking B) and push B's updated snapshot to relay.
    let a_got_fork = wait_until(Duration::from_secs(5), || {
        let out = run_arlog(
            &ws_a,
            &ks_a,
            &["sync", "pull", "--relay", &relay.url, "--json"],
        );
        if !out.status.success() {
            return false;
        }
        String::from_utf8_lossy(&out.stdout).contains("main--div-machine-b-")
    });
    assert!(a_got_fork, "B did not push auto-forked branch to relay");

    stop_b.store(true, Ordering::Release);
    let (res_b, out_b, _err_b) = handle_b.join().unwrap();
    let stats_b = res_b.unwrap();
    assert!(stats_b.pulls_applied >= 1);
    assert!(stats_b.pushes >= 1);
    let b_lines: Vec<Value> = String::from_utf8_lossy(&out_b)
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert!(
        b_lines
            .iter()
            .any(|v| v["event"] == "pulled" && v["auto_forked"] == true)
    );

    // BrokenPipe on stdout exits cleanly in < 500ms without error.
    let watcher_bp =
        SyncWatcher::open(&ws_a, ks_a.clone(), fast_watch_config(&relay.url), None).unwrap();
    let stop_bp = Arc::new(AtomicBool::new(false));
    let t0 = Instant::now();
    let mut err_buf = Vec::new();
    let bp_res = watcher_bp.run(stop_bp, false, &mut BrokenPipeWriter, &mut err_buf);
    assert!(bp_res.is_ok(), "BrokenPipe should exit Ok, got {bp_res:?}");
    assert!(t0.elapsed() < Duration::from_millis(500));
}

#[test]
fn r5_local_revoked_peer_quarantines_and_409_conflict_does_not_spin() {
    let tmp = TempDir::new().unwrap();
    let (ws_a, ws_b, ks_a, ks_b, _relay_dir, ws_id, relay) =
        setup_two_machines_with_relay(&tmp, None);

    // 1. Create peer C (not an author of B's local events), enroll C on relay, trust then locally
    //    revoke C on B -> C pushes -> B quarantines C as PeerRevoked with 0 bytes fetched.
    let ws_c = tmp.path().join("ws-c-rev");
    let ks_c = tmp.path().join("ks-c-rev");
    fs::create_dir_all(&ws_c).unwrap();
    let rec_token = assert_ok(
        &run_arlog(&ws_a, &ks_a, &["key", "export-recovery"]),
        "export rec for C",
    )
    .trim()
    .to_owned();
    assert_ok(
        &run_arlog(&ws_c, &ks_c, &["init", "--no-mcp-json"]),
        "init C",
    );
    assert_ok(
        &run_arlog(
            &ws_c,
            &ks_c,
            &["key", "import-recovery", "--token", &rec_token],
        ),
        "import rec C",
    );
    let ks_c_store = FileKeystore::open_for_workspace(ks_c.clone(), &ws_c).unwrap();
    let (signer_c, _) = ks_c_store.load_or_create_device(Some("machine-c")).unwrap();
    let pubkey_c = signer_c.public_key_b64();
    assert_ok(
        &run_arlog(
            &ws_a,
            &ks_a,
            &[
                "machine",
                "enroll",
                "--relay",
                &relay.url,
                "--id",
                "machine-c",
                "--pubkey",
                &pubkey_c,
            ],
        ),
        "enroll C on relay",
    );
    assert_ok(
        &run_arlog(
            &ws_c,
            &ks_c,
            &[
                "sync",
                "pull",
                "--relay",
                &relay.url,
                "--workspace-id",
                &ws_id,
                "--machine",
                "machine-a",
            ],
        ),
        "pull baseline C",
    );
    assert_ok(
        &run_arlog(&ws_c, &ks_c, &["machine", "init", "--id", "machine-c"]),
        "machine init C",
    );
    assert_ok(
        &run_arlog(&ws_c, &ks_c, &["goal", "From locally revoked C"]),
        "goal C",
    );
    assert_ok(
        &run_arlog(&ws_c, &ks_c, &["sync", "push", "--relay", &relay.url]),
        "push C",
    );

    assert_ok(
        &run_arlog(
            &ws_b,
            &ks_b,
            &[
                "machine",
                "trust",
                "--id",
                "machine-c",
                "--pubkey",
                &pubkey_c,
            ],
        ),
        "trust C on B",
    );
    assert_ok(
        &run_arlog(
            &ws_b,
            &ks_b,
            &[
                "machine",
                "revoke",
                "--id",
                "machine-c",
                "--reason",
                "local revoke",
            ],
        ),
        "local revoke C on B",
    );

    let watcher_b =
        SyncWatcher::open(&ws_b, ks_b.clone(), fast_watch_config(&relay.url), None).unwrap();
    let stop_b = Arc::new(AtomicBool::new(false));
    let stop_b_bg = Arc::clone(&stop_b);
    let handle_b = thread::spawn(move || {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let res = watcher_b.run(stop_b_bg, true, &mut out, &mut err);
        (res, out, err)
    });

    thread::sleep(Duration::from_millis(600));
    stop_b.store(true, Ordering::Release);
    let (res_b, _out_b, err_b) = handle_b.join().unwrap();
    let stats_b = res_b.unwrap();
    assert_eq!(stats_b.peers_quarantined, 1);
    assert!(
        String::from_utf8_lossy(&err_b)
            .contains("SECURITY ALERT [QUARANTINED peer=machine-c reason=peer_revoked")
    );
    assert_ne!(
        status_goal(&ws_b, &ks_b).as_deref(),
        Some("From locally revoked C"),
        "revoked peer snapshot must never mutate local .arlog/"
    );

    // 2. Force 409 RelayConflict on A by rewinding local relay_state.json pushed_seq behind relay's stored seq.
    let state_path = ks_a.join("relay_state.json");
    let mut state_val: Value = serde_json::from_slice(&fs::read(&state_path).unwrap()).unwrap();
    let entry_key = format!("{}|{ws_id}", relay.url);
    state_val["entries"][&entry_key]["pushed_seq"]["machine-a"] = Value::from(1u64);
    fs::write(&state_path, serde_json::to_vec_pretty(&state_val).unwrap()).unwrap();

    // Also test stalled/blackholed socket shutdown < 500ms via a silent TCP listener.
    let silent_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let silent_url = format!("http://{}", silent_listener.local_addr().unwrap());
    let watcher_stall =
        SyncWatcher::open(&ws_a, ks_a.clone(), fast_watch_config(&silent_url), None).unwrap();
    let stop_stall = Arc::new(AtomicBool::new(false));
    let stop_stall_bg = Arc::clone(&stop_stall);
    let handle_stall = thread::spawn(move || {
        let mut out = Vec::new();
        let mut err = Vec::new();
        watcher_stall.run(stop_stall_bg, true, &mut out, &mut err)
    });
    thread::sleep(Duration::from_millis(150));
    let t_stop = Instant::now();
    stop_stall.store(true, Ordering::Release);
    let stall_res = handle_stall.join().unwrap();
    assert!(stall_res.is_ok(), "stalled stop failed: {stall_res:?}");
    assert!(
        t_stop.elapsed() < Duration::from_millis(500),
        "stalled relay cooperative stop took {:?}",
        t_stop.elapsed()
    );

    // Now test 409 conflict on live relay: watcher A edits locally, hits 409 once, logs push_conflict, and does NOT spin.
    let watcher_a =
        SyncWatcher::open(&ws_a, ks_a.clone(), fast_watch_config(&relay.url), None).unwrap();
    let stop_a = Arc::new(AtomicBool::new(false));
    let stop_a_bg = Arc::clone(&stop_a);
    let handle_a = thread::spawn(move || {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let res = watcher_a.run(stop_a_bg, true, &mut out, &mut err);
        (res, out, err)
    });
    thread::sleep(Duration::from_millis(200));
    assert_ok(
        &run_arlog(&ws_a, &ks_a, &["goal", "Trigger 409"]),
        "goal 409",
    );
    thread::sleep(Duration::from_millis(800));
    stop_a.store(true, Ordering::Release);
    let (res_a, out_a, _err_a) = handle_a.join().unwrap();
    let stats_a = res_a.unwrap();
    assert_eq!(stats_a.pushes, 0);
    let conflicts = String::from_utf8_lossy(&out_a)
        .lines()
        .filter(|l| l.contains("\"push_conflict\""))
        .count();
    assert_eq!(
        conflicts,
        1,
        "409 conflict must log once and NOT tight-loop retry, got {conflicts}\nstdout={}",
        String::from_utf8_lossy(&out_a)
    );
}
