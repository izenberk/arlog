#![forbid(unsafe_code)]

use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::Path;
use std::process::{Command, Output};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::Value;
use tempfile::TempDir;

use arlog::adapters::inbound::relay::{RelayEventHub, RelayServer, RelayServerConfig};
use arlog::adapters::outbound::crypto::{
    Ed25519RelayAuthVerifier, FileKeystore, KEYSTORE_ENV_VAR, sign_relay_request_machine,
};
use arlog::adapters::outbound::filestore::FileRelayStore;
use arlog::adapters::outbound::{
    RelayClientStateStore, RelayHttpClient, RelaySseEvent, RelaySyncTransport, SystemClock,
    parse_relay_url, redact_relay_url,
};
use arlog::core::domain::{
    DEFAULT_RELAY_QUOTA_BYTES, MAX_RELAY_CLIENT_STATE_BYTES, MAX_RELAY_SSE_EVENT_BYTES,
    MAX_RELAY_SSE_RING_EVENTS, RelayNotification, RelaySnapshotSlot, contains_bidi_char,
};
use arlog::core::ports::SyncTransport;
use arlog::core::services::RelayService;
use arlog::error::ArlogError;

fn arlog_bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_arlog"))
}

fn run_arlog(cwd: &Path, ks: &Path, args: &[&str]) -> Output {
    arlog_bin()
        .current_dir(cwd)
        .env(KEYSTORE_ENV_VAR, ks)
        .env_remove("ARLOG_PASSPHRASE")
        .args(args)
        .output()
        .expect("spawn arlog binary")
}

fn assert_ok(out: &Output, label: &str) -> String {
    assert!(
        out.status.success(),
        "{label} failed (status {:?})\nstdout:\n{}\nstderr:\n{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

struct RunningRelay {
    url: String,
    hub: Arc<RelayEventHub>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl RunningRelay {
    fn start(relay_dir: &Path, sse_heartbeat: Duration) -> Self {
        let store =
            FileRelayStore::open(relay_dir, DEFAULT_RELAY_QUOTA_BYTES).expect("open relay store");
        let svc = RelayService::new(store, Ed25519RelayAuthVerifier, SystemClock::new());
        let addr: SocketAddr = "127.0.0.1:0".parse().expect("loopback addr");
        let mut cfg = RelayServerConfig::new(addr, Duration::from_secs(5));
        cfg.sse_heartbeat = sse_heartbeat;
        let server = RelayServer::bind(svc, cfg).expect("bind relay server");
        let local_addr = server.local_addr();
        let hub = server.hub();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_clone = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            server.run(stop_clone).expect("relay server run cleanly");
        });
        Self {
            url: format!("http://{local_addr}"),
            hub,
            stop,
            handle: Some(handle),
        }
    }

    fn shutdown(mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            h.join().expect("relay server thread join");
        }
    }
}

impl Drop for RunningRelay {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn spawn_mock_http_server(raw_response: Vec<u8>) -> (String, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock tcp");
    let addr = listener.local_addr().expect("mock local addr");
    let handle = thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let mut req_buf = [0u8; 4_096];
            let _ = stream.read(&mut req_buf);
            let _ = stream.write_all(&raw_response);
            let _ = stream.flush();
        }
    });
    (format!("http://{addr}"), handle)
}

#[test]
fn o1_url_validation_and_redaction() {
    let ep1 = parse_relay_url("http://127.0.0.1:8787").expect("valid ipv4");
    assert_eq!(ep1.normalized_url, "http://127.0.0.1:8787");
    assert_eq!(ep1.host_header, "127.0.0.1:8787");
    assert_eq!(ep1.port, 8787);

    let ep2 = parse_relay_url("http://[::1]:8787/").expect("valid ipv6 with trailing slash");
    assert_eq!(ep2.normalized_url, "http://[::1]:8787");
    assert_eq!(ep2.host_header, "[::1]:8787");
    assert!(ep2.is_ipv6);

    let ep3 = parse_relay_url("HTTP://Relay.Local").expect("valid default port 80");
    assert_eq!(ep3.normalized_url, "http://relay.local:80");
    assert_eq!(ep3.host_header, "relay.local");
    assert_eq!(ep3.port, 80);

    // Reject https:// with private-tunnel guidance
    let https_err = parse_relay_url("https://relay.local:8443").expect_err("reject https");
    assert!(matches!(
        https_err,
        ArlogError::InvalidInput { field: "relay", .. }
    ));
    assert!(
        https_err.to_string().contains("SSH tunnel") || https_err.to_string().contains("Tailscale"),
        "expected private-tunnel guidance: {https_err}"
    );

    let bad_urls = [
        "",
        "http://",
        "ftp://127.0.0.1:8787",
        "http://user:secret@127.0.0.1:8787",
        "http://127.0.0.1:8787/v1",
        "http://127.0.0.1:8787?token=abc",
        "http://127.0.0.1:8787#frag",
        "http://127.0.0.1:0",
        "http://127.0.0.1:99999",
        "http://127.0.0.1:8787\n",
        "http://127.0.0.1:8787\u{202E}",
        "http://[::1",
    ];
    for bad in bad_urls {
        assert!(
            matches!(
                parse_relay_url(bad),
                Err(ArlogError::InvalidInput { field: "relay", .. })
            ),
            "expected InvalidInput for `{bad}`"
        );
    }

    let long_url = format!("http://{}.local:8787", "a".repeat(250));
    assert!(matches!(
        parse_relay_url(&long_url),
        Err(ArlogError::InvalidInput { field: "relay", .. })
    ));

    let redacted = redact_relay_url("http://alice:supersecret@127.0.0.1:8787?tok=abc#frag");
    assert!(!redacted.contains("supersecret"), "redacted: {redacted}");
    assert!(!redacted.contains("tok=abc"), "redacted: {redacted}");
}

#[test]
fn o2_end_to_end_relay_sync_and_cli() {
    let tmp = TempDir::new().expect("tempdir");
    let ws_a = tmp.path().join("ws_a");
    let ws_b = tmp.path().join("ws_b");
    let ks_a = tmp.path().join("ks_a");
    let ks_b = tmp.path().join("ks_b");
    let relay_dir = tmp.path().join("relay_data");
    fs::create_dir_all(&ws_a).unwrap();
    fs::create_dir_all(&ws_b).unwrap();

    // 1. Machine A initializes workspace, device identity, root authority, and records events
    assert_ok(
        &run_arlog(&ws_a, &ks_a, &["init", "--no-mcp-json"]),
        "init A",
    );
    assert_ok(
        &run_arlog(
            &ws_a,
            &ks_a,
            &["machine", "init", "--id", "machine-a", "--name", "desktop"],
        ),
        "machine init A",
    );
    let root_json_str = assert_ok(
        &run_arlog(&ws_a, &ks_a, &["key", "init-root", "--json"]),
        "init-root A",
    );
    let root_json: Value = serde_json::from_str(&root_json_str).expect("parse root json");
    let ws_id = root_json["workspace_id"].as_str().unwrap().to_owned();
    let root_pubkey = root_json["root_public_key"].as_str().unwrap().to_owned();

    assert_ok(
        &run_arlog(&ws_a, &ks_a, &["goal", "Ship Slice 28 via relay"]),
        "goal A",
    );
    let rec_token = assert_ok(
        &run_arlog(&ws_a, &ks_a, &["key", "export-recovery"]),
        "export recovery A",
    )
    .trim()
    .to_owned();

    // 2. Machine B creates device identity in ks_b (in a fresh workspace) and imports recovery key
    assert_ok(
        &run_arlog(&ws_b, &ks_b, &["init", "--no-mcp-json"]),
        "init B",
    );
    assert_ok(
        &run_arlog(
            &ws_b,
            &ks_b,
            &["key", "import-recovery", "--token", &rec_token],
        ),
        "import recovery B",
    );
    let ks_b_obj = FileKeystore::open_for_workspace(ks_b.clone(), &ws_b).expect("open ks_b");
    let (signer_b, _) = ks_b_obj
        .load_or_create_device(Some("machine-b"))
        .expect("create device B");
    let pubkey_b = signer_b.public_key_b64();

    // Machine A trusts B locally so B can sync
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
                "--name",
                "laptop",
            ],
        ),
        "trust B on A",
    );

    // 3. Bootstrap workspace on relay host, then start live loopback relay server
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
    let relay = RunningRelay::start(&relay_dir, Duration::from_secs(15));
    let relay_url = relay.url.clone();

    // 4. Root operator enrolls Machine A (using local .arlog/machines.json fallback) and Machine B
    let enroll_a_out = assert_ok(
        &run_arlog(
            &ws_a,
            &ks_a,
            &[
                "machine",
                "enroll",
                "--relay",
                &relay_url,
                "--id",
                "machine-a",
                "--json",
            ],
        ),
        "enroll A on relay",
    );
    let enroll_a: Value = serde_json::from_str(&enroll_a_out).unwrap();
    assert_eq!(enroll_a["admin_seq"], 1);
    assert_eq!(enroll_a["enrolled_machines"], 1);

    let enroll_b_out = assert_ok(
        &run_arlog(
            &ws_a,
            &ks_a,
            &[
                "machine",
                "enroll",
                "--relay",
                &relay_url,
                "--id",
                "machine-b",
                "--pubkey",
                &pubkey_b,
                "--name",
                "laptop",
                "--json",
            ],
        ),
        "enroll B on relay",
    );
    let enroll_b: Value = serde_json::from_str(&enroll_b_out).unwrap();
    assert_eq!(enroll_b["admin_seq"], 2);
    assert_eq!(enroll_b["enrolled_machines"], 2);

    // 5. Machine A pushes encrypted snapshot to relay
    let push_out = assert_ok(
        &run_arlog(
            &ws_a,
            &ks_a,
            &["sync", "push", "--relay", &relay_url, "--json"],
        ),
        "sync push A",
    );
    let push_json: Value = serde_json::from_str(&push_out).unwrap();
    assert_eq!(push_json["workspace_id"], ws_id);
    assert_eq!(push_json["sender_machine_id"], "machine-a");

    // Verify relay_state.json persisted snapshot_seq = 1
    let state_a = RelayClientStateStore::open(&ks_a, &ws_a).unwrap();
    assert_eq!(
        state_a
            .pushed_snapshot_seq(&relay_url, &ws_id, "machine-a")
            .unwrap(),
        1
    );
    assert_eq!(state_a.admin_seq(&relay_url, &ws_id).unwrap(), 2);

    // 6. Fresh Machine B without --workspace-id fails closed (no cross-workspace discovery on relay)
    let missing_ws = run_arlog(&ws_b, &ks_b, &["sync", "pull", "--relay", &relay_url]);
    assert!(
        !missing_ws.status.success(),
        "expected pull without workspace-id to fail"
    );
    assert!(
        String::from_utf8_lossy(&missing_ws.stderr).contains("--workspace-id"),
        "stderr: {}",
        String::from_utf8_lossy(&missing_ws.stderr)
    );

    // 7. Machine B checks sync status --relay before pull -> not_fetched
    let status_pre_str = assert_ok(
        &run_arlog(
            &ws_b,
            &ks_b,
            &[
                "sync",
                "status",
                "--relay",
                &relay_url,
                "--workspace-id",
                &ws_id,
                "--json",
            ],
        ),
        "sync status B pre-pull",
    );
    let status_pre: Value = serde_json::from_str(&status_pre_str).unwrap();
    assert_eq!(status_pre["refs"][0]["machine_id"], "machine-a");
    assert_eq!(status_pre["refs"][0]["ref_state"], "not_fetched");

    // 8. Machine B pulls from relay with --workspace-id -> imports A's ledger & machines.json
    let pull_out = assert_ok(
        &run_arlog(
            &ws_b,
            &ks_b,
            &[
                "sync",
                "pull",
                "--relay",
                &relay_url,
                "--workspace-id",
                &ws_id,
                "--json",
            ],
        ),
        "sync pull B",
    );
    let pull_json: Value = serde_json::from_str(&pull_out).unwrap();
    assert_eq!(pull_json["applied"], true);
    assert_eq!(pull_json["peers"][0]["machine_id"], "machine-a");

    // Verify B's local ledger converged and passes cryptographic chain + Ed25519 verification
    assert_ok(&run_arlog(&ws_b, &ks_b, &["verify"]), "verify B");
    let st_b = assert_ok(&run_arlog(&ws_b, &ks_b, &["status", "--json"]), "status B");
    assert!(st_b.contains("Ship Slice 28 via relay"), "status B: {st_b}");

    // 9. Machine B checks sync status --relay after pull -> synced
    let status_post_str = assert_ok(
        &run_arlog(
            &ws_b,
            &ks_b,
            &["sync", "status", "--relay", &relay_url, "--json"],
        ),
        "sync status B post-pull",
    );
    let status_post: Value = serde_json::from_str(&status_post_str).unwrap();
    assert_eq!(status_post["refs"][0]["ref_state"], "synced");

    // 10. Shutdown relay and verify `sync status --relay --offline` still succeeds with tracked state
    relay.shutdown();
    let status_offline_str = assert_ok(
        &run_arlog(
            &ws_b,
            &ks_b,
            &[
                "sync",
                "status",
                "--relay",
                &relay_url,
                "--offline",
                "--json",
            ],
        ),
        "sync status B offline",
    );
    let status_offline: Value = serde_json::from_str(&status_offline_str).unwrap();
    assert_eq!(status_offline["offline"], true);
    assert_eq!(status_offline["refs"][0]["machine_id"], "machine-a");
    assert_eq!(status_offline["refs"][0]["ref_state"], "local_only");
    assert!(status_offline["refs"][0]["local_tracking_oid"].is_string());
}

#[test]
fn o3_cold_start_snapshot_seq_seeding_and_409_fail_closed() {
    let tmp = TempDir::new().expect("tempdir");
    let ws_a = tmp.path().join("ws_a");
    let ks_a = tmp.path().join("ks_a");
    let relay_dir = tmp.path().join("relay_data");
    fs::create_dir_all(&ws_a).unwrap();

    assert_ok(
        &run_arlog(&ws_a, &ks_a, &["init", "--no-mcp-json"]),
        "init A",
    );
    assert_ok(
        &run_arlog(&ws_a, &ks_a, &["machine", "init", "--id", "machine-a"]),
        "machine init A",
    );
    let root_json: Value = serde_json::from_str(&assert_ok(
        &run_arlog(&ws_a, &ks_a, &["key", "init-root", "--json"]),
        "init-root",
    ))
    .unwrap();
    let ws_id = root_json["workspace_id"].as_str().unwrap().to_owned();
    let root_pubkey = root_json["root_public_key"].as_str().unwrap().to_owned();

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
        "bootstrap",
    );
    let relay = RunningRelay::start(&relay_dir, Duration::from_secs(15));
    let relay_url = relay.url.clone();

    assert_ok(
        &run_arlog(
            &ws_a,
            &ks_a,
            &[
                "machine",
                "enroll",
                "--relay",
                &relay_url,
                "--id",
                "machine-a",
            ],
        ),
        "enroll A",
    );
    assert_ok(
        &run_arlog(&ws_a, &ks_a, &["sync", "push", "--relay", &relay_url]),
        "push 1",
    );

    // Wipe relay_state.json to simulate cold start
    let state_a = RelayClientStateStore::open(&ks_a, &ws_a).unwrap();
    fs::remove_file(state_a.state_path()).expect("remove relay_state.json");
    assert_eq!(
        state_a
            .pushed_snapshot_seq(&relay_url, &ws_id, "machine-a")
            .unwrap(),
        0
    );

    // Second push should cold-start seed from GET /slots and commit snapshot_seq = 2
    assert_ok(
        &run_arlog(&ws_a, &ks_a, &["sync", "push", "--relay", &relay_url]),
        "push 2 cold-start seeded",
    );
    assert_eq!(
        state_a
            .pushed_snapshot_seq(&relay_url, &ws_id, "machine-a")
            .unwrap(),
        2
    );

    // Direct stale snapshot_seq = 1 push must fail closed with RelayConflict
    let ks_obj = FileKeystore::open_for_workspace(ks_a.clone(), &ws_a).unwrap();
    let signer_a = ks_obj.load_device_signer().unwrap();
    let ep = parse_relay_url(&relay_url).unwrap();
    let client = RelayHttpClient::new(ep, 5, SystemClock::new()).unwrap();
    let stale_push = client.push_snapshot_as_machine(&signer_a, &ws_id, "machine-a", 1, b"dummy");
    assert!(
        matches!(stale_push, Err(ArlogError::RelayConflict { .. })),
        "expected RelayConflict, got {stale_push:?}"
    );

    // Stale admin_seq = 1 after wiping relay_state.json must fail closed (no auto-retry!)
    let ks_c = tmp.path().join("ks_c");
    let ws_c = tmp.path().join("ws_c");
    fs::create_dir_all(&ws_c).unwrap();
    let ks_c_obj = FileKeystore::open_for_workspace(ks_c, &ws_c).unwrap();
    let (signer_c, _) = ks_c_obj.load_or_create_device(Some("machine-c")).unwrap();
    let pub_c = signer_c.public_key_b64();

    let stale_enroll = run_arlog(
        &ws_a,
        &ks_a,
        &[
            "machine",
            "enroll",
            "--relay",
            &relay_url,
            "--id",
            "machine-c",
            "--pubkey",
            &pub_c,
        ],
    );
    assert!(
        !stale_enroll.status.success(),
        "expected 409 conflict on stale admin_seq = 1"
    );
    assert_eq!(
        state_a.admin_seq(&relay_url, &ws_id).unwrap(),
        0,
        "stale 409 must not mutate local admin_seq"
    );

    // Explicit --admin-seq 2 succeeds and persists 2
    let ok_enroll = assert_ok(
        &run_arlog(
            &ws_a,
            &ks_a,
            &[
                "machine",
                "enroll",
                "--relay",
                &relay_url,
                "--id",
                "machine-c",
                "--pubkey",
                &pub_c,
                "--admin-seq",
                "2",
                "--json",
            ],
        ),
        "explicit --admin-seq 2",
    );
    let ok_json: Value = serde_json::from_str(&ok_enroll).unwrap();
    assert_eq!(ok_json["admin_seq"], 2);
    assert_eq!(state_a.admin_seq(&relay_url, &ws_id).unwrap(), 2);
}

#[test]
fn o4_remote_root_revocation_and_live_sse_client() {
    let tmp = TempDir::new().expect("tempdir");
    let ws_a = tmp.path().join("ws_a");
    let ws_b = tmp.path().join("ws_b");
    let ks_a = tmp.path().join("ks_a");
    let ks_b = tmp.path().join("ks_b");
    let ks_c = tmp.path().join("ks_c");
    let relay_dir = tmp.path().join("relay_data");
    fs::create_dir_all(&ws_a).unwrap();
    fs::create_dir_all(&ws_b).unwrap();

    assert_ok(
        &run_arlog(&ws_a, &ks_a, &["init", "--no-mcp-json"]),
        "init A",
    );
    assert_ok(
        &run_arlog(&ws_a, &ks_a, &["machine", "init", "--id", "machine-a"]),
        "machine init A",
    );
    let root_json: Value = serde_json::from_str(&assert_ok(
        &run_arlog(&ws_a, &ks_a, &["key", "init-root", "--json"]),
        "init-root",
    ))
    .unwrap();
    let ws_id = root_json["workspace_id"].as_str().unwrap().to_owned();
    let root_pubkey = root_json["root_public_key"].as_str().unwrap().to_owned();

    let ks_b_obj = FileKeystore::open_for_workspace(ks_b.clone(), &ws_b).unwrap();
    let (signer_b, _) = ks_b_obj.load_or_create_device(Some("machine-b")).unwrap();
    let pub_b = signer_b.public_key_b64();
    let ks_c_obj = FileKeystore::open_for_workspace(ks_c, &ws_b).unwrap();
    let (signer_c, _) = ks_c_obj.load_or_create_device(Some("machine-c")).unwrap();
    let pub_c = signer_c.public_key_b64();

    assert_ok(
        &run_arlog(
            &ws_a,
            &ks_a,
            &["machine", "trust", "--id", "machine-b", "--pubkey", &pub_b],
        ),
        "trust B",
    );
    assert_ok(
        &run_arlog(
            &ws_a,
            &ks_a,
            &["machine", "trust", "--id", "machine-c", "--pubkey", &pub_c],
        ),
        "trust C",
    );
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
        "bootstrap",
    );

    let relay = RunningRelay::start(&relay_dir, Duration::from_millis(150));
    let relay_url = relay.url.clone();

    assert_ok(
        &run_arlog(
            &ws_a,
            &ks_a,
            &[
                "machine",
                "enroll",
                "--relay",
                &relay_url,
                "--id",
                "machine-a",
            ],
        ),
        "enroll A",
    );
    assert_ok(
        &run_arlog(
            &ws_a,
            &ks_a,
            &[
                "machine",
                "enroll",
                "--relay",
                &relay_url,
                "--id",
                "machine-b",
            ],
        ),
        "enroll B",
    );
    assert_ok(
        &run_arlog(
            &ws_a,
            &ks_a,
            &[
                "machine",
                "enroll",
                "--relay",
                &relay_url,
                "--id",
                "machine-c",
            ],
        ),
        "enroll C",
    );

    // Machine B opens synchronous SSE stream
    let ep = parse_relay_url(&relay_url).unwrap();
    let state_b = RelayClientStateStore::open(&ks_b, &ws_b).unwrap();
    let transport_b = RelaySyncTransport::new(
        ep.clone(),
        5,
        Arc::new(signer_b),
        state_b,
        SystemClock::new(),
    )
    .unwrap();
    let stop_b = AtomicBool::new(false);
    let mut sse_b = transport_b
        .open_event_stream(&ws_id, &stop_b)
        .expect("open SSE B");

    // 1. Receive initial : connected + periodic : keepalive
    assert_eq!(
        sse_b.next_event(Duration::from_secs(2), &stop_b).unwrap(),
        RelaySseEvent::Keepalive
    );
    assert_eq!(
        sse_b.next_event(Duration::from_secs(2), &stop_b).unwrap(),
        RelaySseEvent::Keepalive
    );

    // 2. Machine A pushes snapshot -> Machine B receives Snapshot event within < 2s
    assert_ok(
        &run_arlog(&ws_a, &ks_a, &["sync", "push", "--relay", &relay_url]),
        "push A",
    );
    let mut got_snapshot = false;
    let wait_deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < wait_deadline {
        match sse_b
            .next_event(Duration::from_millis(500), &stop_b)
            .unwrap()
        {
            RelaySseEvent::Keepalive | RelaySseEvent::Timeout => continue,
            RelaySseEvent::Snapshot { id, notification } => {
                assert!(id.is_some());
                assert_eq!(notification.workspace_id, ws_id);
                assert_eq!(notification.machine_id, "machine-a");
                assert_eq!(notification.snapshot_seq, 1);
                got_snapshot = true;
                break;
            }
            other => panic!("unexpected SSE event: {other:?}"),
        }
    }
    assert!(got_snapshot, "expected live SSE snapshot notification");

    // 3. Atomically overflow hub ring (> 64 events) -> Machine B deterministically receives Resync
    let batch: Vec<RelayNotification> = (2..=(MAX_RELAY_SSE_RING_EVENTS as u64 + 6))
        .map(|seq| RelayNotification {
            workspace_id: ws_id.clone(),
            machine_id: "machine-a".to_owned(),
            snapshot_seq: seq,
            bundle_id: format!("01TESTBUNDLE{seq:014}"),
            size_bytes: 128,
            blake3_hex: "a".repeat(64),
            updated_at: "2026-12-10T05:00:00Z".to_owned(),
        })
        .collect();
    relay.hub.publish_snapshots(batch);
    let mut got_resync = false;
    let resync_deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < resync_deadline {
        match sse_b
            .next_event(Duration::from_millis(500), &stop_b)
            .unwrap()
        {
            RelaySseEvent::Keepalive | RelaySseEvent::Timeout => continue,
            RelaySseEvent::Resync { workspace_id } => {
                assert_eq!(workspace_id, ws_id);
                got_resync = true;
                break;
            }
            other => panic!("expected Resync after ring lag, got {other:?}"),
        }
    }
    assert!(got_resync, "expected SSE Resync event after ring overflow");

    // 4. Root operator revokes Machine B via CLI (`--relay`) -> evicts B's SSE & revokes locally
    let revoke_b_out = assert_ok(
        &run_arlog(
            &ws_a,
            &ks_a,
            &[
                "machine",
                "revoke",
                "--id",
                "machine-b",
                "--reason",
                "compromised laptop",
                "--relay",
                &relay_url,
                "--json",
            ],
        ),
        "revoke B on relay + local",
    );
    let revoke_b: Value = serde_json::from_str(&revoke_b_out).unwrap();
    assert_eq!(revoke_b["local_revoked"], true);
    assert_eq!(revoke_b["relay_only"], false);
    assert_eq!(revoke_b["admin_seq"], 4);

    // B's open SSE stream must close promptly
    let close_deadline = Instant::now() + Duration::from_secs(2);
    let mut closed = false;
    while Instant::now() < close_deadline {
        match sse_b
            .next_event(Duration::from_millis(300), &stop_b)
            .unwrap()
        {
            RelaySseEvent::Closed => {
                closed = true;
                break;
            }
            RelaySseEvent::Keepalive | RelaySseEvent::Timeout => continue,
            other => panic!("unexpected event after revocation: {other:?}"),
        }
    }
    assert!(closed, "revoked machine SSE stream must close promptly");

    // Subsequent B requests must fail with RelayForbidden
    assert!(matches!(
        transport_b.list_remote_refs(Some(&ws_id)),
        Err(ArlogError::RelayForbidden { .. })
    ));
    assert!(matches!(
        transport_b.open_event_stream(&ws_id, &stop_b),
        Err(ArlogError::RelayForbidden { .. })
    ));

    // Local .arlog/machines.json on A must mark B revoked
    let list_a = assert_ok(&run_arlog(&ws_a, &ks_a, &["machine", "list"]), "list A");
    assert!(list_a.contains("machine-b") && list_a.contains("REVOKED"));

    // 5. `--relay-only` revokes C on relay without revoking C in A's local .arlog/machines.json
    let revoke_c_out = assert_ok(
        &run_arlog(
            &ws_a,
            &ks_a,
            &[
                "machine",
                "revoke",
                "--id",
                "machine-c",
                "--reason",
                "relay test",
                "--relay",
                &relay_url,
                "--relay-only",
                "--json",
            ],
        ),
        "revoke C relay-only",
    );
    let revoke_c: Value = serde_json::from_str(&revoke_c_out).unwrap();
    assert_eq!(revoke_c["relay_only"], true);
    assert_eq!(revoke_c["local_revoked"], false);
    let list_a2 = assert_ok(&run_arlog(&ws_a, &ks_a, &["machine", "list"]), "list A2");
    assert!(
        list_a2.contains("machine-c [ACTIVE]"),
        "machine-c should remain ACTIVE locally after --relay-only: {list_a2}"
    );

    // 6. Cooperative `stop` flag wakes a truly idle SSE reader (30s heartbeat) within < 500ms
    let idle_relay_dir = tmp.path().join("idle_relay_data");
    assert_ok(
        &run_arlog(
            tmp.path(),
            &ks_a,
            &[
                "serve",
                "bootstrap",
                "--data-dir",
                idle_relay_dir.to_str().unwrap(),
                "--workspace-id",
                &ws_id,
                "--root-pubkey",
                &root_pubkey,
            ],
        ),
        "bootstrap idle relay",
    );
    let idle_relay = RunningRelay::start(&idle_relay_dir, Duration::from_secs(30));
    let idle_url = idle_relay.url.clone();
    assert_ok(
        &run_arlog(
            &ws_a,
            &ks_a,
            &[
                "machine",
                "enroll",
                "--relay",
                &idle_url,
                "--id",
                "machine-a",
            ],
        ),
        "enroll A on idle relay",
    );

    let ks_a_obj = FileKeystore::open_for_workspace(ks_a.clone(), &ws_a).unwrap();
    let signer_a = Arc::new(ks_a_obj.load_device_signer().unwrap());
    let state_a = RelayClientStateStore::open(&ks_a, &ws_a).unwrap();
    let transport_a = RelaySyncTransport::new(
        parse_relay_url(&idle_url).unwrap(),
        5,
        signer_a,
        state_a,
        SystemClock::new(),
    )
    .unwrap();
    let stop_a = Arc::new(AtomicBool::new(false));
    let mut sse_a = transport_a
        .open_event_stream(&ws_id, &stop_a)
        .expect("open idle SSE A");
    assert_eq!(
        sse_a.next_event(Duration::from_secs(1), &stop_a).unwrap(),
        RelaySseEvent::Keepalive
    ); // drain : connected

    let stop_trigger = Arc::clone(&stop_a);
    let t = thread::spawn(move || {
        thread::sleep(Duration::from_millis(80));
        stop_trigger.store(true, Ordering::Release);
    });
    let start = Instant::now();
    let ev = sse_a.next_event(Duration::from_secs(10), &stop_a).unwrap();
    let elapsed = start.elapsed();
    t.join().unwrap();
    assert_eq!(ev, RelaySseEvent::Closed);
    assert!(
        elapsed < Duration::from_millis(500),
        "stop flag should exit idle next_event in < 500ms, took {elapsed:?}"
    );
}

#[test]
fn o5_adversarial_mock_servers_and_state_security() {
    let tmp = TempDir::new().expect("tempdir");
    let ws = tmp.path().join("ws");
    let ks = tmp.path().join("ks");
    fs::create_dir_all(&ws).unwrap();
    let ks_obj = FileKeystore::open_for_workspace(ks.clone(), &ws).unwrap();
    let (signer, _) = ks_obj.load_or_create_device(Some("machine-a")).unwrap();
    let ws_id = ulid::Ulid::new().to_string();

    // 1. 302 Redirect must fail closed
    let (url, h) = spawn_mock_http_server(
        b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:9999/evil\r\nContent-Length: 0\r\n\r\n"
            .to_vec(),
    );
    let client =
        RelayHttpClient::new(parse_relay_url(&url).unwrap(), 2, SystemClock::new()).unwrap();
    assert!(matches!(
        client.health(),
        Err(ArlogError::SyncTransportFailed { .. })
    ));
    h.join().unwrap();

    // 2. Transfer-Encoding: chunked must fail closed
    let (url, h) = spawn_mock_http_server(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n".to_vec(),
    );
    let client =
        RelayHttpClient::new(parse_relay_url(&url).unwrap(), 2, SystemClock::new()).unwrap();
    assert!(matches!(
        client.health(),
        Err(ArlogError::SyncTransportFailed { .. })
    ));
    h.join().unwrap();

    // 3. Duplicate Content-Length must fail closed
    let (url, h) = spawn_mock_http_server(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}".to_vec(),
    );
    let client =
        RelayHttpClient::new(parse_relay_url(&url).unwrap(), 2, SystemClock::new()).unwrap();
    assert!(matches!(
        client.health(),
        Err(ArlogError::SyncTransportFailed { .. })
    ));
    h.join().unwrap();

    // 4. Oversized Content-Length on JSON RPC must fail closed with PayloadLimitExceeded before alloc
    let (url, h) =
        spawn_mock_http_server(b"HTTP/1.1 200 OK\r\nContent-Length: 99999999\r\n\r\n".to_vec());
    let client =
        RelayHttpClient::new(parse_relay_url(&url).unwrap(), 2, SystemClock::new()).unwrap();
    assert!(matches!(
        client.health(),
        Err(ArlogError::PayloadLimitExceeded { .. })
    ));
    h.join().unwrap();

    // 5. Tampered snapshot body (X-Arlog-Body-Sha mismatch) must fail closed with SyncBundleInvalid
    let bogus_sha = "0".repeat(64);
    let raw_tampered = format!(
        "HTTP/1.1 200 OK\r\n\
         Content-Type: application/octet-stream\r\n\
         Content-Length: 5\r\n\
         X-Arlog-Protocol: 1\r\n\
         X-Arlog-Snapshot-Seq: 1\r\n\
         X-Arlog-Bundle-Id: 01TESTBUNDLE00000000000001\r\n\
         X-Arlog-Body-Sha: {bogus_sha}\r\n\r\n\
         hello"
    );
    let (url, h) = spawn_mock_http_server(raw_tampered.into_bytes());
    let client =
        RelayHttpClient::new(parse_relay_url(&url).unwrap(), 2, SystemClock::new()).unwrap();
    assert!(matches!(
        client.pull_snapshot_as_machine(&signer, &ws_id, "machine-a"),
        Err(ArlogError::SyncBundleInvalid { .. })
    ));
    h.join().unwrap();

    // 6. 401 REPLAY_REJECTED maps to RelayReplayRejected
    let body = r#"{"code":"REPLAY_REJECTED","message":"clock skew exceeded"}"#;
    let raw_401 = format!(
        "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let (url, h) = spawn_mock_http_server(raw_401.into_bytes());
    let client =
        RelayHttpClient::new(parse_relay_url(&url).unwrap(), 2, SystemClock::new()).unwrap();
    assert!(matches!(
        client.list_slots_as_machine(&signer, &ws_id),
        Err(ArlogError::RelayReplayRejected { .. })
    ));
    h.join().unwrap();

    // 7. Stalled server exceeds 1s timeout -> SyncTimeout
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let stall_addr = listener.local_addr().unwrap();
    let stall_h = thread::spawn(move || {
        if let Ok((_stream, _)) = listener.accept() {
            thread::sleep(Duration::from_millis(1_600));
        }
    });
    let stall_url = format!("http://{stall_addr}");
    let client =
        RelayHttpClient::new(parse_relay_url(&stall_url).unwrap(), 1, SystemClock::new()).unwrap();
    let t0 = Instant::now();
    assert!(matches!(
        client.health(),
        Err(ArlogError::SyncTimeout {
            timeout_secs: 1,
            ..
        })
    ));
    assert!(t0.elapsed() < Duration::from_secs(3));
    stall_h.join().unwrap();

    // 8. Unterminated SSE frame > 16 KiB fails closed with PayloadLimitExceeded
    let flood_payload = "x".repeat(MAX_RELAY_SSE_EVENT_BYTES + 256);
    let raw_sse_flood = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nX-Arlog-Protocol: 1\r\n\r\ndata: {flood_payload}"
    );
    let (url, h) = spawn_mock_http_server(raw_sse_flood.into_bytes());
    let client =
        RelayHttpClient::new(parse_relay_url(&url).unwrap(), 2, SystemClock::new()).unwrap();
    let stop = AtomicBool::new(false);
    let mut sse = client
        .open_event_stream_as_machine(&signer, &ws_id, &stop)
        .expect("handshake succeeds");
    assert!(matches!(
        sse.next_event(Duration::from_secs(2), &stop),
        Err(ArlogError::PayloadLimitExceeded { .. })
    ));
    h.join().unwrap();

    // 9. RelayClientStateStore rejects keystore inside workspace and oversized/symlinked state file
    assert!(matches!(
        RelayClientStateStore::open(&ws.join("ks_inside"), &ws),
        Err(ArlogError::KeystoreSecurityViolation { .. })
    ));

    let state = RelayClientStateStore::open(&ks, &ws).unwrap();
    fs::write(
        state.state_path(),
        vec![b' '; (MAX_RELAY_CLIENT_STATE_BYTES as usize) + 16],
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(state.state_path(), fs::Permissions::from_mode(0o600)).unwrap();
    }
    assert!(matches!(
        state.admin_seq("http://127.0.0.1:8787", &ws_id),
        Err(ArlogError::PayloadLimitExceeded { .. })
    ));
    fs::remove_file(state.state_path()).unwrap();

    #[cfg(unix)]
    {
        let target = tmp.path().join("outside.json");
        fs::write(&target, "{}").unwrap();
        std::os::unix::fs::symlink(&target, state.state_path()).unwrap();
        assert!(matches!(
            state.admin_seq("http://127.0.0.1:8787", &ws_id),
            Err(ArlogError::KeystoreSecurityViolation { .. })
        ));
    }
}

#[test]
fn o6_cli_conflicts_and_health_check() {
    let tmp = TempDir::new().expect("tempdir");
    let ks = tmp.path().join("ks");
    let relay_dir = tmp.path().join("relay_data");

    // Mutual exclusivity of --remote and --relay on sync push/pull/status
    for sub in ["push", "pull", "status"] {
        let out = run_arlog(
            tmp.path(),
            &ks,
            &[
                "sync",
                sub,
                "--remote",
                "origin",
                "--relay",
                "http://127.0.0.1:8787",
            ],
        );
        assert!(
            !out.status.success(),
            "sync {sub} should reject both --remote and --relay"
        );
    }

    // --relay-only requires --relay on machine revoke
    let bad_revoke = run_arlog(
        tmp.path(),
        &ks,
        &[
            "machine",
            "revoke",
            "--id",
            "m1",
            "--reason",
            "r",
            "--relay-only",
        ],
    );
    assert!(!bad_revoke.status.success());

    // Live health check returns status == "ok" and protocol_version == 1
    let relay = RunningRelay::start(&relay_dir, Duration::from_secs(15));
    let ep = parse_relay_url(&relay.url).unwrap();
    let client = RelayHttpClient::new(ep, 5, SystemClock::new()).unwrap();
    let health = client.health().expect("health ok");
    assert_eq!(health.status, "ok");
    assert_eq!(health.protocol_version, 1);
}

#[test]
fn rt_h1_debug_redaction_and_server_text_sanitization() {
    let tmp = TempDir::new().expect("tempdir");
    let ws = tmp.path().join("ws");
    let ks = tmp.path().join("ks");
    fs::create_dir_all(&ws).unwrap();
    let ks_obj = FileKeystore::open_for_workspace(ks.clone(), &ws).unwrap();
    let (signer, _) = ks_obj.load_or_create_device(Some("machine-a")).unwrap();
    let ws_id = ulid::Ulid::new().to_string();

    // 1. RelayAuthEnvelope::fmt(Debug) MUST redact signature_b64
    let auth = sign_relay_request_machine(
        &signer,
        &ws_id,
        "GET",
        &format!("/v1/workspaces/{ws_id}/slots"),
        1_700_000_000,
        None,
        &[],
    )
    .unwrap();
    let dbg = format!("{auth:?}");
    assert!(
        !dbg.contains(&auth.signature_b64),
        "Debug output leaked raw signature: {dbg}"
    );
    assert!(dbg.contains("[REDACTED_SIGNATURE]"));

    // 2. Hostile SSE event name with ANSI escape + BiDi + 4 KiB flood is sanitized and bounded
    let hostile_event = format!("\x1b[2J\u{202E}{}", "A".repeat(4_096));
    let raw_sse = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nX-Arlog-Protocol: 1\r\n\r\nevent: {hostile_event}\ndata: {{}}\n\n"
    );
    let (url, h) = spawn_mock_http_server(raw_sse.into_bytes());
    let client =
        RelayHttpClient::new(parse_relay_url(&url).unwrap(), 2, SystemClock::new()).unwrap();
    let stop = AtomicBool::new(false);
    let mut sse = client
        .open_event_stream_as_machine(&signer, &ws_id, &stop)
        .unwrap();
    let err = sse
        .next_event(Duration::from_secs(2), &stop)
        .expect_err("unsupported event fails closed");
    let msg = err.to_string();
    assert!(!msg.contains('\x1b'), "ANSI escape leaked: {msg}");
    assert!(!contains_bidi_char(&msg), "BiDi leaked: {msg}");
    assert!(msg.len() < 512, "unbounded error length: {}", msg.len());
    h.join().unwrap();

    // 3. Hostile HTTP JSON error with BiDi override and embedded root token is sanitized & redacted
    let fake_tok = "arlog-root-v2:SECRETTOKENPAYLOAD12345";
    let err_json =
        format!("{{\"code\":\"UNAUTHORIZED\",\"message\":\"bad \u{202E}token {fake_tok}\"}}");
    let raw_401 = format!(
        "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{err_json}",
        err_json.len()
    );
    let (url, h) = spawn_mock_http_server(raw_401.into_bytes());
    let client =
        RelayHttpClient::new(parse_relay_url(&url).unwrap(), 2, SystemClock::new()).unwrap();
    let err = client
        .list_slots_as_machine(&signer, &ws_id)
        .expect_err("401 unauthorized");
    let msg = err.to_string();
    assert!(!contains_bidi_char(&msg), "BiDi leaked in 401: {msg}");
    assert!(
        !msg.contains("SECRETTOKENPAYLOAD12345"),
        "token leaked in 401: {msg}"
    );
    assert!(msg.contains("[REDACTED_TOKEN]"));
    h.join().unwrap();
}

#[test]
fn rt_h2_m3_m4_state_store_concurrency_out_of_order_and_lock_security() {
    let tmp = TempDir::new().expect("tempdir");
    let ws = tmp.path().join("ws");
    let ks = tmp.path().join("ks");
    fs::create_dir_all(&ws).unwrap();
    let state = RelayClientStateStore::open(&ks, &ws).unwrap();
    let ws_id = ulid::Ulid::new().to_string();
    let relay_url = "http://127.0.0.1:8787";

    // Seed initial state file
    state.record_admin_seq(relay_url, &ws_id, 1).unwrap();

    // 1. Multi-thread concurrent readers + writers must never trigger false KeystoreSecurityViolation
    let mut handles = Vec::new();
    for w in 0..3u64 {
        let st = state.clone();
        let ws_clone = ws_id.clone();
        handles.push(thread::spawn(move || {
            for i in 1..=25u64 {
                let seq = w * 25 + i;
                let sha = format!("{seq:064x}");
                st.record_pushed_snapshot(relay_url, &ws_clone, "machine-a", seq, &sha)
                    .expect("concurrent writer succeeds");
            }
        }));
    }
    for _ in 0..3 {
        let st = state.clone();
        let ws_clone = ws_id.clone();
        handles.push(thread::spawn(move || {
            for _ in 0..40 {
                let _ = st
                    .tracked_peers(relay_url, &ws_clone)
                    .expect("concurrent reader succeeds");
                let _ = st
                    .pushed_snapshot_seq(relay_url, &ws_clone, "machine-a")
                    .expect("concurrent seq read succeeds");
            }
        }));
    }
    for h in handles {
        h.join().expect("worker joined");
    }

    // 2. Out-of-order record_pushed_snapshot must NOT regress tracked_peers digest (M3)
    let sha_high = "f".repeat(64);
    let sha_old = "1".repeat(64);
    state
        .record_pushed_snapshot(relay_url, &ws_id, "machine-b", 10, &sha_high)
        .unwrap();
    state
        .record_pushed_snapshot(relay_url, &ws_id, "machine-b", 5, &sha_old)
        .unwrap();
    assert_eq!(
        state
            .pushed_snapshot_seq(relay_url, &ws_id, "machine-b")
            .unwrap(),
        10
    );
    assert_eq!(
        state
            .tracked_peers(relay_url, &ws_id)
            .unwrap()
            .get("machine-b")
            .map(String::as_str),
        Some(sha_high.as_str())
    );

    // 3. Corrupt JSON / wrong schema_version / permissive mode / symlinked lock fail closed
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(state.state_path(), fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            state.admin_seq(relay_url, &ws_id),
            Err(ArlogError::KeystoreSecurityViolation { .. })
        ));
        fs::set_permissions(state.state_path(), fs::Permissions::from_mode(0o600)).unwrap();

        let lock_path = ks.join("relay_state.lock");
        let _ = fs::remove_file(&lock_path);
        let dummy = tmp.path().join("lock_target");
        fs::write(&dummy, b"").unwrap();
        std::os::unix::fs::symlink(&dummy, &lock_path).unwrap();
        assert!(matches!(
            state.record_admin_seq(relay_url, &ws_id, 99),
            Err(ArlogError::KeystoreSecurityViolation { .. })
        ));
        fs::remove_file(&lock_path).unwrap();
    }

    fs::write(
        state.state_path(),
        b"{\"schema_version\":99,\"entries\":{}}",
    )
    .unwrap();
    assert!(matches!(
        state.admin_seq(relay_url, &ws_id),
        Err(ArlogError::UnsupportedSchemaVersion { found: 99, .. })
    ));
}

#[test]
fn rt_h3_concurrent_slot_update_during_fetch_fails_closed() {
    let tmp = TempDir::new().expect("tempdir");
    let ws_a = tmp.path().join("ws_a");
    let ks_a = tmp.path().join("ks_a");
    let relay_dir = tmp.path().join("relay_data");
    fs::create_dir_all(&ws_a).unwrap();

    assert_ok(
        &run_arlog(&ws_a, &ks_a, &["init", "--no-mcp-json"]),
        "init A",
    );
    assert_ok(
        &run_arlog(&ws_a, &ks_a, &["machine", "init", "--id", "machine-a"]),
        "machine init A",
    );
    let root_json: Value = serde_json::from_str(&assert_ok(
        &run_arlog(&ws_a, &ks_a, &["key", "init-root", "--json"]),
        "init-root",
    ))
    .unwrap();
    let ws_id = root_json["workspace_id"].as_str().unwrap().to_owned();
    let root_pubkey = root_json["root_public_key"].as_str().unwrap().to_owned();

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
        "bootstrap",
    );
    let relay = RunningRelay::start(&relay_dir, Duration::from_secs(15));
    let relay_url = relay.url.clone();

    assert_ok(
        &run_arlog(
            &ws_a,
            &ks_a,
            &[
                "machine",
                "enroll",
                "--relay",
                &relay_url,
                "--id",
                "machine-a",
            ],
        ),
        "enroll A",
    );
    assert_ok(
        &run_arlog(&ws_a, &ks_a, &["sync", "push", "--relay", &relay_url]),
        "push 1",
    );

    let ks_obj = FileKeystore::open_for_workspace(ks_a.clone(), &ws_a).unwrap();
    let signer_a = Arc::new(ks_obj.load_device_signer().unwrap());
    let state_a = RelayClientStateStore::open(&ks_a, &ws_a).unwrap();
    let transport = RelaySyncTransport::new(
        parse_relay_url(&relay_url).unwrap(),
        5,
        signer_a,
        state_a,
        SystemClock::new(),
    )
    .unwrap();

    // Capture slot 1 ref
    let refs_v1 = transport.list_remote_refs(Some(&ws_id)).unwrap();
    assert_eq!(refs_v1.len(), 1);

    // Concurrent push advances slot to seq 2 (different blake3 digest) before fetch_bundle runs
    assert_ok(
        &run_arlog(&ws_a, &ks_a, &["goal", "New concurrent update"]),
        "goal 2",
    );
    assert_ok(
        &run_arlog(&ws_a, &ks_a, &["sync", "push", "--relay", &relay_url]),
        "push 2",
    );

    // Fetching the stale ref_v1 must fail closed with RelayConflict (prevents tracked_peers drift)
    let err = transport
        .fetch_bundle(&refs_v1[0])
        .expect_err("concurrent slot update must fail closed");
    assert!(
        matches!(err, ArlogError::RelayConflict { .. }),
        "expected RelayConflict, got {err:?}"
    );
}

#[test]
fn rt_h4_h5_h6_sse_delimiters_workspace_binding_protocol_and_stalled_error_body() {
    let tmp = TempDir::new().expect("tempdir");
    let ws = tmp.path().join("ws");
    let ks = tmp.path().join("ks");
    fs::create_dir_all(&ws).unwrap();
    let ks_obj = FileKeystore::open_for_workspace(ks, &ws).unwrap();
    let (signer, _) = ks_obj.load_or_create_device(Some("machine-a")).unwrap();
    let ws_a = ulid::Ulid::new().to_string();
    let ws_b = ulid::Ulid::new().to_string();

    // 1. Mixed SSE delimiters (\r\n\n and \n\r\n) + multi-event packet + poll_timeout=0
    let notif_json = serde_json::to_string(&RelayNotification {
        workspace_id: ws_a.clone(),
        machine_id: "machine-b".to_owned(),
        snapshot_seq: 1,
        bundle_id: "01TESTBUNDLE00000000000001".to_owned(),
        size_bytes: 512,
        blake3_hex: "b".repeat(64),
        updated_at: "2026-12-10T05:00:00Z".to_owned(),
    })
    .unwrap();
    let mixed_sse = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nX-Arlog-Protocol: 1\r\n\r\n\
         id: 7\r\nevent: snapshot\r\ndata: {notif_json}\r\n\n\
         event: resync\ndata: {{\"workspace_id\":\"{ws_a}\"}}\n\r\n"
    );
    let (url, h) = spawn_mock_http_server(mixed_sse.into_bytes());
    let client =
        RelayHttpClient::new(parse_relay_url(&url).unwrap(), 2, SystemClock::new()).unwrap();
    let stop = AtomicBool::new(false);
    let mut sse = client
        .open_event_stream_as_machine(&signer, &ws_a, &stop)
        .unwrap();
    match sse.next_event(Duration::ZERO, &stop).unwrap() {
        RelaySseEvent::Snapshot {
            id: Some(7),
            notification,
        } => {
            assert_eq!(notification.workspace_id, ws_a);
        }
        other => panic!("expected Snapshot 7, got {other:?}"),
    }
    assert_eq!(
        sse.next_event(Duration::ZERO, &stop).unwrap(),
        RelaySseEvent::Resync {
            workspace_id: ws_a.clone()
        }
    );
    assert_eq!(
        sse.next_event(Duration::from_secs(1), &stop).unwrap(),
        RelaySseEvent::Closed
    );
    h.join().unwrap();

    // 2. Cross-workspace SSE event injection fails closed AND marks stream closed (H4)
    let cross_ws_sse = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nX-Arlog-Protocol: 1\r\n\r\n\
         event: resync\ndata: {{\"workspace_id\":\"{ws_b}\"}}\n\n"
    );
    let (url, h) = spawn_mock_http_server(cross_ws_sse.into_bytes());
    let client =
        RelayHttpClient::new(parse_relay_url(&url).unwrap(), 2, SystemClock::new()).unwrap();
    let mut sse = client
        .open_event_stream_as_machine(&signer, &ws_a, &stop)
        .unwrap();
    assert!(matches!(
        sse.next_event(Duration::from_secs(2), &stop),
        Err(ArlogError::SyncTransportFailed { .. })
    ));
    assert_eq!(
        sse.next_event(Duration::from_secs(1), &stop).unwrap(),
        RelaySseEvent::Closed
    );
    h.join().unwrap();

    // 3. SSE snapshot with size_bytes == 0 fails closed as SyncTransportFailed (H4)
    let zero_sz = serde_json::to_string(&RelayNotification {
        workspace_id: ws_a.clone(),
        machine_id: "machine-b".to_owned(),
        snapshot_seq: 1,
        bundle_id: "01TESTBUNDLE00000000000001".to_owned(),
        size_bytes: 0,
        blake3_hex: "b".repeat(64),
        updated_at: "2026-12-10T05:00:00Z".to_owned(),
    })
    .unwrap();
    let zero_sse = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nX-Arlog-Protocol: 1\r\n\r\n\
         event: snapshot\ndata: {zero_sz}\n\n"
    );
    let (url, h) = spawn_mock_http_server(zero_sse.into_bytes());
    let client =
        RelayHttpClient::new(parse_relay_url(&url).unwrap(), 2, SystemClock::new()).unwrap();
    let mut sse = client
        .open_event_stream_as_machine(&signer, &ws_a, &stop)
        .unwrap();
    assert!(matches!(
        sse.next_event(Duration::from_secs(2), &stop),
        Err(ArlogError::SyncTransportFailed { .. })
    ));
    h.join().unwrap();

    // 4. Missing X-Arlog-Protocol on 200 OK RPC & SSE fails closed; version 2 -> UnsupportedSchemaVersion (H5)
    let (url, h) = spawn_mock_http_server(
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 35\r\n\r\n{\"status\":\"ok\",\"protocol_version\":1}"
            .to_vec(),
    );
    let client =
        RelayHttpClient::new(parse_relay_url(&url).unwrap(), 2, SystemClock::new()).unwrap();
    assert!(matches!(
        client.health(),
        Err(ArlogError::SyncTransportFailed { .. })
    ));
    h.join().unwrap();

    let (url, h) = spawn_mock_http_server(
        b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n: connected\n\n".to_vec(),
    );
    let client =
        RelayHttpClient::new(parse_relay_url(&url).unwrap(), 2, SystemClock::new()).unwrap();
    assert!(matches!(
        client.open_event_stream_as_machine(&signer, &ws_a, &stop),
        Err(ArlogError::SyncTransportFailed { .. })
    ));
    h.join().unwrap();

    let (url, h) = spawn_mock_http_server(
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Arlog-Protocol: 2\r\nContent-Length: 2\r\n\r\n{}"
            .to_vec(),
    );
    let client =
        RelayHttpClient::new(parse_relay_url(&url).unwrap(), 2, SystemClock::new()).unwrap();
    assert!(matches!(
        client.health(),
        Err(ArlogError::UnsupportedSchemaVersion {
            found: 2,
            expected: 1
        })
    ));
    h.join().unwrap();

    // 5. Stalled non-200 error body propagates SyncTimeout instead of swallowing it (H6)
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let stall_addr = listener.local_addr().unwrap();
    let stall_h = thread::spawn(move || {
        if let Ok((mut s, _)) = listener.accept() {
            let mut req = [0u8; 2_048];
            let _ = s.read(&mut req);
            let _ = s.write_all(
                b"HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n",
            );
            let _ = s.flush();
            thread::sleep(Duration::from_millis(1_600));
        }
    });
    let stall_url = format!("http://{stall_addr}");
    let client =
        RelayHttpClient::new(parse_relay_url(&stall_url).unwrap(), 1, SystemClock::new()).unwrap();
    assert!(matches!(
        client.health(),
        Err(ArlogError::SyncTimeout {
            timeout_secs: 1,
            ..
        })
    ));
    stall_h.join().unwrap();

    // 6. Out-of-range HTTP status (999) and 404 status mapping (M4)
    let (url, h) =
        spawn_mock_http_server(b"HTTP/1.1 999 Weird\r\nContent-Length: 0\r\n\r\n".to_vec());
    let client =
        RelayHttpClient::new(parse_relay_url(&url).unwrap(), 2, SystemClock::new()).unwrap();
    assert!(matches!(
        client.health(),
        Err(ArlogError::SyncTransportFailed { .. })
    ));
    h.join().unwrap();

    let (url, h) = spawn_mock_http_server(
        b"HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: 43\r\n\r\n{\"code\":\"NOT_FOUND\",\"message\":\"no slot\"}"
            .to_vec(),
    );
    let client =
        RelayHttpClient::new(parse_relay_url(&url).unwrap(), 2, SystemClock::new()).unwrap();
    assert!(matches!(
        client.list_slots_as_machine(&signer, &ws_a),
        Err(ArlogError::RelayNotFound { .. })
    ));
    h.join().unwrap();
}

#[test]
fn rt_m1_m2_m3_slots_caps_url_canonicalization_and_cli_enroll_revoke_edges() {
    let tmp = TempDir::new().expect("tempdir");
    let ws = tmp.path().join("ws");
    let ks = tmp.path().join("ks");
    fs::create_dir_all(&ws).unwrap();
    let ks_obj = FileKeystore::open_for_workspace(ks.clone(), &ws).unwrap();
    let (signer, _) = ks_obj.load_or_create_device(Some("machine-a")).unwrap();
    let ws_id = ulid::Ulid::new().to_string();

    // 1. URL canonicalization & edge-case redaction (M2)
    for bad_host in [
        "http://0177.0.0.1:8787",
        "http://2130706433:8787",
        "http://127.1:8787",
        "http://0x7f.0.0.1:8787",
        "http://a.-b.local:8787",
        "http://127.0.0.1:08787",
    ] {
        assert!(
            parse_relay_url(bad_host).is_err(),
            "expected non-canonical host/port `{bad_host}` to be rejected"
        );
    }
    let valid_ep = parse_relay_url("http://127.0.0.1:8787").unwrap();
    assert_eq!(parse_relay_url(&valid_ep.normalized_url).unwrap(), valid_ep);

    let r1 = redact_relay_url("http://user:sec/ret@127.0.0.1:8787");
    assert!(!r1.contains("sec/ret"), "leaked slash password: {r1}");
    let r2 = redact_relay_url("http://user:p@ss?word@127.0.0.1:8787");
    assert!(
        !r2.contains("word") && !r2.contains("user"),
        "leaked @/? password: {r2}"
    );
    let r3 = redact_relay_url("secret_token@127.0.0.1:8787");
    assert!(
        !r3.contains("secret_token"),
        "leaked schemeless token: {r3}"
    );

    // 2. Mock GET /slots returning duplicate machine_id fails closed (M1)
    let slot = RelaySnapshotSlot {
        machine_id: "machine-a".to_owned(),
        snapshot_seq: 1,
        bundle_id: "01TESTBUNDLE00000000000001".to_owned(),
        created_at: "2026-12-10T05:00:00Z".to_owned(),
        size_bytes: 64,
        blake3_hex: "a".repeat(64),
        updated_at: "2026-12-10T05:00:00Z".to_owned(),
    };
    let dup_body = serde_json::json!({
        "workspace_id": ws_id,
        "slots": [slot, slot],
    })
    .to_string();
    let raw_dup = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Arlog-Protocol: 1\r\nContent-Length: {}\r\n\r\n{dup_body}",
        dup_body.len()
    );
    let (url, h) = spawn_mock_http_server(raw_dup.into_bytes());
    let client =
        RelayHttpClient::new(parse_relay_url(&url).unwrap(), 2, SystemClock::new()).unwrap();
    assert!(matches!(
        client.list_slots_as_machine(&signer, &ws_id),
        Err(ArlogError::SyncTransportFailed { .. })
    ));
    h.join().unwrap();

    // 3. CLI enroll conflict vs local machines.json & --admin-seq 0 fail-fast (M3)
    assert_ok(&run_arlog(&ws, &ks, &["init", "--no-mcp-json"]), "init");
    assert_ok(
        &run_arlog(&ws, &ks, &["machine", "init", "--id", "machine-a"]),
        "machine init",
    );
    let ks_other = tmp.path().join("ks_other");
    let ks_other_obj = FileKeystore::open_for_workspace(ks_other, &ws).unwrap();
    let (other_signer, _) = ks_other_obj
        .load_or_create_device(Some("machine-other"))
        .unwrap();
    let wrong_pub = other_signer.public_key_b64();

    // --admin-seq 0 fails immediately with exit code 2 (InvalidInput) before contacting relay
    let bad_seq = run_arlog(
        &ws,
        &ks,
        &[
            "machine",
            "enroll",
            "--relay",
            "http://127.0.0.1:1",
            "--id",
            "machine-a",
            "--admin-seq",
            "0",
        ],
    );
    assert_eq!(bad_seq.status.code(), Some(2));

    // Enrolling existing local machine-a with mismatched --pubkey fails with exit code 2
    let mismatch = run_arlog(
        &ws,
        &ks,
        &[
            "machine",
            "enroll",
            "--relay",
            "http://127.0.0.1:1",
            "--id",
            "machine-a",
            "--pubkey",
            &wrong_pub,
        ],
    );
    assert_eq!(mismatch.status.code(), Some(2));
}
