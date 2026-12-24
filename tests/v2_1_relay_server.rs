use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use tempfile::TempDir;
use zeroize::Zeroizing;

use arlog::adapters::inbound::cli::run_cli;
use arlog::adapters::inbound::relay::http::{STATIC_503_BODY, STATIC_503_RESPONSE};
use arlog::adapters::inbound::relay::{
    HEADER_BODY_SHA, HEADER_BUNDLE_ID, HEADER_SNAPSHOT_SEQ, HubWaitOutcome, RelayEventHub,
    RelayServer, RelayServerConfig, format_auth_headers,
};
use arlog::adapters::outbound::crypto::{
    Ed25519EventSigner, Ed25519RelayAuthVerifier, Ed25519RootSigner, FileKeystore,
    seal_sync_bundle, sign_relay_request_machine, sign_relay_request_root,
};
use arlog::adapters::outbound::filestore::FileRelayStore;
use arlog::core::domain::{
    BranchMeta, DEFAULT_RELAY_QUOTA_BYTES, GENESIS_HASH, MAX_RELAY_SSE_RING_EVENTS,
    MIN_RELAY_QUOTA_BYTES, MachineRecord, MachineRegistry, RelayAdminMutation, RelayNotification,
    SCHEMA_VERSION_V1, SyncBranchSnapshot, SyncBundlePayload, SyncHeadPointer, SyncSessionSnapshot,
};
use arlog::core::ports::{Clock, EventSigner};
use arlog::core::services::{
    RelayService, relay_admin_path, relay_events_path, relay_slots_path, relay_snapshot_path,
};

struct FixedClock {
    unix: AtomicU64,
}

impl FixedClock {
    fn new(unix: u64) -> Self {
        Self {
            unix: AtomicU64::new(unix),
        }
    }
}

impl Clock for FixedClock {
    fn new_ulid(&self) -> String {
        ulid::Ulid::new().to_string()
    }

    fn utc_rfc3339(&self) -> String {
        "2026-12-10T03:00:00Z".to_owned()
    }

    fn unix_secs(&self) -> u64 {
        self.unix.load(Ordering::SeqCst)
    }
}

struct HttpResp {
    status: u16,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

fn send_raw_http(addr: SocketAddr, raw: &[u8]) -> HttpResp {
    let mut stream = TcpStream::connect(addr).expect("connect relay");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("set read timeout");
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .expect("set write timeout");
    let _ = stream.write_all(raw);
    let _ = stream.flush();

    let mut resp_bytes = Vec::new();
    let _ = stream.read_to_end(&mut resp_bytes);
    parse_http_response(&resp_bytes)
}

fn parse_http_response(bytes: &[u8]) -> HttpResp {
    let split = bytes
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("valid HTTP response with CRLFCRLF");
    let head = std::str::from_utf8(&bytes[..split]).expect("utf8 head");
    let body = bytes[split + 4..].to_vec();
    let mut lines = head.split("\r\n");
    let status_line = lines.next().expect("status line");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .expect("status code")
        .parse()
        .expect("numeric status");
    let mut headers = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }
    HttpResp {
        status,
        headers,
        body,
    }
}

fn build_signed_request(
    method: &str,
    path: &str,
    auth: &arlog::core::domain::RelayAuthEnvelope,
    body: &[u8],
) -> Vec<u8> {
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n");
    if !body.is_empty() || method == "POST" || method == "PUT" {
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    for (k, v) in format_auth_headers(auth) {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    let mut bytes = req.into_bytes();
    bytes.extend_from_slice(body);
    bytes
}

fn make_bundle(
    workspace_id: &str,
    signer: &Ed25519EventSigner,
    master_key: &Zeroizing<[u8; 32]>,
    machine_label: &str,
) -> Vec<u8> {
    let mid = signer.machine_id().unwrap().to_owned();
    let mut reg = MachineRegistry::new(workspace_id);
    reg.enroll(MachineRecord {
        machine_id: mid.clone(),
        key_id: signer.key_id().to_owned(),
        public_key: signer.public_key_b64(),
        label: Some(machine_label.to_owned()),
        enrolled_at: "2026-12-10T03:00:00Z".to_owned(),
        revoked_at: None,
        revoke_reason: None,
    })
    .unwrap();
    let mut branches = BTreeMap::new();
    branches.insert(
        "main".to_owned(),
        SyncBranchSnapshot {
            meta: BranchMeta {
                session_id: "2026-12-10-001".to_owned(),
                parent_session: None,
                branch: "main".to_owned(),
                parent_branch: None,
                fork_seq: None,
                anchor_hash: GENESIS_HASH.to_owned(),
                relocated_from_branch: None,
                relocated_through_seq: None,
            },
            events: Vec::new(),
        },
    );
    let mut sessions = BTreeMap::new();
    sessions.insert(
        "2026-12-10-001".to_owned(),
        SyncSessionSnapshot {
            session_id: "2026-12-10-001".to_owned(),
            branches,
        },
    );
    let payload = SyncBundlePayload {
        schema_version: SCHEMA_VERSION_V1,
        workspace_id: workspace_id.to_owned(),
        head: SyncHeadPointer {
            session_id: "2026-12-10-001".to_owned(),
            default_branch: "main".to_owned(),
        },
        machines: reg,
        sessions,
    };
    let (_hdr, wire) = seal_sync_bundle(
        &payload,
        master_key,
        signer,
        ulid::Ulid::new().to_string(),
        "2026-12-10T03:00:00Z".to_owned(),
    )
    .unwrap();
    wire
}

struct TestRig {
    _relay_dir: TempDir,
    _ws_dir: TempDir,
    _ks_a_dir: TempDir,
    _ks_b_dir: TempDir,
    addr: SocketAddr,
    hub: Arc<RelayEventHub>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
    ws_id: String,
    root: Ed25519RootSigner,
    signer_a: Ed25519EventSigner,
    signer_b: Ed25519EventSigner,
    e2ee_key: Zeroizing<[u8; 32]>,
    now_unix: u64,
}

impl TestRig {
    fn start(
        quota_bytes: u64,
        request_timeout: Duration,
        sse_heartbeat: Duration,
        max_conns: usize,
        max_sse_conns: usize,
    ) -> Self {
        let relay_dir = TempDir::new().unwrap();
        let ws_dir = TempDir::new().unwrap();
        let ks_a_dir = TempDir::new().unwrap();
        let ks_b_dir = TempDir::new().unwrap();
        let ws_id = ulid::Ulid::new().to_string();
        let now_unix = 1_765_335_600u64;

        let ks_a =
            FileKeystore::open_for_workspace(ks_a_dir.path().join("ks"), ws_dir.path()).unwrap();
        let (root, _) = ks_a.init_or_load_root_key(&ws_id, None).unwrap();
        let e2ee_key = ks_a.create_workspace_key(&ws_id, None).unwrap();
        let (signer_a, _) = ks_a.load_or_create_device(Some("machine-alpha")).unwrap();

        let ks_b =
            FileKeystore::open_for_workspace(ks_b_dir.path().join("ks"), ws_dir.path()).unwrap();
        let (signer_b, _) = ks_b.load_or_create_device(Some("machine-beta")).unwrap();

        let store = FileRelayStore::open(relay_dir.path().join("relay"), quota_bytes).unwrap();
        let svc = RelayService::new(store, Ed25519RelayAuthVerifier, FixedClock::new(now_unix));
        svc.bootstrap_workspace(&ws_id, &root.public_key_b64())
            .unwrap();

        let mut cfg = RelayServerConfig::new("127.0.0.1:0".parse().unwrap(), request_timeout);
        cfg.sse_heartbeat = sse_heartbeat;
        cfg.max_conns = max_conns;
        cfg.max_sse_conns = max_sse_conns;

        let server = RelayServer::bind(svc, cfg).unwrap();
        let addr = server.local_addr();
        let hub = server.hub();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_clone = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            server.run(stop_clone).expect("relay server run");
        });

        Self {
            _relay_dir: relay_dir,
            _ws_dir: ws_dir,
            _ks_a_dir: ks_a_dir,
            _ks_b_dir: ks_b_dir,
            addr,
            hub,
            stop,
            handle: Some(handle),
            ws_id,
            root,
            signer_a,
            signer_b,
            e2ee_key,
            now_unix,
        }
    }

    fn enroll_machine(&self, signer: &Ed25519EventSigner, admin_seq: u64, label: &str) -> HttpResp {
        let path = relay_admin_path(&self.ws_id);
        let mutation = RelayAdminMutation::EnrollMachine {
            machine_id: signer.machine_id().unwrap().to_owned(),
            key_id: signer.key_id().to_owned(),
            public_key: signer.public_key_b64(),
            label: Some(label.to_owned()),
        };
        let body = serde_json::to_vec(&mutation).unwrap();
        let auth = sign_relay_request_root(
            &self.root,
            "POST",
            &path,
            self.now_unix,
            Some(admin_seq),
            &body,
        )
        .unwrap();
        let raw = build_signed_request("POST", &path, &auth, &body);
        send_raw_http(self.addr, &raw)
    }

    fn revoke_machine(&self, machine_id: &str, admin_seq: u64, reason: &str) -> HttpResp {
        let path = relay_admin_path(&self.ws_id);
        let mutation = RelayAdminMutation::RevokeMachine {
            machine_id: machine_id.to_owned(),
            reason: reason.to_owned(),
        };
        let body = serde_json::to_vec(&mutation).unwrap();
        let auth = sign_relay_request_root(
            &self.root,
            "POST",
            &path,
            self.now_unix,
            Some(admin_seq),
            &body,
        )
        .unwrap();
        let raw = build_signed_request("POST", &path, &auth, &body);
        send_raw_http(self.addr, &raw)
    }

    fn push_snapshot(
        &self,
        signer: &Ed25519EventSigner,
        target_mid: &str,
        snapshot_seq: u64,
        wire: &[u8],
    ) -> HttpResp {
        let path = relay_snapshot_path(&self.ws_id, target_mid);
        let auth = sign_relay_request_machine(
            signer,
            &self.ws_id,
            "PUT",
            &path,
            self.now_unix,
            Some(snapshot_seq),
            wire,
        )
        .unwrap();
        let raw = build_signed_request("PUT", &path, &auth, wire);
        send_raw_http(self.addr, &raw)
    }

    fn shutdown(mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            h.join().expect("join relay server");
        }
    }
}

impl Drop for TestRig {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

#[test]
fn o1_health_and_http_framing_hardening() {
    // Verify static 503 Content-Length matches body bytes exactly.
    let parsed_503 = parse_http_response(STATIC_503_RESPONSE);
    assert_eq!(parsed_503.status, 503);
    assert_eq!(parsed_503.body, STATIC_503_BODY.as_bytes());
    assert_eq!(
        parsed_503.headers.get("content-length").map(String::as_str),
        Some(STATIC_503_BODY.len().to_string().as_str())
    );

    let rig = TestRig::start(
        DEFAULT_RELAY_QUOTA_BYTES,
        Duration::from_secs(1),
        Duration::from_millis(200),
        8,
        4,
    );

    // 1. Minimal unauthenticated health check (zero workspace metadata)
    let health = send_raw_http(
        rig.addr,
        b"GET /v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
    );
    assert_eq!(health.status, 200);
    assert_eq!(
        health.headers.get("connection").map(String::as_str),
        Some("close")
    );
    let json: serde_json::Value = serde_json::from_slice(&health.body).unwrap();
    assert_eq!(json["status"], "ok");
    assert_eq!(json["protocol_version"], 1);
    assert!(json.as_object().unwrap().len() == 2);

    // 2. Method not allowed / Not found / HTTP/1.0 / Missing Host / Query string
    assert_eq!(
        send_raw_http(
            rig.addr,
            b"POST /v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\n\r\n"
        )
        .status,
        405
    );
    assert_eq!(
        send_raw_http(
            rig.addr,
            b"GET /v1/unknown HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
        )
        .status,
        404
    );
    assert_eq!(
        send_raw_http(
            rig.addr,
            b"GET /v1/health HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n"
        )
        .status,
        400
    );
    assert_eq!(
        send_raw_http(rig.addr, b"GET /v1/health HTTP/1.1\r\n\r\n").status,
        400
    );
    assert_eq!(
        send_raw_http(
            rig.addr,
            b"GET /v1/health?x=1 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
        )
        .status,
        400
    );

    // 3. Header byte flood (> 8 KiB) -> 431
    let huge_val = "a".repeat(8_200);
    let huge_req =
        format!("GET /v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Pad: {huge_val}\r\n\r\n");
    assert_eq!(send_raw_http(rig.addr, huge_req.as_bytes()).status, 431);

    // 4. Header count flood (> 32 headers) -> 431
    let mut many_headers = String::from("GET /v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\n");
    for i in 0..33 {
        many_headers.push_str(&format!("X-H-{i}: v\r\n"));
    }
    many_headers.push_str("\r\n");
    assert_eq!(send_raw_http(rig.addr, many_headers.as_bytes()).status, 431);

    // 5. Transfer-Encoding -> 501; Expect -> 417; duplicate Content-Length / X-Arlog-Signature -> 400
    assert_eq!(
        send_raw_http(
            rig.addr,
            b"GET /v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n"
        )
        .status,
        501
    );
    assert_eq!(
        send_raw_http(
            rig.addr,
            b"GET /v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\nExpect: 100-continue\r\n\r\n"
        )
        .status,
        417
    );
    assert_eq!(
        send_raw_http(
            rig.addr,
            b"GET /v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n"
        )
        .status,
        400
    );
    assert_eq!(
        send_raw_http(
            rig.addr,
            format!(
                "GET {} HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Arlog-Signature: a\r\nX-Arlog-Signature: b\r\n\r\n",
                relay_slots_path(&rig.ws_id)
            )
            .as_bytes()
        )
        .status,
        400
    );

    // 6. Missing Content-Length on PUT -> 411; Oversized Content-Length (64 MiB + 1) -> 413 without sending body
    let snap_path = relay_snapshot_path(&rig.ws_id, "machine-alpha");
    assert_eq!(
        send_raw_http(
            rig.addr,
            format!("PUT {snap_path} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").as_bytes()
        )
        .status,
        411
    );
    assert_eq!(
        send_raw_http(
            rig.addr,
            format!(
                "PUT {snap_path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 67108865\r\n\r\n"
            )
            .as_bytes()
        )
        .status,
        413
    );
    let admin_path = relay_admin_path(&rig.ws_id);
    assert_eq!(
        send_raw_http(
            rig.addr,
            format!(
                "POST {admin_path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 262145\r\n\r\n"
            )
            .as_bytes()
        )
        .status,
        413
    );

    // 7. Slow/stalled body exceeds 1s request_timeout -> 408 Request Timeout
    assert_eq!(rig.enroll_machine(&rig.signer_a, 1, "Alpha").status, 200);
    let dummy_body = vec![b'x'; 200];
    let auth = sign_relay_request_machine(
        &rig.signer_a,
        &rig.ws_id,
        "PUT",
        &snap_path,
        rig.now_unix,
        Some(1),
        &dummy_body,
    )
    .unwrap();
    let full_req = build_signed_request("PUT", &snap_path, &auth, &dummy_body);
    let partial_req = &full_req[..full_req.len() - 190]; // withhold 190 bytes
    let mut stalled = TcpStream::connect(rig.addr).unwrap();
    stalled
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stalled.write_all(partial_req).unwrap();
    stalled.flush().unwrap();
    let mut stalled_resp = Vec::new();
    stalled.read_to_end(&mut stalled_resp).unwrap();
    assert_eq!(parse_http_response(&stalled_resp).status, 408);

    rig.shutdown();
}

#[test]
fn o2_end_to_end_signed_http_rpc() {
    let rig = TestRig::start(
        DEFAULT_RELAY_QUOTA_BYTES,
        Duration::from_secs(5),
        Duration::from_millis(200),
        8,
        4,
    );

    // Enroll Machine A via root POST .../admin
    let enroll = rig.enroll_machine(&rig.signer_a, 1, "Alpha Workstation");
    assert_eq!(enroll.status, 200);
    let enroll_json: serde_json::Value = serde_json::from_slice(&enroll.body).unwrap();
    assert_eq!(enroll_json["workspace_id"], rig.ws_id);
    assert_eq!(enroll_json["admin_seq"], 1);
    assert_eq!(enroll_json["enrolled_machines"], 1);
    assert_eq!(enroll_json["revoked_machines"], 0);

    // Push valid ARLOGBN2 snapshot from Machine A
    let wire = make_bundle(
        &rig.ws_id,
        &rig.signer_a,
        &rig.e2ee_key,
        "Alpha Workstation",
    );
    let push = rig.push_snapshot(&rig.signer_a, "machine-alpha", 1, &wire);
    assert_eq!(push.status, 200);
    let notif: RelayNotification = serde_json::from_slice(&push.body).unwrap();
    assert_eq!(notif.workspace_id, rig.ws_id);
    assert_eq!(notif.machine_id, "machine-alpha");
    assert_eq!(notif.snapshot_seq, 1);
    assert_eq!(notif.size_bytes, wire.len() as u64);

    // List slots via GET .../slots
    let slots_path = relay_slots_path(&rig.ws_id);
    let slots_auth = sign_relay_request_machine(
        &rig.signer_a,
        &rig.ws_id,
        "GET",
        &slots_path,
        rig.now_unix,
        None,
        &[],
    )
    .unwrap();
    let slots_resp = send_raw_http(
        rig.addr,
        &build_signed_request("GET", &slots_path, &slots_auth, &[]),
    );
    assert_eq!(slots_resp.status, 200);
    let slots_json: serde_json::Value = serde_json::from_slice(&slots_resp.body).unwrap();
    assert_eq!(slots_json["slots"].as_array().unwrap().len(), 1);
    assert_eq!(slots_json["slots"][0]["machine_id"], "machine-alpha");
    assert_eq!(slots_json["slots"][0]["snapshot_seq"], 1);

    // Pull snapshot via GET .../snapshots/machine-alpha
    let pull_path = relay_snapshot_path(&rig.ws_id, "machine-alpha");
    let pull_auth = sign_relay_request_machine(
        &rig.signer_a,
        &rig.ws_id,
        "GET",
        &pull_path,
        rig.now_unix,
        None,
        &[],
    )
    .unwrap();
    let pull_resp = send_raw_http(
        rig.addr,
        &build_signed_request("GET", &pull_path, &pull_auth, &[]),
    );
    assert_eq!(pull_resp.status, 200);
    assert_eq!(pull_resp.body, wire);
    assert_eq!(
        pull_resp
            .headers
            .get(&HEADER_SNAPSHOT_SEQ.to_ascii_lowercase())
            .map(String::as_str),
        Some("1")
    );
    assert_eq!(
        pull_resp
            .headers
            .get(&HEADER_BUNDLE_ID.to_ascii_lowercase())
            .map(String::as_str),
        Some(notif.bundle_id.as_str())
    );
    assert_eq!(
        pull_resp
            .headers
            .get(&HEADER_BODY_SHA.to_ascii_lowercase())
            .map(String::as_str),
        Some(notif.blake3_hex.as_str())
    );

    rig.shutdown();
}

#[test]
fn o3_auth_replay_slot_isolation_and_quota_over_http() {
    let rig = TestRig::start(
        MIN_RELAY_QUOTA_BYTES,
        Duration::from_secs(5),
        Duration::from_millis(200),
        8,
        4,
    );
    assert_eq!(rig.enroll_machine(&rig.signer_a, 1, "Alpha").status, 200);
    assert_eq!(rig.enroll_machine(&rig.signer_b, 2, "Beta").status, 200);

    // 1. Missing auth headers -> 401
    let slots_path = relay_slots_path(&rig.ws_id);
    assert_eq!(
        send_raw_http(
            rig.addr,
            format!("GET {slots_path} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").as_bytes()
        )
        .status,
        401
    );

    // 2. Bad signature -> 401
    let mut bad_auth = sign_relay_request_machine(
        &rig.signer_a,
        &rig.ws_id,
        "GET",
        &slots_path,
        rig.now_unix,
        None,
        &[],
    )
    .unwrap();
    let flip = if bad_auth.signature_b64.ends_with('A') {
        'B'
    } else {
        'A'
    };
    bad_auth.signature_b64.pop();
    bad_auth.signature_b64.push(flip);
    assert_eq!(
        send_raw_http(
            rig.addr,
            &build_signed_request("GET", &slots_path, &bad_auth, &[])
        )
        .status,
        401
    );

    // 3. Stale timestamp (|skew| == 301s) -> 401 REPLAY_REJECTED
    let stale_auth = sign_relay_request_machine(
        &rig.signer_a,
        &rig.ws_id,
        "GET",
        &slots_path,
        rig.now_unix - 301,
        None,
        &[],
    )
    .unwrap();
    let stale_resp = send_raw_http(
        rig.addr,
        &build_signed_request("GET", &slots_path, &stale_auth, &[]),
    );
    assert_eq!(stale_resp.status, 401);
    let stale_json: serde_json::Value = serde_json::from_slice(&stale_resp.body).unwrap();
    assert_eq!(stale_json["code"], "REPLAY_REJECTED");

    // 4. Non-monotonic admin_seq (replaying seq 2) -> 409
    assert_eq!(rig.enroll_machine(&rig.signer_a, 2, "Alpha").status, 409);

    // 5. Machine A pushing to Machine B's slot -> 403
    let wire_a = make_bundle(&rig.ws_id, &rig.signer_a, &rig.e2ee_key, "Alpha");
    assert_eq!(
        rig.push_snapshot(&rig.signer_a, "machine-beta", 1, &wire_a)
            .status,
        403
    );

    // 6. Machine A calling POST .../admin -> 403
    let admin_path = relay_admin_path(&rig.ws_id);
    let revoke_body = serde_json::to_vec(&RelayAdminMutation::RevokeMachine {
        machine_id: "machine-beta".to_owned(),
        reason: "hijack".to_owned(),
    })
    .unwrap();
    let rogue_admin_auth = sign_relay_request_machine(
        &rig.signer_a,
        &rig.ws_id,
        "POST",
        &admin_path,
        rig.now_unix,
        Some(3),
        &revoke_body,
    )
    .unwrap();
    assert_eq!(
        send_raw_http(
            rig.addr,
            &build_signed_request("POST", &admin_path, &rogue_admin_auth, &revoke_body)
        )
        .status,
        403
    );

    // 7. Valid push at seq 1, then non-monotonic seq 1 and seq 0 -> 409
    assert_eq!(
        rig.push_snapshot(&rig.signer_a, "machine-alpha", 1, &wire_a)
            .status,
        200
    );
    assert_eq!(
        rig.push_snapshot(&rig.signer_a, "machine-alpha", 1, &wire_a)
            .status,
        409
    );
    assert_eq!(
        rig.push_snapshot(&rig.signer_a, "machine-alpha", 0, &wire_a)
            .status,
        409
    );

    // 8. Quota exceeded (> 1 MiB) -> 507 QUOTA_EXCEEDED, leaving slot A intact
    // Build a valid ARLOGBN2 bundle exceeding 1 MiB using a large event payload.
    let big_wire = make_oversized_quota_bundle(&rig.ws_id, &rig.signer_b, &rig.e2ee_key);
    assert!(big_wire.len() as u64 > MIN_RELAY_QUOTA_BYTES);
    let quota_resp = rig.push_snapshot(&rig.signer_b, "machine-beta", 1, &big_wire);
    assert_eq!(quota_resp.status, 507);
    let quota_json: serde_json::Value = serde_json::from_slice(&quota_resp.body).unwrap();
    assert_eq!(quota_json["code"], "QUOTA_EXCEEDED");

    // Prior slot A must still be intact
    let pull_path = relay_snapshot_path(&rig.ws_id, "machine-alpha");
    let pull_auth = sign_relay_request_machine(
        &rig.signer_a,
        &rig.ws_id,
        "GET",
        &pull_path,
        rig.now_unix,
        None,
        &[],
    )
    .unwrap();
    let pull_resp = send_raw_http(
        rig.addr,
        &build_signed_request("GET", &pull_path, &pull_auth, &[]),
    );
    assert_eq!(pull_resp.status, 200);
    assert_eq!(pull_resp.body, wire_a);

    rig.shutdown();
}

fn make_oversized_quota_bundle(
    workspace_id: &str,
    signer: &Ed25519EventSigner,
    master_key: &Zeroizing<[u8; 32]>,
) -> Vec<u8> {
    use arlog::core::domain::{Event, EventDetail};

    let mid = signer.machine_id().unwrap().to_owned();
    let mut reg = MachineRegistry::new(workspace_id);
    reg.enroll(MachineRecord {
        machine_id: mid.clone(),
        key_id: signer.key_id().to_owned(),
        public_key: signer.public_key_b64(),
        label: Some("Beta".to_owned()),
        enrolled_at: "2026-12-10T03:00:00Z".to_owned(),
        revoked_at: None,
        revoke_reason: None,
    })
    .unwrap();

    // Generate enough events so the encrypted ARLOGBN2 bundle exceeds 1 MiB.
    let mut events = Vec::new();
    let mut prev_hash = GENESIS_HASH.to_owned();
    let mut seed: u64 = 0x9E37_79B9_7F4A_7C15;
    for seq in 1..=60u64 {
        let mut reason = String::with_capacity(20_000);
        for _ in 0..2_500 {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            reason.push_str(&format!("{:08x}", (seed >> 32) as u32));
        }
        let hash = blake3::hash(reason.as_bytes()).to_hex().to_string();
        let ev = Event {
            schema_version: SCHEMA_VERSION_V1,
            id: ulid::Ulid::new().to_string(),
            seq,
            ts: "2026-12-10T03:00:00Z".to_owned(),
            session: "2026-12-10-001".to_owned(),
            branch: "main".to_owned(),
            actor: "human".to_owned(),
            model_id: None,
            machine_id: Some(mid.clone()),
            attestation: None,
            prev_hash: prev_hash.clone(),
            hash: hash.clone(),
            detail: EventDetail::Rationale {
                task: Some("quota-test".to_owned()),
                decision: format!("step-{seq}"),
                reason,
            },
        };
        prev_hash = hash;
        events.push(ev);
    }

    let mut branches = BTreeMap::new();
    branches.insert(
        "main".to_owned(),
        SyncBranchSnapshot {
            meta: BranchMeta {
                session_id: "2026-12-10-001".to_owned(),
                parent_session: None,
                branch: "main".to_owned(),
                parent_branch: None,
                fork_seq: None,
                anchor_hash: GENESIS_HASH.to_owned(),
                relocated_from_branch: None,
                relocated_through_seq: None,
            },
            events,
        },
    );
    let mut sessions = BTreeMap::new();
    sessions.insert(
        "2026-12-10-001".to_owned(),
        SyncSessionSnapshot {
            session_id: "2026-12-10-001".to_owned(),
            branches,
        },
    );
    let payload = SyncBundlePayload {
        schema_version: SCHEMA_VERSION_V1,
        workspace_id: workspace_id.to_owned(),
        head: SyncHeadPointer {
            session_id: "2026-12-10-001".to_owned(),
            default_branch: "main".to_owned(),
        },
        machines: reg,
        sessions,
    };
    let (_hdr, wire) = seal_sync_bundle(
        &payload,
        master_key,
        signer,
        ulid::Ulid::new().to_string(),
        "2026-12-10T03:00:00Z".to_owned(),
    )
    .unwrap();
    wire
}

fn open_sse_stream(
    addr: SocketAddr,
    ws_id: &str,
    signer: &Ed25519EventSigner,
    now_unix: u64,
) -> (u16, BufReader<TcpStream>) {
    let path = relay_events_path(ws_id);
    let auth =
        sign_relay_request_machine(signer, ws_id, "GET", &path, now_unix, None, &[]).unwrap();
    let raw = build_signed_request("GET", &path, &auth, &[]);
    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    stream.write_all(&raw).unwrap();
    stream.flush().unwrap();

    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    reader.read_line(&mut status_line).unwrap();
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    // Consume headers until blank CRLF line
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).unwrap();
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
    }
    (status, reader)
}

#[test]
fn o4_sse_live_push_heartbeat_resync_and_instant_revocation_eviction() {
    let rig = TestRig::start(
        DEFAULT_RELAY_QUOTA_BYTES,
        Duration::from_secs(5),
        Duration::from_millis(150),
        8,
        4,
    );
    assert_eq!(rig.enroll_machine(&rig.signer_a, 1, "Alpha").status, 200);
    assert_eq!(rig.enroll_machine(&rig.signer_b, 2, "Beta").status, 200);

    // Machine B subscribes to SSE
    let (status, mut sse) = open_sse_stream(rig.addr, &rig.ws_id, &rig.signer_b, rig.now_unix);
    assert_eq!(status, 200);

    // 1. Initial `: connected` comment
    let mut line = String::new();
    sse.read_line(&mut line).unwrap();
    assert_eq!(line, ": connected\n");
    line.clear();
    sse.read_line(&mut line).unwrap();
    assert_eq!(line, "\n");

    // 2. Idle heartbeat `: keepalive` within ~150ms
    line.clear();
    sse.read_line(&mut line).unwrap();
    assert_eq!(line, ": keepalive\n");
    line.clear();
    sse.read_line(&mut line).unwrap();
    assert_eq!(line, "\n");

    // 3. Machine A pushes snapshot -> Machine B receives `event: snapshot` promptly
    let wire = make_bundle(&rig.ws_id, &rig.signer_a, &rig.e2ee_key, "Alpha");
    let push_start = Instant::now();
    assert_eq!(
        rig.push_snapshot(&rig.signer_a, "machine-alpha", 1, &wire)
            .status,
        200
    );

    let mut saw_event = false;
    while push_start.elapsed() < Duration::from_secs(2) {
        line.clear();
        sse.read_line(&mut line).unwrap();
        if line.starts_with(": keepalive") || line == "\n" {
            continue;
        }
        if line.starts_with("id: ") {
            let mut ev_line = String::new();
            let mut data_line = String::new();
            let mut blank = String::new();
            sse.read_line(&mut ev_line).unwrap();
            sse.read_line(&mut data_line).unwrap();
            sse.read_line(&mut blank).unwrap();
            assert_eq!(ev_line, "event: snapshot\n");
            let json_str = data_line.strip_prefix("data: ").unwrap().trim();
            let notif: RelayNotification = serde_json::from_str(json_str).unwrap();
            assert_eq!(notif.machine_id, "machine-alpha");
            assert_eq!(notif.snapshot_seq, 1);
            saw_event = true;
            break;
        }
    }
    assert!(saw_event, "expected SSE snapshot event within 2s");
    assert_eq!(rig.hub.current_cursor(&rig.ws_id), 1);

    // 4. Hub lag boundary: 64 events -> Events(64); 65 events -> Lagged (`event: resync` trigger)
    let unit_hub = RelayEventHub::new();
    let stop_false = AtomicBool::new(false);
    let mut c64 = unit_hub.current_cursor(&rig.ws_id);
    for seq in 1..=(MAX_RELAY_SSE_RING_EVENTS as u64) {
        unit_hub.publish_snapshot(RelayNotification {
            workspace_id: rig.ws_id.clone(),
            machine_id: "machine-alpha".to_owned(),
            snapshot_seq: seq,
            bundle_id: format!("B{seq}"),
            size_bytes: 100,
            blake3_hex: "0".repeat(64),
            updated_at: "2026-12-10T03:00:00Z".to_owned(),
        });
    }
    match unit_hub.wait_next(
        &rig.ws_id,
        Some("machine-beta"),
        &mut c64,
        Duration::from_millis(50),
        &stop_false,
    ) {
        HubWaitOutcome::Events(batch) => assert_eq!(batch.len(), MAX_RELAY_SSE_RING_EVENTS),
        other => panic!("expected 64 events, got {other:?}"),
    }
    let mut lagged_cursor = 0u64;
    unit_hub.publish_snapshot(RelayNotification {
        workspace_id: rig.ws_id.clone(),
        machine_id: "machine-alpha".to_owned(),
        snapshot_seq: 65,
        bundle_id: "B65".to_owned(),
        size_bytes: 100,
        blake3_hex: "0".repeat(64),
        updated_at: "2026-12-10T03:00:00Z".to_owned(),
    });
    assert_eq!(
        unit_hub.wait_next(
            &rig.ws_id,
            Some("machine-beta"),
            &mut lagged_cursor,
            Duration::from_millis(50),
            &stop_false,
        ),
        HubWaitOutcome::Lagged
    );
    assert_eq!(lagged_cursor, 65);

    // Also verify HTTP SSE emits `event: resync` when >64 events are published while reader pauses
    // Publish directly into `rig.hub` in a tight burst of 70 events while SSE is busy/between reads.
    // To deterministically hit lag over TCP, we can also check hub-driven revocation next.
    let revoke_start = Instant::now();
    assert_eq!(
        rig.revoke_machine("machine-beta", 3, "compromised laptop")
            .status,
        200
    );

    // Machine B's open SSE stream must close promptly (EOF)
    let mut eof = false;
    while revoke_start.elapsed() < Duration::from_secs(2) {
        line.clear();
        match sse.read_line(&mut line) {
            Ok(0) => {
                eof = true;
                break;
            }
            Ok(_) => continue,
            Err(_) => {
                eof = true;
                break;
            }
        }
    }
    assert!(eof, "revoked machine SSE stream must close promptly");

    // Reconnecting Machine B must fail with 403 Forbidden
    let (reconn_status, _reader) =
        open_sse_stream(rig.addr, &rig.ws_id, &rig.signer_b, rig.now_unix);
    assert_eq!(reconn_status, 403);

    rig.shutdown();
}

#[test]
fn o5_concurrency_permits_and_rpc_reservation() {
    let rig = TestRig::start(
        DEFAULT_RELAY_QUOTA_BYTES,
        Duration::from_secs(5),
        Duration::from_millis(200),
        4, // total max conns
        2, // SSE sub-cap (reserves 2 permits for RPC/admin)
    );
    assert_eq!(rig.enroll_machine(&rig.signer_a, 1, "Alpha").status, 200);
    assert_eq!(rig.enroll_machine(&rig.signer_b, 2, "Beta").status, 200);

    // Open 2 SSE streams -> both succeed (200)
    let (s1, mut sse1) = open_sse_stream(rig.addr, &rig.ws_id, &rig.signer_a, rig.now_unix);
    assert_eq!(s1, 200);
    let mut discard = String::new();
    sse1.read_line(&mut discard).unwrap();

    let (s2, mut sse2) = open_sse_stream(rig.addr, &rig.ws_id, &rig.signer_b, rig.now_unix);
    assert_eq!(s2, 200);
    discard.clear();
    sse2.read_line(&mut discard).unwrap();

    // 3rd SSE stream exceeds max_sse_conns (2) -> 503 Service Unavailable
    let (s3, _) = open_sse_stream(rig.addr, &rig.ws_id, &rig.signer_a, rig.now_unix);
    assert_eq!(s3, 503);

    // Reserved RPC/admin permits remain available while SSE cap is saturated!
    let health = send_raw_http(
        rig.addr,
        b"GET /v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
    );
    assert_eq!(health.status, 200);
    let slots_path = relay_slots_path(&rig.ws_id);
    let slots_auth = sign_relay_request_machine(
        &rig.signer_a,
        &rig.ws_id,
        "GET",
        &slots_path,
        rig.now_unix,
        None,
        &[],
    )
    .unwrap();
    assert_eq!(
        send_raw_http(
            rig.addr,
            &build_signed_request("GET", &slots_path, &slots_auth, &[])
        )
        .status,
        200
    );

    // Saturate the remaining 2 total permits with idle TCP sockets -> 5th conn gets 503 immediately
    let _stall1 = TcpStream::connect(rig.addr).unwrap();
    let _stall2 = TcpStream::connect(rig.addr).unwrap();
    // Wait briefly for accept loop to accept stall1 & stall2
    thread::sleep(Duration::from_millis(100));
    let overflow = send_raw_http(
        rig.addr,
        b"GET /v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
    );
    assert_eq!(overflow.status, 503);

    // Drop stalled sockets and one SSE stream; once heartbeat/disconnect frees guard, new SSE succeeds
    drop(_stall1);
    drop(_stall2);
    drop(sse1);
    // Wait past one 200ms heartbeat so sse1 detects broken pipe and drops SseGuard
    thread::sleep(Duration::from_millis(450));

    let (s4, _sse4) = open_sse_stream(rig.addr, &rig.ws_id, &rig.signer_a, rig.now_unix);
    assert_eq!(s4, 200);

    drop(sse2);
    drop(_sse4);
    rig.shutdown();
}

#[test]
fn o6_graceful_shutdown_lock_release_and_cli_smoke() {
    let relay_dir = TempDir::new().unwrap();
    let ws_dir = TempDir::new().unwrap();
    let ks_dir = TempDir::new().unwrap();
    let ws_id = ulid::Ulid::new().to_string();
    let now_unix = 1_765_335_600u64;

    let ks = FileKeystore::open_for_workspace(ks_dir.path().join("ks"), ws_dir.path()).unwrap();
    let (root, _) = ks.init_or_load_root_key(&ws_id, None).unwrap();
    let (signer_a, _) = ks.load_or_create_device(Some("machine-alpha")).unwrap();

    let relay_path = relay_dir.path().join("relay");
    let store = FileRelayStore::open(&relay_path, DEFAULT_RELAY_QUOTA_BYTES).unwrap();
    let svc = RelayService::new(store, Ed25519RelayAuthVerifier, FixedClock::new(now_unix));
    svc.bootstrap_workspace(&ws_id, &root.public_key_b64())
        .unwrap();

    let mut cfg = RelayServerConfig::new("127.0.0.1:0".parse().unwrap(), Duration::from_secs(5));
    cfg.sse_heartbeat = Duration::from_secs(30); // long heartbeat to verify instant condvar wakeup!
    let server = RelayServer::bind(svc, cfg).unwrap();
    let addr = server.local_addr();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_clone = Arc::clone(&stop);
    let handle = thread::spawn(move || {
        server.run(stop_clone).unwrap();
    });

    // Enroll Machine A & open SSE stream with 30s heartbeat
    let path = relay_admin_path(&ws_id);
    let body = serde_json::to_vec(&RelayAdminMutation::EnrollMachine {
        machine_id: "machine-alpha".to_owned(),
        key_id: signer_a.key_id().to_owned(),
        public_key: signer_a.public_key_b64(),
        label: None,
    })
    .unwrap();
    let auth = sign_relay_request_root(&root, "POST", &path, now_unix, Some(1), &body).unwrap();
    assert_eq!(
        send_raw_http(addr, &build_signed_request("POST", &path, &auth, &body)).status,
        200
    );

    let (status, mut sse) = open_sse_stream(addr, &ws_id, &signer_a, now_unix);
    assert_eq!(status, 200);
    let mut line = String::new();
    sse.read_line(&mut line).unwrap();
    assert_eq!(line, ": connected\n");

    // Signal stop -> must wake SSE immediately and exit well under 1s, releasing relay.lock
    let t0 = Instant::now();
    stop.store(true, Ordering::Release);
    handle.join().expect("server exits cleanly");
    assert!(
        t0.elapsed() < Duration::from_secs(1),
        "shutdown took {:?}, expected < 1s",
        t0.elapsed()
    );

    // Reopening FileRelayStore immediately must succeed (proving relay.lock is unlocked)
    let reopened = FileRelayStore::open(&relay_path, DEFAULT_RELAY_QUOTA_BYTES);
    assert!(
        reopened.is_ok(),
        "relay.lock should be released on shutdown"
    );
    drop(reopened);

    // CLI smoke: invalid --bind, --timeout 0, --timeout 61, and disallowed --workspace fail cleanly
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run_cli(
        [
            "arlog",
            "serve",
            "run",
            "--data-dir",
            relay_path.to_str().unwrap(),
            "--bind",
            "not-a-socket-addr",
        ],
        ws_dir.path(),
        &mut out,
        &mut err,
    );
    assert_eq!(code, 2);

    out.clear();
    err.clear();
    let code = run_cli(
        [
            "arlog",
            "serve",
            "run",
            "--data-dir",
            relay_path.to_str().unwrap(),
            "--timeout",
            "0",
        ],
        ws_dir.path(),
        &mut out,
        &mut err,
    );
    assert_eq!(code, 2);

    out.clear();
    err.clear();
    let code = run_cli(
        [
            "arlog",
            "serve",
            "run",
            "--data-dir",
            relay_path.to_str().unwrap(),
            "--timeout",
            "61",
        ],
        ws_dir.path(),
        &mut out,
        &mut err,
    );
    assert_eq!(code, 2);

    out.clear();
    err.clear();
    let code = run_cli(
        [
            "arlog",
            "--workspace",
            ws_dir.path().to_str().unwrap(),
            "serve",
            "run",
            "--data-dir",
            relay_path.to_str().unwrap(),
        ],
        ws_dir.path(),
        &mut out,
        &mut err,
    );
    assert_eq!(code, 2);
}

#[test]
fn rt_high1_preauth_rejects_64mib_body_and_forged_admin_before_body_read() {
    let rig = TestRig::start(
        DEFAULT_RELAY_QUOTA_BYTES,
        Duration::from_secs(5),
        Duration::from_millis(200),
        8,
        4,
    );
    assert_eq!(rig.enroll_machine(&rig.signer_a, 1, "Alpha").status, 200);
    assert_eq!(rig.enroll_machine(&rig.signer_b, 2, "Beta").status, 200);
    assert_eq!(
        rig.revoke_machine("machine-beta", 3, "compromised").status,
        200
    );

    // 1. Forged signature + Content-Length: 64 MiB + ZERO body bytes -> immediate 401 (no 5s stall!)
    let snap_path = relay_snapshot_path(&rig.ws_id, "machine-alpha");
    let mut forged = sign_relay_request_machine(
        &rig.signer_a,
        &rig.ws_id,
        "PUT",
        &snap_path,
        rig.now_unix,
        Some(1),
        b"dummy",
    )
    .unwrap();
    let flip = if forged.signature_b64.ends_with('A') {
        'B'
    } else {
        'A'
    };
    forged.signature_b64.pop();
    forged.signature_b64.push(flip);

    let mut req =
        format!("PUT {snap_path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 67108864\r\n");
    for (k, v) in format_auth_headers(&forged) {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n"); // send 0 of 67,108,864 body bytes!

    let t0 = Instant::now();
    let resp = send_raw_http(rig.addr, req.as_bytes());
    assert_eq!(resp.status, 401);
    assert!(
        t0.elapsed() < Duration::from_secs(1),
        "pre-auth rejection must not wait for 64 MiB body; took {:?}",
        t0.elapsed()
    );

    // 2. Revoked machine + Content-Length: 64 MiB + 0 body bytes -> immediate 403
    let snap_b = relay_snapshot_path(&rig.ws_id, "machine-beta");
    let rev_auth = sign_relay_request_machine(
        &rig.signer_b,
        &rig.ws_id,
        "PUT",
        &snap_b,
        rig.now_unix,
        Some(1),
        b"dummy",
    )
    .unwrap();
    let mut rev_req =
        format!("PUT {snap_b} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 67108864\r\n");
    for (k, v) in format_auth_headers(&rev_auth) {
        rev_req.push_str(&format!("{k}: {v}\r\n"));
    }
    rev_req.push_str("\r\n");
    let t1 = Instant::now();
    let rev_resp = send_raw_http(rig.addr, rev_req.as_bytes());
    assert_eq!(rev_resp.status, 403);
    assert!(t1.elapsed() < Duration::from_secs(1));

    // 3. Stale timestamp (|skew| == 301s) + 64 MiB + 0 body bytes -> immediate 401 REPLAY_REJECTED
    let stale_auth = sign_relay_request_machine(
        &rig.signer_a,
        &rig.ws_id,
        "PUT",
        &snap_path,
        rig.now_unix + 301,
        Some(1),
        b"dummy",
    )
    .unwrap();
    let mut stale_req =
        format!("PUT {snap_path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 67108864\r\n");
    for (k, v) in format_auth_headers(&stale_auth) {
        stale_req.push_str(&format!("{k}: {v}\r\n"));
    }
    stale_req.push_str("\r\n");
    let stale_resp = send_raw_http(rig.addr, stale_req.as_bytes());
    assert_eq!(stale_resp.status, 401);
    let stale_json: serde_json::Value = serde_json::from_slice(&stale_resp.body).unwrap();
    assert_eq!(stale_json["code"], "REPLAY_REJECTED");

    // 4. Forged root POST .../admin with invalid JSON -> 401 Unauthorized (NOT 400 Bad Request)
    let admin_path = relay_admin_path(&rig.ws_id);
    let garbage = b"{not valid json!!!";
    let mut bad_root = sign_relay_request_root(
        &rig.root,
        "POST",
        &admin_path,
        rig.now_unix,
        Some(4),
        garbage,
    )
    .unwrap();
    let f2 = if bad_root.signature_b64.ends_with('A') {
        'B'
    } else {
        'A'
    };
    bad_root.signature_b64.pop();
    bad_root.signature_b64.push(f2);
    let admin_resp = send_raw_http(
        rig.addr,
        &build_signed_request("POST", &admin_path, &bad_root, garbage),
    );
    assert_eq!(admin_resp.status, 401);

    rig.shutdown();
}

#[test]
fn rt_high2_slow_drip_body_slow_header_and_premature_eof() {
    let rig = TestRig::start(
        DEFAULT_RELAY_QUOTA_BYTES,
        Duration::from_secs(1),
        Duration::from_millis(200),
        8,
        4,
    );
    assert_eq!(rig.enroll_machine(&rig.signer_a, 1, "Alpha").status, 200);

    // 1. Slow-header Slowloris -> 408 within ~1s
    let mut s_hdr = TcpStream::connect(rig.addr).unwrap();
    s_hdr
        .set_read_timeout(Some(Duration::from_secs(4)))
        .unwrap();
    s_hdr.write_all(b"GET /v1/health ").unwrap();
    s_hdr.flush().unwrap();
    let mut buf = Vec::new();
    s_hdr.read_to_end(&mut buf).unwrap();
    assert_eq!(parse_http_response(&buf).status, 408);

    // 2. Slow-drip body (1 byte every 250ms across 1s overall deadline) -> 408
    let snap_path = relay_snapshot_path(&rig.ws_id, "machine-alpha");
    let body = vec![b'z'; 500];
    let auth = sign_relay_request_machine(
        &rig.signer_a,
        &rig.ws_id,
        "PUT",
        &snap_path,
        rig.now_unix,
        Some(1),
        &body,
    )
    .unwrap();
    let full = build_signed_request("PUT", &snap_path, &auth, &body);
    let head_len = full.len() - body.len();
    let mut s_drip = TcpStream::connect(rig.addr).unwrap();
    s_drip
        .set_read_timeout(Some(Duration::from_secs(4)))
        .unwrap();
    s_drip.write_all(&full[..head_len]).unwrap();
    s_drip.flush().unwrap();
    // Read the 408 response concurrently while dripping so Windows Winsock does not
    // discard buffered response bytes with WSAECONNRESET on a late client write.
    let got_response = Arc::new(AtomicBool::new(false));
    let got_response_reader = Arc::clone(&got_response);
    let mut s_drip_reader = s_drip.try_clone().unwrap();
    let drip_reader = thread::spawn(move || {
        let mut resp = Vec::new();
        let mut chunk = [0u8; 1024];
        loop {
            match s_drip_reader.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    resp.extend_from_slice(&chunk[..n]);
                    got_response_reader.store(true, Ordering::Release);
                }
                Err(_) => break,
            }
        }
        resp
    });
    let drip_start = Instant::now();
    for _ in 0..8 {
        if got_response.load(Ordering::Acquire) {
            break;
        }
        if s_drip.write_all(b"z").is_err() {
            break;
        }
        let _ = s_drip.flush();
        thread::sleep(Duration::from_millis(220));
    }
    let _ = s_drip.shutdown(std::net::Shutdown::Write);
    let drip_buf = drip_reader.join().expect("drip reader thread");
    assert_eq!(parse_http_response(&drip_buf).status, 408);
    assert!(drip_start.elapsed() < Duration::from_secs(3));

    // 3. Premature EOF mid-body -> 400 Bad Request
    let mut s_eof = TcpStream::connect(rig.addr).unwrap();
    s_eof
        .set_read_timeout(Some(Duration::from_secs(4)))
        .unwrap();
    s_eof.write_all(&full[..head_len + 10]).unwrap();
    s_eof.flush().unwrap();
    s_eof.shutdown(std::net::Shutdown::Write).unwrap();
    buf.clear();
    s_eof.read_to_end(&mut buf).unwrap();
    assert_eq!(parse_http_response(&buf).status, 400);

    rig.shutdown();
}

#[test]
fn rt_high3_shutdown_drains_idle_long_timeout_clients_and_releases_lock() {
    let relay_dir = TempDir::new().unwrap();
    let ws_dir = TempDir::new().unwrap();
    let ks_dir = TempDir::new().unwrap();
    let ws_id = ulid::Ulid::new().to_string();
    let now_unix = 1_765_335_600u64;

    let ks = FileKeystore::open_for_workspace(ks_dir.path().join("ks"), ws_dir.path()).unwrap();
    let (root, _) = ks.init_or_load_root_key(&ws_id, None).unwrap();

    let relay_path = relay_dir.path().join("relay");
    let store = FileRelayStore::open(&relay_path, DEFAULT_RELAY_QUOTA_BYTES).unwrap();
    let svc = RelayService::new(store, Ed25519RelayAuthVerifier, FixedClock::new(now_unix));
    svc.bootstrap_workspace(&ws_id, &root.public_key_b64())
        .unwrap();

    // Long 30s request_timeout!
    let cfg = RelayServerConfig::new("127.0.0.1:0".parse().unwrap(), Duration::from_secs(30));
    let server = RelayServer::bind(svc, cfg).unwrap();
    let addr = server.local_addr();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_clone = Arc::clone(&stop);
    let handle = thread::spawn(move || {
        server.run(stop_clone).unwrap();
    });

    // Open two idle TCP sockets (0 bytes sent) that would otherwise sit for 30s!
    let _idle1 = TcpStream::connect(addr).unwrap();
    let _idle2 = TcpStream::connect(addr).unwrap();
    thread::sleep(Duration::from_millis(80));

    let t0 = Instant::now();
    stop.store(true, Ordering::Release);
    handle.join().expect("server joins cleanly");
    assert!(
        t0.elapsed() < Duration::from_secs(1),
        "shutdown with idle 30s clients took {:?}, expected < 1s",
        t0.elapsed()
    );

    // relay.lock MUST already be unlocked immediately when RelayServer::run returns!
    let reopened = FileRelayStore::open(&relay_path, DEFAULT_RELAY_QUOTA_BYTES);
    assert!(
        reopened.is_ok(),
        "relay.lock must be released immediately after shutdown drain"
    );
}

#[test]
fn rt_high4_sanitized_500_no_host_path_leak_on_disk_corruption() {
    let relay_dir = TempDir::new().unwrap();
    let ws_dir = TempDir::new().unwrap();
    let ks_dir = TempDir::new().unwrap();
    let ws_id = ulid::Ulid::new().to_string();
    let now_unix = 1_765_335_600u64;

    let ks = FileKeystore::open_for_workspace(ks_dir.path().join("ks"), ws_dir.path()).unwrap();
    let (root, _) = ks.init_or_load_root_key(&ws_id, None).unwrap();
    let e2ee = ks.create_workspace_key(&ws_id, None).unwrap();
    let (signer_a, _) = ks.load_or_create_device(Some("machine-alpha")).unwrap();

    let relay_path = relay_dir.path().join("relay");
    let store = FileRelayStore::open(&relay_path, DEFAULT_RELAY_QUOTA_BYTES).unwrap();
    let svc = RelayService::new(store, Ed25519RelayAuthVerifier, FixedClock::new(now_unix));
    svc.bootstrap_workspace(&ws_id, &root.public_key_b64())
        .unwrap();

    let cfg = RelayServerConfig::new("127.0.0.1:0".parse().unwrap(), Duration::from_secs(5));
    let server = RelayServer::bind(svc, cfg).unwrap();
    let addr = server.local_addr();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_clone = Arc::clone(&stop);
    let handle = thread::spawn(move || {
        server.run(stop_clone).unwrap();
    });

    // Enroll & push snapshot
    let admin_path = relay_admin_path(&ws_id);
    let enroll_body = serde_json::to_vec(&RelayAdminMutation::EnrollMachine {
        machine_id: "machine-alpha".to_owned(),
        key_id: signer_a.key_id().to_owned(),
        public_key: signer_a.public_key_b64(),
        label: None,
    })
    .unwrap();
    let admin_auth =
        sign_relay_request_root(&root, "POST", &admin_path, now_unix, Some(1), &enroll_body)
            .unwrap();
    assert_eq!(
        send_raw_http(
            addr,
            &build_signed_request("POST", &admin_path, &admin_auth, &enroll_body)
        )
        .status,
        200
    );

    let wire = make_bundle(&ws_id, &signer_a, &e2ee, "Alpha");
    let snap_path = relay_snapshot_path(&ws_id, "machine-alpha");
    let push_auth = sign_relay_request_machine(
        &signer_a,
        &ws_id,
        "PUT",
        &snap_path,
        now_unix,
        Some(1),
        &wire,
    )
    .unwrap();
    assert_eq!(
        send_raw_http(
            addr,
            &build_signed_request("PUT", &snap_path, &push_auth, &wire)
        )
        .status,
        200
    );

    // 1. Delete snapshots directory on disk -> pull returns 500 INTERNAL_ERROR with zero path leak
    let snaps_dir = relay_path.join("workspaces").join(&ws_id).join("snapshots");
    std::fs::remove_dir_all(&snaps_dir).unwrap();
    let pull_auth =
        sign_relay_request_machine(&signer_a, &ws_id, "GET", &snap_path, now_unix, None, &[])
            .unwrap();
    let pull_resp = send_raw_http(
        addr,
        &build_signed_request("GET", &snap_path, &pull_auth, &[]),
    );
    assert_eq!(pull_resp.status, 500);
    let pull_body = String::from_utf8_lossy(&pull_resp.body);
    assert!(pull_body.contains("INTERNAL_ERROR"));
    assert!(!pull_body.contains(relay_path.to_str().unwrap()));

    // 2. Corrupt meta.json on disk -> list_slots returns 500 INTERNAL_ERROR (not 400!)
    let meta_path = relay_path.join("workspaces").join(&ws_id).join("meta.json");
    std::fs::write(&meta_path, b"{corrupt-meta-json").unwrap();
    let slots_path = relay_slots_path(&ws_id);
    let slots_auth =
        sign_relay_request_machine(&signer_a, &ws_id, "GET", &slots_path, now_unix, None, &[])
            .unwrap();
    let slots_resp = send_raw_http(
        addr,
        &build_signed_request("GET", &slots_path, &slots_auth, &[]),
    );
    assert_eq!(slots_resp.status, 500);
    let slots_body = String::from_utf8_lossy(&slots_resp.body);
    assert!(slots_body.contains("INTERNAL_ERROR"));
    assert!(!slots_body.contains(relay_path.to_str().unwrap()));

    stop.store(true, Ordering::Release);
    handle.join().unwrap();
}

#[test]
fn rt_med1_med2_med3_med4_wire_resync_and_framing_boundaries() {
    // MEDIUM-1: Out-of-order stale snapshot_seq suppressed by RelayEventHub
    let unit_hub = RelayEventHub::new();
    let ws = ulid::Ulid::new().to_string();
    let stop_false = AtomicBool::new(false);
    let mut cur = unit_hub.current_cursor(&ws);
    unit_hub.publish_snapshot(RelayNotification {
        workspace_id: ws.clone(),
        machine_id: "machine-alpha".to_owned(),
        snapshot_seq: 5,
        bundle_id: "B5".to_owned(),
        size_bytes: 10,
        blake3_hex: "a".repeat(64),
        updated_at: "2026-12-10T03:00:00Z".to_owned(),
    });
    unit_hub.publish_snapshot(RelayNotification {
        workspace_id: ws.clone(),
        machine_id: "machine-alpha".to_owned(),
        snapshot_seq: 4, // stale out-of-order!
        bundle_id: "B4".to_owned(),
        size_bytes: 10,
        blake3_hex: "b".repeat(64),
        updated_at: "2026-12-10T03:00:00Z".to_owned(),
    });
    match unit_hub.wait_next(&ws, None, &mut cur, Duration::from_millis(50), &stop_false) {
        HubWaitOutcome::Events(batch) => {
            assert_eq!(batch.len(), 1);
            assert_eq!(batch[0].1.snapshot_seq, 5);
        }
        other => panic!("expected 1 event (seq 5), got {other:?}"),
    }

    // MEDIUM-2: Duration::MAX in wait_next must not panic on Instant overflow
    let stop_true = AtomicBool::new(true);
    assert_eq!(
        unit_hub.wait_next(&ws, None, &mut cur, Duration::MAX, &stop_true),
        HubWaitOutcome::Shutdown
    );

    // Start live server with long 30s heartbeat & max_sse_conns = 1 to test MEDIUM-3, MEDIUM-4,
    // wire-level `event: resync`, exact 8192/8193 header cap, and root admin under SSE saturation.
    let rig = TestRig::start(
        DEFAULT_RELAY_QUOTA_BYTES,
        Duration::from_secs(5),
        Duration::from_secs(30),
        4,
        1,
    );
    assert_eq!(rig.enroll_machine(&rig.signer_a, 1, "Alpha").status, 200);
    assert_eq!(rig.enroll_machine(&rig.signer_b, 2, "Beta").status, 200);

    // MEDIUM-3: `X-Arlog-Protocol: +1` and `0001` rejected (401); duplicate TE / Expect -> 400
    let slots_path = relay_slots_path(&rig.ws_id);
    let valid_auth = sign_relay_request_machine(
        &rig.signer_a,
        &rig.ws_id,
        "GET",
        &slots_path,
        rig.now_unix,
        None,
        &[],
    )
    .unwrap();
    let valid_req =
        String::from_utf8(build_signed_request("GET", &slots_path, &valid_auth, &[])).unwrap();
    let plus_one_req = valid_req.replace("X-Arlog-Protocol: 1", "X-Arlog-Protocol: +1");
    assert_eq!(send_raw_http(rig.addr, plus_one_req.as_bytes()).status, 401);
    let padded_req = valid_req.replace("X-Arlog-Protocol: 1", "X-Arlog-Protocol: 0001");
    assert_eq!(send_raw_http(rig.addr, padded_req.as_bytes()).status, 401);

    assert_eq!(
        send_raw_http(
            rig.addr,
            b"GET /v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: gzip\r\n\r\n"
        )
        .status,
        400
    );
    assert_eq!(
        send_raw_http(
            rig.addr,
            b"GET /v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\nExpect: 100-continue\r\nExpect: 100-continue\r\n\r\n"
        )
        .status,
        400
    );

    // Exact 8,192 B header accepted vs 8,193 B -> 431; bare LF & obs-fold & trailing bytes -> 400
    let prefix = "GET /v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Pad: ";
    let suffix = "\r\n\r\n";
    let exact_8192 = format!(
        "{prefix}{}{suffix}",
        "p".repeat(8_192 - prefix.len() - suffix.len())
    );
    assert_eq!(exact_8192.len(), 8_192);
    assert_eq!(send_raw_http(rig.addr, exact_8192.as_bytes()).status, 200);
    let over_8193 = format!(
        "{prefix}{}{suffix}",
        "p".repeat(8_193 - prefix.len() - suffix.len())
    );
    assert_eq!(over_8193.len(), 8_193);
    assert_eq!(send_raw_http(rig.addr, over_8193.as_bytes()).status, 431);

    assert_eq!(
        send_raw_http(
            rig.addr,
            b"GET /v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\n folded: yes\r\n\r\n"
        )
        .status,
        400
    );
    assert_eq!(
        send_raw_http(
            rig.addr,
            b"GET /v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 1\r\n\r\nx"
        )
        .status,
        400
    );
    assert_eq!(
        send_raw_http(
            rig.addr,
            b"GET /v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\nSMUGGLED"
        )
        .status,
        400
    );

    // Wire-level HTTP SSE `event: resync` + O5 root admin under SSE saturation + MEDIUM-4 fast disconnect
    let (status, mut sse) = open_sse_stream(rig.addr, &rig.ws_id, &rig.signer_a, rig.now_unix);
    assert_eq!(status, 200);
    let mut line = String::new();
    sse.read_line(&mut line).unwrap();
    assert_eq!(line, ": connected\n");
    line.clear();
    sse.read_line(&mut line).unwrap();
    assert_eq!(line, "\n");

    // 2nd SSE returns 503 while 1st holds the single SSE permit, yet root POST .../admin succeeds (200)!
    let (s_over, _) = open_sse_stream(rig.addr, &rig.ws_id, &rig.signer_b, rig.now_unix);
    assert_eq!(s_over, 503);
    assert_eq!(
        rig.revoke_machine("machine-beta", 3, "admin works during SSE saturation")
            .status,
        200
    );

    // Atomically publish 70 notifications (> 64 ring cap) so SSE stream deterministically emits `event: resync`
    let batch: Vec<RelayNotification> = (1..=70u64)
        .map(|seq| RelayNotification {
            workspace_id: rig.ws_id.clone(),
            machine_id: "machine-alpha".to_owned(),
            snapshot_seq: seq,
            bundle_id: format!("B{seq}"),
            size_bytes: 128,
            blake3_hex: "c".repeat(64),
            updated_at: "2026-12-10T03:00:00Z".to_owned(),
        })
        .collect();
    rig.hub.publish_snapshots(batch);

    let mut ev_line = String::new();
    let mut data_line = String::new();
    let mut blank = String::new();
    sse.read_line(&mut ev_line).unwrap();
    sse.read_line(&mut data_line).unwrap();
    sse.read_line(&mut blank).unwrap();
    assert_eq!(ev_line, "event: resync\n");
    let resync_json: serde_json::Value =
        serde_json::from_str(data_line.strip_prefix("data: ").unwrap().trim()).unwrap();
    assert_eq!(resync_json["workspace_id"], rig.ws_id);

    // MEDIUM-4: Dropping SSE client with 30s heartbeat MUST release SseGuard within < 1s (not 60s!)
    drop(sse);
    let mut reacquired = false;
    let t0 = Instant::now();
    while t0.elapsed() < Duration::from_secs(2) {
        let (st, _new_sse) = open_sse_stream(rig.addr, &rig.ws_id, &rig.signer_a, rig.now_unix);
        if st == 200 {
            reacquired = true;
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    assert!(
        reacquired,
        "disconnected SSE client must release SseGuard well before 30s heartbeat"
    );

    rig.shutdown();
}
