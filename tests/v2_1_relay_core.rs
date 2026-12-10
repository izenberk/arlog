use std::collections::BTreeMap;
use std::fs;
use std::sync::atomic::{AtomicU64, Ordering};

use tempfile::TempDir;
use zeroize::Zeroizing;

use arlog::adapters::inbound::cli::run_cli;
use arlog::adapters::outbound::crypto::{
    Ed25519EventSigner, Ed25519RelayAuthVerifier, Ed25519RootSigner, FileKeystore,
    decode_recovery_token, decode_root_token, encode_recovery_token, encode_root_token,
    seal_sync_bundle, sign_relay_request_machine, sign_relay_request_root,
};
use arlog::adapters::outbound::filestore::FileRelayStore;
use arlog::core::domain::{
    BranchMeta, DEFAULT_RELAY_QUOTA_BYTES, GENESIS_HASH, MAX_RELAY_CLOCK_SKEW_SECS,
    MAX_RELAY_MACHINES_PER_WORKSPACE, MAX_RELAY_META_JSON_BYTES, MAX_RELAY_WORKSPACES,
    MIN_RELAY_QUOTA_BYTES, MachineRecord, MachineRegistry, RelayAdminMutation, RelayWorkspaceMeta,
    SCHEMA_VERSION_V1, SyncBranchSnapshot, SyncBundlePayload, SyncHeadPointer, SyncSessionSnapshot,
};
use arlog::core::ports::{Clock, EventSigner, RelayStore};
use arlog::core::services::{
    RelayService, relay_admin_path, relay_events_path, relay_slots_path, relay_snapshot_path,
};
use arlog::error::ArlogError;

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

#[test]
fn o1_root_key_isolation_and_token_round_trip() {
    let ws_dir = TempDir::new().unwrap();
    let ks_dir = TempDir::new().unwrap();
    let ks = FileKeystore::open_for_workspace(ks_dir.path().join("ks"), ws_dir.path()).unwrap();
    let ws_id = ulid::Ulid::new().to_string();

    // Workspace E2EE key and Root signing key live in separate files and never clobber each other.
    let e2ee = ks.create_workspace_key(&ws_id, None).unwrap();
    assert!(!ks.has_root_key(&ws_id));
    let (root1, created) = ks.init_or_load_root_key(&ws_id, None).unwrap();
    assert!(created);
    assert!(ks.has_root_key(&ws_id));
    let (root2, created_again) = ks.init_or_load_root_key(&ws_id, None).unwrap();
    assert!(!created_again);
    assert_eq!(root1.public_key_b64(), root2.public_key_b64());
    assert_eq!(
        ks.load_workspace_key(&ws_id, None).unwrap().as_slice(),
        e2ee.as_slice()
    );

    let seed = ks.load_root_seed(&ws_id, None).unwrap();
    // Raw root token round-trip
    let raw_tok = encode_root_token(&ws_id, &seed, None).unwrap();
    assert!(raw_tok.starts_with("arlog-root-v2:"));
    let (dec_ws, dec_seed) = decode_root_token(&raw_tok, None).unwrap();
    assert_eq!(dec_ws, ws_id);
    assert_eq!(dec_seed.as_slice(), seed.as_slice());

    // Tampered raw token rejected by checksum
    let mut bad_tok = raw_tok.as_str().to_owned();
    let replacement = if bad_tok.ends_with('A') { 'B' } else { 'A' };
    bad_tok.pop();
    bad_tok.push(replacement);
    assert!(matches!(
        decode_root_token(&bad_tok, None),
        Err(ArlogError::InvalidRecoveryToken { .. })
    ));

    // Passphrase-wrapped token round-trip & wrong-passphrase rejection
    let pass = Zeroizing::new("s3cret-root-pass".to_owned());
    let wrong = Zeroizing::new("wrong-pass".to_owned());
    let wrapped = encode_root_token(&ws_id, &seed, Some(&pass)).unwrap();
    assert!(wrapped.starts_with("arlog-root-v2p:"));
    assert!(decode_root_token(&wrapped, None).is_err());
    assert!(decode_root_token(&wrapped, Some(&wrong)).is_err());
    let (w_ws, w_seed) = decode_root_token(&wrapped, Some(&pass)).unwrap();
    assert_eq!(w_ws, ws_id);
    assert_eq!(w_seed.as_slice(), seed.as_slice());
}

#[test]
fn o2_bootstrap_duplicate_and_workspace_limit() {
    let relay_dir = TempDir::new().unwrap();
    let ws_dir = TempDir::new().unwrap();
    let ks_dir = TempDir::new().unwrap();
    let ks = FileKeystore::open_for_workspace(ks_dir.path().join("ks"), ws_dir.path()).unwrap();

    let store = FileRelayStore::open(relay_dir.path(), DEFAULT_RELAY_QUOTA_BYTES).unwrap();
    let svc = RelayService::new(
        store,
        Ed25519RelayAuthVerifier,
        FixedClock::new(1_700_000_000),
    );

    let mut first_ws = String::new();
    let mut first_pub = String::new();
    for i in 0..MAX_RELAY_WORKSPACES {
        let ws_id = ulid::Ulid::new().to_string();
        let (root, _) = ks.init_or_load_root_key(&ws_id, None).unwrap();
        let meta = svc
            .bootstrap_workspace(&ws_id, &root.public_key_b64())
            .unwrap();
        assert_eq!(meta.admin_seq, 0);
        if i == 0 {
            first_ws = ws_id;
            first_pub = root.public_key_b64();
        }
    }

    // Duplicate bootstrap rejected
    assert!(matches!(
        svc.bootstrap_workspace(&first_ws, &first_pub),
        Err(ArlogError::RelayConflict { .. })
    ));

    // 65th workspace rejected
    let extra_ws = ulid::Ulid::new().to_string();
    let (extra_root, _) = ks.init_or_load_root_key(&extra_ws, None).unwrap();
    assert!(matches!(
        svc.bootstrap_workspace(&extra_ws, &extra_root.public_key_b64()),
        Err(ArlogError::RelayWorkspaceLimitExceeded { max }) if max == MAX_RELAY_WORKSPACES
    ));
}

#[test]
fn o3_root_gated_enroll_revoke_and_privilege_isolation() {
    let relay_dir = TempDir::new().unwrap();
    let ws_dir = TempDir::new().unwrap();
    let ks_dir = TempDir::new().unwrap();
    let ks = FileKeystore::open_for_workspace(ks_dir.path().join("ks"), ws_dir.path()).unwrap();
    let ws_id = ulid::Ulid::new().to_string();
    let (root, _) = ks.init_or_load_root_key(&ws_id, None).unwrap();
    let (machine_a, _) = ks.load_or_create_device(Some("machine-a")).unwrap();

    let now = 1_700_000_100;
    let store = FileRelayStore::open(relay_dir.path(), DEFAULT_RELAY_QUOTA_BYTES).unwrap();
    let svc = RelayService::new(store, Ed25519RelayAuthVerifier, FixedClock::new(now));
    svc.bootstrap_workspace(&ws_id, &root.public_key_b64())
        .unwrap();

    // Enroll machine-a with root at admin_seq=1
    let enroll = RelayAdminMutation::EnrollMachine {
        machine_id: "machine-a".to_owned(),
        key_id: machine_a.key_id().to_owned(),
        public_key: machine_a.public_key_b64(),
        label: Some("Desktop".to_owned()),
    };
    let enroll_body = serde_json::to_vec(&enroll).unwrap();
    let admin_path = relay_admin_path(&ws_id);
    let auth_enroll =
        sign_relay_request_root(&root, "POST", &admin_path, now, Some(1), &enroll_body).unwrap();
    let updated = svc
        .apply_admin_mutation(&auth_enroll, &enroll_body, enroll.clone())
        .unwrap();
    assert_eq!(updated.admin_seq, 1);
    assert!(updated.machines.contains_key("machine-a"));

    // Ordinary enrolled machine-a cannot call admin mutation (revoke or enroll)
    let revoke = RelayAdminMutation::RevokeMachine {
        machine_id: "machine-a".to_owned(),
        reason: "hijack attempt".to_owned(),
    };
    let revoke_body = serde_json::to_vec(&revoke).unwrap();
    let bad_auth = sign_relay_request_machine(
        &machine_a,
        &ws_id,
        "POST",
        &admin_path,
        now,
        Some(2),
        &revoke_body,
    )
    .unwrap();
    assert!(matches!(
        svc.apply_admin_mutation(&bad_auth, &revoke_body, revoke.clone()),
        Err(ArlogError::RelayForbidden { .. })
    ));

    // Root revokes machine-a at admin_seq=2
    let auth_revoke =
        sign_relay_request_root(&root, "POST", &admin_path, now, Some(2), &revoke_body).unwrap();
    let after_revoke = svc
        .apply_admin_mutation(&auth_revoke, &revoke_body, revoke.clone())
        .unwrap();
    assert_eq!(after_revoke.admin_seq, 2);
    assert!(after_revoke.machines["machine-a"].is_revoked());

    // Replaying admin_seq=2 rejected
    assert!(matches!(
        svc.apply_admin_mutation(&auth_revoke, &revoke_body, revoke),
        Err(ArlogError::RelayConflict { .. })
    ));

    // Re-enrolling revoked machine-a at admin_seq=3 fails closed
    let auth_reenroll =
        sign_relay_request_root(&root, "POST", &admin_path, now, Some(3), &enroll_body).unwrap();
    assert!(matches!(
        svc.apply_admin_mutation(&auth_reenroll, &enroll_body, enroll),
        Err(ArlogError::MachineAlreadyRevoked { .. })
    ));
}

#[test]
fn o4_and_o5_monotonic_push_slot_isolation_zk_verify_and_replay_window() {
    let relay_dir = TempDir::new().unwrap();
    let ws_dir = TempDir::new().unwrap();
    let ks_a_dir = TempDir::new().unwrap();
    let ks_b_dir = TempDir::new().unwrap();
    let ks_a = FileKeystore::open_for_workspace(ks_a_dir.path().join("ks"), ws_dir.path()).unwrap();
    let ks_b = FileKeystore::open_for_workspace(ks_b_dir.path().join("ks"), ws_dir.path()).unwrap();
    let ws_id = ulid::Ulid::new().to_string();
    let (root, _) = ks_a.init_or_load_root_key(&ws_id, None).unwrap();
    let master_key = ks_a.create_workspace_key(&ws_id, None).unwrap();
    let (machine_a, _) = ks_a.load_or_create_device(Some("machine-a")).unwrap();
    let (machine_b, _) = ks_b.load_or_create_device(Some("machine-b")).unwrap();

    let now = 1_700_000_500;
    let clock = FixedClock::new(now);
    let store = FileRelayStore::open(relay_dir.path(), DEFAULT_RELAY_QUOTA_BYTES).unwrap();
    let svc = RelayService::new(store, Ed25519RelayAuthVerifier, clock);
    svc.bootstrap_workspace(&ws_id, &root.public_key_b64())
        .unwrap();

    let admin_path = relay_admin_path(&ws_id);
    for (idx, (mid, signer)) in [("machine-a", &machine_a), ("machine-b", &machine_b)]
        .into_iter()
        .enumerate()
    {
        let m = RelayAdminMutation::EnrollMachine {
            machine_id: mid.to_owned(),
            key_id: signer.key_id().to_owned(),
            public_key: signer.public_key_b64(),
            label: None,
        };
        let b = serde_json::to_vec(&m).unwrap();
        let a =
            sign_relay_request_root(&root, "POST", &admin_path, now, Some((idx + 1) as u64), &b)
                .unwrap();
        svc.apply_admin_mutation(&a, &b, m).unwrap();
    }

    let wire_a = make_bundle(&ws_id, &machine_a, &master_key, "A");
    let snap_a_path = relay_snapshot_path(&ws_id, "machine-a");

    // snapshot_seq = 0 rejected
    let auth_zero = sign_relay_request_machine(
        &machine_a,
        &ws_id,
        "PUT",
        &snap_a_path,
        now,
        Some(0),
        &wire_a,
    )
    .unwrap();
    assert!(matches!(
        svc.push_snapshot(&auth_zero, "machine-a", &wire_a),
        Err(ArlogError::RelayConflict { .. })
    ));

    // O5: Skew == 301 rejected, skew == 300 accepted
    let auth_skew_301 = sign_relay_request_machine(
        &machine_a,
        &ws_id,
        "PUT",
        &snap_a_path,
        now + MAX_RELAY_CLOCK_SKEW_SECS + 1,
        Some(1),
        &wire_a,
    )
    .unwrap();
    assert!(matches!(
        svc.push_snapshot(&auth_skew_301, "machine-a", &wire_a),
        Err(ArlogError::RelayReplayRejected { .. })
    ));

    let auth_skew_300 = sign_relay_request_machine(
        &machine_a,
        &ws_id,
        "PUT",
        &snap_a_path,
        now - MAX_RELAY_CLOCK_SKEW_SECS,
        Some(1),
        &wire_a,
    )
    .unwrap();
    let notif = svc
        .push_snapshot(&auth_skew_300, "machine-a", &wire_a)
        .unwrap();
    assert_eq!(notif.snapshot_seq, 1);

    // Replaying snapshot_seq = 1 rejected
    assert!(matches!(
        svc.push_snapshot(&auth_skew_300, "machine-a", &wire_a),
        Err(ArlogError::RelayConflict { .. })
    ));

    // O5: Tampering 1 byte of body after signing rejected
    let mut tampered_wire = wire_a.clone();
    let last = tampered_wire.len() - 1;
    tampered_wire[last] ^= 0xFF;
    let auth_ok_sig_for_orig = sign_relay_request_machine(
        &machine_a,
        &ws_id,
        "PUT",
        &snap_a_path,
        now,
        Some(2),
        &wire_a,
    )
    .unwrap();
    assert!(matches!(
        svc.push_snapshot(&auth_ok_sig_for_orig, "machine-a", &tampered_wire),
        Err(ArlogError::RelayUnauthorized { .. })
    ));

    // Re-signing tampered bundle fails zero-knowledge outer ARLOGBN2 signature check
    let auth_for_tampered = sign_relay_request_machine(
        &machine_a,
        &ws_id,
        "PUT",
        &snap_a_path,
        now,
        Some(2),
        &tampered_wire,
    )
    .unwrap();
    assert!(matches!(
        svc.push_snapshot(&auth_for_tampered, "machine-a", &tampered_wire),
        Err(ArlogError::SignatureVerificationFailed { .. })
    ));

    // Slot isolation: machine-a cannot push to machine-b's slot
    let snap_b_path = relay_snapshot_path(&ws_id, "machine-b");
    let auth_cross = sign_relay_request_machine(
        &machine_a,
        &ws_id,
        "PUT",
        &snap_b_path,
        now,
        Some(1),
        &wire_a,
    )
    .unwrap();
    assert!(matches!(
        svc.push_snapshot(&auth_cross, "machine-b", &wire_a),
        Err(ArlogError::RelayForbidden { .. })
    ));

    // Machine-b can list and pull machine-a's snapshot
    let list_auth = sign_relay_request_machine(
        &machine_b,
        &ws_id,
        "GET",
        &relay_slots_path(&ws_id),
        now,
        None,
        &[],
    )
    .unwrap();
    let slots = svc.list_slots(&list_auth).unwrap();
    assert_eq!(slots.len(), 1);
    assert_eq!(slots[0].machine_id, "machine-a");

    let pull_auth =
        sign_relay_request_machine(&machine_b, &ws_id, "GET", &snap_a_path, now, None, &[])
            .unwrap();
    let (slot, fetched) = svc.pull_snapshot(&pull_auth, "machine-a").unwrap();
    assert_eq!(slot.snapshot_seq, 1);
    assert_eq!(fetched, wire_a);

    // Revoke machine-b -> pull & list immediately forbidden
    let rev = RelayAdminMutation::RevokeMachine {
        machine_id: "machine-b".to_owned(),
        reason: "lost laptop".to_owned(),
    };
    let rev_body = serde_json::to_vec(&rev).unwrap();
    let rev_auth =
        sign_relay_request_root(&root, "POST", &admin_path, now, Some(3), &rev_body).unwrap();
    svc.apply_admin_mutation(&rev_auth, &rev_body, rev).unwrap();
    assert!(matches!(
        svc.list_slots(&list_auth),
        Err(ArlogError::RelayForbidden { .. })
    ));
    assert!(matches!(
        svc.pull_snapshot(&pull_auth, "machine-a"),
        Err(ArlogError::RelayForbidden { .. })
    ));
}

#[test]
fn o6_quota_and_atomic_crash_recovery_orphan_sweep() {
    let relay_dir = TempDir::new().unwrap();
    let ws_dir = TempDir::new().unwrap();
    let ks_dir = TempDir::new().unwrap();
    let ks = FileKeystore::open_for_workspace(ks_dir.path().join("ks"), ws_dir.path()).unwrap();
    let ws_id = ulid::Ulid::new().to_string();
    let (root, _) = ks.init_or_load_root_key(&ws_id, None).unwrap();
    let master_key = ks.create_workspace_key(&ws_id, None).unwrap();
    let (machine_a, _) = ks.load_or_create_device(Some("machine-a")).unwrap();
    let now = 1_700_001_000;

    let wire1 = make_bundle(&ws_id, &machine_a, &master_key, "v1");
    let snap_path = relay_snapshot_path(&ws_id, "machine-a");

    {
        let store = FileRelayStore::open(relay_dir.path(), MIN_RELAY_QUOTA_BYTES).unwrap();
        let svc = RelayService::new(store, Ed25519RelayAuthVerifier, FixedClock::new(now));
        svc.bootstrap_workspace(&ws_id, &root.public_key_b64())
            .unwrap();
        let m = RelayAdminMutation::EnrollMachine {
            machine_id: "machine-a".to_owned(),
            key_id: machine_a.key_id().to_owned(),
            public_key: machine_a.public_key_b64(),
            label: None,
        };
        let b = serde_json::to_vec(&m).unwrap();
        let a = sign_relay_request_root(&root, "POST", &relay_admin_path(&ws_id), now, Some(1), &b)
            .unwrap();
        svc.apply_admin_mutation(&a, &b, m).unwrap();

        let p1 =
            sign_relay_request_machine(&machine_a, &ws_id, "PUT", &snap_path, now, Some(1), &wire1)
                .unwrap();
        svc.push_snapshot(&p1, "machine-a", &wire1).unwrap();
    }

    // Plant an orphaned crash artifact `machine-a.99.arlog` while meta.json still points to seq 1.
    let orphan_path = relay_dir
        .path()
        .join("workspaces")
        .join(&ws_id)
        .join("snapshots")
        .join("machine-a.99.arlog");
    fs::write(&orphan_path, b"partial-crash-bytes").unwrap();
    assert!(orphan_path.exists());

    // Reopening FileRelayStore sweeps orphan and preserves seq 1 intact.
    let store2 = FileRelayStore::open(relay_dir.path(), MIN_RELAY_QUOTA_BYTES).unwrap();
    assert!(!orphan_path.exists());
    let svc2 = RelayService::new(store2, Ed25519RelayAuthVerifier, FixedClock::new(now));
    let pull_auth =
        sign_relay_request_machine(&machine_a, &ws_id, "GET", &snap_path, now, None, &[]).unwrap();
    let (slot, bytes) = svc2.pull_snapshot(&pull_auth, "machine-a").unwrap();
    assert_eq!(slot.snapshot_seq, 1);
    assert_eq!(bytes, wire1);

    // Replacing existing slot succeeds at seq 2 (accounts for `used - old + new <= quota`),
    // and deletes superseded `machine-a.1.arlog`.
    let wire2 = make_bundle(&ws_id, &machine_a, &master_key, "v2");
    let p2 =
        sign_relay_request_machine(&machine_a, &ws_id, "PUT", &snap_path, now, Some(2), &wire2)
            .unwrap();
    svc2.push_snapshot(&p2, "machine-a", &wire2).unwrap();
    let old_seq1_path = relay_dir
        .path()
        .join("workspaces")
        .join(&ws_id)
        .join("snapshots")
        .join("machine-a.1.arlog");
    assert!(!old_seq1_path.exists());

    // Corrupting stored snapshot bytes triggers CorruptLedger on read_snapshot.
    let committed_path = relay_dir
        .path()
        .join("workspaces")
        .join(&ws_id)
        .join("snapshots")
        .join("machine-a.2.arlog");
    let mut corrupted = fs::read(&committed_path).unwrap();
    corrupted[0] ^= 0xAA;
    fs::write(&committed_path, corrupted).unwrap();
    assert!(matches!(
        svc2.pull_snapshot(&pull_auth, "machine-a"),
        Err(ArlogError::CorruptLedger { .. })
    ));
}

struct QuotaMockStore {
    inner: FileRelayStore,
    quota_override: u64,
}

impl RelayStore for QuotaMockStore {
    fn quota_bytes(&self) -> u64 {
        self.quota_override
    }
    fn total_stored_bytes(&self) -> Result<u64, ArlogError> {
        self.inner.total_stored_bytes()
    }
    fn list_workspaces(&self) -> Result<Vec<String>, ArlogError> {
        self.inner.list_workspaces()
    }
    fn load_workspace(&self, workspace_id: &str) -> Result<Option<RelayWorkspaceMeta>, ArlogError> {
        self.inner.load_workspace(workspace_id)
    }
    fn create_workspace(&self, meta: &RelayWorkspaceMeta) -> Result<(), ArlogError> {
        self.inner.create_workspace(meta)
    }
    fn save_workspace_meta(&self, meta: &RelayWorkspaceMeta) -> Result<(), ArlogError> {
        self.inner.save_workspace_meta(meta)
    }
    fn commit_snapshot(
        &self,
        workspace_id: &str,
        machine_id: &str,
        snapshot_seq: u64,
        previous_seq: Option<u64>,
        wire: &[u8],
        updated_meta: &RelayWorkspaceMeta,
    ) -> Result<(), ArlogError> {
        self.inner.commit_snapshot(
            workspace_id,
            machine_id,
            snapshot_seq,
            previous_seq,
            wire,
            updated_meta,
        )
    }
    fn read_snapshot(
        &self,
        workspace_id: &str,
        machine_id: &str,
        snapshot_seq: u64,
        expected_blake3: &str,
    ) -> Result<Vec<u8>, ArlogError> {
        self.inner
            .read_snapshot(workspace_id, machine_id, snapshot_seq, expected_blake3)
    }
}

#[test]
fn o6b_quota_exceeded_preserves_prior_slot() {
    let relay_dir = TempDir::new().unwrap();
    let ws_dir = TempDir::new().unwrap();
    let ks_dir = TempDir::new().unwrap();
    let ks = FileKeystore::open_for_workspace(ks_dir.path().join("ks"), ws_dir.path()).unwrap();
    let ws_id = ulid::Ulid::new().to_string();
    let (root, _) = ks.init_or_load_root_key(&ws_id, None).unwrap();
    let master_key = ks.create_workspace_key(&ws_id, None).unwrap();
    let (machine_a, _) = ks.load_or_create_device(Some("machine-a")).unwrap();
    let now = 1_700_002_000;

    let wire1 = make_bundle(&ws_id, &machine_a, &master_key, "small");
    let wire2 = make_bundle(&ws_id, &machine_a, &master_key, &"x".repeat(120));
    assert!(wire2.len() > wire1.len());

    // Set quota tight enough to fit wire1 (and same-size replacement) but reject wire2.
    let inner = FileRelayStore::open(relay_dir.path(), MIN_RELAY_QUOTA_BYTES).unwrap();
    let store = QuotaMockStore {
        inner,
        quota_override: wire1.len() as u64,
    };
    let svc = RelayService::new(store, Ed25519RelayAuthVerifier, FixedClock::new(now));
    svc.bootstrap_workspace(&ws_id, &root.public_key_b64())
        .unwrap();
    let m = RelayAdminMutation::EnrollMachine {
        machine_id: "machine-a".to_owned(),
        key_id: machine_a.key_id().to_owned(),
        public_key: machine_a.public_key_b64(),
        label: None,
    };
    let b = serde_json::to_vec(&m).unwrap();
    let a = sign_relay_request_root(&root, "POST", &relay_admin_path(&ws_id), now, Some(1), &b)
        .unwrap();
    svc.apply_admin_mutation(&a, &b, m).unwrap();

    let snap_path = relay_snapshot_path(&ws_id, "machine-a");
    let p1 =
        sign_relay_request_machine(&machine_a, &ws_id, "PUT", &snap_path, now, Some(1), &wire1)
            .unwrap();
    svc.push_snapshot(&p1, "machine-a", &wire1).unwrap();

    // Oversized wire2 exceeds tight quota; prior seq 1 must stay intact.
    let p2 =
        sign_relay_request_machine(&machine_a, &ws_id, "PUT", &snap_path, now, Some(2), &wire2)
            .unwrap();
    assert!(matches!(
        svc.push_snapshot(&p2, "machine-a", &wire2),
        Err(ArlogError::RelayQuotaExceeded { .. })
    ));

    let pull =
        sign_relay_request_machine(&machine_a, &ws_id, "GET", &snap_path, now, None, &[]).unwrap();
    let (slot, bytes) = svc.pull_snapshot(&pull, "machine-a").unwrap();
    assert_eq!(slot.snapshot_seq, 1);
    assert_eq!(bytes, wire1);
}

#[test]
fn o7_cli_root_key_and_serve_bootstrap_status_smoke() {
    let ws_dir = TempDir::new().unwrap();
    let ks_dir = TempDir::new().unwrap();
    let relay_dir = TempDir::new().unwrap();

    // Serialize env access across this single test safely via explicit keystore env?
    // Note: use `FileKeystore` + CLI commands cleanly where env isn't needed for `serve bootstrap/status`.
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run_cli(
        ["arlog", "init", "--no-mcp-json"],
        ws_dir.path(),
        &mut out,
        &mut err,
    );
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));

    let ks = FileKeystore::open_for_workspace(ks_dir.path().join("ks"), ws_dir.path()).unwrap();
    let ws_id = ulid::Ulid::new().to_string();
    let (root, _) = ks.init_or_load_root_key(&ws_id, None).unwrap();

    out.clear();
    err.clear();
    let code = run_cli(
        [
            "arlog",
            "serve",
            "bootstrap",
            "--data-dir",
            relay_dir.path().to_str().unwrap(),
            "--workspace-id",
            &ws_id,
            "--root-pubkey",
            &root.public_key_b64(),
            "--json",
        ],
        ws_dir.path(),
        &mut out,
        &mut err,
    );
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
    let parsed: serde_json::Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(parsed["workspace_id"], ws_id);
    assert_eq!(parsed["root_key_id"], root.key_id());

    out.clear();
    err.clear();
    let code = run_cli(
        [
            "arlog",
            "serve",
            "status",
            "--data-dir",
            relay_dir.path().to_str().unwrap(),
            "--json",
        ],
        ws_dir.path(),
        &mut out,
        &mut err,
    );
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
    let status: serde_json::Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(status["workspaces"], 1);
    assert_eq!(status["total_slots"], 0);

    // Reject --workspace on `arlog serve`
    out.clear();
    err.clear();
    let code = run_cli(
        [
            "arlog",
            "--workspace",
            ws_dir.path().to_str().unwrap(),
            "serve",
            "status",
            "--data-dir",
            relay_dir.path().to_str().unwrap(),
        ],
        ws_dir.path(),
        &mut out,
        &mut err,
    );
    assert_eq!(code, 2);
}

#[test]
fn rt_crit1_exclusive_lock_contention_and_drop_unlock() {
    let relay_dir = TempDir::new().unwrap();
    let store1 = FileRelayStore::open(relay_dir.path(), DEFAULT_RELAY_QUOTA_BYTES).unwrap();
    assert!(matches!(
        FileRelayStore::open(relay_dir.path(), DEFAULT_RELAY_QUOTA_BYTES),
        Err(ArlogError::LockTimeout { timeout_secs: 0 })
    ));
    drop(store1);
    let _store2 = FileRelayStore::open(relay_dir.path(), DEFAULT_RELAY_QUOTA_BYTES).unwrap();
}

#[test]
fn rt_high1_admin_body_binding_deny_unknown_fields_and_limits() {
    let relay_dir = TempDir::new().unwrap();
    let ws_dir = TempDir::new().unwrap();
    let ks_dir = TempDir::new().unwrap();
    let ks = FileKeystore::open_for_workspace(ks_dir.path().join("ks"), ws_dir.path()).unwrap();
    let ws_id = ulid::Ulid::new().to_string();
    let (root, _) = ks.init_or_load_root_key(&ws_id, None).unwrap();
    let now = 1_700_003_000;

    let store = FileRelayStore::open(relay_dir.path(), DEFAULT_RELAY_QUOTA_BYTES).unwrap();
    let svc = RelayService::new(store, Ed25519RelayAuthVerifier, FixedClock::new(now));
    svc.bootstrap_workspace(&ws_id, &root.public_key_b64())
        .unwrap();

    let admin_path = relay_admin_path(&ws_id);
    let m1 = Ed25519EventSigner::from_seed("m-0".to_owned(), Zeroizing::new([1u8; 32])).unwrap();
    let m2 = Ed25519EventSigner::from_seed("m-1".to_owned(), Zeroizing::new([2u8; 32])).unwrap();

    // Signed body for m1 paired with different mutation (m2) fails closed
    let enroll1 = RelayAdminMutation::EnrollMachine {
        machine_id: "m-0".to_owned(),
        key_id: m1.key_id().to_owned(),
        public_key: m1.public_key_b64(),
        label: None,
    };
    let enroll2 = RelayAdminMutation::EnrollMachine {
        machine_id: "m-1".to_owned(),
        key_id: m2.key_id().to_owned(),
        public_key: m2.public_key_b64(),
        label: None,
    };
    let body1 = serde_json::to_vec(&enroll1).unwrap();
    let auth1 = sign_relay_request_root(&root, "POST", &admin_path, now, Some(1), &body1).unwrap();
    assert!(matches!(
        svc.apply_admin_mutation(&auth1, &body1, enroll2),
        Err(ArlogError::RelayUnauthorized { .. })
    ));

    // Unknown field in admin JSON rejected (`deny_unknown_fields`)
    let unknown_body = format!(
        r#"{{"action":"enroll_machine","machine_id":"m-0","key_id":"{}","public_key":"{}","extra":true}}"#,
        m1.key_id(),
        m1.public_key_b64()
    );
    let auth_unk = sign_relay_request_root(
        &root,
        "POST",
        &admin_path,
        now,
        Some(1),
        unknown_body.as_bytes(),
    )
    .unwrap();
    assert!(matches!(
        svc.apply_admin_mutation(&auth_unk, unknown_body.as_bytes(), enroll1.clone()),
        Err(ArlogError::Serialization { .. })
    ));

    // Oversized admin body (> MAX_RELAY_META_JSON_BYTES) rejected
    let huge = vec![b' '; (MAX_RELAY_META_JSON_BYTES as usize) + 1];
    let auth_huge =
        sign_relay_request_root(&root, "POST", &admin_path, now, Some(1), &huge).unwrap();
    assert!(matches!(
        svc.apply_admin_mutation(&auth_huge, &huge, enroll1.clone()),
        Err(ArlogError::PayloadLimitExceeded { .. })
    ));

    // admin_seq = 0 rejected
    let auth_zero =
        sign_relay_request_root(&root, "POST", &admin_path, now, Some(0), &body1).unwrap();
    assert!(matches!(
        svc.apply_admin_mutation(&auth_zero, &body1, enroll1.clone()),
        Err(ArlogError::RelayConflict { .. })
    ));

    // Enroll m-0 at seq 1
    svc.apply_admin_mutation(&auth1, &body1, enroll1).unwrap();

    // Non-root EnrollMachine fails closed
    let non_root_auth =
        sign_relay_request_machine(&m1, &ws_id, "POST", &admin_path, now, Some(2), &body1).unwrap();
    let enroll1_again = RelayAdminMutation::EnrollMachine {
        machine_id: "m-0".to_owned(),
        key_id: m1.key_id().to_owned(),
        public_key: m1.public_key_b64(),
        label: None,
    };
    assert!(matches!(
        svc.apply_admin_mutation(&non_root_auth, &body1, enroll1_again),
        Err(ArlogError::RelayForbidden { .. })
    ));

    // Key substitution for existing m-0 rejected
    let sub = RelayAdminMutation::EnrollMachine {
        machine_id: "m-0".to_owned(),
        key_id: m2.key_id().to_owned(),
        public_key: m2.public_key_b64(),
        label: None,
    };
    let sub_body = serde_json::to_vec(&sub).unwrap();
    let sub_auth =
        sign_relay_request_root(&root, "POST", &admin_path, now, Some(2), &sub_body).unwrap();
    assert!(matches!(
        svc.apply_admin_mutation(&sub_auth, &sub_body, sub),
        Err(ArlogError::InvalidInput { .. })
    ));

    // Revoking unknown machine fails with MachineNotFound
    let rev_unk = RelayAdminMutation::RevokeMachine {
        machine_id: "ghost".to_owned(),
        reason: "unknown".to_owned(),
    };
    let rev_unk_body = serde_json::to_vec(&rev_unk).unwrap();
    let rev_unk_auth =
        sign_relay_request_root(&root, "POST", &admin_path, now, Some(2), &rev_unk_body).unwrap();
    assert!(matches!(
        svc.apply_admin_mutation(&rev_unk_auth, &rev_unk_body, rev_unk),
        Err(ArlogError::MachineNotFound { .. })
    ));

    // Fill remaining 31 machines -> 33rd fails with MachineLimitExceeded
    for idx in 1..MAX_RELAY_MACHINES_PER_WORKSPACE {
        let mid = format!("m-{idx}");
        let s = Ed25519EventSigner::from_seed(mid.clone(), Zeroizing::new([(idx + 10) as u8; 32]))
            .unwrap();
        let em = RelayAdminMutation::EnrollMachine {
            machine_id: mid,
            key_id: s.key_id().to_owned(),
            public_key: s.public_key_b64(),
            label: None,
        };
        let eb = serde_json::to_vec(&em).unwrap();
        let ea =
            sign_relay_request_root(&root, "POST", &admin_path, now, Some((idx + 1) as u64), &eb)
                .unwrap();
        svc.apply_admin_mutation(&ea, &eb, em).unwrap();
    }
    let extra =
        Ed25519EventSigner::from_seed("m-overflow".to_owned(), Zeroizing::new([99u8; 32])).unwrap();
    let em_extra = RelayAdminMutation::EnrollMachine {
        machine_id: "m-overflow".to_owned(),
        key_id: extra.key_id().to_owned(),
        public_key: extra.public_key_b64(),
        label: None,
    };
    let eb_extra = serde_json::to_vec(&em_extra).unwrap();
    let ea_extra =
        sign_relay_request_root(&root, "POST", &admin_path, now, Some(100), &eb_extra).unwrap();
    assert!(matches!(
        svc.apply_admin_mutation(&ea_extra, &eb_extra, em_extra),
        Err(ArlogError::MachineLimitExceeded { .. })
    ));
}

#[test]
fn rt_high2_hyphen_prefixed_root_pubkey_cli() {
    let ws_dir = TempDir::new().unwrap();
    let relay_dir = TempDir::new().unwrap();
    let ws_id = ulid::Ulid::new().to_string();

    // Find a valid Ed25519 keypair whose canonical base64url public key begins with '-'.
    let mut hyphen_pubkey = None;
    for i in 0u32..4096 {
        let mut seed = [0u8; 32];
        seed[..4].copy_from_slice(&i.to_le_bytes());
        let signer = Ed25519RootSigner::from_seed(ws_id.clone(), Zeroizing::new(seed)).unwrap();
        let pk = signer.public_key_b64();
        if pk.starts_with('-') {
            hyphen_pubkey = Some(pk);
            break;
        }
    }
    let pubkey = hyphen_pubkey.expect("should find hyphen-prefixed Ed25519 pubkey");

    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run_cli(
        [
            "arlog",
            "serve",
            "bootstrap",
            "--data-dir",
            relay_dir.path().to_str().unwrap(),
            "--workspace-id",
            &ws_id,
            "--root-pubkey",
            &pubkey,
        ],
        ws_dir.path(),
        &mut out,
        &mut err,
    );
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
}

#[test]
fn rt_high3_serve_status_read_only_no_dir_creation_and_live_lock() {
    let ws_dir = TempDir::new().unwrap();
    let base = TempDir::new().unwrap();
    let missing_dir = base.path().join("does-not-exist");

    // Status on non-existent dir fails cleanly and MUST NOT create the directory.
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run_cli(
        [
            "arlog",
            "serve",
            "status",
            "--data-dir",
            missing_dir.to_str().unwrap(),
        ],
        ws_dir.path(),
        &mut out,
        &mut err,
    );
    assert_ne!(code, 0);
    assert!(!missing_dir.exists());

    // Status succeeds even while a writable FileRelayStore holds the exclusive relay.lock.
    let live_dir = base.path().join("live");
    let _live_store = FileRelayStore::open(&live_dir, DEFAULT_RELAY_QUOTA_BYTES).unwrap();
    out.clear();
    err.clear();
    let code = run_cli(
        [
            "arlog",
            "serve",
            "status",
            "--data-dir",
            live_dir.to_str().unwrap(),
            "--json",
        ],
        ws_dir.path(),
        &mut out,
        &mut err,
    );
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));

    // Read-only store rejects mutations with ReadOnlyMode.
    let ro = FileRelayStore::open_read_only(&live_dir, DEFAULT_RELAY_QUOTA_BYTES).unwrap();
    let ro_svc = RelayService::new(ro, Ed25519RelayAuthVerifier, FixedClock::new(1_700_004_000));
    let ws_id = ulid::Ulid::new().to_string();
    let root = Ed25519RootSigner::from_seed(ws_id.clone(), Zeroizing::new([7u8; 32])).unwrap();
    assert!(matches!(
        ro_svc.bootstrap_workspace(&ws_id, &root.public_key_b64()),
        Err(ArlogError::ReadOnlyMode { .. })
    ));
}

#[test]
fn rt_med1_med2_tmp_sweep_and_symlink_hardening() {
    let relay_dir = TempDir::new().unwrap();
    let ws_dir = TempDir::new().unwrap();
    let ks_dir = TempDir::new().unwrap();
    let ks = FileKeystore::open_for_workspace(ks_dir.path().join("ks"), ws_dir.path()).unwrap();
    let ws_id = ulid::Ulid::new().to_string();
    let (root, _) = ks.init_or_load_root_key(&ws_id, None).unwrap();

    {
        let store = FileRelayStore::open(relay_dir.path(), DEFAULT_RELAY_QUOTA_BYTES).unwrap();
        let svc = RelayService::new(
            store,
            Ed25519RelayAuthVerifier,
            FixedClock::new(1_700_005_000),
        );
        svc.bootstrap_workspace(&ws_id, &root.public_key_b64())
            .unwrap();
    }

    // Plant leftover `.tmp*` staging files in both `workspaces/<ws>/` and `snapshots/`
    let ws_meta_tmp = relay_dir
        .path()
        .join("workspaces")
        .join(&ws_id)
        .join(".tmpABCDEF");
    let snap_tmp = relay_dir
        .path()
        .join("workspaces")
        .join(&ws_id)
        .join("snapshots")
        .join(".tmp123456");
    fs::write(&ws_meta_tmp, b"partial-meta").unwrap();
    fs::write(&snap_tmp, b"partial-snap").unwrap();

    // Reopening sweeps both `.tmp*` files
    let _store2 = FileRelayStore::open(relay_dir.path(), DEFAULT_RELAY_QUOTA_BYTES).unwrap();
    assert!(!ws_meta_tmp.exists());
    assert!(!snap_tmp.exists());

    // Unix symlink attacks on keystore `roots/<ws>.json` and relay `meta.json`
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let ws_sym = ulid::Ulid::new().to_string();
        let decoy = TempDir::new().unwrap();
        let decoy_file = decoy.path().join("decoy.json");
        fs::write(&decoy_file, b"{}").unwrap();
        let root_sym_path = ks.root().join("roots").join(format!("{ws_sym}.json"));
        symlink(&decoy_file, &root_sym_path).unwrap();
        assert!(!ks.has_root_key(&ws_sym));
        assert!(ks.load_root_seed(&ws_sym, None).is_err());

        drop(_store2);
        let meta_path = relay_dir
            .path()
            .join("workspaces")
            .join(&ws_id)
            .join("meta.json");
        fs::remove_file(&meta_path).unwrap();
        symlink(&decoy_file, &meta_path).unwrap();
        let ro =
            FileRelayStore::open_read_only(relay_dir.path(), DEFAULT_RELAY_QUOTA_BYTES).unwrap();
        assert!(ro.list_workspaces().unwrap().is_empty());
        assert!(matches!(
            ro.load_workspace(&ws_id),
            Err(ArlogError::CorruptLedger { .. })
        ));
    }
}

#[test]
fn rt_med4_cross_domain_token_and_raw_key_file_confusion() {
    let ws_dir = TempDir::new().unwrap();
    let ks_dir = TempDir::new().unwrap();
    let ks = FileKeystore::open_for_workspace(ks_dir.path().join("ks"), ws_dir.path()).unwrap();
    let ws_id = ulid::Ulid::new().to_string();

    let e2ee = ks.create_workspace_key(&ws_id, None).unwrap();
    let (root, _) = ks.init_or_load_root_key(&ws_id, None).unwrap();
    let root_seed = ks.load_root_seed(&ws_id, None).unwrap();

    // Recovery token rejected by decode_root_token (both as-is and with swapped prefix)
    let rec_tok = encode_recovery_token(&ws_id, &e2ee, None).unwrap();
    assert!(decode_root_token(&rec_tok, None).is_err());
    let swapped_to_root = format!(
        "arlog-root-v2:{}",
        rec_tok.strip_prefix("arlog-rec-v2:").unwrap()
    );
    assert!(decode_root_token(&swapped_to_root, None).is_err());

    // Root token rejected by decode_recovery_token (both as-is and with swapped prefix)
    let root_tok = encode_root_token(&ws_id, &root_seed, None).unwrap();
    assert!(decode_recovery_token(&root_tok, None).is_err());
    let swapped_to_rec = format!(
        "arlog-rec-v2:{}",
        root_tok.strip_prefix("arlog-root-v2:").unwrap()
    );
    assert!(decode_recovery_token(&swapped_to_rec, None).is_err());

    // Swapping raw keystore files on disk fails closed via `key_kind`
    let ws_other = ulid::Ulid::new().to_string();
    let raw_ws_bytes =
        fs::read(ks.root().join("workspaces").join(format!("{ws_id}.json"))).unwrap();
    let raw_root_bytes = fs::read(ks.root().join("roots").join(format!("{ws_id}.json"))).unwrap();
    let ws_as_root_path = ks.root().join("roots").join(format!("{ws_other}.json"));
    let root_as_ws_path = ks
        .root()
        .join("workspaces")
        .join(format!("{ws_other}.json"));
    // Rewrite workspace_id inside copied JSON to ws_other so only key_kind differs
    let mut v_ws: serde_json::Value = serde_json::from_slice(&raw_ws_bytes).unwrap();
    v_ws["workspace_id"] = serde_json::Value::String(ws_other.clone());
    fs::write(&ws_as_root_path, serde_json::to_vec(&v_ws).unwrap()).unwrap();
    let mut v_rt: serde_json::Value = serde_json::from_slice(&raw_root_bytes).unwrap();
    v_rt["workspace_id"] = serde_json::Value::String(ws_other.clone());
    fs::write(&root_as_ws_path, serde_json::to_vec(&v_rt).unwrap()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&ws_as_root_path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(&root_as_ws_path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    assert!(matches!(
        ks.load_root_seed(&ws_other, None),
        Err(ArlogError::KeystoreCryptoError { .. })
    ));
    assert!(matches!(
        ks.load_workspace_key(&ws_other, None),
        Err(ArlogError::KeystoreCryptoError { .. })
    ));

    // Passphrase-protected root key at rest
    let ws_enc = ulid::Ulid::new().to_string();
    let pass = Zeroizing::new("root-lock-pass".to_owned());
    let wrong = Zeroizing::new("wrong-lock-pass".to_owned());
    let (enc_root, created) = ks.init_or_load_root_key(&ws_enc, Some(&pass)).unwrap();
    assert!(created);
    assert!(ks.load_root_signer(&ws_enc, None).is_err());
    assert!(ks.load_root_signer(&ws_enc, Some(&wrong)).is_err());
    let loaded = ks.load_root_signer(&ws_enc, Some(&pass)).unwrap();
    assert_eq!(loaded.public_key_b64(), enc_root.public_key_b64());
    assert_ne!(loaded.public_key_b64(), root.public_key_b64());
}

#[test]
fn rt_blindspot_cli_key_root_end_to_end() {
    use std::process::Command;

    let bin = env!("CARGO_BIN_EXE_arlog");
    let ws_a = TempDir::new().unwrap();
    let ws_b = TempDir::new().unwrap();
    let ks_a = TempDir::new().unwrap().keep();
    let ks_b = TempDir::new().unwrap().keep();
    let ks_a_dir = ks_a.join("ks");
    let ks_b_dir = ks_b.join("ks");

    // Initialize workspace A & machine identity
    let init_a = Command::new(bin)
        .current_dir(ws_a.path())
        .env("ARLOG_KEYSTORE_DIR", &ks_a_dir)
        .args(["init", "--no-mcp-json"])
        .output()
        .unwrap();
    assert!(init_a.status.success(), "{:?}", init_a);

    let mach_a = Command::new(bin)
        .current_dir(ws_a.path())
        .env("ARLOG_KEYSTORE_DIR", &ks_a_dir)
        .args(["machine", "init", "--id", "dev-a"])
        .output()
        .unwrap();
    assert!(mach_a.status.success(), "{:?}", mach_a);

    // `arlog key init-root --json`
    let root_init = Command::new(bin)
        .current_dir(ws_a.path())
        .env("ARLOG_KEYSTORE_DIR", &ks_a_dir)
        .args(["key", "init-root", "--json"])
        .output()
        .unwrap();
    assert!(root_init.status.success(), "{:?}", root_init);
    let init_json: serde_json::Value = serde_json::from_slice(&root_init.stdout).unwrap();
    assert_eq!(init_json["created"], true);
    let ws_id = init_json["workspace_id"].as_str().unwrap().to_owned();
    let root_pubkey = init_json["root_public_key"].as_str().unwrap().to_owned();

    // `arlog key export-root --wrap-passphrase ...`
    let export_out = Command::new(bin)
        .current_dir(ws_a.path())
        .env("ARLOG_KEYSTORE_DIR", &ks_a_dir)
        .args(["key", "export-root", "--wrap-passphrase", "cli-wrap-pw"])
        .output()
        .unwrap();
    assert!(export_out.status.success(), "{:?}", export_out);
    let wrapped_tok = String::from_utf8(export_out.stdout)
        .unwrap()
        .trim()
        .to_owned();
    assert!(wrapped_tok.starts_with("arlog-root-v2p:"));

    // Initialize workspace B (different fresh workspace) and import via `--token-file`
    let init_b = Command::new(bin)
        .current_dir(ws_b.path())
        .env("ARLOG_KEYSTORE_DIR", &ks_b_dir)
        .args(["init", "--no-mcp-json"])
        .output()
        .unwrap();
    assert!(init_b.status.success());

    let tok_file = ws_b.path().join("root.tok");
    fs::write(&tok_file, &wrapped_tok).unwrap();
    let imp_out = Command::new(bin)
        .current_dir(ws_b.path())
        .env("ARLOG_KEYSTORE_DIR", &ks_b_dir)
        .args([
            "key",
            "import-root",
            "--token-file",
            tok_file.to_str().unwrap(),
            "--passphrase",
            "cli-wrap-pw",
            "--lock-passphrase",
            "b-lock-pw",
        ])
        .output()
        .unwrap();
    assert!(imp_out.status.success(), "{:?}", imp_out);

    // Verify workspace B keystore loaded exact same root pubkey under b-lock-pw
    let ks_b_handle = FileKeystore::open_for_workspace(ks_b_dir, ws_b.path()).unwrap();
    let loaded = ks_b_handle
        .load_root_signer(&ws_id, Some(&Zeroizing::new("b-lock-pw".to_owned())))
        .unwrap();
    assert_eq!(loaded.public_key_b64(), root_pubkey);

    let _ = fs::remove_dir_all(&ks_a);
    let _ = fs::remove_dir_all(&ks_b);
}

#[test]
fn rt_blindspot_replay_weak_keys_bundle_mismatch_revoked_and_skew() {
    let relay_dir = TempDir::new().unwrap();
    let ws_dir = TempDir::new().unwrap();
    let ks_dir = TempDir::new().unwrap();
    let ks = FileKeystore::open_for_workspace(ks_dir.path().join("ks"), ws_dir.path()).unwrap();
    let ws1 = ulid::Ulid::new().to_string();
    let ws2 = ulid::Ulid::new().to_string();
    let (root1, _) = ks.init_or_load_root_key(&ws1, None).unwrap();
    let (root2, _) = ks.init_or_load_root_key(&ws2, None).unwrap();
    let master_key = ks.create_workspace_key(&ws1, None).unwrap();
    let (mach_a, _) = ks.load_or_create_device(Some("machine-a")).unwrap();
    let now = 1_700_006_000;

    let store = FileRelayStore::open(relay_dir.path(), DEFAULT_RELAY_QUOTA_BYTES).unwrap();
    let svc = RelayService::new(store, Ed25519RelayAuthVerifier, FixedClock::new(now));

    // Weak / small-order Ed25519 key (32 zero bytes) rejected in bootstrap
    let weak_pk =
        base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, [0u8; 32]);
    assert!(matches!(
        svc.bootstrap_workspace(&ws1, &weak_pk),
        Err(ArlogError::InvalidInput { .. })
    ));

    svc.bootstrap_workspace(&ws1, &root1.public_key_b64())
        .unwrap();
    svc.bootstrap_workspace(&ws2, &root2.public_key_b64())
        .unwrap();

    // Enroll machine-a in ws1
    let em = RelayAdminMutation::EnrollMachine {
        machine_id: "machine-a".to_owned(),
        key_id: mach_a.key_id().to_owned(),
        public_key: mach_a.public_key_b64(),
        label: None,
    };
    let eb = serde_json::to_vec(&em).unwrap();
    let ea = sign_relay_request_root(&root1, "POST", &relay_admin_path(&ws1), now, Some(1), &eb)
        .unwrap();
    svc.apply_admin_mutation(&ea, &eb, em).unwrap();

    // Cross-endpoint replay: GET /slots signed auth replayed to authorize_event_stream fails
    let slots_auth = sign_relay_request_machine(
        &mach_a,
        &ws1,
        "GET",
        &relay_slots_path(&ws1),
        now,
        None,
        &[],
    )
    .unwrap();
    assert!(matches!(
        svc.authorize_event_stream(&slots_auth),
        Err(ArlogError::RelayUnauthorized { .. })
    ));

    // Valid SSE auth succeeds on future boundary (+300s), fails on -301s and +301s
    let sse_ok = sign_relay_request_machine(
        &mach_a,
        &ws1,
        "GET",
        &relay_events_path(&ws1),
        now + MAX_RELAY_CLOCK_SKEW_SECS,
        None,
        &[],
    )
    .unwrap();
    svc.authorize_event_stream(&sse_ok).unwrap();

    let sse_past = sign_relay_request_machine(
        &mach_a,
        &ws1,
        "GET",
        &relay_events_path(&ws1),
        now - MAX_RELAY_CLOCK_SKEW_SECS - 1,
        None,
        &[],
    )
    .unwrap();
    assert!(matches!(
        svc.authorize_event_stream(&sse_past),
        Err(ArlogError::RelayReplayRejected { .. })
    ));

    // Non-canonical 64-byte signature trailing bits rejected by validate()
    let mut bad_sig_auth = sse_ok.clone();
    bad_sig_auth.signature_b64.pop();
    bad_sig_auth.signature_b64.push('B'); // trailing 4 bits non-zero!
    assert!(matches!(
        bad_sig_auth.validate(),
        Err(ArlogError::InvalidInput { .. })
    ));

    // Bundle sealed for ws2 pushed to ws1 fails closed
    let wrong_ws_wire = make_bundle(&ws2, &mach_a, &master_key, "wrong-ws");
    let snap_ws1_path = relay_snapshot_path(&ws1, "machine-a");
    let push_wrong_ws = sign_relay_request_machine(
        &mach_a,
        &ws1,
        "PUT",
        &snap_ws1_path,
        now,
        Some(1),
        &wrong_ws_wire,
    )
    .unwrap();
    assert!(matches!(
        svc.push_snapshot(&push_wrong_ws, "machine-a", &wrong_ws_wire),
        Err(ArlogError::SyncBundleInvalid { .. })
    ));

    // Revoke machine-a -> both push_snapshot and authorize_event_stream fail with RelayForbidden
    let rev = RelayAdminMutation::RevokeMachine {
        machine_id: "machine-a".to_owned(),
        reason: "compromised".to_owned(),
    };
    let rb = serde_json::to_vec(&rev).unwrap();
    let ra = sign_relay_request_root(&root1, "POST", &relay_admin_path(&ws1), now, Some(2), &rb)
        .unwrap();
    svc.apply_admin_mutation(&ra, &rb, rev).unwrap();

    let good_wire = make_bundle(&ws1, &mach_a, &master_key, "after-revoke");
    let push_revoked = sign_relay_request_machine(
        &mach_a,
        &ws1,
        "PUT",
        &snap_ws1_path,
        now,
        Some(1),
        &good_wire,
    )
    .unwrap();
    assert!(matches!(
        svc.push_snapshot(&push_revoked, "machine-a", &good_wire),
        Err(ArlogError::RelayForbidden { .. })
    ));
    assert!(matches!(
        svc.authorize_event_stream(&sse_ok),
        Err(ArlogError::RelayForbidden { .. })
    ));
}
